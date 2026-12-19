use freja_domain::{
    Direction, Finding, InspectionMode, Protocol, ReplayFacts, ResolvedTargetFacts, SessionId,
    TransactionId,
};
use freja_policy::StreamScanner;
use freja_policy::hook::{ChunkMutationPlan, MutationError};

use crate::{
    DataPlaneServices, ProxyError, destination::record_action, runtime::DecisionSnapshot,
    tcp::TcpDirection,
};

mod http;

pub(crate) use http::{BodyTransform, HttpBodySide, StreamingBody};

/// Per-flow detector state with an independent bounded suffix for each direction.
pub(crate) struct FlowInspector {
    services: DataPlaneServices,
    decision: DecisionSnapshot,
    session_id: SessionId,
    transaction_id: Option<TransactionId>,
    protocol: Protocol,
    target: Option<ResolvedTargetFacts>,
    maximum_inspected_bytes: usize,
    client_to_upstream: DirectionState,
    upstream_to_client: DirectionState,
    http_request_body: DirectionState,
    http_response_body: DirectionState,
}

/// The scanner and all prefix budgets advance independently for each direction.
struct DirectionState {
    scanner: StreamScanner,
    inspected_bytes: usize,
    captured_bytes: usize,
    ui_observed_bytes: u64,
    ui_retained_bytes: usize,
    ui_truncation_reported: bool,
}

impl DirectionState {
    fn new(decision: &DecisionSnapshot, direction: Direction) -> Self {
        Self {
            scanner: decision.inspection().scanner(direction),
            inspected_bytes: 0,
            captured_bytes: 0,
            ui_observed_bytes: 0,
            ui_retained_bytes: 0,
            ui_truncation_reported: false,
        }
    }

    fn inspect(&mut self, bytes: &[u8], maximum: usize, mode: InspectionMode) -> Vec<Finding> {
        let count = maximum
            .saturating_sub(self.inspected_bytes)
            .min(bytes.len());
        if count == 0 {
            return Vec::new();
        }
        // Releasing a short preflight prefix also closes the inspection window.
        self.inspected_bytes = match mode {
            InspectionMode::Preflight => maximum,
            InspectionMode::Streaming => self.inspected_bytes + count,
        };
        self.scanner.inspect(&bytes[..count])
    }
}

impl FlowInspector {
    pub(crate) fn new(
        services: DataPlaneServices,
        session_id: SessionId,
        transaction_id: Option<TransactionId>,
        protocol: Protocol,
        maximum_inspected_bytes: usize,
    ) -> Self {
        let decision = services.decision_snapshot();
        Self {
            services,
            session_id,
            transaction_id,
            protocol,
            target: None,
            maximum_inspected_bytes,
            client_to_upstream: DirectionState::new(&decision, Direction::ClientToUpstream),
            upstream_to_client: DirectionState::new(&decision, Direction::UpstreamToClient),
            http_request_body: DirectionState::new(&decision, Direction::HttpRequestBody),
            http_response_body: DirectionState::new(&decision, Direction::HttpResponseBody),
            decision,
        }
    }

    fn state(&mut self, direction: Direction) -> &mut DirectionState {
        match direction {
            Direction::ClientToUpstream => &mut self.client_to_upstream,
            Direction::UpstreamToClient => &mut self.upstream_to_client,
            Direction::HttpRequestBody => &mut self.http_request_body,
            Direction::HttpResponseBody => &mut self.http_response_body,
        }
    }

    pub(crate) fn mode(&self) -> InspectionMode {
        self.decision.inspection_mode()
    }

    /// Retains the selected connection only for immutable observer events.
    pub(crate) fn with_target(mut self, target: ResolvedTargetFacts) -> Self {
        self.target = Some(target);
        self
    }

    /// Inspects a chunk and reports whether policy permits forwarding it.
    pub(crate) async fn permits(
        &mut self,
        direction: Direction,
        bytes: &[u8],
    ) -> Result<bool, ProxyError> {
        self.publish_ui_prefix(direction, bytes);
        self.capture(direction, bytes).await?;
        let maximum = self.maximum_inspected_bytes;
        let mode = self.mode();
        let findings = self.state(direction).inspect(bytes, maximum, mode);
        if findings.is_empty() {
            return Ok(true);
        }
        let context = self
            .decision
            .audit_context(self.session_id, self.transaction_id);
        for finding in findings {
            self.services
                .publish_finding(context, finding.clone())
                .await?;
            self.services
                .publish_replay_facts(
                    context,
                    ReplayFacts::Finding {
                        finding: finding.clone(),
                        protocol: self.protocol,
                    },
                )
                .await?;
            let (decision, definition) = self
                .decision
                .inspection()
                .evaluate_with_definition(&finding, self.protocol);
            self.services
                .publish_inspection_decision(
                    context,
                    &decision,
                    (definition, self.decision.enforcement()),
                    self.target.as_ref(),
                )
                .await?;
            if !self.decision.permits(&decision) {
                record_action(
                    self.session_id,
                    self.transaction_id,
                    &self.services,
                    decision,
                )
                .await?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn publish_ui_prefix(&mut self, direction: Direction, bytes: &[u8]) {
        let Some(settings) = self.services.ui_capture_settings() else {
            return;
        };
        let state = self.state(direction);
        let offset = state.ui_observed_bytes;
        let byte_count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let observed_bytes = offset.saturating_add(byte_count);
        state.ui_observed_bytes = observed_bytes;
        let remaining = settings
            .content_bytes()
            .saturating_sub(state.ui_retained_bytes);
        let retained = remaining.min(bytes.len());
        state.ui_retained_bytes = state.ui_retained_bytes.saturating_add(retained);
        let truncated = retained < bytes.len();
        if retained == 0 && (!truncated || state.ui_truncation_reported) {
            return;
        }
        if truncated {
            state.ui_truncation_reported = true;
        }
        self.services.publish_body_prefix(
            self.session_id,
            self.transaction_id,
            direction,
            &bytes[..retained],
            offset,
            observed_bytes,
            truncated,
        );
    }

    async fn capture(&mut self, direction: Direction, bytes: &[u8]) -> Result<(), ProxyError> {
        let Some(maximum) = self.services.capture_prefix_bytes() else {
            return Ok(());
        };
        let state = self.state(direction);
        let remaining = maximum.saturating_sub(state.captured_bytes);
        let count = remaining.min(bytes.len());
        if count == 0 {
            return Ok(());
        }
        state.captured_bytes = state.captured_bytes.saturating_add(count);
        self.services
            .publish_capture(
                self.decision
                    .audit_context(self.session_id, self.transaction_id),
                direction,
                self.protocol,
                &bytes[..count],
            )
            .await
    }

    pub(crate) async fn transform_tcp_chunk(
        &self,
        direction: TcpDirection,
        input: bytes::Bytes,
    ) -> Result<Option<bytes::Bytes>, ProxyError> {
        let maximum_replacement_bytes = self.maximum_inspected_bytes;
        let context = self
            .decision
            .audit_context(self.session_id, self.transaction_id);
        match self
            .services
            .run_tcp_hook(context, direction, &input)
            .await?
        {
            ChunkMutationPlan::Keep => Ok(Some(input)),
            ChunkMutationPlan::Replace(replacement)
                if replacement.len() > maximum_replacement_bytes =>
            {
                Err(ProxyError::HookMutation(MutationError::BodyTooLarge {
                    actual: replacement.len(),
                    maximum: maximum_replacement_bytes,
                }))
            }
            ChunkMutationPlan::Replace(replacement) => Ok(Some(replacement)),
            ChunkMutationPlan::Drop => Ok(None),
        }
    }
}
