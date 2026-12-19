use std::net::SocketAddr;

use freja_audit::{AuditEnvelope, AuditEvent, FlowOutcome};
use freja_domain::{
    Decision, EnforcementAction, EvaluationTarget, HttpReject, MatchReason, PolicyStage, Protocol,
    ResolvedTargetFacts, SessionId, TransactionId,
};
use http::{Request, Response, StatusCode};
use hyper::{body::Incoming, upgrade::OnUpgrade};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;

use super::{
    ConnectionTaskHandle, DataPlaneServices, FlowInspector, HttpExchange, HttpService, ProxyBody,
    ProxyError, RelayLimits, RelayStats, RelayTermination, ShutdownSignal, TargetAuthority,
    audit_context, headers, intercept::run_intercepted_tunnel, record_action, relay,
    response::text_response,
};

impl HttpService {
    pub(super) async fn connect(
        &self,
        mut request: Request<Incoming>,
        exchange: &HttpExchange<'_>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        if let Err(error) = headers::validate(request.headers(), self.limits.header_bytes) {
            return Ok(text_response(StatusCode::BAD_REQUEST, &error.to_string()));
        }
        let transaction_id = exchange.transaction_id;
        exchange.apply_request_head_hooks(&mut request).await?;
        exchange.pause_connect_request(&mut request).await?;
        let target = match TargetAuthority::from_connect(request.uri()) {
            Ok(target) => target,
            Err(error) => return Ok(text_response(StatusCode::BAD_REQUEST, &error.to_string())),
        };
        let requested = target.requested_from(exchange.source_ip);
        if !self.connect_ports.allows_connect_port(target.port()) {
            let snapshot = self.services.decision_snapshot();
            let decision = self.connect_port_denial(target.port(), &snapshot);
            self.services
                .publish_decision(
                    snapshot.audit_context(self.session_id, Some(transaction_id)),
                    &decision,
                    (
                        freja_policy::evidence::RuleDefinition::ConnectPorts(
                            self.connect_ports.connect_ports(),
                        ),
                        snapshot.enforcement(),
                    ),
                    EvaluationTarget::Requested(requested.clone()),
                )
                .await?;
            if !snapshot.permits(&decision) {
                record_action(
                    self.session_id,
                    Some(transaction_id),
                    &self.services,
                    decision.clone(),
                )
                .await?;
                return Err(ProxyError::PolicyDenied { decision });
            }
        }

        let (upstream, selected_address) = exchange
            .open_upstream(&requested, &request, &mut self.shutdown.clone())
            .await?;
        let on_upgrade = hyper::upgrade::on(&mut request);
        let handle = self
            .start_connect_tunnel(
                on_upgrade,
                upstream,
                selected_address,
                &target,
                transaction_id,
            )
            .await?;
        self.register_task(handle).await?;
        if let Some(capture) = &self.request_capture {
            capture.disable();
        }
        Ok(text_response(StatusCode::OK, ""))
    }

    async fn start_connect_tunnel(
        &self,
        on_upgrade: OnUpgrade,
        upstream: TcpStream,
        selected_address: SocketAddr,
        target: &TargetAuthority,
        transaction_id: TransactionId,
    ) -> Result<ConnectionTaskHandle, ProxyError> {
        let services = self.services.clone();
        let session_id = self.session_id;
        let tunnel_shutdown = self.shutdown.clone();
        let idle_timeout = self.limits.idle_timeout;
        let relay_limits = RelayLimits::new(
            self.limits.idle_timeout,
            self.limits.body_prefix_bytes,
            self.limits.read_timeout,
        );
        let handle = if let Some(interceptor) = self.services.tls_interceptor()
            && interceptor.should_intercept(target.host())
        {
            let (acceptor, cache_hit) = interceptor
                .downstream_acceptor(target.host(), None)
                .map_err(ProxyError::Tls)?;
            services
                .publish(AuditEnvelope {
                    context: audit_context(session_id, Some(transaction_id), &services),
                    event: AuditEvent::TlsCertificateGenerated {
                        hostname: target.host().to_string(),
                        cache_hit,
                    },
                })
                .await?;
            tokio::spawn(run_intercepted_tunnel(
                on_upgrade,
                upstream,
                acceptor,
                interceptor,
                target.clone(),
                selected_address,
                self.clone(),
                services,
                session_id,
                transaction_id,
                self.limits.connect_timeout,
                idle_timeout,
                tunnel_shutdown,
            ))
        } else {
            tokio::spawn(run_tunnel(
                on_upgrade,
                upstream,
                services,
                session_id,
                transaction_id,
                ResolvedTargetFacts::new(
                    target.requested_from(self.peer.ip()),
                    selected_address.ip(),
                ),
                relay_limits,
                tunnel_shutdown,
            ))
        };
        Ok(handle)
    }

    fn connect_port_denial(
        &self,
        port: freja_domain::Port,
        snapshot: &crate::runtime::DecisionSnapshot,
    ) -> Decision {
        let action = EnforcementAction::HttpReject(HttpReject::Forbidden);
        Decision::new(
            action,
            snapshot.policy().generation(),
            PolicyStage::HttpRequest,
            Some(self.connect_port_rule.clone()),
            vec![MatchReason {
                criterion: "connect-port-allowlist".to_owned(),
                observed: port.to_string(),
            }],
        )
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel(
    on_upgrade: OnUpgrade,
    upstream: tokio::net::TcpStream,
    services: DataPlaneServices,
    session_id: SessionId,
    transaction_id: TransactionId,
    target: ResolvedTargetFacts,
    relay_limits: RelayLimits,
    mut shutdown: ShutdownSignal,
) -> Result<(), ProxyError> {
    let upgraded = tokio::select! {
        () = shutdown.cancelled() => return Err(ProxyError::Shutdown),
        result = on_upgrade => result.map_err(ProxyError::HttpUpgrade)?,
    };
    let inspection = FlowInspector::new(
        services.clone(),
        session_id,
        Some(transaction_id),
        Protocol::Tcp,
        relay_limits.inspection_bytes(),
    )
    .with_target(target);
    let result = relay(
        TokioIo::new(upgraded),
        upstream,
        relay_limits,
        shutdown,
        Some(inspection),
    )
    .await;
    let (stats, outcome) = match &result {
        Ok(relay) => (relay.stats, tunnel_outcome(relay.termination)),
        Err(error) => (RelayStats::default(), tunnel_error_outcome(error)),
    };
    services
        .publish(AuditEnvelope {
            context: audit_context(session_id, Some(transaction_id), &services),
            event: AuditEvent::TunnelClosed {
                client_to_upstream_bytes: stats.client_to_upstream_bytes,
                upstream_to_client_bytes: stats.upstream_to_client_bytes,
                outcome,
            },
        })
        .await?;
    result.map(|_| ())
}
const fn tunnel_outcome(termination: RelayTermination) -> FlowOutcome {
    match termination {
        RelayTermination::Completed => FlowOutcome::Completed,
        RelayTermination::IdleTimeout => FlowOutcome::IdleTimeout,
        RelayTermination::Shutdown => FlowOutcome::Shutdown,
        RelayTermination::InspectionBlocked => FlowOutcome::InspectionBlocked,
    }
}

pub(super) const fn tunnel_error_outcome(error: &ProxyError) -> FlowOutcome {
    match error {
        ProxyError::RelayRead { .. } | ProxyError::RelayWrite { .. } => FlowOutcome::RelayFailure,
        ProxyError::Shutdown => FlowOutcome::Shutdown,
        _ => FlowOutcome::TunnelFailure,
    }
}
