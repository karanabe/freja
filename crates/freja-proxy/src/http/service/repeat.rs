use freja_audit::{AuditEnvelope, AuditEvent, FlowOutcome};
use freja_domain::{Direction, ResolvedTargetFacts, SessionId};
use freja_policy::hook::{
    HttpResponseSnapshot, RepeatFailureCategory, RepeatOutcome, RepeatRequest, RepeatResult,
    WireBody, normalize_replaced_body_headers,
};
use http::{Method, Request, Response, Version, header};
use http_body_util::BodyExt as _;
use hyper::{body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::timeout,
};

use super::{
    CollectError, DataPlaneServices, ForwardTarget, HttpExchange, ProxyBody, ProxyError,
    ProxyLimits, ShutdownSignal, body::set_content_length, collect_bounded, full, headers,
    response::ResponseError,
};
use crate::{
    http::target::ForwardScheme,
    inspection::{BodyTransform, FlowInspector},
};

/// Sequential, tracked worker for bounded HTTP/1.1 repeat requests from the TUI.
///
/// Repeat requests never enter the interactive broker again. Every attempt
/// receives fresh correlation identifiers and re-runs current destination,
/// ACL, inspection, hook, TLS-authentication, and audit processing.
#[derive(Debug)]
pub struct HttpRepeatExecutor {
    receiver: mpsc::Receiver<RepeatRequest>,
    results: mpsc::Sender<RepeatResult>,
    services: DataPlaneServices,
    limits: ProxyLimits,
}

impl HttpRepeatExecutor {
    /// Creates a worker from independently bounded request and result channels.
    pub const fn new(
        receiver: mpsc::Receiver<RepeatRequest>,
        results: mpsc::Sender<RepeatResult>,
        services: DataPlaneServices,
        limits: ProxyLimits,
    ) -> Self {
        Self {
            receiver,
            results,
            services,
            limits,
        }
    }

    /// Runs until graceful shutdown. A disconnected TUI disables new work but
    /// does not terminate the process independently.
    ///
    /// # Errors
    ///
    /// Returns a data-plane error when critical audit publication fails.
    pub async fn run(mut self, mut shutdown: ShutdownSignal) -> Result<(), ProxyError> {
        loop {
            let command = tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                command = self.receiver.recv() => command,
            };
            let Some(command) = command else {
                shutdown.cancelled().await;
                return Ok(());
            };
            let result = self.execute(command, shutdown.clone()).await?;
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                sent = self.results.send(result) => {
                    if sent.is_err() {
                        shutdown.cancelled().await;
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn execute(
        &self,
        command: RepeatRequest,
        mut shutdown: ShutdownSignal,
    ) -> Result<RepeatResult, ProxyError> {
        let session_id = SessionId::new();
        let exchange = HttpExchange::new(
            &self.services,
            &self.limits,
            command.source.source_ip,
            session_id,
        );
        let source_transaction_id = command.source.transaction_id;
        self.services.publish_flow_opened(
            session_id,
            exchange.source_ip.to_string(),
            command.request.uri.to_string(),
        );
        self.services
            .publish(AuditEnvelope {
                context: exchange.audit_context(),
                event: AuditEvent::HttpRepeatStarted {
                    source_session_id: command.source.session_id,
                    source_transaction_id,
                },
            })
            .await?;

        let snapshot = command.request;
        let request_bytes = u64::try_from(snapshot.body.bytes().len()).unwrap_or(u64::MAX);
        let mut request = Request::new(snapshot.body);
        *request.method_mut() = snapshot.method;
        *request.uri_mut() = snapshot.uri;
        *request.version_mut() = snapshot.version;
        *request.headers_mut() = snapshot.headers;
        exchange.observe_request(&request).await?;
        if self.services.publishes_events() {
            self.services.publish_wire_capture_unavailable(
                session_id,
                exchange.transaction_id,
                Direction::HttpRequestBody,
                "repeat requests retain semantic snapshots, not ingress wire bytes".to_owned(),
            );
        }

        let outcome = match exchange.perform_repeat(request, &mut shutdown).await {
            Ok(response) => {
                exchange
                    .observe_response(response.status, response.version, &response.headers)
                    .await?;
                RepeatOutcome::Response(response)
            }
            Err(AttemptError::Category(category)) => RepeatOutcome::Failed(category),
            Err(AttemptError::Proxy(error @ ProxyError::Audit(_))) => return Err(error),
            Err(AttemptError::Proxy(error)) => RepeatOutcome::Failed(failure_category(&error)),
        };
        let (response_bytes, close_outcome) = match &outcome {
            RepeatOutcome::Response(response) => {
                (response.observed_body_bytes, FlowOutcome::Completed)
            }
            RepeatOutcome::Failed(category) => (0, failure_outcome(*category)),
        };
        self.services
            .publish(AuditEnvelope {
                context: exchange.audit_context(),
                event: AuditEvent::FlowClosed {
                    client_to_upstream_bytes: request_bytes,
                    upstream_to_client_bytes: response_bytes,
                    outcome: close_outcome,
                },
            })
            .await?;
        self.services
            .publish_flow_closed(session_id, request_bytes, response_bytes);
        Ok(RepeatResult {
            source_transaction_id,
            session_id,
            transaction_id: exchange.transaction_id,
            outcome,
        })
    }
}

impl HttpExchange<'_> {
    async fn perform_repeat(
        &self,
        mut request: Request<WireBody>,
        shutdown: &mut ShutdownSignal,
    ) -> Result<HttpResponseSnapshot, AttemptError> {
        let invalid = || AttemptError::Category(RepeatFailureCategory::InvalidRequest);
        if request.version() != Version::HTTP_11
            || request.method() == Method::CONNECT
            || request.body().bytes().len() > self.limits.body_prefix_bytes
        {
            return Err(invalid());
        }
        headers::validate(request.headers(), self.limits.header_bytes).map_err(|_| invalid())?;
        let (target, scheme) = ForwardTarget::from_repeat(request.uri()).map_err(|_| invalid())?;
        let destination = target.destination();
        let tls = match scheme {
            ForwardScheme::Http => None,
            ForwardScheme::Https => Some(
                self.services
                    .tls_interceptor()
                    .filter(|interceptor| interceptor.should_intercept(destination.host()))
                    .ok_or(AttemptError::Category(RepeatFailureCategory::Tls))?,
            ),
        };
        headers::prepare_request(request.headers_mut(), destination.authority())
            .map_err(|_| invalid())?;
        *request.uri_mut() = target.origin_uri().clone();
        let requested = destination.requested_from(self.source_ip);
        let (upstream, address) = self.open_upstream(&requested, &request, shutdown).await?;
        let resolved = ResolvedTargetFacts::new(requested, address.ip());

        // Repeat already owns a complete bounded body. Run automatic hooks
        // without returning the request to the interactive broker.
        self.apply_request_head_hooks(&mut request).await?;
        let (mut parts, body) = request.into_parts();
        let transformed = self
            .inspector(&resolved)
            .preflight_http_body(Direction::HttpRequestBody, body.bytes().clone())
            .await?
            .ok_or(AttemptError::Category(RepeatFailureCategory::Inspection))?;
        if transformed.replaced {
            normalize_replaced_body_headers(&mut parts.headers);
        }
        set_content_length(&mut parts.headers, transformed.bytes.len() as u64);
        let request = Request::from_parts(parts, full(transformed.bytes));

        if let Some(interceptor) = tls {
            let tls = timeout(
                self.limits.connect_timeout,
                interceptor.connect_upstream(upstream, destination.host(), Some(b"http/1.1")),
            )
            .await
            .map_err(|_| AttemptError::Category(RepeatFailureCategory::Tls))?
            .map_err(ProxyError::Tls)?;
            self.send_repeat(tls, request, &resolved, shutdown).await
        } else {
            self.send_repeat(upstream, request, &resolved, shutdown)
                .await
        }
    }

    async fn send_repeat<Stream>(
        &self,
        upstream: Stream,
        request: Request<ProxyBody>,
        target: &ResolvedTargetFacts,
        shutdown: &mut ShutdownSignal,
    ) -> Result<HttpResponseSnapshot, AttemptError>
    where
        Stream: AsyncRead + AsyncWrite + Unpin,
    {
        let method = request.method().clone();
        let (mut sender, connection) = timeout(
            self.limits.connect_timeout,
            http1::handshake::<_, ProxyBody>(TokioIo::new(upstream)),
        )
        .await
        .map_err(|_| ProxyError::UpstreamResponseTimedOut)?
        .map_err(|source| ProxyError::UpstreamHttp {
            stage: "repeat handshake",
            source,
        })?;

        // Drive the one-shot connection in this task so errors, cancellation
        // and timeouts always drop it. Hyper can finish while buffered frames
        // are still available to the response consumer.
        let attempt = async {
            let response = tokio::select! {
                () = shutdown.cancelled() => return Err(ProxyError::Shutdown.into()),
                result = timeout(self.limits.idle_timeout, sender.send_request(request)) => {
                    result.map_err(|_| ProxyError::UpstreamResponseTimedOut)?
                        .map_err(|source| ProxyError::UpstreamHttp {
                            stage: "repeat request",
                            source,
                        })?
                }
            };
            self.repeat_response(response, target, &method, shutdown)
                .await
        };
        tokio::pin!(attempt);
        tokio::select! {
            result = &mut attempt => result,
            _ = connection => attempt.await,
        }
    }

    async fn repeat_response(
        &self,
        response: Response<Incoming>,
        target: &ResolvedTargetFacts,
        method: &Method,
        shutdown: &mut ShutdownSignal,
    ) -> Result<HttpResponseSnapshot, AttemptError> {
        let (parts, body) = self.prepare_response(response, target, method).await?;
        let maximum = self.services.ui_capture_settings().map_or(
            self.limits.body_prefix_bytes,
            crate::UiCaptureSettings::content_bytes,
        );
        let mut retained = RetainedBody::new(maximum);
        if let Some(body) = body {
            let mut inspection = self.inspector(target);
            if inspection.uses_preflight() {
                let read = collect_bounded(
                    body,
                    self.limits.body_prefix_bytes,
                    self.limits.read_timeout,
                );
                let bytes = tokio::select! {
                    () = shutdown.cancelled() => return Err(ProxyError::Shutdown.into()),
                    result = read => result?,
                };
                let transformed = inspection
                    .preflight_http_body(Direction::HttpResponseBody, bytes)
                    .await?
                    .ok_or(AttemptError::Category(RepeatFailureCategory::Inspection))?;
                retained.record(&transformed);
            } else {
                self.stream_repeat_response(
                    body,
                    inspection,
                    &parts.headers,
                    &mut retained,
                    shutdown,
                )
                .await?;
            }
        }
        Ok(retained.into_snapshot(parts))
    }

    async fn stream_repeat_response(
        &self,
        mut body: Incoming,
        mut inspection: FlowInspector,
        response_headers: &http::HeaderMap,
        retained: &mut RetainedBody,
        shutdown: &mut ShutdownSignal,
    ) -> Result<(), AttemptError> {
        let decoded_replacement_allowed = !response_headers.contains_key(header::CONTENT_ENCODING);
        if self.services.hooks().may_mutate_response_body() && !decoded_replacement_allowed {
            return Err(AttemptError::Category(RepeatFailureCategory::Inspection));
        }
        loop {
            let frame = tokio::select! {
                () = shutdown.cancelled() => return Err(ProxyError::Shutdown.into()),
                result = timeout(self.limits.read_timeout, body.frame()) => result,
            }
            .map_err(|_| ProxyError::UpstreamResponseTimedOut)?;
            let Some(frame) = frame else {
                break;
            };
            let frame = frame.map_err(|source| ProxyError::UpstreamHttp {
                stage: "repeat response body",
                source,
            })?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if !inspection
                .permits(Direction::HttpResponseBody, &data)
                .await?
            {
                return Err(AttemptError::Category(RepeatFailureCategory::Inspection));
            }
            let transformed = inspection
                .transform_http_body(
                    Direction::HttpResponseBody,
                    data,
                    decoded_replacement_allowed,
                )
                .await?;
            retained.record(&transformed);
        }
        Ok(())
    }
}

/// Count every transformed byte but only retain the UI prefix.
struct RetainedBody {
    maximum: usize,
    bytes: Vec<u8>,
    observed: u64,
    replaced: bool,
}

impl RetainedBody {
    fn new(maximum: usize) -> Self {
        Self {
            maximum,
            bytes: Vec::new(),
            observed: 0,
            replaced: false,
        }
    }

    fn record(&mut self, transformed: &BodyTransform) {
        self.replaced |= transformed.replaced;
        self.observed = self
            .observed
            .saturating_add(u64::try_from(transformed.bytes.len()).unwrap_or(u64::MAX));
        let remaining = self.maximum.saturating_sub(self.bytes.len());
        self.bytes
            .extend_from_slice(&transformed.bytes[..remaining.min(transformed.bytes.len())]);
    }

    fn into_snapshot(self, mut parts: http::response::Parts) -> HttpResponseSnapshot {
        if self.replaced {
            normalize_replaced_body_headers(&mut parts.headers);
            set_content_length(&mut parts.headers, self.observed);
        }
        HttpResponseSnapshot {
            status: parts.status,
            version: parts.version,
            headers: parts.headers,
            body_truncated: self.observed > self.bytes.len() as u64,
            body: self.bytes,
            observed_body_bytes: self.observed,
        }
    }
}

#[derive(Debug)]
enum AttemptError {
    Category(RepeatFailureCategory),
    Proxy(ProxyError),
}

impl From<ProxyError> for AttemptError {
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<ResponseError> for AttemptError {
    fn from(error: ResponseError) -> Self {
        match error {
            ResponseError::Headers(_) => Self::Category(RepeatFailureCategory::Upstream),
            ResponseError::Proxy(error) => Self::Proxy(error),
        }
    }
}

impl From<CollectError> for AttemptError {
    fn from(error: CollectError) -> Self {
        match error {
            CollectError::Hyper(source) => Self::Proxy(ProxyError::UpstreamHttp {
                stage: "repeat response body",
                source,
            }),
            CollectError::ReadTimedOut => Self::Category(RepeatFailureCategory::Upstream),
            CollectError::LimitExceeded { .. } => Self::Category(RepeatFailureCategory::Inspection),
        }
    }
}

const fn failure_category(error: &ProxyError) -> RepeatFailureCategory {
    match error {
        ProxyError::PolicyDenied { .. } | ProxyError::DetourLoop { .. } => {
            RepeatFailureCategory::PolicyDenied
        }
        ProxyError::Dns { .. }
        | ProxyError::DnsTimedOut { .. }
        | ProxyError::NoResolvedAddresses { .. } => RepeatFailureCategory::Dns,
        ProxyError::ConnectFailed { .. } | ProxyError::ConnectTimedOut { .. } => {
            RepeatFailureCategory::Connect
        }
        ProxyError::Tls(_) => RepeatFailureCategory::Tls,
        ProxyError::UpstreamHttp { .. } | ProxyError::UpstreamResponseTimedOut => {
            RepeatFailureCategory::Upstream
        }
        ProxyError::Hook(_) | ProxyError::HookMutation(_) => RepeatFailureCategory::Inspection,
        ProxyError::Audit(_) => RepeatFailureCategory::Audit,
        ProxyError::Shutdown => RepeatFailureCategory::Shutdown,
        ProxyError::Bind { .. }
        | ProxyError::LocalAddress(_)
        | ProxyError::Accept(_)
        | ProxyError::HttpConnection(_)
        | ProxyError::InvalidHttpStatus(_)
        | ProxyError::HttpUpgrade(_)
        | ProxyError::TunnelRegistration
        | ProxyError::InternalPolicy(_)
        | ProxyError::RelayRead { .. }
        | ProxyError::RelayWrite { .. }
        | ProxyError::Interactive(_)
        | ProxyError::InteractiveRejected
        | ProxyError::Socks(_)
        | ProxyError::ConcurrencyClosed
        | ProxyError::Join(_) => RepeatFailureCategory::Internal,
    }
}

const fn failure_outcome(category: RepeatFailureCategory) -> FlowOutcome {
    match category {
        RepeatFailureCategory::InvalidRequest => FlowOutcome::RepeatInvalidRequest,
        RepeatFailureCategory::PolicyDenied => FlowOutcome::RepeatPolicyDenied,
        RepeatFailureCategory::Dns => FlowOutcome::RepeatDnsFailed,
        RepeatFailureCategory::Connect => FlowOutcome::RepeatConnectFailed,
        RepeatFailureCategory::Tls => FlowOutcome::RepeatTlsFailed,
        RepeatFailureCategory::Upstream => FlowOutcome::RepeatUpstreamFailed,
        RepeatFailureCategory::Inspection => FlowOutcome::RepeatInspectionFailed,
        RepeatFailureCategory::Audit => FlowOutcome::RepeatAuditFailed,
        RepeatFailureCategory::Shutdown => FlowOutcome::RepeatShutdown,
        RepeatFailureCategory::Internal => FlowOutcome::RepeatInternalFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::{BodyTransform, RetainedBody};
    use http::{Response, header};

    #[test]
    fn repeat_counts_mutations_beyond_the_retained_prefix() {
        let mut retained = RetainedBody::new(4);
        for (bytes, replaced) in [("ab", false), ("cde", false), ("fghi", true), ("j", false)] {
            retained.record(&BodyTransform {
                bytes: bytes.into(),
                replaced,
            });
        }
        let (parts, ()) = Response::builder()
            .header(header::CONTENT_LENGTH, 7)
            .header(header::ETAG, "original")
            .body(())
            .unwrap()
            .into_parts();
        let snapshot = retained.into_snapshot(parts);
        assert_eq!(snapshot.body, b"abcd");
        assert!(snapshot.body_truncated);
        assert_eq!(snapshot.observed_body_bytes, 10);
        assert_eq!(snapshot.headers[header::CONTENT_LENGTH], "10");
        assert!(!snapshot.headers.contains_key(header::ETAG));
    }
}
