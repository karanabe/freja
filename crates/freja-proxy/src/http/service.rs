use std::net::{IpAddr, SocketAddr};

use freja_audit::{AuditContext, AuditEnvelope, AuditEvent, AuthenticationOutcome};
use freja_domain::{HttpStatusCode, RuleId, SessionId, TransactionId};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use tokio::{sync::mpsc, task::JoinHandle};

use super::{
    body::{BodyError, BodyFrame, CollectError, ProxyBody, channel, collect_bounded, full},
    headers,
    target::{ForwardTarget, TargetAuthority},
    wire::RequestCaptureHandle,
};
use crate::{
    DataPlaneServices, ProxyError, ProxyLimits, ShutdownSignal,
    destination::{audit_context, record_action},
    inspection::FlowInspector,
    tcp::relay::{RelayLimits, RelayStats, RelayTermination, relay},
};

mod body;
mod connect;
mod forward;
mod hooks;
mod intercept;
mod policy;
mod repeat;
mod response;

pub use repeat::HttpRepeatExecutor;

use response::{authenticate_proxy_request, proxy_authentication_required, response_for_error};

pub(super) type ConnectionTaskHandle = JoinHandle<Result<(), ProxyError>>;

#[derive(Clone)]
pub(super) struct HttpService {
    peer: SocketAddr,
    session_id: SessionId,
    connect_port_rule: RuleId,
    connect_ports: freja_domain::HttpForwardListener,
    services: DataPlaneServices,
    limits: ProxyLimits,
    shutdown: ShutdownSignal,
    task_sender: mpsc::Sender<ConnectionTaskHandle>,
    request_capture: Option<RequestCaptureHandle>,
}

/// One HTTP transaction, independent of the listener and the upstream transport.
/// Repeat creates its own session and transaction but retains the original client IP.
struct HttpExchange<'a> {
    services: &'a DataPlaneServices,
    limits: &'a ProxyLimits,
    source_ip: IpAddr,
    session_id: SessionId,
    transaction_id: TransactionId,
}

impl HttpService {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        peer: SocketAddr,
        session_id: SessionId,
        connect_port_rule: RuleId,
        connect_ports: freja_domain::HttpForwardListener,
        services: DataPlaneServices,
        limits: ProxyLimits,
        shutdown: ShutdownSignal,
        task_sender: mpsc::Sender<ConnectionTaskHandle>,
        request_capture: Option<RequestCaptureHandle>,
    ) -> Self {
        Self {
            peer,
            session_id,
            connect_port_rule,
            connect_ports,
            services,
            limits,
            shutdown,
            task_sender,
            request_capture,
        }
    }

    fn exchange(&self) -> HttpExchange<'_> {
        HttpExchange::new(
            &self.services,
            &self.limits,
            self.peer.ip(),
            self.session_id,
        )
    }

    pub(super) async fn handle(
        &self,
        request: Request<Incoming>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        let exchange = self.exchange();
        if let Some(capture) = &self.request_capture {
            capture.bind(exchange.transaction_id);
        }
        exchange.observe_request(&request).await?;
        if let Some(authentication) = self.connect_ports.authentication() {
            let authenticated = authenticate_proxy_request(request.headers(), authentication);
            self.services
                .publish(AuditEnvelope {
                    context: exchange.audit_context(),
                    event: AuditEvent::ProxyAuthentication {
                        outcome: if authenticated {
                            AuthenticationOutcome::Accepted
                        } else {
                            AuthenticationOutcome::Rejected
                        },
                    },
                })
                .await?;
            if !authenticated {
                let response = proxy_authentication_required(authentication);
                let status = HttpStatusCode::new(response.status().as_u16())
                    .map_err(ProxyError::InvalidHttpStatus)?;
                exchange.audit_response(status, response.headers()).await?;
                return Ok(response);
            }
        }
        let response = if request.method() == Method::CONNECT {
            self.connect(request, &exchange).await
        } else {
            self.forward(request, &exchange).await
        };
        exchange.finish(response).await
    }

    async fn register_task(&self, handle: ConnectionTaskHandle) -> Result<(), ProxyError> {
        if let Err(error) = self.task_sender.send(handle).await {
            error.0.abort();
            return Err(ProxyError::TunnelRegistration);
        }
        Ok(())
    }
}

impl<'a> HttpExchange<'a> {
    fn new(
        services: &'a DataPlaneServices,
        limits: &'a ProxyLimits,
        source_ip: IpAddr,
        session_id: SessionId,
    ) -> Self {
        Self {
            services,
            limits,
            source_ip,
            session_id,
            transaction_id: TransactionId::new(),
        }
    }

    fn audit_context(&self) -> AuditContext {
        audit_context(self.session_id, Some(self.transaction_id), self.services)
    }

    async fn observe_request<B>(&self, request: &Request<B>) -> Result<(), ProxyError> {
        let method = request.method().as_str().to_owned();
        let target = request.uri().to_string();
        if self.services.publishes_events() {
            self.services.publish_http_event(
                self.session_id,
                self.transaction_id,
                method.clone(),
                target.clone(),
                format!("{:?}", request.version()),
                headers::presentation_headers(request.headers()),
            );
        }
        self.services
            .publish(AuditEnvelope {
                context: self.audit_context(),
                event: AuditEvent::HttpRequestObserved {
                    method,
                    target,
                    headers: headers::audit_headers(request.headers()),
                },
            })
            .await
    }

    async fn finish(
        &self,
        result: Result<Response<ProxyBody>, ProxyError>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        let response = result.or_else(response_for_error)?;
        self.observe_response(response.status(), response.version(), response.headers())
            .await?;
        Ok(response)
    }

    async fn observe_response(
        &self,
        status: StatusCode,
        version: Version,
        headers: &HeaderMap,
    ) -> Result<(), ProxyError> {
        let status = HttpStatusCode::new(status.as_u16()).map_err(ProxyError::InvalidHttpStatus)?;
        if self.services.publishes_events() {
            self.services.publish_http_response_event(
                self.session_id,
                self.transaction_id,
                status,
                format!("{version:?}"),
                headers::presentation_headers(headers),
            );
        }
        self.audit_response(status, headers).await
    }

    async fn audit_response(
        &self,
        status: HttpStatusCode,
        headers: &HeaderMap,
    ) -> Result<(), ProxyError> {
        self.services
            .publish(AuditEnvelope {
                context: self.audit_context(),
                event: AuditEvent::HttpResponseObserved {
                    status,
                    headers: headers::audit_headers(headers),
                },
            })
            .await
    }
}
