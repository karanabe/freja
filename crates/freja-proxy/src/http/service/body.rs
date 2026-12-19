use bytes::Bytes;
use freja_domain::{HookMode, InspectionMode, Protocol, ResolvedTargetFacts};
use freja_policy::hook::{
    BodyMutationPlan, HttpRequestSnapshot, InteractiveDecision, WireBody, apply_body_mutation,
    apply_head_mutation, apply_http_mutation, normalize_replaced_body_headers,
};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use tokio::sync::mpsc;

use super::{
    BodyError, BodyFrame, CollectError, FlowInspector, HttpExchange, HttpService, ProxyBody,
    ProxyError, ShutdownSignal, channel, collect_bounded, full, response::text_response,
};
use crate::inspection::{HttpBodySide, StreamingBody};

const BODY_FRAME_CHANNEL_CAPACITY: usize = 8;

impl HttpExchange<'_> {
    /// The scanner and its mode must use the same snapshot across a reload.
    pub(super) fn inspector(&self, target: &ResolvedTargetFacts) -> FlowInspector {
        FlowInspector::new(
            self.services.clone(),
            self.session_id,
            Some(self.transaction_id),
            Protocol::Http,
            self.limits.body_prefix_bytes,
        )
        .with_target(target.clone())
    }

    async fn pause_request(
        &self,
        parts: &mut http::request::Parts,
        interactive_uri: Option<http::Uri>,
        mut body: Bytes,
    ) -> Result<Bytes, ProxyError> {
        let snapshot = HttpRequestSnapshot {
            method: parts.method.clone(),
            uri: interactive_uri.unwrap_or_else(|| parts.uri.clone()),
            version: parts.version,
            headers: parts.headers.clone(),
            body: WireBody::new(body.clone()),
            maximum_head_bytes: self.limits.header_bytes,
            maximum_body_bytes: self.limits.body_prefix_bytes,
        };
        match self
            .services
            .interactive_http_request(
                self.audit_context(),
                self.source_ip,
                self.transaction_id,
                snapshot,
            )
            .await?
        {
            Some(InteractiveDecision::EditHeaders(plan)) => {
                apply_head_mutation(&mut parts.headers, &plan).map_err(ProxyError::HookMutation)?;
            }
            Some(InteractiveDecision::ReplaceBody(replacement)) => {
                body = apply_body_mutation(
                    &WireBody::new(body),
                    &BodyMutationPlan::Replace(replacement),
                    self.limits.body_prefix_bytes,
                )
                .map_err(ProxyError::HookMutation)?;
                normalize_replaced_body_headers(&mut parts.headers);
            }
            Some(InteractiveDecision::ModifyRequest(plan)) => {
                body = apply_http_mutation(
                    &mut parts.headers,
                    &WireBody::new(body),
                    &plan.head,
                    &plan.body,
                    self.limits.body_prefix_bytes,
                )
                .map_err(ProxyError::HookMutation)?;
            }
            Some(InteractiveDecision::Reject) => {
                return Err(ProxyError::InteractiveRejected);
            }
            Some(InteractiveDecision::Continue | InteractiveDecision::CancelModification)
            | None => {}
        }
        Ok(body)
    }
}

/// A local response ends the exchange before any request bytes are sent upstream.
pub(super) enum RequestDisposition {
    Forward(Request<ProxyBody>),
    Respond(Response<ProxyBody>),
}

impl HttpService {
    pub(super) async fn prepare_request_body(
        &self,
        request: Request<Incoming>,
        exchange: &HttpExchange<'_>,
        interactive_uri: Option<http::Uri>,
        target: &ResolvedTargetFacts,
    ) -> Result<RequestDisposition, ProxyError> {
        let interactive = self.services.hooks().mode() == HookMode::Interactive;
        let mut inspection = exchange.inspector(target);
        let (mut parts, body) = request.into_parts();
        if !interactive && inspection.mode() == InspectionMode::Streaming {
            let Ok(stream) = inspection.into_http_stream(HttpBodySide::Request, &parts.headers)
            else {
                return Ok(RequestDisposition::Respond(text_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "content-encoded body hooks require preflight mode\n",
                )));
            };
            let body = self
                .start_streaming_inspection(body, stream, &mut parts.headers)
                .await?;
            return Ok(RequestDisposition::Forward(Request::from_parts(
                parts, body,
            )));
        }

        let original = match collect_bounded(
            body,
            self.limits.body_prefix_bytes,
            self.limits.read_timeout,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(CollectError::LimitExceeded { .. }) => {
                let message = if interactive {
                    "request body exceeds interactive limit\n"
                } else {
                    "request body exceeds preflight limit\n"
                };
                return Ok(RequestDisposition::Respond(text_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    message,
                )));
            }
            Err(CollectError::Hyper(_)) => {
                return Ok(RequestDisposition::Respond(text_response(
                    StatusCode::BAD_REQUEST,
                    "request body stream failed\n",
                )));
            }
            Err(CollectError::ReadTimedOut) => {
                return Ok(RequestDisposition::Respond(text_response(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out\n",
                )));
            }
        };
        let Some(transformed) = inspection
            .preflight_http_body(HttpBodySide::Request, original)
            .await?
        else {
            return Ok(RequestDisposition::Respond(block_page()));
        };
        if transformed.replaced {
            normalize_replaced_body_headers(&mut parts.headers);
        }
        let body = if interactive {
            exchange
                .pause_request(&mut parts, interactive_uri, transformed.bytes)
                .await?
        } else {
            transformed.bytes
        };
        set_content_length(&mut parts.headers, body.len() as u64);
        Ok(RequestDisposition::Forward(Request::from_parts(
            parts,
            full(body),
        )))
    }

    pub(super) async fn start_streaming_inspection(
        &self,
        body: Incoming,
        stream: StreamingBody,
        headers: &mut http::HeaderMap,
    ) -> Result<ProxyBody, ProxyError> {
        if stream.may_replace() {
            normalize_replaced_body_headers(headers);
            headers.remove(header::CONTENT_LENGTH);
            headers.remove(header::TRANSFER_ENCODING);
        }
        let (sender, inspected) = channel(BODY_FRAME_CHANNEL_CAPACITY);
        let handle = tokio::spawn(pump_inspected_body(
            body,
            sender,
            stream,
            self.limits.body_prefix_bytes,
            self.limits.read_timeout,
            self.shutdown.clone(),
        ));
        self.register_task(handle).await?;
        Ok(inspected)
    }
}

async fn pump_inspected_body(
    mut body: Incoming,
    sender: mpsc::Sender<BodyFrame>,
    mut stream: StreamingBody,
    maximum_inspected_bytes: usize,
    read_timeout: std::time::Duration,
    mut shutdown: ShutdownSignal,
) -> Result<(), ProxyError> {
    let mut inspected_bytes = 0_usize;
    loop {
        let frame = tokio::select! {
            () = shutdown.cancelled() => return Ok(()),
            () = tokio::time::sleep(read_timeout) => {
                send_body_frame(&sender, Err(BodyError::ReadTimedOut), &mut shutdown).await;
                return Ok(());
            }
            frame = body.frame() => frame,
        };
        let Some(frame) = frame else {
            return Ok(());
        };
        let frame = match frame {
            Ok(frame) => frame,
            Err(source) => {
                send_body_frame(&sender, Err(BodyError::Hyper(source)), &mut shutdown).await;
                return Ok(());
            }
        };
        let data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => {
                if stream.may_replace() {
                    continue;
                }
                if !send_body_frame(&sender, Ok(frame), &mut shutdown).await {
                    return Ok(());
                }
                continue;
            }
        };
        let remaining = maximum_inspected_bytes.saturating_sub(inspected_bytes);
        let inspect_count = remaining.min(data.len());
        if inspect_count > 0 {
            match stream.permits(&data[..inspect_count]).await {
                Ok(true) => {}
                Ok(false) => {
                    send_body_frame(&sender, Err(BodyError::InspectionBlocked), &mut shutdown)
                        .await;
                    return Ok(());
                }
                Err(error) => {
                    send_body_frame(
                        &sender,
                        Err(BodyError::Inspection(Box::new(error))),
                        &mut shutdown,
                    )
                    .await;
                    return Ok(());
                }
            }
            inspected_bytes = inspected_bytes.saturating_add(inspect_count);
        }
        let transformed = match stream.transform(data).await {
            Ok(data) => data,
            Err(error) => {
                send_body_frame(
                    &sender,
                    Err(BodyError::Inspection(Box::new(error))),
                    &mut shutdown,
                )
                .await;
                return Ok(());
            }
        };
        if !send_body_frame(
            &sender,
            Ok(hyper::body::Frame::data(transformed.bytes)),
            &mut shutdown,
        )
        .await
        {
            return Ok(());
        }
    }
}

async fn send_body_frame(
    sender: &mpsc::Sender<BodyFrame>,
    frame: BodyFrame,
    shutdown: &mut ShutdownSignal,
) -> bool {
    tokio::select! {
        () = shutdown.cancelled() => false,
        result = sender.send(frame) => result.is_ok(),
    }
}

pub(super) fn set_content_length(headers: &mut http::HeaderMap, length: u64) {
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
}

pub(super) fn response_has_no_content(request_method: &Method, status: StatusCode) -> bool {
    *request_method == Method::HEAD
        || status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
}

pub(super) fn normalize_no_content_headers(
    request_method: &Method,
    status: StatusCode,
    headers: &mut http::HeaderMap,
) {
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);
    if status.is_informational() || status == StatusCode::NO_CONTENT {
        headers.remove(header::CONTENT_LENGTH);
    } else if status == StatusCode::RESET_CONTENT {
        set_content_length(headers, 0);
    } else {
        debug_assert!(*request_method == Method::HEAD || status == StatusCode::NOT_MODIFIED);
    }
}

pub(super) fn block_page() -> Response<ProxyBody> {
    text_response(
        StatusCode::FORBIDDEN,
        "<!doctype html><title>Blocked by Freja</title><h1>Request blocked</h1>\n",
    )
}
