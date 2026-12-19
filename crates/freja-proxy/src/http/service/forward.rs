use std::net::SocketAddr;

use freja_domain::{Direction, ResolvedTargetFacts, TransactionId};
use freja_policy::hook::normalize_replaced_body_headers;
use http::{Method, Request, Response, StatusCode, Uri, Version, header};
use hyper::{body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};

use super::{
    CollectError, ForwardTarget, HttpExchange, HttpService, ProxyBody, ProxyError, TargetAuthority,
    body::{RequestDisposition, block_page, prepare_streaming_headers, set_content_length},
    collect_bounded, full, headers,
    intercept::{InterceptedProtocol, InterceptedUpstreamSender},
    response::{ResponseError, text_response},
};
use crate::http::wire::ResponseCaptureIo;

/// Plain HTTP owns a new connection. Inner requests share the sender pinned
/// to the authorized CONNECT destination and negotiated protocol.
enum Upstream<'a> {
    Plain(TcpStream),
    Intercepted(&'a Mutex<InterceptedUpstreamSender>),
}

impl HttpService {
    pub(super) async fn handle_intercepted(
        &self,
        request: Request<Incoming>,
        target: &TargetAuthority,
        selected_address: SocketAddr,
        protocol: InterceptedProtocol,
        upstream: &Mutex<InterceptedUpstreamSender>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        let exchange = self.exchange();
        exchange.observe_request(&request).await?;
        let response = self
            .forward_intercepted(
                request,
                &exchange,
                target,
                selected_address,
                protocol,
                upstream,
            )
            .await;
        exchange.finish(response).await
    }

    async fn forward_intercepted(
        &self,
        mut request: Request<Incoming>,
        exchange: &HttpExchange<'_>,
        target: &TargetAuthority,
        selected_address: SocketAddr,
        protocol: InterceptedProtocol,
        upstream: &Mutex<InterceptedUpstreamSender>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        if request.method() == Method::CONNECT {
            return Ok(text_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "nested CONNECT is not supported\n",
            ));
        }
        if let Err(error) = headers::validate(request.headers(), self.limits.header_bytes)
            .and_then(|()| headers::prepare_request(request.headers_mut(), target.authority()))
        {
            return Ok(text_response(StatusCode::BAD_REQUEST, &error.to_string()));
        }
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |value| value.as_str());
        let repeat_uri = Uri::builder()
            .scheme("https")
            .authority(target.authority())
            .path_and_query(path)
            .build()
            .ok();
        let uri = match protocol {
            InterceptedProtocol::Http1 => path.parse().ok(),
            InterceptedProtocol::Http2 => repeat_uri.clone(),
        };
        let Some(uri) = uri else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "invalid intercepted request target",
            ));
        };
        *request.uri_mut() = uri;
        *request.version_mut() = protocol.http_version();

        let requested = target.requested_from(exchange.source_ip);
        exchange
            .authorize_request(&requested, &[selected_address], &request)
            .await?;
        self.forward_request(
            request,
            exchange,
            repeat_uri,
            ResolvedTargetFacts::new(requested, selected_address.ip()),
            Upstream::Intercepted(upstream),
        )
        .await
    }

    pub(super) async fn forward(
        &self,
        mut request: Request<Incoming>,
        exchange: &HttpExchange<'_>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        if let Err(error) = headers::validate(request.headers(), self.limits.header_bytes) {
            return Ok(text_response(StatusCode::BAD_REQUEST, &error.to_string()));
        }
        let target = match ForwardTarget::from_absolute(request.uri()) {
            Ok(target) => target,
            Err(error) => return Ok(text_response(StatusCode::BAD_REQUEST, &error.to_string())),
        };
        if let Err(error) =
            headers::prepare_request(request.headers_mut(), target.destination().authority())
        {
            return Ok(text_response(StatusCode::BAD_REQUEST, &error.to_string()));
        }
        let repeat_uri = std::mem::replace(request.uri_mut(), target.origin_uri().clone());
        *request.version_mut() = Version::HTTP_11;
        let requested = target.destination().requested_from(exchange.source_ip);
        let (upstream, selected_address) = exchange
            .open_upstream(&requested, &request, &mut self.shutdown.clone())
            .await?;
        self.forward_request(
            request,
            exchange,
            Some(repeat_uri),
            ResolvedTargetFacts::new(requested, selected_address.ip()),
            Upstream::Plain(upstream),
        )
        .await
    }

    async fn forward_request(
        &self,
        mut request: Request<Incoming>,
        exchange: &HttpExchange<'_>,
        repeat_uri: Option<Uri>,
        target: ResolvedTargetFacts,
        upstream: Upstream<'_>,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        exchange.apply_request_head_hooks(&mut request).await?;
        let method = request.method().clone();
        let request = match self
            .prepare_request_body(request, exchange, repeat_uri, &target)
            .await?
        {
            RequestDisposition::Forward(request) => request,
            RequestDisposition::Respond(response) => return Ok(response),
        };
        let response = match upstream {
            Upstream::Plain(stream) => {
                self.send_upstream_request(stream, request, exchange.transaction_id)
                    .await?
            }
            Upstream::Intercepted(upstream) => {
                let mut sender = upstream.lock().await;
                timeout(self.limits.idle_timeout, sender.send_request(request))
                    .await
                    .map_err(|_| ProxyError::UpstreamResponseTimedOut)??
            }
        };
        self.finish_response(exchange, response, &target, &method)
            .await
    }

    async fn finish_response(
        &self,
        exchange: &HttpExchange<'_>,
        response: Response<Incoming>,
        target: &ResolvedTargetFacts,
        method: &Method,
    ) -> Result<Response<ProxyBody>, ProxyError> {
        let (mut parts, body) = match exchange.prepare_response(response, target, method).await {
            Ok(parts) => parts,
            Err(ResponseError::Headers(error)) => {
                return Ok(text_response(StatusCode::BAD_GATEWAY, &error.to_string()));
            }
            Err(ResponseError::Proxy(ProxyError::PolicyDenied { .. })) => return Ok(block_page()),
            Err(ResponseError::Proxy(error)) => return Err(error),
        };
        let Some(body) = body else {
            return Ok(Response::from_parts(parts, full(bytes::Bytes::new())));
        };
        let mut inspection = exchange.inspector(target);
        let body = if inspection.uses_preflight() {
            let bytes = match collect_bounded(
                body,
                self.limits.body_prefix_bytes,
                self.limits.read_timeout,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(CollectError::ReadTimedOut) => {
                    return Ok(text_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream body read timed out\n",
                    ));
                }
                Err(error) => {
                    return Ok(text_response(StatusCode::BAD_GATEWAY, &error.to_string()));
                }
            };
            let Some(transformed) = inspection
                .preflight_http_body(Direction::HttpResponseBody, bytes)
                .await?
            else {
                return Ok(block_page());
            };
            if transformed.replaced {
                normalize_replaced_body_headers(&mut parts.headers);
            }
            set_content_length(&mut parts.headers, transformed.bytes.len() as u64);
            full(transformed.bytes)
        } else {
            let body_may_change = self.services.hooks().may_mutate_response_body();
            let decoded_replacement_allowed = !parts.headers.contains_key(header::CONTENT_ENCODING);
            if body_may_change && !decoded_replacement_allowed {
                return Ok(text_response(
                    StatusCode::BAD_GATEWAY,
                    "content-encoded response hooks require preflight mode\n",
                ));
            }
            prepare_streaming_headers(&mut parts.headers, body_may_change);
            self.start_streaming_inspection(
                body,
                inspection,
                Direction::HttpResponseBody,
                decoded_replacement_allowed,
                body_may_change,
            )
            .await?
        };
        Ok(Response::from_parts(parts, body))
    }

    async fn establish_http_sender<Stream>(
        &self,
        upstream: Stream,
    ) -> Result<http1::SendRequest<ProxyBody>, ProxyError>
    where
        Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let handshake = timeout(
            self.limits.connect_timeout,
            http1::handshake::<_, ProxyBody>(TokioIo::new(upstream)),
        )
        .await;
        let (sender, connection) = match handshake {
            Ok(Ok(parts)) => parts,
            Ok(Err(source)) => {
                return Err(ProxyError::UpstreamHttp {
                    stage: "handshake",
                    source,
                });
            }
            Err(_) => return Err(ProxyError::UpstreamResponseTimedOut),
        };
        let mut connection_shutdown = self.shutdown.clone();
        let connection_task = tokio::spawn(async move {
            tokio::select! {
                () = connection_shutdown.cancelled() => Ok(()),
                result = connection => result.map_err(|source| ProxyError::UpstreamHttp {
                    stage: "connection",
                    source,
                }),
            }
        });
        self.register_task(connection_task).await?;
        Ok(sender)
    }

    async fn send_upstream_request(
        &self,
        upstream: TcpStream,
        request: Request<ProxyBody>,
        transaction_id: TransactionId,
    ) -> Result<Response<Incoming>, ProxyError> {
        let request_was_head = request.method() == Method::HEAD;
        if let Some(capture) = self.services.ui_capture_settings() {
            let upstream = ResponseCaptureIo::new(
                upstream,
                self.services.clone(),
                self.session_id,
                transaction_id,
                self.limits.header_bytes,
                capture.content_bytes(),
                request_was_head,
                false,
            );
            return self.send_request_on(upstream, request).await;
        }
        self.send_request_on(upstream, request).await
    }

    async fn send_request_on<Stream>(
        &self,
        upstream: Stream,
        request: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, ProxyError>
    where
        Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut sender = self.establish_http_sender(upstream).await?;
        match timeout(self.limits.idle_timeout, sender.send_request(request)).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(source)) => Err(ProxyError::UpstreamHttp {
                stage: "request",
                source,
            }),
            Err(_) => Err(ProxyError::UpstreamResponseTimedOut),
        }
    }
}
