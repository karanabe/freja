use freja_domain::PolicyStage;
use freja_policy::hook::{HttpResponseBodyHook, RepeatFailureCategory, RepeatResult};
use freja_proxy::CaptureSettings;

use super::*;

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn repeat_executes_twice_with_fresh_ids_without_pausing_again() {
    let (origin, mut observed, origin_task) = spawn_repeat_origin(2).await;
    let (services, mut audit) = services(Vec::new(), local_access());
    let hooks = HookRunner::new(
        HookMode::Interactive,
        HookRegistry::default(),
        Duration::from_secs(1),
        HookFailurePolicy::FailClosed,
    );
    let (broker, mut intercepts) = InteractiveBroker::channel(
        2,
        1,
        Duration::from_secs(1),
        InterceptTimeoutPolicy::FailClosed,
    )
    .unwrap();
    let services = services
        .with_hooks(hooks)
        .with_interactive_broker(broker)
        .with_ui_capture(UiCaptureSettings::new(4, 4).unwrap());
    let (commands, command_receiver) = mpsc::channel(2);
    let (result_sender, mut results) = mpsc::channel(2);
    let (shutdown, signal) = shutdown_channel();
    let worker = tokio::spawn(
        HttpRepeatExecutor::new(command_receiver, result_sender, services, limits()).run(signal),
    );
    let source = InterceptContext {
        session_id: SessionId::new(),
        transaction_id: freja_domain::TransactionId::new(),
        source_ip: IpAddr::from([127, 0, 0, 1]),
    };
    let request = RepeatRequest {
        source,
        request: HttpRequestSnapshot {
            method: http::Method::POST,
            uri: format!("http://{origin}/repeat").parse().unwrap(),
            version: http::Version::HTTP_11,
            headers: http::HeaderMap::from_iter([
                (
                    http::header::HOST,
                    http::HeaderValue::from_static("ignored.invalid"),
                ),
                (
                    http::header::PROXY_AUTHORIZATION,
                    http::HeaderValue::from_static("Basic should-not-return"),
                ),
                (
                    http::header::CONTENT_LENGTH,
                    http::HeaderValue::from_static("3"),
                ),
            ]),
            body: WireBody::new("one"),
            maximum_head_bytes: 16 * 1_024,
            maximum_body_bytes: 16 * 1_024,
        },
    };

    commands.send(request.clone()).await.unwrap();
    commands.send(request).await.unwrap();
    let first = timeout(Duration::from_secs(2), results.recv())
        .await
        .unwrap()
        .unwrap();
    let second = timeout(Duration::from_secs(2), results.recv())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(first.session_id, second.session_id);
    assert_ne!(first.transaction_id, second.transaction_id);
    for result in [first, second] {
        let RepeatOutcome::Response(response) = result.outcome else {
            panic!("repeat should return a response");
        };
        assert_eq!(response.status, http::StatusCode::OK);
        assert_eq!(response.body, b"hell");
        assert_eq!(response.observed_body_bytes, 5);
        assert!(response.body_truncated);
    }
    for _ in 0..2 {
        let request = String::from_utf8(observed.recv().await.unwrap()).unwrap();
        assert!(request.starts_with("POST /repeat HTTP/1.1\r\n"));
        assert!(request.contains(&format!("host: {origin}\r\n")));
        assert!(!request.contains("proxy-authorization"));
        assert!(request.ends_with("\r\n\r\none"));
    }
    assert!(
        timeout(Duration::from_millis(50), intercepts.recv())
            .await
            .is_err()
    );
    shutdown.shutdown();
    timeout(Duration::from_secs(2), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    origin_task.await.unwrap();

    let events = collect_events(&mut audit);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event.event, AuditEvent::HttpRepeatStarted { .. }))
            .count(),
        2
    );
    assert!(
        events
            .iter()
            .all(|event| !matches!(event.event, AuditEvent::ManualModification { .. }))
    );
}

#[tokio::test]
async fn https_repeat_uses_interception_allowlist_and_authenticated_http1_tls() {
    let (issuer, key_pem) = test_ca();
    let (origin, origin_task) = spawn_tls_http1(&issuer).await;
    let (interceptor, directory) = interception_fixture(&issuer, &key_pem);
    let (services, _audit) = services(Vec::new(), local_access());
    let services = services
        .with_tls_interceptor(interceptor)
        .with_ui_capture(UiCaptureSettings::new(16, 2).unwrap());
    let command = get_request(format!("https://localhost:{}/through-freja", origin.port()));
    let result = repeat_once(services, command).await;
    let RepeatOutcome::Response(response) = result.outcome else {
        panic!("HTTPS repeat should return a response");
    };
    assert_eq!(response.status, http::StatusCode::OK);
    assert_eq!(response.body, b"h1-ok");
    origin_task.await.unwrap();
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn repeat_checks_normalized_request_before_connecting() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let (services, mut audit) = services(
        vec![deny_header("host", &origin.to_string())],
        local_access(),
    );
    let mut command = get_request(format!("http://{origin}/check?value=1"));
    command
        .request
        .headers
        .insert(http::header::HOST, "ignored.invalid".parse().unwrap());
    let result = repeat_once(services, command).await;
    let events = collect_events(&mut audit);
    assert_policy_denial(&result, &events, PolicyStage::HttpRequest);
    assert!(events.iter().any(|event| matches!(
        &event.event,
        AuditEvent::ReplayFactsObserved { facts: ReplayFacts::HttpRequest(facts) }
            if facts.path() == "/check?value=1"
    )));
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn repeat_rejects_denied_response_before_retaining_content() {
    let (origin, observed, task) = spawn_origin().await;
    let (services, mut audit) = services(vec![deny_header("x-upstream", "yes")], local_access());
    let result = repeat_once(services, get_request(format!("http://{origin}/"))).await;
    assert!(observed.await.unwrap().starts_with("GET / HTTP/1.1"));
    task.await.unwrap();
    let events = collect_events(&mut audit);
    assert_policy_denial(&result, &events, PolicyStage::HttpResponse);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.event, AuditEvent::HttpResponseObserved { .. }))
    );
}

struct ReplaceResponse;

impl HttpResponseBodyHook for ReplaceResponse {
    fn call<'a>(&'a self, input: &'a WireBody) -> HookFuture<'a, BodyMutationPlan> {
        assert_eq!(input.bytes().as_ref(), b"hello");
        Box::pin(async { Ok(BodyMutationPlan::Replace(DecodedBody::new("replaced"))) })
    }
}

#[tokio::test]
async fn live_and_repeat_reject_encoded_streams_before_the_response_hook_runs() {
    // A gzip member containing "hello".
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 25\r\n\r\n\
        \x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcbH\xcd\xc9\xc9\x07\x00\x86\xa6\x106\x05\x00\x00\x00";
    let (services, mut audit) = services(Vec::new(), local_access());
    let mut hooks = HookRegistry::default();
    hooks.register_response_body(Arc::new(ReplaceResponse));
    let services = services.with_hooks(HookRunner::new(
        HookMode::Automatic,
        hooks,
        Duration::from_secs(1),
        HookFailurePolicy::FailClosed,
    ));

    let (origin, task) = spawn_fixed_origin(RESPONSE).await;
    let (proxy, shutdown, proxy_task) = bind_proxy(vec![Port::HTTPS], services.clone()).await;
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(format!("GET http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut client).await.starts_with(b"HTTP/1.1 502"));
    drop(client);
    task.await.unwrap();
    stop_proxy(shutdown, proxy_task).await;

    let (origin, task) = spawn_fixed_origin(RESPONSE).await;
    let result = repeat_once(services, get_request(format!("http://{origin}/"))).await;
    task.await.unwrap();
    assert!(matches!(
        result.outcome,
        RepeatOutcome::Failed(RepeatFailureCategory::Inspection)
    ));
    assert!(!collect_events(&mut audit).iter().any(|event| matches!(
        event.event,
        AuditEvent::HookExecuted {
            stage: AuditHookStage::HttpResponseBody,
            ..
        }
    )));
}

#[tokio::test]
async fn repeat_preflight_counts_the_full_replacement_before_ui_truncation() {
    let (origin, task) = spawn_fixed_origin(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"original\"\r\n\r\nhello",
    )
    .await;
    let (services, mut audit) =
        inspected_services(Direction::HttpResponseBody, EnforcementMode::Enforce);
    let mut hooks = HookRegistry::default();
    hooks.register_response_body(Arc::new(ReplaceResponse));
    let services = services
        .with_hooks(HookRunner::new(
            HookMode::Automatic,
            hooks,
            Duration::from_secs(1),
            HookFailurePolicy::FailClosed,
        ))
        .with_ui_capture(UiCaptureSettings::new(3, 2).unwrap());
    let result = repeat_once(services, get_request(format!("http://{origin}/"))).await;
    task.await.unwrap();
    let RepeatOutcome::Response(response) = result.outcome else {
        panic!("expected a transformed response");
    };
    assert_eq!(response.body, b"rep");
    assert_eq!(response.observed_body_bytes, 8);
    assert!(response.body_truncated);
    assert_eq!(response.headers[http::header::CONTENT_LENGTH], "8");
    assert!(!response.headers.contains_key(http::header::ETAG));
    assert!(collect_events(&mut audit).iter().any(|event| matches!(
        event.event,
        AuditEvent::FlowClosed {
            upstream_to_client_bytes: 8,
            outcome: FlowOutcome::Completed,
            ..
        }
    )));
}

#[tokio::test]
async fn repeat_shutdown_closes_stalled_response_in_both_inspection_modes() {
    for mode in [InspectionMode::Preflight, InspectionMode::Streaming] {
        let (services, mut audit) =
            inspected_services_in_mode(Direction::HttpResponseBody, EnforcementMode::Enforce, mode);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (commands, receiver) = mpsc::channel(1);
        let (results, _results) = mpsc::channel(1);
        let (shutdown, signal) = shutdown_channel();
        let worker = tokio::spawn(
            HttpRepeatExecutor::new(receiver, results, services, limits()).run(signal),
        );
        commands
            .send(get_request(format!(
                "http://{}/",
                listener.local_addr().unwrap()
            )))
            .await
            .unwrap();
        let mut upstream = partial_response(listener, &mut audit, |event| matches!(
            event, AuditEvent::AclEvaluated { decision } if decision.trace().evaluated_stage == PolicyStage::HttpResponse
        )).await;
        stop_proxy(shutdown, worker).await;
        assert_eq!(
            timeout(Duration::from_secs(1), upstream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(collect_events(&mut audit).iter().any(|event| matches!(
            event.event,
            AuditEvent::FlowClosed {
                outcome: FlowOutcome::RepeatShutdown,
                ..
            }
        )));
    }
}

#[tokio::test]
async fn repeat_stream_keeps_the_scanners_generation_through_reload() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let command = get_request(format!("http://{}/", listener.local_addr().unwrap()));
    let (services, mut audit) = inspected_services_in_mode(
        Direction::HttpResponseBody,
        EnforcementMode::Enforce,
        InspectionMode::Streaming,
    );
    let services = services.with_capture(CaptureSettings::prefix(7).unwrap());
    let attempt = tokio::spawn(repeat_once(services.clone(), command));
    let mut upstream = partial_response(listener, &mut audit, |event| {
        matches!(
            event,
            AuditEvent::PayloadPrefixCaptured {
                direction: Direction::HttpResponseBody,
                ..
            }
        )
    })
    .await;
    let generation = PolicyGeneration::new(32).unwrap();
    services.reload(
        AclPolicy::new(generation, Vec::new(), RuleAction::Allow).unwrap(),
        DestinationGuard::new(local_access()).unwrap(),
        EnforcementMode::Observe,
        InspectionProgram::empty(generation),
        InspectionMode::Preflight,
    );
    upstream.write_all(b"LWARE").await.unwrap();
    let result = attempt.await.unwrap();
    assert_eq!(
        result.outcome,
        RepeatOutcome::Failed(RepeatFailureCategory::Inspection)
    );
    let events = collect_events(&mut audit);
    assert!(
        events
            .iter()
            .any(|event| matches!(event.event, AuditEvent::ActionExecuted { .. }))
    );
    for event in events {
        if matches!(
            event.event,
            AuditEvent::PayloadPrefixCaptured { .. }
                | AuditEvent::FindingDetected { .. }
                | AuditEvent::ReplayFactsObserved {
                    facts: ReplayFacts::Finding { .. }
                }
                | AuditEvent::InspectionEvaluated { .. }
                | AuditEvent::ActionExecuted { .. }
        ) {
            assert_eq!(
                event.context.policy_generation().get(),
                31,
                "{:?}",
                event.event
            );
            assert_eq!(event.context.transaction_id(), Some(result.transaction_id));
        }
    }
}

async fn partial_response(
    listener: TcpListener,
    audit: &mut mpsc::Receiver<AuditEnvelope>,
    ready: impl Fn(&AuditEvent) -> bool,
) -> TcpStream {
    timeout(Duration::from_secs(2), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _head = read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nMA")
            .await
            .unwrap();
        while !ready(&audit.recv().await.unwrap().event) {}
        stream
    })
    .await
    .unwrap()
}

fn deny_header(name: &str, value: &str) -> AclRule {
    AclRule {
        id: RuleId::new("deny-header").unwrap(),
        matcher: MatchExpression::HttpHeader(HttpHeaderMatcher {
            name: name.to_owned(),
            value_contains: Some(value.to_owned()),
        }),
        action: RuleAction::Deny,
    }
}

fn assert_policy_denial(result: &RepeatResult, events: &[AuditEnvelope], stage: PolicyStage) {
    assert_eq!(
        result.outcome,
        RepeatOutcome::Failed(RepeatFailureCategory::PolicyDenied)
    );
    assert!(
        events
            .iter()
            .all(|event| event.context.session_id() == result.session_id
                && event.context.transaction_id() == Some(result.transaction_id))
    );
    assert!(events.iter().any(|event| matches!(
        &event.event,
        AuditEvent::ActionExecuted { decision }
            if decision.trace().evaluated_stage == stage
                && decision.trace().matched_rule.as_ref().map(RuleId::as_str) == Some("deny-header")
    )));
    assert!(matches!(
        events.last().map(|event| &event.event),
        Some(AuditEvent::FlowClosed {
            outcome: FlowOutcome::RepeatPolicyDenied,
            ..
        })
    ));
}

fn get_request(uri: impl AsRef<str>) -> RepeatRequest {
    RepeatRequest {
        source: InterceptContext {
            session_id: SessionId::new(),
            transaction_id: freja_domain::TransactionId::new(),
            source_ip: IpAddr::from([127, 0, 0, 1]),
        },
        request: HttpRequestSnapshot {
            method: http::Method::GET,
            uri: uri.as_ref().parse().unwrap(),
            version: http::Version::HTTP_11,
            headers: http::HeaderMap::new(),
            body: WireBody::new(Bytes::new()),
            maximum_head_bytes: 16 * 1_024,
            maximum_body_bytes: 16 * 1_024,
        },
    }
}

async fn repeat_once(services: DataPlaneServices, command: RepeatRequest) -> RepeatResult {
    let (commands, command_receiver) = mpsc::channel(1);
    let (result_sender, mut results) = mpsc::channel(1);
    let (shutdown, signal) = shutdown_channel();
    let worker = tokio::spawn(
        HttpRepeatExecutor::new(command_receiver, result_sender, services, limits()).run(signal),
    );
    commands.send(command).await.unwrap();
    let result = timeout(Duration::from_secs(2), results.recv())
        .await
        .unwrap()
        .unwrap();
    stop_proxy(shutdown, worker).await;
    result
}

async fn spawn_repeat_origin(
    attempts: usize,
) -> (
    std::net::SocketAddr,
    mpsc::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel(attempts.max(1));
    let task = tokio::spawn(async move {
        for _ in 0..attempts {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = read_head(&mut stream).await;
            let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let content_length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0_u8; content_length];
            stream.read_exact(&mut body).await.unwrap();
            request.extend_from_slice(&body);
            sender.send(request).await.unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .await
                .unwrap();
        }
    });
    (address, receiver, task)
}
