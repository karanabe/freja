//! Destination and message ACLs shared by live exchanges and Repeat.

use std::net::SocketAddr;

use freja_domain::{
    EvaluationTarget, HttpRequestFacts, HttpResponseFacts, HttpStatusCode, ReplayFacts,
    RequestedTargetFacts, ResolvedTargetFacts,
};
use freja_policy::PolicyFacts;
use http::{Request, Response};
use hyper::body::Incoming;
use tokio::net::TcpStream;

use super::{HttpExchange, ProxyError, ShutdownSignal, headers, record_action};
use crate::destination::{authorize_and_resolve, connect_any};

impl HttpExchange<'_> {
    /// Authorize every candidate before opening any socket. Intercepted requests
    /// reuse their CONNECT socket and only run the message ACL on its pinned IP.
    pub(super) async fn open_upstream<B>(
        &self,
        requested: &RequestedTargetFacts,
        request: &Request<B>,
        shutdown: &mut ShutdownSignal,
    ) -> Result<(TcpStream, SocketAddr), ProxyError> {
        let addresses = authorize_and_resolve(
            requested,
            self.services,
            self.session_id,
            Some(self.transaction_id),
            self.limits.connect_timeout,
            shutdown,
        )
        .await?;
        self.authorize_request(requested, &addresses, request)
            .await?;
        connect_any(&addresses, self.limits.connect_timeout, shutdown).await
    }

    pub(super) async fn authorize_request<B>(
        &self,
        requested: &RequestedTargetFacts,
        addresses: &[SocketAddr],
        request: &Request<B>,
    ) -> Result<(), ProxyError> {
        // A validated CONNECT has only an authority. Other requests use the
        // origin path and query, including when HTTP/2 carries a full URI.
        let uri = request.uri();
        let path = uri.path_and_query().map_or_else(
            || uri.authority().map_or("/", |authority| authority.as_str()),
            |path| path.as_str(),
        );
        let snapshot = self.services.decision_snapshot();
        let policy_headers = headers::policy_headers(request.headers());
        let mut first_denial = None;
        for address in addresses {
            let facts = HttpRequestFacts::new(
                ResolvedTargetFacts::new(requested.clone(), address.ip()),
                request.method().as_str(),
                path,
                policy_headers.clone(),
            );
            let (decision, definition) = snapshot
                .policy()
                .evaluate_with_definition(PolicyFacts::HttpRequest(&facts));
            let target = EvaluationTarget::Resolved(facts.target().clone());
            let context = snapshot.audit_context(self.session_id, Some(self.transaction_id));
            self.services
                .publish_replay_facts(context, ReplayFacts::HttpRequest(facts))
                .await?;
            self.services
                .publish_decision(
                    context,
                    &decision,
                    (definition, snapshot.enforcement()),
                    target,
                )
                .await?;
            if !snapshot.permits(&decision) && first_denial.is_none() {
                first_denial = Some(decision);
            }
        }
        if let Some(decision) = first_denial {
            record_action(
                self.session_id,
                Some(self.transaction_id),
                self.services,
                decision.clone(),
            )
            .await?;
            return Err(ProxyError::PolicyDenied { decision });
        }
        Ok(())
    }

    pub(super) async fn authorize_response(
        &self,
        target: &ResolvedTargetFacts,
        response: &Response<Incoming>,
    ) -> Result<(), ProxyError> {
        let snapshot = self.services.decision_snapshot();
        let status = HttpStatusCode::new(response.status().as_u16())
            .map_err(ProxyError::InvalidHttpStatus)?;
        let facts = HttpResponseFacts::new(
            target.clone(),
            status,
            headers::policy_headers(response.headers()),
        );
        let (decision, definition) = snapshot
            .policy()
            .evaluate_with_definition(PolicyFacts::HttpResponse(&facts));
        let context = snapshot.audit_context(self.session_id, Some(self.transaction_id));
        self.services
            .publish_replay_facts(context, ReplayFacts::HttpResponse(facts))
            .await?;
        self.services
            .publish_decision(
                context,
                &decision,
                (definition, snapshot.enforcement()),
                EvaluationTarget::Resolved(target.clone()),
            )
            .await?;
        if !snapshot.permits(&decision) {
            record_action(
                self.session_id,
                Some(self.transaction_id),
                self.services,
                decision.clone(),
            )
            .await?;
            return Err(ProxyError::PolicyDenied { decision });
        }
        Ok(())
    }
}
