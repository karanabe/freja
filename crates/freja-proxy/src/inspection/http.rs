use bytes::Bytes;
use freja_audit::AuditHookStage;
use freja_domain::{Direction, HookMode};
use freja_policy::hook::{BodyMutationPlan, MutationError, WireBody, apply_body_mutation};
use http::{HeaderMap, header};

use super::FlowInspector;
use crate::ProxyError;

#[derive(Debug, Clone, Copy)]
pub(crate) enum HttpBodySide {
    Request,
    Response,
}

impl HttpBodySide {
    const fn direction(self) -> Direction {
        match self {
            Self::Request => Direction::HttpRequestBody,
            Self::Response => Direction::HttpResponseBody,
        }
    }
}

pub(crate) struct BodyTransform {
    pub bytes: Bytes,
    pub replaced: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyHandling {
    Preserve,
    PreserveEncoded,
    MayReplace,
}

/// Header and trailer handling must agree with the hook selected for every frame.
pub(crate) struct StreamingBody {
    inspector: FlowInspector,
    side: HttpBodySide,
    handling: BodyHandling,
}

impl StreamingBody {
    pub(crate) fn may_replace(&self) -> bool {
        self.handling == BodyHandling::MayReplace
    }

    pub(crate) async fn permits(&mut self, bytes: &[u8]) -> Result<bool, ProxyError> {
        self.inspector.permits(self.side.direction(), bytes).await
    }

    pub(crate) async fn transform(&self, bytes: Bytes) -> Result<BodyTransform, ProxyError> {
        self.inspector
            .transform_http_body(self.side, bytes, self.handling)
            .await
    }
}

impl FlowInspector {
    /// Reject incompatible hooks before committing headers on either live or Repeat traffic.
    pub(crate) fn into_http_stream(
        self,
        side: HttpBodySide,
        headers: &HeaderMap,
    ) -> Result<StreamingBody, MutationError> {
        let hooks = self.services.hooks();
        let may_replace = match side {
            HttpBodySide::Request => hooks.may_mutate_request_body(),
            HttpBodySide::Response => hooks.may_mutate_response_body(),
        };
        let handling = match (may_replace, headers.contains_key(header::CONTENT_ENCODING)) {
            (true, true) => return Err(MutationError::EncodedBodyReplacement),
            (true, false) => BodyHandling::MayReplace,
            (false, true) => BodyHandling::PreserveEncoded,
            (false, false) => BodyHandling::Preserve,
        };
        Ok(StreamingBody {
            inspector: self,
            side,
            handling,
        })
    }

    /// Check a complete, bounded HTTP body before running its mutation hook.
    /// A rejected body is never offered to the hook.
    pub(crate) async fn preflight_http_body(
        &mut self,
        side: HttpBodySide,
        bytes: Bytes,
    ) -> Result<Option<BodyTransform>, ProxyError> {
        if !self.permits(side.direction(), &bytes).await? {
            return Ok(None);
        }
        self.transform_http_body(side, bytes, BodyHandling::MayReplace)
            .await
            .map(Some)
    }

    async fn transform_http_body(
        &self,
        side: HttpBodySide,
        bytes: Bytes,
        handling: BodyHandling,
    ) -> Result<BodyTransform, ProxyError> {
        if self.services.hooks().mode() == HookMode::Disabled {
            return Ok(BodyTransform {
                bytes,
                replaced: false,
            });
        }
        let body = WireBody::new(bytes);
        let (stage, result) = match side {
            HttpBodySide::Request => (
                AuditHookStage::HttpRequestBody,
                self.services.hooks().request_body(&body).await,
            ),
            HttpBodySide::Response => (
                AuditHookStage::HttpResponseBody,
                self.services.hooks().response_body(&body).await,
            ),
        };
        let context = self
            .decision
            .audit_context(self.session_id, self.transaction_id);
        self.services
            .publish_hook_outcome(context, stage, result.is_ok())
            .await?;
        let automatic_plan = result.map_err(ProxyError::Hook)?;
        let automatic_replaced = matches!(automatic_plan, BodyMutationPlan::Replace(_));
        if automatic_replaced && handling == BodyHandling::PreserveEncoded {
            return Err(ProxyError::HookMutation(
                MutationError::EncodedBodyReplacement,
            ));
        }
        let automatic = apply_body_mutation(&body, &automatic_plan, self.maximum_inspected_bytes)
            .map_err(ProxyError::HookMutation)?;
        Ok(BodyTransform {
            bytes: automatic,
            replaced: automatic_replaced,
        })
    }
}
