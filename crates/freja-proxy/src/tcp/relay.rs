use std::{ops::ControlFlow, time::Duration};

use bytes::{Bytes, BytesMut};
use freja_audit::FlowOutcome;
use freja_domain::InspectionMode;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, sleep_until},
};

use super::TcpDirection;
use crate::{ProxyError, ProxyLimits, ShutdownSignal, inspection::FlowInspector};

const RELAY_READ_BUFFER_BYTES: usize = 16 * 1_024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayLimits {
    idle_timeout: Duration,
    preflight_bytes: usize,
    preflight_timeout: Duration,
}

impl From<ProxyLimits> for RelayLimits {
    fn from(limits: ProxyLimits) -> Self {
        Self {
            idle_timeout: limits.idle_timeout,
            preflight_bytes: limits.body_prefix_bytes,
            preflight_timeout: limits.read_timeout,
        }
    }
}

impl RelayLimits {
    pub(crate) const fn inspection_bytes(self) -> usize {
        self.preflight_bytes
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RelayStats {
    pub client_to_upstream_bytes: u64,
    pub upstream_to_client_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayTermination {
    Completed,
    IdleTimeout,
    Shutdown,
    InspectionBlocked,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayResult {
    pub stats: RelayStats,
    pub termination: RelayTermination,
}

impl From<RelayTermination> for FlowOutcome {
    fn from(termination: RelayTermination) -> Self {
        match termination {
            RelayTermination::Completed => Self::Completed,
            RelayTermination::IdleTimeout => Self::IdleTimeout,
            RelayTermination::Shutdown => Self::Shutdown,
            RelayTermination::InspectionBlocked => Self::InspectionBlocked,
        }
    }
}

enum PreflightBuffer {
    Pending {
        bytes: BytesMut,
        deadline: Option<Instant>,
    },
    Released,
}

impl PreflightBuffer {
    fn new(mode: InspectionMode, maximum: usize) -> Self {
        match mode {
            InspectionMode::Preflight => Self::Pending {
                bytes: BytesMut::with_capacity(maximum),
                deadline: None,
            },
            InspectionMode::Streaming => Self::Released,
        }
    }

    fn read_size(&self, buffer_size: usize, maximum: usize) -> usize {
        match self {
            Self::Pending { bytes, .. } => maximum.saturating_sub(bytes.len()).min(buffer_size),
            Self::Released => buffer_size,
        }
    }

    fn push(&mut self, input: &[u8], maximum: usize, budget: Duration) -> Option<Bytes> {
        let Self::Pending { bytes, deadline } = self else {
            return Some(Bytes::copy_from_slice(input));
        };
        if deadline.is_none() {
            *deadline = Some(Instant::now() + budget);
        }
        bytes.extend_from_slice(input);
        if bytes.len() < maximum {
            return None;
        }
        Some(self.release())
    }

    fn release(&mut self) -> Bytes {
        match std::mem::replace(self, Self::Released) {
            Self::Pending { bytes, .. } => bytes.freeze(),
            Self::Released => Bytes::new(),
        }
    }

    const fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Pending { deadline, .. } => *deadline,
            Self::Released => None,
        }
    }
}

struct RelayHalf {
    direction: TcpDirection,
    buffer: Box<[u8]>,
    preflight: PreflightBuffer,
    open: bool,
    forwarded: u64,
}

enum RelayInput {
    Read(std::io::Result<usize>),
    PreflightElapsed,
}

/// Both directions share the same idle deadline, shutdown signal, and policy snapshot.
struct Relay {
    limits: RelayLimits,
    deadline: Instant,
    shutdown: ShutdownSignal,
    inspection: FlowInspector,
}

impl RelayHalf {
    fn new(direction: TcpDirection, relay: &Relay) -> Self {
        Self {
            direction,
            buffer: vec![0; RELAY_READ_BUFFER_BYTES].into_boxed_slice(),
            preflight: PreflightBuffer::new(relay.inspection.mode(), relay.limits.preflight_bytes),
            open: true,
            forwarded: 0,
        }
    }

    fn read_buffer(&mut self, limits: RelayLimits) -> &mut [u8] {
        let size = self
            .preflight
            .read_size(self.buffer.len(), limits.preflight_bytes);
        &mut self.buffer[..size]
    }

    /// EOF releases the pending prefix before half-closing the opposite writer.
    /// Only successful reads extend the shared idle deadline.
    async fn advance(
        &mut self,
        input: RelayInput,
        writer: &mut (impl AsyncWrite + Unpin),
        relay: &mut Relay,
    ) -> Result<ControlFlow<RelayTermination>, ProxyError> {
        let bytes = match input {
            RelayInput::PreflightElapsed => self.preflight.release(),
            RelayInput::Read(Ok(0)) => {
                self.open = false;
                self.preflight.release()
            }
            RelayInput::Read(Ok(count)) => {
                relay.deadline = Instant::now() + relay.limits.idle_timeout;
                let Some(bytes) = self.preflight.push(
                    &self.buffer[..count],
                    relay.limits.preflight_bytes,
                    relay.limits.preflight_timeout,
                ) else {
                    return Ok(ControlFlow::Continue(()));
                };
                bytes
            }
            RelayInput::Read(Err(source)) => {
                return Err(ProxyError::RelayRead {
                    direction: self.direction.label(),
                    source,
                });
            }
        };
        if !bytes.is_empty()
            && let ControlFlow::Break(reason) = self.forward(bytes, writer, relay).await?
        {
            return Ok(ControlFlow::Break(reason));
        }
        if !self.open {
            writer
                .shutdown()
                .await
                .map_err(|source| ProxyError::RelayWrite {
                    direction: self.direction.shutdown_label(),
                    source,
                })?;
        }
        Ok(ControlFlow::Continue(()))
    }

    async fn forward(
        &mut self,
        bytes: Bytes,
        writer: &mut (impl AsyncWrite + Unpin),
        relay: &mut Relay,
    ) -> Result<ControlFlow<RelayTermination>, ProxyError> {
        if !relay
            .inspection
            .permits(self.direction.into(), &bytes)
            .await?
        {
            return Ok(ControlFlow::Break(RelayTermination::InspectionBlocked));
        }
        let Some(bytes) = relay
            .inspection
            .transform_tcp_chunk(self.direction, bytes)
            .await?
        else {
            return Ok(ControlFlow::Continue(()));
        };
        tokio::select! {
            () = relay.shutdown.cancelled() => return Ok(ControlFlow::Break(RelayTermination::Shutdown)),
            () = sleep_until(relay.deadline) => return Ok(ControlFlow::Break(RelayTermination::IdleTimeout)),
            result = writer.write_all(&bytes) => {
                result.map_err(|source| ProxyError::RelayWrite {
                    direction: self.direction.label(),
                    source,
                })?;
            }
        }
        let written = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.forwarded = self.forwarded.saturating_add(written);
        Ok(ControlFlow::Continue(()))
    }
}

/// Select only cancellation-safe reads and timers. Once selected, a chunk is
/// inspected and written without racing another read or a preflight timeout.
pub(crate) async fn relay<Client, Upstream>(
    mut client: Client,
    mut upstream: Upstream,
    limits: RelayLimits,
    shutdown: ShutdownSignal,
    inspection: FlowInspector,
) -> Result<RelayResult, ProxyError>
where
    Client: AsyncRead + AsyncWrite + Unpin,
    Upstream: AsyncRead + AsyncWrite + Unpin,
{
    let mut relay = Relay {
        limits,
        deadline: Instant::now() + limits.idle_timeout,
        shutdown,
        inspection,
    };
    let mut outbound = RelayHalf::new(TcpDirection::ClientToUpstream, &relay);
    let mut inbound = RelayHalf::new(TcpDirection::UpstreamToClient, &relay);
    let termination = loop {
        if !outbound.open && !inbound.open {
            break RelayTermination::Completed;
        }
        let outbound_deadline = outbound.preflight.deadline();
        let inbound_deadline = inbound.preflight.deadline();
        let step = tokio::select! {
            () = relay.shutdown.cancelled() => break RelayTermination::Shutdown,
            () = sleep_until(relay.deadline) => break RelayTermination::IdleTimeout,
            () = wait_for_preflight(outbound_deadline), if outbound_deadline.is_some() => {
                outbound.advance(RelayInput::PreflightElapsed, &mut upstream, &mut relay).await?
            }
            () = wait_for_preflight(inbound_deadline), if inbound_deadline.is_some() => {
                inbound.advance(RelayInput::PreflightElapsed, &mut client, &mut relay).await?
            }
            read = client.read(outbound.read_buffer(limits)), if outbound.open => {
                outbound.advance(RelayInput::Read(read), &mut upstream, &mut relay).await?
            }
            read = upstream.read(inbound.read_buffer(limits)), if inbound.open => {
                inbound.advance(RelayInput::Read(read), &mut client, &mut relay).await?
            }
        };
        if let ControlFlow::Break(reason) = step {
            break reason;
        }
    };
    Ok(RelayResult {
        stats: RelayStats {
            client_to_upstream_bytes: outbound.forwarded,
            upstream_to_client_bytes: inbound.forwarded,
        },
        termination,
    })
}

async fn wait_for_preflight(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}
