use freja_domain::Direction;

pub(crate) mod relay;
mod server;
mod session;

pub use server::StaticTcpServer;

/// Only byte-stream directions are valid for relay I/O and TCP hooks.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TcpDirection {
    ClientToUpstream,
    UpstreamToClient,
}

impl From<TcpDirection> for Direction {
    fn from(direction: TcpDirection) -> Self {
        match direction {
            TcpDirection::ClientToUpstream => Self::ClientToUpstream,
            TcpDirection::UpstreamToClient => Self::UpstreamToClient,
        }
    }
}

impl TcpDirection {
    const fn label(self) -> &'static str {
        match self {
            Self::ClientToUpstream => "client-to-upstream",
            Self::UpstreamToClient => "upstream-to-client",
        }
    }

    const fn shutdown_label(self) -> &'static str {
        match self {
            Self::ClientToUpstream => "client-to-upstream-shutdown",
            Self::UpstreamToClient => "upstream-to-client-shutdown",
        }
    }
}
