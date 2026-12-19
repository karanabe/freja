use std::{
    error::Error,
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use freja_audit::{AuditEnvelope, AuditEvent, AuthenticationOutcome};
use freja_domain::{Port, ProxyCredentialHash, SessionId, TargetHost};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use super::{DataPlaneServices, ProxyError, audit_context};
use crate::authentication::verify_credential;

const SOCKS_VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const AUTH_NONE: u8 = 0;
const AUTH_USERNAME_PASSWORD: u8 = 2;
const AUTH_UNACCEPTABLE: u8 = 0xff;
const AUTH_SUCCESS: u8 = 0;
const AUTH_FAILURE: u8 = 1;
const SOCKS_COMMAND_CONNECT: u8 = 1;
const SOCKS_RESERVED: u8 = 0;
const ADDRESS_TYPE_IPV4: u8 = 1;
const ADDRESS_TYPE_DOMAIN: u8 = 3;
const ADDRESS_TYPE_IPV6: u8 = 4;

/// Reply octets from the SOCKS5 CONNECT protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SocksReply {
    Succeeded = 0,
    GeneralFailure = 1,
    ConnectionNotAllowed = 2,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    TtlExpired = 6,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

pub(super) async fn negotiate_authentication(
    client: &mut TcpStream,
    authentication: Option<ProxyCredentialHash>,
    budget: Duration,
    session_id: SessionId,
    services: &DataPlaneServices,
) -> Result<(), ProxyError> {
    let [version, method_count] = read_field(client, budget, "greeting").await?;
    if version != SOCKS_VERSION {
        return Err(ProxyError::Socks(SocksError::UnsupportedVersion));
    }
    let mut methods = vec![0_u8; usize::from(method_count)];
    read_exact(client, &mut methods, budget, "authentication methods").await?;
    let desired = if authentication.is_some() {
        AUTH_USERNAME_PASSWORD
    } else {
        AUTH_NONE
    };
    if !methods.contains(&desired) {
        write_all(
            client,
            &[SOCKS_VERSION, AUTH_UNACCEPTABLE],
            budget,
            "method rejection",
        )
        .await?;
        return Err(ProxyError::Socks(SocksError::NoAcceptableAuthentication));
    }
    write_all(
        client,
        &[SOCKS_VERSION, desired],
        budget,
        "method selection",
    )
    .await?;
    let Some(expected) = authentication else {
        return Ok(());
    };
    let authenticated = authenticate_username_password(client, expected, budget).await?;
    services
        .publish(AuditEnvelope {
            context: audit_context(session_id, None, services),
            event: AuditEvent::ProxyAuthentication {
                outcome: if authenticated {
                    AuthenticationOutcome::Accepted
                } else {
                    AuthenticationOutcome::Rejected
                },
            },
        })
        .await?;
    write_all(
        client,
        &[
            AUTH_VERSION,
            if authenticated {
                AUTH_SUCCESS
            } else {
                AUTH_FAILURE
            },
        ],
        budget,
        "authentication response",
    )
    .await?;
    if !authenticated {
        return Err(ProxyError::Socks(SocksError::AuthenticationFailed));
    }
    Ok(())
}

async fn authenticate_username_password(
    client: &mut TcpStream,
    expected: ProxyCredentialHash,
    budget: Duration,
) -> Result<bool, ProxyError> {
    let [version, username_length] = read_field(client, budget, "authentication username").await?;
    if version != AUTH_VERSION || username_length == 0 {
        return Ok(false);
    }
    let mut credential = vec![0_u8; usize::from(username_length)];
    read_exact(client, &mut credential, budget, "authentication username").await?;
    let [password_length] = read_field(client, budget, "authentication password length").await?;
    if password_length == 0 {
        credential.fill(0);
        return Ok(false);
    }
    credential.push(b':');
    let username_and_separator = credential.len();
    credential.resize(
        username_and_separator.saturating_add(usize::from(password_length)),
        0,
    );
    read_exact(
        client,
        &mut credential[username_and_separator..],
        budget,
        "authentication password",
    )
    .await?;
    Ok(verify_credential(credential, expected))
}

pub(super) async fn read_request(
    client: &mut TcpStream,
    budget: Duration,
) -> Result<(TargetHost, Port), ProxyError> {
    let [version, command, reserved, address_type] =
        read_field(client, budget, "request header").await?;
    if version != SOCKS_VERSION || reserved != SOCKS_RESERVED {
        return Err(ProxyError::Socks(SocksError::MalformedRequest));
    }
    if command != SOCKS_COMMAND_CONNECT {
        send_reply(client, SocksReply::CommandNotSupported, None, budget).await?;
        return Err(ProxyError::Socks(SocksError::UnsupportedCommand));
    }
    let host = match address_type {
        ADDRESS_TYPE_IPV4 => {
            let octets = read_field(client, budget, "IPv4 address").await?;
            TargetHost::Ip(Ipv4Addr::from_octets(octets).into())
        }
        ADDRESS_TYPE_DOMAIN => {
            let [length] = read_field(client, budget, "domain length").await?;
            if length == 0 {
                return Err(ProxyError::Socks(SocksError::MalformedRequest));
            }
            let mut name = vec![0_u8; usize::from(length)];
            read_exact(client, &mut name, budget, "domain").await?;
            let name = String::from_utf8(name)
                .map_err(SocksError::InvalidDomainEncoding)
                .map_err(ProxyError::Socks)?;
            TargetHost::parse(name)
                .map_err(SocksError::InvalidTarget)
                .map_err(ProxyError::Socks)?
        }
        ADDRESS_TYPE_IPV6 => {
            let octets = read_field(client, budget, "IPv6 address").await?;
            TargetHost::Ip(Ipv6Addr::from_octets(octets).into())
        }
        _ => {
            send_reply(client, SocksReply::AddressTypeNotSupported, None, budget).await?;
            return Err(ProxyError::Socks(SocksError::UnsupportedAddressType));
        }
    };
    let port = read_field(client, budget, "destination port").await?;
    let port = Port::new(u16::from_be_bytes(port))
        .map_err(SocksError::InvalidTarget)
        .map_err(ProxyError::Socks)?;
    Ok((host, port))
}

pub(super) async fn send_reply(
    client: &mut TcpStream,
    status: SocksReply,
    bound: Option<SocketAddr>,
    budget: Duration,
) -> Result<(), ProxyError> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    let mut response = vec![SOCKS_VERSION, status as u8, SOCKS_RESERVED];
    match bound {
        SocketAddr::V4(address) => {
            response.push(ADDRESS_TYPE_IPV4);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            response.push(ADDRESS_TYPE_IPV6);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
    }
    write_all(client, &response, budget, "CONNECT reply").await
}

/// The field's destructuring pattern or destination type determines its wire width.
async fn read_field<const N: usize>(
    stream: &mut TcpStream,
    budget: Duration,
    stage: &'static str,
) -> Result<[u8; N], ProxyError> {
    let mut bytes = [0; N];
    read_exact(stream, &mut bytes, budget, stage).await?;
    Ok(bytes)
}

async fn read_exact(
    stream: &mut TcpStream,
    bytes: &mut [u8],
    budget: Duration,
    stage: &'static str,
) -> Result<(), ProxyError> {
    match timeout(budget, stream.read_exact(bytes)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(source)) => Err(ProxyError::Socks(SocksError::Io { stage, source })),
        Err(_) => Err(ProxyError::Socks(SocksError::TimedOut { stage })),
    }
}

async fn write_all(
    stream: &mut TcpStream,
    bytes: &[u8],
    budget: Duration,
    stage: &'static str,
) -> Result<(), ProxyError> {
    match timeout(budget, stream.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(source)) => Err(ProxyError::Socks(SocksError::Io { stage, source })),
        Err(_) => Err(ProxyError::Socks(SocksError::TimedOut { stage })),
    }
}

pub(super) const fn reply_for_proxy_error(error: &ProxyError) -> SocksReply {
    match error {
        ProxyError::ConnectTimedOut { .. } => SocksReply::TtlExpired,
        ProxyError::ConnectFailed { .. } => SocksReply::ConnectionRefused,
        ProxyError::Dns { .. }
        | ProxyError::DnsTimedOut { .. }
        | ProxyError::NoResolvedAddresses { .. } => SocksReply::HostUnreachable,
        _ => SocksReply::GeneralFailure,
    }
}

/// SOCKS5 negotiation or authentication failure.
#[derive(Debug)]
pub enum SocksError {
    /// Negotiation or request I/O failed.
    Io {
        /// Stable protocol lifecycle stage.
        stage: &'static str,
        /// Underlying transport error.
        source: std::io::Error,
    },
    /// A protocol lifecycle stage exceeded the configured read budget.
    TimedOut {
        /// Stable protocol lifecycle stage.
        stage: &'static str,
    },
    /// The client did not speak SOCKS version 5.
    UnsupportedVersion,
    /// Client and server shared no permitted authentication method.
    NoAcceptableAuthentication,
    /// Username/password verification failed without exposing the credential.
    AuthenticationFailed,
    /// The client requested a command other than CONNECT.
    UnsupportedCommand,
    /// The client used an unsupported target address encoding.
    UnsupportedAddressType,
    /// Reserved fields or request structure were invalid.
    MalformedRequest,
    /// A domain-name target was not valid UTF-8.
    InvalidDomainEncoding(std::string::FromUtf8Error),
    /// A parsed target violated Freja endpoint invariants.
    InvalidTarget(freja_domain::EndpointError),
}

impl fmt::Display for SocksError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { stage, .. } => write!(formatter, "SOCKS5 {stage} I/O failed"),
            Self::TimedOut { stage } => write!(formatter, "SOCKS5 {stage} timed out"),
            Self::UnsupportedVersion => formatter.write_str("unsupported SOCKS version"),
            Self::NoAcceptableAuthentication => {
                formatter.write_str("client offered no acceptable SOCKS5 authentication method")
            }
            Self::AuthenticationFailed => formatter.write_str("SOCKS5 authentication failed"),
            Self::UnsupportedCommand => formatter.write_str("unsupported SOCKS5 command"),
            Self::UnsupportedAddressType => formatter.write_str("unsupported SOCKS5 address type"),
            Self::MalformedRequest => formatter.write_str("malformed SOCKS5 request"),
            Self::InvalidDomainEncoding(_) => {
                formatter.write_str("SOCKS5 domain is not valid UTF-8")
            }
            Self::InvalidTarget(_) => formatter.write_str("SOCKS5 target is invalid"),
        }
    }
}

impl Error for SocksError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidDomainEncoding(source) => Some(source),
            Self::InvalidTarget(source) => Some(source),
            Self::TimedOut { .. }
            | Self::UnsupportedVersion
            | Self::NoAcceptableAuthentication
            | Self::AuthenticationFailed
            | Self::UnsupportedCommand
            | Self::UnsupportedAddressType
            | Self::MalformedRequest => None,
        }
    }
}
