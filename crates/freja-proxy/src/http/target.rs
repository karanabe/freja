use std::{error::Error, fmt, net::IpAddr};

use freja_domain::{EndpointError, Port, Protocol, RequestedTargetFacts, TargetHost};
use http::Uri;

/// Parsed absolute-form destination with a mandatory origin-form request URI.
#[derive(Debug, Clone)]
pub(super) struct ForwardTarget {
    destination: TargetAuthority,
    origin_uri: Uri,
}

/// Validated host and port, also used to pin requests inside a CONNECT tunnel.
#[derive(Debug, Clone)]
pub(super) struct TargetAuthority {
    host: TargetHost,
    port: Port,
    authority: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ForwardScheme {
    Http,
    Https,
}

impl ForwardTarget {
    /// Parses an `http` absolute-form request target.
    pub(super) fn from_absolute(uri: &Uri) -> Result<Self, TargetError> {
        let (target, scheme) = Self::from_repeat(uri)?;
        if scheme != ForwardScheme::Http {
            return Err(TargetError::UnsupportedScheme);
        }
        Ok(target)
    }

    /// Parses an absolute HTTP or HTTPS target retained by the repeat UI.
    pub(super) fn from_repeat(uri: &Uri) -> Result<(Self, ForwardScheme), TargetError> {
        let scheme = match uri.scheme_str() {
            Some("http") => ForwardScheme::Http,
            Some("https") => ForwardScheme::Https,
            _ => return Err(TargetError::UnsupportedScheme),
        };
        let default_port = match scheme {
            ForwardScheme::Http => Port::HTTP,
            ForwardScheme::Https => Port::HTTPS,
        };
        let destination = TargetAuthority::parse(uri, Some(default_port))?;
        let path_and_query = uri.path_and_query().map_or("/", |value| value.as_str());
        let origin_uri = path_and_query
            .parse::<Uri>()
            .map_err(TargetError::OriginUri)?;
        Ok((
            Self {
                destination,
                origin_uri,
            },
            scheme,
        ))
    }

    pub(super) const fn destination(&self) -> &TargetAuthority {
        &self.destination
    }

    pub(super) const fn origin_uri(&self) -> &Uri {
        &self.origin_uri
    }
}

impl TargetAuthority {
    /// Parses CONNECT authority-form and requires an explicit port.
    pub(super) fn from_connect(uri: &Uri) -> Result<Self, TargetError> {
        if uri.scheme().is_some() || uri.path_and_query().is_some() {
            return Err(TargetError::ConnectNotAuthorityForm);
        }
        Self::parse(uri, None)
    }

    fn parse(uri: &Uri, default_port: Option<Port>) -> Result<Self, TargetError> {
        let authority = uri.authority().ok_or(TargetError::MissingAuthority)?;
        reject_userinfo(authority.as_str())?;
        let port = match authority.port_u16() {
            Some(port) => Port::new(port).map_err(TargetError::Endpoint)?,
            None if authority.as_str() == authority.host() => {
                default_port.ok_or(TargetError::MissingConnectPort)?
            }
            // `http::Authority` can retain an explicit port that is empty or
            // outside u16. Only an absent port may use the scheme default.
            None => return Err(TargetError::InvalidPort),
        };
        Ok(Self {
            host: TargetHost::parse(authority.host()).map_err(TargetError::Endpoint)?,
            port,
            authority: authority.as_str().to_owned(),
        })
    }

    pub(super) fn requested_from(&self, source_ip: IpAddr) -> RequestedTargetFacts {
        RequestedTargetFacts::new(source_ip, self.host.clone(), self.port, Protocol::Http)
    }

    pub(super) const fn host(&self) -> &TargetHost {
        &self.host
    }

    pub(super) const fn port(&self) -> Port {
        self.port
    }

    pub(super) fn authority(&self) -> &str {
        &self.authority
    }
}

/// Invalid or unsupported explicit-proxy request target.
#[derive(Debug)]
pub(super) enum TargetError {
    UnsupportedScheme,
    MissingAuthority,
    UserInfoNotAllowed,
    ConnectNotAuthorityForm,
    MissingConnectPort,
    InvalidPort,
    Endpoint(EndpointError),
    OriginUri(http::uri::InvalidUri),
}

impl fmt::Display for TargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme => {
                formatter.write_str("plain forwarding requires an http absolute-form target")
            }
            Self::MissingAuthority => formatter.write_str("request target has no authority"),
            Self::UserInfoNotAllowed => {
                formatter.write_str("request-target user information is not allowed")
            }
            Self::ConnectNotAuthorityForm => {
                formatter.write_str("CONNECT target must use authority-form")
            }
            Self::MissingConnectPort => {
                formatter.write_str("CONNECT authority must include an explicit port")
            }
            Self::InvalidPort => formatter.write_str("request target contains an invalid port"),
            Self::Endpoint(_) => formatter.write_str("request target contains an invalid endpoint"),
            Self::OriginUri(_) => formatter.write_str("request target has an invalid path/query"),
        }
    }
}

impl Error for TargetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Endpoint(source) => Some(source),
            Self::OriginUri(source) => Some(source),
            Self::UnsupportedScheme
            | Self::MissingAuthority
            | Self::UserInfoNotAllowed
            | Self::ConnectNotAuthorityForm
            | Self::MissingConnectPort
            | Self::InvalidPort => None,
        }
    }
}

fn reject_userinfo(authority: &str) -> Result<(), TargetError> {
    if authority.contains('@') {
        return Err(TargetError::UserInfoNotAllowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use freja_domain::{Port, TargetHost};

    use super::{ForwardScheme, ForwardTarget, TargetAuthority};

    #[test]
    fn absolute_and_connect_targets_accept_bracketed_ipv6() {
        let absolute =
            ForwardTarget::from_absolute(&"http://[2001:db8::1]:8080/path".parse().unwrap())
                .unwrap();
        let connect = TargetAuthority::from_connect(&"[2001:db8::1]:443".parse().unwrap()).unwrap();
        let expected = TargetHost::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));

        assert_eq!(absolute.destination().host(), &expected);
        assert_eq!(connect.host(), &expected);
        assert_eq!(absolute.origin_uri(), "/path");
    }

    #[test]
    fn repeat_accepts_https_without_expanding_plain_forwarding() {
        let uri = "https://example.test/path".parse().unwrap();
        let (repeat, scheme) = ForwardTarget::from_repeat(&uri).unwrap();

        assert_eq!(scheme, ForwardScheme::Https);
        assert_eq!(repeat.destination().port(), Port::HTTPS);
        assert!(ForwardTarget::from_absolute(&uri).is_err());
    }

    #[test]
    fn scheme_defaults_apply_only_when_the_port_is_absent() {
        for host in ["example.test", "[2001:db8::1]"] {
            for scheme in ["http", "https"] {
                let uri = format!("{scheme}://{host}/").parse().unwrap();
                let (target, parsed_scheme) = ForwardTarget::from_repeat(&uri).unwrap();
                let expected = match parsed_scheme {
                    ForwardScheme::Http => Port::HTTP,
                    ForwardScheme::Https => Port::HTTPS,
                };
                assert_eq!(target.destination().port(), expected);
                for invalid_port in ["", "0", "65536", "999999999999999999"] {
                    let input = format!("{scheme}://{host}:{invalid_port}/");
                    if let Ok(uri) = input.parse() {
                        assert!(ForwardTarget::from_repeat(&uri).is_err(), "{input}");
                    }
                }
            }
        }
    }
}
