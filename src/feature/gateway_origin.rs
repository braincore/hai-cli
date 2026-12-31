//! Determines the origin (scheme + host + port) that browsers use to reach a
//! gateway.
//!
//! Gateways always listen on loopback. By default, browsers reach them at
//! `http://localhost:<port>`.
//!
//! With the introduction of haibot machines serving gateways, the origin is
//! now configurable. If `HAI_GATEWAY_HOST` env var is set, the gateway is
//! expected to be behind a TLS-terminating reverse proxy that routes
//! `https://<slug>-<port>.<domain>` (~HAI_GATEWAY_HOST) to `127.0.0.1:<port>`.

use crate::feature::gateway::PERM_GATE_SERVICE_NAME;

/// Canonical value is `<app>.{username}.hai.zone`: `username` is expected to
/// be written out; <app> is literal and will be replaced by the gateway.
pub const GATEWAY_HOST_ENV_VAR: &str = "HAI_GATEWAY_HOST";

const APP_LABEL_PREFIX: &str = "<app>.";
const PERM_GATE_SLUG: &str = "perm-gate";

const MAX_DNS_LABEL_LEN: usize = 63;
const MAX_DNS_NAME_LEN: usize = 253;
/// Leaves room for the `-<port>` suffix.
const MAX_SLUG_LEN: usize = MAX_DNS_LABEL_LEN - "-65535".len();

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayHost {
    Localhost,
    Public {
        /// Parent domain of all gateways.
        domain: String,
        /// Port of the reverse proxy if it isn't the https default.
        proxy_port: Option<u16>,
    },
}

impl GatewayHost {
    /// An unset or empty env var means localhost. A malformed one is an error
    /// rather than a silent fallback to localhost.
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(GATEWAY_HOST_ENV_VAR) {
            Ok(value) if !value.trim().is_empty() => Self::parse(&value),
            Ok(_) | Err(std::env::VarError::NotPresent) => Ok(GatewayHost::Localhost),
            Err(e) => Err(format!("invalid {GATEWAY_HOST_ENV_VAR}: {e}")),
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        let err = |reason: &str| {
            format!(
                "invalid {GATEWAY_HOST_ENV_VAR} ({reason}): \
                 expected a value like `<app>.ken.hai.zone`"
            )
        };
        let value = value.trim().to_ascii_lowercase();
        let rest = value
            .strip_prefix(APP_LABEL_PREFIX)
            .ok_or_else(|| err("must start with `<app>.`"))?;
        let (domain, proxy_port) = match rest.split_once(':') {
            Some((domain, port)) => match port.parse::<u16>() {
                Ok(port) if port != 0 => (domain, Some(port)),
                _ => return Err(err("bad port")),
            },
            None => (rest, None),
        };
        let valid_label = |label: &str| {
            !label.is_empty()
                && label.len() <= MAX_DNS_LABEL_LEN
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        };
        if !domain.split('.').all(valid_label)
            || domain.len() + 1 + MAX_DNS_LABEL_LEN > MAX_DNS_NAME_LEN
        {
            return Err(err("bad domain"));
        }
        Ok(GatewayHost::Public {
            domain: domain.to_string(),
            // Browsers omit the default port from `Origin` and `Host`.
            proxy_port: proxy_port.filter(|port| *port != 443),
        })
    }

    pub fn is_public(&self) -> bool {
        matches!(self, GatewayHost::Public { .. })
    }

    /// True if `host` (lowercase, no port) is routed to gateways by the
    /// reverse proxy. Always false for localhost.
    pub fn is_proxied_host(&self, host: &str) -> bool {
        match self {
            GatewayHost::Localhost => false,
            GatewayHost::Public { domain, .. } => {
                host == domain
                    || host
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }

    /// Origin of the gateway that serves `service_name` on `local_port`.
    pub fn origin(&self, service_name: &str, local_port: u16) -> PublicOrigin {
        let authority = match self {
            GatewayHost::Localhost => format!("localhost:{local_port}"),
            GatewayHost::Public { domain, proxy_port } => {
                let host = format!("{}-{}.{}", service_slug(service_name), local_port, domain);
                match proxy_port {
                    Some(proxy_port) => format!("{host}:{proxy_port}"),
                    None => host,
                }
            }
        };
        PublicOrigin {
            is_public: self.is_public(),
            authority,
            local_port,
        }
    }
}

/// Makes a readable DNS-safe slug from the base name of an asset-app.
///
/// Slugs aren't unique between asset-apps, but paired with the port it is.
fn service_slug(service_name: &str) -> String {
    if service_name == PERM_GATE_SERVICE_NAME {
        return PERM_GATE_SLUG.to_string();
    }
    let base = service_name
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default();
    let mut slug = String::new();
    for c in base.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    if slug.starts_with(PERM_GATE_SLUG) {
        // To prevent confusion, let's make sure apps that look like perm-gate
        // are distinguishable.
        slug.insert_str(0, "app-not-");
    }
    // ASCII-only so truncating can't split a char.
    slug.truncate(MAX_SLUG_LEN);
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        "app".to_string()
    } else {
        slug.to_string()
    }
}

/// The origin that a gateway listener is reachable at from a browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicOrigin {
    is_public: bool,
    /// `host[:port]` as it appears in the `Host` header.
    authority: String,
    local_port: u16,
}

impl PublicOrigin {
    /// True if reached through a reverse proxy over https.
    pub fn is_public(&self) -> bool {
        self.is_public
    }

    /// Loopback port of the listener
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// `path` must start with `/` or be empty for the bare origin.
    pub fn mk_url(&self, path: &str) -> String {
        let scheme = if self.is_public { "https" } else { "http" };
        format!("{}://{}{}", scheme, self.authority, path)
    }

    /// Websocket url
    pub fn mk_ws_url(&self, path: &str) -> String {
        let scheme = if self.is_public { "wss" } else { "ws" };
        format!("{}://{}{}", scheme, self.authority, path)
    }

    /// Checks the value of an `Origin` header
    pub fn matches_origin(&self, origin: &str) -> bool {
        origin == self.mk_url("")
    }

    /// Checks the value of a `Host` header
    pub fn matches_host(&self, host: &str) -> bool {
        host == self.authority
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localhost_origin() {
        let origin = GatewayHost::Localhost.origin("/hai/app/ab", 1339);
        assert_eq!(origin.mk_url("/x"), "http://localhost:1339/x");
        assert_eq!(origin.mk_ws_url("/x"), "ws://localhost:1339/x");
        assert!(origin.matches_origin("http://localhost:1339"));
        assert!(origin.matches_host("localhost:1339"));
        assert!(!origin.matches_host("localhost:1340"));
    }

    #[test]
    fn public_origin_rejects_localhost_and_siblings() {
        let host = GatewayHost::parse("<app>.apps.example.com").unwrap();
        let origin = host.origin("/hai/app/ab", 1339);
        assert_eq!(origin.mk_url("/x"), "https://ab-1339.apps.example.com/x");
        assert_eq!(origin.mk_ws_url("/x"), "wss://ab-1339.apps.example.com/x");
        assert!(origin.matches_origin("https://ab-1339.apps.example.com"));
        assert!(origin.matches_host("ab-1339.apps.example.com"));
        for bad in [
            "http://ab-1339.apps.example.com",
            "https://ab-1340.apps.example.com",
            "https://cd-1339.apps.example.com",
            "https://ab-1339.apps.example.com.evil.com",
            "http://localhost:1339",
            "null",
        ] {
            assert!(!origin.matches_origin(bad), "{bad}");
        }
        assert!(!origin.matches_host("localhost:1339"));
    }

    #[test]
    fn proxy_port() {
        let url = |value: &str| {
            GatewayHost::parse(value)
                .unwrap()
                .origin("ab", 1339)
                .mk_url("")
        };
        assert_eq!(
            url("<app>.example.com:8443"),
            "https://ab-1339.example.com:8443"
        );
        assert_eq!(url("<app>.example.com:443"), "https://ab-1339.example.com");
    }

    #[test]
    fn malformed_hosts() {
        for bad in [
            "apps.example.com",
            "<app>",
            "<app>.",
            "<app>-x.example.com",
            "x.<app>.example.com",
            "https://<app>.example.com",
            "<app>.example.com/",
            "<app>.example.com:0",
            "<app>.example.com:x",
            "<app>.example..com",
        ] {
            assert!(GatewayHost::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn slugs() {
        assert_eq!(service_slug("/hai/app/My_Notes.html"), "my-notes-html");
        assert_eq!(service_slug("apps/todo/"), "todo");
        assert_eq!(service_slug("apps/__a  b__"), "a-b");
        assert_eq!(service_slug("apps/日本"), "app");
        assert_eq!(service_slug("xn--abc"), "xn-abc");
        assert_eq!(service_slug(PERM_GATE_SERVICE_NAME), "perm-gate");
        assert_eq!(service_slug("/mallory/perm-gate"), "app-perm-gate");
        assert_eq!(service_slug("/mallory/Perm_Gate-1"), "app-perm-gate-1");
        assert_eq!(service_slug(&"a".repeat(100)).len(), MAX_SLUG_LEN);
    }

    #[test]
    fn proxied_hosts() {
        let host = GatewayHost::parse("<app>.apps.example.com").unwrap();
        assert!(host.is_proxied_host("ab-1339.apps.example.com"));
        assert!(host.is_proxied_host("apps.example.com"));
        assert!(!host.is_proxied_host("example.com"));
        assert!(!host.is_proxied_host("evilapps.example.com"));
        assert!(!GatewayHost::Localhost.is_proxied_host("ab-1339.apps.example.com"));
    }
}
