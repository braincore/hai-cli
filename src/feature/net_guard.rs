//! Keeps restricted sessions from using URL fetches to reach services on this
//! machine, most importantly, other gateway/perm-gate servers.
//!
//! Gateways listen on loopback. They're protected from asset-apps making
//! cross-requests by checking the `Origin` header. However, they also accept
//! requests with no header (i.e. non-browser requests).
//!
//! While non-browser requests aren't inherently problematic, the dangerous
//! non-browser requests are those that originate from asset-app kernels.
//! Without a guard, an asset-app can have its kernel request data from another
//! app's gateway.
//!
//! If `HAI_GATEWAY_HOST` is set, gateways are also reachable via their public
//! hostnames, so those are treated as local too.

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::feature::gateway_origin::GatewayHost;

const MAX_REDIRECTS: usize = 10;
const DENIED_MSG: &str = "access denied: local addresses require unrestricted access";

/// Returns an HTTP client builder to use for fetching `url`.
///
/// If `restricted`, returns an error if `url` is a local address. The client
/// also refuses redirects to, and hostnames that resolve to, local addresses.
pub fn client_builder_for(url: &str, restricted: bool) -> Result<reqwest::ClientBuilder, String> {
    let builder = reqwest::Client::builder();
    if !restricted {
        return Ok(builder);
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid url: {}", e))?;
    if is_local_url(&parsed) {
        return Err(DENIED_MSG.to_string());
    }
    Ok(builder
        // Force our dns_resolver by disallowing proxy.
        .no_proxy()
        .dns_resolver(Arc::new(NonLocalResolver))
        // Separate check for redirects since IP addresses in redirects don't
        // go through the dns resolver (obviously).
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if is_local_url(attempt.url()) {
                attempt.error(DENIED_MSG)
            } else if attempt.previous().len() > MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else {
                attempt.follow()
            }
        })))
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        // 0.0.0.0/8 connects to loopback on some platforms.
        IpAddr::V4(ip) => ip.is_loopback() || ip.octets()[0] == 0,
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                // IPv4-mapped & IPv4-compatible
                || ip.to_ipv4().is_some_and(|ip| is_local_ip(IpAddr::V4(ip)))
        }
    }
}

/// NOTE: `Url` normalizes alternative IPv4 notations (e.g. `127.1`, `0x7f.1`).
fn is_local_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_local_ip(ip);
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        // If malformed, no gateway can be launched so there's nothing to guard.
        || GatewayHost::from_env().is_ok_and(|gateway_host| gateway_host.is_proxied_host(&host))
}

/// Resolver that filters out local addrs from the standard system resolver.
struct NonLocalResolver;

impl Resolve for NonLocalResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            // Connect to the filtered addrs to prevent DNS rebinding attack.
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| !is_local_ip(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(DENIED_MSG.into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Every request is redirected to `/secret` on 127.0.0.1. Returns the
    /// port and a request counter.
    async fn redirecting_server() -> (u16, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/secret\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (port, hits)
    }

    #[test]
    fn local_urls_denied_only_when_restricted() {
        for url in [
            "http://localhost:1339/",
            "http://LOCALHOST./",
            "http://app.localhost/",
            "http://127.0.0.1:1339/",
            "http://127.8.8.8/",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
            "http://0.0.0.0/",
            "http://[::1]/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://user@localhost/",
        ] {
            assert!(client_builder_for(url, true).is_err(), "{url}");
            assert!(client_builder_for(url, false).is_ok(), "{url}");
        }
        for url in [
            "https://example.com/",
            "https://localhost.example.com/",
            "http://192.168.1.10/",
            "http://[2606:4700::1111]/",
        ] {
            assert!(client_builder_for(url, true).is_ok(), "{url}");
        }
    }

    #[tokio::test]
    async fn restricted_client_rejects_hostname_resolving_to_loopback() {
        let (port, hits) = redirecting_server().await;
        let client = client_builder_for("http://example.com/", true)
            .unwrap()
            .build()
            .unwrap();
        // Skips the URL check to exercise the resolver.
        let res = client.get(format!("http://localhost:{port}/")).send().await;
        assert!(res.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn restricted_client_rejects_redirect_to_loopback() {
        let (port, hits) = redirecting_server().await;
        // `resolve` overrides the resolver so that the first hop succeeds.
        let client = client_builder_for("http://public.test/", true)
            .unwrap()
            .resolve("public.test", SocketAddr::from(([127, 0, 0, 1], port)))
            .build()
            .unwrap();
        let res = client
            .get(format!("http://public.test:{port}/"))
            .send()
            .await;
        assert!(res.unwrap_err().is_redirect());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
