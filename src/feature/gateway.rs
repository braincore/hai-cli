use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server;
use tokio_tungstenite::tungstenite::http;
use tokio_tungstenite::tungstenite::{Bytes, Message, Utf8Bytes};
use tokio_util::sync::CancellationToken;

use crate::api::client::{HaiClient, RequestError};
use crate::api::types::asset;
use crate::asset_cache::AssetBlobCache;
use crate::asset_reader::{DataFetchFailure, GetRevisionError};
use crate::feature::access::{
    self, AccessRequest, AssetPerm, AssetPrefixPerm, Perm, PermCheckError,
};
use crate::feature::asset_crypt::{EncryptKeyInfo, VerifyingKeyInfo};
use crate::feature::gateway_origin::{GatewayHost, PublicOrigin};
use crate::feature::{kernel, opengraph};
use crate::session::{self, CmdInputReply};
use crate::{
    asset_async_writer, asset_helper, asset_reader,
    feature::asset_crypt::{self, KeyRecipient},
};
use crate::{
    errorln, infoln,
    io::{Io, Out},
};

// --

//
// Cookie helpers
//

pub const HAI_TOKEN_COOKIE_NAME: &str = "hai_token";

/// Encodes a name into a cookie-name-safe string.
///
/// Necessary b/c cookie names must be US-ASCII and missing special chars like
/// front slash.
///
/// Useful for encoding asset names in cookie names.
fn encode_cookie_name(name: &str) -> String {
    URL_SAFE_NO_PAD.encode(name.as_bytes())
}

fn encode_cookie_name_suffix(asset_app_name: &str, username: Option<&str>) -> String {
    match username {
        Some(username) => encode_cookie_name(&format!("{}_{}", username, asset_app_name)),
        None => encode_cookie_name(asset_app_name),
    }
}

/// Use this for generating auth cookies!
///
/// IMPORTANT: All `localhost:*` sites share the same cookies. So, it's
/// critical that all cookies are HTTP_ONLY and that they're namespaced at the
/// cookie-name level to avoid collisions (worse, assumption of another app's
/// permissions).
///
/// Public gateways have their own hostnames, but a sibling subdomain could
/// still set a cookie for the shared parent domain. Browsers prevent that for
/// names with the `__Host-` prefix.
fn auth_cookie_name(
    service_name: &str,
    username: Option<&str>,
    public_origin: &PublicOrigin,
) -> String {
    format!(
        "{}{}_{}_{}",
        if public_origin.is_public() {
            "__Host-"
        } else {
            ""
        },
        HAI_TOKEN_COOKIE_NAME,
        encode_cookie_name_suffix(service_name, username),
        public_origin.local_port()
    )
}

// --

pub type ClientId = u64;
pub type Client = UnboundedSender<Message>;
pub type Clients = Arc<Mutex<std::collections::HashMap<ClientId, Client>>>;

pub type PermCtxs = Arc<Mutex<Vec<PermCtx>>>;

// --

//
// Perm-gate types
//

/// A pending permission request created by gateway's `repl/perm/request`.
/// The request is referenced by the perm-gate's `perm_gate/request/submit`.
#[derive(Debug, Clone)]
pub struct PendingPermRequest {
    pub expiry: std::time::Instant,
    pub perms: Vec<Perm>,
    pub choosers: Vec<Chooser>,
}

/// Map of perm_request_id -> pending request
pub type PermRequestMap = Arc<Mutex<HashMap<String, PendingPermRequest>>>;

/// TTL for pending permission requests.
const PERM_REQUEST_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Asset-apps can request to open another asset-app using the gateway route
/// `/repl/open_with`. We store these pending requests in the following struct
/// (keyed by token) and check the request when the user's browser accesses the
/// perm-gate's `/open`. This prevents other web apps from opening asset-apps.
#[derive(Debug, Clone)]
pub struct PendingAssetAppOpen {
    pub asset_app: String,
    pub asset: Option<String>,
    pub expiry: std::time::Instant,
}

// Map of asset_app_open_token -> pending open
pub type AssetAppOpenTokenMap = Arc<Mutex<HashMap<String, PendingAssetAppOpen>>>;

const ASSET_APP_OPEN_TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
const MAX_ASSET_APP_OPEN_TOKENS: usize = 1000;

/// Exchanges a one-time launch token for the gateway's auth cookie, and then
/// forwards the browser to the asset-app (see `handle_launch`).
///
/// Doesn't shadow public assets (1-char usernames not allowed) nor private
/// assets (served under `/~/`).
const LAUNCH_PATH: &str = "/x/launch";

/// TTL for launch tokens in URLs that are opened in a browser or printed.
pub const LAUNCH_TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
const MAX_LAUNCH_TOKENS: usize = 1000;

/// Websocket path prefix (followed by a kernel ID) that proxies to a kernel
/// spawned by this gateway. Kernels listen on loopback, so this is the only way
/// to reach them when the browser is on another machine.
const KERNEL_PATH_PREFIX: &str = "/x/kernel/";

/// Outstanding one-time launch tokens (token -> expiry) of a single gateway.
///
/// A launch token is the only way for a browser to obtain the auth cookie. It
/// isn't the auth token and cannot be used in place of it.
#[derive(Debug, Clone)]
pub struct LaunchTokens {
    tokens: Arc<std::sync::Mutex<HashMap<String, std::time::Instant>>>,
    public_origin: PublicOrigin,
}

impl LaunchTokens {
    fn new(public_origin: PublicOrigin) -> Self {
        Self {
            tokens: Default::default(),
            public_origin,
        }
    }

    fn mint(&self, ttl: std::time::Duration) -> String {
        let now = std::time::Instant::now();
        let mut tokens = self.tokens.lock().unwrap();
        tokens.retain(|_, expiry| now < *expiry);
        // Bound memory usage by evicting oldest tokens.
        if tokens.len() >= MAX_LAUNCH_TOKENS
            && let Some(oldest) = tokens
                .iter()
                .min_by_key(|(_, expiry)| **expiry)
                .map(|(token, _)| token.clone())
        {
            tokens.remove(&oldest);
        }
        let token = generate_token();
        tokens.insert(token.clone(), now + ttl);
        token
    }

    /// Returns true if the token was valid.
    ///
    /// Invalidates token immediately after checking.
    fn consume(&self, token: &str) -> bool {
        self.tokens
            .lock()
            .unwrap()
            .remove(token)
            .is_some_and(|expiry| std::time::Instant::now() < expiry)
    }

    /// Mints a token and returns the URL to launch the gateway's asset-app.
    pub fn mint_url(&self, ttl: std::time::Duration) -> String {
        self.public_origin
            .mk_url(&format!("{}?token={}", LAUNCH_PATH, self.mint(ttl)))
    }
}

/// Hard-coded service name of the perm-gate asset-app.
pub const PERM_GATE_SERVICE_NAME: &str = "/hai/app/perm-gate";
const PERM_GATE_ASSET_PREFIX: &str = "/hai/app/perm-gate/";

/// Single-file build of the perm-gate for running it fully locally.
const PERM_GATE_EMBEDDED_HTML: &[u8] = include_bytes!("perm_gate_embedded.html");

// --

/// Where the perm-gate asset-app is served from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermGateSource {
    /// Served from `/hai/app/perm-gate/` in the asset store.
    AssetStore,
    /// Served from the single-file build embedded in the binary.
    Embedded,
}

impl PermGateSource {
    /// Set `HAI_PERM_GATE_SOURCE=embedded` to use the embedded build.
    /// Defaults to the asset store.
    pub fn from_env() -> Self {
        match std::env::var("HAI_PERM_GATE_SOURCE").as_deref() {
            Ok("embedded") => PermGateSource::Embedded,
            _ => PermGateSource::AssetStore,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            PermGateSource::AssetStore => "asset-store",
            PermGateSource::Embedded => "embedded",
        }
    }
}

/// State of the asset-app gateway that a perm-gate gateway administers.
pub struct PermGateCtx {
    pub repl_remote: crate::repl_remote::ReplRemote,
    pub target_service_name: String,
    pub target_perm_ctxs: PermCtxs,
    pub target_perm_request_map: PermRequestMap,
    pub target_clients: Clients,
    pub source: PermGateSource,
}

/// IMPORTANT: The mode is determined solely by how the gateway was launched.
pub enum GatewayMode {
    /// Regular asset-app gateway.
    App {
        /// For making launch URLs to this gateway's perm-gate.
        perm_gate_launch_tokens: LaunchTokens,
    },
    /// Perm-gate gateway: serves only the perm-gate asset-app, exposes
    /// `/open` and the `perm-gate/*` websocket routes.
    PermGate(PermGateCtx),
}

// --

//
// Asset-app Permissions
//

pub fn perm_ctxs_to_perms(perm_ctxs: &[PermCtx]) -> crate::feature::access::AccessRef<'_> {
    perm_ctxs.iter().map(|p| &p.perm).collect()
}

/// Async version that takes the Arc<Mutex<...>> directly
pub async fn check_access_async(
    perm_ctxs: &PermCtxs,
    request: &AccessRequest<'_>,
) -> Result<(), PermCheckError> {
    let perm_ctxs = perm_ctxs.lock().await;
    crate::feature::access::check_access(&perm_ctxs_to_perms(&perm_ctxs), request)
}

pub async fn gateway_access_perm_for_asset_access_request(
    api_client: &HaiClient,
    asset_name: &str,
    perm_ctxs: &PermCtxs,
    write: bool,
) -> Result<bool, (String, RequestError<asset::AssetGetError>)> {
    let perm_ctxs_locked = perm_ctxs.lock().await;
    access::access_perm_for_asset_access_request(
        api_client,
        asset_name,
        &perm_ctxs_to_perms(&perm_ctxs_locked),
        write,
    )
    .await
}

pub async fn gateway_access_perm_for_asset_list_prefix_request(
    api_client: &HaiClient,
    asset_prefix: &str,
    perm_ctxs: &PermCtxs,
) -> Result<bool, (String, RequestError<asset::AssetGetError>)> {
    let perm_ctxs_locked = perm_ctxs.lock().await;
    access::access_perm_for_asset_list_prefix_request(
        api_client,
        asset_prefix,
        &perm_ctxs_to_perms(&perm_ctxs_locked),
    )
    .await
}

// --

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PermCtx {
    perm: Perm,
    lifetime: PermLifetime,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
pub enum PermLifetime {
    Default,
    UntilRevoked,
    ThisSession,
}

// --

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
pub enum Chooser {
    Asset {
        by_entry_id: bool,
        max_count: Option<u32>,
        perm: AssetPerm,
        /// UI hint for the perm-gate's picker. Not enforced by the gateway.
        filter: ChooserAssetFilter,
    },
    /// If `by_entry_id`, the folder is granted via `Perm::AssetEntryId` (just
    /// like a blob) and `prefix_perm` is unused. Otherwise, it's granted via
    /// `Perm::AssetPrefix`.
    AssetFolder {
        by_entry_id: bool,
        perm: AssetPerm,
        prefix_perm: AssetPrefixPerm,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
pub enum ChooserAssetFilter {
    All,
    Images,
}

// --

//
// Kernel types and handles
//

pub type KernelId = String;

pub struct KernelHandle {
    pub child: tokio::process::Child,
    pub port: u16,
    #[allow(dead_code)]
    pub token: String,
    #[allow(dead_code)]
    pub created_at: std::time::Instant,
    pub tags: Vec<String>,
}

pub type KernelMap = Arc<Mutex<HashMap<KernelId, KernelHandle>>>;

// --

//
// HTTP Request Parsing
//

struct HttpRequest {
    method: String,
    path: String,
    query_params: std::collections::HashMap<String, String>,
    headers: std::collections::HashMap<String, String>,
    subdomain: Option<String>,
    body: Vec<u8>,
}

impl HttpRequest {
    /// Parses everything up to the body. Intended to be followed by a call to
    /// `read_body` IFF request authenticates.
    async fn parse(
        stream: &mut BufReader<&mut tokio::net::TcpStream>,
        base_domain: &str,
    ) -> Option<Self> {
        let mut request_line = String::new();
        if stream.read_line(&mut request_line).await.ok()? == 0 {
            return None;
        }

        let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
        if parts.len() < 2 {
            return None;
        }

        let method = parts[0].to_string();
        let full_path = parts[1];

        // Parse path and query params
        let (path, query_params) = Self::parse_path_and_query(full_path);

        let mut headers = std::collections::HashMap::new();
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.ok()? == 0 {
                break;
            }
            let line = line.trim();
            if line.is_empty() {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                headers.insert(key.trim().to_lowercase(), value.trim().to_string());
            }
        }

        // Parse subdomain from Host header
        let subdomain = Self::parse_subdomain(headers.get("host").map(|s| s.as_str()), base_domain);

        Some(HttpRequest {
            method,
            path,
            query_params,
            headers,
            subdomain,
            body: Vec::new(),
        })
    }

    /// Reads the body if Content-Length is present.
    ///
    /// Only call this for authenticated requests since it buffers the body.
    ///
    /// # Returns
    ///
    /// `None` if the body is too large or couldn't be read.
    async fn read_body(
        &mut self,
        stream: &mut BufReader<&mut tokio::net::TcpStream>,
    ) -> Option<()> {
        // Limit body size to prevent memory exhaustion (e.g., 64MB)
        const MAX_BODY_SIZE: usize = 64 * 1024 * 1024;
        let Some(len) = self
            .headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        else {
            return Some(());
        };
        if len > MAX_BODY_SIZE {
            return None;
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.ok()?;
        self.body = body;
        Some(())
    }

    fn parse_subdomain(host_header: Option<&str>, base_domain: &str) -> Option<String> {
        let host = host_header?;

        // Strip port if present (e.g., "foo.example.com:8080" -> "foo.example.com")
        let host = host.split(':').next().unwrap_or(host);

        // Check if host ends with base_domain
        if !host.ends_with(base_domain) {
            return None;
        }

        // Handle exact match (no subdomain)
        if host == base_domain {
            return None;
        }

        // Extract subdomain: "foo.bar.example.com" with base "example.com" -> "foo.bar"
        let prefix_len = host.len() - base_domain.len();
        if prefix_len == 0 {
            return None;
        }

        let prefix = &host[..prefix_len];

        // Must end with '.' to be a valid subdomain
        let subdomain = prefix.strip_suffix('.')?;

        if subdomain.is_empty() {
            return None;
        }

        Some(subdomain.to_string())
    }

    fn parse_path_and_query(
        full_path: &str,
    ) -> (String, std::collections::HashMap<String, String>) {
        let mut query_params = std::collections::HashMap::new();

        let (path, query_string) = match full_path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q)),
            None => (full_path.to_string(), None),
        };

        if let Some(qs) = query_string {
            for pair in qs.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (key, value) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                // Basic percent-decoding for common cases
                let key = Self::percent_decode(key);
                let value = Self::percent_decode(value);
                query_params.insert(key, value);
            }
        }

        (path, query_params)
    }

    fn percent_decode(input: &str) -> String {
        let mut result = String::with_capacity(input.len());
        let mut chars = input.bytes().peekable();

        while let Some(b) = chars.next() {
            match b {
                b'%' => {
                    let hex: String = chars.by_ref().take(2).map(|c| c as char).collect();
                    if hex.len() == 2 {
                        if let Ok(decoded) = u8::from_str_radix(&hex, 16) {
                            result.push(decoded as char);
                            continue;
                        }
                    }
                    result.push('%');
                    result.push_str(&hex);
                }
                b'+' => result.push(' '),
                _ => result.push(b as char),
            }
        }
        result
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.headers.get("cookie").and_then(|cookies| {
            cookies.split(';').map(|s| s.trim()).find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                if k.trim() == name {
                    Some(v.trim())
                } else {
                    None
                }
            })
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_lowercase()).map(|s| s.as_str())
    }

    fn bearer_token(&self) -> Option<&str> {
        self.headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
    }

    fn query_param(&self, key: &str) -> Option<&str> {
        self.query_params.get(key).map(|s| s.as_str())
    }

    /// Returns the query string (without leading `?`), or `None` if empty
    fn query_string(&self) -> Option<String> {
        if self.query_params.is_empty() {
            None
        } else {
            let qs = self
                .query_params
                .iter()
                .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(qs)
        }
    }

    #[allow(dead_code)]
    fn subdomain(&self) -> Option<&str> {
        self.subdomain.as_deref()
    }
}

// --

//
// HTTP Response Helpers
//

/// Percent-encodes an asset name for use as a URI path.
///
/// `/` and `+` are not percent-encoded for readability since they're common in
/// asset names.
///
/// NOTE: `:` is always encoded which is required for relative references
/// whose first segment would otherwise be parsed as a scheme.
fn encode_asset_path(asset_name: &str) -> String {
    urlencoding::encode(asset_name)
        .to_string()
        .replace("%2F", "/")
        .replace("%2B", "+")
}

fn encode_asset_fragment(asset_name: &str) -> String {
    encode_asset_path(asset_name)
}

struct HttpResponse {
    status: u16,
    status_text: &'static str,
    content_type: String,
    body: Vec<u8>,
    set_cookie: Option<String>,
    additional_headers: Vec<(String, String)>,
}

impl HttpResponse {
    fn ok(body: Vec<u8>, content_type: &str) -> Self {
        Self {
            status: 200,
            status_text: "OK",
            content_type: content_type.to_string(),
            body,
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn no_content() -> Self {
        Self {
            status: 204,
            status_text: "No Content",
            content_type: "text/plain".into(),
            body: Vec::new(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn redirect_temp(location: &str) -> Self {
        Self {
            status: 302,
            status_text: "Found",
            content_type: "text/plain".into(),
            body: Vec::new(),
            set_cookie: None,
            additional_headers: vec![("Location".to_string(), location.to_string())],
        }
    }

    fn not_found() -> Self {
        Self {
            status: 404,
            status_text: "Not Found",
            content_type: "text/plain".into(),
            body: b"Not Found".to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn unauthorized() -> Self {
        Self {
            status: 401,
            status_text: "Unauthorized",
            content_type: "text/plain".into(),
            body: b"Unauthorized".to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn forbidden() -> Self {
        Self {
            status: 403,
            status_text: "Forbidden",
            content_type: "text/plain".into(),
            body: b"Forbidden".to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn too_many_requests() -> Self {
        Self {
            status: 429,
            status_text: "Too Many Requests",
            content_type: "text/plain".into(),
            body: b"Rate limit exceeded".to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn bad_request(msg: &str) -> Self {
        Self {
            status: 400,
            status_text: "Bad Request",
            content_type: "text/plain".into(),
            body: msg.as_bytes().to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn internal_error(msg: &str) -> Self {
        Self {
            status: 500,
            status_text: "Internal Server Error",
            content_type: "text/plain".into(),
            body: msg.as_bytes().to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn teapot(msg: &str) -> Self {
        Self {
            status: 418,
            status_text: "I'm a teapot",
            content_type: "text/plain".into(),
            body: msg.as_bytes().to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn payload_too_large(msg: &str) -> Self {
        Self {
            status: 413,
            status_text: "Payload Too Large",
            content_type: "text/plain".into(),
            body: msg.as_bytes().to_vec(),
            set_cookie: None,
            additional_headers: Vec::new(),
        }
    }

    fn with_cookie(mut self, cookie: String) -> Self {
        self.set_cookie = Some(cookie);
        self
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.additional_headers
            .push((name.to_string(), value.to_string()));
        self
    }

    fn auth_cookie(
        username: Option<&str>,
        service_name: &str,
        public_origin: &PublicOrigin,
        token: &str,
    ) -> String {
        // `Secure` is not set for localhost because it's plain http.
        format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict{}",
            auth_cookie_name(service_name, username, public_origin),
            token,
            if public_origin.is_public() {
                "; Secure"
            } else {
                ""
            }
        )
    }

    fn has_content_length_header(&self) -> bool {
        self.additional_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    }

    /// Converts into a response for a HEAD request.
    ///
    /// If a body was set, it's dropped. This isn't relevant for asset fetching
    /// since the body is never fetched (perf optimization). But, for error
    /// responses, there is a body as well as for vite proxying.
    fn into_head(mut self) -> Self {
        if !self.has_content_length_header() {
            let len = self.body.len();
            self = self.with_header("Content-Length", &len.to_string());
        }
        self.body = Vec::new();
        self
    }

    async fn write_to(self, stream: &mut tokio::net::TcpStream) -> std::io::Result<()> {
        let cookie_header = match &self.set_cookie {
            Some(cookie) => format!("Set-Cookie: {}\r\n", cookie),
            None => String::new(),
        };

        let additional_headers: String = self
            .additional_headers
            .iter()
            .map(|(name, value)| format!("{}: {}\r\n", name, value))
            .collect();

        // An explicit Content-Length is only valid for responses to HEAD that
        // do not return a body. NOTE: Some responses to HEAD do have a body
        // set but it should not have Content-Length set and body will be
        // dropped.
        let content_length_header = if self.has_content_length_header() {
            if !self.body.is_empty() {
                return Err(std::io::Error::other(format!(
                    "explicit Content-Length set on response with {}-byte body",
                    self.body.len()
                )));
            }
            String::new()
        } else {
            format!("Content-Length: {}\r\n", self.body.len())
        };

        let response = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\n{}{}{}Connection: close\r\n\r\n",
            self.status,
            self.status_text,
            self.content_type,
            content_length_header,
            cookie_header,
            additional_headers,
        );
        stream.write_all(response.as_bytes()).await?;
        stream.write_all(&self.body).await?;
        stream.flush().await?;
        Ok(())
    }
}

// --

pub struct ViteProxy {
    pub host: String,
    pub asset_prefix: String,
}

pub const GATEWAY_BASE_PORT: u16 = 1339;

const GATEWAY_PORTS: std::ops::RangeInclusive<u16> = GATEWAY_BASE_PORT..=GATEWAY_BASE_PORT + 99;
const PERM_GATE_PORT_OFFSET: u16 = 100;

/// Binds to the first free loopback port.
async fn bind_first_free(ports: impl Iterator<Item = u16>) -> std::io::Result<TcpListener> {
    for port in ports {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            return Ok(listener);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "no free gateway port",
    ))
}

/// Launches a gateway server.
///
/// The gateway server is a bit more complex than a single server. Two separate
/// listeners are launched on differenrt ports each capable of responding to
/// HTTP and websocket requests independently. The first listener serves as the
/// primary gateway serving the asset-app. The second listener serves as a
/// permission-gate and handles requests specifically for changing an app's
/// permissions.
///
/// # Arguments
///
/// * `asset_blob_cache` - A cache for asset blobs.
/// * `asset_keyring` - A keyring for asset encryption keys.
/// * `api_client` - The API client to use for requests.
/// * `username` - The username of the user launching the gateway.
/// * `update_asset_tx` - A channel for sending asset update messages.
/// * `auth_token` - Set the auth token explicitly rather than randomly
///   generating one.
/// * `vite_proxy` - When set, where GET requests whose asset path begins with
///   `asset_prefix` are proxied to instead of being served from the asset API.
///   Vite websocket requests are also proxied.
/// * `gateway_host` - Determines the origins that browsers use to reach the
///   gateway and perm-gate. All other origins & hosts are rejected.
///
/// # Returns
///
/// Ok((gateway addr, perm-server addr, clients, cancellation token, auth
/// token, gateway launch tokens, perm-gate launch tokens))
pub async fn launch_gateway(
    io: &Io,
    config_path_override: Option<&str>,
    repl_remote: crate::repl_remote::ReplRemote,
    db: Arc<Mutex<rusqlite::Connection>>,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: HaiClient,
    cmd_filters: Vec<crate::cmd_registry::Filter>,
    username: Option<&str>,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    auth_token: Option<&str>,
    service_name: &str,
    vite_proxy: Option<ViteProxy>,
    gateway_host: &GatewayHost,
) -> std::io::Result<(
    SocketAddr,
    SocketAddr,
    Clients,
    CancellationToken,
    String,
    LaunchTokens,
    LaunchTokens,
)> {
    // Set process-wide API limiter to limit gateway traffic (HTTP & websocket
    // routes) to the API. Otherwise, asset-apps have a tendency to overwhelm
    // the API with requests and trigger 429s which they don't handle
    // gracefully.
    let api_client = api_client.with_limiter(crate::api::limiter::gateway_limiter());

    // Generate a random authentication token
    let token = auth_token.map_or_else(generate_token, |t| t.to_string());

    // Main gateway listener
    let listener = bind_first_free(GATEWAY_PORTS).await?;
    let local_addr = listener.local_addr()?;

    // Permissions server on separate port (different origin!)
    // Prefer the port that's paired with the gateway's (e.g. 1339 -> 1439).
    let perm_listener = bind_first_free(
        (local_addr.port()..=*GATEWAY_PORTS.end())
            .chain(*GATEWAY_PORTS.start()..local_addr.port())
            .map(|port| port + PERM_GATE_PORT_OFFSET),
    )
    .await?;
    let perm_addr = perm_listener.local_addr()?;

    let public_origin = gateway_host.origin(service_name, local_addr.port());
    let perm_gate_origin = gateway_host.origin(PERM_GATE_SERVICE_NAME, perm_addr.port());

    infoln!(
        io,
        "Gateway listening on {} (HTTP + WebSocket)",
        public_origin.mk_url("")
    );
    if public_origin.is_public() {
        infoln!(
            io,
            "Reverse proxy must route to 127.0.0.1:{} (gateway) and 127.0.0.1:{} (perm-gate)",
            local_addr.port(),
            perm_addr.port()
        );
    }
    infoln!(io, "Token: {}", token);
    let perm_gate_source = PermGateSource::from_env();
    infoln!(
        io,
        "Perm-gate on {} (source: {})",
        perm_gate_origin.mk_url(""),
        perm_gate_source.as_str()
    );

    let clients: Clients = Arc::new(Mutex::new(std::collections::HashMap::new()));

    let maybe_slash = if service_name.ends_with("/") { "" } else { "/" };
    let app_folder_prefix = if service_name.starts_with("/") {
        format!(".app{}{}", service_name, maybe_slash)
    } else {
        format!(".app/p/{}{}", service_name, maybe_slash)
    };

    let default_perms = vec![
        // Default read access to all public assets.
        PermCtx {
            perm: Perm::PublicAsset {
                perm: AssetPerm {
                    read: true,
                    write: false,
                },
                prefix_perm: AssetPrefixPerm {
                    create: false,
                    list: true,
                },
            },
            lifetime: PermLifetime::Default,
        },
        // Default access to the asset-app for cases where the app is a single
        // asset rather than a folder.
        PermCtx {
            perm: Perm::AssetName {
                name: service_name.to_string(),
                perm: {
                    AssetPerm {
                        read: true,
                        write: true,
                    }
                },
            },
            lifetime: PermLifetime::Default,
        },
        // Default access to the asset-app's folder. NOTE: The asset-app may be
        // in a location without write access. The gateway allows the write
        // attempt which the API may reject.
        PermCtx {
            perm: Perm::AssetPrefix {
                prefix: format!("{}{}", service_name, maybe_slash),
                perm: AssetPerm {
                    read: true,
                    write: true,
                },
                prefix_perm: AssetPrefixPerm {
                    create: true,
                    list: true,
                },
            },
            lifetime: PermLifetime::Default,
        },
        // Default r/w access to an app folder in private assets so that all
        // apps have a baseline place to store configs.
        PermCtx {
            perm: Perm::AssetPrefix {
                prefix: app_folder_prefix,
                perm: AssetPerm {
                    read: true,
                    write: true,
                },
                prefix_perm: AssetPrefixPerm {
                    create: true,
                    list: true,
                },
            },
            lifetime: PermLifetime::Default,
        },
    ];
    // Special case hai-app which is a pseudo app.
    // App prefix expected to be empty.
    let default_perms = if service_name == "/hai/app/hai-app" {
        default_perms
            .into_iter()
            .chain([PermCtx {
                perm: Perm::Everything,
                lifetime: PermLifetime::Default,
            }])
            .collect()
    } else {
        default_perms
    };

    let perms_nolock = if let Some(username) = username {
        let mut loaded_perms =
            crate::db::load_gateway_perms(&*db.lock().await, username, service_name)
                .into_iter()
                .map(|perm| PermCtx {
                    perm,
                    lifetime: PermLifetime::UntilRevoked,
                })
                .collect::<Vec<_>>();
        for default_perm in default_perms {
            if loaded_perms
                .iter()
                .filter(|p| p.perm == default_perm.perm)
                .count()
                == 0
            {
                loaded_perms.push(default_perm.clone());
            }
        }
        loaded_perms
    } else {
        default_perms
    };
    let perm_ctxs: PermCtxs = Arc::new(Mutex::new(perms_nolock));

    let cancel_token = CancellationToken::new();

    let perm_request_map: PermRequestMap = Arc::new(Mutex::new(HashMap::new()));
    let asset_app_open_tokens: AssetAppOpenTokenMap = Arc::new(Mutex::new(HashMap::new()));
    let launch_tokens = LaunchTokens::new(public_origin.clone());
    let perm_gate_launch_tokens = LaunchTokens::new(perm_gate_origin.clone());
    let username_owned = username.map(|s| s.to_string());
    let config_path_override_owned = config_path_override.map(|s| s.to_string());

    // Primary gateway: serves the asset-app.
    spawn_accept_loop(
        listener,
        cancel_token.child_token(),
        ListenerCtx {
            io: io.clone(),
            config_path_override: config_path_override_owned.clone(),
            db: db.clone(),
            public_origin,
            perm_gate_origin: perm_gate_origin.clone(),
            token: token.clone(),
            asset_blob_cache: asset_blob_cache.clone(),
            asset_keyring: asset_keyring.clone(),
            api_client: api_client.clone(),
            cmd_filters: cmd_filters.clone(),
            clients: clients.clone(),
            perm_ctxs: perm_ctxs.clone(),
            perm_request_map: perm_request_map.clone(),
            kernel_map: Arc::new(Mutex::new(HashMap::new())),
            username: username_owned.clone(),
            service_name: service_name.to_string(),
            update_asset_tx: update_asset_tx.clone(),
            next_client_id: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            launch_tokens: launch_tokens.clone(),
            vite_proxy: Arc::new(vite_proxy),
            mode: Arc::new(GatewayMode::App {
                perm_gate_launch_tokens: perm_gate_launch_tokens.clone(),
            }),
            asset_app_open_tokens: asset_app_open_tokens.clone(),
        },
    );

    // The perm-gate: a second gateway on a separate origin (port) that serves
    // the perm-gate asset-app. It's distinct from the primary gateway in two
    // ways: 1. It has extra privileges to manage the asset-app's perms; 2. It
    // serves the `perm-gate` asset-app.
    spawn_accept_loop(
        perm_listener,
        cancel_token.child_token(),
        ListenerCtx {
            io: io.clone(),
            config_path_override: config_path_override_owned,
            db: db.clone(),
            public_origin: perm_gate_origin.clone(),
            perm_gate_origin,
            token: generate_token(),
            asset_blob_cache: asset_blob_cache.clone(),
            asset_keyring: asset_keyring.clone(),
            api_client: api_client.clone(),
            cmd_filters: vec![],
            clients: Arc::new(Mutex::new(HashMap::new())),
            perm_ctxs: Arc::new(Mutex::new(perm_gate_default_perms())),
            // The perm-gate cannot request perms for itself
            perm_request_map: Arc::new(Mutex::new(HashMap::new())),
            kernel_map: Arc::new(Mutex::new(HashMap::new())),
            username: username_owned,
            service_name: PERM_GATE_SERVICE_NAME.to_string(),
            update_asset_tx: update_asset_tx.clone(),
            next_client_id: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            launch_tokens: perm_gate_launch_tokens.clone(),
            vite_proxy: Arc::new(None),
            mode: Arc::new(GatewayMode::PermGate(PermGateCtx {
                repl_remote,
                target_service_name: service_name.to_string(),
                target_perm_ctxs: perm_ctxs.clone(),
                target_perm_request_map: perm_request_map.clone(),
                target_clients: clients.clone(),
                source: perm_gate_source,
            })),
            asset_app_open_tokens: asset_app_open_tokens.clone(),
        },
    );

    Ok((
        local_addr,
        perm_addr,
        clients,
        cancel_token,
        token,
        launch_tokens,
        perm_gate_launch_tokens,
    ))
}

#[derive(Clone)]
struct ListenerCtx {
    io: Io,
    config_path_override: Option<String>,
    db: Arc<Mutex<rusqlite::Connection>>,
    public_origin: PublicOrigin,
    perm_gate_origin: PublicOrigin,
    token: String,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: HaiClient,
    cmd_filters: Vec<crate::cmd_registry::Filter>,
    clients: Clients,
    perm_ctxs: PermCtxs,
    perm_request_map: PermRequestMap,
    kernel_map: KernelMap,
    username: Option<String>,
    service_name: String,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    next_client_id: Arc<std::sync::atomic::AtomicU64>,
    launch_tokens: LaunchTokens,
    vite_proxy: Arc<Option<ViteProxy>>,
    mode: Arc<GatewayMode>,
    asset_app_open_tokens: AssetAppOpenTokenMap,
}

fn spawn_accept_loop(listener: TcpListener, cancel: CancellationToken, ctx: ListenerCtx) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    ctx.clients.lock().await.clear();
                    break;
                }
                accept_result = listener.accept() => {
                    let (stream, peer_addr) = match accept_result {
                        Ok(pair) => pair,
                        Err(e) => {
                            errorln!(ctx.io, "Accept error: {:?}", e);
                            continue;
                        }
                    };
                    // All connections are going through loopback so it's
                    // likely unnecessary to disable Nagle's alg (buffering
                    // when TCP ack is delayed), but do it anyway.
                    let _ = stream.set_nodelay(true);
                    let ctx = ctx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(
                            &ctx.io,
                            ctx.config_path_override.as_deref(),
                            ctx.db.clone(),
                            stream,
                            ctx.public_origin.clone(),
                            ctx.perm_gate_origin.clone(),
                            &ctx.token,
                            ctx.asset_blob_cache.clone(),
                            ctx.asset_keyring.clone(),
                            ctx.api_client.clone(),
                            &ctx.cmd_filters.iter().collect::<Vec<_>>(),
                            ctx.clients.clone(),
                            ctx.perm_ctxs.clone(),
                            ctx.perm_request_map.clone(),
                            ctx.kernel_map.clone(),
                            ctx.username.as_deref(),
                            &ctx.service_name,
                            ctx.update_asset_tx.clone(),
                            ctx.next_client_id.clone(),
                            ctx.launch_tokens.clone(),
                            ctx.vite_proxy.clone(),
                            ctx.mode.clone(),
                            ctx.asset_app_open_tokens.clone(),
                        ).await {
                            errorln!(ctx.io, "Connection error from {}: {:?}", peer_addr, e);
                        }
                    });
                }
            }
        }
    });
}

// Handles both HTTP and WebSocket connections, dispatching to the appropriate
// handler based on the initial request.
async fn handle_connection(
    io: &Io,
    config_path_override: Option<&str>,
    db: Arc<Mutex<rusqlite::Connection>>,
    stream: tokio::net::TcpStream,
    public_origin: PublicOrigin,
    perm_gate_origin: PublicOrigin,
    token: &str,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: HaiClient,
    cmd_filters: &[&crate::cmd_registry::Filter],
    clients: Clients,
    perm_ctxs: PermCtxs,
    perm_request_map: PermRequestMap,
    kernel_map: KernelMap,
    username: Option<&str>,
    service_name: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    next_client_id: Arc<std::sync::atomic::AtomicU64>,
    launch_tokens: LaunchTokens,
    vite_proxy: Arc<Option<ViteProxy>>,
    mode: Arc<GatewayMode>,
    asset_app_open_tokens: AssetAppOpenTokenMap,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Peek at the first bytes (do not consume) to read the HTTP request line
    // and headers without consuming them permanently
    let mut peek_buf = vec![0u8; 4096];
    let n = stream.peek(&mut peek_buf).await?;
    if n == 0 {
        return Ok(());
    }

    let peek_str = String::from_utf8_lossy(&peek_buf[..n]);

    // Check if this is a WebSocket upgrade request. Crude method, verified
    // works with with wscat & chrome, but may need a proper parser eventually.
    let is_websocket = peek_str.contains("Upgrade: websocket")
        || peek_str.contains("Upgrade: Websocket")
        || peek_str.contains("upgrade: websocket");

    if is_websocket {
        // Check if this is a Vite HMR connection that should be proxied
        let is_vite_hmr = vite_proxy.is_some()
            && (peek_str.contains("Sec-WebSocket-Protocol: vite-hmr")
                || peek_str.contains("sec-websocket-protocol: vite-hmr"));
        if is_vite_hmr {
            return handle_vite_websocket_proxy(&io.out, stream, &vite_proxy).await;
        }
        // Handle as WebSocket
        handle_websocket_connection(
            io,
            config_path_override,
            db,
            stream,
            &public_origin,
            &perm_gate_origin,
            token,
            api_client,
            asset_blob_cache,
            asset_keyring,
            cmd_filters,
            clients,
            perm_ctxs,
            perm_request_map,
            kernel_map,
            username,
            service_name,
            update_asset_tx,
            next_client_id,
            &mode,
            &asset_app_open_tokens,
        )
        .await
    } else {
        // Handle as HTTP
        handle_http_connection(
            io,
            stream,
            &public_origin,
            token,
            api_client,
            asset_blob_cache,
            asset_keyring,
            perm_ctxs,
            username,
            service_name,
            update_asset_tx,
            launch_tokens,
            vite_proxy,
            &mode,
            &asset_app_open_tokens,
        )
        .await
    }
}

async fn handle_vite_websocket_proxy(
    out: &Out,
    mut client_stream: tokio::net::TcpStream,
    vite_proxy: &Arc<Option<ViteProxy>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let vite_host = match vite_proxy.as_ref() {
        Some(proxy) => proxy.host.clone(),
        None => return Ok(()),
    };

    if out.is_terminal() {
        infoln!(
            out,
            "Proxying WebSocket connection to Vite dev server at {}",
            vite_host
        );
    }
    tracing::info!(
        "Proxying WebSocket connection to Vite dev server at {}",
        vite_host
    );

    // Connect to Vite dev server
    let mut vite_stream = tokio::net::TcpStream::connect(vite_host).await?;

    // Just pump bytes in both directions.
    // The upgrade request is still in client_stream's buffer (we peeked,
    // didn't consume), so it flows through to Vite naturally, and Vite's 101
    // response flows back.
    tokio::io::copy_bidirectional(&mut client_stream, &mut vite_stream).await?;

    Ok(())
}

/// Relays messages between a client and a kernel.
///
/// The kernel does its own token authentication (first message from client).
async fn proxy_websocket_to_kernel(
    client_ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    kernel_port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (kernel_ws, _) =
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}", kernel_port)).await?;
    let (client_sink, client_stream) = client_ws.split();
    let (kernel_sink, kernel_stream) = kernel_ws.split();
    // Errors are ordinary disconnects.
    tokio::select! {
        _ = client_stream.forward(kernel_sink) => {}
        _ = kernel_stream.forward(client_sink) => {}
    }
    Ok(())
}

async fn handle_websocket_connection(
    io: &Io,
    config_path_override: Option<&str>,
    db: Arc<Mutex<rusqlite::Connection>>,
    stream: tokio::net::TcpStream,
    public_origin: &PublicOrigin,
    perm_gate_origin: &PublicOrigin,
    token: &str,
    api_client: HaiClient,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    cmd_filters: &[&crate::cmd_registry::Filter],
    clients: Clients,
    perm_ctxs: PermCtxs,
    perm_request_map: PermRequestMap,
    kernel_map: KernelMap,
    username: Option<&str>,
    service_name: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    next_client_id: Arc<std::sync::atomic::AtomicU64>,
    mode: &GatewayMode,
    asset_app_open_tokens: &AssetAppOpenTokenMap,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cookie_name = auth_cookie_name(service_name, username, public_origin);

    let mut cookie_auth_valid = false;
    let mut proxy_kernel_id: Option<String> = None;

    let callback = |req: &server::Request,
                    resp: server::Response|
     -> Result<server::Response, server::ErrorResponse> {
        let origin = req
            .headers()
            .get(http::header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        match origin {
            Some(o) if is_allowed_origin(public_origin, o) => {
                // Allow connections from the same origin (localhost)
            }
            None => {
                // Make it easier for non-browser clients to connect
            }
            _ => {
                let mut err = server::ErrorResponse::new(Some("Forbidden origin".into()));
                *err.status_mut() = http::StatusCode::FORBIDDEN;
                return Err(err);
            }
        }

        let host = req
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok());
        match host {
            Some(h) if is_allowed_host(public_origin, h) => {
                // Allow connections to the correct host
            }
            _ => {
                let mut err = server::ErrorResponse::new(Some("Forbidden host".into()));
                *err.status_mut() = http::StatusCode::FORBIDDEN;
                return Err(err);
            }
        }

        // Check valid cookie
        cookie_auth_valid = req
            .headers()
            .get_all(http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(';'))
            .filter_map(|kv| kv.trim().split_once('='))
            .any(|(k, v)| k == cookie_name && v == token);

        // Special case: auth connection intended to proxy to kernel.
        if let Some(kernel_id) = req.uri().path().strip_prefix(KERNEL_PATH_PREFIX) {
            // Only the cookie is accepted to auth with the gateway because the
            // first message over the websocket will be an auth message for the
            // kernel (not the gateway).
            if !cookie_auth_valid {
                let mut err = server::ErrorResponse::new(Some("Unauthorized".into()));
                *err.status_mut() = http::StatusCode::UNAUTHORIZED;
                return Err(err);
            }
            proxy_kernel_id = Some(kernel_id.to_string());
        }

        Ok(resp)
    };

    let mut ws_stream = match accept_hdr_async(stream, callback).await {
        Ok(ws) => ws,
        Err(e) => {
            if io.is_terminal() {
                errorln!(io, "WebSocket handshake error: {:?}", e);
            }
            tracing::debug!("WebSocket handshake error: {:?}", e);
            return Ok(());
        }
    };

    // Special case: proxy to kernel
    if let Some(kernel_id) = proxy_kernel_id {
        let kernel_port = if check_access_async(&perm_ctxs, &AccessRequest::Kernel)
            .await
            .is_ok()
        {
            kernel_map.lock().await.get(&kernel_id).map(|h| h.port)
        } else {
            None
        };
        let Some(kernel_port) = kernel_port else {
            let _ = ws_stream.close(None).await;
            return Ok(());
        };
        return proxy_websocket_to_kernel(ws_stream, kernel_port).await;
    }

    if !cookie_auth_valid {
        //
        // If not pre-authenticated via cookie, first message must be an auth message
        //
        match tokio::time::timeout(std::time::Duration::from_secs(10), ws_stream.next()).await {
            Ok(Some(Ok(Message::Text(msg)))) => {
                let auth_msg: ClientMessageAuthRequest = match serde_json::from_str(&msg) {
                    Ok(m) => m,
                    Err(_e) => {
                        let _ = ws_stream
                            .send(Message::Text(Utf8Bytes::from(
                                &serde_json::to_string(&ClientMessageAuthResponse::BadRequest)
                                    .unwrap(),
                            )))
                            .await;
                        let _ = ws_stream.close(None).await;
                        return Ok(());
                    }
                };
                if auth_msg.token != Some(token.to_string()) {
                    let _ = ws_stream
                        .send(Message::Text(Utf8Bytes::from(
                            &serde_json::to_string(&ClientMessageAuthResponse::BadToken).unwrap(),
                        )))
                        .await;
                    let _ = ws_stream.close(None).await;
                    return Ok(());
                }
            }
            _ => {
                let _ = ws_stream
                    .send(Message::Text(Utf8Bytes::from(
                        &serde_json::to_string(&ClientMessageAuthResponse::BadRequest).unwrap(),
                    )))
                    .await;
                let _ = ws_stream.close(None).await;
                return Ok(());
            }
        }
    }

    // Client is authenticated, create channel and add to clients list
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Message>();

    let client_id = next_client_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    clients.lock().await.insert(client_id, tx.clone());

    let (mut ws_sink, mut ws_stream) = ws_stream.split();

    // Track in-flight request handlers for this client as multiple requests
    // can be processed concurrently.
    let mut in_flight = futures_util::stream::FuturesUnordered::new();
    const MAX_IN_FLIGHT_PER_CLIENT: usize = 64;

    let api_client = &api_client;
    let username = username.as_deref();

    // Send acknowledgment that auth succeeded
    let _ = ws_sink
        .send(Message::Text(Utf8Bytes::from(
            &serde_json::to_string(&ClientMessageAuthResponse::Ok {
                version: env!("CARGO_PKG_VERSION").into(),
                // If set, append /<route> to the URL
                base_api_url: std::env::var("HAI_BASE_API_URL").ok(),
                // If set, replace <username> in the URL with the actual
                // username. Then, append the asset path to form the full
                // public URL including the prefix `/`.
                base_pub_url: std::env::var("HAI_BASE_PUB_URL").ok(),
            })
            .unwrap(),
        )))
        .await;

    // Ping interval to keep connection alive
    let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(30));
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            // Periodic ping to keep connection alive
            _ = ping_interval.tick() => {
                if ws_sink.send(Message::Ping(Bytes::from_static(b"ping"))).await.is_err() {
                    break;
                }
            }
            // Messages from the server to send to this client
            Some(msg) = rx.recv() => {
                if ws_sink.send(msg).await.is_err() {
                    break;
                }
            }
            // This continues running the `handle_client_message` future/handler.
            Some(()) = in_flight.next(), if !in_flight.is_empty() => {}
            // The strategy for dealing with too many incoming messages is to
            // stop reading from ws_stream if too many requests are in-flight.
            // This applies TCP backpressure.
            msg_option = ws_stream.next(), if in_flight.len() < MAX_IN_FLIGHT_PER_CLIENT => {
                match msg_option {
                    Some(Ok(Message::Text(msg))) => {
                        let db = db.clone();
                        let asset_blob_cache = asset_blob_cache.clone();
                        let asset_keyring = asset_keyring.clone();
                        let perm_ctxs = perm_ctxs.clone();
                        let perm_request_map = perm_request_map.clone();
                        let kernel_map = kernel_map.clone();
                        let update_asset_tx = update_asset_tx.clone();
                        let mut handler_sink = WsSink { tx: tx.clone() };
                        in_flight.push(async move {
                            handle_client_message(
                                io,
                                config_path_override,
                                db,
                                public_origin,
                                perm_gate_origin,
                                asset_blob_cache,
                                asset_keyring,
                                api_client,
                                cmd_filters,
                                perm_ctxs,
                                perm_request_map,
                                kernel_map,
                                username,
                                update_asset_tx,
                                mode,
                                asset_app_open_tokens,
                                &mut handler_sink,
                                &msg).await;
                        });
                    }
                    Some(Ok(Message::Binary(_data))) => {
                        // No-op binary data for now as it's unexpected
                    }
                    Some(Ok(Message::Close(_))) => {
                        // Client closed connection gracefully
                        break;
                    }
                    Some(Ok(Message::Ping(data))) => {
                        let _ = ws_sink.send(Message::Pong(data)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {
                        // Pong received, connection is alive
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        // Don't log ResetWithoutClosingHandshake as error - it's common
                        match &e {
                            tokio_tungstenite::tungstenite::Error::Protocol(
                                tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
                            ) => {
                                // Client connection reset
                            }
                            _ => {
                                // Client websocket error
                            }
                        }
                        break;
                    }
                    None => {
                        // Stream ended
                        break;
                    }
                }
            }
        }
    }

    // Remove client from list on disconnect
    clients.lock().await.remove(&client_id);

    // At this point, websocket connection is closed, so clean up and finish
    // in-flight requests.
    drop(rx);
    drop(tx);
    while in_flight.next().await.is_some() {}

    Ok(())
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientMessageAuthRequest {
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
pub enum ClientMessageAuthResponse {
    Ok {
        version: String,
        base_api_url: Option<String>,
        base_pub_url: Option<String>,
    },
    BadToken,
    BadRequest,
}

// --

async fn handle_http_connection(
    io: &Io,
    mut stream: tokio::net::TcpStream,
    public_origin: &PublicOrigin,
    token: &str,
    api_client: HaiClient,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    perm_ctxs: PermCtxs,
    username: Option<&str>,
    service_name: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    launch_tokens: LaunchTokens,
    vite_proxy: Arc<Option<ViteProxy>>,
    mode: &GatewayMode,
    asset_app_open_tokens: &AssetAppOpenTokenMap,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf_reader = BufReader::new(&mut stream);

    // Parse the HTTP request
    let mut request = match HttpRequest::parse(&mut buf_reader, "localhost").await {
        Some(req) => req,
        None => return Ok(()),
    };

    // Unauthenticated requests are rejected by the handler without their body
    // ever being buffered.
    if is_authenticated(&request, public_origin, token, username, service_name)
        && request.read_body(&mut buf_reader).await.is_none()
    {
        return Ok(());
    }

    // Handle the HTTP request
    let response = handle_http_request(
        io,
        &request,
        &public_origin,
        &token,
        asset_blob_cache,
        asset_keyring,
        &api_client,
        perm_ctxs,
        username,
        service_name,
        update_asset_tx,
        launch_tokens,
        vite_proxy,
        mode,
        asset_app_open_tokens,
    )
    .await;

    let response = if request.method == "HEAD" {
        response.into_head()
    } else {
        response
    };
    response.write_to(&mut stream).await?;

    Ok(())
}

// -- HTTP request handler --

/// Builds the redirect target for a request to an asset-folder that will
/// forward to `<path>/` to serve the `folder_index` asset.
///
/// Uses the original (still URL-encoded) request path so that prefixes like
/// `/~/` for private assets are preserved.
///
/// # Returns
///
/// Always an absolute path.
fn folder_redirect_location(request_path: &str) -> String {
    let split_at = request_path.find(['?', '#']).unwrap_or(request_path.len());
    let (path, rest) = request_path.split_at(split_at);
    format!("{}/{}", path, rest)
}

/// Checks token from multiple sources: cookie, bearer token, query param
fn is_authenticated(
    request: &HttpRequest,
    public_origin: &PublicOrigin,
    expected_token: &str,
    username: Option<&str>,
    service_name: &str,
) -> bool {
    request
        .cookie(&auth_cookie_name(service_name, username, public_origin))
        .or_else(|| request.bearer_token())
        .or_else(|| request.query_param("token"))
        .is_some_and(|token| token == expected_token)
}

async fn handle_http_request(
    io: &Io,
    request: &HttpRequest,
    public_origin: &PublicOrigin,
    expected_token: &str,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    perm_ctxs: PermCtxs,
    username: Option<&str>,
    service_name: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    launch_tokens: LaunchTokens,
    vite_proxy: Arc<Option<ViteProxy>>,
    mode: &GatewayMode,
    asset_app_open_tokens: &AssetAppOpenTokenMap,
) -> HttpResponse {
    // Check if origin is allowed for CORS
    let origin = request.header("Origin");

    let allowed_origin = origin.and_then(|o| {
        if is_allowed_origin(public_origin, o) {
            Some(o.to_string())
        } else {
            None
        }
    });

    // Handle OPTIONS preflight request
    if request.method.as_str() == "OPTIONS" {
        return build_cors_preflight_response(allowed_origin.as_deref());
    }

    if let Some(origin) = origin
        && !is_allowed_origin(public_origin, origin)
    {
        return HttpResponse::forbidden();
    }

    let host_allowed = match request.header("Host") {
        // Check if the Host header matches the expected public origin.
        Some(host) => is_allowed_host(public_origin, host),
        // If there isn't a host header, then it's okay to be a local
        // non-browser client. However, even a non-browser client should have a
        // host header if behind the reverse proxy.
        None => !public_origin.is_public(),
    };
    if !host_allowed {
        return HttpResponse::forbidden();
    }

    // Perm-gate: `/open` is navigated to from other asset-apps, so it's
    // authorized by its own open-token rather than the gateway auth token.
    if let GatewayMode::PermGate(pg_ctx) = mode
        && request.path == "/open"
    {
        return with_perm_gate_security_headers(
            handle_perm_gate_open(request, pg_ctx, asset_app_open_tokens).await,
        );
    }

    if request.path == LAUNCH_PATH {
        return match mode {
            GatewayMode::App { .. } => handle_launch(
                request,
                public_origin,
                expected_token,
                username,
                service_name,
                &launch_tokens,
                &crate::feature::asset_app::get_asset_app_url(public_origin, service_name),
            ),
            GatewayMode::PermGate(_) => with_perm_gate_security_headers(handle_launch(
                request,
                public_origin,
                expected_token,
                username,
                service_name,
                &launch_tokens,
                &public_origin.mk_url(PERM_GATE_ASSET_PREFIX),
            )),
        };
    }

    // Parse optional query params
    let rev_id: Option<String> = request.query_param("rev_id").map(|s| s.to_string());
    let conflict_policy: Option<String> = request
        .query_param("conflict_policy")
        .map(|s| s.to_string());
    let metadata_ref: bool = request
        .query_param("metadata")
        .map(|v| v == "1")
        .unwrap_or(false);
    let is_push: bool = request
        .query_param("push")
        .map(|v| v == "1")
        .unwrap_or(false);

    if !is_authenticated(
        request,
        public_origin,
        expected_token,
        username,
        service_name,
    ) {
        return HttpResponse::unauthorized();
    }

    // /~/ is the prefix for a user's private asset pool.
    let path = {
        let p = request.path.strip_prefix("/~/").unwrap_or(&request.path);
        let mut end = p.len();
        if let Some(i) = p.find('?') {
            end = std::cmp::min(end, i);
        }
        if let Some(i) = p.find('#') {
            end = std::cmp::min(end, i);
        }
        &p[..end]
    };

    // URL decode the path
    let asset_name = match urlencoding::decode(path) {
        Ok(decoded_path) => match decoded_path.split_once('@') {
            // Vite proxy: no support for data-first format because @ is used
            // in some dependency names (e.g. @vite, @react-refresh)
            Some((_asset_name, asset_app_name)) if vite_proxy.is_none() => {
                asset_app_name.to_string()
            }
            Some(_) | None => {
                // Support entry_id and attachment look ups by ignoring any
                // path construct before the `:`. This is so that relative
                // paths in the browser using the `:` syntax can be used for
                // look ups.
                match decoded_path.find(':') {
                    Some(idx) => decoded_path[idx..].to_string(),
                    None => decoded_path.to_string(),
                }
            }
        },
        Err(_) => return HttpResponse::bad_request("Invalid URL encoding"),
    };

    let mut response = if let GatewayMode::PermGate(pg_ctx) = mode {
        with_perm_gate_security_headers(
            handle_perm_gate_http(
                io,
                request,
                pg_ctx,
                service_name,
                asset_blob_cache,
                asset_keyring,
                api_client,
                perm_ctxs,
                username,
            )
            .await,
        )
    } else {
        match request.method.as_str() {
            "GET" | "HEAD" => {
                if is_push {
                    return HttpResponse::bad_request(
                        "push parameter is not valid for GET/HEAD requests",
                    );
                }
                handle_get(
                    io,
                    &request,
                    service_name,
                    &asset_name,
                    rev_id.as_deref(),
                    metadata_ref,
                    asset_blob_cache,
                    asset_keyring,
                    api_client,
                    perm_ctxs,
                    username,
                    vite_proxy,
                    request.method == "HEAD",
                )
                .await
            }
            "PUT" => {
                if metadata_ref {
                    if is_push {
                        return HttpResponse::bad_request(
                            "push parameter is not valid when metadata=1",
                        );
                    }
                    handle_put_metadata(
                        &io.out,
                        &asset_name,
                        &request.body,
                        asset_blob_cache,
                        asset_keyring,
                        api_client.clone(),
                        perm_ctxs,
                        username,
                    )
                    .await
                } else {
                    handle_put(
                        io,
                        &asset_name,
                        rev_id.as_deref(),
                        conflict_policy.as_deref(),
                        &request.body,
                        is_push,
                        asset_blob_cache,
                        asset_keyring,
                        api_client.clone(),
                        perm_ctxs,
                        username,
                        update_asset_tx,
                    )
                    .await
                }
            }
            _ => HttpResponse::bad_request("Only GET, HEAD, PUT, and OPTIONS supported"),
        }
    };

    // Add CORS headers to actual response if origin is allowed
    if let Some(ref origin) = allowed_origin {
        response = response
            .with_header("Access-Control-Allow-Origin", origin)
            .with_header("Access-Control-Allow-Credentials", "true");
    }

    response
}

/// Handles `LAUNCH_PATH`: exchanges a one-time launch token for the auth cookie
/// and forwards the browser to `landing_url` with the URL fragment intact.
///
/// A browser that already has the cookie is forwarded even if the token has
/// been used so that re-opening a launch URL works.
fn handle_launch(
    request: &HttpRequest,
    public_origin: &PublicOrigin,
    expected_token: &str,
    username: Option<&str>,
    service_name: &str,
    launch_tokens: &LaunchTokens,
    landing_url: &str,
) -> HttpResponse {
    if request.method != "GET" {
        return HttpResponse::bad_request("Only GET supported");
    }
    // Only navigations. Prevents another app's JS from using up the token.
    let sec_fetch_mode = request.header("Sec-Fetch-Mode").unwrap_or_default();
    if request.header("Origin").is_some()
        || (sec_fetch_mode != "navigate" && !sec_fetch_mode.is_empty())
    {
        return HttpResponse::unauthorized();
    }

    let has_cookie = request.cookie(&auth_cookie_name(service_name, username, public_origin))
        == Some(expected_token);
    let token_valid = request
        .query_param("token")
        .is_some_and(|token| launch_tokens.consume(token));
    if !token_valid && !has_cookie {
        let mut resp = HttpResponse::unauthorized();
        resp.body = b"This launch link is invalid, expired, or was already used. \
            Open the app again to get a new one."
            .to_vec();
        return resp;
    }

    // A page is used rather than an HTTP redirect because the cookie is
    // `SameSite=Strict`: if the launch URL was opened from another site, the
    // browser would omit the cookie from the redirected request. A navigation
    // that's initiated by this page is always same-site.
    let landing_url_js = serde_json::to_string(landing_url)
        .expect("Failed to serialize URL")
        .replace('<', "\\u003c");
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Launching</title>\
         <script>location.replace({landing_url_js} + location.hash)</script>"
    );
    let resp = HttpResponse::ok(html.into_bytes(), "text/html; charset=utf-8")
        .with_header("Cache-Control", "no-store")
        .with_header("Referrer-Policy", "no-referrer")
        .with_cookie(HttpResponse::auth_cookie(
            username,
            service_name,
            public_origin,
            expected_token,
        ));
    if has_cookie {
        // Don't wipe the storage of an app that's already open.
        resp
    } else {
        // Storage may be left over from another app that used the same port.
        resp.with_header("Clear-Site-Data", "\"storage\"")
    }
}

/// Like `asset_reader::get_asset_and_metadata_revision`, but if `head_only` is
/// set, only the revision entry is fetched: no asset data or metadata contents
/// are downloaded.
async fn get_asset_and_metadata_revision_with_head_optimization(
    head_only: bool,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    asset_name: &str,
    rev_id: Option<&str>,
    only_fetch_metadata_if_necessary: bool,
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>, asset::AssetRevision), GetRevisionError> {
    if head_only {
        // Perm check handled by gateway router, so skipped here.
        asset_reader::get_asset_revision(api_client, asset_name, rev_id, None)
            .await
            .map(|rev| (None, None, rev))
    } else {
        // Perm check handled by gateway router, so skipped here.
        asset_reader::get_asset_and_metadata_revision(
            asset_blob_cache,
            api_client,
            asset_name,
            rev_id,
            only_fetch_metadata_if_necessary,
            None,
        )
        .await
    }
}

/// Check if the origin is allowed for CORS
fn is_allowed_origin(public_origin: &PublicOrigin, origin: &str) -> bool {
    public_origin.matches_origin(origin)
}

fn is_allowed_host(public_origin: &PublicOrigin, host: &str) -> bool {
    public_origin.matches_host(host)
}

/// Build CORS preflight response
fn build_cors_preflight_response(allowed_origin: Option<&str>) -> HttpResponse {
    match allowed_origin {
        Some(origin) => HttpResponse::no_content()
            .with_header("Access-Control-Allow-Origin", origin)
            .with_header("Access-Control-Allow-Methods", "GET, HEAD, PUT, OPTIONS")
            .with_header(
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization, Range, If-Range",
            )
            .with_header("Access-Control-Allow-Credentials", "true")
            .with_header("Access-Control-Max-Age", "86400"),
        None => HttpResponse::forbidden(),
    }
}

async fn handle_get(
    io: &Io,
    request: &HttpRequest,
    service_name: &str,
    asset_name: &str,
    rev_id: Option<&str>,
    return_metadata: bool,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    perm_ctxs: PermCtxs,
    username: Option<&str>,
    vite_proxy: Arc<Option<ViteProxy>>,
    head_only: bool,
) -> HttpResponse {
    // In dev-mode, proxy GET requests whose asset path matches the configured
    // prefix to the vite dev server rather than serving them from the asset
    // store.
    //
    // Additionally, always proxy vite's internal HMR / dev-client endpoints
    // (e.g. `/@vite/client`, `/@react-refresh`) regardless of the prefix,
    // since these are requested at fixed absolute paths by vite-injected
    // client code and won't share the app's asset prefix.
    if let Some(vite_proxy) = vite_proxy.as_ref() {
        if asset_name.starts_with(&vite_proxy.asset_prefix) {
            return proxy_get_to_vite_dev_server(&io.out, &vite_proxy.host, request).await;
        }
    }

    match gateway_access_perm_for_asset_access_request(&api_client, asset_name, &perm_ctxs, false)
        .await
    {
        Ok(has_perm) => {
            if !has_perm {
                return HttpResponse::forbidden();
            }
        }
        Err((_asset_name, e)) => {
            return asset_get_request_error_to_http_response(e);
        }
    }

    // IMPORTANT SECURITY DETAIL
    // Reject service workers because they can register a hook that lets them
    // persist beyond one asset-app and potentially exploit another asset-app
    // that re-uses the same gateway port.
    //
    // The service worker can even reject a `Clear-Site-Data: storage` header
    // from the gateway which means it can avoid its own removal.
    //
    // This approach was taken because web workers are still desirable and
    // should not be affected by this.
    if request.header("Service-Worker") == Some("script") {
        return HttpResponse::forbidden();
    }

    let is_folder_index_request = asset_name.ends_with('/');
    let asset_name = asset_name.strip_suffix('/').unwrap_or(asset_name);
    let is_pool_request = asset_helper::is_public_asset_pool(asset_name)
        || asset_helper::is_shared_asset_pool(asset_name)
        || asset_helper::is_private_asset_pool(asset_name);

    let (data_contents, md_contents, asset_revision, resolved_name, content_location) = {
        if is_pool_request {
            let pool_index_asset_name = format!("{}/index", asset_name);
            match get_asset_and_metadata_revision_with_head_optimization(
                head_only,
                asset_blob_cache.clone(),
                api_client,
                &pool_index_asset_name,
                rev_id,
                !return_metadata,
            )
            .await
            {
                Ok((data, md, rev)) => {
                    if is_folder_index_request {
                        (
                            data,
                            md,
                            rev,
                            pool_index_asset_name,
                            Some("index".to_string()),
                        )
                    } else {
                        return HttpResponse::redirect_temp(&folder_redirect_location(
                            &request.path,
                        ));
                    }
                }
                Err(_) => {
                    return HttpResponse::not_found();
                }
            }
        } else {
            // Try exact asset first
            match get_asset_and_metadata_revision_with_head_optimization(
                head_only,
                asset_blob_cache.clone(),
                api_client,
                asset_name,
                rev_id,
                !return_metadata,
            )
            .await
            {
                Ok((data, md, rev)) => {
                    if matches!(rev.asset.kind, crate::api::types::asset::AssetKind::Folder)
                        && rev_id.is_none()
                        && !return_metadata
                    {
                        // Check if folder specifies a `folder_index` in its
                        // metadata. Since asset is a folder and
                        // `only_fetch_if_necessary` was set, metadata may not
                        // have been fetched (and needs to be).
                        let md = if let Some(crate::api::types::asset::AssetMetadataInfo {
                            url: Some(metadata_url),
                            hash: Some(metadata_hash),
                            ..
                        }) = rev.metadata.as_ref()
                        {
                            Some(
                                match asset_reader::asset_blob_cache_get_asset_contents(
                                    asset_blob_cache.clone(),
                                    api_client,
                                    metadata_url,
                                    metadata_hash,
                                )
                                .await
                                {
                                    Ok(contents) => contents,
                                    Err(crate::asset_reader::GetAssetError::AccessDenied) => {
                                        return HttpResponse::forbidden();
                                    }
                                    Err(crate::asset_reader::GetAssetError::BadName) => {
                                        return HttpResponse::not_found();
                                    }
                                    Err(crate::asset_reader::GetAssetError::DataFetchFailed(
                                        DataFetchFailure::Unexpected,
                                    )) => {
                                        return HttpResponse::internal_error(
                                            "Unexpected data fetch failure.",
                                        );
                                    }
                                    Err(crate::asset_reader::GetAssetError::DataFetchFailed(
                                        DataFetchFailure::Retryable,
                                    )) => {
                                        return HttpResponse::internal_error(
                                            "Temporary data fetch failure, please retry again.",
                                        );
                                    }
                                    Err(crate::asset_reader::GetAssetError::DataFetchFailed(
                                        DataFetchFailure::RateLimited,
                                    )) => {
                                        return HttpResponse::too_many_requests();
                                    }
                                },
                            )
                        } else {
                            None
                        };

                        if let Some(md) = md {
                            // Check metadata for folder_index
                            let contents = String::from_utf8_lossy(&md);
                            let md_json = serde_json::from_str::<serde_json::Value>(&contents)
                                .expect("failed to parse metadata");
                            if let Some(folder_index) = md_json.get("folder_index") {
                                let folder_index = folder_index.as_str().unwrap();
                                let folder_index_asset_name =
                                    format!("{}/{}", asset_name, folder_index);
                                let (data, md, rev, folder_index_asset_name) =
                                    match get_asset_and_metadata_revision_with_head_optimization(
                                        head_only,
                                        asset_blob_cache.clone(),
                                        api_client,
                                        &folder_index_asset_name,
                                        rev_id,
                                        !return_metadata,
                                    )
                                    .await
                                    {
                                        Ok((data, md, rev)) => {
                                            (data, md, rev, folder_index_asset_name)
                                        }
                                        Err(GetRevisionError::DataFetchFailed(
                                            DataFetchFailure::Unexpected,
                                        )) => {
                                            return HttpResponse::internal_error(
                                                "Unexpected data fetch failure.",
                                            );
                                        }
                                        Err(GetRevisionError::DataFetchFailed(
                                            DataFetchFailure::Retryable,
                                        )) => {
                                            return HttpResponse::internal_error(
                                                "Temporary data fetch failure, please retry again.",
                                            );
                                        }
                                        Err(GetRevisionError::DataFetchFailed(
                                            DataFetchFailure::RateLimited,
                                        )) => {
                                            return HttpResponse::too_many_requests();
                                        }
                                        Err(_) => return HttpResponse::not_found(),
                                    };
                                if is_folder_index_request {
                                    (
                                        data,
                                        md,
                                        rev,
                                        folder_index_asset_name,
                                        Some(encode_asset_path(folder_index)),
                                    )
                                } else {
                                    return HttpResponse::redirect_temp(&folder_redirect_location(
                                        &request.path,
                                    ));
                                }
                            } else {
                                return HttpResponse::not_found();
                            }
                        } else {
                            return HttpResponse::not_found();
                        }
                    } else {
                        (data, md, rev, asset_name.to_string(), None)
                    }
                }
                Err(GetRevisionError::BadEntryRef) => return HttpResponse::not_found(),
                Err(GetRevisionError::BadRevId) => return HttpResponse::not_found(),
                Err(GetRevisionError::NoPermission) => return HttpResponse::forbidden(),
                Err(GetRevisionError::AccessDenied) => return HttpResponse::forbidden(),
                Err(GetRevisionError::Deleted) => return HttpResponse::not_found(),
                Err(GetRevisionError::DataFetchFailed(DataFetchFailure::Unexpected)) => {
                    return HttpResponse::internal_error("Unexpected data fetch failure.");
                }
                Err(GetRevisionError::DataFetchFailed(DataFetchFailure::Retryable)) => {
                    return HttpResponse::internal_error(
                        "Temporary data fetch failure, please retry again.",
                    );
                }
                Err(GetRevisionError::DataFetchFailed(DataFetchFailure::RateLimited)) => {
                    return HttpResponse::too_many_requests();
                }
            }
        }
    };

    let (resp, content_type) = if head_only {
        // HEAD: compute the size from the revision entry alone without
        // downloading the asset data or metadata contents.
        let (total_len, content_type) = if return_metadata {
            match asset_revision.metadata.as_ref() {
                Some(md) if md.url.is_some() && md.hash.is_some() => {
                    (md.size, "application/json".to_string())
                }
                _ => return HttpResponse::not_found(),
            }
        } else if asset_revision.asset.url.is_some() && asset_revision.asset.hash.is_some() {
            let is_encrypted = asset_revision
                .metadata
                .as_ref()
                .is_some_and(|md| md.content_encrypted.is_some());
            let total_len = if is_encrypted {
                match crate::crypt::plaintext_size_from_encrypted_size(
                    asset_revision.asset.size,
                    crate::crypt::DEFAULT_CHUNK_SIZE as u32,
                ) {
                    Some(n) => n,
                    None => {
                        // NOTE: Since this can be intentionally triggered by
                        // the user, perhaps we should fallback to a GET?
                        tracing::error!(
                            "error: invalid encrypted size {} for {}",
                            asset_revision.asset.size,
                            resolved_name
                        );
                        return HttpResponse::internal_error(
                            "Failed to determine decrypted asset size",
                        );
                    }
                }
            } else {
                asset_revision.asset.size
            };
            let content_type = crate::asset_helper::best_guess_content_type(
                &resolved_name,
                asset_revision
                    .metadata
                    .as_ref()
                    .and_then(|md| md.content_type.as_deref()),
                &[],
            );
            (total_len, content_type)
        } else {
            return HttpResponse::no_content();
        };
        (
            build_range_response(request, total_len, &content_type, None),
            content_type,
        )
    } else {
        let (decrypted_contents, content_type) = if return_metadata {
            if let Some(md_contents) = md_contents {
                (md_contents, "application/json".to_string())
            } else {
                return HttpResponse::not_found();
            }
        } else if let Some(data_contents) = data_contents {
            match asset_crypt::maybe_decrypt_asset_contents_with_latest_md_fallback(
                io,
                asset_blob_cache.clone(),
                asset_keyring.clone(),
                api_client,
                username.map(|s| KeyRecipient::User(s.to_string())).as_ref(),
                &resolved_name,
                &data_contents,
                md_contents.as_deref(),
                rev_id.is_some(),
            )
            .await
            {
                Ok(decrypted_asset_contents) => {
                    let asset_content_type = asset_revision
                        .metadata
                        .and_then(|md| md.content_type.clone());
                    let content_type = crate::asset_helper::best_guess_content_type(
                        &resolved_name,
                        asset_content_type.as_deref(),
                        &decrypted_asset_contents,
                    );
                    (decrypted_asset_contents, content_type)
                }
                Err(e) => {
                    tracing::error!("error: failed to decrypt: {}", e);
                    return HttpResponse::internal_error("Failed to decrypt asset");
                }
            }
        } else {
            return HttpResponse::no_content();
        };

        (
            apply_range_request(request, decrypted_contents, &content_type),
            content_type,
        )
    };

    let resp = match content_location.as_deref() {
        Some(content_location) => resp.with_header("Content-Location", content_location),
        None => resp,
    };

    // IMPORTANT SECURITY NOTE
    // A worrisome attack vector is the user clicking on a link to another app.
    // If that potentially malicious app is served by the same gateway (link
    // was provided as a relative link) and assuming cookie authentication, a
    // malicious app would be able to utilize all of the granted permissions.
    // This is extremely bad.
    //
    // To prevent this, all content served that's unrelated to the asset-app
    // (does not share the asset prefix) that the gateway was created for, has
    // `sandbox` set so that scripts cannot be run. As added protection, we
    // default disposition to attachment and tell the browser to not guess the
    // content type.
    let app_prefix = service_name.trim_end_matches('/');
    let is_app_asset = asset_name == app_prefix
        || asset_name
            .strip_prefix(app_prefix)
            .is_some_and(|rest| rest.starts_with('/'));
    if is_app_asset {
        resp
    } else {
        let resp = resp
            .with_header("Content-Security-Policy", "sandbox")
            .with_header("X-Content-Type-Options", "nosniff");
        if is_inline_safe(&content_type) {
            resp
        } else {
            resp.with_header("Content-Disposition", "attachment")
        }
    }
}

/// Response to a range request header.
#[derive(Debug, PartialEq, Eq)]
enum ByteRange {
    /// 200 OK: Serve the full body (no/ignored/unsupported range)
    Full,
    /// 206 Partial Content: Serve byte range inclusive
    Partial { start: u64, end: u64 },
    /// 416 Range Not Satisfiable
    Unsatisfiable,
}

/// Parses a `Range` header.
fn parse_byte_range(header: &str, len: u64) -> ByteRange {
    let header = header.trim();
    let Some((unit, spec)) = header.split_once('=') else {
        return ByteRange::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return ByteRange::Full;
    }
    let spec = spec.trim();
    if spec.contains(',') {
        return ByteRange::Full;
    }
    let Some((first, last)) = spec.split_once('-') else {
        return ByteRange::Full;
    };
    let (first, last) = (first.trim(), last.trim());

    if first.is_empty() {
        // Suffix range: last N bytes
        let Ok(suffix_len) = last.parse::<u64>() else {
            return ByteRange::Full;
        };
        if suffix_len == 0 || len == 0 {
            return ByteRange::Unsatisfiable;
        }
        return ByteRange::Partial {
            start: len.saturating_sub(suffix_len),
            end: len - 1,
        };
    }

    let Ok(start) = first.parse::<u64>() else {
        return ByteRange::Full;
    };
    let end = if last.is_empty() {
        None
    } else {
        match last.parse::<u64>() {
            Ok(end) if end >= start => Some(end),
            // last < first is invalid syntax
            _ => return ByteRange::Full,
        }
    };
    if start >= len {
        return ByteRange::Unsatisfiable;
    }
    ByteRange::Partial {
        start,
        end: end.map_or(len - 1, |e| e.min(len - 1)),
    }
}

/// Builds a 200/206/416 response for `body` based on the request's range
/// header.
///
/// NOTE: Since supporting range requests requires the full contents to be
/// downloaded, it's not a performance improvement. It's a convenience for
/// clients, especially media players that expect to skip around using range.
///
/// # Arguments
/// - `body` is the decrypted contents.
fn apply_range_request(request: &HttpRequest, body: Vec<u8>, content_type: &str) -> HttpResponse {
    let total_len = body.len() as u64;
    build_range_response(request, total_len, content_type, Some(body))
}

/// Builds a 200/206/416 response based on the request's range header for
/// content that is `total_len` bytes.
///
/// If `body` is None (HEAD requests), the response body is empty but an
/// explicit Content-Length is set to what the GET response would return.
fn build_range_response(
    request: &HttpRequest,
    total_len: u64,
    content_type: &str,
    body: Option<Vec<u8>>,
) -> HttpResponse {
    // Gateway doesn't support ETag/Last-Modified yet so `If-Range` cannot
    // work.
    let range = match request.header("Range") {
        Some(h) if request.header("If-Range").is_none() => parse_byte_range(h, total_len),
        _ => ByteRange::Full,
    };

    match range {
        ByteRange::Full => match body {
            Some(body) => HttpResponse::ok(body, content_type),
            None => HttpResponse::ok(Vec::new(), content_type)
                .with_header("Content-Length", &total_len.to_string()),
        }
        .with_header("Accept-Ranges", "bytes"),
        ByteRange::Partial { start, end } => {
            let resp = match body {
                Some(mut body) => {
                    body.truncate((end + 1) as usize);
                    body.drain(..start as usize);
                    HttpResponse::ok(body, content_type)
                }
                None => HttpResponse::ok(Vec::new(), content_type)
                    .with_header("Content-Length", &(end - start + 1).to_string()),
            };
            let mut resp = resp.with_header("Accept-Ranges", "bytes").with_header(
                "Content-Range",
                &format!("bytes {}-{}/{}", start, end, total_len),
            );
            resp.status = 206;
            resp.status_text = "Partial Content";
            resp
        }
        ByteRange::Unsatisfiable => HttpResponse {
            status: 416,
            status_text: "Range Not Satisfiable",
            content_type: "text/plain".into(),
            body: Vec::new(),
            set_cookie: None,
            additional_headers: vec![
                ("Accept-Ranges".to_string(), "bytes".to_string()),
                (
                    "Content-Range".to_string(),
                    format!("bytes */{}", total_len),
                ),
            ],
        },
    }
}

fn is_inline_safe(content_type: &str) -> bool {
    let base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    matches!(
        base.as_str(),
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
            | "image/bmp"
            | "video/mp4"
            | "video/webm"
            | "video/ogg"
            | "audio/mpeg"
            | "audio/ogg"
            | "audio/wav"
            | "audio/webm"
            | "audio/flac"
            | "audio/aac"
            | "audio/mp4"
    )
}

/// Proxies an internal `asset/get` response back to the app request that
/// made the overarching request.
fn asset_get_request_error_to_http_response(
    req_err: RequestError<asset::AssetGetError>,
) -> HttpResponse {
    match req_err {
        RequestError::Route(get_err) => match get_err {
            asset::AssetGetError::BadName => HttpResponse::not_found(),
            asset::AssetGetError::NoPermission => HttpResponse::forbidden(),
            _ => HttpResponse::internal_error(&format!("{}", get_err)),
        },
        // An internal bad-request isn't the fault of the app request so report
        // it as an internal error.
        RequestError::BadRequest(bad_req) => HttpResponse::internal_error(&bad_req),
        RequestError::RateLimit(_body) => HttpResponse::too_many_requests(),
        RequestError::Http(http_err) => HttpResponse::internal_error(&format!("{}", http_err)),
        RequestError::Unexpected(err) => HttpResponse::internal_error(&err),
    }
}

// --

/// Proxies a GET request to the vite dev server (dev-mode only).
///
/// The full request path (including query string) is forwarded to
/// `http://<vite_host><path>?<query>`. The response body, status, and
/// content-type are relayed back to the caller.
async fn proxy_get_to_vite_dev_server(
    out: &Out,
    vite_host: &str,
    request: &HttpRequest,
) -> HttpResponse {
    let query = request
        .query_string()
        .map(|qs| format!("?{}", qs))
        .unwrap_or_default();
    let url = format!("http://{}{}{}", vite_host, request.path, query);

    let client = reqwest::Client::new();
    let mut req = client.get(&url);

    // Forward a few relevant headers so vite/HMR behaves as expected.
    for header_name in ["accept", "accept-encoding", "user-agent", "if-none-match"] {
        if let Some(value) = request.header(header_name) {
            req = req.header(header_name, value);
        }
    }

    let resp = match req.send().await {
        Ok(resp) => resp,
        Err(e) => {
            if out.is_terminal() {
                errorln!(out, "dev-mode proxy request failed: {}", e);
            }
            tracing::debug!("dev-mode proxy request failed: {}", e);
            return HttpResponse::internal_error("Dev-mode proxy request failed");
        }
    };

    let status = resp.status();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let body = match resp.bytes().await {
        Ok(bytes) => bytes.to_vec(),
        Err(e) => {
            if out.is_terminal() {
                errorln!(out, "failed to read dev-mode proxy response: {}", e);
            }
            tracing::debug!("failed to read dev-mode proxy response: {}", e);
            return HttpResponse::internal_error("Failed to read dev-mode proxy response");
        }
    };

    HttpResponse {
        status: status.as_u16(),
        status_text: status.canonical_reason().unwrap_or("OK"),
        content_type,
        body,
        set_cookie: None,
        additional_headers: Vec::new(),
    }
}

async fn handle_put(
    io: &Io,
    asset_name: &str,
    rev_id: Option<&str>,
    conflict_policy: Option<&str>,
    body: &[u8],
    is_push: bool,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: HaiClient,
    perm_ctxs: PermCtxs,
    username: Option<&str>,
    update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
) -> HttpResponse {
    let asset_entry_ref = if let Some(rev_id) = rev_id {
        if !asset_helper::is_entry_id(asset_name) {
            // If replacing asset only if rev_id matches, require reference by
            // entry_id. The multi-colon check is to ensure it's not an attachment.
            return HttpResponse::bad_request(
                "If `rev_id` set, `asset_name` must be an `entry_id`.",
            );
        } else {
            // API doesn't use `:` notation for `entry_id` fields
            Some((asset_name[1..].to_string(), rev_id.to_string()))
        }
    } else {
        None
    };
    let (put_conflict_policy, replace_conflict_policy) = if let Some(conflict_policy) =
        conflict_policy
    {
        if rev_id.is_some() {
            match conflict_policy {
                "reject" => (None, Some(asset::ReplaceConflictPolicy::Reject)),
                "fork" => (None, Some(asset::ReplaceConflictPolicy::Fork)),
                _ => {
                    return HttpResponse::bad_request(
                        "If `rev_id` set, `conflict_policy` must be `reject` or `fork`.",
                    );
                }
            }
        } else {
            match conflict_policy {
                "override" => (Some(asset::PutConflictPolicy::Override), None),
                "reject" => (Some(asset::PutConflictPolicy::Reject), None),
                _ => {
                    return HttpResponse::bad_request(
                        "If `rev_id` is not set, `conflict_policy` must be `override` or `reject`.",
                    );
                }
            }
        }
    } else {
        (
            Some(asset::PutConflictPolicy::Override),
            Some(asset::ReplaceConflictPolicy::Reject),
        )
    };

    match gateway_access_perm_for_asset_access_request(&api_client, asset_name, &perm_ctxs, true)
        .await
    {
        Ok(has_perm) => {
            if !has_perm {
                return HttpResponse::forbidden();
            }
        }
        Err((_asset_name, e)) => {
            return asset_get_request_error_to_http_response(e);
        }
    }

    // Choose encryption key material for this asset
    let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
        io,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client.clone(),
        username
            .as_ref()
            .map(|s| KeyRecipient::User(s.to_string()))
            .as_ref(),
        asset_name,
        false,
    )
    .await
    {
        Ok(akm_info) => akm_info,
        Err(e) => {
            match e {
                asset_crypt::AkmSelectionError::Abort(msg) => {
                    if io.is_terminal() {
                        errorln!(io, "{}", msg);
                    }
                    tracing::debug!("{}", msg);
                }
            }
            return HttpResponse::bad_request("Decryption key error");
        }
    };

    // Send update to the async writer worker
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();

    if let Err(e) = update_asset_tx
        .send(asset_async_writer::WorkerAssetMsg::Update(
            asset_async_writer::WorkerAssetUpdate {
                asset_name: asset_name.to_string(),
                asset_entry_ref,
                new_contents: body.to_vec(),
                is_push,
                put_conflict_policy,
                replace_conflict_policy,
                api_client: api_client.clone(),
                one_shot: true,
                akm_info,
                reply_channel: Some(reply_tx),
            },
        ))
        .await
    {
        if io.is_terminal() {
            errorln!(io, "failed to send to update worker: {}", e);
        }
        tracing::debug!("failed to send to update worker: {}", e);
        return HttpResponse::internal_error("Failed to process update");
    }

    // Wait for the response
    match reply_rx.await {
        Ok(Ok(new_entry)) => match serde_json::to_vec(&serde_json::json!({ "entry": new_entry })) {
            Ok(json_bytes) => HttpResponse::ok(json_bytes, "application/json"),
            Err(_) => HttpResponse::internal_error("Failed to serialize response"),
        },
        Ok(Err(e)) => {
            if io.is_terminal() {
                errorln!(io, "failed to update asset: {:?}", e);
            }
            tracing::debug!("failed to update asset: {:?}", e);
            match e {
                asset_async_writer::AssetSaveError::Put(RequestError::BadRequest(msg))
                | asset_async_writer::AssetSaveError::Replace(RequestError::BadRequest(msg))
                | asset_async_writer::AssetSaveError::Push(RequestError::BadRequest(msg)) => {
                    return HttpResponse::bad_request(&format!("Unexpected error: {}", msg));
                }
                asset_async_writer::AssetSaveError::Put(RequestError::RateLimit(_msg))
                | asset_async_writer::AssetSaveError::Replace(RequestError::RateLimit(_msg))
                | asset_async_writer::AssetSaveError::Push(RequestError::RateLimit(_msg)) => {
                    return HttpResponse::too_many_requests();
                }
                asset_async_writer::AssetSaveError::Put(RequestError::Http(http_err))
                | asset_async_writer::AssetSaveError::Replace(RequestError::Http(http_err))
                | asset_async_writer::AssetSaveError::Push(RequestError::Http(http_err)) => {
                    if http_err.status() == Some(reqwest::StatusCode::PAYLOAD_TOO_LARGE) {
                        return HttpResponse::payload_too_large(&http_err.to_string());
                    } else {
                        return HttpResponse::internal_error(&format!("HTTP error: {}", http_err));
                    }
                }
                asset_async_writer::AssetSaveError::Put(RequestError::Unexpected(msg))
                | asset_async_writer::AssetSaveError::Replace(RequestError::Unexpected(msg))
                | asset_async_writer::AssetSaveError::Push(RequestError::Unexpected(msg)) => {
                    return HttpResponse::internal_error(&format!("Unexpected error: {}", msg));
                }
                asset_async_writer::AssetSaveError::Put(RequestError::Route(route_err)) => {
                    return HttpResponse::teapot(
                        &serde_json::to_string(&route_err)
                            .expect("unexpected failure to serialize"),
                    );
                }
                asset_async_writer::AssetSaveError::Replace(RequestError::Route(route_err)) => {
                    return HttpResponse::teapot(
                        &serde_json::to_string(&route_err)
                            .expect("unexpected failure to serialize"),
                    );
                }
                asset_async_writer::AssetSaveError::Push(RequestError::Route(route_err)) => {
                    return HttpResponse::teapot(
                        &serde_json::to_string(&route_err)
                            .expect("unexpected failure to serialize"),
                    );
                }
            }
        }
        Err(_) => HttpResponse::internal_error("Update worker did not respond"),
    }
}

async fn handle_put_metadata(
    out: &Out,
    asset_name: &str,
    body: &[u8],
    _asset_blob_cache: Arc<AssetBlobCache>,
    _asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: HaiClient,
    perm_ctxs: PermCtxs,
    _username: Option<&str>,
) -> HttpResponse {
    match gateway_access_perm_for_asset_access_request(&api_client, asset_name, &perm_ctxs, true)
        .await
    {
        Ok(has_perm) => {
            if !has_perm {
                return HttpResponse::forbidden();
            }
        }
        Err((_asset_name, e)) => {
            return asset_get_request_error_to_http_response(e);
        }
    }
    match api_client
        .asset_metadata_put(asset::AssetMetadataPutArg {
            name: asset_name.to_string(),
            data: String::from_utf8_lossy(body).to_string(),
            conflict_policy: asset::PutConflictPolicy::Override,
        })
        .await
    {
        Ok(res) => match serde_json::to_vec(&res) {
            Ok(json_bytes) => HttpResponse::ok(json_bytes, "application/json"),
            Err(_) => HttpResponse::internal_error("Failed to serialize response"),
        },
        Err(e) => {
            if out.is_terminal() {
                errorln!(out, "metadata put failed: {}", e);
            }
            tracing::debug!("metadata put failed: {}", e);
            match e {
                RequestError::BadRequest(msg) => {
                    return HttpResponse::bad_request(&format!("Unexpected error: {}", msg));
                }
                RequestError::RateLimit(_) => {
                    return HttpResponse::too_many_requests();
                }
                RequestError::Http(http_err) => {
                    return HttpResponse::internal_error(&format!("HTTP error: {}", http_err));
                }
                RequestError::Route(route_err) => match route_err {
                    asset::AssetMetadataPutError::NoPermission => {
                        return HttpResponse::unauthorized();
                    }
                    e => {
                        return HttpResponse::teapot(
                            &serde_json::to_string(&e).expect("unexpected failure to serialize"),
                        );
                    }
                },
                RequestError::Unexpected(msg) => {
                    return HttpResponse::internal_error(&format!("Unexpected error: {}", msg));
                }
            }
        }
    }
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplKernelSpawnArg {
    tags: Option<Vec<String>>,
    model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplKernelSpawnResult {
    kernel_id: String,
    /// Deprecated: Loopback port which only works for connections on this
    /// machine. Replaced by `url` for supporting external connections.
    port: u16,
    token: String,
    /// Websocket URL that reaches the kernel through this gateway. Requires the
    /// gateway's auth cookie in addition to sending `token` to the kernel.
    url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplKernelSpawnError {
    SpawnFailed { message: String },
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplKernelTeardownArg {
    kernel_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplKernelTeardownResult {
    /// True if a kernel with that ID existed and was killed. Otherwise, false.
    ok: bool,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplKernelListResult {
    kernels: Vec<KernelInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KernelInfo {
    kernel_id: String,
    tags: Vec<String>,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplStarredResult {
    starred: Vec<StarredItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
pub enum StarredItem {
    Task { task: String, shortcut: String },
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplShareArg {
    asset_name: String,
    recipient: String,
    write: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplShareError {
    BadName,
    KeyNotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplUnshareArg {
    asset_name: String,
    recipient: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplUnshareError {
    BadName,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: MessageContent,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(tag = ".tag", rename_all = "snake_case")]
pub enum MessageContent {
    Text { text: String },
    ImageUrl { image_url: ImageData },
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ImageData {
    pub url: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    User,
    Assistant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplPromptArg {
    messages: Vec<ChatMessage>,
    model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplPromptResultDelta {
    Delta {
        delta: String,
    },
    /// Redundant (inverse) with message-frame `more`
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplPromptError {
    ExecutionFailed { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplPermGetResult {
    perms: Vec<Perm>,
    keyring_need_unlock: bool,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplPermRequestArg {
    perms: Vec<Perm>,
    #[serde(default)]
    choosers: Vec<Chooser>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplPermRequestResult {
    existing_perms: Vec<Perm>,
    requested_perms: Vec<Perm>,
    keyring_need_unlock: bool,
    request_id: String,
    url: String,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplOpenWithArg {
    asset_app: String,
    asset: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplOpenWithResult {
    url: String,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchOgTagsArg {
    url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchOgTagsResult {
    tags: Vec<opengraph::OgTag>,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplCryptSignArg {
    message: String, // b64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplCryptSignResult {
    signer_key_id: String, // u:<username>:<key_id>
    signature: String,     // hex
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplCryptSignError {
    BadMessage,
    BadKey,
    KeyLocked,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplCryptVerifyArg {
    message: String,       // b64
    signer_key_id: String, // u:<username>:<key_id>
    signature: String,     // hex
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplCryptVerifyResult {
    is_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ReplCryptVerifyError {
    BadMessage,
    BadKey,
    BadSignature,
}

// --

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClientMessageRequest {
    /// Always echo-ed back in the ClientMessageResponse so that client can
    /// correlate responses to requests.
    mid: u64,
    route: String,
    arg: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum ClientMessageResponse<T, U> {
    Ok {
        mid: u64,
        result: T,
        /// If set, client should keep `mid` response handler alive to handle
        /// subsequent messages related to it. Only set if `more` is true to
        /// reduce overhead.
        #[serde(default)]
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        more: bool,
    },
    RouteError {
        mid: u64,
        error: U,
    },
    BadRequestError {
        error: String,
    },
    AuthorizationError {
        mid: u64,
        error: String,
    },
    HttpError {
        mid: u64,
        error: String,
    },
    GatewayError {
        mid: u64,
        error: String,
    },
    UnexpectedError {
        mid: u64,
        error: String,
    },
}

// --

//
// Helper functions for sending responses
//

async fn send_error_response<E: Serialize>(ws_sink: &mut WsSink, mid: u64, error: RequestError<E>) {
    let resp_err: ClientMessageResponse<(), E> = match error {
        RequestError::Http(http_err) => ClientMessageResponse::HttpError {
            mid: mid,
            error: http_err.to_string(),
        },
        RequestError::Route(route_err) => ClientMessageResponse::RouteError {
            mid: mid,
            error: route_err,
        },
        RequestError::RateLimit(msg) => ClientMessageResponse::GatewayError {
            mid: mid,
            error: msg,
        },
        RequestError::BadRequest(msg) => ClientMessageResponse::BadRequestError { error: msg },
        RequestError::Unexpected(msg) => ClientMessageResponse::UnexpectedError {
            mid: mid,
            error: msg,
        },
    };
    let json_string = serde_json::to_string(&resp_err).expect("Failed to re-serialize response");
    let _ = ws_sink
        .send(Message::Text(Utf8Bytes::from(&json_string)))
        .await;
}

async fn send_response<T: Serialize, E: Serialize>(
    ws_sink: &mut WsSink,
    mid: u64,
    result: Result<T, RequestError<E>>,
    more: bool,
) -> bool {
    match result {
        Ok(res) => {
            let resp_ok: ClientMessageResponse<T, E> = ClientMessageResponse::Ok {
                mid: mid,
                result: res,
                more,
            };
            let json_string =
                serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
            let _ = ws_sink
                .send(Message::Text(Utf8Bytes::from(&json_string)))
                .await;
            true
        }
        Err(e) => {
            send_error_response(ws_sink, mid, e).await;
            false
        }
    }
}

async fn send_bad_request_error(ws_sink: &mut WsSink, error: &str) {
    let resp_err = ClientMessageResponse::<(), String>::BadRequestError {
        error: error.to_string(),
    };
    let json_string = serde_json::to_string(&resp_err).expect("Failed to re-serialize response");
    let _ = ws_sink
        .send(Message::Text(Utf8Bytes::from(&json_string)))
        .await;
}

async fn send_bad_authorization_error(ws_sink: &mut WsSink, mid: u64, error: &str) {
    let resp_err = ClientMessageResponse::<(), String>::AuthorizationError {
        mid,
        error: error.to_string(),
    };
    let json_string = serde_json::to_string(&resp_err).expect("Failed to re-serialize response");
    let _ = ws_sink
        .send(Message::Text(Utf8Bytes::from(&json_string)))
        .await;
}

async fn send_bad_gateway_error(ws_sink: &mut WsSink, mid: u64, error: &str) {
    let resp_err = ClientMessageResponse::<(), String>::GatewayError {
        mid,
        error: error.to_string(),
    };
    let json_string = serde_json::to_string(&resp_err).expect("Failed to re-serialize response");
    let _ = ws_sink
        .send(Message::Text(Utf8Bytes::from(&json_string)))
        .await;
}

// --

async fn handle_client_message(
    io: &Io,
    config_path_override: Option<&str>,
    db: Arc<Mutex<rusqlite::Connection>>,
    public_origin: &PublicOrigin,
    perm_gate_origin: &PublicOrigin,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    cmd_filters: &[&crate::cmd_registry::Filter],
    perm_ctxs: PermCtxs,
    perm_request_map: PermRequestMap,
    kernel_map: KernelMap,
    username: Option<&str>,
    _update_asset_tx: tokio::sync::mpsc::Sender<asset_async_writer::WorkerAssetMsg>,
    mode: &GatewayMode,
    asset_app_open_tokens: &AssetAppOpenTokenMap,
    ws_sink: &mut WsSink,
    msg: &str,
) {
    // Deserialize the incoming message
    let client_msg: ClientMessageRequest = match serde_json::from_str(msg) {
        Ok(m) => m,
        Err(_e) => {
            send_bad_request_error(ws_sink, "Invalid message format").await;
            return;
        }
    };

    let ClientMessageRequest { mid, route, arg } = client_msg;

    if route.starts_with("perm_gate/") {
        match mode {
            GatewayMode::PermGate(pg) => {
                handle_perm_gate_message(
                    db,
                    asset_blob_cache,
                    asset_keyring,
                    api_client,
                    username,
                    pg,
                    ws_sink,
                    mid,
                    &route,
                    &arg,
                )
                .await;
            }
            GatewayMode::App { .. } => {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
            }
        }
        return;
    }

    match route.as_str() {
        "repl/kernel/spawn" => {
            if let Err(PermCheckError::Unauthorized) =
                check_access_async(&perm_ctxs, &AccessRequest::Kernel).await
            {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            }
            let spawn_arg: ReplKernelSpawnArg = match serde_json::from_str(&arg.to_string()) {
                Ok(a) => a,
                Err(_) => {
                    send_bad_request_error(ws_sink, &format!("Invalid argument for {route}")).await;
                    return;
                }
            };

            // Allow asset only if there's an asset perm set.
            let perm_ctxs_locked = perm_ctxs.lock().await;
            let perms = perm_ctxs_to_perms(&perm_ctxs_locked);
            let mut deny_traits = crate::cmd_registry::DenyTraits::default();
            deny_traits.assets = true;
            deny_traits.fs = true;
            deny_traits.bot = true;
            deny_traits.tasks = true;
            deny_traits.messaging = true;
            deny_traits.executes = true;
            deny_traits.account = true;

            for perm in &perms {
                match perm {
                    Perm::AssetName { .. }
                    | Perm::AssetEntryId { .. }
                    | Perm::AssetPrefix { .. }
                    | Perm::PublicAsset { .. }
                    | Perm::SharedAssetName { .. }
                    | Perm::SharedAssetPrefix { .. } => {
                        deny_traits.assets = false;
                    }
                    Perm::Filesystem => {
                        deny_traits.fs = false;
                    }
                    Perm::Tasks => {
                        deny_traits.tasks = false;
                    }
                    Perm::Messaging => {
                        deny_traits.messaging = false;
                    }
                    Perm::Bot => {
                        deny_traits.bot = false;
                    }
                    Perm::Everything => {
                        deny_traits.assets = false;
                        deny_traits.fs = false;
                        deny_traits.bot = false;
                        deny_traits.tasks = false;
                        deny_traits.executes = false;
                        deny_traits.messaging = false;
                        deny_traits.account = false;
                    }
                    _ => {}
                }
            }
            let baseline_deny_cmd_filter = &crate::cmd_registry::Filter::Deny(deny_traits);
            let cmd_filters_full: &[&crate::cmd_registry::Filter] =
                &[cmd_filters, &[&baseline_deny_cmd_filter]].concat();
            let (exe, mut args, using_cargo) =
                crate::feature::self_invocation(username, cmd_filters_full, Some(&perms));
            drop(perm_ctxs_locked);
            if let Some(model) = spawn_arg.model {
                args.push("-m".into());
                args.push(model);
            }
            args.push("--kernel".into());

            let mut cmd = tokio::process::Command::new(&exe);
            cmd.args(&args)
                .stdin(std::process::Stdio::null())
                // Stdout must be piped to read kernel's ready message
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true); // For clean up on exit
            // Isolate process group so that signals (e.g. SIGINT) for this
            // gateway do not crossover to other ones / kernels.
            crate::ctrlc_handler::isolate_process_group(&mut cmd);
            // Share unlocked keys so the kernel doesn't re-prompt for them.
            let handoff =
                crate::feature::asset_keyring::attach_handoff(&mut cmd, &asset_keyring).await;
            let spawn_res = cmd.spawn();
            drop(handoff);
            let mut child = match spawn_res {
                Ok(c) => c,
                Err(e) => {
                    send_response::<ReplKernelSpawnResult, ReplKernelSpawnError>(
                        ws_sink,
                        mid,
                        Err(RequestError::Route(ReplKernelSpawnError::SpawnFailed {
                            message: e.to_string(),
                        })),
                        false,
                    )
                    .await;
                    return;
                }
            };

            // Give more leeway for cargo since the binary might need to be
            // re-built.
            let timeout = if using_cargo {
                std::time::Duration::from_secs(30)
            } else {
                std::time::Duration::from_secs(10)
            };

            // Waiting for kernel is necessary to ensure it's ready to accept a
            // connection, and also to get the port it's bound to and token for
            // authentication.
            match kernel::wait_for_kernel_ready(&mut child, timeout).await {
                Ok(ready) => {
                    let kernel_id = generate_kernel_id();
                    kernel_map.lock().await.insert(
                        kernel_id.clone(),
                        KernelHandle {
                            child,
                            port: ready.port,
                            token: ready.token.clone(),
                            created_at: std::time::Instant::now(),
                            tags: spawn_arg.tags.unwrap_or_default(),
                        },
                    );
                    let result = ReplKernelSpawnResult {
                        url: public_origin
                            .mk_ws_url(&format!("{}{}", KERNEL_PATH_PREFIX, kernel_id)),
                        kernel_id,
                        port: ready.port,
                        token: ready.token.clone(),
                    };
                    send_response::<ReplKernelSpawnResult, ReplKernelSpawnError>(
                        ws_sink,
                        mid,
                        Ok(result),
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    // Something went wrong. Fully kill the child process in
                    // case it's still alive.
                    let _ = child.kill().await; // SIGKILL
                    let _ = child.wait().await; // Zombie reaper
                    send_response::<ReplKernelSpawnResult, ReplKernelSpawnError>(
                        ws_sink,
                        mid,
                        Err(RequestError::Route(ReplKernelSpawnError::SpawnFailed {
                            message: e,
                        })),
                        false,
                    )
                    .await;
                    return;
                }
            }
        }
        "repl/kernel/teardown" => {
            if let Err(PermCheckError::Unauthorized) =
                check_access_async(&perm_ctxs, &AccessRequest::Kernel).await
            {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            }
            let arg: ReplKernelTeardownArg = match serde_json::from_str(&arg.to_string()) {
                Ok(a) => a,
                Err(_) => {
                    send_bad_request_error(ws_sink, "Invalid argument").await;
                    return;
                }
            };
            let handle = kernel_map.lock().await.remove(&arg.kernel_id);
            match handle {
                Some(mut h) => {
                    let _ = h.child.kill().await; // SIGKILL
                    let _ = h.child.wait().await; // Zombie reaper
                    send_response::<ReplKernelTeardownResult, ()>(
                        ws_sink,
                        mid,
                        Ok(ReplKernelTeardownResult { ok: true }),
                        false,
                    )
                    .await;
                }
                None => {
                    send_response::<ReplKernelTeardownResult, ()>(
                        ws_sink,
                        mid,
                        Ok(ReplKernelTeardownResult { ok: false }),
                        false,
                    )
                    .await;
                }
            }
        }
        "repl/kernel/list" => {
            if let Err(PermCheckError::Unauthorized) =
                check_access_async(&perm_ctxs, &AccessRequest::Kernel).await
            {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            }
            let kernels = kernel_map
                .lock()
                .await
                .iter()
                .map(|(kernel_id, handle)| KernelInfo {
                    kernel_id: kernel_id.clone(),
                    tags: handle.tags.clone(),
                })
                .collect();
            send_response::<ReplKernelListResult, ()>(
                ws_sink,
                mid,
                Ok(ReplKernelListResult { kernels }),
                false,
            )
            .await;
        }
        "repl/starred" => {
            let starred = match crate::feature::config_sync::get_merged_config(
                config_path_override,
                db.clone(),
                username,
            )
            .await
            {
                Ok(cfg) => cfg
                    .starred_task
                    .iter()
                    .map(|starred_task| StarredItem::Task {
                        task: starred_task.task.clone(),
                        shortcut: starred_task.shortcut.clone(),
                    })
                    .collect(),
                Err(e) => {
                    if io.is_terminal() {
                        errorln!(io, "failed to read config: {}", e);
                    }
                    tracing::debug!("failed to read config: {}", e);
                    vec![]
                }
            };
            send_response::<ReplStarredResult, ()>(
                ws_sink,
                mid,
                Ok(ReplStarredResult { starred }),
                false,
            )
            .await;
        }
        "repl/share" => {
            let Some(username) = username else {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            };

            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let share_arg: ReplShareArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };

            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &share_arg.asset_name,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }

            let mut grant_tasks = vec![share_arg.asset_name.clone()];

            while let Some(asset_name) = grant_tasks.pop() {
                let (md_contents, asset_entry) = match asset_reader::get_only_asset_metadata(
                    asset_blob_cache.clone(),
                    &api_client,
                    &asset_name,
                    false,
                    None,
                )
                .await
                {
                    Ok(res) => res,
                    Err(asset_reader::GetAssetError::BadName) => {
                        send_error_response(
                            ws_sink,
                            mid,
                            RequestError::Route(ReplShareError::BadName),
                        )
                        .await;
                        return;
                    }
                    Err(e) => {
                        send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                        return;
                    }
                };
                if let Some(md_contents) = md_contents.as_ref() {
                    match asset_crypt::akm_grant(
                        &io,
                        asset_blob_cache.clone(),
                        asset_keyring.clone(),
                        &api_client,
                        &username,
                        &KeyRecipient::User(share_arg.recipient.clone()),
                        &md_contents,
                    )
                    .await
                    {
                        Ok(Some(updated_md)) => {
                            use crate::api::types::asset::{
                                AssetMetadataPutArg, PutConflictPolicy,
                            };
                            match api_client
                                .asset_metadata_put(AssetMetadataPutArg {
                                    name: asset_name.to_string(),
                                    data: updated_md,
                                    conflict_policy: PutConflictPolicy::Override,
                                })
                                .await
                            {
                                Ok(_put_res) => {}
                                Err(e) => {
                                    send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                                    return;
                                }
                            };
                        }
                        Ok(None) => {
                            // No update needed
                        }
                        Err(asset_crypt::AkmGrantError::KeyNotFound) => {
                            send_error_response(
                                ws_sink,
                                mid,
                                RequestError::Route(ReplShareError::KeyNotFound),
                            )
                            .await;
                            return;
                        }
                        Err(asset_crypt::AkmGrantError::FetchFailed) => {
                            send_bad_gateway_error(ws_sink, mid, "Failed to grant asset key").await;
                            return;
                        }
                        Err(asset_crypt::AkmGrantError::MetadataUpdateFailed) => {
                            send_bad_gateway_error(ws_sink, mid, "Metadata failed to update").await;
                            return;
                        }
                    };
                }
                let asset_entry_anchor_id = format!(":{}:", asset_entry.entry_id);
                match asset_helper::list_all_asset_entries(&api_client, &asset_entry_anchor_id)
                    .await
                {
                    Ok(entries) => {
                        for entry in entries {
                            grant_tasks.push(entry.name.clone());
                        }
                    }
                    Err(_) => {
                        send_bad_gateway_error(
                            ws_sink,
                            mid,
                            "Failed to list attachments, share is incomplete",
                        )
                        .await;
                        return;
                    }
                }
            }
            use crate::api::types::asset::{
                AceEffectSet, AssetAcePrincipal, AssetEntryAclSetArg, EntryRef,
            };
            match api_client
                .asset_entry_acl_set(AssetEntryAclSetArg {
                    entry_ref: EntryRef::Name(share_arg.asset_name.to_owned()),
                    principal: AssetAcePrincipal::User(share_arg.recipient.clone()),
                    read_data: Some(AceEffectSet::Allow),
                    read_revisions: Some(AceEffectSet::Allow),
                    write_data: if share_arg.write {
                        Some(AceEffectSet::Allow)
                    } else {
                        None
                    },
                    push_data: if share_arg.write {
                        Some(AceEffectSet::Allow)
                    } else {
                        None
                    },
                })
                .await
            {
                Ok(_) => {}
                Err(e) => {
                    send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                    return;
                }
            }
            send_response::<(), ReplShareError>(ws_sink, mid, Ok(()), false).await;
        }
        "repl/unshare" => {
            let Some(username) = username else {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            };

            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let unshare_arg: ReplUnshareArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(e) => {
                    send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                    return;
                }
            };

            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &unshare_arg.asset_name,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }

            let mut revoke_tasks = vec![unshare_arg.asset_name.clone()];

            while let Some(asset_name) = revoke_tasks.pop() {
                let (md_contents, asset_entry) = match asset_reader::get_only_asset_metadata(
                    asset_blob_cache.clone(),
                    &api_client,
                    &asset_name,
                    false,
                    None,
                )
                .await
                {
                    Ok(res) => res,
                    Err(asset_reader::GetAssetError::BadName) => {
                        send_error_response(
                            ws_sink,
                            mid,
                            RequestError::Route(ReplUnshareError::BadName),
                        )
                        .await;
                        return;
                    }
                    Err(e) => {
                        send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                        return;
                    }
                };
                if let Some(md_contents) = md_contents.as_ref() {
                    match asset_crypt::akm_revoke(
                        &io,
                        asset_blob_cache.clone(),
                        asset_keyring.clone(),
                        &api_client,
                        &username,
                        &KeyRecipient::User(unshare_arg.recipient.clone()),
                        &md_contents,
                    )
                    .await
                    {
                        Ok(Some(updated_md)) => {
                            use crate::api::types::asset::{
                                AssetMetadataPutArg, PutConflictPolicy,
                            };
                            match api_client
                                .asset_metadata_put(AssetMetadataPutArg {
                                    name: asset_name.to_string(),
                                    data: updated_md,
                                    conflict_policy: PutConflictPolicy::Override,
                                })
                                .await
                            {
                                Ok(_put_res) => {}
                                Err(e) => {
                                    send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                                    return;
                                }
                            };
                        }
                        Ok(None) => {
                            // No update needed
                        }
                        Err(asset_crypt::AkmRevokeError::FetchFailed) => {
                            send_bad_gateway_error(ws_sink, mid, "Failed to revoke asset key")
                                .await;
                            return;
                        }
                        Err(asset_crypt::AkmRevokeError::MetadataUpdateFailed) => {
                            send_bad_gateway_error(ws_sink, mid, "Metadata failed to update").await;
                            return;
                        }
                    };
                }
                let asset_entry_anchor_id = format!(":{}:", asset_entry.entry_id);
                match asset_helper::list_all_asset_entries(&api_client, &asset_entry_anchor_id)
                    .await
                {
                    Ok(entries) => {
                        for entry in entries {
                            revoke_tasks.push(entry.name.clone());
                        }
                    }
                    Err(_) => {
                        send_bad_gateway_error(
                            ws_sink,
                            mid,
                            "Failed to list attachments, share is incomplete",
                        )
                        .await;
                        return;
                    }
                }
            }
            use crate::api::types::asset::{
                AceEffectSet, AssetAcePrincipal, AssetEntryAclSetArg, EntryRef,
            };
            match api_client
                .asset_entry_acl_set(AssetEntryAclSetArg {
                    entry_ref: EntryRef::Name(unshare_arg.asset_name.to_owned()),
                    principal: AssetAcePrincipal::User(unshare_arg.recipient.clone()),
                    read_data: Some(AceEffectSet::Inherit),
                    read_revisions: Some(AceEffectSet::Inherit),
                    write_data: Some(AceEffectSet::Inherit),
                    push_data: Some(AceEffectSet::Inherit),
                })
                .await
            {
                Ok(_) => {}
                Err(e) => {
                    send_bad_gateway_error(ws_sink, mid, &e.to_string()).await;
                    return;
                }
            }
            send_response::<(), ReplShareError>(ws_sink, mid, Ok(()), false).await;
        }
        "repl/prompt" => {
            if let Err(PermCheckError::Unauthorized) =
                check_access_async(&perm_ctxs, &AccessRequest::LlmPrompt).await
            {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            }
            let repl_arg: ReplPromptArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };

            let perm_ctxs_locked = perm_ctxs.lock().await;
            let (exe, mut args, _using_cargo) = crate::feature::self_invocation(
                username,
                cmd_filters,
                Some(&perm_ctxs_to_perms(&perm_ctxs_locked)),
            );
            drop(perm_ctxs_locked);
            if let Some(model) = repl_arg.model {
                args.push("-m".to_string());
                args.push(model);
            }
            args.push("bye".to_string());

            let len = repl_arg.messages.len();
            for (i, msg) in repl_arg.messages.iter().enumerate() {
                let content = match &msg.content {
                    MessageContent::Text { text } => match msg.role {
                        ChatRole::User => {
                            if i == len - 1 {
                                text.clone()
                            } else {
                                format!("/prep {}", text)
                            }
                        }
                        ChatRole::Assistant => format!("/assistant {}", text),
                    },
                    MessageContent::ImageUrl { .. } => {
                        // TODO: handle images (need /load-image-b64)
                        continue;
                    }
                };
                args.push(content);
            }

            let mut child = match tokio::process::Command::new(&exe)
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
            {
                Ok(child) => child,
                Err(e) => {
                    send_response::<ReplPromptResultDelta, ReplPromptError>(
                        ws_sink,
                        mid,
                        Err(RequestError::Route(ReplPromptError::ExecutionFailed {
                            message: e.to_string(),
                        })),
                        false,
                    )
                    .await;
                    return;
                }
            };

            let stdout = child.stdout.take().expect("stdout was piped");
            let stderr = child.stderr.take().expect("stderr was piped");

            let mut stdout_reader = BufReader::new(stdout);
            let mut stderr_reader = BufReader::new(stderr);
            let mut stdout_buf = vec![0u8; 4096];
            let mut stderr_buf = vec![0u8; 4096];

            loop {
                tokio::select! {
                    result = stdout_reader.read(&mut stdout_buf) => {
                        match result {
                            Ok(0) => break,
                            Ok(n) => {
                                let chunk = String::from_utf8_lossy(&stdout_buf[..n]).to_string();
                                let resp: ClientMessageResponse<ReplPromptResultDelta, ReplPromptError> =
                                    ClientMessageResponse::Ok {
                                        mid,
                                        result: ReplPromptResultDelta::Delta { delta: chunk },
                                        more: true,
                                    };
                                let json_string =
                                    serde_json::to_string(&resp).expect("Failed to serialize chunk");
                                if ws_sink
                                    .send(Message::Text(Utf8Bytes::from(&json_string)))
                                    .await
                                    .is_err()
                                {
                                    let _ = child.kill().await;
                                    return;
                                }
                            },
                            Err(e) => {
                                send_response::<ReplPromptResultDelta, ReplPromptError>(
                                    ws_sink,
                                    mid,
                                    Err(RequestError::Route(ReplPromptError::ExecutionFailed {
                                        message: e.to_string(),
                                    })),
                                    false,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    result = stderr_reader.read(&mut stderr_buf) => {
                        match result {
                            Ok(0) => {},
                            Ok(n) => {
                                let chunk = String::from_utf8_lossy(&stderr_buf[..n]).to_string();
                                let resp: ClientMessageResponse<ReplPromptResultDelta, ReplPromptError> =
                                    ClientMessageResponse::Ok {
                                        mid,
                                        result: ReplPromptResultDelta::Delta { delta: chunk },
                                        more: false,
                                    };
                                let json_string =
                                    serde_json::to_string(&resp).expect("Failed to serialize chunk");
                                if ws_sink
                                    .send(Message::Text(Utf8Bytes::from(&json_string)))
                                    .await
                                    .is_err()
                                {
                                    let _ = child.kill().await;
                                    return;
                                }
                            },
                            Err(e) => {
                                send_response::<ReplPromptResultDelta, ReplPromptError>(
                                    ws_sink,
                                    mid,
                                    Err(RequestError::Route(ReplPromptError::ExecutionFailed {
                                        message: e.to_string(),
                                    })),
                                    false,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                }
            }

            let status = child.wait().await;
            let success = status.map(|s| s.success()).unwrap_or(false);

            if success {
                let resp: ClientMessageResponse<ReplPromptResultDelta, ReplPromptError> =
                    ClientMessageResponse::Ok {
                        mid,
                        result: ReplPromptResultDelta::Done,
                        more: false,
                    };
                let json_string = serde_json::to_string(&resp).expect("Failed to serialize done");
                let _ = ws_sink
                    .send(Message::Text(Utf8Bytes::from(&json_string)))
                    .await;
            } else {
                send_response::<ReplPromptResultDelta, ReplPromptError>(
                    ws_sink,
                    mid,
                    Err(RequestError::Route(ReplPromptError::ExecutionFailed {
                        message: "Process exited with non-zero status".to_string(),
                    })),
                    false,
                )
                .await;
            }
        }
        "repl/whoami" => {
            let json_string = format!(
                r#"{{".tag":"ok","mid":{},"result":{{"username":{}}}}}"#,
                mid,
                serde_json::to_string(&username).unwrap_or("null".to_string())
            );
            let _ = ws_sink
                .send(Message::Text(Utf8Bytes::from(&json_string)))
                .await;
        }
        "repl/perm/get" => {
            // Take snapshot to drop lock immediately in case follow up logic
            // stalls somewhere (e.g. keyring unlock)
            let perm_ctxs_snapshot = perm_ctxs.lock().await.clone();

            // Check if any existing permissions require keyring access.
            let perm_requires_keyring: bool = perm_ctxs_snapshot
                .iter()
                .any(|perm| perm.perm.requires_keyring());

            let keyring_need_unlock = perm_requires_keyring
                && does_keyring_need_unlock(
                    asset_blob_cache.clone(),
                    asset_keyring.clone(),
                    api_client,
                    username,
                )
                .await
                .is_some();

            let perm_get_result = ReplPermGetResult {
                perms: perm_ctxs_snapshot.iter().map(|p| p.perm.clone()).collect(),
                keyring_need_unlock,
            };
            let resp: ClientMessageResponse<ReplPermGetResult, ()> = ClientMessageResponse::Ok {
                mid,
                result: perm_get_result,
                more: false,
            };
            let json_string = serde_json::to_string(&resp).expect("Failed to serialize response");
            let _ = ws_sink
                .send(Message::Text(Utf8Bytes::from(&json_string)))
                .await;
        }
        "repl/perm/request" => {
            let GatewayMode::App {
                perm_gate_launch_tokens,
            } = mode
            else {
                send_bad_request_error(ws_sink, "Route not available to the perm-gate").await;
                return;
            };
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let perm_req_arg: ReplPermRequestArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };

            // Unguessable, one-shot, time-limited. Binds the perm-gate's
            // approval to this specific request.
            let request_id = generate_token();
            {
                let mut perm_requests = perm_request_map.lock().await;
                // Prevent memory leak: clear expired requests
                let now = std::time::Instant::now();
                perm_requests.retain(|_, req| now < req.expiry);
                perm_requests.insert(
                    request_id.clone(),
                    PendingPermRequest {
                        expiry: now + PERM_REQUEST_TTL,
                        perms: perm_req_arg.perms.clone(),
                        choosers: perm_req_arg.choosers.clone(),
                    },
                );
            }

            // Every chooser yields asset/prefix perms which require the keyring.
            let perm_requires_keyring: bool = !perm_req_arg.choosers.is_empty()
                || perm_req_arg
                    .perms
                    .iter()
                    .any(|perm| perm.requires_keyring());

            let keyring_need_unlock = perm_requires_keyring
                && does_keyring_need_unlock(
                    asset_blob_cache.clone(),
                    asset_keyring.clone(),
                    api_client,
                    username,
                )
                .await
                .is_some();

            let perm_ctxs_guard = perm_ctxs.lock().await;
            let new_requested_perms = perm_req_arg
                .perms
                .iter()
                .filter(|req_perm| !perm_ctxs_guard.iter().any(|p| &p.perm == *req_perm))
                .cloned()
                .collect::<Vec<_>>();

            let perm_req_result = ReplPermRequestResult {
                existing_perms: perm_ctxs_guard.iter().map(|p| p.perm.clone()).collect(),
                requested_perms: new_requested_perms,
                keyring_need_unlock,
                request_id: request_id.clone(),
                url: perm_gate_request_url(perm_gate_launch_tokens, &request_id),
            };
            drop(perm_ctxs_guard);
            send_response::<ReplPermRequestResult, ()>(ws_sink, mid, Ok(perm_req_result), false)
                .await;
        }
        "repl/open_with" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let open_with_arg: ReplOpenWithArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            // The asset-app name is interpolated into a REPL command.
            if !is_valid_open_with_asset_app(&open_with_arg.asset_app) {
                send_bad_request_error(ws_sink, "Invalid asset_app").await;
                return;
            }

            // Issue (or refresh) a token bound to exactly this target. Reused
            // for identical targets so apps that render many links don't grow
            // the map unboundedly.
            let open_token = {
                let mut tokens = asset_app_open_tokens.lock().await;
                let now = std::time::Instant::now();
                tokens.retain(|_, o| now < o.expiry);
                let existing = tokens.iter_mut().find(|(_, o)| {
                    o.asset_app == open_with_arg.asset_app && o.asset == open_with_arg.asset
                });
                if let Some((token, pending_open)) = existing {
                    pending_open.expiry = now + ASSET_APP_OPEN_TOKEN_TTL;
                    Some(token.clone())
                } else if tokens.len() >= MAX_ASSET_APP_OPEN_TOKENS {
                    None
                } else {
                    let token = generate_token();
                    tokens.insert(
                        token.clone(),
                        PendingAssetAppOpen {
                            asset_app: open_with_arg.asset_app.clone(),
                            asset: open_with_arg.asset.clone(),
                            expiry: now + ASSET_APP_OPEN_TOKEN_TTL,
                        },
                    );
                    Some(token)
                }
            };
            let Some(open_token) = open_token else {
                send_bad_gateway_error(ws_sink, mid, "Too many outstanding open_with links").await;
                return;
            };

            let result = ReplOpenWithResult {
                url: perm_gate_origin.mk_url(&format!("/open?token={}", open_token)),
            };
            send_response::<ReplOpenWithResult, ()>(ws_sink, mid, Ok(result), false).await;
        }
        "repl/fetch_og_tags" => {
            let fetch_arg: FetchOgTagsArg = match serde_json::from_value(arg.clone()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            let restricted = !perm_ctxs
                .lock()
                .await
                .iter()
                .any(|p| matches!(p.perm, Perm::Everything));
            match opengraph::fetch_og_tags(&fetch_arg.url, restricted).await {
                Ok(tags) => {
                    send_response::<FetchOgTagsResult, ()>(
                        ws_sink,
                        mid,
                        Ok(FetchOgTagsResult { tags }),
                        false,
                    )
                    .await;
                }
                Err(e) => {
                    send_bad_gateway_error(ws_sink, mid, &e).await;
                }
            }
        }
        "repl/crypt/sign" => {
            let Some(username) = username else {
                send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                return;
            };

            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let crypt_sign_arg: ReplCryptSignArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };

            let message_bytes = match URL_SAFE_NO_PAD.decode(&crypt_sign_arg.message) {
                Ok(bytes) => bytes,
                Err(_e) => {
                    send_response::<ReplCryptSignResult, ReplCryptSignError>(
                        ws_sink,
                        mid,
                        Err(RequestError::Route(ReplCryptSignError::BadMessage)),
                        false,
                    )
                    .await;
                    return;
                }
            };
            let sign_result = match asset_crypt::sign_message(
                io,
                asset_blob_cache,
                asset_keyring,
                api_client,
                username,
                &message_bytes,
            )
            .await
            {
                Ok((signing_key_id, signature)) => ReplCryptSignResult {
                    signer_key_id: format!("u:{}:{}", username, signing_key_id),
                    signature: hex::encode(signature),
                },
                Err(sign_err) => {
                    let e = match sign_err {
                        asset_crypt::SignMessageError::InvalidKey
                        | asset_crypt::SignMessageError::KeyNotFound => {
                            RequestError::Route(ReplCryptSignError::BadKey)
                        }
                        asset_crypt::SignMessageError::BadPassword => {
                            RequestError::Route(ReplCryptSignError::KeyLocked)
                        }
                        asset_crypt::SignMessageError::FetchFailed => {
                            send_bad_gateway_error(
                                ws_sink,
                                mid,
                                "Bad gateway: fetch failed (transient)",
                            )
                            .await;
                            return;
                        }
                    };
                    send_response::<ReplCryptSignResult, ReplCryptSignError>(
                        ws_sink,
                        mid,
                        Err(e),
                        false,
                    )
                    .await;
                    return;
                }
            };

            let resp: ClientMessageResponse<ReplCryptSignResult, ()> = ClientMessageResponse::Ok {
                mid,
                result: sign_result,
                more: false,
            };
            let json_string = serde_json::to_string(&resp).expect("Failed to serialize response");
            let _ = ws_sink
                .send(Message::Text(Utf8Bytes::from(&json_string)))
                .await;
        }
        "repl/crypt/verify" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let crypt_verify_arg: ReplCryptVerifyArg = match serde_json::from_str(&arg.to_string())
            {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };

            let message_bytes = match URL_SAFE_NO_PAD.decode(&crypt_verify_arg.message) {
                Ok(bytes) => bytes,
                Err(_e) => {
                    send_response::<ReplCryptVerifyResult, ReplCryptVerifyError>(
                        ws_sink,
                        mid,
                        Err(RequestError::Route(ReplCryptVerifyError::BadMessage)),
                        false,
                    )
                    .await;
                    return;
                }
            };
            let signature_bytes = match hex::decode(&crypt_verify_arg.signature) {
                // Ed25519 or ECDSA P-384
                Ok(bytes) if matches!(bytes.len(), 64 | 96) => bytes,
                _ => {
                    send_response::<ReplCryptVerifyResult, ReplCryptVerifyError>(
                        ws_sink,
                        mid,
                        Err(RequestError::Route(ReplCryptVerifyError::BadSignature)),
                        false,
                    )
                    .await;
                    return;
                }
            };
            let verify_result = match asset_crypt::verify_signature(
                asset_blob_cache,
                api_client,
                &crypt_verify_arg.signer_key_id,
                &message_bytes,
                &signature_bytes,
            )
            .await
            {
                Ok(is_valid) => ReplCryptVerifyResult { is_valid },
                Err(verify_err) => {
                    let e = match verify_err {
                        asset_crypt::VerifySignatureError::InvalidKey
                        | asset_crypt::VerifySignatureError::KeyNotFound => {
                            RequestError::Route(ReplCryptVerifyError::BadKey)
                        }
                        asset_crypt::VerifySignatureError::FetchFailed => {
                            send_bad_gateway_error(
                                ws_sink,
                                mid,
                                "Bad gateway: fetch failed (transient)",
                            )
                            .await;
                            return;
                        }
                    };
                    send_response::<ReplCryptVerifyResult, ReplCryptVerifyError>(
                        ws_sink,
                        mid,
                        Err(e),
                        false,
                    )
                    .await;
                    return;
                }
            };

            let resp: ClientMessageResponse<ReplCryptVerifyResult, ()> =
                ClientMessageResponse::Ok {
                    mid,
                    result: verify_result,
                    more: false,
                };
            let json_string = serde_json::to_string(&resp).expect("Failed to serialize response");
            let _ = ws_sink
                .send(Message::Text(Utf8Bytes::from(&json_string)))
                .await;
        }
        "asset/get" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let asset_arg: asset::AssetGetArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &asset_arg.name,
                &perm_ctxs,
                false,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_get(asset_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetGetResult,
                        asset::AssetGetError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/list" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let list_arg: asset::AssetEntryListArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_list_prefix_request(
                &api_client,
                list_arg.prefix.as_deref().unwrap_or(""),
                &perm_ctxs,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_entry_list(list_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntryListResult,
                        asset::AssetEntryListError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/list/next" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let list_arg: asset::AssetEntryListNextArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            // NOTE: No additional permission check. Assumption is that the
            // caller was authorized for the first entry/list call.
            match api_client.asset_entry_list_next(list_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntryListResult,
                        asset::AssetEntryListNextError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/iter" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let iter_arg: asset::AssetEntryIterArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_list_prefix_request(
                &api_client,
                iter_arg.prefix.as_deref().unwrap_or(""),
                &perm_ctxs,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_entry_iter(iter_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntryIterResult,
                        asset::AssetEntryIterError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/iter/next" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let iter_arg: asset::AssetEntryIterNextArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            // NOTE: No additional permission check. Assumption is that the
            // caller was authorized for the first entry/list call.
            match api_client.asset_entry_iter_next(iter_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntryIterResult,
                        asset::AssetEntryIterNextError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/search" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let search_arg: asset::AssetEntrySearchArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            match gateway_access_perm_for_asset_list_prefix_request(
                &api_client,
                search_arg.asset_pool_path.as_deref().unwrap_or(""),
                &perm_ctxs,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_entry_search(search_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntrySearchResult,
                        asset::AssetEntrySearchError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/move" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let move_arg: asset::AssetMoveArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &move_arg.source_name,
                &perm_ctxs,
                false,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &move_arg.target_name,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_move(move_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetMoveResult,
                        asset::AssetMoveError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/remove" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let remove_arg: asset::AssetRemoveArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &remove_arg.name,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_remove(remove_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetRemoveResult,
                        asset::AssetRemoveError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/revision/iter" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let rev_iter_arg: asset::AssetRevisionIterArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };

            let asset_name_for_perm_check = match &rev_iter_arg.entry_ref {
                asset::EntryRef::Name(name) => name.clone(),
                asset::EntryRef::EntryId(entry_id) => format!(":{}", entry_id.to_string()),
                _ => {
                    send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                    return;
                }
            };

            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &asset_name_for_perm_check,
                &perm_ctxs,
                false,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }

            match api_client.asset_revision_iter(rev_iter_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetRevisionIterResult,
                        asset::AssetRevisionIterError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/revision/iter/next" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let rev_iter_next_arg: asset::AssetRevisionIterNextArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            // NOTE: No additional permission check. Assumption is that the
            // caller was authorized for the first revision/iter call.
            match api_client.asset_revision_iter_next(rev_iter_next_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetRevisionIterResult,
                        asset::AssetRevisionIterNextError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/revision/get" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let rev_get_arg: asset::AssetRevisionGetArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            let asset_name_for_perm_check = match &rev_get_arg.entry_ref {
                asset::EntryRef::Name(name) => name.clone(),
                asset::EntryRef::EntryId(entry_id) => format!(":{}", entry_id),
                _ => {
                    send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &asset_name_for_perm_check,
                &perm_ctxs,
                false,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_revision_get(rev_get_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetRevisionGetResult,
                        asset::AssetRevisionGetError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/revision/redact" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let redact_get_arg: asset::AssetRevisionRedactArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            let asset_name_for_perm_check = format!(":{}", redact_get_arg.entry_id);
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &asset_name_for_perm_check,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            match api_client.asset_revision_redact(redact_get_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetRevisionRedactResult,
                        asset::AssetRevisionRedactError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/pool/create_shared" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let create_shared_arg: asset::AssetPoolCreateSharedArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            match api_client.asset_pool_create_shared(create_shared_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetPoolCreateSharedResult,
                        asset::AssetPoolCreateSharedError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/pool/list" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            match api_client.asset_pool_list(()).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<asset::AssetPoolListResult, ()> =
                        ClientMessageResponse::Ok {
                            mid: mid.clone(),
                            result: res,
                            more: false,
                        };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/folder/create" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let folder_create_arg: asset::AssetFolderCreateArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &folder_create_arg.name,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }
            // Determine AKM before creating the folder so that we don't use
            // its existence as evidence of the AKM choice.
            let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
                io,
                asset_blob_cache.clone(),
                asset_keyring.clone(),
                api_client.clone(),
                username
                    .as_ref()
                    .map(|s| KeyRecipient::User(s.to_string()))
                    .as_ref(),
                &folder_create_arg.name,
                false,
            )
            .await
            {
                Ok(akm_info) => akm_info,
                Err(e) => {
                    match e {
                        asset_crypt::AkmSelectionError::Abort(msg) => {
                            if io.is_terminal() {
                                errorln!(io, "{}", msg);
                            }
                            tracing::debug!("{}", msg);
                        }
                    }
                    send_bad_request_error(ws_sink, "Decryption key error").await;
                    return;
                }
            };
            match api_client.asset_folder_create(folder_create_arg).await {
                Ok(folder_create_res) => {
                    if folder_create_res
                        .entry
                        .metadata
                        .as_ref()
                        .map(|md| md.content_encrypted.is_none())
                        .unwrap_or(true)
                        && let Some(akm_info) = akm_info.as_ref()
                    {
                        // If this is the first time putting the asset and it's
                        // encrypted, store the encryption metadata.
                        if let Err(e) = asset_crypt::put_asset_encryption_metadata(
                            &api_client,
                            &folder_create_res.entry.name,
                            &akm_info,
                        )
                        .await
                        {
                            send_bad_gateway_error(ws_sink, mid, &e).await;
                            if io.is_terminal() {
                                errorln!(io, "failed to put asset encryption metadata: {}", e);
                            }
                            tracing::debug!("failed to put asset encryption metadata: {}", e);
                            return;
                        }
                    }

                    let resp_ok: ClientMessageResponse<
                        asset::AssetFolderCreateResult,
                        asset::AssetFolderCreateError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: folder_create_res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/acl/set" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let acl_arg: asset::AssetEntryAclSetArg = match serde_json::from_str(&arg.to_string()) {
                Ok(arg) => arg,
                Err(_e) => {
                    send_bad_request_error(
                        ws_sink,
                        &format!("Invalid argument for {}", route.as_str()),
                    )
                    .await;
                    return;
                }
            };
            let asset_name_for_perm_check = match &acl_arg.entry_ref {
                asset::EntryRef::Name(name) => name.clone(),
                asset::EntryRef::EntryId(entry_id) => format!(":{}", entry_id.to_string()),
                _ => {
                    send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &asset_name_for_perm_check,
                &perm_ctxs,
                true,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }

            match api_client.asset_entry_acl_set(acl_arg).await {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntryAclSetResult,
                        asset::AssetEntryAclSetError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        "asset/entry/acl/get_effective" => {
            // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
            let acl_get_effective_arg: asset::AssetEntryAclGetEffectiveArg =
                match serde_json::from_str(&arg.to_string()) {
                    Ok(arg) => arg,
                    Err(_e) => {
                        send_bad_request_error(
                            ws_sink,
                            &format!("Invalid argument for {}", route.as_str()),
                        )
                        .await;
                        return;
                    }
                };
            let asset_name_for_perm_check = match &acl_get_effective_arg.entry_ref {
                asset::EntryRef::Name(name) => name.clone(),
                asset::EntryRef::EntryId(entry_id) => format!(":{}", entry_id.to_string()),
                _ => {
                    send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                    return;
                }
            };
            match gateway_access_perm_for_asset_access_request(
                &api_client,
                &asset_name_for_perm_check,
                &perm_ctxs,
                false,
            )
            .await
            {
                Ok(has_perm) => {
                    if !has_perm {
                        send_bad_authorization_error(ws_sink, mid, "Unauthorized").await;
                        return;
                    }
                }
                Err((_asset_name, e)) => {
                    send_error_response(ws_sink, mid, e).await;
                    return;
                }
            }

            match api_client
                .asset_entry_acl_get_effective(acl_get_effective_arg)
                .await
            {
                Ok(res) => {
                    let resp_ok: ClientMessageResponse<
                        asset::AssetEntryAclGetEffectiveResult,
                        asset::AssetEntryAclGetEffectiveError,
                    > = ClientMessageResponse::Ok {
                        mid: mid.clone(),
                        result: res,
                        more: false,
                    };
                    let json_string =
                        serde_json::to_string(&resp_ok).expect("Failed to re-serialize response");
                    let _ = ws_sink
                        .send(Message::Text(Utf8Bytes::from(&json_string)))
                        .await;
                }
                Err(e) => {
                    send_error_response(ws_sink, mid, e).await;
                }
            }
        }
        _other => {
            send_bad_request_error(ws_sink, "Unknown route").await;
        }
    }
}

// --

/// Used by request handlers to send messages to the websocket client.
///
/// Handlers feed into this sink and the connection loop drains it into the
/// actual websocket. Enables multiplexing of multiple request handlers.
#[derive(Clone)]
struct WsSink {
    tx: UnboundedSender<Message>,
}

impl WsSink {
    async fn send(
        &mut self,
        msg: Message,
    ) -> Result<(), tokio::sync::mpsc::error::SendError<Message>> {
        self.tx.send(msg)
    }
}

// --

//
// Perm-gate
//

fn parse_arg<T: DeserializeOwned>(arg: &serde_json::Value) -> Option<T> {
    // NOTE: Cannot use `serde_json::from_value` here b/c of custom deserialization
    serde_json::from_str(&arg.to_string()).ok()
}

// --

/// Read-only access to the whole asset tree (minus the usual `.keys/`,
/// `vault/`, `.sys/hai.toml` exclusions), plus `Kernel`.
fn perm_gate_default_perms() -> Vec<PermCtx> {
    vec![
        PermCtx {
            perm: Perm::AssetPrefix {
                prefix: String::new(),
                perm: AssetPerm {
                    read: true,
                    write: false,
                },
                prefix_perm: AssetPrefixPerm {
                    create: false,
                    list: true,
                },
            },
            lifetime: PermLifetime::Default,
        },
        PermCtx {
            perm: Perm::Kernel,
            lifetime: PermLifetime::Default,
        },
    ]
}

/// The URL is given to the requesting app, which could use the launch token
/// itself. That only yields a cookie that's HttpOnly and never in the response
/// body, so neither the app's JS nor a kernel's `/http-get` can read it.
fn perm_gate_request_url(perm_gate_launch_tokens: &LaunchTokens, request_id: &str) -> String {
    format!(
        "{}#request_id={}",
        perm_gate_launch_tokens.mint_url(PERM_REQUEST_TTL),
        request_id
    )
}

fn with_perm_gate_security_headers(resp: HttpResponse) -> HttpResponse {
    resp
        // Clickjacking: a requesting app must not be able to frame the
        // perm-gate and trick the user into clicking "Grant".
        .with_header("Content-Security-Policy", "frame-ancestors 'none'")
        .with_header("X-Frame-Options", "DENY")
        // Sever the opener so the requesting app keeps no window handle.
        .with_header("Cross-Origin-Opener-Policy", "same-origin")
        .with_header("Referrer-Policy", "no-referrer")
}

fn is_valid_open_with_asset_app(asset_app: &str) -> bool {
    !asset_app.is_empty()
        && !asset_app
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
}

async fn notify_perm_updated(clients: &Clients, new_perms: &[Perm], chooser_perms: &[Vec<Perm>]) {
    let json = serde_json::json!({
        ".tag": "ok",
        "mid": -1,
        "route": "client/perm/updated",
        "arg": {
            "new_perms": new_perms,
            // `chooser_perms[i]` holds perms resolved from the user's picks
            // for chooser `i` (from request). It includes perms that were
            // already granted, and therefore missing from `new_perms`.
            "chooser_perms": chooser_perms,
        },
    })
    .to_string();
    for tx in clients.lock().await.values() {
        let _ = tx.send(Message::Text(Utf8Bytes::from(json.clone())));
    }
}

async fn get_pending_perm_request(
    perm_request_map: &PermRequestMap,
    request_id: &str,
) -> Option<PendingPermRequest> {
    let map = perm_request_map.lock().await;
    map.get(request_id)
        .filter(|req| std::time::Instant::now() < req.expiry)
        .cloned()
}

/// Serves the perm-gate asset-app.
///
/// Only GETs under `/hai/app/perm-gate/` are served. Everything else is 404.
async fn handle_perm_gate_http(
    io: &Io,
    request: &HttpRequest,
    pg_ctx: &PermGateCtx,
    service_name: &str,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    perm_ctxs: PermCtxs,
    username: Option<&str>,
) -> HttpResponse {
    if request.method != "GET" {
        return HttpResponse::bad_request("Only GET supported");
    }
    let decoded = match urlencoding::decode(&request.path) {
        Ok(p) => p.into_owned(),
        Err(_) => return HttpResponse::bad_request("Invalid URL encoding"),
    };
    // Foward to slash version
    if decoded == PERM_GATE_SERVICE_NAME {
        return HttpResponse::redirect_temp(PERM_GATE_ASSET_PREFIX);
    }
    // If not the perm-gate asset-app -> 404 error.
    let Some(rest) = decoded.strip_prefix(PERM_GATE_ASSET_PREFIX) else {
        return HttpResponse::not_found();
    };
    // Reject all non-standard notation (including our own) in the asset-app
    // path.
    if rest.contains(':') || rest.contains('@') || rest.split('/').any(|seg| seg == "..") {
        return HttpResponse::not_found();
    }
    match pg_ctx.source {
        PermGateSource::Embedded => {
            if rest.is_empty() || rest == "index.html" {
                HttpResponse::ok(PERM_GATE_EMBEDDED_HTML.to_vec(), "text/html; charset=utf-8")
            } else {
                HttpResponse::not_found()
            }
        }
        PermGateSource::AssetStore => {
            handle_get(
                io,
                request,
                service_name,
                &decoded,
                None,
                false,
                asset_blob_cache,
                asset_keyring,
                api_client,
                perm_ctxs,
                username,
                Arc::new(None),
                false,
            )
            .await
        }
    }
}

/// Dedicated perm-gate handler for `/open?token=<token>`
///
/// The purpose of this handler is to allow asset-app A to open asset-app B
/// with a clean separation of permissions (no inheritance) which requires
/// launching a completely separate gateway.
///
/// The token originates from the standard gateway's `repl/open_with` route.
/// The token ensures that web apps cannot launch arbitrary asset-apps.
async fn handle_perm_gate_open(
    request: &HttpRequest,
    pg_ctx: &PermGateCtx,
    asset_app_open_tokens: &AssetAppOpenTokenMap,
) -> HttpResponse {
    let sec_fetch_mode = request.header("Sec-Fetch-Mode").unwrap_or_default();
    if request.header("Origin").is_some()
        || (sec_fetch_mode != "navigate" && !sec_fetch_mode.is_empty())
    {
        // Only top-level navigations. Prevents JS fetch() from following the
        // redirect.
        return HttpResponse::unauthorized();
    }
    let Some(token) = request.query_param("token") else {
        return HttpResponse::bad_request("Missing 'token' query parameter");
    };
    let pending_open = {
        let tokens = asset_app_open_tokens.lock().await;
        tokens
            .get(token)
            .filter(|o| std::time::Instant::now() < o.expiry)
            .cloned()
    };
    let Some(pending_open) = pending_open else {
        return HttpResponse::forbidden();
    };

    let repl_remote = pg_ctx.repl_remote.clone();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(1);
    repl_remote
        .push_cmd(crate::session::CmdInput {
            input: format!("/asset-app.no_open {}", pending_open.asset_app),
            source: session::CmdSource::Internal { print_cmd: false },
            who: None,
            reply_channel: Some(reply_tx),
        })
        .await;
    repl_remote.signal_break();
    match reply_rx.recv().await {
        Some(CmdInputReply::Gateway(Some((url, _addr, _perm_addr)))) => {
            match pending_open.asset.as_deref() {
                Some(asset_name) => {
                    let sep = if url.contains('#') { '&' } else { '#' };
                    HttpResponse::redirect_temp(&format!(
                        "{}{}asset={}",
                        url,
                        sep,
                        encode_asset_fragment(asset_name)
                    ))
                }
                None => HttpResponse::redirect_temp(&url),
            }
        }
        Some(CmdInputReply::Gateway(None)) => {
            HttpResponse::internal_error("Failed to start asset app")
        }
        None => HttpResponse::internal_error("Failed to get response from REPL"),
    }
}

// --

//
// Perm-gate websocket routes
//

//
// route: perm_gate/request/get
//

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGateRequestGetArg {
    request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGateRequestGetResult {
    service_name: String,
    existing_perm_ctxs: Vec<PermCtx>,
    /// Requested perms not already granted.
    requested_perms: Vec<Perm>,
    choosers: Vec<Chooser>,
    keyring_need_unlock: bool,
    expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum PermGateRequestGetError {
    NotFound,
}

//
// route: perm_gate/request/submit
//

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGateRequestSubmitArg {
    request_id: String,
    grant: Vec<PermCtx>,
    #[serde(default)]
    grant_chooser: Vec<Vec<PermCtx>>,
    #[serde(default)]
    keyring_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGateRequestSubmitResult {
    new_perm_ctxs: Vec<PermCtx>,
    all_perm_ctxs: Vec<PermCtx>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = ".tag", rename_all = "snake_case")]
enum PermGateRequestSubmitError {
    NotFound,
    BadLifetime,
    KeyringPasswordRequired,
    KeyringPasswordIncorrect,
}

//
// route: perm_gate/request/deny
//

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGateRequestDenyArg {
    request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGateRequestDenyResult {
    /// True if the request existed (and was removed).
    ok: bool,
}

//
// route: perm_gate/perm/list
//

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGatePermListResult {
    service_name: String,
    all_perm_ctxs: Vec<PermCtx>,
    keyring_need_unlock: bool,
}

//
// route: perm_gate/perm/revoke
//

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGatePermRevokeArg {
    perms: Vec<Perm>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermGatePermRevokeResult {
    revoked: Vec<Perm>,
    all_perm_ctxs: Vec<PermCtx>,
}

async fn handle_perm_gate_message(
    db: Arc<Mutex<rusqlite::Connection>>,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    username: Option<&str>,
    pg_ctx: &PermGateCtx,
    ws_sink: &mut WsSink,
    mid: u64,
    route: &str,
    arg: &serde_json::Value,
) {
    match route {
        "perm_gate/request/get" => {
            let Some(arg) = parse_arg::<PermGateRequestGetArg>(arg) else {
                send_bad_request_error(ws_sink, &format!("Invalid argument for {route}")).await;
                return;
            };
            let Some(pending) =
                get_pending_perm_request(&pg_ctx.target_perm_request_map, &arg.request_id).await
            else {
                send_response::<PermGateRequestGetResult, _>(
                    ws_sink,
                    mid,
                    Err(RequestError::Route(PermGateRequestGetError::NotFound)),
                    false,
                )
                .await;
                return;
            };

            let existing_perm_ctxs = pg_ctx.target_perm_ctxs.lock().await.clone();
            let keyring_need_unlock = (!pending.choosers.is_empty()
                || pending.perms.iter().any(|p| p.requires_keyring())
                || existing_perm_ctxs
                    .iter()
                    .any(|perm_ctx| perm_ctx.perm.requires_keyring()))
                && does_keyring_need_unlock(
                    asset_blob_cache.clone(),
                    asset_keyring.clone(),
                    api_client,
                    username,
                )
                .await
                .is_some();
            let requested_perms = pending
                .perms
                .iter()
                .filter(|p| {
                    !existing_perm_ctxs
                        .iter()
                        .any(|perm_ctx| perm_ctx.perm == **p)
                })
                .cloned()
                .collect();
            let result = PermGateRequestGetResult {
                service_name: pg_ctx.target_service_name.clone(),
                existing_perm_ctxs: existing_perm_ctxs,
                requested_perms,
                choosers: pending.choosers.clone(),
                keyring_need_unlock,
                expires_in_secs: pending
                    .expiry
                    .saturating_duration_since(std::time::Instant::now())
                    .as_secs(),
            };
            send_response::<_, PermGateRequestGetError>(ws_sink, mid, Ok(result), false).await;
        }
        "perm_gate/request/submit" => {
            let Some(arg) = parse_arg::<PermGateRequestSubmitArg>(arg) else {
                send_bad_request_error(ws_sink, &format!("Invalid argument for {route}")).await;
                return;
            };
            fn submit_err(
                e: PermGateRequestSubmitError,
            ) -> Result<PermGateRequestSubmitResult, RequestError<PermGateRequestSubmitError>>
            {
                Err(RequestError::Route(e))
            }
            let Some(pending) =
                get_pending_perm_request(&pg_ctx.target_perm_request_map, &arg.request_id).await
            else {
                send_response(
                    ws_sink,
                    mid,
                    submit_err(PermGateRequestSubmitError::NotFound),
                    false,
                )
                .await;
                return;
            };

            // Check for bad lifetime (default)
            if arg
                .grant
                .iter()
                .chain(arg.grant_chooser.iter().flatten())
                .any(|perm_ctx| perm_ctx.lifetime == PermLifetime::Default)
            {
                send_response(
                    ws_sink,
                    mid,
                    submit_err(PermGateRequestSubmitError::BadLifetime),
                    false,
                )
                .await;
                return;
            }

            let any_granted_requires_keyring = arg
                .grant
                .iter()
                .chain(arg.grant_chooser.iter().flatten())
                .any(|perm_ctx| perm_ctx.perm.requires_keyring());
            let existing_requires_keyring = pg_ctx
                .target_perm_ctxs
                .lock()
                .await
                .iter()
                .any(|perm_ctx| perm_ctx.perm.requires_keyring());
            let keyring_need_unlock = if !any_granted_requires_keyring && !existing_requires_keyring
            {
                None
            } else {
                does_keyring_need_unlock(
                    asset_blob_cache.clone(),
                    asset_keyring.clone(),
                    api_client,
                    username,
                )
                .await
            };

            let keyring_unlocked =
                if let Some((enc_key_info, verifying_key_info)) = keyring_need_unlock {
                    let password = arg.keyring_password.as_deref().unwrap_or("");
                    if password.is_empty() {
                        send_response(
                            ws_sink,
                            mid,
                            submit_err(PermGateRequestSubmitError::KeyringPasswordRequired),
                            false,
                        )
                        .await;
                        return;
                    }
                    let decrypt_unlocked = asset_keyring
                        .lock()
                        .await
                        .unlock_decrypt_key(
                            asset_blob_cache.clone(),
                            api_client,
                            &enc_key_info.recipient_key_id_parts(),
                            password,
                        )
                        .await
                        .is_ok();
                    // NOTE: Unexpected for decryption key & signing key to differ.
                    let signing_unlocked = decrypt_unlocked
                        && asset_keyring
                            .lock()
                            .await
                            .unlock_signing_key(
                                asset_blob_cache.clone(),
                                api_client,
                                &verifying_key_info.recipient_key_id_parts(),
                                password,
                            )
                            .await
                            .is_ok();
                    if !signing_unlocked {
                        send_response(
                            ws_sink,
                            mid,
                            submit_err(PermGateRequestSubmitError::KeyringPasswordIncorrect),
                            false,
                        )
                        .await;
                        return;
                    }
                    true
                } else {
                    false
                };

            // Consume the request to prevent re-use (double submission)
            if pg_ctx
                .target_perm_request_map
                .lock()
                .await
                .remove(&arg.request_id)
                .is_none()
            {
                send_response(
                    ws_sink,
                    mid,
                    submit_err(PermGateRequestSubmitError::NotFound),
                    false,
                )
                .await;
                return;
            }

            let mut perm_ctxs_guard = pg_ctx.target_perm_ctxs.lock().await;
            let mut new_perm_ctxs: Vec<PermCtx> = Vec::new();
            let mut new_until_revoked_perms = Vec::new();
            let mut chooser_perms: Vec<Vec<Perm>> = vec![Vec::new(); pending.choosers.len()];
            let mut add_grant = |granted_perm_ctx: PermCtx| {
                if perm_ctxs_guard
                    .iter()
                    .any(|perm_ctx| perm_ctx.perm == granted_perm_ctx.perm)
                    || new_perm_ctxs
                        .iter()
                        .any(|perm_ctx| perm_ctx.perm == granted_perm_ctx.perm)
                {
                    return;
                }
                perm_ctxs_guard.push(granted_perm_ctx.clone());
                if granted_perm_ctx.lifetime == PermLifetime::UntilRevoked {
                    new_until_revoked_perms.push(granted_perm_ctx.perm.clone());
                }
                new_perm_ctxs.push(granted_perm_ctx);
            };

            // Explicitly requested perms: only perms that were actually
            // requested can be granted.
            for granted_perm_ctx in arg.grant {
                if pending.perms.contains(&granted_perm_ctx.perm) {
                    add_grant(granted_perm_ctx);
                }
            }

            // Chooser grants: `grant_chooser[i]` holds the user's picks for
            // `pending.choosers[i]`. If a pick is incompatible with its
            // chooser, it's ignored (as are out-of-range indices).
            for (chooser_idx, chooser_grants) in arg.grant_chooser.into_iter().enumerate() {
                let Some(chooser) = pending.choosers.get(chooser_idx) else {
                    continue;
                };
                let max_count = match chooser {
                    Chooser::Asset { max_count, .. } => max_count.map(|c| c as usize),
                    Chooser::AssetFolder { .. } => None,
                };
                let mut accepted = 0usize;
                for granted_perm_ctx in chooser_grants {
                    if max_count.is_some_and(|max| accepted >= max) {
                        break;
                    }
                    let Some(perm) = chooser_grant_to_perm(chooser, &granted_perm_ctx.perm) else {
                        continue;
                    };
                    accepted += 1;
                    // Record the pick even if it's redundant with an existing
                    // perm so we can report what was chosen.
                    let picks = &mut chooser_perms[chooser_idx];
                    if !picks.contains(&perm) {
                        picks.push(perm.clone());
                    }
                    add_grant(PermCtx {
                        perm,
                        lifetime: granted_perm_ctx.lifetime,
                    });
                }
            }

            let all_perm_ctxs = perm_ctxs_guard.clone();
            drop(perm_ctxs_guard);

            if let Some(username) = username
                && !new_until_revoked_perms.is_empty()
            {
                let _ = crate::db::merge_gateway_perms(
                    &mut *db.lock().await,
                    username,
                    &pg_ctx.target_service_name,
                    &new_until_revoked_perms,
                );
            }

            let any_chooser_picks = chooser_perms.iter().any(|picks| !picks.is_empty());
            if !new_perm_ctxs.is_empty() || keyring_unlocked || any_chooser_picks {
                notify_perm_updated(
                    &pg_ctx.target_clients,
                    &new_perm_ctxs
                        .iter()
                        .map(|perm_ctx| perm_ctx.perm.clone())
                        .collect::<Vec<_>>(),
                    &chooser_perms,
                )
                .await;
            }

            send_response::<_, PermGateRequestSubmitError>(
                ws_sink,
                mid,
                Ok(PermGateRequestSubmitResult {
                    new_perm_ctxs,
                    all_perm_ctxs,
                }),
                false,
            )
            .await;
        }
        "perm_gate/request/deny" => {
            let Some(arg) = parse_arg::<PermGateRequestDenyArg>(arg) else {
                send_bad_request_error(ws_sink, &format!("Invalid argument for {route}")).await;
                return;
            };
            let ok = pg_ctx
                .target_perm_request_map
                .lock()
                .await
                .remove(&arg.request_id)
                .is_some();
            send_response::<_, ()>(ws_sink, mid, Ok(PermGateRequestDenyResult { ok }), false).await;
        }
        "perm_gate/perm/list" => {
            let perm_ctxs = pg_ctx.target_perm_ctxs.lock().await.clone();
            let keyring_need_unlock = perm_ctxs
                .iter()
                .any(|perm_ctx| perm_ctx.perm.requires_keyring())
                && does_keyring_need_unlock(
                    asset_blob_cache.clone(),
                    asset_keyring.clone(),
                    api_client,
                    username,
                )
                .await
                .is_some();
            send_response::<_, ()>(
                ws_sink,
                mid,
                Ok(PermGatePermListResult {
                    service_name: pg_ctx.target_service_name.clone(),
                    all_perm_ctxs: perm_ctxs,
                    keyring_need_unlock,
                }),
                false,
            )
            .await;
        }
        "perm_gate/perm/revoke" => {
            let Some(arg) = parse_arg::<PermGatePermRevokeArg>(arg) else {
                send_bad_request_error(ws_sink, &format!("Invalid argument for {route}")).await;
                return;
            };
            let mut revoked = Vec::new();
            let mut perm_ctxs_guard = pg_ctx.target_perm_ctxs.lock().await;
            perm_ctxs_guard.retain(|perm_ctx| {
                if arg.perms.contains(&perm_ctx.perm) {
                    revoked.push(perm_ctx.perm.clone());
                    false
                } else {
                    true
                }
            });
            let all_perm_ctxs = perm_ctxs_guard.clone();
            drop(perm_ctxs_guard);

            // Revoking also forgets.
            if let Some(username) = username {
                let mut conn = db.lock().await;
                let remembered =
                    crate::db::load_gateway_perms(&conn, username, &pg_ctx.target_service_name);
                let remaining: Vec<Perm> = remembered
                    .iter()
                    .filter(|p| !arg.perms.contains(p))
                    .cloned()
                    .collect();
                if remaining.len() != remembered.len() {
                    let _ = crate::db::clear_gateway_perms(
                        &conn,
                        username,
                        &pg_ctx.target_service_name,
                    );
                    if !remaining.is_empty() {
                        let _ = crate::db::merge_gateway_perms(
                            &mut conn,
                            username,
                            &pg_ctx.target_service_name,
                            &remaining,
                        );
                    }
                }
            }

            if !revoked.is_empty() {
                notify_perm_updated(&pg_ctx.target_clients, &[], &[]).await;
            }

            send_response::<_, ()>(
                ws_sink,
                mid,
                Ok(PermGatePermRevokeResult {
                    revoked,
                    all_perm_ctxs,
                }),
                false,
            )
            .await;
        }
        _ => send_bad_request_error(ws_sink, "Unknown route").await,
    }
}

// --

/// If keyring needs unlocking, returns key-info for encryption and signing
/// keys.
///
/// WARNING: Does not properly handle or report the unexpected case where only
/// one of the encryption or signing keys exists as this is not a supported
/// scenario currently.
async fn does_keyring_need_unlock(
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    username: Option<&str>,
) -> Option<(EncryptKeyInfo, VerifyingKeyInfo)> {
    let unlocked_keyring_required = if let Some(username) = username {
        (
            asset_crypt::get_encryption_key(
                asset_blob_cache.clone(),
                api_client,
                &KeyRecipient::User(username.to_string()),
                None,
            )
            .await
            .ok()
            .flatten(),
            asset_crypt::get_verifying_key(
                asset_blob_cache.clone(),
                api_client,
                &KeyRecipient::User(username.to_string()),
                None,
            )
            .await
            .ok()
            .flatten(),
        )
    } else {
        (None, None)
    };

    if let (Some(unlocked_enc_keyring_required), Some(unlocked_sign_keyring_required)) =
        unlocked_keyring_required
    {
        let mut kr = asset_keyring.lock().await;
        let can_unlock_enc = kr
            .can_unlock_decrypt_key(
                asset_blob_cache.clone(),
                api_client,
                &unlocked_enc_keyring_required.recipient_key_id_parts(),
            )
            .await;
        let can_unlock_sign = kr
            .can_unlock_signing_key(
                asset_blob_cache.clone(),
                api_client,
                &unlocked_sign_keyring_required.recipient_key_id_parts(),
            )
            .await;
        if can_unlock_enc && can_unlock_sign {
            None
        } else {
            Some((
                unlocked_enc_keyring_required,
                unlocked_sign_keyring_required,
            ))
        }
    } else {
        None
    }
}

// --

// --

//
// Chooser grant validation
//

/// True if `granted` does not exceed `requested`.
fn asset_perm_within(granted: &AssetPerm, requested: &AssetPerm) -> bool {
    (!granted.read || requested.read) && (!granted.write || requested.write)
}

/// True if `granted` does not exceed `requested`.
fn asset_prefix_perm_within(granted: &AssetPrefixPerm, requested: &AssetPrefixPerm) -> bool {
    (!granted.create || requested.create) && (!granted.list || requested.list)
}

/// Assets that a chooser must never hand out, mirroring the exclusions that
/// `Perm::AssetPrefix` applies.
fn is_protected_asset_name(name: &str) -> bool {
    name.starts_with(".keys/") || name.starts_with("vault/") || name.starts_with(".sys/hai.toml")
}

/// Validates and normalizes an entry-id grant against the requested perm.
fn chooser_entry_id_grant(entry_id: &str, perm: &AssetPerm, requested: &AssetPerm) -> Option<Perm> {
    // Canonical form does not use leading `:`
    let entry_id = entry_id.strip_prefix(':').unwrap_or(entry_id);
    if entry_id.is_empty()
        || entry_id.contains(':')
        || (!perm.read && !perm.write)
        || !asset_perm_within(perm, requested)
    {
        return None;
    }
    Some(Perm::AssetEntryId {
        entry_id: entry_id.to_string(),
        perm: perm.clone(),
    })
}

/// Checks whether a perm granted via the perm-gate for `chooser` is compatible
/// with what the chooser requested.
///
/// Returns the (normalized) perm to grant, or `None` if the grant must be
/// ignored.
///
/// NOTE: `ChooserAssetFilter` is intentionally not enforced. It's a UI hint
/// for the perm-gate's picker.
fn chooser_grant_to_perm(chooser: &Chooser, granted: &Perm) -> Option<Perm> {
    match (chooser, granted) {
        (
            Chooser::Asset {
                by_entry_id: false,
                perm: requested,
                ..
            },
            Perm::AssetName { name, perm },
        ) => {
            if name.is_empty()
                || name.starts_with(':')
                || name.ends_with('/')
                || is_protected_asset_name(name)
                || (!perm.read && !perm.write)
                || !asset_perm_within(perm, requested)
            {
                return None;
            }
            Some(granted.clone())
        }
        // Assets and folders chosen by entry_id are both granted as
        // `AssetEntryId`. WARN: Giving access to a folder via entry_id may
        // have some untested limitations.
        (
            Chooser::Asset {
                by_entry_id: true,
                perm: requested,
                ..
            }
            | Chooser::AssetFolder {
                by_entry_id: true,
                perm: requested,
                ..
            },
            Perm::AssetEntryId { entry_id, perm },
        ) => chooser_entry_id_grant(entry_id, perm, requested),
        (
            Chooser::AssetFolder {
                by_entry_id: false,
                perm: requested,
                prefix_perm: requested_prefix_perm,
            },
            Perm::AssetPrefix {
                prefix,
                perm,
                prefix_perm,
            },
        ) => {
            // Reject whole-pool prefixes ("" = all private assets, "/" = all
            // public assets).
            if !prefix.ends_with('/')
                || prefix == "/"
                || prefix.starts_with(':')
                || is_protected_asset_name(prefix)
                || !asset_perm_within(perm, requested)
                || !asset_prefix_perm_within(prefix_perm, requested_prefix_perm)
            {
                return None;
            }
            Some(granted.clone())
        }
        _ => None,
    }
}

// --

fn generate_random_string(length: usize) -> String {
    (0..length)
        .map(|_| {
            let idx = rand::rng().random_range(0..62);
            let chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            chars[idx] as char
        })
        .collect()
}

fn generate_kernel_id() -> String {
    generate_random_string(12)
}

pub fn generate_token() -> String {
    generate_random_string(32)
}
