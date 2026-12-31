use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::api::client::HaiClient;
use crate::asset_cache::AssetBlobCache;
use crate::asset_helper;
use crate::feature::gateway;
use crate::feature::gateway_origin::{GATEWAY_HOST_ENV_VAR, GatewayHost, PublicOrigin};
use crate::io::{Io, Out};
use crate::repl_remote::ReplRemote;
use crate::session::SessionState;
use crate::{errorln, outln};

/// Launches an asset-app (or reuses its running gateway).
///
/// Use this to launch an asset-app from commands running in the CLI/REPL (e.g.
/// /asset, /asset-open, /asset-app) or via the kernel. Not for use through
/// gateway.
///
/// WARNING: Requires an unrestricted session. This is strict because it's
/// dangerous to allow a restricted session to launch an asset-app (and see the
/// token & connection parameters) with greater permissions than itself (not to
/// mention the spoofing).
///
/// # Returns
///
/// Some((url to open, gateway addr, permission-server addr)) on success.
pub async fn start_app_and_launch_browser(
    io: &Io,
    config_path_override: Option<&str>,
    session: &mut SessionState,
    db: Arc<Mutex<rusqlite::Connection>>,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    cmd_filters: Vec<crate::cmd_registry::Filter>,
    username: Option<&str>,
    update_asset_tx: tokio::sync::mpsc::Sender<crate::asset_async_writer::WorkerAssetMsg>,
    is_task_mode_step: bool,
    prog_asset_name: &str,
    target_asset_name: Option<&str>,
    skip_browser_launch: bool,
    reuse_existing_gateway: bool,
    // When set, a local filesystem path to a vite project. `npm run dev` is
    // launched there and GET requests under `prog_asset_name` are proxied to
    // the vite dev server.
    dev_mode: Option<&str>,
) -> Option<(String, SocketAddr, SocketAddr)> {
    if !crate::feature::access::is_unrestricted(session.access.as_ref()) {
        errorln!(
            io,
            "access denied: launching an asset-app requires unrestricted access"
        );
        return None;
    }

    let prog_asset_name = asset_helper::expand_pub_asset_name(prog_asset_name, &session.account);
    let target_asset_name =
        target_asset_name.map(|n| asset_helper::expand_pub_asset_name(n, &session.account));

    if reuse_existing_gateway {
        if let Some(gateway_info) = session
            .gateways
            .iter()
            .find(|g| g.service_name == prog_asset_name && (!is_task_mode_step || g.is_task_step))
        {
            let final_url =
                get_launch_url(&gateway_info.launch_tokens, target_asset_name.as_deref());
            outln!(io, "Reusing existing gateway. Asset app URL: {}", final_url);
            if !skip_browser_launch {
                outln!(io, "Opening asset app in browser");
                if let Err(e) = io.open_url(&final_url) {
                    errorln!(io, "failed to open asset app in browser: {}", e);
                }
            }
            return Some((final_url, gateway_info.addr, gateway_info.perm_addr));
        }
    }

    if let Some((
        final_url,
        addr,
        perm_addr,
        clients,
        cancel_token,
        auth_token,
        launch_tokens,
        perm_gate_launch_url,
    )) = start_app(
        io,
        config_path_override,
        ReplRemote::from_session(session),
        db,
        asset_blob_cache,
        session.asset_keyring.clone(),
        api_client,
        cmd_filters,
        username,
        update_asset_tx,
        &prog_asset_name,
        target_asset_name.as_deref(),
        dev_mode,
    )
    .await
    {
        if skip_browser_launch {
            outln!(io, "Asset app URL: {}", final_url);
        } else {
            outln!(io, "Opening asset app in browser: {}", final_url);
            if let Err(e) = io.open_url(&final_url) {
                errorln!(io, "failed to open asset app in browser: {}", e);
            }
        }
        outln!(io, "Perm-gate launch URL: {}", perm_gate_launch_url);
        session.gateways.push(crate::session::GatewayInfo {
            service_name: prog_asset_name.to_string(),
            is_task_step: is_task_mode_step,
            addr,
            perm_addr,
            clients,
            cancel_token,
            auth_token,
            launch_tokens,
        });
        Some((final_url, addr, perm_addr))
    } else {
        None
    }
}

/// Launches a gateway server (websocket + http) to serve the asset app.
///
/// # Arguments
/// - `local_dev_path`: If set, a local filesystem path to a vite project.
///   `npm run dev` is launched there and GET requests under `prog_asset_name`
///   are proxied to the vite dev server.
pub async fn start_app(
    io: &Io,
    config_path_override: Option<&str>,
    repl_remote: ReplRemote,
    db: Arc<Mutex<rusqlite::Connection>>,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<crate::feature::asset_keyring::AssetKeyring>>,
    api_client: &HaiClient,
    cmd_filters: Vec<crate::cmd_registry::Filter>,
    username: Option<&str>,
    update_asset_tx: tokio::sync::mpsc::Sender<crate::asset_async_writer::WorkerAssetMsg>,
    prog_asset_name: &str,
    target_asset_name: Option<&str>,
    local_dev_path: Option<&str>,
) -> Option<(
    String,
    SocketAddr,
    SocketAddr,
    gateway::Clients,
    tokio_util::sync::CancellationToken,
    String,
    gateway::LaunchTokens,
    String,
)> {
    let gateway_host = match GatewayHost::from_env() {
        Ok(gateway_host) => gateway_host,
        Err(e) => {
            errorln!(io, "{}", e);
            return None;
        }
    };
    // Do not allow proxy of vite websocket when the gateway host is public
    // since it's only intended for development.
    if local_dev_path.is_some() && gateway_host.is_public() {
        errorln!(
            io,
            "dev mode is not available when {} is set",
            GATEWAY_HOST_ENV_VAR
        );
        return None;
    }

    // If local_dev_path set, launches a vite dev server (`npm run dev`) in the
    // provided project directory on a free port.
    let vite_proxy = if let Some(vite_project_path) = local_dev_path {
        match launch_vite_dev_server(&io.out, vite_project_path, prog_asset_name).await {
            Some(vite_proxy) => Some(vite_proxy),
            None => {
                errorln!(io, "failed to launch vite dev server");
                return None;
            }
        }
    } else {
        None
    };

    if let Ok((
        addr,
        perm_addr,
        clients,
        cancel_token,
        auth_token,
        launch_tokens,
        perm_gate_launch_tokens,
    )) = crate::feature::gateway::launch_gateway(
        io,
        config_path_override,
        repl_remote,
        db.clone(),
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client.clone(),
        cmd_filters,
        username,
        update_asset_tx.clone(),
        None,
        &prog_asset_name,
        vite_proxy,
        &gateway_host,
    )
    .await
    .inspect_err(|e| {
        errorln!(io, "failed to launch gateway: {}", e);
    }) {
        let final_url = get_launch_url(&launch_tokens, target_asset_name);
        let final_perm_gate_url = get_launch_url(&perm_gate_launch_tokens, None);
        Some((
            final_url,
            addr,
            perm_addr,
            clients,
            cancel_token,
            auth_token,
            launch_tokens,
            final_perm_gate_url,
        ))
    } else {
        None
    }
}

/// Launches a vite dev server via `npm run dev` in `vite_project_path`.
///
/// A free port is chosen automatically and passed to vite. Returns the host
/// (e.g. "127.0.0.1:5173") once the server is accepting connections, or `None`
/// if it fails to start.
///
/// The spawned process is detached: it inherits stdio and is not tracked for
/// shutdown.
async fn launch_vite_dev_server(
    out: &Out,
    vite_project_path: &str,
    asset_app_prefix: &str,
) -> Option<gateway::ViteProxy> {
    // Pick a free port by binding to :0 and immediately releasing it. There's
    // a small race window before vite binds, but --strictPort ensures we fail
    // loudly rather than silently drifting to another port.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        let port = listener.local_addr().ok()?.port();
        drop(listener);
        port
    };

    let vite_host = format!("127.0.0.1:{}", port);

    outln!(
        out,
        "Launching vite dev server (`npm run dev`) in {} on http://{}",
        vite_project_path,
        vite_host
    );

    // Assumption: generally, canonicalization of the asset prefix is done via
    // a redirect by the gateway during asset lookup. Vite doesn't do this
    // redirection, so keep it as consistent as possible, add a trailing slash.
    let asset_app_prefix = if asset_app_prefix.ends_with('/') {
        asset_app_prefix.to_string()
    } else {
        format!("{}/", asset_app_prefix)
    };

    let spawn_result = tokio::process::Command::new("npm")
        .arg("run")
        .arg("dev")
        .arg("--")
        .arg("--base")
        .arg(asset_app_prefix.clone())
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .arg("--strictPort")
        .current_dir(vite_project_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn();

    let _child = match spawn_result {
        Ok(child) => child,
        Err(e) => {
            errorln!(out, "failed to spawn `npm run dev`: {}", e);
            return None;
        }
    };
    // Intentionally detach the child: dropping the handle without waiting lets
    // it keep running for the duration of the dev session.
    // FIXME: Remove memory leak by returning proxy process and adding it to
    // `session.gateways`.
    std::mem::forget(_child);

    // Wait for vite to start accepting connections (up to ~30s).
    for _ in 0..150 {
        if tokio::net::TcpStream::connect(&vite_host).await.is_ok() {
            return Some(gateway::ViteProxy {
                host: vite_host,
                asset_prefix: asset_app_prefix.to_string(),
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    errorln!(out, "timed out waiting for vite dev server to start");
    None
}

/// URL of the asset-app itself. Requires the browser to have the auth cookie,
/// so use `get_launch_url` for a URL to open.
pub fn get_asset_app_url(public_origin: &PublicOrigin, prog_asset_name: &str) -> String {
    if asset_helper::get_public_asset_url(prog_asset_name).is_some() {
        public_origin.mk_url(prog_asset_name)
    } else {
        public_origin.mk_url(&format!("/~/{}", prog_asset_name))
    }
}

/// One-time URL that authenticates the browser and forwards to the asset-app.
fn get_launch_url(
    launch_tokens: &gateway::LaunchTokens,
    target_asset_name: Option<&str>,
) -> String {
    let launch_url = launch_tokens.mint_url(gateway::LAUNCH_TOKEN_TTL);
    match target_asset_name {
        Some(target) => {
            let encoded_target = urlencoding::encode(target)
                .replace("%2F", "/")
                .replace("%2B", "+");
            format!("{}#asset={}", launch_url, encoded_target)
        }
        None => launch_url,
    }
}

// --

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpenWithHandler {
    AssetApp { asset_name: String },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OpenWithEntry {
    pub handler: OpenWithHandler,
}

pub const OPEN_WITH_MD_KEY: &str = "open_with";
pub const FORMAT_DOC_OPEN_WITH_MD_KEY: &str = "format_open_with";
const FORMAT_DOC_KEY: &str = crate::reader_view::FORMAT_DOC_KEY;

pub fn get_open_with_entries(md: &serde_json::Value) -> Option<Vec<OpenWithEntry>> {
    get_open_with_entries_for_key(md, OPEN_WITH_MD_KEY)
}

fn get_open_with_entries_for_key(md: &serde_json::Value, key: &str) -> Option<Vec<OpenWithEntry>> {
    let open_with_entries = md.get(key)?;
    let arr = open_with_entries.as_array()?;

    let entries: Vec<OpenWithEntry> = arr
        .iter()
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();

    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

/// Fetches the `format_open_with` entries from the metadata of the asset's
/// `format_doc` (if any).
///
/// Fetch/parse errors are treated as having no entries.
async fn get_format_doc_open_with_entries(
    md: &serde_json::Value,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    access: Option<&[&crate::feature::access::Perm]>,
) -> Option<Vec<OpenWithEntry>> {
    let format_doc = md.get(FORMAT_DOC_KEY)?.as_str()?;
    let (md_bytes, _) = crate::asset_reader::get_only_asset_metadata(
        asset_blob_cache,
        api_client,
        format_doc,
        false,
        access,
    )
    .await
    .ok()?;
    let format_doc_md: serde_json::Value = serde_json::from_slice(&md_bytes?).ok()?;
    get_open_with_entries_for_key(&format_doc_md, FORMAT_DOC_OPEN_WITH_MD_KEY)
}

/// Currently, best match is simply the first entry.
///
/// Precedence: asset's `open_with` > format_doc's `format_open_with`.
pub async fn get_best_match_open_with_entry(
    md: &serde_json::Value,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    access: Option<&[&crate::feature::access::Perm]>,
) -> Option<OpenWithEntry> {
    if let Some(open_with_entries) = get_open_with_entries(md) {
        return open_with_entries.into_iter().next();
    }
    get_format_doc_open_with_entries(md, asset_blob_cache, api_client, access)
        .await?
        .into_iter()
        .next()
}
