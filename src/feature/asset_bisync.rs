//! `hai bisync`: bidirectional sync between asset prefixes (treated as
//! folders) and local folders.
//!
//! Experimental feature: AI driven to quickly test utility.
//!
//! For each (prefix, local folder) pair:
//!
//! 1. Startup: sync-down (creates/resumes `.haisync`), start file-watcher,
//!    then sync-up (pushes changes made while bisync wasn't running).
//! 2. Remote changes: a `notify/listen` websocket using the asset-pool cursor
//!    from `.haisync` triggers a sync-down.
//! 3. Local changes: a recursive file-watcher triggers a debounced sync-up.
//!
//! All sync ops for a pair are serialized in a single task. Pairs run
//! concurrently and independently.
//!
//! Safety: If the local folder (or its `.haisync`) disappears, the pair is
//! stopped rather than treating it as a mass delete. Users often delete a
//! parent folder without realizing a child is being synced.
//!
//! Exclusivity: Each bisync process registers its sync roots in a lock
//! registry. Manual `/asset-sync-up` and `/asset-sync-down` commands register
//! in the same registry for their duration (see [`acquire_manual_sync_lock`]),
//! so they can't run concurrently with bisync (or each other) on overlapping
//! folders.

use futures::StreamExt;
use futures::stream::FuturesUnordered;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher, event::ModifyKind};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;

use crate::api::client::HaiClient;
use crate::asset_async_writer::{self, WorkerAssetMsg};
use crate::asset_cache::AssetBlobCache;
use crate::asset_sync::{self, HaiSyncState, SyncDownAction, SyncUpAction};
use crate::ctrlc_handler::CtrlcHandler;
use crate::feature::access::Access;
use crate::feature::asset_crypt::KeyRecipient;
use crate::feature::asset_keyring::AssetKeyring;
use crate::feature::daemon;
use crate::io::Io;
use crate::{errorln, outln, warnln};

/// Time to wait before syncing up local changes
const DEBOUNCE_QUIET: Duration = Duration::from_millis(500);

/// Time until sync-up happens even if local changes keep occurring.
const DEBOUNCE_MAX: Duration = Duration::from_secs(5);

/// Poll interval in case remote notifications are missed.
const POLL_INTERVAL: Duration = Duration::from_secs(60);

/// After a sync op writes files, wait this long for the file-watcher to
/// report them so they can be discarded as self-inflicted.
const SELF_EVENT_GRACE: Duration = Duration::from_millis(300);

const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_DEAD_AFTER: Duration = Duration::from_secs(55);
const WS_MIN_CONNECT_INTERVAL: Duration = Duration::from_secs(1);

/// A connection shorter than this counts as a failure (for backoff).
const WS_HEALTHY_AFTER: Duration = Duration::from_secs(5);
const WS_MAX_BACKOFF_SECS: u64 = 60;

/// Bump on incompatible changes to JSON events or commands.
pub const JSON_PROTOCOL_VERSION: u32 = 1;

pub struct BisyncPair {
    /// Remote folder prefix (ends with `/` unless it's the root)
    pub prefix: String,
    /// Absolute local folder (sync root)
    pub root: PathBuf,
    /// For UI: the local path as it was specified
    pub label: String,
    /// Asset names the server rejected
    pub rejected_names: asset_sync::RejectedNames,
}

pub struct BisyncCtx {
    /// For sync internals. In JSON mode, this writes to stderr.
    pub io: Io,
    pub emit: Emitter,
    pub api_client: HaiClient,
    pub username: String,
    pub asset_blob_cache: Arc<AssetBlobCache>,
    pub asset_keyring: Arc<Mutex<AssetKeyring>>,
    pub update_asset_tx: mpsc::Sender<WorkerAssetMsg>,
    pub debug: bool,
}

/// (generation, cursor) published after every sync-down.
type CursorState = (u64, Option<String>);

/// Requests to stop, from ctrl+c or the controller (stdin).
#[derive(Debug)]
enum Control {
    /// ctrl+c: graceful the first time, forced after that.
    Interrupt,
    Stop {
        force: bool,
    },
}

/// Commands read from stdin in JSON mode.
#[derive(Deserialize, Debug)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ClientCmd {
    Stop {
        #[serde(default)]
        force: bool,
    },
}

/// Entry point for the `hai bisync` CLI subcommand.
///
/// Returns the process exit code.
pub async fn cli_main(
    sync_pairs: Vec<(String, String)>,
    user: Option<String>,
    config_path_override: Option<&str>,
    access: Option<Access>,
    debug: bool,
    json: bool,
    ctrlc_handler: &mut CtrlcHandler,
) -> u8 {
    // Headless: never prompt for input. In JSON mode, stdout is reserved for
    // events so everything else (sync internals, alerts) goes to stderr.
    let io = if json {
        Io::new(StderrOutput, crate::io::NoopInput::new())
    } else {
        Io::new(crate::io::StdioOutput::new(), crate::io::NoopInput::new())
    };
    let emit = Emitter {
        json,
        io: io.clone(),
        debug,
    };

    let (control_tx, control_rx) = mpsc::unbounded_channel::<Control>();
    let (_interrupt_guard, interrupt) = ctrlc_handler.interrupt_notify();
    let _interrupt_bridge = AbortOnDrop(tokio::spawn({
        let control_tx = control_tx.clone();
        async move {
            loop {
                interrupt.notified().await;
                if control_tx.send(Control::Interrupt).is_err() {
                    return;
                }
            }
        }
    }));
    if json {
        spawn_stdin_reader(control_tx.clone(), emit.clone());
    }
    drop(control_tx);

    let (ok, forced) = match run(
        io,
        &emit,
        sync_pairs,
        user,
        config_path_override,
        access,
        debug,
        control_rx,
    )
    .await
    {
        Ok(res) => res,
        Err(error) => {
            emit.emit(BisyncEvent::Fatal { error });
            (false, false)
        }
    };
    emit.emit(BisyncEvent::Exited { ok, forced });
    if ok { 0 } else { 1 }
}

/// Returns (ok, forced).
#[allow(clippy::too_many_arguments)]
async fn run(
    io: Io,
    emit: &Emitter,
    specs: Vec<(String, String)>,
    user: Option<String>,
    config_path_override: Option<&str>,
    access: Option<Access>,
    debug: bool,
    control_rx: mpsc::UnboundedReceiver<Control>,
) -> Result<(bool, bool), BisyncError> {
    let db = crate::db::open_db()
        .map(|db| Arc::new(Mutex::new(db)))
        .map_err(|e| {
            BisyncError::new(
                ErrorCode::Database,
                format!("failed to open database: {}", e),
            )
        })?;
    let force_username = user.or(std::env::var("HAI_USER").ok().filter(|s| !s.is_empty()));
    let account = match force_username {
        Some(username) if username == "_" => None,
        Some(username) => match crate::db::get_account_by_username(&*db.lock().await, &username) {
            Ok(Some(account)) => Some(account),
            Ok(None) => {
                return Err(BisyncError::new(
                    ErrorCode::AccountUnavailable,
                    format!("`{}` is unavailable (try /account-login)", username),
                ));
            }
            Err(e) => {
                return Err(BisyncError::new(
                    ErrorCode::Database,
                    format!("failed to get account: {}", e),
                ));
            }
        },
        None => crate::db::get_active_account(&*db.lock().await).map_err(|e| {
            BisyncError::new(
                ErrorCode::Database,
                format!("failed to get active account: {}", e),
            )
        })?,
    };
    let Some(account) = account else {
        return Err(BisyncError::new(
            ErrorCode::NotLoggedIn,
            "bisync requires a logged-in account (try `hai login`)",
        ));
    };

    let cfg = crate::feature::config_sync::get_merged_config(
        config_path_override,
        db.clone(),
        Some(account.username.as_str()),
    )
    .await
    .map_err(|e| BisyncError::new(ErrorCode::Config, format!("failed to read config: {}", e)))?;
    let (asset_blob_path, disable_asset_cache) = match crate::config::mk_asset_blob_cache() {
        Ok(path) => (path, cfg.asset_blob_cache_size == 0),
        Err(_e) => (crate::config::get_asset_blob_cache_path(), true),
    };
    let asset_blob_cache = Arc::new(
        AssetBlobCache::new(asset_blob_path)
            .with_cache_disabled(disable_asset_cache)
            .with_max_size(cfg.asset_blob_cache_size),
    );
    let asset_keyring = Arc::new(Mutex::new(AssetKeyring::new(cfg.use_os_keyring)));
    let api_client = crate::session::mk_api_client_from_account(Some(&account));

    // FUTURE: How should decryption of assets using rotated keys be handled?
    daemon::ensure_primary_decrypt_key_unlocked(
        &io,
        &api_client,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        Some(account.username.as_str()),
    )
    .await
    .map_err(|e| BisyncError::new(ErrorCode::DecryptKeyUnavailable, e.to_string()))?;

    let (update_asset_tx, update_asset_rx) = mpsc::channel::<WorkerAssetMsg>(100);
    tokio::spawn(asset_async_writer::worker_update_asset(
        io.out.clone(),
        asset_blob_cache.clone(),
        update_asset_rx,
        db.clone(),
        debug,
    ));

    let pairs = prepare_pairs(&io, &api_client, &account, access.as_ref(), specs).await?;
    // Blocks other bisync processes from running on these pairs
    let _lock = acquire_lock(&pairs)?;

    let ctx = Arc::new(BisyncCtx {
        io: io.clone(),
        emit: emit.clone(),
        api_client,
        username: account.username.clone(),
        asset_blob_cache,
        asset_keyring,
        update_asset_tx: update_asset_tx.clone(),
        debug,
    });

    let res = run_bisync_loop(ctx, pairs, control_rx).await;
    asset_async_writer::flush_asset_updates(&update_asset_tx).await;
    Ok(res)
}

/// Reads JSON commands from stdin on a dedicated thread. (tokio's stdin can
/// block runtime shutdown on a pending read; a detached thread can't.)
fn spawn_stdin_reader(control_tx: mpsc::UnboundedSender<Control>, emit: Emitter) {
    std::thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<ClientCmd>(line) {
                Ok(ClientCmd::Stop { force }) => {
                    if control_tx.send(Control::Stop { force }).is_err() {
                        return;
                    }
                }
                Err(e) => emit.emit(BisyncEvent::CommandError {
                    line: line.to_string(),
                    error: e.to_string(),
                }),
            }
        }
        // EOF: the controller is gone (or closed stdin to request a stop)
        let _ = control_tx.send(Control::Stop { force: false });
    });
}

/// Validates & normalizes (prefix, local path) specs:
/// - Prefixes are folders (trailing `/`); `//` expands to the user's public
///   folder. Identical/nested prefixes across pairs are allowed.
/// - Local folders must not overlap each other, be nested in another sync
///   root, or contain one.
/// - Read & write access to each prefix.
pub async fn prepare_pairs(
    io: &Io,
    api_client: &HaiClient,
    account: &crate::db::Account,
    access: Option<&Access>,
    specs: Vec<(String, String)>,
) -> Result<Vec<BisyncPair>, BisyncError> {
    use ErrorCode as C;
    if specs.is_empty() {
        return Err(BisyncError::new(
            C::InvalidArgs,
            "no sync pairs given (use -s <prefix> <path>)",
        ));
    }
    let account_opt = Some(account.clone());
    let mut pairs: Vec<BisyncPair> = vec![];
    for (prefix, path) in specs {
        let prefix = with_trailing_slash(&crate::asset_helper::expand_pub_asset_name(
            prefix.trim(),
            &account_opt,
        ));
        let expanded = shellexpand::full(&path)
            .map_err(|e| {
                BisyncError::new(
                    C::InvalidPath,
                    format!("undefined path variable: {}", e.var_name),
                )
            })?
            .into_owned();
        let raw = Path::new(&expanded);
        let root = if raw.exists() {
            if !raw.is_dir() {
                return Err(BisyncError::new(
                    C::InvalidPath,
                    format!("'{}' exists but is not a folder", path),
                ));
            }
            raw.canonicalize().map_err(|e| {
                BisyncError::new(
                    C::InvalidPath,
                    format!("failed to resolve '{}': {}", path, e),
                )
            })?
        } else {
            canonicalize_lenient(raw).map_err(|e| {
                BisyncError::new(
                    C::InvalidPath,
                    format!("failed to resolve '{}': {}", path, e),
                )
            })?
        };

        // Sync-root nesting checks (sync-down/up also check, but failing
        // upfront is friendlier).
        let existing_dir = root.ancestors().find(|p| p.is_dir()).map(Path::to_path_buf);
        if let Some(existing_dir) = existing_dir {
            match asset_sync::resolve_haisync(&existing_dir) {
                Ok(Some(res)) if res.sync_root != root => {
                    return Err(BisyncError::new(
                        C::SyncRootConflict,
                        format!(
                            "'{}' is inside another sync root '{}'",
                            path,
                            res.sync_root.display()
                        ),
                    ));
                }
                Ok(Some(res)) if with_trailing_slash(&res.state.remote_prefix) != prefix => {
                    return Err(BisyncError::new(
                        C::SyncRootConflict,
                        format!(
                            "'{}' is already synced with '{}' (not '{}'). Remove its .haisync to re-initialize.",
                            path, res.state.remote_prefix, prefix
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(BisyncError::new(
                        C::SyncRootConflict,
                        format!("'{}': {}", path, e),
                    ));
                }
            }
        }
        if root.is_dir()
            && let Some(nested) = asset_sync::find_haisync_in_children(&root)
        {
            return Err(BisyncError::new(
                C::SyncRootConflict,
                format!(
                    "'{}' contains a nested sync root '{}'",
                    path,
                    nested.display()
                ),
            ));
        }

        for other in &pairs {
            if root.starts_with(&other.root) || other.root.starts_with(&root) {
                return Err(BisyncError::new(
                    C::SyncRootConflict,
                    format!("local folders overlap: '{}' and '{}'", other.label, path),
                ));
            }
        }

        if !crate::cmd_processor::check_asset_prefix_access(
            io, api_client, access, &prefix, true, true,
        )
        .await
        {
            return Err(BisyncError::new(
                C::AccessDenied,
                format!("access denied for '{}'", display_prefix(&prefix)),
            ));
        }

        pairs.push(BisyncPair {
            prefix,
            root,
            label: path,
            rejected_names: Default::default(),
        });
    }
    Ok(pairs)
}

/// Runs all pairs until stopped or every pair has stopped.
///
/// Returns (ok, forced): ok is false if any pair stopped with an error or
/// the stop was forced.
async fn run_bisync_loop(
    ctx: Arc<BisyncCtx>,
    pairs: Vec<BisyncPair>,
    mut control: mpsc::UnboundedReceiver<Control>,
) -> (bool, bool) {
    let emit = ctx.emit.clone();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    emit.emit(BisyncEvent::Ready {
        protocol: JSON_PROTOCOL_VERSION,
        pairs: pairs
            .iter()
            .map(|p| PairInfo {
                pair: p.label.clone(),
                prefix: p.prefix.clone(),
                path: p.root.to_string_lossy().to_string(),
            })
            .collect(),
    });

    // Pairs aren't spawned (sync futures aren't necessarily Send); they're
    // polled concurrently in this task.
    let mut pair_futs: FuturesUnordered<_> = pairs
        .into_iter()
        .map(|pair| {
            let ctx = ctx.clone();
            let shutdown_rx = shutdown_rx.clone();
            async move {
                let label = pair.label.clone();
                (label, run_pair(ctx, pair, shutdown_rx).await)
            }
        })
        .collect();

    let mut ok = true;
    let mut report = |label: String, res: Result<(), BisyncError>| {
        if res.is_err() {
            ok = false;
        }
        emit.emit(BisyncEvent::PairStopped {
            pair: label,
            error: res.err(),
        });
    };

    loop {
        tokio::select! {
            c = control.recv() => match c {
                Some(Control::Stop { force: true }) => return (false, true),
                Some(Control::Interrupt | Control::Stop { force: false }) | None => break,
            },
            next = pair_futs.next() => match next {
                Some((label, res)) => report(label, res),
                None => return (ok, false), // every pair stopped
            },
        }
    }

    // Let in-flight sync ops finish so .haisync isn't left stale, and push
    // pending local changes. A second ctrl+c (or a forced stop) abandons
    // them.
    ctx.emit.emit(BisyncEvent::Stopping);
    let _ = shutdown_tx.send(true);
    loop {
        tokio::select! {
            c = control.recv() => match c {
                Some(Control::Interrupt | Control::Stop { force: true }) => return (false, true),
                Some(Control::Stop { force: false }) => {} // already stopping
                None => {
                    // No more stop requests possible: just wait.
                    while let Some((label, res)) = pair_futs.next().await {
                        report(label, res);
                    }
                    break;
                }
            },
            next = pair_futs.next() => match next {
                Some((label, res)) => report(label, res),
                None => break,
            },
        }
    }
    (ok, false)
}

async fn run_pair(
    ctx: Arc<BisyncCtx>,
    mut pair: BisyncPair,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BisyncError> {
    //
    // 1. Initial sync-down (creates the folder & .haisync if needed)
    //
    let prefix = pair.prefix.clone();
    let report = sync_down(&ctx, &pair, Some(&prefix)).await.map_err(|e| {
        BisyncError::new(
            ErrorCode::InitialSyncFailed,
            format!("initial sync down failed: {}", e),
        )
    })?;
    ctx.emit.emit(sync_down_event(&pair, &report));
    // The folder now exists: canonicalize so paths match file-watcher events
    // (e.g. macOS /tmp -> /private/tmp).
    pair.root = pair.root.canonicalize().map_err(|e| {
        BisyncError::new(
            ErrorCode::InvalidPath,
            format!("failed to resolve '{}': {}", pair.root.display(), e),
        )
    })?;
    let pair = pair;
    check_root(&pair)?;

    //
    // 2. File-watcher (started before sync-up so no local change is missed)
    //
    let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<Vec<PathBuf>>();
    let _watcher = start_watcher(&pair.root, fs_tx)?;

    //
    // 3. Initial sync-up: local changes made while bisync wasn't running
    //
    let mut pending_local = do_sync_up(&ctx, &pair, &mut fs_rx).await?;
    ctx.emit.emit(BisyncEvent::PairStarted {
        pair: pair.label.clone(),
    });

    //
    // 4. Remote listener
    //
    let (cursor_tx, cursor_rx) = watch::channel::<CursorState>((0, read_cursor(&pair)));
    let (remote_tx, mut remote_rx) = mpsc::unbounded_channel::<()>();
    let listener = tokio::spawn(listen_loop(
        ctx.emit.clone(),
        pair.label.clone(),
        cursor_rx,
        remote_tx,
        shutdown.clone(),
    ));
    // Abort the listener however this function exits
    let _listener_guard = AbortOnDrop(listener);

    //
    // 5. Event loop
    //
    let mut poll = tokio::time::interval_at(Instant::now() + POLL_INTERVAL, POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // (first, last) local change times since last sync-up
    let mut pending: Option<(Instant, Instant)> = if pending_local {
        let now = Instant::now();
        Some((now, now))
    } else {
        None
    };

    enum Next {
        Stop,
        LocalChange,
        SyncDown,
        SyncUp,
    }

    loop {
        let deadline =
            pending.map(|(first, last)| std::cmp::min(last + DEBOUNCE_QUIET, first + DEBOUNCE_MAX));
        let next = tokio::select! {
            _ = shutdown.changed() => Next::Stop,
            ev = fs_rx.recv() => match ev {
                Some(_) => Next::LocalChange,
                None => return Err(BisyncError::new(ErrorCode::Watcher, "file-watcher stopped")),
            },
            Some(()) = remote_rx.recv() => {
                // Coalesce queued triggers
                while remote_rx.try_recv().is_ok() {}
                Next::SyncDown
            }
            _ = poll.tick() => Next::SyncDown,
            _ = sleep_until_opt(deadline) => Next::SyncUp,
        };
        match next {
            Next::Stop => {
                // Push local changes still in the debounce window (or not
                // yet seen by the loop) so a quick save-then-quit isn't left
                // un-synced until the next run.
                let mut has_pending = pending.is_some();
                while fs_rx.try_recv().is_ok() {
                    has_pending = true;
                }
                if has_pending {
                    do_sync_up(&ctx, &pair, &mut fs_rx).await?;
                }
                break;
            }
            Next::LocalChange => {
                let now = Instant::now();
                pending = Some(match pending {
                    Some((first, _)) => (first, now),
                    None => (now, now),
                });
            }
            Next::SyncDown => {
                check_root(&pair)?;
                match sync_down(&ctx, &pair, None).await {
                    Ok(report) => {
                        ctx.emit.emit(sync_down_event(&pair, &report));
                        let touched = sync_down_touched(&pair, &report);
                        pending_local = drain_self_events(&mut fs_rx, &touched).await;
                    }
                    Err(e) => {
                        // Likely transient (network); retried on next trigger/poll
                        ctx.emit.emit(BisyncEvent::SyncFailed {
                            pair: pair.label.clone(),
                            dir: Dir::Down,
                            error: e.to_string(),
                        });
                        pending_local = false;
                    }
                }
                let cursor = read_cursor(&pair);
                cursor_tx.send_modify(|(generation, c)| {
                    *generation += 1;
                    *c = cursor;
                });
                if pending_local && pending.is_none() {
                    let now = Instant::now();
                    pending = Some((now, now));
                }
            }
            Next::SyncUp => {
                pending = None;
                if do_sync_up(&ctx, &pair, &mut fs_rx).await? {
                    let now = Instant::now();
                    pending = Some((now, now));
                }
            }
        }
    }
    Ok(())
}

/// Sync-up + output + discarding of self-inflicted watcher events.
///
/// Returns whether non-self local changes are pending. Errors only if the
/// sync root is gone (pair must stop).
async fn do_sync_up(
    ctx: &BisyncCtx,
    pair: &BisyncPair,
    fs_rx: &mut mpsc::UnboundedReceiver<Vec<PathBuf>>,
) -> Result<bool, BisyncError> {
    check_root(pair)?;
    let root_str = format!("{}/", pair.root.to_string_lossy());
    let res = asset_sync::sync_up(
        &ctx.io,
        ctx.asset_blob_cache.clone(),
        ctx.asset_keyring.clone(),
        &ctx.api_client,
        &ctx.username,
        ctx.update_asset_tx.clone(),
        &root_str,
        None,
        asset_sync::SyncUpOptions {
            sync_new_files: true,
            sync_deletes: true,
            init_haisync: true,
            // No way to confirm interactively; the root-gone check above
            // guards against the most common accidental mass delete.
            force_deletes: true,
            max_concurrent_uploads: 10,
            debug: ctx.debug,
            dry_run: false,
            rejected_names: Some(pair.rejected_names.clone()),
        },
    )
    .await;
    match res {
        Ok(results) => {
            ctx.emit.emit(sync_up_event(pair, &results));
            let touched = sync_up_touched(pair, &results);
            Ok(drain_self_events(fs_rx, &touched).await)
        }
        Err(e) => {
            ctx.emit.emit(BisyncEvent::SyncFailed {
                pair: pair.label.clone(),
                dir: Dir::Up,
                error: e.to_string(),
            });
            Ok(false)
        }
    }
}

async fn sync_down(
    ctx: &BisyncCtx,
    pair: &BisyncPair,
    prefix: Option<&str>,
) -> Result<asset_sync::SyncDownReport, String> {
    asset_sync::sync_down_with_report(
        &ctx.io,
        ctx.asset_blob_cache.clone(),
        ctx.asset_keyring.clone(),
        &ctx.api_client,
        Some(KeyRecipient::User(ctx.username.clone())),
        prefix,
        &pair.root.to_string_lossy(),
        None,
        ctx.debug,
        true,
    )
    .await
}

/// Errors if the sync root or its `.haisync` is gone. Never treat that as
/// "user deleted everything": they likely deleted/moved a parent folder.
fn check_root(pair: &BisyncPair) -> Result<(), BisyncError> {
    if pair.root.is_dir() && pair.root.join(".haisync").is_file() {
        Ok(())
    } else {
        Err(BisyncError::new(
            ErrorCode::RootGone,
            format!(
                "'{}' (or its .haisync) is gone; not treating it as deletes. \
                 Restart bisync to re-sync from '{}'.",
                pair.root.display(),
                display_prefix(&pair.prefix)
            ),
        ))
    }
}

fn read_cursor(pair: &BisyncPair) -> Option<String> {
    HaiSyncState::read_from_dir(&pair.root)
        .ok()
        .and_then(|s| s.cursor)
}

/// Canonicalizes the nearest existing ancestor and re-appends the rest, so a
/// not-yet-created folder matches its eventual canonical path (e.g. macOS
/// /tmp -> /private/tmp).
fn canonicalize_lenient(p: &Path) -> std::io::Result<PathBuf> {
    let abs = std::path::absolute(p)?;
    let mut rest = vec![];
    let mut cur = abs.as_path();
    loop {
        if let Ok(mut out) = cur.canonicalize() {
            out.extend(rest.iter().rev());
            return Ok(out);
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                cur = parent;
            }
            _ => return Ok(abs),
        }
    }
}

// --

//
// Process lock
//
// `<config>/bisync/` holds, per running bisync process:
// - `<id>.lock`: exclusively locked (OS file lock) for the process lifetime.
// - `<id>.json`: the sync roots it holds. Separate from the lock file because
//   locked files can't be read on Windows.
//
// Unlike `.haisync` checks, this doesn't depend on what's on disk in the
// synced folders, so it also covers folders that don't exist yet and two
// processes syncing the same root.

const LOCK_REGISTRY_FILENAME: &str = "registry";

#[derive(Serialize, Deserialize)]
struct LockInfo {
    pid: u32,
    roots: Vec<PathBuf>,
    /// What holds the lock (`bisync`, `/asset-sync-up`). Defaults to `bisync`.
    #[serde(default)]
    owner: Option<String>,
}

/// Owner name for locks held by `hai bisync`.
const BISYNC_LOCK_OWNER: &str = "bisync";

/// A local folder to register in the lock registry.
pub struct LockRoot {
    /// Canonical folder
    pub root: PathBuf,
    /// For UI: the path as the user specified it
    pub label: String,
}

pub struct BisyncLock {
    dir: PathBuf,
    file: Option<std::fs::File>,
    lock_path: PathBuf,
    info_path: PathBuf,
}

impl Drop for BisyncLock {
    fn drop(&mut self) {
        let _registry = lock_registry(&self.dir);
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.info_path);
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

fn lock_dir() -> PathBuf {
    crate::config::get_config_folder_path().join("bisync")
}

/// Blocks until the registry lock is held.
fn lock_registry(dir: &Path) -> std::io::Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join(LOCK_REGISTRY_FILENAME))?;
    f.lock()?;
    Ok(f)
}

/// Registers `pairs` roots for this process. Errors if any root equals,
/// contains, or is inside a root held by another live bisync process or
/// manual sync command.
pub fn acquire_lock(pairs: &[BisyncPair]) -> Result<BisyncLock, BisyncError> {
    let roots: Vec<LockRoot> = pairs
        .iter()
        .map(|p| LockRoot {
            root: p.root.clone(),
            label: p.label.clone(),
        })
        .collect();
    acquire_lock_roots(&roots, BISYNC_LOCK_OWNER)
}

/// Locks the local folder(s) a manual sync command will write to.
///
/// Caller should hold the returned lock for the duration of the sync.
///
/// `local_dir` is the folder being synced (as normalized by the sync op).
/// If it's inside an existing sync root (an ancestor `.haisync`), that root
/// is locked too since its `.haisync` will be updated.
pub fn acquire_manual_sync_lock(
    owner: &str,
    local_dir: &Path,
    label: &str,
) -> Result<BisyncLock, BisyncError> {
    let root = canonicalize_lenient(local_dir).map_err(|e| {
        BisyncError::new(
            ErrorCode::InvalidPath,
            format!("failed to resolve '{}': {}", label, e),
        )
    })?;
    let mut roots = vec![LockRoot {
        root: root.clone(),
        label: label.to_string(),
    }];
    if let Some(existing_dir) = root.ancestors().find(|p| p.is_dir())
        && let Ok(Some(res)) = asset_sync::resolve_haisync(existing_dir)
        && res.sync_root != root
    {
        roots.push(LockRoot {
            label: res.sync_root.to_string_lossy().to_string(),
            root: res.sync_root,
        });
    }
    acquire_lock_roots(&roots, owner)
}

fn acquire_lock_roots(roots: &[LockRoot], owner: &str) -> Result<BisyncLock, BisyncError> {
    use std::fs::{self, TryLockError};
    let lock_err = |what: &str, p: &Path, e: std::io::Error| {
        BisyncError::new(
            ErrorCode::LockFailed,
            format!("failed to {} '{}': {}", what, p.display(), e),
        )
    };

    let dir = lock_dir();
    fs::create_dir_all(&dir).map_err(|e| lock_err("create", &dir, e))?;
    let _registry = lock_registry(&dir).map_err(|e| lock_err("lock", &dir, e))?;

    let entries = fs::read_dir(&dir).map_err(|e| lock_err("read", &dir, e))?;
    for entry in entries.flatten() {
        let lock_path = entry.path();
        if lock_path.extension().is_none_or(|ext| ext != "lock") {
            continue;
        }
        let info_path = lock_path.with_extension("json");
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
        else {
            continue;
        };
        match file.try_lock() {
            Ok(()) => {
                // Lock file is present but unlocked -> remove
                drop(file);
                let _ = fs::remove_file(&info_path);
                let _ = fs::remove_file(&lock_path);
            }
            Err(TryLockError::WouldBlock) => {
                let info = fs::read(&info_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<LockInfo>(&b).ok());
                let Some(info) = info else {
                    // Parse error (tampered?)
                    tracing::warn!(path=%lock_path.display(), "bisync: live lock without info");
                    continue;
                };
                let holder = match info.owner.as_deref().unwrap_or(BISYNC_LOCK_OWNER) {
                    BISYNC_LOCK_OWNER => "another bisync process".to_string(),
                    other_owner => format!("a running {}", other_owner),
                };
                for mine in roots {
                    for other in &info.roots {
                        let err_reason = if mine.root == *other {
                            "is already being synced"
                        } else if mine.root.starts_with(other) {
                            "is inside a folder being synced"
                        } else if other.starts_with(&mine.root) {
                            "contains a folder being synced"
                        } else {
                            continue;
                        };
                        return Err(BisyncError::new(
                            ErrorCode::AlreadySyncing,
                            format!(
                                "'{}' {} by {} (pid {}: '{}')",
                                mine.label,
                                err_reason,
                                holder,
                                info.pid,
                                other.display()
                            ),
                        ));
                    }
                }
            }
            Err(TryLockError::Error(e)) => {
                tracing::warn!(?e, path=%lock_path.display(), "bisync: failed to probe lock");
            }
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let id = format!("{}-{}", std::process::id(), nanos);
    let lock_path = dir.join(format!("{}.lock", id));
    let info_path = dir.join(format!("{}.json", id));
    let file = fs::File::create(&lock_path).map_err(|e| lock_err("create", &lock_path, e))?;
    // Build first so a failure below still cleans up
    let mut lock = BisyncLock {
        dir: dir.clone(),
        file: None,
        lock_path: lock_path.clone(),
        info_path: info_path.clone(),
    };
    file.try_lock().map_err(|e| {
        BisyncError::new(
            ErrorCode::LockFailed,
            format!("failed to lock '{}': {}", lock_path.display(), e),
        )
    })?;
    lock.file = Some(file);
    let info = LockInfo {
        pid: std::process::id(),
        roots: roots.iter().map(|r| r.root.clone()).collect(),
        owner: Some(owner.to_string()),
    };
    fs::write(&info_path, serde_json::to_vec(&info).unwrap_or_default())
        .map_err(|e| lock_err("write", &info_path, e))?;
    Ok(lock)
}

// --

//
// File-watcher
//

fn start_watcher(
    root: &Path,
    tx: mpsc::UnboundedSender<Vec<PathBuf>>,
) -> Result<RecommendedWatcher, BisyncError> {
    let root_cb = root.to_path_buf();
    let mut watcher = RecommendedWatcher::new(
        move |res: Result<Event, notify::Error>| match res {
            Ok(event) => {
                // xattr writes (done by every sync) and reads aren't changes
                if matches!(
                    event.kind,
                    EventKind::Access(_) | EventKind::Modify(ModifyKind::Metadata(_))
                ) {
                    return;
                }
                // Pathless events (e.g. rescan) still trigger a sync-up
                if event.paths.is_empty() {
                    let _ = tx.send(vec![]);
                    return;
                }
                let paths: Vec<PathBuf> = event
                    .paths
                    .into_iter()
                    .filter(|p| !is_ignored_path(&root_cb, p))
                    .map(|p| normalize_path(&p))
                    .collect();
                if !paths.is_empty() {
                    tracing::debug!(?paths, kind=?event.kind, "bisync: fs event");
                    let _ = tx.send(paths);
                }
            }
            Err(e) => {
                // Possibly missed events: sync-up to be safe
                tracing::warn!(?e, "bisync: watch error");
                let _ = tx.send(vec![]);
            }
        },
        notify::Config::default(),
    )
    .map_err(|e| {
        BisyncError::new(
            ErrorCode::Watcher,
            format!("failed to create file-watcher: {}", e),
        )
    })?;
    watcher.watch(root, RecursiveMode::Recursive).map_err(|e| {
        BisyncError::new(
            ErrorCode::Watcher,
            format!("failed to watch '{}': {}", root.display(), e),
        )
    })?;
    Ok(watcher)
}

/// True if any component under the root is never synced (dotfiles, OS junk,
/// editor temp files).
fn is_ignored_path(root: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    rel.components().any(|c| match c {
        Component::Normal(name) => asset_sync::is_ignored_sync_name(&name.to_string_lossy()),
        _ => false,
    })
}

/// Collapses `//`, `/./` so paths from different sources compare equal.
fn normalize_path(p: &Path) -> PathBuf {
    p.components().collect()
}

/// Pauses the watcher around a sync op: waits for the watcher to report the
/// op's own writes, then discards them. Events for other paths (user
/// edits made during the op) are kept.
///
/// Returns true if any non-self events were seen.
async fn drain_self_events(
    fs_rx: &mut mpsc::UnboundedReceiver<Vec<PathBuf>>,
    touched: &HashSet<PathBuf>,
) -> bool {
    if touched.is_empty() {
        // Nothing written: leave events for the main loop
        return false;
    }
    tokio::time::sleep(SELF_EVENT_GRACE).await;
    let mut other = false;
    while let Ok(paths) = fs_rx.try_recv() {
        if paths.is_empty() || paths.iter().any(|p| !touched.contains(p)) {
            other = true;
        }
    }
    other
}

fn add_touched(touched: &mut HashSet<PathBuf>, root: &Path, file_path: &Path) {
    let file_path = normalize_path(file_path);
    let mut md = file_path.clone().into_os_string();
    md.push(".metadata");
    touched.insert(PathBuf::from(md));
    // Folders created along the way
    for ancestor in file_path.ancestors() {
        if ancestor == root || !ancestor.starts_with(root) {
            break;
        }
        touched.insert(ancestor.to_path_buf());
    }
}

fn sync_down_touched(pair: &BisyncPair, report: &asset_sync::SyncDownReport) -> HashSet<PathBuf> {
    let mut touched = HashSet::new();
    for r in &report.results {
        if matches!(
            r.action,
            SyncDownAction::Created
                | SyncDownAction::Updated
                | SyncDownAction::MetadataUpdated
                | SyncDownAction::Deleted
        ) {
            add_touched(&mut touched, &pair.root, Path::new(&r.file_path));
        }
    }
    touched
}

fn sync_up_touched(pair: &BisyncPair, results: &[asset_sync::SyncUpResult]) -> HashSet<PathBuf> {
    let mut touched = HashSet::new();
    for r in results {
        match &r.action {
            SyncUpAction::Skipped | SyncUpAction::SkippedNew | SyncUpAction::SkippedBadName => {}
            SyncUpAction::Forked { original_name } => {
                // Local file renamed to the fork; original re-downloaded
                add_touched(&mut touched, &pair.root, Path::new(&r.file_path));
                if let Some(rel) = original_name.strip_prefix(&pair.prefix) {
                    add_touched(&mut touched, &pair.root, &pair.root.join(rel));
                }
            }
            _ => add_touched(&mut touched, &pair.root, Path::new(&r.file_path)),
        }
    }
    touched
}

//
// Remote listener
//

enum WsOutcome {
    Notified,
    Dropped(String),
}

/// Holds a `notify/listen` websocket for the pair's prefix and sends a
/// trigger on each notification. Reconnects forever (the ALB drops idle
/// connections routinely) using the latest cursor.
async fn listen_loop(
    emit: Emitter,
    label: String,
    mut cursor_rx: watch::Receiver<CursorState>,
    remote_tx: mpsc::UnboundedSender<()>,
    mut shutdown: watch::Receiver<bool>,
) {
    use crate::api::types::notify::{ListenAssetPool, NotifyListenArg};
    use futures_util::SinkExt;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;

    let listen_url = format!(
        "{}/notify/listen",
        crate::session::get_api_base_url().replace("http", "ws")
    );
    let mut failures: u32 = 0;
    let mut last_connect: Option<Instant> = None;

    loop {
        // A cursor is missing only if the prefix was empty at the last
        // sync-down; the periodic poll covers that until one exists.
        let cursor = loop {
            if let Some(c) = cursor_rx.borrow_and_update().1.clone() {
                break c;
            }
            tokio::select! {
                r = cursor_rx.changed() => if r.is_err() { return; },
                _ = shutdown.changed() => return,
            }
        };

        // Rate-limit connects (guards against hot loops on a bad cursor)
        if let Some(t) = last_connect {
            let wait = WS_MIN_CONNECT_INTERVAL.saturating_sub(t.elapsed());
            if !wait.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = shutdown.changed() => return,
                }
            }
        }
        last_connect = Some(Instant::now());

        let connected = tokio::select! {
            r = connect_async(&listen_url) => r,
            _ = shutdown.changed() => return,
        };
        let mut ws = match connected {
            Ok((ws, _)) => ws,
            Err(e) => {
                failures += 1;
                if !backoff(&emit, &label, failures, &e.to_string(), &mut shutdown).await {
                    return;
                }
                continue;
            }
        };
        let arg = NotifyListenArg::AssetPool(ListenAssetPool::new(cursor));
        if let Err(e) = ws
            .send(Message::Text(serde_json::to_string(&arg).unwrap().into()))
            .await
        {
            failures += 1;
            if !backoff(&emit, &label, failures, &e.to_string(), &mut shutdown).await {
                return;
            }
            continue;
        }
        emit.emit(BisyncEvent::ListenConnected {
            pair: label.clone(),
            after_failures: failures,
        });
        let connected_at = Instant::now();

        let mut ping =
            tokio::time::interval_at(Instant::now() + WS_PING_INTERVAL, WS_PING_INTERVAL);
        let mut last_rx = Instant::now();
        let outcome = loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                msg = ws.next() => match msg {
                    // NOTE: Contents aren't finalized; any message is a trigger.
                    Some(Ok(Message::Text(_) | Message::Binary(_))) => break WsOutcome::Notified,
                    Some(Ok(Message::Close(frame))) => {
                        break WsOutcome::Dropped(format!("closed by server ({:?})", frame));
                    }
                    Some(Ok(_)) => last_rx = Instant::now(), // ping/pong
                    Some(Err(e)) => break WsOutcome::Dropped(e.to_string()),
                    None => break WsOutcome::Dropped("connection ended".to_string()),
                },
                _ = ping.tick() => {
                    if last_rx.elapsed() > WS_DEAD_AFTER {
                        break WsOutcome::Dropped("no response to pings".to_string());
                    }
                    if let Err(e) = ws.send(Message::Ping(Default::default())).await {
                        break WsOutcome::Dropped(e.to_string());
                    }
                }
            }
        };
        drop(ws);

        match outcome {
            WsOutcome::Notified => {
                failures = 0;
                tracing::debug!(%label, "bisync: remote change notification");
                // Mark current cursor seen, trigger sync-down, and wait for it
                // to complete so the reconnect uses the advanced cursor.
                cursor_rx.borrow_and_update();
                if remote_tx.send(()).is_err() {
                    return;
                }
                tokio::select! {
                    r = cursor_rx.changed() => if r.is_err() { return; },
                    _ = shutdown.changed() => return,
                }
            }
            WsOutcome::Dropped(reason) => {
                tracing::debug!(%label, %reason, "bisync: listen connection dropped");
                emit.emit(BisyncEvent::ListenDropped {
                    pair: label.clone(),
                    reason: reason.clone(),
                });
                if connected_at.elapsed() >= WS_HEALTHY_AFTER {
                    // Routine (idle timeout): reconnect right away
                    failures = 0;
                } else {
                    failures += 1;
                    if !backoff(&emit, &label, failures, &reason, &mut shutdown).await {
                        return;
                    }
                }
            }
        }
    }
}

/// Sleeps with exponential backoff. Returns false on shutdown.
async fn backoff(
    emit: &Emitter,
    label: &str,
    failures: u32,
    reason: &str,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let secs = 2u64
        .saturating_pow(failures.min(6))
        .min(WS_MAX_BACKOFF_SECS);
    emit.emit(BisyncEvent::ListenRetrying {
        pair: label.to_string(),
        reason: reason.to_string(),
        failures,
        retry_secs: secs,
        poll_secs: POLL_INTERVAL.as_secs(),
    });
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(secs)) => true,
        _ = shutdown.changed() => false,
    }
}

//
// Events
//

/// Everything bisync reports. Serialized as-is in JSON mode (snake_case,
/// tagged by `type`); rendered by [`Emitter`] in text mode.
#[derive(Serialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BisyncEvent {
    /// Startup succeeded; pairs are starting. Always the first event unless
    /// `fatal`.
    Ready { protocol: u32, pairs: Vec<PairInfo> },
    /// A pair completed its initial sync-down + sync-up and is now watching.
    PairStarted { pair: String },
    /// A sync op completed (possibly with nothing to do, or with per-file
    /// failures).
    SyncDone {
        pair: String,
        dir: Dir,
        counts: SyncCounts,
        /// Files acted on (unchanged files omitted)
        files: Vec<FileChange>,
    },
    /// A sync op failed as a whole (likely transient; retried).
    SyncFailed {
        pair: String,
        dir: Dir,
        error: String,
    },
    /// Remote-change listener connected. `after_failures` > 0 means it's
    /// recovering from connection trouble.
    ListenConnected { pair: String, after_failures: u32 },
    /// Remote-change listener connection dropped (often routine).
    ListenDropped { pair: String, reason: String },
    /// Remote-change listener is backing off. Remote changes are polled
    /// every `poll_secs` meanwhile.
    ListenRetrying {
        pair: String,
        reason: String,
        failures: u32,
        retry_secs: u64,
        poll_secs: u64,
    },
    /// A pair stopped: `error` is null for a clean stop.
    PairStopped {
        pair: String,
        error: Option<BisyncError>,
    },
    /// Graceful stop requested: finishing in-flight syncs.
    Stopping,
    /// An unparseable stdin command.
    CommandError { line: String, error: String },
    /// Startup failed. Followed by `exited`.
    Fatal { error: BisyncError },
    /// Always the last event.
    Exited { ok: bool, forced: bool },
}

#[derive(Serialize, Debug)]
pub struct PairInfo {
    /// Identifies the pair in other events
    pub pair: String,
    pub prefix: String,
    /// Absolute local folder
    pub path: String,
}

#[derive(Serialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Dir {
    Down,
    Up,
}

#[derive(Serialize, Debug, Default)]
pub struct SyncCounts {
    pub created: usize,
    pub updated: usize,
    pub metadata_updated: usize,
    pub moved: usize,
    pub forked: usize,
    pub deleted: usize,
    pub kept_local: usize,
    pub failed: usize,
    /// Files not synced because the server doesn't accept their names.
    /// Reported only once per file per run.
    pub rejected: usize,
}

impl SyncCounts {
    fn total(&self) -> usize {
        self.created
            + self.updated
            + self.metadata_updated
            + self.moved
            + self.forked
            + self.deleted
            + self.kept_local
            + self.failed
            + self.rejected
    }
}

#[derive(Serialize, Debug)]
pub struct FileChange {
    pub action: FileAction,
    /// Relative to the pair's local folder
    pub path: String,
    /// For `forked`: the asset whose remote change conflicted
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict_with: Option<String>,
    /// Set if this file failed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    Created,
    Updated,
    MetadataUpdated,
    Moved,
    /// Local and remote both changed: local version saved as a fork
    Forked,
    Deleted,
    /// Remote changed but local has unsynced changes; left as-is
    KeptLocal,
    /// Only appears with an error
    Skipped,
    /// Not synced b/c the server rejected the name.
    Rejected,
}

impl FileAction {
    fn text_verb(self, conflict_with: Option<&str>) -> String {
        match self {
            FileAction::Created => "created".into(),
            FileAction::Updated => "updated".into(),
            FileAction::MetadataUpdated => "updated metadata".into(),
            FileAction::Moved => "moved".into(),
            FileAction::Forked => match conflict_with {
                Some(name) => format!("forked (conflict with '{}')", name),
                None => "forked".into(),
            },
            FileAction::Deleted => "deleted".into(),
            FileAction::KeptLocal => "kept local changes".into(),
            FileAction::Skipped => "skipped".into(),
            FileAction::Rejected => "not synced".into(),
        }
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct BisyncError {
    pub code: ErrorCode,
    pub message: String,
}

impl BisyncError {
    fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        BisyncError {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for BisyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Stable, machine-readable error kinds.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidArgs,
    Database,
    NotLoggedIn,
    /// The requested account isn't logged in on this machine
    AccountUnavailable,
    Config,
    DecryptKeyUnavailable,
    InvalidPath,
    /// Overlapping/nested sync roots, or folder synced to another prefix
    SyncRootConflict,
    AccessDenied,
    InitialSyncFailed,
    /// The local folder (or its .haisync) disappeared
    RootGone,
    Watcher,
    /// Conflict with another bisync process or manual sync command
    AlreadySyncing,
    /// Could not read/write the process lock registry
    LockFailed,
}

fn sync_down_event(pair: &BisyncPair, report: &asset_sync::SyncDownReport) -> BisyncEvent {
    let mut counts = SyncCounts {
        failed: report.failed,
        ..Default::default()
    };
    let mut files = vec![];
    for r in &report.results {
        let action = match r.action {
            SyncDownAction::Created => {
                counts.created += 1;
                FileAction::Created
            }
            SyncDownAction::Updated => {
                counts.updated += 1;
                FileAction::Updated
            }
            SyncDownAction::MetadataUpdated => {
                counts.metadata_updated += 1;
                FileAction::MetadataUpdated
            }
            SyncDownAction::Deleted => {
                counts.deleted += 1;
                FileAction::Deleted
            }
            SyncDownAction::KeptLocal => {
                counts.kept_local += 1;
                FileAction::KeptLocal
            }
            SyncDownAction::Unchanged => continue,
        };
        files.push(FileChange {
            action,
            path: rel_display(pair, &r.file_path),
            conflict_with: None,
            error: None,
        });
    }
    BisyncEvent::SyncDone {
        pair: pair.label.clone(),
        dir: Dir::Down,
        counts,
        files,
    }
}

fn sync_up_event(pair: &BisyncPair, results: &[asset_sync::SyncUpResult]) -> BisyncEvent {
    let mut counts = SyncCounts::default();
    let mut files = vec![];
    for r in results {
        // Previously rejected names are skipped silently
        if matches!(
            r.action,
            SyncUpAction::Skipped | SyncUpAction::SkippedNew | SyncUpAction::SkippedBadName
        ) && r.success
        {
            continue;
        }
        if matches!(r.action, SyncUpAction::SkippedBadName) {
            counts.rejected += 1;
            files.push(FileChange {
                action: FileAction::Rejected,
                path: rel_display(pair, &r.file_path),
                conflict_with: None,
                error: r.error.clone(),
            });
            continue;
        }
        let (action, conflict_with) = match &r.action {
            SyncUpAction::Created => (FileAction::Created, None),
            SyncUpAction::Updated => (FileAction::Updated, None),
            SyncUpAction::Moved => (FileAction::Moved, None),
            SyncUpAction::Forked { original_name } => {
                (FileAction::Forked, Some(original_name.clone()))
            }
            SyncUpAction::Deleted => (FileAction::Deleted, None),
            SyncUpAction::Skipped | SyncUpAction::SkippedNew | SyncUpAction::SkippedBadName => {
                (FileAction::Skipped, None)
            }
        };
        let error = if r.success {
            match action {
                FileAction::Created => counts.created += 1,
                FileAction::Updated => counts.updated += 1,
                FileAction::Moved => counts.moved += 1,
                FileAction::Forked => counts.forked += 1,
                FileAction::Deleted => counts.deleted += 1,
                _ => {}
            }
            None
        } else {
            counts.failed += 1;
            Some(
                r.error
                    .clone()
                    .unwrap_or_else(|| "unknown error".to_string()),
            )
        };
        files.push(FileChange {
            action,
            path: rel_display(pair, &r.file_path),
            conflict_with,
            error,
        });
    }
    BisyncEvent::SyncDone {
        pair: pair.label.clone(),
        dir: Dir::Up,
        counts,
        files,
    }
}

// --

//
// Output
//
// Everything user-visible is a [`BisyncEvent`] rendered by an [`Emitter`]:
//
// - Text (default): human-readable lines for the terminal.
// - JSON (`--json`): for a controlling process.
//
// ## JSON protocol
//
// - stdout: JSON Lines. One event per line, tagged by `type`, plus `ts`
//   (RFC 3339). Nothing else is ever written to stdout. The first line is
//   `ready` (with `protocol`) or `fatal`; the last line is always `exited`.
// - stderr: free-form diagnostics (not for parsing).
// - stdin: JSON Lines commands, tagged by `cmd`:
//   - `{"cmd":"stop"}`: graceful; finishes in-flight syncs and pushes
//     pending local changes, then exits.
//   - `{"cmd":"stop","force":true}`: exits without waiting.
//   - EOF on stdin is a graceful stop (the controller went away).
//
//   Unparseable commands produce a `command_error` event.

/// Renders events as text (terminal) or JSON Lines (controller).
#[derive(Clone)]
pub struct Emitter {
    json: bool,
    /// Text mode output
    io: Io,
    /// Text mode: show routine listener drops
    debug: bool,
}

impl Emitter {
    pub fn emit(&self, ev: BisyncEvent) {
        if self.json {
            self.emit_json(&ev);
        } else {
            self.emit_text(&ev);
        }
    }

    fn emit_json(&self, ev: &BisyncEvent) {
        use std::io::Write;
        let mut v = match serde_json::to_value(ev) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(?e, ?ev, "bisync: failed to serialize event");
                return;
            }
        };
        if let serde_json::Value::Object(m) = &mut v {
            m.insert(
                "ts".to_string(),
                chrono::Utc::now()
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                    .into(),
            );
        }
        // Locked so concurrent events (e.g. stdin thread) never interleave
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", v);
        let _ = out.flush();
    }

    fn emit_text(&self, ev: &BisyncEvent) {
        let io = &self.io;
        match ev {
            BisyncEvent::Ready { pairs, .. } => {
                for p in pairs {
                    outln!(
                        io,
                        "{} [{}] syncing {} <-> {}",
                        ts(),
                        p.pair,
                        display_prefix(&p.prefix),
                        p.path
                    );
                }
                outln!(io, "Press ctrl+c to stop.");
            }
            BisyncEvent::PairStarted { .. } => {}
            BisyncEvent::SyncDone {
                pair,
                dir,
                counts,
                files,
            } => {
                let arrow = match dir {
                    Dir::Down => "↓",
                    Dir::Up => "↑",
                };
                for f in files {
                    let verb = f.action.text_verb(f.conflict_with.as_deref());
                    if matches!(f.action, FileAction::Rejected) {
                        warnln!(
                            io,
                            "{} [{}] {} not synced: {}: {}",
                            ts(),
                            pair,
                            arrow,
                            f.path,
                            f.error.as_deref().unwrap_or(asset_sync::BAD_NAME_ERROR)
                        );
                        continue;
                    }
                    match &f.error {
                        None => outln!(io, "{} [{}] {} {}: {}", ts(), pair, arrow, verb, f.path),
                        Some(e) => errorln!(
                            io,
                            "{} [{}] {} {} failed: {}: {}",
                            ts(),
                            pair,
                            arrow,
                            verb,
                            f.path,
                            e
                        ),
                    }
                }
                if counts.total() == 0 {
                    return;
                }
                match dir {
                    Dir::Down => outln!(
                        io,
                        "{} [{}] ↓ sync down: {} created, {} updated, {} metadata, {} deleted, {} kept local, {} failed",
                        ts(),
                        pair,
                        counts.created,
                        counts.updated,
                        counts.metadata_updated,
                        counts.deleted,
                        counts.kept_local,
                        counts.failed
                    ),
                    Dir::Up => outln!(
                        io,
                        "{} [{}] ↑ sync up: {} created, {} updated, {} moved, {} forked, {} deleted, {} failed, {} not synced (bad name)",
                        ts(),
                        pair,
                        counts.created,
                        counts.updated,
                        counts.moved,
                        counts.forked,
                        counts.deleted,
                        counts.failed,
                        counts.rejected
                    ),
                }
            }
            BisyncEvent::SyncFailed { pair, dir, error } => {
                let dir = match dir {
                    Dir::Down => "down",
                    Dir::Up => "up",
                };
                errorln!(io, "{} [{}] sync {} failed: {}", ts(), pair, dir, error);
            }
            BisyncEvent::ListenConnected {
                pair,
                after_failures,
            } => {
                if *after_failures >= 2 {
                    outln!(io, "{} [{}] listen: reconnected", ts(), pair);
                }
            }
            BisyncEvent::ListenDropped { pair, reason } => {
                if self.debug {
                    outln!(
                        io,
                        "{} [{}] listen: dropped ({}); reconnecting",
                        ts(),
                        pair,
                        reason
                    );
                }
            }
            BisyncEvent::ListenRetrying {
                pair,
                reason,
                failures,
                retry_secs,
                poll_secs,
            } => {
                // One failure is routine; only surface persistent trouble.
                if *failures >= 2 {
                    warnln!(
                        io,
                        "{} [{}] listen: connection failed ({}); retrying in {}s (polling every {}s meanwhile)",
                        ts(),
                        pair,
                        reason,
                        retry_secs,
                        poll_secs
                    );
                }
            }
            BisyncEvent::PairStopped { pair, error } => {
                if let Some(e) = error {
                    errorln!(io, "{} [{}] stopped: {}", ts(), pair, e);
                }
            }
            BisyncEvent::Stopping => {
                outln!(
                    io,
                    "Stopping (finishing in-flight syncs; ctrl+c again to force)..."
                );
            }
            BisyncEvent::CommandError { line, error } => {
                warnln!(io, "bad command {:?}: {}", line, error);
            }
            BisyncEvent::Fatal { error } => {
                errorln!(io, "{}", error);
            }
            BisyncEvent::Exited { forced, .. } => {
                if *forced {
                    warnln!(io, "forced stop");
                }
            }
        }
    }
}

/// JSON mode: stdout is reserved for events, so all other output (from sync
/// internals) goes to stderr.
struct StderrOutput;

impl crate::io::Output for StderrOutput {
    fn push_out(&mut self, s: &str) {
        self.push_err(s);
    }

    fn push_err(&mut self, s: &str) {
        use std::io::Write;
        let mut e = std::io::stderr();
        let _ = e.write_all(s.as_bytes());
        if s.ends_with('\n') {
            let _ = e.flush();
        }
    }

    fn push_flush(&mut self) {
        use std::io::Write;
        let _ = std::io::stderr().flush();
    }

    fn push_open_url(&mut self, _url: &str) -> Result<(), String> {
        Err("cannot open urls in bisync json mode".to_string())
    }

    fn repl_status(
        &self,
        _index: u32,
        _model: String,
        _use_hai_router: crate::session::HaiRouterState,
        _input_tokens: u32,
        _task_mode: Option<String>,
        _toolbox: Vec<String>,
        _incognito: bool,
        _agentic: bool,
        _reported_usage: Option<crate::ai_provider::usage::TokenUsage>,
        _cost: Option<f64>,
    ) {
    }
}

fn rel_display(pair: &BisyncPair, file_path: &str) -> String {
    let p = normalize_path(Path::new(file_path));
    p.strip_prefix(&pair.root)
        .map(|r| r.to_string_lossy().to_string())
        .unwrap_or_else(|_| file_path.to_string())
}

fn ts() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

fn with_trailing_slash(s: &str) -> String {
    if s.is_empty() || s.ends_with('/') {
        s.to_string()
    } else {
        format!("{}/", s)
    }
}

fn display_prefix(prefix: &str) -> &str {
    if prefix.is_empty() { "[root]" } else { prefix }
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
