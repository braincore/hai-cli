use futures::future::join_all;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use tokio::fs::create_dir_all;
use tokio::sync::{Mutex, Semaphore};

use crate::api::{
    self,
    client::HaiClient,
    types::asset::{
        AssetEntry, AssetEntryIterArg, AssetEntryIterError, AssetEntryIterNextArg, AssetEntryOp,
        AssetInfo, AssetKind, AssetMetadataInfo, AssetRevision,
    },
};
use crate::asset_cache::AssetBlobCache;
use crate::asset_reader;
use crate::crypt;
use crate::feature::{
    asset_crypt::{self, KeyRecipient},
    asset_keyring::AssetKeyring,
};
use crate::io::{Io, Out};
use crate::{errorln, outln, warnln};

const HAISYNC_FILENAME: &str = ".haisync";
const METADATA_EXTENSION: &str = ".metadata";

/// True if a file/folder name should never be synced up (and changes to it
/// should be ignored by file-watchers).
///
/// - Dotfiles (incl. `.haisync`, `.git`, `.DS_Store`, `._*`, vim `.swp`,
///   emacs `.#lock`) except `.gitignore` & `.ignore`.
/// - OS junk & editor/browser temp files.
pub fn is_ignored_sync_name(name: &str) -> bool {
    if name == HAISYNC_FILENAME {
        return true;
    }
    if name.starts_with('.') {
        return name != ".gitignore" && name != ".ignore";
    }
    const EXACT: &[&str] = &[
        "Thumbs.db",
        "ehthumbs.db",
        "desktop.ini",
        "Desktop.ini",
        "$RECYCLE.BIN",
        "System Volume Information",
        "Icon\r", // macOS custom folder icon
        "4913",   // vim probe file
    ];
    const SUFFIXES: &[&str] = &[
        "~", // backup files (emacs, gedit, ...)
        ".swp",
        ".swo",
        ".swx",
        ".kate-swp",
        ".crdownload", // chrome partial download
        ".part",       // firefox partial download
    ];
    EXACT.contains(&name)
        || SUFFIXES.iter().any(|s| name.ends_with(s))
        || name.starts_with("~$") // MS Office lock files
        || (name.len() > 1 && name.starts_with('#') && name.ends_with('#')) // emacs autosave
}

/// What sync-down did to a single local file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncDownAction {
    Created,
    Updated,
    /// Only the companion `.metadata` file was written.
    MetadataUpdated,
    Deleted,
    /// Remote changed but the local file has unsynced changes; left as-is.
    KeptLocal,
    /// Nothing written (already in sync, or only xattrs refreshed).
    Unchanged,
}

pub struct SyncDownResult {
    /// Local path of the data file
    pub file_path: String,
    #[allow(dead_code)]
    pub asset_name: String,
    pub action: SyncDownAction,
}

#[derive(Default)]
pub struct SyncDownReport {
    pub results: Vec<SyncDownResult>,
    /// Number of entries that failed (cursor isn't advanced if > 0)
    pub failed: usize,
}

/// Represents the `.haisync` file that tracks sync state for a folder.
///
/// This file is placed at the root of a synced folder.
/// - The remote prefix this folder is synced against
/// - The cursor for resuming incremental sync
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaiSyncState {
    /// The remote asset prefix this folder syncs with (e.g. "projects/myapp/")
    pub remote_prefix: String,
    /// The cursor for resuming incremental sync. This is an opaque string
    /// provided by the API after listing entries.
    /// `None` means no sync has been performed yet (fresh state).
    pub cursor: Option<String>,
    /// Map from local file path to the last-synced asset revision
    /// (`<entry_id>@<rev_id>`).
    ///
    /// File path is relative to sync root (asset name minus`remote_prefix`).
    /// Purpose: 1. Detect local deletions; 2. Fallback if file xattrs missing
    /// NOTE: `.metadata` files are not tracked.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Map from asset key to local file path (both relative to the sync
    /// root) for files whose local name differs from their asset name. E.g.
    /// a local name that's not a valid asset name (`My Notes.md` ->
    /// `My_Notes.md`), or a remote name that collides locally on a
    /// case-insensitive filesystem (`Foo.md` vs `foo.md`).
    ///
    /// Keys without an entry map to the identical local path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
}

/// Parses a `files` value: `<entry_id>@<rev_id>` -> (entry_id, rev_id).
fn parse_file_ref(value: &str) -> Option<(String, String)> {
    let (entry_id, rev_id) = value.split_once('@')?;
    if entry_id.is_empty() || rev_id.is_empty() {
        return None;
    }
    Some((entry_id.to_string(), rev_id.to_string()))
}

fn format_file_ref(entry_id: &str, rev_id: &str) -> String {
    format!("{}@{}", entry_id, rev_id)
}

impl HaiSyncState {
    /// Read a `.haisync` file from the given directory.
    pub fn read_from_dir(dir: &Path) -> Result<Self, String> {
        let path = dir.join(HAISYNC_FILENAME);
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        serde_json::from_str(&contents)
            .map_err(|e| format!("Failed to parse {}: {}", path.display(), e))
    }

    /// Write this state to a `.haisync` file in the given directory.
    ///
    /// Written atomically (temp file + rename) so a crash can't leave a
    /// truncated file behind.
    pub fn write_to_dir(&self, dir: &Path) -> Result<(), String> {
        let path = dir.join(HAISYNC_FILENAME);
        let tmp_path = dir.join(format!("{}.tmp", HAISYNC_FILENAME));
        let contents = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize haisync state: {}", e))?;
        std::fs::write(&tmp_path, contents)
            .map_err(|e| format!("Failed to write {}: {}", tmp_path.display(), e))?;
        std::fs::rename(&tmp_path, &path)
            .map_err(|e| format!("Failed to write {}: {}", path.display(), e))
    }

    /// Key in `files` for `asset_name`, or `None` if it's outside the prefix.
    fn file_key<'a>(&self, asset_name: &'a str) -> Option<&'a str> {
        let prefix = with_trailing_slash(&self.remote_prefix);
        asset_name
            .strip_prefix(prefix.as_str())
            .filter(|k| !k.is_empty())
    }

    fn asset_name_for_key(&self, key: &str) -> String {
        format!("{}{}", with_trailing_slash(&self.remote_prefix), key)
    }

    /// Synced (entry_id, rev_id) recorded for `asset_name`, if any.
    fn file_ref(&self, asset_name: &str) -> Option<(String, String)> {
        self.files
            .get(self.file_key(asset_name)?)
            .and_then(|v| parse_file_ref(v))
    }

    /// Local path (relative to sync root) for an asset key.
    fn local_key<'a>(&'a self, asset_key: &'a str) -> &'a str {
        self.aliases
            .get(asset_key)
            .map(|s| s.as_str())
            .unwrap_or(asset_key)
    }

    /// Records that `asset_key` lives at `local_key` locally.
    fn set_alias(&mut self, asset_key: &str, local_key: &str) {
        if asset_key == local_key {
            self.aliases.remove(asset_key);
        } else {
            self.aliases
                .insert(asset_key.to_string(), local_key.to_string());
        }
    }

    /// Drops all records of `asset_key`.
    fn forget(&mut self, asset_key: &str) {
        self.files.remove(asset_key);
        self.aliases.remove(asset_key);
    }

    /// Asset key of the tracked file at `local_key`, if any.
    fn asset_key_for_local(&self, local_key: &str) -> Option<String> {
        let local_nfc = nfc(local_key);
        if let Some((asset_key, _)) = self.aliases.iter().find(|(_, l)| nfc(l) == local_nfc) {
            return Some(asset_key.clone());
        }
        if self.files.contains_key(local_key) && !self.aliases.contains_key(local_key) {
            return Some(local_key.to_string());
        }
        None
    }

    /// Decides the local path for each entry about to be synced down and
    /// records new aliases. Returns overrides (asset name -> local path
    /// relative to sync root) for entries whose local path differs from
    /// their asset key.
    ///
    /// New entries normally use their asset key as-is, but are aliased to a
    /// suffixed name (`foo-2.md`) if that would land on a different file
    /// due to a case-insensitive filesystem.
    fn plan_local_keys(
        &mut self,
        sync_root: &Path,
        // (asset name, is delete)
        entries: &[(String, bool)],
        case_insensitive: bool,
    ) -> std::collections::HashMap<String, String> {
        let fold = |s: &str| fold_local_key(s, case_insensitive);
        // folded local key -> asset key
        let mut claimed: std::collections::HashMap<String, String> = self
            .files
            .keys()
            .map(|k| (fold(self.local_key(k)), k.clone()))
            .collect();
        let mut overrides = std::collections::HashMap::new();
        for (name, is_delete) in entries {
            let Some(key) = self.file_key(name).map(|k| k.to_string()) else {
                continue;
            };
            if let Some(local) = self.aliases.get(&key) {
                overrides.insert(name.clone(), local.clone());
                continue;
            }
            if *is_delete || self.files.contains_key(&key) {
                continue;
            }
            let mut local = key.clone();
            let mut n = 2;
            loop {
                let taken_by_other = claimed
                    .get(&fold(&local))
                    .is_some_and(|owner| owner != &key);
                let case_variant_on_disk =
                    case_insensitive && exists_under_different_name(&sync_root.join(&local));
                if !taken_by_other && !case_variant_on_disk {
                    break;
                }
                local = suffixed_name(&key, n);
                n += 1;
            }
            claimed.insert(fold(&local), key.clone());
            if local != key {
                tracing::debug!(asset_key=%key, local_key=%local, "sync: aliasing local name");
                self.set_alias(&key, &local);
                overrides.insert(name.clone(), local);
            }
        }
        overrides
    }

    /// Updates the `files` record for `asset_name` from what's on disk:
    /// - local file exists with xattrs for this asset -> record entry_id@rev_id
    /// - local file is gone -> drop the record
    /// - local file exists without matching xattrs -> leave as-is
    fn reconcile_file(&mut self, sync_root: &Path, asset_name: &str) {
        let Some(key) = self.file_key(asset_name) else {
            return;
        };
        let key = key.to_string();
        let local = self.local_key(&key).to_string();
        let path = sync_root.join(&local);
        if !path.exists() {
            self.forget(&key);
            return;
        }
        let path_str = path.to_string_lossy();
        let get = |k: &str| xattr_get(&path_str, k).and_then(|b| String::from_utf8(b).ok());
        if get("asset_name").as_deref() == Some(asset_name)
            && let Some(entry_id) = get("entry_id")
            && let Some(rev_id) = get("rev_id")
        {
            self.files.insert(key, format_file_ref(&entry_id, &rev_id));
            // Lets sync-up tell a renamed file from one whose local name
            // simply differs from its asset name.
            if get("local_path").as_deref() != Some(local.as_str()) {
                let _ = xattr_set(&path_str, "local_path", &local);
            }
        }
    }
}

//
// Local name <-> asset name mapping
//

fn nfc(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    s.nfc().collect()
}

/// Characters not allowed in asset names (see `asset_helper`).
fn is_asset_name_banned_char(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '[' | ']'
                | '@'
                | '+'
                | '!'
                | '#'
                | '$'
                | '%'
                | '^'
                | '&'
                | '*'
                | '<'
                | '>'
                | ','
                | '?'
                | '\\'
                | '|'
                | '}'
                | '{'
                | '~'
                | ':'
                | ';'
                | '\''
                | '"'
                | '='
                | '`'
        )
}

/// Converts a local relative path into a valid asset key. Lossy: banned
/// characters become `_`. Valid names pass through unchanged (modulo NFC).
fn encode_local_key(local_key: &str) -> String {
    nfc(local_key)
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(|seg| {
            seg.chars()
                .map(|c| if is_asset_name_banned_char(c) { '_' } else { c })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// `dir/name.ext` -> `dir/name-<n>.ext`
fn suffixed_name(key: &str, n: usize) -> String {
    let (dir, base) = split_asset_name_at_basename(key);
    match base.rfind('.') {
        Some(dot) if dot > 0 => format!("{}{}-{}{}", dir, &base[..dot], n, &base[dot..]),
        _ => format!("{}{}-{}", dir, base, n),
    }
}

/// Comparison key for local paths: NFC, and lowercased on case-insensitive
/// filesystems.
fn fold_local_key(s: &str, case_insensitive: bool) -> String {
    let s = nfc(s);
    if case_insensitive {
        s.to_lowercase()
    } else {
        s
    }
}

/// Whether two local paths refer to the same synced file location.
///
/// On case-insensitive filesystems, directories that differ only by case are
/// treated as the same (remote `Docs/a` and `docs/b` share one local
/// folder), but the basename must match exactly so case-only renames are
/// still detected as moves.
fn same_local_key(a: &str, b: &str, case_insensitive: bool) -> bool {
    let (a, b) = (nfc(a), nfc(b));
    if a == b {
        return true;
    }
    if !case_insensitive {
        return false;
    }
    let (a_dir, a_base) = split_asset_name_at_basename(&a);
    let (b_dir, b_base) = split_asset_name_at_basename(&b);
    a_base == b_base && a_dir.to_lowercase() == b_dir.to_lowercase()
}

/// True if `path` resolves to an existing file whose on-disk name differs
/// (e.g. by case) from the requested name.
fn exists_under_different_name(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    let (Some(name), Some(parent)) = (path.file_name(), path.parent()) else {
        return false;
    };
    match std::fs::read_dir(parent) {
        Ok(rd) => !rd.filter_map(Result::ok).any(|e| e.file_name() == name),
        Err(_) => false,
    }
}

/// Probes (and caches) whether the filesystem at `dir` is case-insensitive.
fn is_case_insensitive_dir(dir: &Path) -> bool {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static CACHE: OnceLock<std::sync::Mutex<HashMap<std::path::PathBuf, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(v) = cache.lock().ok().and_then(|c| c.get(dir).copied()) {
        return v;
    }
    // Dotfiles are ignored by sync and the bisync watcher
    let name = format!(".haisync-case-probe-{}", std::process::id());
    let probe = dir.join(&name);
    let ci = if std::fs::write(&probe, b"").is_ok() {
        let ci = dir.join(name.to_uppercase()).exists();
        let _ = std::fs::remove_file(&probe);
        ci
    } else {
        cfg!(any(target_os = "macos", windows))
    };
    if let Ok(mut c) = cache.lock() {
        c.insert(dir.to_path_buf(), ci);
    }
    ci
}

/// Scans the immediate children and all descendants of `dir` for any
/// `.haisync` files.
///
/// This is used to prevent syncing a folder that contains nested sync roots.
/// Returns `Some(path)` with the first `.haisync` found, or `None` if clean.
///
/// Note: This deliberately skips `dir_path` itself; only children are considered.
pub fn find_haisync_in_children(dir_path: &Path) -> Option<std::path::PathBuf> {
    let walker = WalkBuilder::new(dir_path)
        .follow_links(true)
        .hidden(false)
        .git_ignore(false)
        .max_depth(None)
        .build();

    for entry in walker.filter_map(|e| e.ok()) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        // Skip any .haisync that is directly in the source directory itself
        // since that's valid.
        if let Some(parent) = path.parent()
            && parent == dir_path
        {
            continue;
        }

        if path
            .file_name()
            .map(|n| n == HAISYNC_FILENAME)
            .unwrap_or(false)
        {
            return Some(path.to_path_buf());
        }
    }

    None
}

/// Result of resolving the `.haisync` location for a sync operation.
pub struct HaiSyncResolution {
    /// The directory containing the `.haisync` file.
    pub sync_root: std::path::PathBuf,

    /// The parsed state from the `.haisync` file.
    pub state: HaiSyncState,

    /// `true` if the `.haisync` was found in an ancestor directory
    /// (i.e., not directly in the requested target folder).
    pub is_ancestor: bool,
}

/// Looks for a `.haisync` file starting at `target_dir` and walking up to ancestors.
///
/// Returns:
/// - `Ok(Some(resolution))` if a `.haisync` was found (in target or an ancestor)
/// - `Ok(None)` if no `.haisync` exists anywhere in the ancestor chain
/// - `Err(...)` on I/O or parse errors
pub fn resolve_haisync(target_dir: &Path) -> Result<Option<HaiSyncResolution>, String> {
    let target_dir = target_dir
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize '{}': {}", target_dir.display(), e))?;

    let mut current = Some(target_dir.as_path());
    let mut is_first = true;

    while let Some(dir) = current {
        let haisync_path = dir.join(HAISYNC_FILENAME);
        if haisync_path.is_file() {
            let state = HaiSyncState::read_from_dir(dir)?;
            return Ok(Some(HaiSyncResolution {
                sync_root: dir.to_path_buf(),
                state,
                is_ancestor: !is_first,
            }));
        }
        is_first = false;
        // On some platforms, parent() never returns None (only empty string)
        current = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && *p != dir);
    }

    Ok(None)
}

/// Returns `s` with a trailing `/` unless it's empty (the root).
fn with_trailing_slash(s: &str) -> String {
    if s.is_empty() || s.ends_with('/') {
        s.to_string()
    } else {
        format!("{}/", s)
    }
}

/// Rewrites rsync-style sync-down args so the sync root is always the local
/// directory that mirrors the remote folder. Prefixes are always folders.
///
/// - `/a/b/hc`  + `.`   -> (`/a/b/hc/`, `./hc`)
/// - `/a/b/hc/` + `dst` -> (`/a/b/hc/`, `dst`)
/// - `` (root)  + `dst` -> (``, `dst`)
pub fn normalize_sync_down_args(prefix: &str, target_path: &str) -> (String, std::path::PathBuf) {
    let target = Path::new(target_path);
    if prefix.is_empty() || prefix.ends_with('/') {
        return (prefix.to_string(), target.to_path_buf());
    }
    // Non-empty since prefix doesn't end with '/'
    let last_segment = prefix.rsplit('/').next().unwrap_or_default();
    (format!("{}/", prefix), target.join(last_segment))
}

/// Rewrites rsync-style sync-up args so the source always ends with `/` and
/// the prefix is the remote folder that mirrors it.
///
/// - `hc`  + `/a/b`   -> (`hc/`, `/a/b/hc/`)
/// - `hc/` + `/a/b/hc` -> (`hc/`, `/a/b/hc/`)
/// - `.`   + `/a/b/`  -> (`./`, `/a/b/`)  (no dir name to append)
fn normalize_sync_up_args(source_path: &str, prefix: &str) -> (String, String) {
    let prefix = with_trailing_slash(prefix);
    if source_path.ends_with('/') {
        return (source_path.to_string(), prefix);
    }
    match Path::new(source_path).file_name() {
        Some(name) => (
            format!("{}/", source_path),
            format!("{}{}/", prefix, name.to_string_lossy()),
        ),
        None => (format!("{}/", source_path), prefix),
    }
}

/// True if `prefix` is exactly the remote folder that `target_dir` mirrors
/// under an ancestor `.haisync`. E.g. ancestor `.` holds `/hai/app/hc/`,
/// target is `./sub`, prefix is `/hai/app/hc/sub/`.
fn ancestor_covers(res: &HaiSyncResolution, target_dir: &Path, prefix: &str) -> bool {
    let Ok(target) = target_dir.canonicalize() else {
        return false;
    };
    let Ok(rel) = target.strip_prefix(&res.sync_root) else {
        return false;
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    let expected = format!("{}{}", with_trailing_slash(&res.state.remote_prefix), rel);
    with_trailing_slash(&expected) == with_trailing_slash(prefix)
}

pub async fn sync_down(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<KeyRecipient>,
    prefix: Option<&str>,
    target_path: &str,
    max_concurrent_downloads: Option<usize>,
    debug: bool,
) -> Result<(), String> {
    let report = sync_down_with_report(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        prefix,
        target_path,
        max_concurrent_downloads,
        debug,
        false,
    )
    .await?;
    if report.failed > 0 {
        return Err(format!("error: {} entries failed to sync", report.failed));
    }
    Ok(())
}

/// Like `sync_down` but reports what happened to each local file. Entry
/// failures are counted in `failed` rather than returned as `Err`.
///
/// If `quiet`, progress chatter ("Already up to date.", ...) isn't printed.
#[allow(clippy::too_many_arguments)]
pub async fn sync_down_with_report(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<KeyRecipient>,
    prefix: Option<&str>,
    target_path: &str,
    max_concurrent_downloads: Option<usize>,
    debug: bool,
    quiet: bool,
) -> Result<SyncDownReport, String> {
    //
    // Resolve .haisync state
    //

    // Normalize before anything else so the nested check, the .haisync lookup
    // and the .haisync write all use the real sync root.
    let (normalized_prefix, normalized_target) = match prefix {
        Some(p) => {
            let (p, t) = normalize_sync_down_args(p, target_path);
            (Some(p), t)
        }
        None => (None, std::path::PathBuf::from(target_path)),
    };
    let prefix = normalized_prefix.as_deref();
    let target_path_owned = normalized_target.to_string_lossy().to_string();
    let target_path = target_path_owned.as_str();
    let target_dir = normalized_target.as_path();

    // Check for .haisync in child directories (error if found)
    if target_dir.exists() {
        if let Some(child_haisync) = find_haisync_in_children(target_dir) {
            return Err(format!(
                "error: found nested .haisync at '{}'. Cannot sync a folder that contains nested sync roots.",
                child_haisync.display()
            ));
        }
    }

    // Resolve existing .haisync from target or ancestors
    let resolution = if target_dir.exists() {
        match resolve_haisync(target_dir) {
            Ok(Some(resolution)) => {
                // Validate prefix if one was provided
                if let Some(prefix) = prefix {
                    if with_trailing_slash(&resolution.state.remote_prefix) != prefix {
                        if resolution.is_ancestor
                            && ancestor_covers(&resolution, target_dir, prefix)
                        {
                            tracing::debug!(
                                sync_root=%resolution.sync_root.display(),
                                remote_prefix=%resolution.state.remote_prefix,
                                "sync: using ancestor .haisync");
                            resolution
                        } else {
                            return Err(format!(
                                "error: '{}' is under sync root '{}' with remote_prefix '{}', \
                                 which doesn't match requested prefix '{}'.",
                                target_path,
                                resolution.sync_root.display(),
                                resolution.state.remote_prefix,
                                prefix
                            ));
                        }
                    } else {
                        tracing::debug!(
                            sync_root=?resolution.sync_root.display(),
                            cursor=?resolution.state.cursor,
                            "sync: resuming with .haisync");
                        resolution
                    }
                } else {
                    // No prefix provided — use whatever is in .haisync
                    tracing::debug!(
                        sync_root=%resolution.sync_root.display(),
                        remote_prefix=%resolution.state.remote_prefix,
                        cursor=?resolution.state.cursor,
                        "sync: using .haisync");
                    resolution
                }
            }
            Ok(None) => {
                // No .haisync found
                if let Some(prefix) = prefix {
                    // Fresh sync with provided prefix
                    let state = HaiSyncState {
                        remote_prefix: prefix.to_string(),
                        cursor: None,
                        files: Default::default(),
                        aliases: Default::default(),
                    };
                    HaiSyncResolution {
                        sync_root: target_dir.to_path_buf(),
                        state,
                        is_ancestor: false,
                    }
                } else {
                    return Err(format!(
                        "error: no .haisync file found in '{}' or its ancestors. \
                         A remote prefix must be specified for the initial sync.",
                        target_path
                    ));
                }
            }
            Err(e) => {
                return Err(format!("error: failed to resolve .haisync: {}", e));
            }
        }
    } else {
        // Target doesn't exist yet
        if let Some(prefix) = prefix {
            let state = HaiSyncState {
                remote_prefix: prefix.to_string(),
                cursor: None,
                files: Default::default(),
                aliases: Default::default(),
            };
            HaiSyncResolution {
                sync_root: target_dir.to_path_buf(),
                state,
                is_ancestor: false,
            }
        } else {
            return Err(format!(
                "error: target path '{}' does not exist and no remote prefix was specified. \
                 A remote prefix must be specified for the initial sync.",
                target_path
            ));
        }
    };

    let (sync_root, mut haisync_state, is_ancestor) = (
        resolution.sync_root,
        resolution.state,
        resolution.is_ancestor,
    );

    // When using an ancestor .haisync, the actual target_path and prefix come
    // from the ancestor's state.
    let (effective_prefix, effective_target_path) = if is_ancestor {
        (
            haisync_state.remote_prefix.clone(),
            sync_root.to_string_lossy().to_string(),
        )
    } else {
        (haisync_state.remote_prefix.clone(), target_path.to_string())
    };

    //
    // Create target path if it doesn't exist.
    //
    let path = std::path::Path::new(&effective_target_path);
    if path.exists() {
        if !path.is_dir() {
            return Err(format!(
                "error: target path '{}' exists but is not a directory",
                effective_target_path
            ));
        }
    } else {
        match create_dir_all(path).await {
            Ok(_) => {
                tracing::debug!(
                    %effective_target_path,
                    "created directory");
            }
            Err(e) => {
                return Err(format!(
                    "error: failed to create directory '{}': {}",
                    effective_target_path, e
                ));
            }
        }
    }

    // Prefixes are always folders
    let folder_prefix = with_trailing_slash(&effective_prefix);

    //
    // Collect all entries — either resume from cursor or start fresh
    //
    let mut entries: Vec<AssetEntry> = vec![];
    let mut latest_cursor: Option<String>;

    if let Some(cursor) = haisync_state.cursor.clone() {
        // Resume from existing cursor
        tracing::debug!(cursor, "sync: resuming");

        let mut iter_res = api_client
            .asset_entry_iter_next(AssetEntryIterNextArg { cursor, limit: 200 })
            .await
            .map_err(|e| format!("error: {}", e))?;

        loop {
            entries.extend_from_slice(&iter_res.entries);
            latest_cursor = Some(iter_res.cursor.clone());
            if !iter_res.has_more {
                break;
            }
            iter_res = api_client
                .asset_entry_iter_next(AssetEntryIterNextArg {
                    cursor: iter_res.cursor,
                    limit: 200,
                })
                .await
                .map_err(|e| format!("error: {}", e))?;
        }
    } else {
        // Fresh sync — start from the beginning
        let mut asset_iter_res = match api_client
            .asset_entry_iter(AssetEntryIterArg {
                prefix: Some(folder_prefix.clone()),
                limit: 200,
                include_attachments: false,
            })
            .await
        {
            Ok(res) => res,
            Err(e) => {
                // Even on empty, write .haisync so future calls know the prefix
                // (but we have no cursor to save)
                let fresh_state = HaiSyncState {
                    remote_prefix: effective_prefix.clone(),
                    cursor: None,
                    files: Default::default(),
                    aliases: Default::default(),
                };
                if let Err(write_err) = fresh_state.write_to_dir(&sync_root) {
                    warnln!(io, "failed to write .haisync: {}", write_err);
                }

                return match e {
                    api::client::RequestError::Route(AssetEntryIterError::Empty) => {
                        if !quiet {
                            outln!(io, "[empty]");
                        }
                        Ok(SyncDownReport::default())
                    }
                    _ => Err(format!("error: {}", e)),
                };
            }
        };

        loop {
            entries.extend_from_slice(&asset_iter_res.entries);
            latest_cursor = Some(asset_iter_res.cursor.clone());
            if !asset_iter_res.has_more {
                break;
            }
            asset_iter_res = api_client
                .asset_entry_iter_next(AssetEntryIterNextArg {
                    cursor: asset_iter_res.cursor,
                    limit: 200,
                })
                .await
                .map_err(|e| format!("error: {}", e))?;
        }
    }

    if entries.is_empty() && latest_cursor.is_some() {
        if !quiet {
            outln!(io, "Already up to date.");
        }
        if let Some(cursor) = latest_cursor {
            // Avoid rewriting .haisync when nothing changed
            if haisync_state.cursor.as_deref() != Some(cursor.as_str()) {
                haisync_state.cursor = Some(cursor);
                if let Err(e) = haisync_state.write_to_dir(&sync_root) {
                    warnln!(io, "failed to write .haisync: {}", e);
                }
            }
        }
        return Ok(SyncDownReport::default());
    }

    entries.retain(|entry| {
        // HEP 64: Ignore folder-as-asset entries. For now, only create folders
        // as needed to deal with file/blob entries. Also ignores log (push)
        // assets.
        matches!(entry.asset.kind, AssetKind::Blob)
            // Filter out any .haisync entries from the server
            && !entry.name.ends_with(HAISYNC_FILENAME)
            && !entry.name.contains(&format!("/{}", HAISYNC_FILENAME))
            // HEP 63: Filter out entries with redactions since their entries
            // are incomplete.
            && entry.redactions.is_none()
    });

    if !quiet {
        outln!(io, "Syncing {} entries...", entries.len());
    }

    // Decide local paths (aliases for case collisions on case-insensitive
    // filesystems, and previously-aliased files).
    let local_overrides = {
        let ff: Vec<(String, bool)> = fast_forward_entries(entries.clone())
            .into_iter()
            .map(|e| (e.name, matches!(e.op, AssetEntryOp::Delete)))
            .collect();
        let case_insensitive = is_case_insensitive_dir(&sync_root);
        haisync_state.plan_local_keys(&sync_root, &ff, case_insensitive)
    };

    let (_, failed, results) = sync_down_entries_inner(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        AssetSyncSource::AssetEntry(entries.clone()),
        Some((&folder_prefix, &effective_target_path)),
        Some(&local_overrides),
        max_concurrent_downloads,
        debug,
    )
    .await;

    // Record what's now on disk for each entry (used to detect local
    // deletes). Failed entries are reconciled too, reflecting whatever state
    // they were left in.
    for entry in fast_forward_entries(entries) {
        if matches!(entry.op, AssetEntryOp::Delete) {
            // Deleted remotely. If the local copy was kept due to local
            // changes, it's no longer a synced file.
            if let Some(key) = haisync_state.file_key(&entry.name) {
                let key = key.to_string();
                haisync_state.forget(&key);
            }
        } else {
            haisync_state.reconcile_file(&sync_root, &entry.name);
        }
    }

    // Only advance the cursor if every entry succeeded so failed entries are
    // retried next time.
    if failed > 0 {
        warnln!(
            io,
            "{} entries failed to sync. Not advancing sync cursor; re-run to retry.",
            failed
        );
    } else if let Some(cursor) = latest_cursor {
        haisync_state.cursor = Some(cursor);
    }
    if let Err(e) = haisync_state.write_to_dir(&sync_root) {
        warnln!(io, "failed to write .haisync: {}", e);
    }
    tracing::debug!(
        sync_root=%sync_root.display(),
        "sync: wrote .haisync");

    Ok(SyncDownReport { results, failed })
}

enum LocalAssetFileChangeStatus {
    /// (local-file-hash, server-blob-hash @ last sync)
    ///
    /// The local-file-hash is always the hash of the unencrypted local file
    /// content. The server-blob-hash is the hash of the ciphertext for
    /// encrypted assets; it's stored so it can be compared against the latest
    /// server-blob-hash to detect changes.
    Unchanged(String, Option<String>),
    /// Caller's responsibility to reassign xattr and decide if changed.
    XattrLost(String), // local file hash
    DataChanged(String), // local file hash
    /// Caller's responsibility to determine if it's deleted or moved.
    Missing,
}

/// Decide based on hash info available in xattrs whether a file has been
/// changed.
///
/// Race considerations: xattrs are read before file contents.
async fn is_local_asset_file_changed_using_xattr(
    file_path: &str,
) -> Result<LocalAssetFileChangeStatus, String> {
    // Extract stored hash from xattr
    let maybe_encrypted_hash_xattr =
        xattr_get(file_path, "hash").and_then(|bytes| String::from_utf8(bytes).ok());
    let decrypted_hash_xattr =
        xattr_get(file_path, "decrypted_hash").and_then(|bytes| String::from_utf8(bytes).ok());

    // Calculate actual file hash to compare to
    let actual_file_hash = match calculate_file_hash(file_path).await {
        Ok(hash) => hash,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LocalAssetFileChangeStatus::Missing);
        }
        Err(e) => {
            return Err(format!("Failed to calculate hash: {}", e));
        }
    };
    let actual_file_hash_hex = hex::encode(&actual_file_hash);

    let hash_xattr = match decrypted_hash_xattr.or(maybe_encrypted_hash_xattr.clone()) {
        Some(hash) => hash,
        None => return Ok(LocalAssetFileChangeStatus::XattrLost(actual_file_hash_hex)),
    };

    // Compare hashes
    if actual_file_hash_hex.eq_ignore_ascii_case(&hash_xattr) {
        Ok(LocalAssetFileChangeStatus::Unchanged(
            actual_file_hash_hex,
            maybe_encrypted_hash_xattr,
        ))
    } else {
        Ok(LocalAssetFileChangeStatus::DataChanged(
            actual_file_hash_hex,
        ))
    }
}

enum LocalAssetFileSyncDownPolicy {
    // Caller should sync data file & xattrs
    Sync,
    // Caller should only sync xattrs. `decrypted_hash` is set when the local
    // file is the decrypted form of the server blob and must be preserved.
    SyncOnlyXattrs { decrypted_hash: Option<Vec<u8>> },
    // Caller needs to do nothing
    AlreadySynced,
    NoSyncDueToLocalChanges,
}

async fn decide_local_asset_file_sync_down_policy(
    file_path: &str,
    source: &AssetSourceMinimal,
) -> Result<LocalAssetFileSyncDownPolicy, String> {
    let change_status = match is_local_asset_file_changed_using_xattr(file_path).await {
        Ok(status) => status,
        Err(e) => {
            return Err(format!(
                "Failed to check local file status for '{}': {}",
                file_path, e
            ));
        }
    };
    if let Some(source_hash) = source.asset.hash.as_ref() {
        return Ok(match change_status {
            LocalAssetFileChangeStatus::Unchanged(file_hash, synced_server_hash) => {
                // Local file unchanged -> sync down okay
                if file_hash.eq_ignore_ascii_case(source_hash) {
                    // Local file is byte-identical to the server blob
                    // (therefore, must be an unencrypted asset and unchanged).
                    LocalAssetFileSyncDownPolicy::SyncOnlyXattrs {
                        decrypted_hash: None,
                    }
                } else if synced_server_hash
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(source_hash))
                {
                    // Server blob content is the same one we last synced (hash
                    // matches). Revision difference due to non-content changes
                    // (e.g. metadata or ACL op). The local file differs only
                    // b/c it's the decrypted version.
                    LocalAssetFileSyncDownPolicy::SyncOnlyXattrs {
                        decrypted_hash: hex::decode(&file_hash).ok(),
                    }
                } else {
                    LocalAssetFileSyncDownPolicy::Sync
                }
            }
            LocalAssetFileChangeStatus::XattrLost(file_hash) => {
                if &file_hash == source_hash {
                    // Local file matches remote despite lack of xattrx -> sync
                    LocalAssetFileSyncDownPolicy::Sync
                } else {
                    LocalAssetFileSyncDownPolicy::NoSyncDueToLocalChanges
                }
            }
            LocalAssetFileChangeStatus::DataChanged(file_hash) => {
                if &file_hash == source_hash {
                    // Local file matches remote -> sync
                    LocalAssetFileSyncDownPolicy::Sync
                } else {
                    LocalAssetFileSyncDownPolicy::NoSyncDueToLocalChanges
                }
            }
            LocalAssetFileChangeStatus::Missing => LocalAssetFileSyncDownPolicy::Sync,
        });
    } else {
        // Remote is a deletion (could assert source.op is DELETE)
        return Ok(match change_status {
            LocalAssetFileChangeStatus::Unchanged(_file_hash, _) => {
                // File unchanged, so we can accept the deletion from remote
                LocalAssetFileSyncDownPolicy::Sync
            }
            LocalAssetFileChangeStatus::XattrLost(_file_hash) => {
                LocalAssetFileSyncDownPolicy::NoSyncDueToLocalChanges
            }
            LocalAssetFileChangeStatus::DataChanged(_file_hash) => {
                LocalAssetFileSyncDownPolicy::NoSyncDueToLocalChanges
            }
            LocalAssetFileChangeStatus::Missing => {
                // Already deleted locally
                LocalAssetFileSyncDownPolicy::AlreadySynced
            }
        });
    }
}

/// When catching up to latest changes in the sync index, fast-forwarding lets
/// us discard all already-obsolete entries given that newer versions of them
/// are already present in the result set.
fn fast_forward_entries(entries: Vec<AssetEntry>) -> Vec<AssetEntry> {
    // Use a HashMap to track the last index for each name
    let mut last_indices = std::collections::HashMap::new();

    // Find the last index for each name
    for (index, entry) in entries.iter().enumerate() {
        last_indices.insert(entry.name.clone(), index);
    }

    // Build a new vector keeping only the entries at the last indices
    entries
        .into_iter()
        .enumerate()
        .filter(|(index, entry)| last_indices.get(&entry.name) == Some(index))
        .map(|(_, entry)| entry)
        .collect()
}

// --

/// Helper function to get file hash either from xattrs or calculating it.
///
/// Defaults to xattrs if present and the mtime matches since it doesn't
/// require expensive hashing. However, this makes it potentially unreliable.
async fn get_file_hash(out: &Out, file_path: &str) -> Result<Vec<u8>, std::io::Error> {
    let fs_metadata = std::fs::metadata(file_path)?;
    if let Ok(fs_modified_time) = fs_metadata.modified() {
        let mtime_ts = fs_modified_time
            .duration_since(std::time::UNIX_EPOCH)
            .expect("Time went backwards")
            .as_secs();
        let xattr_mtime_ts = if let Some(xattr_mtime_bytes) = xattr_get(file_path, "hash_mtime") {
            if let Ok(xattr_mtime_str) = std::str::from_utf8(&xattr_mtime_bytes) {
                xattr_mtime_str.parse::<u64>().ok()
            } else {
                None
            }
        } else {
            None
        };
        if Some(mtime_ts) == xattr_mtime_ts {
            if let Some(xattr_hash_bytes) = xattr_get(file_path, "hash")
                && let Ok(xattr_hash_hex_str) = std::str::from_utf8(&xattr_hash_bytes)
            {
                match hex::decode(xattr_hash_hex_str) {
                    Ok(binary_data) => {
                        // Validate that it's the correct length for SHA-256 (32 bytes)
                        if binary_data.len() == 32 {
                            return Ok(binary_data);
                        } else {
                            warnln!(
                                out,
                                "Hash has unexpected length: {} bytes",
                                binary_data.len()
                            );
                        }
                    }
                    Err(e) => {
                        warnln!(out, "Failed to decode hex string: {}", e);
                    }
                }
            }
        }
    }
    calculate_file_hash(file_path).await
}

/// Helper function to calculate SHA-256 hash of a file
async fn calculate_file_hash(file_path: &str) -> Result<Vec<u8>, std::io::Error> {
    // Use tokio's spawn_blocking to run synchronous file I/O in a separate thread
    let path = file_path.to_string();
    let hash = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, std::io::Error> {
        let mut file = std::fs::File::open(&path)?;
        let mut hasher = Sha256::new();

        // Read the file in chunks to avoid loading it all into memory
        let mut buffer = [0; 1024 * 1024]; // 1MB buffer
        loop {
            let bytes_read = std::io::Read::read(&mut file, &mut buffer)?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(&buffer[..bytes_read]);
        }

        let result = hasher.finalize();
        Ok(result.to_vec())
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))??;

    Ok(hash)
}

// Helper function to convert hex string to bytes
fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    // Check if the hex string has valid length
    if !hex.len().is_multiple_of(2) {
        return Err("Hex string must have an even number of characters".to_string());
    }

    // Convert hex to bytes
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte_str = &hex[i..i + 2];
        let byte = u8::from_str_radix(byte_str, 16)
            .map_err(|e| format!("Invalid hex character: {}", e))?;
        bytes.push(byte);
    }

    Ok(bytes)
}

// --

#[cfg(not(target_os = "windows"))]
fn xattr_get(file_path: &str, key: &str) -> Option<Vec<u8>> {
    xattr::get(file_path, format!("user.hai.{}", key)).unwrap_or_default()
}

/// On windows, we mimic xattrs using NTFS's ADS feature. The handling differs
/// because we can't read a key-at-a-time so instead we read the entire blob.
#[cfg(target_os = "windows")]
fn xattr_get(file_path: &str, key: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let ads_path = format!("{}:hai", file_path);

    // Try to open the ADS
    let mut file = std::fs::File::open(&ads_path).ok()?;
    let mut contents = String::new();
    file.read_to_string(&mut contents).ok()?;

    let json: serde_json::Value = serde_json::from_str(&contents).ok()?;

    match json.get(key) {
        Some(val) => {
            // Only support string values
            if let Some(s) = val.as_str() {
                Some(s.as_bytes().to_vec())
            } else {
                None
            }
        }
        None => None,
    }
}

// --

#[cfg(not(target_os = "windows"))]
fn xattr_set(file_path: &str, key: &str, value: &str) -> Result<(), ()> {
    xattr::set(file_path, format!("user.hai.{}", key), value.as_bytes()).map_err(|_| ())
}

#[cfg(target_os = "windows")]
fn xattr_set(file_path: &str, key: &str, value: &str) -> Result<(), ()> {
    use serde_json::{Map, Value};
    use std::io::{Read, Seek, SeekFrom, Write};

    let ads_path = format!("{}:hai", file_path);

    // Try to open the ADS for reading and writing, create if it doesn't exist
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&ads_path)
        .map_err(|_| ())?;

    // Read the existing JSON, or start with an empty object
    let mut contents = String::new();
    file.read_to_string(&mut contents).ok();
    let mut json: Map<String, Value> = if contents.trim().is_empty() {
        Map::new()
    } else {
        serde_json::from_str(&contents).unwrap_or_else(|_| Map::new())
    };

    json.insert(key.to_string(), Value::String(value.to_string()));
    let new_contents = serde_json::to_string(&json).map_err(|_| ())?;

    // Truncate and write the new JSON
    file.set_len(0).map_err(|_| ())?;
    file.seek(SeekFrom::Start(0)).map_err(|_| ())?;
    file.write_all(new_contents.as_bytes()).map_err(|_| ())?;

    Ok(())
}

// --

/// Removes an xattr.
///
/// # Returns
///
/// Ok if removed successfully or xattr did not exist.
#[cfg(not(target_os = "windows"))]
fn xattr_remove(file_path: &str, key: &str) -> Result<(), ()> {
    let name = format!("user.hai.{}", key);
    if xattr::get(file_path, &name).ok().flatten().is_none() {
        return Ok(());
    }
    xattr::remove(file_path, &name).map_err(|_| ())
}

#[cfg(target_os = "windows")]
fn xattr_remove(file_path: &str, key: &str) -> Result<(), ()> {
    use serde_json::{Map, Value};
    use std::io::{Read, Seek, SeekFrom, Write};

    let ads_path = format!("{}:hai", file_path);

    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&ads_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(()),
    };

    let mut contents = String::new();
    file.read_to_string(&mut contents).map_err(|_| ())?;
    let mut json: Map<String, Value> = serde_json::from_str(&contents).unwrap_or_default();
    if json.remove(key).is_none() {
        return Ok(());
    }
    let new_contents = serde_json::to_string(&json).map_err(|_| ())?;

    file.set_len(0).map_err(|_| ())?;
    file.seek(SeekFrom::Start(0)).map_err(|_| ())?;
    file.write_all(new_contents.as_bytes()).map_err(|_| ())?;

    Ok(())
}

// --

struct AssetEntryDownloadTask {
    source: AssetSourceMinimal,
    final_path: Option<String>,
}

pub enum AssetSyncSource {
    AssetEntry(Vec<AssetEntry>),
    AssetRevision((String, Vec<AssetRevision>)), // (asset_name, revisions)
}

pub struct AssetSourceMinimal {
    pub asset: AssetInfo,
    pub asset_name: String,
    pub op: AssetEntryOp,
    pub metadata: Option<AssetMetadataInfo>,
    pub iter_info: Option<(String, i64)>, // (entry_id, seq_id)
}

/// Syncs sources (asset-entries or revisions) to local system.
///
/// It's a bit bloated because it's designed to handle syncing down revisions
/// of a single asset as well as syncing down all changes to a folder.
///
/// Features:
/// - Uses asset blob cache to avoid re-downloading blobs
/// - If `persist` set, checks if destination already up-to-date. If so, does
///   not re-download.
/// - If `persist` set, supports deletion operations.
/// - Downloads in parallel.
///
/// # Returns
///
/// Only returns temp files if `persist` is None. When temp files go out of
/// scope, they will be automatically removed.
pub async fn sync_down_entries(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<KeyRecipient>,
    sync_source: AssetSyncSource,
    persist: Option<(&str, &str)>, // (folder_prefix, target_path)
    max_concurrent_downloads: Option<usize>,
    debug: bool,
) -> Vec<(
    AssetSourceMinimal,
    Option<tempfile::NamedTempFile>,
    Option<tempfile::NamedTempFile>,
)> {
    sync_down_entries_inner(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        sync_source,
        persist,
        None,
        max_concurrent_downloads,
        debug,
    )
    .await
    .0
}

/// Like `sync_down_entries` but also returns the number of entries that
/// failed (errored or panicked).
async fn sync_down_entries_inner(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<KeyRecipient>,
    sync_source: AssetSyncSource,
    persist: Option<(&str, &str)>, // (folder_prefix, target_path)
    // Asset name -> local path relative to `target_path` for entries whose
    // local name differs from their asset name (see `HaiSyncState::aliases`)
    local_overrides: Option<&std::collections::HashMap<String, String>>,
    max_concurrent_downloads: Option<usize>,
    #[allow(unused_variables)] debug: bool,
) -> (
    Vec<(
        AssetSourceMinimal,
        Option<tempfile::NamedTempFile>,
        Option<tempfile::NamedTempFile>,
    )>,
    usize,
    Vec<SyncDownResult>, // only populated when `persist` is set
) {
    let max_concurrent_downloads = max_concurrent_downloads.unwrap_or(10);
    let sources = match sync_source {
        AssetSyncSource::AssetEntry(entries) => {
            let ff_entries = fast_forward_entries(entries);
            ff_entries
                .into_iter()
                // Ignore folder & log entries; only blob/file entries are synced.
                .filter(|entry| matches!(entry.asset.kind, AssetKind::Blob))
                .map(|entry| AssetSourceMinimal {
                    asset: entry.asset,
                    asset_name: entry.name,
                    op: entry.op,
                    metadata: entry.metadata,
                    iter_info: Some((entry.entry_id, entry.seq_id)),
                })
                .collect::<Vec<AssetSourceMinimal>>()
        }
        AssetSyncSource::AssetRevision((asset_name, revisions)) => revisions
            .into_iter()
            .map(|rev| AssetSourceMinimal {
                asset: rev.asset,
                asset_name: asset_name.clone(),
                op: rev.op,
                metadata: rev.metadata,
                iter_info: None,
            })
            .collect::<Vec<AssetSourceMinimal>>(),
    };

    //
    // Construct download tasks
    //

    let mut entries_with_dl_tasks = vec![];

    for source in sources {
        if source.asset_name == HAISYNC_FILENAME
            || source
                .asset_name
                .ends_with(&format!("/{}", HAISYNC_FILENAME))
        {
            // Assume any .haisync files on the server are a mistake so don't
            // sync them down.
            continue;
        }

        let final_path = if let Some((folder_prefix, target_path)) = persist {
            // Trim the folder prefix from the entry name
            let relative_path = match local_overrides.and_then(|o| o.get(&source.asset_name)) {
                Some(local) => local.as_str(),
                None => match source.asset_name.strip_prefix(folder_prefix) {
                    Some(path) => path,
                    None => &source.asset_name, // If for some reason it doesn't have the prefix
                },
            };
            // Construct the full target path for the data asset
            Some(format!("{}/{}", target_path, relative_path))
        } else {
            None
        };

        entries_with_dl_tasks.push(AssetEntryDownloadTask { source, final_path });
    }

    // Create a semaphore with max_concurrent_downloads
    let semaphore = Arc::new(Semaphore::new(max_concurrent_downloads));
    let mut handles = Vec::new();

    for dl_task in entries_with_dl_tasks {
        let io_clone = io.clone();
        let asset_blob_cache_clone = asset_blob_cache.clone();
        let asset_keyring_clone = asset_keyring.clone();
        let api_client_clone = api_client.clone();
        let recipient_clone = recipient.clone();
        let sem_clone = Arc::clone(&semaphore);

        // Create a future that acquires a semaphore before downloading to
        // cap the number of simultaneous downloads.
        let handle = tokio::spawn(async move {
            let _permit = sem_clone.acquire().await.unwrap();

            let io = io_clone.clone();
            let asset_blob_cache = asset_blob_cache_clone.clone();
            let asset_keyring = asset_keyring_clone;
            let api_client = api_client_clone;
            let recipient = recipient_clone;

            let source = dl_task.source;
            let final_path = dl_task.final_path;
            let metadata_final_path = final_path.as_ref().map(|p| format!("{}.metadata", p));

            // Handle deletion when persisting
            if matches!(source.op, AssetEntryOp::Delete)
                && let Some(asset_final_path) = final_path.as_deref()
            {
                let sync_down_policy = match decide_local_asset_file_sync_down_policy(
                    asset_final_path,
                    &source,
                )
                .await
                {
                    Ok(policy) => policy,
                    Err(e) => {
                        warnln!(
                            io,
                            "Failed to decide sync down policy for '{}': {}. Skipping deletion.",
                            asset_final_path,
                            e
                        );
                        return Err(e);
                    }
                };
                match sync_down_policy {
                    LocalAssetFileSyncDownPolicy::Sync
                    | LocalAssetFileSyncDownPolicy::SyncOnlyXattrs { .. } => {
                        // SyncOnlyXattrs is unexpected for deletion
                        tracing::debug!(
                            %asset_final_path,
                            "deleting");
                        let _ = tokio::fs::remove_file(asset_final_path).await;
                        if let Some(metadata_final_path) = metadata_final_path.as_deref() {
                            tracing::debug!(
                                %metadata_final_path,
                                "deleting metadata");
                            let _ = tokio::fs::remove_file(metadata_final_path).await;
                        }
                        return Ok((
                            source,
                            None,
                            None,
                            SyncDownAction::Deleted,
                            final_path.clone(),
                        ));
                    }
                    LocalAssetFileSyncDownPolicy::AlreadySynced => {
                        // Already deleted locally, nothing to do
                        return Ok((
                            source,
                            None,
                            None,
                            SyncDownAction::Unchanged,
                            final_path.clone(),
                        ));
                    }
                    LocalAssetFileSyncDownPolicy::NoSyncDueToLocalChanges => {
                        warnln!(
                            io,
                            "Detected local changes to '{}'. Skipping deletion from remote.",
                            asset_final_path
                        );
                        return Ok((
                            source,
                            None,
                            None,
                            SyncDownAction::KeptLocal,
                            final_path.clone(),
                        ));
                    }
                }
            }

            let metadata_already_uptodate = if let Some(metadata_final_path) = &metadata_final_path
                && let Some(metadata) = source.metadata.as_ref()
                && let Some(metadata_hash) = metadata.hash.as_deref()
            {
                match get_file_hash(&io.out, metadata_final_path).await {
                    Ok(existing_hash) => {
                        if let Ok(expected_hash) = hex_to_bytes(metadata_hash)
                            && existing_hash == expected_hash
                        {
                            tracing::debug!(
                                asset_name=%source.asset_name,
                                %metadata_final_path,
                                "metadata already up to date");
                            true
                        } else {
                            false
                        }
                    }
                    Err(_) => {
                        // Ignore error and proceed with recreating it
                        false
                    }
                }
            } else {
                false
            };
            let metadata_existing_contents = if metadata_already_uptodate {
                Some(
                    tokio::fs::read(metadata_final_path.as_ref().unwrap())
                        .await
                        .expect("failed to read existing metadata file"),
                )
            } else {
                None
            };

            let (metadata_contents_temp_file, metadata_contents) =
                if let Some(metadata_existing_contents) = metadata_existing_contents {
                    (None, Some(metadata_existing_contents))
                } else if let Some(metadata) = source.metadata.as_ref()
                    && let Some(metadata_url) = metadata.url.as_deref()
                    && let Some(metadata_hash) = metadata.hash.as_deref()
                {
                    let metadata_contents_temp_file = asset_reader::create_empty_temp_file(
                        &source.asset_name,
                        Some(&metadata.rev_id),
                        Some(METADATA_EXTENSION),
                    )
                    .expect("failed to create temp data file");
                    let metadata_contents_temp_file = match asset_blob_cache
                        .get_or_download_to_tempfile(
                            &metadata_url,
                            metadata_hash,
                            metadata_contents_temp_file,
                        )
                        .await
                    {
                        Ok(temp_file) => temp_file,
                        Err(e) => {
                            errorln!(
                                io,
                                "Failed to download metadata for '{}': {}",
                                source.asset_name,
                                e
                            );
                            return Err(e.to_string());
                        }
                    };
                    let metadata_contents_temp_path =
                        metadata_contents_temp_file.path().to_path_buf();
                    match tokio::fs::read(&metadata_contents_temp_path).await {
                        Ok(metadata_contents) => {
                            (Some(metadata_contents_temp_file), Some(metadata_contents))
                        }
                        Err(e) => {
                            errorln!(
                                io,
                                "Failed to read metadata temp file for '{}': {}",
                                source.asset_name,
                                e
                            );
                            (None, None)
                        }
                    }
                } else {
                    (None, None)
                };

            let asset_sync_down_policy = if let Some(final_path) = &final_path {
                match decide_local_asset_file_sync_down_policy(final_path, &source).await {
                    Ok(policy) => policy,
                    Err(e) => {
                        warnln!(
                            io,
                            "Failed to decide sync down policy for '{}': {}. Skipping deletion.",
                            final_path,
                            e
                        );
                        return Err(e.to_string());
                    }
                }
            } else {
                LocalAssetFileSyncDownPolicy::Sync
            };

            if matches!(
                asset_sync_down_policy,
                LocalAssetFileSyncDownPolicy::NoSyncDueToLocalChanges
            ) {
                warnln!(
                    io,
                    "Detected local changes to '{}'. Skipping sync from remote.",
                    final_path.as_deref().unwrap_or("<unknown>")
                );
                return Ok((
                    source,
                    None,
                    None,
                    SyncDownAction::KeptLocal,
                    final_path.clone(),
                ));
            } else if matches!(
                asset_sync_down_policy,
                LocalAssetFileSyncDownPolicy::AlreadySynced
            ) {
                return Ok((
                    source,
                    None,
                    None,
                    SyncDownAction::Unchanged,
                    final_path.clone(),
                ));
            }
            let existed_before = final_path.as_deref().is_some_and(|p| Path::new(p).exists());

            // Local content already matches the remote revision (i.e. new
            // revision was a non-content op). Nothing to download, but the
            // file's xattrs must point at the new revision or later sync-ups
            // will replace against a stale rev_id.
            if let LocalAssetFileSyncDownPolicy::SyncOnlyXattrs { decrypted_hash } =
                &asset_sync_down_policy
                && let Some(final_path) = final_path.as_deref()
            {
                tracing::debug!(
                    %final_path,
                    rev_id=%source.asset.rev_id,
                    "sync: content unchanged, refreshing xattrs");
                if let Err(e) = asset_file_set_xattrs(final_path, &source) {
                    errorln!(io, "{}: {}", final_path, e);
                }
                if let Err(e) =
                    asset_data_file_set_xattrs(final_path, &source, decrypted_hash.as_deref())
                {
                    errorln!(io, "{}: {}", final_path, e);
                }
            }

            let data_contents_temp_file =
                if !matches!(asset_sync_down_policy, LocalAssetFileSyncDownPolicy::Sync) {
                    None
                } else if let Some(data_url) = source.asset.url.as_deref()
                    && let Some(data_hash) = source.asset.hash.as_deref()
                {
                    let data_contents_temp_file = asset_reader::create_empty_temp_file(
                        &source.asset_name,
                        Some(&source.asset.rev_id),
                        None,
                    )
                    .expect("failed to create temp data file");
                    let data_contents_temp_file = match asset_blob_cache
                        .get_or_download_to_tempfile(&data_url, data_hash, data_contents_temp_file)
                        .await
                    {
                        Ok(temp_file) => temp_file,
                        Err(e) => {
                            errorln!(io, "Failed to download '{}': {}", source.asset_name, e);
                            return Err(e.to_string());
                        }
                    };
                    Some(data_contents_temp_file)
                } else {
                    None
                };

            let (decrypted_data_contents_temp_file, decrypted_hash) =
                if let Some(data_contents_temp_file) = data_contents_temp_file.as_ref()
                    && let Some(metadata_contents) = metadata_contents.as_deref()
                    && let Ok(rec_key_info) = asset_crypt::parse_metadata_for_encryption_info(
                        &metadata_contents,
                        recipient.as_ref(),
                    )
                {
                    let in_path = data_contents_temp_file.path();
                    let decrypted_asset_contents_temp_file =
                        asset_reader::create_empty_temp_file(&source.asset_name, None, None)
                            .expect("failed to create temp data file");
                    let decrypted_asset_contents_temp_path =
                        decrypted_asset_contents_temp_file.path();

                    match asset_crypt::get_symmetric_key_ez(
                        &io,
                        asset_blob_cache,
                        asset_keyring,
                        &api_client,
                        &rec_key_info,
                    )
                    .await
                    {
                        Ok(sym_info) => {
                            crypt::decrypt_file(
                                in_path,
                                decrypted_asset_contents_temp_path,
                                &sym_info.aes_key,
                            )
                            .unwrap();
                            let decrypted_hash = calculate_file_hash(
                                &decrypted_asset_contents_temp_path.to_string_lossy(),
                            )
                            .await
                            .ok();
                            (Some(decrypted_asset_contents_temp_file), decrypted_hash)
                        }
                        Err(_) => {
                            tracing::debug!(
                                asset_name=%source.asset_name,
                                "sync: failed to get decryption key");
                            (None, None)
                        }
                    }
                } else {
                    (None, None)
                };

            let data_contents_temp_file =
                if let Some(decrypted_file) = decrypted_data_contents_temp_file {
                    Some(decrypted_file)
                } else {
                    data_contents_temp_file
                };

            if data_contents_temp_file.is_some() {
                let data_contents_path = data_contents_temp_file
                    .as_ref()
                    .unwrap()
                    .path()
                    .to_str()
                    .unwrap();
                if let Err(e) = asset_file_set_xattrs(&data_contents_path, &source) {
                    errorln!(io, "{}: {}", data_contents_path, e);
                }
                if let Err(e) = asset_data_file_set_xattrs(
                    &data_contents_path,
                    &source,
                    decrypted_hash.as_deref(),
                ) {
                    errorln!(io, "{}: {}", data_contents_path, e);
                }
            }

            if metadata_contents_temp_file.is_some() {
                let metadata_contents_path = metadata_contents_temp_file
                    .as_ref()
                    .unwrap()
                    .path()
                    .to_str()
                    .unwrap();
                if let Err(e) = asset_file_set_xattrs(&metadata_contents_path, &source) {
                    errorln!(io, "{}: {}", metadata_contents_path, e);
                }
                if let Err(e) = asset_metadata_file_set_xattrs(&metadata_contents_path, &source) {
                    errorln!(io, "{}: {}", metadata_contents_path, e);
                }
            }

            let mut data_written = false;
            let data_contents_temp_file = if let Some(asset_final_path) = final_path.clone()
                && let Some(data_contents_temp_file) = data_contents_temp_file
            {
                data_written = true;
                let target_data_file = std::path::Path::new(&asset_final_path);
                if let Some(parent) = target_data_file.parent()
                    && !parent.exists()
                {
                    match std::fs::create_dir_all(parent) {
                        Ok(_) => {}
                        Err(_) => {
                            // Try to continue
                        }
                    }
                }
                data_contents_temp_file
                    .persist(&asset_final_path)
                    .expect("failed to persist data file");
                None
            } else {
                data_contents_temp_file
            };

            // Metadata: contents unchanged but update xattrs in case revision
            // changed.
            if metadata_already_uptodate
                && let Some(metadata_final_path) = metadata_final_path.as_deref()
            {
                if let Err(e) = asset_file_set_xattrs(metadata_final_path, &source) {
                    errorln!(io, "{}: {}", metadata_final_path, e);
                }
                if let Err(e) = asset_metadata_file_set_xattrs(metadata_final_path, &source) {
                    errorln!(io, "{}: {}", metadata_final_path, e);
                }
            }

            let mut metadata_written = false;
            let metadata_contents_temp_file = if let Some(metadata_final_path) = metadata_final_path
                && let Some(metadata_contents_temp_file) = metadata_contents_temp_file
            {
                metadata_written = true;
                let target_metadata_file = std::path::Path::new(&metadata_final_path);
                if let Some(parent) = target_metadata_file.parent()
                    && !parent.exists()
                {
                    match std::fs::create_dir_all(parent) {
                        Ok(_) => {}
                        Err(_) => {
                            // Try to continue
                        }
                    }
                }
                metadata_contents_temp_file
                    .persist(&metadata_final_path)
                    .expect("failed to persist metadata file");
                None
            } else {
                metadata_contents_temp_file
            };

            let action = if data_written {
                if existed_before {
                    SyncDownAction::Updated
                } else {
                    SyncDownAction::Created
                }
            } else if metadata_written {
                SyncDownAction::MetadataUpdated
            } else {
                SyncDownAction::Unchanged
            };
            Ok((
                source,
                data_contents_temp_file,
                metadata_contents_temp_file,
                action,
                final_path,
            ))
        });

        handles.push(handle);
    }

    // Wait for all downloads to complete
    let mut result = vec![];
    let mut reports = vec![];
    let mut failed = 0;
    for handle in join_all(handles).await {
        match handle {
            Ok(inner_result) => match inner_result {
                Ok((source, data_temp_file_opt, metadata_temp_file_opt, action, final_path)) => {
                    if let Some(file_path) = final_path {
                        reports.push(SyncDownResult {
                            file_path,
                            asset_name: source.asset_name.clone(),
                            action,
                        });
                    }
                    result.push((source, data_temp_file_opt, metadata_temp_file_opt));
                }
                Err(e) => {
                    failed += 1;
                    errorln!(io, "Download task failed: {}", e);
                }
            },
            Err(e) => {
                // Handle the case where the task panicked
                failed += 1;
                errorln!(io, "Download task panicked: {}", e);
            }
        }
    }

    (result, failed, reports)
}

/// Sets universal xattrs for an asset file.
///
/// All assets files (data or metadata) get:
/// - user.hai.entry_id
/// - user.hai.seq_id
/// - user.hai.asset_name
fn asset_file_set_xattrs(path: &str, source: &AssetSourceMinimal) -> Result<(), String> {
    if let Some((entry_id, seq_id)) = source.iter_info.as_ref() {
        if xattr_set(&path, "entry_id", &entry_id).is_err() {
            return Err("failed to set entry_id xattr".to_string());
        }
        if xattr_set(&path, "seq_id", &seq_id.to_string()).is_err() {
            return Err("failed to set seq_id xattr".to_string());
        }
        if xattr_set(&path, "asset_name", &source.asset_name).is_err() {
            return Err("failed to set asset_name xattr".to_string());
        }
    }
    Ok(())
}

/// Sets xattrs for asset data files (not metadata).
///
/// All data asset files get:
/// - user.hai.rev_id
/// - user.hai.hash_mtime (local file mtime when hash attached)
/// - user.hai.hash
/// - user.hai.decrypted
///   - set to "true" if content was decrypted based on metadata.encrypted
/// - user.hai.content_type
fn asset_data_file_set_xattrs(
    path: &str,
    source: &AssetSourceMinimal,
    decrypted_hash: Option<&[u8]>,
) -> Result<(), String> {
    if xattr_set(&path, "rev_id", &source.asset.rev_id).is_err() {
        return Err("failed to set rev_id xattr".to_string());
    }
    if let Some(hash) = source.asset.hash.as_ref() {
        //
        // Write the file hash and the mtime of the file into
        // xattrs to make change detection easier.
        //
        let metadata = std::fs::metadata(&path).expect("failed to read file metadata");
        if let Ok(modified_time) = metadata.modified() {
            let mtime_ts = modified_time
                .duration_since(std::time::UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs();
            if xattr_set(&path, "hash_mtime", &mtime_ts.to_string()).is_err() {
                return Err("failed to set hash_mtime xattr".to_string());
            }
        }

        if xattr_set(&path, "hash", hash).is_err() {
            return Err("failed to set hash xattr".to_string());
        }

        if let Some(decrypted_hash) = decrypted_hash {
            let decrypted_hash_hex = hex::encode(decrypted_hash);
            if xattr_set(&path, "decrypted_hash", &decrypted_hash_hex).is_err() {
                return Err("failed to set decrypted_hash xattr".to_string());
            }
        } else if xattr_remove(&path, "decrypted_hash").is_err() {
            // If the decrypted_hash xattr exists but we no longer have a
            // decrypted hash, remove it.
            return Err("failed to remove decrypted_hash xattr".to_string());
        }
    }
    if let Some(AssetMetadataInfo {
        content_encrypted,
        content_type,
        ..
    }) = source.metadata.as_ref()
    {
        if let Some(_content_encrypted) = content_encrypted {
            if xattr_set(&path, "decrypted", "true").is_err() {
                return Err("failed to set decrypted xattr".to_string());
            }
        }
        if let Some(content_type) = content_type {
            if xattr_set(&path, "content_type", content_type).is_err() {
                return Err("failed to set content_type xattr".to_string());
            }
        }
    }
    Ok(())
}

/// Sets xattrs for asset metadata files.
///
/// All metadata asset files get:
/// - user.hai.is_metadata
/// - user.hai.rev_id
/// - user.hai.hash_mtime (local file mtime when hash attached)
/// - user.hai.hash
fn asset_metadata_file_set_xattrs(path: &str, source: &AssetSourceMinimal) -> Result<(), String> {
    if let Some(AssetMetadataInfo {
        rev_id,
        hash: Some(hash),
        ..
    }) = source.metadata.as_ref()
    {
        if xattr_set(&path, "is_metadata", "true").is_err() {
            return Err("failed to set is_metadata xattr".to_string());
        }
        if xattr_set(&path, "rev_id", &rev_id).is_err() {
            return Err("failed to set rev_id xattr".to_string());
        }
        //
        // Write the file hash and the mtime of the file into
        // xattrs to make change detection easier.
        //
        let metadata = std::fs::metadata(&path).expect("failed to read file metadata");
        if let Ok(modified_time) = metadata.modified() {
            let mtime_ts = modified_time
                .duration_since(std::time::UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs();
            if xattr_set(&path, "hash_mtime", &mtime_ts.to_string()).is_err() {
                return Err("failed to set hash_mtime xattr".to_string());
            }
        }

        if xattr_set(&path, "hash", &hash).is_err() {
            return Err("failed to set hash xattr".to_string());
        }
    }
    Ok(())
}

// --

//
// Asset Sync Up
//

use crate::api::types::asset::{
    AssetGetArg, AssetMetadataPutArg, AssetReplaceError, PutConflictPolicy, ReplaceConflictPolicy,
};
use crate::asset_async_writer::{AssetSaveError, WorkerAssetMsg, WorkerAssetUpdate};

/// Error for files with names incompatible with asset names (server rejected).
pub const BAD_NAME_ERROR: &str = "name not accepted by the server";

/// Result of a single file sync-up operation
pub struct SyncUpResult {
    #[allow(dead_code)]
    pub file_path: String,
    #[allow(dead_code)]
    pub asset_name: String,
    pub action: SyncUpAction,
    pub success: bool,
    #[allow(dead_code)]
    pub error: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub enum SyncUpAction {
    Created,
    Updated,
    Moved,
    /// Remote content changed since last sync:
    /// 1. Local version written to a forked asset.
    /// 2. Local file renamed to match forked-asset-name.
    Forked {
        original_name: String,
    },
    /// Local file was deleted, so the remote asset was removed.
    Deleted,
    Skipped,    // Hash unchanged
    SkippedNew, // New file but sync_new_files=false
    /// The server rejected the asset name (e.g. whitespace in filename).
    /// - `success: false` when first rejected (error set)
    /// - `success: true` when skipped later.
    SkippedBadName,
}

impl std::fmt::Display for SyncUpAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncUpAction::Created => write!(f, "Created"),
            SyncUpAction::Updated => write!(f, "Updated"),
            SyncUpAction::Moved => write!(f, "Moved"),
            SyncUpAction::Deleted => write!(f, "Deleted"),
            SyncUpAction::Forked { original_name } => {
                write!(f, "Forked (conflict with '{}')", original_name)
            }
            SyncUpAction::Skipped => write!(f, "Skipped (unchanged)"),
            SyncUpAction::SkippedNew => write!(f, "Skipped (new file)"),
            SyncUpAction::SkippedBadName => write!(f, "Skipped ({})", BAD_NAME_ERROR),
        }
    }
}

/// Asset names rejected by server.
pub type RejectedNames = Arc<std::sync::Mutex<HashSet<String>>>;

pub struct SyncUpOptions {
    pub sync_new_files: bool,
    /// Delete remote assets whose local files were deleted since last sync.
    /// Requires a `.haisync`.
    pub sync_deletes: bool,
    /// If no `.haisync` exists, create one so the folder can be synced in
    /// both directions.
    pub init_haisync: bool,
    /// Bypass the mass-delete guard.
    pub force_deletes: bool,
    pub max_concurrent_uploads: usize,
    pub debug: bool,
    pub dry_run: bool,
    /// If set, names in it are skipped as they were rejected by the server.
    /// Used to prevent retrying names already rejected.
    pub rejected_names: Option<RejectedNames>,
}

/// Deleting at least this many files, when that's more than half of all
/// synced files, requires `force_deletes`.
const MASS_DELETE_MIN: usize = 10;

impl Default for SyncUpOptions {
    fn default() -> Self {
        Self {
            sync_new_files: false,
            sync_deletes: false,
            init_haisync: false,
            force_deletes: false,
            max_concurrent_uploads: 10,
            debug: false,
            dry_run: false,
            rejected_names: None,
        }
    }
}

/// Syncs local changes up to the remote API server.
///
/// # Arguments
/// * `asset_blob_cache` - Asset blob cache
/// * `asset_keyring` - Asset keyring for encryption
/// * `api_client` - The API client
/// * `username` - Optional username for encryption
/// * `update_asset_tx` - Channel to send asset updates
/// * `source_path` - Local directory path to sync from
/// * `target_prefix` - Remote asset prefix (folder path)
/// * `options` - Sync options
///
/// # Returns
/// Vector of results for each file processed
pub async fn sync_up(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    source_path: &str,
    target_prefix: Option<&str>,
    options: SyncUpOptions,
) -> Result<Vec<SyncUpResult>, String> {
    let (normalized_source, normalized_prefix) = match target_prefix {
        Some(p) => {
            let (s, p) = normalize_sync_up_args(source_path, p);
            (s, Some(p))
        }
        None => (source_path.to_string(), None),
    };
    let source_path = normalized_source.as_str();
    let target_prefix = normalized_prefix.as_deref();
    let source_dir = Path::new(source_path);

    if !source_dir.exists() {
        return Err(format!(
            "Source path '{}' does not exist",
            source_dir.display()
        ));
    }

    if !source_dir.is_dir() {
        return Err(format!(
            "Source path '{}' is not a directory",
            source_dir.display()
        ));
    }

    //
    // Check for .haisync in child directories (error if found in a child, not
    // source itself)
    //
    if let Some(child_haisync) = find_haisync_in_children(source_dir) {
        return Err(format!(
            "Found nested .haisync at '{}'. Cannot sync a folder that contains nested sync roots.",
            child_haisync.display()
        ));
    }

    //
    // Resolve .haisync from source or ancestors
    //
    // (sync_root, state, is_new). Set when there's a .haisync to maintain.
    let mut haisync: Option<(std::path::PathBuf, HaiSyncState, bool)> = None;
    let (effective_source, effective_prefix) = match resolve_haisync(source_dir) {
        Ok(Some(resolution)) => {
            haisync = Some((
                resolution.sync_root.clone(),
                resolution.state.clone(),
                false,
            ));
            let (effective_source, effective_prefix) = if let Some(prefix) = target_prefix {
                if with_trailing_slash(&resolution.state.remote_prefix) != prefix {
                    if resolution.is_ancestor && ancestor_covers(&resolution, source_dir, prefix) {
                        // Source is a subfolder of an ancestor sync root that
                        // mirrors this prefix —> use the ancestor's sync root
                        if options.debug {
                            tracing::debug!(
                                sync_root=%resolution.sync_root.display(),
                                remote_prefix=%resolution.state.remote_prefix,
                                "sync_up: using ancestor .haisync");
                        }
                        (
                            resolution.sync_root.to_string_lossy().to_string(),
                            resolution.state.remote_prefix,
                        )
                    } else {
                        return Err(format!(
                            ".haisync in '{}' has remote_prefix '{}' but sync was requested with prefix '{}'. \
                             Remove the .haisync file to re-initialize.",
                            resolution.sync_root.display(),
                            resolution.state.remote_prefix,
                            prefix
                        ));
                    }
                } else {
                    // Prefix matches
                    if options.debug {
                        tracing::debug!(
                            sync_root=%resolution.sync_root.display(),
                            remote_prefix=%resolution.state.remote_prefix,
                            "sync_up: using .haisync");
                    }
                    if resolution.is_ancestor {
                        (
                            resolution.sync_root.to_string_lossy().to_string(),
                            resolution.state.remote_prefix,
                        )
                    } else {
                        // If .haisync resolves, use the contents of the parent folder
                        (
                            source_path.trim_end_matches('/').to_string(),
                            resolution.state.remote_prefix,
                        )
                    }
                }
            } else {
                // No prefix provided — use whatever is in .haisync
                if options.debug {
                    tracing::debug!(
                        sync_root=%resolution.sync_root.display(),
                        remote_prefix=%resolution.state.remote_prefix,
                        "sync_up: using .haisync");
                }
                if resolution.is_ancestor {
                    (
                        resolution.sync_root.to_string_lossy().to_string(),
                        resolution.state.remote_prefix,
                    )
                } else {
                    // If .haisync resolves, use the contents of the parent folder
                    (
                        source_path.trim_end_matches('/').to_string(),
                        resolution.state.remote_prefix,
                    )
                }
            };
            (format!("{}/", effective_source), effective_prefix)
        }
        Ok(None) => {
            // No .haisync found
            if let Some(prefix) = target_prefix {
                if options.init_haisync {
                    let sync_root = source_dir.canonicalize().map_err(|e| {
                        format!("Failed to canonicalize '{}': {}", source_dir.display(), e)
                    })?;
                    haisync = Some((
                        sync_root,
                        HaiSyncState {
                            remote_prefix: prefix.to_string(),
                            cursor: None,
                            files: Default::default(),
                            aliases: Default::default(),
                        },
                        true,
                    ));
                }
                (source_path.to_string(), prefix.to_string())
            } else {
                return Err(format!(
                    "No .haisync file found in '{}' or its ancestors. \
                     A remote prefix must be specified for sync-up.",
                    source_path
                ));
            }
        }
        Err(e) => {
            return Err(format!("Failed to resolve .haisync: {}", e));
        }
    };

    if options.sync_deletes && haisync.is_none() {
        return Err(
            "Syncing deletes requires a .haisync to know which files were synced. \
             Sync down first, or use init to create one."
                .to_string(),
        );
    }

    let has_trailing_slash = effective_source.ends_with('/');
    let source_path = Path::new(&effective_source);
    let strip_base = source_path.to_path_buf();

    // The base path we strip from, and optionally a prefix to add back
    let dir_prefix = if has_trailing_slash {
        String::new()
    } else {
        let dir_name = source_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        format!("{}/", dir_name)
    };

    // Normalize target_prefix to ensure it ends with '/' if non-empty
    let target_prefix = if !effective_prefix.is_empty() && !effective_prefix.ends_with('/') {
        format!("{}/", effective_prefix)
    } else {
        effective_prefix
    };

    // Collect all local files: (file_path, local_key, is_metadata)
    //
    // `local_key` is the path relative to the remote prefix (same namespace as
    // `.haisync` keys). It's mapped to an asset name below.
    let mut local_files: Vec<(String, String, bool)> = Vec::new();

    let walker = WalkBuilder::new(source_path)
        .follow_links(true)
        .hidden(false)
        // NOTE: Only uses .gitignore if .git exists
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(true)
        // Never syncs .haisync, dotfiles, or OS/editor junk
        .filter_entry(|e| !is_ignored_sync_name(&e.file_name().to_string_lossy()))
        .build();

    let local_key_of = |path: &Path| -> Option<String> {
        let rel = path
            .strip_prefix(&strip_base)
            .ok()?
            .to_string_lossy()
            .to_string();
        #[cfg(windows)]
        let rel = rel.replace('\\', "/");
        Some(format!("{}{}", dir_prefix, rel))
    };

    for entry in walker.filter_map(|e| e.ok()) {
        let path = entry.path();

        // Skip directories
        if path.is_dir() {
            continue;
        }

        let file_path = path.to_string_lossy().to_string();
        let Some(local_key) = local_key_of(path) else {
            continue;
        };
        let is_metadata = local_key.ends_with(METADATA_EXTENSION);
        local_files.push((file_path, local_key, is_metadata));
    }

    if options.debug {
        tracing::debug!(count=%local_files.len(), "sync_up: found files to process");
    }

    let dry_run = options.dry_run;

    //
    // Map local files to asset names.
    //
    // A file that was synced before keeps its asset name (from xattrs, or
    // `.haisync` aliases if xattrs were lost) even if its local name isn't a
    // valid asset name. It's only a move if its local path changed. New and
    // moved files get an asset name derived from their local name, with a
    // suffix if that name is already taken.
    //
    let case_insensitive = is_case_insensitive_dir(&strip_base);
    let key_of = |asset_name: &str| -> Option<String> {
        asset_name
            .strip_prefix(target_prefix.as_str())
            .filter(|k| !k.is_empty())
            .map(|k| k.to_string())
    };
    let get_str = |path: &str, k: &str| xattr_get(path, k).and_then(|b| String::from_utf8(b).ok());

    let mut plans: Vec<SyncUpPlan> = Vec::new();
    // Asset keys in use: tracked files and names assigned this run
    let mut claimed: HashSet<String> = haisync
        .as_ref()
        .map(|(_, s, _)| s.files.keys().cloned().collect())
        .unwrap_or_default();
    // (file_path, local_key, previous asset name)
    let mut needs_name: Vec<(String, String, Option<String>)> = Vec::new();

    for (file_path, local_key, _) in local_files.iter().filter(|f| !f.2) {
        let state = haisync.as_ref().map(|(_, s, _)| s);
        match get_str(file_path, "asset_name") {
            Some(prev) => {
                let unmoved = match get_str(file_path, "local_path") {
                    Some(prev_local) => same_local_key(&prev_local, local_key, case_insensitive),
                    // Synced before `local_path` was recorded
                    None => key_of(&prev).is_some_and(|k| {
                        k == encode_local_key(local_key)
                            || state.is_some_and(|s| {
                                s.aliases
                                    .get(&k)
                                    .is_some_and(|l| same_local_key(l, local_key, case_insensitive))
                            })
                    }),
                };
                if unmoved {
                    if let Some(k) = key_of(&prev) {
                        claimed.insert(k);
                    }
                    plans.push(SyncUpPlan::new(file_path, local_key, prev, false, None));
                } else {
                    needs_name.push((file_path.clone(), local_key.clone(), Some(prev)));
                }
            }
            None => match state.and_then(|s| s.asset_key_for_local(local_key)) {
                // Tracked file whose xattrs were lost
                Some(k) => {
                    claimed.insert(k.clone());
                    let name = format!("{}{}", target_prefix, k);
                    plans.push(SyncUpPlan::new(file_path, local_key, name, false, None));
                }
                None => needs_name.push((file_path.clone(), local_key.clone(), None)),
            },
        }
    }

    // Files whose local name is already a valid asset name get first dibs on
    // it, so `a_b.md` keeps its name and `a b.md` becomes `a_b-2.md`.
    needs_name.sort_by_cached_key(|(_, local_key, _)| {
        (encode_local_key(local_key) != *local_key, local_key.clone())
    });
    for (file_path, local_key, prev) in needs_name {
        let base = encode_local_key(&local_key);
        let own = prev.as_deref().and_then(key_of);
        let mut candidate = base.clone();
        let mut n = 2;
        while claimed.contains(&candidate) && own.as_ref() != Some(&candidate) {
            candidate = suffixed_name(&base, n);
            n += 1;
        }
        claimed.insert(candidate.clone());
        let name = format!("{}{}", target_prefix, candidate);
        // Renamed locally to a name that maps to the same asset (e.g.
        // `a_b.md` -> `a b.md`): not a move.
        let move_from = prev.filter(|p| p != &name);
        let is_new_name = move_from.is_some() || own.is_none();
        plans.push(SyncUpPlan::new(
            &file_path,
            &local_key,
            name,
            is_new_name,
            move_from,
        ));
    }

    // Metadata files follow their data file
    let data_asset_by_local: std::collections::HashMap<String, String> = plans
        .iter()
        .map(|p| (p.local_key.clone(), p.asset_name.clone()))
        .collect();
    for (file_path, local_key, _) in local_files.iter().filter(|f| f.2) {
        let base = local_key
            .strip_suffix(METADATA_EXTENSION)
            .unwrap_or(local_key);
        let name = data_asset_by_local
            .get(base)
            .cloned()
            .or_else(|| {
                haisync
                    .as_ref()
                    .and_then(|(_, s, _)| s.asset_key_for_local(base))
                    .map(|k| format!("{}{}", target_prefix, k))
            })
            .unwrap_or_else(|| format!("{}{}", target_prefix, encode_local_key(base)));
        let mut plan = SyncUpPlan::new(file_path, local_key, name, false, None);
        plan.is_metadata = true;
        plans.push(plan);
    }

    // Record the local name of files that keep their asset name (aliases for
    // renamed-but-same-asset files; refreshes `local_path` for legacy files).
    if let Some((_, state, _)) = haisync.as_mut() {
        for p in plans.iter().filter(|p| !p.is_metadata) {
            if let Some(k) = key_of(&p.asset_name) {
                state.set_alias(&k, &p.local_key);
            }
        }
    }
    if !dry_run {
        for p in plans.iter().filter(|p| !p.is_metadata && !p.is_new_name) {
            if get_str(&p.file_path, "local_path").as_deref() != Some(p.local_key.as_str()) {
                let _ = xattr_set(&p.file_path, "local_path", &p.local_key);
            }
        }
    }

    // Asset names that local files were moved away from. Used to keep moves
    // from being mistaken for deletes, and to update .haisync afterwards.
    let moved_from: HashSet<String> = plans.iter().filter_map(|p| p.move_from.clone()).collect();
    // Planned asset name -> local key, for recording aliases after upload
    let local_by_asset: std::collections::HashMap<String, String> = plans
        .iter()
        .filter(|p| !p.is_metadata)
        .map(|p| (p.asset_name.clone(), p.local_key.clone()))
        .collect();

    //
    // Find local deletes: check existence of each file recorded in .haisync
    // (that weren't moved).
    //
    let mut delete_candidates: Vec<(String, String, String, String, String)> = vec![]; // (key, local_key, asset_name, entry_id, synced_rev_id)
    if options.sync_deletes
        && let Some((sync_root, state, _)) = haisync.as_ref()
    {
        for (key, value) in &state.files {
            let asset_name = state.asset_name_for_key(key);
            let local_key = state.local_key(key).to_string();
            if sync_root.join(&local_key).exists() || moved_from.contains(&asset_name) {
                continue;
            }
            let Some((entry_id, rev_id)) = parse_file_ref(value) else {
                warnln!(
                    io,
                    "Ignoring malformed .haisync entry for '{}': '{}'",
                    key,
                    value
                );
                continue;
            };
            delete_candidates.push((key.clone(), local_key, asset_name, entry_id, rev_id));
        }
        if !dry_run
            && !options.force_deletes
            && delete_candidates.len() >= MASS_DELETE_MIN
            && delete_candidates.len() * 2 > state.files.len()
        {
            return Err(format!(
                "Refusing to delete {} of {} synced files. Review with a dry run, \
                 then re-run with force to proceed.",
                delete_candidates.len(),
                state.files.len()
            ));
        }
    }

    // Process files with concurrency control
    let semaphore = Arc::new(Semaphore::new(options.max_concurrent_uploads));
    let mut handles = Vec::new();
    let rejected_names = options.rejected_names.clone();
    // Results for files skipped without a task
    let mut skipped_results: Vec<SyncUpResult> = Vec::new();

    for plan in plans {
        let SyncUpPlan {
            file_path,
            asset_name,
            is_metadata,
            move_from,
            ..
        } = plan;
        // Rejected earlier: don't retry (also skips its `.metadata` file)
        if let Some(rejected) = rejected_names.as_ref()
            && rejected
                .lock()
                .map(|s| s.contains(&asset_name))
                .unwrap_or(false)
        {
            skipped_results.push(SyncUpResult {
                file_path,
                asset_name,
                action: SyncUpAction::SkippedBadName,
                success: true,
                error: None,
                dry_run,
            });
            continue;
        }
        let io_clone = io.clone();
        let asset_blob_cache_clone = asset_blob_cache.clone();
        let asset_keyring_clone = asset_keyring.clone();
        let api_client_clone = api_client.clone();
        let username_clone = username.to_string().clone();
        let update_asset_tx_clone = update_asset_tx.clone();
        let sem_clone = Arc::clone(&semaphore);
        let debug = options.debug;
        let sync_new_files = options.sync_new_files;
        // Fallback for files whose xattrs were lost (e.g. editor save-and-swap
        // without xattrs).
        let haisync_ref = haisync
            .as_ref()
            .and_then(|(_, state, _)| state.file_ref(&asset_name));

        // Previously synced under a different asset name (i.e., moved locally)
        if let Some(old_asset_name) = move_from.filter(|_| !is_metadata) {
            tracing::debug!(
                old_asset_name=%old_asset_name,
                new_asset_name=%asset_name,
                "sync_up: detected move");

            let handle = tokio::spawn(async move {
                let _permit = sem_clone.acquire().await.unwrap();

                sync_up_move(
                    &io_clone,
                    asset_blob_cache_clone,
                    asset_keyring_clone,
                    &api_client_clone,
                    &username_clone,
                    update_asset_tx_clone,
                    &file_path,
                    &old_asset_name,
                    &asset_name,
                    dry_run,
                    debug,
                )
                .await
            });

            handles.push(handle);
        } else if is_metadata {
            let handle = tokio::spawn(async move {
                let _permit = sem_clone.acquire().await.unwrap();

                vec![
                    sync_up_metadata_file(
                        &api_client_clone,
                        &file_path,
                        &asset_name,
                        sync_new_files,
                        dry_run,
                        debug,
                    )
                    .await,
                ]
            });

            handles.push(handle);
        } else {
            let handle = tokio::spawn(async move {
                let _permit = sem_clone.acquire().await.unwrap();
                vec![
                    sync_up_data_file(
                        &io_clone,
                        asset_blob_cache_clone,
                        asset_keyring_clone,
                        &api_client_clone,
                        &username_clone,
                        update_asset_tx_clone,
                        &file_path,
                        &asset_name,
                        haisync_ref,
                        sync_new_files,
                        dry_run,
                        debug,
                    )
                    .await,
                ]
            });

            handles.push(handle);
        }
    }

    // Collect results
    let mut results: Vec<SyncUpResult> = Vec::new();
    for handle in join_all(handles).await {
        match handle {
            Ok(result) => results.extend(result),
            Err(e) => {
                errorln!(io, "Sync task panicked: {}", e);
            }
        }
    }
    if let Some(rejected) = rejected_names.as_ref()
        && let Ok(mut set) = rejected.lock()
    {
        for r in &results {
            if matches!(r.action, SyncUpAction::SkippedBadName) && !r.success && !r.dry_run {
                set.insert(r.asset_name.clone());
            }
        }
    }
    results.extend(skipped_results);

    // Record the local name the file was synced under so later runs can tell
    // a local rename (move) from a local name that differs from its asset
    // name.
    if !dry_run {
        for r in results.iter().filter(|r| r.success) {
            if matches!(
                r.action,
                SyncUpAction::Created | SyncUpAction::Updated | SyncUpAction::Moved
            ) && let Some(local_key) = local_by_asset.get(&r.asset_name)
            {
                let _ = xattr_set(&r.file_path, "local_path", local_key);
            }
        }
    }

    //
    // Deletes (after uploads; candidates already exclude moves)
    //
    if !delete_candidates.is_empty()
        && let Some((sync_root, ..)) = haisync.as_ref()
    {
        let sync_root = sync_root.clone();
        for (key, local_key, asset_name, entry_id, synced_rev_id) in delete_candidates {
            let res = sync_up_delete(
                api_client,
                &sync_root,
                &local_key,
                &asset_name,
                &entry_id,
                &synced_rev_id,
                dry_run,
            )
            .await;
            if res.success
                && !res.dry_run
                && let Some((_, state, _)) = haisync.as_mut()
            {
                state.forget(&key);
            }
            results.push(res);
        }
    }

    //
    // Update .haisync's files from what's now on disk. The cursor is left
    // alone: sync-down will see our own writes and only refresh xattrs.
    //
    if !dry_run && let Some((sync_root, mut state, is_new)) = haisync {
        for res in results.iter().filter(|r| r.success) {
            match &res.action {
                SyncUpAction::Deleted | SyncUpAction::SkippedNew | SyncUpAction::SkippedBadName => {
                }
                SyncUpAction::Forked { original_name } => {
                    state.reconcile_file(&sync_root, &res.asset_name);
                    state.reconcile_file(&sync_root, original_name);
                }
                _ => state.reconcile_file(&sync_root, &res.asset_name),
            }
        }
        for old_name in &moved_from {
            state.reconcile_file(&sync_root, old_name);
        }
        // Drop aliases for files that never synced (e.g. failed uploads)
        let files = &state.files;
        state.aliases.retain(|k, _| files.contains_key(k));
        match state.write_to_dir(&sync_root) {
            Ok(()) if is_new => outln!(
                io,
                "Created .haisync in '{}' for two-way sync with '{}'",
                sync_root.display(),
                state.remote_prefix
            ),
            Ok(()) => {}
            Err(e) => warnln!(io, "failed to write .haisync: {}", e),
        }
    }

    Ok(results)
}

/// How sync-up will handle one local file.
struct SyncUpPlan {
    file_path: String,
    /// Path relative to the remote prefix's local folder.
    local_key: String,
    /// Asset name to sync to.
    asset_name: String,
    is_metadata: bool,
    /// Asset name was newly derived from the local name (new or moved file).
    is_new_name: bool,
    /// Previous asset name if the file was moved locally.
    move_from: Option<String>,
}

impl SyncUpPlan {
    fn new(
        file_path: &str,
        local_key: &str,
        asset_name: String,
        is_new_name: bool,
        move_from: Option<String>,
    ) -> Self {
        Self {
            file_path: file_path.to_string(),
            local_key: local_key.to_string(),
            asset_name,
            is_metadata: false,
            is_new_name,
            move_from,
        }
    }
}

/// Deletes a remote asset whose local file was deleted since last sync.
///
/// Remove is conditional on the last-synced revision. If the remote has had
/// updates, delete is rejected to avoid losing changes.
async fn sync_up_delete(
    api_client: &HaiClient,
    sync_root: &Path,
    key: &str,
    asset_name: &str,
    entry_id: &str,
    synced_rev_id: &str,
    dry_run: bool,
) -> SyncUpResult {
    use crate::api::types::asset::{AssetRemoveArg, AssetRemoveError, AssetRevisionGetError};

    let local_path = sync_root.join(key);
    let result = |success: bool, error: Option<String>| SyncUpResult {
        file_path: local_path.to_string_lossy().to_string(),
        asset_name: asset_name.to_string(),
        action: SyncUpAction::Deleted,
        success,
        error,
        dry_run,
    };

    if dry_run {
        return result(true, None);
    }

    tracing::debug!(%asset_name, %synced_rev_id, "sync_up_delete: removing");
    match api_client
        .asset_remove(AssetRemoveArg {
            name: asset_name.to_string(),
            // Set `rev_id` to avoid deleting if remote has changed.
            rev_id: Some(synced_rev_id.to_string()),
        })
        .await
    {
        Ok(_) => {
            // The local .metadata is a read-only companion; remove it too.
            let metadata_path = format!("{}{}", local_path.to_string_lossy(), METADATA_EXTENSION);
            let _ = tokio::fs::remove_file(&metadata_path).await;
            result(true, None)
        }
        Err(api::client::RequestError::Route(AssetRemoveError::BadName)) => {
            tracing::debug!(%asset_name, "sync_up_delete: already gone remotely");
            result(true, None)
        }
        Err(api::client::RequestError::Route(AssetRemoveError::OldRevId)) => {
            // Query latest revision to understand why removal was rejected:
            // was remote edited, moved, or deleted? or, does the name belong
            // to a different asset chain now?
            match latest_revision(api_client, entry_id).await {
                Ok(rev) if matches!(rev.op, AssetEntryOp::Delete) => {
                    tracing::debug!(%asset_name, "sync_up_delete: already deleted remotely");
                    result(true, None)
                }
                Err(api::client::RequestError::Route(AssetRevisionGetError::BadEntryRef)) => {
                    tracing::debug!(%asset_name, %entry_id, "sync_up_delete: entry gone remotely");
                    result(true, None)
                }
                Ok(rev) if matches!(rev.op, AssetEntryOp::Move) => result(
                    false,
                    Some(
                        "moved remotely since last sync; not deleting. \
                         Sync down to get it at its new location."
                            .to_string(),
                    ),
                ),
                Ok(_) => result(
                    false,
                    Some(
                        "changed remotely since last sync; not deleting. \
                         Sync down to restore it."
                            .to_string(),
                    ),
                ),
                Err(e) => result(
                    false,
                    Some(format!(
                        "changed remotely since last sync and failed to check how: {}; not deleting",
                        e
                    )),
                ),
            }
        }
        Err(e) => result(false, Some(format!("Failed to delete: {}", e))),
    }
}

/// Syncs a single data file up to the remote server.
///
/// TODO:
/// - Clear xattrs if anything unexpected (or missing)
/// - Atomic xattr updates (modifying bit?)
async fn sync_up_data_file(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    file_path: &str,
    asset_name: &str,
    // (entry_id, rev_id) from .haisync, used if the file's xattrs are missing
    haisync_ref: Option<(String, String)>,
    sync_new_files: bool,
    dry_run: bool,
    #[allow(unused_variables)] debug: bool,
) -> SyncUpResult {
    // Check if this file was originally synced down (has xattrs)
    let mut existing_rev_id =
        xattr_get(file_path, "rev_id").and_then(|bytes| String::from_utf8(bytes).ok());
    let mut existing_entry_id =
        xattr_get(file_path, "entry_id").and_then(|bytes| String::from_utf8(bytes).ok());
    if (existing_rev_id.is_none() || existing_entry_id.is_none())
        && let Some((entry_id, rev_id)) = haisync_ref
    {
        // xattrs are missing (possibly an editor save-and-swap w/o xattrs).
        // But, .haisync has revision record for it so a conditional replace
        // can still be used.
        tracing::debug!(
            %file_path,
            %entry_id,
            %rev_id,
            "sync_up: xattrs missing; using .haisync ref");
        existing_entry_id = Some(entry_id);
        existing_rev_id = Some(rev_id);
    }
    let existing_hash =
        xattr_get(file_path, "hash").and_then(|bytes| String::from_utf8(bytes).ok());
    // Check for decrypted_hash first (indicates file was decrypted during sync-down)
    let existing_decrypted_hash =
        xattr_get(file_path, "decrypted_hash").and_then(|bytes| String::from_utf8(bytes).ok());

    let is_previously_synced = existing_rev_id.is_some();

    // If not previously synced and we're not syncing new files, skip
    if !is_previously_synced && !sync_new_files {
        tracing::debug!(
            %file_path,
            "sync_up: skipping new file (sync_new_files=false)",
        );
        return SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: asset_name.to_string(),
            action: SyncUpAction::SkippedNew,
            success: true,
            error: None,
            dry_run,
        };
    }

    // Calculate current file hash
    let current_hash = match calculate_file_hash(file_path).await {
        Ok(hash) => hex::encode(hash),
        Err(e) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: false,
                error: Some(format!("Failed to calculate hash: {}", e)),
                dry_run,
            };
        }
    };

    // Compare with existing hash to determine if changed
    // Use decrypted_hash if available (for files that were encrypted on server)
    let hash_to_compare = existing_decrypted_hash.as_ref().or(existing_hash.as_ref());

    if let Some(existing) = hash_to_compare {
        if current_hash.eq_ignore_ascii_case(existing) {
            tracing::debug!(
                %file_path,
                "sync_up: skipping unchanged file");
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: true,
                error: None,
                dry_run,
            };
        }
    }

    // Read file contents
    let file_contents = match tokio::fs::read(file_path).await {
        Ok(contents) => contents,
        Err(e) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: false,
                error: Some(format!("Failed to read file: {}", e)),
                dry_run,
            };
        }
    };

    let akm_info = match asset_crypt::choose_akm_for_asset_by_name(
        io,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client.clone(),
        Some(&KeyRecipient::User(username.to_string())),
        &asset_name,
        false,
    )
    .await
    {
        Ok(akm_info) => akm_info,
        Err(e) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: false,
                error: Some(format!("Decryption key error: {}", e)),
                dry_run,
            };
        }
    };

    // Remember the plaintext hash because the server-hash is of the ciphertext
    // when the asset is encrypted.
    let is_encrypted = akm_info.is_some();
    let uploaded_plaintext_hash = hex::encode(Sha256::digest(&file_contents));

    // Build asset_entry_ref if we have both entry_id and rev_id (for replace/fork)
    let asset_entry_ref = match (&existing_entry_id, &existing_rev_id) {
        (Some(entry_id), Some(rev_id)) => Some((entry_id.clone(), rev_id.clone())),
        _ => None,
    };

    let is_update = asset_entry_ref.is_some();
    if is_update {
        tracing::debug!(
            %file_path,
            %asset_name,
            ?existing_entry_id,
            ?existing_rev_id,
            "sync_up: updating");
    } else {
        tracing::debug!(
            %file_path,
            %asset_name,
            "sync_up: creating");
    }

    if dry_run {
        return SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: asset_name.to_string(),
            action: if is_update {
                SyncUpAction::Updated
            } else {
                SyncUpAction::Created
            },
            success: true,
            error: None,
            dry_run: true,
        };
    }

    // Use `reject` conflict policy so that stale rev_id can be detected and
    // handled by our own logic rather than automatically forking.
    let first_attempt = send_asset_update(
        &update_asset_tx,
        api_client,
        asset_name,
        asset_entry_ref.clone(),
        file_contents.clone(),
        akm_info.clone(),
        ReplaceConflictPolicy::Reject,
    )
    .await;

    let write_result: Result<AssetEntry, String> = match first_attempt {
        Ok(entry) => Ok(entry),
        Err(SendUpdateError::BadName) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::SkippedBadName,
                success: false,
                error: Some(BAD_NAME_ERROR.to_string()),
                dry_run: false,
            };
        }
        Err(SendUpdateError::Other(e)) => Err(e),
        Err(SendUpdateError::EntryDeleted) => {
            // A replace was attempted, so the entry ref exists
            let entry_id = asset_entry_ref
                .as_ref()
                .map(|(id, _)| id.clone())
                .unwrap_or_default();
            match recreate_deleted_asset(
                &update_asset_tx,
                api_client,
                asset_name,
                &entry_id,
                file_contents,
                akm_info,
            )
            .await
            {
                StaleRevResolution::Recreated(entry) => {
                    warnln!(
                        io,
                        "'{}' was deleted remotely but has local changes; recreated it.",
                        asset_name
                    );
                    Ok(entry)
                }
                StaleRevResolution::Failed(e) => Err(e),
                _ => unreachable!("recreate only returns Recreated or Failed"),
            }
        }
        Err(SendUpdateError::OldRevId) => match asset_entry_ref.clone() {
            None => Err("rev_id rejected as stale but no entry ref is known".to_string()),
            Some(stale_ref) => match resolve_stale_rev(
                &update_asset_tx,
                api_client,
                asset_name,
                stale_ref,
                existing_hash.as_deref(),
                file_contents,
                akm_info,
            )
            .await
            {
                StaleRevResolution::Written(entry) => Ok(entry),
                StaleRevResolution::Recreated(entry) => {
                    warnln!(
                        io,
                        "'{}' was deleted remotely but has local changes; recreated it.",
                        asset_name
                    );
                    Ok(entry)
                }
                StaleRevResolution::Forked(fork_entry) => {
                    return finish_fork(
                        io,
                        asset_blob_cache,
                        asset_keyring,
                        api_client,
                        username,
                        file_path,
                        asset_name,
                        fork_entry,
                        is_encrypted,
                        &uploaded_plaintext_hash,
                    )
                    .await;
                }
                StaleRevResolution::Failed(e) => Err(e),
            },
        },
    };

    match write_result {
        Ok(asset_entry) => {
            // Update xattrs with new entry info
            // Needed for move detection and .haisync reconciliation
            let _ = xattr_set(file_path, "asset_name", &asset_entry.name);
            let _ = xattr_set(file_path, "rev_id", &asset_entry.asset.rev_id);
            let _ = xattr_set(file_path, "entry_id", &asset_entry.entry_id);
            if let Some(hash) = &asset_entry.asset.hash {
                update_hash_xattrs(file_path, hash);
            }
            if is_encrypted {
                let _ = xattr_set(file_path, "decrypted_hash", &uploaded_plaintext_hash);
            } else {
                let _ = xattr_remove(file_path, "decrypted_hash");
            }
            let _ = xattr_set(file_path, "seq_id", &asset_entry.seq_id.to_string());

            SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: if is_update {
                    SyncUpAction::Updated
                } else {
                    SyncUpAction::Created
                },
                success: true,
                error: None,
                dry_run: false,
            }
        }
        Err(e) => SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: asset_name.to_string(),
            action: if is_update {
                SyncUpAction::Updated
            } else {
                SyncUpAction::Created
            },
            success: false,
            error: Some(e),
            dry_run: false,
        },
    }
}

enum SendUpdateError {
    /// Replace rejected because our rev_id is no longer the latest.
    OldRevId,
    /// Replace rejected because the asset-chain's latest entry is marked
    /// deleted.
    EntryDeleted,
    /// Put rejected: the server doesn't accept the asset name.
    BadName,
    Other(String),
}

impl SendUpdateError {
    fn message(self) -> String {
        match self {
            SendUpdateError::OldRevId => "stale revision".to_string(),
            SendUpdateError::EntryDeleted => "deleted remotely".to_string(),
            SendUpdateError::BadName => BAD_NAME_ERROR.to_string(),
            SendUpdateError::Other(e) => e,
        }
    }
}

/// Sends a write through the async writer and waits for the result.
async fn send_asset_update(
    update_asset_tx: &tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    api_client: &HaiClient,
    asset_name: &str,
    asset_entry_ref: Option<(String, String)>,
    contents: Vec<u8>,
    akm_info: Option<asset_crypt::AssetKeyMaterial>,
    replace_conflict_policy: ReplaceConflictPolicy,
) -> Result<AssetEntry, SendUpdateError> {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    update_asset_tx
        .send(WorkerAssetMsg::Update(WorkerAssetUpdate {
            asset_name: asset_name.to_string(),
            asset_entry_ref,
            new_contents: contents,
            is_push: false,
            put_conflict_policy: None,
            replace_conflict_policy: Some(replace_conflict_policy),
            api_client: api_client.clone(),
            one_shot: true,
            akm_info,
            reply_channel: Some(reply_tx),
        }))
        .await
        .map_err(|e| SendUpdateError::Other(format!("Failed to send update: {}", e)))?;
    match reply_rx.await {
        Ok(Ok(entry)) => Ok(entry),
        Ok(Err(AssetSaveError::Replace(api::client::RequestError::Route(
            AssetReplaceError::OldRevId,
        )))) => Err(SendUpdateError::OldRevId),
        Ok(Err(AssetSaveError::Replace(api::client::RequestError::Route(
            AssetReplaceError::BadEntryId,
        )))) => Err(SendUpdateError::EntryDeleted),
        Ok(Err(AssetSaveError::Put(api::client::RequestError::Route(
            crate::api::types::asset::AssetPutError::BadName,
        )))) => Err(SendUpdateError::BadName),
        Ok(Err(e)) => Err(SendUpdateError::Other(format!("Asset save error: {}", e))),
        Err(e) => Err(SendUpdateError::Other(format!(
            "Reply channel error: {}",
            e
        ))),
    }
}

enum StaleRevResolution {
    Written(AssetEntry),
    /// Asset was deleted remotely, but local file recreates it.
    Recreated(AssetEntry),
    Forked(AssetEntry),
    Failed(String),
}

/// Handler for when a replace was rejected with OldRevId (stale revision).
///
/// - If the remote content hash still equals the one we last synced, the new
///   revision(s) were non-content changes (metadata, ACL, ...). Safe to
///   overwrite: retry against the current rev_id.
/// - Otherwise, it's a real conflict: fork from our stale revision so both
///   versions survive.
/// - If remote was deleted, recreate it.
async fn resolve_stale_rev(
    update_asset_tx: &tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    api_client: &HaiClient,
    asset_name: &str,
    stale_ref: (String, String),
    synced_server_hash: Option<&str>,
    file_contents: Vec<u8>,
    akm_info: Option<asset_crypt::AssetKeyMaterial>,
) -> StaleRevResolution {
    // Get head rev of asset-chain (use entry_id to ensure correct chain).
    let head = match latest_revision(api_client, &stale_ref.0).await {
        Ok(rev) => rev,
        Err(e) => {
            return StaleRevResolution::Failed(format!(
                "rev_id is stale and failed to fetch current revision: {}",
                e
            ));
        }
    };
    if matches!(head.op, AssetEntryOp::Delete) {
        // Deleted after our replace was rejected (a deleted chain normally
        // rejects with BadEntryId up front).
        return recreate_after_delete(
            update_asset_tx,
            api_client,
            asset_name,
            file_contents,
            akm_info,
        )
        .await;
    }

    let stale_ref_entry_id = stale_ref.0.clone();
    let content_unchanged = match (synced_server_hash, head.asset.hash.as_deref()) {
        (Some(synced), Some(current)) => synced.eq_ignore_ascii_case(current),
        _ => false,
    };

    let (entry_ref, policy) = if content_unchanged {
        tracing::debug!(
            %asset_name,
            stale_rev_id=%stale_ref.1,
            current_rev_id=%head.asset.rev_id,
            "sync_up: stale rev_id but content unchanged; overwriting");
        (
            (stale_ref.0.clone(), head.asset.rev_id.clone()),
            ReplaceConflictPolicy::Reject,
        )
    } else {
        tracing::debug!(
            %asset_name,
            stale_rev_id=%stale_ref.1,
            current_rev_id=%head.asset.rev_id,
            "sync_up: remote content changed; forking");
        (stale_ref, ReplaceConflictPolicy::Fork)
    };

    match send_asset_update(
        update_asset_tx,
        api_client,
        asset_name,
        Some(entry_ref),
        file_contents.clone(),
        akm_info.clone(),
        policy,
    )
    .await
    {
        Ok(entry) if matches!(entry.op, AssetEntryOp::Fork) => StaleRevResolution::Forked(entry),
        Ok(entry) => StaleRevResolution::Written(entry),
        Err(SendUpdateError::OldRevId) => StaleRevResolution::Failed(
            "remote changed again during sync; re-run to retry".to_string(),
        ),
        // Deleted between our lookup and the retry
        Err(SendUpdateError::EntryDeleted) => {
            recreate_deleted_asset(
                update_asset_tx,
                api_client,
                asset_name,
                &stale_ref_entry_id,
                file_contents,
                akm_info,
            )
            .await
        }
        Err(e @ (SendUpdateError::Other(_) | SendUpdateError::BadName)) => {
            StaleRevResolution::Failed(e.message())
        }
    }
}

/// Latest revision of the chain identified by `entry_id`.
///
/// Unlike a name lookup (asset/get), this returns the delete revision for
/// deleted assets.
async fn latest_revision(
    api_client: &HaiClient,
    entry_id: &str,
) -> Result<AssetRevision, api::client::RequestError<crate::api::types::asset::AssetRevisionGetError>>
{
    use crate::api::types::asset::{AssetRevisionGetArg, EntryRef};
    api_client
        .asset_revision_get(AssetRevisionGetArg::new(EntryRef::EntryId(
            entry_id.to_string(),
        )))
        .await
        .map(|res| res.revision)
}

/// Handler for when replace is rejected with BadEntryId.
///
/// That typically means the chain ended in a delete so the valid
/// (entry_id, rev_id) is rejected. But, could be due to other long-tail
/// reasons too (corrupted xattr).
///
/// Only recreates if deletion is confirmed via revision check.
///
/// Returns `StaleRevResolution::Recreated` or `StaleRevResolution:Failed`.
async fn recreate_deleted_asset(
    update_asset_tx: &tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    api_client: &HaiClient,
    asset_name: &str,
    entry_id: &str,
    file_contents: Vec<u8>,
    akm_info: Option<asset_crypt::AssetKeyMaterial>,
) -> StaleRevResolution {
    use crate::api::types::asset::AssetRevisionGetError;
    match latest_revision(api_client, entry_id).await {
        Ok(rev) if matches!(rev.op, AssetEntryOp::Delete) => {
            recreate_after_delete(
                update_asset_tx,
                api_client,
                asset_name,
                file_contents,
                akm_info,
            )
            .await
        }
        Ok(rev) => StaleRevResolution::Failed(format!(
            "replace rejected (bad entry id) but entry isn't deleted (latest op: {:?}); not overwriting",
            rev.op
        )),
        Err(api::client::RequestError::Route(AssetRevisionGetError::BadEntryRef)) => {
            StaleRevResolution::Failed(
                "file's sync info refers to an unknown asset entry; not overwriting. \
                 Remove the file's hai xattrs to treat it as a new file."
                    .to_string(),
            )
        }
        Err(e) => StaleRevResolution::Failed(format!(
            "replace rejected (bad entry id) and failed to check entry: {}",
            e
        )),
    }
}

/// Handler for when the remote asset was deleted but we have local edits.
///
/// To preserve the local edits (same behavior as sync-down), we recreate the
/// asset with the same name. `entry_id` will change.
///
/// Returns `StaleRevResolution::Recreated` or `StaleRevResolution::Failed`.
async fn recreate_after_delete(
    update_asset_tx: &tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    api_client: &HaiClient,
    asset_name: &str,
    file_contents: Vec<u8>,
    akm_info: Option<asset_crypt::AssetKeyMaterial>,
) -> StaleRevResolution {
    tracing::debug!(%asset_name, "sync_up: asset deleted remotely; recreating");
    match send_asset_update(
        update_asset_tx,
        api_client,
        asset_name,
        None,
        file_contents,
        akm_info,
        ReplaceConflictPolicy::Reject,
    )
    .await
    {
        Ok(entry) => StaleRevResolution::Recreated(entry),
        Err(SendUpdateError::OldRevId | SendUpdateError::EntryDeleted) => {
            // Only possible if the async writer replaced via a cached entry
            // ref (asset open in an editor this session).
            StaleRevResolution::Failed(
                "deleted remotely; failed to recreate (is it open in an editor?)".to_string(),
            )
        }
        Err(e @ (SendUpdateError::Other(_) | SendUpdateError::BadName)) => {
            StaleRevResolution::Failed(e.message())
        }
    }
}

/// Inserts ` (n)` before the file extension: `a (fork).md` -> `a (fork) (2).md`.
fn with_numbered_suffix(base: &str, n: usize) -> String {
    match base.rfind('.') {
        Some(pos) if pos > 0 => format!("{} ({}){}", &base[..pos], n, &base[pos..]),
        _ => format!("{} ({})", base, n),
    }
}

/// Last resort for a fork whose name can't be used locally: move it remotely
/// to `<orig_parent><fork_base with " (n)">` for the first `n` that's free
/// locally and accepted by the server.
async fn move_fork_to_free_name(
    api_client: &HaiClient,
    local_dir: &Path,
    orig_parent: &str,
    fork_base: &str,
    fork_name: &str,
) -> Result<AssetEntry, String> {
    use crate::api::types::asset::AssetMoveArg;
    let mut last_err = None;
    for n in 2..=20 {
        let candidate_base = with_numbered_suffix(fork_base, n);
        if local_dir.join(&candidate_base).exists() {
            continue;
        }
        let target_name = format!("{}{}", orig_parent, candidate_base);
        tracing::debug!(%fork_name, %target_name, "sync_up: moving fork to free name");
        match api_client
            .asset_move(AssetMoveArg {
                source_name: fork_name.to_string(),
                target_name,
            })
            .await
        {
            Ok(res) => return Ok(res.entry),
            Err(e) => last_err = Some(e.to_string()),
        }
    }
    Err(format!(
        "forked to '{}' but couldn't find a free name for it locally; local file left in place{}",
        fork_name,
        last_err
            .map(|e| format!(" (last error: {})", e))
            .unwrap_or_default()
    ))
}

/// Splits an asset name into: parent prefix (+ trailing `/`) and basename.
fn split_asset_name_at_basename(name: &str) -> (&str, &str) {
    match name.rfind('/') {
        Some(pos) => (&name[..=pos], &name[pos + 1..]),
        None => ("", name),
    }
}

/// After a sync-up forked an asset:
/// 1. Rename the local file to the fork's name and point its xattrs at the fork.
/// 2. Sync down the fork's metadata.
/// 3. Sync down the current version of the original into its old local path.
async fn finish_fork(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    file_path: &str,
    original_name: &str,
    fork_entry: AssetEntry,
    is_encrypted: bool,
    uploaded_plaintext_hash: &str,
) -> SyncUpResult {
    let fork_name = fork_entry.name.clone();
    let action = SyncUpAction::Forked {
        original_name: original_name.to_string(),
    };
    let fail = |msg: String| SyncUpResult {
        file_path: file_path.to_string(),
        asset_name: fork_name.clone(),
        action: action.clone(),
        success: false,
        error: Some(msg),
        dry_run: false,
    };

    warnln!(
        io,
        "Conflict: '{}' changed remotely since last sync. Local version saved as '{}'.",
        original_name,
        fork_name
    );

    let Some(local_dir) = Path::new(file_path).parent() else {
        return fail("cannot determine local directory".to_string());
    };
    let (orig_parent, _) = split_asset_name_at_basename(original_name);

    // Normally the fork is a sibling with a server-side-chosen suffix
    // (typically, timestamp) and the local path is free/available. In the RARE
    // instance the local path isn't free, move the fork remotely to a free
    // sibling name to avoid overriding the local file.
    let (fork_entry, fork_name) = {
        let (fork_parent, fork_base) = split_asset_name_at_basename(&fork_name);
        if fork_parent == orig_parent && !local_dir.join(fork_base).exists() {
            (fork_entry, fork_name.clone())
        } else {
            match move_fork_to_free_name(api_client, local_dir, orig_parent, fork_base, &fork_name)
                .await
            {
                Ok(moved_entry) => {
                    warnln!(
                        io,
                        "Fork name '{}' unavailable locally; renamed fork to '{}'.",
                        fork_name,
                        moved_entry.name
                    );
                    let moved_name = moved_entry.name.clone();
                    (moved_entry, moved_name)
                }
                Err(e) => return fail(e),
            }
        }
    };
    let fail = |msg: String| SyncUpResult {
        file_path: file_path.to_string(),
        asset_name: fork_name.clone(),
        action: action.clone(),
        success: false,
        error: Some(msg),
        dry_run: false,
    };
    let (fork_parent, fork_base) = split_asset_name_at_basename(&fork_name);
    let fork_path = local_dir.join(fork_base);
    let fork_path_str = fork_path.to_string_lossy().to_string();
    if let Err(e) = tokio::fs::rename(file_path, &fork_path).await {
        return fail(format!(
            "forked to '{}' but failed to rename local file: {}",
            fork_name, e
        ));
    }

    // Point the renamed file at the fork. Its local name now matches the
    // fork's asset name, so the old `local_path` no longer applies.
    let _ = xattr_remove(&fork_path_str, "local_path");
    let _ = xattr_set(&fork_path_str, "asset_name", &fork_name);
    let _ = xattr_set(&fork_path_str, "entry_id", &fork_entry.entry_id);
    let _ = xattr_set(&fork_path_str, "rev_id", &fork_entry.asset.rev_id);
    let _ = xattr_set(&fork_path_str, "seq_id", &fork_entry.seq_id.to_string());
    if let Some(hash) = &fork_entry.asset.hash {
        update_hash_xattrs(&fork_path_str, hash);
    }
    if is_encrypted {
        let _ = xattr_set(&fork_path_str, "decrypted_hash", uploaded_plaintext_hash);
    } else {
        let _ = xattr_remove(&fork_path_str, "decrypted_hash");
    }

    // Fetch fresh entries (complete metadata info) for both. The fork's data
    // resolves to SyncOnlyXattrs so only its metadata is downloaded; the
    // original is missing locally so it's downloaded in full.
    let mut entries = vec![];
    for name in [fork_name.as_str(), original_name] {
        match api_client
            .asset_get(AssetGetArg::new(name.to_string()))
            .await
        {
            Ok(res) => entries.push(res.entry),
            Err(api::client::RequestError::Route(
                crate::api::types::asset::AssetGetError::BadName,
            )) => {
                // Deleted remotely already
                tracing::debug!(%name, "finish_fork: asset gone remotely");
            }
            Err(e) => warnln!(io, "failed to fetch '{}' after fork: {}", name, e),
        }
    }
    let local_dir_str = local_dir.to_string_lossy().to_string();
    // Restore the original at the local name it was synced under (may differ
    // from its asset name, see `HaiSyncState::aliases`).
    let mut local_overrides = std::collections::HashMap::new();
    if let Some(local_base) = Path::new(file_path).file_name() {
        local_overrides.insert(
            original_name.to_string(),
            local_base.to_string_lossy().to_string(),
        );
    }
    let (_, failed, _) = Box::pin(sync_down_entries_inner(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        Some(KeyRecipient::User(username.to_string())),
        AssetSyncSource::AssetEntry(entries),
        Some((fork_parent, &local_dir_str)),
        Some(&local_overrides),
        None,
        false,
    ))
    .await;
    if failed > 0 {
        warnln!(
            io,
            "failed to sync down '{}' and/or metadata for '{}' after fork; run sync-down to retry",
            original_name,
            fork_name
        );
    }

    SyncUpResult {
        file_path: fork_path_str,
        asset_name: fork_name.clone(),
        action,
        success: true,
        error: None,
        dry_run: false,
    }
}

/// Syncs a single metadata file up to the remote server.
async fn sync_up_metadata_file(
    api_client: &HaiClient,
    file_path: &str,
    asset_name: &str,
    sync_new_files: bool,
    dry_run: bool,
    debug: bool,
) -> SyncUpResult {
    // Check if this metadata file was originally synced down
    let is_metadata = xattr_get(file_path, "is_metadata")
        .map(|bytes| String::from_utf8(bytes).ok())
        .flatten()
        .map(|s| s == "true")
        .unwrap_or(false);
    let existing_hash =
        xattr_get(file_path, "hash").and_then(|bytes| String::from_utf8(bytes).ok());

    let is_previously_synced = is_metadata && existing_hash.is_some();

    // If not previously synced and we're not syncing new files, skip
    if !is_previously_synced && !sync_new_files {
        if debug {
            tracing::debug!(
                %file_path,
                "sync_up: skipping new metadata file (sync_new_files=false)");
        }
        return SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: asset_name.to_string(),
            action: SyncUpAction::SkippedNew,
            success: true,
            error: None,
            dry_run,
        };
    }

    // Calculate current file hash
    let current_hash = match calculate_file_hash(file_path).await {
        Ok(hash) => hex::encode(hash),
        Err(e) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: false,
                error: Some(format!("Failed to calculate hash: {}", e)),
                dry_run,
            };
        }
    };

    // Compare with existing hash
    if let Some(existing) = &existing_hash {
        if current_hash.eq_ignore_ascii_case(existing) {
            tracing::debug!(
                %file_path,
                "sync_up: skipping unchanged metadata file");
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: true,
                error: None,
                dry_run,
            };
        }
    }

    // Read file contents
    let file_contents = match tokio::fs::read(file_path).await {
        Ok(contents) => contents,
        Err(e) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: false,
                error: Some(format!("Failed to read file: {}", e)),
                dry_run,
            };
        }
    };

    if debug {
        tracing::debug!(
            %file_path,
            %asset_name,
            "sync_up: uploading metadata");
    }

    let metadata_contents = match serde_json::from_slice(&file_contents) {
        Ok(json) => json,
        Err(e) => {
            return SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action: SyncUpAction::Skipped,
                success: false,
                error: Some(format!("Failed to parse metadata JSON: {}", e)),
                dry_run,
            };
        }
    };

    if dry_run {
        return SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: asset_name.to_string(),
            action: if is_previously_synced {
                SyncUpAction::Updated
            } else {
                SyncUpAction::Created
            },
            success: true,
            error: None,
            dry_run: true,
        };
    }

    // Metadata always uses put with override
    match api_client
        .asset_metadata_put(AssetMetadataPutArg {
            name: asset_name.to_string(),
            data: metadata_contents,
            conflict_policy: PutConflictPolicy::Override,
        })
        .await
    {
        Ok(result) => {
            // Update xattrs
            let _ = xattr_set(file_path, "is_metadata", "true");
            if let Some(md) = result.entry.metadata {
                if let Some(hash) = md.hash {
                    update_hash_xattrs(file_path, &hash);
                }
                let _ = xattr_set(file_path, "rev_id", &md.rev_id);
            }

            let action = if is_previously_synced {
                SyncUpAction::Updated
            } else {
                SyncUpAction::Created
            };

            SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: asset_name.to_string(),
                action,
                success: true,
                error: None,
                dry_run,
            }
        }
        Err(e) => SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: asset_name.to_string(),
            action: if is_previously_synced {
                SyncUpAction::Updated
            } else {
                SyncUpAction::Created
            },
            success: false,
            error: Some(format!("API error: {}", e)),
            dry_run,
        },
    }
}

/// Updates hash-related xattrs after successful upload
fn update_hash_xattrs(file_path: &str, hash: &str) {
    let _ = xattr_set(file_path, "hash", hash);

    // Update mtime
    if let Ok(metadata) = std::fs::metadata(file_path) {
        if let Ok(modified_time) = metadata.modified() {
            let mtime_ts = modified_time
                .duration_since(std::time::UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs();
            let _ = xattr_set(file_path, "hash_mtime", &mtime_ts.to_string());
        }
    }
}

/// Syncs a moved file up to the remote server.
///
/// Detects that a file was moved locally (via xattr asset_name mismatch),
/// performs the remote move, and then optionally syncs content if it also changed.
async fn sync_up_move(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    file_path: &str,
    old_asset_name: &str,
    new_asset_name: &str,
    dry_run: bool,
    debug: bool,
) -> Vec<SyncUpResult> {
    tracing::debug!(
        %old_asset_name,
        %new_asset_name,
        %file_path,
        "sync_up_move: moving");

    if dry_run {
        return vec![SyncUpResult {
            file_path: file_path.to_string(),
            asset_name: new_asset_name.to_string(),
            action: SyncUpAction::Moved,
            success: true,
            error: None,
            dry_run: true,
        }];
    }

    use crate::api::types::asset::AssetMoveArg;

    // Perform the remote move
    let move_result = api_client
        .asset_move(AssetMoveArg {
            source_name: old_asset_name.to_string(),
            target_name: new_asset_name.to_string(),
        })
        .await;

    match move_result {
        Ok(result) => {
            // Update xattrs with new move result
            let _ = xattr_set(file_path, "asset_name", new_asset_name);
            let _ = xattr_set(file_path, "rev_id", &result.entry.asset.rev_id);
            let _ = xattr_set(file_path, "entry_id", &result.entry.entry_id);
            let _ = xattr_set(file_path, "seq_id", &result.entry.seq_id.to_string());
            if let Some(hash) = &result.entry.asset.hash {
                update_hash_xattrs(file_path, hash);
            }

            let mut results = vec![SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: new_asset_name.to_string(),
                action: SyncUpAction::Moved,
                success: true,
                error: None,
                dry_run: false,
            }];

            // Now check if the content also changed since last sync
            let existing_hash =
                xattr_get(file_path, "hash").and_then(|bytes| String::from_utf8(bytes).ok());
            let existing_decrypted_hash = xattr_get(file_path, "decrypted_hash")
                .and_then(|bytes| String::from_utf8(bytes).ok());
            let hash_to_compare = existing_decrypted_hash.as_ref().or(existing_hash.as_ref());

            let current_hash = match calculate_file_hash(file_path).await {
                Ok(hash) => Some(hex::encode(hash)),
                Err(_) => None,
            };

            let content_changed = match (&current_hash, hash_to_compare) {
                (Some(current), Some(existing)) => !current.eq_ignore_ascii_case(existing),
                _ => true,
            };

            if content_changed {
                tracing::debug!(
                    %file_path,
                    "sync_up_move: content also changed, syncing data");

                let data_result = sync_up_data_file(
                    io,
                    asset_blob_cache,
                    asset_keyring,
                    api_client,
                    username,
                    update_asset_tx,
                    file_path,
                    new_asset_name,
                    // Move just set the xattrs
                    None,
                    false,
                    dry_run,
                    debug,
                )
                .await;

                results.push(data_result);
            }

            results
        }
        Err(api::client::RequestError::Route(
            crate::api::types::asset::AssetMoveError::TargetBadName,
        )) => {
            // Renamed locally to a name the server doesn't accept. The
            // remote asset keeps its old name.
            vec![SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: new_asset_name.to_string(),
                action: SyncUpAction::SkippedBadName,
                success: false,
                error: Some(format!(
                    "{} (remote asset is still '{}')",
                    BAD_NAME_ERROR, old_asset_name
                )),
                dry_run: false,
            }]
        }
        Err(e) => {
            vec![SyncUpResult {
                file_path: file_path.to_string(),
                asset_name: new_asset_name.to_string(),
                action: SyncUpAction::Moved,
                success: false,
                error: Some(format!("Failed to move asset: {}", e)),
                dry_run: false,
            }]
        }
    }
}

#[allow(dead_code)]
/// Inner function to sync specific file/asset pairs.
/// Useful when you already know which files need to be synced.
pub async fn sync_up_pairs(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    update_asset_tx: tokio::sync::mpsc::Sender<WorkerAssetMsg>,
    pairs: Vec<(String, String)>, // (file_path, asset_name)
    options: SyncUpOptions,
) -> Result<Vec<SyncUpResult>, String> {
    let semaphore = Arc::new(Semaphore::new(options.max_concurrent_uploads));
    let mut handles = Vec::new();

    for (file_path, asset_name) in pairs {
        let io_clone = io.clone();
        let asset_blob_cache_clone = asset_blob_cache.clone();
        let asset_keyring_clone = asset_keyring.clone();
        let api_client_clone = api_client.clone();
        let username_clone = username.to_string();
        let update_asset_tx_clone = update_asset_tx.clone();
        let sem_clone = Arc::clone(&semaphore);
        let debug = options.debug;
        let sync_new_files = options.sync_new_files;
        let dry_run = options.dry_run;

        // Determine if this is a metadata file based on file path
        let is_metadata = file_path.ends_with(METADATA_EXTENSION);

        let handle = tokio::spawn(async move {
            let _permit = sem_clone.acquire().await.unwrap();

            if is_metadata {
                sync_up_metadata_file(
                    &api_client_clone,
                    &file_path,
                    &asset_name,
                    sync_new_files,
                    dry_run,
                    debug,
                )
                .await
            } else {
                sync_up_data_file(
                    &io_clone,
                    asset_blob_cache_clone,
                    asset_keyring_clone,
                    &api_client_clone,
                    &username_clone,
                    update_asset_tx_clone,
                    &file_path,
                    &asset_name,
                    None,
                    sync_new_files,
                    dry_run,
                    debug,
                )
                .await
            }
        });

        handles.push(handle);
    }

    let mut results = Vec::new();
    for handle in join_all(handles).await {
        match handle {
            Ok(result) => results.push(result),
            Err(e) => {
                errorln!(io, "Sync task panicked: {}", e);
            }
        }
    }

    Ok(results)
}

#[cfg(test)]
mod local_name_tests {
    use super::*;

    fn state() -> HaiSyncState {
        HaiSyncState {
            remote_prefix: "p".to_string(),
            cursor: None,
            files: Default::default(),
            aliases: Default::default(),
        }
    }

    #[test]
    fn encode_local_key_produces_valid_names() {
        assert_eq!(encode_local_key("notes/My Notes.md"), "notes/My_Notes.md");
        assert_eq!(encode_local_key("a:b?c#d.txt"), "a_b_c_d.txt");
        assert_eq!(encode_local_key("ok/name-1.md"), "ok/name-1.md");
        for raw in ["My Notes.md", "x\ty", "we'ird [1] (2).md", "a=b;c"] {
            let enc = encode_local_key(raw);
            assert!(
                crate::asset_helper::is_likely_valid_asset_name(&enc, false),
                "{enc}"
            );
        }
    }

    #[test]
    fn encode_local_key_nfc() {
        let nfd = "cafe\u{301}.md";
        assert_eq!(encode_local_key(nfd), "caf\u{e9}.md");
    }

    #[test]
    fn suffixed_name_inserts_before_ext() {
        assert_eq!(suffixed_name("d/a_b.md", 2), "d/a_b-2.md");
        assert_eq!(suffixed_name("Makefile", 3), "Makefile-3");
        assert_eq!(suffixed_name(".rc", 2), ".rc-2");
    }

    #[test]
    fn same_local_key_rules() {
        assert!(same_local_key("a/b.md", "a/b.md", false));
        assert!(same_local_key("cafe\u{301}", "caf\u{e9}", false));
        assert!(!same_local_key("Docs/b.md", "docs/b.md", false));
        assert!(same_local_key("Docs/b.md", "docs/b.md", true));
        // Case-only rename of the file itself is a move
        assert!(!same_local_key("a/foo.md", "a/Foo.md", true));
    }

    #[test]
    fn alias_lookup() {
        let mut s = state();
        s.files.insert("My_Notes.md".into(), "e1@r1".into());
        s.files.insert("plain.md".into(), "e2@r2".into());
        s.set_alias("My_Notes.md", "My Notes.md");
        s.set_alias("plain.md", "plain.md");
        assert!(!s.aliases.contains_key("plain.md"));
        assert_eq!(s.local_key("My_Notes.md"), "My Notes.md");
        assert_eq!(
            s.asset_key_for_local("My Notes.md").as_deref(),
            Some("My_Notes.md")
        );
        assert_eq!(
            s.asset_key_for_local("plain.md").as_deref(),
            Some("plain.md")
        );
        // The asset key itself isn't a local name when aliased
        assert_eq!(s.asset_key_for_local("My_Notes.md"), None);
        s.forget("My_Notes.md");
        assert!(s.aliases.is_empty());
    }

    #[test]
    fn plan_local_keys_case_collision() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = state();
        let entries = vec![
            ("p/Foo.md".to_string(), false),
            ("p/foo.md".to_string(), false),
            ("p/bar.md".to_string(), false),
        ];
        let o = s.plan_local_keys(dir.path(), &entries, true);
        assert_eq!(o.len(), 1);
        assert_eq!(o.get("p/foo.md").map(String::as_str), Some("foo-2.md"));
        assert_eq!(s.local_key("foo.md"), "foo-2.md");

        // Case-sensitive: no aliasing
        let mut s = state();
        assert!(s.plan_local_keys(dir.path(), &entries, false).is_empty());
    }

    #[test]
    fn plan_local_keys_reuses_existing_alias() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = state();
        s.files.insert("My_Notes.md".into(), "e1@r1".into());
        s.set_alias("My_Notes.md", "My Notes.md");
        let o = s.plan_local_keys(dir.path(), &[("p/My_Notes.md".into(), false)], false);
        assert_eq!(
            o.get("p/My_Notes.md").map(String::as_str),
            Some("My Notes.md")
        );
    }
}
