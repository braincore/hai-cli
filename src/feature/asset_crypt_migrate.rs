//! Migration of encrypted assets from X25519 to P-384 (HEP 92).
//!
//! NOTE: Significantly written by Opus-5.6.
//!
//! An asset is migrated once, when every recipient has a P-384 key. Until then
//! it's skipped: a single X25519-wrapped copy of the AES key exposes the asset,
//! so migrating it early would only mean having to re-encrypt it again.
//!
//! Steps for each asset:
//!
//! 1. Put metadata with a new AES key. The replaced AES key is kept in
//!    `encrypted.previous`, so contents that still use it remain readable.
//! 2. Blobs: re-encrypt the contents. The write is conditional on the revision
//!    that was just checked, so concurrent changes are never overwritten.
//! 3. Optional: redact revisions that use a replaced AES key.
//!
//! It can be interrupted after any step. The next run picks up from there.
//!
//! Limitations:
//! - The API can't redact the first revision of an asset, nor revisions created
//!   by other users.
//! - Deleted assets aren't migrated.
//! - An attachment may have been created with the AES key of its parent. If that
//!   key was only exposed by the parent's older metadata, it isn't detected.

use futures_util::{StreamExt, stream};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

use crate::api::client::{HaiClient, RequestError};
use crate::api::types::asset::{
    AssetEntry, AssetEntryAclGetEffectiveArg, AssetEntryIterArg, AssetEntryIterError,
    AssetEntryIterNextArg, AssetEntryOp, AssetGetArg, AssetInfo, AssetKind, AssetMetadataInfo,
    AssetMetadataPutArg, AssetMetadataPutError, AssetReplaceArg, AssetReplaceError, AssetRevision,
    AssetRevisionIterArg, AssetRevisionIterNextArg, AssetRevisionRedactArg,
    AssetRevisionRedactError, EntryRef, PutConflictPolicy, ReplaceConflictPolicy,
    RevisionIterDirection,
};
use crate::asset_cache::AssetBlobCache;
use crate::asset_reader;
use crate::crypt::EncryptionAlgorithm;
use crate::feature::asset_crypt::{
    self, AssetKeyMaterial, EncryptKeyInfo, KeyRecipient, KeyType, LockedAssetKeyMaterial,
    RecipientKeyIdParts,
};
use crate::feature::asset_keyring::AssetKeyring;
use crate::io::Io;
use crate::{errorln, outln};

const MAX_CONCURRENCY: usize = 8;
const MAX_WRITE_CONCURRENCY: usize = 4;
const MAX_ATTEMPTS: u32 = 5;

#[derive(Clone, Debug, Default)]
pub struct MigrateOptions {
    /// Only consider assets with this name prefix (and their attachments).
    pub prefix: Option<String>,
    pub dry_run: bool,
    /// Redact older revisions of blobs that use a replaced AES key.
    pub redact: bool,
    /// Same, but for logs. Destroys log entries.
    pub redact_logs: bool,
}

impl MigrateOptions {
    fn redacts(&self, kind: &AssetKind) -> bool {
        match kind {
            AssetKind::Blob => self.redact,
            AssetKind::Log => self.redact_logs,
            _ => false,
        }
    }
}

/// Identifies the public key that wrapped a copy of an asset's AES key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WrappingKey {
    username: String,
    key_id: String,
}

/// Algorithm of each wrapping key.
type WrappingAlgorithms = HashMap<WrappingKey, Result<EncryptionAlgorithm, String>>;

/// Algorithm of each user's current encryption key. None if they have no key.
type CurrentAlgorithms = HashMap<String, Result<Option<EncryptionAlgorithm>, String>>;

/// The keys in an asset's metadata.
#[derive(Clone, Debug, PartialEq)]
struct AssetKeys {
    /// Wrapped copies of the current AES key.
    keys: Vec<WrappingKey>,
    /// Wrapped copies of each replaced AES key.
    previous: Vec<Vec<WrappingKey>>,
}

#[derive(Clone, Debug, PartialEq)]
enum Status {
    /// All copies of the AES key are wrapped with P-384.
    Done,
    /// Like `Done`, but the asset has an AES key that was replaced, so older
    /// revisions (or the contents, if interrupted) may still use it.
    Migrated,
    Ready,
    /// These recipients don't have a P-384 key yet.
    Waiting(Vec<String>),
    /// Can't be migrated by this user (reason).
    Blocked(String),
}

fn to_wrapping_keys(akms: Vec<LockedAssetKeyMaterial>) -> Vec<WrappingKey> {
    akms.into_iter()
        .map(|akm| {
            let KeyRecipient::User(username) = akm.recipient;
            WrappingKey {
                username,
                key_id: akm.enc_key_id,
            }
        })
        .collect()
}

/// Parse the wrapping keys out of an encrypted asset's metadata.
fn parse_asset_keys(md_contents: &[u8]) -> Result<AssetKeys, String> {
    let md_json = serde_json::from_slice::<serde_json::Value>(md_contents)
        .map_err(|e| format!("Failed to parse metadata: {}", e))?;
    let keys = to_wrapping_keys(
        AssetKeyMaterial::get_locked_akms_from_metadata_json(&md_json)?.unwrap_or_default(),
    );
    if keys.is_empty() {
        return Err("metadata has no recipients".to_string());
    }
    let previous = asset_crypt::previous_keys_from_metadata_json(&md_json)?
        .into_iter()
        .map(to_wrapping_keys)
        .collect();
    Ok(AssetKeys { keys, previous })
}

/// Whether every copy of the AES key is wrapped with P-384.
///
/// A failed look up only matters if no other key settles the answer.
fn is_p384_only(keys: &[WrappingKey], algorithms: &WrappingAlgorithms) -> Result<bool, String> {
    let mut failure = None;
    for key in keys {
        match algorithms.get(key) {
            Some(Ok(EncryptionAlgorithm::EcdhP384)) => {}
            Some(Ok(EncryptionAlgorithm::X25519)) => return Ok(false),
            Some(Err(e)) => failure = Some((key, e.as_str())),
            None => failure = Some((key, "not looked up")),
        }
    }
    match failure {
        Some((key, e)) => Err(format!(
            "cannot look up key {} of {}: {}",
            key.key_id, key.username, e
        )),
        None => Ok(true),
    }
}

/// Whether the current AES key was ever wrapped with X25519, even if no such
/// copy remains (e.g. an X25519 recipient was revoked).
///
/// `history` is the asset's metadata from newest to oldest. Every replacement of
/// the AES key adds to `previous`, so only metadata since then is relevant.
fn was_exposed(history: &[AssetKeys], algorithms: &WrappingAlgorithms) -> Result<bool, String> {
    let mut previous_count = 0;
    for md in history {
        if md.previous.len() < previous_count {
            break;
        }
        previous_count = md.previous.len();
        if !is_p384_only(&md.keys, algorithms)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn classify(
    username: &str,
    keys: &Result<AssetKeys, String>,
    // Only relevant if all current keys are P-384
    exposed: &Result<bool, String>,
    wrapping_algorithms: &WrappingAlgorithms,
    current_algorithms: &CurrentAlgorithms,
    can_write: &Result<bool, String>,
) -> Status {
    let AssetKeys { keys, previous } = match keys {
        Ok(keys) => keys,
        Err(e) => return Status::Blocked(e.clone()),
    };
    let is_recipient = keys.iter().any(|key| key.username == username);
    match is_p384_only(keys, wrapping_algorithms) {
        Ok(true) => match exposed {
            Ok(true) => {}
            Ok(false) if !previous.is_empty() && is_recipient && *can_write == Ok(true) => {
                return Status::Migrated;
            }
            Ok(false) => return Status::Done,
            Err(e) => return Status::Blocked(format!("cannot check older metadata: {}", e)),
        },
        Ok(false) => {}
        Err(e) => return Status::Blocked(e),
    }
    if !is_recipient {
        return Status::Blocked("you're not a recipient".to_string());
    }
    match can_write {
        Ok(true) => {}
        Ok(false) => return Status::Blocked("no write access".to_string()),
        Err(e) => return Status::Blocked(format!("cannot check write access: {}", e)),
    }

    let recipients: BTreeSet<&String> = keys.iter().map(|key| &key.username).collect();
    let mut waiting = Vec::new();
    for recipient in recipients {
        match current_algorithms.get(recipient) {
            Some(Ok(Some(EncryptionAlgorithm::EcdhP384))) => {}
            Some(Ok(Some(EncryptionAlgorithm::X25519) | None)) => waiting.push(recipient.clone()),
            Some(Err(e)) => {
                return Status::Blocked(format!("cannot look up key of {}: {}", recipient, e));
            }
            None => {
                return Status::Blocked(format!("key of {} was not looked up", recipient));
            }
        }
    }
    if waiting.is_empty() {
        Status::Ready
    } else {
        Status::Waiting(waiting)
    }
}

// --

async fn run_concurrently<T>(futures: Vec<impl Future<Output = T>>) -> Vec<T> {
    stream::iter(futures)
        .buffer_unordered(MAX_CONCURRENCY)
        .collect()
        .await
}

/// List all entries of a pool, including attachments and folders.
///
/// May include outdated entries: later entries supersede earlier ones.
async fn list_pool_entries(
    api_client: &HaiClient,
    mount_point: &str,
) -> Result<Vec<AssetEntry>, String> {
    let mut res = match api_client
        .asset_entry_iter(AssetEntryIterArg {
            prefix: Some(mount_point.to_string()),
            limit: 200,
            include_attachments: true,
        })
        .await
    {
        Ok(res) => res,
        Err(RequestError::Route(AssetEntryIterError::Empty)) => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut entries = Vec::new();
    loop {
        entries.append(&mut res.entries);
        if !res.has_more {
            return Ok(entries);
        }
        res = api_client
            .asset_entry_iter_next(AssetEntryIterNextArg {
                cursor: res.cursor,
                limit: 200,
            })
            .await
            .map_err(|e| e.to_string())?;
    }
}

/// Mount points to scan. The private ("") and public pools are always included
/// in case the server doesn't list them.
fn pools_to_scan(username: &str, listed: Vec<String>) -> Vec<String> {
    let mut pools = vec![String::new(), format!("/{username}")];
    for pool in listed {
        if !pools
            .iter()
            .any(|p| p.trim_end_matches('/') == pool.trim_end_matches('/'))
        {
            pools.push(pool);
        }
    }
    pools
}

async fn fetch_metadata(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    metadata: Option<&AssetMetadataInfo>,
) -> Result<Vec<u8>, String> {
    let Some(AssetMetadataInfo {
        url: Some(url),
        hash: Some(hash),
        ..
    }) = metadata
    else {
        return Err("metadata unavailable".to_string());
    };
    asset_reader::asset_blob_cache_get_asset_contents(asset_blob_cache, api_client, url, hash)
        .await
        .map_err(|e| format!("cannot fetch metadata: {}", e))
}

/// Returns None if there are no contents (e.g. folder or redacted).
async fn fetch_contents(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    asset: &AssetInfo,
) -> Result<Option<Vec<u8>>, String> {
    let (Some(url), Some(hash)) = (asset.url.as_ref(), asset.hash.as_ref()) else {
        return Ok(None);
    };
    asset_reader::asset_blob_cache_get_asset_contents(asset_blob_cache, api_client, url, hash)
        .await
        .map(Some)
        .map_err(|e| format!("cannot fetch contents: {}", e))
}

/// List revisions from newest to oldest.
async fn list_revisions(
    api_client: &HaiClient,
    entry_id: &str,
    follow_forks: bool,
) -> Result<Vec<AssetRevision>, String> {
    const LIMIT: u32 = 100;
    let mut res = with_retry(
        || {
            api_client.asset_revision_iter(AssetRevisionIterArg {
                entry_ref: EntryRef::EntryId(entry_id.to_string()),
                after_rev_id: None,
                limit: LIMIT,
                direction: RevisionIterDirection::Older,
            })
        },
        |_| false,
    )
    .await
    .map_err(|e| format!("cannot list revisions: {}", e))?;
    let mut revisions = Vec::new();
    loop {
        revisions.append(&mut res.revisions);
        let Some(next) = res.next.filter(|next| follow_forks || !next.is_fork) else {
            return Ok(revisions);
        };
        res = with_retry(
            || {
                api_client.asset_revision_iter_next(AssetRevisionIterNextArg {
                    cursor: next.cursor.clone(),
                    limit: LIMIT,
                })
            },
            |_| false,
        )
        .await
        .map_err(|e| format!("cannot list revisions: {}", e))?;
    }
}

/// Fetch the keys of all encrypted metadata an asset has had, newest first.
async fn fetch_key_history(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    entry_id: &str,
) -> Result<Vec<AssetKeys>, String> {
    let mut history = Vec::new();
    let mut last_hash = None;
    for revision in list_revisions(api_client, entry_id, true).await? {
        let Some(md) = revision
            .metadata
            .filter(|md| md.content_encrypted.is_some() && md.hash != last_hash)
        else {
            continue;
        };
        let md_contents = fetch_metadata(asset_blob_cache.clone(), api_client, Some(&md)).await?;
        history.push(parse_asset_keys(&md_contents)?);
        last_hash = md.hash;
    }
    Ok(history)
}

/// Retry requests that failed for transient reasons.
async fn with_retry<T, E, Fut: Future<Output = Result<T, RequestError<E>>>>(
    request: impl Fn() -> Fut,
    is_contention: impl Fn(&E) -> bool,
) -> Result<T, RequestError<E>> {
    let mut attempt = 1;
    loop {
        let res = request().await;
        let is_transient = match &res {
            Err(RequestError::Http(_) | RequestError::RateLimit(_)) => true,
            Err(RequestError::Route(e)) => is_contention(e),
            _ => false,
        };
        if !is_transient || attempt >= MAX_ATTEMPTS {
            return res;
        }
        tokio::time::sleep(Duration::from_millis(500 << attempt)).await;
        attempt += 1;
    }
}

async fn fetch_wrapping_algorithms(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    keys: BTreeSet<WrappingKey>,
) -> WrappingAlgorithms {
    run_concurrently(
        keys.into_iter()
            .map(|key| {
                let asset_blob_cache = asset_blob_cache.clone();
                async move {
                    let recipient = KeyRecipient::User(key.username.clone());
                    let algorithm = asset_crypt::get_encryption_key(
                        asset_blob_cache,
                        api_client,
                        &recipient,
                        Some(&key.key_id),
                    )
                    .await
                    .and_then(|info| info.ok_or_else(|| "key not found".to_string()))
                    .map(|info| info.enc_key.algorithm());
                    (key, algorithm)
                }
            })
            .collect(),
    )
    .await
    .into_iter()
    .collect()
}

async fn fetch_can_write(api_client: &HaiClient, entry: &AssetEntry) -> Result<bool, String> {
    // Private pool: only the owner has access.
    if !entry.name.starts_with('/') && !entry.name.starts_with(':') {
        return Ok(true);
    }
    api_client
        .asset_entry_acl_get_effective(AssetEntryAclGetEffectiveArg {
            entry_ref: EntryRef::EntryId(entry.entry_id.clone()),
        })
        .await
        .map(|res| res.write_data)
        .map_err(|e| e.to_string())
}

struct ScannedAsset {
    entry: AssetEntry,
    keys: Result<AssetKeys, String>,
    status: Status,
}

impl ScannedAsset {
    fn label(&self) -> String {
        let name = self.entry.display_name.as_ref().unwrap_or(&self.entry.name);
        match self.entry.asset.kind {
            AssetKind::Log => format!("{} [log]", name),
            AssetKind::Folder => format!("{} [folder]", name),
            _ => name.clone(),
        }
    }
}

struct Scan {
    /// Encrypted assets
    assets: Vec<ScannedAsset>,
    /// Current encryption key of each recipient
    current_keys: HashMap<String, EncryptKeyInfo>,
    /// Includes unencrypted assets
    total_count: usize,
    /// Whether these are encrypted is unknown.
    restricted_count: usize,
    failures: Vec<String>,
}

/// Find all encrypted assets and determine their status. Never writes.
async fn scan(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    username: &str,
    prefix: Option<&str>,
) -> Result<Scan, String> {
    //
    // List all assets
    //
    let mut to_list = match prefix {
        Some(prefix) => vec![prefix.to_string()],
        None => {
            let listed_pools = api_client
                .asset_pool_list(())
                .await
                .map_err(|_| "failed to list asset pools".to_string())?
                .pools
                .into_iter()
                .map(|pool| pool.mount_point)
                .collect();
            let mut pools = pools_to_scan(username, listed_pools);
            pools.reverse();
            pools
        }
    };
    let mut failures = Vec::new();
    let mut latest_entries: BTreeMap<String, AssetEntry> = BTreeMap::new();
    while let Some(prefix_to_list) = to_list.pop() {
        let is_attachments = prefix_to_list.starts_with(':') && prefix_to_list.ends_with(':');
        let label = if prefix_to_list.is_empty() {
            "[private]"
        } else {
            &prefix_to_list
        };
        if !is_attachments {
            outln!(io, "Scanning {}...", label);
        }
        match list_pool_entries(api_client, &prefix_to_list).await {
            Ok(entries) => {
                for entry in entries {
                    let attachments = format!(":{}:", entry.entry_id);
                    let is_new = latest_entries.insert(entry.name.clone(), entry).is_none();
                    // Attachment names don't have the prefix of their parent.
                    if prefix.is_some() && is_new {
                        to_list.push(attachments);
                    }
                }
            }
            Err(e) => failures.push(format!("{}: {}", label, e)),
        }
    }
    latest_entries.retain(|_, entry| entry.op != AssetEntryOp::Delete);
    let total_count = latest_entries.len();
    let restricted_count = latest_entries
        .values()
        .filter(|entry| entry.redactions.is_some())
        .count();
    let encrypted_entries: Vec<AssetEntry> = latest_entries
        .into_values()
        .filter(|entry| {
            entry.redactions.is_none()
                && entry
                    .metadata
                    .as_ref()
                    .is_some_and(|md| md.content_encrypted.is_some())
        })
        .collect();

    //
    // Look up how each asset's AES key is wrapped
    //
    outln!(
        io,
        "Checking {} encrypted assets...",
        encrypted_entries.len()
    );
    let assets = run_concurrently(
        encrypted_entries
            .into_iter()
            .map(|entry| {
                let asset_blob_cache = asset_blob_cache.clone();
                async move {
                    let keys =
                        fetch_metadata(asset_blob_cache, api_client, entry.metadata.as_ref())
                            .await
                            .and_then(|md_contents| parse_asset_keys(&md_contents));
                    (entry, keys)
                }
            })
            .collect(),
    )
    .await;
    let mut wrapping_algorithms = fetch_wrapping_algorithms(
        asset_blob_cache.clone(),
        api_client,
        assets
            .iter()
            .filter_map(|(_, keys)| keys.as_ref().ok())
            .flat_map(|keys| keys.keys.iter().cloned())
            .collect(),
    )
    .await;

    //
    // If only P-384 keys remain, check whether that was always the case
    //
    let assets = run_concurrently(
        assets
            .into_iter()
            .map(|(entry, keys)| {
                let asset_blob_cache = asset_blob_cache.clone();
                let needs_history = keys
                    .as_ref()
                    .is_ok_and(|keys| is_p384_only(&keys.keys, &wrapping_algorithms) == Ok(true));
                async move {
                    let history = if needs_history {
                        fetch_key_history(asset_blob_cache, api_client, &entry.entry_id).await
                    } else {
                        Ok(Vec::new())
                    };
                    (entry, keys, history)
                }
            })
            .collect(),
    )
    .await;
    let older_wrapping_keys = assets
        .iter()
        .filter_map(|(_, _, history)| history.as_ref().ok())
        .flatten()
        .flat_map(|keys| keys.keys.iter().cloned())
        .filter(|key| !wrapping_algorithms.contains_key(key))
        .collect();
    wrapping_algorithms.extend(
        fetch_wrapping_algorithms(asset_blob_cache.clone(), api_client, older_wrapping_keys).await,
    );

    //
    // Look up the current key of each recipient
    //
    let mut recipients: BTreeSet<String> = assets
        .iter()
        .filter_map(|(_, keys, _)| keys.as_ref().ok())
        .flat_map(|keys| keys.keys.iter().map(|key| key.username.clone()))
        .collect();
    recipients.insert(username.to_string());
    let mut current_keys = HashMap::new();
    let mut current_algorithms = CurrentAlgorithms::new();
    for (recipient, key) in run_concurrently(
        recipients
            .into_iter()
            .map(|recipient| {
                let asset_blob_cache = asset_blob_cache.clone();
                async move {
                    let key = asset_crypt::get_encryption_key(
                        asset_blob_cache,
                        api_client,
                        &KeyRecipient::User(recipient.clone()),
                        None,
                    )
                    .await;
                    (recipient, key)
                }
            })
            .collect(),
    )
    .await
    {
        if let Ok(Some(key)) = &key {
            current_keys.insert(recipient.clone(), key.clone());
        }
        current_algorithms.insert(
            recipient,
            key.map(|key| key.map(|key| key.enc_key.algorithm())),
        );
    }

    //
    // Classify, checking write access only where it matters
    //
    let mut assets = run_concurrently(
        assets
            .into_iter()
            .map(|(entry, keys, history)| {
                let exposed =
                    history.and_then(|history| was_exposed(&history, &wrapping_algorithms));
                let needs_write = keys.as_ref().is_ok_and(|keys| {
                    !keys.previous.is_empty()
                        || exposed == Ok(true)
                        || is_p384_only(&keys.keys, &wrapping_algorithms) == Ok(false)
                });
                let wrapping_algorithms = &wrapping_algorithms;
                let current_algorithms = &current_algorithms;
                async move {
                    let can_write = if needs_write {
                        fetch_can_write(api_client, &entry).await
                    } else {
                        Ok(false)
                    };
                    let status = classify(
                        username,
                        &keys,
                        &exposed,
                        wrapping_algorithms,
                        current_algorithms,
                        &can_write,
                    );
                    ScannedAsset {
                        entry,
                        keys,
                        status,
                    }
                }
            })
            .collect(),
    )
    .await;
    assets.sort_by(|a, b| a.entry.name.cmp(&b.entry.name));
    Ok(Scan {
        assets,
        current_keys,
        total_count,
        restricted_count,
        failures,
    })
}

fn report_scan(io: &Io, scan: &Scan, username: &str, dry_run: bool) {
    let mut done_count = 0;
    let mut migrated_count = 0;
    let mut ready = Vec::new();
    let mut waiting = Vec::new();
    let mut waiting_on: BTreeMap<&String, usize> = BTreeMap::new();
    let mut blocked = Vec::new();
    for asset in &scan.assets {
        let label = asset.label();
        match &asset.status {
            Status::Done => done_count += 1,
            Status::Migrated => {
                done_count += 1;
                migrated_count += 1;
            }
            Status::Ready => ready.push(label),
            Status::Waiting(users) => {
                waiting.push(format!("{} (waiting on {})", label, users.join(", ")));
                for user in users {
                    *waiting_on.entry(user).or_default() += 1;
                }
            }
            Status::Blocked(reason) => blocked.push(format!("{} ({})", label, reason)),
        }
    }
    for (title, lines) in [
        // Too noisy if they're about to be migrated
        ("Ready to migrate", if dry_run { &ready[..] } else { &[] }),
        ("Waiting on recipients", &waiting[..]),
        ("Can't migrate", &blocked[..]),
    ] {
        if !lines.is_empty() {
            outln!(io);
            outln!(io, "{}:", title);
            for line in lines {
                outln!(io, "  {}", line);
            }
        }
    }

    outln!(io);
    if dry_run {
        outln!(io, "Summary (dry run, nothing was changed):");
    } else {
        outln!(io, "Summary of scan:");
    }
    outln!(io, "  Assets scanned:        {}", scan.total_count);
    outln!(io, "  Already P-384:         {}", done_count);
    if migrated_count > 0 {
        outln!(io, "    With older revisions: {}", migrated_count);
    }
    outln!(io, "  Ready to migrate:      {}", ready.len());
    outln!(io, "  Waiting on recipients: {}", waiting.len());
    for (user, count) in &waiting_on {
        outln!(io, "    {}: {}", user, count);
    }
    outln!(io, "  Can't migrate:         {}", blocked.len());
    if scan.restricted_count > 0 {
        outln!(io, "  No read access:        {}", scan.restricted_count);
    }
    if waiting_on.keys().any(|user| *user == username) {
        outln!(
            io,
            "You don't have a P-384 key yet: run /asset-crypt-setup to rotate your keys."
        );
    }
    if !scan.failures.is_empty() {
        errorln!(io, "scan is incomplete, some assets couldn't be listed:");
        for failure in &scan.failures {
            errorln!(io, "  {}", failure);
        }
    }
}

// --

struct Migrator<'a> {
    io: &'a Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &'a HaiClient,
    username: &'a str,
    /// Current encryption key of each recipient
    current_keys: HashMap<String, EncryptKeyInfo>,
    /// Set to stop at the next point where it's safe to do so.
    stop: AtomicBool,
}

#[derive(Debug, Default, PartialEq)]
struct Redacted {
    redacted: usize,
    /// First revisions, which the API doesn't allow to be redacted.
    first: usize,
    /// Reasons for not redacting others.
    failures: Vec<String>,
}

#[derive(Debug, PartialEq)]
enum Outcome {
    /// Not started due to interruption
    Skipped,
    Completed {
        /// Whether the asset was changed (excluding redactions)
        migrated: bool,
        redacted: Redacted,
    },
}

impl Migrator<'_> {
    async fn get_entry(&self, entry_id: &str) -> Result<AssetEntry, String> {
        with_retry(
            || {
                self.api_client.asset_get(AssetGetArg {
                    name: format!(":{}", entry_id),
                })
            },
            |_| false,
        )
        .await
        .map(|res| res.entry)
        .map_err(|e| format!("cannot get asset: {}", e))
    }

    async fn get_entry_and_metadata(
        &self,
        entry_id: &str,
    ) -> Result<(AssetEntry, Vec<u8>), String> {
        let entry = self.get_entry(entry_id).await?;
        let md_contents = fetch_metadata(
            self.asset_blob_cache.clone(),
            self.api_client,
            entry.metadata.as_ref(),
        )
        .await?;
        Ok((entry, md_contents))
    }

    async fn get_contents(&self, asset: &AssetInfo) -> Result<Option<Vec<u8>>, String> {
        fetch_contents(self.asset_blob_cache.clone(), self.api_client, asset).await
    }

    async fn unlock_akm(&self, md_contents: &[u8]) -> Result<AssetKeyMaterial, String> {
        asset_crypt::extract_akm_from_metadata(
            self.io,
            self.asset_blob_cache.clone(),
            self.asset_keyring.clone(),
            self.api_client.clone(),
            Some(&KeyRecipient::User(self.username.to_string())),
            Some(md_contents),
        )
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "you're not a recipient".to_string())
    }

    /// Unlock all of the user's keys that are needed, and check that the current
    /// one works. Otherwise, assets would be encrypted with an unusable key.
    async fn unlock_keys(&self, assets: &[ScannedAsset]) -> Result<(), String> {
        let current_key = self
            .current_keys
            .get(self.username)
            .ok_or("you don't have an encryption key")?;
        let mut key_ids: BTreeSet<&String> = assets
            .iter()
            .filter_map(|asset| asset.keys.as_ref().ok())
            .flat_map(|keys| keys.keys.iter().chain(keys.previous.iter().flatten()))
            .filter(|key| key.username == self.username)
            .map(|key| &key.key_id)
            .collect();
        key_ids.insert(&current_key.enc_key_id);
        let mut asset_keyring = self.asset_keyring.lock().await;
        for key_id in key_ids {
            let secret = asset_keyring
                .get_or_unlock_decrypt_key_with_prompt(
                    self.io,
                    self.asset_blob_cache.clone(),
                    self.api_client,
                    &RecipientKeyIdParts {
                        recipient: KeyRecipient::User(self.username.to_string()),
                        key_id: key_id.clone(),
                        key_type: KeyType::Encryption,
                    },
                )
                .await
                .map_err(|e| format!("cannot unlock key {}: {}", key_id, e))?;
            if *key_id == current_key.enc_key_id && secret.public_key() != current_key.enc_key {
                return Err(format!("private & public key don't match: {}", key_id));
            }
        }
        Ok(())
    }

    async fn process(&self, asset: &ScannedAsset, redact: bool) -> Result<Outcome, String> {
        if self.stop.load(Ordering::Relaxed) {
            return Ok(Outcome::Skipped);
        }
        let entry_id = &asset.entry.entry_id;
        let keys = asset.keys.as_ref().map_err(|e| e.clone())?;
        let rotate = asset.status == Status::Ready;
        let mut previous_count = keys.previous.len();
        if rotate {
            self.replace_key(entry_id, keys).await?;
            previous_count += 1;
        }
        let rewritten = self
            .reencrypt_contents(entry_id, previous_count)
            .await
            .map_err(|e| {
                if rotate {
                    format!("{} (key was replaced; re-run to finish)", e)
                } else {
                    e
                }
            })?;
        let redacted = if redact {
            self.redact_revisions(entry_id).await?
        } else {
            Redacted::default()
        };
        Ok(Outcome::Completed {
            migrated: rotate || rewritten,
            redacted,
        })
    }

    /// Put metadata with a new AES key, retaining the replaced one.
    async fn replace_key(&self, entry_id: &str, expected_keys: &AssetKeys) -> Result<(), String> {
        let changed = || "asset changed since it was scanned; re-run to retry".to_string();
        let (entry, md_contents) = self.get_entry_and_metadata(entry_id).await?;
        let keys = parse_asset_keys(&md_contents)?;
        if keys != *expected_keys {
            return Err(changed());
        }
        let akm = self.unlock_akm(&md_contents).await?;
        if let Some(contents) = self.get_contents(&entry.asset).await? {
            // Don't make a broken asset harder to recover.
            akm.decrypt(&contents)
                .map_err(|_| "contents don't match the asset's key; left unchanged".to_string())?;
        }

        let current_key = |username: &str| {
            self.current_keys
                .get(username)
                .filter(|key| key.enc_key.algorithm() == EncryptionAlgorithm::EcdhP384)
                .cloned()
                .ok_or_else(|| format!("no P-384 key for {}", username))
        };
        let other_recipients: BTreeSet<&str> = keys
            .keys
            .iter()
            .map(|key| key.username.as_str())
            .filter(|username| *username != self.username)
            .collect();
        let other_keys = other_recipients
            .into_iter()
            .map(current_key)
            .collect::<Result<Vec<_>, _>>()?;
        let akm = akm.rotate(current_key(self.username)?, &other_keys)?;
        let mut md_json = serde_json::from_slice::<serde_json::Value>(&md_contents)
            .map_err(|e| format!("cannot parse metadata: {}", e))?;
        md_json["encrypted"] = akm.to_encrypted_metadata_json();
        let md_contents = md_json.to_string();

        // The API can't make a metadata put conditional on the revision, so
        // check as late as possible.
        if self.get_entry(entry_id).await?.asset.rev_id != entry.asset.rev_id {
            return Err(changed());
        }
        with_retry(
            || {
                self.api_client.asset_metadata_put(AssetMetadataPutArg {
                    name: format!(":{}", entry_id),
                    data: md_contents.clone(),
                    conflict_policy: PutConflictPolicy::Override,
                })
            },
            |e| matches!(e, AssetMetadataPutError::Contention),
        )
        .await
        .map_err(|e| format!("cannot put metadata: {}", e))?;
        Ok(())
    }

    /// Re-encrypt contents if they use a replaced AES key.
    ///
    /// Only returns successfully once the server's copy was verified to use the
    /// current AES key.
    ///
    /// Returns whether contents were changed.
    async fn reencrypt_contents(
        &self,
        entry_id: &str,
        previous_count: usize,
    ) -> Result<bool, String> {
        let mut rewritten = false;
        for _ in 0..MAX_ATTEMPTS {
            // Use the AES key from the metadata of the exact revision being
            // replaced. Changes to metadata also change the revision, so the
            // replace is rejected if the key is no longer current.
            let (entry, md_contents) = self.get_entry_and_metadata(entry_id).await?;
            if parse_asset_keys(&md_contents)?.previous.len() < previous_count {
                return Err(
                    "another client overwrote the encryption metadata; see /asset-revisions.full"
                        .to_string(),
                );
            }
            let akm = self.unlock_akm(&md_contents).await?;
            let Some(contents) = self.get_contents(&entry.asset).await? else {
                return Ok(rewritten);
            };
            if akm.decrypt_with_current_key(&contents).is_ok() {
                return Ok(rewritten);
            }
            let decrypted = akm
                .decrypt(&contents)
                .map_err(|_| "contents don't match any of the asset's keys".to_string())?;
            if entry.asset.kind != AssetKind::Blob {
                // Entries of a log can't be replaced, only redacted.
                return Ok(rewritten);
            }
            let reencrypted = asset_crypt::encrypt_asset_with_aes_key(
                &akm.unlocked_akm.sym_key_info.aes_key,
                &decrypted,
            );
            match with_retry(
                || {
                    self.api_client.asset_replace(AssetReplaceArg {
                        entry_id: entry_id.to_string(),
                        rev_id: Some(entry.asset.rev_id.clone()),
                        data: reencrypted.clone(),
                        conflict_policy: ReplaceConflictPolicy::Reject,
                    })
                },
                |e| matches!(e, AssetReplaceError::Contention),
            )
            .await
            {
                Ok(_) => rewritten = true,
                // Either changed by someone else, or it's a retry of a request
                // that did succeed. Check again.
                Err(RequestError::Route(AssetReplaceError::OldRevId)) => {}
                Err(e) => return Err(format!("cannot replace contents: {}", e)),
            }
        }
        Err("asset keeps changing".to_string())
    }

    /// Redact all revisions whose contents use a replaced AES key.
    ///
    /// Revisions that only changed metadata are redacted by the server along
    /// with the revision that they inherited the contents from.
    async fn redact_revisions(&self, entry_id: &str) -> Result<Redacted, String> {
        let (_, md_contents) = self.get_entry_and_metadata(entry_id).await?;
        let akm = self.unlock_akm(&md_contents).await?;
        let revisions = list_revisions(self.api_client, entry_id, false).await?;
        let mut res = Redacted::default();
        for (i, revision) in revisions.iter().rev().enumerate() {
            if self.stop.load(Ordering::Relaxed) {
                res.failures.push("interrupted".to_string());
                break;
            }
            let is_first = i == 0 || matches!(revision.op, AssetEntryOp::Add | AssetEntryOp::Fork);
            if revision.redacted
                || !(is_first || matches!(revision.op, AssetEntryOp::Edit | AssetEntryOp::Push))
            {
                continue;
            }
            let rev_id = &revision.asset.rev_id;
            let contents = match self.get_contents(&revision.asset).await {
                Ok(Some(contents)) => contents,
                Ok(None) => continue,
                Err(e) => {
                    res.failures.push(format!("{}: {}", rev_id, e));
                    continue;
                }
            };
            if akm.decrypt_with_current_key(&contents).is_ok() {
                continue;
            }
            // Only redact what's known to use a replaced key.
            if akm.decrypt(&contents).is_err() {
                res.failures
                    .push(format!("{}: not encrypted with a known key", rev_id));
                continue;
            }
            if is_first {
                res.first += 1;
                continue;
            }
            match with_retry(
                || {
                    self.api_client
                        .asset_revision_redact(AssetRevisionRedactArg {
                            entry_id: entry_id.to_string(),
                            rev_id: rev_id.clone(),
                        })
                },
                |e| matches!(e, AssetRevisionRedactError::Contention),
            )
            .await
            {
                Ok(_) | Err(RequestError::Route(AssetRevisionRedactError::AlreadyRedacted)) => {
                    res.redacted += 1;
                }
                Err(e) => res.failures.push(format!("{}: {}", rev_id, e)),
            }
        }
        Ok(res)
    }
}

/// Migrate encrypted assets to P-384, or report what can be if `dry_run`.
pub async fn migrate(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    options: &MigrateOptions,
    interrupt: Arc<Notify>,
) -> Result<(), String> {
    // Throttle since this can take thousands of requests.
    let api_client = &api_client.with_limiter(crate::api::limiter::gateway_limiter());
    let mut scan = tokio::select! {
        res = scan(
            io,
            asset_blob_cache.clone(),
            api_client,
            username,
            options.prefix.as_deref(),
        ) => res?,
        _ = interrupt.notified() => return Err("scan interrupted, nothing was changed".to_string()),
    };
    report_scan(io, &scan, username, options.dry_run);
    if options.dry_run {
        return Ok(());
    }

    let assets: Vec<ScannedAsset> = std::mem::take(&mut scan.assets)
        .into_iter()
        .filter(|asset| matches!(asset.status, Status::Ready | Status::Migrated))
        .collect();
    if assets.is_empty() {
        outln!(io, "Nothing to migrate.");
        return Ok(());
    }
    let redact_count = |kind: AssetKind| {
        assets
            .iter()
            .filter(|asset| asset.entry.asset.kind == kind && options.redacts(&kind))
            .count()
    };
    let (blob_count, log_count) = (redact_count(AssetKind::Blob), redact_count(AssetKind::Log));
    if blob_count + log_count > 0 {
        outln!(io);
        outln!(io, "WARNING: This permanently deletes:");
        if blob_count > 0 {
            outln!(io, "  - Older revisions of {} assets", blob_count);
        }
        if log_count > 0 {
            outln!(io, "  - Nearly all existing entries of {} logs", log_count);
        }
        let answer = io
            .query(&crate::io::Query::confirm("Type 'yes' to continue"))
            .into_option();
        if answer.as_deref() != Some("yes") {
            return Err("aborted, nothing was changed".to_string());
        }
    }

    let migrator = Migrator {
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        username,
        current_keys: std::mem::take(&mut scan.current_keys),
        stop: AtomicBool::new(false),
    };
    migrator.unlock_keys(&assets).await?;

    outln!(io);
    outln!(io, "Migrating {} assets...", assets.len());
    let mut jobs = stream::iter(assets.iter().map(|asset| {
        let migrator = &migrator;
        async move {
            let redact = options.redacts(&asset.entry.asset.kind);
            (asset, migrator.process(asset, redact).await)
        }
    }))
    .buffer_unordered(MAX_WRITE_CONCURRENCY);
    let mut processed_count = 0;
    let mut migrated_count = 0;
    let mut skipped_count = 0;
    let mut failed_count = 0;
    let mut redacted_count = 0;
    let mut first_count = 0;
    let mut unredacted_count = 0;
    loop {
        let (asset, res) = tokio::select! {
            job = jobs.next() => match job {
                Some(job) => job,
                None => break,
            },
            _ = interrupt.notified() => {
                outln!(io, "Stopping after assets in progress...");
                migrator.stop.store(true, Ordering::Relaxed);
                continue;
            }
        };
        match res {
            Ok(Outcome::Skipped) => {
                skipped_count += 1;
                continue;
            }
            Ok(Outcome::Completed { migrated, redacted }) => {
                migrated_count += migrated as usize;
                redacted_count += redacted.redacted;
                first_count += redacted.first;
                unredacted_count += redacted.failures.len();
                for failure in redacted.failures {
                    errorln!(io, "{}: not redacted: {}", asset.label(), failure);
                }
            }
            Err(e) => {
                failed_count += 1;
                errorln!(io, "{}: {}", asset.label(), e);
            }
        }
        processed_count += 1;
        if processed_count % 100 == 0 {
            outln!(io, "  {}/{}", processed_count, assets.len());
        }
    }

    outln!(io);
    outln!(io, "Summary:");
    outln!(io, "  Migrated:              {}", migrated_count);
    outln!(io, "  Failed:                {}", failed_count);
    if skipped_count > 0 {
        outln!(io, "  Not started:           {}", skipped_count);
    }
    if options.redact || options.redact_logs {
        outln!(io, "  Revisions redacted:    {}", redacted_count);
        outln!(io, "  Failed to redact:      {}", unredacted_count);
        if first_count > 0 {
            outln!(
                io,
                "  First revisions kept:  {} (can't be redacted; still use the old encryption)",
                first_count
            );
        }
    } else {
        outln!(io, "Older revisions still use the old encryption.");
    }
    if skipped_count > 0 || failed_count > 0 {
        return Err("migration is incomplete; re-run to continue".to_string());
    }
    Ok(())
}

// --

#[cfg(test)]
mod tests {
    use super::*;
    use EncryptionAlgorithm::{EcdhP384, X25519};

    fn key(username: &str, key_id: &str) -> WrappingKey {
        WrappingKey {
            username: username.to_string(),
            key_id: key_id.to_string(),
        }
    }

    fn asset_keys(keys: &[WrappingKey], previous_count: usize) -> AssetKeys {
        AssetKeys {
            keys: keys.to_vec(),
            previous: vec![keys.to_vec(); previous_count],
        }
    }

    /// alice & bob have rotated to P-384. carol hasn't. dave has no key. The
    /// look up of erin's keys fails.
    fn classify_for_alice(keys: &[WrappingKey], can_write: Result<bool, String>) -> Status {
        classify_with(keys, 0, Ok(false), can_write)
    }

    fn classify_with(
        keys: &[WrappingKey],
        previous_count: usize,
        exposed: Result<bool, String>,
        can_write: Result<bool, String>,
    ) -> Status {
        let wrapping = HashMap::from([
            (key("alice", "old"), Ok(X25519)),
            (key("alice", "new"), Ok(EcdhP384)),
            (key("bob", "old"), Ok(X25519)),
            (key("bob", "new"), Ok(EcdhP384)),
            (key("carol", "old"), Ok(X25519)),
            (key("dave", "old"), Err("key not found".to_string())),
            (key("erin", "new"), Err("offline".to_string())),
        ]);
        let current = HashMap::from([
            ("alice".to_string(), Ok(Some(EcdhP384))),
            ("bob".to_string(), Ok(Some(EcdhP384))),
            ("carol".to_string(), Ok(Some(X25519))),
            ("dave".to_string(), Ok(None)),
            ("erin".to_string(), Err("offline".to_string())),
        ]);
        let keys = Ok(asset_keys(keys, previous_count));
        classify("alice", &keys, &exposed, &wrapping, &current, &can_write)
    }

    #[test]
    fn test_done_only_if_all_keys_are_p384() {
        let done = [key("alice", "new"), key("bob", "new")];
        // Write access is irrelevant if there's nothing to do
        assert_eq!(classify_for_alice(&done, Ok(false)), Status::Done);

        let mixed = [key("alice", "new"), key("bob", "old")];
        assert_eq!(classify_for_alice(&mixed, Ok(true)), Status::Ready);
        // Both of a user's keys are listed
        let both = [key("alice", "new"), key("alice", "old")];
        assert_eq!(classify_for_alice(&both, Ok(true)), Status::Ready);
    }

    #[test]
    fn test_waiting_lists_recipients_without_p384_key() {
        let keys = [
            key("dave", "old"),
            key("carol", "old"),
            key("bob", "old"),
            key("alice", "old"),
        ];
        assert_eq!(
            classify_for_alice(&keys, Ok(true)),
            Status::Waiting(vec!["carol".to_string(), "dave".to_string()])
        );
    }

    #[test]
    fn test_blocked() {
        let own = [key("alice", "old")];
        for can_write in [Ok(false), Err("offline".to_string())] {
            assert!(matches!(
                classify_for_alice(&own, can_write),
                Status::Blocked(_)
            ));
        }
        for keys in [
            // Not a recipient
            vec![key("bob", "old")],
            // Failed look ups must never be reported as done or ready
            vec![key("alice", "new"), key("erin", "new")],
            vec![key("alice", "old"), key("erin", "new")],
            vec![key("alice", "unknown")],
        ] {
            assert!(matches!(
                classify_for_alice(&keys, Ok(true)),
                Status::Blocked(_)
            ));
        }
    }

    #[test]
    fn test_parse_asset_keys() {
        let md = br#"{"encrypted": {"algorithm": "AES-GCM", "keys": [
            {"encrypted_key": "00", "recipient_key_id": "u:alice:03a1b2c3d4"},
            {"encrypted_key": "00", "recipient_key_id": "u:bob:2f32fa2c"}
        ]}}"#;
        assert_eq!(
            parse_asset_keys(md).unwrap(),
            asset_keys(&[key("alice", "03a1b2c3d4"), key("bob", "2f32fa2c")], 0)
        );
        assert!(parse_asset_keys(b"{}").is_err());
        assert!(parse_asset_keys(b"not json").is_err());
        assert!(parse_asset_keys(br#"{"encrypted": {"keys": []}}"#).is_err());
    }

    #[test]
    fn test_migrated_and_exposed() {
        let keys = [key("alice", "new"), key("bob", "new")];
        assert_eq!(
            classify_with(&keys, 1, Ok(false), Ok(true)),
            Status::Migrated
        );
        // Nothing this user can do about older revisions
        assert_eq!(classify_with(&keys, 1, Ok(false), Ok(false)), Status::Done);
        assert_eq!(classify_with(&keys, 0, Ok(true), Ok(true)), Status::Ready);
        assert!(matches!(
            classify_with(&keys, 0, Err("offline".to_string()), Ok(true)),
            Status::Blocked(_)
        ));
    }

    #[test]
    fn test_was_exposed() {
        let algorithms = HashMap::from([
            (key("alice", "new"), Ok(EcdhP384)),
            (key("carol", "old"), Ok(X25519)),
        ]);
        let safe = [key("alice", "new")];
        let mixed = [key("alice", "new"), key("carol", "old")];
        let check = |history: &[AssetKeys]| was_exposed(history, &algorithms).unwrap();

        assert!(!check(&[asset_keys(&safe, 0)]));
        // carol was revoked, but the AES key wasn't replaced
        assert!(check(&[asset_keys(&safe, 0), asset_keys(&mixed, 0)]));
        // AES key was replaced after
        assert!(!check(&[asset_keys(&safe, 1), asset_keys(&mixed, 0)]));
        // carol was granted access and revoked again after it was replaced
        assert!(check(&[
            asset_keys(&safe, 1),
            asset_keys(&mixed, 1),
            asset_keys(&mixed, 0)
        ]));
    }

    #[test]
    fn test_pools_to_scan() {
        assert_eq!(pools_to_scan("ken", vec![]), vec!["", "/ken"]);
        let listed = ["/", "/ken/", "/s/hai+ken"].map(String::from).to_vec();
        assert_eq!(pools_to_scan("ken", listed), vec!["", "/ken", "/s/hai+ken"]);
    }
}
