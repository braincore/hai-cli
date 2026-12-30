use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::Utc;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use ssh_key::{LineEnding, PrivateKey};
use std::{fmt::Debug, sync::Arc};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::asset_cache::AssetBlobCache;
use crate::asset_reader::{self, GetAssetError, get_only_asset_metadata};
use crate::crypt;
use crate::feature::asset_keyring::AssetKeyring;
use crate::io::Io;
use crate::{
    api::{
        client::{HaiClient, RequestError},
        types::asset::AssetEntry,
    },
    asset_reader::DataFetchFailure,
};
use crate::{errorln, outln};

pub enum CryptSetupError {
    Abort,
    InvalidPassword,
    PasswordMismatch,
    ServerAbort(String),
    Other(String),
}

/// Setup asset encryption and signing keys.
///
/// # Arguments
/// * `api_client` - An instance of the HaiClient to interact with the API.
/// * `username` - The username for whom the keys are being set up.
///
/// # Returns
/// A Result containing a tuple of (encryption key ID, signing key ID, recovery code) on success,
/// or a CryptSetupError on failure.
///
pub async fn asset_crypt_setup(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: HaiClient,
    username: &str,
) -> Result<(String, String, String), CryptSetupError> {
    let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    //
    // Check if asset encryption / signing key already exists.
    // If so, confirm rotation.
    //

    let mut rotation_accepted = false;
    let pub_key_path = format!("/{username}/.keys/enc.pub");
    match get_only_asset_metadata(
        asset_blob_cache.clone(),
        &api_client,
        &pub_key_path,
        true,
        // Checking existence of own public key is considered safe and
        // therefore unrestricted.
        None,
    )
    .await
    {
        Ok((enc_key_md_contents, _enc_key_entry)) => {
            outln!(
                io,
                "╔══════════════════════════════════════════════════════════════╗"
            );
            outln!(
                io,
                "║                    ⚠  WARNING: KEY EXISTS                    ║"
            );
            outln!(
                io,
                "╠══════════════════════════════════════════════════════════════╣"
            );
            outln!(
                io,
                "║                                                              ║"
            );
            outln!(
                io,
                "║  Asset encryption key already exists at:                     ║"
            );
            outln!(io, "║  {:<60}║", pub_key_path);
            outln!(io, "║  {:<60}║", "");
            // Report whether rotation is necessary to move off X25519.
            let algorithm = parse_key_metadata(enc_key_md_contents.as_deref())
                .and_then(|md_json| encryption_algorithm_from_metadata(&md_json));
            let rotation_status: &[&str] = match algorithm {
                Ok(crypt::EncryptionAlgorithm::X25519) => &[
                    "ROTATION NECESSARY: Your key uses X25519, which is",
                    "deprecated. Rotating will upgrade you to P-384.",
                    "",
                    "Afterwards, run /asset-crypt-migrate to migrate existing",
                    "assets. See the .redact and .redact_logs options to clear",
                    "revision history.",
                ],
                Ok(crypt::EncryptionAlgorithm::EcdhP384) => {
                    &["Rotation is optional: your key already uses P-384."]
                }
                Err(_) => &[
                    "Could not determine your key's algorithm, so it's unknown",
                    "whether rotation is necessary to upgrade to P-384.",
                ],
            };
            for line in rotation_status {
                outln!(io, "║  {:<60}║", line);
            }
            outln!(
                io,
                "║                                                              ║"
            );
            outln!(
                io,
                "║  You will be prompted to confirm key rotation.               ║"
            );
            outln!(
                io,
                "║                                                              ║"
            );
            outln!(
                io,
                "║  Key rotation will:                                          ║"
            );
            outln!(
                io,
                "║   • Generate new encryption and signing keys                 ║"
            );
            outln!(
                io,
                "║   • Set the new keys as your default                         ║"
            );
            outln!(
                io,
                "║   • Keep old keys available to decrypt/verify previously     ║"
            );
            outln!(
                io,
                "║     encrypted assets                                         ║"
            );
            outln!(
                io,
                "║                                                              ║"
            );
            outln!(
                io,
                "╚══════════════════════════════════════════════════════════════╝"
            );
            outln!(io);

            let answer = match io
                .query(&crate::io::Query::confirm("Type 'yes' to rotate keys"))
                .into_option()
            {
                Some(answer) => answer,
                None => {
                    return Err(CryptSetupError::Abort);
                }
            };

            if answer != "yes" {
                return Err(CryptSetupError::Abort);
            }
            rotation_accepted = true;

            if let Some(enc_key_md_contents_bin) = enc_key_md_contents {
                let enc_key_md_contents =
                    String::from_utf8_lossy(&enc_key_md_contents_bin).to_string();
                // Try to parse existing key metadata to inform user
                if let Ok(enc_key_md_json) =
                    serde_json::from_str::<serde_json::Value>(&enc_key_md_contents)
                    && let Some(old_key_id) = enc_key_md_json.get("key_id").and_then(|v| v.as_str())
                {
                    outln!(io, "Existing encryption key ID: {}", old_key_id);
                    let _ = crate::asset_async_writer::asset_metadata_set_key(
                        &api_client,
                        &format!(".keys/enc_{old_key_id}.key"),
                        "rotated_at",
                        Some(serde_json::json!(ts.clone())),
                    )
                    .await;
                    let _ = crate::asset_async_writer::asset_metadata_set_key(
                        &api_client,
                        &format!("/{username}/.keys/enc_{old_key_id}.pub"),
                        "rotated_at",
                        Some(serde_json::json!(ts.clone())),
                    )
                    .await;
                }
            }
        }
        Err(e) => {
            match e {
                GetAssetError::AccessDenied => {
                    return Err(CryptSetupError::ServerAbort("access denied".to_string()));
                }
                GetAssetError::BadName => {
                    // Continue with key generation
                }
                GetAssetError::DataFetchFailed(e) => {
                    return Err(CryptSetupError::ServerAbort(format!(
                        "Failed to fetch asset data: {}",
                        e
                    )));
                }
            }
        }
    };
    // Checking existence of own verification key is considered safe and
    // therefore unrestricted.
    match get_only_asset_metadata(asset_blob_cache, &api_client, ".keys/sign.key", true, None).await
    {
        Ok((sign_key_md_contents, _sign_key_entry)) => {
            outln!(io, "Asset sign key `.keys/sign.key` already exists.");
            if !rotation_accepted {
                let answer = io
                    .query(&crate::io::Query::confirm("Type 'yes' to rotate keys"))
                    .into_option();
                if answer.as_deref() != Some("yes") {
                    return Err(CryptSetupError::Abort);
                }
            }

            if let Some(sign_key_md_contents_bin) = sign_key_md_contents {
                let sign_key_md_contents =
                    String::from_utf8_lossy(&sign_key_md_contents_bin).to_string();
                // Try to parse existing key metadata to inform user
                if let Ok(sign_key_md_json) =
                    serde_json::from_str::<serde_json::Value>(&sign_key_md_contents)
                    && let Some(old_key_id) =
                        sign_key_md_json.get("key_id").and_then(|v| v.as_str())
                {
                    outln!(io, "Existing sign key ID: {}", old_key_id);
                    let _ = crate::asset_async_writer::asset_metadata_set_key(
                        &api_client,
                        &format!(".keys/sign_{old_key_id}.key"),
                        "rotated_at",
                        Some(serde_json::json!(ts.clone())),
                    )
                    .await;
                    let _ = crate::asset_async_writer::asset_metadata_set_key(
                        &api_client,
                        &format!("/{username}/.keys/sign_{old_key_id}.pub"),
                        "rotated_at",
                        Some(serde_json::json!(ts.clone())),
                    )
                    .await;
                }
            }
        }
        Err(e) => {
            match e {
                GetAssetError::AccessDenied => {
                    return Err(CryptSetupError::ServerAbort("access denied".to_string()));
                }
                GetAssetError::BadName => {
                    // Continue with key generation
                }
                GetAssetError::DataFetchFailed(e) => {
                    return Err(CryptSetupError::ServerAbort(format!(
                        "Failed to fetch asset data: {}",
                        e
                    )));
                }
            }
        }
    };

    //
    // Generate new key and confirm `key_id` does not conflict with an existing
    // one. Cardinality is 2**32 so it's unlikely but with enough rotation
    // attempts it's possible.
    //
    use crate::api::types::asset::{AssetGetArg, AssetGetError};

    let (keys, enc_key_id, sign_key_id) = loop {
        // Generate keys
        let keys = crate::crypt::generate_key_bundle();
        let (enc_key_id, sign_key_id) = keys.key_ids_hex();
        match api_client
            .asset_get(AssetGetArg {
                name: format!(".keys/enc_{enc_key_id}.key"),
            })
            .await
        {
            Ok(_res) => {
                // conflict, try again
                continue;
            }
            Err(e) => {
                match e {
                    RequestError::Route(AssetGetError::BadName) => {
                        // no conflict
                    }
                    _ => {
                        errorln!(io, "{}", e);
                        return Err(CryptSetupError::Other(format!("{}", e)));
                    }
                }
            }
        };
        match api_client
            .asset_get(AssetGetArg {
                name: format!(".keys/sign_{sign_key_id}.key"),
            })
            .await
        {
            Ok(_res) => {
                // conflict, try again
                continue;
            }
            Err(e) => match e {
                RequestError::Route(AssetGetError::BadName) => {
                    break (keys, enc_key_id, sign_key_id);
                }
                _ => {
                    errorln!(io, "{}", e);
                    return Err(CryptSetupError::Other(format!("{}", e)));
                }
            },
        };
    };

    //
    // Query user for password to protect keys
    //
    outln!(io);
    outln!(
        io,
        "╔══════════════════════════════════════════════════════════════╗"
    );
    outln!(
        io,
        "║           CHOOSE A KEY ENCRYPTION PASSWORD                   ║"
    );
    outln!(
        io,
        "╠══════════════════════════════════════════════════════════════╣"
    );
    outln!(
        io,
        "║                                                              ║"
    );
    outln!(
        io,
        "║  💡 Tips for a strong password:                              ║"
    );
    outln!(
        io,
        "║                                                              ║"
    );
    outln!(
        io,
        "║   • Use 4-6 random words (easier to remember!)               ║"
    );
    outln!(
        io,
        "║   • DON'T reuse your account password                        ║"
    );
    outln!(
        io,
        "║   • Make it unique to this key                               ║"
    );
    outln!(
        io,
        "║                                                              ║"
    );
    outln!(
        io,
        "║  Example: \"person woman man camera TV\"                       ║"
    );
    outln!(
        io,
        "║                                                              ║"
    );
    outln!(
        io,
        "╚══════════════════════════════════════════════════════════════╝"
    );
    outln!(io);
    let password = if let Some(password) = io
        .query(&crate::io::Query::secret_line(
            "Enter password to protection keys:",
        ))
        .into_option()
    {
        if password.is_empty() {
            errorln!(io, "password cannot be empty");
            return Err(CryptSetupError::InvalidPassword);
        }
        let password_verify = io
            .query(&crate::io::Query::secret_line("Verify password:"))
            .into_option();
        if password_verify.as_deref() != Some(&password) {
            errorln!(io, "passwords do not match");
            return Err(CryptSetupError::PasswordMismatch);
        }
        password.into_bytes()
    } else {
        errorln!(io, "password input cancelled");
        return Err(CryptSetupError::Abort);
    };

    //
    // Generate recovery code and create recovery-encrypted keys
    //
    let (recovery_code, recovery_encrypted_keys) =
        crate::crypt::create_recovery_encrypted_keys(&keys).map_err(|e| {
            CryptSetupError::Other(format!("Failed to create recovery keys: {}", e))
        })?;

    //
    // Put keys into asset store.
    // Each key (enc/dec & signing) has a public and private component.
    // Moreover, we store both a named version (with key ID) and a
    // canonical version (without key ID) for convenient look ups.
    //
    let enc_pub_bytes = keys.encryption_public.to_bytes();
    let sign_pub_bytes = keys.verifying_key.to_bytes();
    let encrypted_encryption_bundle = keys.export_encryption_secret_protected(&password).unwrap();
    let encrypted_signing_bundle = keys.export_signing_key_protected(&password).unwrap();

    use crate::api::types::asset::{AssetPutArg, PutConflictPolicy};
    async fn put_crypt_asset(
        io: &Io,
        api_client: &HaiClient,
        name: String,
        data: &[u8],
    ) -> Result<(), CryptSetupError> {
        match api_client
            .asset_put(AssetPutArg {
                name,
                data: data.to_vec(),
                conflict_policy: PutConflictPolicy::Override,
            })
            .await
        {
            Ok(_) => Ok(()),
            Err(e) => {
                errorln!(io, "failed to put: {}", e);
                Err(CryptSetupError::ServerAbort(format!("{}", e)))
            }
        }
    }

    put_crypt_asset(
        io,
        &api_client,
        format!("/{username}/.keys/enc_{enc_key_id}.pub"),
        &enc_pub_bytes,
    )
    .await?;
    put_crypt_asset(
        io,
        &api_client,
        format!("/{username}/.keys/sign_{sign_key_id}.pub"),
        &sign_pub_bytes,
    )
    .await?;

    // FUTURE: Convert this to an asset-copy
    put_crypt_asset(
        io,
        &api_client,
        format!("/{username}/.keys/enc.pub"),
        &enc_pub_bytes,
    )
    .await?;
    put_crypt_asset(
        io,
        &api_client,
        format!("/{username}/.keys/sign.pub"),
        &sign_pub_bytes,
    )
    .await?;

    put_crypt_asset(
        io,
        &api_client,
        format!(".keys/enc_{enc_key_id}.key"),
        &encrypted_encryption_bundle.to_bytes(),
    )
    .await?;
    put_crypt_asset(
        io,
        &api_client,
        format!(".keys/sign_{sign_key_id}.key"),
        &encrypted_signing_bundle.to_bytes(),
    )
    .await?;

    //
    // Store recovery-encrypted keys
    // Format: one base64-encoded RecoveryEncryptedKeys per line
    // This file can accumulate multiple recovery entries if keys are rotated
    // but user wants to keep same recovery code (future enhancement)
    //
    let recovery_file_contents = format!(
        "# Recovery keys for enc_key_id={} sign_key_id={}\n# Created: {}\n# DO NOT SHARE THIS FILE - Store your recovery code securely offline\n{}\n",
        enc_key_id,
        sign_key_id,
        ts,
        recovery_encrypted_keys.encode()
    );

    put_crypt_asset(
        io,
        &api_client,
        format!(".keys/enc_{enc_key_id}.recovery"),
        recovery_file_contents.as_bytes(),
    )
    .await?;

    use crate::api::types::asset::AssetMetadataPutArg;
    async fn put_crypt_asset_metadata(
        io: &Io,
        api_client: &HaiClient,
        name: String,
        md_contents: String,
    ) -> Result<(), CryptSetupError> {
        match api_client
            .asset_metadata_put(AssetMetadataPutArg {
                name,
                data: md_contents,
                conflict_policy: PutConflictPolicy::Override,
            })
            .await
        {
            Ok(_) => Ok(()),
            Err(e) => {
                errorln!(io, "failed to metadata/put: {}", e);
                Err(CryptSetupError::ServerAbort(format!("{}", e)))
            }
        }
    }

    //
    // Set metadata for each key asset.
    //
    let enc_pub_md = serde_json::json!({
        "created_at": ts,
        "algorithm": keys.encryption_public.algorithm().as_str(),
        "key_id": enc_key_id,
    })
    .to_string();

    put_crypt_asset_metadata(
        io,
        &api_client,
        format!("/{username}/.keys/enc.pub"),
        enc_pub_md.clone(),
    )
    .await?;
    put_crypt_asset_metadata(
        io,
        &api_client,
        format!("/{username}/.keys/enc_{enc_key_id}.pub"),
        enc_pub_md,
    )
    .await?;

    let sign_pub_md = serde_json::json!({
        "created_at": ts,
        "algorithm": keys.verifying_key.algorithm().as_str(),
        "key_id": sign_key_id,
    })
    .to_string();
    put_crypt_asset_metadata(
        io,
        &api_client,
        format!("/{username}/.keys/sign.pub"),
        sign_pub_md.clone(),
    )
    .await?;
    put_crypt_asset_metadata(
        io,
        &api_client,
        format!("/{username}/.keys/sign_{sign_key_id}.pub"),
        sign_pub_md,
    )
    .await?;

    let enc_key_md = serde_json::json!({
        "created_at": ts,
        "algorithm": keys.encryption_public.algorithm().as_str(),
        "kdf": "argon2id",
        "key_id": enc_key_id,
    })
    .to_string();
    put_crypt_asset_metadata(
        io,
        &api_client,
        format!(".keys/enc_{enc_key_id}.key"),
        enc_key_md,
    )
    .await?;

    let sign_key_md = serde_json::json!({
        "created_at": ts,
        "algorithm": keys.verifying_key.algorithm().as_str(),
        "kdf": "argon2id",
        "key_id": sign_key_id,
    })
    .to_string();
    put_crypt_asset_metadata(
        io,
        &api_client,
        format!(".keys/sign_{sign_key_id}.key"),
        sign_key_md,
    )
    .await?;

    //
    // Set metadata for recovery file
    //
    let recovery_md = serde_json::json!({
        "created_at": ts,
        "enc_algorithm": keys.encryption_public.algorithm().as_str(),
        "enc_key_id": enc_key_id,
        "sign_algorithm": keys.verifying_key.algorithm().as_str(),
        "sign_key_id": sign_key_id,
        "kdf": "argon2id",
        "type": "recovery",
    })
    .to_string();
    put_crypt_asset_metadata(
        io,
        &api_client,
        format!(".keys/enc_{enc_key_id}.recovery"),
        recovery_md,
    )
    .await?;

    Ok((enc_key_id, sign_key_id, recovery_code.to_hex_grouped()))
}

// --

#[derive(Clone, Debug)]
/// Container for a user's public encryption key.
///
/// # When to Use
/// * To encrypt an AES symmetric key for a user.
pub struct EncryptKeyInfo {
    pub enc_key: crypt::EncryptionPublicKey,

    /// The ID of the encryption key, which can be used for look up in their
    /// private asset filesystem tree.
    pub enc_key_id: String,

    pub recipient: KeyRecipient,
}

impl EncryptKeyInfo {
    #[allow(dead_code)]
    pub fn recipient_key_id(&self) -> String {
        self.recipient.recipient_key_id(&self.enc_key_id)
    }

    pub fn recipient_key_id_parts(&self) -> RecipientKeyIdParts {
        RecipientKeyIdParts {
            recipient: self.recipient.clone(),
            key_id: self.enc_key_id.clone(),
            key_type: KeyType::Encryption,
        }
    }
}

#[derive(Clone, Debug)]
/// Container for a user's public verifying key.
pub struct VerifyingKeyInfo {
    #[allow(dead_code)]
    pub verify_key: crypt::SigningPublicKey,

    /// The ID of the signing key, which can be used for look up in their
    /// private asset filesystem tree.
    pub verify_key_id: String,

    pub recipient: KeyRecipient,
}

impl VerifyingKeyInfo {
    #[allow(dead_code)]
    pub fn recipient_key_id(&self) -> String {
        self.recipient.recipient_key_id(&self.verify_key_id)
    }

    pub fn recipient_key_id_parts(&self) -> RecipientKeyIdParts {
        RecipientKeyIdParts {
            recipient: self.recipient.clone(),
            key_id: self.verify_key_id.clone(),
            key_type: KeyType::Signing,
        }
    }
}

#[derive(Clone, Debug)]
/// Container for the information that gets stored as an object in the
/// `encrypted.keys` field of an encrypted asset's metadata.
pub struct RecipientKeyInfo {
    /// The ID of the encryption key, which can be used for look up in their
    /// private asset filesystem tree.
    pub enc_key_id: String,

    /// The AES key, encrypted with the recipient's public encryption key.
    pub enc_aes_key_hex: String,

    pub recipient: KeyRecipient,
}

impl RecipientKeyInfo {
    pub fn recipient_key_id(&self) -> String {
        self.recipient.recipient_key_id(&self.enc_key_id)
    }

    pub fn recipient_key_id_parts(&self) -> RecipientKeyIdParts {
        RecipientKeyIdParts {
            recipient: self.recipient.clone(),
            key_id: self.enc_key_id.clone(),
            key_type: KeyType::Encryption,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum KeyRecipient {
    User(String), // username
}

impl KeyRecipient {
    pub fn recipient_key_id(&self, key_id: &str) -> String {
        format!("{}{}", self.recipient_key_id_prefix(), key_id)
    }

    pub fn recipient_key_id_prefix(&self) -> String {
        match self {
            KeyRecipient::User(username) => format!("u:{}:", username),
        }
    }
}

impl std::fmt::Display for KeyRecipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyRecipient::User(username) => write!(f, "user {}", username),
        }
    }
}

#[derive(Clone, Debug)]
pub enum KeyType {
    Encryption,
    Signing,
}

#[derive(Clone, Debug)]
/// Container for the information that gets stored as a string in the
/// `encrypted.keys[].recipient_key_id` field of an encrypted asset's metadata.
pub struct RecipientKeyIdParts {
    pub recipient: KeyRecipient,
    pub key_id: String,
    pub key_type: KeyType,
}

impl RecipientKeyIdParts {
    pub fn recipient_key_id(&self) -> String {
        format!(
            "{}{}:{}",
            self.recipient.recipient_key_id_prefix(),
            match self.key_type {
                KeyType::Encryption => "enc",
                KeyType::Signing => "sign",
            },
            self.key_id,
        )
    }
}

/// Retrieve the user's asset encryption key.
///
/// # Arguments
/// * `asset_blob_cache` - An instance of AssetBlobCache for caching assets.
/// * `api_client` - An instance of HaiClient to interact with the API.
/// * `recipient` - The recipient for whom to retrieve the encryption key.
/// * `key_id` - Optional key ID to specify a particular encryption key.
///
pub async fn get_encryption_key(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    recipient: &KeyRecipient,
    key_id: Option<&str>,
) -> Result<Option<EncryptKeyInfo>, String> {
    let (key_path, username) = match recipient {
        KeyRecipient::User(username) => {
            if let Some(key_id) = key_id {
                (format!("/{username}/.keys/enc_{key_id}.pub"), username)
            } else {
                (format!("/{username}/.keys/enc.pub"), username)
            }
        }
    };

    // Safe to cache only if name includes key ID. Otherwise, it could change
    // on key rotation.
    match get_key(
        asset_blob_cache.clone(),
        api_client,
        &key_path,
        key_id.is_some(),
    )
    .await
    {
        Ok((key_contents, key_id, md_json, _entry)) => {
            let recipient_pub = parse_encryption_public_key(&key_contents, &md_json)?;
            if recipient_pub.key_id_hex() == key_id {
                Ok(Some(EncryptKeyInfo {
                    enc_key: recipient_pub,
                    enc_key_id: key_id,
                    recipient: KeyRecipient::User(username.to_string()),
                }))
            } else {
                Err("key ID mismatch".to_string())
            }
        }
        Err(e) => match e {
            GetKeyError::NoKey => Ok(None),
            GetKeyError::BrokenKey => Err("key broken/invalid".to_string()),
            GetKeyError::DataFetchFailed(failure) => Err(format!("key fetch failed: {}", failure)),
        },
    }
}

/// Retrieve the user's signing verification key.
///
/// # Arguments
/// * `asset_blob_cache` - An instance of AssetBlobCache for caching assets.
/// * `api_client` - An instance of HaiClient to interact with the API.
/// * `recipient` - The recipient for whom to retrieve the signing key.
/// * `key_id` - Optional key ID to specify a particular signing key.
///
pub async fn get_verifying_key(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    recipient: &KeyRecipient,
    key_id: Option<&str>,
) -> Result<Option<VerifyingKeyInfo>, String> {
    let (key_path, username) = match recipient {
        KeyRecipient::User(username) => {
            if let Some(key_id) = key_id {
                (format!("/{username}/.keys/sign_{key_id}.pub"), username)
            } else {
                (format!("/{username}/.keys/sign.pub"), username)
            }
        }
    };
    // Safe to cache only if name includes key ID. Otherwise, it could change
    // on key rotation.
    match get_key(
        asset_blob_cache.clone(),
        api_client,
        &key_path,
        key_id.is_some(),
    )
    .await
    {
        Ok((key_contents, key_id, md_json, _entry)) => {
            let verifying_key = parse_verifying_key(&key_contents, &md_json)?;
            if verifying_key.key_id_hex() == key_id {
                Ok(Some(VerifyingKeyInfo {
                    verify_key: verifying_key,
                    verify_key_id: key_id,
                    recipient: KeyRecipient::User(username.to_string()),
                }))
            } else {
                Err("key ID mismatch".to_string())
            }
        }
        Err(e) => match e {
            GetKeyError::NoKey => Ok(None),
            GetKeyError::BrokenKey => Err("key broken/invalid".to_string()),
            GetKeyError::DataFetchFailed(failure) => Err(format!("key fetch failed: {}", failure)),
        },
    }
}

#[derive(Clone, Debug)]
/// Container for both a user's public encryption key and per-file AES key used
/// to encrypt a specific asset.
pub struct UnlockedAssetKeyMaterial {
    pub enc_key_info: EncryptKeyInfo,
    pub sym_key_info: SymmetricKeyInfo,
}

#[derive(Clone, Debug)]
/// Container for a user's public encryption key and encrypted AES key. It's
/// assumed that this is for a user whose private key is unavailable but whose
/// an asset recipient and needs representation in the asset metadata.
pub struct LockedAssetKeyMaterial {
    pub enc_key_id: String,
    pub enc_aes_key: String,
    pub recipient: KeyRecipient,
}

impl LockedAssetKeyMaterial {
    /// Create from an EncryptKeyInfo by encrypting the given AES key.
    pub fn new(enc_key_info: EncryptKeyInfo, aes_key: &crypt::AesKey) -> Result<Self, String> {
        let enc_aes_key_hex = hex::encode(
            enc_key_info
                .enc_key
                .wrap_aes_key(aes_key)
                .map_err(|e| format!("Failed to encrypt AES key: {}", e))?,
        );
        Ok(Self {
            enc_key_id: enc_key_info.enc_key_id.clone(),
            enc_aes_key: enc_aes_key_hex,
            recipient: enc_key_info.recipient.clone(),
        })
    }

    /// Parse from a metadata key entry.
    pub fn from_metadata_entry(entry: &serde_json::Value) -> Result<Self, String> {
        let recipient_key_id = entry
            .get("recipient_key_id")
            .and_then(|v| v.as_str())
            .ok_or("Missing recipient_key_id")?;
        let enc_aes_key_hex = entry
            .get("encrypted_key")
            .and_then(|v| v.as_str())
            .ok_or("Missing encrypted_key")?
            .to_string();

        // Parse recipient_key_id format: "u:username:key_id"
        let (recipient, enc_key_id) = parse_recipient_key_id(recipient_key_id)?;

        Ok(Self {
            enc_key_id,
            enc_aes_key: enc_aes_key_hex,
            recipient,
        })
    }

    /// Convert to RecipientKeyInfo for metadata serialization.
    pub fn to_recipient_key_info(&self) -> RecipientKeyInfo {
        RecipientKeyInfo {
            enc_key_id: self.enc_key_id.clone(),
            enc_aes_key_hex: self.enc_aes_key.clone(),
            recipient: self.recipient.clone(),
        }
    }
}

/// Parse "u:username:key_id" format into (KeyRecipient, key_id)
fn parse_recipient_key_id(s: &str) -> Result<(KeyRecipient, String), String> {
    if let Some(rest) = s.strip_prefix("u:") {
        let parts: Vec<&str> = rest.splitn(2, ':').collect();
        if parts.len() == 2 {
            return Ok((
                KeyRecipient::User(parts[0].to_string()),
                parts[1].to_string(),
            ));
        }
    }
    Err(format!("Invalid recipient_key_id format: {}", s))
}

#[derive(Clone, Debug)]
/// Container for both the writer's AKM and all other AKMs for recipients
/// whose private keys are unavailable. This is used to represent the full set
/// AKM information stored in the asset metadata for encrypted assets.
pub struct AssetKeyMaterial {
    pub unlocked_akm: UnlockedAssetKeyMaterial,
    pub locked_akms: Vec<LockedAssetKeyMaterial>,
    /// AES keys that were replaced, newest first. See `PreviousAesKey`.
    pub previous: Vec<PreviousAesKey>,
}

#[derive(Clone, Debug)]
/// An AES key that no longer encrypts new content, stored in
/// `encrypted.previous[]` of an asset's metadata.
///
/// Contents and metadata can't be updated atomically, and older revisions
/// (including all prior entries of a log) aren't re-encrypted. This keeps that
/// content readable using the latest metadata. Its presence also marks that the
/// asset has revisions that use an older key.
pub struct PreviousAesKey {
    /// None if it couldn't be unwrapped by the current user.
    pub aes_key: Option<crypt::AesKey>,
    /// Copies of the AES key for every recipient (including current user).
    pub locked_akms: Vec<LockedAssetKeyMaterial>,
}

impl AssetKeyMaterial {
    /// Create new shared key material for multiple recipients.
    /// The writer's EncryptKeyInfo comes first; they get the unlocked AKM.
    pub fn new_for_recipients(
        writer_enc_key: EncryptKeyInfo,
        other_enc_keys: &[EncryptKeyInfo],
    ) -> Result<Self, String> {
        // Generate fresh AES key
        let aes_key = crypt::generate_aes_key();

        // Create writer's unlocked AKM
        let enc_aes_key = hex::encode(
            writer_enc_key
                .enc_key
                .wrap_aes_key(&aes_key)
                .map_err(|e| format!("Failed to encrypt AES key for writer: {}", e))?,
        );
        let writer_akm = UnlockedAssetKeyMaterial {
            enc_key_info: writer_enc_key,
            sym_key_info: SymmetricKeyInfo {
                aes_key: aes_key.clone(),
                enc_aes_key,
            },
        };

        // Create locked AKMs for other recipients
        let other_recipients = other_enc_keys
            .iter()
            .map(|enc_key| LockedAssetKeyMaterial::new(enc_key.clone(), &aes_key))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            unlocked_akm: writer_akm,
            locked_akms: other_recipients,
            previous: Vec::new(),
        })
    }

    /// Replace the AES key with a new one.
    ///
    /// Only the given keys can unwrap the new AES key. The replaced AES key is
    /// kept in `previous`, also wrapped with only the given keys.
    pub fn rotate(
        &self,
        writer_enc_key: EncryptKeyInfo,
        other_enc_keys: &[EncryptKeyInfo],
    ) -> Result<Self, String> {
        let mut rotated = Self::new_for_recipients(writer_enc_key.clone(), other_enc_keys)?;
        let replaced_aes_keys = std::iter::once(Some(&self.unlocked_akm.sym_key_info.aes_key))
            .chain(self.previous.iter().map(|prev| prev.aes_key.as_ref()));
        for aes_key in replaced_aes_keys {
            let aes_key = aes_key.ok_or("cannot unwrap a previous AES key")?;
            let locked_akms = std::iter::once(&writer_enc_key)
                .chain(other_enc_keys)
                .map(|enc_key| LockedAssetKeyMaterial::new(enc_key.clone(), aes_key))
                .collect::<Result<Vec<_>, _>>()?;
            rotated.previous.push(PreviousAesKey {
                aes_key: Some(aes_key.clone()),
                locked_akms,
            });
        }
        Ok(rotated)
    }

    /// Decrypt contents, falling back to previous AES keys.
    pub fn decrypt(&self, contents: &[u8]) -> Result<Vec<u8>, crypt::CryptoError> {
        self.decrypt_with_current_key(contents).or_else(|e| {
            self.previous
                .iter()
                .filter_map(|prev| prev.aes_key.as_ref())
                .find_map(|aes_key| decrypt_asset_with_aes_key(aes_key, contents).ok())
                .ok_or(e)
        })
    }

    /// Decrypt contents. Fails if a previous AES key was used.
    pub fn decrypt_with_current_key(&self, contents: &[u8]) -> Result<Vec<u8>, crypt::CryptoError> {
        decrypt_asset_with_aes_key(&self.unlocked_akm.sym_key_info.aes_key, contents)
    }

    /// Add a new recipient to this shared key material.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the (recipient, key_id) was added, `Ok(false)` if the
    /// (recipient, key_id) already exists.
    pub fn add_recipient(&mut self, enc_key_info: EncryptKeyInfo) -> Result<bool, String> {
        for locked in &self.locked_akms {
            if locked.recipient == enc_key_info.recipient
                && locked.enc_key_id == enc_key_info.enc_key_id
            {
                return Ok(false);
            }
        }
        // Without the previous keys, the recipient couldn't read older revisions.
        for prev in &mut self.previous {
            if let Some(aes_key) = &prev.aes_key {
                prev.locked_akms
                    .push(LockedAssetKeyMaterial::new(enc_key_info.clone(), aes_key)?);
            }
        }
        let locked =
            LockedAssetKeyMaterial::new(enc_key_info, &self.unlocked_akm.sym_key_info.aes_key)?;
        self.locked_akms.push(locked);
        Ok(true)
    }

    /// Remove a recipient from this shared key material.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if at least one entry for recipient (multiple key_ids
    /// possible) was removed. `Ok(false)` if there were no entries for that
    /// recipient.
    pub fn remove_recipient(&mut self, recipient: &KeyRecipient) -> Result<bool, String> {
        let before_len = self.locked_akms.len();
        self.locked_akms
            .retain(|locked| &locked.recipient != recipient);
        for prev in &mut self.previous {
            prev.locked_akms
                .retain(|locked| &locked.recipient != recipient);
        }
        Ok(before_len != self.locked_akms.len())
    }

    /// Get all recipient key infos for metadata serialization.
    pub fn all_recipient_key_infos(&self) -> Vec<RecipientKeyInfo> {
        let mut infos = vec![RecipientKeyInfo {
            enc_key_id: self.unlocked_akm.enc_key_info.enc_key_id.clone(),
            enc_aes_key_hex: self.unlocked_akm.sym_key_info.enc_aes_key.clone(),
            recipient: self.unlocked_akm.enc_key_info.recipient.clone(),
        }];
        infos.extend(self.locked_akms.iter().map(|l| l.to_recipient_key_info()));
        infos
    }

    /// Generate the `encrypted` metadata section.
    pub fn to_encrypted_metadata_json(&self) -> serde_json::Value {
        fn to_json(mut infos: Vec<RecipientKeyInfo>) -> serde_json::Value {
            // Sort for stability
            infos.sort_by(|a, b| a.recipient_key_id().cmp(&b.recipient_key_id()));
            let keys: Vec<serde_json::Value> = infos
                .iter()
                .map(recipient_key_info_to_key_entry_json)
                .collect();
            serde_json::json!({
                "algorithm": "AES-GCM",
                "keys": keys
            })
        }

        let mut encrypted = to_json(self.all_recipient_key_infos());
        if !self.previous.is_empty() {
            encrypted["previous"] = self
                .previous
                .iter()
                .map(|prev| {
                    to_json(
                        prev.locked_akms
                            .iter()
                            .map(|locked| locked.to_recipient_key_info())
                            .collect(),
                    )
                })
                .collect();
        }
        encrypted
    }

    /// Reconstruct from metadata, unlocking only the current user's key.
    pub fn from_metadata_json(
        md_json: &serde_json::Value,
        current_recipient: &KeyRecipient,
        sym_key_info: SymmetricKeyInfo,
        current_enc_key_info: EncryptKeyInfo,
    ) -> Result<Self, String> {
        let enc_keys = md_json
            .get("encrypted")
            .and_then(|e| e.get("keys"))
            .and_then(|k| k.as_array())
            .ok_or("No encrypted.keys array")?;

        let current_prefix = current_recipient.recipient_key_id_prefix();
        let mut other_recipients = Vec::new();

        for entry in enc_keys {
            let recipient_key_id = entry
                .get("recipient_key_id")
                .and_then(|v| v.as_str())
                .ok_or("Missing recipient_key_id")?;

            // Skip current user's entry (we already have it unlocked)
            if recipient_key_id.starts_with(&current_prefix) {
                continue;
            }

            other_recipients.push(LockedAssetKeyMaterial::from_metadata_entry(entry)?);
        }

        Ok(Self {
            unlocked_akm: UnlockedAssetKeyMaterial {
                enc_key_info: current_enc_key_info,
                sym_key_info,
            },
            locked_akms: other_recipients,
            previous: previous_keys_from_metadata_json(md_json)?
                .into_iter()
                .map(|locked_akms| PreviousAesKey {
                    aes_key: None,
                    locked_akms,
                })
                .collect(),
        })
    }

    /// Reconstruct from metadata, unlocking only the current user's key.
    ///
    /// Previous AES keys are left locked.
    pub fn from_metadata_contents(
        md_contents: &[u8],
        current_recipient: &KeyRecipient,
        sym_key_info: SymmetricKeyInfo,
        current_enc_key_info: EncryptKeyInfo,
    ) -> Result<Self, String> {
        let md_json =
            serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(md_contents))
                .map_err(|e| format!("Failed to parse metadata: {}", e))?;
        Self::from_metadata_json(
            &md_json,
            current_recipient,
            sym_key_info,
            current_enc_key_info,
        )
    }

    pub fn get_locked_akms_from_metadata_json(
        md_json: &serde_json::Value,
    ) -> Result<Option<Vec<LockedAssetKeyMaterial>>, String> {
        let Ok(enc_keys) = md_json
            .get("encrypted")
            .and_then(|e| e.get("keys"))
            .and_then(|k| k.as_array())
            .ok_or("No encrypted.keys array")
        else {
            return Ok(None);
        };
        let mut recipients = Vec::new();
        for entry in enc_keys {
            recipients.push(LockedAssetKeyMaterial::from_metadata_entry(entry)?);
        }
        Ok(Some(recipients))
    }

    pub fn get_locked_akms_from_metadata_contents(
        md_contents: &[u8],
    ) -> Result<Option<Vec<LockedAssetKeyMaterial>>, String> {
        let md_json =
            serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(md_contents))
                .map_err(|e| format!("Failed to parse metadata: {}", e))?;
        Self::get_locked_akms_from_metadata_json(&md_json)
    }
}

/// Retrieve the user's encrypted decryption key.
///
/// It's encrypted with a password.
///
/// # Arguments
/// * `asset_blob_cache` - An instance of AssetBlobCache for caching assets.
/// * `api_client` - An instance of HaiClient to interact with the API.
/// * `rec_key_id_parts` - The recipient key ID parts to identify which encryption key to retrieve.
pub async fn get_encrypted_decryption_key(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    rec_key_id_parts: &RecipientKeyIdParts,
) -> Result<Option<crypt::EncryptedEncryptionKey>, String> {
    if !matches!(rec_key_id_parts.key_type, KeyType::Encryption) {
        return Err("Invalid key type for decryption key".to_string());
    }
    let key_path = match rec_key_id_parts.recipient {
        KeyRecipient::User(_) => {
            format!(".keys/enc_{}.key", rec_key_id_parts.key_id)
        }
    };
    // Do not cache b/c key can change (name is ID-less).
    match get_key(asset_blob_cache.clone(), api_client, &key_path, false).await {
        Ok((key_contents, _key_id, md_json, _entry)) => {
            let algorithm = encryption_algorithm_from_metadata(&md_json)?;
            crypt::EncryptedEncryptionKey::from_bytes(algorithm, &key_contents)
                .map(Some)
                .map_err(|e| format!("failed to parse encryption key: {}", e))
        }
        Err(e) => match e {
            GetKeyError::NoKey => Ok(None),
            GetKeyError::BrokenKey => Err("key broken/invalid".to_string()),
            GetKeyError::DataFetchFailed(failure) => Err(format!("key fetch failed: {}", failure)),
        },
    }
}

/// Retrieve the user's encrypted signing key.
///
/// It's encrypted with a password.
///
/// # Arguments
/// * `asset_blob_cache` - An instance of AssetBlobCache for caching assets.
/// * `api_client` - An instance of HaiClient to interact with the API.
/// * `rec_key_id_parts` - The recipient key ID parts to identify which encryption key to retrieve.
pub async fn get_encrypted_signing_key(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    rec_key_id_parts: &RecipientKeyIdParts,
) -> Result<Option<crypt::EncryptedSigningKey>, String> {
    if !matches!(rec_key_id_parts.key_type, KeyType::Signing) {
        return Err("Invalid key type for signing key".to_string());
    }
    let key_path = match rec_key_id_parts.recipient {
        KeyRecipient::User(_) => {
            format!(".keys/sign_{}.key", rec_key_id_parts.key_id)
        }
    };
    // Do not cache b/c key can change (name is ID-less).
    match get_key(asset_blob_cache.clone(), api_client, &key_path, false).await {
        Ok((key_contents, _key_id, md_json, _entry)) => {
            let algorithm = signing_algorithm_from_metadata(&md_json)?;
            crypt::EncryptedSigningKey::from_bytes(algorithm, &key_contents)
                .map(Some)
                .map_err(|e| format!("failed to parse signing key: {}", e))
        }
        Err(e) => match e {
            GetKeyError::NoKey => Ok(None),
            GetKeyError::BrokenKey => Err("key broken/invalid".to_string()),
            GetKeyError::DataFetchFailed(failure) => Err(format!("key fetch failed: {}", failure)),
        },
    }
}

/// Read the algorithm of an encryption key from its metadata.
fn encryption_algorithm_from_metadata(
    md_json: &serde_json::Value,
) -> Result<crypt::EncryptionAlgorithm, String> {
    let name = md_json
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or("encryption key metadata missing `algorithm`")?;
    crypt::EncryptionAlgorithm::from_name(name)
        .ok_or_else(|| format!("unsupported encryption key algorithm: {}", name))
}

/// Read the algorithm of a signing key from its metadata.
fn signing_algorithm_from_metadata(
    md_json: &serde_json::Value,
) -> Result<crypt::SigningAlgorithm, String> {
    let name = md_json
        .get("algorithm")
        .and_then(|v| v.as_str())
        .ok_or("signing key metadata missing `algorithm`")?;
    crypt::SigningAlgorithm::from_name(name)
        .ok_or_else(|| format!("unsupported signing key algorithm: {}", name))
}

/// Parse the raw metadata contents of a key asset.
fn parse_key_metadata(md_contents: Option<&[u8]>) -> Result<serde_json::Value, String> {
    let md_contents = md_contents.ok_or("key has no metadata")?;
    serde_json::from_slice(md_contents).map_err(|e| format!("failed to parse key metadata: {}", e))
}

/// Parse a public encryption key according to its metadata's `algorithm`.
fn parse_encryption_public_key(
    key_contents: &[u8],
    md_json: &serde_json::Value,
) -> Result<crypt::EncryptionPublicKey, String> {
    let algorithm = encryption_algorithm_from_metadata(md_json)?;
    crypt::EncryptionPublicKey::from_bytes(algorithm, key_contents)
        .map_err(|e| format!("invalid {} public key: {}", algorithm.as_str(), e))
}

/// Parse a public verifying key according to its metadata's `algorithm`.
fn parse_verifying_key(
    key_contents: &[u8],
    md_json: &serde_json::Value,
) -> Result<crypt::SigningPublicKey, String> {
    let algorithm = signing_algorithm_from_metadata(md_json)?;
    crypt::SigningPublicKey::from_bytes(algorithm, key_contents)
        .map_err(|e| format!("invalid {} public key: {}", algorithm.as_str(), e))
}

pub enum GetKeyError {
    NoKey,
    BrokenKey,
    DataFetchFailed(DataFetchFailure),
}

/// Retrieve a user's key.
///
/// # Arguments
/// * `asset_blob_cache` - An instance of AssetBlobCache for caching assets.
/// * `api_client` - An instance of HaiClient to interact with the API.
/// * `key_path` - Asset name of the key.
/// * `use_cache` - Whether a cached entry may be used. Only set for public
///   keys whose name includes the key ID, since their contents don't change.
///
/// # Returns
/// A Result containing an Option with a tuple of key data, key ID, metadata JSON,
/// and AssetEntry on success, or a GetKeyError on failure.
///
pub async fn get_key(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    key_path: &str,
    use_cache: bool,
) -> Result<(Vec<u8>, String, serde_json::Value, AssetEntry), GetKeyError> {
    let res = if use_cache {
        asset_reader::get_asset_and_metadata_using_cache(
            asset_blob_cache,
            api_client,
            key_path,
            true,
            None,
        )
        .await
    } else {
        asset_reader::get_asset_and_metadata(asset_blob_cache, api_client, key_path, true, None)
            .await
    };
    match res {
        Ok((data_contents, Some(md_contents), entry)) => {
            // The key may belong to another user, so don't trust its metadata
            // to be well-formed.
            let md_json = serde_json::from_slice::<serde_json::Value>(&md_contents)
                .map_err(|_| GetKeyError::BrokenKey)?;
            if let Some(key_id) = md_json.get("key_id")
                && let Some(key_id) = key_id.as_str()
            {
                Ok((data_contents, key_id.to_string(), md_json, entry))
            } else {
                Err(GetKeyError::BrokenKey)
            }
        }
        // The keyfile exists but has no metadata, therefore it's broken.
        Ok((_data_contents, None, _entry)) => Err(GetKeyError::BrokenKey),
        Err(e) => match e {
            GetAssetError::AccessDenied => Err(GetKeyError::NoKey),
            GetAssetError::BadName => Err(GetKeyError::NoKey),
            GetAssetError::DataFetchFailed(failure) => Err(GetKeyError::DataFetchFailed(failure)),
        },
    }
}

/// Parse `encrypted.previous[]`: the recipients' copies of each replaced AES key.
pub fn previous_keys_from_metadata_json(
    md_json: &serde_json::Value,
) -> Result<Vec<Vec<LockedAssetKeyMaterial>>, String> {
    let Some(previous) = md_json.get("encrypted").and_then(|e| e.get("previous")) else {
        return Ok(Vec::new());
    };
    previous
        .as_array()
        .ok_or("encrypted.previous is not an array")?
        .iter()
        .map(|prev| {
            prev.get("keys")
                .and_then(|keys| keys.as_array())
                .ok_or("encrypted.previous entry has no keys")?
                .iter()
                .map(LockedAssetKeyMaterial::from_metadata_entry)
                .collect()
        })
        .collect()
}

pub fn recipient_key_info_to_key_entry_json(info: &RecipientKeyInfo) -> serde_json::Value {
    serde_json::json!({
        "encrypted_key": info.enc_aes_key_hex,
        "recipient_key_id": info.recipient_key_id(),
    })
}

/// Set the encryption metadata of a new asset.
pub async fn put_asset_encryption_metadata(
    api_client: &HaiClient,
    asset_name: &str,
    akm_info: &AssetKeyMaterial,
) -> Result<AssetEntry, String> {
    let akm_info = AssetKeyMaterial {
        // New asset has no previous keys
        previous: Vec::new(),
        ..akm_info.clone()
    };
    let md_contents = serde_json::json!({
        "encrypted": akm_info.to_encrypted_metadata_json()
    })
    .to_string();
    use crate::api::types::asset::{AssetMetadataPutArg, PutConflictPolicy};
    match api_client
        .asset_metadata_put(AssetMetadataPutArg {
            name: asset_name.to_string(),
            data: md_contents,
            conflict_policy: PutConflictPolicy::Override,
        })
        .await
    {
        Ok(put_res) => Ok(put_res.entry),
        Err(e) => Err(format!("Server abort: {}", e)),
    }
}

/// Parse the encryption information from the asset metadata, if it exists.
///
/// # Arguments
/// * `metadata` - The raw bytes of the asset metadata to parse.
/// * `recipient` - The recipient to match against the available keys.
pub fn parse_metadata_for_encryption_info(
    metadata: &[u8],
    recipient: Option<&KeyRecipient>,
) -> Result<RecipientKeyInfo, MetadataEncryptionInfoParseError> {
    // Quick exit if there's no recipient since it will never match a key.
    let Some(recipient) = recipient else {
        return Err(MetadataEncryptionInfoParseError::NoRecipient);
    };
    let md_json =
        serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(metadata).to_string())
            .map_err(|_| MetadataEncryptionInfoParseError::Unencrypted)?;
    let Some(enc_info) = md_json.get("encrypted") else {
        return Err(MetadataEncryptionInfoParseError::Unencrypted);
    };
    let enc_keys = enc_info
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or(MetadataEncryptionInfoParseError::Unencrypted)?;

    let recipient_entry = enc_keys.iter().find_map(|enc_key| {
        let recipient_key_id = enc_key.get("recipient_key_id")?.as_str()?;
        let enc_key_id = recipient_key_id.strip_prefix(&recipient.recipient_key_id_prefix())?;
        let enc_aes_key_hex = enc_key.get("encrypted_key")?.as_str()?;
        Some((enc_key_id.to_string(), enc_aes_key_hex.to_string()))
    });
    let Some((enc_key_id, enc_aes_key_hex)) = recipient_entry else {
        return Err(MetadataEncryptionInfoParseError::RecipientMissing);
    };

    Ok(RecipientKeyInfo {
        enc_key_id,
        enc_aes_key_hex,
        recipient: recipient.clone(),
    })
}

pub enum MetadataEncryptionInfoParseError {
    NoRecipient,
    Unencrypted,
    RecipientMissing,
}

pub fn decrypt_asset_with_aes_key(
    aes_key: &crypt::AesKey,
    contents: &[u8],
) -> Result<Vec<u8>, crypt::CryptoError> {
    crypt::decrypt_content(&crypt::EncryptedContent::from_bytes(contents)?, aes_key)
}

pub fn encrypt_asset_with_aes_key(aes_key: &crypt::AesKey, contents: &[u8]) -> Vec<u8> {
    crypt::encrypt_content(contents, aes_key)
        .expect("unexpected failure to encrypt content")
        .to_bytes()
}

#[derive(Debug)]
pub enum AssetKeyMaterialDecryptionError {
    NoDecryptionKey,
    DecryptionKeyError(String),
    PasswordCancelled,
    /// Bad password is most likely.
    EncryptionKeyDecryptionError(String),
    /// None of the available AES keys decrypt the contents.
    ContentDecryptionFailed,
}

impl ::std::fmt::Display for AssetKeyMaterialDecryptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssetKeyMaterialDecryptionError::NoDecryptionKey => {
                write!(f, "no decryption key found for given key ID")
            }
            AssetKeyMaterialDecryptionError::DecryptionKeyError(e) => {
                write!(f, "failed to get decryption key: {}", e)
            }
            AssetKeyMaterialDecryptionError::PasswordCancelled => {
                write!(f, "password input cancelled")
            }
            AssetKeyMaterialDecryptionError::EncryptionKeyDecryptionError(e) => {
                write!(f, "failed to decrypt encryption key (bad password?): {}", e)
            }
            AssetKeyMaterialDecryptionError::ContentDecryptionFailed => {
                write!(f, "contents don't match any available key")
            }
        }
    }
}

#[derive(Clone, Debug)]
/// Container for per-file AES symmetric key information.
///
/// Holds the AES key for a specific file along with its encrypted form.
///
/// # When to Use
///
/// - **You have the decrypted AES key**: Already decrypted from storage or received it
/// - **File operations**: Encrypting or decrypting a specific file's content
/// - **No recipient needed**: Not sending to anyone, just working with the file locally
pub struct SymmetricKeyInfo {
    /// The decrypted AES-256 key for encrypting/decrypting this file
    pub aes_key: crypt::AesKey,

    /// The encrypted form of the AES key (hex-encoded) for storage (typically
    /// in metadata)
    pub enc_aes_key: String,
}

pub async fn get_symmetric_key_ez(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    rec_key_info: &RecipientKeyInfo,
) -> Result<SymmetricKeyInfo, AssetKeyMaterialDecryptionError> {
    let mut asset_keyring_locked = asset_keyring.lock().await;
    // If input i/o isn't supported and key isn't already unlocked, give up
    // early.
    if io.is_input_noop()
        && !asset_keyring_locked
            .can_unlock_decrypt_key(
                asset_blob_cache.clone(),
                api_client,
                &rec_key_info.recipient_key_id_parts(),
            )
            .await
    {
        return Err(AssetKeyMaterialDecryptionError::PasswordCancelled);
    }
    let secret = match asset_keyring_locked
        .get_or_unlock_decrypt_key_with_prompt(
            io,
            asset_blob_cache,
            api_client,
            &rec_key_info.recipient_key_id_parts(),
        )
        .await
    {
        Ok(secret) => secret,
        Err(e) => {
            return Err(AssetKeyMaterialDecryptionError::DecryptionKeyError(
                e.to_string(),
            ));
        }
    };
    let aes_key = hex::decode(&rec_key_info.enc_aes_key_hex)
        .map_err(|_| crypt::CryptoError::InvalidFormat)
        .and_then(|wrapped| secret.unwrap_aes_key(&wrapped))
        .map_err(|e| {
            AssetKeyMaterialDecryptionError::DecryptionKeyError(format!(
                "cannot unwrap AES key: {}",
                e
            ))
        })?;
    Ok(SymmetricKeyInfo {
        aes_key,
        enc_aes_key: rec_key_info.enc_aes_key_hex.to_string(),
    })
}

// --

/// Decrypt using the keys in `md_contents`: the current AES key and (if not
/// successful) previous ones.
///
/// # Arguments
///
/// - `try_decrypt` must fail if given the wrong key. AES-GCM guarantees this
///   except for empty contents, for which any key works.
///
/// Returns None if the metadata doesn't specify encryption.
async fn decrypt_with_metadata<T: Send>(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<&KeyRecipient>,
    md_contents: &[u8],
    try_decrypt: &mut (impl FnMut(&crypt::AesKey) -> Result<T, crypt::CryptoError> + Send),
) -> Result<Option<T>, AssetKeyMaterialDecryptionError> {
    //
    // Try current key
    //
    let current = match parse_metadata_for_encryption_info(md_contents, recipient) {
        Ok(rec_key_info) => rec_key_info,
        Err(MetadataEncryptionInfoParseError::NoRecipient)
        | Err(MetadataEncryptionInfoParseError::Unencrypted) => return Ok(None),
        Err(MetadataEncryptionInfoParseError::RecipientMissing) => {
            return Err(AssetKeyMaterialDecryptionError::NoDecryptionKey);
        }
    };
    let sym_key_info = get_symmetric_key_ez(
        io,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client,
        &current,
    )
    .await?;
    if let Ok(decrypted) = try_decrypt(&sym_key_info.aes_key) {
        return Ok(Some(decrypted));
    }

    //
    // Try previous keys
    //
    let previous = serde_json::from_slice::<serde_json::Value>(md_contents)
        .ok()
        .and_then(|md_json| previous_keys_from_metadata_json(&md_json).ok())
        .unwrap_or_default();
    for locked in previous
        .iter()
        .filter_map(|keys| keys.iter().find(|l| l.recipient == current.recipient))
    {
        let sym_key_info = get_symmetric_key_ez(
            io,
            asset_blob_cache.clone(),
            asset_keyring.clone(),
            api_client,
            &locked.to_recipient_key_info(),
        )
        .await?;
        if let Ok(decrypted) = try_decrypt(&sym_key_info.aes_key) {
            return Ok(Some(decrypted));
        }
    }
    Err(AssetKeyMaterialDecryptionError::ContentDecryptionFailed)
}

/// Whether contents plausibly start with the header of encrypted contents.
/// Never true for text.
pub fn has_encrypted_header(contents: &[u8]) -> bool {
    contents
        .get(12..16)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
        .is_some_and(|chunk_size| (1024..=64 * 1024 * 1024).contains(&chunk_size))
}

/// Decrypt the contents of a specific revision of an asset.
///
/// A revision's own metadata isn't always enough since contents and metadata
/// are written separately:
///
/// - A new asset's first revision has no metadata yet, but is encrypted.
/// - The user may have been granted access after the revision was created,
///   which is common for shared asset-logs.
/// - A writer may have used an AES key that was being replaced.
///
/// So if `use_latest_md_as_fallback` is set, the latest metadata is also
/// tried. It has the current AES key and any that it replaced.
///
/// Returns None if the contents aren't encrypted.
pub async fn decrypt_revision<T: Send>(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<&KeyRecipient>,
    asset_name: &str,
    has_encrypted_header: bool,
    md_contents: Option<&[u8]>,
    use_latest_md_as_fallback: bool,
    mut try_decrypt: impl FnMut(&crypt::AesKey) -> Result<T, crypt::CryptoError> + Send,
) -> Result<Option<T>, AssetKeyMaterialDecryptionError> {
    use AssetKeyMaterialDecryptionError::{ContentDecryptionFailed, NoDecryptionKey};

    let res = match md_contents {
        Some(md_contents) => {
            decrypt_with_metadata(
                io,
                asset_blob_cache.clone(),
                asset_keyring.clone(),
                api_client,
                recipient,
                md_contents,
                &mut try_decrypt,
            )
            .await
        }
        None => Ok(None),
    };
    let try_latest = use_latest_md_as_fallback
        && match &res {
            Ok(Some(_)) => false,
            Ok(None) => recipient.is_some() && has_encrypted_header,
            Err(NoDecryptionKey | ContentDecryptionFailed) => true,
            Err(_) => false,
        };
    if !try_latest {
        return res;
    }
    let Ok((Some(latest_md_contents), _)) = asset_reader::get_only_asset_metadata(
        asset_blob_cache.clone(),
        api_client,
        asset_name,
        true,
        None,
    )
    .await
    else {
        return res;
    };
    match decrypt_with_metadata(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        &latest_md_contents,
        &mut try_decrypt,
    )
    .await
    {
        Ok(Some(decrypted)) => Ok(Some(decrypted)),
        // If `res` is Ok(None), the contents are unencrypted after all.
        Ok(None) | Err(NoDecryptionKey | ContentDecryptionFailed) => res,
        Err(e) => Err(e),
    }
}

/// Decrypt the contents of the latest revision of an asset.
pub async fn maybe_decrypt_asset_contents(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<&KeyRecipient>,
    asset_contents: &[u8],
    md_contents: Option<&[u8]>,
) -> Result<Vec<u8>, AssetKeyMaterialDecryptionError> {
    let Some(md_contents) = md_contents else {
        return Ok(asset_contents.to_vec());
    };
    decrypt_with_metadata(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        md_contents,
        &mut |aes_key: &crypt::AesKey| decrypt_asset_with_aes_key(aes_key, asset_contents),
    )
    .await
    .map(|decrypted| decrypted.unwrap_or_else(|| asset_contents.to_vec()))
}

/// Use this to decrypt older revisions of an asset, especially log assets.
///
/// See `decrypt_revision`.
pub async fn maybe_decrypt_asset_contents_with_latest_md_fallback(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    recipient: Option<&KeyRecipient>,
    asset_name: &str,
    asset_contents: &[u8],
    md_contents: Option<&[u8]>,
    use_latest_md_as_fallback: bool,
) -> Result<Vec<u8>, AssetKeyMaterialDecryptionError> {
    decrypt_revision(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        asset_name,
        has_encrypted_header(asset_contents),
        md_contents,
        use_latest_md_as_fallback,
        |aes_key: &crypt::AesKey| decrypt_asset_with_aes_key(aes_key, asset_contents),
    )
    .await
    .map(|decrypted| decrypted.unwrap_or_else(|| asset_contents.to_vec()))
}

// --

pub enum CryptRecoverError {
    ServerAbort(String),
    Other(String),
}

impl ::std::fmt::Display for CryptRecoverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptRecoverError::ServerAbort(e) => write!(f, "server abort: {}", e),
            CryptRecoverError::Other(e) => write!(f, "error: {}", e),
        }
    }
}

/// Recover keys using a recovery code.
///
/// # Arguments
/// * `asset_blob_cache` - The asset blob cache.
/// * `api_client` - An instance of the HaiClient to interact with the API.
/// * `username` - The username for whom the keys are being recovered.
/// * `enc_key_id` - The encryption key ID to recover.
/// * `recovery_code_str` - The recovery code provided by the user.
/// * `new_password` - The new password to protect the recovered keys.
///
/// # Returns
/// A Result containing the KeyBundle on success, or a CryptSetupError on failure.
///
pub async fn asset_crypt_recover(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: HaiClient,
    username: &str,
    enc_key_id: &str,
    recovery_code_str: &str,
    new_password: &[u8],
) -> Result<crate::crypt::KeyBundle, CryptRecoverError> {
    use crate::asset_reader::{self, GetAssetError};
    use crate::crypt::{RecoveryCode, parse_recovery_file};

    // Parse the recovery code
    let recovery_code = RecoveryCode::from_hex(recovery_code_str)
        .map_err(|e| CryptRecoverError::Other(format!("Invalid recovery code format: {}", e)))?;

    // Fetch the recovery file with metadata
    let recovery_file_name = format!(".keys/enc_{enc_key_id}.recovery");
    let (recovery_data, sign_key_id) = match asset_reader::get_asset_and_metadata(
        asset_blob_cache.clone(),
        &api_client,
        &recovery_file_name,
        true,
        None,
    )
    .await
    {
        Ok((data, Some(md_bytes), _entry)) => {
            let md_str = String::from_utf8_lossy(&md_bytes).to_string();
            let md_json: serde_json::Value = serde_json::from_str(&md_str).map_err(|e| {
                CryptRecoverError::Other(format!("Failed to parse recovery metadata: {}", e))
            })?;
            let sign_key_id = md_json
                .get("sign_key_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| {
                    CryptRecoverError::Other("Recovery metadata missing sign_key_id".to_string())
                })?;
            (data, sign_key_id)
        }
        Ok((_, None, _)) => {
            return Err(CryptRecoverError::Other(
                "Recovery file has no metadata".to_string(),
            ));
        }
        Err(e) => match e {
            GetAssetError::AccessDenied => {
                return Err(CryptRecoverError::Other(format!(
                    "Access denied: {}",
                    recovery_file_name
                )));
            }
            GetAssetError::BadName => {
                return Err(CryptRecoverError::Other(format!(
                    "Recovery file not found: {}",
                    recovery_file_name
                )));
            }
            GetAssetError::DataFetchFailed(failure) => {
                return Err(CryptRecoverError::ServerAbort(format!(
                    "Failed to fetch recovery file: {}",
                    failure
                )));
            }
        },
    };

    // Fetch encryption public key
    let enc_pub_name = format!("/{username}/.keys/enc_{enc_key_id}.pub");
    let (enc_pub_data, enc_pub_md) = match asset_reader::get_asset_and_metadata(
        asset_blob_cache.clone(),
        &api_client,
        &enc_pub_name,
        true,
        None,
    )
    .await
    {
        Ok((data, md_contents, _entry)) => (data, md_contents),
        Err(e) => match e {
            GetAssetError::AccessDenied => {
                return Err(CryptRecoverError::Other(format!(
                    "Access denied: {}",
                    enc_pub_name
                )));
            }
            GetAssetError::BadName => {
                return Err(CryptRecoverError::Other(format!(
                    "Encryption public key not found: {}",
                    enc_pub_name
                )));
            }
            GetAssetError::DataFetchFailed(failure) => {
                return Err(CryptRecoverError::ServerAbort(format!(
                    "Failed to fetch encryption public key: {}",
                    failure
                )));
            }
        },
    };

    let encryption_public = parse_key_metadata(enc_pub_md.as_deref())
        .and_then(|md_json| parse_encryption_public_key(&enc_pub_data, &md_json))
        .map_err(|e| CryptRecoverError::Other(format!("Invalid encryption public key: {}", e)))?;

    // Fetch signing public key
    let sign_pub_name = format!("/{username}/.keys/sign_{sign_key_id}.pub");
    let (sign_pub_data, sign_pub_md) = match asset_reader::get_asset_and_metadata(
        asset_blob_cache.clone(),
        &api_client,
        &sign_pub_name,
        true,
        None,
    )
    .await
    {
        Ok((data, md_contents, _entry)) => (data, md_contents),
        Err(e) => match e {
            GetAssetError::AccessDenied => {
                return Err(CryptRecoverError::Other(format!(
                    "Access denied: {}",
                    sign_pub_name
                )));
            }
            GetAssetError::BadName => {
                return Err(CryptRecoverError::Other(format!(
                    "Signing public key not found: {}",
                    sign_pub_name
                )));
            }
            GetAssetError::DataFetchFailed(failure) => {
                return Err(CryptRecoverError::ServerAbort(format!(
                    "Failed to fetch signing public key: {}",
                    failure
                )));
            }
        },
    };

    let verifying_key = parse_key_metadata(sign_pub_md.as_deref())
        .and_then(|md_json| parse_verifying_key(&sign_pub_data, &md_json))
        .map_err(|e| CryptRecoverError::Other(format!("Invalid verifying key: {}", e)))?;

    let recovery_contents = String::from_utf8_lossy(&recovery_data).to_string();
    let recovery_entries = parse_recovery_file(&recovery_contents)
        .map_err(|e| CryptRecoverError::Other(format!("Failed to parse recovery file: {}", e)))?;

    if recovery_entries.is_empty() {
        return Err(CryptRecoverError::Other(
            "Recovery file contains no valid entries".to_string(),
        ));
    }

    // Try to decrypt with the recovery code
    let (bundle, _idx) = crate::crypt::try_recover_from_list(
        &recovery_entries,
        &recovery_code,
        &encryption_public,
        &verifying_key,
    )
    .map_err(|_| {
        CryptRecoverError::Other("Recovery code did not match any stored recovery keys".to_string())
    })?;

    // Re-encrypt with new password and update stored keys
    let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let encrypted_encryption_bundle = bundle
        .export_encryption_secret_protected(new_password)
        .map_err(|e| CryptRecoverError::Other(format!("Failed to encrypt key: {}", e)))?;
    let encrypted_signing_bundle = bundle
        .export_signing_key_protected(new_password)
        .map_err(|e| CryptRecoverError::Other(format!("Failed to encrypt key: {}", e)))?;

    use crate::api::types::asset::{AssetPutArg, PutConflictPolicy};

    // Update the password-protected keys
    api_client
        .asset_put(AssetPutArg {
            name: format!(".keys/enc_{enc_key_id}.key"),
            data: encrypted_encryption_bundle.to_bytes(),
            conflict_policy: PutConflictPolicy::Override,
        })
        .await
        .map_err(|e| CryptRecoverError::ServerAbort(format!("Failed to store key: {}", e)))?;

    api_client
        .asset_put(AssetPutArg {
            name: format!(".keys/sign_{sign_key_id}.key"),
            data: encrypted_signing_bundle.to_bytes(),
            conflict_policy: PutConflictPolicy::Override,
        })
        .await
        .map_err(|e| CryptRecoverError::ServerAbort(format!("Failed to store key: {}", e)))?;

    // Update metadata to note recovery was used
    let _ = crate::asset_async_writer::asset_metadata_set_key(
        &api_client,
        &format!(".keys/enc_{enc_key_id}.key"),
        "recovered_at",
        Some(serde_json::json!(ts.clone())),
    )
    .await;

    let _ = crate::asset_async_writer::asset_metadata_set_key(
        &api_client,
        &format!(".keys/sign_{sign_key_id}.key"),
        "recovered_at",
        Some(serde_json::json!(ts)),
    )
    .await;

    Ok(bundle)
}

// --

#[derive(Debug)]
pub enum AkmSelectionError {
    Abort(String),
}

impl std::error::Error for AkmSelectionError {}

impl ::std::fmt::Display for AkmSelectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AkmSelectionError::Abort(e) => write!(f, "abort: {}", e),
        }
    }
}

#[derive(Debug)]
pub enum NewAssetAkmPolicy {
    /// Do not encrypt
    Unencrypted,
    /// Encrypt if key setup, otherwise skip.
    PreferEncrypt,
    /// Error if key unavailable
    RequireEncrypt,
}

pub fn new_asset_akm_policy_by_asset_name(asset_name: &str) -> NewAssetAkmPolicy {
    if asset_name.starts_with("vault/") || asset_name.starts_with("/s/") {
        NewAssetAkmPolicy::RequireEncrypt
    } else if asset_name.starts_with("/") || asset_name.starts_with(".keys/") {
        // Do not encrypt keys because they are already encrypted and have
        // their own key management.
        NewAssetAkmPolicy::Unencrypted
    } else {
        NewAssetAkmPolicy::PreferEncrypt
    }
}

pub async fn extract_akm_from_metadata(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: HaiClient,
    recipient: Option<&KeyRecipient>,
    md_contents: Option<&[u8]>,
) -> Result<Option<AssetKeyMaterial>, AkmSelectionError> {
    let Some(recipient) = recipient else {
        return Ok(None);
    };
    if let Some(md_contents) = md_contents
        && let Ok(rec_key_info) = parse_metadata_for_encryption_info(md_contents, Some(recipient))
    {
        let sym_key_info = get_symmetric_key_ez(
            io,
            asset_blob_cache.clone(),
            asset_keyring.clone(),
            &api_client,
            &rec_key_info,
        )
        .await
        .map_err(|e| AkmSelectionError::Abort(format!("{}", e)))?;

        let enc_key_info = get_encryption_key(
            asset_blob_cache.clone(),
            &api_client,
            recipient,
            Some(&rec_key_info.enc_key_id),
        )
        .await
        .map_err(|e| AkmSelectionError::Abort(e))?
        .ok_or_else(|| {
            AkmSelectionError::Abort(format!(
                "encryption key {} not found",
                rec_key_info.enc_key_id
            ))
        })?;

        let mut akm = AssetKeyMaterial::from_metadata_contents(
            md_contents,
            recipient,
            sym_key_info,
            enc_key_info,
        )
        .map_err(|e| AkmSelectionError::Abort(e))?;
        for prev in &mut akm.previous {
            // Not fatal: only needed for contents that use this key.
            if let Some(locked) = prev.locked_akms.iter().find(|l| &l.recipient == recipient) {
                prev.aes_key = get_symmetric_key_ez(
                    io,
                    asset_blob_cache.clone(),
                    asset_keyring.clone(),
                    &api_client,
                    &locked.to_recipient_key_info(),
                )
                .await
                .ok()
                .map(|sym_key_info| sym_key_info.aes_key);
            }
        }

        Ok(Some(akm))
    } else {
        Ok(None)
    }
}

/// Logic differs depending on whether `new_asset_akm_policy` is set. If None,
/// assumption is that asset already exists (even if without `md_contents`), so
/// a lack of encryption info returns no Akm for continuity.
///
/// If `new_asset_akm_policy` is set, the returned Akm will follow the selected
/// policy and it's up to the caller to decide what to do: new asset -> follow
/// the policy; existing asset -> maintain.
///
/// # Arguments
/// - `additional_recipients`: Optional additional recipients to include in the
///   AKM for new assets. This is ignored for existing assets.
pub async fn choose_akm_for_asset(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: HaiClient,
    recipient: Option<&KeyRecipient>,
    additional_recipients_if_new: &[KeyRecipient],
    md_contents: Option<&[u8]>,
    new_asset_akm_policy: Option<NewAssetAkmPolicy>,
) -> Result<Option<AssetKeyMaterial>, AkmSelectionError> {
    let Some(recipient) = recipient else {
        return Ok(None);
    };

    // Case 1: Existing encrypted asset: reconstruct AssetKeyMaterial
    let akm = extract_akm_from_metadata(
        io,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client.clone(),
        Some(recipient),
        md_contents,
    )
    .await?;
    if akm.is_some() {
        return Ok(akm);
    }

    let Some(new_asset_akm_policy) = new_asset_akm_policy else {
        // Since `new_asset_akm_policy` is not set, we assume the asset already
        // exists and did not have encryption info.
        return Ok(None);
    };

    // Case 2: New asset: Defer to policy
    if matches!(
        new_asset_akm_policy,
        NewAssetAkmPolicy::PreferEncrypt | NewAssetAkmPolicy::RequireEncrypt
    ) {
        let enc_key_info =
            get_encryption_key(asset_blob_cache.clone(), &api_client, recipient, None)
                .await
                .map_err(|e| AkmSelectionError::Abort(e))?;
        let enc_key_info = if let Some(enc_key_info) = enc_key_info {
            enc_key_info
        } else {
            if matches!(new_asset_akm_policy, NewAssetAkmPolicy::PreferEncrypt) {
                return Ok(None);
            } else {
                return Err(AkmSelectionError::Abort(
                    "no encryption key found; generate one with /asset-crypt-setup".to_string(),
                ));
            }
        };

        // Fetch additional recipients' keys
        let mut other_enc_keys = Vec::new();
        for additional_recipient in additional_recipients_if_new {
            let add_enc_key_info = get_encryption_key(
                asset_blob_cache.clone(),
                &api_client,
                additional_recipient,
                None,
            )
            .await
            .map_err(|e| AkmSelectionError::Abort(e))?
            .ok_or_else(|| {
                AkmSelectionError::Abort(format!(
                    "encryption key not found for {}",
                    additional_recipient
                ))
            })?;
            other_enc_keys.push(add_enc_key_info);
        }

        let akm = AssetKeyMaterial::new_for_recipients(enc_key_info, &other_enc_keys)
            .map_err(|e| AkmSelectionError::Abort(e))?;

        Ok(Some(akm))
    } else {
        Ok(None)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
enum AssetRef {
    Path(String),
    /// <path>:<attachment>
    PathWithAttachment(String, String),
    /// :<entry_id>
    EntryId(String),
    /// :<entry_id>:<attachment>
    EntryIdWithAttachment(String, String),
    /// :<entry_id>/<subpath>
    EntryIdWithSubpath(String, String),
}

impl AssetRef {
    fn parse(asset_name: &str) -> AssetRef {
        if asset_name.starts_with(':') {
            // EntryIdWithAttachment must be checked before EntryIdWithSubpath
            // because an attachment can contain path segments (slashes).
            if let Some((entry_id, attachment)) = asset_name[1..].split_once(':') {
                AssetRef::EntryIdWithAttachment(entry_id.to_string(), attachment.to_string())
            } else if let Some((entry_id, subpath)) = asset_name[1..].split_once('/') {
                AssetRef::EntryIdWithSubpath(entry_id.to_string(), subpath.to_string())
            } else if let Some((entry_id, attachment)) = asset_name[1..].split_once(':') {
                AssetRef::EntryIdWithAttachment(entry_id.to_string(), attachment.to_string())
            } else {
                AssetRef::EntryId(asset_name[1..].to_string())
            }
        } else if let Some((path, attachment)) = asset_name.split_once(':') {
            AssetRef::PathWithAttachment(path.to_string(), attachment.to_string())
        } else {
            AssetRef::Path(asset_name.to_string())
        }
    }
}

pub async fn choose_akm_for_asset_by_name(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: HaiClient,
    recipient: Option<&KeyRecipient>,
    asset_name: &str,
    force_generate_akm_if_new: bool,
) -> Result<Option<AssetKeyMaterial>, AkmSelectionError> {
    // Complexity is introduced because `asset_name` as a path is necessary to
    // determine the encryption policy for new assets, but `asset_name` may
    // take non-pure-path forms which require conversion.
    //
    // Possible `asset_name` types:
    // 1. <path>
    // 2. <path>:<attachment>
    //    - akm derived from <path>
    // 3. :<entry_id>
    //    - while this will resolve to cases #1 & #2, since it's just an
    //      entry_id, it's only logical that it already exists, so the akm is
    //      re-used from the md.
    // 4. :<entry_id>:<attachment>
    //    - re-use akm from metadata of entry_id
    // 5. :<entry_id>/<subpath>
    //    - if this doesn't exist, we need to check the parent entry_id which
    //      falls into case #1 or #2.

    // First check the trivial case: asset already exists so use current akm
    // specified in md.
    let (md_contents, new_asset_akm_policy, asset_name_for_akm_policy) =
        match asset_reader::get_only_asset_metadata(
            asset_blob_cache.clone(),
            &api_client,
            asset_name,
            true,
            None,
        )
        .await
        {
            Ok(res) => (res.0, None, Some(res.1.name)),
            Err(e) => match e {
                GetAssetError::AccessDenied => {
                    return Err(AkmSelectionError::Abort(format!(
                        "access denied: {}",
                        asset_name
                    )));
                }
                GetAssetError::BadName => {
                    let asset_ref = AssetRef::parse(asset_name);
                    match asset_ref {
                        AssetRef::Path(_) => {
                            // If it was a plain path, then we fallback to the default policy based on the path.
                            let new_asset_akm_policy = if force_generate_akm_if_new {
                                NewAssetAkmPolicy::RequireEncrypt
                            } else {
                                new_asset_akm_policy_by_asset_name(asset_name)
                            };
                            (
                                None,
                                Some(new_asset_akm_policy),
                                Some(asset_name.to_string()),
                            )
                        }
                        AssetRef::PathWithAttachment(parent_asset_name, attachment_name) => {
                            // Fallback to the encryption policy for the attachment parent
                            match asset_reader::get_only_asset_metadata(
                                asset_blob_cache.clone(),
                                &api_client,
                                &parent_asset_name,
                                false,
                                None,
                            )
                            .await
                            {
                                Ok(res) => {
                                    // Force usage of parent's akm info
                                    (
                                        res.0,
                                        None,
                                        Some(format!("{}:{}", res.1.name, attachment_name)),
                                    )
                                }
                                Err(e) => {
                                    return Err(AkmSelectionError::Abort(format!(
                                        "failed to fetch asset metadata for {}: {}",
                                        parent_asset_name, e
                                    )));
                                }
                            }
                        }
                        AssetRef::EntryId(entry_id) => {
                            // If the entry_id didn't exist, then none of this can
                            // work.
                            return Err(AkmSelectionError::Abort(format!(
                                "failed to fetch asset metadata for entry_id {}: bad name",
                                entry_id
                            )));
                        }
                        AssetRef::EntryIdWithAttachment(entry_id, _) => {
                            // Fallback to the encryption policy for the attachment parent
                            match asset_reader::get_only_asset_metadata(
                                asset_blob_cache.clone(),
                                &api_client,
                                &format!(":{}", entry_id),
                                false,
                                None,
                            )
                            .await
                            {
                                Ok(res) => {
                                    // Force usage of parent's akm info
                                    (res.0, None, None)
                                }
                                Err(e) => {
                                    // If the entry_id didn't exist, then none of this can
                                    // work.
                                    return Err(AkmSelectionError::Abort(format!(
                                        "failed to fetch asset metadata for entry_id {}: {}",
                                        entry_id, e
                                    )));
                                }
                            }
                        }
                        AssetRef::EntryIdWithSubpath(folder_entry_id, subpath) => {
                            if subpath.contains(':') {
                                return Err(AkmSelectionError::Abort(format!(
                                    "invalid subpath {}: cannot reference ':' attachment",
                                    subpath
                                )));
                            }
                            // We need to look at the resolved path, but
                            // be wary that it might be masked behind an
                            // additional attachment indirection.
                            match asset_reader::get_only_asset_metadata(
                                asset_blob_cache.clone(),
                                &api_client,
                                &format!(":{}", folder_entry_id),
                                true,
                                None,
                            )
                            .await
                            {
                                Ok(folder_res) => {
                                    let fixed_point_asset_ref = AssetRef::parse(&folder_res.1.name);
                                    match fixed_point_asset_ref {
                                        AssetRef::Path(_) | AssetRef::PathWithAttachment(_, _) => {
                                            let new_asset_akm_policy = if force_generate_akm_if_new
                                            {
                                                NewAssetAkmPolicy::RequireEncrypt
                                            } else {
                                                new_asset_akm_policy_by_asset_name(
                                                    &folder_res.1.name,
                                                )
                                            };
                                            // If it's a resolved path
                                            // determine akm policy with it.
                                            // Technically, including `subpath`
                                            // would be more accurate.
                                            (
                                                None,
                                                Some(new_asset_akm_policy),
                                                Some(folder_res.1.name),
                                            )
                                        }
                                        AssetRef::EntryIdWithAttachment(_, _) => {
                                            // Since the original asset_name
                                            // was actually an attachment
                                            // reference (with indirection), we
                                            // use the parent's akm info.
                                            //
                                            // This working is dependent on the
                                            // folder having `encrypted` set in
                                            // its metadata even though it
                                            // doesn't have contents itself.
                                            (folder_res.0, None, None)
                                        }
                                        AssetRef::EntryId(_)
                                        | AssetRef::EntryIdWithSubpath(_, _) => {
                                            return Err(AkmSelectionError::Abort("unexpected case: parent entry_id resolved to another non-attachment entry_id".to_string()));
                                        }
                                    }
                                }
                                Err(e) => {
                                    return Err(AkmSelectionError::Abort(format!(
                                        "failed to fetch asset metadata for {}: {}",
                                        folder_entry_id, e
                                    )));
                                }
                            }
                        }
                    }
                }
                GetAssetError::DataFetchFailed(failure) => {
                    return Err(AkmSelectionError::Abort(format!(
                        "failed to fetch asset {}: {}",
                        asset_name, failure
                    )));
                }
            },
        };

    let additional_recipients_if_new =
        if let Some(asset_name_for_akm_policy) = asset_name_for_akm_policy {
            extract_usernames_from_shared_asset(&asset_name_for_akm_policy)
                .into_iter()
                .map(|username| KeyRecipient::User(username.to_string()))
                .filter(|r| Some(r) != recipient)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

    choose_akm_for_asset(
        io,
        asset_blob_cache,
        asset_keyring,
        api_client,
        recipient,
        &additional_recipients_if_new,
        md_contents.as_deref(),
        new_asset_akm_policy,
    )
    .await
}

fn extract_usernames_from_shared_asset(asset_name: &str) -> Vec<&str> {
    // Check if path starts with "/s/"
    if !asset_name.starts_with("/s/") {
        return Vec::new();
    }

    // Get everything after "/s/"
    let after_prefix = &asset_name[3..];

    // Get the second component (first component after "/s/")
    let second_component = after_prefix.split('/').next().unwrap_or("");

    // Split by '+' and collect non-empty parts
    second_component
        .split('+')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn extract_key_recipients_from_shared_asset_name(
    asset_name: &str,
    ignore_username: &str,
) -> Vec<KeyRecipient> {
    extract_usernames_from_shared_asset(asset_name)
        .into_iter()
        .filter(|username| username != &ignore_username)
        .map(|username| KeyRecipient::User(username.to_string()))
        .collect()
}

// --

pub enum SignMessageError {
    KeyNotFound,
    FetchFailed,
    InvalidKey,
    BadPassword,
}

/// # Returns
/// (signer_key_id, signature)
/// where `signer_key_id` is `u:<username>:<key_id>``
pub async fn sign_message(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    message: &[u8],
) -> Result<(String, Vec<u8>), SignMessageError> {
    // Fetch signing public key
    //
    // WARNING: Unlike verification, do not cache the signing key. In the rare
    // event of key rotation, we want to use the latest signing key.
    let verifying_key_asset_name = format!("/{username}/.keys/sign.pub");
    let (verifying_key_pub_data, verifying_key_md) = match asset_reader::get_asset_and_metadata(
        asset_blob_cache.clone(),
        &api_client,
        &verifying_key_asset_name,
        true,
        None,
    )
    .await
    {
        Ok((data, md_contents, _entry)) => (data, md_contents),
        Err(e) => match e {
            GetAssetError::AccessDenied => {
                return Err(SignMessageError::KeyNotFound);
            }
            GetAssetError::BadName => {
                return Err(SignMessageError::KeyNotFound);
            }
            GetAssetError::DataFetchFailed(_failure) => {
                return Err(SignMessageError::FetchFailed);
            }
        },
    };

    let verifying_key = parse_key_metadata(verifying_key_md.as_deref())
        .and_then(|md_json| parse_verifying_key(&verifying_key_pub_data, &md_json))
        .map_err(|_e| SignMessageError::InvalidKey)?;
    let signing_key_id = verifying_key.key_id_hex();

    let mut asset_keyring_locked = asset_keyring.lock().await;
    let signing_key = match asset_keyring_locked
        .get_or_unlock_signing_key_with_prompt(
            io,
            asset_blob_cache,
            api_client,
            &RecipientKeyIdParts {
                recipient: KeyRecipient::User(username.to_string()),
                key_id: signing_key_id.clone(),
                key_type: KeyType::Signing,
            },
        )
        .await
    {
        Ok(secret) => secret,
        Err(_e) => {
            return Err(SignMessageError::BadPassword);
        }
    };
    Ok((signing_key_id, signing_key.sign(message)))
}

pub enum VerifySignatureError {
    KeyNotFound,
    FetchFailed,
    InvalidKey,
}

pub async fn verify_signature(
    asset_blob_cache: Arc<AssetBlobCache>,
    api_client: &HaiClient,
    signer_key_id: &str,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<bool, VerifySignatureError> {
    // Fetch signing public key
    let (username, signing_key_id) =
        parse_signer_key_id(signer_key_id).map_err(|_e| VerifySignatureError::InvalidKey)?;
    // Cache is important due to high-frequency use cases for signature
    // verification (asset-logs). Safe to cache since name includes key ID.
    let verifying_key_asset_name = format!("/{username}/.keys/sign_{signing_key_id}.pub");
    let (verifying_key_pub_data, verifying_key_md) =
        match asset_reader::get_asset_and_metadata_using_cache(
            asset_blob_cache.clone(),
            &api_client,
            &verifying_key_asset_name,
            true,
            None,
        )
        .await
        {
            Ok((data, md_contents, _entry)) => (data, md_contents),
            Err(e) => match e {
                GetAssetError::AccessDenied => {
                    return Err(VerifySignatureError::KeyNotFound);
                }
                GetAssetError::BadName => {
                    return Err(VerifySignatureError::KeyNotFound);
                }
                GetAssetError::DataFetchFailed(_) => {
                    return Err(VerifySignatureError::FetchFailed);
                }
            },
        };

    let verifying_key = parse_key_metadata(verifying_key_md.as_deref())
        .and_then(|md_json| parse_verifying_key(&verifying_key_pub_data, &md_json))
        .map_err(|_e| VerifySignatureError::InvalidKey)?;
    Ok(verifying_key.verify(message, signature_bytes).is_ok())
}

/// Parse "u:username:key_id" format into (username, key_id)
fn parse_signer_key_id(s: &str) -> Result<(String, String), String> {
    if let Some(rest) = s.strip_prefix("u:") {
        let parts: Vec<&str> = rest.splitn(2, ':').collect();
        if parts.len() == 2 {
            return Ok((parts[0].to_string(), parts[1].to_string()));
        }
    }
    Err(format!("Invalid signer_key_id format: {}", s))
}

// --

pub enum SshKeyGenerationError {
    KeyNotFound,
    FetchFailed,
    InvalidKey,
    BadPassword,
    Other(String),
}

impl Debug for SshKeyGenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshKeyGenerationError::KeyNotFound => write!(f, "key not found"),
            SshKeyGenerationError::FetchFailed => write!(f, "failed to fetch key data"),
            SshKeyGenerationError::InvalidKey => write!(f, "invalid key data"),
            SshKeyGenerationError::BadPassword => write!(f, "bad password for key decryption"),
            SshKeyGenerationError::Other(e) => write!(f, "error: {}", e),
        }
    }
}

/// Gets signing/verifying key and formats it for use as SSH public/private
/// keys.
///
/// Uses the current key unless `key_id` is set.
///
/// # Returns
/// A tuple containing the key ID, base64 public key, and base64 private key.
pub async fn get_ssh_key(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    key_id: Option<&str>,
) -> Result<(String, String, zeroize::Zeroizing<String>), SshKeyGenerationError> {
    // Fetch signing public key
    let verifying_key_asset_name = match key_id {
        Some(key_id) => format!("/{username}/.keys/sign_{key_id}.pub"),
        None => format!("/{username}/.keys/sign.pub"),
    };
    let (verifying_key_pub_data, verifying_key_md) = match asset_reader::get_asset_and_metadata(
        asset_blob_cache.clone(),
        &api_client,
        &verifying_key_asset_name,
        true,
        None,
    )
    .await
    {
        Ok((data, md_contents, _entry)) => (data, md_contents),
        Err(e) => match e {
            GetAssetError::AccessDenied => {
                return Err(SshKeyGenerationError::KeyNotFound);
            }
            GetAssetError::BadName => {
                return Err(SshKeyGenerationError::KeyNotFound);
            }
            GetAssetError::DataFetchFailed(_) => {
                return Err(SshKeyGenerationError::FetchFailed);
            }
        },
    };

    let verifying_key = parse_key_metadata(verifying_key_md.as_deref())
        .and_then(|md_json| parse_verifying_key(&verifying_key_pub_data, &md_json))
        .map_err(|_e| SshKeyGenerationError::InvalidKey)?;
    let signing_key_id = verifying_key.key_id_hex();
    let ssh_public_key = to_ssh_authorized_key(&verifying_key, "test");

    let mut asset_keyring_locked = asset_keyring.lock().await;
    let signing_key = match asset_keyring_locked
        .get_or_unlock_signing_key_with_prompt(
            io,
            asset_blob_cache,
            api_client,
            &RecipientKeyIdParts {
                recipient: KeyRecipient::User(username.to_string()),
                key_id: signing_key_id.clone(),
                key_type: KeyType::Signing,
            },
        )
        .await
    {
        Ok(secret) => secret,
        Err(_e) => {
            return Err(SshKeyGenerationError::BadPassword);
        }
    };

    let ssh_private_key = to_openssh_private_key(&signing_key).map_err(|e| {
        SshKeyGenerationError::Other(format!(
            "Failed to convert signing key to OpenSSH format: {}",
            e
        ))
    })?;

    Ok((signing_key_id, ssh_public_key, ssh_private_key))
}

/// List a user's signing key IDs sans `current_key_id`.
///
/// Ordered by sequence ID desc (most recently modified first).
pub async fn list_other_signing_key_ids(
    api_client: &HaiClient,
    current_key_id: &str,
) -> Result<Vec<String>, String> {
    use crate::api::types::asset::{AssetEntryListArg, AssetEntryListNextArg, EntryListOrder};

    let mut res = api_client
        .asset_entry_list(AssetEntryListArg {
            prefix: Some(".keys/".to_string()),
            limit: 200,
            order: EntryListOrder::Asc,
        })
        .await
        .map_err(|e| e.to_string())?;
    let mut keys = Vec::new();
    loop {
        for entry in &res.entries {
            if let Some(key_id) = entry
                .name
                .strip_prefix(".keys/sign_")
                .and_then(|rest| rest.strip_suffix(".key"))
                && key_id != current_key_id
            {
                keys.push((entry.seq_id, key_id.to_string()));
            }
        }
        if !res.has_more {
            break;
        }
        res = api_client
            .asset_entry_list_next(AssetEntryListNextArg {
                cursor: res.cursor,
                limit: 200,
            })
            .await
            .map_err(|e| e.to_string())?;
    }
    keys.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(keys.into_iter().map(|(_, key_id)| key_id).collect())
}

/// Convert a public signing key to OpenSSH authorized_keys format.
pub fn to_ssh_authorized_key(public_key: &crypt::SigningPublicKey, comment: &str) -> String {
    // SSH wire format is a series of fields, each with a 4-byte BE length:
    // - Ed25519 (RFC 8709): key type, public key
    // - ECDSA (RFC 5656): key type, curve name, uncompressed point
    let (key_type, fields) = match public_key {
        crypt::SigningPublicKey::Ed25519(key) => ("ssh-ed25519", vec![key.as_bytes().to_vec()]),
        crypt::SigningPublicKey::EcdsaP384(key) => (
            "ecdsa-sha2-nistp384",
            vec![
                b"nistp384".to_vec(),
                key.to_encoded_point(false).as_bytes().to_vec(),
            ],
        ),
    };
    let mut blob = Vec::new();
    for field in std::iter::once(key_type.as_bytes()).chain(fields.iter().map(|f| f.as_slice())) {
        blob.extend_from_slice(&(field.len() as u32).to_be_bytes());
        blob.extend_from_slice(field);
    }
    format!("{} {} {}", key_type, STANDARD.encode(&blob), comment)
}

/// Convert a private signing key to OpenSSH format.
pub fn to_openssh_private_key(
    signing_key: &crypt::SigningSecretKey,
) -> Result<Zeroizing<String>, ssh_key::Error> {
    use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData};

    let ssh_private = match signing_key {
        crypt::SigningSecretKey::Ed25519(key) => {
            // 64-byte keypair (secret || public)
            let keypair_bytes = Zeroizing::new(key.to_keypair_bytes());
            PrivateKey::from(Ed25519Keypair::from_bytes(&keypair_bytes)?)
        }
        crypt::SigningSecretKey::EcdsaP384(key) => PrivateKey::new(
            KeypairData::Ecdsa(EcdsaKeypair::NistP384 {
                public: key.public_key().to_encoded_point(false),
                private: key.clone().into(),
            }),
            "",
        )?,
    };
    ssh_private.to_openssh(LineEnding::LF)
}

// --

#[derive(Debug)]
pub enum AkmGrantError {
    KeyNotFound,
    FetchFailed,
    MetadataUpdateFailed,
}

impl std::error::Error for AkmGrantError {}

impl std::fmt::Display for AkmGrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AkmGrantError::KeyNotFound => write!(f, "Encryption key not found"),
            AkmGrantError::FetchFailed => write!(f, "Failed to fetch encryption key"),
            AkmGrantError::MetadataUpdateFailed => write!(f, "Failed to update metadata"),
        }
    }
}

/// # Returns
///
/// - `Ok(Some(String))` if the recipient was successfully added and the
///   metadata was updated.
/// - `Ok(None)` if encryption key wasn't added either because the asset isn't
///   encrypted or the recipient was already added.
/// - `Err(AkmGrantError)` if an error occurred during the process.
pub async fn akm_grant(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    recipient: &KeyRecipient,
    md_contents: &[u8],
) -> Result<Option<String>, AkmGrantError> {
    let mut akm_info = match extract_akm_from_metadata(
        io,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client.clone(),
        Some(&KeyRecipient::User(username.to_string())),
        Some(md_contents),
    )
    .await
    {
        Ok(akm) => akm,
        Err(e) => {
            errorln!(io, "{}", e);
            return Err(AkmGrantError::FetchFailed);
        }
    };

    if let Some(akm_info) = akm_info.as_mut() {
        // If there is encryption, add new username's key
        let enc_key_info =
            match get_encryption_key(asset_blob_cache.clone(), &api_client, &recipient, None).await
            {
                Ok(Some(enc_key)) => enc_key,
                Ok(None) => {
                    return Err(AkmGrantError::KeyNotFound);
                }
                Err(_e) => {
                    return Err(AkmGrantError::FetchFailed);
                }
            };
        match akm_info.add_recipient(enc_key_info) {
            Ok(true) => {
                let contents = String::from_utf8_lossy(&md_contents);
                let mut md_json = serde_json::from_str::<serde_json::Value>(&contents)
                    .expect("failed to parse metadata");
                let encrypted_key = akm_info.to_encrypted_metadata_json();
                if let Some(obj) = md_json.as_object_mut() {
                    obj.insert("encrypted".to_string(), encrypted_key);
                    Ok(Some(serde_json::json!(md_json).to_string()))
                } else {
                    // Unexpected
                    Err(AkmGrantError::MetadataUpdateFailed)
                }
            }
            Ok(false) => {
                // If key already present, no-op, but continue to
                // set acl.
                Ok(None)
            }
            Err(_e) => Err(AkmGrantError::MetadataUpdateFailed),
        }
    } else {
        Ok(None)
    }
}

#[derive(Debug)]
pub enum AkmRevokeError {
    FetchFailed,
    MetadataUpdateFailed,
}

impl std::error::Error for AkmRevokeError {}

impl std::fmt::Display for AkmRevokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AkmRevokeError::FetchFailed => write!(f, "Failed to fetch encryption key"),
            AkmRevokeError::MetadataUpdateFailed => write!(f, "Failed to update metadata"),
        }
    }
}

/// # Returns
///
/// - `Ok(Some(String))` if the recipient was successfully removed and the
///   metadata was updated.
/// - `Ok(None)` if encryption key wasn't removed either because the asset isn't
///   encrypted or the recipient was already removed.
/// - `Err(AkmRevokeError)` if an error occurred during the process.
pub async fn akm_revoke(
    io: &Io,
    asset_blob_cache: Arc<AssetBlobCache>,
    asset_keyring: Arc<Mutex<AssetKeyring>>,
    api_client: &HaiClient,
    username: &str,
    recipient: &KeyRecipient,
    md_contents: &[u8],
) -> Result<Option<String>, AkmRevokeError> {
    let mut akm_info = match extract_akm_from_metadata(
        io,
        asset_blob_cache.clone(),
        asset_keyring.clone(),
        api_client.clone(),
        Some(&KeyRecipient::User(username.to_string())),
        Some(md_contents),
    )
    .await
    {
        Ok(akm) => akm,
        Err(e) => {
            errorln!(io, "{}", e);
            return Err(AkmRevokeError::FetchFailed);
        }
    };

    if let Some(akm_info) = akm_info.as_mut() {
        match akm_info.remove_recipient(&recipient) {
            Ok(true) => {
                let contents = String::from_utf8_lossy(&md_contents);
                let mut md_json = serde_json::from_str::<serde_json::Value>(&contents)
                    .expect("failed to parse metadata");
                let encrypted_key = akm_info.to_encrypted_metadata_json();
                if let Some(obj) = md_json.as_object_mut() {
                    obj.insert("encrypted".to_string(), encrypted_key);
                    Ok(Some(serde_json::json!(md_json).to_string()))
                } else {
                    // Unexpected
                    Err(AkmRevokeError::MetadataUpdateFailed)
                }
            }
            Ok(false) => {
                // If key already present, no-op, but continue to
                // set acl.
                Ok(None)
            }
            Err(_e) => Err(AkmRevokeError::MetadataUpdateFailed),
        }
    } else {
        Ok(None)
    }
}
