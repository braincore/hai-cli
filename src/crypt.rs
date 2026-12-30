//! This module provides cryptographic utilities including key generation,
//! encryption/decryption, and signing/verification.
//!
//! ECDH P-384 and ECDSA P-384 is now the primary scheme due to EOY 2026 belief
//! that Curve25519 is broken/weakened. See `suite_p384` for P-384 primitives
//! and `keys` for working in a scheme-agnostic fashion.
//!
//! This module implements AES-GCM for symmetric encryption. It also implements
//! X25519 for key exchange and Ed25519 for digital signatures, which are only
//! kept for existing keys. New keys are always P-384.
//!
//! It includes password-based protection for secret keys using Argon2id and
//! AES-GCM.
//!
//! It also includes recovery code functionality for key recovery.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
};
use argon2::Argon2;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

mod keys;
pub mod suite_p384;

pub use keys::{EncryptionPublicKey, EncryptionSecretKey, SigningPublicKey, SigningSecretKey};

// --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    EncryptionFailed,
    DecryptionFailed,
    InvalidFormat,
    #[allow(dead_code)]
    SignatureInvalid,
    InvalidKeyLength,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::EncryptionFailed => write!(f, "encryption failed"),
            CryptoError::DecryptionFailed => write!(f, "decryption failed"),
            CryptoError::InvalidFormat => write!(f, "invalid data format"),
            CryptoError::SignatureInvalid => write!(f, "signature verification failed"),
            CryptoError::InvalidKeyLength => write!(f, "invalid key length"),
        }
    }
}

impl std::error::Error for CryptoError {}

//
// Key Types
//

/// Defines the asymmetric encryption algorithm used for AES-key wrapping.
///
/// Stored as `algorithm` in the metadata of `enc*.pub` and `enc_*.key` assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionAlgorithm {
    /// X25519 + HKDF-SHA256 + AES-256-GCM
    X25519,
    /// Ephemeral ECDH P-384 + HKDF-SHA384 + AES-256-GCM
    EcdhP384,
}

impl EncryptionAlgorithm {
    /// Name used in key metadata.
    pub fn as_str(&self) -> &'static str {
        match self {
            EncryptionAlgorithm::X25519 => "X25519",
            EncryptionAlgorithm::EcdhP384 => suite_p384::ENCRYPTION_ALGORITHM,
        }
    }

    /// Parse the name used in key metadata. `None` if unsupported.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "X25519" => Some(EncryptionAlgorithm::X25519),
            suite_p384::ENCRYPTION_ALGORITHM => Some(EncryptionAlgorithm::EcdhP384),
            _ => None,
        }
    }
}

/// Algorithm of a signing key.
///
/// Stored as `algorithm` in the metadata of `sign*.pub` and `sign_*.key`
/// assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    Ed25519,
    /// ECDSA P-384 with SHA-384
    EcdsaP384,
}

impl SigningAlgorithm {
    /// Name used in key metadata.
    pub fn as_str(&self) -> &'static str {
        match self {
            SigningAlgorithm::Ed25519 => "Ed25519",
            SigningAlgorithm::EcdsaP384 => suite_p384::SIGNING_ALGORITHM,
        }
    }

    /// Parse the name used in key metadata. `None` if unsupported.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Ed25519" => Some(SigningAlgorithm::Ed25519),
            suite_p384::SIGNING_ALGORITHM => Some(SigningAlgorithm::EcdsaP384),
            _ => None,
        }
    }
}

/// A bundle of encryption and signing keys.
pub struct KeyBundle {
    pub encryption_secret: EncryptionSecretKey,
    pub encryption_public: EncryptionPublicKey,
    pub signing_key: SigningSecretKey,
    pub verifying_key: SigningPublicKey,
}

/// 256-bit AES key
#[derive(Clone, Debug)]
pub struct AesKey([u8; 32]);

impl AesKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 32 {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        Ok(AesKey(key))
    }
}

/// Encrypted AES key using X25519-ECDH + HKDF + AES-256-GCM.
///
/// This structure contains the components needed to decrypt an AES key that was
/// encrypted using a hybrid encryption scheme combining:
/// - **X25519** elliptic curve Diffie-Hellman for key agreement
/// - **HKDF-SHA256** for key derivation with context "aes-key-wrap"
/// - **AES-256-GCM** for authenticated encryption of the AES key
///
/// # Encryption Process
///
/// 1. Generate ephemeral X25519 keypair
/// 2. Perform ECDH: `shared_secret = ephemeral_secret * recipient_public`
/// 3. Derive encryption key: `HKDF-SHA256(shared_secret, info="aes-key-wrap")`
/// 4. Encrypt AES key with AES-256-GCM using derived key and random nonce
/// 5. Package ephemeral public key, nonce, and ciphertext for transmission
///
/// # Decryption Process
///
/// 1. Perform ECDH: `shared_secret = recipient_secret * ephemeral_public`
/// 2. Derive same encryption key using HKDF with "aes-key-wrap" context
/// 3. Decrypt ciphertext with AES-256-GCM to recover original AES key
///
/// # Security Properties
///
/// - **Forward secrecy**: Each encryption uses a fresh ephemeral key
/// - **Authenticated encryption**: AES-GCM provides confidentiality and integrity
/// - **Key derivation**: HKDF ensures proper key material expansion
///
/// # Wire Format
///
/// When serialized via `to_bytes()`:
/// ```text
/// [ephemeral_public (32 bytes)][nonce (12 bytes)][ciphertext (AES key + 16-byte auth tag)]
/// ```
/// Typical total size: 44 + key_size + 16 bytes (e.g., 92 bytes for 32-byte AES key)
///
/// # Example
///
/// ```ignore
/// // Encryption
/// let encrypted = encrypt_aes_key(&aes_key, &recipient_public)?;
/// let bytes = encrypted.to_bytes();
///
/// // Decryption
/// let encrypted = EncryptedAesKey::from_bytes(&bytes)?;
/// let aes_key = decrypt_aes_key(&encrypted, &recipient_secret)?;
/// ```
pub struct EncryptedAesKey {
    /// Ephemeral X25519 public key (32 bytes) generated during encryption.
    /// Used by recipient to derive the shared secret via ECDH.
    pub ephemeral_public: [u8; 32],

    /// AES-GCM nonce (12 bytes) - randomly generated for each encryption.
    /// Must be unique for each message encrypted with the same derived key.
    pub nonce: [u8; 12],

    /// AES-256-GCM ciphertext containing the encrypted AES key plus 16-byte
    /// authentication tag. For a 32-byte AES-256 key, this will be 48 bytes
    /// (32 + 16).
    pub ciphertext: Vec<u8>,
}

impl EncryptedAesKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 12 + self.ciphertext.len());
        out.extend_from_slice(&self.ephemeral_public);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < 44 {
            return Err(CryptoError::InvalidFormat);
        }
        let mut ephemeral_public = [0u8; 32];
        let mut nonce = [0u8; 12];
        ephemeral_public.copy_from_slice(&bytes[0..32]);
        nonce.copy_from_slice(&bytes[32..44]);
        let ciphertext = bytes[44..].to_vec();
        Ok(Self {
            ephemeral_public,
            nonce,
            ciphertext,
        })
    }
}

//
// Key Generation
//

/// Generates a complete cryptographic key bundle for a user or entity.
///
/// Creates both encryption and signing keypairs needed for secure communication:
/// - **ECDH P-384 keypair**: For ECDH key agreement and receiving encrypted AES keys
/// - **ECDSA P-384 keypair**: For creating and verifying digital signatures
///
/// # Returns
///
/// A [`KeyBundle`] containing:
/// - `encryption_secret`: ECDH P-384 private key (keep secret!)
/// - `encryption_public`: ECDH P-384 public key (share with others)
/// - `signing_key`: ECDSA P-384 private signing key (keep secret!)
/// - `verifying_key`: ECDSA P-384 public verification key (share with others)
///
/// # Security
///
/// - Uses `OsRng` (operating system random number generator) for cryptographically
///   secure randomness
/// - Private keys (`encryption_secret`, `signing_key`) must be kept confidential
/// - Public keys can be freely distributed
///
/// # Example
///
/// ```ignore
/// let bundle = generate_key_bundle();
///
/// // Share public keys with others
/// let public_keys = (bundle.encryption_public, bundle.verifying_key);
///
/// // Keep private keys secure
/// securely_store(&bundle.encryption_secret);
/// securely_store(&bundle.signing_key);
/// ```
///
/// # Typical Workflow
///
/// 1. **Key Generation**: Call this function once per user/entity
/// 2. **Key Distribution**: Publish public keys to a directory or exchange directly
/// 3. **Encryption**: Others use `encryption_public` to encrypt AES keys for you
/// 4. **Decryption**: Use `encryption_secret` to decrypt received messages
/// 5. **Signing**: Use `signing_key` to sign messages you send
/// 6. **Verification**: Others use `verifying_key` to verify your signatures
pub fn generate_key_bundle() -> KeyBundle {
    generate_key_bundle_for(EncryptionAlgorithm::EcdhP384, SigningAlgorithm::EcdsaP384)
}

/// Generates a key bundle using specific algorithms.
pub fn generate_key_bundle_for(
    encryption_algorithm: EncryptionAlgorithm,
    signing_algorithm: SigningAlgorithm,
) -> KeyBundle {
    let encryption_secret = EncryptionSecretKey::generate(encryption_algorithm);
    let signing_key = SigningSecretKey::generate(signing_algorithm);
    KeyBundle {
        encryption_public: encryption_secret.public_key(),
        encryption_secret,
        verifying_key: signing_key.public_key(),
        signing_key,
    }
}

/// Generates a random 256-bit AES key for symmetric encryption.
///
/// Creates a cryptographically secure random AES-256 key suitable for use with
/// AES-GCM authenticated encryption. This key is used to encrypt content. It
/// can then be encrypted using [`encrypt_aes_key`].
///
/// # Returns
///
/// An [`AesKey`] containing 32 random bytes (256 bits)
///
/// # Security
///
/// - Uses `OsRng` for cryptographically secure randomness
pub fn generate_aes_key() -> AesKey {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    AesKey(key)
}

//
// AES Key Encryption/Decryption
//

/// Encrypts an AES key using ECIES (X25519 + HKDF +AES-256-GCM).
///
/// This implements a hybrid encryption scheme to encrypt an AES key for a
/// recipient using their X25519 public key. The encrypted key can only be
/// decrypted by the corresponding private key.
///
/// # Algorithm
///
/// 1. **Generate ephemeral keypair**: Create a temporary X25519 keypair
/// 2. **ECDH key agreement**: Compute shared secret = `ephemeral_secret * recipient_public`
/// 3. **Key derivation**: Derive AES-256 key using HKDF-SHA256 with context "aes-key-wrap"
/// 4. **Encrypt**: Use AES-256-GCM with random nonce to encrypt the AES key
/// 5. **Package**: Return ephemeral public key, nonce, and ciphertext
///
/// # Arguments
///
/// * `aes_key` - The AES-256 key to encrypt (typically from [`generate_aes_key`])
/// * `recipient_public` - The recipient's X25519 public key (from their [`KeyBundle`])
///
/// # Returns
///
/// * `Ok(EncryptedAesKey)` - Successfully encrypted key with all components needed for decryption
/// * `Err(CryptoError::EncryptionFailed)` - If encryption fails (extremely rare)
///
/// # Technical Details
///
/// - **Curve**: X25519 (Curve25519 for ECDH)
/// - **KDF**: HKDF-SHA256 with info string "aes-key-wrap"
/// - **Cipher**: AES-256-GCM with 12-byte random nonce
/// - **Output size**: 92 bytes (32 ephemeral_public + 12 nonce + 32 key + 16 tag)
pub fn encrypt_aes_key(
    aes_key: &AesKey,
    recipient_public: &PublicKey,
) -> Result<EncryptedAesKey, CryptoError> {
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);

    let shared_secret = ephemeral_secret.diffie_hellman(recipient_public);

    let hk = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut derived_key = [0u8; 32];
    hk.expand(b"aes-key-wrap", &mut derived_key)
        .expect("32 bytes is valid for HKDF");

    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, aes_key.as_bytes().as_ref())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedAesKey {
        ephemeral_public: ephemeral_public.to_bytes(),
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypts an AES key that was encrypted using [`encrypt_aes_key`].
///
/// Uses the recipient's X25519 private key to decrypt an AES key that was encrypted
/// for them. This is the decryption counterpart to [`encrypt_aes_key`] and implements
/// the same ECIES scheme.
///
/// # Algorithm
///
/// 1. **Extract ephemeral public key**: From the encrypted package
/// 2. **ECDH key agreement**: Compute shared secret = `recipient_secret * ephemeral_public`
/// 3. **Key derivation**: Derive same AES-256 key using HKDF-SHA256 with "aes-key-wrap"
/// 4. **Decrypt**: Use AES-256-GCM to decrypt and verify the ciphertext
/// 5. **Return**: The original AES key
///
/// # Arguments
///
/// * `encrypted` - The encrypted AES key package (from [`encrypt_aes_key`])
/// * `recipient_secret` - The recipient's X25519 private key (from their [`KeyBundle`])
///
/// # Returns
///
/// * `Ok(AesKey)` - Successfully decrypted AES key
/// * `Err(CryptoError::DecryptionFailed)` - If decryption fails (wrong key, corrupted data, or tampering)
///
/// # Security
///
/// - **Authentication**: AES-GCM verifies the ciphertext hasn't been tampered with
/// - **Key verification**: Decryption only succeeds if the correct private key is used
/// - **Integrity**: Any modification to the encrypted data will cause decryption to fail
///
/// # Error Handling
///
/// Decryption can fail for several reasons:
/// - Wrong recipient (using incorrect private key)
/// - Corrupted or modified ciphertext
/// - Invalid encrypted key format
/// - Network transmission errors
///
/// All failures return `CryptoError::DecryptionFailed`.
///
pub fn decrypt_aes_key(
    encrypted: &EncryptedAesKey,
    recipient_secret: &StaticSecret,
) -> Result<AesKey, CryptoError> {
    let ephemeral_public = PublicKey::from(encrypted.ephemeral_public);
    let shared_secret = recipient_secret.diffie_hellman(&ephemeral_public);

    let hk = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
    let mut derived_key = [0u8; 32];
    hk.expand(b"aes-key-wrap", &mut derived_key)
        .expect("32 bytes is valid for HKDF");

    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::from_slice(&encrypted.nonce);

    let plaintext = cipher
        .decrypt(nonce, encrypted.ciphertext.as_ref())
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(AesKey::from_bytes(&plaintext)?)
}

//
// Content Encryption/Decryption with chunking
//

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Per-chunk overhead = 4 bytes (length) + 16 bytes (tag) = **20 bytes**
/// | Chunk Size | Overhead per GiB | Overhead % |
/// |------------|------------------|------------|
/// | 64 KiB     | 320 KiB          | 0.03%      |
/// | 1 MiB      | 20 KiB           | 0.002%     |
/// | 4 MiB      | 5 KiB            | 0.0005%    |
/// | 16 MiB     | 1.25 KiB         | 0.0001%    |
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB

#[derive(Clone, Debug)]
pub struct EncryptedContent {
    /// Base nonce (12 bytes); each chunk derives its nonce from this
    pub nonce: [u8; 12],
    /// Plaintext chunk size (ciphertext chunks are this + 16 bytes for tag)
    pub chunk_size: u32,
    /// All chunks concatenated: [len1][ct1][len2][ct2]...
    /// Each chunk: 4-byte LE length prefix + ciphertext (includes GCM tag)
    pub ciphertext: Vec<u8>,
}

impl EncryptedContent {
    /// Serializes to bytes: `[nonce || chunk_size || ciphertext]`
    ///
    /// # Returns
    ///
    /// Byte vector containing the full serialized format (minimum 16 bytes for empty content)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NONCE_LEN + 4 + self.ciphertext.len());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        const HEADER_LEN: usize = NONCE_LEN + 4;
        const TAG_LEN: usize = 16;

        if bytes.len() < HEADER_LEN {
            return Err(CryptoError::InvalidFormat);
        }

        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[0..NONCE_LEN]);

        let chunk_size = u32::from_le_bytes(
            bytes[NONCE_LEN..HEADER_LEN]
                .try_into()
                .map_err(|_| CryptoError::InvalidFormat)?,
        );

        // Sanity check: chunk_size should be reasonable (e.g., 1 KiB to 64 MiB)
        if chunk_size < 1024 || chunk_size > 64 * 1024 * 1024 {
            return Err(CryptoError::InvalidFormat);
        }

        let ciphertext = bytes[HEADER_LEN..].to_vec();

        // Optional: validate that ciphertext structure is plausible
        // Each chunk needs at least 4 (len) + 16 (tag) = 20 bytes minimum
        // But empty content (0 chunks) is valid, so only check if non-empty
        if !ciphertext.is_empty() && ciphertext.len() < 4 + TAG_LEN {
            return Err(CryptoError::InvalidFormat);
        }

        Ok(Self {
            nonce,
            chunk_size,
            ciphertext,
        })
    }
}

/// Encrypts arbitrary content using chunked AES-256-GCM.
///
/// Each chunk is independently authenticated, enabling streaming decryption
/// with per-chunk verification for large data.
///
/// # Arguments
///
/// * `plaintext` - The data to encrypt (any length)
/// * `key` - The AES-256 key
/// * `chunk_size` - Optional chunk size in bytes (default: 1 MiB)
///
/// # Returns
///
/// * `Ok(EncryptedContent)` - Encrypted content with all chunks
/// * `Err(CryptoError::EncryptionFailed)` - If encryption fails
pub fn encrypt_content(plaintext: &[u8], key: &AesKey) -> Result<EncryptedContent, CryptoError> {
    let chunk_size = DEFAULT_CHUNK_SIZE;

    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::EncryptionFailed)?;

    // Generate base nonce
    let mut base_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut base_nonce);

    // Pre-allocate output buffer (estimate: input + 4 bytes + 16 tag per chunk)
    let num_chunks = (plaintext.len() + chunk_size - 1) / chunk_size.max(1);
    let estimated_size = plaintext.len() + (num_chunks * (4 + TAG_LEN));
    let mut ciphertext_out = Vec::with_capacity(estimated_size);

    let mut chunk_index: u64 = 0;
    let mut offset = 0;

    while offset < plaintext.len() {
        let end = (offset + chunk_size).min(plaintext.len());
        let chunk_plaintext = &plaintext[offset..end];

        let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&chunk_nonce);

        let chunk_ciphertext = cipher
            .encrypt(nonce, chunk_plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        // Write length prefix (4 bytes LE) + ciphertext
        let len = chunk_ciphertext.len() as u32;
        ciphertext_out.extend_from_slice(&len.to_le_bytes());
        ciphertext_out.extend_from_slice(&chunk_ciphertext);

        offset = end;
        chunk_index += 1;
    }

    Ok(EncryptedContent {
        nonce: base_nonce,
        chunk_size: chunk_size as u32,
        ciphertext: ciphertext_out,
    })
}

/// Decrypts content that was encrypted using [`encrypt_content`].
///
/// Processes chunk-by-chunk, verifying each chunk's authentication tag.
/// Fails immediately if any chunk fails authentication.
///
/// # Arguments
///
/// * `encrypted` - The chunked encrypted content
/// * `key` - The AES-256 key used for encryption
///
/// # Returns
///
/// * `Ok(Vec<u8>)` - Successfully decrypted plaintext
/// * `Err(CryptoError::DecryptionFailed)` - If any chunk fails decryption/auth
pub fn decrypt_content(encrypted: &EncryptedContent, key: &AesKey) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::DecryptionFailed)?;

    let base_nonce = &encrypted.nonce;
    let data = &encrypted.ciphertext;

    // Estimate output size (ciphertext - overhead)
    let mut plaintext_out = Vec::with_capacity(data.len());

    let mut offset = 0;
    let mut chunk_index: u64 = 0;

    while offset < data.len() {
        // Read length prefix
        if offset + 4 > data.len() {
            return Err(CryptoError::DecryptionFailed);
        }
        let len = u32::from_le_bytes(
            data[offset..offset + 4]
                .try_into()
                .map_err(|_| CryptoError::DecryptionFailed)?,
        ) as usize;
        offset += 4;

        // Read ciphertext chunk
        if offset + len > data.len() {
            return Err(CryptoError::DecryptionFailed);
        }
        let chunk_ciphertext = &data[offset..offset + len];
        offset += len;

        // Derive nonce and decrypt
        let chunk_nonce = derive_chunk_nonce(base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&chunk_nonce);

        let chunk_plaintext = cipher
            .decrypt(nonce, chunk_ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        plaintext_out.extend_from_slice(&chunk_plaintext);
        chunk_index += 1;
    }

    Ok(plaintext_out)
}

/// Derives a unique nonce for each chunk by XORing base nonce with chunk index.
fn derive_chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *base_nonce;
    let index_bytes = chunk_index.to_le_bytes(); // 8 bytes

    // XOR last 8 bytes of nonce with chunk index
    for i in 0..8 {
        nonce[NONCE_LEN - 8 + i] ^= index_bytes[i];
    }

    nonce
}

//
// Encrypting & decrypting chunked files with streaming
//

#[allow(dead_code)]
/// Encrypts a file using chunked AES-256-GCM, streaming to output file.
///
/// NOTE: Not in use since the server-side API doesn't have much of a streaming
/// interface yet.
pub fn encrypt_file(
    in_path: &Path,
    out_path: &Path,
    key: &AesKey,
    chunk_size: Option<usize>,
) -> Result<(), CryptoError> {
    let chunk_size = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);

    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut base_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut base_nonce);

    let mut reader =
        BufReader::new(File::open(in_path).map_err(|_| CryptoError::EncryptionFailed)?);
    let mut writer =
        BufWriter::new(File::create(out_path).map_err(|_| CryptoError::EncryptionFailed)?);

    // Write header: nonce + chunk_size
    writer
        .write_all(&base_nonce)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    writer
        .write_all(&(chunk_size as u32).to_le_bytes())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut plaintext_buf = vec![0u8; chunk_size];
    let mut chunk_index: u64 = 0;

    loop {
        let bytes_read = read_full_or_eof(&mut reader, &mut plaintext_buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        if bytes_read == 0 {
            break;
        }

        let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&chunk_nonce);

        let ciphertext = cipher
            .encrypt(nonce, &plaintext_buf[..bytes_read])
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let len = ciphertext.len() as u32;
        writer
            .write_all(&len.to_le_bytes())
            .map_err(|_| CryptoError::EncryptionFailed)?;
        writer
            .write_all(&ciphertext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        chunk_index += 1;
    }

    writer.flush().map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(())
}

/// Decrypts a file that was encrypted with [`encrypt_file_chunked`].
pub fn decrypt_file(in_path: &Path, out_path: &Path, key: &AesKey) -> Result<(), CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::DecryptionFailed)?;

    let mut reader =
        BufReader::new(File::open(in_path).map_err(|_| CryptoError::DecryptionFailed)?);
    let mut writer =
        BufWriter::new(File::create(out_path).map_err(|_| CryptoError::DecryptionFailed)?);

    // Read header
    let mut base_nonce = [0u8; NONCE_LEN];
    reader
        .read_exact(&mut base_nonce)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut chunk_size_bytes = [0u8; 4];
    reader
        .read_exact(&mut chunk_size_bytes)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let chunk_size = u32::from_le_bytes(chunk_size_bytes) as usize;

    let max_ct_len = chunk_size + TAG_LEN;
    let mut ciphertext_buf = vec![0u8; max_ct_len];
    let mut chunk_index: u64 = 0;

    loop {
        // Read length prefix
        let mut len_bytes = [0u8; 4];
        match reader.read_exact(&mut len_bytes) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => return Err(CryptoError::DecryptionFailed),
        }

        let ct_len = u32::from_le_bytes(len_bytes) as usize;
        if ct_len > max_ct_len {
            return Err(CryptoError::DecryptionFailed);
        }

        reader
            .read_exact(&mut ciphertext_buf[..ct_len])
            .map_err(|_| CryptoError::DecryptionFailed)?;

        let chunk_nonce = derive_chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&chunk_nonce);

        let plaintext = cipher
            .decrypt(nonce, &ciphertext_buf[..ct_len])
            .map_err(|_| CryptoError::DecryptionFailed)?;

        writer
            .write_all(&plaintext)
            .map_err(|_| CryptoError::DecryptionFailed)?;
        chunk_index += 1;
    }

    writer.flush().map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(())
}

/// Reads exactly `buf.len()` bytes or less if EOF is reached.
fn read_full_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

//
// Signing & Verification
//

#[allow(dead_code)]
/// Creates a digital signature for data using Ed25519.
///
/// Generates a cryptographic signature that proves the data was signed by the holder
/// of the private signing key. The signature can be verified by anyone with the
/// corresponding public verifying key.
///
/// # Algorithm
///
/// Uses **Ed25519** (Edwards-curve Digital Signature Algorithm):
/// - Deterministic signature generation (same data + key = same signature)
/// - 64-byte signatures
///
/// # Arguments
///
/// * `data` - The data to sign (can be any length)
/// * `signing_key` - The Ed25519 private signing key (from [`KeyBundle`])
///
/// # Returns
///
/// A 64-byte Ed25519 [`Signature`] that can be verified with the corresponding public key
pub fn sign(data: &[u8], signing_key: &SigningKey) -> Signature {
    signing_key.sign(data)
}

#[allow(dead_code)]
/// Verifies an Ed25519 signature on data.
///
/// Checks whether a signature is valid for the given data and public verifying key.
/// This proves that the data was signed by the holder of the corresponding private
/// signing key and that the data hasn't been modified since signing.
///
/// # Algorithm
///
/// Uses **Ed25519** signature verification:
/// - Constant-time verification (resistant to timing attacks)
/// - Detects any tampering with data or signature
///
/// # Arguments
///
/// * `data` - The data that was signed (must be identical to what was signed)
/// * `signature` - The signature to verify (from [`sign`])
/// * `verifying_key` - The Ed25519 public key of the signer (from their [`KeyBundle`])
///
/// # Returns
///
/// * `Ok(())` - Signature is valid; data is authentic and unmodified
/// * `Err(CryptoError::SignatureInvalid)` - Signature verification failed
///
/// # Verification Failures
///
/// Verification fails if:
/// - **Wrong key**: The verifying key doesn't match the signing key
/// - **Modified data**: The data was altered after signing
/// - **Modified signature**: The signature bytes were corrupted or tampered with
/// - **Wrong data**: Verifying different data than what was signed
pub fn verify(
    data: &[u8],
    signature: &Signature,
    verifying_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    verifying_key
        .verify(data, signature)
        .map_err(|_| CryptoError::SignatureInvalid)
}

//
// Encrypted Key Types
//

/// Password-protected X25519 encryption secret key.
///
/// Stores an X25519 private key encrypted with a password-derived key using
/// Argon2id + AES-256-GCM. This allows secure storage of the encryption secret
/// key on disk or in databases without exposing the raw key material.
///
/// # Structure
///
/// - **Salt** (16 bytes): Random salt for Argon2id key derivation
/// - **Nonce** (12 bytes): Random nonce for AES-256-GCM encryption
/// - **Ciphertext** (48 bytes): Encrypted 32-byte key + 16-byte authentication tag
///
/// # Encryption Scheme
///
/// 1. Generate random 16-byte salt
/// 2. Derive 32-byte key from password using Argon2id with salt
/// 3. Generate random 12-byte nonce
/// 4. Encrypt the X25519 secret key with AES-256-GCM
/// 5. Store salt, nonce, and ciphertext together
///
/// # Security Properties
///
/// - **Password-based**: Protected by user's password strength
/// - **Key derivation**: Argon2id (memory-hard, resistant to GPU/ASIC attacks)
/// - **Authenticated encryption**: AES-256-GCM prevents tampering
/// - **Unique salt**: Each encryption uses a fresh random salt
/// - **Brute-force resistant**: Argon2id makes password guessing expensive
///
/// # Wire Format
///
/// When serialized via `to_bytes()`:
/// ```text
/// [salt (16 bytes)][nonce (12 bytes)][ciphertext (32 + 16 = 48 bytes)]
/// Total: 76 bytes
/// ```
pub struct EncryptedEncryptionKey {
    /// Not serialized: stored in the key asset's metadata.
    pub algorithm: EncryptionAlgorithm,

    /// Random 16-byte salt for Argon2id key derivation.
    /// Must be unique for each encryption to prevent rainbow table attacks.
    pub salt: [u8; 16],

    /// Random 12-byte nonce for AES-256-GCM encryption.
    /// Must be unique for each encryption with the same derived key.
    pub nonce: [u8; 12],

    /// AES-256-GCM ciphertext containing the encrypted secret key (size
    /// depends on alg) plus authentication tag (16 bytes).
    pub ciphertext: Vec<u8>,
}

impl EncryptedEncryptionKey {
    /// Serializes the encrypted key to bytes: `[salt || nonce || ciphertext]`
    ///
    /// # Returns
    ///
    /// - x25519: A 76-byte vector (16 + 12 + 48)
    /// - p384: A 92-byte vector (16 + 12 + 64) containing all encryption components
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 12 + self.ciphertext.len());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Deserializes an encrypted key from bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Byte slice containing `[salt || nonce || ciphertext]`
    ///
    /// # Returns
    ///
    /// * `Ok(EncryptedEncryptionKey)` - Successfully parsed encrypted key
    /// * `Err(CryptoError::InvalidFormat)` - If the length is wrong for the algorithm
    ///
    /// # Format
    ///
    /// - Bytes 0-15: Salt (16 bytes)
    /// - Bytes 16-27: Nonce (12 bytes)
    /// - Bytes 28-75: Ciphertext (48 bytes: 32-byte key + 16-byte tag) for x25519
    /// - Bytes 28-91: Ciphertext (64 bytes: 48-byte key + 16-byte tag) for p384
    pub fn from_bytes(algorithm: EncryptionAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 16 + 12 + algorithm.secret_key_len() + TAG_LEN {
            return Err(CryptoError::InvalidFormat);
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        salt.copy_from_slice(&bytes[0..16]);
        nonce.copy_from_slice(&bytes[16..28]);
        let ciphertext = bytes[28..].to_vec();
        Ok(Self {
            algorithm,
            salt,
            nonce,
            ciphertext,
        })
    }
}

/// Password-protected signing key.
///
/// Stores a private signing key encrypted with a password-derived key using
/// Argon2id + AES-256-GCM. This allows secure storage of the signing key on
/// disk or in databases without exposing the raw key material.
///
/// # Structure
///
/// - **Salt** (16 bytes): Random salt for Argon2id key derivation
/// - **Nonce** (12 bytes): Random nonce for AES-256-GCM encryption
/// - **Ciphertext** (var-length bytes): Encrypted key + 16-byte auth tag
///
/// # Encryption Scheme
///
/// Identical to [`EncryptedEncryptionKey`] but protects the private signing key:
/// 1. Generate random 16-byte salt
/// 2. Derive 32-byte key from password using Argon2id with salt
/// 3. Generate random 12-byte nonce
/// 4. Encrypt the private signing key with AES-256-GCM
/// 5. Store salt, nonce, and ciphertext together
///
/// # Security Properties
///
/// - **Password-based**: Protected by user's password strength
/// - **Key derivation**: Argon2id (memory-hard, GPU/ASIC resistant)
/// - **Authenticated encryption**: AES-256-GCM prevents tampering
/// - **Unique salt**: Each encryption uses a fresh random salt
/// - **Critical protection**: Signing key compromise allows impersonation
///
/// # Wire Format
///
/// When serialized via `to_bytes()`:
/// ```text
/// [salt (16 bytes)][nonce (12 bytes)][ciphertext (32 + 16 = 48 bytes)]
/// Total: 76 bytes
/// ```
///
pub struct EncryptedSigningKey {
    /// Not serialized: stored in the key asset's metadata.
    pub algorithm: SigningAlgorithm,

    /// Random 16-byte salt for Argon2id key derivation.
    /// Must be unique for each encryption to prevent rainbow table attacks.
    pub salt: [u8; 16],

    /// Random 12-byte nonce for AES-256-GCM encryption.
    /// Must be unique for each encryption with the same derived key.
    pub nonce: [u8; 12],

    /// AES-256-GCM ciphertext containing the encrypted private signing key (var-length)
    /// plus authentication tag (16 bytes). Total: var-length + 16 bytes.
    pub ciphertext: Vec<u8>,
}

impl EncryptedSigningKey {
    /// Serializes the encrypted key to bytes: `[salt || nonce || ciphertext]`
    ///
    /// # Returns
    ///
    /// - x25519: A 76-byte vector (16 + 12 + 48) containing all encryption components
    /// - p384: A 92-byte vector (16 + 12 + 64) containing all encryption components
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 12 + self.ciphertext.len());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    #[allow(dead_code)]
    /// Deserializes an encrypted key from bytes.
    ///
    /// # Arguments
    ///
    /// * `bytes` - Byte slice containing `[salt || nonce || ciphertext]`
    ///
    /// # Returns
    ///
    /// * `Ok(EncryptedSigningKey)` - Successfully parsed encrypted key
    /// * `Err(CryptoError::InvalidFormat)` - If the length is wrong for the algorithm
    ///
    /// # Format
    ///
    /// - Bytes 0-15: Salt (16 bytes)
    /// - Bytes 16-27: Nonce (12 bytes)
    /// - Bytes 28-75: Ciphertext (48 bytes: 32-byte key + 16-byte tag) for x25519
    /// - Bytes 28-91: Ciphertext (64 bytes: 48-byte key + 16-byte tag) for p384
    pub fn from_bytes(algorithm: SigningAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 16 + 12 + algorithm.secret_key_len() + TAG_LEN {
            return Err(CryptoError::InvalidFormat);
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        salt.copy_from_slice(&bytes[0..16]);
        nonce.copy_from_slice(&bytes[16..28]);
        let ciphertext = bytes[28..].to_vec();
        Ok(Self {
            algorithm,
            salt,
            nonce,
            ciphertext,
        })
    }
}

/// Derives a 256-bit encryption key from a password using Argon2id.
///
/// Uses the Argon2id key derivation function to convert a password into a
/// cryptographic key suitable for AES-256 encryption. Argon2id is memory-hard
/// and resistant to GPU/ASIC-based brute-force attacks.
///
/// # Algorithm
///
/// - **KDF**: Argon2id (winner of Password Hashing Competition)
/// - **Parameters**: Default Argon2 settings (balanced security/performance)
/// - **Output**: 32 bytes (256 bits) for AES-256
///
/// # Arguments
///
/// * `password` - The password bytes (UTF-8 encoded string recommended)
/// * `salt` - 16-byte random salt (must be unique per encryption)
///
/// # Returns
///
/// A 32-byte key derived from the password and salt
///
/// # Security Properties
///
/// - **Memory-hard**: Requires significant RAM, making GPU attacks expensive
/// - **Time-hard**: Configurable time cost (default is balanced)
/// - **Side-channel resistant**: Designed to resist timing attacks
/// - **Salted**: Salt prevents rainbow table and parallel attacks
///
/// # Panics
///
/// Panics if Argon2 hashing fails (extremely rare, only on invalid parameters)
///
fn derive_key_from_password(password: &[u8], salt: &[u8; 16]) -> [u8; 32] {
    let argon2 = Argon2::default();
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut key)
        .expect("Argon2 hashing failed");
    key
}

//
// Protect / unprotect functions
//

/// Encrypts an X25519 encryption secret key with a password for secure storage.
///
/// Protects the X25519 private key using password-based encryption (Argon2id + AES-256-GCM).
/// This allows storing the key on disk or in a database without exposing the raw key material.
/// The encrypted key can only be recovered with the correct password.
///
/// # Algorithm
///
/// 1. Generate random 16-byte salt
/// 2. Derive 256-bit key from password using Argon2id
/// 3. Generate random 12-byte nonce
/// 4. Encrypt the 32-byte X25519 secret with AES-256-GCM
/// 5. Return salt, nonce, and ciphertext (76 bytes total)
///
/// # Arguments
///
/// * `secret` - The X25519 private key to protect (from [`KeyBundle`])
/// * `password` - The password bytes (UTF-8 encoded string recommended)
///
/// # Returns
///
/// * `Ok(EncryptedEncryptionKey)` - Password-protected key ready for storage
/// * `Err(CryptoError::EncryptionFailed)` - If encryption fails (extremely rare)
///
pub fn protect_encryption_key(
    secret: &EncryptionSecretKey,
    password: &[u8],
) -> Result<EncryptedEncryptionKey, CryptoError> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let derived_key = derive_key_from_password(password, &salt);
    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, secret.to_bytes().as_slice())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedEncryptionKey {
        algorithm: secret.algorithm(),
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypts a password-protected X25519 encryption secret key.
///
/// Recovers the X25519 private key from password-protected storage. This is the
/// decryption counterpart to [`protect_encryption_key`] and requires the same
/// password that was used for encryption.
///
/// # Algorithm
///
/// 1. Extract salt from encrypted key
/// 2. Derive 256-bit key from password using Argon2id with same salt
/// 3. Decrypt ciphertext with AES-256-GCM using stored nonce
/// 4. Verify authentication tag (automatic in AES-GCM)
/// 5. Reconstruct X25519 secret key from decrypted bytes
///
/// # Arguments
///
/// * `encrypted` - The password-protected key (from [`protect_encryption_key`])
/// * `password` - The password bytes (must match encryption password)
///
/// # Returns
///
/// * `Ok(StaticSecret)` - Successfully recovered X25519 private key
/// * `Err(CryptoError::DecryptionFailed)` - Wrong password or corrupted data
/// * `Err(CryptoError::InvalidKeyLength)` - Decrypted data is not 32 bytes
pub fn unprotect_encryption_key(
    encrypted: &EncryptedEncryptionKey,
    password: &[u8],
) -> Result<EncryptionSecretKey, CryptoError> {
    let derived_key = derive_key_from_password(password, &encrypted.salt);
    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::from_slice(&encrypted.nonce);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce, encrypted.ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    EncryptionSecretKey::from_bytes(encrypted.algorithm, &plaintext)
}

/// Encrypts a signing key with a password for secure storage.
///
/// Protects the private signing key using password-based encryption
/// (Argon2id + AES-256-GCM). This allows storing the key securely on disk or
/// in a database. The encrypted key can only be recovered with the correct password.
///
/// # Algorithm
///
/// 1. Generate random 16-byte salt
/// 2. Derive 256-bit key from password using Argon2id
/// 3. Generate random 12-byte nonce
/// 4. Encrypt the signing key with AES-256-GCM
/// 5. Return salt, nonce, and ciphertext (76 bytes total)
///
/// # Arguments
///
/// * `signing_key` - The Ed25519 private signing key to protect (from [`KeyBundle`])
/// * `password` - The password bytes (UTF-8 encoded string recommended)
///
/// # Returns
///
/// * `Ok(EncryptedSigningKey)` - Password-protected key ready for storage
/// * `Err(CryptoError::EncryptionFailed)` - If encryption fails (extremely rare)
pub fn protect_signing_key(
    signing_key: &SigningSecretKey,
    password: &[u8],
) -> Result<EncryptedSigningKey, CryptoError> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let derived_key = derive_key_from_password(password, &salt);
    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, signing_key.to_bytes().as_slice())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedSigningKey {
        algorithm: signing_key.algorithm(),
        salt,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypts a password-protected signing key.
///
/// Recovers the private signing key from password-protected storage.
/// This is the decryption counterpart to [`protect_signing_key`] and requires
/// the same password that was used for encryption.
///
/// # Algorithm
///
/// 1. Extract salt from encrypted key
/// 2. Derive 256-bit key from password using Argon2id with same salt
/// 3. Decrypt ciphertext with AES-256-GCM using stored nonce
/// 4. Verify authentication tag (automatic in AES-GCM)
/// 5. Reconstruct signing key from decrypted bytes
///
/// # Arguments
///
/// * `encrypted` - The password-protected key (from [`protect_signing_key`])
/// * `password` - The password bytes (must match encryption password)
///
/// # Returns
///
/// * `Ok(SigningKey)` - Successfully recovered private signing key
/// * `Err(CryptoError::DecryptionFailed)` - Wrong password or corrupted data
/// * `Err(CryptoError::InvalidKeyLength)` - Decrypted data is wrong length
pub fn unprotect_signing_key(
    encrypted: &EncryptedSigningKey,
    password: &[u8],
) -> Result<SigningSecretKey, CryptoError> {
    let derived_key = derive_key_from_password(password, &encrypted.salt);
    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = Nonce::from_slice(&encrypted.nonce);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce, encrypted.ciphertext.as_ref())
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    SigningSecretKey::from_bytes(encrypted.algorithm, &plaintext)
}

//
// Additional KeyBundle convenience functions
//

impl KeyBundle {
    /// Exports the encryption secret key with password protection.
    ///
    /// Convenience method that wraps [`protect_encryption_key`] for direct use on a [`KeyBundle`].
    ///
    /// # Arguments
    ///
    /// * `password` - Password bytes for encryption
    ///
    /// # Returns
    ///
    /// Password-protected encryption key ready for storage (76 bytes serialized)
    pub fn export_encryption_secret_protected(
        &self,
        password: &[u8],
    ) -> Result<EncryptedEncryptionKey, CryptoError> {
        protect_encryption_key(&self.encryption_secret, password)
    }

    /// Exports the signing key with password protection.
    ///
    /// Convenience method that wraps [`protect_signing_key`] for direct use on a [`KeyBundle`].
    ///
    /// # Arguments
    ///
    /// * `password` - Password bytes for encryption
    ///
    /// # Returns
    ///
    /// Password-protected signing key ready for storage (76 bytes serialized)
    pub fn export_signing_key_protected(
        &self,
        password: &[u8],
    ) -> Result<EncryptedSigningKey, CryptoError> {
        protect_signing_key(&self.signing_key, password)
    }

    /// Returns both key IDs as hexadecimal strings.
    ///
    /// Convenience method that returns formatted key IDs for both the encryption
    /// and signing keys. Useful for display, logging, or key selection UIs.
    ///
    /// # Returns
    ///
    /// A tuple of `(encryption_key_id, signing_key_id)` as hex strings
    pub fn key_ids_hex(&self) -> (String, String) {
        (
            self.encryption_public.key_id_hex(),
            self.verifying_key.key_id_hex(),
        )
    }
}

//
// Recovery code types and functions
//

/// A recovery code for backing up cryptographic keys.
///
/// Contains 128 bits of entropy that can be used to derive encryption keys for
/// password-protected key backups. Recovery codes provide an alternative way to
/// restore access if the primary password is lost.
///
/// # Structure
///
/// - **16 bytes (128 bits)** of cryptographically secure random data
/// - Can be displayed as hexadecimal (32 characters) or word mnemonic
/// - Sufficient entropy to resist brute-force attacks
///
#[derive(Clone)]
pub struct RecoveryCode([u8; 16]);

impl RecoveryCode {
    /// Generate a new random recovery code
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        RecoveryCode(bytes)
    }

    /// Format as hex string (32 chars)
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// Format as groups for easier reading: "xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx"
    pub fn to_hex_grouped(&self) -> String {
        let hex = self.to_hex();
        hex.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Parse from hex string (with or without dashes)
    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if clean.len() != 32 {
            return Err(CryptoError::InvalidFormat);
        }
        let bytes = hex::decode(&clean).map_err(|_| CryptoError::InvalidFormat)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(RecoveryCode(arr))
    }

    /// Get the raw bytes (for key derivation)
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Drop for RecoveryCode {
    fn drop(&mut self) {
        // Zero out the recovery code when dropped
        self.0.iter_mut().for_each(|b| *b = 0);
    }
}

/// Recovery-encrypted key bundle containing both encryption and signing keys.
///
/// Both private keys are encrypted with AES-256-GCM using the same key, which
/// is derived from the recovery code and `salt`, but with different nonces.
///
/// # Format
///
/// One line of text. 25519 bundles use v1, which is base64 of:
/// ```text
/// [key_id (4)][body]
/// ```
/// All other bundles use v2, which is `v2:` followed by base64 of:
/// ```text
/// [len (1)][enc_algorithm][len (1)][sign_algorithm][len (1)][key_id (hex)][body]
/// ```
/// where body is (lengths are u32 LE):
/// ```text
/// [salt (16)][nonce_enc (12)][nonce_sign (12)][len (4)][ciphertext_enc][len (4)][ciphertext_sign]
/// ```
pub struct RecoveryEncryptedKeys {
    pub enc_algorithm: EncryptionAlgorithm,
    pub sign_algorithm: SigningAlgorithm,

    /// ID (hex) of the encryption key in this backup
    pub key_id: String,

    /// Shared 16-byte salt for deriving the encryption key from recovery code
    pub salt: [u8; 16],

    pub nonce_enc: [u8; 12],

    /// Encryption secret key + authentication tag (16 bytes)
    pub ciphertext_enc: Vec<u8>,

    pub nonce_sign: [u8; 12],

    /// Signing secret key + authentication tag (16 bytes)
    pub ciphertext_sign: Vec<u8>,
}

/// Prefix cannot be confused with v1 since `:` isn't valid base64.
const RECOVERY_V2_PREFIX: &str = "v2:";

impl RecoveryEncryptedKeys {
    /// Encode as a line of a recovery file.
    pub fn encode(&self) -> String {
        let is_v1 = self.enc_algorithm == EncryptionAlgorithm::X25519
            && self.sign_algorithm == SigningAlgorithm::Ed25519;
        let mut out = Vec::new();
        if is_v1 {
            out.extend(hex::decode(&self.key_id).expect("key ID is hex"));
        } else {
            for field in [
                self.enc_algorithm.as_str(),
                self.sign_algorithm.as_str(),
                self.key_id.as_str(),
            ] {
                out.push(field.len() as u8);
                out.extend_from_slice(field.as_bytes());
            }
        }
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce_enc);
        out.extend_from_slice(&self.nonce_sign);
        for ciphertext in [&self.ciphertext_enc, &self.ciphertext_sign] {
            out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
            out.extend_from_slice(ciphertext);
        }
        let encoded = STANDARD.encode(out);
        if is_v1 {
            encoded
        } else {
            format!("{RECOVERY_V2_PREFIX}{encoded}")
        }
    }

    /// Decode a line of a recovery file (v1 or v2).
    pub fn decode(line: &str) -> Result<Self, CryptoError> {
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], CryptoError> {
            let (head, rest) = r.split_at_checked(n).ok_or(CryptoError::InvalidFormat)?;
            *r = rest;
            Ok(head)
        }
        fn take_array<const N: usize>(r: &mut &[u8]) -> Result<[u8; N], CryptoError> {
            take(r, N)?
                .try_into()
                .map_err(|_| CryptoError::InvalidFormat)
        }
        fn take_str(r: &mut &[u8]) -> Result<String, CryptoError> {
            let [len] = take_array(r)?;
            String::from_utf8(take(r, len as usize)?.to_vec())
                .map_err(|_| CryptoError::InvalidFormat)
        }
        fn take_ciphertext(r: &mut &[u8]) -> Result<Vec<u8>, CryptoError> {
            let len = u32::from_le_bytes(take_array(r)?) as usize;
            Ok(take(r, len)?.to_vec())
        }

        let line = line.trim();
        let v2 = line.strip_prefix(RECOVERY_V2_PREFIX);
        let bytes = STANDARD
            .decode(v2.unwrap_or(line))
            .map_err(|_| CryptoError::InvalidFormat)?;
        let r = &mut bytes.as_slice();

        let (enc_algorithm, sign_algorithm, key_id) = if v2.is_some() {
            (
                EncryptionAlgorithm::from_name(&take_str(r)?).ok_or(CryptoError::InvalidFormat)?,
                SigningAlgorithm::from_name(&take_str(r)?).ok_or(CryptoError::InvalidFormat)?,
                take_str(r)?,
            )
        } else {
            (
                EncryptionAlgorithm::X25519,
                SigningAlgorithm::Ed25519,
                hex::encode(take(r, 4)?),
            )
        };
        let salt = take_array(r)?;
        let nonce_enc = take_array(r)?;
        let nonce_sign = take_array(r)?;
        let ciphertext_enc = take_ciphertext(r)?;
        let ciphertext_sign = take_ciphertext(r)?;
        Ok(Self {
            enc_algorithm,
            sign_algorithm,
            key_id,
            salt,
            nonce_enc,
            ciphertext_enc,
            nonce_sign,
            ciphertext_sign,
        })
    }
}

/// Derives a 256-bit encryption key from a recovery code using Argon2id.
///
/// Uses the same Argon2id KDF as password-based encryption for consistency.
/// The recovery code bytes are treated as the password input.
///
/// # Arguments
///
/// * `code` - The 16-byte recovery code
/// * `salt` - 16-byte random salt
///
/// # Returns
///
/// 32-byte derived key for AES-256-GCM encryption
fn derive_key_from_recovery_code(code: &RecoveryCode, salt: &[u8; 16]) -> [u8; 32] {
    // Use the recovery code bytes directly as the "password" for Argon2
    derive_key_from_password(code.as_bytes(), salt)
}

/// Generates a recovery code and encrypts both keys with it.
///
/// Creates a new random recovery code and uses it to encrypt the entire key bundle.
/// Both the encryption secret and signing key are encrypted with the same derived key
/// but different nonces.
///
/// # Arguments
///
/// * `bundle` - The key bundle to encrypt
///
/// # Returns
///
/// A tuple of `(RecoveryCode, RecoveryEncryptedKeys)`:
/// - Recovery code to store offline
/// - Encrypted keys that can be decrypted with the recovery code
///
/// # Errors
///
/// Returns `CryptoError::EncryptionFailed` if encryption fails
pub fn create_recovery_encrypted_keys(
    bundle: &KeyBundle,
) -> Result<(RecoveryCode, RecoveryEncryptedKeys), CryptoError> {
    let recovery_code = RecoveryCode::generate();

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);

    let derived_key = derive_key_from_recovery_code(&recovery_code, &salt);
    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::EncryptionFailed)?;

    // Encrypt encryption secret
    let mut nonce_enc = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_enc);
    let ciphertext_enc = cipher
        .encrypt(
            Nonce::from_slice(&nonce_enc),
            bundle.encryption_secret.to_bytes().as_slice(),
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    // Encrypt signing key
    let mut nonce_sign = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_sign);
    let ciphertext_sign = cipher
        .encrypt(
            Nonce::from_slice(&nonce_sign),
            bundle.signing_key.to_bytes().as_slice(),
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let encrypted = RecoveryEncryptedKeys {
        enc_algorithm: bundle.encryption_secret.algorithm(),
        sign_algorithm: bundle.signing_key.algorithm(),
        key_id: bundle.encryption_public.key_id_hex(),
        salt,
        nonce_enc,
        nonce_sign,
        ciphertext_enc,
        ciphertext_sign,
    };

    Ok((recovery_code, encrypted))
}

/// Decrypts a key bundle using a recovery code.
///
/// Recovers both the encryption secret and signing key from recovery-encrypted storage.
/// Verifies that the decrypted private keys match the provided public keys.
///
/// # Arguments
///
/// * `encrypted` - The recovery-encrypted keys
/// * `recovery_code` - The recovery code used for encryption
/// * `encryption_public` - Expected X25519 public key (for verification)
/// * `verifying_key` - Expected Ed25519 public key (for verification)
///
/// # Returns
///
/// * `Ok(KeyBundle)` - Successfully recovered key bundle
/// * `Err(CryptoError::DecryptionFailed)` - Wrong recovery code or key mismatch
/// * `Err(CryptoError::InvalidKeyLength)` - Decrypted data has wrong length
pub fn decrypt_with_recovery_code(
    encrypted: &RecoveryEncryptedKeys,
    recovery_code: &RecoveryCode,
    encryption_public: &EncryptionPublicKey,
    verifying_key: &SigningPublicKey,
) -> Result<KeyBundle, CryptoError> {
    let derived_key = derive_key_from_recovery_code(recovery_code, &encrypted.salt);
    let cipher =
        Aes256Gcm::new_from_slice(&derived_key).map_err(|_| CryptoError::DecryptionFailed)?;

    let decrypt = |nonce: &[u8; 12], ciphertext: &[u8]| {
        cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::DecryptionFailed)
    };
    let encryption_secret = EncryptionSecretKey::from_bytes(
        encrypted.enc_algorithm,
        &decrypt(&encrypted.nonce_enc, &encrypted.ciphertext_enc)?,
    )?;
    let signing_key = SigningSecretKey::from_bytes(
        encrypted.sign_algorithm,
        &decrypt(&encrypted.nonce_sign, &encrypted.ciphertext_sign)?,
    )?;

    // Verify the decrypted keys match the public keys
    if encryption_secret.public_key() != *encryption_public
        || signing_key.public_key() != *verifying_key
    {
        return Err(CryptoError::DecryptionFailed);
    }

    Ok(KeyBundle {
        encryption_secret,
        encryption_public: *encryption_public,
        signing_key,
        verifying_key: *verifying_key,
    })
}

/// Attempts recovery from multiple encrypted key backups.
///
/// Tries to decrypt each encrypted key in the list until one succeeds. Useful when
/// you have multiple key backups and aren't sure which one matches the recovery code.
///
/// # Arguments
///
/// * `encrypted_keys` - List of recovery-encrypted key backups to try
/// * `recovery_code` - The recovery code to use
/// * `encryption_public` - Expected X25519 public key
/// * `verifying_key` - Expected Ed25519 public key
///
/// # Returns
///
/// * `Ok((KeyBundle, usize))` - Recovered bundle and index of successful backup
/// * `Err(CryptoError::DecryptionFailed)` - No backup could be decrypted
///
pub fn try_recover_from_list(
    encrypted_keys: &[RecoveryEncryptedKeys],
    recovery_code: &RecoveryCode,
    encryption_public: &EncryptionPublicKey,
    verifying_key: &SigningPublicKey,
) -> Result<(KeyBundle, usize), CryptoError> {
    for (idx, encrypted) in encrypted_keys.iter().enumerate() {
        match decrypt_with_recovery_code(encrypted, recovery_code, encryption_public, verifying_key)
        {
            Ok(bundle) => return Ok((bundle, idx)),
            Err(_) => continue,
        }
    }
    Err(CryptoError::DecryptionFailed)
}

/// Parses a recovery file containing multiple encrypted key backups.
///
/// Reads a text file with one encoded `RecoveryEncryptedKeys` per line.
/// Lines starting with `#` are treated as comments. Empty lines are ignored.
///
/// # Arguments
///
/// * `contents` - The file contents as a string
///
/// # Returns
///
/// * `Ok(Vec<RecoveryEncryptedKeys>)` - Parsed encrypted key backups
/// * `Err(CryptoError)` - If any line fails to parse
///
/// # Format
///
/// ```text
/// # Recovery keys backup - created 2024-01-15
/// base64encodedkey1...
/// base64encodedkey2...
/// # Another comment
/// base64encodedkey3...
/// ```
///
pub fn parse_recovery_file(contents: &str) -> Result<Vec<RecoveryEncryptedKeys>, CryptoError> {
    contents
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| RecoveryEncryptedKeys::decode(line))
        .collect()
}

// --

/// Header size of the chunked format: base nonce + chunk_size (u32).
const CONTENT_HEADER_LEN: usize = NONCE_LEN + 4;

/// Per-chunk overhead: length prefix (u32) + AES-GCM tag.
const CHUNK_OVERHEAD: usize = 4 + TAG_LEN;

/// Returns the plaintext size of chunk-encrypted content, given its total
/// encrypted size (header included) and the chunk size used to encrypt it.
///
/// Returns `None` if `encrypted_size` can't come from a valid encryption
/// with this `chunk_size`.
pub fn plaintext_size_from_encrypted_size(encrypted_size: u64, chunk_size: u32) -> Option<u64> {
    if chunk_size == 0 {
        return None;
    }
    let body = encrypted_size.checked_sub(CONTENT_HEADER_LEN as u64)?;
    let chunk_size = chunk_size as u64;
    let full_chunk_enc = chunk_size + CHUNK_OVERHEAD as u64;

    let full_chunks = body / full_chunk_enc;
    let rem = body % full_chunk_enc;

    let last_chunk_pt = if rem == 0 {
        0
    } else if rem > CHUNK_OVERHEAD as u64 {
        // Partial last chunk
        rem - CHUNK_OVERHEAD as u64
    } else {
        // Insufficient bytes to be a chunk
        return None;
    };

    full_chunks
        .checked_mul(chunk_size)?
        .checked_add(last_chunk_pt)
}

// --

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algorithm_names_are_unchanged() {
        // Test that code changes have not changed the algorithm names because
        // these are persisted in asset key metadata!
        assert_eq!(EncryptionAlgorithm::X25519.as_str(), "X25519");
        assert_eq!(
            EncryptionAlgorithm::from_name("X25519"),
            Some(EncryptionAlgorithm::X25519)
        );
        assert_eq!(EncryptionAlgorithm::from_name("Ed25519"), None);
        assert_eq!(EncryptionAlgorithm::from_name("unknown"), None);

        assert_eq!(SigningAlgorithm::Ed25519.as_str(), "Ed25519");
        assert_eq!(
            SigningAlgorithm::from_name("Ed25519"),
            Some(SigningAlgorithm::Ed25519)
        );
        assert_eq!(SigningAlgorithm::from_name("X25519"), None);
        assert_eq!(SigningAlgorithm::from_name("unknown"), None);
    }

    #[test]
    fn test_key_generation() {
        let bundle = generate_key_bundle();
        assert_eq!(bundle.encryption_public.to_bytes().len(), 49);
        assert_eq!(bundle.verifying_key.to_bytes().len(), 49);
    }

    #[test]
    fn test_aes_key_encryption_roundtrip() {
        let bob = generate_key_bundle();

        let original_key = generate_aes_key();
        let encrypted = bob.encryption_public.wrap_aes_key(&original_key).unwrap();
        let decrypted = bob.encryption_secret.unwrap_aes_key(&encrypted).unwrap();

        assert_eq!(original_key.as_bytes(), decrypted.as_bytes());
    }

    #[test]
    fn test_content_encryption_roundtrip() {
        let plaintext = b"Hello, this is secret data for the LLM CLI!";
        let key = generate_aes_key();

        let encrypted = encrypt_content(plaintext, &key).unwrap();
        let decrypted = decrypt_content(&encrypted, &key).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_signing_verification() {
        let bundle = generate_key_bundle();
        let data = b"Important message to sign";

        let signature = bundle.signing_key.sign(data);
        let result = bundle.verifying_key.verify(data, &signature);

        assert!(result.is_ok());
    }

    #[test]
    fn test_signature_fails_on_tampered_data() {
        let bundle = generate_key_bundle();
        let data = b"Original message";
        let tampered = b"Tampered message";

        let signature = bundle.signing_key.sign(data);
        let result = bundle.verifying_key.verify(tampered, &signature);

        assert_eq!(result, Err(CryptoError::SignatureInvalid));
    }

    #[test]
    fn test_full_encrypt_sign_workflow() {
        let alice = generate_key_bundle();
        let bob = generate_key_bundle();

        // Alice encrypts for Bob and signs
        let plaintext = b"Secret conversation data";
        let aes_key = generate_aes_key();
        let encrypted_content = encrypt_content(plaintext, &aes_key).unwrap();
        let encrypted_key = bob.encryption_public.wrap_aes_key(&aes_key).unwrap();
        let signature = alice.signing_key.sign(&encrypted_content.to_bytes());

        // Bob verifies and decrypts
        alice
            .verifying_key
            .verify(&encrypted_content.to_bytes(), &signature)
            .unwrap();
        let decrypted_key = bob
            .encryption_secret
            .unwrap_aes_key(&encrypted_key)
            .unwrap();
        let decrypted_content = decrypt_content(&encrypted_content, &decrypted_key).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted_content.as_slice());
    }

    #[test]
    fn test_protect_encryption_key_roundtrip() {
        let bundle = generate_key_bundle();
        let password = b"test-password";

        let encrypted = protect_encryption_key(&bundle.encryption_secret, password).unwrap();
        let decrypted = unprotect_encryption_key(&encrypted, password).unwrap();

        // Verify it's the same key by checking public key derivation
        let original_public = bundle.encryption_secret.public_key();
        let decrypted_public = decrypted.public_key();
        assert_eq!(original_public.to_bytes(), decrypted_public.to_bytes());
    }

    #[test]
    fn test_protect_signing_key_roundtrip() {
        let bundle = generate_key_bundle();
        let password = b"test-password";

        let encrypted = protect_signing_key(&bundle.signing_key, password).unwrap();
        let decrypted = unprotect_signing_key(&encrypted, password).unwrap();

        assert_eq!(bundle.signing_key.to_bytes(), decrypted.to_bytes());
    }

    #[test]
    fn test_wrong_password_fails_encryption_key() {
        let bundle = generate_key_bundle();
        let encrypted = protect_encryption_key(&bundle.encryption_secret, b"right").unwrap();
        let result = unprotect_encryption_key(&encrypted, b"wrong");
        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_password_fails_signing_key() {
        let bundle = generate_key_bundle();
        let encrypted = protect_signing_key(&bundle.signing_key, b"right").unwrap();
        let result = unprotect_signing_key(&encrypted, b"wrong");
        assert!(result.is_err());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let bundle = generate_key_bundle();
        let password = b"password";

        let encrypted_enc = protect_encryption_key(&bundle.encryption_secret, password).unwrap();
        let decrypted = unprotect_encryption_key(&encrypted_enc, password).unwrap();

        let original_public = bundle.encryption_secret.public_key();
        let decrypted_public = decrypted.public_key();
        assert_eq!(original_public.to_bytes(), decrypted_public.to_bytes());
    }

    #[test]
    fn test_key_id_uniqueness() {
        let bundle1 = generate_key_bundle();
        let bundle2 = generate_key_bundle();

        // Different keys should have different IDs (with very high probability)
        assert_ne!(
            bundle1.encryption_public.key_id_hex(),
            bundle2.encryption_public.key_id_hex()
        );
        assert_ne!(
            bundle1.verifying_key.key_id_hex(),
            bundle2.verifying_key.key_id_hex()
        );
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn test_recovery_code_generation() {
        let code = RecoveryCode::generate();
        let hex = code.to_hex();
        assert_eq!(hex.len(), 32);
    }

    #[test]
    fn test_recovery_code_formatting() {
        let code = RecoveryCode::generate();
        let grouped = code.to_hex_grouped();
        assert_eq!(grouped.len(), 32 + 7); // 32 hex chars + 7 dashes
        assert!(grouped.contains('-'));
    }

    #[test]
    fn test_recovery_code_parsing() {
        let code = RecoveryCode::generate();
        let hex = code.to_hex();
        let grouped = code.to_hex_grouped();

        let parsed1 = RecoveryCode::from_hex(&hex).unwrap();
        let parsed2 = RecoveryCode::from_hex(&grouped).unwrap();

        assert_eq!(parsed1.as_bytes(), code.as_bytes());
        assert_eq!(parsed2.as_bytes(), code.as_bytes());
    }

    #[test]
    fn test_recovery_encrypted_keys_roundtrip() {
        let bundle = generate_key_bundle();
        let (code, encrypted) = create_recovery_encrypted_keys(&bundle).unwrap();

        let decrypted = decrypt_with_recovery_code(
            &encrypted,
            &code,
            &bundle.encryption_public,
            &bundle.verifying_key,
        )
        .unwrap();

        // Verify keys match
        assert_eq!(
            decrypted.encryption_public.to_bytes(),
            bundle.encryption_public.to_bytes()
        );
        assert_eq!(
            decrypted.verifying_key.to_bytes(),
            bundle.verifying_key.to_bytes()
        );

        // Verify signing works
        let data = b"test";
        let sig = decrypted.signing_key.sign(data);
        decrypted.verifying_key.verify(data, &sig).unwrap();
    }

    #[test]
    fn test_wrong_recovery_code_fails() {
        let bundle = generate_key_bundle();
        let (_code, encrypted) = create_recovery_encrypted_keys(&bundle).unwrap();
        let wrong_code = RecoveryCode::generate();

        let result = decrypt_with_recovery_code(
            &encrypted,
            &wrong_code,
            &bundle.encryption_public,
            &bundle.verifying_key,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_recovery_serialization() {
        let bundle = generate_key_bundle();
        let (code, encrypted) = create_recovery_encrypted_keys(&bundle).unwrap();

        let base64 = encrypted.encode();
        let parsed = RecoveryEncryptedKeys::decode(&base64).unwrap();

        let decrypted = decrypt_with_recovery_code(
            &parsed,
            &code,
            &bundle.encryption_public,
            &bundle.verifying_key,
        )
        .unwrap();

        assert_eq!(
            decrypted.encryption_public.to_bytes(),
            bundle.encryption_public.to_bytes()
        );
    }

    #[test]
    fn test_try_recover_from_list() {
        let bundle = generate_key_bundle();
        let (correct_code, correct_encrypted) = create_recovery_encrypted_keys(&bundle).unwrap();

        // Create some decoy encrypted keys (with different recovery codes)
        let bundle2 = generate_key_bundle();
        let (_, decoy1) = create_recovery_encrypted_keys(&bundle2).unwrap();
        let bundle3 = generate_key_bundle();
        let (_, decoy2) = create_recovery_encrypted_keys(&bundle3).unwrap();

        let list = vec![decoy1, correct_encrypted, decoy2];

        let (recovered, idx) = try_recover_from_list(
            &list,
            &correct_code,
            &bundle.encryption_public,
            &bundle.verifying_key,
        )
        .unwrap();

        assert_eq!(idx, 1);
        assert_eq!(
            recovered.encryption_public.to_bytes(),
            bundle.encryption_public.to_bytes()
        );
    }

    #[test]
    fn test_parse_recovery_file() {
        let bundle = generate_key_bundle();
        let (_, encrypted1) = create_recovery_encrypted_keys(&bundle).unwrap();
        let (_, encrypted2) = create_recovery_encrypted_keys(&bundle).unwrap();

        let file_contents = format!(
            "# Recovery keys for key {}\n{}\n{}\n",
            bundle.encryption_public.key_id_hex(),
            encrypted1.encode(),
            encrypted2.encode()
        );

        let parsed = parse_recovery_file(&file_contents).unwrap();
        assert_eq!(parsed.len(), 2);
    }
}
