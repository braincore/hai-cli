//! P-384 encryption and signing primitives.
//!
//! - `ECDH-P384`: AES key wrap using ephemeral ECDH + HKDF-SHA384 +
//!   AES-256-GCM.
//! - `ECDSA-P384`: ECDSA with SHA-384 and fixed-size `r || s` signatures.
//!
//! Public keys are always SEC1 compressed. Other SEC1 encodings are rejected
//! so that a key has exactly one encoding and therefore one key ID.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
};
use hkdf::Hkdf;
use p384::{
    NistP384, PublicKey, SecretKey,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::{ecdh::diffie_hellman, sec1::ToEncodedPoint},
};
use sha2::Sha384;
use zeroize::Zeroizing;

use super::{AesKey, CryptoError};

/// Names used in key metadata. Persisted, so they must never change.
pub const ENCRYPTION_ALGORITHM: &str = "ECDH-P384";
pub const SIGNING_ALGORITHM: &str = "ECDSA-P384";

/// SEC1 compressed point: tag (0x02 or 0x03) + x-coordinate.
pub const PUBLIC_KEY_LEN: usize = 49;
pub const SECRET_KEY_LEN: usize = 48;
pub const SIGNATURE_LEN: usize = 96;

/// SEC1 tag + 4 bytes of the x-coordinate.
pub const KEY_ID_LEN: usize = 5;

const NONCE_LEN: usize = 12;

/// 32-byte AES key + 16-byte GCM tag
const WRAPPED_CIPHERTEXT_LEN: usize = 48;
pub const WRAPPED_KEY_LEN: usize = PUBLIC_KEY_LEN + NONCE_LEN + WRAPPED_CIPHERTEXT_LEN;

const WRAP_INFO_LABEL: &[u8] = b"hai/ecdh-p384/aes-key-wrap/v1";

//
// Key encoding
//

/// Generate a secret key for either encryption or signing.
///
/// Do not use the same key for both purposes.
pub fn generate_secret_key() -> SecretKey {
    SecretKey::random(&mut OsRng)
}

pub fn encode_public_key(public_key: &PublicKey) -> [u8; PUBLIC_KEY_LEN] {
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out.copy_from_slice(public_key.to_encoded_point(true).as_bytes());
    out
}

/// Decode a compressed public key, checking that it's a valid curve point.
pub fn decode_public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    if bytes.len() != PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }
    // The SEC1 "compact" encoding (tag 0x05) has the same length.
    if !matches!(bytes[0], 0x02 | 0x03) {
        return Err(CryptoError::InvalidFormat);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::InvalidFormat)
}

pub fn encode_secret_key(secret_key: &SecretKey) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    out.copy_from_slice(&secret_key.to_bytes());
    out
}

pub fn decode_secret_key(bytes: &[u8]) -> Result<SecretKey, CryptoError> {
    if bytes.len() != SECRET_KEY_LEN {
        return Err(CryptoError::InvalidKeyLength);
    }
    SecretKey::from_slice(bytes).map_err(|_| CryptoError::InvalidFormat)
}

/// Key ID as hex: the first 5 bytes of the compressed public key.
///
/// It's a lookup label, not proof of a key's identity.
pub fn key_id_hex(public_key: &PublicKey) -> String {
    hex::encode(&encode_public_key(public_key)[..KEY_ID_LEN])
}

//
// AES key wrap (ECDH-P384)
//

/// Derive the wrapping key, binding it to both public keys.
fn derive_wrap_key(
    shared_secret: &[u8],
    ephemeral_public: &[u8; PUBLIC_KEY_LEN],
    recipient_public: &[u8; PUBLIC_KEY_LEN],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha384>::new(None, shared_secret);
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(
        &[WRAP_INFO_LABEL, ephemeral_public, recipient_public],
        &mut wrap_key[..],
    )
    .expect("32 bytes is valid for HKDF");
    wrap_key
}

/// Encrypt an AES key for a recipient.
///
/// Wire format:
/// ```text
/// [ephemeral_public (49)][nonce (12)][ciphertext (32 + 16-byte tag)]
/// ```
pub fn wrap_aes_key(
    aes_key: &AesKey,
    recipient_public: &PublicKey,
) -> Result<[u8; WRAPPED_KEY_LEN], CryptoError> {
    let ephemeral_secret = generate_secret_key();
    let ephemeral_public = encode_public_key(&ephemeral_secret.public_key());
    let shared_secret = diffie_hellman::<NistP384>(
        ephemeral_secret.to_nonzero_scalar(),
        recipient_public.as_affine(),
    );
    let wrap_key = derive_wrap_key(
        shared_secret.raw_secret_bytes(),
        &ephemeral_public,
        &encode_public_key(recipient_public),
    );
    let cipher =
        Aes256Gcm::new_from_slice(&wrap_key[..]).map_err(|_| CryptoError::EncryptionFailed)?;

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), aes_key.as_bytes().as_ref())
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut out = [0u8; WRAPPED_KEY_LEN];
    out[..PUBLIC_KEY_LEN].copy_from_slice(&ephemeral_public);
    out[PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + NONCE_LEN].copy_from_slice(&nonce);
    out[PUBLIC_KEY_LEN + NONCE_LEN..].copy_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an AES key wrapped by [`wrap_aes_key`].
pub fn unwrap_aes_key(wrapped: &[u8], recipient_secret: &SecretKey) -> Result<AesKey, CryptoError> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(CryptoError::InvalidFormat);
    }
    let (ephemeral_bytes, rest) = wrapped.split_at(PUBLIC_KEY_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);

    let ephemeral_public = decode_public_key(ephemeral_bytes)?;
    let shared_secret = diffie_hellman::<NistP384>(
        recipient_secret.to_nonzero_scalar(),
        ephemeral_public.as_affine(),
    );
    let wrap_key = derive_wrap_key(
        shared_secret.raw_secret_bytes(),
        &encode_public_key(&ephemeral_public),
        &encode_public_key(&recipient_secret.public_key()),
    );
    let cipher =
        Aes256Gcm::new_from_slice(&wrap_key[..]).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    AesKey::from_bytes(&plaintext)
}

//
// Signatures (ECDSA-P384)
//

/// Sign data using ECDSA with SHA-384.
pub fn sign(data: &[u8], secret_key: &SecretKey) -> [u8; SIGNATURE_LEN] {
    let signature: Signature = SigningKey::from(secret_key).sign(data);
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&signature.to_bytes());
    out
}

/// Verify a signature created by [`sign`].
///
/// ECDSA signatures are malleable: a third party can derive a second valid
/// signature for the same data. Don't use signatures as unique identifiers.
pub fn verify(data: &[u8], signature: &[u8], public_key: &PublicKey) -> Result<(), CryptoError> {
    let signature = Signature::from_slice(signature).map_err(|_| CryptoError::SignatureInvalid)?;
    VerifyingKey::from(public_key)
        .verify(data, &signature)
        .map_err(|_| CryptoError::SignatureInvalid)
}

// --

#[cfg(test)]
mod tests {
    use super::super::generate_aes_key;
    use super::*;

    #[test]
    fn test_public_key_roundtrip() {
        let public_key = generate_secret_key().public_key();
        let bytes = encode_public_key(&public_key);
        assert!(matches!(bytes[0], 0x02 | 0x03));
        assert_eq!(decode_public_key(&bytes).unwrap(), public_key);
    }

    #[test]
    fn test_public_key_rejects_other_encodings() {
        let public_key = generate_secret_key().public_key();
        let uncompressed = public_key.to_encoded_point(false);
        assert!(decode_public_key(uncompressed.as_bytes()).is_err());

        let mut compact = encode_public_key(&public_key);
        compact[0] = 0x05;
        assert!(decode_public_key(&compact).is_err());

        // x-coordinate exceeds the field modulus
        let mut bad_point = [0xffu8; PUBLIC_KEY_LEN];
        bad_point[0] = 0x02;
        assert!(decode_public_key(&bad_point).is_err());

        assert!(decode_public_key(&[]).is_err());
        assert!(decode_public_key(&[2u8; 32]).is_err());
    }

    #[test]
    fn test_secret_key_roundtrip() {
        let secret_key = generate_secret_key();
        let restored = decode_secret_key(&encode_secret_key(&secret_key)[..]).unwrap();
        assert_eq!(restored.public_key(), secret_key.public_key());

        assert!(decode_secret_key(&[1u8; 32]).is_err());
        assert!(decode_secret_key(&[0u8; SECRET_KEY_LEN]).is_err());
    }

    #[test]
    fn test_key_id_is_public_key_prefix() {
        let public_key = generate_secret_key().public_key();
        let key_id = key_id_hex(&public_key);
        assert_eq!(key_id.len(), 10);
        assert!(key_id.starts_with("02") || key_id.starts_with("03"));
        assert!(hex::encode(encode_public_key(&public_key)).starts_with(&key_id));
    }

    #[test]
    fn test_wrap_roundtrip() {
        let secret_key = generate_secret_key();
        let aes_key = generate_aes_key();
        let wrapped = wrap_aes_key(&aes_key, &secret_key.public_key()).unwrap();
        assert_eq!(wrapped.len(), 109);
        let unwrapped = unwrap_aes_key(&wrapped, &secret_key).unwrap();
        assert_eq!(unwrapped.as_bytes(), aes_key.as_bytes());
    }

    #[test]
    fn test_unwrap_rejects_wrong_key_and_tampering() {
        let secret_key = generate_secret_key();
        let wrapped = wrap_aes_key(&generate_aes_key(), &secret_key.public_key()).unwrap();

        assert!(unwrap_aes_key(&wrapped, &generate_secret_key()).is_err());
        assert!(unwrap_aes_key(&wrapped[..WRAPPED_KEY_LEN - 1], &secret_key).is_err());
        // Flipping the low bit of the tag negates the ephemeral point, which
        // leaves the ECDH output unchanged. Only the HKDF info catches it.
        for idx in [0, PUBLIC_KEY_LEN, WRAPPED_KEY_LEN - 1] {
            let mut tampered = wrapped;
            tampered[idx] ^= 1;
            assert!(unwrap_aes_key(&tampered, &secret_key).is_err());
        }
    }

    #[test]
    fn test_sign_verify() {
        let secret_key = generate_secret_key();
        let public_key = secret_key.public_key();
        let signature = sign(b"message", &secret_key);
        assert_eq!(signature.len(), 96);

        assert!(verify(b"message", &signature, &public_key).is_ok());
        assert!(verify(b"tampered", &signature, &public_key).is_err());
        assert!(verify(b"message", &signature[..64], &public_key).is_err());
        assert!(verify(b"message", &signature, &generate_secret_key().public_key()).is_err());
    }
}
