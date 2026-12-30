//! Wrappers around encryption & signing algorithms to present a single
//! interface for Curve25519 & P-384.
//!
//! With the addition of P-384, all calls using encryption should use this
//! interface to always be prepared for either scheme.

use aes_gcm::aead::OsRng;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{AesKey, CryptoError, EncryptionAlgorithm, SigningAlgorithm, suite_p384};

/// 25519 key IDs are the first 4 bytes of the public key.
const KEY_ID_LEN_25519: usize = 4;

fn to_array_32(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    <[u8; 32]>::try_from(bytes)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::InvalidKeyLength)
}

impl EncryptionAlgorithm {
    pub fn secret_key_len(&self) -> usize {
        match self {
            EncryptionAlgorithm::X25519 => 32,
            EncryptionAlgorithm::EcdhP384 => suite_p384::SECRET_KEY_LEN,
        }
    }
}

impl SigningAlgorithm {
    pub fn secret_key_len(&self) -> usize {
        match self {
            SigningAlgorithm::Ed25519 => 32,
            SigningAlgorithm::EcdsaP384 => suite_p384::SECRET_KEY_LEN,
        }
    }
}

//
// Encryption
//

/// Secret key for unwrapping AES keys.
#[derive(Clone)]
pub enum EncryptionSecretKey {
    X25519(StaticSecret),
    EcdhP384(p384::SecretKey),
}

impl EncryptionSecretKey {
    pub fn generate(algorithm: EncryptionAlgorithm) -> Self {
        match algorithm {
            EncryptionAlgorithm::X25519 => Self::X25519(StaticSecret::random_from_rng(OsRng)),
            EncryptionAlgorithm::EcdhP384 => Self::EcdhP384(suite_p384::generate_secret_key()),
        }
    }

    pub fn from_bytes(algorithm: EncryptionAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(match algorithm {
            EncryptionAlgorithm::X25519 => Self::X25519(StaticSecret::from(*to_array_32(bytes)?)),
            EncryptionAlgorithm::EcdhP384 => Self::EcdhP384(suite_p384::decode_secret_key(bytes)?),
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::X25519(key) => key.as_bytes().to_vec(),
            Self::EcdhP384(key) => suite_p384::encode_secret_key(key).to_vec(),
        })
    }

    pub fn algorithm(&self) -> EncryptionAlgorithm {
        match self {
            Self::X25519(_) => EncryptionAlgorithm::X25519,
            Self::EcdhP384(_) => EncryptionAlgorithm::EcdhP384,
        }
    }

    pub fn public_key(&self) -> EncryptionPublicKey {
        match self {
            Self::X25519(key) => EncryptionPublicKey::X25519(PublicKey::from(key)),
            Self::EcdhP384(key) => EncryptionPublicKey::EcdhP384(key.public_key()),
        }
    }

    /// Decrypt an AES key wrapped by `EncryptionPublicKey::wrap_aes_key`.
    pub fn unwrap_aes_key(&self, wrapped: &[u8]) -> Result<AesKey, CryptoError> {
        match self {
            Self::X25519(key) => {
                super::decrypt_aes_key(&super::EncryptedAesKey::from_bytes(wrapped)?, key)
            }
            Self::EcdhP384(key) => suite_p384::unwrap_aes_key(wrapped, key),
        }
    }
}

/// Public key for wrapping AES keys for a recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionPublicKey {
    X25519(PublicKey),
    EcdhP384(p384::PublicKey),
}

impl EncryptionPublicKey {
    pub fn from_bytes(algorithm: EncryptionAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(match algorithm {
            EncryptionAlgorithm::X25519 => Self::X25519(PublicKey::from(*to_array_32(bytes)?)),
            EncryptionAlgorithm::EcdhP384 => Self::EcdhP384(suite_p384::decode_public_key(bytes)?),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.as_bytes().to_vec(),
            Self::EcdhP384(key) => suite_p384::encode_public_key(key).to_vec(),
        }
    }

    pub fn algorithm(&self) -> EncryptionAlgorithm {
        match self {
            Self::X25519(_) => EncryptionAlgorithm::X25519,
            Self::EcdhP384(_) => EncryptionAlgorithm::EcdhP384,
        }
    }

    /// Hex prefix of the public key: 8 chars for X25519, 10 for P-384.
    pub fn key_id_hex(&self) -> String {
        match self {
            Self::X25519(key) => hex::encode(&key.as_bytes()[..KEY_ID_LEN_25519]),
            Self::EcdhP384(key) => suite_p384::key_id_hex(key),
        }
    }

    /// Encrypt an AES key so that only the owner of this key can decrypt it.
    pub fn wrap_aes_key(&self, aes_key: &AesKey) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::X25519(key) => Ok(super::encrypt_aes_key(aes_key, key)?.to_bytes()),
            Self::EcdhP384(key) => Ok(suite_p384::wrap_aes_key(aes_key, key)?.to_vec()),
        }
    }
}

// --

//
// Signing
//

/// Secret key for signing.
#[derive(Clone)]
pub enum SigningSecretKey {
    Ed25519(SigningKey),
    EcdsaP384(p384::SecretKey),
}

impl SigningSecretKey {
    pub fn generate(algorithm: SigningAlgorithm) -> Self {
        match algorithm {
            SigningAlgorithm::Ed25519 => Self::Ed25519(SigningKey::generate(&mut OsRng)),
            SigningAlgorithm::EcdsaP384 => Self::EcdsaP384(suite_p384::generate_secret_key()),
        }
    }

    pub fn from_bytes(algorithm: SigningAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(match algorithm {
            SigningAlgorithm::Ed25519 => {
                Self::Ed25519(SigningKey::from_bytes(&*to_array_32(bytes)?))
            }
            SigningAlgorithm::EcdsaP384 => Self::EcdsaP384(suite_p384::decode_secret_key(bytes)?),
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Ed25519(key) => key.as_bytes().to_vec(),
            Self::EcdsaP384(key) => suite_p384::encode_secret_key(key).to_vec(),
        })
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Ed25519(_) => SigningAlgorithm::Ed25519,
            Self::EcdsaP384(_) => SigningAlgorithm::EcdsaP384,
        }
    }

    pub fn public_key(&self) -> SigningPublicKey {
        match self {
            Self::Ed25519(key) => SigningPublicKey::Ed25519(key.verifying_key()),
            Self::EcdsaP384(key) => SigningPublicKey::EcdsaP384(key.public_key()),
        }
    }

    /// Signature length (bytes):
    /// - Ed25519: 64
    /// - ECDSA P-384: 96
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => super::sign(data, key).to_bytes().to_vec(),
            Self::EcdsaP384(key) => suite_p384::sign(data, key).to_vec(),
        }
    }
}

/// Public key for verifying signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningPublicKey {
    Ed25519(VerifyingKey),
    EcdsaP384(p384::PublicKey),
}

impl SigningPublicKey {
    pub fn from_bytes(algorithm: SigningAlgorithm, bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(match algorithm {
            SigningAlgorithm::Ed25519 => Self::Ed25519(
                VerifyingKey::from_bytes(&*to_array_32(bytes)?)
                    .map_err(|_| CryptoError::InvalidFormat)?,
            ),
            SigningAlgorithm::EcdsaP384 => Self::EcdsaP384(suite_p384::decode_public_key(bytes)?),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.as_bytes().to_vec(),
            Self::EcdsaP384(key) => suite_p384::encode_public_key(key).to_vec(),
        }
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Ed25519(_) => SigningAlgorithm::Ed25519,
            Self::EcdsaP384(_) => SigningAlgorithm::EcdsaP384,
        }
    }

    /// Hex prefix of the public key:
    /// - 8 chars for Ed25519
    /// - 10 chars for P-384 (+2 b/c SEC1-encoding uses fixed 2-byte prefix)
    pub fn key_id_hex(&self) -> String {
        match self {
            Self::Ed25519(key) => hex::encode(&key.as_bytes()[..KEY_ID_LEN_25519]),
            Self::EcdsaP384(key) => suite_p384::key_id_hex(key),
        }
    }

    pub fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        match self {
            Self::Ed25519(key) => {
                let signature =
                    Signature::from_slice(signature).map_err(|_| CryptoError::SignatureInvalid)?;
                super::verify(data, &signature, key)
            }
            Self::EcdsaP384(key) => suite_p384::verify(data, signature, key),
        }
    }
}

// --

#[cfg(test)]
mod tests {
    use super::super::*;

    fn bundles() -> [KeyBundle; 2] {
        [
            generate_key_bundle_for(EncryptionAlgorithm::X25519, SigningAlgorithm::Ed25519),
            generate_key_bundle_for(EncryptionAlgorithm::EcdhP384, SigningAlgorithm::EcdsaP384),
        ]
    }

    #[test]
    fn test_p384_algorithm_names_are_unchanged() {
        // Ensure the algorithm names don't change b/c they're persisted in key
        // metadata.
        assert_eq!(EncryptionAlgorithm::EcdhP384.as_str(), "ECDH-P384");
        assert_eq!(SigningAlgorithm::EcdsaP384.as_str(), "ECDSA-P384");
        assert_eq!(
            EncryptionAlgorithm::from_name("ECDH-P384"),
            Some(EncryptionAlgorithm::EcdhP384)
        );
        assert_eq!(
            SigningAlgorithm::from_name("ECDSA-P384"),
            Some(SigningAlgorithm::EcdsaP384)
        );
        assert_eq!(EncryptionAlgorithm::from_name("ECDSA-P384"), None);
        assert_eq!(SigningAlgorithm::from_name("ECDH-P384"), None);
    }

    #[test]
    fn test_default_bundle_algorithms() {
        let bundle = generate_key_bundle();
        assert_eq!(
            bundle.encryption_public.algorithm(),
            EncryptionAlgorithm::EcdhP384
        );
        assert_eq!(
            bundle.verifying_key.algorithm(),
            SigningAlgorithm::EcdsaP384
        );
    }

    #[test]
    fn test_key_bytes_roundtrip_sanity_check() {
        for b in bundles() {
            let enc_alg = b.encryption_secret.algorithm();
            let secret =
                EncryptionSecretKey::from_bytes(enc_alg, &b.encryption_secret.to_bytes()).unwrap();
            assert_eq!(secret.public_key(), b.encryption_public);
            let public =
                EncryptionPublicKey::from_bytes(enc_alg, &b.encryption_public.to_bytes()).unwrap();
            assert_eq!(public, b.encryption_public);

            let sign_alg = b.signing_key.algorithm();
            let secret = SigningSecretKey::from_bytes(sign_alg, &b.signing_key.to_bytes()).unwrap();
            assert_eq!(secret.public_key(), b.verifying_key);
            let public =
                SigningPublicKey::from_bytes(sign_alg, &b.verifying_key.to_bytes()).unwrap();
            assert_eq!(public, b.verifying_key);
        }
    }

    #[test]
    fn test_key_bytes_reject_other_scheme() {
        let [a, b] = bundles();
        for (alg, other) in [
            (EncryptionAlgorithm::X25519, &b),
            (EncryptionAlgorithm::EcdhP384, &a),
        ] {
            assert!(
                EncryptionSecretKey::from_bytes(alg, &other.encryption_secret.to_bytes()).is_err()
            );
            assert!(
                EncryptionPublicKey::from_bytes(alg, &other.encryption_public.to_bytes()).is_err()
            );
        }
        for (alg, other) in [
            (SigningAlgorithm::Ed25519, &b),
            (SigningAlgorithm::EcdsaP384, &a),
        ] {
            assert!(SigningSecretKey::from_bytes(alg, &other.signing_key.to_bytes()).is_err());
            assert!(SigningPublicKey::from_bytes(alg, &other.verifying_key.to_bytes()).is_err());
        }
    }

    #[test]
    fn test_key_ids_are_public_key_prefixes() {
        for (b, len) in bundles().iter().zip([8, 10]) {
            let (enc_id, sign_id) = b.key_ids_hex();
            assert_eq!((enc_id.len(), sign_id.len()), (len, len));
            assert!(hex::encode(b.encryption_public.to_bytes()).starts_with(&enc_id));
            assert!(hex::encode(b.verifying_key.to_bytes()).starts_with(&sign_id));
        }
    }

    #[test]
    fn test_wrap_and_sign() {
        let [a, b] = bundles();
        for (key, other) in [(&a, &b), (&b, &a)] {
            let aes_key = generate_aes_key();
            let wrapped = key.encryption_public.wrap_aes_key(&aes_key).unwrap();
            let unwrapped = key.encryption_secret.unwrap_aes_key(&wrapped).unwrap();
            assert_eq!(unwrapped.as_bytes(), aes_key.as_bytes());
            assert!(other.encryption_secret.unwrap_aes_key(&wrapped).is_err());

            let signature = key.signing_key.sign(b"data");
            assert!(key.verifying_key.verify(b"data", &signature).is_ok());
            assert!(key.verifying_key.verify(b"other", &signature).is_err());
            assert!(other.verifying_key.verify(b"data", &signature).is_err());
        }
    }

    #[test]
    fn test_protected_keys_roundtrip() {
        for b in bundles() {
            let enc = b.export_encryption_secret_protected(b"pw").unwrap();
            let enc = EncryptedEncryptionKey::from_bytes(enc.algorithm, &enc.to_bytes()).unwrap();
            let secret = unprotect_encryption_key(&enc, b"pw").unwrap();
            assert_eq!(secret.public_key(), b.encryption_public);
            assert!(unprotect_encryption_key(&enc, b"wrong").is_err());

            let sign = b.export_signing_key_protected(b"pw").unwrap();
            let sign = EncryptedSigningKey::from_bytes(sign.algorithm, &sign.to_bytes()).unwrap();
            let secret = unprotect_signing_key(&sign, b"pw").unwrap();
            assert_eq!(secret.public_key(), b.verifying_key);
        }
    }

    #[test]
    fn test_recovery_roundtrip() {
        let mut file = String::from("# comment\n");
        let mut codes = Vec::new();
        let bundles = bundles();
        for b in &bundles {
            let (code, encrypted) = create_recovery_encrypted_keys(b).unwrap();
            file.push_str(&encrypted.encode());
            file.push('\n');
            codes.push(code);
        }
        // A file may mix both formats
        let entries = parse_recovery_file(&file).unwrap();
        for (i, b) in bundles.iter().enumerate() {
            assert_eq!(entries[i].key_id, b.encryption_public.key_id_hex());
            let (recovered, idx) =
                try_recover_from_list(&entries, &codes[i], &b.encryption_public, &b.verifying_key)
                    .unwrap();
            assert_eq!(idx, i);
            assert_eq!(
                recovered.encryption_secret.public_key(),
                b.encryption_public
            );
            assert_eq!(recovered.signing_key.public_key(), b.verifying_key);
        }
    }

    #[test]
    fn test_recovery_formats() {
        let [a, b] = bundles();
        // 25519 keeps the original unprefixed layout
        let (_, v1) = create_recovery_encrypted_keys(&a).unwrap();
        let bytes = STANDARD.decode(v1.encode()).unwrap();
        assert_eq!(bytes.len(), 4 + 16 + 12 + 12 + 4 + 48 + 4 + 48);
        assert_eq!(bytes[..4], a.encryption_public.to_bytes()[..4]);
        assert_eq!(bytes[4..20], v1.salt);
        assert_eq!(bytes[20..32], v1.nonce_enc);
        assert_eq!(bytes[32..44], v1.nonce_sign);

        let (_, v2) = create_recovery_encrypted_keys(&b).unwrap();
        let line = v2.encode();
        assert!(line.starts_with("v2:"));
        assert!(RecoveryEncryptedKeys::decode(&line[3..]).is_err());
        assert!(RecoveryEncryptedKeys::decode("v2:").is_err());
        assert!(RecoveryEncryptedKeys::decode("").is_err());
    }
}
