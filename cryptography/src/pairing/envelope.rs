// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Cryptographic encryption primitives for DeRec message protection.
//!
//! This module provides ECIES-style hybrid encryption using:
//!
//! - secp256k1 ECDH (via `ecies`)
//! - AES-256-GCM (via `channel`)
//!
//! # Purpose
//!
//! In the DeRec protocol, pairing messages are:
//!
//! 1. **Encrypted for the recipient** using this module
//! 2. Placed inside a `DeRecMessage` envelope
//! 3. Sent over the wire
//!
//! This module implements step (1): **public-key encryption of message payloads**.
//!
//! # Design
//!
//! The encryption scheme follows a standard ECIES pattern:
//!
//! ## Encryption
//!
//! 1. Generate ephemeral keypair `(esk, epk)`
//! 2. Derive shared key using ECDH:
//!    ```text
//!    shared_key = ECDH(esk, receiver_public_key)
//!    ```
//! 3. Encrypt payload using AES-256-GCM
//! 4. Output:
//!
//! ```text
//! [u32 epk_len][epk_bytes][ciphertext]
//! ```
//!
//! `epk_len` is little-endian and always 65: `epk_bytes` is the uncompressed
//! secp256k1 point [`ecies::generate_key`] writes.
//!
//! ## Decryption
//!
//! 1. Extract `epk`, refusing any `epk_len` but 65 and any `epk` that is not
//!    the one encoding of its point. The ciphertext does not authenticate
//!    them, so this is what leaves a sealed message a single encoding: no
//!    altered copy of it decrypts.
//! 2. Derive shared key:
//!    ```text
//!    shared_key = ECDH(receiver_secret_key, epk)
//!    ```
//! 3. Decrypt ciphertext
//!
//! # Responsibilities
//!
//! This module:
//!
//! - encrypts arbitrary bytes to a recipient public key
//! - decrypts ciphertext using a recipient secret key
//!
//! This module does **not**:
//!
//! - know about `DeRecMessage`
//! - perform signing
//! - enforce protocol semantics
//!
//! # Security properties
//!
//! - Confidentiality via AES-256-GCM
//! - Integrity via GCM authentication tag
//! - Forward secrecy via ephemeral keys
//!
//! # Usage
//!
//! ```rust
//! use derec_cryptography::pairing::{envelope, ecies};
//! use rand::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//!
//! // `generate_key` returns the secret key first, then the public key.
//! let (secret_key, public_key) = ecies::generate_key(&mut UnwrapErr(SysRng)).unwrap();
//!
//! let ciphertext = envelope::encrypt(b"hello derec", &public_key).unwrap();
//! let plaintext = envelope::decrypt(&ciphertext, &secret_key).unwrap();
//!
//! assert_eq!(plaintext, b"hello derec");
//! ```

use crate::channel;
use crate::pairing::{DerecEncryptionError, ecies};
use crate::random;
use rand::Rng as _;

/// Length of nonce used for AES-GCM (we reuse 32 bytes but only first 12 are used)
const NONCE_SIZE: usize = 32;

/// Encrypts a payload to a recipient public key using ECIES.
///
/// Output format:
///
/// ```text
/// [u32 epk_len][epk_bytes][ciphertext]
/// ```
///
/// # Arguments
///
/// * `plaintext` - Message bytes to encrypt
/// * `public_key` - Recipient secp256k1 public key (SEC1 encoding)
///
/// # Returns
///
/// Encrypted bytes including ephemeral public key and ciphertext.
///
/// # Errors
///
/// Returns [`DerecEncryptionError`] if:
///
/// - key is invalid
/// - encryption fails
///
/// # Example
///
/// ```rust
/// use derec_cryptography::pairing::{envelope, ecies};
/// use rand::rand_core::UnwrapErr;
/// use rand::rngs::SysRng;
///
/// let (_secret_key, public_key) = ecies::generate_key(&mut UnwrapErr(SysRng)).unwrap();
///
/// let ciphertext = envelope::encrypt(b"hello", &public_key).unwrap();
/// assert!(!ciphertext.is_empty());
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(plaintext_len = bytes.len(), public_key_len = public_key.len()))
)]
pub fn encrypt(bytes: &[u8], public_key: &[u8]) -> Result<Vec<u8>, DerecEncryptionError> {
    if public_key.is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("recipient public key is empty");
        return Err(DerecEncryptionError::InvalidPublicKey);
    }

    let (esk, epk) = ecies::generate_key(&mut random::os_rng()).map_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "ephemeral keypair generation failed");
        DerecEncryptionError::EncryptionFailed
    })?;

    let shared = ecies::derive_shared_key(&esk, public_key).map_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "ECDH shared key derivation failed");
        DerecEncryptionError::EncryptionFailed
    })?;

    let mut nonce = [0u8; NONCE_SIZE];
    random::os_rng().fill_bytes(&mut nonce);

    let ciphertext = channel::encrypt_message(bytes, &shared, &nonce).map_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "AES-GCM encryption failed");
        DerecEncryptionError::EncryptionFailed
    })?;

    let out = Sealed {
        epk: &epk,
        encrypted: &ciphertext,
    }
    .to_bytes();

    #[cfg(feature = "logging")]
    tracing::info!(output_len = out.len(), "payload encrypted");

    Ok(out)
}

/// Decrypts a ciphertext produced by [`encrypt`].
///
/// Expected format:
///
/// ```text
/// [u32 epk_len][epk_bytes][ciphertext]
/// ```
///
/// # Arguments
///
/// * `ciphertext` - Encrypted message
/// * `secret_key` - Recipient secp256k1 private key
///
/// # Returns
///
/// Decrypted plaintext bytes.
///
/// # Errors
///
/// Returns [`DerecEncryptionError`] if:
///
/// - format is invalid ([`DerecEncryptionError::InvalidFormat`]), including an
///   `epk_len` other than 65
/// - key is invalid, including an `epk` that is not the one encoding of its
///   point ([`DerecEncryptionError::DecryptionFailed`])
/// - authentication fails
///
/// # Example
///
/// ```rust
/// use derec_cryptography::pairing::{envelope, ecies};
/// use rand::rand_core::UnwrapErr;
/// use rand::rngs::SysRng;
///
/// let (secret_key, public_key) = ecies::generate_key(&mut UnwrapErr(SysRng)).unwrap();
/// let ciphertext = envelope::encrypt(b"hello", &public_key).unwrap();
///
/// let plaintext = envelope::decrypt(&ciphertext, &secret_key).unwrap();
/// assert_eq!(plaintext, b"hello");
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(ciphertext_len = ciphertext.len()))
)]
pub fn decrypt(ciphertext: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, DerecEncryptionError> {
    let Sealed { epk, encrypted } = Sealed::try_from(ciphertext)?;

    let shared = ecies::derive_shared_key(secret_key, epk).map_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "ECDH shared key derivation failed");
        DerecEncryptionError::DecryptionFailed
    })?;

    let plaintext = channel::decrypt_message(encrypted, &shared).map_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "AES-GCM decryption failed");
        DerecEncryptionError::DecryptionFailed
    })?;

    #[cfg(feature = "logging")]
    tracing::info!(plaintext_len = plaintext.len(), "payload decrypted");

    Ok(plaintext)
}

/// The layout [`encrypt`] writes and [`decrypt`] reads:
///
/// ```text
/// [u32 epk_len, little-endian][epk][AES-GCM ciphertext]
/// ```
///
/// AES-GCM does not authenticate `epk_len` or `epk`, so reading accepts
/// only the length [`ecies::generate_key`] writes; [`ecies::derive_shared_key`]
/// then accepts `epk` only in the one encoding of its point.
struct Sealed<'a> {
    epk: &'a [u8],
    encrypted: &'a [u8],
}

impl Sealed<'_> {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.epk.len() + self.encrypted.len());
        out.extend_from_slice(&(self.epk.len() as u32).to_le_bytes());
        out.extend_from_slice(self.epk);
        out.extend_from_slice(self.encrypted);
        out
    }
}

impl<'a> TryFrom<&'a [u8]> for Sealed<'a> {
    type Error = DerecEncryptionError;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let Some((epk_len, rest)) = bytes.split_first_chunk::<4>() else {
            #[cfg(feature = "logging")]
            tracing::warn!(
                got = bytes.len(),
                "ciphertext too short to contain epk length prefix"
            );
            return Err(DerecEncryptionError::InvalidFormat);
        };

        let epk_len = u32::from_le_bytes(*epk_len);
        if usize::try_from(epk_len).ok() != Some(ecies::PUBLIC_KEY_SIZE_IN_BYTES) {
            #[cfg(feature = "logging")]
            tracing::warn!(
                epk_len = epk_len,
                "ephemeral public key length is not the protocol's fixed size"
            );
            return Err(DerecEncryptionError::InvalidFormat);
        }

        let Some((epk, encrypted)) = rest.split_at_checked(ecies::PUBLIC_KEY_SIZE_IN_BYTES) else {
            #[cfg(feature = "logging")]
            tracing::warn!(
                ciphertext_len = bytes.len(),
                "ciphertext truncated; epk section incomplete"
            );
            return Err(DerecEncryptionError::InvalidFormat);
        };

        Ok(Self { epk, encrypted })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::ecies;

    fn generate_recipient_keypair() -> (Vec<u8>, Vec<u8>) {
        ecies::generate_key(&mut random::os_rng()).expect("failed to generate recipient keypair")
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let (secret_key, public_key) = generate_recipient_keypair();
        let plaintext = b"hello derec envelope";

        let ciphertext = encrypt(plaintext, &public_key).expect("encryption should succeed");
        let decrypted = decrypt(&ciphertext, &secret_key).expect("decryption should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip_empty_plaintext() {
        let (secret_key, public_key) = generate_recipient_keypair();
        let plaintext = b"";

        let ciphertext = encrypt(plaintext, &public_key).expect("encryption should succeed");
        let decrypted = decrypt(&ciphertext, &secret_key).expect("decryption should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_rejects_empty_public_key() {
        let err = encrypt(b"hello", &[]).expect_err("empty public key should fail");

        assert!(matches!(err, DerecEncryptionError::InvalidPublicKey));
    }

    #[test]
    fn test_decrypt_rejects_too_short_ciphertext() {
        let err = decrypt(&[1, 2, 3], &[42; 32]).expect_err("short ciphertext should fail");

        assert!(matches!(err, DerecEncryptionError::InvalidFormat));
    }

    #[test]
    fn test_decrypt_rejects_truncated_ephemeral_key_section() {
        let ciphertext = {
            let epk_len = 100u32.to_le_bytes();
            let mut out = Vec::new();
            out.extend_from_slice(&epk_len);
            out.extend_from_slice(&[1, 2, 3, 4, 5]);
            out
        };

        let err = decrypt(&ciphertext, &[7; 32]).expect_err("truncated epk section should fail");

        assert!(matches!(err, DerecEncryptionError::InvalidFormat));
    }

    /// A length prefix of `u32::MAX` would wrap `4 + epk_len` on a 32-bit
    /// target; it is refused for not being the fixed size.
    #[test]
    fn a_maximal_length_prefix_alone_is_refused() {
        let err = decrypt(&[0xFF; 4], &[7; 32]).expect_err("bare prefix should fail");

        assert!(matches!(err, DerecEncryptionError::InvalidFormat));
    }

    /// Splices `epk` and `epk_len` into a sealed message in place of its own.
    fn with_epk(ciphertext: &[u8], epk: &[u8]) -> Vec<u8> {
        let sealed = &ciphertext[4 + ecies::PUBLIC_KEY_SIZE_IN_BYTES..];
        let mut out = (epk.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(epk);
        out.extend_from_slice(sealed);
        out
    }

    fn epk_of(ciphertext: &[u8]) -> Vec<u8> {
        ciphertext[4..4 + ecies::PUBLIC_KEY_SIZE_IN_BYTES].to_vec()
    }

    #[test]
    fn an_ephemeral_key_with_trailing_bytes_is_refused() {
        let (secret_key, public_key) = generate_recipient_keypair();
        let ciphertext = encrypt(b"hello", &public_key).unwrap();
        let mut epk = epk_of(&ciphertext);
        epk.push(0);

        let err = decrypt(&with_epk(&ciphertext, &epk), &secret_key)
            .expect_err("a longer epk should fail");
        assert!(matches!(err, DerecEncryptionError::InvalidFormat));
    }

    #[test]
    fn an_ephemeral_key_with_altered_flag_bits_is_refused() {
        let (secret_key, public_key) = generate_recipient_keypair();
        let ciphertext = encrypt(b"hello", &public_key).unwrap();
        assert_eq!(
            decrypt(&with_epk(&ciphertext, &epk_of(&ciphertext)), &secret_key).unwrap(),
            b"hello"
        );

        for bit in 0..8 {
            let mut epk = epk_of(&ciphertext);
            epk[ecies::PUBLIC_KEY_SIZE_IN_BYTES - 1] ^= 1 << bit;
            assert!(
                decrypt(&with_epk(&ciphertext, &epk), &secret_key).is_err(),
                "flag bit {bit} altered still decrypts"
            );
        }
    }

    #[test]
    fn the_point_at_infinity_as_ephemeral_key_is_refused() {
        use ark_serialize::CanonicalSerialize;

        let (secret_key, public_key) = generate_recipient_keypair();
        let ciphertext = encrypt(b"hello", &public_key).unwrap();
        let mut infinity = Vec::new();
        ark_secp256k1::Affine::identity()
            .serialize_uncompressed(&mut infinity)
            .unwrap();
        assert_eq!(infinity.len(), ecies::PUBLIC_KEY_SIZE_IN_BYTES);

        let err = decrypt(&with_epk(&ciphertext, &infinity), &secret_key)
            .expect_err("the point at infinity should fail");
        assert!(matches!(err, DerecEncryptionError::DecryptionFailed));
    }

    #[test]
    fn test_decrypt_with_wrong_secret_key_fails() {
        let (_correct_secret_key, public_key) = generate_recipient_keypair();
        let (wrong_secret_key, _) = generate_recipient_keypair();

        let ciphertext = encrypt(b"hello", &public_key).expect("encryption should succeed");
        let err = decrypt(&ciphertext, &wrong_secret_key)
            .expect_err("decryption with wrong secret key should fail");

        assert!(matches!(err, DerecEncryptionError::DecryptionFailed));
    }

    #[test]
    fn test_decrypt_with_tampered_ciphertext_fails() {
        let (secret_key, public_key) = generate_recipient_keypair();
        let mut ciphertext =
            encrypt(b"hello tamper test", &public_key).expect("encryption should succeed");

        let epk_len =
            u32::from_le_bytes(ciphertext[0..4].try_into().expect("valid length prefix")) as usize;
        let ciphertext_offset = 4 + epk_len;

        assert!(
            ciphertext.len() > ciphertext_offset,
            "ciphertext payload should not be empty"
        );

        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;

        let err = decrypt(&ciphertext, &secret_key)
            .expect_err("tampered ciphertext should fail authentication");

        assert!(matches!(err, DerecEncryptionError::DecryptionFailed));
    }

    #[test]
    fn test_ciphertext_contains_ephemeral_key_prefix() {
        let (_secret_key, public_key) = generate_recipient_keypair();
        let ciphertext = encrypt(b"format check", &public_key).expect("encryption should succeed");

        assert!(
            ciphertext.len() >= 5,
            "ciphertext should include length prefix and payload"
        );

        let epk_len =
            u32::from_le_bytes(ciphertext[0..4].try_into().expect("valid length prefix")) as usize;

        assert!(epk_len > 0, "ephemeral public key length must be non-zero");
        assert!(
            ciphertext.len() > 4 + epk_len,
            "ciphertext should include encrypted payload after the ephemeral public key"
        );
    }
}
