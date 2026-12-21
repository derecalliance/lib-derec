// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Cryptographic pairing module for Derec, providing secure key exchange mechanisms using ML-KEM and ECIES.
//!
//! This module defines the types and functions required to perform a two-party pairing protocol,
//! combining post-quantum (ML-KEM) and classical (ECIES) cryptography. The protocol enables two parties
//! to securely derive a shared 256-bit key using a combination of encapsulation/decapsulation and ECDH key exchange.
//!
//! # Roles
//! - **Initiator**: the party that creates and broadcasts the contact message.
//! - **Responder**: the party that receives the contact message and replies with the pairing request.
//!
//! # Modules
//! - `mlkem`: ML-KEM (Kyber) encapsulation/decapsulation primitives.
//! - `ecies`: ECIES (Elliptic Curve Integrated Encryption Scheme) primitives.
//!
//! # Error Handling
//! Defines `DerecPairingError` for error reporting throughout the pairing process.
//!
//! # Data Structures
//! - `PairingContactMessageMaterial`: Public material produced by the initiator and sent to the responder.
//! - `InitiatorSecretKeyMaterial`: Secret material held by the **initiator** during pairing.
//! - `ResponderSecretKeyMaterial`: Secret material held by the **responder** during pairing.
//! - `PairingSecretKeyMaterial`: Enum wrapping either role's secret material for unified storage.
//! - `PairingRequestMessageMaterial`: Public material produced by the responder and sent back to the initiator.
//! - `PairingSharedKey`: The final 256-bit shared key derived by both parties.
//!
//! # Protocol Overview
//! 1. **Contact Message Generation**: The initiator generates a contact message and secret material.
//! 2. **Pairing Request Message**: The responder uses the contact message to generate a request message and secret material.
//! 3. **Shared Key Derivation**: Both parties independently combine the ML-KEM and ECDH shared
//!    secrets into the handshake key, then hash it together with the initiator's fingerprint
//!    nonce into the channel key.
//!
//! # Handshake key
//!
//! [`finish_pairing_initiator`] and [`finish_pairing_responder`] combine the two shared secrets
//! with NIST SP 800-227's `KeyCombineCCAH`, which hashes them together with the ciphertexts that
//! produced them and the initiator's public keys, so the combined key stays IND-CCA secure while
//! either component is:
//!
//! ```text
//! handshake_key = SHA3-256( k1 || k2 || mlkem_ciphertext || responder_ecies_public_key
//!                        || initiator_mlkem_encapsulation_key || initiator_ecies_public_key
//!                        || "DeRec-pair-v1/ML-KEM-1024/secp256k1" )
//! ```
//!
//! Every input has a size the protocol fixes and is checked, so the concatenation is unambiguous
//! without length prefixes. Peers before protocol version 1.0 combine the shared secrets by XOR;
//! the deprecated [`finish_pairing_initiator_legacy`] and [`finish_pairing_responder_legacy`]
//! pair with them. Both parties must use the same pair of functions, or they derive different
//! keys.
//!
//! # Fingerprint commitment
//!
//! The responder picks every random input of the handshake key after it has
//! seen the initiator's public keys. The initiator therefore draws a random
//! [`FingerprintNonce`], publishes [`fingerprint_commitment`] with its keys,
//! and reveals the nonce only after the responder's pairing request has fixed
//! the handshake key. The channel key depends on both, so neither party can
//! steer it, and with it the fingerprint compared out of band, by searching
//! over its own contribution.
//!
//! # Functions
//! - `contact_message`: Generates a contact message and secret key material for the initiator.
//! - `pairing_request_message`: Generates a pairing request message and secret key material for the responder.
//! - `finish_pairing_responder`: Used by the responder to derive the shared key.
//! - `finish_pairing_initiator`: Used by the initiator to derive the shared key.
//!

use rand::Rng as _;
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use std::array;
use zeroize::Zeroizing;

pub mod ecies;
pub mod envelope;
mod error;
pub mod mlkem;
mod types;

pub use error::*;
pub use types::*;

/// Domain-separation label prefixed to the [`fingerprint_commitment`] hash.
const FINGERPRINT_COMMITMENT_LABEL: &[u8] = b"DeRec fingerprint commitment v1";

/// Domain-separation label prefixed to the [`channel_key`] hash.
const CHANNEL_KEY_LABEL: &[u8] = b"DeRec channel key v1";

/// Domain separator that ends the handshake-key hash, naming the composite
/// scheme as SP 800-227 asks.
const HANDSHAKE_KEY_LABEL: &[u8] = b"DeRec-pair-v1/ML-KEM-1024/secp256k1";

/// The ciphertexts and public keys the handshake key binds the shared
/// secrets to.
struct HandshakeTranscript<'a> {
    mlkem_ciphertext: &'a [u8],
    responder_ecies_public_key: &'a [u8],
    initiator_mlkem_encapsulation_key: &'a [u8],
    initiator_ecies_public_key: &'a [u8],
}

/// The handshake key: SP 800-227 `KeyCombineCCAH` over both shared secrets
/// and `transcript`. See the [module documentation](self#handshake-key).
fn handshake_key(
    mlkem_shared_secret: &[u8; 32],
    ecdh_shared_secret: &[u8; 32],
    transcript: &HandshakeTranscript<'_>,
) -> Result<Zeroizing<[u8; 32]>, DerecPairingError> {
    use sha3::{Digest, Sha3_256};

    check_size(transcript.mlkem_ciphertext, mlkem::CIPHERTEXT_SIZE_IN_BYTES)?;
    check_size(
        transcript.responder_ecies_public_key,
        ecies::PUBLIC_KEY_SIZE_IN_BYTES,
    )?;
    check_public_key_sizes(
        transcript.initiator_mlkem_encapsulation_key,
        transcript.initiator_ecies_public_key,
    )?;

    let mut hasher = Sha3_256::new();
    hasher.update(mlkem_shared_secret);
    hasher.update(ecdh_shared_secret);
    hasher.update(transcript.mlkem_ciphertext);
    hasher.update(transcript.responder_ecies_public_key);
    hasher.update(transcript.initiator_mlkem_encapsulation_key);
    hasher.update(transcript.initiator_ecies_public_key);
    hasher.update(HANDSHAKE_KEY_LABEL);
    Ok(Zeroizing::new(hasher.finalize().into()))
}

/// The handshake key of peers before protocol version 1.0: the ML-KEM
/// shared secret XOR the ECDH shared secret. It depends on the shared
/// secrets alone, not on the ciphertexts that produced them, so it does not
/// preserve IND-CCA security (SP 800-227 §4.6.3).
fn legacy_handshake_key(
    mlkem_shared_secret: &[u8; 32],
    ecdh_shared_secret: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(array::from_fn(|i| {
        mlkem_shared_secret[i] ^ ecdh_shared_secret[i]
    }))
}

/// Generates a contact message and corresponding secret key material for the initiator in the pairing protocol.
///
/// This function performs the following steps:
/// 1. Generates a fresh ML-KEM (Kyber) keypair for post-quantum encapsulation/decapsulation.
/// 2. Generates a fresh ECIES (Elliptic Curve Integrated Encryption Scheme) keypair for classical ECDH key exchange.
/// 3. Draws the [`FingerprintNonce`] the initiator commits to and later reveals.
/// 4. Packages the public components into a `PairingContactMessageMaterial` to be sent to the responder.
/// 5. Returns the secret components as `PairingSecretKeyMaterial` to be retained by the initiator.
///
/// # Arguments
/// * `entropy` - A 32-byte seed that MUST be secret, uniformly random and fresh for every
///   call: draw it from a cryptographically secure generator, as the example does. Every key
///   this function returns is derived from it, so anyone who knows or guesses it holds the
///   secret keys.
///
/// # Returns
/// - `Ok((PairingContactMessageMaterial, PairingSecretKeyMaterial))` on success, containing:
///     - The public contact message material to send to the responder.
///     - The secret key material to be kept by the initiator.
/// - `Err(DerecPairingError)` if key generation fails.
///
/// # Errors
/// Returns `DerecPairingError` if ECIES key generation fails.
///
/// # Example
/// ```rust
/// use derec_cryptography::pairing::*;
/// use rand::rand_core::UnwrapErr;
/// use rand::rngs::SysRng;
/// use rand::Rng;
///
/// let mut entropy = [0u8; 32];
/// UnwrapErr(SysRng).fill_bytes(&mut entropy);
/// let (contact_msg, secret_keys) = contact_message(entropy).unwrap();
/// // Send `contact_msg` to the responder, keep `secret_keys` for later.
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(role = "initiator"))
)]
pub fn contact_message(
    entropy: [u8; 32],
) -> Result<(PairingContactMessageMaterial, InitiatorSecretKeyMaterial), DerecPairingError> {
    let mut csprng = ChaCha20Rng::from_seed(entropy);
    let (dk, ek) = mlkem::generate_keypair(&mut csprng);
    let (sk, pk) = ecies::generate_key(&mut csprng).inspect_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "ECIES key generation failed");
    })?;
    let mut fingerprint_nonce = [0u8; 32];
    csprng.fill_bytes(&mut fingerprint_nonce);

    #[cfg(feature = "logging")]
    {
        tracing::debug!(
            mlkem_encapsulation_key_len = ek.len(),
            ecies_public_key_len = pk.len(),
            "keypairs generated"
        );
        tracing::trace!(
            mlkem_decapsulation_key_len = dk.len(),
            "secret key material ready — lengths only, no key bytes"
        );
        tracing::info!("contact message generated");
    }

    Ok((
        PairingContactMessageMaterial {
            mlkem_encapsulation_key: ek.clone(),
            ecies_public_key: pk.clone(),
        },
        InitiatorSecretKeyMaterial {
            mlkem_decapsulation_key: dk,
            ecies_secret_key: sk,
            mlkem_encapsulation_key: ek,
            ecies_public_key: pk,
            fingerprint_nonce,
        },
    ))
}

/// SHA-256 commitment that binds an initiator's [`FingerprintNonce`] to the
/// public keys it publishes.
///
/// The initiator publishes this with its keys: inline in an `InlineKeys`
/// contact, in the `PrePairResponse` otherwise. The responder holds it until
/// the pairing response reveals the nonce, and
/// [`finish_pairing_responder`] refuses a nonce that does not open it.
/// Covering the keys keeps a commitment made for one initiator's keys from
/// being replayed alongside another's.
///
/// # Domain
///
/// ```text
/// SHA-256( "DeRec fingerprint commitment v1"
///       || mlkem_encapsulation_key
///       || ecies_public_key
///       || fingerprint_nonce )
/// ```
///
/// The keys are concatenated without their lengths, so the hash binds them
/// only because each has a fixed size.
///
/// # Errors
///
/// [`DerecPairingError::InvalidSize`] if `mlkem_encapsulation_key` is not
/// [`mlkem::ENCAPSULATION_KEY_SIZE_IN_BYTES`] bytes or `ecies_public_key` is
/// not [`ecies::PUBLIC_KEY_SIZE_IN_BYTES`] bytes.
pub fn fingerprint_commitment(
    mlkem_encapsulation_key: &[u8],
    ecies_public_key: &[u8],
    fingerprint_nonce: &FingerprintNonce,
) -> Result<FingerprintCommitment, DerecPairingError> {
    use sha2::{Digest, Sha256};

    check_public_key_sizes(mlkem_encapsulation_key, ecies_public_key)?;

    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_COMMITMENT_LABEL);
    hasher.update(mlkem_encapsulation_key);
    hasher.update(ecies_public_key);
    hasher.update(fingerprint_nonce);
    Ok(hasher.finalize().into())
}

/// The channel key both parties derive from the handshake key and the
/// initiator's [`FingerprintNonce`].
///
/// Every message after pairing is encrypted under it, and the fingerprint
/// compared out of band is computed from it.
///
/// # Domain
///
/// ```text
/// SHA-256( "DeRec channel key v1" || handshake_key || fingerprint_nonce )
/// ```
///
/// where `handshake_key` combines the ML-KEM and ECDH shared secrets; see the
/// [module documentation](self#handshake-key).
pub fn channel_key(
    handshake_key: &[u8; 32],
    fingerprint_nonce: &FingerprintNonce,
) -> PairingSharedKey {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(CHANNEL_KEY_LABEL);
    hasher.update(handshake_key);
    hasher.update(fingerprint_nonce);
    hasher.finalize().into()
}

/// SHA-384 binding hash that commits an initiator's pairing public keys to a
/// `(nonce, channel_id)` session.
///
/// Used by `HashedKeys`-mode pairing: the initiator emits a `ContactMessage`
/// carrying only this 48-byte hash, and the scanner — after fetching the real
/// keys via a `PrePair` round-trip — recomputes the same hash and compares.
/// Mismatch means the published keys don't match the contact's commitment
/// (man-in-the-middle on the PrePair leg, swapped keys, etc.) and pairing
/// MUST be refused.
///
/// # Domain
///
/// ```text
/// SHA-384( mlkem_encapsulation_key
///       || ecies_public_key
///       || u64_be(nonce)
///       || u64_be(channel_id) )
/// ```
///
/// Integers are big-endian and the field order is fixed — both sides must
/// hash identical bytes, byte-for-byte, for the comparison to succeed. The
/// keys are concatenated without their lengths, so the hash binds them only
/// because each has a fixed size.
///
/// # Errors
///
/// [`DerecPairingError::InvalidSize`] if `mlkem_encapsulation_key` is not
/// [`mlkem::ENCAPSULATION_KEY_SIZE_IN_BYTES`] bytes or `ecies_public_key` is
/// not [`ecies::PUBLIC_KEY_SIZE_IN_BYTES`] bytes.
///
/// # Constant-time use
///
/// Returns the raw 48-byte digest. Callers MUST compare against
/// `ContactMessage.contact_binding_hash` with a constant-time equality
/// (`subtle::ConstantTimeEq`) — otherwise a timing oracle could leak which
/// prefix of the expected hash an attacker has guessed correctly.
pub fn contact_binding_hash(
    mlkem_encapsulation_key: &[u8],
    ecies_public_key: &[u8],
    nonce: u64,
    channel_id: u64,
) -> Result<[u8; 48], DerecPairingError> {
    use sha2::{Digest, Sha384};

    check_public_key_sizes(mlkem_encapsulation_key, ecies_public_key)?;

    let mut hasher = Sha384::new();
    hasher.update(mlkem_encapsulation_key);
    hasher.update(ecies_public_key);
    hasher.update(nonce.to_be_bytes());
    hasher.update(channel_id.to_be_bytes());
    Ok(hasher.finalize().into())
}

/// Refuses public keys of any size but the protocol's, which is what makes
/// their plain concatenation in a hash unambiguous.
fn check_public_key_sizes(
    mlkem_encapsulation_key: &[u8],
    ecies_public_key: &[u8],
) -> Result<(), DerecPairingError> {
    check_size(
        mlkem_encapsulation_key,
        mlkem::ENCAPSULATION_KEY_SIZE_IN_BYTES,
    )?;
    check_size(ecies_public_key, ecies::PUBLIC_KEY_SIZE_IN_BYTES)
}

/// Refuses a value of any size but `expected`.
fn check_size(value: &[u8], expected: usize) -> Result<(), DerecPairingError> {
    if value.len() != expected {
        return Err(DerecPairingError::InvalidSize {
            expected,
            got: value.len(),
        });
    }
    Ok(())
}

/// Generates a pairing request message and corresponding secret key material for the responder in the pairing protocol.
///
/// This function performs the following steps:
/// 1. Uses the received `PairingContactMessageMaterial` (from the initiator) to perform ML-KEM (Kyber) encapsulation,
///    producing a ciphertext and a shared secret.
/// 2. Generates a fresh ECIES (Elliptic Curve Integrated Encryption Scheme) keypair for classical ECDH key exchange.
/// 3. Packages the ML-KEM ciphertext and ECIES public key into a `PairingRequestMessageMaterial` to be sent back to the initiator.
/// 4. Returns the secret components as `ResponderSecretKeyMaterial` to be retained by the responder,
///    together with the request it sent, which [`finish_pairing_responder`] hashes into the
///    handshake key.
///
/// # Arguments
/// * `entropy` - A 32-byte seed that MUST be secret, uniformly random and fresh for every
///   call: draw it from a cryptographically secure generator, as the example does. Every key
///   this function returns is derived from it, so anyone who knows or guesses it holds the
///   secret keys.
/// * `received` - The `PairingContactMessageMaterial` received from the initiator.
///
/// # Returns
/// - `Ok((PairingRequestMessageMaterial, ResponderSecretKeyMaterial))` on success, containing:
///     - The public pairing request message material to send to the initiator.
///     - The secret key material to be kept by the responder.
/// - `Err(DerecPairingError)` if encapsulation or key generation fails.
///
/// # Errors
/// Returns `DerecPairingError` if ML-KEM encapsulation or ECIES key generation fails.
///
/// # Example
/// ```rust
/// use derec_cryptography::pairing::*;
/// use rand::rand_core::UnwrapErr;
/// use rand::rngs::SysRng;
/// use rand::Rng;
///
/// let seed = || {
///     let mut entropy = [0u8; 32];
///     UnwrapErr(SysRng).fill_bytes(&mut entropy);
///     entropy
/// };
/// let (contact_msg, _) = contact_message(seed()).unwrap();
/// let (request_msg, secret_keys) = pairing_request_message(seed(), &contact_msg).unwrap();
/// // Send `request_msg` to the initiator, keep `secret_keys` for later.
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(
        skip_all,
        fields(
            role = "responder",
            mlkem_encapsulation_key_len = received.mlkem_encapsulation_key.len(),
            ecies_peer_public_key_len = received.ecies_public_key.len(),
        )
    )
)]
pub fn pairing_request_message(
    entropy: [u8; 32],
    received: &PairingContactMessageMaterial,
) -> Result<(PairingRequestMessageMaterial, ResponderSecretKeyMaterial), DerecPairingError> {
    let mut csprng = ChaCha20Rng::from_seed(entropy);

    let (ct, shared_key) = mlkem::encapsulate(&received.mlkem_encapsulation_key, &mut csprng)
        .inspect_err(|_e| {
            #[cfg(feature = "logging")]
            tracing::warn!(error = %_e, "ML-KEM encapsulation failed");
        })?;

    let (sk, pk) = ecies::generate_key(&mut csprng).inspect_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "ECIES key generation failed");
    })?;

    #[cfg(feature = "logging")]
    {
        tracing::debug!(
            mlkem_ciphertext_len = ct.len(),
            ecies_public_key_len = pk.len(),
            "encapsulation and ECIES keypair complete"
        );
        tracing::trace!(
            mlkem_shared_secret_len = shared_key.len(),
            "ML-KEM shared secret established — length only, no secret bytes"
        );
        tracing::info!("pairing request message created");
    }

    let request = PairingRequestMessageMaterial {
        mlkem_ciphertext: ct,
        ecies_public_key: pk,
    };
    Ok((
        request.clone(),
        ResponderSecretKeyMaterial {
            mlkem_shared_secret: shared_key,
            ecies_secret_key: sk,
            sent_request: request,
        },
    ))
}

/// Completes the pairing protocol for the responder and derives the 256-bit channel key.
///
/// This function is called by the responder once the initiator's pairing response has revealed
/// the fingerprint nonce. It:
///
/// 1. Checks that `fingerprint_nonce` opens `fingerprint_commitment` for the initiator's keys.
/// 2. Combines the post-quantum shared secret (from ML-KEM encapsulation) and the classical ECDH
///    shared secret (from ECIES) into the handshake key, binding the request it sent and the
///    initiator's keys; see the [module documentation](self#handshake-key).
/// 3. Derives the channel key from the handshake key and the nonce with [`channel_key`].
///
/// An initiator before protocol version 1.0 combines the shared secrets by XOR; finish a pairing
/// with it with [`finish_pairing_responder_legacy`].
///
/// # Arguments
/// * `secrets` - The `ResponderSecretKeyMaterial` held by the responder, containing the ML-KEM shared secret, ECIES secret key and the request it sent.
/// * `received` - The `PairingContactMessageMaterial` received from the initiator, containing its public keys.
/// * `fingerprint_commitment` - The commitment the initiator published with those keys.
/// * `fingerprint_nonce` - The nonce revealed in the initiator's pairing response.
///
/// # Returns
/// - `Ok(PairingSharedKey)` containing the derived 256-bit channel key if successful.
/// - `Err(DerecPairingError)` if the nonce does not open the commitment or key derivation fails.
///
/// # Errors
/// - [`DerecPairingError::FingerprintCommitmentMismatch`] if `fingerprint_nonce` does not open
///   `fingerprint_commitment` for `received`'s keys.
/// - [`DerecPairingError::InvalidSize`] if a ciphertext or public key does not have the size the
///   protocol fixes.
/// - Propagates errors from ECIES shared key derivation.
///
/// # Example
/// ```rust
/// use derec_cryptography::pairing::*;
/// use rand::rand_core::UnwrapErr;
/// use rand::rngs::SysRng;
/// use rand::Rng;
///
/// let seed = || {
///     let mut entropy = [0u8; 32];
///     UnwrapErr(SysRng).fill_bytes(&mut entropy);
///     entropy
/// };
/// let (contact_msg, initiator_secrets) = contact_message(seed()).unwrap();
/// let commitment = initiator_secrets.fingerprint_commitment().unwrap();
/// let (request_msg, secret_keys) = pairing_request_message(seed(), &contact_msg).unwrap();
/// // The pairing response reveals `initiator_secrets.fingerprint_nonce`.
/// let shared_key = finish_pairing_responder(
///     &secret_keys,
///     &contact_msg,
///     &commitment,
///     &initiator_secrets.fingerprint_nonce,
/// ).unwrap();
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(
        skip_all,
        fields(
            role = "responder",
            ecies_peer_public_key_len = received.ecies_public_key.len(),
        )
    )
)]
pub fn finish_pairing_responder(
    secrets: &ResponderSecretKeyMaterial,
    received: &PairingContactMessageMaterial,
    fingerprint_commitment: &FingerprintCommitment,
    fingerprint_nonce: &FingerprintNonce,
) -> Result<PairingSharedKey, DerecPairingError> {
    let ecdh_shared_secret = open_responder_side(
        &secrets.ecies_secret_key,
        received,
        fingerprint_commitment,
        fingerprint_nonce,
    )?;
    let transcript = HandshakeTranscript {
        mlkem_ciphertext: &secrets.sent_request.mlkem_ciphertext,
        responder_ecies_public_key: &secrets.sent_request.ecies_public_key,
        initiator_mlkem_encapsulation_key: &received.mlkem_encapsulation_key,
        initiator_ecies_public_key: &received.ecies_public_key,
    };
    let handshake_key = handshake_key(
        &secrets.mlkem_shared_secret,
        &ecdh_shared_secret,
        &transcript,
    )?;
    Ok(finish(&handshake_key, fingerprint_nonce))
}

/// [`finish_pairing_responder`] for an initiator before protocol version 1.0: the handshake key
/// is the ML-KEM shared secret XOR the ECDH shared secret, the only combiner those versions know.
///
/// Takes [`LegacyResponderSecretKeyMaterial`]: read from stored material written by an earlier
/// release, or taken from current material with `LegacyResponderSecretKeyMaterial::from`.
///
/// # Errors
/// As [`finish_pairing_responder`], except that no ciphertext or public key size is checked
/// beyond the ECDH derivation.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(
        skip_all,
        fields(
            role = "responder",
            ecies_peer_public_key_len = received.ecies_public_key.len(),
        )
    )
)]
#[deprecated(
    since = "1.0.0-alpha.6",
    note = "pairs with peers before protocol version 1.0 through the XOR combiner, which does \
            not bind the ciphertexts; removed once those versions are no longer supported; \
            use `finish_pairing_responder`"
)]
#[allow(deprecated)]
pub fn finish_pairing_responder_legacy(
    secrets: &LegacyResponderSecretKeyMaterial,
    received: &PairingContactMessageMaterial,
    fingerprint_commitment: &FingerprintCommitment,
    fingerprint_nonce: &FingerprintNonce,
) -> Result<PairingSharedKey, DerecPairingError> {
    let ecdh_shared_secret = open_responder_side(
        &secrets.ecies_secret_key,
        received,
        fingerprint_commitment,
        fingerprint_nonce,
    )?;
    let handshake_key = legacy_handshake_key(&secrets.mlkem_shared_secret, &ecdh_shared_secret);
    Ok(finish(&handshake_key, fingerprint_nonce))
}

/// The responder's checks and ECDH shared secret, common to both handshake
/// keys: the nonce must open the initiator's commitment over its keys.
fn open_responder_side(
    ecies_secret_key: &[u8],
    received: &PairingContactMessageMaterial,
    fingerprint_commitment: &FingerprintCommitment,
    fingerprint_nonce: &FingerprintNonce,
) -> Result<Zeroizing<[u8; 32]>, DerecPairingError> {
    use subtle::ConstantTimeEq;

    let opened = self::fingerprint_commitment(
        &received.mlkem_encapsulation_key,
        &received.ecies_public_key,
        fingerprint_nonce,
    )?;
    if !bool::from(opened.ct_eq(fingerprint_commitment)) {
        #[cfg(feature = "logging")]
        tracing::warn!("fingerprint nonce does not open the initiator's commitment");
        return Err(DerecPairingError::FingerprintCommitmentMismatch);
    }

    Ok(Zeroizing::new(
        ecies::derive_shared_key(ecies_secret_key, &received.ecies_public_key).inspect_err(
            |_e| {
                #[cfg(feature = "logging")]
                tracing::warn!(error = %_e, "ECIES shared key derivation failed");
            },
        )?,
    ))
}

/// Completes the pairing protocol for the initiator and derives the final shared 256-bit key.
///
/// This function is called by the initiator after receiving the pairing request message from the responder.
/// It performs the following steps:
/// 1. Uses the stored ML-KEM decapsulation key to decapsulate the received ML-KEM ciphertext,
///    recovering the post-quantum shared secret.
/// 2. Uses the ECIES secret key and the responder's ECIES public key to derive the classical ECDH shared secret.
/// 3. Combines the two secrets into the handshake key, binding the received request and its own
///    keys; see the [module documentation](self#handshake-key).
/// 4. Derives the channel key from the handshake key and its own fingerprint nonce with
///    [`channel_key`]. The nonce is revealed to the responder in the pairing response.
///
/// A responder before protocol version 1.0 combines the shared secrets by XOR; answer it with
/// [`finish_pairing_initiator_legacy`].
///
/// # Arguments
/// * `secrets` - The `InitiatorSecretKeyMaterial` held by the initiator, containing the ML-KEM decapsulation key, ECIES secret key and fingerprint nonce.
/// * `received` - The `PairingRequestMessageMaterial` received from the responder, containing the ML-KEM ciphertext and ECIES public key.
///
/// # Returns
/// - `Ok(PairingSharedKey)` containing the derived 256-bit channel key if successful.
/// - `Err(DerecPairingError)` if key derivation fails.
///
/// # Errors
/// Propagates errors from ML-KEM decapsulation or ECIES shared key derivation, and
/// [`DerecPairingError::InvalidSize`] if a ciphertext or public key does not have the size the
/// protocol fixes.
///
/// # Example
/// ```rust
/// use derec_cryptography::pairing::*;
/// use rand::rand_core::UnwrapErr;
/// use rand::rngs::SysRng;
/// use rand::Rng;
///
/// let seed = || {
///     let mut entropy = [0u8; 32];
///     UnwrapErr(SysRng).fill_bytes(&mut entropy);
///     entropy
/// };
/// let (contact_msg, initiator_secrets) = contact_message(seed()).unwrap();
/// let (request_msg, _) = pairing_request_message(seed(), &contact_msg).unwrap();
/// let shared_key = finish_pairing_initiator(&initiator_secrets, &request_msg).unwrap();
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(
        skip_all,
        fields(
            role = "initiator",
            mlkem_ciphertext_len = received.mlkem_ciphertext.len(),
            ecies_peer_public_key_len = received.ecies_public_key.len(),
        )
    )
)]
pub fn finish_pairing_initiator(
    secrets: &InitiatorSecretKeyMaterial,
    received: &PairingRequestMessageMaterial,
) -> Result<PairingSharedKey, DerecPairingError> {
    let shared = initiator_shared_secrets(secrets, received)?;
    let transcript = HandshakeTranscript {
        mlkem_ciphertext: &received.mlkem_ciphertext,
        responder_ecies_public_key: &received.ecies_public_key,
        initiator_mlkem_encapsulation_key: &secrets.mlkem_encapsulation_key,
        initiator_ecies_public_key: &secrets.ecies_public_key,
    };
    let handshake_key = handshake_key(&shared.mlkem, &shared.ecdh, &transcript)?;
    Ok(finish(&handshake_key, &secrets.fingerprint_nonce))
}

/// [`finish_pairing_initiator`] for a responder before protocol version 1.0: the handshake key
/// is the ML-KEM shared secret XOR the ECDH shared secret, the only combiner those versions know.
///
/// # Errors
/// Propagates errors from ML-KEM decapsulation or ECIES shared key derivation.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(
        skip_all,
        fields(
            role = "initiator",
            mlkem_ciphertext_len = received.mlkem_ciphertext.len(),
            ecies_peer_public_key_len = received.ecies_public_key.len(),
        )
    )
)]
#[deprecated(
    since = "1.0.0-alpha.6",
    note = "pairs with peers before protocol version 1.0 through the XOR combiner, which does \
            not bind the ciphertexts; removed once those versions are no longer supported; \
            use `finish_pairing_initiator`"
)]
pub fn finish_pairing_initiator_legacy(
    secrets: &InitiatorSecretKeyMaterial,
    received: &PairingRequestMessageMaterial,
) -> Result<PairingSharedKey, DerecPairingError> {
    let shared = initiator_shared_secrets(secrets, received)?;
    let handshake_key = legacy_handshake_key(&shared.mlkem, &shared.ecdh);
    Ok(finish(&handshake_key, &secrets.fingerprint_nonce))
}

/// The initiator's two shared secrets, common to both handshake keys.
struct InitiatorSharedSecrets {
    mlkem: Zeroizing<[u8; 32]>,
    ecdh: Zeroizing<[u8; 32]>,
}

/// The initiator's ML-KEM and ECDH shared secrets.
fn initiator_shared_secrets(
    secrets: &InitiatorSecretKeyMaterial,
    received: &PairingRequestMessageMaterial,
) -> Result<InitiatorSharedSecrets, DerecPairingError> {
    #[cfg(feature = "logging")]
    tracing::debug!(
        mlkem_decapsulation_key_len = secrets.mlkem_decapsulation_key.len(),
        "decapsulation key loaded — length only, no key bytes"
    );

    let mlkem_shared_secret = Zeroizing::new(
        mlkem::decapsulate(&secrets.mlkem_decapsulation_key, &received.mlkem_ciphertext)
            .inspect_err(|_e| {
                #[cfg(feature = "logging")]
                tracing::warn!(error = %_e, "ML-KEM decapsulation failed");
            })?,
    );
    let ecdh_shared_secret = Zeroizing::new(
        ecies::derive_shared_key(&secrets.ecies_secret_key, &received.ecies_public_key)
            .inspect_err(|_e| {
                #[cfg(feature = "logging")]
                tracing::warn!(error = %_e, "ECIES shared key derivation failed");
            })?,
    );
    Ok(InitiatorSharedSecrets {
        mlkem: mlkem_shared_secret,
        ecdh: ecdh_shared_secret,
    })
}

/// The channel key from a handshake key, as both parties finish.
fn finish(handshake_key: &[u8; 32], fingerprint_nonce: &FingerprintNonce) -> PairingSharedKey {
    let shared_key = channel_key(handshake_key, fingerprint_nonce);

    #[cfg(feature = "logging")]
    tracing::info!(
        shared_key_len = 32,
        "pairing complete — channel key derived"
    );

    shared_key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One pairing's material: the contact, the initiator's secrets, the
    /// request and the responder's secrets.
    fn handshake() -> (
        PairingContactMessageMaterial,
        InitiatorSecretKeyMaterial,
        PairingRequestMessageMaterial,
        ResponderSecretKeyMaterial,
    ) {
        let (contact, initiator) = contact_message([0u8; 32]).unwrap();
        let (request, responder) = pairing_request_message([0u8; 32], &contact).unwrap();
        (contact, initiator, request, responder)
    }

    #[test]
    fn test_pairing() {
        let (contact, initiator, request, responder) = handshake();
        let responder_key = finish_pairing_responder(
            &responder,
            &contact,
            &initiator.fingerprint_commitment().unwrap(),
            &initiator.fingerprint_nonce,
        )
        .unwrap();
        let initiator_key = finish_pairing_initiator(&initiator, &request).unwrap();
        assert_eq!(responder_key, initiator_key);
    }

    #[test]
    #[allow(deprecated)]
    fn legacy_pairing_agrees_and_differs_from_the_current_key() {
        let (contact, initiator, request, responder) = handshake();
        let commitment = initiator.fingerprint_commitment().unwrap();
        let nonce = initiator.fingerprint_nonce;

        let legacy_responder = finish_pairing_responder_legacy(
            &LegacyResponderSecretKeyMaterial::from(&responder),
            &contact,
            &commitment,
            &nonce,
        )
        .unwrap();
        let legacy_initiator = finish_pairing_initiator_legacy(&initiator, &request).unwrap();
        assert_eq!(legacy_responder, legacy_initiator);

        let current = finish_pairing_initiator(&initiator, &request).unwrap();
        assert_ne!(legacy_initiator, current);
    }

    /// The pairing request the responder sent: kept with its material so the
    /// handshake key can bind it.
    #[test]
    fn the_responder_keeps_the_request_it_sent() {
        let (_, _, request, responder) = handshake();
        assert_eq!(
            responder.sent_request.mlkem_ciphertext,
            request.mlkem_ciphertext
        );
        assert_eq!(
            responder.sent_request.ecies_public_key,
            request.ecies_public_key
        );
    }

    /// Fixed inputs of the sizes the protocol fixes, for the handshake key's
    /// reference value and sensitivity tests.
    struct HandshakeInputs {
        k1: [u8; 32],
        k2: [u8; 32],
        ciphertext: Vec<u8>,
        responder_ecies: Vec<u8>,
        initiator_mlkem: Vec<u8>,
        initiator_ecies: Vec<u8>,
    }

    impl HandshakeInputs {
        fn new() -> Self {
            let (initiator_mlkem, initiator_ecies) = sized_keys();
            Self {
                k1: [0x01; 32],
                k2: [0x02; 32],
                ciphertext: vec![0x03; mlkem::CIPHERTEXT_SIZE_IN_BYTES],
                responder_ecies: vec![0x04; ecies::PUBLIC_KEY_SIZE_IN_BYTES],
                initiator_mlkem,
                initiator_ecies,
            }
        }

        fn handshake_key(&self) -> Result<[u8; 32], DerecPairingError> {
            let transcript = HandshakeTranscript {
                mlkem_ciphertext: &self.ciphertext,
                responder_ecies_public_key: &self.responder_ecies,
                initiator_mlkem_encapsulation_key: &self.initiator_mlkem,
                initiator_ecies_public_key: &self.initiator_ecies,
            };
            handshake_key(&self.k1, &self.k2, &transcript).map(|key| *key)
        }
    }

    /// Pins both handshake keys so any other implementation of the protocol
    /// can check its own against the same bytes.
    #[test]
    fn the_handshake_keys_match_their_reference_values() {
        let inputs = HandshakeInputs::new();
        assert_eq!(
            hex(&inputs.handshake_key().unwrap()),
            HANDSHAKE_KEY_REFERENCE
        );
        assert_eq!(
            hex(&*legacy_handshake_key(&inputs.k1, &inputs.k2)),
            "03".repeat(32)
        );
    }

    #[test]
    fn the_handshake_key_is_sensitive_to_each_input() {
        let base = HandshakeInputs::new().handshake_key().unwrap();
        let perturbations: [fn(&mut HandshakeInputs); 6] = [
            |i| i.k1[0] ^= 1,
            |i| i.k2[0] ^= 1,
            |i| i.ciphertext[0] ^= 1,
            |i| i.responder_ecies[0] ^= 1,
            |i| i.initiator_mlkem[0] ^= 1,
            |i| i.initiator_ecies[0] ^= 1,
        ];
        for perturb in perturbations {
            let mut inputs = HandshakeInputs::new();
            perturb(&mut inputs);
            assert_ne!(inputs.handshake_key().unwrap(), base);
        }
    }

    #[test]
    fn the_handshake_key_refuses_inputs_of_other_sizes() {
        let resizes: [fn(&mut HandshakeInputs); 4] = [
            |i| {
                i.ciphertext.pop();
            },
            |i| i.responder_ecies.push(0),
            |i| {
                i.initiator_mlkem.pop();
            },
            |i| i.initiator_ecies.push(0),
        ];
        for resize in resizes {
            let mut inputs = HandshakeInputs::new();
            resize(&mut inputs);
            assert!(matches!(
                inputs.handshake_key(),
                Err(DerecPairingError::InvalidSize { .. })
            ));
        }
    }

    /// The handshake's ECDH keys, like the envelope's ephemeral key, are
    /// accepted only in the one encoding of their point.
    #[test]
    fn a_public_key_with_altered_flag_bits_is_refused() {
        let (_, initiator, request, _) = handshake();
        for bit in 0..8 {
            let mut altered = request.clone();
            altered.ecies_public_key[ecies::PUBLIC_KEY_SIZE_IN_BYTES - 1] ^= 1 << bit;
            assert!(
                finish_pairing_initiator(&initiator, &altered).is_err(),
                "flag bit {bit} altered still pairs"
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn pairing_secret_material_round_trips_under_its_tag() {
        use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

        let (_, initiator, _, responder) = handshake();
        let legacy = LegacyResponderSecretKeyMaterial::from(&responder);
        for (material, tag) in [
            (PairingSecretKeyMaterial::Initiator(initiator), 0u8),
            (PairingSecretKeyMaterial::LegacyResponder(legacy), 1u8),
            (PairingSecretKeyMaterial::Responder(responder), 2u8),
        ] {
            let mut bytes = Vec::new();
            material.serialize_compressed(&mut bytes).unwrap();
            assert_eq!(bytes[0], tag);
            assert_eq!(bytes.len(), material.compressed_size());

            let decoded =
                PairingSecretKeyMaterial::deserialize_compressed(bytes.as_slice()).unwrap();
            let mut again = Vec::new();
            decoded.serialize_compressed(&mut again).unwrap();
            assert_eq!(again, bytes);
        }
    }

    #[test]
    fn a_nonce_that_does_not_open_the_commitment_is_refused() {
        let (bob_contact, bob_secrets) = contact_message([1u8; 32]).unwrap();
        let (_, alice_secrets) = pairing_request_message([2u8; 32], &bob_contact).unwrap();

        let mut wrong_nonce = bob_secrets.fingerprint_nonce;
        wrong_nonce[0] ^= 1;
        assert!(matches!(
            finish_pairing_responder(
                &alice_secrets,
                &bob_contact,
                &bob_secrets.fingerprint_commitment().unwrap(),
                &wrong_nonce,
            ),
            Err(DerecPairingError::FingerprintCommitmentMismatch)
        ));
    }

    #[test]
    fn a_commitment_made_for_other_keys_is_refused() {
        let (bob_contact, _) = contact_message([1u8; 32]).unwrap();
        let (_, carol_secrets) = contact_message([3u8; 32]).unwrap();
        let (_, alice_secrets) = pairing_request_message([2u8; 32], &bob_contact).unwrap();

        // Carol's commitment opens with Carol's nonce, but not over Bob's keys.
        assert!(matches!(
            finish_pairing_responder(
                &alice_secrets,
                &bob_contact,
                &carol_secrets.fingerprint_commitment().unwrap(),
                &carol_secrets.fingerprint_nonce,
            ),
            Err(DerecPairingError::FingerprintCommitmentMismatch)
        ));
    }

    #[test]
    fn the_channel_key_depends_on_the_fingerprint_nonce() {
        let handshake_key = [7u8; 32];
        let a = channel_key(&handshake_key, &[0u8; 32]);
        let b = channel_key(&handshake_key, &[1u8; 32]);
        assert_ne!(a, b);
        assert_ne!(a, handshake_key);
    }

    #[test]
    fn each_contact_draws_its_own_fingerprint_nonce() {
        let (_, a) = contact_message([1u8; 32]).unwrap();
        let (_, b) = contact_message([2u8; 32]).unwrap();
        assert_ne!(a.fingerprint_nonce, b.fingerprint_nonce);
        assert_ne!(a.fingerprint_nonce, [0u8; 32]);
    }

    /// ML-KEM and ECIES public keys of the sizes the protocol fixes.
    fn sized_keys() -> (Vec<u8>, Vec<u8>) {
        (
            vec![0x33; mlkem::ENCAPSULATION_KEY_SIZE_IN_BYTES],
            vec![0x44; ecies::PUBLIC_KEY_SIZE_IN_BYTES],
        )
    }

    /// Pins both derivations so any other implementation of the protocol can
    /// check its own against the same bytes.
    #[test]
    fn commitment_and_channel_key_match_their_reference_values() {
        let (mlkem, ecies) = sized_keys();
        let nonce = [0x11u8; 32];
        assert_eq!(
            hex(&fingerprint_commitment(&mlkem, &ecies, &nonce).unwrap()),
            COMMITMENT_REFERENCE
        );
        assert_eq!(
            hex(&channel_key(&[0x22u8; 32], &nonce)),
            CHANNEL_KEY_REFERENCE
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const COMMITMENT_REFERENCE: &str =
        "165d4dd9187602da255cbc50ef0e0106e94848c43000ac9555e0e0cd9eb87fb4";
    const CHANNEL_KEY_REFERENCE: &str =
        "cea938e8f8f3ae7c3f4e4af68ee07f8018b97fd41d85d2902236525ca4191a29";
    const HANDSHAKE_KEY_REFERENCE: &str =
        "6357cf34f30094943b3d92b83c21055feaeced3d4d98ed8ea34d881fbc4e15d2";
    const BINDING_REFERENCE: &str = "8bbc349c0ef454627cade2feb5cbdc3bc1aecede08f8aefa\
                                     ef935f0bbd5c68824777a819ba9d9a2f6754bec23abd7e4d";

    const NONCE: u64 = 0xCAFE_BABE_DEAD_BEEF;
    const CHANNEL_ID: u64 = 0x0102_0304_0506_0708;

    /// Pins the binding hash so any other implementation of the protocol can
    /// check its own against the same bytes.
    #[test]
    fn contact_binding_hash_matches_its_reference_value() {
        let (mlkem, ecies) = sized_keys();
        let hash = contact_binding_hash(&mlkem, &ecies, NONCE, CHANNEL_ID).unwrap();
        assert_eq!(hex(&hash), BINDING_REFERENCE);
    }

    #[test]
    fn contact_binding_hash_is_sensitive_to_each_input() {
        let (mlkem, ecies) = sized_keys();
        let base = contact_binding_hash(&mlkem, &ecies, NONCE, CHANNEL_ID).unwrap();

        let mut other_mlkem = mlkem.clone();
        other_mlkem[0] ^= 1;
        let mut other_ecies = ecies.clone();
        other_ecies[0] ^= 1;
        for perturbed in [
            contact_binding_hash(&other_mlkem, &ecies, NONCE, CHANNEL_ID),
            contact_binding_hash(&mlkem, &other_ecies, NONCE, CHANNEL_ID),
            contact_binding_hash(&mlkem, &ecies, NONCE + 1, CHANNEL_ID),
            contact_binding_hash(&mlkem, &ecies, NONCE, CHANNEL_ID + 1),
        ] {
            assert_ne!(perturbed.unwrap(), base);
        }
    }

    /// Moving bytes from the end of the first key to the start of the second
    /// leaves the concatenation unchanged, so a split other than the fixed
    /// sizes must be refused rather than hashed.
    #[test]
    fn contact_binding_hash_refuses_keys_split_at_another_point() {
        let (mlkem, ecies) = sized_keys();
        let (shorter, moved) = mlkem.split_at(mlkem.len() - 1);
        let longer = [moved, &ecies].concat();

        assert!(matches!(
            contact_binding_hash(shorter, &longer, NONCE, CHANNEL_ID),
            Err(DerecPairingError::InvalidSize { .. })
        ));
    }

    #[test]
    fn contact_binding_hash_refuses_empty_keys() {
        assert!(matches!(
            contact_binding_hash(&[], &[], 0, 0),
            Err(DerecPairingError::InvalidSize { .. })
        ));
    }

    #[test]
    fn fingerprint_commitment_refuses_keys_split_at_another_point() {
        let (mlkem, ecies) = sized_keys();
        let (shorter, moved) = mlkem.split_at(mlkem.len() - 1);
        let longer = [moved, &ecies].concat();

        assert!(matches!(
            fingerprint_commitment(shorter, &longer, &[0x11; 32]),
            Err(DerecPairingError::InvalidSize { .. })
        ));
    }

    #[test]
    fn generated_keys_have_the_sizes_the_hashes_require() {
        let (contact, _) = contact_message([7u8; 32]).unwrap();
        assert_eq!(
            contact.mlkem_encapsulation_key.len(),
            mlkem::ENCAPSULATION_KEY_SIZE_IN_BYTES
        );
        assert_eq!(
            contact.ecies_public_key.len(),
            ecies::PUBLIC_KEY_SIZE_IN_BYTES
        );
    }
}
