// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! This module provides cryptographic primitives for key establishment using
//! Elliptic Curve Integrated Encryption Scheme (ECIES) operations over secp256k1.

use ark_ec::*;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, SerializationError};
use rand::CryptoRng;
use sha2::*;
use zeroize::Zeroizing;

use super::DerecPairingError;
use crate::random;

/// Size of a public key as [`generate_key`] encodes it: an uncompressed
/// secp256k1 point.
pub const PUBLIC_KEY_SIZE_IN_BYTES: usize = 65;

/// Generates a new secp256k1 keypair for use with ECIES.
///
/// # Arguments
///
/// * `rng` - A mutable reference to a random number generator implementing the `Rng` trait.
///
/// # Returns a `Result` containing, on success, the following tuple:
/// - The secret key as a vector of bytes (uncompressed serialization).
/// - The public key as a vector of bytes (uncompressed serialization).
///
pub fn generate_key<R: CryptoRng + ?Sized>(
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<u8>), DerecPairingError> {
    let sk: Zeroizing<ark_secp256k1::Fr> = Zeroizing::new(random::field_element(rng));
    let pk = ark_secp256k1::Affine::generator() * *sk;

    let mut sk_bytes = Vec::new();
    sk.serialize_uncompressed(&mut sk_bytes)
        .map_err(DerecPairingError::SerializationError)?;

    let mut pk_bytes = Vec::new();
    pk.serialize_uncompressed(&mut pk_bytes)
        .map_err(DerecPairingError::SerializationError)?;

    Ok((sk_bytes, pk_bytes))
}

/// Derives a shared secret key using Elliptic Curve Diffie-Hellman (ECDH) over secp256k1.
///
/// This function computes a shared secret by multiplying the provided secret key (`sk`)
/// with the provided public key (`pk`) on the secp256k1 curve. The resulting point is
/// serialized and hashed with SHA-256 to produce a 32-byte shared key suitable for use
/// as a symmetric encryption key.
///
/// # Arguments
///
/// * `sk` - A byte slice containing the secret key in uncompressed serialization format.
/// * `pk` - A byte slice containing the public key in uncompressed serialization format.
///
/// # Returns a `Result` containing, on success, the following:
/// a 32-byte array representing the derived shared key.
///
/// # Errors
///
/// - [`DerecPairingError::InvalidSize`] if `pk` is not [`PUBLIC_KEY_SIZE_IN_BYTES`] long.
/// - [`DerecPairingError::SerializationError`] if `sk` or `pk` does not decode, or `pk` is not
///   the one encoding [`generate_key`] writes for its point, or is the point at infinity.
pub fn derive_shared_key(sk: &[u8], pk: &[u8]) -> Result<[u8; 32], DerecPairingError> {
    let sk = Zeroizing::new(
        ark_secp256k1::Fr::deserialize_uncompressed(sk)
            .map_err(DerecPairingError::SerializationError)?,
    );
    let pk = decode_public_key(pk)?;

    let shared_key = Zeroizing::new(pk * *sk);

    let mut shared_key_bytes = Zeroizing::new(Vec::new());
    shared_key
        .serialize_uncompressed(&mut *shared_key_bytes)
        .map_err(DerecPairingError::SerializationError)?;

    let mut hasher = sha2::Sha256::new();
    hasher.update(&*shared_key_bytes);
    Ok(hasher.finalize().into())
}

/// Decodes a public key in the one encoding [`generate_key`] writes for it.
///
/// The uncompressed encoding ends with a flags byte of which the decoder
/// reads one bit, so up to 128 byte strings would otherwise decode to the
/// same key, and a longer input would be read only up to its first
/// [`PUBLIC_KEY_SIZE_IN_BYTES`] bytes. Accepting exactly the bytes the key
/// re-encodes to leaves every key a single encoding. The point at infinity
/// is no key a party can generate, and is refused.
fn decode_public_key(pk: &[u8]) -> Result<ark_secp256k1::Affine, DerecPairingError> {
    if pk.len() != PUBLIC_KEY_SIZE_IN_BYTES {
        return Err(DerecPairingError::InvalidSize {
            expected: PUBLIC_KEY_SIZE_IN_BYTES,
            got: pk.len(),
        });
    }
    let point = ark_secp256k1::Affine::deserialize_uncompressed(pk)
        .map_err(DerecPairingError::SerializationError)?;
    if point.is_zero() {
        return Err(DerecPairingError::SerializationError(
            SerializationError::InvalidData,
        ));
    }
    let mut reencoded = Vec::with_capacity(PUBLIC_KEY_SIZE_IN_BYTES);
    point
        .serialize_uncompressed(&mut reencoded)
        .map_err(DerecPairingError::SerializationError)?;
    if reencoded != pk {
        return Err(DerecPairingError::SerializationError(
            SerializationError::InvalidData,
        ));
    }
    Ok(point)
}
