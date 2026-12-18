// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The pairing protocol's message and key-material types.

// The deprecated legacy responder material is defined, stored and read here;
// its derives and the enum that carries it use it on purpose.
#![allow(deprecated)]

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, SerializationError};
use std::io::{Read, Write};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::DerecPairingError;

#[derive(CanonicalSerialize, CanonicalDeserialize, Clone)]
pub struct PairingContactMessageMaterial {
    pub mlkem_encapsulation_key: Vec<u8>,
    pub ecies_public_key: Vec<u8>,
}

/// Secret key material held by the **initiator** during pairing.
///
/// Produced by [`contact_message`](super::contact_message) and consumed by [`finish_pairing_initiator`](super::finish_pairing_initiator).
/// Always holds an ML-KEM decapsulation key; never holds an ML-KEM shared secret.
///
/// The matching public components (`mlkem_encapsulation_key`, `ecies_public_key`)
/// are also retained here so that the [`CONTACT_MODE_HASHED_KEYS`][PairingContactMessageMaterial]
/// pre-pair flow can re-publish them after the contact creator has already given
/// the contact away.
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct InitiatorSecretKeyMaterial {
    /// ML-KEM-1024 decapsulation key. Used in [`finish_pairing_initiator`](super::finish_pairing_initiator) to recover
    /// the post-quantum shared secret from the responder's ciphertext.
    pub mlkem_decapsulation_key: Vec<u8>,
    /// ECIES secret key. Used to decrypt incoming pairing messages and to derive the
    /// ECDH component of the final shared key.
    pub ecies_secret_key: Vec<u8>,
    /// ML-KEM-1024 encapsulation key — the public counterpart of
    /// `mlkem_decapsulation_key`. Republished verbatim in the `PrePairResponse`
    /// flow when the contact was sent in `HASHED_KEYS` mode.
    pub mlkem_encapsulation_key: Vec<u8>,
    /// ECIES public key — the public counterpart of `ecies_secret_key`. Same
    /// `PrePairResponse` purpose as `mlkem_encapsulation_key`.
    pub ecies_public_key: Vec<u8>,
    /// Random value the initiator commits to alongside its public keys and
    /// reveals only once the responder has fixed the handshake key. It is
    /// mixed into the channel key in [`finish_pairing_initiator`](super::finish_pairing_initiator),
    /// so the responder's contribution cannot be chosen to reach a target
    /// fingerprint. See [`fingerprint_commitment`](super::fingerprint_commitment).
    pub fingerprint_nonce: FingerprintNonce,
}

impl InitiatorSecretKeyMaterial {
    /// The commitment to [`Self::fingerprint_nonce`] over this initiator's
    /// public keys, published with those keys.
    ///
    /// # Errors
    ///
    /// [`DerecPairingError::InvalidSize`]
    /// if either public key does not have the size the protocol fixes.
    pub fn fingerprint_commitment(&self) -> Result<FingerprintCommitment, DerecPairingError> {
        super::fingerprint_commitment(
            &self.mlkem_encapsulation_key,
            &self.ecies_public_key,
            &self.fingerprint_nonce,
        )
    }
}

/// Secret key material held by the **responder** during pairing.
///
/// Produced by [`pairing_request_message`](super::pairing_request_message) and consumed by [`finish_pairing_responder`](super::finish_pairing_responder).
/// Always holds an ML-KEM shared secret; never holds a decapsulation key.
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResponderSecretKeyMaterial {
    /// ML-KEM-1024 shared secret established during encapsulation. Combined with the
    /// ECDH secret in [`finish_pairing_responder`](super::finish_pairing_responder) to derive the final shared key.
    pub mlkem_shared_secret: [u8; 32],
    /// ECIES secret key. Used to decrypt incoming pairing messages and to derive the
    /// ECDH component of the final shared key.
    pub ecies_secret_key: Vec<u8>,
    /// The pairing request this material was produced with. Its ML-KEM
    /// ciphertext and ECIES public key are hashed into the handshake key by
    /// [`finish_pairing_responder`](super::finish_pairing_responder).
    #[zeroize(skip)]
    pub sent_request: PairingRequestMessageMaterial,
}

/// Responder secret key material stored by a release before the handshake
/// key bound the ciphertexts: it holds no copy of the request it sent.
///
/// Read from a stored [`PairingSecretKeyMaterial::LegacyResponder`], or taken
/// from current material with [`From`], and consumed by
/// [`finish_pairing_responder_legacy`](super::finish_pairing_responder_legacy).
#[deprecated(
    since = "1.0.0-alpha.6",
    note = "pairs with peers before protocol version 1.0 through the XOR combiner, which does \
            not bind the ciphertexts; removed once those versions are no longer supported; \
            use `ResponderSecretKeyMaterial`"
)]
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct LegacyResponderSecretKeyMaterial {
    /// ML-KEM-1024 shared secret established during encapsulation.
    pub mlkem_shared_secret: [u8; 32],
    /// ECIES secret key.
    pub ecies_secret_key: Vec<u8>,
}

impl From<&ResponderSecretKeyMaterial> for LegacyResponderSecretKeyMaterial {
    fn from(material: &ResponderSecretKeyMaterial) -> Self {
        Self {
            mlkem_shared_secret: material.mlkem_shared_secret,
            ecies_secret_key: material.ecies_secret_key.clone(),
        }
    }
}

/// Discriminant of [`PairingSecretKeyMaterial::Initiator`].
const INITIATOR_TAG: u8 = 0;
/// Discriminant of [`PairingSecretKeyMaterial::LegacyResponder`].
const LEGACY_RESPONDER_TAG: u8 = 1;
/// Discriminant of [`PairingSecretKeyMaterial::Responder`].
const RESPONDER_TAG: u8 = 2;

/// Secret key material for an in-progress pairing session.
///
/// The variant encodes the local party's role:
///
/// - [`Initiator`](PairingSecretKeyMaterial::Initiator): held by the party that created the
///   contact message. Contains an ML-KEM decapsulation key; no shared secret yet.
/// - [`Responder`](PairingSecretKeyMaterial::Responder): held by the party that replied with
///   the pairing request. Contains the ML-KEM shared secret and the request it sent; no
///   decapsulation key.
/// - [`LegacyResponder`](PairingSecretKeyMaterial::LegacyResponder): responder material
///   stored by a release before the handshake key bound the ciphertexts. Only read, never
///   produced.
///
/// Every variant carries an ECIES secret key, accessible via [`ecies_secret_key`](Self::ecies_secret_key).
///
/// # Serialization
///
/// Implements [`ark_serialize::CanonicalSerialize`] / [`ark_serialize::CanonicalDeserialize`]
/// manually. The wire format is a single discriminant byte followed by the
/// serialized inner struct: `0` for Initiator, `1` for LegacyResponder (the
/// only responder form earlier releases wrote) and `2` for Responder.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[non_exhaustive]
pub enum PairingSecretKeyMaterial {
    Initiator(InitiatorSecretKeyMaterial),
    Responder(ResponderSecretKeyMaterial),
    #[deprecated(
        since = "1.0.0-alpha.6",
        note = "pairs with peers before protocol version 1.0 through the XOR combiner, which \
                does not bind the ciphertexts; removed once those versions are no longer \
                supported; use `Responder`"
    )]
    LegacyResponder(LegacyResponderSecretKeyMaterial),
}

impl PairingSecretKeyMaterial {
    pub fn ecies_secret_key(&self) -> &[u8] {
        match self {
            Self::Initiator(m) => &m.ecies_secret_key,
            Self::Responder(m) => &m.ecies_secret_key,
            Self::LegacyResponder(m) => &m.ecies_secret_key,
        }
    }
}

impl ark_serialize::Valid for PairingSecretKeyMaterial {
    fn check(&self) -> Result<(), SerializationError> {
        match self {
            Self::Initiator(m) => m.check(),
            Self::Responder(m) => m.check(),
            Self::LegacyResponder(m) => m.check(),
        }
    }
}

impl ark_serialize::CanonicalSerialize for PairingSecretKeyMaterial {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: ark_serialize::Compress,
    ) -> Result<(), SerializationError> {
        match self {
            Self::Initiator(m) => {
                INITIATOR_TAG.serialize_with_mode(&mut writer, compress)?;
                m.serialize_with_mode(writer, compress)
            }
            Self::Responder(m) => {
                RESPONDER_TAG.serialize_with_mode(&mut writer, compress)?;
                m.serialize_with_mode(writer, compress)
            }
            Self::LegacyResponder(m) => {
                LEGACY_RESPONDER_TAG.serialize_with_mode(&mut writer, compress)?;
                m.serialize_with_mode(writer, compress)
            }
        }
    }

    fn serialized_size(&self, compress: ark_serialize::Compress) -> usize {
        1 + match self {
            Self::Initiator(m) => m.serialized_size(compress),
            Self::Responder(m) => m.serialized_size(compress),
            Self::LegacyResponder(m) => m.serialized_size(compress),
        }
    }
}

impl ark_serialize::CanonicalDeserialize for PairingSecretKeyMaterial {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        compress: ark_serialize::Compress,
        validate: ark_serialize::Validate,
    ) -> Result<Self, SerializationError> {
        let tag = u8::deserialize_with_mode(&mut reader, compress, validate)?;
        match tag {
            INITIATOR_TAG => Ok(Self::Initiator(
                InitiatorSecretKeyMaterial::deserialize_with_mode(reader, compress, validate)?,
            )),
            RESPONDER_TAG => Ok(Self::Responder(
                ResponderSecretKeyMaterial::deserialize_with_mode(reader, compress, validate)?,
            )),
            LEGACY_RESPONDER_TAG => Ok(Self::LegacyResponder(
                LegacyResponderSecretKeyMaterial::deserialize_with_mode(
                    reader, compress, validate,
                )?,
            )),
            _ => Err(SerializationError::InvalidData),
        }
    }
}

#[derive(CanonicalSerialize, CanonicalDeserialize, Clone)]
pub struct PairingRequestMessageMaterial {
    pub mlkem_ciphertext: Vec<u8>,
    pub ecies_public_key: Vec<u8>,
}

pub type PairingSharedKey = [u8; 32];

/// The initiator's random contribution to the channel key, revealed in the
/// pairing response. See [`fingerprint_commitment`](super::fingerprint_commitment).
pub type FingerprintNonce = [u8; 32];

/// SHA-256 commitment to a [`FingerprintNonce`] and the public keys it is
/// published with. See [`fingerprint_commitment`](super::fingerprint_commitment).
pub type FingerprintCommitment = [u8; 32];

/// The 32-byte secret an ML-KEM encapsulation produces and its decapsulation
/// recovers — see [`super::mlkem`].
pub type SharedSecret = [u8; 32];
