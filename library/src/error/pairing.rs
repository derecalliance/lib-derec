// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::pairing::{DerecEncryptionError, DerecPairingError};
use derec_primitives::pairing::PairingError as Primitive;
use derec_proto::SenderKind;

/// Why a pairing was refused, could not be built, or did not yield a shared
/// key.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PairingError {
    /// No endpoint was supplied, or the endpoint a contact or request
    /// advertises first has an empty URI.
    #[error("transport_uri is empty")]
    EmptyTransportUri,

    /// A contact message breaks the field rules of its `contact_mode`, is
    /// not of the mode the calling step expects, or carries no timestamp;
    /// the message names the rule.
    #[error("invalid contact message: {0}")]
    InvalidContactMessage(&'static str),

    /// A pair request is missing key material it must carry, or names a
    /// `sender_kind` this device does not pair with; the message names the
    /// field.
    #[error("invalid pairing request message: {0}")]
    InvalidPairRequestMessage(&'static str),

    /// A pair or `PrePair` response is malformed: no `result`, or published
    /// keys of the wrong size.
    #[error("invalid pairing response message: {0}")]
    InvalidPairResponseMessage(&'static str),

    /// The peer refused the pairing; `status` and `memo` are what it
    /// answered with.
    #[error("pairing response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus {
        /// The `StatusEnum` value the peer reported.
        status: i32,
        /// The peer's reason.
        memo: String,
    },

    /// A response does not belong to this pairing session: its nonce is not
    /// the contact's.
    #[error("pairing protocol violation: {0}")]
    ProtocolViolation(&'static str),

    /// The keys a `PrePair` response publishes do not hash to the contact's
    /// `contact_binding_hash`, or its fingerprint commitment is not the one
    /// the contact carries: the response is not the contact creator's.
    #[error("contact binding hash mismatch: published keys do not match the contact commitment")]
    PrePairHashMismatch,

    /// The fingerprint nonce the creator revealed does not open the
    /// commitment it made earlier, so the fingerprint cannot be trusted.
    #[error(
        "fingerprint commitment mismatch: the revealed nonce does not open the creator's commitment"
    )]
    FingerprintCommitmentMismatch,

    /// The pairing outlived
    /// [`Timeouts::pairing`](crate::protocol::types::Timeouts::pairing): the
    /// contact, or the request answering it, is older than the window.
    /// Pairing involves both parties, so the remedy is to start again with a
    /// fresh contact or request.
    #[error("pairing expired: {0}")]
    Expired(&'static str),

    /// A replica-mode pairing carries no `derec.replica_id` entry.
    #[error(
        "replica-mode pairing (sender_kind={sender_kind:?}) missing the reserved `derec.replica_id` key"
    )]
    MissingReplicaId {
        /// The role the pairing message was sent as.
        sender_kind: SenderKind,
    },

    /// A pairing that is not replica-mode carries a `derec.replica_id` entry.
    #[error(
        "non-replica pairing (sender_kind={sender_kind:?}) carries the reserved `derec.replica_id` key"
    )]
    UnexpectedReplicaId {
        /// The role the pairing message was sent as.
        sender_kind: SenderKind,
    },

    /// The two parties' sharing parameter ranges do not overlap on `field`,
    /// or one side's range for it is malformed.
    #[error(
        "incompatible parameter range on `{field}`: local=[{local_min}, {local_max}], peer=[{peer_min}, {peer_max}]"
    )]
    IncompatibleParameterRange {
        /// The `ParameterRange` field that failed.
        field: &'static str,
        /// This device's minimum for `field`; `0` is no bound.
        local_min: i64,
        /// This device's maximum for `field`; `0` is no bound.
        local_max: i64,
        /// The peer's minimum for `field`; `0` is no bound.
        peer_min: i64,
        /// The peer's maximum for `field`; `0` is no bound.
        peer_max: i64,
    },

    /// This device requires key rotation and the peer cannot follow it, or
    /// the peer is a replica that predates key rotation (below 1.0) and this
    /// device holds a channel key past epoch 0, which the peer would be sent
    /// at an epoch it drops. `peer` is the stance the peer advertised.
    ///
    /// A requester is refused with `INCOMPATIBLE_KEY_ROTATION`. A device that
    /// learns this from a `PairResponse` abandons the pairing, and what the
    /// responder keeps depends on the device's role:
    ///
    /// - An owner closes the new channel with an ordinary unpair, which the
    ///   responder's policy may hold for the application's approval.
    /// - A helper has no close in the protocol and sends nothing. An owner
    ///   responder keeps a `Paired` channel: expiry does not remove `Paired`
    ///   channels, and the owner application sees failures on it.
    /// - A replica sends nothing, since its responder holds the pairing
    ///   `Pending` and ignores messages on it. The responder keeps a
    ///   `Pending` member that pending expiry clears; the application should
    ///   decline its fingerprint rather than confirm it.
    #[error("the peer cannot follow key rotation, which this pairing needs (peer={peer})")]
    IncompatibleKeyRotation {
        /// The key-rotation stance the peer advertised.
        peer: String,
    },

    /// A pairing step was called with key material of the wrong role.
    #[error("internal invariant violated: {0}")]
    Invariant(&'static str),

    /// The contact creator's key material could not be generated, or a
    /// public key handed in does not have the size the protocol fixes.
    #[error("failed to generate contact message key material")]
    ContactMessageKeygen {
        /// The cryptography error.
        #[source]
        source: DerecPairingError,
    },

    /// The pair request's key material could not be generated, or ML-KEM
    /// encapsulation to the contact's key failed.
    #[error("failed to generate pairing request key material")]
    PairRequestKeygen {
        /// The cryptography error.
        #[source]
        source: DerecPairingError,
    },

    /// The contact creator could not derive the shared key from the pair
    /// request.
    #[error("failed to finalize pairing (initiator side)")]
    FinishPairingInitiator {
        /// The cryptography error.
        #[source]
        source: DerecPairingError,
    },

    /// The requester could not derive the shared key from the pair response.
    #[error("failed to finalize pairing (responder side)")]
    FinishPairingResponder {
        /// The cryptography error.
        #[source]
        source: DerecPairingError,
    },

    /// A pairing payload did not encrypt or decrypt under the pairing keys.
    #[error(transparent)]
    PairingEncryption(#[from] DerecEncryptionError),
}

/// A primitive's pairing error reads as the variant of the same name.
impl From<Primitive> for PairingError {
    fn from(error: Primitive) -> Self {
        match error {
            Primitive::EmptyTransportUri => Self::EmptyTransportUri,
            Primitive::InvalidContactMessage(message) => Self::InvalidContactMessage(message),
            Primitive::InvalidPairRequestMessage(message) => {
                Self::InvalidPairRequestMessage(message)
            }
            Primitive::InvalidPairResponseMessage(message) => {
                Self::InvalidPairResponseMessage(message)
            }
            Primitive::NonOkStatus { status, memo } => Self::NonOkStatus { status, memo },
            Primitive::ProtocolViolation(message) => Self::ProtocolViolation(message),
            Primitive::PrePairHashMismatch => Self::PrePairHashMismatch,
            Primitive::FingerprintCommitmentMismatch => Self::FingerprintCommitmentMismatch,
            Primitive::IncompatibleParameterRange {
                field,
                local_min,
                local_max,
                peer_min,
                peer_max,
            } => Self::IncompatibleParameterRange {
                field,
                local_min,
                local_max,
                peer_min,
                peer_max,
            },
            Primitive::Invariant(message) => Self::Invariant(message),
            Primitive::ContactMessageKeygen { source } => Self::ContactMessageKeygen { source },
            Primitive::PairRequestKeygen { source } => Self::PairRequestKeygen { source },
            Primitive::FinishPairingInitiator { source } => Self::FinishPairingInitiator { source },
            Primitive::FinishPairingResponder { source } => Self::FinishPairingResponder { source },
            Primitive::PairingEncryption(source) => Self::PairingEncryption(source),
        }
    }
}
