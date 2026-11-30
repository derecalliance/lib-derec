// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::pairing::{DerecEncryptionError, DerecPairingError};
use derec_proto::SenderKind;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PairingError {
    #[error("transport_uri is empty")]
    EmptyTransportUri,

    #[error("invalid contact message: {0}")]
    InvalidContactMessage(&'static str),

    #[error("invalid pairing request message: {0}")]
    InvalidPairRequestMessage(&'static str),

    #[error("invalid pairing response message: {0}")]
    InvalidPairResponseMessage(&'static str),

    #[error("pairing response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus { status: i32, memo: String },

    #[error("pairing protocol violation: {0}")]
    ProtocolViolation(&'static str),

    #[error("contact binding hash mismatch: published keys do not match the contact commitment")]
    PrePairHashMismatch,

    #[error(
        "fingerprint commitment mismatch: the revealed nonce does not open the creator's commitment"
    )]
    FingerprintCommitmentMismatch,

    /// The pairing outlived `Timeouts::pairing`: the contact, or the request
    /// answering it, is older than the window. Pairing involves both parties,
    /// so the remedy is to start again with a fresh contact or request.
    #[error("pairing expired: {0}")]
    Expired(&'static str),

    #[error(
        "replica-mode pairing (sender_kind={sender_kind:?}) missing the reserved `derec.replica_id` key"
    )]
    MissingReplicaId { sender_kind: SenderKind },

    #[error(
        "non-replica pairing (sender_kind={sender_kind:?}) carries the reserved `derec.replica_id` key"
    )]
    UnexpectedReplicaId { sender_kind: SenderKind },
    #[error(
        "incompatible parameter range on `{field}`: local=[{local_min}, {local_max}], peer=[{peer_min}, {peer_max}]"
    )]
    IncompatibleParameterRange {
        field: &'static str,
        local_min: i64,
        local_max: i64,
        peer_min: i64,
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
    IncompatibleKeyRotation { peer: String },

    #[error("internal invariant violated: {0}")]
    Invariant(&'static str),

    #[error("failed to generate contact message key material")]
    ContactMessageKeygen {
        #[source]
        source: DerecPairingError,
    },

    #[error("failed to generate pairing request key material")]
    PairRequestKeygen {
        #[source]
        source: DerecPairingError,
    },

    #[error("failed to finalize pairing (initiator side)")]
    FinishPairingInitiator {
        #[source]
        source: DerecPairingError,
    },

    #[error("failed to finalize pairing (responder side)")]
    FinishPairingResponder {
        #[source]
        source: DerecPairingError,
    },

    #[error(transparent)]
    PairingEncryption(#[from] DerecEncryptionError),
}
