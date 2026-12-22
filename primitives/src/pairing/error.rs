// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::pairing::{DerecEncryptionError, DerecPairingError};

/// Why a pairing message was refused, could not be built, or did not yield
/// a shared key.
#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    /// No endpoint was supplied, or the endpoint a contact or request
    /// advertises first has an empty URI.
    #[error("transport_uri is empty")]
    EmptyTransportUri,

    /// A contact message breaks the field rules of its `contact_mode`, or is
    /// not of the mode the calling step expects; the message names the rule.
    #[error("invalid contact message: {0}")]
    InvalidContactMessage(&'static str),

    /// A pair request is missing key material it must carry; the message
    /// names the field.
    #[error("invalid pairing request message: {0}")]
    InvalidPairRequestMessage(&'static str),

    /// A pair or `PrePair` response is malformed: no `result`, or published
    /// keys of the wrong size.
    #[error("invalid pairing response message: {0}")]
    InvalidPairResponseMessage(&'static str),

    #[error("pairing response indicates a non-OK status (status={status}): {memo}")]
    /// The peer refused the pairing; `status` and `memo` are what it
    /// answered with.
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

    /// The two parties' sharing parameter ranges do not overlap on `field`,
    /// or one side's range for it is malformed; see
    /// [`parameter_range::check_compatibility`](super::parameter_range::check_compatibility).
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

    /// A pairing primitive was called with key material of the wrong role.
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
    /// request (`response::produce`).
    #[error("failed to finalize pairing (initiator side)")]
    FinishPairingInitiator {
        /// The cryptography error.
        #[source]
        source: DerecPairingError,
    },

    /// The requester could not derive the shared key from the pair response
    /// (`response::process`).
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
