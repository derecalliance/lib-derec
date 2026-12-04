// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::vss::DerecVSSError;

/// Why a share could not be fetched back, or the secret not rebuilt.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// Recovery was asked to rebuild a secret from no responses.
    #[error("no share responses provided")]
    EmptyResponses,

    /// The Helper refused to return its share; `status` and `memo` are what it answered
    /// with.
    #[error("share response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus {
        /// The `StatusEnum` value the Helper reported.
        status: i32,
        /// The Helper's reason.
        memo: String,
    },

    /// A response or a stored request carries no committed share.
    #[error("committed_de_rec_share is empty")]
    EmptyCommittedDeRecShare,

    /// The committed share bytes are not a `CommittedDeRecShare`.
    #[error("failed to decode CommittedDeRecShare")]
    DecodeCommittedDeRecShare {
        /// The protobuf error.
        #[source]
        source: prost::DecodeError,
    },

    /// The share inside a committed share is not a `DeRecShare`.
    #[error("failed to decode DeRecShare")]
    DecodeDeRecShare {
        /// The protobuf error.
        #[source]
        source: prost::DecodeError,
    },

    /// A share belongs to another secret than the one being recovered.
    #[error("secret_id mismatch in share response")]
    SecretIdMismatch,

    /// A share is of another version than the one being recovered.
    #[error("share version mismatch in share response (expected={expected}, got={got})")]
    VersionMismatch {
        /// The version being recovered.
        expected: u32,
        /// The version the share carries.
        got: u32,
    },

    /// The shares did not rebuild the secret: too few, inconsistent, or
    /// failing their commitment.
    #[error("failed to reconstruct secret from shares")]
    ReconstructionFailed {
        /// The cryptography error.
        #[source]
        source: DerecVSSError,
    },
}
