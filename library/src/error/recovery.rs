// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::vss::DerecVSSError;
use derec_primitives::recovery::RecoveryError as Primitive;
use std::error::Error;

/// Why a share could not be fetched back, or the secret not rebuilt.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryError {
    /// Recovery was asked to rebuild a secret from no responses.
    #[error("no share responses provided")]
    EmptyResponses,

    /// The Helper refused to return its share; `status` and `memo` are what
    /// it answered with.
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

    /// The rebuilt bytes are not a recoverable secret.
    #[error(
        "recovered bytes were not a valid DeRecSecret envelope / encoded secret \
         — share corruption likely"
    )]
    MalformedRecoveredSecret {
        /// The decoding error.
        #[source]
        source: Box<dyn Error + Send + Sync>,
    },
}

/// A primitive's recovery error reads as the variant of the same name.
impl From<Primitive> for RecoveryError {
    fn from(error: Primitive) -> Self {
        match error {
            Primitive::EmptyResponses => Self::EmptyResponses,
            Primitive::NonOkStatus { status, memo } => Self::NonOkStatus { status, memo },
            Primitive::EmptyCommittedDeRecShare => Self::EmptyCommittedDeRecShare,
            Primitive::DecodeCommittedDeRecShare { source } => {
                Self::DecodeCommittedDeRecShare { source }
            }
            Primitive::DecodeDeRecShare { source } => Self::DecodeDeRecShare { source },
            Primitive::SecretIdMismatch => Self::SecretIdMismatch,
            Primitive::VersionMismatch { expected, got } => Self::VersionMismatch { expected, got },
            Primitive::ReconstructionFailed { source } => Self::ReconstructionFailed { source },
        }
    }
}
