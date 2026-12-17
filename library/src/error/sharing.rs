// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::vss::DerecVSSError;
use derec_primitives::sharing::SharingError as Primitive;

/// Why a secret could not be split, or a share was not stored.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SharingError {
    /// A split was asked for no channels.
    #[error("no channels provided")]
    EmptyChannels,

    /// The same channel appears twice among those shared with.
    #[error("duplicate channel id: {0}")]
    DuplicateChannelId(u64),

    /// The threshold is below 2 or above the total number of subshares.
    #[error(
        "invalid threshold (threshold={threshold}, subshares={subshares} across {channels} channels); must satisfy 2 <= threshold <= subshares"
    )]
    InvalidThreshold {
        /// The threshold asked for.
        threshold: usize,
        /// How many channels are shared with.
        channels: usize,
        /// The total subshares those channels hold, the sum of their weights.
        subshares: u64,
    },

    /// A channel's weight is `0`, not below the threshold, or names a
    /// channel not being shared with.
    #[error(
        "weight {weight} for channel {channel_id} is invalid: it must be at least 1, below the threshold, and name a channel being shared with"
    )]
    InvalidWeight {
        /// The channel the weight was given for.
        channel_id: u64,
        /// The weight given.
        weight: u32,
    },

    /// The round's total subshares (the sum of every paired Helper's weight)
    /// exceeds the cap set with
    /// [`DeRecProtocolBuilder::with_max_subshares`](crate::protocol::DeRecProtocolBuilder::with_max_subshares).
    #[error("too many subshares ({subshares}) for the configured cap ({max})")]
    TooManySubshares {
        /// The round's total subshares.
        subshares: u64,
        /// The configured cap.
        max: u64,
    },

    /// `keep_version` names the version being shared or a later one. It must
    /// be below `version`, or `0` to keep no other version.
    #[error("keep_version {keep_version} must be below the shared version {version}")]
    InvalidKeepVersion {
        /// The version asked to be kept.
        keep_version: u32,
        /// The version being shared.
        version: u32,
    },

    /// The latest snapshot is at `u32::MAX`, the last version there is, so
    /// no version is left to publish.
    ///
    /// An honest device never gets there: one publish a second would take
    /// over a century. Only another party can set the version that high, a
    /// replica member through a copy of the vault or a value the
    /// application passed to
    /// [`restore`](crate::protocol::DeRecProtocol::restore). The way
    /// forward is a new vault, under a new `secret_id`.
    #[error("the latest version is u32::MAX; no version is left to publish")]
    VersionExhausted,

    /// The secret to split is empty.
    #[error("secret_data is empty")]
    EmptySecretData,

    /// Verifiable secret sharing could not split the secret.
    #[error("VSS failed to generate shares")]
    VssShareFailed {
        /// The cryptography error.
        #[source]
        source: DerecVSSError,
    },

    /// The Helper refused to store the share; `status` and `memo` are what it
    /// answered with.
    #[error("share response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus {
        /// The `StatusEnum` value the Helper reported.
        status: i32,
        /// The Helper's reason.
        memo: String,
    },

    /// A store-share response confirms another version than the one sent.
    #[error("share version mismatch in share response (expected={expected}, got={got})")]
    VersionMismatch {
        /// The version that was sent.
        expected: u32,
        /// The version the response names.
        got: u32,
    },
}

/// A primitive's sharing error reads as the variant of the same name.
impl From<Primitive> for SharingError {
    fn from(error: Primitive) -> Self {
        match error {
            Primitive::EmptyChannels => Self::EmptyChannels,
            Primitive::DuplicateChannelId(channel_id) => Self::DuplicateChannelId(channel_id),
            Primitive::InvalidThreshold {
                threshold,
                channels,
                subshares,
            } => Self::InvalidThreshold {
                threshold,
                channels,
                subshares,
            },
            Primitive::InvalidWeight { channel_id, weight } => {
                Self::InvalidWeight { channel_id, weight }
            }
            Primitive::InvalidKeepVersion {
                keep_version,
                version,
            } => Self::InvalidKeepVersion {
                keep_version,
                version,
            },
            Primitive::EmptySecretData => Self::EmptySecretData,
            Primitive::VssShareFailed { source } => Self::VssShareFailed { source },
            Primitive::NonOkStatus { status, memo } => Self::NonOkStatus { status, memo },
            Primitive::VersionMismatch { expected, got } => Self::VersionMismatch { expected, got },
        }
    }
}
