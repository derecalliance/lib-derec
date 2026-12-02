// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The errors a store or a transport reports.

use super::SecretKind;
use std::error;

/// Errors produced by [`DeRecSecretStore`](crate::traits::DeRecSecretStore) implementations.
///
/// Individual Verifiable Secret Sharing shares are information-theoretically
/// secure, so "secret" here refers only to [`SharedKey`](super::SharedKey) and
/// [`PairingKeyMaterial`](super::PairingKeyMaterial)
/// — the two kinds of data stored in this trait.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretStoreError {
    /// An I/O or serialization error in the underlying storage backend.
    ///
    /// Used when the implementation cannot categorise the failure more
    /// precisely (e.g., a file-system error, an SQLite constraint, or a
    /// serialization failure).
    ///
    /// The original error is preserved as the `source` so that callers can
    /// inspect the full error chain via [`std::error::Error::source`].
    #[error("secret store backend error")]
    Backend(#[source] Box<dyn error::Error + Send + Sync + 'static>),

    /// Returned by [`DeRecSecretStore::load_many`](crate::traits::DeRecSecretStore::load_many)
    /// when one or more requested channels have no stored secret of the
    /// requested [`SecretKind`] and the caller requested
    /// [`MissingPolicy::Fail`](super::MissingPolicy::Fail).
    ///
    /// `channel_ids` carries the raw u64 ids of channels that came back empty;
    /// the protocol orchestrator logs them at `error!` level and surfaces
    /// the same list to consumers.
    #[error("secret store: missing {kind:?} entries for channel(s): {channel_ids:?}")]
    MissingEntries {
        kind: SecretKind,
        channel_ids: Vec<u64>,
    },
}

/// Errors produced by [`DeRecChannelStore`](crate::traits::DeRecChannelStore) implementations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChannelStoreError {
    /// A channel with the given `channel_id` already exists.
    #[error("channel already exists for {channel_id}")]
    AlreadyExists { channel_id: u64 },

    /// No channel was found for the given `channel_id`.
    #[error("channel not found for {channel_id}")]
    NotFound { channel_id: u64 },

    /// An I/O or serialization error in the underlying storage backend.
    #[error("channel store backend error")]
    Backend(#[source] Box<dyn error::Error + Send + Sync + 'static>),
}

/// Errors produced by [`DeRecStateStore`](crate::traits::DeRecStateStore) implementations.
///
/// The state store holds in-flight orchestrator state (outstanding
/// verification challenges, in-progress recovery accumulators, pending unpair
/// acknowledgements) so that stateless or load-balanced deployments do not
/// lose it across process restarts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StateStoreError {
    /// An I/O or serialization error in the underlying storage backend.
    ///
    /// The original error is preserved as the `source` so that callers can
    /// inspect the full error chain via [`std::error::Error::source`].
    #[error("state store backend error")]
    Backend(#[source] Box<dyn error::Error + Send + Sync + 'static>),
}

/// Reason an application's share store gives for refusing a write on a
/// helper channel, carried in [`ShareStoreError::Refused`].
///
/// The app picks the reason; the protocol alone decides the wire
/// [`derec_proto::StatusEnum`] and memo that reach the peer, so the app
/// cannot send an arbitrary status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The app's rate limit on share updates or verifications was hit.
    TooFrequent,
    /// The incoming share falls outside the helper's accepted size range.
    SizeLimitExceeded,
    /// The app declined the write for a reason outside the other variants.
    Rejected,
}

/// Errors produced by [`DeRecShareStore`](crate::traits::DeRecShareStore) implementations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ShareStoreError {
    /// A share for `(channel_id, version)` already exists.
    ///
    /// Returned by [`DeRecShareStore::save`](crate::traits::DeRecShareStore::save) when the
    /// implementation enforces immutability of versioned share slots.  The protocol treats each
    /// `(channel_id, version)` pair as write-once; overwriting a confirmed share
    /// is a protocol violation.
    #[error("share already exists for channel {channel_id} version {version}")]
    AlreadyExists { channel_id: u64, version: u32 },

    /// No share was found for `(channel_id, version)`.
    ///
    /// Implementations that prefer an explicit error over returning `Ok(None)`
    /// may return this variant from [`DeRecShareStore::load`](crate::traits::DeRecShareStore::load).
    #[error("share not found for channel {channel_id} version {version}")]
    NotFound { channel_id: u64, version: u32 },

    /// An I/O or serialization error in the underlying storage backend.
    ///
    /// The original error is preserved as the `source` so that callers can
    /// inspect the full error chain via [`std::error::Error::source`].
    #[error("share store backend error")]
    Backend(#[source] Box<dyn error::Error + Send + Sync + 'static>),

    /// The app's store refused the write on a helper channel.
    ///
    /// Returned from [`DeRecShareStore::save`](crate::traits::DeRecShareStore::save) or
    /// [`DeRecShareStore::record_verification`](crate::traits::DeRecShareStore::record_verification)
    /// to refuse a share update or verification on a helper channel
    /// (`peer_role == Owner`); the protocol answers the owner with the status
    /// and memo it maps the carried variant to. Returned anywhere else — a replica destination's mirror
    /// `save`, for instance — it is an ordinary store failure.
    #[error("share store refused the write: {0:?}")]
    Refused(Refusal),
}

/// Errors produced by [`DeRecTransport`](crate::traits::DeRecTransport) implementations.
///
/// Delivery to any one of a peer's endpoints is success; these report a
/// message that reached none of them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The message reached none of the peer's endpoints.
    ///
    /// The error to return when delivery failed and there is no cause worth
    /// carrying. `derec-library` reports it as
    /// `Error::TransportSendFailed`, which is what every SDK reports for a
    /// failed send.
    #[error("transport send failed: the message reached none of the peer's endpoints")]
    SendFailed,

    /// The transport failed, for the reason the original error gives.
    ///
    /// The original error is preserved as the `source` so that callers can
    /// inspect the full error chain via [`std::error::Error::source`].
    /// `derec-library` reports it as `Error::TransportSendFailed`, except
    /// that a `derec_library::Error` carried here is reported as itself.
    #[error("transport backend error")]
    Backend(#[source] Box<dyn error::Error + Send + Sync + 'static>),
}
