// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! # Error Types
//!
//! This module defines the top-level error type returned by the public APIs
//! of the library.
//!
//! ## Error model
//!
//! The crate exposes a unified [`Error`] type that wraps the error types
//! produced by each protocol flow:
//!
//! - pairing
//! - sharing
//! - verification
//! - recovery
//! - discovery
//!
//! Each flow has its own error type ([`PairingError`], [`SharingError`],
//! [`RecoveryError`], [`VerificationError`], [`DiscoveryError`],
//! [`UnpairingError`]), which converts into [`Error`] using `From`
//! conversions. This allows public functions to return
//! `Result<T, crate::Error>` while still preserving the precise cause of the
//! failure.
//!
//! These types are the library's own. A [`derec_primitives`] error converts
//! into them onto the variant of the same name; the variants a primitive
//! never raises — a pairing that expired, a missing `derec.replica_id`, a
//! round over the subshare cap and the like — exist only here.
//!
//! Applications consuming this library may pattern match on the [`Error`]
//! variants to determine which protocol phase produced the error.
//!
//! ## Non-exhaustive
//!
//! The [`Error`] enum is marked `#[non_exhaustive]`, meaning additional variants
//! may be introduced in future versions without breaking API compatibility.
//! Consumers should include a fallback match arm when matching on this type.
//!
//! ## Internal invariants
//!
//! Some variants represent violations of internal invariants. These indicate
//! logic errors or unexpected states and should normally not occur in correct
//! usage of the library.

use derec_proto::SenderKind;

mod discovery;
mod pairing;
mod recovery;
mod sharing;
mod unpairing;
mod verification;

pub use discovery::DiscoveryError;
pub use pairing::PairingError;
pub use recovery::RecoveryError;
pub use sharing::SharingError;
pub use unpairing::UnpairingError;
pub use verification::VerificationError;

use crate::derec_message::DeRecMessageBuilderError;
use crate::protocol::{
    ChannelStoreError, RestoreError, SecretStoreError, ShareStoreError, StateStoreError,
    TransportError,
};
use crate::transport::TransportValidationError;
use crate::types::ChannelId;
use crate::types::InvalidReplicaId;
use derec_types::models::{KeyRingError, ParseProtocolVersionError};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Pairing(#[from] PairingError),

    #[error(transparent)]
    Recovery(#[from] RecoveryError),

    #[error(transparent)]
    Discovery(#[from] DiscoveryError),

    #[error(transparent)]
    Sharing(#[from] SharingError),

    #[error(transparent)]
    Verification(#[from] VerificationError),

    #[error(transparent)]
    Unpairing(#[from] UnpairingError),

    #[error(transparent)]
    Restore(#[from] RestoreError),

    #[error(transparent)]
    DeRecMessage(#[from] DeRecMessageBuilderError),

    #[error(transparent)]
    SecretStore(#[from] SecretStoreError),

    #[error(transparent)]
    ChannelStore(#[from] ChannelStoreError),

    #[error(transparent)]
    ShareStore(#[from] ShareStoreError),

    #[error(transparent)]
    StateStore(#[from] StateStoreError),

    #[error(transparent)]
    Transport(#[from] TransportValidationError),

    #[error("invalid input: {0}")]
    InvalidInput(&'static str),

    #[error("protobuf decode error")]
    ProtobufDecode(#[source] prost::DecodeError),

    #[error("protobuf encode error")]
    ProtobufEncode(#[source] prost::EncodeError),

    #[error("internal invariant violated: {0}")]
    Invariant(&'static str),

    #[error("role mismatch on channel {channel_id:?}: expected {expected:?}, got {actual:?}")]
    RoleMismatch {
        channel_id: ChannelId,
        expected: SenderKind,
        actual: SenderKind,
    },

    /// `start(Pairing)` was called for a `channel_id` this device already
    /// uses: it has a `Paired` or `Unpairing` channel record, a replica
    /// member is recorded on it, or a key is stored under it. The contact's
    /// creator chooses its channel identifier, and pairing on one in use
    /// would overwrite or later remove the key stored there; the caller must
    /// skip the call, or unpair first and wait for
    /// [`DeRecEvent::Unpaired`](crate::protocol::DeRecEvent::Unpaired).
    #[error("channel {channel_id:?} is already paired")]
    ChannelAlreadyPaired { channel_id: ChannelId },

    /// `start(Pairing)` was given a contact whose channel identifier is the
    /// one this device's own outstanding contact uses: this device created a
    /// contact on `channel_id` that has not finished pairing. The two
    /// pairings would share one slot for the contact and its key material,
    /// and the scanned contact would replace this device's own, so the scan
    /// is refused and nothing is written or sent. The contact's creator
    /// chooses its channel identifier; the remedy is to ask the peer for a
    /// fresh contact, or to let this device's own contact finish or expire.
    #[error("channel {channel_id:?} is used by this device's own contact")]
    ContactInUse { channel_id: ChannelId },

    /// The application's
    /// [`DeRecCommunicationInfoValidator`](crate::protocol::DeRecCommunicationInfoValidator)
    /// refused the communication info a peer sent on `channel_id`, and the
    /// peer was told so with status `REJECTED` and `reason` as memo.
    ///
    /// A refused `PairRequest` is answered with a refusal, reported as
    /// [`DeRecEvent::PairingRefused`](crate::protocol::DeRecEvent::PairingRefused),
    /// and no record of the peer is kept. A refused `PairResponse` abandons
    /// the pairing this device started and asks the peer to drop its side. A
    /// refused `UpdateChannelInfo` is answered, reported as an answered
    /// [`DeRecEvent::RequestFailed`](crate::protocol::DeRecEvent::RequestFailed),
    /// and leaves the stored record as it was.
    #[error("channel {channel_id:?}: communication info rejected: {reason}")]
    CommunicationInfoRejected {
        channel_id: ChannelId,
        reason: String,
    },

    /// A replica-mode flow was attempted but the protocol was built without
    /// [`DeRecProtocolBuilder::with_replica_id`](crate::protocol::DeRecProtocolBuilder::with_replica_id).
    /// Surfaces at the entry points of every flow that requires a local
    /// replica identity (initiating a replica-mode pairing, handling an
    /// inbound `PairRequest` whose `sender_kind` is `ReplicaSource` or
    /// `ReplicaDestination`, etc.).
    #[error(
        "replica id not configured: build the protocol with .with_replica_id(..) to enable replica flows"
    )]
    ReplicaIdNotConfigured,

    /// A replica pairing named a `replica_id` already held by another member
    /// of the group — including this device itself.
    ///
    /// The roster is keyed by `replica_id` and messages between members are
    /// attributed by it, so two members sharing one would overwrite each
    /// other's row and make every acknowledgement ambiguous. Raised before
    /// fingerprint verification: there is no point asking a user to confirm a
    /// pairing that cannot complete.
    ///
    /// Raised by the initiator, which learns the responder's id from its
    /// `PairResponse`. A responder that receives a colliding `PairRequest`
    /// instead refuses it with a `PairResponse` carrying `REPLICA_ID_CONFLICT`
    /// and reports
    /// [`DeRecEvent::PairingRefused`](crate::protocol::DeRecEvent::PairingRefused).
    ///
    /// `replica_id` is assigned by the application, so this is a
    /// configuration fault — most often the same identity reused on two
    /// devices. Resolution is the application's: assign a distinct id and
    /// pair again. The protocol cannot choose, because it cannot know which
    /// device is meant to keep the original.
    #[error("replica id {replica_id} is already in use by another member of the group")]
    ReplicaIdConflict { replica_id: u64 },

    /// The peer's protocol major version is outside the range this device
    /// accepts: newer than [`CURRENT`](crate::protocol_version::CURRENT), since
    /// 0.x peers are accepted and only the application floor
    /// (`with_min_protocol_version`) cuts them off; see
    /// [`protocol_version::accepts`](crate::protocol_version::accepts).
    ///
    /// For a pairing refused over the peer's advertised minimum version, the
    /// fields are that minimum, not the version the peer speaks.
    ///
    /// Raised for a message that authenticated. A request from such a peer
    /// is answered with `INCOMPATIBLE_PROTOCOL_VERSION` and reported as
    /// [`DeRecEvent::RequestFailed`](crate::protocol::DeRecEvent::RequestFailed)
    /// or, for a pairing request,
    /// [`DeRecEvent::PairingRefused`](crate::protocol::DeRecEvent::PairingRefused);
    /// a response fails `process` with this error and is not answered.
    #[error(
        "the peer speaks protocol version {peer_major}.{peer_minor}, which this device does not accept"
    )]
    IncompatibleProtocolVersion { peer_major: u32, peer_minor: u32 },

    /// The peer speaks a protocol version older than 1.0 and cannot carry the
    /// named `feature`, so the operation is refused locally, before anything
    /// is sent or stored. A linked unpair is one: the field naming the
    /// channel to drop does not exist before 1.0, so such a peer would
    /// unpair the channel the request travels on instead.
    ///
    /// A peer whose version this device has not yet learned reads as below
    /// 1.0 until it sends a message. Every SDK reports `channel_id` as the
    /// error's `channel_id`.
    #[error("the peer on channel {channel_id:?} does not support {feature}")]
    UnsupportedByPeer {
        channel_id: ChannelId,
        feature: &'static str,
    },

    /// The fingerprint compared out of band does not match the one derived
    /// from the channel key.
    ///
    /// The two sides hold different keys, which is what a man-in-the-middle
    /// on the pairing produces. A `Pending` pairing is revoked: its records,
    /// its channel key and its pairing material are deleted, so the channel
    /// can never be used. Pairing again is the only way forward. A channel
    /// already `Paired` is left as it is; removing it is an unpair.
    #[error("fingerprint does not match channel {channel_id:?}: possible man-in-the-middle")]
    FingerprintMismatch { channel_id: ChannelId },

    /// A [`DeRecTransport`](crate::protocol::DeRecTransport) reported that
    /// a message reached none of the peer's endpoints.
    ///
    /// The variant a transport returns when delivery failed, and the one the
    /// FFI and WASM bindings report when the application's transport
    /// callback fails, so the same failure reads the same in every SDK. The
    /// protocol state a failed send leaves is the same as for a message lost
    /// in transit: the request is retried, or times out.
    #[error("transport send failed: the message reached none of the peer's endpoints")]
    TransportSendFailed,

    /// A peer advertised no endpoint this library will record.
    ///
    /// Every endpoint it offered failed [`TransportPolicy`] — typically all
    /// of them were plaintext while plaintext is not opted into. Terminal:
    /// delivery is push-only, so a peer that cannot be reached cannot be
    /// sent a rejection either. The application tells the user; the protocol
    /// has nothing further to try.
    ///
    /// This is *not* a mismatch between the two sides' transports. The
    /// library no longer compares them — it records what a peer offers and
    /// leaves the choice of which to dial to
    /// [`DeRecTransport`](crate::protocol::DeRecTransport).
    ///
    /// [`TransportPolicy`]: crate::transport::TransportPolicy
    #[error(
        "peer advertised no usable transport endpoint; all {offered} offer(s) \
         were refused by transport policy"
    )]
    NoUsableEndpoint {
        /// How many endpoints the peer offered before filtering.
        offered: usize,
    },
}

impl Error {
    /// The channel this error is about, for the variants that name one:
    /// [`Error::ChannelAlreadyPaired`], [`Error::ContactInUse`],
    /// [`Error::CommunicationInfoRejected`], [`Error::FingerprintMismatch`],
    /// [`Error::RoleMismatch`] and [`Error::UnsupportedByPeer`]. Every SDK
    /// reports it as the error's `channel_id`.
    pub fn channel_id(&self) -> Option<ChannelId> {
        match self {
            Error::ChannelAlreadyPaired { channel_id }
            | Error::ContactInUse { channel_id }
            | Error::CommunicationInfoRejected { channel_id, .. }
            | Error::FingerprintMismatch { channel_id }
            | Error::RoleMismatch { channel_id, .. }
            | Error::UnsupportedByPeer { channel_id, .. } => Some(*channel_id),
            _ => None,
        }
    }

    pub fn as_non_ok_status(&self) -> Option<(i32, &str)> {
        match self {
            Error::Pairing(PairingError::NonOkStatus { status, memo }) => Some((*status, memo)),
            Error::Sharing(SharingError::NonOkStatus { status, memo }) => Some((*status, memo)),
            Error::Verification(VerificationError::NonOkStatus { status, memo }) => {
                Some((*status, memo))
            }
            Error::Discovery(DiscoveryError::NonOkStatus { status, memo }) => Some((*status, memo)),
            Error::Recovery(RecoveryError::NonOkStatus { status, memo }) => Some((*status, memo)),
            Error::Unpairing(UnpairingError::NonOkStatus { status, memo }) => Some((*status, memo)),
            _ => None,
        }
    }
}

/// A primitive's error reads as the variant of the same name, so an error
/// reports the same category and code whether a primitive or the protocol
/// raised it.
impl From<derec_primitives::error::Error> for Error {
    fn from(error: derec_primitives::error::Error) -> Self {
        use derec_primitives::error::Error as P;
        match error {
            P::Pairing(e) => Error::Pairing(e.into()),
            P::Recovery(e) => Error::Recovery(e.into()),
            P::Discovery(e) => Error::Discovery(e.into()),
            P::Sharing(e) => Error::Sharing(e.into()),
            P::Verification(e) => Error::Verification(e.into()),
            P::Unpairing(e) => Error::Unpairing(e.into()),
            P::DeRecMessage(e) => Error::DeRecMessage(e),
            P::Transport(e) => Error::Transport(e),
            P::InvalidInput(message) => Error::InvalidInput(message),
            P::ProtobufDecode(e) => Error::ProtobufDecode(e),
            P::Invariant(message) => Error::Invariant(message),
            P::NoUsableEndpoint { offered } => Error::NoUsableEndpoint { offered },
        }
    }
}

macro_rules! from_primitive_flow_error {
    ($($flow:ident :: $error:ident => $variant:ident,)*) => {
        $(
            /// A primitive's flow error reads as the library's error of the
            /// same name.
            impl From<derec_primitives::$flow::$error> for Error {
                fn from(error: derec_primitives::$flow::$error) -> Self {
                    Error::$variant(error.into())
                }
            }
        )*
    };
}

from_primitive_flow_error! {
    pairing::PairingError => Pairing,
    recovery::RecoveryError => Recovery,
    discovery::DiscoveryError => Discovery,
    sharing::SharingError => Sharing,
    verification::VerificationError => Verification,
    unpairing::UnpairingError => Unpairing,
}

/// A `ReplicaId` of `0` is invalid input: `0` is the wire's absent-value
/// sentinel.
impl From<InvalidReplicaId> for Error {
    fn from(_: InvalidReplicaId) -> Self {
        Error::InvalidInput(InvalidReplicaId::MESSAGE)
    }
}

/// A failed send reads as [`Error::TransportSendFailed`], the error every SDK
/// reports for it. A [`TransportError::Backend`] carrying an [`Error`] reads
/// as that error, so a transport can report one of the library's own errors
/// unchanged.
impl From<TransportError> for Error {
    fn from(error: TransportError) -> Self {
        match error {
            TransportError::Backend(source) => match source.downcast::<Error>() {
                Ok(error) => *error,
                Err(_) => Error::TransportSendFailed,
            },
            _ => Error::TransportSendFailed,
        }
    }
}

/// A [`KeyRing`](crate::protocol::KeyRing) that does not decode is invalid input; one too large to
/// encode is an internal invariant violation. The message is carried
/// unchanged.
impl From<KeyRingError> for Error {
    fn from(error: KeyRingError) -> Self {
        match error {
            KeyRingError::Unencodable(message) => Error::Invariant(message),
            KeyRingError::Invalid(message) => Error::InvalidInput(message),
        }
    }
}

/// Text that is not a `"<major>.<minor>"` protocol version is invalid input,
/// with the same message.
impl From<ParseProtocolVersionError> for Error {
    fn from(_: ParseProtocolVersionError) -> Self {
        Error::InvalidInput(ParseProtocolVersionError::MESSAGE)
    }
}
