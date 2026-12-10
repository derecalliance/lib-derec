// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The data every DeRec layer names.
//!
//! Identifiers and keys, the records a store persists, the in-flight state of
//! the orchestrator, the recoverable secret's data model, and the errors a
//! store or transport reports. Every type here is plain data: the behaviour
//! around it, such as moving a [`ChannelKey`] along its key chain or encoding
//! a [`Secret`] for recovery, lives in the crates that implement the protocol.
//!
//! ## Channel identifiers
//!
//! A [`ChannelId`] uniquely identifies the secure communication channel between
//! an Owner and a Helper for a given pairing instance.
//!
//! The identifier is derived deterministically during the pairing process from
//! the initial `ContactMessage`. Because both parties compute it from the same
//! contact data, the resulting identifier is **symmetric** — both the Owner and
//! the Helper obtain the same value without additional coordination.
//!
//! ## Text form
//!
//! [`ChannelId`] and [`ReplicaId`] travel as decimal strings wherever an id
//! crosses a text boundary: SDK JSON, `communication_info` entries and stored
//! records. Each writes that form with [`Display`](fmt::Display) and reads it
//! back with [`FromStr`], so `id.to_string()` and `text.parse::<ChannelId>()`
//! round-trip.

use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

mod channel;
mod error;
mod key_ring;
mod protocol_version;
mod secret;
mod share;
mod state;
mod vault;

pub use channel::{
    CHANNEL_RECORD_SCHEMA_VERSION, ChannelFilter, ChannelQuery, ChannelRecord, ChannelStatus,
    EmptyTransports, HelperChannel, HelperFilter, ReplicaFilter, ReplicaMember, ReplicaRole,
    Transports,
};
pub use error::{
    ChannelStoreError, Refusal, SecretStoreError, ShareStoreError, StateStoreError, TransportError,
};
pub use key_ring::{KeyRing, KeyRingError};
pub use protocol_version::{ParseProtocolVersionError, ProtocolVersion};
pub use secret::{MissingPolicy, PairingKeyMaterial, SecretKind, SecretValue};
pub use share::Share;
pub use state::{CollectedShare, SharingRoundState, StateItem, StateKey, StateKind};
#[cfg(feature = "serde")]
pub use state::{ReplicaDiscoveryReport, StateItemRecord, StateKeyRecord};
pub use vault::{HelperInfo, ReplicaInfo, Replicas, Secret, UserSecret, UserSecrets};

/// Identifier of the secure communication channel between an Owner and a Helper.
///
/// A `ChannelId` is established during the pairing flow and uniquely identifies
/// the communication channel associated with a specific `(Owner, Helper, SecretId)`
/// relationship.
///
/// In the DeRec protocol, the `ChannelId` is deterministically derived from the
/// hash of the initial `ContactMessage`. Because both parties compute it from the
/// same contact data, the resulting identifier is **symmetric**, meaning that the
/// Owner and the Helper independently derive the same `ChannelId`.
///
/// This identifier is used to associate protocol state and messages with the
/// correct peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(transparent)
)]
pub struct ChannelId(pub u64);

impl From<u64> for ChannelId {
    fn from(value: u64) -> Self {
        ChannelId(value)
    }
}

impl From<ChannelId> for u64 {
    fn from(value: ChannelId) -> Self {
        value.0
    }
}

impl PartialEq<u64> for ChannelId {
    fn eq(&self, other: &u64) -> bool {
        self.0 == *other
    }
}

/// The decimal form, the one a `ChannelId` takes in text.
impl fmt::Display for ChannelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Reads the decimal form [`Display`](fmt::Display) writes.
impl FromStr for ChannelId {
    type Err = ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(ChannelId)
    }
}

/// A channel paired with the number of subshares it receives (its weight).
pub type WeightedChannel = (ChannelId, u32);

/// Stable per-device identity of a replica within a group.
///
/// Distinct from [`ChannelId`], which identifies a *channel*: every member of a
/// replica group shares one channel, so only this value tells them apart. It is
/// the primary key of a member row.
///
/// Assigned by the application, never minted or authenticated by the protocol.
/// It must be unique within a group and stable across restarts — a device that
/// regenerates its id becomes a different member, and its old entry is orphaned.
///
/// `0` is reserved: it is the absent-value sentinel on the wire, so a member
/// claiming it would be indistinguishable from one that never announced an
/// identity. [`TryFrom`] enforces this, which is the one deliberate divergence
/// from [`ChannelId`]'s infallible conversion — no construction path can
/// produce a zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "u64", into = "u64")
)]
pub struct ReplicaId(u64);

impl ReplicaId {
    /// `value` as an id, or `None` for the reserved `0`. Usable in `const`
    /// items, where `ReplicaId::new(n).unwrap()` fails to compile for a zero.
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// The id's value, never `0`.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A [`ReplicaId`] of `0`, which is reserved as the wire's absent-value
/// sentinel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidReplicaId;

impl InvalidReplicaId {
    /// Why the value was refused.
    pub const MESSAGE: &'static str = "replica_id 0 is reserved as the absent-value sentinel";
}

impl fmt::Display for InvalidReplicaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::MESSAGE)
    }
}

impl std::error::Error for InvalidReplicaId {}

impl TryFrom<u64> for ReplicaId {
    type Error = InvalidReplicaId;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if value == 0 {
            return Err(InvalidReplicaId);
        }
        Ok(ReplicaId(value))
    }
}

impl From<ReplicaId> for u64 {
    fn from(value: ReplicaId) -> Self {
        value.0
    }
}

impl PartialEq<u64> for ReplicaId {
    fn eq(&self, other: &u64) -> bool {
        self.0 == *other
    }
}

/// The decimal form, the one a `ReplicaId` takes in text.
impl fmt::Display for ReplicaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Reads the decimal form [`Display`](fmt::Display) writes, refusing `0` as
/// [`TryFrom`] does.
impl FromStr for ReplicaId {
    type Err = ParseReplicaIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(ReplicaId::try_from(s.parse::<u64>()?)?)
    }
}

/// Why text did not read as a [`ReplicaId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseReplicaIdError {
    /// The text is not a decimal `u64`.
    NotDecimal(ParseIntError),
    /// The text is `0`, which is reserved.
    Reserved(InvalidReplicaId),
}

impl From<ParseIntError> for ParseReplicaIdError {
    fn from(error: ParseIntError) -> Self {
        ParseReplicaIdError::NotDecimal(error)
    }
}

impl From<InvalidReplicaId> for ParseReplicaIdError {
    fn from(error: InvalidReplicaId) -> Self {
        ParseReplicaIdError::Reserved(error)
    }
}

impl fmt::Display for ParseReplicaIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseReplicaIdError::NotDecimal(error) => {
                write!(f, "replica_id is not a decimal u64: {error}")
            }
            ParseReplicaIdError::Reserved(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for ParseReplicaIdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ParseReplicaIdError::NotDecimal(error) => Some(error),
            ParseReplicaIdError::Reserved(error) => Some(error),
        }
    }
}

/// 32-byte symmetric key shared between an Owner and a Helper after pairing.
///
/// A `SharedKey` is established during the pairing flow and used to encrypt
/// and authenticate all subsequent protocol messages on the associated channel.
///
/// The bytes are wiped from memory when the key is dropped. The type is not
/// `Copy`, so a copy of the key exists only where [`Clone::clone`] makes one.
/// `Debug` prints no key material, and `==` compares in constant time.
///
/// Build one from its bytes with [`SharedKey::new`], `From<[u8; 32]>` or
/// `TryFrom<&[u8]>`, and read them with [`SharedKey::as_bytes`]: those are the
/// only ways the bytes cross into or out of the type, which is where a store or
/// a binding moves them.
///
/// With the `serde` feature, it serializes exactly as the `[u8; 32]` it wraps,
/// so a key persisted through serde reads back unchanged.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(transparent)
)]
pub struct SharedKey([u8; 32]);

impl SharedKey {
    /// Length of a key in bytes.
    pub const LEN: usize = 32;

    /// Wrap the key's 32 bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The key's 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for SharedKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl TryFrom<&[u8]> for SharedKey {
    type Error = std::array::TryFromSliceError;

    /// Read a key from bytes that must be exactly 32 long.
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        <[u8; 32]>::try_from(bytes).map(Self)
    }
}

impl PartialEq for SharedKey {
    fn eq(&self, other: &Self) -> bool {
        subtle::ConstantTimeEq::ct_eq(&self.0[..], &other.0[..]).into()
    }
}

impl Eq for SharedKey {}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedKey(<redacted>)")
    }
}

/// A channel key together with its epoch, the key's position in the
/// channel's key chain.
///
/// A channel starts at epoch 0 under the key pairing established, and a
/// channel that never rotates stays there. When keys rotate, the chain moves
/// forward one epoch at a time; the crate that implements rotation derives the
/// next key.
///
/// Every channel envelope carries the epoch of the key that encrypted it in
/// `DeRecMessage.sequence`, which tells the receiver which key opens it.
/// Encrypting under a `ChannelKey` stamps that epoch, so key and epoch cannot
/// drift apart in the envelope. Build a key with [`ChannelKey::new`] from a
/// key and the epoch it belongs to; a key paired with the wrong epoch produces
/// envelopes the peer cannot open.
///
/// `Debug` prints no key material, and the key is wiped on drop.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChannelKey {
    epoch: u32,
    key: SharedKey,
}

impl ChannelKey {
    /// Pair `key` with the epoch it belongs to. A freshly paired channel's
    /// key is at epoch 0.
    pub const fn new(epoch: u32, key: SharedKey) -> Self {
        Self { epoch, key }
    }

    /// The key's epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The key itself.
    pub fn key(&self) -> &SharedKey {
        &self.key
    }

    /// The key itself, consuming the pair.
    pub fn into_key(self) -> SharedKey {
        self.key
    }
}

#[cfg(test)]
mod tests;
