// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Which side of a replica pairing a member holds.

use derec_proto::SenderKind;

/// Which side of a replica pairing a member holds for one secret.
///
/// Exactly one member of a group is the [`Source`](Self::Source). This is a
/// property of *membership*, not of a channel: all members share one channel,
/// so the channel cannot carry it.
///
/// The value is **absolute**: every member records the same role for a given
/// peer, regardless of who is reading. One exception is bounded and
/// self-correcting — between pairing and the first sync, a joiner holds the
/// role its admitter presented (a device admitting a new member pairs as
/// `ReplicaSource` whether or not it is the group's source). The first roster
/// it hydrates overwrites that provisional value, after which the group again
/// names exactly one source. Nothing acts on the roles in that window: the
/// joiner cannot publish before it has a snapshot.
///
/// Serialization is unconditional rather than feature-gated: the role rides
/// inside the recoverable secret (the recoverable encoding of `DeRecSecret.secret_data`),
/// which every build must encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReplicaRole {
    /// Originated the secret. Exactly one member per group.
    Source,
    /// Holds a mirrored copy.
    Destination,
}

impl ReplicaRole {
    /// The role the peer holds, given this one.
    pub fn counterparty(self) -> Self {
        match self {
            ReplicaRole::Source => ReplicaRole::Destination,
            ReplicaRole::Destination => ReplicaRole::Source,
        }
    }

    /// Map from the discriminant carried by [`ReplicaInfo::role`], or `None`
    /// if it names no known role.
    ///
    /// [`ReplicaInfo::role`]: crate::models::ReplicaInfo::role
    pub fn from_i32(value: i32) -> Option<Self> {
        match value {
            v if v == ReplicaRole::Source as i32 => Some(ReplicaRole::Source),
            v if v == ReplicaRole::Destination as i32 => Some(ReplicaRole::Destination),
            _ => None,
        }
    }

    /// Map from the wire `SenderKind`, or `None` for non-replica kinds.
    pub fn from_sender_kind(kind: SenderKind) -> Option<Self> {
        match kind {
            SenderKind::ReplicaSource => Some(ReplicaRole::Source),
            SenderKind::ReplicaDestination => Some(ReplicaRole::Destination),
            _ => None,
        }
    }

    /// Map to the wire `SenderKind`.
    pub fn to_sender_kind(self) -> SenderKind {
        match self {
            ReplicaRole::Source => SenderKind::ReplicaSource,
            ReplicaRole::Destination => SenderKind::ReplicaDestination,
        }
    }
}
