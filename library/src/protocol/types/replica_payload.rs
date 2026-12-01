// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The payload a replica source sends each destination.

use super::Secret;

/// The composite payload sent to each Replica Destination on a
/// `ProtectSecret` round. Carries the full [`Secret`] plus the map of
/// `(channel_id → committed_share)` for the same round, so the
/// Destination can recover via either path — read the secret directly,
/// or contact each helper using `secret.helpers[i].shared_key` and
/// request their stored share.
///
/// # Group-key handover
///
/// All replica channels for a given `secret_id` converge on a single
/// symmetric "group" key. The `shared_key` field carries that group key
/// inside the encrypted payload **only** when the sender knows the
/// receiver doesn't have it yet — i.e. on the first round to a newly
/// paired Destination. That round travels on the ephemeral pairing
/// channel under the pairing key, and both sides leave that channel for
/// the group channel only once the other side is known to be there:
///
/// - **Sender**: keeps the joiner on the pairing channel, and the pairing
///   key, until the joiner answers on the group channel, so a copy sent
///   before the joiner confirmed, or whose acknowledgement was lost, can
///   be sent again.
/// - **Receiver**: hydrates onto the group channel, acknowledges there
///   under the group key, and records the pairing channel as its member
///   row's `handover_channel`, so copies still arriving there are read. It
///   drops the pairing key once the sender reaches it on the group channel.
///
/// On the first-ever replica pair, the group key is implicitly the
/// pair-handshake key — `shared_key` is left empty, no swap happens,
/// and the channel-key entry both sides already saved is the group key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ReplicaSecretPayload {
    /// The full secret the sender is committing to this version.
    #[prost(message, optional, tag = "1")]
    pub secret: ::core::option::Option<Secret>,
    /// One entry per helper that received a VSS share on this round.
    #[prost(message, repeated, tag = "2")]
    pub shares: ::prost::alloc::vec::Vec<ChannelShare>,
    /// 32-byte replica-group key. Present only on the first-sync round
    /// to a newly-paired Destination; empty on every subsequent round
    /// (since the receiving channel already holds the group key) and
    /// empty when the receiving Destination is the very first pair for
    /// this `secret_id` (the pair-handshake key is implicitly the group
    /// key). See type-level docs for the swap protocol.
    #[prost(bytes = "vec", tag = "3")]
    pub shared_key: ::prost::alloc::vec::Vec<u8>,
    /// The version `secret` and `shares` belong to.
    ///
    /// The payload is self-describing because its two carriers disagree
    /// about what the enclosing `version` field means. On a push it is
    /// the round being published and matches
    /// `StoreShareRequestMessage.version`. On a catch-up the enclosing
    /// `GetShareResponseMessage.version` echoes the version the *asker*
    /// requested, while the payload is whatever snapshot the *answerer*
    /// happens to hold — so filing the share map under the enclosing
    /// value would key it to a version these bytes were never part of.
    ///
    /// `0` means the writer predates this field. A receiver falls back
    /// to the enclosing message's version, which is what that writer
    /// intended.
    #[prost(uint32, tag = "4")]
    pub version: u32,
    /// The member that published `version`.
    ///
    /// Like `version`, carried in the payload because the enclosing message
    /// cannot say it: a push's `replicaId` is the publisher, but a catch-up
    /// answer's `replicaId` is whichever member answered, which need not be
    /// the one that wrote the version it serves. Absent when the serving
    /// member's snapshot records no author.
    #[prost(uint64, optional, tag = "5")]
    pub author_replica_id: ::core::option::Option<u64>,
}

/// A single helper's share of the current secret — wire-pairs a
/// `channel_id` with the serialized `CommittedDeRecShare` bytes that
/// were sent to that helper. Part of [`ReplicaSecretPayload`].
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ChannelShare {
    /// Channel id of the helper that holds this share.
    #[prost(uint64, tag = "1")]
    pub channel_id: u64,
    /// Serialized `CommittedDeRecShare` bytes — the same payload the
    /// helper received in their `StoreShareRequest`.
    #[prost(bytes = "vec", tag = "2")]
    pub committed_share: ::prost::alloc::vec::Vec<u8>,
}
