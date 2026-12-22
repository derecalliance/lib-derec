// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The record of one member of a replica group.

#[cfg(doc)]
use super::HelperChannel;
use super::{ChannelStatus, ReplicaRole, Transports};
use crate::models::{ChannelId, ReplicaId};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// One member of a replica group, including this device itself.
///
/// Keyed by `(secret_id, replica_id)`. Every member shares one `channel_id`,
/// so the channel cannot be the key. Storing this device's own row is what
/// makes the roster reconstructible from stores alone.
///
/// An initiating device writes its **own** row when it starts a replica
/// pairing — it knows its identity and role then, and the peer's role is the
/// counterpart. The peer's row follows once the response announces its id.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(
        into = "super::wire::ReplicaMemberWire",
        try_from = "super::wire::ReplicaMemberWire"
    )
)]
pub struct ReplicaMember {
    /// The group channel. Identical for every member.
    pub channel_id: ChannelId,
    /// This member's identity — the primary key within the group.
    pub replica_id: ReplicaId,
    /// Every endpoint this member advertised. See
    /// [`HelperChannel::transports`] for the ordering and compatibility
    /// contract.
    pub transports: Transports,
    #[cfg_attr(feature = "serde", serde(default))]
    pub communication_info: HashMap<String, String>,
    pub role: ReplicaRole,
    /// Required in a stored record: one without it is refused, never read as
    /// a default status.
    pub status: ChannelStatus,
    #[cfg_attr(feature = "serde", serde(default))]
    pub created_at: u64,
    /// The channel this member handed the group over to this device on, while
    /// that channel is still in use.
    ///
    /// Set on the device that joined the group through this member: the
    /// handover arrives on the pairing channel, and the member keeps sending
    /// there, under the pairing key, until it learns this device holds the
    /// group key. The pairing key is kept at this channel so those copies stay
    /// readable, and a message from this member on that channel is read as
    /// coming from it. The first message from the member on the group channel
    /// proves it has moved on: the key at this channel is removed and the
    /// field cleared. `None` on every other row.
    pub handover_channel: Option<ChannelId>,
}
