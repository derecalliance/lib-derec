// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The record of a channel between an owner and one helper.

#[cfg(doc)]
use super::CHANNEL_RECORD_SCHEMA_VERSION;
use super::ChannelStatus;
use crate::models::ChannelId;
use derec_proto::{SenderKind, TransportProtocol};
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A channel to a single helper, or to the owner from a helper's side.
///
/// Keyed by `(secret_id, channel_id)`. Also the record written while an
/// owner-helper pairing is still in flight — that flow is unchanged.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(
        into = "super::wire::HelperChannelWire",
        try_from = "super::wire::HelperChannelWire"
    )
)]
pub struct HelperChannel {
    pub channel_id: ChannelId,
    /// Every endpoint this peer advertised, in the order it offered them.
    ///
    /// The library never ranks these — it filters them through
    /// the protocol's transport policy and hands the
    /// survivors to [`DeRecTransport::send`](crate::traits::DeRecTransport::send),
    /// which is the application's to choose among and fail over between.
    ///
    /// # Reading a pre-0.0.3 stored record
    ///
    /// This replaced a single `transport` field. A record written by an older
    /// build still loads: the deserializer accepts either spelling and lifts
    /// a lone `transport` object into a one-element list, so no application
    /// has to migrate a schema the library defines. See
    /// [`CHANNEL_RECORD_SCHEMA_VERSION`].
    ///
    /// What is *not* accepted is a record naming no endpoint at all — absent
    /// under both spellings, or present and empty. Defaulting those to an
    /// empty list would yield a channel that looks paired and is unreachable,
    /// which is worse than one that refuses to load, so they stay a loud
    /// deserialization error.
    pub transports: Vec<TransportProtocol>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub communication_info: HashMap<String, String>,
    /// The **peer's** role: `Owner` when this node is the helper, `Helper`
    /// when this node is the owner.
    pub peer_role: SenderKind,
    #[cfg_attr(feature = "serde", serde(default))]
    pub status: ChannelStatus,
    #[cfg_attr(feature = "serde", serde(default))]
    pub created_at: u64,
    /// The number of Shamir subshares this Helper receives: the weight the
    /// last `DeRecFlow::ProtectSecret`
    /// resolved for it, reused by every publish the library starts on its own.
    ///
    /// Each `ProtectSecret` round writes the weight it gave every paired
    /// Helper, before anything is sent: its `weights` entry, or `1` when the
    /// map does not name it. A new pairing starts at `1`. The value travels in
    /// the roster as [`HelperInfo::weight`](crate::models::HelperInfo::weight),
    /// so restore and replica hydration write it back. A record stored before
    /// this field existed reads as `1`, and so does a stored `0`: `0` is never
    /// a valid weight, so it can only come from a writer that predates the
    /// field. On the helper side of a channel
    /// (`peer_role == Owner`) it is unused and stays `1`.
    #[cfg_attr(feature = "serde", serde(default = "super::wire::default_weight"))]
    pub weight: u32,
}
