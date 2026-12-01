// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! A record a channel store returns.

use super::{ChannelStatus, HelperChannel, ReplicaMember};
use crate::models::ChannelId;
use derec_proto::TransportProtocol;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A record returned by [`DeRecChannelStore::load`](crate::traits::DeRecChannelStore::load).
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ChannelRecord {
    Helper(HelperChannel),
    Replica(ReplicaMember),
}

impl ChannelRecord {
    pub fn channel_id(&self) -> ChannelId {
        match self {
            ChannelRecord::Helper(h) => h.channel_id,
            ChannelRecord::Replica(r) => r.channel_id,
        }
    }
    pub fn status(&self) -> ChannelStatus {
        match self {
            ChannelRecord::Helper(h) => h.status,
            ChannelRecord::Replica(r) => r.status,
        }
    }
    /// Every endpoint the peer advertised, in the order it offered them.
    ///
    /// Never empty for a recorded channel: the library refuses to record a
    /// peer whose endpoints were all filtered away.
    pub fn transports(&self) -> &[TransportProtocol] {
        match self {
            ChannelRecord::Helper(h) => &h.transports,
            ChannelRecord::Replica(r) => &r.transports,
        }
    }
    pub fn communication_info(&self) -> &HashMap<String, String> {
        match self {
            ChannelRecord::Helper(h) => &h.communication_info,
            ChannelRecord::Replica(r) => &r.communication_info,
        }
    }
    pub fn as_helper(&self) -> Option<&HelperChannel> {
        match self {
            ChannelRecord::Helper(h) => Some(h),
            _ => None,
        }
    }
    pub fn as_replica(&self) -> Option<&ReplicaMember> {
        match self {
            ChannelRecord::Replica(r) => Some(r),
            _ => None,
        }
    }
}
