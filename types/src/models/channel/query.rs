// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The key that addresses one record in a channel store.

use crate::models::{ChannelId, ReplicaId};

/// Addresses a single record in [`DeRecChannelStore`](crate::traits::DeRecChannelStore).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelQuery {
    Helper {
        channel_id: ChannelId,
    },
    Replica {
        channel_id: ChannelId,
        replica_id: ReplicaId,
    },
}

impl ChannelQuery {
    pub fn channel_id(&self) -> ChannelId {
        match self {
            ChannelQuery::Helper { channel_id } => *channel_id,
            ChannelQuery::Replica { channel_id, .. } => *channel_id,
        }
    }
}
