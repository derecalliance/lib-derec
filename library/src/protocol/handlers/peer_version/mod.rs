// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The protocol version stored for a peer, and how it only ever rises.
//!
//! A peer states its version at pairing, and a peer that predates the
//! statement reads as `0.0`. Every authenticated envelope carries the version
//! its sender speaks, so a peer that was upgraded since pairing reveals it on
//! its next message. [`raise`] records that, and [`with_higher_version`] holds
//! the same rule for a stored row another writer replaces.

use crate::Result;
use crate::protocol::DeRecEvent;
use crate::protocol::context::Local;
use crate::protocol::peer_capabilities::PeerCapabilities;
use crate::protocol::stores::{StoreSet, Stores};
use crate::protocol::traits::DeRecChannelStore as _;
use crate::protocol::types::{ChannelQuery, ChannelRecord};
use crate::protocol::utils::reserved_keys::DEREC_PROTOCOL_VERSION_KEY;
use crate::protocol_version::ProtocolVersion;
use crate::types::{ChannelId, ReplicaId};
use std::collections::HashMap;

/// Raises the version stored for the peer a message came from to `seen`, when
/// `seen` is higher.
///
/// The peer is the helper recorded on `channel_id` when the message names no
/// `author`, and the group member `author` when it does. A message without an
/// author on a channel that records no helper, the replica group's channel,
/// raises nothing, and neither does a peer whose record is gone, as after an
/// unpair. Only the `derec.protocol_version` entry is written, and the version
/// never goes down.
///
/// The caller runs it after the message has been handled, for every message
/// that passed every gate, even one whose handling then failed: it was
/// authenticated under the version it names. A message refused at the gates,
/// or a response that fails processing, records nothing.
///
/// Returns the [`DeRecEvent::PeerVersionChanged`] for the write, or `None`
/// when nothing was written.
pub(super) async fn raise<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    author: Option<ReplicaId>,
    seen: ProtocolVersion,
) -> Result<Option<DeRecEvent>> {
    let secret_id = local.secret_id;
    let query = match author {
        Some(replica_id) => ChannelQuery::Replica {
            channel_id,
            replica_id,
        },
        None => ChannelQuery::Helper { channel_id },
    };
    let Some(mut record) = stores.channels.load(secret_id, query).await? else {
        return Ok(None);
    };

    let from = PeerCapabilities::from(record.communication_info()).version;
    if seen <= from {
        return Ok(None);
    }

    match &mut record {
        ChannelRecord::Helper(helper) => &mut helper.communication_info,
        ChannelRecord::Replica(member) => &mut member.communication_info,
    }
    .insert(DEREC_PROTOCOL_VERSION_KEY.to_owned(), seen.to_string());
    stores.channels.save(secret_id, record).await?;

    Ok(Some(DeRecEvent::PeerVersionChanged {
        channel_id,
        replica_id: author.map(|replica_id| replica_id.0),
        from,
        to: seen,
    }))
}

/// `incoming` as a replacement for the row whose entries are `stored`, with
/// the higher of the two `derec.protocol_version` values.
///
/// A row rebuilt from a published roster describes the peer as of the
/// roster; a message from the peer may have shown a higher version since,
/// and the stored version never goes down.
pub(in crate::protocol) fn with_higher_version(
    mut incoming: HashMap<String, String>,
    stored: &HashMap<String, String>,
) -> HashMap<String, String> {
    let stored = PeerCapabilities::from(stored).version;
    if stored > PeerCapabilities::from(&incoming).version {
        incoming.insert(DEREC_PROTOCOL_VERSION_KEY.to_owned(), stored.to_string());
    }
    incoming
}

#[cfg(test)]
mod tests;
