// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Stored-format compatibility for the two channel records.
//!
//! [`HelperChannel`] and [`ReplicaMember`] route both serde directions
//! through the shadow structs here, which is what lets one stored shape be
//! read and a different one written. Two properties make it worth the
//! indirection:
//!
//! - The conversion is a plain `TryFrom`, so an error message can say what is
//!   wrong with a record rather than surfacing serde's field-level default.
//! - The two spellings are distinct *fields* rather than one field with an
//!   `untagged` shape, so nothing here needs `deserialize_any`. Applications
//!   own this persistence and the library does not dictate their format; an
//!   `untagged` enum would have silently ruled out every non-self-describing
//!   one.

use super::{
    CHANNEL_RECORD_SCHEMA_VERSION, ChannelStatus, HelperChannel, ReplicaMember, ReplicaRole,
    Transports,
};
use crate::models::{ChannelId, ReplicaId};
use derec_proto::{SenderKind, TransportProtocol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Resolve the two endpoint spellings into the one this build uses.
///
/// `transports` wins when both are present. A migration script that adds
/// the list without deleting the superseded object is doing the sane
/// thing, and refusing it would punish the more careful migration.
fn endpoints(
    transport: Option<TransportProtocol>,
    transports: Option<Vec<TransportProtocol>>,
    record: &'static str,
) -> Result<Transports, String> {
    let resolved = match (transports, transport) {
        (Some(list), _) => list,
        (None, Some(one)) => vec![one],
        (None, None) => {
            return Err(format!(
                "{record} names no transport endpoint: neither `transports` nor the \
                 pre-0.0.3 `transport` is present. A channel record with no endpoint \
                 describes a peer that looks paired and cannot be reached"
            ));
        }
    };
    Transports::new(resolved).map_err(|_| {
        format!(
            "{record} has an empty `transports` list. A recorded channel always has at \
             least one endpoint — the library refuses to record a peer whose endpoints \
             were all filtered away"
        )
    })
}

/// The weight of a record stored before `weight` existed.
pub(super) fn default_weight() -> u32 {
    1
}

/// Refuse a record written by a build that knew a shape this one does not.
fn check_version(schema_version: u8, record: &'static str) -> Result<(), String> {
    if schema_version > CHANNEL_RECORD_SCHEMA_VERSION {
        return Err(format!(
            "{record} was written with schema version {schema_version}, but this build \
             understands at most {CHANNEL_RECORD_SCHEMA_VERSION}. Reading it would drop \
             the fields this build cannot see, and writing the record back would make \
             that loss permanent"
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub struct HelperChannelWire {
    #[serde(default)]
    schema_version: u8,
    channel_id: ChannelId,
    /// Pre-0.0.3 spelling. Read, never written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport: Option<TransportProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transports: Option<Vec<TransportProtocol>>,
    #[serde(default)]
    communication_info: HashMap<String, String>,
    peer_role: SenderKind,
    /// Required: a record without it is refused, never read as a default
    /// status, since a default would turn an unconfirmed channel into a
    /// confirmed one or the other way round.
    status: ChannelStatus,
    #[serde(default)]
    created_at: u64,
    #[serde(default = "default_weight")]
    weight: u32,
}

impl From<HelperChannel> for HelperChannelWire {
    fn from(value: HelperChannel) -> Self {
        Self {
            schema_version: CHANNEL_RECORD_SCHEMA_VERSION,
            channel_id: value.channel_id,
            transport: None,
            transports: Some(value.transports.into_vec()),
            communication_info: value.communication_info,
            peer_role: value.peer_role,
            status: value.status,
            created_at: value.created_at,
            weight: value.weight,
        }
    }
}

impl TryFrom<HelperChannelWire> for HelperChannel {
    type Error = String;

    fn try_from(wire: HelperChannelWire) -> Result<Self, Self::Error> {
        check_version(wire.schema_version, "HelperChannel")?;
        Ok(Self {
            channel_id: wire.channel_id,
            transports: endpoints(wire.transport, wire.transports, "HelperChannel")?,
            communication_info: wire.communication_info,
            peer_role: wire.peer_role,
            status: wire.status,
            created_at: wire.created_at,
            weight: wire.weight.max(1),
        })
    }
}

#[derive(Serialize, Deserialize)]
pub struct ReplicaMemberWire {
    #[serde(default)]
    schema_version: u8,
    channel_id: ChannelId,
    replica_id: ReplicaId,
    /// Pre-0.0.3 spelling. Read, never written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport: Option<TransportProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transports: Option<Vec<TransportProtocol>>,
    #[serde(default)]
    communication_info: HashMap<String, String>,
    role: ReplicaRole,
    /// Required: a record without it is refused, never read as a default
    /// status, since a default would turn an unconfirmed channel into a
    /// confirmed one or the other way round.
    status: ChannelStatus,
    #[serde(default)]
    created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handover_channel: Option<ChannelId>,
}

impl From<ReplicaMember> for ReplicaMemberWire {
    fn from(value: ReplicaMember) -> Self {
        Self {
            schema_version: CHANNEL_RECORD_SCHEMA_VERSION,
            channel_id: value.channel_id,
            replica_id: value.replica_id,
            transport: None,
            transports: Some(value.transports.into_vec()),
            communication_info: value.communication_info,
            role: value.role,
            status: value.status,
            created_at: value.created_at,
            handover_channel: value.handover_channel,
        }
    }
}

impl TryFrom<ReplicaMemberWire> for ReplicaMember {
    type Error = String;

    fn try_from(wire: ReplicaMemberWire) -> Result<Self, Self::Error> {
        check_version(wire.schema_version, "ReplicaMember")?;
        Ok(Self {
            channel_id: wire.channel_id,
            replica_id: wire.replica_id,
            transports: endpoints(wire.transport, wire.transports, "ReplicaMember")?,
            communication_info: wire.communication_info,
            role: wire.role,
            status: wire.status,
            created_at: wire.created_at,
            handover_channel: wire.handover_channel,
        })
    }
}

#[cfg(test)]
mod tests;
