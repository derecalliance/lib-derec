// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The records a channel store holds, and the filters that narrow its
//! listings.

mod filter;
mod helper;
mod query;
mod record;
mod replica;
mod role;
mod status;
mod transports;
#[cfg(feature = "serde")]
mod wire;

pub use filter::{ChannelFilter, HelperFilter, ReplicaFilter};
pub use helper::HelperChannel;
pub use query::ChannelQuery;
pub use record::ChannelRecord;
pub use replica::ReplicaMember;
pub use role::ReplicaRole;
pub use status::ChannelStatus;
pub use transports::{EmptyTransports, Transports};

/// Schema version stamped onto every channel record this build writes.
///
/// Applications persist [`HelperChannel`] and [`ReplicaMember`] as opaque
/// blobs whose shape the *library* owns, so a field change here is a
/// migration the application cannot write without knowing a schema it does
/// not define. The marker is what lets the library do that migration itself:
/// a reader can tell a record apart by the shape it was written in rather
/// than by guessing from which fields happen to be present.
///
/// A record written before the marker existed deserializes as version 0 and
/// is upgraded on read. A record claiming a version *newer* than this build
/// understands is refused, because the alternative is silently dropping
/// fields this build cannot see and writing the truncated result back.
///
/// The value tracks the release that last changed the shape, not the release
/// that is current: it moved to 3 when `transport` became `transports`, to 4
/// when [`ReplicaMember::handover_channel`] was added, and stays there until
/// the next shape change.
///
/// Declared unconditionally, unlike the serde impls that stamp it: the SDK
/// bridges mirror this number in their own encoders, and a constant they must
/// agree with should not appear and disappear with a feature flag.
pub const CHANNEL_RECORD_SCHEMA_VERSION: u8 = 4;
