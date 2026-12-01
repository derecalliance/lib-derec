// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! # Cross-layer shared types
//!
//! Types used by both the primitives layer and the protocol layer, defined in
//! the [`derec_types`] crate and re-exported here. Anything that's
//! "post-pairing" or orchestrator-specific lives under
//! [`crate::protocol::types`] instead.
//!
//! Moving a [`ChannelKey`] forward along its key chain is
//! [`crate::protocol::ChannelKeyDerive`].

pub use derec_types::models::{
    ChannelId, ChannelKey, InvalidReplicaId, ParseReplicaIdError, ReplicaId, SharedKey,
    WeightedChannel,
};
