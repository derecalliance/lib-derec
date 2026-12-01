// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Protocol-layer types.
//!
//! Everything in this module is "post-pairing" — the channel and store
//! shapes [`crate::protocol::DeRecProtocol`] manages once a pair handshake
//! completes. The primitives layer never touches these (it operates on raw
//! wire bytes and the cross-layer [`crate::types::ChannelId`] /
//! [`crate::types::SharedKey`] aliases).
//!
//! The store records, the flow state and the recoverable secret's data model
//! are defined in [`derec_types::models`] and re-exported here. Defined in
//! this crate: how a flow targets channels ([`Target`]), how long the
//! protocol waits ([`Timeouts`], [`ExpiredChannelCleanup`]), what a restore
//! keeps ([`KeepRecoveryChannel`]), and the replica-sync payload
//! ([`ReplicaSecretPayload`]).
//!
//! Re-exported at [`crate::protocol`] for ergonomic access, so callers
//! can write `use derec_library::protocol::ChannelRecord;` rather than
//! `use derec_library::protocol::types::ChannelRecord;`.

mod pairing_key_material;
mod replica_payload;
mod restore;
pub mod secret;
#[cfg(any(feature = "serde", target_arch = "wasm32"))]
#[deprecated(
    since = "1.0.0-alpha.1",
    note = "import `StateItemRecord`, `StateKeyRecord` and `ReplicaDiscoveryReport` from \
            `derec_types::models` (or `derec_library::protocol::types`); \
            `protocol::types::state_record` will be removed at 1.0.0"
)]
pub mod state_record;
mod target;
mod timeouts;

pub use derec_types::models::{
    CHANNEL_RECORD_SCHEMA_VERSION, ChannelFilter, ChannelQuery, ChannelRecord, ChannelStatus,
    CollectedShare, HelperChannel, HelperFilter, KeyRing, MissingPolicy, PairingKeyMaterial,
    ReplicaFilter, ReplicaMember, ReplicaRole, SecretKind, SecretValue, Share, SharingRoundState,
    StateItem, StateKey, StateKind, UserSecrets,
};
#[cfg(any(feature = "serde", target_arch = "wasm32"))]
pub use derec_types::models::{ReplicaDiscoveryReport, StateItemRecord, StateKeyRecord};
pub(crate) use pairing_key_material::PairingKeyMaterialExt;
pub use replica_payload::{ChannelShare, ReplicaSecretPayload};
pub use restore::KeepRecoveryChannel;
pub use secret::{HelperInfo, ReplicaInfo, Replicas, Secret, UserSecret};
pub use target::Target;
pub use timeouts::{ExpiredChannelCleanup, Timeouts};
