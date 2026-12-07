// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Items the `derec-interop` crate needs from inside the library. Not a
//! supported API: anything here may change or disappear in any release.
//!
//! [`pending_action_request`], [`pending_action_failure`],
//! [`pending_action_pre_pair`] and [`pending_action_seal_verifies`] exist for
//! `derec-interop`'s tests, which build sealed actions to check the token
//! codec against. Sealing one takes the channel key, which only its holder
//! has, so they let no one forge an action the protocol accepts.

pub use crate::error_codes::{Category, Code, classify};
pub use crate::extensions::communication_info::CommunicationInfoExt;
pub use crate::protocol::events::seal::{SEAL_LEN, Seal};
pub use crate::protocol::keychain::KeyRingChain;
#[cfg(feature = "serde")]
pub use crate::protocol::names::{
    protocol_discriminant_to_name, protocol_from_name_or_discriminant,
    protocol_name_to_discriminant, unpair_ack_from_name, unpair_ack_to_name,
};
pub use crate::utils::is_zero;

use derec_proto::PrePairRequestMessage;

use crate::protocol::events::Action;
use crate::protocol::{
    ChannelRequest, DeRecProtocolConfig, FailedRequest, PendingAction, ReplyTarget,
};
use crate::types::{ChannelId, ChannelKey};

/// An action read back from a token, with the epoch and seal the token
/// carried.
pub fn pending_action_from_parts(
    channel_id: ChannelId,
    trace_id: u64,
    epoch: u32,
    seal: Option<Seal>,
    action: Action,
) -> PendingAction {
    PendingAction::from_parts(channel_id, trace_id, epoch, seal, action)
}

/// A [`ChannelRequest`] that arrived on `channel_id`, sealed under `key`, the
/// channel key it arrived under.
pub fn pending_action_request(
    channel_id: ChannelId,
    trace_id: u64,
    request: ChannelRequest,
    key: &ChannelKey,
) -> PendingAction {
    PendingAction::request(channel_id, trace_id, request).sealed_with(key)
}

/// A failed request that arrived on `channel_id` and is answered on `reply`,
/// sealed under `key`, the reply channel's key it is answered under.
pub fn pending_action_failure(
    channel_id: ChannelId,
    trace_id: u64,
    reply: ReplyTarget,
    request: FailedRequest,
    key: &ChannelKey,
) -> PendingAction {
    PendingAction::failure(channel_id, trace_id, reply, request).sealed_with(key)
}

/// A `PrePairRequest` for a contact this device created.
pub fn pending_action_pre_pair(
    channel_id: ChannelId,
    trace_id: u64,
    request: PrePairRequestMessage,
) -> PendingAction {
    PendingAction::pre_pair(channel_id, trace_id, request)
}

/// The channel, trace id and action of `action`, by value.
pub fn pending_action_into_parts(action: PendingAction) -> (ChannelId, u64, Action) {
    action.into_parts()
}

/// The seal `action` carries, if it is one answered under a key.
pub fn pending_action_seal(action: &PendingAction) -> Option<&Seal> {
    action.seal()
}

/// The epoch of the channel key `action` is answered under.
pub fn pending_action_epoch(action: &PendingAction) -> u32 {
    action.epoch()
}

/// Whether `action` is the one the protocol raised and sealed under `key`.
pub fn pending_action_seal_verifies(action: &PendingAction, key: &ChannelKey) -> bool {
    action.seal_verifies(key)
}

/// `top` written over `held`, field by field, as `with_config` applies it to
/// a builder.
pub fn layer_config(held: &mut DeRecProtocolConfig, top: DeRecProtocolConfig) {
    held.layer(top);
}
