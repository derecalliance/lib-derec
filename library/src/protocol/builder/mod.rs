// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Typestate builder for [`DeRecProtocol`]. See [`DeRecProtocolBuilder`].
//!
//! Each store/transport slot is tracked by its own type parameter, starting
//! at [`BuilderSlotMissingMarker`] and transitioning to
//! [`BuilderSlotSetMarker<T>`] when its `with_*` setter runs. Setters only
//! touch their own slot, which is what makes call order irrelevant — and,
//! for the five store slots, what makes a setter safe to call again later:
//! it replaces whatever was in its own slot (whether that was still
//! [`BuilderSlotMissingMarker`] or already a [`BuilderSlotSetMarker<_>`]
//! from an earlier call, including [`DeRecProtocolBuilder::with_stores`])
//! without disturbing the other four.
//! [`DeRecProtocolBuilder::build`](crate::protocol::DeRecProtocolBuilder::build) is reachable only when every slot has
//! reached [`BuilderSlotSetMarker<_>`].
//!
//! The six slots are the five stores and the [`DeRecTransport`]. This
//! device's own transport endpoints are not a slot: like every other data
//! setting they are an ordinary value, settable through
//! [`DeRecProtocolBuilder::with_own_transports`] or
//! [`DeRecProtocolBuilder::with_config`], and `build` refuses a builder that
//! has none.

mod config;
mod endpoints;
mod pairing;
mod policy;
mod sharing;
mod slots;

use std::collections::HashMap;

use super::{DeRecProtocol, UnpairAck};
use crate::Error;
use crate::primitives::pairing::parameter_range;
use crate::protocol::types::Timeouts;
use crate::protocol::{
    AutoAcceptPolicy, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecStateStore,
    DeRecTransport, DeRecUserSecretStore, KeyRotation,
};
use crate::protocol_version::ProtocolVersion;
use crate::transport;
use crate::transport::TransportPolicy;
use crate::transport::TransportValidationError;
use derec_proto::ParameterRange;
use derec_proto::TransportProtocol;

/// Minimum number of shares required to reconstruct the secret, absent an
/// explicit [`DeRecProtocolBuilder::with_threshold`](crate::protocol::DeRecProtocolBuilder::with_threshold) call. This is the sole
/// definition of the value — [`DeRecProtocolBuilder::new`](crate::protocol::DeRecProtocolBuilder::new) and the FFI
/// config's serde default both read it rather than each hardcoding `3`.
pub const DEFAULT_THRESHOLD: usize = 3;

pub struct BuilderSlotMissingMarker;

pub struct BuilderSlotSetMarker<T>(T);

/// The five stores [`DeRecProtocolBuilder::build`] requires, bundled for
/// [`DeRecProtocolBuilder::with_stores`].
///
/// Each field matches the store its corresponding `with_*_store` setter
/// takes: `channels` is [`with_channel_store`](DeRecProtocolBuilder::with_channel_store),
/// `shares` is [`with_share_store`](DeRecProtocolBuilder::with_share_store),
/// `secrets` is [`with_secret_store`](DeRecProtocolBuilder::with_secret_store),
/// `user_secrets` is [`with_user_secret_store`](DeRecProtocolBuilder::with_user_secret_store),
/// and `state` is [`with_state_store`](DeRecProtocolBuilder::with_state_store).
pub struct DeRecStores<Cs, Sh, Ss, Us, St> {
    pub channels: Cs,
    pub shares: Sh,
    pub secrets: Ss,
    pub user_secrets: Us,
    pub state: St,
}

/// Typestate builder for [`DeRecProtocol`].
///
/// Call each store/transport setter, then [`build`](DeRecProtocolBuilder::build).
/// The "every store and the transport are set" constraint is enforced at
/// compile time by the impl-block bounds — calling `build()` without one is a
/// type error, not a runtime panic. Every data setting, including the
/// required own transports, is an ordinary value checked by `build()` at run
/// time, so it can also arrive through [`with_config`](DeRecProtocolBuilder::with_config).
///
/// Setters may be called in any order.
///
/// # Example
///
/// The store types are yours to supply, so this cannot be a compiled example:
///
/// ```text
/// let protocol = DeRecProtocolBuilder::new(secret_id)
///     .with_channel_store(my_channel_store)
///     .with_share_store(my_share_store)
///     .with_secret_store(my_secret_store)
///     .with_user_secret_store(my_user_secret_store)
///     .with_state_store(my_state_store)
///     .with_transport(my_transport)
///     .with_own_transports(["https://me.example.com"])
///     // Plus any optional with_* setters to override defaults.
///     .build()?;
/// ```
///
/// The five store setters can be replaced by one
/// [`with_stores`](DeRecProtocolBuilder::with_stores) call taking a
/// [`DeRecStores`] bundle.
pub struct DeRecProtocolBuilder<
    ChannelStore,
    ShareStore,
    SecretStore,
    UserSecretStore,
    StateStore,
    Transport,
> {
    secret_id: u64,
    channel_store: ChannelStore,
    share_store: ShareStore,
    secret_store: SecretStore,
    user_secret_store: UserSecretStore,
    state_store: StateStore,
    transport: Transport,
    own_transports: Option<Result<Vec<transport::TransportProtocol>, TransportValidationError>>,
    threshold: usize,
    timeouts: Timeouts,
    unsafe_connection: Option<bool>,
    communication_info: HashMap<String, String>,
    auto_respond_on_failure: bool,
    min_protocol_version: ProtocolVersion,
    key_rotation: KeyRotation,
    sharing_after_pairing: bool,
    discovery_after_pairing: bool,
    unpair_ack: UnpairAck,
    auto_reply_to: bool,
    auto_accept: AutoAcceptPolicy,
    replica_id: Option<u64>,
    parameter_range: Option<ParameterRange>,
    max_subshares: Option<u64>,
}

impl
    DeRecProtocolBuilder<
        BuilderSlotMissingMarker,
        BuilderSlotMissingMarker,
        BuilderSlotMissingMarker,
        BuilderSlotMissingMarker,
        BuilderSlotMissingMarker,
        BuilderSlotMissingMarker,
    >
{
    /// Construct a new builder bound to a specific secret.
    ///
    /// `secret_id` identifies the single secret this protocol instance
    /// manages. Apps that juggle multiple secrets instantiate one
    /// [`DeRecProtocol`] per `secret_id`.
    pub fn new(secret_id: u64) -> Self {
        Self {
            secret_id,
            channel_store: BuilderSlotMissingMarker,
            share_store: BuilderSlotMissingMarker,
            secret_store: BuilderSlotMissingMarker,
            user_secret_store: BuilderSlotMissingMarker,
            state_store: BuilderSlotMissingMarker,
            transport: BuilderSlotMissingMarker,
            own_transports: None,
            threshold: DEFAULT_THRESHOLD,
            timeouts: Timeouts::default(),
            unsafe_connection: None,
            communication_info: HashMap::new(),
            auto_respond_on_failure: false,
            min_protocol_version: ProtocolVersion { major: 0, minor: 0 },
            key_rotation: KeyRotation::default(),
            sharing_after_pairing: true,
            discovery_after_pairing: false,
            unpair_ack: UnpairAck::Required,
            auto_reply_to: false,
            auto_accept: AutoAcceptPolicy::default(),
            replica_id: None,
            parameter_range: None,
            max_subshares: None,
        }
    }
}

impl<
    Cs: DeRecChannelStore,
    Sh: DeRecShareStore,
    Ss: DeRecSecretStore,
    Us: DeRecUserSecretStore,
    St: DeRecStateStore,
    Tr: DeRecTransport,
>
    DeRecProtocolBuilder<
        BuilderSlotSetMarker<Cs>,
        BuilderSlotSetMarker<Sh>,
        BuilderSlotSetMarker<Ss>,
        BuilderSlotSetMarker<Us>,
        BuilderSlotSetMarker<St>,
        BuilderSlotSetMarker<Tr>,
    >
{
    /// Consume the builder and return a fully-initialized [`DeRecProtocol`].
    ///
    /// The "every store and the transport are set" constraint is enforced by
    /// this impl block's type bounds — the call is only reachable once each
    /// of those slots has been filled. Every data setting, however it was
    /// set (its `with_*` setter or [`with_config`](Self::with_config)), is
    /// validated here and an invalid one surfaces as [`crate::Error`].
    ///
    /// # Errors
    ///
    /// - [`crate::Error::InvalidInput`] if `threshold < 2`. A threshold
    ///   of `0` or `1` collapses threshold secret sharing and lets a
    ///   single helper reconstruct the secret unilaterally.
    /// - [`crate::Error::InvalidInput`] if no own transports were set, or
    ///   [`with_own_transports`](Self::with_own_transports) was given an
    ///   empty list. Delivery is push-only, so an application serving no
    ///   endpoint can never be replied to.
    /// - [`crate::Error::InvalidInput`] naming the field if the range passed
    ///   to [`with_parameter_range`](Self::with_parameter_range) has a
    ///   negative `min` or `max`, or a `min` greater than a non-zero `max`.
    ///   A value of `0` means "no bound", so `max == 0` accepts any `min >= 0`.
    /// - [`crate::Error::InvalidInput`] if
    ///   [`with_max_subshares`](Self::with_max_subshares) was given a cap
    ///   below the threshold.
    /// - [`crate::Error::Transport`] if any endpoint passed to
    ///   [`with_own_transports`](Self::with_own_transports) failed
    ///   validation (malformed scheme, empty URI, …) — the first
    ///   invalid entry stops the build.
    /// - [`crate::Error::Transport`] carrying
    ///   [`DuplicateProtocol`](crate::transport::TransportValidationError::DuplicateProtocol)
    ///   if the list names one protocol twice. A device serves at most one
    ///   address per protocol, so the list is a preference order over
    ///   distinct protocols — see the [`transport`] module
    ///   docs.
    pub fn build(self) -> crate::Result<DeRecProtocol<Cs, Sh, Ss, Us, St, Tr>> {
        // The protocol treats `own_transports[0]` as this device's primary
        // endpoint, so an application with no endpoint — none set, or an
        // empty list — cannot be reached at all.
        let own_transports: Vec<TransportProtocol> = match self.own_transports {
            Some(transports) => transports?.into_iter().map(Into::into).collect(),
            None => Vec::new(),
        };
        if own_transports.is_empty() {
            return Err(Error::InvalidInput(
                "own transports must not be empty: this application needs at \
                 least one endpoint peers can reach it on",
            ));
        }
        if let Some(range) = &self.parameter_range {
            parameter_range::validate(range)?;
        }
        if let Some(max) = self.max_subshares
            && max < self.threshold as u64
        {
            return Err(Error::InvalidInput(
                "max_subshares must be >= threshold; a lower cap fails every round that splits",
            ));
        }
        // One resolution feeds both the build-time `check_own` below and the
        // runtime policy stored on the protocol, so the two never disagree
        // about which flag decided the posture.
        let unsafe_connection = self.unsafe_connection.unwrap_or(false);
        // Deferred to here rather than to `with_own_transport` /
        // `with_own_transports`: the setters may be called in either order,
        // so this is the first point at which both the endpoint(s) and the
        // policy are known. Every entry is checked — an unvalidated
        // secondary endpoint would otherwise be advertised to peers in
        // `supportedTransports` without ever passing policy.
        let policy = TransportPolicy::new(unsafe_connection);
        for own_transport in &own_transports {
            policy.check_own(own_transport)?;
        }
        // Each endpoint may be individually fine and the set still wrong: a
        // device serves one address per protocol, so two of the same protocol
        // leave peers with no rule for choosing between them.
        policy.check_own_set(&own_transports)?;
        let mut protocol = DeRecProtocol::new(
            self.secret_id,
            self.channel_store.0,
            self.share_store.0,
            self.secret_store.0,
            self.user_secret_store.0,
            self.state_store.0,
            self.transport.0,
            own_transports,
            self.threshold,
            self.timeouts,
        )?;
        protocol.communication_info = self.communication_info;
        protocol.auto_respond_on_failure = self.auto_respond_on_failure;
        protocol.min_protocol_version = self.min_protocol_version;
        protocol.key_rotation = self.key_rotation;
        protocol.sharing_after_pairing = self.sharing_after_pairing;
        protocol.discovery_after_pairing = self.discovery_after_pairing;
        protocol.unpair_ack = self.unpair_ack;
        protocol.auto_reply_to = self.auto_reply_to;
        protocol.auto_accept = self.auto_accept;
        protocol.replica_id = self.replica_id;
        protocol.parameter_range = self.parameter_range;
        protocol.max_subshares = self.max_subshares;
        protocol.unsafe_connection = unsafe_connection;
        Ok(protocol)
    }
}

#[cfg(test)]
mod tests;
