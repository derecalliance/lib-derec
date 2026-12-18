// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::BuilderSlotMissingMarker;
use super::BuilderSlotSetMarker;
use super::DeRecProtocolBuilder;
use crate::protocol::{
    DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecStateStore, DeRecTransport,
    DeRecUserSecretStore, IntoDeRecStores,
};

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Set every store in one call, from a [`DeRecStores`](crate::protocol::DeRecStores)
    /// bundle or any other [`IntoDeRecStores`] implementor.
    ///
    /// Equivalent to calling [`with_channel_store`](Self::with_channel_store),
    /// [`with_share_store`](Self::with_share_store),
    /// [`with_secret_store`](Self::with_secret_store),
    /// [`with_user_secret_store`](Self::with_user_secret_store) and
    /// [`with_state_store`](Self::with_state_store) in turn — it reuses them
    /// rather than assigning the five slots itself, so the two paths can
    /// never disagree about what a store setter does.
    ///
    /// Each of those setters only ever touches its own slot, so calling one
    /// of them again afterwards — on the result of `with_stores` or of
    /// another setter — replaces just that store and leaves the other four
    /// as they were. Likewise, `with_stores` replaces any store set by an
    /// earlier call:
    ///
    /// ```text
    /// let protocol = DeRecProtocolBuilder::new(secret_id)
    ///     .with_stores(DeRecStores {
    ///         channels: my_channel_store,
    ///         shares: my_share_store,
    ///         secrets: my_secret_store,
    ///         user_secrets: my_user_secret_store,
    ///         state: my_state_store,
    ///     })
    ///     // Overrides only the share store set above.
    ///     .with_share_store(a_different_share_store)
    ///     .with_transport(my_transport)
    ///     .with_own_transports(["https://me.example.com"])
    ///     .build()?;
    /// ```
    #[allow(clippy::type_complexity)]
    pub fn with_stores<S: IntoDeRecStores>(
        self,
        stores: S,
    ) -> DeRecProtocolBuilder<
        BuilderSlotSetMarker<S::Channels>,
        BuilderSlotSetMarker<S::Shares>,
        BuilderSlotSetMarker<S::Secrets>,
        BuilderSlotSetMarker<S::UserSecrets>,
        BuilderSlotSetMarker<S::State>,
        Transport,
    > {
        let stores = stores.into_stores();
        self.with_channel_store(stores.channels)
            .with_share_store(stores.shares)
            .with_secret_store(stores.secrets)
            .with_user_secret_store(stores.user_secrets)
            .with_state_store(stores.state)
    }
}

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Set the [`DeRecChannelStore`] implementation responsible for persisting
    /// channel records.
    ///
    /// Calling this again later — including after
    /// [`with_stores`](Self::with_stores) — replaces the channel store the
    /// prior call set, without touching any other slot.
    pub fn with_channel_store<Cs: DeRecChannelStore>(
        self,
        store: Cs,
    ) -> DeRecProtocolBuilder<
        BuilderSlotSetMarker<Cs>,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    > {
        DeRecProtocolBuilder {
            secret_id: self.secret_id,
            channel_store: BuilderSlotSetMarker(store),
            share_store: self.share_store,
            secret_store: self.secret_store,
            user_secret_store: self.user_secret_store,
            state_store: self.state_store,
            transport: self.transport,
            own_transports: self.own_transports,
            threshold: self.threshold,
            timeouts: self.timeouts,
            unsafe_connection: self.unsafe_connection,
            communication_info: self.communication_info,
            auto_respond_on_failure: self.auto_respond_on_failure,
            min_protocol_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
            sharing_after_pairing: self.sharing_after_pairing,
            discovery_after_pairing: self.discovery_after_pairing,
            unpair_ack: self.unpair_ack,
            auto_reply_to: self.auto_reply_to,
            auto_accept: self.auto_accept,
            replica_id: self.replica_id,
            parameter_range: self.parameter_range,
            max_subshares: self.max_subshares,
            communication_info_validator: self.communication_info_validator,
        }
    }
}

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Set the [`DeRecShareStore`] implementation responsible for persisting
    /// secret shares.
    ///
    /// Calling this again later — including after
    /// [`with_stores`](Self::with_stores) — replaces the share store the
    /// prior call set, without touching any other slot.
    pub fn with_share_store<Sh: DeRecShareStore>(
        self,
        store: Sh,
    ) -> DeRecProtocolBuilder<
        ChannelStore,
        BuilderSlotSetMarker<Sh>,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    > {
        DeRecProtocolBuilder {
            secret_id: self.secret_id,
            channel_store: self.channel_store,
            share_store: BuilderSlotSetMarker(store),
            secret_store: self.secret_store,
            user_secret_store: self.user_secret_store,
            state_store: self.state_store,
            transport: self.transport,
            own_transports: self.own_transports,
            threshold: self.threshold,
            timeouts: self.timeouts,
            unsafe_connection: self.unsafe_connection,
            communication_info: self.communication_info,
            auto_respond_on_failure: self.auto_respond_on_failure,
            min_protocol_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
            sharing_after_pairing: self.sharing_after_pairing,
            discovery_after_pairing: self.discovery_after_pairing,
            unpair_ack: self.unpair_ack,
            auto_reply_to: self.auto_reply_to,
            auto_accept: self.auto_accept,
            replica_id: self.replica_id,
            parameter_range: self.parameter_range,
            max_subshares: self.max_subshares,
            communication_info_validator: self.communication_info_validator,
        }
    }
}

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Set the [`DeRecSecretStore`] implementation responsible for persisting
    /// per-channel key material (pairing secrets, shared keys, pairing contacts).
    ///
    /// Calling this again later — including after
    /// [`with_stores`](Self::with_stores) — replaces the secret store the
    /// prior call set, without touching any other slot.
    pub fn with_secret_store<Ss: DeRecSecretStore>(
        self,
        store: Ss,
    ) -> DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        BuilderSlotSetMarker<Ss>,
        UserSecretStore,
        StateStore,
        Transport,
    > {
        DeRecProtocolBuilder {
            secret_id: self.secret_id,
            channel_store: self.channel_store,
            share_store: self.share_store,
            secret_store: BuilderSlotSetMarker(store),
            user_secret_store: self.user_secret_store,
            state_store: self.state_store,
            transport: self.transport,
            own_transports: self.own_transports,
            threshold: self.threshold,
            timeouts: self.timeouts,
            unsafe_connection: self.unsafe_connection,
            communication_info: self.communication_info,
            auto_respond_on_failure: self.auto_respond_on_failure,
            min_protocol_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
            sharing_after_pairing: self.sharing_after_pairing,
            discovery_after_pairing: self.discovery_after_pairing,
            unpair_ack: self.unpair_ack,
            auto_reply_to: self.auto_reply_to,
            auto_accept: self.auto_accept,
            replica_id: self.replica_id,
            parameter_range: self.parameter_range,
            max_subshares: self.max_subshares,
            communication_info_validator: self.communication_info_validator,
        }
    }
}

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Set the [`DeRecUserSecretStore`] implementation responsible for
    /// persisting the user-facing secret contents keyed by `secret_id`.
    /// Written on every `start(FlowKind::ProtectSecret)`; read by the
    /// pair-completion auto-publish hook so freshly-paired peers
    /// receive the current secret without an explicit re-publish.
    ///
    /// Calling this again later — including after
    /// [`with_stores`](Self::with_stores) — replaces the user-secret store
    /// the prior call set, without touching any other slot.
    pub fn with_user_secret_store<Us: DeRecUserSecretStore>(
        self,
        store: Us,
    ) -> DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        BuilderSlotSetMarker<Us>,
        StateStore,
        Transport,
    > {
        DeRecProtocolBuilder {
            secret_id: self.secret_id,
            channel_store: self.channel_store,
            share_store: self.share_store,
            secret_store: self.secret_store,
            user_secret_store: BuilderSlotSetMarker(store),
            state_store: self.state_store,
            transport: self.transport,
            own_transports: self.own_transports,
            threshold: self.threshold,
            timeouts: self.timeouts,
            unsafe_connection: self.unsafe_connection,
            communication_info: self.communication_info,
            auto_respond_on_failure: self.auto_respond_on_failure,
            min_protocol_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
            sharing_after_pairing: self.sharing_after_pairing,
            discovery_after_pairing: self.discovery_after_pairing,
            unpair_ack: self.unpair_ack,
            auto_reply_to: self.auto_reply_to,
            auto_accept: self.auto_accept,
            replica_id: self.replica_id,
            parameter_range: self.parameter_range,
            max_subshares: self.max_subshares,
            communication_info_validator: self.communication_info_validator,
        }
    }
}

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        BuilderSlotMissingMarker,
    >
{
    /// Set the [`DeRecTransport`] implementation responsible for delivering
    /// outbound envelopes to peers.
    pub fn with_transport<Tr: DeRecTransport>(
        self,
        transport: Tr,
    ) -> DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        BuilderSlotSetMarker<Tr>,
    > {
        DeRecProtocolBuilder {
            secret_id: self.secret_id,
            channel_store: self.channel_store,
            share_store: self.share_store,
            secret_store: self.secret_store,
            user_secret_store: self.user_secret_store,
            state_store: self.state_store,
            transport: BuilderSlotSetMarker(transport),
            own_transports: self.own_transports,
            threshold: self.threshold,
            timeouts: self.timeouts,
            unsafe_connection: self.unsafe_connection,
            communication_info: self.communication_info,
            auto_respond_on_failure: self.auto_respond_on_failure,
            min_protocol_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
            sharing_after_pairing: self.sharing_after_pairing,
            discovery_after_pairing: self.discovery_after_pairing,
            unpair_ack: self.unpair_ack,
            auto_reply_to: self.auto_reply_to,
            auto_accept: self.auto_accept,
            replica_id: self.replica_id,
            parameter_range: self.parameter_range,
            max_subshares: self.max_subshares,
            communication_info_validator: self.communication_info_validator,
        }
    }
}

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Set the [`DeRecStateStore`] implementation responsible for
    /// persisting in-flight orchestrator state (outstanding verification
    /// challenges, recovery accumulators, pending unpair
    /// acknowledgements). Required for stateless / load-balanced
    /// deployments where the process may be recycled between an outbound
    /// request and its inbound response; see the trait documentation for
    /// the concurrency contract.
    ///
    /// Calling this again later — including after
    /// [`with_stores`](Self::with_stores) — replaces the state store the
    /// prior call set, without touching any other slot.
    pub fn with_state_store<St: DeRecStateStore>(
        self,
        store: St,
    ) -> DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        BuilderSlotSetMarker<St>,
        Transport,
    > {
        DeRecProtocolBuilder {
            secret_id: self.secret_id,
            channel_store: self.channel_store,
            share_store: self.share_store,
            secret_store: self.secret_store,
            user_secret_store: self.user_secret_store,
            state_store: BuilderSlotSetMarker(store),
            transport: self.transport,
            own_transports: self.own_transports,
            threshold: self.threshold,
            timeouts: self.timeouts,
            unsafe_connection: self.unsafe_connection,
            communication_info: self.communication_info,
            auto_respond_on_failure: self.auto_respond_on_failure,
            min_protocol_version: self.min_protocol_version,
            key_rotation: self.key_rotation,
            sharing_after_pairing: self.sharing_after_pairing,
            discovery_after_pairing: self.discovery_after_pairing,
            unpair_ack: self.unpair_ack,
            auto_reply_to: self.auto_reply_to,
            auto_accept: self.auto_accept,
            replica_id: self.replica_id,
            parameter_range: self.parameter_range,
            max_subshares: self.max_subshares,
            communication_info_validator: self.communication_info_validator,
        }
    }
}
