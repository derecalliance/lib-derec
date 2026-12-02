// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::DeRecProtocolBuilder;
use crate::protocol::DeRecProtocolConfig;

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
    /// Apply every setting a [`DeRecProtocolConfig`] carries.
    ///
    /// Each field that is set is applied through its own `with_*` setter, so
    /// it behaves exactly as calling that setter would. A field left unset
    /// leaves whatever the builder already holds — a default, an earlier
    /// `with_config`, or an earlier setter — untouched.
    ///
    /// # Layering
    ///
    /// Settings are applied in call order and the last write wins, per
    /// field. The intended order is a general config (from the environment
    /// or a config file), then a per-user config (from a user record), then
    /// any individual `with_*` calls:
    ///
    /// ```
    /// use derec_library::protocol::{DeRecProtocolBuilder, DeRecProtocolConfig, TimeoutsConfig};
    ///
    /// let general = DeRecProtocolConfig {
    ///     threshold: Some(3),
    ///     timeouts: Some(TimeoutsConfig {
    ///         sharing_round_secs: Some(30),
    ///         ..Default::default()
    ///     }),
    ///     ..Default::default()
    /// };
    /// let per_user = DeRecProtocolConfig {
    ///     threshold: Some(4),
    ///     timeouts: Some(TimeoutsConfig {
    ///         inbound_message_secs: Some(120),
    ///         ..Default::default()
    ///     }),
    ///     ..Default::default()
    /// };
    /// // Threshold ends at 5; the sharing round stays at 30 seconds and
    /// // the inbound-message window becomes 120 seconds.
    /// let builder = DeRecProtocolBuilder::new(1)
    ///     .with_config(general)
    ///     .with_config(per_user)
    ///     .with_threshold(5);
    /// # let _ = builder;
    /// ```
    ///
    /// Every nested object replaces the builder's value as a whole, except
    /// `timeouts`: each of its fields is merged separately against the
    /// timeouts the builder currently holds, so a later config that sets
    /// only one timeout keeps the others an earlier call set.
    ///
    /// # Validation
    ///
    /// Nothing is checked here. [`build`](Self::build) validates the result
    /// with the same rules whichever way a value was set.
    pub fn with_config(mut self, config: DeRecProtocolConfig) -> Self {
        let DeRecProtocolConfig {
            threshold,
            max_subshares,
            timeouts,
            parameter_range,
            auto_accept,
            auto_respond_on_failure,
            key_rotation,
            sharing_after_pairing,
            discovery_after_pairing,
            auto_reply_to,
            unpair_ack,
            unsafe_connection,
            communication_info,
            own_transports,
            replica_id,
            min_protocol_version,
        } = config;
        if let Some(threshold) = threshold {
            self = self.with_threshold(threshold);
        }
        if let Some(max) = max_subshares {
            self = self.with_max_subshares(max);
        }
        if let Some(timeouts) = timeouts {
            let merged = timeouts.merged_onto(self.timeouts);
            self = self.with_timeouts(merged);
        }
        if let Some(range) = parameter_range {
            self = self.with_parameter_range(range);
        }
        if let Some(policy) = auto_accept {
            self = self.with_auto_accept(policy);
        }
        if let Some(enabled) = auto_respond_on_failure {
            self = self.with_auto_respond_on_failure(enabled);
        }
        if let Some(mode) = key_rotation {
            self = self.with_key_rotation(mode);
        }
        if let Some(enabled) = sharing_after_pairing {
            self = self.with_sharing_after_pairing(enabled);
        }
        if let Some(enabled) = discovery_after_pairing {
            self = self.with_discovery_after_pairing(enabled);
        }
        if let Some(enabled) = auto_reply_to {
            self = self.with_auto_reply_to(enabled);
        }
        if let Some(ack) = unpair_ack {
            self = self.with_unpair_ack(ack);
        }
        if let Some(allow) = unsafe_connection {
            self = self.with_unsafe_connection(allow);
        }
        if let Some(info) = communication_info {
            self = self.with_communication_info(info);
        }
        if let Some(transports) = own_transports {
            self = self.with_own_transports(transports);
        }
        if let Some(id) = replica_id {
            self = self.with_replica_id(id);
        }
        if let Some(version) = min_protocol_version {
            self = self.with_min_protocol_version(version);
        }
        self
    }
}
