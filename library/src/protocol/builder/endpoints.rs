// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::DeRecProtocolBuilder;
#[cfg(doc)]
use crate::protocol::DeRecProtocol;
use crate::transport::IntoOwnTransport;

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
    /// Accept plaintext transport endpoints — `http://` and `grpc://`.
    /// **Development only.**
    ///
    /// Default: `false`, which is the production posture.
    ///
    /// # What it changes
    ///
    /// With it `false`, plaintext is accepted in exactly one situation: an
    /// endpoint **this device configured for itself** that names loopback
    /// (`localhost`, `127.0.0.1`, `::1`). That covers running a dev server on
    /// your own machine with no configuration at all.
    ///
    /// With it `true`, plaintext is accepted for **any host, on any path** —
    /// this device's own endpoint and any endpoint a peer supplies, including
    /// public hosts. That is what makes it usable for the case it exists for:
    /// testing a phone against a laptop across a LAN, where neither side is
    /// loopback. It is also why the name is blunt.
    ///
    /// See [`TransportPolicy`](crate::transport::TransportPolicy) for the
    /// full table, including why loopback is free for your own endpoint but
    /// not for one a peer names.
    ///
    /// # This is a guardrail, not transport security
    ///
    /// The SDK opens no sockets — delivery is the application's
    /// [`DeRecTransport`](crate::protocol::DeRecTransport). Nothing here can
    /// stop an application sending plaintext; what it does is refuse to
    /// record, propagate or reply to a plaintext endpoint. Leaving it `false`
    /// does not make a deployment secure on its own, and setting it `true`
    /// does not by itself send anything in the clear.
    pub fn with_unsafe_connection(mut self, allow: bool) -> Self {
        self.unsafe_connection = Some(allow);
        self
    }

    /// Whether outbound requests carry `replyToTransports` set to this
    /// node's own transport endpoints.
    ///
    /// - `true`: every outbound request stamps `replyToTransports` with the
    ///   current own transports (see [`Self::with_own_transports`]). The
    ///   responder routes its response to those endpoints, ignoring the
    ///   channel's stored peer endpoints. Useful when two peers share a
    ///   channel record but reach out from different endpoints (e.g. replicas
    ///   talking to a helper that was paired with a sibling replica) — without
    ///   this, the responder would reply to the sibling.
    /// - `false`: outbound requests leave `replyToTransports` empty. The
    ///   responder routes to the channel's stored endpoints, which is correct
    ///   for the single-device case.
    ///
    /// Only affects outbound requests originated through
    /// [`DeRecProtocol::start`], and only on channel-mode flows: pairing
    /// carries its endpoints in its own `supportedTransports` field and is
    /// unaffected. Responders always honour an inbound `replyToTransports`
    /// regardless of this flag (it is purely a per-request hint on the wire).
    ///
    /// Default: `false`.
    pub fn with_auto_reply_to(mut self, enabled: bool) -> Self {
        self.auto_reply_to = enabled;
        self
    }

    /// Set every transport endpoint this application serves, in preference
    /// order. Required: [`build`](Self::build) refuses a builder on which
    /// neither this nor [`with_config`](Self::with_config) set any.
    ///
    /// The order is meaningful: peers record these endpoints in this order,
    /// and their transport receives them in it, so it is the order in which
    /// they try to reach this device. The library itself does not rank
    /// endpoints. The first entry
    /// is also this device's primary endpoint.
    ///
    /// Because delivery is push-only, an endpoint listed here is one this
    /// application must actually **serve** — a peer can only reply to an
    /// address it can reach. Listing a transport that is not served makes
    /// pairing succeed and replies vanish.
    ///
    /// Calling this again replaces the earlier list. The list must be
    /// non-empty — [`build`](Self::build) rejects an empty one with
    /// [`crate::Error::InvalidInput`].
    pub fn with_own_transports<I, T>(mut self, transports: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: IntoOwnTransport,
    {
        // Stash the fallible conversion, surface failures from `.build()`,
        // keep the setter chain infallible.
        self.own_transports = Some(
            transports
                .into_iter()
                .map(IntoOwnTransport::into_own_transport)
                .collect(),
        );
        self
    }
}
