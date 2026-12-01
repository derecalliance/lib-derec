// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#[cfg(doc)]
use super::DEFAULT_THRESHOLD;
use super::DeRecProtocolBuilder;
#[cfg(doc)]
use crate::protocol::DeRecProtocol;
use crate::protocol::KeyRotation;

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
    /// The starting threshold `t`: the minimum number of subshares required
    /// to reconstruct the secret, for a secret with no threshold stored.
    ///
    /// `t` is recorded. Every publish writes the `t` it used to the
    /// [`UserSecrets::threshold`](crate::protocol::types::UserSecrets::threshold)
    /// snapshot, the roster carries it, and
    /// [`restore`](crate::protocol::DeRecProtocol::restore) and replica
    /// hydration put it back. A round splits at the `threshold` passed on
    /// [`DeRecFlow::ProtectSecret`](crate::protocol::DeRecFlow::ProtectSecret),
    /// otherwise at the stored `t`, and only otherwise at this value. So this
    /// setting decides `t` until something is stored, and changing it later
    /// does not change a stored `t`; pass `threshold` on `ProtectSecret` to do
    /// that.
    ///
    /// A Helper holds one subshare unless `ProtectSecret` has given it a
    /// weight, so with no weights `t` is a number of Helpers, as before.
    /// Every weight must be below the round's `t`, so no single Helper can
    /// recover alone. When this value applies and is lowered to or below a
    /// stored weight, every publish fails until `ProtectSecret` assigns valid
    /// weights.
    ///
    /// Large subshare totals are costly to recover: reconstruction time grows
    /// quadratically with the total number of subshares. See
    /// [`with_max_subshares`](Self::with_max_subshares) for the cost and the
    /// cap that bounds it.
    ///
    /// Default: [`DEFAULT_THRESHOLD`]. This setter is infallible — invariant checks run
    /// at [`build`](Self::build) time and surface a structured
    /// [`crate::Error`] so callers can handle invalid configurations
    /// uniformly across SDKs (FFI / WASM bindings translate that error
    /// into their native shape rather than seeing a panic propagate
    /// across the language boundary).
    pub fn with_threshold(mut self, threshold: usize) -> Self {
        self.threshold = threshold;
        self
    }

    /// Upper bound on the total subshares of a sharing round.
    ///
    /// A round's total is the sum of every paired Helper's weight (one per
    /// Helper not given a weight by
    /// [`DeRecFlow::ProtectSecret`](crate::protocol::DeRecFlow::ProtectSecret)).
    /// Splitting stays cheap at any total, but reconstruction time grows
    /// quadratically with it — measured in release mode on a laptop, about
    /// 0.2 s at 200 subshares, 5.5 s at 1,000 and 87 s at 4,000, per
    /// recovery attempt. Nothing at sharing time reveals that cost, so this
    /// cap is where an application bounds it.
    ///
    /// When set, a `ProtectSecret` round whose total exceeds `max` fails with
    /// [`SharingError::TooManySubshares`](crate::primitives::sharing::SharingError::TooManySubshares)
    /// before a version is chosen: nothing is sent and no version is
    /// consumed. Publishes the library starts on its own (after a pairing
    /// completes or a fingerprint is confirmed) total the stored weights,
    /// and they are bounded the same way.
    ///
    /// Recovery applies no cap: a recovering device cannot know the cap the
    /// secret was shared under, and a lower one could leave it unrecoverable.
    ///
    /// Default: no cap. `max` must be at least the
    /// [`threshold`](Self::with_threshold) — a lower cap could never be met
    /// by a round that splits — and [`build`](Self::build) rejects it
    /// otherwise.
    pub fn with_max_subshares(mut self, max: u64) -> Self {
        self.max_subshares = Some(max);
        self
    }

    /// Whether this device, as an owner, advances each helper channel's key
    /// one epoch in every sharing round that reaches the threshold, and, as a
    /// replica source, the group channel's key one epoch on every publish to
    /// replicas.
    ///
    /// Each step derives the next key from the current one,
    /// `K(e+1) = HMAC-SHA256(K(e), "derec channel key v1" ‖ be32(e+1))`, so a
    /// key taken from this device or a helper does not reveal the keys before
    /// it. The published secret records the epoch and key of every channel,
    /// and a restored device continues from there. Peers follow on their own
    /// the first time a message under a newer epoch decrypts, whatever their
    /// own setting.
    ///
    /// - [`Off`](KeyRotation::Off): the advance stops and the channel stays
    ///   on its current key, never the one pairing established. Switching
    ///   rotation on again continues from that key.
    /// - [`Preferred`](KeyRotation::Preferred): the key advances on every
    ///   channel whose peer follows.
    /// - [`Required`](KeyRotation::Required): as `Preferred`, and a pairing
    ///   with a peer that cannot or will not follow is refused.
    ///
    /// Whatever the setting, a replica that predates key rotation (below
    /// 1.0) is refused once any channel of the secret has moved past epoch 0,
    /// since it would drop the epoch of the key it is sent.
    ///
    /// Default: [`KeyRotation::Off`].
    pub fn with_key_rotation(mut self, mode: KeyRotation) -> Self {
        self.key_rotation = mode;
        self
    }

    /// Whether a completed pairing with a Helper starts a sharing round on
    /// its own.
    ///
    /// On, the owner publishes the latest secret as soon as a Helper channel
    /// is `Paired`: when [`DeRecEvent::PairingCompleted`](crate::protocol::DeRecEvent::PairingCompleted) reports it, or, for
    /// a [`ContactMode::NoKeys`](derec_proto::ContactMode::NoKeys) pairing,
    /// when [`DeRecProtocol::verify_fingerprint`] confirms it. Off, nothing
    /// is published, and the application starts
    /// [`DeRecFlow::ProtectSecret`](crate::protocol::DeRecFlow::ProtectSecret)
    /// when it decides: after the user confirms, or once after pairing
    /// several Helpers rather than once per pairing.
    ///
    /// A pairing the Helper has not confirmed is not to be trusted: a late
    /// accept, a second start on one contact, or a scanner that lost its
    /// state can complete a pairing the user never meant. A publish gives that
    /// peer a share of the secret and records it in the roster the secret
    /// carries, so every later recovery restores a channel to it.
    /// Confirm it first with
    /// [`with_discovery_after_pairing`](Self::with_discovery_after_pairing),
    /// or the application's own Discovery, and share once
    /// [`DeRecEvent::SecretsDiscovered`](crate::protocol::DeRecEvent::SecretsDiscovered) arrives from the Helper. The two
    /// options are independent: with both on, Discovery and the sharing
    /// round start together, and the round does not wait for the answer.
    ///
    /// Replica pairings and the publish after an unpair are not affected.
    ///
    /// Default: `true`.
    pub fn with_sharing_after_pairing(mut self, enabled: bool) -> Self {
        self.sharing_after_pairing = enabled;
        self
    }

    /// Whether a completed pairing with a Helper sends it a Discovery
    /// request on its own.
    ///
    /// On, the owner starts [`DeRecFlow::Discovery`](crate::protocol::DeRecFlow::Discovery)
    /// for every Helper channel that became `Paired`: when
    /// [`DeRecEvent::PairingCompleted`](crate::protocol::DeRecEvent::PairingCompleted) reports it, or, for a
    /// [`ContactMode::NoKeys`](derec_proto::ContactMode::NoKeys) pairing, when
    /// [`DeRecProtocol::verify_fingerprint`] confirms it. The Helper's answer,
    /// [`DeRecEvent::SecretsDiscovered`](crate::protocol::DeRecEvent::SecretsDiscovered), confirms the channel to the owner,
    /// and the request confirms it to the Helper; an empty catalog is the
    /// normal answer from a fresh Helper. A request that cannot be sent is
    /// reported as [`DeRecEvent::DiscoveryFailed`](crate::protocol::DeRecEvent::DiscoveryFailed) among the returned events.
    ///
    /// See [`with_sharing_after_pairing`](Self::with_sharing_after_pairing)
    /// for why a pairing should be confirmed before it is shared with.
    ///
    /// Default: `false`.
    pub fn with_discovery_after_pairing(mut self, enabled: bool) -> Self {
        self.discovery_after_pairing = enabled;
        self
    }
}
