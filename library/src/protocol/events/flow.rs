// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::HashMap;

#[cfg(doc)]
use super::{CorruptionReason, DeRecEvent, RecoverFailureReason};
use crate::protocol::types::{Target, UserSecret};
use crate::types::ChannelId;
use derec_proto::{ContactMessage, SenderKind, TransportProtocol};

/// Describes an outbound protocol flow to initiate via [`crate::protocol::DeRecProtocol::start`].
///
/// # Role gating
///
/// The orchestrator enforces flow directionality against
/// [`crate::protocol::types::HelperChannel::peer_role`] (set at pairing time):
///
/// - [`Self::Discovery`], [`Self::ProtectSecret`], [`Self::VerifyShares`],
///   [`Self::RecoverSecret`], and [`Self::Unpair`] require the peer to be
///   a [`SenderKind::Helper`] on every targeted channel; otherwise
///   [`crate::Error::RoleMismatch`] is returned.
/// - [`Self::Pairing`] creates the channel, so no role exists yet.
/// - [`Self::UpdateChannelInfo`] is symmetric — either party may initiate.
pub enum DeRecFlow {
    Pairing {
        kind: SenderKind,
        contact: ContactMessage,
        /// App-level identity metadata for the peer being paired with.
        /// Stored verbatim on the resulting [`crate::protocol::types::HelperChannel`]
        /// (`channel.communication_info`). The protocol does not inspect
        /// it — pass an empty map to record nothing.
        peer_communication_info: HashMap<String, String>,
    },
    Discovery {
        target: Target,
    },
    /// Publish the current secret to the protocol's paired peers.
    ///
    /// The secret identifier comes from the
    /// [`crate::protocol::DeRecProtocol`] instance (set at construction via
    /// [`crate::protocol::DeRecProtocolBuilder::new`]) — one protocol
    /// instance manages exactly one secret.
    ///
    /// The target set is derived from the channel store: every paired
    /// Owner→Helper channel receives a share if the round's threshold
    /// is met, and every paired Source→ReplicaDestination channel
    /// receives the full secret payload. Apps that need to drive a single
    /// peer should pair just that peer; the protocol no longer accepts
    /// a per-call subset.
    ///
    /// Each round publishes one version past the latest snapshot's. When
    /// that snapshot is at `u32::MAX` nothing can follow it, and the call
    /// fails with
    /// [`SharingError::VersionExhausted`](crate::SharingError::VersionExhausted)
    /// before anything is written or sent. An honest device never gets
    /// there; the way forward is a new vault, under a new `secret_id`.
    ///
    /// When the total subshares across paired Helpers (the sum of their
    /// weights) is below the round's threshold (see
    /// [`threshold`](DeRecFlow::ProtectSecret::threshold)), no VSS
    /// split runs and Helpers receive nothing — the secret still lands on
    /// any paired Replica destinations in "secret-only" form. No
    /// [`DeRecEvent::ProtectSecretStarted`] or
    /// [`DeRecEvent::ProtectSecretFailed`] is
    /// emitted for a Helper, since none was targeted; with no Replicas
    /// paired either, [`crate::protocol::DeRecProtocol::start`] returns `Ok` with no
    /// events at all. This is deliberately not an error: the version is
    /// still advanced and the secrets and description are saved as the
    /// latest snapshot, so the next publish that reaches `threshold` —
    /// including one the library starts on its own — shares that snapshot.
    /// An app can tell the two cases apart without waiting on events, by
    /// comparing the weights it is about to assign (or, for a
    /// library-initiated publish, the stored
    /// [`HelperChannel::weight`](crate::protocol::types::HelperChannel::weight)
    /// of every paired Helper) against the round's threshold before calling.
    ///

    /// # Weights are recorded
    ///
    /// Each round writes the weight it gave every paired Helper to that
    /// Helper's channel record
    /// ([`HelperChannel::weight`](crate::protocol::types::HelperChannel::weight)),
    /// before anything is sent. Publishes the library starts on its own
    /// (after pairing completes, after a fingerprint is confirmed) reuse
    /// those stored weights, and a newly paired Helper starts at `1`. The
    /// weights also travel in the roster, so a device that restores from a
    /// recovered secret, or hydrates as a replica, publishes with the same
    /// weights. Weights change only through this flow.
    ProtectSecret {
        secrets: Vec<UserSecret>,
        description: Option<String>,
        /// The subshare weight of every paired Helper, by channel. The map is
        /// the **full assignment**, not a patch: a paired Helper it does not
        /// name receives one subshare.
        ///
        /// Weights are the user's choice. Before this call, the application
        /// shows the user each paired Helper's current weight, pre-filled
        /// from its channel store
        /// ([`HelperChannel::weight`](crate::protocol::types::HelperChannel::weight)),
        /// and passes the user's final choice as the whole map. Reading the
        /// stored weights first is the normal flow.
        ///
        /// Every other call here the application makes, such as a republish
        /// after editing the secrets or the publish that follows
        /// [`restore`](crate::protocol::DeRecProtocol::restore), must pass
        /// the stored weights unchanged. A Helper left out returns to `1`,
        /// which silently undoes the user's choice. Only the publishes the
        /// library starts on its own (after pairing completes, after a
        /// fingerprint is confirmed) reuse the stored weights by themselves.
        ///
        /// Every key must be a paired Helper channel of this secret, and every
        /// weight must satisfy `1 <= weight < threshold`, so no Helper can
        /// recover alone. Any invalid entry fails the call with
        /// [`crate::Error::Sharing`] before anything is written or sent, or a
        /// version is consumed. Publishes the library starts on its own check
        /// the stored weights the same way: a weight stored under a higher
        /// threshold fails them with
        /// [`SharingError::InvalidWeight`](crate::SharingError::InvalidWeight)
        /// and nothing is sent, until a call here assigns valid weights.
        /// The failure surfaces where the publish ran:
        ///
        /// - [`process`](crate::protocol::DeRecProtocol::process) returns a
        ///   [`ProcessError`](crate::protocol::ProcessError) whose `events`
        ///   keep the message's events, [`DeRecEvent::PairingCompleted`]
        ///   included.
        /// - [`accept`](crate::protocol::DeRecProtocol::accept) returns `Err`.
        ///   The pairing has completed and its response was sent, but
        ///   `PairingCompleted` is not returned.
        /// - [`verify_fingerprint`](crate::protocol::DeRecProtocol::verify_fingerprint)
        ///   returns `Err`. The promotion stands, a retry returns `Ok(true)`,
        ///   and nothing is published.
        ///
        /// In each case a call here with valid weights publishes to every
        /// Helper.
        ///
        /// Large totals are costly to recover: reconstruction time grows
        /// quadratically with the total number of subshares. A cap set with
        /// [`crate::protocol::DeRecProtocolBuilder::with_max_subshares`]
        /// bounds the total; a round above it fails with
        /// [`SharingError::TooManySubshares`](crate::SharingError::TooManySubshares)
        /// under the same guarantees. Publishes the library starts on its own
        /// count the stored weights against the same cap.
        weights: HashMap<ChannelId, u32>,
        /// The threshold `t` this round splits at: the number of distinct
        /// subshares that reconstruct this version.
        ///
        /// `t` is recorded. Each round writes the `t` it used to the
        /// [`UserSecrets::threshold`](crate::protocol::types::UserSecrets::threshold)
        /// snapshot, the roster carries it, and
        /// [`restore`](crate::protocol::DeRecProtocol::restore) and replica
        /// hydration put it back. The round's `t` is, in order:
        ///
        /// 1. this value, when `Some`;
        /// 2. otherwise the stored `UserSecrets::threshold`;
        /// 3. otherwise the builder's
        ///    [`with_threshold`](crate::protocol::DeRecProtocolBuilder::with_threshold).
        ///
        /// Pass `None` to keep the stored `t`, including on the publish that
        /// follows `restore`. Pass `Some(t)` only to change it; once the
        /// round passes validation the new `t` is written only to this
        /// round's own snapshot, saved after distribution, so no earlier
        /// snapshot is rewritten and a round that fails before its snapshot
        /// is saved leaves the previous `t` in place. Publishes the library
        /// starts on its own always use the stored `t`.
        ///
        /// The resolved `t` must be at least `2`
        /// ([`SharingError::InvalidThreshold`](crate::SharingError::InvalidThreshold)),
        /// above every resolved weight
        /// ([`SharingError::InvalidWeight`](crate::SharingError::InvalidWeight)),
        /// and no greater than a
        /// [`with_max_subshares`](crate::protocol::DeRecProtocolBuilder::with_max_subshares)
        /// cap ([`crate::Error::InvalidInput`]). Each check runs before a
        /// version is chosen: a failing round writes and sends nothing.
        threshold: Option<u32>,
    },
    VerifyShares {
        /// Must equal this instance's own `secret_id`.
        ///
        /// Verification challenges the helpers holding *this* device's
        /// shares, so there is no other secret it could address. Passing a
        /// different id is refused with [`crate::Error::InvalidInput`] rather
        /// than ignored — a caller that believed it was verifying another
        /// secret would otherwise be told the wrong thing succeeded.
        ///
        /// Contrast [`Self::RecoverSecret`], whose `secret_id` genuinely
        /// names another instance's secret.
        secret_id: u64,
        version: u32,
        target: Target,
    },
    /// Ask every paired Helper for its share of `(secret_id, version)` and
    /// reconstruct the secret once every Helper asked has answered.
    ///
    /// Each answer settles as one of [`DeRecEvent::RecoveryShareReceived`],
    /// [`DeRecEvent::RecoveryShareRefused`] or
    /// [`DeRecEvent::RecoveryShareCorrupted`]. Nothing is reconstructed
    /// while an answer is still due: a secret chosen early could be
    /// contradicted by a share still on its way. The recovery decides when
    /// the last Helper answers, or when
    /// [`Timeouts::get_share_response`](crate::protocol::types::Timeouts::get_share_response)
    /// has elapsed since the requests went out — each silent Helper is then
    /// reported as [`DeRecEvent::RecoverSecretFailed`] with
    /// [`RecoverFailureReason::TimedOut`]. The decision is exactly one of:
    ///
    /// - [`DeRecEvent::SecretRecovered`] — one secret reconstructs and
    ///   every collected share is part of it;
    /// - [`DeRecEvent::RecoveryDisputed`] — one secret reconstructs, but
    ///   other Helpers hold valid shares of a different split, and the owner
    ///   has to confirm it;
    /// - [`DeRecEvent::RecoveryConflict`] — two or more different secrets
    ///   reconstruct, and the owner has to choose;
    /// - [`DeRecEvent::RecoveryIncomplete`] — none does. The recovery is
    ///   closed; start it again to retry.
    ///
    /// A share that fails on its own — it does not decode, or fails its
    /// Merkle proof — is reported as it arrives and never collected. Shares
    /// that are each valid are grouped by `(root, ciphertext)`, and every
    /// group is tried: it needs shares from at least two Helpers, must
    /// decrypt, and must fit the threshold its own secret declares. A group
    /// that decrypts to something that is not a secret is reported as
    /// [`CorruptionReason::Forged`]. Every other share outside the
    /// reconstructing groups is a dispute, never a corruption: how many
    /// Helpers back a split says nothing about which split is the owner's.
    ///
    /// An honest Helper never sends a corrupted share, so the application
    /// may treat [`DeRecEvent::RecoveryShareCorrupted`] as a sign that the
    /// Helper is damaged or compromised — for example by offering to unpair
    /// it.
    RecoverSecret {
        secret_id: u64,
        version: u32,
    },
    /// Ask the replica group whether this device is behind, and catch up if
    /// it is.
    ///
    /// **Replica-only.** Requires a configured `replica_id` and at least one
    /// other group member. Every member is asked which version it holds,
    /// except one whose pairing this device has not confirmed (its record is
    /// still `Pending`): it drops every message at its pending gate, so it
    /// is not a member yet. The one holding the newest state is then asked
    /// for it, and the reply is
    /// hydrated exactly as an inbound sync would be. Ties resolve to the
    /// group's `Source`.
    ///
    /// A member reporting an *older* version than this device is ignored —
    /// the check never turns into a publish. Nothing here writes to a peer.
    ///
    /// Nothing triggers this automatically: the library provides the
    /// mechanism and the application chooses when to run it (a user action, a
    /// timer, app start). Concludes with [`DeRecEvent::ReplicaDiscoveryComplete`],
    /// plus the usual hydration event when a fetch actually happened.
    ///
    /// The check concludes once every member asked has answered, or once
    /// [`Timeouts::get_share_response`](crate::protocol::types::Timeouts::get_share_response)
    /// has elapsed, on whatever was reported by then: a member that never
    /// answers contributes nothing. Only [`DeRecProtocol::tick`](crate::protocol::DeRecProtocol::tick)
    /// or a later `process` notices the elapsed budget.
    ReplicaDiscovery,
    /// Remove a member from the replica group.
    ///
    /// **Replica-only.** `replica_id` names the member being removed — as a
    /// plain `u64`, matching the decimal form ids take everywhere else.
    /// Naming this device is a voluntary departure; naming another is an
    /// eviction. A `replica_id` that names no current member is rejected with
    /// [`crate::Error::InvalidInput`] rather than silently doing nothing.
    ///
    /// # What this flow does
    ///
    /// `start` tells every member, the departing one included, and then:
    ///
    /// - **Removing another member:** drops it on this device at once, with any
    ///   key only it used, and reports [`DeRecEvent::ReplicaRemoved`].
    /// - **Removing this device:** keeps its own row out of the roster for the
    ///   publish below, then drops this device's whole `secret_id` partition
    ///   and reports [`DeRecEvent::SelfRemovedFromGroup`].
    ///
    /// Either way it then publishes the latest snapshot as the next version,
    /// as an ordinary [`DeRecFlow::ProtectSecret`] reusing the stored weights
    /// and threshold, or an empty payload when nothing has been published
    /// yet, with a roster that omits the member: the events of that round
    /// follow. The application does not publish anything itself to complete a
    /// removal. The round runs only when it reaches someone: with no member
    /// left to sync and the helpers below the threshold, nothing is published
    /// and no version is consumed.
    ///
    /// The publish can fail like any other, for example with
    /// [`SharingError::InvalidWeight`](crate::SharingError::InvalidWeight)
    /// when a stored weight no longer fits the threshold. `start` then returns
    /// that error. A member removed by this device is already dropped here,
    /// and the next `ProtectSecret` publishes the roster without it; a device
    /// removing itself keeps its partition until the removal is started again.
    ///
    /// The departing member is on no distribution list from then on: it
    /// receives nothing more. Every other member flags it when told and drops
    /// it, with [`DeRecEvent::ReplicaRemoved`], once that roster arrives.
    /// Absence from a roster alone never removes anyone, since a device may
    /// hold members a roster has not caught up with yet.
    ///
    /// When this device removes itself, the remaining members acknowledge the
    /// publish after it has dropped the group channel; `process` fails those
    /// acknowledgements with an unknown-channel error, which the application
    /// can disregard.
    ///
    /// # Who may remove whom
    ///
    /// Any member may remove any member, the source included: a lost or
    /// stolen source must be removable by the devices that remain. The library
    /// checks no role, and could not enforce one, since every member holds the
    /// same group key. Ask the user before starting this flow, above all when
    /// it names the source.
    ///
    /// Removing the source promotes a successor: the first remaining member in
    /// the order [`DeRecChannelStore::replicas`](derec_types::traits::DeRecChannelStore::replicas)
    /// returns, which is how the application chooses it. The device running
    /// this flow decides, and every other member reads the result from the
    /// roster. Removing a sole source dissolves the group.
    ///
    /// # What the removed member experiences
    ///
    /// It is not asked. When the notice naming it arrives, it drops its whole
    /// `secret_id` partition automatically and emits
    /// [`DeRecEvent::SelfRemovedFromGroup`]. If the notice is lost, it keeps
    /// what it held, but it is sent nothing new and the remaining members
    /// refuse its messages once the roster without it has reached them. The
    /// secret survives on the remaining members and the helpers.
    ///
    /// # Removal does not protect against a compromised device
    ///
    /// Every member holds the same group key, and removal does not replace
    /// it. The remaining members keep publishing under it, and nothing more is
    /// sent to the removed member, but removal still relies on the removed
    /// device's own library deleting its copy. That covers a lost or stolen device whose storage was not
    /// read. It does not cover a device whose storage was read: whoever read
    /// it keeps the group key and can decrypt every later publication it
    /// obtains, the one completing the removal included. Shared-key rotation
    /// does not help either, since each key is derived from the one before.
    /// Nothing recovers what such a device already copied, the secret
    /// included.
    UnpairReplica {
        replica_id: u64,
        memo: Option<String>,
    },
    /// Initiate an unpair flow against a paired channel.
    ///
    /// **Owner-initiated only.** This node must hold
    /// [`derec_proto::SenderKind::Owner`] on `channel_id`; otherwise
    /// [`crate::Error::RoleMismatch`] is returned. Helpers cannot tear
    /// down the relationship from the protocol layer — they may only
    /// refuse an incoming unpair request via
    /// [`crate::protocol::DeRecProtocol::reject`].
    ///
    /// Whether the local state for `channel_id` is dropped immediately on
    /// `start(Unpair)` or only after the peer acknowledges is governed by
    /// [`crate::protocol::DeRecProtocolBuilder::with_unpair_ack`].
    ///
    /// # The removal republishes
    ///
    /// When the channel is dropped — in this `start` without an
    /// acknowledgement, otherwise when the helper's answer reaches
    /// [`process`](crate::protocol::DeRecProtocol::process) or the acknowledgement times
    /// out in `process` or [`tick`](crate::protocol::DeRecProtocol::tick) — and the helper
    /// held a share this device distributed, the latest snapshot is published
    /// as the next version to the Helpers that remain, reusing the stored
    /// weights and threshold. The removed helper's share then belongs to a
    /// split nothing else is built on. The round's events are returned
    /// alongside [`DeRecEvent::Unpaired`].
    ///
    /// Nothing is published when the remaining Helpers fall below the
    /// threshold and no replica member needs the roster, when there is no
    /// snapshot, or when the helper held no share — the recovery-mode
    /// channels `restore` unpairs among them. A publish that fails is
    /// returned as the error of `start` or `process`, with the channel already
    /// dropped; `tick` has no error to return, so there the failure is logged
    /// and the remaining Helpers keep the previous version until the next
    /// [`DeRecFlow::ProtectSecret`].
    ///
    /// # Linked unpair
    ///
    /// With `linked_channel_id` set, the request still travels on
    /// `channel_id` but asks the helper to unpair that older channel instead,
    /// keeping `channel_id`. This is how a restored owner that kept its
    /// recovery channel retires the channel it used before: the helper
    /// accepts only when the older channel is linked to `channel_id` and a
    /// share is already stored on `channel_id`, so publish on the kept
    /// channel first. Every event of the flow — [`DeRecEvent::UnpairStarted`],
    /// [`DeRecEvent::Unpaired`], [`DeRecEvent::UnpairRejected`] — names the
    /// older channel, and `channel_id` is never set to `Unpairing`.
    Unpair {
        /// The channel the request travels on.
        channel_id: ChannelId,
        /// Optional human-readable reason embedded into the wire request.
        /// Pass `None` (or an empty string) to omit.
        memo: Option<String>,
        /// The older channel to unpair instead of `channel_id`, or `None` to
        /// unpair `channel_id` itself. Naming `channel_id` here is
        /// [`crate::Error::InvalidInput`].
        linked_channel_id: Option<ChannelId>,
    },
    /// Broadcast updated communication info and/or transport endpoints to one
    /// or more paired helper channels.
    ///
    /// Either party may initiate. `communication_info: None` and an empty
    /// `own_transports` each leave that part unchanged; presence of
    /// `communication_info` (even with an empty map) instructs the peer to
    /// replace its stored map for this channel with the supplied one. A
    /// non-empty `own_transports` instructs the peer to use the new endpoints
    /// for the response and all subsequent messages.
    ///
    /// Replica members do not receive this flow: a member announces new values
    /// to its group by publishing a new version, which carries its refreshed
    /// roster row.
    ///
    /// The application is responsible for calling
    /// [`crate::protocol::DeRecProtocol::set_communication_info`] and/or
    /// [`crate::protocol::DeRecProtocol::set_own_transports`] **before**
    /// initiating this flow so the local state matches what is announced.
    /// See the setter docs for the endpoint-changeover discipline.
    UpdateChannelInfo {
        target: Target,
        /// Updated communication info. `None` leaves the peer's stored map
        /// untouched; `Some(_)` replaces it (an empty `HashMap` clears it).
        communication_info: Option<HashMap<String, String>>,
        /// Every endpoint this device can now be reached on, in its own
        /// preference order. Empty leaves the peer's stored set untouched;
        /// non-empty replaces it outright.
        own_transports: Vec<TransportProtocol>,
    },
}

/// Determines whether the unpair initiator waits for the peer's
/// acknowledgement before dropping its local state for the channel.
///
/// See [`crate::protocol::DeRecProtocolBuilder::with_unpair_ack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnpairAck {
    /// The initiator keeps its local channel/share/secret state until the
    /// peer's `Ok` response arrives — or until the configured protocol
    /// timeout elapses, at which point the state is dropped anyway and an
    /// [`DeRecEvent::Unpaired`] event surfaces.
    #[default]
    Required,
    /// The initiator drops its local state immediately after sending the
    /// request and emits [`DeRecEvent::Unpaired`] right away. Any later
    /// response is silently ignored.
    NotRequired,
}
