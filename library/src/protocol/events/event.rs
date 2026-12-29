// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::HashMap;
use std::fmt::Debug;

#[cfg(doc)]
use super::{Action, AutoAcceptPolicy, DeRecFlow, UnpairAck};
use super::{
    CorruptionReason, IgnoreReason, NotRestoredReason, PendingAction, PendingActionKind,
    RecoverFailureReason, RecoveryCandidate, RecoveryHelper, ReplicaSyncFailureReason,
    ShareRejectReason, VerifyFailureReason,
};
use crate::protocol::types::ChannelShare;
use crate::protocol::types::Secret;
use crate::{
    primitives::discovery::response::SecretVersionEntry, protocol_version::ProtocolVersion,
    types::ChannelId,
};
use derec_proto::SenderKind;

/// Events emitted by [`crate::protocol::DeRecProtocol::process`].
///
/// The application reacts to these instead of routing raw messages manually.
#[non_exhaustive]
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum DeRecEvent {
    /// Pairing completed — the shared key for `channel_id` is now persisted.
    ///
    /// `kind` is the local party's role in the pairing. The channel record
    /// stores its inverse — the peer's role — on
    /// [`crate::protocol::types::HelperChannel::peer_role`], which the
    /// orchestrator consults on every subsequent flow start and inbound
    /// message. Applications use `kind` to decide what to do next:
    ///
    /// - [`SenderKind::Owner`] — the Owner completed pairing with a Helper.
    ///   By default the library then publishes the latest secret to it, and
    ///   it can also send it a Discovery request; see
    ///   [`with_sharing_after_pairing`](crate::protocol::DeRecProtocolBuilder::with_sharing_after_pairing)
    ///   and
    ///   [`with_discovery_after_pairing`](crate::protocol::DeRecProtocolBuilder::with_discovery_after_pairing).
    ///   Otherwise call [`crate::protocol::DeRecProtocol::start`] with
    ///   [`DeRecFlow::ProtectSecret`] to distribute shares, or
    ///   [`DeRecFlow::Discovery`] to ask the Helper which secrets it holds
    ///   (e.g. after a recovery re-pairing).
    /// - [`SenderKind::Helper`] — the Helper side completed pairing; no
    ///   additional action is required (the Helper waits for incoming messages).
    /// - [`SenderKind::ReplicaSource`] / [`SenderKind::ReplicaDestination`] —
    ///   a replica pairing completed; the application may use the channel
    ///   as needed (Source pushes via `ProtectSecret`, Destination receives
    ///   via [`Self::ReplicaSecretReceived`]).
    PairingCompleted {
        /// Long-term `channel_id` both peers atomically rotated to at the
        /// end of the handshake. All post-pairing traffic and library
        /// state for this relationship keys on this value.
        channel_id: ChannelId,
        /// The transient `channel_id` used only during the pairing
        /// handshake — the one that traveled on the `ContactMessage` and
        /// the pairing envelopes. Already replaced with `channel_id` in
        /// library state; the library will refuse messages routed to it
        /// from this point on. Provided so applications that persisted
        /// the pairing id (e.g. displayed it in a UI or mirrored it to
        /// their own store) can rekey their own records.
        pairing_channel_id: ChannelId,
        kind: SenderKind,
        /// Free-form key-value pairs extracted from the peer's
        /// `CommunicationInfo` (e.g. `"name"`, `"email"`, `"phone"`). Empty
        /// if the peer sent none. The reserved `derec.*` entries are not
        /// included; the peer's capabilities are on the stored channel
        /// record.
        peer_communication_info: HashMap<String, String>,
    },

    /// A replica-mode pair handshake completed. Fires **alongside**
    /// [`Self::PairingCompleted`] on replica channels.
    ///
    /// Under the unidirectional replica model, the peer's role
    /// (`ReplicaDestination` or `ReplicaSource`) is already on
    /// [`crate::protocol::types::HelperChannel::peer_role`] — this event just adds the
    /// peer's `replica_id`, which the app needs as a `from_replica_id`
    /// when subsequent secret syncs arrive or when targeting the peer via
    /// `ProtectSecret`.
    ReplicaPaired {
        /// The channel the pair handshake just completed on.
        channel_id: ChannelId,
        /// The peer's replica identity, extracted from
        /// `derec.replica_id` in the peer's `CommunicationInfo`.
        peer_replica_id: u64,
    },

    /// A share was accepted and stored locally (Helper side).
    ///
    /// A helper never learns which replica wrote a share: helper-bound
    /// requests carry no replica identity, so every member of a group
    /// publishes to a helper as the owner. A replica learns the author of a
    /// version from [`Self::ReplicaSecretReceived`] instead.
    ShareStored { channel_id: ChannelId, version: u32 },

    /// The library refused an inbound `StoreShareRequest` (Helper side):
    /// nothing was stored, no stored version was removed, and the Owner was
    /// sent a `StoreShareResponse` carrying `status` and `memo`, which it
    /// observes as [`Self::ShareRejected`] with the same values.
    ///
    /// Emitted for every refusal the library itself makes, whatever the
    /// [`AutoAcceptPolicy`] or the `auto_respond_on_failure` setting, and
    /// always in place of [`Self::ActionRequired`] — a refused share never
    /// reaches the application's accept/reject decision:
    ///
    /// - `FORMAT_ERROR` — `share` is empty, is not a `CommittedDeRecShare`,
    ///   lacks its wrapped share, commitment or Merkle path, or does not
    ///   wrap a `DeRecShare`.
    /// - `VERIFICATION_FAILED` — the wrapped share does not verify against
    ///   its commitment: no subshares, a repeated `x`, or a Merkle path that
    ///   does not lead to the commitment.
    /// - `SIZE_LIMIT_EXCEEDED` — `share` is outside the Helper's
    ///   [`ParameterRange`](derec_proto::ParameterRange).
    /// - `VERSION_CONFLICT` — a different share is already stored at
    ///   `version` on this channel.
    ///
    /// A refusal decided by the application's
    /// [`DeRecShareStore::save`](derec_types::traits::DeRecShareStore::save) is
    /// the application's own decision and does not emit this event.
    ShareRefused {
        channel_id: ChannelId,
        version: u32,
        /// The `StatusEnum` value sent to the Owner.
        status: i32,
        /// Human-readable reason sent to the Owner.
        memo: String,
    },

    /// A `ReplicaSource` peer pushed a secret sync on a `ReplicaDestination`
    /// channel. The library has already auto-acked the inbound
    /// `StoreShareRequest` and decoded the `ReplicaSecretPayload` into
    /// typed fields — the application can install `secret` directly,
    /// optionally using `shares` to verify or to take over the recovery
    /// flow toward each helper.
    ///
    /// **Recovery transitivity**: `secret.helpers[i].shared_key` lets
    /// the receiver authenticate as the Source toward each helper. For
    /// replica-to-replica traffic, all replicas share a single
    /// group-wide channel key (see
    /// [`crate::protocol::types::ReplicaSecretPayload`] for the handover
    /// protocol) — the receiver's own
    /// [`derec_types::traits::DeRecSecretStore`] entry for this channel
    /// holds that group key, so impersonating the Source toward another
    /// destination is just a normal channel-key load. Treat the
    /// receiving device accordingly — see
    /// [`crate::protocol::types::ReplicaInfo`] for the security note.
    ReplicaSecretReceived {
        /// The channel the request arrived on.
        channel_id: ChannelId,
        /// The member this copy came from: the publisher on a push, the
        /// member that answered on a catch-up.
        from_replica_id: u64,
        /// The member that published `version`, now stored with it. Equal
        /// to `from_replica_id` on a push; on a catch-up it names the
        /// original publisher. `None` when the serving member's snapshot
        /// records no author.
        author_replica_id: Option<u64>,
        /// `secret_id` echoed from the inbound `StoreShareRequest`.
        secret_id: u64,
        /// `version` echoed from the inbound `StoreShareRequest`.
        version: u32,
        /// Decoded full secret — same shape the sender wrote. The
        /// `helpers`, `replicas` and `secrets` fields carry the canonical
        /// roster snapshot for this version.
        secret: Secret,
        /// Per-helper VSS share map. Each entry pairs a helper's
        /// `channel_id` with the serialized `CommittedDeRecShare` bytes
        /// the helper received — sufficient material for the receiver
        /// to drive a recovery against those helpers if needed.
        shares: Vec<ChannelShare>,
    },

    /// The first sync for a `secret_id` this device had no snapshot for —
    /// the secret now exists here.
    ///
    /// Distinguished from [`Self::ReplicaSecretReceived`], which reports a
    /// later version of a secret the device already held. Both are hydrated
    /// by the library before the event fires; the difference is what the
    /// application should show the user, since only this one changes the set
    /// of secrets on the device.
    ///
    /// This is **not** a recovery. Recovery reconstructs a secret from helper
    /// shares and is driven by the application through
    /// [`crate::protocol::DeRecProtocol::restore`]; this arrives unsolicited
    /// from a group member and is applied on receipt.
    ReplicaSecretInstalled {
        /// The channel the request arrived on. During an admission handover
        /// this is the ephemeral pairing channel, not the group channel —
        /// the group's own id is `secret.replicas.channel_id`.
        channel_id: ChannelId,
        /// The member this copy came from, as on
        /// [`Self::ReplicaSecretReceived`].
        from_replica_id: u64,
        /// The member that published `version`, as on
        /// [`Self::ReplicaSecretReceived`].
        author_replica_id: Option<u64>,
        /// `secret_id` echoed from the inbound `StoreShareRequest`.
        secret_id: u64,
        /// `version` echoed from the inbound `StoreShareRequest`.
        version: u32,
        /// Decoded full secret, already written to the stores.
        secret: Secret,
        /// Per-helper VSS share map, as on [`Self::ReplicaSecretReceived`].
        shares: Vec<ChannelShare>,
    },

    /// A member offered a different copy of the version this device holds.
    ///
    /// Two members published the same version independently — each derives
    /// the next version from what it held, so concurrent changes collide.
    /// Either change may be legitimate: one member may have paired a helper
    /// while another edited the secrets. Nothing was written; this device
    /// keeps its own copy and refused the incoming one with
    /// `VERSION_CONFLICT`, so the publisher sees
    /// [`Self::ReplicaSyncRejected`].
    ///
    /// The conflict is the application's to resolve. Both copies are
    /// complete states: the held one is in the local stores, the incoming
    /// one is `secret`. Publishing the resolved state with
    /// [`crate::protocol::DeRecFlow::ProtectSecret`] writes the next
    /// version, which supersedes both on every member and helper.
    ///
    /// Until then, the application must not publish from this device: any
    /// further `ProtectSecret` is a higher version that every other member
    /// applies over its own copy, losing the change it never merged.
    ReplicaVersionConflict {
        /// The channel the copy arrived on.
        channel_id: ChannelId,
        /// The member this copy came from.
        from_replica_id: u64,
        /// `secret_id` of the incoming copy.
        secret_id: u64,
        /// The contested version.
        version: u32,
        /// Who published the copy this device holds. `None` when its
        /// snapshot records no author.
        held_author_replica_id: Option<u64>,
        /// Who published the incoming copy. `None` when the serving
        /// member's snapshot records no author.
        incoming_author_replica_id: Option<u64>,
        /// The incoming copy's full state: secrets, helpers and replicas.
        secret: Secret,
    },

    /// This device refused a group member's copy of the secret.
    ///
    /// Emitted by the library on a group member receiving a copy of the
    /// secret it will not apply. The whole payload is checked before
    /// anything is written, so nothing was: no helper channel or key, no
    /// tracking share, no group member and no snapshot.
    ///
    /// - On a push (a replica-bound `StoreShareRequest`) the publisher has
    ///   already been answered with `status` and `memo`, whatever
    ///   `auto_respond_on_failure` says, and sees
    ///   [`Self::ReplicaSyncRejected`] carrying the same values. An
    ///   admission handover is answered on the group channel under the
    ///   group key it carries, since the admitter no longer holds the
    ///   ephemeral key. A handover that does not decode, or whose group key
    ///   or channel is unusable, leaves no channel the admitter can read:
    ///   the answer is sent where the request arrived and the admitter
    ///   learns of the refusal only by timing out.
    /// - On a catch-up (a member's `GetShareResponse` carrying the secret)
    ///   no answer is sent, since the payload is itself an answer.
    ///   `from_replica_id` is the member that served it.
    ///
    /// - `FORMAT_ERROR` — the payload does not decode, lacks its `secret`,
    ///   disagrees with the request's version or with the roster's group
    ///   key, carries a key that is not 32 bytes or a member with a reserved
    ///   id or unknown role, names a Helper in its share map that the roster
    ///   does not list, or carries a share map entry that does not decode.
    /// - `VERIFICATION_FAILED` — a share map entry does not verify against
    ///   its commitment.
    ///
    /// A different copy of a version already held is reported as
    /// [`Self::ReplicaVersionConflict`] instead.
    ReplicaSecretRefused {
        /// The channel the copy arrived on.
        channel_id: ChannelId,
        /// The member the copy came from.
        from_replica_id: u64,
        /// `secret_id` echoed from the inbound `StoreShareRequest`.
        secret_id: u64,
        /// `version` echoed from the inbound `StoreShareRequest`.
        version: u32,
        /// The `StatusEnum` value of the refusal, as sent to the publisher
        /// on a push.
        status: i32,
        /// Human-readable reason, as sent to the publisher on a push.
        memo: String,
    },

    /// A replica peer's `StoreShareResponse` to a secret sync we sent
    /// earlier. Fires on the replica channel, mirroring
    /// [`Self::ShareConfirmed`] / [`Self::ShareRejected`] on the helper
    /// side.
    ///
    /// `status` and `memo` come straight from the peer's
    /// `StoreShareResponseMessage.result`. Apps decide whether to retry,
    /// rebroadcast, or surface the failure to the user.
    ReplicaSecretAcked {
        channel_id: ChannelId,
        /// The peer's replica identity (from `Channel.replica_id`).
        from_replica_id: u64,
        /// `secret_id` echoed from the response.
        secret_id: u64,
        /// `version` echoed from the response.
        version: u32,
        /// The `StatusEnum` value from the peer's response.
        status: i32,
        /// Human-readable explanation from the peer (empty on `Ok`).
        memo: String,
    },

    /// A group member **refused** a secret sync we sent.
    ///
    /// The member answered and declined — distinct from
    /// [`Self::ReplicaSyncFailed`], where no usable answer arrived at all
    /// (transport error, encoding error, or timeout). Either way the member
    /// lands in `behind` on [`Self::ReplicaSyncComplete`] rather than failing
    /// the round; replicas are best-effort.
    ///
    /// Keyed by `replica_id`, not `channel_id`: every member answers on the
    /// one group channel, so the channel cannot say who replied.
    ReplicaSyncRejected {
        /// The member that refused, from the response payload.
        replica_id: u64,
        /// `secret_id` echoed from the response.
        secret_id: u64,
        /// `version` echoed from the response.
        version: u32,
        /// The `StatusEnum` value from the member's response.
        /// `VERSION_CONFLICT` means another member holds a different copy of
        /// this version. The application must not publish from this device
        /// again until the conflict is resolved: run
        /// [`crate::protocol::DeRecFlow::ReplicaDiscovery`] to receive the
        /// group's copy as [`Self::ReplicaVersionConflict`], merge, and publish
        /// the result once with
        /// [`crate::protocol::DeRecFlow::ProtectSecret`].
        status: i32,
        /// Human-readable explanation from the member.
        memo: String,
    },

    /// A secret sync could not be delivered to a member, or the member did
    /// not acknowledge it in time.
    ///
    /// Distinct from [`Self::ReplicaSyncRejected`], which is the member
    /// answering "no". The member is reported once, either at dispatch, when
    /// nothing could be sent, or by [`crate::protocol::DeRecProtocol::tick`] when no
    /// acknowledgement arrived within
    /// [`Timeouts::sharing_round`](crate::protocol::types::Timeouts::sharing_round),
    /// and appears in [`Self::ReplicaSyncComplete::behind`].
    ReplicaSyncFailed {
        /// The member that could not be reached.
        replica_id: u64,
        /// The version this round was publishing.
        version: u32,
        /// Whether nothing could be sent or the member did not acknowledge in
        /// time.
        reason: ReplicaSyncFailureReason,
        /// The failure, rendered for display.
        error: String,
    },

    /// A member was removed from the group and its roster row dropped.
    ///
    /// Fires on the device that ran the removal, when it starts it, and on
    /// every other remaining member when the roster without the member
    /// arrives. The departing device instead reports
    /// [`Self::SelfRemovedFromGroup`].
    ///
    /// The group key is unchanged, so a removed device whose storage was read
    /// can still decrypt later publications; see
    /// [`DeRecFlow::UnpairReplica`].
    ReplicaRemoved {
        /// The member that left or was evicted.
        replica_id: u64,
    },

    /// The group's [`crate::protocol::types::ReplicaRole::Source`] moved to a
    /// different member, because the previous source is leaving.
    ///
    /// Fires on the device that ran the removal, naming the successor it chose,
    /// and on any member whose own row is promoted by an arriving roster. A
    /// member that is neither is unaffected: it learns the new source from
    /// `ReplicaInfo.role` like any other roster field.
    ReplicaSourceChanged {
        /// The member that now holds the source role.
        replica_id: u64,
    },

    /// This device has left the group and dropped its entire `secret_id`
    /// partition — group channel, helper channels, shares, secrets and the
    /// user-secret snapshot.
    ///
    /// Fires when this device is told to leave, when it removes itself after
    /// publishing the roster without it, or when a roster excluding it
    /// arrives after it was told to leave by a device on an earlier release.
    ///
    /// The teardown is automatic: this device is not asked first, and gets no
    /// earlier event. The secret survives on the remaining members and the
    /// helpers. Any member may cause it, the source included — see
    /// [`DeRecFlow::UnpairReplica`].
    SelfRemovedFromGroup {
        /// The newest version this device held when it left.
        version: u32,
    },

    /// A replica catch-up finished.
    ///
    /// `group_version` is the newest version any member reported; it is `0`
    /// when no member answered. `fetched_from` names the member the state was
    /// pulled from, and is `None` when this device was already current — in
    /// which case no hydration event follows.
    ReplicaDiscoveryComplete {
        /// The version this device held when the check started.
        local_version: u32,
        /// The newest version any member reported.
        group_version: u32,
        /// The member the newest state was pulled from, if a fetch happened.
        fetched_from: Option<u64>,
    },

    /// The replica leg of a publishing round finished.
    ///
    /// Reported separately from [`Self::SharingComplete`] because the two
    /// populations have different success rules and different keys. Replicas
    /// are **best-effort**: a member in `behind` does not fail the round. A
    /// replica holds a full copy and contributes nothing to the recovery
    /// quorum, so blocking on one offline device would freeze writes for the
    /// whole group while buying no safety.
    ///
    /// `behind` is the application's retry list. The library keeps no durable
    /// per-member sync state, so an application that wants convergence across
    /// restarts must persist this itself or republish to the whole group.
    ///
    /// Only the members the round sent to are listed, each in one list. A
    /// member whose send failed stays in `behind` even if it later
    /// acknowledges; that answer, like any from a member the round is not
    /// waiting for, arrives only as its own [`Self::ReplicaSecretAcked`] or
    /// [`Self::ReplicaSyncRejected`].
    ///
    /// # Best-effort governs the *outcome*, not the timing
    ///
    /// A member that never answers does not fail the round — but it does
    /// delay the report. This event and [`Self::SharingComplete`] are emitted
    /// together, once both populations have settled, so an unreachable member
    /// holds *both* back until it times out
    /// ([`Timeouts::sharing_round`](crate::protocol::types::Timeouts::sharing_round)).
    /// Per-peer events ([`Self::ShareConfirmed`],
    /// [`Self::ReplicaSecretAcked`]) are not delayed and can be watched
    /// instead where promptness matters.
    ReplicaSyncComplete {
        /// The version this round was publishing.
        version: u32,
        /// Members that acknowledged.
        synced: Vec<u64>,
        /// Members that refused, timed out, or could not be reached.
        behind: Vec<u64>,
    },

    /// A Helper confirmed it stored our share (Owner side).
    ///
    /// Reported as the response arrives, without matching it to a request
    /// this device sent: pairing it with what was asked is the application's
    /// concern.
    /// A sharing round counts a confirmation only while it is open and still
    /// waiting on that Helper, so decide which versions committed from
    /// [`Self::SharingComplete`], not by counting these.
    ShareConfirmed { channel_id: ChannelId, version: u32 },

    /// A Helper rejected or failed to store our share (Owner side).
    ///
    /// The protocol absorbs sharing failures and converts them to events
    /// so the application can display per-participant progress. `reason` says
    /// whether the Helper refused, in which case `status` and `memo` come
    /// from its response, or did not answer within
    /// [`Timeouts::sharing_round`](crate::protocol::types::Timeouts::sharing_round),
    /// in which case [`crate::protocol::DeRecProtocol::tick`] reports it and `status`
    /// and `memo` carry no answer.
    ///
    /// Reported as the response arrives, without matching it to a request
    /// this device sent: pairing it with what was asked is the application's
    /// concern.
    ShareRejected {
        channel_id: ChannelId,
        version: u32,
        /// Whether the Helper refused or did not answer in time.
        reason: ShareRejectReason,
        /// The `StatusEnum` value from the Helper's response.
        status: i32,
        /// Human-readable reason from the Helper.
        memo: String,
    },

    /// A sharing round has completed (all participants responded or timed out).
    ///
    /// Emitted once per round after every targeted Helper has either
    /// confirmed, rejected, or timed out.
    ///
    /// # It also waits for the replica leg
    ///
    /// A round that targeted replica group members as well as Helpers does
    /// **not** report until *both* populations have settled. The counts below
    /// describe Helpers only, and they are known as soon as the Helpers answer
    /// — but the event is withheld until every member has acknowledged,
    /// refused, or timed out.
    ///
    /// The practical consequence: **one unreachable member delays this event
    /// by up to the configured timeout**
    /// ([`Timeouts::sharing_round`](crate::protocol::types::Timeouts::sharing_round)),
    /// even though the Helpers may have confirmed in milliseconds. An
    /// application waiting on `SharingComplete` to tell the user their secret
    /// is protected will appear to hang for that window. Nothing is lost and
    /// the round does terminate — the timeout sweep closes it — but the
    /// application is told late.
    ///
    /// A Helpers-only round is unaffected and completes as soon as the Helpers
    /// answer.
    ///
    /// If the two legs need to be observed independently, watch the per-peer
    /// events instead: [`DeRecEvent::ShareConfirmed`] /
    /// [`DeRecEvent::ShareRejected`] land as each Helper answers, without
    /// waiting for anyone else.
    ///
    /// The replica leg reports separately via
    /// [`DeRecEvent::ReplicaSyncComplete`], which is emitted at the same
    /// moment as this event when the round had members.
    SharingComplete {
        version: u32,
        confirmed_count: usize,
        failed_count: usize,
        /// `true` when the confirmed weight `>= threshold`, the threshold
        /// this round split at: the subshares
        /// held by the confirmed Helpers, counting each Helper's weight from
        /// the share this device dispatched to it (`1` when that share is
        /// missing or does not decode). `confirmed_count` and `failed_count`
        /// count Helpers.
        threshold_met: bool,
    },

    /// A Helper's verification proof checked out (Owner side).
    ///
    /// To judge whether `version` is recoverable, sum `subshares` over the
    /// `ShareVerified` events for that version and compare the sum with
    /// their `threshold`: recovery needs that many distinct subshares. If
    /// either value is `None` on any of those events, the result is
    /// unknown: a `None` count is not `0` or `1`.
    ShareVerified {
        channel_id: ChannelId,
        version: u32,
        /// How many subshares this Helper holds for `version`: the
        /// [`Share::subshares`](crate::protocol::types::Share::subshares) of
        /// the owner's stored share for this channel and version. It is the
        /// weight of the round that published `version`, not the Helper's
        /// current weight. `None` when that row was written before the count
        /// was recorded.
        subshares: Option<u32>,
        /// The threshold `version` was split with: the
        /// [`Share::threshold`](crate::protocol::types::Share::threshold) of
        /// the same owner row. It is that version's `t`, not the current one.
        /// `None` when that row was written before the threshold was recorded.
        threshold: Option<u32>,
    },

    /// A Helper answered a verification challenge with an OK status, but
    /// its proof does not match the share this device committed to (Owner
    /// side). The helper no longer holds the exact share bytes: its copy is
    /// corrupted, or it is answering for a different share.
    ///
    /// The challenge is spent, as with [`Self::ShareVerifyRejected`].
    ShareVerifyInvalid { channel_id: ChannelId, version: u32 },

    /// A Helper refused a verification challenge (Owner side): its
    /// `VerifyShareResponse` carried a non-OK status instead of a proof.
    ///
    /// The challenge is spent either way — a later response to it is dropped
    /// — so checking this helper again takes a new
    /// [`DeRecFlow::VerifyShares`] round.
    ShareVerifyRejected {
        channel_id: ChannelId,
        version: u32,
        /// The `StatusEnum` value from the Helper's response.
        status: i32,
        /// Human-readable reason from the Helper.
        memo: String,
    },

    /// A Helper reported all secrets it currently stores for this channel (Owner side).
    ///
    /// Emitted after the Owner calls [`crate::protocol::DeRecProtocol::start`] with
    /// [`DeRecFlow::Discovery`] and the Helper responds. Each
    /// [`SecretVersionEntry`] carries a `secret_id` and a list of
    /// `(version, description)` pairs for every share the Helper holds.
    ///
    /// The application should persist this list and, once enough Helpers have
    /// responded, call [`crate::protocol::DeRecProtocol::start`] with
    /// [`DeRecFlow::RecoverSecret`] for the desired `(secret_id, version)`.
    ///
    /// A report is the Helper's word, with no share behind it. Recommend
    /// recovering the newest version a majority of Helpers hold, let the
    /// owner choose, and take `restore`'s `newest_version` from versions at
    /// least two Helpers reported; see
    /// [`DeRecProtocol::restore`](crate::protocol::DeRecProtocol::restore).
    ///
    /// Reported as the response arrives, without matching it to a request
    /// this device sent: pairing it with what was asked is the application's
    /// concern.
    SecretsDiscovered {
        channel_id: ChannelId,
        /// All secrets and their stored versions the Helper holds for this channel.
        secrets: Vec<SecretVersionEntry>,
    },

    /// A Helper's share was collected for a recovery (Owner side). Nothing is
    /// reconstructed until every Helper asked has answered or the recovery
    /// times out; see [`DeRecFlow::RecoverSecret`].
    ///
    /// - `channel_id` identifies the Helper that sent this share response.
    /// - `shares_received` is the number of Helpers whose shares are collected
    ///   so far for this `(secret_id, version)` recovery context: one per
    ///   channel, not counting refused or corrupted shares.
    /// - `share_size` is the size in bytes of the share this Helper sent.
    ///
    /// No size limit applies to a recovery: a share carries the whole
    /// encrypted secret, which grows with the owner's secrets and with every
    /// Helper's communication info. `share_size` is what the application
    /// shows the owner when a share is larger than it expects — for example
    /// before asking the owner to confirm the recovered secret and
    /// [`restore`](crate::protocol::DeRecProtocol::restore) it — together with
    /// the Helpers' communication info the recovered secret carries.
    RecoveryShareReceived {
        channel_id: ChannelId,
        shares_received: usize,
        share_size: usize,
    },

    /// A Helper refused a recovery share request (Owner side): its
    /// `GetShareResponse` carried a non-OK status instead of a share — for
    /// example `UNKNOWN_SHARE_VERSION` when it holds no share for `version`.
    ///
    /// The refusal is not collected and does not count towards
    /// `shares_received`. It is still that Helper's answer: it answers the
    /// [`Self::RecoverSecretStarted`] issued for `channel_id`, and when it is
    /// the last answer due the recovery decides on the shares it holds.
    RecoveryShareRefused {
        channel_id: ChannelId,
        version: u32,
        /// The `StatusEnum` value from the Helper's response.
        status: i32,
        /// Human-readable reason from the Helper.
        memo: String,
    },

    /// A Helper answered a recovery share request with a share that cannot
    /// be part of the recovered secret (Owner side). `reason` says how it
    /// failed; see [`CorruptionReason`].
    ///
    /// The share is set aside: it is never used for reconstruction, does not
    /// count towards `shares_received`, and cannot block the recovery — the
    /// other Helpers' shares still complete it. A share that fails on its
    /// own ([`CorruptionReason::Malformed`],
    /// [`CorruptionReason::InvalidProof`]) is reported as it arrives, and
    /// counts as that Helper's answer; one in a group that reconstructs
    /// something that is not a secret ([`CorruptionReason::Forged`]) is
    /// reported with the recovery's decision, once per Helper.
    ///
    /// An honest Helper never sends a corrupted share, so the application may
    /// treat this as a sign that the Helper's device or storage is damaged or
    /// compromised — for example by offering to unpair it. A share that only
    /// disagrees with the others is never reported here; see
    /// [`Self::RecoveryDisputed`] and [`Self::RecoveryConflict`]. It also answers
    /// the [`Self::RecoverSecretStarted`] issued for `channel_id`.
    RecoveryShareCorrupted {
        channel_id: ChannelId,
        version: u32,
        reason: CorruptionReason,
    },

    /// Recovery completed — the reconstructed
    /// [`crate::protocol::types::Secret`] is returned exactly once.
    ///
    /// The variant mirrors [`Self::ReplicaSecretReceived`]: the
    /// inner `secret` carries the full typed snapshot
    /// — `secrets: Vec<UserSecret>` (the user-facing entries the
    /// owner originally protected) plus the roster snapshot
    /// (`helpers` and `replicas`) captured at
    /// distribution time. Apps that only care about the user-facing
    /// entries read `secret.secrets`; the roster fields are useful
    /// when the recovering owner wants to know who held the shares,
    /// re-pair with the same helpers, or sync replicas after the
    /// recovery completes.
    ///
    /// The replica group is `secret.replicas`: its `members` (each with
    /// `replica_id`, `role` and `transports`, the lost device among them) and
    /// the group `channel_id`. A group with members other than the lost
    /// device is what the application checks before calling `restore`: if
    /// any of them is still live, offer to join the group rather than
    /// restore. See [`crate::protocol::DeRecProtocol::restore`] for why.
    ///
    /// The library decodes the two-layer (`DeRecSecret` → `Secret`)
    /// wrapping internally; a group whose bytes do not decode is not a
    /// secret, and never surfaces here with bogus contents.
    ///
    /// Pass `secret` to [`crate::protocol::DeRecProtocol::restore`] on the same
    /// protocol instance that ran recovery — it holds the recovery-mode
    /// channels `restore` unpairs — to commit canonical helper / replica
    /// state and wipe those throwaway channels.
    SecretRecovered { secret: Secret },

    /// A recovery reconstructed two or more different secrets for `version`
    /// (Owner side), so it cannot tell which is the owner's.
    ///
    /// Each candidate is a complete, self-consistent secret, rebuilt from the
    /// shares of the Helpers it names. Fewer than the threshold of colluding
    /// Helpers can forge one, so the library never picks: the application has
    /// to involve the owner — for example by showing what each candidate
    /// holds and who backs it — and pass the one the owner confirms to
    /// [`crate::protocol::DeRecProtocol::restore`], exactly as it would the `secret` of
    /// [`Self::SecretRecovered`]. The Helpers backing a rejected candidate are
    /// suspect.
    ///
    /// `disputed_by` names the Helpers holding valid shares of yet another
    /// split that does not reconstruct, so no Helper's answer goes unshown.
    ///
    /// The recovery is closed when this is emitted.
    RecoveryConflict {
        version: u32,
        candidates: Vec<RecoveryCandidate>,
        disputed_by: Vec<RecoveryHelper>,
    },

    /// A recovery reconstructed one secret for `version`, but other Helpers
    /// hold valid shares of a different split that does not reconstruct
    /// (Owner side).
    ///
    /// `secret` is complete and self-consistent, rebuilt from the shares of
    /// `supported_by`. The shares of `disputed_by` each pass their own proof
    /// but belong to another split at the same version, which an honest
    /// sharing never produces. Either side can be the owner's: colluding
    /// Helpers can forge a complete split, and the honest Helpers may be too
    /// few to reconstruct theirs. The library never picks: the application
    /// has to involve the owner — for example by showing what `secret`
    /// holds and who stands on each side — and pass `secret` to
    /// [`crate::protocol::DeRecProtocol::restore`] only once the owner confirms it.
    ///
    /// The recovery is closed when this is emitted.
    RecoveryDisputed {
        version: u32,
        secret: Secret,
        supported_by: Vec<RecoveryHelper>,
        disputed_by: Vec<RecoveryHelper>,
    },

    /// A recovery of `(secret_id, version)` closed without reconstructing a
    /// secret (Owner side): every Helper asked has answered, or the rest
    /// timed out, and no collected shares reconstruct.
    ///
    /// `secret_id` and `version` name the recovery that closed, as passed to
    /// [`DeRecFlow::RecoverSecret`]; recoveries of several secrets can be
    /// open at once. `shares_received` is the number of Helpers whose shares
    /// were collected. The recovery is closed; run
    /// [`DeRecFlow::RecoverSecret`] again to retry, for example once more
    /// Helpers are reachable.
    RecoveryIncomplete {
        secret_id: u64,
        version: u32,
        shares_received: usize,
    },

    /// An incoming request requires application confirmation before the library responds.
    ///
    /// Emitted by [`crate::protocol::DeRecProtocol::process`] for every incoming request
    /// that is **not** opted into auto-accept by [`AutoAcceptPolicy`].
    /// The application must call [`crate::protocol::DeRecProtocol::accept`] or
    /// [`crate::protocol::DeRecProtocol::reject`] to complete the flow.
    ActionRequired {
        channel_id: ChannelId,
        action: PendingAction,
    },

    /// The library auto-accepted an incoming request because the
    /// configured [`AutoAcceptPolicy`] opted in to its flow.
    ///
    /// Emitted by [`crate::protocol::DeRecProtocol::process`] **in place of**
    /// [`Self::ActionRequired`] for the auto-accepted flow, followed
    /// (in the same event vec) by the same flow events a manual
    /// `accept(action)` would have produced (e.g. `ShareStored`,
    /// `PairingCompleted`, `Unpaired`). Applications use this event
    /// for observability / audit logging — no further action is
    /// required from the caller.
    AutoAccepted {
        channel_id: ChannelId,
        /// The action's discriminant. The original
        /// [`PendingAction`] payload is consumed by the internal
        /// `accept` and is not surfaced here; routing on the kind is
        /// enough for observability since the flow-completion events
        /// that follow carry the per-flow details.
        action_kind: PendingActionKind,
    },

    /// A request that arrived on an authenticated channel failed while it was
    /// being handled.
    ///
    /// Every such request is owed exactly one response. When the library sent
    /// it, `responded` is `true` and `action` is `None`. Otherwise `responded`
    /// is `false` and `action` holds a [`Action::RespondToFailure`];
    /// pass it to [`crate::protocol::DeRecProtocol::reject`] to send the response.
    ///
    /// `action` is also `None`, with `responded` `false`, when no token could
    /// ever be answered:
    ///
    /// - a request on a replica group channel that names no member and
    ///   carries no `reply_to`, such as a body that could not be decoded. No
    ///   reply target can exist for it, and nothing is sent in either
    ///   `auto_respond_on_failure` mode;
    /// - with `auto_respond_on_failure` off, a replica copy that hands this
    ///   device the group key and fails before the copy is applied. The
    ///   response is owed on the group channel, whose key is not stored yet.
    ///
    /// Reported instead of an error from [`crate::protocol::DeRecProtocol::process`] or
    /// [`crate::protocol::DeRecProtocol::accept`], so the other events of the same call
    /// are kept.
    RequestFailed {
        /// The channel the request arrived on.
        channel_id: ChannelId,
        /// The type of the request that failed. [`PendingActionKind::Failed`]
        /// for a body that could not be decoded or a request the channel
        /// cannot carry.
        action_kind: PendingActionKind,
        /// `true` when the response was handed to the transport.
        responded: bool,
        /// The `StatusEnum` value that was sent, or that would have been
        /// sent.
        status: i32,
        /// The memo sent with `status`, or that would have been: wire-safe,
        /// never the local error text. Passing `status` and `memo` to
        /// [`crate::protocol::DeRecProtocol::reject`] with `action` sends the response
        /// `auto_respond_on_failure` would have sent.
        memo: String,
        /// The error's code name, as the SDKs surface it.
        error_code: String,
        /// Local description of the failure. Never sent to the peer.
        message: String,
        /// The token that answers the request, present only when
        /// `responded` is `false` and a reply target can exist.
        action: Option<PendingAction>,
    },

    /// The peer answered a message from this device with an
    /// `ErrorResponseMessage`: it could not process it, typically because
    /// the body could not be decoded (`FORMAT_ERROR`).
    ///
    /// Reported only once the message passes the envelope timestamp binding,
    /// like any other body. It is never answered, in either
    /// `auto_respond_on_failure` mode, so two peers cannot trade them.
    ///
    /// Reported as the response arrives, without matching it to a request
    /// this device sent: pairing it with what was asked is the application's
    /// concern.
    ErrorResponseReceived {
        channel_id: ChannelId,
        /// The `StatusEnum` value from the peer's response.
        status: i32,
        /// Human-readable reason from the peer.
        memo: String,
    },

    /// The local channel state for `channel_id` has been dropped as the
    /// result of an unpair flow.
    ///
    /// Surfaces on **both** sides of the flow:
    ///
    /// - Initiator: emitted when (a) `UnpairAck::NotRequired` and the request
    ///   has just been sent, (b) `UnpairAck::Required` and the peer
    ///   acknowledged with `Ok`, (c) `UnpairAck::Required` and the
    ///   configured timeout elapsed without a response, or (d) the peer
    ///   refused the unpair of a recovery channel torn down by
    ///   [`crate::protocol::DeRecProtocol::restore`], right after
    ///   [`Self::UnpairRejected`]. Only case (b) is `acknowledged`.
    /// - Responder: emitted by [`crate::protocol::DeRecProtocol::accept`] once
    ///   it has answered `Ok` and removed the channel/share/secret state for
    ///   the requesting peer, so always `acknowledged`. The answer goes out
    ///   before the removal; a removal that fails is reported right after,
    ///   as a [`Self::RequestFailed`] with `responded: true`, and processing
    ///   the same request again finishes it.
    Unpaired {
        channel_id: ChannelId,
        /// Whether both sides agreed to the unpair: the peer answered `Ok`
        /// on the initiator, or this device answered `Ok` on the responder.
        /// `false` when no acknowledgement was asked for, when it timed out,
        /// or when the peer refused a restore's teardown.
        ///
        /// On the initiator, `true` is the peer's word that it deleted the
        /// channel's state, not a proof: a remote deletion cannot be
        /// verified. The channel is dropped locally either way, and the
        /// sharing round that follows an unpair leaves any share the peer
        /// kept on a version the other helpers no longer hold.
        acknowledged: bool,
    },

    /// The peer answered an outbound unpair request with a non-`Ok` status.
    ///
    /// The initiator's local state is **not** dropped, and the channel is
    /// `Paired` again — the application decides what to do (retry, escalate,
    /// or force-delete locally).
    ///
    /// The one exception is a recovery channel torn down by
    /// [`crate::protocol::DeRecProtocol::restore`]: its local state is dropped all the
    /// same, and [`Self::Unpaired`] follows for the channel. The refusal is
    /// reported so the application can tell the user the Helper did not
    /// confirm.
    UnpairRejected {
        channel_id: ChannelId,
        /// The `StatusEnum` value from the peer's response.
        status: i32,
        /// Human-readable reason from the peer.
        memo: String,
    },

    /// The contact creator answered our `PrePairRequest` with a non-`Ok`
    /// status (scanner side, `HashedKeys` flow).
    ///
    /// The scanner cannot proceed to a normal `PairRequest` because the
    /// public keys were never published. Distinct from
    /// [`crate::PairingError::PrePairHashMismatch`],
    /// which fires when keys *were* published but failed the binding-hash
    /// check — a cryptographic failure surfaced as `Err`, not an event.
    PrePairRejected {
        channel_id: ChannelId,
        /// The `StatusEnum` value from the contact creator's response.
        status: i32,
        /// Human-readable reason from the contact creator.
        memo: String,
    },

    /// This device refused an inbound `PairRequest` under a protocol rule,
    /// whatever the [`AutoAcceptPolicy`] or the `auto_respond_on_failure`
    /// setting, and sent the requester a `PairResponse` carrying `status`
    /// and `memo`. No channel was created.
    ///
    /// The rules are a parameter range that does not overlap this device's
    /// (`INCOMPATIBLE_PARAMETER_RANGE`), a replica id already held by a
    /// member of the group (`REPLICA_ID_CONFLICT`), a peer minimum protocol
    /// version above this device's or a protocol major version this device
    /// does not accept (`INCOMPATIBLE_PROTOCOL_VERSION`), and a peer that
    /// cannot follow the key rotation this device requires
    /// (`INCOMPATIBLE_KEY_ROTATION`). The protocol-version refusal also
    /// refuses a `PrePairRequest`, answered with a `PrePairResponse`. The
    /// refusal is the result of [`crate::protocol::DeRecProtocol::process`], not an error; a refusal
    /// that could not be sent fails `process` instead.
    ///
    /// The contact stays open: another request on it, such as the intended
    /// peer's, is still read. It closes when a pairing on it completes, when
    /// the application rejects a request on it, or when it outlives
    /// [`Timeouts::pairing`](crate::protocol::types::Timeouts::pairing).
    ///
    /// `memo` is what the requester reads, written from its side. The local
    /// reason is carried by `error_code` and `message`, in the same shape as
    /// [`Self::RequestFailed`], so the application can log or render it.
    PairingRefused {
        channel_id: ChannelId,
        /// The `StatusEnum` value sent to the requester.
        status: i32,
        /// Human-readable reason sent to the requester.
        memo: String,
        /// The refusal's error code name, as the SDKs surface it:
        /// `incompatible_parameter_range`, `replica_id_conflict`,
        /// `incompatible_protocol_version` or `incompatible_key_rotation`.
        error_code: String,
        /// Local description of the refusal. Never sent to the peer.
        message: String,
    },

    /// The stored [`crate::protocol::types::HelperChannel`] for `channel_id` has been updated
    /// with new communication info and/or transport endpoint.
    ///
    /// Surfaces on **both** sides of the flow:
    ///
    /// - Responder: emitted by [`crate::protocol::DeRecProtocol::accept`] after the
    ///   update has been persisted to the local channel store.
    /// - Initiator: emitted by [`crate::protocol::DeRecProtocol::process`] when the
    ///   peer's `Ok` response arrives.
    ///
    /// The new `communication_info` / endpoint values are
    /// already on the local
    /// [`crate::protocol::types::HelperChannel`] by the time the event fires;
    /// applications that care about the post-update state read it from
    /// the channel store directly.
    ///
    /// On the initiator it is reported as the response arrives, without
    /// matching it to a request this device sent: pairing it with what was
    /// asked is the application's concern.
    ChannelInfoUpdated { channel_id: ChannelId },

    /// The peer answered an outbound `UpdateChannelInfo` request with a
    /// non-`Ok` status. The peer's stored state is unchanged. The initiator's
    /// own state is also unaffected.
    ///
    /// Reported as the response arrives, without matching it to a request
    /// this device sent: pairing it with what was asked is the application's
    /// concern.
    ChannelInfoUpdateRejected {
        channel_id: ChannelId,
        /// The `StatusEnum` value from the peer's response.
        status: i32,
        /// Human-readable reason from the peer.
        memo: String,
    },

    /// Well-formed message with no actionable effect (e.g. an ACK).
    NoOp,

    /// An inbound message was dropped without being acted on: no store was
    /// written and nothing was sent back. `reason` says why and whether it
    /// can succeed later.
    ///
    /// `PendingVerification` is the case an application should surface. It
    /// means the peer sent something before this device confirmed the
    /// channel's fingerprint, and it is typically a replica source pushing
    /// its first copy while the destination is still showing the code.
    /// Confirming does not replay the message. Once
    /// [`crate::protocol::DeRecProtocol::verify_fingerprint`] succeeds, a replica
    /// destination starts [`DeRecFlow::ReplicaDiscovery`] to pull the copy
    /// from the source itself.
    MessageIgnored {
        /// The channel the message arrived on.
        channel_id: ChannelId,
        reason: IgnoreReason,
        /// The envelope's trace id, so the drop can be matched to the
        /// peer's `*Started` event for the same round. `0` when the sender
        /// set none.
        trace_id: u64,
    },

    /// [`crate::protocol::DeRecProtocol::restore`] wrote no channel for one entry of
    /// the recovered roster. Every other entry and the user-secret snapshot
    /// were restored as usual; `reason` says why this one was not.
    ///
    /// Nothing is stored for the peer, so this device cannot reach it. The
    /// peer itself is untouched: a helper still holds its share, and pairing
    /// with it again is what makes it reachable from this device.
    PeerNotRestored {
        /// The helper's channel, or the replica group's channel when the
        /// entry is a group member.
        channel_id: ChannelId,
        /// The member's `replica_id` when the entry is a replica group
        /// member; `None` for a helper.
        replica_id: Option<u64>,
        reason: NotRestoredReason,
    },

    /// A peer's envelope carried a protocol version above the one stored for
    /// it, and the stored version was raised to `to`. Emitted after the
    /// message that showed it was handled, ahead of that message's own
    /// events.
    ///
    /// Any message that passed every check (decrypted, authenticated, right
    /// channel and member) raises the version, even when its handling then
    /// failed and a request was answered as [`Self::RequestFailed`]. A
    /// message refused at the checks, or a response that fails
    /// [`crate::protocol::DeRecProtocol::process`], raises nothing.
    ///
    /// The stored version is what the peer advertised at pairing, or `0.0`
    /// when it advertised none. It only rises: a lower version than the one
    /// stored changes nothing and raises no event.
    ///
    /// On a helper, the owner's record is shared by every device of the
    /// owner's replica group, since they all use the same helper channel, so
    /// it holds the highest version any of them has sent, not the version of
    /// one device.
    PeerVersionChanged {
        /// The channel the message arrived on: the helper's channel, the
        /// replica group's channel for a group member, or the handover
        /// channel for a member still speaking there.
        channel_id: ChannelId,
        /// The member's `replica_id` when the peer is a replica group
        /// member; `None` for a helper.
        replica_id: Option<u64>,
        /// The version stored before, `0.0` when none was stored.
        from: ProtocolVersion,
        /// The version now stored.
        to: ProtocolVersion,
    },

    /// A pairing flow was initiated for `channel_id` with the local
    /// role `kind`. Emitted synchronously from
    /// [`crate::protocol::DeRecProtocol::start`] when the `PairRequest` (or
    /// `PrePairRequest` for `HashedKeys` / `NoKeys` modes) was
    /// dispatched successfully. Followed by
    /// [`Self::PairingCompleted`] (or a failure variant) once the peer
    /// responds. On a local send failure, `start` returns `Err` instead
    /// — no `PairingStarted` is emitted.
    PairingStarted {
        channel_id: ChannelId,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,

        /// The local party's role in the pairing (same value that will
        /// appear on [`Self::PairingCompleted::kind`]; the channel record
        /// persists its inverse as
        /// [`crate::protocol::types::HelperChannel::peer_role`]).
        kind: SenderKind,
    },

    /// A discovery request was dispatched to `channel_id`. Emitted per
    /// targeted channel by [`crate::protocol::DeRecProtocol::start`]. Followed by
    /// [`Self::SecretsDiscovered`] once the helper responds.
    DiscoveryStarted {
        channel_id: ChannelId,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,
    },

    /// A discovery request could not be dispatched to `channel_id`.
    /// Emitted per targeted channel by [`crate::protocol::DeRecProtocol::start`]
    /// when the outbound send (or per-channel preparation) failed. The
    /// remaining channels in the same fan-out are unaffected.
    DiscoveryFailed {
        channel_id: ChannelId,
        error: String,
    },

    /// A share-storage request was dispatched to `channel_id` for
    /// `version`. Emitted **per targeted helper** by
    /// [`crate::protocol::DeRecProtocol::start`]. Followed by [`Self::ShareStored`] /
    /// [`Self::ShareConfirmed`] / [`Self::ShareRejected`] as the peer
    /// responds; the helper leg finishes with [`Self::SharingComplete`].
    ///
    /// The replica leg is **not** reported here. This event is keyed by
    /// channel, and every member of a group shares one — emitting per member
    /// would yield indistinguishable duplicates. Members report through
    /// [`Self::ReplicaSyncFailed`] at dispatch and
    /// [`Self::ReplicaSyncComplete`] at the end, both keyed by `replica_id`.
    ProtectSecretStarted {
        channel_id: ChannelId,
        version: u32,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,
        /// The number of subshares sent to `channel_id` this round, which is
        /// also the weight now stored for it: its entry in
        /// [`DeRecFlow::ProtectSecret`]'s `weights`, `1` for a Helper the map
        /// does not name, or the stored weight on a publish the library
        /// starts on its own.
        weight: u32,
    },

    /// A share-storage request could not be dispatched to `channel_id`
    /// for `version`. Remaining fan-out targets are unaffected.
    ProtectSecretFailed {
        channel_id: ChannelId,
        version: u32,
        error: String,
        /// The number of subshares that were meant for `channel_id` this
        /// round, with the same meaning as on [`Self::ProtectSecretStarted`].
        weight: u32,
    },

    /// A verify-share challenge was dispatched to `channel_id` for
    /// `version`. Followed by [`Self::ShareVerified`],
    /// [`Self::ShareVerifyInvalid`] or [`Self::ShareVerifyRejected`] once the
    /// helper responds, or by [`Self::VerifySharesFailed`] with
    /// [`VerifyFailureReason::NoProof`] if the proof is removed first.
    VerifySharesStarted {
        channel_id: ChannelId,
        version: u32,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,
    },

    /// No verdict could be reached for `channel_id` at `version` because of
    /// a condition on this device; `reason` says which. Remaining fan-out
    /// targets are unaffected.
    VerifySharesFailed {
        channel_id: ChannelId,
        version: u32,
        reason: VerifyFailureReason,
        error: String,
    },

    /// A recovery share request was dispatched to `channel_id` for
    /// `version`. Answered by [`Self::RecoveryShareReceived`] /
    /// [`Self::RecoveryShareRefused`] / [`Self::RecoveryShareCorrupted`], or
    /// by [`Self::RecoverSecretFailed`] with
    /// [`RecoverFailureReason::TimedOut`] when the Helper stays silent; see [`DeRecFlow::RecoverSecret`].
    RecoverSecretStarted {
        channel_id: ChannelId,
        version: u32,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,
    },

    /// A recovery share request could not be dispatched to `channel_id`
    /// for `version`, or the Helper did not answer it within
    /// [`Timeouts::get_share_response`](crate::protocol::types::Timeouts::get_share_response).
    ///
    /// `reason` is [`RecoverFailureReason::TimedOut`] for a Helper that did
    /// not answer in time, reported by [`crate::protocol::DeRecProtocol::tick`];
    /// otherwise the request was never sent.
    RecoverSecretFailed {
        channel_id: ChannelId,
        version: u32,
        /// Why the Helper will not contribute a share.
        reason: RecoverFailureReason,
        /// The failure, rendered for display.
        error: String,
    },

    /// An unpair request could not be dispatched to `channel_id`.
    ///
    /// Emitted by [`crate::protocol::DeRecProtocol::restore`] when tearing down the
    /// ephemeral recovery channels. A helper gone away is the expected
    /// condition during recovery and the restore has already committed, so
    /// the peer's reachability is not load-bearing: local state is dropped
    /// anyway and a [`Self::Unpaired`] for the same channel follows. The
    /// pair reports "the channel is gone locally, but the peer was not
    /// told" — the application may notify it out-of-band. Also emitted when
    /// the request went out but its pending entry could not be saved; the
    /// channel is dropped at once, and `Unpaired` follows as well.
    ///
    /// When dropping the channels' local state fails, `UnpairFailed` is
    /// emitted for each of them with no `Unpaired`: those channels stay,
    /// and the application can unpair them one by one.
    UnpairFailed {
        channel_id: ChannelId,
        error: String,
    },

    /// An unpair request was dispatched to `channel_id`, by
    /// `start(Unpair)` or by `restore` for each recovery channel. Under
    /// [`UnpairAck::Required`] the channel is now
    /// [`ChannelStatus::Unpairing`](crate::protocol::types::ChannelStatus::Unpairing),
    /// and [`Self::Unpaired`] follows once the peer acknowledges or the
    /// acknowledgement window elapses, or [`Self::UnpairRejected`] if the
    /// peer refuses (for a recovery channel torn down by `restore`,
    /// `UnpairRejected` and then `Unpaired`). Under
    /// [`UnpairAck::NotRequired`], `Unpaired` follows in the same event vec.
    UnpairStarted {
        channel_id: ChannelId,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,
    },

    /// An update-channel-info request was dispatched to `channel_id`.
    /// Followed by [`Self::ChannelInfoUpdated`] once the peer responds.
    UpdateChannelInfoStarted {
        channel_id: ChannelId,
        /// Correlates this request with the response it will draw, and with
        /// every other request this same [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
        /// call dispatched. One token is drawn per round, so a fan-out shares
        /// it across all of its targets.
        trace_id: u64,
    },

    /// An update-channel-info request could not be dispatched to
    /// `channel_id`.
    UpdateChannelInfoFailed {
        channel_id: ChannelId,
        error: String,
    },
}
