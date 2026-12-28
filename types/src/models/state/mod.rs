// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The orchestrator's in-flight state a state store holds.

use super::{ChannelId, ReplicaId};
use derec_proto::GetShareResponseMessage;
use derec_proto::VerifyShareRequestMessage;
use std::collections::{HashMap, HashSet};

#[cfg(feature = "serde")]
mod record;
#[cfg(test)]
mod tests;

#[cfg(feature = "serde")]
pub use record::{ReplicaDiscoveryReport, StateItemRecord, StateKeyRecord};

/// Tag identifying which kind of in-flight orchestrator state an entry in
/// [`DeRecStateStore`](crate::traits::DeRecStateStore) holds. Used by
/// [`DeRecStateStore::load_all`](crate::traits::DeRecStateStore::load_all) to filter by category.
///
/// # Discriminant stability
///
/// The same guarantee as [`SecretKind`](super::SecretKind): these values are stable, safe to
/// persist, and new variants are appended rather than inserted. A durable
/// state store needs a column to filter `load_all` by, and this is it.
///
/// The values are written out explicitly for that reason. Left implicit they
/// would still *have* numbers — ones every reader would have to count out by
/// hand, and that a reordering would change without touching a single digit
/// in this file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StateKind {
    /// Outstanding [`derec_proto::VerifyShareRequestMessage`], one per
    /// channel. Load-bearing for the replay-defence binding gate.
    PendingVerification = 0,
    /// Recovery accumulator, one per `(recovered secret_id, version)`
    /// within a partition. Holds every
    /// [`derec_proto::GetShareResponseMessage`] received so far for that
    /// reconstruction target. See [`StateKey::PendingRecovery`] on why
    /// the recovered id is distinct from the partitioning one.
    PendingRecovery = 1,
    /// Outstanding unpair acknowledgement, one per channel. Carries the
    /// `started_at` unix-seconds timestamp so the orchestrator can time
    /// out unresponsive peers.
    PendingUnpair = 2,
    /// Sharing round, one row per version. Several can be open at once:
    /// publishes are started by the pair-completion hook and by the promotion
    /// inside `verify_fingerprint`, not only by `start(ProtectSecret)`. An
    /// open round holds the per-channel tallies (`pending` / `confirmed` /
    /// `failed`), the per-member tallies, and the `started_at` timestamp used
    /// to time out unresponsive peers. A closed round keeps its row with only
    /// its outcome (`threshold_met`), which decides the `keepVersion` of later
    /// rounds; closed rows below the newest version that met its threshold
    /// are removed.
    SharingRound = 3,
    /// Active replica catch-up. At most one entry exists per `secret_id`
    /// (a new `start(ReplicaDiscovery)` overwrites any prior one). Holds the
    /// versions members have reported so far, so the asker can pick the
    /// member holding the newest state once every peer has answered.
    PendingReplicaDiscovery = 4,
}

/// Secondary-key selector identifying a single row within a given
/// [`StateKind`] under a `secret_id`. Passed to
/// [`DeRecStateStore::load`](crate::traits::DeRecStateStore::load) and
/// [`DeRecStateStore::remove`](crate::traits::DeRecStateStore::remove).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StateKey {
    /// Row is scoped to one channel.
    PendingVerification { channel_id: ChannelId },
    /// Row is scoped to one reconstruction target.
    ///
    /// `secret_id` is the secret *being recovered*, which is not
    /// necessarily the `secret_id` naming the partition this row lives
    /// in: a recovering device runs an ephemeral instance whose own id
    /// owns the partition, while the target belongs to the wire. Keying
    /// on it lets one instance recover several secrets concurrently at
    /// the same version without their accumulators colliding.
    PendingRecovery { secret_id: u64, version: u32 },
    /// Row is scoped to one channel.
    PendingUnpair { channel_id: ChannelId },
    /// At most one row per `secret_id`. No secondary key.
    PendingReplicaDiscovery,
    /// Row is scoped to one publishing round, identified by the version it
    /// distributes.
    ///
    /// Keying on the version is load-bearing rather than cosmetic. Rounds are
    /// not started only by `start(ProtectSecret)`: the pair-completion hook
    /// and the promotion inside `verify_fingerprint` both publish, and both
    /// run while handling an *inbound* message. A single unkeyed row meant a
    /// round started that way silently replaced one already in flight, after
    /// which neither completed — responses for the replaced round arrived
    /// against state that no longer existed, and no `SharingComplete` was
    /// emitted for either. An application could not prevent this, because it
    /// cannot see the library's round state. Distinct versions now accumulate
    /// independently.
    SharingRound { version: u32 },
}

impl StateKey {
    /// The [`StateKind`] this key selects. Used by store implementations
    /// that persist rows in a `(secret_id, kind, secondary_key)` schema.
    pub fn kind(&self) -> StateKind {
        match self {
            StateKey::PendingVerification { .. } => StateKind::PendingVerification,
            StateKey::PendingRecovery { .. } => StateKind::PendingRecovery,
            StateKey::PendingUnpair { .. } => StateKind::PendingUnpair,
            StateKey::PendingReplicaDiscovery => StateKind::PendingReplicaDiscovery,
            StateKey::SharingRound { .. } => StateKind::SharingRound,
        }
    }
}

/// The payload of one row in the [`DeRecStateStore`](crate::traits::DeRecStateStore).
///
/// # Write pattern
///
/// The library treats [`DeRecStateStore::save`](crate::traits::DeRecStateStore::save) as
/// **full-replacement upsert** — there is no per-item merge or append
/// semantic at the store level. Accumulator-style state
/// ([`StateItem::PendingRecovery`] and [`StateItem::SharingRound`]) grows
/// via load-modify-save cycles from the library. Backends do not need to
/// implement any append primitive; a naive replace-on-save is correct.
#[derive(Debug, Clone)]
pub enum StateItem {
    /// The full outstanding [`derec_proto::VerifyShareRequestMessage`] the
    /// orchestrator sent for this channel. Retained so the corresponding
    /// inbound [`derec_proto::VerifyShareResponseMessage`] can be validated
    /// against the exact `(nonce, secret_id, version)` triple that was
    /// minted at request time.
    ///
    /// Overwritten in place by a subsequent `save` for the same
    /// `(secret_id, channel_id)`; the most recent challenge wins.
    PendingVerification {
        channel_id: ChannelId,
        request: VerifyShareRequestMessage,
    },

    /// Accumulator for one in-progress recovery target.
    ///
    /// The library writes this variant one share at a time as each inbound
    /// [`derec_proto::GetShareResponseMessage`] arrives. The write sequence
    /// under a single `(recovered secret_id, version)` is:
    ///
    /// 1. First response arrives. Library calls `save` with a `shares`
    ///    vector containing exactly one element.
    /// 2. Second response arrives. Library `load`s the accumulator,
    ///    appends the new share to the returned Vec, and `save`s the
    ///    grown Vec back.
    /// 3. …repeat until threshold. On threshold met, library `remove`s
    ///    the accumulator.
    ///
    /// Each entry names the channel its share arrived on, and a channel
    /// holds at most one entry: a later share from the same channel
    /// replaces the earlier one. A share that fails its own checks is never
    /// written here (see `DeRecEvent::RecoveryShareCorrupted`).
    ///
    /// Implementations MUST accept `shares` vectors of any length,
    /// including one. Every `save` replaces the stored value in place
    /// with the caller-supplied Vec; no append primitive is required.
    ///
    /// # Concurrency
    ///
    /// See [`DeRecStateStore`](crate::traits::DeRecStateStore) for the multi-instance
    /// concurrency contract. Concurrent inbound shares racing on the same
    /// accumulator will clobber each other via a naive load-modify-save;
    /// the application layer is responsible for serializing concurrent
    /// `process()` calls that touch the same `(recovered secret_id,
    /// version)` if this matters. Recoveries of *different* secrets do
    /// not contend: they occupy separate rows even at the same version.
    PendingRecovery {
        /// The secret being recovered. See
        /// [`StateKey::PendingRecovery`] — this is a wire-level id and
        /// may differ from the `secret_id` partitioning the row.
        secret_id: u64,
        version: u32,
        shares: Vec<CollectedShare>,
        /// The Helpers asked for a share that have not answered yet. The
        /// recovery decides once this is empty, or once `started_at` is
        /// older than the protocol's `get_share_response` timeout.
        pending: HashSet<ChannelId>,
        /// Unix seconds at which the share requests went out.
        started_at: u64,
    },

    /// Outstanding unpair acknowledgement window. `started_at` is the
    /// unix-seconds timestamp stamped when the request was sent; the
    /// orchestrator sweeps expired entries via
    /// [`DeRecStateStore::load_all`](crate::traits::DeRecStateStore::load_all).
    PendingUnpair {
        channel_id: ChannelId,
        started_at: u64,
        /// The channel is dropped whatever the Helper answers: a refusal is
        /// reported and the channel still goes, instead of returning to
        /// `Paired`. Set for the recovery channels a restore tears down.
        drop_on_rejection: bool,
    },

    /// Active sharing round, keyed by the version it distributes. Created by
    /// a publish — `start(ProtectSecret)`, the pair-completion hook, or the
    /// promotion inside `verify_fingerprint` — and cleared by the orchestrator
    /// once every targeted peer has responded (confirmed, rejected, or timed
    /// out). Rounds at different versions are independent and settle
    /// separately; one never displaces another.
    ///
    /// `pending` / `confirmed` / `failed` partition the round's target
    /// channels; the union is invariant across the round's lifetime.
    /// `started_at` is the unix-seconds timestamp used to time out
    /// unresponsive helpers.
    /// An in-flight replica catch-up: the versions members have reported so
    /// far, plus the asker's own, so the winner can be chosen once every peer
    /// has answered or timed out.
    PendingReplicaDiscovery {
        /// The version the asker held when the check started.
        local_version: u32,
        /// Members asked that have not yet answered.
        pending: HashSet<ReplicaId>,
        /// Versions reported so far, by member.
        reported: HashMap<ReplicaId, u32>,
        started_at: u64,
    },
    /// An in-flight publishing round. Boxed because it is by far the largest
    /// variant, and every other `StateItem` would otherwise be padded to its
    /// size.
    SharingRound(Box<SharingRoundState>),
}

/// The accounting for one publishing round, and its outcome once closed.
///
/// The two populations are tracked separately and by different keys — helpers
/// by [`ChannelId`], members by [`ReplicaId`]. A single set keyed on
/// `ChannelId` cannot express the replica leg at all: every member shares the
/// group channel, so they would collapse into one entry and the first answer
/// would settle the round for the whole group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharingRoundState {
    pub version: u32,
    /// Helpers written to that have not yet answered.
    pub pending: HashSet<ChannelId>,
    /// Helpers that confirmed storage.
    pub confirmed: HashSet<ChannelId>,
    /// Helpers that rejected or timed out.
    pub failed: HashSet<ChannelId>,
    /// Members written to that have not yet answered.
    pub pending_replicas: HashSet<ReplicaId>,
    /// Members that acknowledged.
    pub synced_replicas: HashSet<ReplicaId>,
    /// Members that refused, timed out, or could not be reached.
    pub behind_replicas: HashSet<ReplicaId>,
    pub started_at: u64,
    /// The `keepVersion` every Helper received in this round. A Helper that
    /// confirms the round has removed every version it held on that channel
    /// other than the confirmed one and this one, so the owner removes its
    /// proofs of those versions too. `None` when the round sent no share, or
    /// on a row written before the field existed; the owner then removes no
    /// proof.
    pub keep_version: Option<u32>,
    /// The threshold `t` this round split at, which `SharingComplete.threshold_met`
    /// is judged against. `None` on a round written before the threshold was
    /// recorded; the builder's threshold then applies. A round never splits
    /// below 2, so a value below 2 closes the round as not met.
    pub threshold: Option<u32>,
    /// `None` while the round is open. Once it closes, whether its confirmed
    /// Helpers held the threshold, as `SharingComplete.threshold_met`
    /// reported it. A version that fell short is never the `keepVersion` of
    /// a later round.
    pub threshold_met: Option<bool>,
}

impl StateItem {
    /// The [`StateKind`] this item is an instance of.
    pub fn kind(&self) -> StateKind {
        match self {
            StateItem::PendingVerification { .. } => StateKind::PendingVerification,
            StateItem::PendingRecovery { .. } => StateKind::PendingRecovery,
            StateItem::PendingUnpair { .. } => StateKind::PendingUnpair,
            StateItem::PendingReplicaDiscovery { .. } => StateKind::PendingReplicaDiscovery,
            StateItem::SharingRound(_) => StateKind::SharingRound,
        }
    }

    /// The [`StateKey`] identifying this item within its `(secret_id, kind)`
    /// partition. Convenience so callers don't have to hand-construct a
    /// key that matches the payload.
    pub fn key(&self) -> StateKey {
        match self {
            StateItem::PendingVerification { channel_id, .. } => StateKey::PendingVerification {
                channel_id: *channel_id,
            },
            StateItem::PendingRecovery {
                secret_id, version, ..
            } => StateKey::PendingRecovery {
                secret_id: *secret_id,
                version: *version,
            },
            StateItem::PendingUnpair { channel_id, .. } => StateKey::PendingUnpair {
                channel_id: *channel_id,
            },
            StateItem::PendingReplicaDiscovery { .. } => StateKey::PendingReplicaDiscovery,
            StateItem::SharingRound(round) => StateKey::SharingRound {
                version: round.version,
            },
        }
    }
}

/// One share collected towards a recovery, with the channel it arrived on.
///
/// The channel is what lets a share that turns out to disagree with the
/// rest be attributed to the helper that sent it.
#[derive(Debug, Clone)]
pub struct CollectedShare {
    /// The helper channel the response arrived on.
    pub channel_id: ChannelId,
    /// The helper's response, carrying its committed share.
    pub response: GetShareResponseMessage,
}
