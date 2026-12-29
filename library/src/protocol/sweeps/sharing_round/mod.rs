// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Settling sharing rounds: timing out silent participants, the tally
//! that closes a round, and the proof cleanup that keeps each stored proof
//! either confirmed or part of an open round.

use crate::Result;
use crate::protocol::events::{DeRecEvent, ReplicaSyncFailureReason, ShareRejectReason};
use crate::protocol::keychain::KeyRingChain;
use crate::protocol::types::{
    MissingPolicy, ReplicaFilter, SharingRoundState, StateItem, StateKey, StateKind,
};
use crate::protocol::{
    DeRecChannelStore, DeRecProtocol, DeRecSecretStore, DeRecShareStore, DeRecStateStore,
    DeRecTransport, DeRecUserSecretStore,
};
use crate::types::{ChannelId, ReplicaId};
use derec_proto::StatusEnum;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::extensions::secret_store::SecretStoreExt as _;
use crate::utils::now_secs;

impl<
    Ch: DeRecChannelStore,
    Sh: DeRecShareStore,
    Ss: DeRecSecretStore,
    Us: DeRecUserSecretStore,
    T: DeRecTransport,
    St: DeRecStateStore,
> DeRecProtocol<Ch, Sh, Ss, Us, St, T>
{
    /// Settle every open sharing round: time out the participants it has
    /// waited on too long, apply the answers in `events`, persist the round or
    /// report it complete, then drop the proofs no helper can answer anymore
    /// and the key pins no peer can still reply under (see `drop_pins`).
    ///
    /// Every open round is offered the same event list and takes only the
    /// entries carrying its own version. Rounds overlap whenever a publish
    /// fires from an inbound path, so settling just one of them would strand
    /// the rest. Each is keyed by its version and ages on its own clock.
    ///
    /// Timeouts are applied first, as if they had happened before `events`
    /// arrived: a helper that timed out stays failed even if its confirmation
    /// is in this batch. A member that never answered settles as behind rather
    /// than failing the round — see `ReplicaSyncComplete`. The timeout events
    /// are put at the front of `events`, ahead of what the caller had
    /// collected, and the completion summaries at the end.
    ///
    /// Each round is loaded once and written once per call, and the proofs
    /// every round gave up are dropped together after the rounds are settled,
    /// so a completing round still weighs the proofs it counts.
    ///
    /// A round's new state is written before anything acts on it: only a
    /// round whose save or removal succeeded reports its events and gives up
    /// its proofs. A round whose write fails is left as stored, to be settled
    /// again on the next call. The rounds that close in one call are removed
    /// in one write, so they close or stay open together; each open round is
    /// saved on its own.
    ///
    /// # Errors
    ///
    /// Returns the store error when the rounds cannot be loaded, or the first
    /// one when a round cannot be written; later write failures are logged.
    /// The answers in `events` were then not recorded on that round, and are
    /// recorded only if the message carrying them is processed again. The
    /// rounds that were written still report their events into `events`.
    pub(in crate::protocol) async fn update_sharing_round(
        &mut self,
        events: &mut Vec<DeRecEvent>,
    ) -> Result<()> {
        let Rounds {
            open: rounds,
            closed,
        } = self.rounds().await?;

        let passes = self.time_out_expired(rounds);

        let unanswered: Vec<(u32, HashSet<ChannelId>)> = passes
            .iter()
            .map(|(round, _)| (round.version, round.pending.clone()))
            .collect();
        let unsynced: Vec<u32> = passes
            .iter()
            .filter(|(round, _)| !round.pending_replicas.is_empty())
            .map(|(round, _)| round.version)
            .collect();
        let keeps: Vec<u32> = passes
            .iter()
            .filter_map(|(round, _)| round.keep_version)
            .collect();

        let (answered, open): (Vec<_>, Vec<_>) = passes
            .into_iter()
            .map(|(mut round, mut settled)| {
                settled.apply_answers(&mut round, events);
                (round, settled)
            })
            .partition(|(round, _)| round.pending.is_empty() && round.pending_replicas.is_empty());

        let mut written = Written::default();
        let deferred = self.complete_rounds(answered, &closed, &mut written).await;
        for (round, settled) in open.into_iter().chain(deferred) {
            let version = round.version;
            match self.save_round(round).await {
                Ok(()) => written.record(settled, Vec::new()),
                Err(error) => written.fail(&[version], error),
            }
        }

        let Written {
            mut settled,
            produced,
            first_error,
        } = written;
        let timeout_events = std::mem::take(&mut settled.timeout_events);
        self.drop_pins(
            &settled,
            &Awaited {
                unanswered: &unanswered,
                unsynced: &unsynced,
                keeps: &keeps,
            },
        )
        .await;
        self.drop_proofs(settled, &unanswered).await;

        events.splice(0..0, timeout_events);
        events.extend(produced);

        first_error.map_or(Ok(()), Err)
    }

    /// Pair every round in `rounds` with what settling it decides, after
    /// timing out every participant of a round whose window has elapsed.
    fn time_out_expired(
        &self,
        rounds: Vec<SharingRoundState>,
    ) -> Vec<(SharingRoundState, Settled)> {
        let now = now_secs();
        let window = self.timeouts.sharing_round.as_secs();
        rounds
            .into_iter()
            .map(|mut round| {
                let mut settled = Settled::default();
                if now.saturating_sub(round.started_at) > window {
                    let (timed_out, events) = time_out(&mut round);
                    settled.timeout_events = events;
                    settled.failed = timed_out
                        .into_iter()
                        .map(|channel_id| (channel_id, round.version))
                        .collect();
                }
                (round, settled)
            })
            .collect()
    }

    /// Close the rounds in `answered`, every participant of which has
    /// answered, and record what they report in `written`.
    ///
    /// Each closed round emits [`DeRecEvent::SharingComplete`], then
    /// [`DeRecEvent::ReplicaSyncComplete`] when it had a replica leg —
    /// different success rule, different key, so a helpers-only publish stays
    /// silent there. Rounds are reported in version order.
    ///
    /// The rounds close together: one read of the confirmed helpers' weights
    /// and one write that keeps only each round's outcome. When the weights
    /// cannot be read, no round closes: all of them are returned, to be saved
    /// as they stand and completed on a later call, so `threshold_met` is
    /// never guessed. Once the outcomes are written, closed rows below the
    /// newest version that met its threshold are dropped (see
    /// `drop_superseded`): no later `keepVersion` can name them.
    async fn complete_rounds(
        &mut self,
        mut answered: Vec<(SharingRoundState, Settled)>,
        closed: &[ClosedRound],
        written: &mut Written,
    ) -> Vec<(SharingRoundState, Settled)> {
        if answered.is_empty() {
            return answered;
        }
        answered.sort_unstable_by_key(|(round, _)| round.version);
        let versions: Vec<u32> = answered.iter().map(|(round, _)| round.version).collect();

        let rounds: Vec<&SharingRoundState> = answered.iter().map(|(round, _)| round).collect();
        let thresholds_met = match self.thresholds_met(&rounds).await {
            Ok(met) => met,
            Err(_error) => {
                #[cfg(feature = "logging")]
                tracing::warn!(
                    versions = ?versions,
                    error = %_error,
                    "sharing rounds could not complete; they are kept and completed later"
                );
                return answered;
            }
        };

        let outcomes: Vec<StateItem> = answered
            .iter()
            .zip(&thresholds_met)
            .map(|((round, _), &threshold_met)| {
                StateItem::SharingRound(Box::new(SharingRoundState {
                    version: round.version,
                    pending: HashSet::new(),
                    confirmed: HashSet::new(),
                    failed: HashSet::new(),
                    pending_replicas: HashSet::new(),
                    synced_replicas: HashSet::new(),
                    behind_replicas: HashSet::new(),
                    started_at: round.started_at,
                    keep_version: None,
                    threshold: round.threshold,
                    threshold_met: Some(threshold_met),
                }))
            })
            .collect();
        if let Err(error) = self.state_store.save_many(self.secret_id, outcomes).await {
            written.fail(&versions, error.into());
            return Vec::new();
        }

        let mut outcomes: Vec<ClosedRound> = closed.to_vec();
        outcomes.extend(
            versions
                .iter()
                .zip(&thresholds_met)
                .map(|(&version, &threshold_met)| ClosedRound {
                    version,
                    threshold_met,
                }),
        );
        self.drop_superseded(&outcomes).await;

        for ((round, mut settled), threshold_met) in answered.into_iter().zip(thresholds_met) {
            if !round.synced_replicas.is_empty() && round.behind_replicas.is_empty() {
                settled.synced.push(round.version);
            }
            if !round.synced_replicas.is_empty() || !round.behind_replicas.is_empty() {
                settled.closed.push(round.version);
            }
            let mut events = vec![DeRecEvent::SharingComplete {
                version: round.version,
                confirmed_count: round.confirmed.len(),
                failed_count: round.failed.len(),
                threshold_met,
            }];
            events.extend(replica_summary(&round));

            #[cfg(feature = "logging")]
            tracing::info!(
                version = round.version,
                confirmed_count = round.confirmed.len(),
                failed_count = round.failed.len(),
                threshold_met,
                "sharing round complete"
            );

            written.record(settled, events);
        }
        Vec::new()
    }

    /// Whether the confirmed helpers of each of `rounds` hold at least its
    /// threshold of subshares between them, in order.
    ///
    /// A round is judged against the threshold it recorded. A round with none
    /// (written before 0.0.9) is judged against the builder's. A recorded
    /// threshold below 2 is never written by a round, which refuses to split
    /// below 2, so such a round is not met: its version must not become the
    /// `keepVersion` that lets the helpers drop older shares.
    async fn thresholds_met(&self, rounds: &[&SharingRoundState]) -> Result<Vec<bool>> {
        let weights = self.tracked_weights(rounds).await?;
        Ok(rounds
            .iter()
            .map(|round| {
                let confirmed_weight: u64 = round
                    .confirmed
                    .iter()
                    .map(|&channel_id| {
                        weights
                            .get(&(channel_id, round.version))
                            .copied()
                            .unwrap_or(1)
                    })
                    .sum();
                match round.threshold {
                    Some(threshold) if threshold < 2 => {
                        #[cfg(feature = "logging")]
                        tracing::warn!(
                            version = round.version,
                            threshold,
                            "stored sharing round threshold is below 2; the round is not met"
                        );
                        false
                    }
                    Some(threshold) => confirmed_weight >= u64::from(threshold),
                    None => confirmed_weight >= self.threshold as u64,
                }
            })
            .collect())
    }

    /// Persist an open round.
    async fn save_round(&mut self, round: SharingRoundState) -> Result<()> {
        self.state_store
            .save(self.secret_id, StateItem::SharingRound(Box::new(round)))
            .await?;

        Ok(())
    }

    /// Every sharing round row, split into the open rounds and the closed
    /// ones.
    async fn rounds(&self) -> Result<Rounds> {
        let items = self
            .state_store
            .load_all(self.secret_id, StateKind::SharingRound)
            .await?;

        let mut rounds = Rounds::default();
        for item in items {
            let StateItem::SharingRound(round) = item else {
                continue;
            };
            match round.threshold_met {
                None => rounds.open.push(*round),
                Some(threshold_met) => rounds.closed.push(ClosedRound {
                    version: round.version,
                    threshold_met,
                }),
            }
        }
        Ok(rounds)
    }

    /// Drop the closed rows of `outcomes` below the newest version that met
    /// its threshold. The walk that chooses a `keepVersion` stops at that
    /// version, so nothing below it is ever read again. A failure leaves the
    /// rows for the next round that closes to drop.
    async fn drop_superseded(&mut self, outcomes: &[ClosedRound]) {
        let Some(newest_met) = outcomes
            .iter()
            .filter(|round| round.threshold_met)
            .map(|round| round.version)
            .max()
        else {
            return;
        };
        let keys: Vec<StateKey> = outcomes
            .iter()
            .filter(|round| round.version < newest_met)
            .map(|round| StateKey::SharingRound {
                version: round.version,
            })
            .collect();
        if keys.is_empty() {
            return;
        }
        if let Err(_error) = self.state_store.remove_many(self.secret_id, &keys).await {
            #[cfg(feature = "logging")]
            tracing::warn!(
                error = %_error,
                "superseded sharing rounds could not be dropped; a later round retries"
            );
        }
    }

    /// Drop, in one call, the owner's proofs the helpers in `settled` can no
    /// longer answer for.
    ///
    /// Keeps the invariant in
    /// [`dispatch_share_to_helper`](crate::protocol::handlers::sharing): a
    /// stored proof is either confirmed by its helper or belongs to a round
    /// that is still open. Two kinds of proof break it:
    ///
    /// - A failed helper's proof for the round it failed — by an inbound
    ///   rejection of any status, or by timing out — can never be confirmed.
    ///   Replica legs of a round have no proof and are never recorded here.
    /// - A confirming helper's proofs for the versions it removed under the
    ///   round's `keepVersion`; see [`pruned_versions`].
    ///
    /// A store error is logged and swallowed: a cleanup failure must not fail
    /// the sweep that found it. Every proof then stays in the store, and a
    /// straggler is removed the next time its channel fails or confirms a
    /// round.
    async fn drop_proofs(&mut self, settled: Settled, unanswered: &[(u32, HashSet<ChannelId>)]) {
        let mut drops: BTreeMap<ChannelId, BTreeSet<u32>> = BTreeMap::new();
        for &(channel_id, version) in &settled.failed {
            drops.entry(channel_id).or_default().insert(version);
        }

        let stored = self.stored_versions(&settled.confirmed, &drops).await;

        for confirmation in &settled.confirmed {
            let Some(stored) = stored.get(&confirmation.channel_id) else {
                continue;
            };
            let pruned = pruned_versions(confirmation, stored, unanswered);

            drops
                .entry(confirmation.channel_id)
                .or_default()
                .extend(pruned);
        }

        let entries: Vec<(ChannelId, Vec<u32>)> = drops
            .into_iter()
            .filter(|(_, versions)| !versions.is_empty())
            .map(|(channel_id, versions)| (channel_id, versions.into_iter().collect()))
            .collect();

        if entries.is_empty() {
            return;
        }

        if let Err(_error) = self
            .share_store
            .remove_versions_many(self.secret_id, &entries)
            .await
        {
            #[cfg(feature = "logging")]
            tracing::warn!(
                error = %_error,
                "settled-round proof cleanup failed; proofs left in store"
            );
        } else {
            #[cfg(feature = "logging")]
            tracing::debug!(removed = ?entries, "settled-round proofs removed");
        }
    }

    /// Drop the pins, and the keys only they named, that the rounds settled
    /// in `settled` show no peer can still reply under. The owner's old keys
    /// serve only answers still in flight: a restore takes each channel's key
    /// from the published secret, not from these pins.
    ///
    /// - A helper that confirms version `v` sent with `keepVersion` `k` has
    ///   removed every other version it held on the channel but `k`, so the
    ///   pins of versions older than `v` other than `k` go. A version whose
    ///   round still waits on that helper keeps its pin: it may reach the
    ///   helper after `v` and be stored. A confirmation with no recorded
    ///   `keepVersion` drops nothing.
    /// - A helper that fails version `v`, by rejecting it or by timing out,
    ///   is no longer awaited for it: a late answer is ignored by the closed
    ///   round. The pins of `v` and of older versions go, except the newest
    ///   one below `v`, which keeps a key the helper may still answer under;
    ///   a version whose round still waits on that helper; and a version a
    ///   round settled in this pass sends as its `keepVersion`. A helper that
    ///   receives requests but never answers therefore leaves at most one pin
    ///   behind, however many rounds it misses. A helper whose request could
    ///   not be sent, reported as `ProtectSecretFailed`, is not awaited and
    ///   never fails a round, so it keeps one pin per such round until it is
    ///   unpaired.
    /// - A round every member acknowledged has moved every member to its
    ///   epoch, so the group channel's pins of older versions go, except a
    ///   version whose round still waits on a member.
    /// - A round that closes with a member behind keeps, on the group
    ///   channel, the oldest pin, the pins of its own and newer versions, and
    ///   those of versions still waiting on a member; the pins in between go.
    ///   The source does not record which version each member last
    ///   acknowledged. Once a round every member acknowledged has closed, the
    ///   oldest pin is that round's version, which every member reached, so a
    ///   member that fell behind since still reaches the source under its own
    ///   epoch, derived from that key within the forward-jump limit. A member
    ///   that stays behind therefore leaves a bounded number of pins.
    ///
    /// A store error is logged and swallowed: a pin left behind only keeps a
    /// key longer, and a later settlement drops it.
    async fn drop_pins(&mut self, settled: &Settled, awaited: &Awaited<'_>) {
        let mut rules: BTreeMap<ChannelId, Vec<PinRule>> = BTreeMap::new();
        for confirmation in &settled.confirmed {
            if let Some(keep_version) = confirmation.keep_version {
                rules
                    .entry(confirmation.channel_id)
                    .or_default()
                    .push(PinRule::Confirmed {
                        version: confirmation.version,
                        keep_version,
                    });
            }
        }
        for &(channel_id, version) in &settled.failed {
            rules
                .entry(channel_id)
                .or_default()
                .push(PinRule::Failed { version });
        }
        if !settled.closed.is_empty() {
            match self.group_channel().await {
                Ok(Some(group)) => {
                    let group_rules = rules.entry(group).or_default();
                    if let Some(&version) = settled.synced.iter().max() {
                        group_rules.push(PinRule::GroupSynced { version });
                    }
                    if let Some(&version) = settled.closed.iter().max() {
                        group_rules.push(PinRule::GroupClosed { version });
                    }
                }
                Ok(None) => {}
                Err(_error) => {
                    #[cfg(feature = "logging")]
                    tracing::warn!(
                        error = %_error,
                        "group pin cleanup could not find the group channel; pins kept"
                    );
                }
            }
        }
        if rules.is_empty() {
            return;
        }

        let ids: Vec<ChannelId> = rules.keys().copied().collect();
        let rings = match self
            .secret_store
            .key_rings_many(self.secret_id, &ids, MissingPolicy::Skip)
            .await
        {
            Ok(rings) => rings,
            Err(_error) => {
                #[cfg(feature = "logging")]
                tracing::warn!(
                    error = %_error,
                    "pin cleanup could not load the key rings; pins kept"
                );
                return;
            }
        };

        for (channel_id, ring) in rings {
            let (Some(ring), Some(channel_rules)) = (ring, rules.get(&channel_id)) else {
                continue;
            };
            let waiting = |pinned: u32| awaited.waits_on(settled, channel_id, pinned);
            let mut pruned = ring.clone();
            for rule in channel_rules {
                pruned = match *rule {
                    PinRule::Confirmed {
                        version,
                        keep_version,
                    } => pruned.retain_pins(|pinned| {
                        pinned >= version
                            || pinned == keep_version
                            || awaited.unanswered.iter().any(|(round, pending)| {
                                *round == pinned && pending.contains(&channel_id)
                            })
                    }),
                    PinRule::Failed { version } => {
                        let base = newest_pin_below(&pruned, version);
                        pruned.retain_pins(|pinned| {
                            pinned > version
                                || Some(pinned) == base
                                || waiting(pinned)
                                || awaited.keeps.contains(&pinned)
                        })
                    }
                    PinRule::GroupSynced { version } => pruned.retain_pins(|pinned| {
                        pinned >= version || awaited.unsynced.contains(&pinned)
                    }),
                    PinRule::GroupClosed { version } => {
                        let oldest = pruned.pins().first().map(|(pinned, _)| *pinned);
                        pruned.retain_pins(|pinned| {
                            pinned >= version
                                || Some(pinned) == oldest
                                || awaited.unsynced.contains(&pinned)
                        })
                    }
                };
            }
            if pruned == ring {
                continue;
            }
            if let Err(_error) = self
                .secret_store
                .save_key_ring(self.secret_id, channel_id, &pruned)
                .await
            {
                #[cfg(feature = "logging")]
                tracing::warn!(
                    channel_id = channel_id.0,
                    error = %_error,
                    "pin cleanup could not save the key ring; pins kept"
                );
            }
        }
    }

    /// The replica group's channel: the one on this device's own member row,
    /// or `None` when it is not in a group.
    async fn group_channel(&self) -> Result<Option<ChannelId>> {
        let Some(own) = self.replica_id else {
            return Ok(None);
        };
        Ok(self
            .channel_store
            .replicas_matching(
                self.secret_id,
                ReplicaFilter {
                    ids: vec![own],
                    ..Default::default()
                },
            )
            .await?
            .first()
            .map(|member| member.channel_id))
    }

    /// The versions of the owner's proofs stored for each channel in
    /// `confirmed` whose round recorded a `keep_version`, read in one call,
    /// leaving out the versions `failed` is about to drop.
    ///
    /// Empty when no confirmation can prune or the proofs cannot be loaded,
    /// so nothing is pruned.
    async fn stored_versions(
        &self,
        confirmed: &[Confirmation],
        failed: &BTreeMap<ChannelId, BTreeSet<u32>>,
    ) -> HashMap<ChannelId, Vec<u32>> {
        let mut channel_ids: Vec<ChannelId> = confirmed
            .iter()
            .filter(|confirmation| confirmation.keep_version.is_some())
            .map(|confirmation| confirmation.channel_id)
            .collect();
        channel_ids.sort_unstable();
        channel_ids.dedup();
        if channel_ids.is_empty() {
            return HashMap::new();
        }
        let shares = match self
            .share_store
            .load_many(self.secret_id, &channel_ids, &[])
            .await
        {
            Ok(shares) => shares,
            Err(_error) => {
                #[cfg(feature = "logging")]
                tracing::warn!(
                    error = %_error,
                    "keep-version proof cleanup could not load the confirmed channels' proofs"
                );
                return HashMap::new();
            }
        };
        let mut stored: HashMap<ChannelId, Vec<u32>> = HashMap::new();
        for (channel_id, share) in shares {
            if failed
                .get(&channel_id)
                .is_some_and(|versions| versions.contains(&share.version))
            {
                continue;
            }
            stored.entry(channel_id).or_default().push(share.version);
        }
        stored
    }

    /// The number of subshares this device dispatched to each confirmed
    /// helper of `rounds`, keyed by channel and version, read in one call from
    /// the [`Share::subshares`](crate::protocol::types::Share::subshares)
    /// recorded on the tracking shares it kept.
    ///
    /// A tracking share that is missing or records no count is left out, and
    /// the caller counts its helper as one subshare, the weight every Helper
    /// holds by default.
    async fn tracked_weights(
        &self,
        rounds: &[&SharingRoundState],
    ) -> Result<HashMap<(ChannelId, u32), u64>> {
        let mut channel_ids: Vec<ChannelId> = rounds
            .iter()
            .flat_map(|round| round.confirmed.iter().copied())
            .collect();
        channel_ids.sort_unstable();
        channel_ids.dedup();
        if channel_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let versions: Vec<u32> = rounds.iter().map(|round| round.version).collect();
        let shares = self
            .share_store
            .load_many(self.secret_id, &channel_ids, &versions)
            .await?;
        Ok(shares
            .into_iter()
            .filter_map(|(channel_id, share)| {
                share
                    .subshares
                    .map(|count| ((channel_id, share.version), u64::from(count)))
            })
            .collect())
    }
}

/// Settle every participant `round` is still waiting on as timed out: each
/// pending helper as failed, each pending member as behind. Returns the
/// helpers that failed, whose proofs the caller drops, and the events to
/// report.
fn time_out(round: &mut SharingRoundState) -> (Vec<ChannelId>, Vec<DeRecEvent>) {
    let mut events = Vec::new();
    let timed_out: Vec<ChannelId> = round.pending.drain().collect();
    for &channel_id in &timed_out {
        round.failed.insert(channel_id);
        events.push(DeRecEvent::ShareRejected {
            channel_id,
            version: round.version,
            reason: ShareRejectReason::TimedOut,
            status: StatusEnum::Fail as i32,
            memo: "timeout".to_owned(),
        });

        #[cfg(feature = "logging")]
        tracing::warn!(
            channel_id = channel_id.0,
            version = round.version,
            "sharing round: helper timed out"
        );
    }
    for replica_id in round.pending_replicas.drain().collect::<Vec<_>>() {
        round.behind_replicas.insert(replica_id);
        events.push(DeRecEvent::ReplicaSyncFailed {
            replica_id: replica_id.get(),
            version: round.version,
            reason: ReplicaSyncFailureReason::TimedOut,
            error: "timeout".to_owned(),
        });

        #[cfg(feature = "logging")]
        tracing::warn!(
            replica_id = replica_id.get(),
            version = round.version,
            "sharing round: replica timed out"
        );
    }
    (timed_out, events)
}

/// The newest version below `version` that `ring` pins.
fn newest_pin_below(ring: &crate::protocol::KeyRing, version: u32) -> Option<u32> {
    ring.pins()
        .iter()
        .rev()
        .map(|(pinned, _)| *pinned)
        .find(|pinned| *pinned < version)
}

/// One reason, found by settling rounds, to drop pins on a channel; see
/// [`DeRecProtocol::drop_pins`].
enum PinRule {
    /// The channel's helper confirmed `version`, sent with `keep_version`.
    Confirmed { version: u32, keep_version: u32 },
    /// The channel's helper failed `version`.
    Failed { version: u32 },
    /// Every member acknowledged `version`, the newest such round.
    GroupSynced { version: u32 },
    /// The newest round with a replica leg that closed.
    GroupClosed { version: u32 },
}

/// What the rounds of one pass still wait for, read before their answers
/// were applied.
struct Awaited<'a> {
    /// Each round's version and the helpers it was waiting on.
    unanswered: &'a [(u32, HashSet<ChannelId>)],
    /// The rounds that were waiting on a member.
    unsynced: &'a [u32],
    /// The `keepVersion` of every round.
    keeps: &'a [u32],
}

impl Awaited<'_> {
    /// Whether a round still waits on `channel_id`'s helper for `version`
    /// after the answers in `settled`.
    fn waits_on(&self, settled: &Settled, channel_id: ChannelId, version: u32) -> bool {
        self.unanswered
            .iter()
            .any(|(round, pending)| *round == version && pending.contains(&channel_id))
            && !settled.failed.contains(&(channel_id, version))
            && !settled
                .confirmed
                .iter()
                .any(|c| c.channel_id == channel_id && c.version == version)
    }
}

/// What settling a round decided: the proofs it gives up and the timeouts it
/// reports. Gathered across every round whose write succeeded, so
/// [`DeRecProtocol::drop_proofs`] drops the proofs in one call.
#[derive(Default)]
struct Settled {
    /// Each helper channel that failed a round, with that round's version.
    failed: Vec<(ChannelId, u32)>,
    /// Each helper channel that confirmed a round.
    confirmed: Vec<Confirmation>,
    /// The closed rounds every member it was sent to acknowledged.
    synced: Vec<u32>,
    /// The closed rounds that had a replica leg.
    closed: Vec<u32>,
    /// The events reporting the participants a round timed out.
    timeout_events: Vec<DeRecEvent>,
}

/// The sharing round rows of one partition, split by whether the round is
/// still open.
#[derive(Default)]
struct Rounds {
    open: Vec<SharingRoundState>,
    closed: Vec<ClosedRound>,
}

/// A closed sharing round's version and outcome.
#[derive(Clone, Copy)]
struct ClosedRound {
    version: u32,
    threshold_met: bool,
}

/// What the rounds written in one pass report, and the first write that
/// failed.
#[derive(Default)]
struct Written {
    /// What the written rounds settled.
    settled: Settled,
    /// The completion events of the rounds that closed.
    produced: Vec<DeRecEvent>,
    /// The first write that failed; later ones are only logged.
    first_error: Option<crate::Error>,
}

impl Written {
    /// Record a round whose write succeeded.
    fn record(&mut self, mut settled: Settled, events: Vec<DeRecEvent>) {
        self.settled.failed.append(&mut settled.failed);
        self.settled.confirmed.append(&mut settled.confirmed);
        self.settled.synced.append(&mut settled.synced);
        self.settled.closed.append(&mut settled.closed);
        self.settled
            .timeout_events
            .append(&mut settled.timeout_events);
        self.produced.extend(events);
    }

    /// Record that the rounds at `versions` could not be written.
    fn fail(&mut self, _versions: &[u32], error: crate::Error) {
        #[cfg(feature = "logging")]
        tracing::warn!(
            versions = ?_versions,
            error = %error,
            "sharing rounds could not be written; they are settled again next time"
        );
        self.first_error.get_or_insert(error);
    }
}

/// A helper channel that confirmed round `version`, sent with
/// `keep_version`.
struct Confirmation {
    channel_id: ChannelId,
    version: u32,
    keep_version: Option<u32>,
}

impl Settled {
    /// Apply the answers in `inbound` that carry `round`'s version, recording
    /// the helpers newly confirmed and newly failed.
    ///
    /// Only a channel still `pending` moves. A channel already settled as
    /// `failed` — rejected or timed out, its proof already dropped — must not
    /// also land in `confirmed`, or `threshold_met` could count a channel whose
    /// proof no longer exists; and a repeated `ShareRejected`, timeout-born or
    /// a genuine duplicate, must not drop its proof a second time.
    ///
    /// The same holds for replicas: only a member still in `pending_replicas`
    /// moves, so a member lands in at most one of `synced_replicas` and
    /// `behind_replicas`, and only members this round sent to are counted. An
    /// answer from any other member, such as one handed the version after the
    /// round opened, still reaches the app as its own event.
    fn apply_answers(&mut self, round: &mut SharingRoundState, inbound: &[DeRecEvent]) {
        for event in inbound {
            match event {
                DeRecEvent::ShareConfirmed {
                    channel_id,
                    version,
                } if *version == round.version => {
                    if round.pending.remove(channel_id) {
                        round.confirmed.insert(*channel_id);
                        self.confirmed.push(Confirmation {
                            channel_id: *channel_id,
                            version: round.version,
                            keep_version: round.keep_version,
                        });
                    }
                }
                DeRecEvent::ShareRejected {
                    channel_id,
                    version,
                    ..
                } if *version == round.version => {
                    if round.pending.remove(channel_id) {
                        round.failed.insert(*channel_id);
                        self.failed.push((*channel_id, round.version));
                    }
                }
                DeRecEvent::ReplicaSecretAcked {
                    from_replica_id,
                    version,
                    ..
                } if *version == round.version => {
                    if let Ok(replica_id) = ReplicaId::try_from(*from_replica_id)
                        && round.pending_replicas.remove(&replica_id)
                    {
                        round.synced_replicas.insert(replica_id);
                    }
                }
                DeRecEvent::ReplicaSyncRejected {
                    replica_id,
                    version,
                    ..
                } if *version == round.version => {
                    if let Ok(replica_id) = ReplicaId::try_from(*replica_id)
                        && round.pending_replicas.remove(&replica_id)
                    {
                        round.behind_replicas.insert(replica_id);
                    }
                }
                _ => {}
            }
        }
    }
}

/// The versions among `stored` whose proofs `confirmation`'s helper removed
/// when it confirmed.
///
/// A Helper that accepts a share applies the request's `keepVersion`: it
/// removes every version it holds on the channel other than the accepted one
/// and `keepVersion`, so the owner's proofs of those versions can no longer be
/// answered. This mirrors that rule on the owner, and errs only towards
/// keeping a proof:
///
/// - A round with no recorded `keep_version` removes nothing.
/// - A Helper ignores the `keepVersion` of a request older than a version it
///   already holds. When the owner holds a proof newer than the confirmed
///   version for this channel the Helper may have accepted that one first, so
///   nothing is removed.
/// - A version whose round is still waiting on this Helper may reach it after
///   the confirmed version and be stored without pruning, so its proof stays.
///
/// A proof left behind this way is removed by a later confirmation whose
/// `keepVersion` is not that version. A confirmation arriving after its round
/// has closed carries no `keepVersion` to apply and removes nothing.
fn pruned_versions(
    confirmation: &Confirmation,
    stored: &[u32],
    unanswered: &[(u32, HashSet<ChannelId>)],
) -> Vec<u32> {
    let Some(keep_version) = confirmation.keep_version else {
        return Vec::new();
    };
    let version = confirmation.version;
    if stored.iter().any(|&v| v > version) {
        return Vec::new();
    }
    stored
        .iter()
        .copied()
        .filter(|&v| v != version && v != keep_version)
        .filter(|v| {
            !unanswered
                .iter()
                .any(|(round, pending)| round == v && pending.contains(&confirmation.channel_id))
        })
        .collect()
}

/// The [`DeRecEvent::ReplicaSyncComplete`] that reports `round`'s replica leg,
/// or `None` when the round had none.
fn replica_summary(round: &SharingRoundState) -> Option<DeRecEvent> {
    if round.synced_replicas.is_empty() && round.behind_replicas.is_empty() {
        return None;
    }
    let mut synced: Vec<u64> = round.synced_replicas.iter().map(|r| r.get()).collect();
    let mut behind: Vec<u64> = round.behind_replicas.iter().map(|r| r.get()).collect();
    // Sets are unordered; sort so the event is reproducible.
    synced.sort_unstable();
    behind.sort_unstable();

    #[cfg(feature = "logging")]
    tracing::info!(
        version = round.version,
        synced_count = synced.len(),
        behind_count = behind.len(),
        "replica sync round complete"
    );

    Some(DeRecEvent::ReplicaSyncComplete {
        version: round.version,
        synced,
        behind,
    })
}

#[cfg(test)]
mod tests;
