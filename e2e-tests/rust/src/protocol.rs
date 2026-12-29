// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future;
use std::mem;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use derec_cryptography::channel::{decrypt_message, encrypt_message};
use derec_library::Error;
use derec_library::PairingError;
use derec_library::SharingError;
use derec_library::derec_message::{DeRecMessageBuilder, current_timestamp, extract_inner_message};
use derec_library::primitives::pairing::response;
use derec_library::protocol::types::{
    ChannelQuery, ChannelRecord, ChannelShare, ChannelStatus, HelperChannel, HelperFilter,
    HelperInfo, KeepRecoveryChannel, ReplicaFilter, ReplicaInfo, ReplicaMember, ReplicaRole,
    Secret, Target, Timeouts, UserSecret, UserSecrets,
};
use derec_library::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    DEREC_PROTOCOL_VERSION_KEY, DEREC_REPLICA_ID_KEY, strip_reserved,
};
use derec_library::protocol::{
    Action, AutoAcceptPolicy, ChannelRequest, ChannelStoreFuture, CommunicationInfoFuture,
    CommunicationInfoRejected, CorruptionReason, DeRecChannelStore,
    DeRecCommunicationInfoValidator, DeRecEvent, DeRecFlow, DeRecProtocol, DeRecProtocolBuilder,
    DeRecSecretStore, DeRecShareStore, DeRecStateStore, DeRecStores, DeRecTransport,
    DeRecUserSecretStore, ExpiredChannelCleanup, IgnoreReason, KeyRotation, MissingPolicy,
    NotRestoredReason, PendingActionKind, ReceivedCommunicationInfo, RecoverFailureReason,
    RecoveryHelper, Refusal, ReplicaSyncFailureReason, RestoreError, SecretKind, SecretStoreError,
    SecretStoreFuture, SecretValue, Share, ShareRejectReason, ShareStoreError, ShareStoreFuture,
    StateItem, StateKey, StateStoreFuture, TransportError, TransportFuture, VerifyFailureReason,
};
use derec_library::protocol_version::{self, ProtocolVersion};
use derec_library::transport::TransportValidationError;
use derec_library::types::{ChannelId, ReplicaId};
use derec_proto::{
    CommittedDeRecShare, ContactMessage, ContactMode, DeRecMessage, DeRecShare,
    GetSecretIdsVersionsRequestMessage, MessageBody, ParameterRange, Protocol, SenderKind,
    StatusEnum, StoreShareRequestMessage, TransportProtocol,
};
use prost::Message as _;

/// Default secret identifier wired into every `Peer` constructor that
/// doesn't request a specific one. Tests that exercise multiple secrets
/// override it explicitly via [`Peer::with_options`].
const DEFAULT_TEST_SECRET_ID: u64 = 0xDE_2EC;

pub async fn run_all() {
    run_pairing_flow().await;
    run_hashed_keys_pairing_flow().await;
    run_no_keys_pairing_flow().await;
    run_no_keys_fingerprint_mismatch_flow().await;
    run_fingerprint_mismatch_flow().await;
    run_replica_id_wiring_flow().await;
    run_protect_secret_with_replica_targets_flow().await;
    run_protect_secret_per_target_failure_flow().await;
    run_sharing_flow().await;
    run_helper_keep_version_flow().await;
    run_owner_keep_version_across_a_missed_round_flow().await;
    run_verification_flow().await;
    run_replica_mirror_then_verify_flow().await;
    run_replica_roster_describes_every_member_flow().await;
    run_unconfirmed_destination_ignores_the_copy_flow().await;
    run_replica_verifies_only_synced_versions_flow().await;
    run_discovery_and_recovery_flow().await;
    run_helper_without_the_version_flow().await;
    run_weighted_helpers_flow().await;
    run_stored_round_threshold_below_two_flow().await;
    run_helper_listed_twice_flow().await;
    run_sticky_threshold_flow().await;
    run_key_rotation_flow().await;
    run_backward_compatibility_flow().await;
    run_max_subshares_flow().await;
    run_share_store_refusal_flow().await;
    run_share_size_refusal_flow().await;
    run_request_failed_token_flow().await;
    run_auto_respond_on_failure_flow().await;
    run_undecodable_request_flow().await;
    run_verify_no_proof_flow().await;
    run_verification_verdicts_flow().await;
    run_invalid_weight_flow().await;
    run_sticky_weights_flow().await;
    run_recover_restore_republish_flow().await;
    run_restore_on_recovery_channels_flow().await;
    run_linked_unpair_before_reshare_is_refused_flow().await;
    run_replica_secret_refused_flow().await;
    run_replica_copy_without_roster_refused_flow().await;
    run_corrupted_share_flow().await;
    run_silent_helper_recovery_flow().await;
    run_disputed_recovery_flow().await;
    run_conflicting_recovery_flow().await;
    run_restore_keeps_helper_duties_flow().await;
    run_restore_recovery_unpair_refused_flow().await;
    run_abandoned_replica_pairing_flow().await;
    run_replica_pairing_with_the_same_id_flow().await;
    run_refused_request_keeps_the_contact_flow().await;
    run_pre_pair_message_on_the_wrong_side_flow().await;
    run_pre_pair_response_with_another_commitment_flow().await;
    run_contact_on_the_group_channel_flow().await;
    run_unpairing_flow().await;
    run_unpair_delete_failure_retry_flow().await;
    run_update_channel_info_flow().await;
    run_superseded_share_request_flow().await;
    run_reply_to_flow().await;
    run_restore_keeps_one_endpoint_per_protocol_flow().await;
    run_auto_publish_on_pair_flow().await;
    run_confirm_then_share_flow().await;
    run_pairing_below_threshold_publishes_nothing_flow().await;
    run_unpair_republishes_flow().await;
    run_replica_removal_publishes_the_roster_flow().await;
    run_replica_sync_version_progression_flow().await;
    run_replica_group_key_handover_flow().await;
    run_replica_publish_before_handover_ack_flow().await;
    run_replica_late_joiner_flow().await;
    run_replica_answer_after_a_failed_send_flow().await;
    run_replica_removal_flow().await;
    run_legacy_message_and_minimum_version_flow().await;
    run_auto_accept_flow().await;
    run_start_pairing_rejects_already_paired_channel().await;
    run_scan_over_own_contact_is_refused().await;
    run_communication_info_validator().await;
    run_pairing_rejects_incompatible_parameter_range().await;
    run_pairing_expiry_flow().await;
    run_one_sided_pairing_flow().await;
    run_pairing_without_the_contact_nonce_flow().await;
    run_unconfirmed_joiner_flow().await;
    run_expired_channel_cleanup_flow().await;
    run_expired_pending_pairing_loses_its_key_flow().await;
    run_own_transport_set_rules().await;
}

/// Stores channel records plus the channel-link graph (channels belonging to
/// the same Owner identity, e.g. after a recovery re-pairing). The link graph
/// is a bidirectional adjacency list; `linked_channels` is a BFS over it.
///
/// Helper channels and replica members live in separate maps because they
/// have separate primary keys: a helper channel is unique per `channel_id`,
/// while every member of a replica group shares one `channel_id` and is
/// distinguished by `replica_id`.
#[derive(Default)]
struct InMemoryChannelStore {
    helper_rows: HashMap<(u64, u64), HelperChannel>,
    member_rows: HashMap<(u64, u64), ReplicaMember>,
    links: HashMap<(u64, u64), HashSet<u64>>,
    /// When set, `helpers` returns every row twice, the shape a store built
    /// on a join produces.
    list_helpers_twice: bool,
    /// When set, `replicas` returns no row, the shape of a store that lost
    /// the group's member rows.
    list_no_replicas: bool,
}

impl DeRecChannelStore for InMemoryChannelStore {
    fn load(
        &self,
        secret_id: u64,
        query: ChannelQuery,
    ) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        let result = match query {
            ChannelQuery::Helper { channel_id } => self
                .helper_rows
                .get(&(secret_id, channel_id.0))
                .cloned()
                .map(ChannelRecord::Helper),
            ChannelQuery::Replica { replica_id, .. } => self
                .member_rows
                .get(&(secret_id, replica_id.get()))
                .cloned()
                .map(ChannelRecord::Replica),
        };
        Box::pin(future::ready(Ok(result)))
    }

    fn save(&mut self, secret_id: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        self.save_many(secret_id, vec![record])
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        records: Vec<ChannelRecord>,
    ) -> ChannelStoreFuture<'_, ()> {
        for record in records {
            match record {
                ChannelRecord::Helper(h) => {
                    self.helper_rows.insert((secret_id, h.channel_id.0), h);
                }
                ChannelRecord::Replica(r) => {
                    self.member_rows.insert((secret_id, r.replica_id.get()), r);
                }
            }
        }
        Box::pin(future::ready(Ok(())))
    }

    fn remove(&mut self, secret_id: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        let removed = match query {
            ChannelQuery::Helper { channel_id } => self
                .helper_rows
                .remove(&(secret_id, channel_id.0))
                .is_some(),
            ChannelQuery::Replica { replica_id, .. } => self
                .member_rows
                .remove(&(secret_id, replica_id.get()))
                .is_some(),
        };
        Box::pin(future::ready(Ok(removed)))
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        queries: &[ChannelQuery],
    ) -> ChannelStoreFuture<'_, ()> {
        for query in queries {
            match *query {
                ChannelQuery::Helper { channel_id } => {
                    self.helper_rows.remove(&(secret_id, channel_id.0));
                }
                ChannelQuery::Replica { replica_id, .. } => {
                    self.member_rows.remove(&(secret_id, replica_id.get()));
                }
            }
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn helpers(
        &self,
        secret_id: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        let entries: Vec<HelperChannel> = self
            .helper_rows
            .iter()
            .filter(|((s, _), _)| *s == secret_id)
            .map(|(_, c)| c.clone())
            .filter(|c| filter.matches(&c.channel_id, c.status, &c.peer_role))
            .collect();
        let entries = if self.list_helpers_twice {
            entries.iter().chain(entries.iter()).cloned().collect()
        } else {
            entries
        };
        Box::pin(future::ready(Ok(entries)))
    }

    fn replicas(
        &self,
        secret_id: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        if self.list_no_replicas {
            return Box::pin(future::ready(Ok(Vec::new())));
        }
        let entries: Vec<ReplicaMember> = self
            .member_rows
            .iter()
            .filter(|((s, _), _)| *s == secret_id)
            .map(|(_, m)| m.clone())
            .filter(|m| filter.matches(&m.replica_id, m.status, &m.role))
            .collect();
        Box::pin(future::ready(Ok(entries)))
    }

    fn link_channel(
        &mut self,
        secret_id: u64,
        a: ChannelId,
        b: ChannelId,
    ) -> ChannelStoreFuture<'_, ()> {
        let (a, b) = (a.0, b.0);
        if a != b {
            self.links.entry((secret_id, a)).or_default().insert(b);
            self.links.entry((secret_id, b)).or_default().insert(a);
        }
        Box::pin(future::ready(Ok(())))
    }

    fn linked_channels(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        let mut visited: HashSet<u64> = HashSet::new();
        let mut queue: VecDeque<u64> = VecDeque::new();
        queue.push_back(channel_id.0);

        while let Some(curr) = queue.pop_front() {
            if !visited.insert(curr) {
                continue;
            }
            if let Some(neighbors) = self.links.get(&(secret_id, curr)) {
                for &n in neighbors {
                    if !visited.contains(&n) {
                        queue.push_back(n);
                    }
                }
            }
        }

        let result: Vec<ChannelId> = visited.into_iter().map(ChannelId).collect();
        Box::pin(future::ready(Ok(result)))
    }
}

#[derive(Default)]
struct InMemorySecretStore {
    data: HashMap<(u64, u64, u8), SecretValue>,
}

impl DeRecSecretStore for InMemorySecretStore {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        let result = self
            .data
            .get(&(secret_id, channel_id.0, kind as u8))
            .map(clone_secret_value);
        Box::pin(future::ready(Ok(result)))
    }

    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        let k = kind as u8;
        let mut result: Vec<(ChannelId, SecretValue)> = Vec::with_capacity(channel_ids.len());
        let mut missing: Vec<u64> = Vec::new();
        for cid in channel_ids {
            match self.data.get(&(secret_id, cid.0, k)) {
                Some(v) => result.push((*cid, clone_secret_value(v))),
                None => missing.push(cid.0),
            }
        }
        if missing_policy == MissingPolicy::Fail && !missing.is_empty() {
            return Box::pin(future::ready(Err(SecretStoreError::MissingEntries {
                kind,
                channel_ids: missing,
            })));
        }
        Box::pin(future::ready(Ok(result)))
    }

    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        value: SecretValue,
    ) -> SecretStoreFuture<'_, ()> {
        self.save_many(secret_id, vec![(channel_id, value)])
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, SecretValue)>,
    ) -> SecretStoreFuture<'_, ()> {
        for (channel_id, value) in entries {
            let kind = match &value {
                SecretValue::SharedKey(_) => SecretKind::SharedKey as u8,
                SecretValue::PairingSecret(_) => SecretKind::PairingSecret as u8,
                SecretValue::PairingContact(_) => SecretKind::PairingContact as u8,
                SecretValue::KeyRing(_) => SecretKind::KeyRing as u8,
            };
            self.data.insert((secret_id, channel_id.0, kind), value);
        }
        Box::pin(future::ready(Ok(())))
    }

    fn remove(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, ()> {
        self.data.remove(&(secret_id, channel_id.0, kind as u8));
        Box::pin(future::ready(Ok(())))
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, SecretKind)],
    ) -> SecretStoreFuture<'_, ()> {
        for &(channel_id, kind) in entries {
            self.data.remove(&(secret_id, channel_id.0, kind as u8));
        }
        Box::pin(std::future::ready(Ok(())))
    }
}

fn clone_secret_value(v: &SecretValue) -> SecretValue {
    match v {
        SecretValue::SharedKey(k) => SecretValue::SharedKey(k.clone()),
        SecretValue::PairingSecret(p) => SecretValue::PairingSecret(p.clone()),
        SecretValue::PairingContact(c) => SecretValue::PairingContact(c.clone()),
        SecretValue::KeyRing(r) => SecretValue::KeyRing(r.clone()),
    }
}

/// Stores shares keyed by `(channel_id, secret_id, version)`. Pure keyed
/// store — channel linking lives in [`InMemoryChannelStore`]; `load_many`
/// is fed the resolved channel set by the recovery handler (and `load_all`
/// by the discovery handler).
///
/// `refuse_saves` / `refuse_verifications` make the store refuse with
/// [`Refusal::TooFrequent`], the way an application's rate limit would.
/// `fail_saves` makes `save` fail with a backend error instead.
/// `fail_next_remove_channel` makes the next `remove_channel` fail with a
/// backend error, once.
///
/// `keep_version` answers `keep` when set and otherwise the version
/// distributed before, recording every version it is asked about in
/// `keep_version_calls`; `removed` records every `remove_versions` call.
#[derive(Default)]
struct InMemoryShareStore {
    data: HashMap<(u64, u64, u32), Share>,
    refuse_saves: bool,
    refuse_verifications: bool,
    fail_saves: bool,
    fail_next_remove_channel: bool,
    removed: Vec<Vec<u32>>,
}

impl DeRecShareStore for InMemoryShareStore {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let cid = channel_id.0;
        let result: Vec<Share> = if versions.is_empty() {
            self.data
                .iter()
                .filter(|((c, s, _), _)| *c == cid && *s == secret_id)
                .map(|(_, s)| s.clone())
                .collect()
        } else {
            let version_set: HashSet<u32> = versions.iter().copied().collect();
            self.data
                .iter()
                .filter(|((c, s, v), _)| *c == cid && *s == secret_id && version_set.contains(v))
                .map(|(_, s)| s.clone())
                .collect()
        };
        Box::pin(future::ready(Ok(result)))
    }

    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
        let cid_set: HashSet<u64> = channel_ids.iter().map(|c| c.0).collect();
        let version_set: HashSet<u32> = versions.iter().copied().collect();
        let result: Vec<(ChannelId, Share)> = self
            .data
            .iter()
            .filter(|((c, s, v), _)| {
                cid_set.contains(c)
                    && *s == secret_id
                    && (version_set.is_empty() || version_set.contains(v))
            })
            .map(|((c, _, _), s)| (ChannelId(*c), s.clone()))
            .collect();
        Box::pin(std::future::ready(Ok(result)))
    }

    fn load_all(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let cid_set: HashSet<u64> = channel_ids.iter().map(|c| c.0).collect();
        let result: Vec<Share> = self
            .data
            .iter()
            .filter(|((c, s, _), _)| cid_set.contains(c) && *s == secret_id)
            .map(|(_, share)| share.clone())
            .collect();
        Box::pin(future::ready(Ok(result)))
    }

    fn latest_version(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<u32>> {
        let max = self
            .data
            .keys()
            .filter(|(_, s, _)| *s == secret_id)
            .map(|(_, _, v)| *v)
            .max();
        Box::pin(future::ready(Ok(max)))
    }

    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        share: Share,
    ) -> ShareStoreFuture<'_, ()> {
        if self.refuse_saves {
            return Box::pin(future::ready(Err(ShareStoreError::Refused(
                Refusal::TooFrequent,
            ))));
        }
        if self.fail_saves {
            return Box::pin(future::ready(Err(ShareStoreError::Backend(
                "simulated backend failure".into(),
            ))));
        }
        // Keyed by the partition, which is what every read here filters by.
        // `share.secret_id` names the Owner's secret and differs from the
        // partition whenever this peer is a Helper, so keying on it would put
        // rows where no read looks.
        let key = (channel_id.0, secret_id, share.version);
        self.data.insert(key, share);
        Box::pin(future::ready(Ok(())))
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, Share)>,
    ) -> ShareStoreFuture<'_, ()> {
        if self.refuse_saves {
            return Box::pin(future::ready(Err(ShareStoreError::Refused(
                Refusal::TooFrequent,
            ))));
        }
        if self.fail_saves {
            return Box::pin(future::ready(Err(ShareStoreError::Backend(
                "simulated backend failure".into(),
            ))));
        }
        for (channel_id, share) in entries {
            self.data
                .insert((channel_id.0, secret_id, share.version), share);
        }
        Box::pin(future::ready(Ok(())))
    }

    fn remove_channel(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ShareStoreFuture<'_, ()> {
        if mem::take(&mut self.fail_next_remove_channel) {
            return Box::pin(future::ready(Err(ShareStoreError::Backend(
                "simulated backend failure".into(),
            ))));
        }
        let cid = channel_id.0;
        self.data
            .retain(|(c, s, _), _| !(*c == cid && *s == secret_id));
        Box::pin(future::ready(Ok(())))
    }

    fn remove_versions(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()> {
        let cid = channel_id.0;
        self.removed.push(versions.to_vec());
        self.data
            .retain(|(c, s, v), _| !(*c == cid && *s == secret_id && versions.contains(v)));
        Box::pin(future::ready(Ok(())))
    }

    fn remove_versions_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, Vec<u32>)],
    ) -> ShareStoreFuture<'_, ()> {
        for (channel_id, versions) in entries {
            let cid = channel_id.0;
            self.removed.push(versions.clone());
            self.data
                .retain(|(c, s, v), _| !(*c == cid && *s == secret_id && versions.contains(v)));
        }
        Box::pin(std::future::ready(Ok(())))
    }

    fn record_verification(&mut self, _: u64, _: ChannelId, _: u32) -> ShareStoreFuture<'_, ()> {
        let result = if self.refuse_verifications {
            Err(ShareStoreError::Refused(Refusal::TooFrequent))
        } else {
            Ok(())
        };
        Box::pin(future::ready(result))
    }
}

/// Per-`secret_id` snapshot of the most recent `start(ProtectSecret)`
/// bag. Holds at most one entry per id; `save_latest` overwrites.
#[derive(Default)]
struct InMemoryUserSecretStore {
    data: HashMap<u64, UserSecrets>,
}

impl DeRecUserSecretStore for InMemoryUserSecretStore {
    fn load_latest(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        let value = self.data.get(&secret_id).cloned();
        Box::pin(future::ready(Ok(value)))
    }

    fn save_latest(&mut self, secret_id: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        self.data.insert(secret_id, value);
        Box::pin(future::ready(Ok(())))
    }

    fn remove(&mut self, secret_id: u64) -> ShareStoreFuture<'_, ()> {
        self.data.remove(&secret_id);
        Box::pin(future::ready(Ok(())))
    }
}

/// Buffers outbound `(endpoint, bytes)` instead of performing network I/O.
/// `drain()` retrieves and clears the pending messages. The buffer is shared
/// via `Arc<Mutex<..>>` so the driver can drain it while the protocol instance
/// retains a clone.
#[derive(Clone, Default)]
struct InProcessTransport {
    #[allow(clippy::type_complexity)]
    outbox: Arc<Mutex<VecDeque<(TransportProtocol, Vec<u8>)>>>,
    /// Fail-list of URIs; `send()` rejects with `Error::Invariant`
    /// when the endpoint's URI is in this set. Used by the per-target
    /// failure e2e tests to synthesize a broken-link scenario for one
    /// channel while leaving the others healthy.
    failing_uris: Arc<Mutex<HashSet<String>>>,
    /// URIs whose `send()` delivers the message and still resolves to
    /// `Err`, as a send that timed out after the peer received it does.
    delivered_but_failing_uris: Arc<Mutex<HashSet<String>>>,
    /// How many endpoints each `send()` was offered, in send order.
    offered: Arc<Mutex<Vec<usize>>>,
}

impl InProcessTransport {
    fn new() -> Self {
        Self::default()
    }

    fn drain(&self) -> Vec<(TransportProtocol, Vec<u8>)> {
        let mut guard = self.outbox.lock().expect("transport outbox mutex poisoned");
        guard.drain(..).collect()
    }

    /// How many endpoints each `send()` since the last call was offered.
    fn take_offered(&self) -> Vec<usize> {
        mem::take(
            &mut *self
                .offered
                .lock()
                .expect("transport offered mutex poisoned"),
        )
    }

    /// Mark `uri` as failing — subsequent `send()` calls to this URI
    /// resolve to `Err`. Additive; call again with a different URI to
    /// fail multiple endpoints.
    fn fail_uri(&self, uri: impl Into<String>) {
        self.failing_uris
            .lock()
            .expect("transport failing_uris mutex poisoned")
            .insert(uri.into());
    }

    /// Mark `uri` as delivered-but-failing: subsequent `send()` calls to it
    /// deliver the message and still resolve to `Err`.
    fn deliver_but_fail_uri(&self, uri: impl Into<String>) {
        self.delivered_but_failing_uris
            .lock()
            .expect("transport delivered_but_failing_uris mutex poisoned")
            .insert(uri.into());
    }
}

impl DeRecTransport for InProcessTransport {
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
        let entry = (endpoints[0].clone(), message);
        self.offered
            .lock()
            .expect("transport offered mutex poisoned")
            .push(endpoints.len());
        let outbox = self.outbox.clone();
        let failing = self.failing_uris.clone();
        let delivered_but_failing = self.delivered_but_failing_uris.clone();
        Box::pin(async move {
            let should_fail = failing
                .lock()
                .expect("transport failing_uris mutex poisoned")
                .contains(&entry.0.uri);
            if should_fail {
                return Err(TransportError::SendFailed);
            }
            let fail_after_delivery = delivered_but_failing
                .lock()
                .expect("transport delivered_but_failing_uris mutex poisoned")
                .contains(&entry.0.uri);
            outbox
                .lock()
                .expect("transport outbox mutex poisoned")
                .push_back(entry);
            if fail_after_delivery {
                return Err(TransportError::SendFailed);
            }
            Ok(())
        })
    }
}

type SmokeProtocol = DeRecProtocol<
    InMemoryChannelStore,
    InMemoryShareStore,
    InMemorySecretStore,
    InMemoryUserSecretStore,
    InMemoryStateStore,
    InProcessTransport,
>;

/// In-memory state store for the e2e test. Backs the mandatory
/// [`derec_library::protocol::DeRecStateStore`] slot on the builder;
/// each row is keyed by `(secret_id, StateKey)` and holds the full
/// [`derec_library::protocol::StateItem`] payload.
#[derive(Default, Clone)]
struct InMemoryStateStore {
    data: HashMap<(u64, StateKey), StateItem>,
}
impl DeRecStateStore for InMemoryStateStore {
    fn save(&mut self, secret_id: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        self.data.insert((secret_id, item.key()), item);
        Box::pin(future::ready(Ok(())))
    }
    fn save_many(&mut self, secret_id: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
        for item in items {
            self.data.insert((secret_id, item.key()), item);
        }
        Box::pin(future::ready(Ok(())))
    }
    fn load(&self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        let result = self.data.get(&(secret_id, key)).cloned();
        Box::pin(future::ready(Ok(result)))
    }
    fn remove(&mut self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        let removed = self.data.remove(&(secret_id, key)).is_some();
        Box::pin(future::ready(Ok(removed)))
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        keys: &[derec_library::protocol::StateKey],
    ) -> StateStoreFuture<'_, ()> {
        for key in keys {
            self.data.remove(&(secret_id, key.clone()));
        }
        Box::pin(std::future::ready(Ok(())))
    }
    fn load_all(
        &self,
        secret_id: u64,
        kind: derec_library::protocol::StateKind,
    ) -> StateStoreFuture<'_, Vec<derec_library::protocol::StateItem>> {
        let entries: Vec<derec_library::protocol::StateItem> = self
            .data
            .iter()
            .filter(|((s, k), _)| *s == secret_id && k.kind() == kind)
            .map(|(_, item)| item.clone())
            .collect();
        Box::pin(future::ready(Ok(entries)))
    }
}

/// A protocol instance plus the metadata needed to route messages to it: its
/// own advertised transport URI and a handle to drain its outbox.
struct Peer {
    label: &'static str,
    uri: String,
    protocol: SmokeProtocol,
    transport: InProcessTransport,
}

impl Peer {
    /// Build a peer with the default threshold (`2`). Use
    /// [`Peer::with_threshold`] for single-helper scenarios where the Owner's
    /// `ProtectSecret` would otherwise fail with `InvalidThreshold`.
    fn new(label: &'static str, uri: &str) -> Self {
        Self::with_threshold(label, uri, 2)
    }

    fn with_threshold(label: &'static str, uri: &str, threshold: usize) -> Self {
        Self::with_options(label, uri, threshold, false, None, DEFAULT_TEST_SECRET_ID)
    }

    /// Same as [`Peer::new`] but flips `with_auto_reply_to(true)` on the
    /// builder so every outbound request stamps `replyTo = own_transport`.
    fn with_auto_reply_to(label: &'static str, uri: &str) -> Self {
        Self::with_options(label, uri, 2, true, None, DEFAULT_TEST_SECRET_ID)
    }

    /// Same as [`Peer::with_secret_id`] but flips
    /// `with_auto_respond_on_failure(true)`, so a request whose handling
    /// fails is answered by the library rather than through a token.
    fn with_auto_respond_on_failure(label: &'static str, uri: &str, secret_id: u64) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(secret_id)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_auto_respond_on_failure(true)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Set what the library does on its own once a helper pairing
    /// completes: share the secret, and send the helper a Discovery request.
    fn with_after_pairing(label: &'static str, uri: &str, sharing: bool, discovery: bool) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_sharing_after_pairing(sharing)
            .with_discovery_after_pairing(discovery)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Configure a per-flow auto-accept policy on the builder. The
    /// orchestrator will internally accept any inbound action whose
    /// flow the policy opts into and emit `AutoAccepted` in place of
    /// `ActionRequired`.
    fn with_auto_accept(label: &'static str, uri: &str, policy: AutoAcceptPolicy) -> Self {
        Self::with_full_options(label, uri, 2, false, None, DEFAULT_TEST_SECRET_ID, policy)
    }

    /// Configure a local `replica_id`, enabling this peer to participate in
    /// replica-mode pairings. The id is generated fresh per peer; pass
    /// `Some(id)` from the caller side if you need two peers to share the
    /// same value (e.g. testing peer-identity round-trip).
    fn with_replica_id(label: &'static str, uri: &str, replica_id: u64) -> Self {
        Self::with_options(
            label,
            uri,
            2,
            false,
            Some(replica_id),
            DEFAULT_TEST_SECRET_ID,
        )
    }

    /// Pin a specific `secret_id` on the builder. Used by tests that
    /// assert the wire `secret_id` against a known value (e.g. recovery
    /// scenarios where the discovered secret_id must match what the owner
    /// originally published).
    fn with_secret_id(label: &'static str, uri: &str, secret_id: u64) -> Self {
        Self::with_options(label, uri, 2, false, None, secret_id)
    }

    /// Pin both `secret_id` and `replica_id` on the builder.
    fn with_secret_id_and_replica_id(
        label: &'static str,
        uri: &str,
        secret_id: u64,
        replica_id: u64,
    ) -> Self {
        Self::with_options(label, uri, 2, false, Some(replica_id), secret_id)
    }

    /// Build a replica-capable peer with an explicit expired-channel
    /// cleanup policy, so a test can assert the automatic sweep is
    /// suppressed independently of the caller-driven one.
    fn with_expired_channel_cleanup(
        label: &'static str,
        uri: &str,
        replica_id: u64,
        policy: ExpiredChannelCleanup,
    ) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_replica_id(replica_id)
            .with_timeouts(Timeouts {
                expired_channels: policy,
                ..Default::default()
            })
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    fn with_options(
        label: &'static str,
        uri: &str,
        threshold: usize,
        auto_reply_to: bool,
        replica_id: Option<u64>,
        secret_id: u64,
    ) -> Self {
        Self::with_full_options(
            label,
            uri,
            threshold,
            auto_reply_to,
            replica_id,
            secret_id,
            AutoAcceptPolicy::default(),
        )
    }

    /// Build a peer whose [`derec_proto::ParameterRange`] is advertised
    /// in every outbound `PairRequest` / `PairResponse` and validated
    /// against the peer's range on inbound ones.
    fn with_parameter_range(label: &'static str, uri: &str, range: ParameterRange) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_parameter_range(range)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Build a peer for `secret_id` that accepts messages of any age, from
    /// protocol `floor` on.
    fn with_min_protocol_version(
        label: &'static str,
        uri: &str,
        secret_id: u64,
        floor: ProtocolVersion,
    ) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(secret_id)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_timeouts(Timeouts {
                inbound_message: std::time::Duration::from_secs(1 << 40),
                ..Timeouts::default()
            })
            .with_min_protocol_version(floor)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Build a peer with `timeouts` in place of the defaults.
    fn with_timeouts(label: &'static str, uri: &str, timeouts: Timeouts) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_timeouts(timeouts)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Build a replica-capable peer with `timeouts` in place of the defaults.
    fn with_replica_and_timeouts(
        label: &'static str,
        uri: &str,
        secret_id: u64,
        replica_id: u64,
        timeouts: Timeouts,
    ) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(secret_id)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_replica_id(replica_id)
            .with_timeouts(timeouts)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Build a peer that advances each helper channel one key epoch per
    /// sharing round that reaches the threshold, against peers that rotate
    /// too.
    fn rotating(label: &'static str, uri: &str) -> Self {
        Self::with_key_rotation(label, uri, KeyRotation::Preferred)
    }

    /// Build a peer with the given key-rotation stance.
    fn with_key_rotation(label: &'static str, uri: &str, key_rotation: KeyRotation) -> Self {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(2)
            .with_key_rotation(key_rotation)
            .build()
            .expect("test fixture: builder.build() should succeed");
        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    /// Build a peer whose sharing rounds are capped at `max` total
    /// subshares, returning the builder's error as is.
    fn with_max_subshares(
        label: &'static str,
        uri: &str,
        threshold: usize,
        max: u64,
    ) -> Result<Self, Error> {
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports([uri])
            .with_threshold(threshold)
            .with_max_subshares(max)
            .build()?;
        Ok(Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        })
    }

    fn with_full_options(
        label: &'static str,
        uri: &str,
        threshold: usize,
        auto_reply_to: bool,
        replica_id: Option<u64>,
        secret_id: u64,
        auto_accept: AutoAcceptPolicy,
    ) -> Self {
        let transport = InProcessTransport::new();
        // Exercises `with_stores`, the one-call store bundle: every other
        // `Peer` constructor in this file still wires the five stores
        // individually, so both paths stay exercised.
        let mut builder = DeRecProtocolBuilder::new(secret_id)
            .with_stores(DeRecStores {
                channels: InMemoryChannelStore::default(),
                shares: InMemoryShareStore::default(),
                secrets: InMemorySecretStore::default(),
                user_secrets: InMemoryUserSecretStore::default(),
                state: InMemoryStateStore::default(),
            })
            .with_transport(transport.clone())
            .with_own_transports([uri])
            .with_threshold(threshold)
            .with_auto_reply_to(auto_reply_to)
            .with_auto_accept(auto_accept);
        if let Some(id) = replica_id {
            builder = builder.with_replica_id(id);
        }
        let protocol = builder
            .build()
            .expect("test fixture: builder.build() should succeed");

        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    fn drain(&self) -> Vec<(TransportProtocol, Vec<u8>)> {
        self.transport.drain()
    }
}

/// Feed `bytes` to `peer.process`, then satisfy every emitted
/// `ActionRequired` via `peer.accept` (mirroring the backend actor's
/// auto-accept). Returns all events produced by `process` and the subsequent
/// `accept` calls so callers can assert on them.
async fn deliver(peer: &mut Peer, bytes: &[u8]) -> Vec<DeRecEvent> {
    let mut collected = peer
        .protocol
        .process(bytes)
        .await
        .unwrap_or_else(|e| panic!("[{}] process() failed: {e}", peer.label));

    let mut i = 0;
    while i < collected.len() {
        let action = match mem::replace(&mut collected[i], DeRecEvent::NoOp) {
            DeRecEvent::ActionRequired { action, .. } => Some(action),
            other => {
                collected[i] = other;
                None
            }
        };
        if let Some(action) = action {
            let mut accept_events = peer
                .protocol
                .accept(action)
                .await
                .unwrap_or_else(|e| panic!("[{}] accept() failed: {e}", peer.label));
            collected.append(&mut accept_events);
        }
        i += 1;
    }

    collected
}

/// Drain `from`'s outbox and deliver each message to whichever peer's own URI
/// matches the destination endpoint, recursively transporting any responses
/// until the network is quiescent. Returns the events observed on the *other*
/// side for the first hop so the caller can assert on protocol progress.
async fn pump(from: &mut Peer, to: &mut Peer) -> Vec<DeRecEvent> {
    let mut all_events = Vec::new();
    let mut pending: VecDeque<(String, Vec<u8>)> = from
        .drain()
        .into_iter()
        .map(|(tp, bytes)| (tp.uri, bytes))
        .collect();

    while let Some((dest_uri, bytes)) = pending.pop_front() {
        let target: &mut Peer = if dest_uri == to.uri {
            &mut *to
        } else if dest_uri == from.uri {
            &mut *from
        } else {
            panic!(
                "no peer for destination uri {dest_uri} (have {} / {})",
                from.uri, to.uri
            );
        };

        let mut events = deliver(target, &bytes).await;
        for (tp, reply) in target.drain() {
            pending.push_back((tp.uri, reply));
        }
        all_events.append(&mut events);
    }

    all_events
}

/// Multi-peer variant of [`pump`] for flows that fan out to more than two
/// participants in a single round (e.g. an Owner sending `StoreShareRequest`
/// to several helpers at once). Drains every peer's outbox, dispatches each
/// message to the peer whose URI matches the destination, and repeats until
/// the network is quiescent.
async fn pump_many(peers: &mut [&mut Peer]) -> Vec<DeRecEvent> {
    let mut all_events = Vec::new();

    loop {
        let mut pending: Vec<(usize, Vec<u8>)> = Vec::new();
        for src in 0..peers.len() {
            for (tp, bytes) in peers[src].drain() {
                let dest = peers
                    .iter()
                    .position(|p| p.uri == tp.uri)
                    .unwrap_or_else(|| {
                        let known = peers
                            .iter()
                            .map(|p| p.uri.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        panic!("no peer for destination uri {} (peers: {})", tp.uri, known)
                    });
                pending.push((dest, bytes));
            }
        }
        if pending.is_empty() {
            break;
        }
        for (dest, bytes) in pending {
            let mut events = deliver(peers[dest], &bytes).await;
            all_events.append(&mut events);
        }
    }

    all_events
}

/// Drive a full pairing handshake: Owner creates a contact, Helper starts
/// pairing from it, and bytes are pumped both ways until both sides report
/// `PairingCompleted`. Returns the long-term channel_id both peers rotated
/// to at handshake completion — the transient `channel_id` argument is no
/// longer valid after this returns.
async fn pair(owner: &mut Peer, helper: &mut Peer, channel_id: ChannelId) -> ChannelId {
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");

    let start_events = helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::from([("name".to_owned(), "helper".to_owned())]),
        })
        .await
        .expect("helper start(Pairing) failed");

    let pairing_started = start_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::PairingStarted {
                channel_id, kind, ..
            } => Some((*channel_id, *kind)),
            _ => None,
        })
        .expect("start(Pairing) must emit PairingStarted");
    assert_eq!(
        pairing_started.0, channel_id,
        "PairingStarted.channel_id must echo the transient contact channel_id"
    );
    assert_eq!(
        pairing_started.1,
        SenderKind::Helper,
        "PairingStarted.kind must echo the local role"
    );
    assert!(
        !start_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "PairingCompleted must not appear in start(Pairing) — it fires from process() after the peer round-trip"
    );

    let helper_to_owner = pump(helper, owner).await;
    assert!(
        helper_to_owner
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "expected PairingCompleted while pumping helper->owner"
    );

    let owner_to_helper = pump(owner, helper).await;
    let completions: Vec<_> = helper_to_owner
        .iter()
        .chain(owner_to_helper.iter())
        .filter_map(|e| match e {
            DeRecEvent::PairingCompleted {
                channel_id,
                pairing_channel_id,
                ..
            } => Some((*channel_id, *pairing_channel_id)),
            _ => None,
        })
        .collect();
    assert!(
        completions.len() >= 2,
        "expected PairingCompleted on both sides (got {})",
        completions.len()
    );
    let (new_channel_id, seen_pairing_id) = completions[0];
    assert_eq!(
        seen_pairing_id, channel_id,
        "PairingCompleted.pairing_channel_id must echo the transient contact channel_id"
    );
    for event in helper_to_owner.iter().chain(owner_to_helper.iter()) {
        if let DeRecEvent::PairingCompleted {
            peer_communication_info,
            ..
        } = event
        {
            assert!(
                peer_communication_info
                    .keys()
                    .all(|k| !k.starts_with("derec.")),
                "PairingCompleted.peer_communication_info must omit the reserved derec.* entries, got {peer_communication_info:?}"
            );
        }
    }
    for (cid, pid) in &completions[1..] {
        assert_eq!(
            *cid, new_channel_id,
            "both peers must rotate to the same long-term channel_id"
        );
        assert_eq!(
            *pid, channel_id,
            "both PairingCompleted events must echo the transient id"
        );
    }
    new_channel_id
}

async fn run_pairing_flow() {
    println!("=== Protocol pairing flow test ===");

    let pairing_channel_id = ChannelId(1);
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let channel_id = pair(&mut owner, &mut helper, pairing_channel_id).await;
    assert_ne!(
        channel_id, pairing_channel_id,
        "long-term channel_id must differ from the transient pairing id"
    );

    let owner_sid = owner.protocol.secret_id();
    let helper_sid = helper.protocol.secret_id();
    let owner_channel = owner
        .protocol
        .channel_store
        .load(owner_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("owner channel_store.load failed");
    let helper_channel = helper
        .protocol
        .channel_store
        .load(helper_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("helper channel_store.load failed");
    assert!(
        owner_channel.is_some(),
        "owner must have a paired channel after pairing"
    );
    assert!(
        helper_channel.is_some(),
        "helper must have a paired channel after pairing"
    );

    assert!(
        owner
            .protocol
            .channel_store
            .load(
                owner_sid,
                ChannelQuery::Helper {
                    channel_id: pairing_channel_id
                }
            )
            .await
            .expect("owner channel_store.load failed")
            .is_none(),
        "owner must drop the transient pairing channel_id record"
    );
    assert!(
        helper
            .protocol
            .channel_store
            .load(
                helper_sid,
                ChannelQuery::Helper {
                    channel_id: pairing_channel_id
                }
            )
            .await
            .expect("helper channel_store.load failed")
            .is_none(),
        "helper must drop the transient pairing channel_id record"
    );

    let owner_fp = owner
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("owner get_fingerprint failed");
    let helper_fp = helper
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("helper get_fingerprint failed");
    assert_eq!(
        owner_fp, helper_fp,
        "owner and helper fingerprints must match"
    );

    println!("Protocol pairing flow test passed.");
}

/// Drive a full HashedKeys pairing handshake: Owner creates a HashedKeys
/// contact (binding hash only, no inline public keys), Helper kicks off the
/// PrePair leg, Owner publishes its real keys via `pre_pair::accept`, Helper
/// validates the hash and auto-proceeds to a regular `PairRequest`, then
/// both sides reach `PairingCompleted`. The whole multi-leg chain drains
/// through a single `pump` call.
async fn pair_hashed_keys(owner: &mut Peer, helper: &mut Peer, channel_id: ChannelId) -> ChannelId {
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::HashedKeys, None)
        .await
        .expect("owner.create_contact(HashedKeys) failed");

    assert!(
        contact.contact_binding_hash.is_some(),
        "HashedKeys contact must carry a binding hash"
    );
    assert!(
        contact.mlkem_encapsulation_key.is_none() && contact.ecies_public_key.is_none(),
        "HashedKeys contact must NOT carry inline public keys"
    );

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::from([("name".to_owned(), "helper".to_owned())]),
        })
        .await
        .expect("helper start(Pairing) failed");

    let events = pump(helper, owner).await;

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PrePairRejected { .. })),
        "happy path must not emit PrePairRejected"
    );

    let pairing_completed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
        .count();
    assert!(
        pairing_completed >= 2,
        "expected PairingCompleted on both sides (got {pairing_completed})"
    );
    extract_paired_channel_id(events.iter(), channel_id)
        .expect("HashedKeys handshake must emit PairingCompleted for the transient channel_id")
}

async fn run_hashed_keys_pairing_flow() {
    println!("=== Protocol HashedKeys pairing flow test ===");

    let pairing_channel_id = ChannelId(1);
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let channel_id = pair_hashed_keys(&mut owner, &mut helper, pairing_channel_id).await;
    assert_ne!(
        channel_id, pairing_channel_id,
        "long-term channel_id must differ from the transient pairing id"
    );

    let owner_sid = owner.protocol.secret_id();
    let helper_sid = helper.protocol.secret_id();
    let owner_channel = owner
        .protocol
        .channel_store
        .load(owner_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("owner channel_store.load failed");
    let helper_channel = helper
        .protocol
        .channel_store
        .load(helper_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("helper channel_store.load failed");
    assert!(
        owner_channel.is_some(),
        "owner must have a paired channel after HashedKeys pairing"
    );
    assert!(
        helper_channel.is_some(),
        "helper must have a paired channel after HashedKeys pairing"
    );

    let owner_fp = owner
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("owner get_fingerprint failed");
    let helper_fp = helper
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("helper get_fingerprint failed");
    assert_eq!(
        owner_fp, helper_fp,
        "owner and helper fingerprints must match after HashedKeys pairing"
    );

    println!("Protocol HashedKeys pairing flow test passed.");

    println!("=== Protocol HashedKeys pairing — tampered binding hash ===");

    let channel_id = ChannelId(2);
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let mut contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::HashedKeys, None)
        .await
        .expect("owner.create_contact(HashedKeys) failed");
    contact
        .contact_binding_hash
        .as_mut()
        .expect("HashedKeys contact must carry binding hash")[0] ^= 0xff;

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start(Pairing) failed");

    let mut from_helper = helper.drain();
    assert_eq!(
        from_helper.len(),
        1,
        "helper should have queued exactly one PrePairRequest"
    );
    let (_, pre_pair_request_bytes) = from_helper.pop().unwrap();
    let _ = deliver(&mut owner, &pre_pair_request_bytes).await;

    let mut from_owner = owner.drain();
    assert_eq!(
        from_owner.len(),
        1,
        "owner should have queued exactly one PrePairResponse"
    );
    let (_, pre_pair_response_bytes) = from_owner.pop().unwrap();
    let err = helper
        .protocol
        .process(&pre_pair_response_bytes)
        .await
        .expect_err("tampered binding hash must cause process() to return Err");
    assert!(
        matches!(
            err.source,
            Error::Pairing(PairingError::PrePairHashMismatch)
        ),
        "tampered binding hash must surface PrePairHashMismatch, got: {err}"
    );

    println!("Protocol HashedKeys pairing — tampered binding hash test passed.");
}

async fn pair_no_keys(
    owner: &mut Peer,
    helper: &mut Peer,
    channel_id: ChannelId,
    nonce: u64,
) -> ChannelId {
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::NoKeys, Some(nonce))
        .await
        .expect("owner.create_contact_no_keys failed");

    assert_eq!(contact.contact_mode, ContactMode::NoKeys as i32);
    assert_eq!(contact.nonce, nonce);
    assert!(contact.mlkem_encapsulation_key.is_none());
    assert!(contact.ecies_public_key.is_none());
    assert!(contact.contact_binding_hash.is_none());

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::from([("name".to_owned(), "helper".to_owned())]),
        })
        .await
        .expect("helper start(Pairing NoKeys) failed");

    let events = pump(helper, owner).await;

    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PrePairRejected { .. })),
        "happy-path NoKeys must not emit PrePairRejected"
    );

    let pairing_completed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
        .count();
    assert!(
        pairing_completed >= 2,
        "expected PairingCompleted on both sides (got {pairing_completed})"
    );
    extract_paired_channel_id(events.iter(), channel_id)
        .expect("NoKeys handshake must emit PairingCompleted for the transient channel_id")
}

/// A wrong comparison is the MITM case — the two sides derived different
/// shared keys — so it revokes the pairing: no record and no key of it remain,
/// and the channel can never be used.
async fn run_no_keys_fingerprint_mismatch_flow() {
    println!("=== Protocol NoKeys fingerprint mismatch flow test ===");

    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");
    let channel_id = pair_no_keys(&mut owner, &mut helper, ChannelId(4322), 1235).await;
    let owner_sid = owner.protocol.secret_id();

    let fingerprint = owner
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("owner get_fingerprint failed");
    let err = owner
        .protocol
        .verify_fingerprint(channel_id, &format!("{fingerprint}\0junk"))
        .await
        .expect_err("a fingerprint with a NUL-joined suffix must not verify");
    assert!(
        matches!(err, Error::FingerprintMismatch { channel_id: c } if c == channel_id),
        "expected FingerprintMismatch, got {err:?}"
    );
    println!("  verify_fingerprint(correct + NUL suffix) fails with FingerprintMismatch  ✓");

    assert!(
        owner
            .protocol
            .channel_store
            .load(owner_sid, ChannelQuery::Helper { channel_id })
            .await
            .expect("owner channel_store.load failed")
            .is_none(),
        "a failed comparison must remove the channel record"
    );
    assert!(
        owner.protocol.get_fingerprint(channel_id).await.is_err(),
        "a failed comparison must remove the channel key"
    );
    println!("  channel record and key removed  ✓");
    println!("Protocol NoKeys fingerprint mismatch flow test passed.");
}

async fn run_no_keys_pairing_flow() {
    println!("=== Protocol NoKeys pairing flow test ===");

    let pairing_channel_id = ChannelId(4321);
    let nonce = 1234u64;
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let channel_id = pair_no_keys(&mut owner, &mut helper, pairing_channel_id, nonce).await;
    assert_ne!(
        channel_id, pairing_channel_id,
        "long-term channel_id must differ from the transient pairing id"
    );

    let owner_sid = owner.protocol.secret_id();
    let helper_sid = helper.protocol.secret_id();

    // The gate. `NoKeys` binds nothing to the contact, so both sides hold the
    // channel inert until the fingerprint is compared out of band — unlike
    // `InlineKeys` / `HashedKeys`, which are usable the moment pairing lands.
    let owner_channel = owner
        .protocol
        .channel_store
        .load(owner_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("owner channel_store.load failed")
        .expect("owner must have a channel after NoKeys pairing");
    assert_eq!(
        owner_channel.status(),
        ChannelStatus::Pending,
        "an unverified NoKeys channel must not be usable on the owner side"
    );
    let helper_channel = helper
        .protocol
        .channel_store
        .load(helper_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("helper channel_store.load failed")
        .expect("helper must have a channel after NoKeys pairing");
    assert_eq!(
        helper_channel.status(),
        ChannelStatus::Pending,
        "an unverified NoKeys channel must not be usable on the helper side"
    );

    assert!(
        owner
            .protocol
            .channel_store
            .load(
                owner_sid,
                ChannelQuery::Helper {
                    channel_id: pairing_channel_id
                }
            )
            .await
            .expect("owner channel_store.load failed")
            .is_none(),
        "owner must drop the transient pairing channel_id record"
    );
    assert!(
        helper
            .protocol
            .channel_store
            .load(
                helper_sid,
                ChannelQuery::Helper {
                    channel_id: pairing_channel_id
                }
            )
            .await
            .expect("helper channel_store.load failed")
            .is_none(),
        "helper must drop the transient pairing channel_id record"
    );

    let owner_fp = owner
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("owner get_fingerprint failed");
    let helper_fp = helper
        .protocol
        .get_fingerprint(channel_id)
        .await
        .expect("helper get_fingerprint failed");
    assert_eq!(
        owner_fp, helper_fp,
        "owner and helper fingerprints must match after NoKeys pairing"
    );

    // The real comparison opens it, on both sides independently.
    owner
        .protocol
        .verify_fingerprint(channel_id, &helper_fp)
        .await
        .expect("matching fingerprints must verify on the owner side");
    helper
        .protocol
        .verify_fingerprint(channel_id, &owner_fp)
        .await
        .expect("matching fingerprints must verify on the helper side");

    for (label, peer, sid) in [
        ("owner", &mut owner, owner_sid),
        ("helper", &mut helper, helper_sid),
    ] {
        let channel = peer
            .protocol
            .channel_store
            .load(sid, ChannelQuery::Helper { channel_id })
            .await
            .expect("channel_store.load failed")
            .expect("channel present");
        assert_eq!(
            channel.status(),
            ChannelStatus::Paired,
            "{label} channel must be usable once the fingerprint is confirmed"
        );
    }

    println!("Protocol NoKeys pairing flow test passed.");

    println!("=== Protocol NoKeys pairing — wrong nonce ===");

    let pairing_channel_id = ChannelId(9999);
    let real_nonce = 8888u64;
    let bad_nonce = 7777u64;
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let mut contact = owner
        .protocol
        .create_contact(
            Some(pairing_channel_id),
            ContactMode::NoKeys,
            Some(real_nonce),
        )
        .await
        .expect("owner.create_contact_no_keys failed");
    contact.nonce = bad_nonce;

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start(Pairing NoKeys, tampered nonce) failed");

    let helper_outbound = helper.drain();
    assert_eq!(helper_outbound.len(), 1);
    let (_dest, prepair_bytes) = &helper_outbound[0];
    // Refused on arrival, before the application is asked anything: a request
    // without the contact's nonce comes from someone who never saw it.
    let refused = owner
        .protocol
        .process(prepair_bytes)
        .await
        .expect_err("a PrePair with another nonce is refused");
    assert!(
        matches!(
            refused.source,
            Error::Pairing(PairingError::ProtocolViolation(_))
        ),
        "expected a nonce refusal, got: {refused:?}"
    );
    assert!(owner.drain().is_empty(), "no keys are published");

    println!("Protocol NoKeys pairing — wrong nonce test passed.");
}

/// Exercises the `derec.replica_id` wiring. Three scenarios:
///
/// 1. **Happy path**: two replica-configured peers complete a replica-mode
///    pairing; both sides' `Channel.replica_id` carries the *peer*'s id (the
///    bytes round-trip through `CommunicationInfo`).
/// 2. **Initiator missing replica_id**: `start(Pairing { kind: Replica })`
///    on a protocol built without `with_replica_id` fails fast with
///    `Error::ReplicaIdNotConfigured` — no bytes hit the wire.
/// 3. **Responder missing replica_id**: an incoming `PairRequest` with
///    `sender_kind == Replica` against a contact creator that has no
///    `replica_id` configured returns the same error from `process()`.
async fn run_replica_id_wiring_flow() {
    println!("=== Protocol replica_id wiring flow ===");

    let owner_id = 0x1111_2222_3333_4444u64;
    let helper_id = 0xAAAA_BBBB_CCCC_DDDDu64;
    let channel_id = ChannelId(1);

    let mut owner = Peer::with_replica_id("owner", "https://owner.example.com", owner_id);
    let mut helper = Peer::with_replica_id("helper", "https://helper.example.com", helper_id);

    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start(Pairing, kind=Replica) failed");

    let helper_to_owner = pump(&mut helper, &mut owner).await;
    let owner_to_helper = pump(&mut owner, &mut helper).await;
    let all_events: Vec<&DeRecEvent> = helper_to_owner
        .iter()
        .chain(owner_to_helper.iter())
        .collect();

    assert!(
        helper_to_owner
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "expected PairingCompleted for replica pairing"
    );

    let channel_id = extract_paired_channel_id(all_events.iter().copied(), channel_id)
        .expect("PairingCompleted for the replica handshake must fire");

    let owner_side = all_events.iter().any(|e| {
        matches!(
            e,
            DeRecEvent::ReplicaPaired { channel_id: c, peer_replica_id }
                if *c == channel_id && *peer_replica_id == helper_id
        )
    });
    assert!(
        owner_side,
        "owner-side ReplicaPaired must fire carrying helper_id",
    );

    let helper_side = all_events.iter().any(|e| {
        matches!(
            e,
            DeRecEvent::ReplicaPaired { channel_id: c, peer_replica_id }
                if *c == channel_id && *peer_replica_id == owner_id
        )
    });
    assert!(
        helper_side,
        "helper-side ReplicaPaired must fire carrying owner_id",
    );

    let owner_sid = owner.protocol.secret_id();
    let helper_sid = helper.protocol.secret_id();
    // Until the fingerprints are confirmed each side records only its peer:
    // a pairing in flight is not group membership.
    for (label, peer, own_id) in [("owner", &owner, owner_id), ("helper", &helper, helper_id)] {
        let sid = peer.protocol.secret_id();
        let roster = peer
            .protocol
            .channel_store
            .replicas(sid, ReplicaFilter::default())
            .await
            .expect("roster load");
        assert!(
            roster.iter().all(|m| m.replica_id.get() != own_id),
            "{label} holds no own row before confirming: {roster:?}"
        );
    }
    cross_confirm_fingerprint(&mut owner, &mut helper, channel_id).await;
    pump_many(&mut [&mut owner, &mut helper]).await;

    // Once confirmed, each side persists the whole roster — its own row and
    // the peer's — so the group is reconstructible from the store alone.
    let owner_roster = owner
        .protocol
        .channel_store
        .replicas(owner_sid, ReplicaFilter::default())
        .await
        .expect("owner roster load");
    let helper_roster = helper
        .protocol
        .channel_store
        .replicas(helper_sid, ReplicaFilter::default())
        .await
        .expect("helper roster load");

    let member = |roster: &[ReplicaMember], id: u64| -> ReplicaMember {
        roster
            .iter()
            .find(|m| m.replica_id.get() == id)
            .unwrap_or_else(|| panic!("roster must contain a row for replica {id:#x}"))
            .clone()
    };

    // Roles are absolute, not relative to the reader: both sides agree that
    // `owner_id` is the Source and `helper_id` is the Destination, and both
    // record every member against the one group channel.
    for roster in [owner_roster.as_slice(), helper_roster.as_slice()] {
        assert_eq!(member(roster, owner_id).role, ReplicaRole::Source);
        assert_eq!(member(roster, helper_id).role, ReplicaRole::Destination);
        assert_eq!(member(roster, owner_id).channel_id, channel_id);
        assert_eq!(member(roster, helper_id).channel_id, channel_id);
    }

    for roster in [owner_roster.as_slice(), helper_roster.as_slice()] {
        for id in [owner_id, helper_id] {
            assert!(
                !member(roster, id)
                    .communication_info
                    .contains_key("derec.replica_id"),
                "communication_info must not contain the reserved key"
            );
        }
    }

    println!("  happy path: both sides hold the same absolute roster ✓");

    let mut owner = Peer::with_replica_id("owner", "https://owner.example.com", owner_id);
    let mut helper_unconfigured = Peer::new("helper", "https://helper.example.com");

    let contact = owner
        .protocol
        .create_contact(Some(ChannelId(2)), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");

    let result = helper_unconfigured
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await;
    assert!(
        matches!(result, Err(Error::ReplicaIdNotConfigured)),
        "unconfigured initiator must refuse replica-mode start, got {result:?}"
    );
    assert!(
        helper_unconfigured.drain().is_empty(),
        "no outbound traffic should have been generated"
    );

    println!("  initiator without replica_id: ReplicaIdNotConfigured ✓");

    let mut owner_unconfigured = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::with_replica_id("helper", "https://helper.example.com", helper_id);

    let contact = owner_unconfigured
        .protocol
        .create_contact(Some(ChannelId(3)), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start should succeed (helper IS configured)");

    let mut from_helper = helper.drain();
    assert_eq!(
        from_helper.len(),
        1,
        "helper should have queued exactly one PairRequest"
    );
    let (_, pair_request_bytes) = from_helper.pop().unwrap();
    let err = owner_unconfigured
        .protocol
        .process(&pair_request_bytes)
        .await
        .expect_err("unconfigured responder must refuse replica-mode PairRequest");
    assert!(
        matches!(err.source, Error::ReplicaIdNotConfigured),
        "expected ReplicaIdNotConfigured on responder, got: {err}"
    );

    println!("  responder without replica_id: ReplicaIdNotConfigured ✓");

    println!("Protocol replica_id wiring flow test passed.");
}

/// Exercises `ProtectSecret` with a mixed target set of helpers and
/// replicas. Asserts that each replica target receives one
/// `StoreShareRequest` carrying the **full `Secret` payload** (tagged
/// with `share_algorithm = SHARE_ALGORITHM_REPLICA_SECRET = 1`),
/// distinct from the per-helper VSS share fragments.
async fn run_protect_secret_with_replica_targets_flow() {
    println!("=== Protocol ProtectSecret(replica targets) flow ===");

    let owner_id = 0xAAAA_AAAA_AAAA_AAAAu64;
    let replica_id = 0xBBBB_BBBB_BBBB_BBBBu64;
    let helper_a_channel = ChannelId(1);
    let helper_b_channel = ChannelId(2);
    let replica_channel = ChannelId(3);

    let mut owner = Peer::with_secret_id_and_replica_id(
        "owner",
        "https://owner.example.com",
        0xC0FFEE,
        owner_id,
    );
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut replica = Peer::with_replica_id("replica", "https://replica.example.com", replica_id);

    let helper_a_channel = pair(&mut owner, &mut helper_a, helper_a_channel).await;
    let helper_b_channel = pair(&mut owner, &mut helper_b, helper_b_channel).await;

    let replica_contact = owner
        .protocol
        .create_contact(Some(replica_channel), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");
    replica
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact: replica_contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("replica start(Pairing, kind=Replica) failed");
    let round_1 = pump(&mut replica, &mut owner).await;
    let round_2 = pump(&mut owner, &mut replica).await;
    let replica_channel =
        extract_paired_channel_id(round_1.iter().chain(round_2.iter()), replica_channel)
            .expect("PairingCompleted for the replica handshake must fire");

    let owner_sid = owner.protocol.secret_id();
    let owner_replica_member = owner
        .protocol
        .channel_store
        .load(
            owner_sid,
            ChannelQuery::Replica {
                channel_id: replica_channel,
                replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
            },
        )
        .await
        .expect("owner replica member load")
        .expect("owner must hold a member row for the peer it paired with");
    let ChannelRecord::Replica(owner_replica_member) = owner_replica_member else {
        panic!("a replica query must never return a helper record");
    };
    assert_eq!(owner_replica_member.role, ReplicaRole::Destination);

    let owner_fp = owner
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("owner fingerprint");
    let replica_fp = replica
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("replica fingerprint");
    assert_eq!(
        owner_fp, replica_fp,
        "owner and replica must derive the same fingerprint from K_replica"
    );
    owner
        .protocol
        .verify_fingerprint(replica_channel, &replica_fp)
        .await
        .expect("owner verify_fingerprint");
    replica
        .protocol
        .verify_fingerprint(replica_channel, &owner_fp)
        .await
        .expect("replica verify_fingerprint");

    let auto_publish = owner.transport.drain();
    assert!(
        auto_publish.is_empty(),
        "confirming a replica destination publishes nothing; the application publishes, got {} messages",
        auto_publish.len()
    );

    let secret_data = b"secret-payload-for-replica-and-helper".to_vec();
    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![0x01],
                name: "shared-secret".to_owned(),
                data: secret_data.clone(),
            }],
            description: Some("replica + helper distribution".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) with replica target failed");

    let protect_started: Vec<(ChannelId, u32)> = protect_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ProtectSecretStarted {
                channel_id,
                version,
                ..
            } => Some((*channel_id, *version)),
            _ => None,
        })
        .collect();
    // ProtectSecretStarted is keyed by channel, so it reports the helper leg
    // only: every group member shares one channel, and emitting per member
    // would produce indistinguishable duplicates. The replica leg reports
    // itself through ReplicaSyncFailed / ReplicaSyncComplete, which are keyed
    // by replica_id.
    assert_eq!(
        protect_started.len(),
        2,
        "start(ProtectSecret) must emit ProtectSecretStarted per helper channel, got {}",
        protect_started.len()
    );
    assert!(
        !protect_started
            .iter()
            .any(|(cid, _)| *cid == replica_channel),
        "the group channel must not appear in the helper-keyed started events"
    );
    let first_version = protect_started[0].1;
    for (_, v) in &protect_started {
        assert_eq!(
            *v, first_version,
            "every ProtectSecretStarted in the round must carry the same version"
        );
    }
    assert!(
        !protect_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ProtectSecretFailed { .. })),
        "happy-path ProtectSecret must not emit any ProtectSecretFailed events"
    );

    let outbound = owner.transport.drain();
    assert_eq!(
        outbound.len(),
        3,
        "expected three outbound StoreShareRequests (two helpers + one replica), got {}",
        outbound.len()
    );

    let helper_a_env = outbound
        .iter()
        .find(|(tp, _)| tp.uri == helper_a.uri)
        .expect("one envelope must route to helper-a");
    let replica_env = outbound
        .iter()
        .find(|(tp, _)| tp.uri == replica.uri)
        .expect("one envelope must route to the replica");

    let helper_a_sid = helper_a.protocol.secret_id();
    let replica_sid = replica.protocol.secret_id();
    let helper_a_key = match helper_a
        .protocol
        .secret_store
        .load(helper_a_sid, helper_a_channel, SecretKind::SharedKey)
        .await
        .expect("helper-a key load")
        .expect("helper-a shared key must exist")
    {
        SecretValue::SharedKey(k) => k,
        _ => panic!("helper-a SharedKey value mismatch"),
    };
    let replica_key = match replica
        .protocol
        .secret_store
        .load(replica_sid, replica_channel, SecretKind::SharedKey)
        .await
        .expect("replica key load")
        .expect("replica shared key must exist")
    {
        SecretValue::SharedKey(k) => k,
        _ => panic!("replica SharedKey value mismatch"),
    };

    let helper_msg = decode_store_share_request(&helper_a_env.1, &helper_a_key);
    assert_eq!(
        helper_msg.share_algorithm, 0,
        "helper envelope must carry VSS share (algorithm 0), got {}",
        helper_msg.share_algorithm
    );

    let replica_msg = decode_store_share_request(&replica_env.1, &replica_key);
    assert_eq!(
        replica_msg.share_algorithm, 1,
        "replica envelope must carry full secret (algorithm 1 = REPLICA_SECRET), got {}",
        replica_msg.share_algorithm
    );

    assert!(
        contains_subslice(&replica_msg.share, &secret_data),
        "replica envelope must contain the original secret payload (full secret)"
    );

    assert!(
        !contains_subslice(&helper_msg.share, &secret_data),
        "helper VSS fragment must NOT contain the raw secret bytes",
    );

    assert_eq!(helper_msg.secret_id, replica_msg.secret_id);
    assert_eq!(helper_msg.version, replica_msg.version);

    println!(
        "  helper envelope: share_algorithm=0 (VSS), {}B  ✓",
        helper_msg.share.len()
    );
    println!(
        "  replica envelope: share_algorithm=1 (full secret), {}B, contains secret  ✓",
        replica_msg.share.len()
    );

    println!("  -- receiver-side replica dispatch --");

    let replica_events = replica
        .protocol
        .process(&replica_env.1)
        .await
        .expect("replica.process(StoreShareRequest) must succeed");
    // First sync for this secret_id on this device: the library installs it
    // and reports an install, not an update.
    let received = replica_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSecretInstalled {
                channel_id: c,
                from_replica_id,
                author_replica_id,
                secret_id,
                version: _,
                secret,
                shares,
            } if *c == replica_channel => Some((
                *from_replica_id,
                *author_replica_id,
                *secret_id,
                secret.clone(),
                shares.clone(),
            )),
            _ => None,
        })
        .expect("replica.process should emit ReplicaSecretInstalled on the first sync");
    let (received_from, received_author, received_secret_id, received_secret, shares) = received;
    assert_eq!(
        received_from, owner_id,
        "from_replica_id must be owner's id"
    );
    assert_eq!(
        received_author,
        Some(owner_id),
        "the publisher is recorded as the version's author"
    );
    assert_eq!(received_secret_id, 0xC0FFEE, "secret_id mismatch");
    assert_eq!(
        received_secret.secrets.len(),
        1,
        "secret must carry one user secret"
    );
    assert_eq!(
        received_secret.secrets[0].data, secret_data,
        "secret.secrets[0].data must round-trip the original user secret"
    );
    assert_eq!(
        shares.len(),
        2,
        "composite must carry the helper-share map (2 helpers)"
    );
    let share_channel_ids: BTreeSet<u64> = shares.iter().map(|s| s.channel_id).collect();
    assert_eq!(
        share_channel_ids,
        BTreeSet::from([helper_a_channel.0, helper_b_channel.0]),
        "ChannelShare entries must be keyed by the two helper channel ids",
    );
    for s in &shares {
        assert!(
            !s.committed_share.is_empty(),
            "ChannelShare.committed_share must be non-empty bytes"
        );
    }

    assert_eq!(
        received_secret.helpers.len(),
        2,
        "secret.helpers must contain one entry per paired helper (got {})",
        received_secret.helpers.len()
    );
    let helper_channel_ids: BTreeSet<u64> = received_secret
        .helpers
        .iter()
        .map(|h| h.channel_id)
        .collect();
    assert_eq!(
        helper_channel_ids,
        BTreeSet::from([helper_a_channel.0, helper_b_channel.0]),
        "secret.helpers must carry both helper channel ids"
    );
    for h in &received_secret.helpers {
        assert_eq!(
            h.shared_key.len(),
            32,
            "HelperInfo.shared_key must be a 32-byte symmetric key"
        );
    }

    let replicas_group = received_secret
        .replicas
        .as_ref()
        .expect("secret.replicas must be populated when a Destination is paired");
    assert_eq!(
        replicas_group.channel_id, replica_channel.0,
        "the group channel is carried once, not per member"
    );
    assert_eq!(
        replicas_group.members.len(),
        2,
        "the roster carries the source and the destination (got {})",
        replicas_group.members.len()
    );

    let member = |id: u64| -> &ReplicaInfo {
        replicas_group
            .members
            .iter()
            .find(|m| m.replica_id == id)
            .unwrap_or_else(|| panic!("roster must contain replica {id:#x}"))
    };
    // The source names itself: without its own entry the roster cannot say
    // who originated the secret.
    assert_eq!(
        member(owner_id).role,
        ReplicaRole::Source as i32,
        "the writer's own entry carries role Source"
    );
    let destination = member(replica_id);
    assert_eq!(
        destination.role,
        ReplicaRole::Destination as i32,
        "ReplicaInfo.role must be Destination"
    );
    assert_eq!(
        destination.transports[0].uri, replica.uri,
        "ReplicaInfo.transports[0].uri must echo the Destination's URI"
    );

    println!(
        "  replica received: from={:x}, secret_id={:x}, secret: {} entry(s) / {} helper(s) / {} replica(s), {} helper share(s)  ✓",
        received_from,
        received_secret_id,
        received_secret.secrets.len(),
        received_secret.helpers.len(),
        received_secret
            .replicas
            .as_ref()
            .map_or(0, |g| g.members.len()),
        shares.len()
    );

    let mut replica_outbound = replica.transport.drain();
    assert_eq!(
        replica_outbound.len(),
        1,
        "replica must auto-ack with exactly one StoreShareResponse"
    );
    let (_, ack_bytes) = replica_outbound.pop().unwrap();

    let owner_events = owner
        .protocol
        .process(&ack_bytes)
        .await
        .expect("owner.process(StoreShareResponse) on replica channel must succeed");
    let acked = owner_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSecretAcked {
                channel_id: c,
                from_replica_id,
                status,
                memo,
                ..
            } if *c == replica_channel => Some((*from_replica_id, *status, memo.clone())),
            _ => None,
        })
        .expect("owner.process should emit ReplicaSecretAcked");
    assert_eq!(
        acked.0, replica_id,
        "ReplicaSecretAcked.from_replica_id must be replica's id"
    );
    assert_eq!(
        acked.1, 0,
        "expected StatusEnum::Ok (0), got status={}",
        acked.1
    );
    println!(
        "  owner received ack: from={:x}, status={}, memo={:?}  ✓",
        acked.0, acked.1, acked.2
    );

    println!("Protocol ProtectSecret(replica targets) flow test passed.");
}

/// Decode and decrypt a `StoreShareRequest` envelope using the given
/// shared key. Panics on any malformed input — only used by e2e tests
/// where the envelope shape is guaranteed by the sender path.
///
/// The envelope is a `DeRecMessage` proto whose `message` field carries
/// the channel-encrypted inner ciphertext; `extract_inner_message` only
/// handles the decryption step, so we decode the outer envelope here.
fn decode_store_share_request(
    envelope_bytes: &[u8],
    shared_key: &derec_library::types::SharedKey,
) -> derec_proto::StoreShareRequestMessage {
    use derec_library::derec_message::extract_inner_message;
    use prost::Message as _;

    let envelope = derec_proto::DeRecMessage::decode(envelope_bytes)
        .expect("envelope must be a valid DeRecMessage proto");
    let inner = extract_inner_message(&envelope.message, shared_key)
        .expect("envelope inner ciphertext must decrypt with the channel shared key");
    match inner {
        MessageBody::StoreShareRequest(req) => req,
        _ => panic!(
            "expected StoreShareRequest, got {:?}",
            any::type_name_of_val(&inner)
        ),
    }
}

/// Fan out a `ProtectSecret` to two helpers where the owner's
/// transport is set to fail sends to helper-b's endpoint. The round
/// must emit `ProtectSecretStarted` for helper-a and
/// `ProtectSecretFailed { error }` for helper-b — the failure on b
/// must not short-circuit the fan-out or cause the whole call to Err.
async fn run_protect_secret_per_target_failure_flow() {
    println!("=== Protocol ProtectSecret per-target failure flow test ===");

    let channel_a = ChannelId(1);
    let channel_b = ChannelId(2);
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 42);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");

    let channel_a = pair(&mut owner, &mut helper_a, channel_a).await;
    let channel_b = pair(&mut owner, &mut helper_b, channel_b).await;

    owner.transport.fail_uri(helper_b.uri.clone());

    let events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1, 2, 3],
                name: "per-target-failure".to_owned(),
                data: b"payload".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("start(ProtectSecret) must not Err on per-target failure");

    let (started, failed): (Vec<_>, Vec<_>) = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                DeRecEvent::ProtectSecretStarted { .. } | DeRecEvent::ProtectSecretFailed { .. }
            )
        })
        .partition(|e| matches!(e, DeRecEvent::ProtectSecretStarted { .. }));

    assert_eq!(
        started.len(),
        1,
        "expected exactly one ProtectSecretStarted (helper-a); got {} started + {} failed",
        started.len(),
        failed.len()
    );
    assert_eq!(
        failed.len(),
        1,
        "expected exactly one ProtectSecretFailed (helper-b); got {} started + {} failed",
        started.len(),
        failed.len()
    );

    match started[0] {
        DeRecEvent::ProtectSecretStarted { channel_id, .. } => assert_eq!(
            *channel_id, channel_a,
            "the started event must be for helper-a"
        ),
        _ => unreachable!(),
    }
    match failed[0] {
        DeRecEvent::ProtectSecretFailed {
            channel_id, error, ..
        } => {
            assert_eq!(
                *channel_id, channel_b,
                "the failed event must be for helper-b"
            );
            assert_eq!(
                error,
                &Error::TransportSendFailed.to_string(),
                "ProtectSecretFailed.error must carry the transport failure"
            );
        }
        _ => unreachable!(),
    }
    println!(
        "  helper-a: ProtectSecretStarted ✓   helper-b: ProtectSecretFailed(\"{}\")  ✓",
        match failed[0] {
            DeRecEvent::ProtectSecretFailed { error, .. } => error.as_str(),
            _ => "",
        }
    );

    println!("Protocol ProtectSecret per-target failure flow test passed.");
}

async fn run_sharing_flow() {
    println!("=== Protocol sharing flow test ===");

    let channel_a = ChannelId(1);
    let channel_b = ChannelId(2);
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 42);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");

    let channel_a = pair(&mut owner, &mut helper_a, channel_a).await;
    let channel_b = pair(&mut owner, &mut helper_b, channel_b).await;
    println!("Pairing complete — distributing a secret (threshold=2, helpers=2)");

    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1, 2, 3],
                name: "e2e-test secret".to_owned(),
                data: b"super-secret-value".to_vec(),
            }],
            description: Some("e2e-test distribution".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");

    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    let stored_for = |cid: ChannelId| {
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ShareStored { channel_id, .. } if *channel_id == cid))
    };
    assert!(stored_for(channel_a), "expected ShareStored on helper-a");
    assert!(stored_for(channel_b), "expected ShareStored on helper-b");

    let confirmed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { .. }))
        .count();
    assert_eq!(
        confirmed, 2,
        "expected ShareConfirmed from both helpers (got {confirmed})"
    );

    println!("Protocol sharing flow test passed.");
}

/// Start one `ProtectSecret` round on `owner` and return the version it
/// distributes. Nothing is delivered.
async fn start_protect_round(owner: &mut Peer, round: u32) -> u32 {
    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![3],
                name: "kept".to_owned(),
                data: format!("round-{round}").into_bytes(),
            }],
            description: Some(format!("round {round}")),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed")
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it distributes")
}

/// The versions `helper` holds on `channel_id`, ascending.
async fn held_versions(helper: &Peer, channel_id: ChannelId) -> Vec<u32> {
    let mut versions: Vec<u32> = helper
        .protocol
        .share_store
        .load(helper.protocol.secret_id(), channel_id, &[])
        .await
        .expect("helper share load failed")
        .into_iter()
        .map(|share| share.version)
        .collect();
    versions.sort_unstable();
    versions
}

/// A Helper applies each request's `keepVersion` through
/// `DeRecShareStore::remove_versions`. HelperB refuses v3, so v3 falls short
/// and v4 keeps v2: every helper ends up holding exactly v2 and v4, and v3
/// reaches HelperA's store as the version to remove.
async fn run_helper_keep_version_flow() {
    println!("=== Protocol helper keepVersion flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 43);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(21)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(22)).await;

    for round in 1..=4 {
        helper_b.protocol.share_store.refuse_saves = round == 3;
        start_protect_round(&mut owner, round).await;
        pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    }

    for (helper, channel_id) in [(&helper_a, channel_a), (&helper_b, channel_b)] {
        assert_eq!(
            held_versions(helper, channel_id).await,
            vec![2, 4],
            "[{}] must keep exactly versions [2, 4]",
            helper.label
        );
    }
    assert!(
        helper_a.protocol.share_store.removed.contains(&vec![3]),
        "[helper-a] remove_versions must reach the store with [3]"
    );
    println!("  v3 fell short, so v4 kept v2 and removed v3 from helper-a  ✓");

    println!("Protocol helper keepVersion flow test passed.");
}

/// HelperB refuses v2, so v2's round falls short and the owner keeps v1
/// when it sends v3. HelperA drops v2 and HelperB had nothing to drop: both
/// end up holding exactly v1 and v3.
async fn run_owner_keep_version_across_a_missed_round_flow() {
    println!("=== Protocol owner keepVersion across a missed round flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 44);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(31)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(32)).await;

    assert_eq!(start_protect_round(&mut owner, 1).await, 1);
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    helper_b.protocol.share_store.refuse_saves = true;
    assert_eq!(start_protect_round(&mut owner, 2).await, 2);
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    helper_b.protocol.share_store.refuse_saves = false;
    assert_eq!(held_versions(&helper_a, channel_a).await, vec![1, 2]);
    assert_eq!(held_versions(&helper_b, channel_b).await, vec![1]);
    println!("  v2 stored by HelperA only, so its round fell short  ✓");

    assert_eq!(start_protect_round(&mut owner, 3).await, 3);
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    for (helper, channel_id) in [(&helper_a, channel_a), (&helper_b, channel_b)] {
        assert_eq!(
            held_versions(helper, channel_id).await,
            vec![1, 3],
            "[{}] must hold exactly [1, 3] after the v3 round",
            helper.label
        );
        println!(
            "  [{}] holds exactly [1, 3] after the v3 round  ✓",
            helper.label
        );
    }

    println!("Protocol owner keepVersion across a missed round flow test passed.");
}

/// An Owner challenges its Helpers to prove they still hold the shares it
/// distributed, and both answers check out.
///
/// The fourth of the four flows an owner is expected to be able to drive, and
/// the one that had no end-to-end coverage. Everything about it is a
/// round-trip between two devices — the Owner hashes the bytes it recorded
/// when it distributed, the Helper hashes the bytes it stored — so a
/// single-process unit test cannot see a disagreement between the two sides.
async fn run_verification_flow() {
    println!("=== Protocol verification flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 42);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");

    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(2)).await;

    // Pairing can auto-publish, so the version to verify is the one this
    // round reports rather than whichever share happens to land first.
    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1],
                name: "verifiable secret".to_owned(),
                data: b"bytes-to-be-proven".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    let version = protect_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: owner_sid,
            version,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");

    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    let verified: HashSet<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerified { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        verified.contains(&channel_a) && verified.contains(&channel_b),
        "both helpers must prove possession; verified {verified:?}"
    );

    println!("Protocol verification flow test passed.");
}

/// A Replica Destination that received a mirrored vault can verify the Helpers
/// holding that vault's shares.
///
/// The Destination never spoke to those Helpers and never split the secret
/// itself: the roster gives it each Helper's channel and key, and the
/// accompanying share map gives it the committed bytes to hash a proof
/// against. Both halves are required, which is what this asserts — the map
/// used to be surfaced to the application and dropped from the stores, so a
/// Destination could challenge every Helper, receive every answer, and reject
/// all of them for having nothing to compare against.
///
/// Two independent processes are what made the original report credible, and
/// two independent `Peer`s with separate stores are what reproduce it here:
/// the Destination reads back only what its own hydration wrote.
async fn run_unconfirmed_destination_ignores_the_copy_flow() {
    println!("=== Protocol unconfirmed replica destination flow test ===");

    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://source.example.com",
        0xC0FFEE,
        0x5050_5050_5050_5050,
    );
    let mut destination = Peer::with_replica_id(
        "destination",
        "https://destination.example.com",
        0xDE57_DE57_DE57_DE57,
    );

    let replica_channel =
        pair_replica_handshake(&mut source, &mut destination, ChannelId(31)).await;
    let destination_fp = destination
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("destination fingerprint");
    source
        .protocol
        .verify_fingerprint(replica_channel, &destination_fp)
        .await
        .expect("the source must accept the matching fingerprint");
    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: Vec::new(),
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("the source's application publishes once the source confirmed");

    let early = pump(&mut source, &mut destination).await;
    assert!(
        early.iter().any(|e| matches!(
            e,
            DeRecEvent::MessageIgnored {
                channel_id,
                reason: IgnoreReason::PendingVerification,
                ..
            } if *channel_id == replica_channel
        )),
        "a copy that arrives before the destination confirms must be ignored, got {early:?}"
    );
    assert!(
        !early.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretInstalled { .. }
                | DeRecEvent::ReplicaSecretReceived { .. }
                | DeRecEvent::ReplicaSecretAcked { .. }
        )),
        "nothing may be installed or acknowledged before the destination confirms: {early:?}"
    );
    println!("  copy sent before the destination confirmed was ignored  ✓");

    let source_fp = source
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("source fingerprint");
    destination
        .protocol
        .verify_fingerprint(replica_channel, &source_fp)
        .await
        .expect("the destination must accept the matching fingerprint");
    destination
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("destination start(ReplicaDiscovery) failed");
    let catch_up = pump(&mut destination, &mut source).await;
    assert!(
        catch_up.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretInstalled { secret_id, .. } if *secret_id == 0xC0FFEE
        )),
        "after confirming, ReplicaDiscovery must install the copy under the source's secret id, got {catch_up:?}"
    );
    println!("  destination pulled the copy with ReplicaDiscovery after confirming  ✓");

    println!("Protocol unconfirmed replica destination flow test passed.\n");
}

async fn run_replica_mirror_then_verify_flow() {
    println!("=== Protocol replica mirror-then-verify flow test ===");

    let source_id = 0xAAAA_AAAA_AAAA_AAAAu64;
    let destination_id = 0xBBBB_BBBB_BBBB_BBBBu64;

    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://source.example.com",
        0xC0FFEE,
        source_id,
    );
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut destination = Peer::with_replica_id(
        "destination",
        "https://destination.example.com",
        destination_id,
    );

    let channel_a = pair(&mut source, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut source, &mut helper_b, ChannelId(2)).await;

    // Replica pairing: the Destination joins the group the Source owns.
    let contact = source
        .protocol
        .create_contact(Some(ChannelId(3)), ContactMode::InlineKeys, None)
        .await
        .expect("source.create_contact failed");
    destination
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("destination start(Pairing, kind=ReplicaDestination) failed");
    let round_1 = pump(&mut destination, &mut source).await;
    let round_2 = pump(&mut source, &mut destination).await;
    let replica_channel =
        extract_paired_channel_id(round_1.iter().chain(round_2.iter()), ChannelId(3))
            .expect("PairingCompleted for the replica handshake must fire");

    // A replica channel counts as paired only once both sides confirm the
    // fingerprint derived from K_replica, so this is what puts the Destination
    // on the publish roster at all.
    let source_fp = source
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("source fingerprint");
    let destination_fp = destination
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("destination fingerprint");
    source
        .protocol
        .verify_fingerprint(replica_channel, &destination_fp)
        .await
        .expect("source verify_fingerprint");
    destination
        .protocol
        .verify_fingerprint(replica_channel, &source_fp)
        .await
        .expect("destination verify_fingerprint");

    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1],
                name: "mirrored secret".to_owned(),
                data: b"vault-contents".to_vec(),
            }],
            description: Some("mirror round".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("source start(ProtectSecret) failed");

    let mirror_events =
        pump_many(&mut [&mut source, &mut helper_a, &mut helper_b, &mut destination]).await;

    let (mirrored_version, mirrored_share_count) = mirror_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSecretReceived {
                version, shares, ..
            }
            | DeRecEvent::ReplicaSecretInstalled {
                version, shares, ..
            } => Some((*version, shares.len())),
            _ => None,
        })
        .expect("the destination must report the mirrored vault");
    assert_eq!(
        mirrored_share_count, 2,
        "the mirrored payload must carry one share per helper, got {mirrored_share_count}"
    );

    // The Destination now acts as the owner of the vault it received, over its
    // own partition — it was never configured with the Source's `secret_id`.
    let destination_sid = destination.protocol.secret_id();
    // The share map landed under this device's own partition, tagged with the
    // Source's `secret_id` as the secret it belongs to.
    for ch in [channel_a, channel_b] {
        let tracked = destination
            .protocol
            .share_store
            .load(destination_sid, ch, &[mirrored_version])
            .await
            .expect("destination share load");
        assert_eq!(
            tracked.len(),
            1,
            "the destination must hold a tracking share for helper channel {} \
             at the mirrored version",
            ch.0
        );
        assert!(
            !tracked[0].bytes.is_empty(),
            "the tracking share must carry the committed bytes the helper holds"
        );
    }

    destination
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: destination_sid,
            version: mirrored_version,
            target: Target::All,
        })
        .await
        .expect("destination start(VerifyShares) failed");

    let events =
        pump_many(&mut [&mut source, &mut helper_a, &mut helper_b, &mut destination]).await;

    let verified: HashSet<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerified { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        verified.contains(&channel_a) && verified.contains(&channel_b),
        "a destination holding a mirrored vault must verify the helpers that \
         hold its shares; verified {verified:?}"
    );

    // ---- and again, for a version the Destination pulled rather than received.
    //
    // A member that falls behind catches up by asking a peer, and the answer
    // carries the same share map a push would have. Without it, how a member
    // became current would decide whether it can verify — the pulled path
    // used to serve the secret alone and leave the puller unable to check any
    // Helper.
    let missed = source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1],
                name: "mirrored secret".to_owned(),
                data: b"vault-contents-v2".to_vec(),
            }],
            description: Some("round the destination misses".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("source start(ProtectSecret) failed");
    let missed_version = missed
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report its version");
    assert!(missed_version > mirrored_version);

    // Deliver this round to the Helpers only: the Destination's copy is
    // dropped on the floor, which is what leaves it behind.
    for (tp, bytes) in source.drain() {
        if tp.uri == helper_a.uri {
            deliver(&mut helper_a, &bytes).await;
        } else if tp.uri == helper_b.uri {
            deliver(&mut helper_b, &bytes).await;
        }
    }
    let _ = pump_many(&mut [&mut source, &mut helper_a, &mut helper_b]).await;

    destination
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("destination start(ReplicaDiscovery) failed");
    let caught_up =
        pump_many(&mut [&mut source, &mut helper_a, &mut helper_b, &mut destination]).await;
    assert!(
        caught_up.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretReceived { version, .. } if *version == missed_version
        )),
        "the catch-up must hydrate the version the destination missed; got {caught_up:?}"
    );

    destination
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: destination_sid,
            version: missed_version,
            target: Target::All,
        })
        .await
        .expect("destination start(VerifyShares) after catch-up failed");
    let events =
        pump_many(&mut [&mut source, &mut helper_a, &mut helper_b, &mut destination]).await;
    let verified: HashSet<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerified { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        verified.contains(&channel_a) && verified.contains(&channel_b),
        "a version obtained by catch-up must be as verifiable as one received \
         by push; verified {verified:?}"
    );

    println!("Protocol replica mirror-then-verify flow test passed.");
}

/// A Destination can verify the versions it was synced, and only those.
///
/// The sequence a consumer reported: Alice protects a secret across three
/// helpers (v1), *then* pairs Bob as a Destination, which re-publishes as v2
/// and syncs it. Bob was never told anything about v1, so the two devices end
/// up with deliberately different reach:
///
/// - both hold tracking shares for v2 and both can verify it
/// - only Alice holds v1, so only Alice can verify it
///
/// Bob asking about v1 is refused because Bob has no reference bytes to hash,
/// not because anything is wrong with the helpers — they answer that challenge
/// perfectly well. Asserted here because "the destination cannot verify" and
/// "the destination cannot verify *this* version" look identical from an
/// application's logs, and only the second one is correct.
/// A published roster describes every member the same way — the device that
/// published it included.
///
/// Each device advertises two endpoints and a name. A peer's row is recorded
/// from what that peer advertised at pairing; the publisher's own row must
/// carry the same: every endpoint, in preference order, and its
/// `communication_info`. Anything rebuilding the group from a `Secret` —
/// a destination adopting the copy, a device restoring — can otherwise
/// neither name nor reach the member that wrote it.
async fn run_replica_roster_describes_every_member_flow() {
    println!("=== Protocol replica roster describes every member flow test ===");

    let source_id = 0xCCCC_CCCC_CCCC_CCCCu64;
    let destination_id = 0xDDDD_DDDD_DDDD_DDDDu64;

    let identity = |label: &'static str, name: &str, replica_id: u64| {
        let uri = format!("https://{label}.example.com");
        let endpoints = vec![uri.clone(), format!("grpcs://{label}.example.com:443")];
        let transport = InProcessTransport::new();
        let protocol = DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports(endpoints.iter().map(String::as_str).collect::<Vec<_>>())
            .with_threshold(2)
            .with_replica_id(replica_id)
            .with_communication_info(HashMap::from([("name".to_owned(), name.to_owned())]))
            .build()
            .expect("test fixture: builder.build() should succeed");
        let peer = Peer {
            label,
            uri,
            protocol,
            transport,
        };
        (peer, endpoints)
    };
    let (mut source, source_endpoints) = identity("roster-source", "Alice-1", source_id);
    let (mut destination, destination_endpoints) =
        identity("roster-destination", "Alice-2", destination_id);

    let pairing_channel = ChannelId(0x0570);
    let group_channel =
        pair_replica_handshake(&mut source, &mut destination, pairing_channel).await;
    cross_confirm_fingerprint(&mut source, &mut destination, group_channel).await;
    let _ = pump_many(&mut [&mut source, &mut destination]).await;

    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1],
                name: "roster secret".to_owned(),
                data: b"roster-contents".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("source start(ProtectSecret) failed");
    let events = pump_many(&mut [&mut source, &mut destination]).await;

    let secret = events
        .iter()
        .rev()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSecretReceived { secret, .. }
            | DeRecEvent::ReplicaSecretInstalled { secret, .. } => Some(secret.clone()),
            _ => None,
        })
        .expect("the destination must receive the published secret");

    let describe = |transports: &[TransportProtocol], info: &HashMap<String, String>| {
        (
            transports.iter().map(|t| t.uri.clone()).collect::<Vec<_>>(),
            info.get("name").cloned(),
        )
    };
    let expected = |endpoints: &[String], name: &str| (endpoints.to_vec(), Some(name.to_owned()));

    let members = secret.replicas.expect("roster is present").members;
    assert_eq!(
        members.len(),
        2,
        "both members are published, got {members:?}"
    );
    for (replica_id, endpoints, name) in [
        (source_id, &source_endpoints, "Alice-1"),
        (destination_id, &destination_endpoints, "Alice-2"),
    ] {
        let member = members
            .iter()
            .find(|m| m.replica_id == replica_id)
            .unwrap_or_else(|| panic!("member {replica_id:#x} missing from {members:?}"));
        assert_eq!(
            describe(&member.transports, &member.communication_info),
            expected(endpoints, name),
            "published row for {name}"
        );
    }
    println!("  published roster names and reaches the writer as well as its peer  ✓");

    // The destination now holds the group as the roster described it. Its
    // record of the source must be as complete as its record of itself.
    let destination_sid = destination.protocol.secret_id();
    let stored = destination
        .protocol
        .channel_store
        .replicas(destination_sid, ReplicaFilter::default())
        .await
        .expect("destination roster");
    for (replica_id, endpoints, name) in [
        (source_id, &source_endpoints, "Alice-1"),
        (destination_id, &destination_endpoints, "Alice-2"),
    ] {
        let member = stored
            .iter()
            .find(|m| m.replica_id == ReplicaId::new(replica_id).expect("non-zero replica id"))
            .unwrap_or_else(|| panic!("destination holds no row for {replica_id:#x}"));
        assert_eq!(
            describe(&member.transports, &member.communication_info),
            expected(endpoints, name),
            "destination's stored row for {name}"
        );
    }
    println!("  destination stores every member, itself included, the same way  ✓");

    println!("Protocol replica roster describes every member flow test passed.\n");
}

async fn run_replica_verifies_only_synced_versions_flow() {
    println!("=== Protocol replica verifies only synced versions flow ===");

    let alice_replica_id = 0xA11CEu64;
    let bob_replica_id = 0xB0Bu64;

    let mut alice = Peer::with_secret_id_and_replica_id(
        "alice",
        "https://alice.example.com",
        0xC0FFEE,
        alice_replica_id,
    );
    let mut h1 = Peer::new("helper-1", "https://helper-1.example.com");
    let mut h2 = Peer::new("helper-2", "https://helper-2.example.com");
    let mut h3 = Peer::new("helper-3", "https://helper-3.example.com");
    let mut bob = Peer::with_replica_id("bob", "https://bob.example.com", bob_replica_id);

    let c1 = pair(&mut alice, &mut h1, ChannelId(1)).await;
    let c2 = pair(&mut alice, &mut h2, ChannelId(2)).await;
    let c3 = pair(&mut alice, &mut h3, ChannelId(3)).await;
    let helper_channels = [c1, c2, c3];

    // v1 — three helpers, no Bob yet.
    let v1 = alice
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1],
                name: "wallet".to_owned(),
                data: b"alice-secret-v1".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("alice start(ProtectSecret) v1 failed")
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("v1 must report a version");
    pump_many(&mut [&mut alice, &mut h1, &mut h2, &mut h3]).await;

    // Bob joins. Confirming the fingerprint is what puts him on the roster,
    // and the pair-completion auto-publish is what carries v2 to him.
    let contact = alice
        .protocol
        .create_contact(Some(ChannelId(4)), ContactMode::InlineKeys, None)
        .await
        .expect("alice.create_contact failed");
    bob.protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("bob start(Pairing, kind=ReplicaDestination) failed");
    let r1 = pump(&mut bob, &mut alice).await;
    let r2 = pump(&mut alice, &mut bob).await;
    let replica_channel = extract_paired_channel_id(r1.iter().chain(r2.iter()), ChannelId(4))
        .expect("PairingCompleted for the replica handshake must fire");

    let alice_fp = alice
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("alice fingerprint");
    let bob_fp = bob
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("bob fingerprint");
    alice
        .protocol
        .verify_fingerprint(replica_channel, &bob_fp)
        .await
        .expect("alice verify_fingerprint");
    bob.protocol
        .verify_fingerprint(replica_channel, &alice_fp)
        .await
        .expect("bob verify_fingerprint");
    publish_after_confirming(&mut alice).await;

    let joined = pump_many(&mut [&mut alice, &mut h1, &mut h2, &mut h3, &mut bob]).await;
    let (v2, synced_secret) = joined
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSecretReceived {
                version, secret, ..
            }
            | DeRecEvent::ReplicaSecretInstalled {
                version, secret, ..
            } => Some((*version, secret.clone())),
            _ => None,
        })
        .expect("bob must be synced when he joins the roster");

    // A synced Destination must not be put through `restore`. The sync already
    // installed everything restore would write — helper channels and keys, the
    // group, the snapshot — plus the tracking shares restore deliberately does
    // not write. So restore here is a strict downgrade, and the library says so
    // rather than letting it happen.
    //
    // Worth asserting because the refusal is easy to read as an obstacle and
    // clear away: an application that wipes the namespace to get past it
    // destroys the share map the sync just wrote, and restore does not put it
    // back. The destination then cannot verify a version it could verify a
    // moment earlier.
    let restored = bob.protocol.restore(&synced_secret, v2, v2, &[]).await;
    assert!(
        matches!(restored, Err(Error::Restore(RestoreError::AlreadyRestored))),
        "a synced destination is already provisioned; restore must refuse it, got {restored:?}"
    );
    assert!(
        v2 > v1,
        "joining must publish a newer version (v1={v1}, v2={v2})"
    );

    // The stores are what decide verifiability, so assert them directly.
    let alice_sid = alice.protocol.secret_id();
    let bob_sid = bob.protocol.secret_id();
    for ch in helper_channels {
        for (label, sid, store, version, expected) in [
            ("alice", alice_sid, &alice.protocol.share_store, v1, 1),
            ("alice", alice_sid, &alice.protocol.share_store, v2, 1),
            ("bob", bob_sid, &bob.protocol.share_store, v1, 0),
            ("bob", bob_sid, &bob.protocol.share_store, v2, 1),
        ] {
            let rows = store
                .load(sid, ch, &[version])
                .await
                .expect("share load")
                .len();
            assert_eq!(
                rows, expected,
                "{label} must hold {expected} tracking share(s) for helper {} at v{version}",
                ch.0
            );
        }
    }

    // Both verify v2 against all three helpers.
    for (who, sid) in [("alice", alice_sid), ("bob", bob_sid)] {
        let peer = if who == "alice" { &mut alice } else { &mut bob };
        peer.protocol
            .start(DeRecFlow::VerifyShares {
                secret_id: sid,
                version: v2,
                target: Target::All,
            })
            .await
            .unwrap_or_else(|e| panic!("{who} start(VerifyShares v{v2}) failed: {e}"));
        let events = pump_many(&mut [&mut alice, &mut h1, &mut h2, &mut h3, &mut bob]).await;
        let verified: HashSet<ChannelId> = events
            .iter()
            .filter_map(|e| match e {
                DeRecEvent::ShareVerified { channel_id, .. } => Some(*channel_id),
                _ => None,
            })
            .collect();
        assert!(
            helper_channels.iter().all(|c| verified.contains(c)),
            "{who} must verify v{v2} against all three helpers; verified {verified:?}"
        );
    }

    // Alice verifies v1; Bob cannot, and the failure names the missing local
    // proof rather than blaming the helper.
    alice
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: alice_sid,
            version: v1,
            target: Target::All,
        })
        .await
        .expect("alice start(VerifyShares v1) failed");
    let events = pump_many(&mut [&mut alice, &mut h1, &mut h2, &mut h3, &mut bob]).await;
    let verified: HashSet<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerified { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        helper_channels.iter().all(|c| verified.contains(c)),
        "alice must verify v1 against all three helpers; verified {verified:?}"
    );

    // Bob holds no v1 bytes, so there is nothing to check an answer against:
    // each channel fails locally with `NoProof` and no challenge is sent.
    let events = bob
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: bob_sid,
            version: v1,
            target: Target::All,
        })
        .await
        .expect("a missing proof fails its channel, not the round");
    let no_proof: HashSet<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::VerifySharesFailed {
                channel_id,
                reason: VerifyFailureReason::NoProof,
                ..
            } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        helper_channels.iter().all(|c| no_proof.contains(c)),
        "bob holds no v1 bytes, so every helper channel fails with NoProof; got {events:?}"
    );
    assert!(
        bob.drain().is_empty(),
        "no v1 challenge is sent without a proof to check the answer against"
    );

    println!("  alice: v{v1} ✓ v{v2} ✓   bob: v{v1} NoProof (never synced) v{v2} ✓  ✓");
    println!("Protocol replica verifies only synced versions flow test passed.");
}

async fn run_discovery_and_recovery_flow() {
    println!("=== Protocol discovery & recovery flow test ===");

    let channel_a = ChannelId(1);
    let channel_b = ChannelId(2);
    let recovery_channel_a = ChannelId(100);
    let recovery_channel_b = ChannelId(101);
    let secret_id_bytes = vec![9_u8, 9, 9];
    let protected_secret_id: u64 = 7777;
    let secret_data = b"correct horse battery staple".to_vec();

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", protected_secret_id);
    let mut helper_a = Peer::with_secret_id(
        "helper-a",
        "https://helper-a.example.com",
        protected_secret_id,
    );
    let mut helper_b = Peer::with_secret_id(
        "helper-b",
        "https://helper-b.example.com",
        protected_secret_id,
    );

    let channel_a = pair(&mut owner, &mut helper_a, channel_a).await;
    let channel_b = pair(&mut owner, &mut helper_b, channel_b).await;
    println!("Initial pairing complete on channels {channel_a:?} and {channel_b:?}.");

    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: secret_id_bytes.clone(),
                name: "wallet seed".to_owned(),
                data: secret_data.clone(),
            }],
            description: Some("wallet seed phrase".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");

    let share_events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let stored_on = |cid: ChannelId| {
        share_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ShareStored { channel_id, .. } if *channel_id == cid))
    };
    assert!(stored_on(channel_a), "expected ShareStored on helper-a");
    assert!(stored_on(channel_b), "expected ShareStored on helper-b");
    let confirmed = share_events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { .. }))
        .count();
    assert_eq!(
        confirmed, 2,
        "expected ShareConfirmed from both helpers (got {confirmed})"
    );
    println!("Secret distributed and confirmed by both helpers.");

    owner
        .protocol
        .user_secret_store
        .remove(owner.protocol.secret_id())
        .await
        .expect("clearing user_secret_store");

    let mut rekeyed = Vec::with_capacity(2);
    for (helper, fresh_cid, label) in [
        (&mut helper_a, recovery_channel_a, "helper-a"),
        (&mut helper_b, recovery_channel_b, "helper-b"),
    ] {
        let recovery_contact = owner
            .protocol
            .create_contact(Some(fresh_cid), ContactMode::InlineKeys, None)
            .await
            .unwrap_or_else(|e| panic!("owner.create_contact (recovery, {label}) failed: {e}"));

        helper
            .protocol
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Helper,
                contact: recovery_contact,
                peer_communication_info: HashMap::from([(
                    "name".to_owned(),
                    "recovering-owner".to_owned(),
                )]),
            })
            .await
            .unwrap_or_else(|e| panic!("{label} start(Pairing recovery) failed: {e}"));

        let r = pump_many(&mut [&mut owner, helper]).await;
        let paired = r
            .iter()
            .filter(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
            .count();
        assert!(
            paired >= 2,
            "expected recovery PairingCompleted on both sides for {label} (got {paired})"
        );
        rekeyed.push(
            extract_paired_channel_id(r.iter(), fresh_cid)
                .unwrap_or_else(|| panic!("no PairingCompleted for {label} recovery pair")),
        );
    }
    let recovery_channel_a = rekeyed[0];
    let recovery_channel_b = rekeyed[1];
    println!(
        "Recovery re-pairing complete on channels {recovery_channel_a:?} and {recovery_channel_b:?}."
    );

    let helper_a_sid = helper_a.protocol.secret_id();
    let helper_b_sid = helper_b.protocol.secret_id();
    let owner_sid = owner.protocol.secret_id();
    helper_a
        .protocol
        .channel_store
        .link_channel(helper_a_sid, channel_a, recovery_channel_a)
        .await
        .expect("helper-a link_channel failed");
    helper_b
        .protocol
        .channel_store
        .link_channel(helper_b_sid, channel_b, recovery_channel_b)
        .await
        .expect("helper-b link_channel failed");

    owner
        .protocol
        .channel_store
        .remove(
            owner_sid,
            ChannelQuery::Helper {
                channel_id: channel_a,
            },
        )
        .await
        .expect("owner remove(channel_a) failed");
    owner
        .protocol
        .channel_store
        .remove(
            owner_sid,
            ChannelQuery::Helper {
                channel_id: channel_b,
            },
        )
        .await
        .expect("owner remove(channel_b) failed");

    owner
        .protocol
        .start(DeRecFlow::Discovery {
            target: Target::Many(vec![recovery_channel_a, recovery_channel_b]),
        })
        .await
        .expect("owner start(Discovery) failed");

    let discovery_events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let discovered: Vec<_> = discovery_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::SecretsDiscovered {
                channel_id,
                secrets,
            } => Some((*channel_id, secrets.clone())),
            _ => None,
        })
        .collect();
    assert!(
        !discovered.is_empty(),
        "expected at least one SecretsDiscovered event on owner"
    );

    let entry = discovered
        .iter()
        .flat_map(|(_, secrets)| secrets.iter())
        .find(|e| e.secret_id == protected_secret_id)
        .expect("discovered list must contain the distributed secret");
    assert!(
        entry
            .versions
            .iter()
            .any(|v| v.description == "wallet seed phrase"),
        "version description must be preserved through discovery"
    );
    let recover_version = entry
        .versions
        .iter()
        .map(|v| v.version)
        .max()
        .expect("discovered secret must have at least one version");
    println!(
        "Owner discovered secret_id={protected_secret_id} v{recover_version} across {} helper(s); recovering.",
        discovered.len()
    );

    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: protected_secret_id,
            version: recover_version,
        })
        .await
        .expect("owner start(RecoverSecret) failed");

    let recovery_events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let recovered = recovery_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
            _ => None,
        })
        .expect("expected SecretRecovered event on owner");

    let recovered_user_secret = recovered
        .secrets
        .iter()
        .find(|s| s.id == secret_id_bytes)
        .expect("recovered Secret must include the UserSecret with the original id");
    assert_eq!(
        recovered_user_secret.data, secret_data,
        "recovered UserSecret.data must match the original protected bytes"
    );
    assert_eq!(
        recovered_user_secret.name, "wallet seed",
        "recovered UserSecret.name must round-trip"
    );
    println!(
        "Owner successfully reconstructed the secret: UserSecret '{}' ({}B) ✓",
        recovered_user_secret.name,
        recovered_user_secret.data.len()
    );

    let mut restored_owner = Peer::with_secret_id(
        "restored-owner",
        "https://restored.example.com",
        protected_secret_id,
    );
    restored_owner
        .protocol
        .restore(&recovered, recover_version, recover_version, &[])
        .await
        .expect("restore on a fresh peer must succeed");

    let restored_sid = restored_owner.protocol.secret_id();
    let restored_snapshot = restored_owner
        .protocol
        .user_secret_store
        .load_latest(restored_sid)
        .await
        .expect("load_latest after restore");
    let restored_snapshot = restored_snapshot.expect("snapshot must be committed");
    assert_eq!(restored_snapshot.version, recover_version);
    assert!(
        restored_snapshot
            .secrets
            .iter()
            .any(|s| s.id == secret_id_bytes && s.data == secret_data),
        "restored snapshot must carry the protected UserSecret"
    );
    for helper in &recovered.helpers {
        let cid = ChannelId(helper.channel_id);
        let ch = restored_owner
            .protocol
            .channel_store
            .load(restored_sid, ChannelQuery::Helper { channel_id: cid })
            .await
            .expect("load helper channel after restore")
            .expect("restored helper channel must exist");
        assert_eq!(
            ch.as_helper()
                .expect("restored record must be a helper")
                .peer_role,
            SenderKind::Helper
        );
    }
    println!("Restored fresh peer from recovered Secret ✓");

    println!("Protocol discovery & recovery flow test passed.");
}

/// One of three helpers no longer holds the version being asked for.
///
/// It answers both the verification challenge and the recovery request with
/// `UNKNOWN_SHARE_VERSION` instead of failing and leaving the owner waiting.
/// The owner reports the refusals — `ShareVerifyRejected` and
/// `RecoveryShareRefused` — and recovers from the two helpers that still hold
/// their shares. The refusing helper answers first, so a refusal that were
/// collected as a share would poison every reconstruction attempt after it.
async fn run_helper_without_the_version_flow() {
    println!("=== Protocol helper without the version flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 42);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");

    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    pair(&mut owner, &mut helper_b, ChannelId(2)).await;
    pair(&mut owner, &mut helper_c, ChannelId(3)).await;

    let secret_data = b"three helpers, one forgetful".to_vec();
    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![7],
                name: "forgetful-helper secret".to_owned(),
                data: secret_data.clone(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    let version = protect_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;

    let helper_a_sid = helper_a.protocol.secret_id();
    helper_a
        .protocol
        .share_store
        .remove_versions(helper_a_sid, channel_a, &[version])
        .await
        .expect("helper-a drops its share");

    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: owner_sid,
            version,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let verify_events =
        pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let rejected: Vec<_> = verify_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerifyRejected {
                channel_id, status, ..
            } => Some((*channel_id, *status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        rejected,
        vec![(channel_a, StatusEnum::UnknownShareVersion as i32)],
        "helper-a must refuse the challenge with UNKNOWN_SHARE_VERSION"
    );
    let verified = verify_events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareVerified { .. }))
        .count();
    assert_eq!(verified, 2, "helper-b and helper-c still prove possession");

    let started = owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version,
        })
        .await
        .expect("owner start(RecoverSecret) failed");
    let asked = started
        .iter()
        .filter(|e| matches!(e, DeRecEvent::RecoverSecretStarted { .. }))
        .count();
    assert_eq!(asked, 3, "every helper is asked for its share");

    let recovery_events =
        pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let refused: Vec<_> = recovery_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::RecoveryShareRefused {
                channel_id,
                version: refused_version,
                status,
                ..
            } => Some((*channel_id, *refused_version, *status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        vec![(channel_a, version, StatusEnum::UnknownShareVersion as i32)],
        "the app sees exactly one refusal, from helper-a"
    );
    assert!(
        !recovery_events.iter().any(|e| matches!(
            e,
            DeRecEvent::RecoveryIncomplete { .. } | DeRecEvent::RecoveryConflict { .. }
        )),
        "a refusal must not leave the recovery undecided: {recovery_events:?}"
    );
    let recovered = recovery_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
            _ => None,
        })
        .expect("the two remaining helpers must complete the recovery");
    assert!(
        recovered
            .secrets
            .iter()
            .any(|s| s.id == vec![7] && s.data == secret_data),
        "recovered secret must carry the protected bytes"
    );

    // A version no helper holds: every helper refuses, and the recovery closes
    // naming the secret and version it was for.
    let missing = version + 100;
    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version: missing,
        })
        .await
        .expect("owner start(RecoverSecret) for a missing version failed");
    let missing_events =
        pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let incomplete: Vec<_> = missing_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::RecoveryIncomplete {
                secret_id,
                version,
                shares_received,
            } => Some((*secret_id, *version, *shares_received)),
            _ => None,
        })
        .collect();
    assert_eq!(
        incomplete,
        vec![(owner_sid, missing, 0)],
        "a version no helper holds closes as RecoveryIncomplete naming its secret: {missing_events:?}"
    );

    println!("Protocol helper without the version flow test passed.");
}

/// `with_max_subshares` caps a sharing round's total subshares. A cap below
/// the threshold is refused by `build()` with `InvalidInput`; a round whose
/// weights total more than the cap fails `start(ProtectSecret)` with
/// `SharingError::TooManySubshares` before anything is sent.
async fn run_max_subshares_flow() {
    println!("=== Protocol max-subshares cap test ===");

    let refused = Peer::with_max_subshares("owner", "https://owner.example.com", 3, 2);
    assert!(
        matches!(refused, Err(Error::InvalidInput(_))),
        "a cap below the threshold must fail build() with InvalidInput"
    );
    println!("  build() refuses a cap below the threshold (InvalidInput)  ✓");

    let mut owner = Peer::with_max_subshares("owner", "https://owner.example.com", 3, 3)
        .expect("a cap at the threshold builds");
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(2)).await;
    owner.drain();

    let result = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![5],
                name: "capped secret".to_owned(),
                data: b"capped-secret".to_vec(),
            }],
            description: None,
            weights: HashMap::from([(channel_a, 2), (channel_b, 2)]),
            threshold: None,
        })
        .await;
    assert!(
        matches!(
            result,
            Err(Error::Sharing(SharingError::TooManySubshares {
                subshares: 4,
                max: 3
            }))
        ),
        "4 subshares over a cap of 3 must fail with TooManySubshares, got {result:?}"
    );
    assert!(
        owner.drain().is_empty(),
        "a round over the cap must send nothing"
    );
    println!(
        "  start(ProtectSecret) over the cap fails with TooManySubshares and sends nothing  ✓"
    );

    println!("Protocol max-subshares cap test passed.");
}

/// A weighted round: four helpers, `t = 3`, and helper-0 at weight 2.
///
/// Helper-0 receives two subshares and every other helper one, as the
/// dispatch events report. Once every helper confirms, the round meets the
/// threshold, and the secret is then recovered from helper-0 and helper-1
/// alone: two helpers holding three subshares.
async fn run_weighted_helpers_flow() {
    println!("=== Protocol weighted helpers flow test ===");

    let mut owner = Peer::with_threshold("owner", "https://owner.example.com", 3);
    let mut helper_0 = Peer::new("helper-0", "https://helper-0.example.com");
    let mut helper_1 = Peer::new("helper-1", "https://helper-1.example.com");
    let mut helper_2 = Peer::new("helper-2", "https://helper-2.example.com");
    let mut helper_3 = Peer::new("helper-3", "https://helper-3.example.com");

    let channel_0 = pair(&mut owner, &mut helper_0, ChannelId(1)).await;
    let channel_1 = pair(&mut owner, &mut helper_1, ChannelId(2)).await;
    let channel_2 = pair(&mut owner, &mut helper_2, ChannelId(3)).await;
    let channel_3 = pair(&mut owner, &mut helper_3, ChannelId(4)).await;

    let secret_data = b"two helpers, three subshares".to_vec();
    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![3],
                name: "weighted secret".to_owned(),
                data: secret_data.clone(),
            }],
            description: None,
            weights: HashMap::from([(channel_0, 2)]),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) with weights failed");

    let mut weights: Vec<(ChannelId, u32)> = protect_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ProtectSecretStarted {
                channel_id, weight, ..
            } => Some((*channel_id, *weight)),
            _ => None,
        })
        .collect();
    weights.sort_unstable();
    let mut expected = vec![
        (channel_0, 2),
        (channel_1, 1),
        (channel_2, 1),
        (channel_3, 1),
    ];
    expected.sort_unstable();
    assert_eq!(
        weights, expected,
        "ProtectSecretStarted must report each helper's weight"
    );
    let version = protect_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");

    let share_events = pump_many(&mut [
        &mut owner,
        &mut helper_0,
        &mut helper_1,
        &mut helper_2,
        &mut helper_3,
    ])
    .await;
    let threshold_met = share_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SharingComplete { threshold_met, .. } => Some(*threshold_met),
            _ => None,
        })
        .expect("the round completes once every helper confirms");
    assert!(threshold_met, "five confirmed subshares meet t = 3");

    let owner_sid = owner.protocol.secret_id();
    let v1_counts = sorted_counts(vec![
        (channel_0, Some(2)),
        (channel_1, Some(1)),
        (channel_2, Some(1)),
        (channel_3, Some(1)),
    ]);
    let mut stored_counts = Vec::new();
    for channel_id in [channel_0, channel_1, channel_2, channel_3] {
        let shares = owner
            .protocol
            .share_store
            .load(owner_sid, channel_id, &[version])
            .await
            .expect("owner share load failed");
        assert_eq!(shares.len(), 1, "the owner keeps one share per helper");
        stored_counts.push((channel_id, shares[0].subshares));
    }
    assert_eq!(
        sorted_counts(stored_counts),
        v1_counts,
        "the owner's stored shares must record each helper's subshare count"
    );
    for (helper, channel_id) in [
        (&helper_0, channel_0),
        (&helper_1, channel_1),
        (&helper_2, channel_2),
        (&helper_3, channel_3),
    ] {
        let shares = helper
            .protocol
            .share_store
            .load(helper.protocol.secret_id(), channel_id, &[version])
            .await
            .expect("helper share load failed");
        assert_eq!(
            shares.len(),
            1,
            "{} stores the share it received",
            helper.label
        );
        assert_eq!(
            shares[0].subshares, None,
            "{} must record no subshare count",
            helper.label
        );
    }

    let mut helpers = [helper_0, helper_1, helper_2, helper_3];
    assert_eq!(
        verified_counts(&mut owner, &mut helpers, version).await,
        v1_counts,
        "ShareVerified must carry each helper's subshare count"
    );

    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![3],
                name: "weighted secret".to_owned(),
                data: b"re-weighted".to_vec(),
            }],
            description: None,
            weights: HashMap::from([(channel_1, 2)]),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) re-weighting failed");
    {
        let [h0, h1, h2, h3] = &mut helpers;
        pump_many(&mut [&mut owner, h0, h1, h2, h3]).await;
    }
    assert_eq!(
        verified_counts(&mut owner, &mut helpers, version).await,
        v1_counts,
        "after re-weighting, verifying the older version must report its own counts"
    );
    let [mut helper_0, mut helper_1, _, _] = helpers;

    for channel_id in [channel_2, channel_3] {
        owner
            .protocol
            .channel_store
            .remove(owner_sid, ChannelQuery::Helper { channel_id })
            .await
            .expect("owner forgets helper-2 and helper-3");
    }

    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version,
        })
        .await
        .expect("owner start(RecoverSecret) failed");
    let recovery_events = pump_many(&mut [&mut owner, &mut helper_0, &mut helper_1]).await;
    let recovered = recovery_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
            _ => None,
        })
        .expect("helper-0 (2 subshares) and helper-1 (1 subshare) must recover the secret");
    assert!(
        recovered
            .secrets
            .iter()
            .any(|s| s.id == vec![3] && s.data == secret_data),
        "recovered secret must carry the protected bytes"
    );

    println!("Protocol weighted helpers flow test passed.");
}

/// A sharing round whose stored threshold reads below 2 never counts as met,
/// even when every helper confirms: no round writes such a value, so its
/// version must not become the `keepVersion` that drops older shares.
async fn run_stored_round_threshold_below_two_flow() {
    println!("=== Protocol stored round threshold below 2 flow test ===");

    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper_0 = Peer::new("helper-0", "https://helper-0.example.com");
    let mut helper_1 = Peer::new("helper-1", "https://helper-1.example.com");
    pair(&mut owner, &mut helper_0, ChannelId(4401)).await;
    pair(&mut owner, &mut helper_1, ChannelId(4402)).await;

    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![44],
                name: "stored threshold".to_owned(),
                data: b"a round read back with threshold 0".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    let version = protect_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");

    let owner_sid = owner.protocol.secret_id();
    let Some(StateItem::SharingRound(mut round)) = owner
        .protocol
        .state_store
        .load(owner_sid, StateKey::SharingRound { version })
        .await
        .expect("the open round loads")
    else {
        panic!("the published version has an open round");
    };
    round.threshold = Some(0);
    owner
        .protocol
        .state_store
        .save(owner_sid, StateItem::SharingRound(round))
        .await
        .expect("the round saves");

    let share_events = pump_many(&mut [&mut owner, &mut helper_0, &mut helper_1]).await;
    let threshold_met = share_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SharingComplete { threshold_met, .. } => Some(*threshold_met),
            _ => None,
        })
        .expect("the round completes once every helper confirms");
    assert!(
        !threshold_met,
        "a round stored with threshold 0 must not count as met"
    );
    println!("  [owner] a round stored with threshold 0 is not met  ✓");
}

/// A channel store that lists the same helper more than once has each
/// helper used once: the round splits for two helpers, not four.
async fn run_helper_listed_twice_flow() {
    println!("=== Protocol helper listed twice flow test ===");

    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper_0 = Peer::new("helper-0", "https://helper-0.example.com");
    let mut helper_1 = Peer::new("helper-1", "https://helper-1.example.com");
    let channel_0 = pair(&mut owner, &mut helper_0, ChannelId(4411)).await;
    let channel_1 = pair(&mut owner, &mut helper_1, ChannelId(4412)).await;
    owner.protocol.channel_store.list_helpers_twice = true;

    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![45],
                name: "listed twice".to_owned(),
                data: b"a helper the store lists twice".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("a helper listed twice must not fail ProtectSecret");
    let started: BTreeSet<ChannelId> = protect_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    let started_count = protect_events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ProtectSecretStarted { .. }))
        .count();
    assert_eq!(
        started_count, 2,
        "one ProtectSecretStarted per helper, not per listed row"
    );
    assert_eq!(
        started,
        BTreeSet::from([channel_0, channel_1]),
        "each helper is started once"
    );

    let share_events = pump_many(&mut [&mut owner, &mut helper_0, &mut helper_1]).await;
    let threshold_met = share_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SharingComplete { threshold_met, .. } => Some(*threshold_met),
            _ => None,
        })
        .expect("the round completes once every helper confirms");
    assert!(threshold_met, "two helpers meet the default threshold of 2");
    println!("  [owner] a helper listed twice by the store is used once  ✓");
}

/// The threshold is sticky: each version's `t` is recorded on the owner's
/// shares and reported by `ShareVerified`, a publish the library starts
/// itself uses the stored `t` rather than the builder's, and `restore` puts
/// the roster's `t` back on a device whose builder says otherwise.
async fn run_sticky_threshold_flow() {
    println!("=== Protocol sticky threshold flow test ===");

    // The builder says 2; every round below splits at a recorded `t`.
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 0x7E5);
    let mut h0 = Peer::new("helper-0", "https://helper-0.example.com");
    let mut h1 = Peer::new("helper-1", "https://helper-1.example.com");
    let mut h2 = Peer::new("helper-2", "https://helper-2.example.com");
    let mut h3 = Peer::new("helper-3", "https://helper-3.example.com");
    let mut h4 = Peer::new("helper-4", "https://helper-4.example.com");
    let c0 = pair(&mut owner, &mut h0, ChannelId(1)).await;
    let c1 = pair(&mut owner, &mut h1, ChannelId(2)).await;
    let c2 = pair(&mut owner, &mut h2, ChannelId(3)).await;
    let c3 = pair(&mut owner, &mut h3, ChannelId(4)).await;
    let owner_sid = owner.protocol.secret_id();

    let protect = |data: &[u8], threshold: Option<u32>| DeRecFlow::ProtectSecret {
        secrets: vec![UserSecret {
            id: vec![7],
            name: "sticky".to_owned(),
            data: data.to_vec(),
        }],
        description: None,
        weights: HashMap::new(),
        threshold,
    };

    // v1 at t = 3.
    owner
        .protocol
        .start(protect(b"v1", Some(3)))
        .await
        .expect("owner start(ProtectSecret) at t = 3 failed");
    pump_many(&mut [&mut owner, &mut h0, &mut h1, &mut h2, &mut h3]).await;
    for channel_id in [c0, c1, c2, c3] {
        let rows = owner
            .protocol
            .share_store
            .load(owner_sid, channel_id, &[1])
            .await
            .expect("owner share load failed");
        assert_eq!(rows.len(), 1, "the owner keeps one share per helper");
        assert_eq!(
            rows[0].threshold,
            Some(3),
            "the owner's share records the round's threshold"
        );
    }
    for (helper, channel_id) in [(&h0, c0), (&h1, c1), (&h2, c2), (&h3, c3)] {
        let rows = helper
            .protocol
            .share_store
            .load(helper.protocol.secret_id(), channel_id, &[1])
            .await
            .expect("helper share load failed");
        assert_eq!(rows.len(), 1, "{} stores the share", helper.label);
        assert_eq!(
            rows[0].threshold, None,
            "{} must record no threshold",
            helper.label
        );
    }

    // v2 at an explicit t = 4.
    owner
        .protocol
        .start(protect(b"v2", Some(4)))
        .await
        .expect("owner start(ProtectSecret) at t = 4 failed");
    pump_many(&mut [&mut owner, &mut h0, &mut h1, &mut h2, &mut h3]).await;
    let snapshot = owner
        .protocol
        .user_secret_store
        .load_latest(owner_sid)
        .await
        .expect("load_latest failed")
        .expect("a snapshot is stored");
    assert_eq!(snapshot.threshold, Some(4), "the snapshot stores t = 4");

    // Verifying v1 reports v1's t, not the current one.
    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: owner_sid,
            version: 1,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let events = pump_many(&mut [&mut owner, &mut h0, &mut h1, &mut h2, &mut h3]).await;
    let verified: Vec<Option<u32>> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerified {
                version: 1,
                threshold,
                ..
            } => Some(*threshold),
            _ => None,
        })
        .collect();
    assert_eq!(
        verified,
        vec![Some(3); 4],
        "ShareVerified must report the threshold v1 was split with"
    );

    // A publish the library starts itself (pairing a fifth helper) splits
    // at the stored t = 4, not the builder's 2.
    let contact = owner
        .protocol
        .create_contact(Some(ChannelId(5)), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact(helper-4) failed");
    h4.protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper-4 start(Pairing) failed");
    let auto = pump_many(&mut [&mut owner, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4]).await;
    let c4 = extract_paired_channel_id(auto.iter(), ChannelId(5))
        .expect("helper-4 PairingCompleted must fire");
    for channel_id in [c0, c1, c2, c3, c4] {
        let rows = owner
            .protocol
            .share_store
            .load(owner_sid, channel_id, &[3])
            .await
            .expect("owner share load failed");
        assert_eq!(rows.len(), 1, "the pairing publish reaches every helper");
        assert_eq!(
            rows[0].threshold,
            Some(4),
            "the library-started publish splits at the stored threshold"
        );
    }

    // Recover v3 and restore it on a fresh device whose builder says 2.
    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version: 3,
        })
        .await
        .expect("owner start(RecoverSecret) failed");
    let recovery = pump_many(&mut [&mut owner, &mut h0, &mut h1, &mut h2, &mut h3, &mut h4]).await;
    let recovered = recovery
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
            _ => None,
        })
        .expect("expected SecretRecovered on the owner");
    assert_eq!(recovered.threshold, Some(4), "the roster carries t = 4");

    let mut restored =
        Peer::with_secret_id("restored-owner", "https://restored.example.com", owner_sid);
    restored
        .protocol
        .restore(&recovered, 3, 3, &[])
        .await
        .expect("restore on a fresh peer must succeed");
    let snapshot = restored
        .protocol
        .user_secret_store
        .load_latest(owner_sid)
        .await
        .expect("load_latest after restore failed")
        .expect("restore commits a snapshot");
    assert_eq!(snapshot.threshold, Some(4), "restore keeps t = 4");
    restored
        .protocol
        .start(protect(b"v4", None))
        .await
        .expect("the restored owner publishes");
    for channel_id in [c0, c1, c2, c3, c4] {
        let rows = restored
            .protocol
            .share_store
            .load(owner_sid, channel_id, &[4])
            .await
            .expect("restored share load failed");
        assert_eq!(rows.len(), 1, "the restored owner tracks each share");
        assert_eq!(
            rows[0].threshold,
            Some(4),
            "the publish after restore splits at the restored threshold"
        );
    }

    println!("Protocol sticky threshold flow test passed.");
}

/// The epoch of the key ring `peer` stores for `channel_id`, read from its
/// own secret store.
async fn stored_key_epoch(peer: &Peer, channel_id: ChannelId) -> u32 {
    match peer
        .protocol
        .secret_store
        .load(peer.protocol.secret_id(), channel_id, SecretKind::KeyRing)
        .await
        .unwrap_or_else(|e| panic!("[{}] key ring load failed: {e}", peer.label))
    {
        Some(SecretValue::KeyRing(ring)) => ring.epoch(),
        other => panic!(
            "[{}] channel {channel_id:?} must store a KeyRing, got {}",
            peer.label,
            other.is_some()
        ),
    }
}

/// The `sequence` of an envelope: the epoch of the key its payload is under.
fn envelope_sequence(envelope: &[u8]) -> u32 {
    use prost::Message as _;
    derec_proto::DeRecMessage::decode(envelope)
        .expect("an envelope decodes")
        .sequence
}

/// With key rotation on, the owner advances each helper channel one epoch per
/// sharing round, and both ends store the new epoch in their key ring. An
/// envelope whose `sequence` is beyond the forward-jump limit is ignored as
/// `KeyUnavailable`. The recovered secret names each channel's epoch, and a
/// fresh device restored from it publishes to the helpers under the next one.
async fn run_key_rotation_flow() {
    use prost::Message as _;
    println!("=== Protocol key rotation flow test ===");

    const OWNER_URI: &str = "https://owner-rotation.example.com";
    let mut owner = Peer::rotating("owner", OWNER_URI);
    let mut helper_a = Peer::rotating("helper-a", "https://helper-a-rotation.example.com");
    let mut helper_b = Peer::rotating("helper-b", "https://helper-b-rotation.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(2)).await;
    let channels = [channel_a, channel_b];

    for round in 1..=2_u8 {
        owner
            .protocol
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![UserSecret {
                    id: vec![21],
                    name: "rotating".to_owned(),
                    data: vec![round],
                }],
                description: None,
                weights: HashMap::new(),
                threshold: None,
            })
            .await
            .expect("owner start(ProtectSecret) failed");
        let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
        let confirmed = events
            .iter()
            .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { version, .. } if *version == u32::from(round)))
            .count();
        assert_eq!(confirmed, 2, "both helpers confirm v{round}");
    }
    for (channel_id, helper) in [(channel_a, &helper_a), (channel_b, &helper_b)] {
        assert_eq!(stored_key_epoch(&owner, channel_id).await, 2);
        assert_eq!(stored_key_epoch(helper, channel_id).await, 2);
    }
    println!("  two rounds → owner and helpers store KeyRing epoch 2 on both channels  ✓");

    let secret_id = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id,
            version: 2,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    for channel_id in channels {
        assert!(
            events.iter().any(|e| matches!(
                e,
                DeRecEvent::ShareVerified { channel_id: c, version: 2, .. } if *c == channel_id
            )),
            "{channel_id:?} verifies v2 at epoch 2: {events:?}"
        );
    }
    println!("  verification of v2 at epoch 2 → ShareVerified on both channels  ✓");

    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id,
            version: 2,
            target: Target::Single(channel_a),
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let sent = owner.drain();
    assert_eq!(sent.len(), 1, "one challenge to helper-a");
    let challenge = &sent[0].1;
    assert_eq!(envelope_sequence(challenge), 2, "the challenge is under K2");
    let mut forged =
        derec_proto::DeRecMessage::decode(challenge.as_slice()).expect("an envelope decodes");
    forged.sequence = 2 + 513;
    let forged = forged.encode_to_vec();
    let events = helper_a
        .protocol
        .process(&forged)
        .await
        .expect("an unusable epoch is not an error");
    assert!(
        matches!(
            events.as_slice(),
            [DeRecEvent::MessageIgnored {
                channel_id,
                reason: IgnoreReason::KeyUnavailable,
                ..
            }] if *channel_id == channel_a
        ),
        "a sequence past the forward-jump limit must be MessageIgnored(KeyUnavailable), got {events:?}"
    );
    assert!(helper_a.drain().is_empty(), "nothing is answered");
    assert_eq!(stored_key_epoch(&helper_a, channel_a).await, 2);
    println!("  sequence 515 → MessageIgnored(KeyUnavailable), nothing sent, ring unchanged  ✓");

    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id,
            version: 2,
        })
        .await
        .expect("owner start(RecoverSecret) failed");
    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let recovered = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
            _ => None,
        })
        .expect("expected SecretRecovered on the owner");
    assert_eq!(recovered.helpers.len(), 2);
    for helper in &recovered.helpers {
        assert_eq!(helper.key_epoch, 2, "the roster names epoch 2");
    }
    println!("  SecretRecovered names key_epoch 2 for both helpers  ✓");
    drop(owner);

    let mut device = Peer::rotating("device", OWNER_URI);
    device
        .protocol
        .restore(&recovered, 2, 2, &[])
        .await
        .expect("restore on a fresh device must succeed");
    for channel_id in channels {
        assert_eq!(stored_key_epoch(&device, channel_id).await, 2);
    }
    println!("  restore on a fresh device → KeyRing epoch 2 on both channels  ✓");

    device
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: recovered.secrets.clone(),
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("the restored device publishes");
    let events = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b]).await;
    let confirmed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { version: 3, .. }))
        .count();
    assert_eq!(
        confirmed, 2,
        "both helpers confirm v3 from the restored device"
    );
    for (channel_id, helper) in [(channel_a, &helper_a), (channel_b, &helper_b)] {
        assert_eq!(stored_key_epoch(&device, channel_id).await, 3);
        assert_eq!(stored_key_epoch(helper, channel_id).await, 3);
    }
    println!("  the restored device publishes v3 → both helpers confirm, KeyRing epoch 3  ✓");

    println!("Protocol key rotation flow test passed.");
}

/// Every helper channel `peer` stores.
async fn stored_helper_rows(peer: &Peer) -> Vec<HelperChannel> {
    peer.protocol
        .channel_store
        .helpers(peer.protocol.secret_id(), HelperFilter::default())
        .await
        .unwrap_or_else(|e| panic!("[{}] helpers() failed: {e}", peer.label))
}

/// The communication info `peer` stores for helper channel `channel_id`.
async fn stored_info(peer: &Peer, channel_id: ChannelId) -> HashMap<String, String> {
    peer.protocol
        .channel_store
        .load(
            peer.protocol.secret_id(),
            ChannelQuery::Helper { channel_id },
        )
        .await
        .unwrap_or_else(|e| panic!("[{}] channel load failed: {e}", peer.label))
        .unwrap_or_else(|| panic!("[{}] must store channel {channel_id:?}", peer.label))
        .communication_info()
        .clone()
}

/// Make `creator` mint a contact and `scanner` start pairing from it as an
/// owner, returning the scanner's `PairRequest`.
async fn start_contact_pairing(
    creator: &mut Peer,
    scanner: &mut Peer,
    pairing_channel_id: ChannelId,
) -> Vec<u8> {
    let contact = creator
        .protocol
        .create_contact(Some(pairing_channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("creator.create_contact failed");
    scanner
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Owner,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("scanner start(Pairing) failed");
    let mut sent = scanner.drain();
    assert_eq!(sent.len(), 1, "the scanner sends exactly one PairRequest");
    sent.remove(0).1
}

/// The protocol-version accessors, parse and compare, the reserved
/// communication-info keys, what a pairing stores about the peer,
/// key-rotation negotiation between peers, the refusal of a linked unpair
/// toward a peer that advertises no version, and a stored peer version raised
/// by the next message.
async fn run_backward_compatibility_flow() {
    println!("=== Protocol backward compatibility flow test ===");

    assert_eq!(
        protocol_version::current(),
        ProtocolVersion { major: 1, minor: 0 }
    );
    assert_eq!(
        protocol_version::min_supported(),
        ProtocolVersion { major: 0, minor: 0 }
    );
    assert_eq!(
        protocol_version::deprecated_below(),
        ProtocolVersion { major: 0, minor: 0 }
    );
    println!("  Current 1.0, MinSupported 0.0, DeprecatedBelow 0.0  ✓");

    let parse = |text: &str| {
        text.parse::<ProtocolVersion>()
            .unwrap_or_else(|e| panic!("{text:?} must parse: {e}"))
    };
    let (v09, v010, v10) = (parse("0.9"), parse("0.10"), parse("1.0"));
    assert_eq!(
        v010,
        ProtocolVersion {
            major: 0,
            minor: 10
        }
    );
    assert!(v09 < v010 && v010 < v10 && v10 == protocol_version::current());
    for malformed in ["", "1", "1.", "a.b", "1.0.0", "-1.0", "1.0\0junk"] {
        assert!(
            matches!(
                malformed.parse::<ProtocolVersion>().map_err(Error::from),
                Err(Error::InvalidInput(_))
            ),
            "{malformed:?} must fail as InvalidInput"
        );
    }
    println!("  parse and compare order numerically; a malformed text is InvalidInput  ✓");

    let floor = Peer::with_min_protocol_version(
        "floor",
        "https://floor.example.com",
        DEFAULT_TEST_SECRET_ID,
        ProtocolVersion { major: 0, minor: 1 },
    );
    let plain = Peer::new("plain", "https://plain.example.com");
    assert_eq!(
        floor.protocol.effective_min_protocol_version(),
        ProtocolVersion { major: 0, minor: 1 }
    );
    assert_eq!(
        plain.protocol.effective_min_protocol_version(),
        protocol_version::min_supported()
    );
    println!("  effective_min_protocol_version reports the advertised floor  ✓");

    assert_eq!(DEREC_MIN_PROTOCOL_VERSION_KEY, "derec.min_protocol_version");
    assert_eq!(DEREC_PROTOCOL_VERSION_KEY, "derec.protocol_version");
    assert_eq!(DEREC_DEPRECATED_BELOW_KEY, "derec.deprecated_below");
    assert_eq!(DEREC_KEY_ROTATION_KEY, "derec.key_rotation");
    assert_eq!(DEREC_REPLICA_ID_KEY, "derec.replica_id");
    println!("  the reserved keys carry the library's names  ✓");

    // A pairing stores the four reserved entries of the peer on both ends.
    {
        let mut owner = Peer::new("owner", "https://owner-compat.example.com");
        let mut helper = Peer::with_key_rotation(
            "helper",
            "https://helper-compat.example.com",
            KeyRotation::Preferred,
        );
        let channel = pair(&mut owner, &mut helper, ChannelId(91)).await;
        for (side, peer_rotation) in [(&owner, "enabled"), (&helper, "disabled")] {
            let info = stored_info(side, channel).await;
            for key in [
                DEREC_MIN_PROTOCOL_VERSION_KEY,
                DEREC_PROTOCOL_VERSION_KEY,
                DEREC_DEPRECATED_BELOW_KEY,
                DEREC_KEY_ROTATION_KEY,
            ] {
                assert!(
                    info.contains_key(key),
                    "[{}] the stored channel info must hold {key}, got {info:?}",
                    side.label
                );
            }
            assert_eq!(
                info.get(DEREC_PROTOCOL_VERSION_KEY).map(String::as_str),
                Some("1.0"),
                "[{}] the peer reads as 1.0",
                side.label
            );
            assert_eq!(
                info.get(DEREC_KEY_ROTATION_KEY).map(String::as_str),
                Some(peer_rotation),
                "[{}] the peer's key rotation",
                side.label
            );
        }
    }
    println!("  a pairing stores the peer's four reserved entries on both ends  ✓");

    // A channel advances only when both ends rotate; a stored peer version is
    // raised by the next message from that peer.
    {
        let mut owner = Peer::rotating("owner", "https://owner-compat.example.com");
        let mut helper_a = Peer::new("helper-a", "https://helper-a-compat.example.com");
        let mut helper_b = Peer::rotating("helper-b", "https://helper-b-compat.example.com");
        let channel_a = pair(&mut owner, &mut helper_a, ChannelId(92)).await;
        let channel_b = pair(&mut owner, &mut helper_b, ChannelId(93)).await;

        owner
            .protocol
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![UserSecret {
                    id: vec![31],
                    name: "compat".to_owned(),
                    data: vec![1],
                }],
                description: None,
                weights: HashMap::new(),
                threshold: None,
            })
            .await
            .expect("owner start(ProtectSecret) failed");
        // The round is sent; the owner then reads helper-b as last seen at 0.1,
        // and its answer shows 1.0.
        let owner_sid = owner.protocol.secret_id();
        let mut held = owner
            .protocol
            .channel_store
            .load(
                owner_sid,
                ChannelQuery::Helper {
                    channel_id: channel_b,
                },
            )
            .await
            .expect("owner channel load failed")
            .and_then(|record| record.as_helper().cloned())
            .expect("the owner stores helper-b's channel");
        held.communication_info
            .insert(DEREC_PROTOCOL_VERSION_KEY.to_owned(), "0.1".to_owned());
        owner
            .protocol
            .channel_store
            .save(owner_sid, ChannelRecord::Helper(held))
            .await
            .expect("rewrite helper-b's stored version");

        let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
        let confirmed = events
            .iter()
            .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { version: 1, .. }))
            .count();
        assert_eq!(confirmed, 2, "both helpers confirm v1");
        let raised: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, DeRecEvent::PeerVersionChanged { .. }))
            .collect();
        assert!(
            matches!(
                raised.as_slice(),
                [DeRecEvent::PeerVersionChanged {
                    channel_id,
                    replica_id: None,
                    from,
                    to,
                }] if *channel_id == channel_b
                    && *from == ProtocolVersion { major: 0, minor: 1 }
                    && *to == protocol_version::current()
            ),
            "one message raises helper-b from 0.1 to 1.0, got {raised:?}"
        );
        assert_eq!(stored_key_epoch(&owner, channel_b).await, 1);
        assert_eq!(stored_key_epoch(&helper_b, channel_b).await, 1);
        assert_eq!(stored_key_epoch(&owner, channel_a).await, 0);
        assert_eq!(stored_key_epoch(&helper_a, channel_a).await, 0);
    }
    println!(
        "  Preferred advances a channel only against a peer that rotates; a stored 0.1 is raised to 1.0 by one message  ✓"
    );

    // A node that requires rotation refuses a peer that does not offer it:
    // at the creator, which answers with the refusal, and at the scanner,
    // which refuses the response.
    {
        let mut creator = Peer::with_key_rotation(
            "creator",
            "https://helper-compat.example.com",
            KeyRotation::Required,
        );
        let mut scanner = Peer::new("scanner", "https://owner-compat.example.com");
        let request = start_contact_pairing(&mut creator, &mut scanner, ChannelId(94)).await;
        let events = deliver(&mut creator, &request).await;
        let refusals: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, DeRecEvent::PairingRefused { .. }))
            .collect();
        assert!(
            matches!(
                refusals.as_slice(),
                [DeRecEvent::PairingRefused { status: 16, error_code, .. }]
                    if error_code == "incompatible_key_rotation"
            ),
            "the Required creator refuses with INCOMPATIBLE_KEY_ROTATION, got {events:?}"
        );
        assert_eq!(StatusEnum::IncompatibleKeyRotation as i32, 16);
        let mut response = creator.drain();
        assert_eq!(
            response.len(),
            1,
            "the creator sends one refusing PairResponse"
        );
        let err = scanner
            .protocol
            .process(&response.remove(0).1)
            .await
            .expect_err("the scanner must see the refusal");
        assert!(
            matches!(err.as_non_ok_status(), Some((16, _)))
                && matches!(err.source, Error::Pairing(PairingError::NonOkStatus { .. })),
            "the scanner sees a non-OK status with peer status 16, got {err:?}"
        );
        assert!(
            stored_helper_rows(&creator).await.is_empty(),
            "the refusing creator holds no channel"
        );
        assert!(
            stored_helper_rows(&scanner)
                .await
                .iter()
                .all(|c| c.status != ChannelStatus::Paired),
            "the refused scanner holds no paired channel"
        );
    }
    {
        let mut creator = Peer::new("creator", "https://helper-compat.example.com");
        let mut scanner = Peer::with_key_rotation(
            "scanner",
            "https://owner-compat.example.com",
            KeyRotation::Required,
        );
        let request = start_contact_pairing(&mut creator, &mut scanner, ChannelId(95)).await;
        deliver(&mut creator, &request).await;
        let mut response = creator.drain();
        assert_eq!(
            response.len(),
            1,
            "the creator answers with one PairResponse"
        );
        let err = scanner
            .protocol
            .process(&response.remove(0).1)
            .await
            .expect_err("a Required scanner refuses an Off creator's response");
        assert!(
            matches!(
                err.source,
                Error::Pairing(PairingError::IncompatibleKeyRotation { .. })
            ),
            "expected IncompatibleKeyRotation, got {err:?}"
        );
        assert!(
            stored_helper_rows(&scanner).await.is_empty(),
            "a Required scanner keeps no channel with an Off creator"
        );
        // The refusing scanner closes the creator's channel with an ordinary unpair.
        let mut unpair = scanner.drain();
        assert_eq!(unpair.len(), 1, "the refusing scanner sends one unpair");
        deliver(&mut creator, &unpair.remove(0).1).await;
        assert!(
            stored_helper_rows(&creator).await.is_empty(),
            "the Off creator holds no channel once the unpair arrives"
        );
    }
    println!(
        "  Required against Off, both directions: PairingRefused at the creator, IncompatibleKeyRotation at the scanner, no channel left  ✓"
    );

    // A linked unpair toward a peer whose stored info shows no version is
    // refused locally.
    {
        let legacy = 0x1E6AC1_u64;
        let mut node = Peer::new("owner", "https://owner-compat.example.com");
        seed_channel(&mut node, seeded_helper(legacy, ChannelStatus::Paired)).await;
        let err = node
            .protocol
            .start(DeRecFlow::Unpair {
                channel_id: ChannelId(legacy),
                memo: None,
                linked_channel_id: Some(ChannelId(0x1E6AC2)),
            })
            .await
            .expect_err("a linked unpair toward a peer below 1.0 is refused");
        assert!(
            matches!(err, Error::UnsupportedByPeer { channel_id, .. } if channel_id == ChannelId(legacy)),
            "expected UnsupportedByPeer naming the channel, got {err:?}"
        );
        assert_eq!(err.channel_id(), Some(ChannelId(legacy)));
        assert!(
            node.drain().is_empty(),
            "the refused linked unpair sends nothing"
        );
    }
    println!("  linked unpair toward a peer below 1.0 → UnsupportedByPeer, nothing sent  ✓");

    println!("Protocol backward compatibility flow test passed.");
}

fn sorted_counts(mut counts: Vec<(ChannelId, Option<u32>)>) -> Vec<(ChannelId, Option<u32>)> {
    counts.sort_unstable();
    counts
}

/// Verify `version` on every helper and return `(channel, subshares)` of each
/// `ShareVerified`, sorted by channel.
async fn verified_counts(
    owner: &mut Peer,
    helpers: &mut [Peer; 4],
    version: u32,
) -> Vec<(ChannelId, Option<u32>)> {
    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: owner_sid,
            version,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let [h0, h1, h2, h3] = helpers;
    let events = pump_many(&mut [owner, h0, h1, h2, h3]).await;
    sorted_counts(
        events
            .iter()
            .filter_map(|e| match e {
                DeRecEvent::ShareVerified {
                    channel_id,
                    version: v,
                    subshares,
                    ..
                } if *v == version => Some((*channel_id, *subshares)),
                _ => None,
            })
            .collect(),
    )
}

/// A helper's share store refuses first a share, then a verification, with
/// `TooFrequent`, as an application rate limit would.
///
/// The helper answers each refusal with `TOO_FREQUENT` instead of failing,
/// and the owner reports `ShareRejected` and `ShareVerifyRejected` with that
/// status. `deliver` panics on a `process`/`accept` error, so reaching the
/// assertions also proves the helper's calls returned `Ok`.
async fn run_share_store_refusal_flow() {
    println!("=== Protocol share store refusal flow test ===");

    let too_frequent = StatusEnum::TooFrequent as i32;
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 42);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");

    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    pair(&mut owner, &mut helper_b, ChannelId(2)).await;

    let protect = |data: &[u8]| DeRecFlow::ProtectSecret {
        secrets: vec![UserSecret {
            id: vec![9],
            name: "rate-limited secret".to_owned(),
            data: data.to_vec(),
        }],
        description: None,
        weights: HashMap::new(),
        threshold: None,
    };
    let started_version = |events: &[DeRecEvent]| {
        events
            .iter()
            .find_map(|e| match e {
                DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
                _ => None,
            })
            .expect("the round must report the version it published")
    };

    let version = started_version(
        &owner
            .protocol
            .start(protect(b"first version"))
            .await
            .expect("owner start(ProtectSecret) failed"),
    );
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    helper_a.protocol.share_store.refuse_saves = true;
    let next_version = started_version(
        &owner
            .protocol
            .start(protect(b"second version"))
            .await
            .expect("owner start(ProtectSecret) failed"),
    );
    let share_events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let share_rejected: Vec<_> = share_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareRejected {
                channel_id,
                version,
                status,
                ..
            } => Some((*channel_id, *version, *status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        share_rejected,
        vec![(channel_a, next_version, too_frequent)],
        "helper-a's store refusal must reach the owner as TOO_FREQUENT"
    );
    println!(
        "  helper-a save → Refused(TooFrequent); owner ShareRejected {{ status: TOO_FREQUENT }}  ✓"
    );

    helper_a.protocol.share_store.refuse_saves = false;
    helper_a.protocol.share_store.refuse_verifications = true;
    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: owner_sid,
            version,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let verify_events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let verify_rejected: Vec<_> = verify_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerifyRejected {
                channel_id, status, ..
            } => Some((*channel_id, *status)),
            _ => None,
        })
        .collect();
    assert_eq!(
        verify_rejected,
        vec![(channel_a, too_frequent)],
        "helper-a's verification refusal must reach the owner as TOO_FREQUENT"
    );
    let verified = verify_events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareVerified { .. }))
        .count();
    assert_eq!(verified, 1, "helper-b still proves possession");
    println!(
        "  helper-a record_verification → Refused(TooFrequent); owner ShareVerifyRejected {{ status: TOO_FREQUENT }}  ✓"
    );

    println!("Protocol share store refusal flow test passed.");
}

/// The version a `start(ProtectSecret)` round reports distributing.
fn protect_started_version(events: &[DeRecEvent]) -> u32 {
    events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published")
}

/// Every `ShareRejected` in `events` as `(channel, version, status, memo)`.
fn share_rejections(events: &[DeRecEvent]) -> Vec<(ChannelId, u32, i32, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareRejected {
                channel_id,
                version,
                status,
                memo,
                ..
            } => Some((*channel_id, *version, *status, memo.clone())),
            _ => None,
        })
        .collect()
}

/// The helper's own size bound refuses a share before the application is
/// asked: the helper reports `ShareRefused` and the owner, answered with the
/// same status and memo, `ShareRejected(SIZE_LIMIT_EXCEEDED)`.
async fn run_share_size_refusal_flow() {
    println!("=== Protocol share size refusal flow test ===");

    let size_limit_exceeded = StatusEnum::SizeLimitExceeded as i32;
    let memo = "share size is outside the helper's accepted range";
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 47);
    let mut helper_a = Peer::with_parameter_range(
        "helper-a",
        "https://helper-a.example.com",
        ParameterRange {
            max_share_size: 16,
            ..Default::default()
        },
    );
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(71)).await;
    pair(&mut owner, &mut helper_b, ChannelId(72)).await;

    let version = start_protect_round(&mut owner, 1).await;
    let mut owner_events = Vec::new();
    for (endpoint, bytes) in owner.drain() {
        let helper = if endpoint.uri == helper_a.uri {
            let events = helper_a
                .protocol
                .process(&bytes)
                .await
                .expect("helper-a process(StoreShareRequest) failed");
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ActionRequired { .. })),
                "helper-a must refuse the share without asking the application: {events:?}"
            );
            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ShareRefused { channel_id, version: v, status, memo: m }]
                        if *channel_id == channel_a
                            && *v == version
                            && *status == size_limit_exceeded
                            && m == memo
                ),
                "helper-a must report ShareRefused(SIZE_LIMIT_EXCEEDED), got {events:?}"
            );
            println!(
                "  [helper-a] share over max_share_size → ShareRefused(SIZE_LIMIT_EXCEEDED), no ActionRequired  ✓"
            );
            &mut helper_a
        } else {
            deliver(&mut helper_b, &bytes).await;
            &mut helper_b
        };
        let replies = helper.drain();
        assert_eq!(replies.len(), 1, "[{}] answers once", helper.label);
        owner_events.extend(deliver(&mut owner, &replies[0].1).await);
    }

    assert_eq!(
        share_rejections(&owner_events),
        vec![(channel_a, version, size_limit_exceeded, memo.to_owned())],
        "the owner must see helper-a's refusal with its memo"
    );
    println!("  [owner]    ShareRejected(SIZE_LIMIT_EXCEEDED) with the helper's memo  ✓");

    println!("Protocol share size refusal flow test passed.");
}

/// With `auto_respond_on_failure` off (the default), a request whose handling
/// fails is not answered by the library. It is reported as `RequestFailed`
/// carrying a token, and `reject` on that token sends the one response the
/// peer is owed. The failure is a share store backend error on an accepted
/// StoreShare; the owner observes exactly one `ShareRejected` carrying the
/// status and memo passed to `reject`.
async fn run_request_failed_token_flow() {
    println!("=== Protocol failed request answered through its token ===");

    let fail = StatusEnum::Fail as i32;
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 46);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(61)).await;
    pair(&mut owner, &mut helper_b, ChannelId(62)).await;

    helper_a.protocol.share_store.fail_saves = true;
    let version = start_protect_round(&mut owner, 1).await;

    let mut owner_events = Vec::new();
    let mut failed = Vec::new();
    for (endpoint, bytes) in owner.drain() {
        if endpoint.uri == helper_a.uri {
            failed.extend(
                deliver(&mut helper_a, &bytes)
                    .await
                    .into_iter()
                    .filter(|e| matches!(e, DeRecEvent::RequestFailed { .. })),
            );
        } else {
            deliver(&mut helper_b, &bytes).await;
            for (_, reply) in helper_b.drain() {
                owner_events.extend(deliver(&mut owner, &reply).await);
            }
        }
    }

    let [
        DeRecEvent::RequestFailed {
            channel_id,
            action_kind,
            responded,
            status,
            memo,
            error_code,
            action: Some(action),
            ..
        },
    ] = failed.as_slice()
    else {
        panic!("helper-a must report one unanswered RequestFailed with a token, got {failed:?}");
    };
    assert_eq!(*channel_id, channel_a);
    assert_eq!(*action_kind, PendingActionKind::StoreShare);
    assert!(
        !responded,
        "with auto_respond_on_failure off, nothing is sent"
    );
    assert_eq!(*status, fail);
    assert_eq!(memo, "request could not be processed");
    assert_eq!(error_code, "store_error");
    assert!(
        helper_a.drain().is_empty(),
        "with auto_respond_on_failure off, helper-a must not answer by itself"
    );
    println!(
        "  [helper-a] save fails → RequestFailed(action_kind={action_kind:?}, responded=false, status=FAIL, memo=\"{memo}\", error_code={error_code}) with a token, nothing sent  ✓"
    );

    let memo = memo.clone();
    helper_a
        .protocol
        .reject(
            action.clone(),
            StatusEnum::try_from(*status).expect("RequestFailed.status is a StatusEnum"),
            &memo,
        )
        .await
        .expect("helper-a reject(token) failed");
    let replies = helper_a.drain();
    assert_eq!(
        replies.len(),
        1,
        "reject(token) must send exactly one response"
    );
    owner_events.extend(deliver(&mut owner, &replies[0].1).await);

    assert_eq!(
        share_rejections(&owner_events),
        vec![(channel_a, version, fail, memo)],
        "the owner must see one ShareRejected(FAIL) with the event's memo"
    );
    println!(
        "  [helper-a] reject(token, event.status, event.memo) → one response; [owner] ShareRejected(status=FAIL, same memo)  ✓"
    );

    println!("Protocol failed request token flow test passed.");
}

/// With `auto_respond_on_failure` on, the library answers a failed request
/// itself: `RequestFailed` reports `responded: true` and carries no token, and
/// the owner observes `ShareRejected(FAIL)` with the generic memo.
async fn run_auto_respond_on_failure_flow() {
    println!("=== Protocol failed request answered by the library ===");

    let fail = StatusEnum::Fail as i32;
    let memo = "request could not be processed";
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 48);
    let mut helper_a = Peer::with_auto_respond_on_failure(
        "helper-a",
        "https://helper-a.example.com",
        DEFAULT_TEST_SECRET_ID,
    );
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(73)).await;
    pair(&mut owner, &mut helper_b, ChannelId(74)).await;

    helper_a.protocol.share_store.fail_saves = true;
    let version = start_protect_round(&mut owner, 1).await;

    let mut owner_events = Vec::new();
    for (endpoint, bytes) in owner.drain() {
        let is_a = endpoint.uri == helper_a.uri;
        let helper = if is_a { &mut helper_a } else { &mut helper_b };
        let events = deliver(helper, &bytes).await;
        if is_a {
            let failed: Vec<_> = events
                .iter()
                .filter(|e| matches!(e, DeRecEvent::RequestFailed { .. }))
                .collect();
            assert!(
                matches!(
                    failed.as_slice(),
                    [DeRecEvent::RequestFailed {
                        channel_id,
                        action_kind: PendingActionKind::StoreShare,
                        responded: true,
                        status,
                        memo: m,
                        action: None,
                        ..
                    }] if *channel_id == channel_a && *status == fail && m == memo
                ),
                "helper-a must answer the failure itself, got {failed:?}"
            );
            println!("  [helper-a] save fails → RequestFailed(responded=true), no action token  ✓");
        }
        let replies = helper.drain();
        assert_eq!(
            replies.len(),
            1,
            "[{}] must send exactly one response",
            helper.label
        );
        owner_events.extend(deliver(&mut owner, &replies[0].1).await);
    }

    assert_eq!(
        share_rejections(&owner_events),
        vec![(channel_a, version, fail, memo.to_owned())],
        "the owner must see one ShareRejected(FAIL) from helper-a"
    );
    println!("  [owner]    ShareRejected(status=FAIL, memo=\"{memo}\")  ✓");

    println!("Protocol auto-respond-on-failure flow test passed.");
}

/// A request whose body decrypts under the channel key but does not decode is
/// still owed an answer. With `auto_respond_on_failure` off it is reported as
/// `RequestFailed(action_kind: Failed, FORMAT_ERROR)` with a token that
/// `accept` refuses and `reject` answers with an `ErrorResponseMessage`, which
/// the sender reports as `ErrorResponseReceived`.
async fn run_undecodable_request_flow() {
    println!("=== Protocol undecodable request flow test ===");

    let format_error = StatusEnum::FormatError as i32;
    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 49);
    let mut helper = Peer::new("helper", "https://helper.example.com");
    let channel_id = pair(&mut owner, &mut helper, ChannelId(75)).await;

    owner
        .protocol
        .start(DeRecFlow::Discovery {
            target: Target::Single(channel_id),
        })
        .await
        .expect("owner start(Discovery) failed");
    let mut sent = owner.drain();
    assert_eq!(sent.len(), 1, "one Discovery request for one channel");
    let shared_key = load_channel_key(&owner, owner.protocol.secret_id(), channel_id).await;
    // The body is resealed under the channel key with the same nonce and
    // length, its plaintext replaced by bytes that decode as no message.
    let mut envelope = DeRecMessage::decode(sent.remove(0).1.as_slice()).expect("request decodes");
    let plaintext =
        decrypt_message(&envelope.message, shared_key.as_bytes()).expect("the body decrypts");
    let mut nonce = [0u8; 32];
    nonce[..12].copy_from_slice(&envelope.message[..12]);
    envelope.message = encrypt_message(&vec![0xff; plaintext.len()], shared_key.as_bytes(), &nonce)
        .expect("reseal the body");

    let events = helper
        .protocol
        .process(&envelope.encode_to_vec())
        .await
        .expect("helper process(undecodable) failed");
    let [
        DeRecEvent::RequestFailed {
            channel_id: failed_channel,
            action_kind: PendingActionKind::Failed,
            responded: false,
            status,
            memo,
            action: Some(action),
            ..
        },
    ] = events.as_slice()
    else {
        panic!(
            "helper must report an unanswered RequestFailed(Failed, FORMAT_ERROR) with a token, got {events:?}"
        );
    };
    assert_eq!(*failed_channel, channel_id);
    assert_eq!(*status, format_error);
    assert!(
        helper.drain().is_empty(),
        "with auto_respond_on_failure off, the helper must not answer by itself"
    );
    println!(
        "  [helper] undecodable body → RequestFailed(action_kind=Failed, status=FORMAT_ERROR, memo=\"{memo}\") with a token  ✓"
    );

    let (action, memo) = (action.clone(), memo.clone());
    let err = helper
        .protocol
        .accept(action.clone())
        .await
        .expect_err("accept(Failed token) must be refused");
    assert!(
        matches!(err, Error::InvalidInput(_)),
        "unexpected error: {err:?}"
    );
    assert!(
        helper.drain().is_empty(),
        "a refused accept must send nothing"
    );
    println!("  [helper] accept(Failed token) refused (InvalidInput), nothing sent  ✓");

    helper
        .protocol
        .reject(action, StatusEnum::FormatError, &memo)
        .await
        .expect("helper reject(token) failed");
    let replies = helper.drain();
    assert_eq!(
        replies.len(),
        1,
        "reject(token) must send exactly one response"
    );
    let owner_events = owner
        .protocol
        .process(&replies[0].1)
        .await
        .expect("owner process(ErrorResponse) failed");
    assert!(
        matches!(
            owner_events.as_slice(),
            [DeRecEvent::ErrorResponseReceived { channel_id: c, status, memo: m }]
                if *c == channel_id && *status == format_error && *m == memo
        ),
        "owner must report the helper's ErrorResponse, got {owner_events:?}"
    );
    assert!(
        owner.drain().is_empty(),
        "an ErrorResponseReceived is never answered"
    );
    println!(
        "  [helper] reject(token) → ErrorResponseMessage; [owner] ErrorResponseReceived(FORMAT_ERROR, same memo), not answered  ✓"
    );

    println!("Protocol undecodable request flow test passed.");
}

/// A channel whose share for the version was never confirmed has no proof on
/// the owner: `start(VerifyShares)` fails it locally with `NoProof` and sends
/// it no challenge, while a confirmed channel is challenged as usual.
async fn run_verify_no_proof_flow() {
    println!("=== Protocol VerifyShares without a proof flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 50);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(76)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(77)).await;

    helper_a.protocol.share_store.refuse_saves = true;
    let version = start_protect_round(&mut owner, 1).await;
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    let owner_sid = owner.protocol.secret_id();
    let events = owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: owner_sid,
            version,
            target: Target::All,
        })
        .await
        .expect("owner start(VerifyShares) failed");
    let failed: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::VerifySharesFailed {
                channel_id,
                version,
                reason,
                ..
            } => Some((*channel_id, *version, *reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        failed,
        vec![(channel_a, version, VerifyFailureReason::NoProof)],
        "helper-a, which never confirmed, must fail with NoProof: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            DeRecEvent::VerifySharesStarted { channel_id, .. } if *channel_id == channel_b
        )),
        "helper-b, which confirmed, must still be challenged: {events:?}"
    );
    let sent = owner.drain();
    assert!(
        sent.len() == 1 && sent[0].0.uri == helper_b.uri,
        "only helper-b may be challenged, sent to {:?}",
        sent.iter().map(|(tp, _)| &tp.uri).collect::<Vec<_>>()
    );
    println!(
        "  [owner] v{version}: helper-a VerifySharesFailed(reason=NoProof), no challenge; helper-b challenged  ✓"
    );

    println!("Protocol VerifyShares NoProof flow test passed.");
}

/// Verdicts on verification answers that do not prove the share: the answer
/// to a challenge a newer one replaced is ignored as `StaleResponse`, a proof
/// over bytes that differ from the owner's is `ShareVerifyInvalid`, and a
/// message whose plaintext envelope timestamp differs from the encrypted one
/// is ignored as `TimestampMismatch`.
async fn run_verification_verdicts_flow() {
    println!("=== Protocol verification verdicts flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 51);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(78)).await;
    pair(&mut owner, &mut helper_b, ChannelId(79)).await;

    let version = start_protect_round(&mut owner, 1).await;
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    async fn challenge(owner: &mut Peer, version: u32, channel_id: ChannelId) -> (u64, Vec<u8>) {
        let owner_sid = owner.protocol.secret_id();
        let events = owner
            .protocol
            .start(DeRecFlow::VerifyShares {
                secret_id: owner_sid,
                version,
                target: Target::Single(channel_id),
            })
            .await
            .expect("owner start(VerifyShares) failed");
        let trace_id = events
            .iter()
            .find_map(|e| match e {
                DeRecEvent::VerifySharesStarted { trace_id, .. } => Some(*trace_id),
                _ => None,
            })
            .expect("start(VerifyShares) must emit VerifySharesStarted");
        let mut sent = owner.drain();
        assert_eq!(sent.len(), 1, "one challenge for one channel");
        (trace_id, sent.remove(0).1)
    }
    async fn answer(helper: &mut Peer, challenge: &[u8]) -> Vec<u8> {
        deliver(helper, challenge).await;
        let mut replies = helper.drain();
        assert_eq!(replies.len(), 1, "[{}] answers once", helper.label);
        replies.remove(0).1
    }

    let (first_trace, first) = challenge(&mut owner, version, channel_a).await;
    let (_, second) = challenge(&mut owner, version, channel_a).await;
    let first_answer = answer(&mut helper_a, &first).await;
    let second_answer = answer(&mut helper_a, &second).await;
    let stale = owner
        .protocol
        .process(&first_answer)
        .await
        .expect("owner process(first answer) failed");
    assert!(
        matches!(
            stale.as_slice(),
            [DeRecEvent::MessageIgnored { channel_id, reason: IgnoreReason::StaleResponse, trace_id }]
                if *channel_id == channel_a && *trace_id == first_trace
        ),
        "the replaced challenge's answer must be MessageIgnored(StaleResponse), got {stale:?}"
    );
    let current = owner
        .protocol
        .process(&second_answer)
        .await
        .expect("owner process(second answer) failed");
    assert!(
        current.iter().any(|e| matches!(
            e,
            DeRecEvent::ShareVerified { channel_id, version: v, .. }
                if *channel_id == channel_a && *v == version
        )),
        "the current challenge's answer must still verify, got {current:?}"
    );
    println!(
        "  [owner]    answer to a replaced challenge → MessageIgnored(StaleResponse); current answer → ShareVerified  ✓"
    );

    // helper-a's stored share no longer matches the bytes the owner holds a
    // proof of, as after storage corruption.
    let helper_sid = helper_a.protocol.secret_id();
    let mut stored = helper_a
        .protocol
        .share_store
        .load(helper_sid, channel_a, &[version])
        .await
        .expect("helper-a loads its share")
        .pop()
        .expect("helper-a holds a share for the version");
    let mut request = StoreShareRequestMessage::decode(stored.bytes.as_slice())
        .expect("stored share request decodes");
    let middle = request.share.len() / 2;
    request.share[middle] ^= 0xff;
    stored.bytes = request.encode_to_vec();
    helper_a
        .protocol
        .share_store
        .save(helper_sid, channel_a, stored)
        .await
        .expect("helper-a stores the corrupted share");
    let (_, corrupted) = challenge(&mut owner, version, channel_a).await;
    let corrupted_answer = answer(&mut helper_a, &corrupted).await;
    let invalid = owner
        .protocol
        .process(&corrupted_answer)
        .await
        .expect("owner process(corrupted answer) failed");
    assert!(
        matches!(
            invalid.as_slice(),
            [DeRecEvent::ShareVerifyInvalid { channel_id, version: v }]
                if *channel_id == channel_a && *v == version
        ),
        "a proof over corrupted bytes must be ShareVerifyInvalid, got {invalid:?}"
    );
    println!("  [owner]    proof over helper-a's corrupted share → ShareVerifyInvalid  ✓");

    // The plaintext envelope timestamp is moved one second off the encrypted
    // inner one.
    let (_, message) = challenge(&mut owner, version, channel_a).await;
    let mut envelope = DeRecMessage::decode(message.as_slice()).expect("challenge decodes");
    envelope
        .timestamp
        .as_mut()
        .expect("the envelope carries a timestamp")
        .seconds ^= 1;
    let mismatched = helper_a
        .protocol
        .process(&envelope.encode_to_vec())
        .await
        .expect("helper-a process(shifted challenge) failed");
    assert!(
        matches!(
            mismatched.as_slice(),
            [DeRecEvent::MessageIgnored { channel_id, reason: IgnoreReason::TimestampMismatch, .. }]
                if *channel_id == channel_a
        ),
        "a mismatched envelope timestamp must be MessageIgnored(TimestampMismatch), got {mismatched:?}"
    );
    assert!(
        helper_a.drain().is_empty(),
        "a message ignored for its timestamp must not be answered"
    );
    println!(
        "  [helper-a] envelope timestamp ≠ inner timestamp → MessageIgnored(TimestampMismatch), nothing sent  ✓"
    );

    println!("Protocol verification verdicts flow test passed.");
}

/// `start` refuses a weight assignment the round cannot honour — a weight
/// that alone meets the threshold, or a weight for a channel that is not a
/// paired helper — with `InvalidWeight`, before anything is sent.
async fn run_invalid_weight_flow() {
    println!("=== Protocol InvalidWeight from start flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 52);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(80)).await;
    pair(&mut owner, &mut helper_b, ChannelId(81)).await;

    for (what, channel_id, weight) in [
        ("a weight equal to the threshold", channel_a, 2),
        ("a weight for an unpaired channel", ChannelId(0xBAD), 1),
    ] {
        let err = owner
            .protocol
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![UserSecret {
                    id: vec![15],
                    name: "weighted".to_owned(),
                    data: vec![1],
                }],
                description: None,
                weights: HashMap::from([(channel_id, weight)]),
                threshold: None,
            })
            .await
            .expect_err("an invalid weight must fail the round");
        assert!(
            matches!(
                err,
                Error::Sharing(SharingError::InvalidWeight { channel_id: c, weight: w })
                    if c == channel_id.0 && w == weight
            ),
            "{what}: unexpected error {err:?}"
        );
        assert!(owner.drain().is_empty(), "{what}: nothing may be sent");
        println!("  {what} → InvalidWeight, nothing sent  ✓");
    }

    println!("Protocol InvalidWeight flow test passed.");
}

/// The weight on a stored helper record is sticky: the publish the library
/// starts after a pairing carries no weights map, so it gives every helper
/// the weight its record holds and the newly paired helper `1`.
async fn run_sticky_weights_flow() {
    println!("=== Protocol sticky weights flow test ===");

    let mut owner = Peer::with_threshold("owner", "https://owner.example.com", 3);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(2)).await;

    let started_weights = |events: &[DeRecEvent]| {
        let mut weights: Vec<(ChannelId, u32)> = events
            .iter()
            .filter_map(|e| match e {
                DeRecEvent::ProtectSecretStarted {
                    channel_id, weight, ..
                } => Some((*channel_id, *weight)),
                _ => None,
            })
            .collect();
        weights.sort_unstable();
        weights
    };

    let events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![5],
                name: "sticky weights".to_owned(),
                data: b"sticky-weights-secret".to_vec(),
            }],
            description: Some("weighted round".to_owned()),
            weights: HashMap::from([(channel_a, 2)]),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) with weights failed");
    assert_eq!(
        started_weights(&events),
        sorted_weights(vec![(channel_a, 2), (channel_b, 1)]),
        "the round must send A=2, B=1 subshares"
    );
    println!("  [owner] start(ProtectSecret, weights={{A: 2}}) → weight(A)=2, weight(B)=1  ✓");

    let share_events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    assert!(
        share_events.iter().any(|e| matches!(
            e,
            DeRecEvent::SharingComplete {
                threshold_met: true,
                ..
            }
        )),
        "A (2 subshares) and B (1 subshare) must meet threshold 3"
    );
    println!("  [owner] SharingComplete(threshold_met=true) — 2+1 subshares ≥ 3  ✓");

    async fn stored_weight(owner: &Peer, channel_id: ChannelId) -> u32 {
        owner
            .protocol
            .channel_store
            .load(
                owner.protocol.secret_id(),
                ChannelQuery::Helper { channel_id },
            )
            .await
            .expect("owner channel load failed")
            .and_then(|record| record.as_helper().cloned())
            .expect("the owner holds a helper record")
            .weight
    }
    assert_eq!(stored_weight(&owner, channel_a).await, 2);
    println!("  [owner] the stored helper record for A carries weight 2  ✓");

    let contact = owner
        .protocol
        .create_contact(Some(ChannelId(3)), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact(helper-c) failed");
    helper_c
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper-c start(Pairing) failed");
    let auto = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let channel_c = extract_paired_channel_id(auto.iter(), ChannelId(3))
        .expect("helper-c PairingCompleted must fire");
    assert_eq!(
        started_weights(&auto),
        sorted_weights(vec![(channel_a, 2), (channel_b, 1), (channel_c, 1)]),
        "the pairing publish must reuse the stored weights"
    );
    println!("  [owner] pairing C → auto-publish with weight(A)=2, weight(B)=1, weight(C)=1  ✓");

    assert_eq!(stored_weight(&owner, channel_a).await, 2);
    println!("  [owner] the stored helper record for A still carries weight 2  ✓");

    println!("Protocol sticky weights flow test passed.");
}

fn sorted_weights(mut weights: Vec<(ChannelId, u32)>) -> Vec<(ChannelId, u32)> {
    weights.sort_unstable();
    weights
}

/// A weighted secret is recovered on a new device at the same endpoint,
/// restored there and republished with the stored weights. `restore` writes
/// the roster's threshold and weights back, so the republish splits at the
/// original threshold with the original weights. The restored device holds
/// no proof of the recovered version, so verifying it fails with `NoProof`
/// and sends nothing.
async fn run_recover_restore_republish_flow() {
    println!("=== Protocol recover → restore → republish flow test ===");

    const OWNER_URI: &str = "https://owner-restore.example.com";
    const SECRET_ID: u64 = 0x2E5;
    let secret_data = b"restore-me".to_vec();
    let mut owner = Peer::with_secret_id("owner", OWNER_URI, SECRET_ID);
    let mut helper_a = Peer::new("helper-a", "https://helper-a-restore.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b-restore.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(2)).await;

    let v1 = protect_started_version(
        &owner
            .protocol
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![UserSecret {
                    id: vec![11],
                    name: "restored secret".to_owned(),
                    data: secret_data.clone(),
                }],
                description: None,
                weights: HashMap::from([(channel_a, 2)]),
                threshold: Some(3),
            })
            .await
            .expect("owner start(ProtectSecret) failed"),
    );
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    // A second version keeps the first, so the helpers hold both, and the
    // device below restores the older one.
    let newest = protect_started_version(
        &owner
            .protocol
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![UserSecret {
                    id: vec![11],
                    name: "restored secret".to_owned(),
                    data: b"a later edit".to_vec(),
                }],
                description: None,
                weights: HashMap::from([(channel_a, 2)]),
                threshold: Some(3),
            })
            .await
            .expect("owner start(ProtectSecret) of the second version failed"),
    );
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    assert!(newest > v1, "the second publish is a newer version");
    drop(owner);

    // The new device pairs with each helper afresh; each helper links its
    // original channel to the new one so the recovery request finds the share
    // stored under the original.
    let mut device = Peer::with_secret_id("device", OWNER_URI, SECRET_ID);
    let recovery_a = pair(&mut device, &mut helper_a, ChannelId(100)).await;
    let recovery_b = pair(&mut device, &mut helper_b, ChannelId(101)).await;
    for (helper, original, recovery) in [
        (&mut helper_a, channel_a, recovery_a),
        (&mut helper_b, channel_b, recovery_b),
    ] {
        let helper_sid = helper.protocol.secret_id();
        helper
            .protocol
            .channel_store
            .link_channel(helper_sid, original, recovery)
            .await
            .expect("link the recovery channel to the original");
    }

    device
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: SECRET_ID,
            version: v1,
        })
        .await
        .expect("device start(RecoverSecret) failed");
    let recovered = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret),
            _ => None,
        })
        .expect("RecoverSecret must surface SecretRecovered");
    assert!(
        recovered.secrets.len() == 1 && recovered.secrets[0].data == secret_data,
        "the recovered secret must carry the protected data, got {:?}",
        recovered.secrets
    );
    assert_eq!(recovered.threshold, Some(3), "the roster carries t = 3");
    let mut recovered_weights: Vec<(u64, u32)> = recovered
        .helpers
        .iter()
        .map(|h| (h.channel_id, h.weight))
        .collect();
    recovered_weights.sort_unstable();
    let mut expected_weights = vec![(channel_a.0, 2), (channel_b.0, 1)];
    expected_weights.sort_unstable();
    assert_eq!(
        recovered_weights, expected_weights,
        "the roster carries weights A=2, B=1"
    );
    println!("  SecretRecovered carries t=3 and weights A=2, B=1  ✓");

    let refused = device.protocol.restore(&recovered, v1, u32::MAX, &[]).await;
    assert!(
        matches!(refused, Err(Error::InvalidInput(_))),
        "a newest_version of u32::MAX leaves no version to publish and must be refused, got {refused:?}"
    );
    println!("  restore refuses newest_version = u32::MAX and commits nothing  ✓");

    let restore_events = device
        .protocol
        .restore(&recovered, v1, newest, &[])
        .await
        .expect("restore succeeds");
    assert!(
        !restore_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::Unpaired { .. })),
        "restore must wait for the recovery helpers' answers, got {restore_events:?}"
    );
    let unpair_started: HashSet<ChannelId> = restore_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::UnpairStarted { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        unpair_started,
        HashSet::from([recovery_a, recovery_b]),
        "restore must start unpairing both recovery channels"
    );
    for channel_id in [recovery_a, recovery_b] {
        let status = device
            .protocol
            .channel_store
            .load(SECRET_ID, ChannelQuery::Helper { channel_id })
            .await
            .expect("device channel load failed")
            .and_then(|record| record.as_helper().cloned())
            .map(|h| h.status);
        assert_eq!(
            status,
            Some(ChannelStatus::Unpairing),
            "recovery channel {channel_id:?} must be Unpairing until its helper answers"
        );
    }
    // helper-a accepts its unpair; helper-b's application refuses its own.
    for (endpoint, bytes) in device.drain() {
        if endpoint.uri == helper_a.uri {
            deliver(&mut helper_a, &bytes).await;
            continue;
        }
        let action = helper_b
            .protocol
            .process(&bytes)
            .await
            .expect("helper-b process(UnpairRequest) failed")
            .into_iter()
            .find_map(|e| match e {
                DeRecEvent::ActionRequired { action, .. } => Some(action),
                _ => None,
            })
            .expect("helper-b is asked whether to unpair");
        helper_b
            .protocol
            .reject(action, StatusEnum::Fail, "not now")
            .await
            .expect("helper-b reject(Unpair) failed");
    }
    let answers = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b]).await;
    let unpaired: HashSet<ChannelId> = answers
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::Unpaired {
                channel_id,
                acknowledged: true,
            } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        unpaired.contains(&recovery_a),
        "helper-a's acceptance unpairs its recovery channel, got {answers:?}"
    );
    let rejected = answers.iter().position(
        |e| matches!(e, DeRecEvent::UnpairRejected { channel_id, .. } if *channel_id == recovery_b),
    );
    let dropped = answers.iter().position(
        |e| matches!(e, DeRecEvent::Unpaired { channel_id, acknowledged: false } if *channel_id == recovery_b),
    );
    assert!(
        matches!((rejected, dropped), (Some(r), Some(d)) if r < d),
        "helper-b's refusal is reported, then its recovery channel is unpaired anyway, got {answers:?}"
    );
    for channel_id in [recovery_a, recovery_b] {
        assert!(
            device
                .protocol
                .channel_store
                .load(SECRET_ID, ChannelQuery::Helper { channel_id })
                .await
                .expect("device channel load failed")
                .is_none(),
            "recovery channel {channel_id:?} is gone whatever its helper answered"
        );
    }
    println!(
        "  restore unpairs the recovery channels whatever their helpers answer (accept → Unpaired acknowledged, refuse → UnpairRejected + Unpaired unacknowledged)  ✓"
    );

    let snapshot = device
        .protocol
        .user_secret_store
        .load_latest(SECRET_ID)
        .await
        .expect("load_latest after restore failed")
        .expect("restore commits a snapshot");
    assert_eq!(
        snapshot.version, newest,
        "restore records the recovered secrets at the newest version the helpers hold"
    );
    assert!(
        snapshot.secrets.len() == 1 && snapshot.secrets[0].data == secret_data,
        "the snapshot carries the recovered secrets"
    );
    assert_eq!(snapshot.threshold, Some(3), "restore keeps t = 3");
    let mut stored_weights = HashMap::new();
    for channel_id in [channel_a, channel_b] {
        let helper = device
            .protocol
            .channel_store
            .load(SECRET_ID, ChannelQuery::Helper { channel_id })
            .await
            .expect("device channel load failed")
            .and_then(|record| record.as_helper().cloned())
            .unwrap_or_else(|| panic!("restore must write helper channel {channel_id:?}"));
        stored_weights.insert(channel_id, helper.weight);
    }
    assert_eq!(
        stored_weights,
        HashMap::from([(channel_a, 2), (channel_b, 1)]),
        "restore must store weights A=2, B=1"
    );
    println!("  restore stores t=3 and HelperChannel.weight A=2, B=1  ✓");

    let events = device
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: snapshot.secrets.clone(),
            description: None,
            weights: stored_weights,
            threshold: None,
        })
        .await
        .expect("device start(ProtectSecret) after restore failed");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ProtectSecretFailed { .. })),
        "the republish must not fail: {events:?}"
    );
    let v2 = protect_started_version(&events);
    let republished: HashMap<ChannelId, u32> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ProtectSecretStarted {
                channel_id, weight, ..
            } => Some((*channel_id, *weight)),
            _ => None,
        })
        .collect();
    assert!(
        v2 == newest + 1 && republished == HashMap::from([(channel_a, 2), (channel_b, 1)]),
        "the republish must follow the newest version with weights A=2, B=1; got v{v2} {republished:?}"
    );
    let confirmed = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { .. }))
        .count();
    assert_eq!(confirmed, 2, "both helpers must confirm the republish");
    for (channel_id, subshares) in [(channel_a, 2), (channel_b, 1)] {
        let rows = device
            .protocol
            .share_store
            .load(SECRET_ID, channel_id, &[v2])
            .await
            .expect("device share load failed");
        assert_eq!(rows.len(), 1, "the device tracks each republished share");
        assert_eq!(
            rows[0].threshold,
            Some(3),
            "the republish must split at the restored t = 3"
        );
        assert_eq!(
            rows[0].subshares,
            Some(subshares),
            "the republish must give {channel_id:?} {subshares} subshares"
        );
    }
    println!(
        "  republish v{v2} with the stored weights splits at t=3 with A=2, B=1, both helpers confirm  ✓"
    );

    let events = device
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: SECRET_ID,
            version: v1,
            target: Target::All,
        })
        .await
        .expect("device start(VerifyShares) of the recovered version failed");
    let no_proof: HashSet<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::VerifySharesFailed {
                channel_id,
                reason: VerifyFailureReason::NoProof,
                ..
            } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        no_proof.contains(&channel_a) && no_proof.contains(&channel_b),
        "restore writes no proof, so verifying v{v1} must fail with NoProof on both helpers; got {events:?}"
    );
    assert!(
        device.drain().is_empty(),
        "no challenge may be sent without a proof to check the answer against"
    );
    println!(
        "  verifying the recovered v{v1} → VerifySharesFailed(NoProof) on both helpers, nothing sent  ✓"
    );

    println!("Protocol recover → restore → republish flow test passed.");
}

/// Recover on a new device, restore keeping the recovery channels, publish,
/// then retire the old channels with a linked unpair. Every version Discovery
/// reports names the old channel it is stored on, which maps each recovery
/// channel to the roster helper it replaces. The recovered replica group is
/// dropped, and the old devices — which still hold the old channels' keys —
/// reach no helper afterwards.
async fn run_restore_on_recovery_channels_flow() {
    println!("=== Protocol restore on recovery channels flow test ===");

    const SECRET_ID: u64 = 0x2E6;
    let mut source = Peer::with_secret_id_and_replica_id(
        "lost-source",
        "https://lost-source.example.com",
        SECRET_ID,
        0x5011,
    );
    let mut replica = Peer::with_secret_id_and_replica_id(
        "lost-replica",
        "https://lost-replica.example.com",
        SECRET_ID,
        0x5012,
    );
    let mut helper_a = Peer::new("helper-a", "https://helper-a-keep.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b-keep.example.com");
    let old_a = pair(&mut source, &mut helper_a, ChannelId(1)).await;
    let old_b = pair(&mut source, &mut helper_b, ChannelId(2)).await;
    let group = pair_replica_handshake(&mut source, &mut replica, ChannelId(3)).await;
    cross_confirm_fingerprint(&mut source, &mut replica, group).await;
    pump_many(&mut [&mut source, &mut replica, &mut helper_a, &mut helper_b]).await;
    let version = protect_across(
        &mut source,
        &mut [&mut replica, &mut helper_a, &mut helper_b],
        "kept secret",
    )
    .await;

    // Both devices are lost. A new one pairs with each helper afresh, and
    // each helper links the owner's old channel to the new one.
    let mut device = Peer::with_secret_id("device", "https://device-keep.example.com", SECRET_ID);
    let recovery_a = pair(&mut device, &mut helper_a, ChannelId(100)).await;
    let recovery_b = pair(&mut device, &mut helper_b, ChannelId(101)).await;
    for (helper, old, recovery) in [
        (&mut helper_a, old_a, recovery_a),
        (&mut helper_b, old_b, recovery_b),
    ] {
        let helper_sid = helper.protocol.secret_id();
        helper
            .protocol
            .channel_store
            .link_channel(helper_sid, old, recovery)
            .await
            .expect("link the recovery channel to the old one");
    }

    device
        .protocol
        .start(DeRecFlow::Discovery {
            target: Target::Many(vec![recovery_a, recovery_b]),
        })
        .await
        .expect("device start(Discovery) failed");
    let mut owning: HashMap<ChannelId, ChannelId> = HashMap::new();
    for event in pump_many(&mut [&mut device, &mut helper_a, &mut helper_b]).await {
        if let DeRecEvent::SecretsDiscovered {
            channel_id,
            secrets,
        } = event
        {
            let entry = secrets
                .iter()
                .find(|s| s.secret_id == SECRET_ID)
                .expect("the helper reports the owner's secret");
            let held = entry
                .versions
                .iter()
                .find(|v| v.version == version)
                .expect("the helper reports the published version");
            owning.insert(channel_id, held.channel_id);
        }
    }
    assert_eq!(
        owning,
        HashMap::from([(recovery_a, old_a), (recovery_b, old_b)]),
        "each version names the old channel its share is stored on"
    );
    println!("  Discovery maps each recovery channel to the old channel it replaces  ✓");

    device
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: SECRET_ID,
            version,
        })
        .await
        .expect("device start(RecoverSecret) failed");
    let recovered = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret),
            _ => None,
        })
        .expect("RecoverSecret must surface SecretRecovered");
    assert!(
        recovered.replicas.is_some(),
        "the recovered roster carries the replica group"
    );

    let keep: Vec<KeepRecoveryChannel> = owning
        .iter()
        .map(|(&recovery, &old)| KeepRecoveryChannel {
            roster_channel_id: old,
            recovery_channel_id: recovery,
        })
        .collect();
    let restore_events = device
        .protocol
        .restore(&recovered, version, version, &keep)
        .await
        .expect("restore keeping the recovery channels succeeds");
    let mut dropped: Vec<u64> = restore_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::PeerNotRestored {
                replica_id: Some(id),
                reason: NotRestoredReason::ReplicaGroupDropped,
                ..
            } => Some(*id),
            _ => None,
        })
        .collect();
    dropped.sort_unstable();
    assert_eq!(
        dropped,
        vec![0x5011, 0x5012],
        "every member of the recovered group is reported as dropped"
    );
    assert!(
        !restore_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::UnpairStarted { .. })),
        "the kept recovery channels are not unpaired, got {restore_events:?}"
    );
    for (recovery, old) in [(recovery_a, old_a), (recovery_b, old_b)] {
        let kept = device
            .protocol
            .channel_store
            .load(
                SECRET_ID,
                ChannelQuery::Helper {
                    channel_id: recovery,
                },
            )
            .await
            .expect("device channel load failed")
            .and_then(|record| record.as_helper().cloned())
            .expect("the recovery channel is kept");
        assert_eq!(kept.status, ChannelStatus::Paired);
        assert!(
            device
                .protocol
                .channel_store
                .load(SECRET_ID, ChannelQuery::Helper { channel_id: old })
                .await
                .expect("device channel load failed")
                .is_none(),
            "the old channel {old:?} is not written"
        );
    }
    let members = device
        .protocol
        .channel_store
        .replicas(SECRET_ID, ReplicaFilter::default())
        .await
        .expect("device roster load failed");
    assert!(members.is_empty(), "no replica group is written");
    println!("  restore keeps both recovery channels and drops the replica group  ✓");

    let published = protect_across(
        &mut device,
        &mut [&mut helper_a, &mut helper_b],
        "kept secret",
    )
    .await;
    for channel_id in [recovery_a, recovery_b] {
        let rows = device
            .protocol
            .share_store
            .load(SECRET_ID, channel_id, &[published])
            .await
            .expect("device share load failed");
        assert_eq!(rows.len(), 1, "the publish reached {channel_id:?}");
    }
    println!(
        "  the restored device publishes v{published} on the kept channels as a lone owner  ✓"
    );

    for (recovery, old) in [(recovery_a, old_a), (recovery_b, old_b)] {
        device
            .protocol
            .start(DeRecFlow::Unpair {
                channel_id: recovery,
                memo: None,
                linked_channel_id: Some(old),
            })
            .await
            .expect("device start(Unpair) of the old channel failed");
    }
    let unpaired: HashSet<ChannelId> = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .filter_map(|e| match e {
            DeRecEvent::Unpaired { channel_id, .. } => Some(channel_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        unpaired,
        HashSet::from([old_a, old_b]),
        "the linked unpairs drop only the old channels"
    );
    for (helper, old, recovery) in [
        (&helper_a, old_a, recovery_a),
        (&helper_b, old_b, recovery_b),
    ] {
        let helper_sid = helper.protocol.secret_id();
        let channels = &helper.protocol.channel_store;
        assert!(
            channels
                .load(helper_sid, ChannelQuery::Helper { channel_id: old })
                .await
                .expect("helper channel load failed")
                .is_none(),
            "{}: the old channel is gone",
            helper.label
        );
        assert!(
            channels
                .load(
                    helper_sid,
                    ChannelQuery::Helper {
                        channel_id: recovery
                    }
                )
                .await
                .expect("helper channel load failed")
                .is_some(),
            "{}: the kept channel stays",
            helper.label
        );
    }
    println!("  linked unpairs retire both old channels at the helpers  ✓");

    // The lost source still runs and publishes; no helper holds a key for
    // its channels any more, so nothing it sends is accepted.
    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![10],
                name: "stale".to_owned(),
                data: b"stale".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("the lost source still starts a round");
    let mut refused = 0;
    for (endpoint, bytes) in source.drain() {
        let helper = if endpoint.uri == helper_a.uri {
            &mut helper_a
        } else if endpoint.uri == helper_b.uri {
            &mut helper_b
        } else {
            continue;
        };
        assert!(
            helper.protocol.process(&bytes).await.is_err(),
            "{} must not accept a message on a retired channel",
            helper.label
        );
        assert!(
            helper.drain().is_empty(),
            "{} answers nothing",
            helper.label
        );
        refused += 1;
    }
    assert_eq!(
        refused, 2,
        "the lost source reached both helpers and was refused by both"
    );
    println!("  the lost source's round reaches no helper  ✓");

    device
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: SECRET_ID,
            version: published,
            target: Target::All,
        })
        .await
        .expect("device start(VerifyShares) failed");
    let verified: HashSet<ChannelId> = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareVerified { channel_id, .. } => Some(channel_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        verified,
        HashSet::from([recovery_a, recovery_b]),
        "both kept channels still verify"
    );
    println!("  both kept channels verify after the old ones are retired  ✓");

    println!("Protocol restore on recovery channels flow test passed.");
}

/// A helper refuses a linked unpair until a share is stored on the channel it
/// arrives on: before the restored device publishes, the old channel may hold
/// that helper's only share for the owner.
async fn run_linked_unpair_before_reshare_is_refused_flow() {
    println!("=== Protocol linked unpair before reshare is refused flow test ===");

    const SECRET_ID: u64 = 0x2E7;
    let mut lost = Peer::with_secret_id("lost", "https://lost-early.example.com", SECRET_ID);
    let mut helper_a = Peer::new("helper-a", "https://helper-a-early.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b-early.example.com");
    let old_a = pair(&mut lost, &mut helper_a, ChannelId(1)).await;
    let old_b = pair(&mut lost, &mut helper_b, ChannelId(2)).await;
    let version = protect_across(&mut lost, &mut [&mut helper_a, &mut helper_b], "early").await;
    drop(lost);

    let mut device = Peer::with_secret_id("device", "https://device-early.example.com", SECRET_ID);
    let recovery_a = pair(&mut device, &mut helper_a, ChannelId(100)).await;
    let recovery_b = pair(&mut device, &mut helper_b, ChannelId(101)).await;
    for (helper, old, recovery) in [
        (&mut helper_a, old_a, recovery_a),
        (&mut helper_b, old_b, recovery_b),
    ] {
        let helper_sid = helper.protocol.secret_id();
        helper
            .protocol
            .channel_store
            .link_channel(helper_sid, old, recovery)
            .await
            .expect("link the recovery channel to the old one");
    }
    device
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: SECRET_ID,
            version,
        })
        .await
        .expect("device start(RecoverSecret) failed");
    let recovered = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret),
            _ => None,
        })
        .expect("RecoverSecret must surface SecretRecovered");
    device
        .protocol
        .restore(
            &recovered,
            version,
            version,
            &[
                KeepRecoveryChannel {
                    roster_channel_id: old_a,
                    recovery_channel_id: recovery_a,
                },
                KeepRecoveryChannel {
                    roster_channel_id: old_b,
                    recovery_channel_id: recovery_b,
                },
            ],
        )
        .await
        .expect("restore keeping the recovery channels succeeds");

    device
        .protocol
        .start(DeRecFlow::Unpair {
            channel_id: recovery_a,
            memo: None,
            linked_channel_id: Some(old_a),
        })
        .await
        .expect("device start(Unpair) of the old channel failed");
    let events = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b]).await;
    assert!(
        events.iter().any(|e| matches!(
            e,
            DeRecEvent::UnpairRejected { channel_id, status, .. }
                if *channel_id == old_a && *status == StatusEnum::Fail as i32
        )),
        "the helper refuses the linked unpair before a share is stored on the kept channel, got {events:?}"
    );
    let helper_sid = helper_a.protocol.secret_id();
    let held = helper_a
        .protocol
        .share_store
        .load(helper_sid, old_a, &[])
        .await
        .expect("helper share load failed");
    assert!(!held.is_empty(), "the old channel keeps its share");
    println!("  a linked unpair before the reshare → UnpairRejected(FAIL), old share kept  ✓");

    println!("Protocol linked unpair before reshare is refused flow test passed.");
}

/// A replica destination's library refuses a copy whose share map does not
/// verify: it reports `ReplicaSecretRefused` and writes nothing. The copy here
/// is a catch-up served from the source's stores, one of whose tracked shares
/// was corrupted, so it is not answered.
async fn run_replica_secret_refused_flow() {
    println!("=== Protocol replica copy refused flow test ===");

    const SECRET_ID: u64 = 0x5EC7;
    const SOURCE_REPLICA_ID: u64 = 0x7171;
    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://refusing-source.example.com",
        SECRET_ID,
        SOURCE_REPLICA_ID,
    );
    let mut helper_a = Peer::new("helper-a", "https://refusing-helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://refusing-helper-b.example.com");
    let mut destination = Peer::with_secret_id_and_replica_id(
        "destination",
        "https://refusing-destination.example.com",
        SECRET_ID,
        0x7272,
    );
    let channel_a = pair(&mut source, &mut helper_a, ChannelId(82)).await;
    pair(&mut source, &mut helper_b, ChannelId(83)).await;

    let replica_channel =
        pair_replica_handshake(&mut source, &mut destination, ChannelId(84)).await;
    // The source confirms first, so its publish reaches the destination while
    // the destination still shows the code and is ignored there.
    let destination_fp = destination
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("destination fingerprint");
    source
        .protocol
        .verify_fingerprint(replica_channel, &destination_fp)
        .await
        .expect("the source must accept the matching fingerprint");
    publish_after_confirming(&mut source).await;
    pump_many(&mut [&mut source, &mut helper_a, &mut helper_b, &mut destination]).await;

    let version = source
        .protocol
        .user_secret_store
        .load_latest(SECRET_ID)
        .await
        .expect("source load_latest failed")
        .expect("the source must hold a snapshot")
        .version;
    let mut tracked = source
        .protocol
        .share_store
        .load(SECRET_ID, channel_a, &[version])
        .await
        .expect("source share load failed")
        .pop()
        .unwrap_or_else(|| panic!("the source must track helper-a's v{version} share"));
    // One byte of the committed share's Merkle commitment: the share still
    // decodes, and its proof no longer opens to the commitment.
    let mut committed = CommittedDeRecShare::decode(tracked.bytes.as_slice())
        .expect("the tracked share is a CommittedDeRecShare");
    committed.commitment[0] ^= 0xff;
    tracked.bytes = committed.encode_to_vec();
    source
        .protocol
        .share_store
        .save(SECRET_ID, channel_a, tracked)
        .await
        .expect("source stores the corrupted share");

    let source_fp = source
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("source fingerprint");
    destination
        .protocol
        .verify_fingerprint(replica_channel, &source_fp)
        .await
        .expect("the destination must accept the matching fingerprint");
    destination
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("destination start(ReplicaDiscovery) failed");
    let events = pump(&mut destination, &mut source).await;
    let refused: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ReplicaSecretRefused {
                from_replica_id,
                secret_id,
                version,
                status,
                memo,
                ..
            } => Some((
                *from_replica_id,
                *secret_id,
                *version,
                *status,
                memo.as_str(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        vec![(
            SOURCE_REPLICA_ID,
            SECRET_ID,
            version,
            StatusEnum::VerificationFailed as i32,
            "CommittedDeRecShare Merkle proof verification failed",
        )],
        "the destination must refuse the copy, got {events:?}"
    );
    assert!(
        !events.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretInstalled { .. } | DeRecEvent::ReplicaSecretReceived { .. }
        )),
        "a refused copy must not be installed: {events:?}"
    );
    assert!(
        destination
            .protocol
            .user_secret_store
            .load_latest(SECRET_ID)
            .await
            .expect("destination load_latest failed")
            .is_none(),
        "a refused copy must write nothing"
    );
    println!(
        "  [destination] catch-up with a corrupted share → ReplicaSecretRefused(status=VERIFICATION_FAILED), nothing written  ✓"
    );

    println!("Protocol replica copy refused flow test passed.");
}

/// A replica destination's library refuses a copy that carries helpers but
/// no roster, and writes nothing. The copy here is a catch-up served by a
/// source whose channel store lists no group member, so the roster it builds
/// is empty while its helpers are still listed.
async fn run_replica_copy_without_roster_refused_flow() {
    println!("=== Protocol replica copy without a roster refused flow test ===");

    const SECRET_ID: u64 = 0x5EC8;
    const SOURCE_REPLICA_ID: u64 = 0x7373;
    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://rosterless-source.example.com",
        SECRET_ID,
        SOURCE_REPLICA_ID,
    );
    let mut helper_a = Peer::new("helper-a", "https://rosterless-helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://rosterless-helper-b.example.com");
    let mut destination = Peer::with_secret_id_and_replica_id(
        "destination",
        "https://rosterless-destination.example.com",
        SECRET_ID,
        0x7474,
    );
    pair(&mut source, &mut helper_a, ChannelId(4441)).await;
    pair(&mut source, &mut helper_b, ChannelId(4442)).await;

    let replica_channel =
        pair_replica_handshake(&mut source, &mut destination, ChannelId(4443)).await;
    // The source confirms first, so its publish reaches the destination while
    // the destination still shows the code and is ignored there.
    let destination_fp = destination
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("destination fingerprint");
    source
        .protocol
        .verify_fingerprint(replica_channel, &destination_fp)
        .await
        .expect("the source must accept the matching fingerprint");
    publish_after_confirming(&mut source).await;
    pump_many(&mut [&mut source, &mut helper_a, &mut helper_b, &mut destination]).await;

    let version = source
        .protocol
        .user_secret_store
        .load_latest(SECRET_ID)
        .await
        .expect("source load_latest failed")
        .expect("the source must hold a snapshot")
        .version;

    let source_fp = source
        .protocol
        .get_fingerprint(replica_channel)
        .await
        .expect("source fingerprint");
    destination
        .protocol
        .verify_fingerprint(replica_channel, &source_fp)
        .await
        .expect("the destination must accept the matching fingerprint");
    source.protocol.channel_store.list_no_replicas = true;
    destination
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("destination start(ReplicaDiscovery) failed");
    let events = pump(&mut destination, &mut source).await;
    source.protocol.channel_store.list_no_replicas = false;
    let refused: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ReplicaSecretRefused {
                from_replica_id,
                secret_id,
                version,
                status,
                memo,
                ..
            } => Some((
                *from_replica_id,
                *secret_id,
                *version,
                *status,
                memo.as_str(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        vec![(
            SOURCE_REPLICA_ID,
            SECRET_ID,
            version,
            StatusEnum::FormatError as i32,
            "a copy without a roster must carry no helper, secret or share",
        )],
        "the destination must refuse the copy, got {events:?}"
    );
    assert!(
        !events.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretInstalled { .. } | DeRecEvent::ReplicaSecretReceived { .. }
        )),
        "a refused copy must not be installed: {events:?}"
    );
    assert!(
        destination
            .protocol
            .user_secret_store
            .load_latest(SECRET_ID)
            .await
            .expect("destination load_latest failed")
            .is_none(),
        "a refused copy must write no snapshot"
    );
    assert!(
        destination
            .protocol
            .channel_store
            .helper_rows
            .keys()
            .all(|(s, _)| *s != SECRET_ID),
        "a refused copy must write no helper channel"
    );
    println!(
        "  [destination] catch-up with helpers and no roster → ReplicaSecretRefused(status=FORMAT_ERROR), nothing written  ✓"
    );

    println!("Protocol replica copy without a roster refused flow test passed.");
}

/// One of three helpers holds a tampered share: one byte of its `y`
/// coordinate flipped in storage, so it still answers OK.
///
/// The owner reports it as `RecoveryShareCorrupted` against that helper and
/// recovers from the other two (threshold 2). The tampered helper answers
/// first, so a corrupted share that were collected would fail every
/// reconstruction attempt after it.
async fn run_corrupted_share_flow() {
    println!("=== Protocol corrupted share flow test ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 43);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");

    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    pair(&mut owner, &mut helper_b, ChannelId(2)).await;
    pair(&mut owner, &mut helper_c, ChannelId(3)).await;

    let secret_data = b"three helpers, one tampered".to_vec();
    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![8],
                name: "tampered-helper secret".to_owned(),
                data: secret_data.clone(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    let version = protect_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;

    let helper_a_sid = helper_a.protocol.secret_id();
    let mut stored = helper_a
        .protocol
        .share_store
        .load(helper_a_sid, channel_a, &[version])
        .await
        .expect("helper-a loads its share")
        .pop()
        .expect("helper-a holds a share for the version");
    let mut request = StoreShareRequestMessage::decode(stored.bytes.as_slice())
        .expect("stored share request decodes");
    let mut committed =
        CommittedDeRecShare::decode(request.share.as_slice()).expect("committed share decodes");
    let mut share = DeRecShare::decode(committed.de_rec_share.as_slice()).expect("share decodes");
    share.subshares[0].y[0] ^= 0x01;
    committed.de_rec_share = share.encode_to_vec();
    request.share = committed.encode_to_vec();
    stored.bytes = request.encode_to_vec();
    helper_a
        .protocol
        .share_store
        .save(helper_a_sid, channel_a, stored)
        .await
        .expect("helper-a stores the tampered share");

    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version,
        })
        .await
        .expect("owner start(RecoverSecret) failed");
    let recovery_events =
        pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;

    let corrupted: Vec<_> = recovery_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::RecoveryShareCorrupted {
                channel_id,
                version: corrupted_version,
                reason,
            } => Some((*channel_id, *corrupted_version, *reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        corrupted,
        vec![(channel_a, version, CorruptionReason::InvalidProof)],
        "the app sees exactly one corrupted share, from helper-a"
    );
    assert!(
        !recovery_events.iter().any(|e| matches!(
            e,
            DeRecEvent::RecoveryIncomplete { .. } | DeRecEvent::RecoveryConflict { .. }
        )),
        "a corrupted share must not leave the recovery undecided: {recovery_events:?}"
    );
    let recovered = recovery_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
            _ => None,
        })
        .expect("the two untouched helpers must complete the recovery");
    assert!(
        recovered
            .secrets
            .iter()
            .any(|s| s.id == vec![8] && s.data == secret_data),
        "recovered secret must carry the protected bytes"
    );

    println!("Protocol corrupted share flow test passed.");
}

/// A recovery decides only once every helper it asked has answered, so a
/// helper that never answers holds the decision until
/// `Timeouts::get_share_response` elapses. `tick` then reports that helper as
/// timed out and recovers from the shares in hand.
async fn run_silent_helper_recovery_flow() {
    println!("=== Protocol silent helper recovery flow test ===");

    let mut owner = Peer::with_timeouts(
        "owner",
        "https://owner.example.com",
        Timeouts {
            get_share_response: Duration::from_secs(1),
            ..Default::default()
        },
    );
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");

    pair(&mut owner, &mut helper_a, ChannelId(1)).await;
    pair(&mut owner, &mut helper_b, ChannelId(2)).await;
    let channel_c = pair(&mut owner, &mut helper_c, ChannelId(3)).await;

    let secret_data = b"three helpers, one silent".to_vec();
    let protect_events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![9],
                name: "silent-helper secret".to_owned(),
                data: secret_data.clone(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    let version = protect_events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;

    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version,
        })
        .await
        .expect("owner start(RecoverSecret) failed");

    // helper-c never sees its request.
    let mut recovery_events = Vec::new();
    for (tp, bytes) in owner.drain() {
        if tp.uri == helper_a.uri {
            recovery_events.extend(deliver(&mut helper_a, &bytes).await);
        } else if tp.uri == helper_b.uri {
            recovery_events.extend(deliver(&mut helper_b, &bytes).await);
        }
    }
    recovery_events.extend(pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await);

    let received = recovery_events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::RecoveryShareReceived { .. }))
        .count();
    assert_eq!(received, 2, "helper-a and helper-b answer");
    assert!(
        recovery_events.iter().all(|e| match e {
            DeRecEvent::RecoveryShareReceived { share_size, .. } => *share_size > 0,
            _ => true,
        }),
        "every collected share reports its size"
    );
    assert!(
        !recovery_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::SecretRecovered { .. })),
        "nothing is decided while helper-c's answer is due: {recovery_events:?}"
    );
    assert!(
        owner.protocol.tick().await.is_empty(),
        "the recovery waits out its window"
    );

    thread::sleep(Duration::from_millis(2100));
    let settled = owner.protocol.tick().await;
    match settled.as_slice() {
        [
            DeRecEvent::RecoverSecretFailed {
                channel_id,
                version: failed_version,
                reason,
                ..
            },
            DeRecEvent::SecretRecovered { secret },
        ] => {
            assert_eq!(*channel_id, channel_c, "helper-c is the one that timed out");
            assert_eq!(*failed_version, version);
            assert_eq!(*reason, RecoverFailureReason::TimedOut);
            assert!(
                secret
                    .secrets
                    .iter()
                    .any(|s| s.id == vec![9] && s.data == secret_data),
                "recovered secret must carry the protected bytes"
            );
        }
        other => panic!("expected a timeout then SecretRecovered, got {other:?}"),
    }
    assert!(
        owner.protocol.tick().await.is_empty(),
        "the recovery is closed once decided"
    );

    println!("Protocol silent helper recovery flow test passed.");
}

/// A replacement device becomes a helper for another owner before it recovers
/// its own secret. Restoring must wipe only the recovery channels: the
/// channel to the other owner stays paired, the share held for it stays, and
/// that owner can still verify it.
async fn run_restore_keeps_helper_duties_flow() {
    println!("=== Protocol restore keeps helper duties flow test ===");

    const OWN_SECRET_ID: u64 = 4545;
    let mut lost = Peer::with_secret_id("lost-device", "https://lost.example.com", OWN_SECRET_ID);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut lost, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut lost, &mut helper_b, ChannelId(2)).await;
    let version =
        protect_across(&mut lost, &mut [&mut helper_a, &mut helper_b], "own secret").await;

    let mut device =
        Peer::with_secret_id("new-device", "https://device.example.com", OWN_SECRET_ID);

    // The new device helps another owner first.
    let mut other_owner = Peer::with_secret_id("other-owner", "https://other.example.com", 9090);
    let mut other_helper = Peer::new("other-helper", "https://other-helper.example.com");
    let duty_channel = pair(&mut other_owner, &mut device, ChannelId(3)).await;
    pair(&mut other_owner, &mut other_helper, ChannelId(4)).await;
    let other_version = protect_across(
        &mut other_owner,
        &mut [&mut device, &mut other_helper],
        "other owner's secret",
    )
    .await;
    let device_sid = device.protocol.secret_id();
    let held_share = device
        .protocol
        .share_store
        .load(device_sid, duty_channel, &[other_version])
        .await
        .expect("load the share held for the other owner");
    assert_eq!(
        held_share.len(),
        1,
        "the device holds the other owner's share"
    );

    // Then it recovers its own secret over fresh recovery channels.
    let mut recovery_channels = Vec::new();
    for (helper, original, transient) in [
        (&mut helper_a, channel_a, ChannelId(100)),
        (&mut helper_b, channel_b, ChannelId(101)),
    ] {
        let contact = device
            .protocol
            .create_contact(Some(transient), ContactMode::InlineKeys, None)
            .await
            .expect("create the recovery contact");
        helper
            .protocol
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Helper,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("helper start(Pairing recovery) failed");
        let events = pump_many(&mut [&mut device, helper]).await;
        let recovery_channel = extract_paired_channel_id(events.iter(), transient)
            .expect("the recovery pairing completes");
        let helper_sid = helper.protocol.secret_id();
        helper
            .protocol
            .channel_store
            .link_channel(helper_sid, original, recovery_channel)
            .await
            .expect("link the recovery channel to the original");
        recovery_channels.push(recovery_channel);
    }

    device
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: OWN_SECRET_ID,
            version,
        })
        .await
        .expect("device start(RecoverSecret) failed");
    let recovered = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret),
            _ => None,
        })
        .expect("the device recovers its own secret");

    let restore_events = device
        .protocol
        .restore(&recovered, version, version, &[])
        .await
        .expect("restore succeeds");
    let touched: Vec<ChannelId> = restore_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::UnpairStarted { channel_id, .. }
            | DeRecEvent::Unpaired { channel_id, .. }
            | DeRecEvent::UnpairFailed { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert!(
        !touched.contains(&duty_channel),
        "restore must not unpair the channel to the other owner: {restore_events:?}"
    );
    for recovery_channel in &recovery_channels {
        assert!(
            touched.contains(recovery_channel),
            "restore still wipes recovery channel {recovery_channel:?}"
        );
    }
    pump_many(&mut [&mut device, &mut helper_a, &mut helper_b]).await;

    let duty = device
        .protocol
        .channel_store
        .load(
            device_sid,
            ChannelQuery::Helper {
                channel_id: duty_channel,
            },
        )
        .await
        .expect("load the channel to the other owner")
        .and_then(|record| record.as_helper().cloned())
        .expect("the channel to the other owner survives restore");
    assert_eq!(duty.status, ChannelStatus::Paired);
    assert_eq!(
        device
            .protocol
            .share_store
            .load(device_sid, duty_channel, &[other_version])
            .await
            .expect("load the share after restore")
            .len(),
        1,
        "the share held for the other owner survives restore"
    );

    let other_sid = other_owner.protocol.secret_id();
    other_owner
        .protocol
        .start(DeRecFlow::VerifyShares {
            secret_id: other_sid,
            version: other_version,
            target: Target::All,
        })
        .await
        .expect("other owner start(VerifyShares) failed");
    let verified: Vec<ChannelId> =
        pump_many(&mut [&mut other_owner, &mut device, &mut other_helper])
            .await
            .into_iter()
            .filter_map(|e| match e {
                DeRecEvent::ShareVerified { channel_id, .. } => Some(channel_id),
                _ => None,
            })
            .collect();
    assert!(
        verified.contains(&duty_channel),
        "the other owner can still verify the restored device's share: {verified:?}"
    );

    println!("Protocol restore keeps helper duties flow test passed.");
}

/// [`pump_many`] where the peer at `refuser` rejects every unpair request it
/// receives instead of accepting it. Returns the events seen by the peer at
/// `observer` and the channels on which `refuser` rejected an unpair.
async fn pump_many_refusing_unpair(
    peers: &mut [&mut Peer],
    refuser: usize,
    observer: usize,
) -> (Vec<DeRecEvent>, Vec<ChannelId>) {
    let mut observed = Vec::new();
    let mut refused = Vec::new();

    loop {
        let mut pending: Vec<(usize, Vec<u8>)> = Vec::new();
        for src in 0..peers.len() {
            for (tp, bytes) in peers[src].drain() {
                let dest = peers
                    .iter()
                    .position(|p| p.uri == tp.uri)
                    .unwrap_or_else(|| panic!("no peer for destination uri {}", tp.uri));
                pending.push((dest, bytes));
            }
        }
        if pending.is_empty() {
            break;
        }
        for (dest, bytes) in pending {
            let events = if dest == refuser {
                let peer = &mut *peers[dest];
                let events = peer
                    .protocol
                    .process(&bytes)
                    .await
                    .unwrap_or_else(|e| panic!("[{}] process() failed: {e}", peer.label));
                let mut kept = Vec::new();
                for event in events {
                    match event {
                        DeRecEvent::ActionRequired { action, .. }
                            if action.kind() == PendingActionKind::Unpair =>
                        {
                            refused.push(action.channel_id());
                            peer.protocol
                                .reject(action, StatusEnum::Rejected, "unpair refused")
                                .await
                                .unwrap_or_else(|e| {
                                    panic!("[{}] reject(Unpair) failed: {e}", peer.label)
                                });
                        }
                        DeRecEvent::ActionRequired { action, .. } => {
                            kept.extend(peer.protocol.accept(action).await.unwrap_or_else(|e| {
                                panic!("[{}] accept() failed: {e}", peer.label)
                            }));
                        }
                        other => kept.push(other),
                    }
                }
                kept
            } else {
                deliver(peers[dest], &bytes).await
            };
            if dest == observer {
                observed.extend(events);
            }
        }
    }

    (observed, refused)
}

/// After a restore the owner unpairs its recovery channels. A helper that
/// refuses that unpair must not keep the recovery channel alive on the
/// owner: the owner reports the refusal, drops the channel, and every later
/// publish sends that helper one share, over its restored helper channel.
async fn run_restore_recovery_unpair_refused_flow() {
    println!("=== Restore: a helper refuses the recovery-channel unpair ===");

    const OWN_SECRET_ID: u64 = 4646;
    let mut lost = Peer::with_secret_id(
        "lost-device",
        "https://lost-refusal.example.com",
        OWN_SECRET_ID,
    );
    let mut helper_a = Peer::new("helper-a", "https://helper-a-refusal.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b-refusal.example.com");
    let channel_a = pair(&mut lost, &mut helper_a, ChannelId(1)).await;
    let channel_b = pair(&mut lost, &mut helper_b, ChannelId(2)).await;
    let version =
        protect_across(&mut lost, &mut [&mut helper_a, &mut helper_b], "own secret").await;

    let mut device = Peer::with_secret_id(
        "new-device",
        "https://device-refusal.example.com",
        OWN_SECRET_ID,
    );
    let mut recovery_channels = Vec::new();
    for (helper, original, transient) in [
        (&mut helper_a, channel_a, ChannelId(100)),
        (&mut helper_b, channel_b, ChannelId(101)),
    ] {
        let contact = device
            .protocol
            .create_contact(Some(transient), ContactMode::InlineKeys, None)
            .await
            .expect("create the recovery contact");
        helper
            .protocol
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Helper,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("helper start(Pairing recovery) failed");
        let events = pump_many(&mut [&mut device, helper]).await;
        let recovery_channel = extract_paired_channel_id(events.iter(), transient)
            .expect("the recovery pairing completes");
        let helper_sid = helper.protocol.secret_id();
        helper
            .protocol
            .channel_store
            .link_channel(helper_sid, original, recovery_channel)
            .await
            .expect("link the recovery channel to the original");
        recovery_channels.push(recovery_channel);
    }
    let [recovery_a, recovery_b] = recovery_channels[..] else {
        unreachable!("two recovery pairings");
    };

    device
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: OWN_SECRET_ID,
            version,
        })
        .await
        .expect("device start(RecoverSecret) failed");
    let recovered = pump_many(&mut [&mut device, &mut helper_a, &mut helper_b])
        .await
        .into_iter()
        .find_map(|e| match e {
            DeRecEvent::SecretRecovered { secret } => Some(secret),
            _ => None,
        })
        .expect("the device recovers its own secret");

    let restore_events = device
        .protocol
        .restore(&recovered, version, version, &[])
        .await
        .expect("restore succeeds");
    for recovery_channel in [recovery_a, recovery_b] {
        assert!(
            restore_events.iter().any(|e| matches!(
                e,
                DeRecEvent::UnpairStarted { channel_id, .. } if *channel_id == recovery_channel
            )),
            "restore unpairs recovery channel {recovery_channel:?}: {restore_events:?}"
        );
    }
    println!("  [device]   restore → UnpairStarted on both recovery channels  ✓");

    let (device_events, refused) =
        pump_many_refusing_unpair(&mut [&mut device, &mut helper_a, &mut helper_b], 2, 0).await;
    assert_eq!(
        refused,
        vec![recovery_b],
        "helper-b's app rejects exactly the unpair of its recovery channel"
    );
    let rejected = device_events.iter().position(|e| {
        matches!(
            e,
            DeRecEvent::UnpairRejected { channel_id, status, .. }
                if *channel_id == recovery_b && *status == StatusEnum::Rejected as i32
        )
    });
    let unpaired = device_events.iter().position(
        |e| matches!(e, DeRecEvent::Unpaired { channel_id, acknowledged: false } if *channel_id == recovery_b),
    );
    assert!(
        matches!((rejected, unpaired), (Some(r), Some(u)) if r < u),
        "the device reports UnpairRejected, then Unpaired, for {recovery_b:?}: {device_events:?}"
    );
    assert!(
        device_events
            .iter()
            .any(|e| matches!(e, DeRecEvent::Unpaired { channel_id, acknowledged: true } if *channel_id == recovery_a)),
        "helper-a accepts, so its recovery channel is unpaired: {device_events:?}"
    );
    println!("  [helper-b] reject(Unpair) → [device] UnpairRejected(REJECTED) then Unpaired  ✓");

    let device_sid = device.protocol.secret_id();
    for recovery_channel in [recovery_a, recovery_b] {
        let record = device
            .protocol
            .channel_store
            .load(
                device_sid,
                ChannelQuery::Helper {
                    channel_id: recovery_channel,
                },
            )
            .await
            .expect("load the recovery channel");
        assert!(
            record.is_none(),
            "recovery channel {recovery_channel:?} is gone from the channel store, got {record:?}"
        );
    }
    println!("  [device]   both recovery channels gone from the channel store  ✓");

    let protect_events = device
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![10],
                name: "after refusal".to_owned(),
                data: b"after refusal".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("device start(ProtectSecret) failed");
    let mut targets: Vec<ChannelId> = protect_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    targets.sort_by_key(|c| c.0);
    let mut expected = vec![channel_a, channel_b];
    expected.sort_by_key(|c| c.0);
    assert_eq!(
        targets, expected,
        "the publish targets each restored helper channel exactly once: {protect_events:?}"
    );
    let sent: Vec<String> = device.drain().into_iter().map(|(tp, _)| tp.uri).collect();
    assert_eq!(
        sent.iter().filter(|uri| **uri == helper_a.uri).count(),
        1,
        "helper-a receives one share: {sent:?}"
    );
    assert_eq!(
        sent.iter().filter(|uri| **uri == helper_b.uri).count(),
        1,
        "helper-b receives one share, not one per channel: {sent:?}"
    );
    println!("  [device]   next ProtectSecret → one share per helper, restored channels only  ✓");

    println!("Restore: a helper refuses the recovery-channel unpair flow test passed.");
}

/// Start a replica pairing from `scanner`, as `kind`, against a fresh contact
/// from `creator` at `transient`.
async fn start_replica_scan(
    scanner: &mut Peer,
    creator: &mut Peer,
    transient: ChannelId,
    kind: SenderKind,
) {
    let contact = creator
        .protocol
        .create_contact(Some(transient), ContactMode::InlineKeys, None)
        .await
        .expect("create_contact failed");
    scanner
        .protocol
        .start(DeRecFlow::Pairing {
            kind,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("start(Pairing) failed");
}

/// `ProtectSecret` on `owner` must be accepted: a replica pairing that never
/// completed is no group, and must never stop the device from protecting.
async fn assert_protects(owner: &mut Peer, name: &str) {
    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![11],
                name: name.to_owned(),
                data: name.as_bytes().to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .unwrap_or_else(|e| panic!("ProtectSecret ({name}) must succeed: {e}"));
}

/// A replica pairing that never completes must not leave this device unable
/// to protect: neither while it is pending, nor after a later pairing
/// completes, nor once the expiry sweep has cleared it. The device's own row
/// lands on the channel of the pairing that was confirmed.
async fn run_abandoned_replica_pairing_flow() {
    println!("=== Protocol abandoned replica pairing flow test ===");

    const A_ID: u64 = 0xA1A1;
    let mut a = Peer::with_expired_channel_cleanup(
        "replica-a",
        "https://replica-a.example.com",
        A_ID,
        ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 },
    );
    let mut b = Peer::with_secret_id_and_replica_id(
        "replica-b",
        "https://replica-b.example.com",
        DEFAULT_TEST_SECRET_ID,
        0xB2B2,
    );
    let mut c = Peer::with_secret_id_and_replica_id(
        "replica-c",
        "https://replica-c.example.com",
        DEFAULT_TEST_SECRET_ID,
        0xC3C3,
    );

    // B never hears of the request.
    start_replica_scan(&mut a, &mut b, ChannelId(100), SenderKind::ReplicaSource).await;
    a.drain();
    assert_protects(&mut a, "while a replica pairing is pending").await;

    start_replica_scan(&mut a, &mut c, ChannelId(200), SenderKind::ReplicaSource).await;
    let round_1 = pump(&mut a, &mut c).await;
    let round_2 = pump(&mut c, &mut a).await;
    let group_channel =
        extract_paired_channel_id(round_1.iter().chain(round_2.iter()), ChannelId(200))
            .expect("the pairing with C completes");
    cross_confirm_fingerprint(&mut a, &mut c, group_channel).await;
    pump_many(&mut [&mut a, &mut c]).await;
    assert_protects(&mut a, "after a later pairing is confirmed").await;
    pump_many(&mut [&mut a, &mut c]).await;

    thread::sleep(Duration::from_millis(2100));
    a.protocol.tick().await;
    assert_protects(&mut a, "after the expiry sweep").await;
    pump_many(&mut [&mut a, &mut c]).await;

    let a_sid = a.protocol.secret_id();
    let own = a
        .protocol
        .channel_store
        .replicas(
            a_sid,
            ReplicaFilter {
                ids: vec![ReplicaId::new(A_ID).expect("non-zero replica id")],
                ..Default::default()
            },
        )
        .await
        .expect("list A's own row")
        .into_iter()
        .next()
        .expect("A keeps its own row");
    assert_eq!(
        own.channel_id, group_channel,
        "A's own row is on the confirmed group channel"
    );
    assert_eq!(own.status, ChannelStatus::Paired);

    println!("Protocol abandoned replica pairing flow test passed.");
}

/// Two devices configured with the same replica id, neither yet in a group,
/// must not pair: neither would ever send a copy to a member carrying its own
/// id. The creator refuses before anything is stored, and the scanner is told.
async fn run_replica_pairing_with_the_same_id_flow() {
    println!("=== Protocol replica pairing with the same id flow test ===");

    const SHARED_ID: u64 = 0xD1D1;
    let mut creator =
        Peer::with_replica_id("replica-a", "https://replica-a.example.com", SHARED_ID);
    let mut scanner =
        Peer::with_replica_id("replica-b", "https://replica-b.example.com", SHARED_ID);

    start_replica_scan(
        &mut scanner,
        &mut creator,
        ChannelId(310),
        SenderKind::ReplicaSource,
    )
    .await;
    let mut request = scanner.drain();
    assert_eq!(request.len(), 1, "the scanner sends one pair request");
    let events = deliver(&mut creator, &request.remove(0).1).await;
    assert!(
        matches!(
            events.as_slice(),
            [DeRecEvent::PairingRefused { status, error_code, .. }]
                if *status == StatusEnum::ReplicaIdConflict as i32
                    && error_code == "replica_id_conflict"
        ),
        "the creator refuses with REPLICA_ID_CONFLICT, got {events:?}"
    );

    let mut response = creator.drain();
    assert_eq!(
        response.len(),
        1,
        "the creator sends one refusing PairResponse"
    );
    let err = scanner
        .protocol
        .process(&response.remove(0).1)
        .await
        .expect_err("the scanner must see the refusal");
    assert_eq!(
        err.as_non_ok_status().map(|(status, _)| status),
        Some(StatusEnum::ReplicaIdConflict as i32),
        "the scanner sees REPLICA_ID_CONFLICT, got {err:?}"
    );

    for peer in [&creator, &scanner] {
        let members = peer
            .protocol
            .channel_store
            .replicas(peer.protocol.secret_id(), ReplicaFilter::default())
            .await
            .expect("list members");
        assert!(
            members.is_empty(),
            "[{}] holds no member after the refusal, got {members:?}",
            peer.label
        );
    }

    println!("Protocol replica pairing with the same id flow test passed.");
}

/// A pairing request is not authenticated, so anyone holding a contact can
/// send one the creator refuses on its own. The refusal is sent and
/// reported, and the contact stays open: the intended peer still pairs on it.
async fn run_refused_request_keeps_the_contact_flow() {
    println!("=== Protocol refused request keeps the contact flow test ===");

    let mut creator = Peer::with_key_rotation(
        "creator",
        "https://helper-contact.example.com",
        KeyRotation::Required,
    );
    let mut intruder = Peer::new("intruder", "https://intruder.example.com");
    let mut intended = Peer::with_key_rotation(
        "intended",
        "https://owner-contact.example.com",
        KeyRotation::Required,
    );
    let contact = creator
        .protocol
        .create_contact(Some(ChannelId(320)), ContactMode::InlineKeys, None)
        .await
        .expect("create_contact failed");
    for scanner in [&mut intruder, &mut intended] {
        scanner
            .protocol
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Owner,
                contact: contact.clone(),
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("start(Pairing) failed");
    }

    let mut request = intruder.drain();
    assert_eq!(request.len(), 1, "the intruder sends one pair request");
    let events = deliver(&mut creator, &request.remove(0).1).await;
    assert!(
        matches!(
            events.as_slice(),
            [DeRecEvent::PairingRefused { error_code, .. }]
                if error_code == "incompatible_key_rotation"
        ),
        "the creator refuses the intruder on its own, got {events:?}"
    );
    let mut refusal = creator.drain();
    assert_eq!(refusal.len(), 1, "the refusal is sent");
    intruder
        .protocol
        .process(&refusal.remove(0).1)
        .await
        .expect_err("the intruder is told");
    println!("  a request refused on its own → PairingRefused, refusal sent  ✓");

    let rounds = pump(&mut intended, &mut creator).await;
    assert!(
        rounds
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "the intended peer pairs on the same contact, got {rounds:?}"
    );
    pump(&mut creator, &mut intended).await;
    for peer in [&creator, &intended] {
        assert!(
            !stored_helper_rows(peer).await.is_empty(),
            "[{}] holds the channel",
            peer.label
        );
    }
    println!("  the intended peer then pairs on the same contact  ✓");

    println!("Protocol refused request keeps the contact flow test passed.");
}

/// `PrePair` messages travel in the clear and need only the channel id. A
/// `PrePairRequest` is only ever sent to a contact's creator and a
/// `PrePairResponse` only to the device that scanned it; on the other side
/// each is refused as a message on an unknown channel, and the pairing in
/// progress still completes.
async fn run_pre_pair_message_on_the_wrong_side_flow() {
    println!("=== Protocol pre-pair message on the wrong side flow test ===");

    let mut owner = Peer::new("owner", "https://owner-prepair.example.com");
    let mut helper = Peer::new("helper", "https://helper-prepair.example.com");
    let contact = owner
        .protocol
        .create_contact(Some(ChannelId(330)), ContactMode::HashedKeys, None)
        .await
        .expect("create_contact failed");
    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("start(Pairing) failed");

    let mut sent = helper.drain();
    assert_eq!(sent.len(), 1, "the helper sends one PrePairRequest");
    let pre_pair_request = sent.remove(0).1;
    deliver(&mut owner, &pre_pair_request).await;
    let mut sent = owner.drain();
    assert_eq!(sent.len(), 1, "the owner sends one PrePairResponse");
    let pre_pair_response = sent.remove(0).1;

    let err = owner
        .protocol
        .process(&pre_pair_response)
        .await
        .expect_err("the creator refuses a PrePairResponse");
    assert!(
        matches!(err.source, Error::InvalidInput(_)),
        "a PrePairResponse at the creator is an unknown channel, got {err:?}"
    );
    assert!(owner.drain().is_empty(), "the creator sends nothing");
    println!("  PrePairResponse at the creator → invalid_input, nothing sent  ✓");

    deliver(&mut helper, &pre_pair_response).await;
    let err = helper
        .protocol
        .process(&pre_pair_request)
        .await
        .expect_err("the scanner refuses a PrePairRequest");
    assert!(
        matches!(err.source, Error::InvalidInput(_)),
        "a PrePairRequest at the scanner is an unknown channel, got {err:?}"
    );
    println!("  PrePairRequest at the scanner → invalid_input  ✓");

    let events = pump(&mut helper, &mut owner).await;
    let completed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
        .count();
    assert!(
        completed >= 2,
        "the pairing completes on both sides, got {events:?}"
    );
    println!("  the pairing then completes on both sides  ✓");

    println!("Protocol pre-pair message on the wrong side flow test passed.");
}

/// The `PrePair` leg travels in the clear, and the contact's binding hash
/// covers the keys but not the fingerprint commitment. A `HashedKeys`
/// contact carries its creator's commitment, so a `PrePairResponse` that
/// returns the creator's keys with another commitment is refused, and the
/// creator's own answer still pairs both sides.
async fn run_pre_pair_response_with_another_commitment_flow() {
    println!("=== Protocol pre-pair response with another commitment flow test ===");

    let mut owner = Peer::new("owner", "https://owner-commitment.example.com");
    let mut helper = Peer::new("helper", "https://helper-commitment.example.com");
    let contact = owner
        .protocol
        .create_contact(Some(ChannelId(340)), ContactMode::HashedKeys, None)
        .await
        .expect("create_contact failed");
    assert_eq!(
        contact
            .pre_pair_fingerprint_commitment
            .as_ref()
            .map(Vec::len),
        Some(32),
        "a HashedKeys contact carries the creator's commitment"
    );
    println!("  the HashedKeys contact carries the creator's commitment  ✓");

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("start(Pairing) failed");
    let mut sent = helper.drain();
    assert_eq!(sent.len(), 1, "the helper sends one PrePairRequest");
    deliver(&mut owner, &sent.remove(0).1).await;
    let mut sent = owner.drain();
    assert_eq!(sent.len(), 1, "the owner sends one PrePairResponse");
    let genuine = sent.remove(0).1;

    let mut forged = response::extract_pre_pair(&genuine)
        .expect("a PrePairResponse")
        .response;
    let mut commitment = forged
        .fingerprint_commitment
        .take()
        .expect("the response carries a commitment");
    commitment[0] ^= 0xff;
    forged.fingerprint_commitment = Some(commitment);
    let timestamp = current_timestamp();
    forged.timestamp = Some(timestamp);
    let injected = DeRecMessageBuilder::plaintext()
        .channel_id(ChannelId(340))
        .timestamp(timestamp)
        .message_body(MessageBody::PrePairResponse(forged))
        .build()
        .expect("envelope")
        .encode_to_vec();

    let err = helper
        .protocol
        .process(&injected)
        .await
        .expect_err("the scanner refuses the injected answer");
    assert!(
        matches!(
            err.source,
            Error::Pairing(PairingError::PrePairHashMismatch)
        ),
        "another commitment is a binding mismatch, got {err:?}"
    );
    assert!(helper.drain().is_empty(), "no PairRequest goes out");
    println!("  PrePairResponse with another commitment → prepair_hash_mismatch  ✓");

    deliver(&mut helper, &genuine).await;
    let events = pump(&mut helper, &mut owner).await;
    let completed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
        .count();
    assert!(
        completed >= 2,
        "the pairing completes on both sides, got {events:?}"
    );
    println!("  the creator's own answer then pairs both sides  ✓");

    println!("Protocol pre-pair response with another commitment flow test passed.");
}

/// A contact's channel identifier is chosen by whoever created it, and a
/// replica group's identifier travels in the clear on every envelope of the
/// group. A contact on the group channel must be refused, and a pending
/// pairing on that channel must never take the group key when it expires.
async fn run_contact_on_the_group_channel_flow() {
    println!("=== Protocol contact on the group channel flow test ===");

    let mut a = Peer::with_expired_channel_cleanup(
        "replica-a",
        "https://replica-a.example.com",
        0xA1A1,
        ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 },
    );
    let mut c = Peer::with_secret_id_and_replica_id(
        "replica-c",
        "https://replica-c.example.com",
        DEFAULT_TEST_SECRET_ID,
        0xC3C3,
    );
    let mut adversary = Peer::new("adversary", "https://adversary.example.com");

    start_replica_scan(&mut a, &mut c, ChannelId(200), SenderKind::ReplicaSource).await;
    let round_1 = pump(&mut a, &mut c).await;
    let round_2 = pump(&mut c, &mut a).await;
    let group_channel =
        extract_paired_channel_id(round_1.iter().chain(round_2.iter()), ChannelId(200))
            .expect("the pairing with C completes");
    cross_confirm_fingerprint(&mut a, &mut c, group_channel).await;
    pump_many(&mut [&mut a, &mut c]).await;

    let contact = adversary
        .protocol
        .create_contact(Some(group_channel), ContactMode::InlineKeys, None)
        .await
        .expect("create_contact failed");
    let scan = a
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Owner,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await;
    assert!(
        matches!(scan, Err(Error::ChannelAlreadyPaired { channel_id }) if channel_id == group_channel),
        "a contact on the group channel must be refused, got {scan:?}"
    );
    assert!(
        a.drain().is_empty(),
        "nothing is sent for a refused contact"
    );
    println!("  contact on the group channel refused  ✓");

    assert_protects(&mut c, "group traffic after the refused contact").await;
    let events = pump(&mut c, &mut a).await;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::MessageIgnored { .. })),
        "A still processes the group's traffic: {events:?}"
    );
    pump_many(&mut [&mut a, &mut c]).await;
    println!("  group traffic still processed  ✓");

    let a_sid = a.protocol.secret_id();
    a.protocol
        .channel_store
        .save(
            a_sid,
            ChannelRecord::Helper(HelperChannel {
                channel_id: group_channel,
                transports: seeded_endpoint().into(),
                communication_info: HashMap::new(),
                status: ChannelStatus::Pending,
                created_at: 0,
                peer_role: SenderKind::Helper,
                weight: 1,
            }),
        )
        .await
        .expect("record a pending pairing on the group channel");
    a.protocol.tick().await;
    assert!(
        has_channel_key(&a, group_channel.0).await,
        "an expired pairing on the group channel must not take the group key"
    );
    assert_protects(&mut a, "after the expiry sweep").await;
    println!("  expired pairing on the group channel leaves the group key  ✓");

    println!("Protocol contact on the group channel flow test passed.");
}

/// Protect a one-entry secret from `owner` across every helper in
/// `helpers`, deliver the round, and return the version it published.
async fn protect_across(owner: &mut Peer, helpers: &mut [&mut Peer], name: &str) -> u32 {
    let events = owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![10],
                name: name.to_owned(),
                data: name.as_bytes().to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("start(ProtectSecret) failed");
    let version = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ProtectSecretStarted { version, .. } => Some(*version),
            _ => None,
        })
        .expect("the round must report the version it published");
    let mut peers: Vec<&mut Peer> = vec![owner];
    peers.extend(helpers.iter_mut().map(|h| &mut **h));
    pump_many(&mut peers).await;
    version
}

/// Replace the share `to` holds on `to_channel` with the one `from` holds on
/// `from_channel`, both at `version`. Both splits are of the same
/// `(secret_id, version)`, so the moved share still passes every check it
/// is put to on its own.
async fn transplant_share(
    from: &Peer,
    from_channel: ChannelId,
    to: &mut Peer,
    to_channel: ChannelId,
    version: u32,
) {
    let foreign = from
        .protocol
        .share_store
        .load(from.protocol.secret_id(), from_channel, &[version])
        .await
        .expect("load the foreign share")
        .pop()
        .expect("the foreign helper holds a share for the version");
    let to_sid = to.protocol.secret_id();
    let mut held = to
        .protocol
        .share_store
        .load(to_sid, to_channel, &[version])
        .await
        .expect("load the held share")
        .pop()
        .expect("the helper holds a share for the version");
    held.bytes = foreign.bytes;
    to.protocol
        .share_store
        .save(to_sid, to_channel, held)
        .await
        .expect("store the transplanted share");
}

/// Owner A splits its secret at threshold 3 across five helpers. A second
/// owner, B, with the same secret id, splits a different secret at version 1
/// across its own helpers at `b_threshold`; two of A's helpers end up
/// holding B's shares instead of A's. Returns A's decision events and the
/// channels of the five helpers, in order.
async fn recover_with_two_of_five_from_another_split(
    b_threshold: usize,
) -> (Vec<DeRecEvent>, Vec<ChannelId>) {
    const SECRET_ID: u64 = 44;
    let mut owner = Peer::with_options(
        "owner-a",
        "https://owner-a.example.com",
        3,
        false,
        None,
        SECRET_ID,
    );
    let mut h: Vec<Peer> = (1..=5)
        .map(|i| {
            let mut helper = Peer::new("helper", &format!("https://helper-{i}.example.com"));
            helper.protocol.set_communication_info(HashMap::from([(
                "name".to_owned(),
                format!("helper-{i}"),
            )]));
            helper
        })
        .collect();
    let mut channels = Vec::new();
    for (i, helper) in h.iter_mut().enumerate() {
        channels.push(pair(&mut owner, helper, ChannelId(10 + i as u64)).await);
    }
    let version = {
        let mut refs: Vec<&mut Peer> = h.iter_mut().collect();
        protect_across(&mut owner, &mut refs, "owner-a secret").await
    };

    let mut other = Peer::with_options(
        "owner-b",
        "https://owner-b.example.com",
        b_threshold,
        false,
        None,
        SECRET_ID,
    );
    let mut x1 = Peer::new("x1", "https://x1.example.com");
    let mut x2 = Peer::new("x2", "https://x2.example.com");
    let mut x3 = Peer::new("x3", "https://x3.example.com");
    let x1_channel = pair(&mut other, &mut x1, ChannelId(21)).await;
    let x2_channel = pair(&mut other, &mut x2, ChannelId(22)).await;
    pair(&mut other, &mut x3, ChannelId(23)).await;
    let other_version = protect_across(
        &mut other,
        &mut [&mut x1, &mut x2, &mut x3],
        "owner-b secret",
    )
    .await;
    assert_eq!(
        other_version, version,
        "both splits are of the same version"
    );

    transplant_share(&x1, x1_channel, &mut h[3], channels[3], version).await;
    transplant_share(&x2, x2_channel, &mut h[4], channels[4], version).await;

    let owner_sid = owner.protocol.secret_id();
    owner
        .protocol
        .start(DeRecFlow::RecoverSecret {
            secret_id: owner_sid,
            version,
        })
        .await
        .expect("owner start(RecoverSecret) failed");
    let mut peers: Vec<&mut Peer> = vec![&mut owner];
    peers.extend(h.iter_mut());
    let events = pump_many(&mut peers).await;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::RecoveryShareCorrupted { .. })),
        "a share of another split is not evidence against its helper: {events:?}"
    );
    (events, channels)
}

fn helper_channels(helpers: &[RecoveryHelper]) -> Vec<ChannelId> {
    helpers.iter().map(|h| h.channel_id).collect()
}

fn helper_names(helpers: &[RecoveryHelper]) -> Vec<&str> {
    helpers
        .iter()
        .map(|h| h.communication_info["name"].as_str())
        .collect()
}

/// Three helpers back the owner's split; two hold valid shares of another
/// split that cannot reconstruct. The library cannot tell which side is the
/// owner's, so it reports a dispute naming both, not a recovery.
async fn run_disputed_recovery_flow() {
    println!("=== Protocol disputed recovery flow test ===");

    let (events, channels) = recover_with_two_of_five_from_another_split(3).await;
    let disputed = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::RecoveryDisputed {
                secret,
                supported_by,
                disputed_by,
                ..
            } => Some((secret, supported_by, disputed_by)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected RecoveryDisputed, got {events:?}"));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::SecretRecovered { .. })),
        "a disputed secret is never reported as recovered"
    );
    assert_eq!(disputed.0.secrets[0].name, "owner-a secret");
    assert_eq!(helper_channels(disputed.1), channels[..3].to_vec());
    assert_eq!(helper_channels(disputed.2), channels[3..].to_vec());
    assert_eq!(
        helper_names(disputed.1),
        vec!["helper-1", "helper-2", "helper-3"],
        "each side names the helpers as they advertised themselves"
    );
    assert_eq!(helper_names(disputed.2), vec!["helper-4", "helper-5"]);

    println!("Protocol disputed recovery flow test passed.");
}

/// When the other split's two shares reconstruct too, the owner faces two
/// complete secrets and has to choose between them.
async fn run_conflicting_recovery_flow() {
    println!("=== Protocol conflicting recovery flow test ===");

    let (events, channels) = recover_with_two_of_five_from_another_split(2).await;
    let (candidates, disputed_by) = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::RecoveryConflict {
                candidates,
                disputed_by,
                ..
            } => Some((candidates, disputed_by)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected RecoveryConflict, got {events:?}"));
    let got: Vec<(&str, Vec<ChannelId>)> = candidates
        .iter()
        .map(|c| {
            (
                c.secret.secrets[0].name.as_str(),
                helper_channels(&c.supported_by),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("owner-a secret", channels[..3].to_vec()),
            ("owner-b secret", channels[3..].to_vec()),
        ]
    );
    assert!(
        disputed_by.is_empty(),
        "every share is on one side or the other"
    );

    println!("Protocol conflicting recovery flow test passed.");
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Drives a full unpair handshake under `UnpairAck::Required`: Owner starts
/// the flow, Helper auto-accepts (via `deliver`), Owner processes the `Ok`
/// response, and both sides tear down their channel state. Verifies the
/// `Unpaired` events fire on **both** sides and that `channel_store::load`
/// returns `None` afterwards.
async fn run_unpairing_flow() {
    println!("=== Protocol unpairing flow (Required ack) ===");

    let channel_id = ChannelId(7);
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let channel_id = pair(&mut owner, &mut helper, channel_id).await;
    println!("Pairing complete — sending unpair request");

    owner
        .protocol
        .start(DeRecFlow::Unpair {
            channel_id,
            memo: Some("decommissioning".to_owned()),
            linked_channel_id: None,
        })
        .await
        .expect("owner start(Unpair) failed");

    let events = pump(&mut owner, &mut helper).await;
    let unpaired = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::Unpaired { channel_id: c, acknowledged: true } if *c == channel_id))
        .count();
    assert!(
        unpaired >= 2,
        "expected two Unpaired events (helper + owner), got {unpaired} (in {} total events)",
        events.len()
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::UnpairRejected { .. })),
        "the Required-ack flow with helper auto-accept must not produce UnpairRejected events"
    );

    let owner_sid = owner.protocol.secret_id();
    let helper_sid = helper.protocol.secret_id();
    let owner_channel = owner
        .protocol
        .channel_store
        .load(owner_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("owner channel_store.load failed");
    let helper_channel = helper
        .protocol
        .channel_store
        .load(helper_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("helper channel_store.load failed");
    assert!(
        owner_channel.is_none(),
        "owner channel must be removed after unpair"
    );
    assert!(
        helper_channel.is_none(),
        "helper channel must be removed after unpair"
    );

    let helper_init_channel = ChannelId(8);
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");
    let helper_init_channel = pair(&mut owner, &mut helper, helper_init_channel).await;
    let result = helper
        .protocol
        .start(DeRecFlow::Unpair {
            channel_id: helper_init_channel,
            memo: Some("helper trying to unpair".to_owned()),
            linked_channel_id: None,
        })
        .await;
    assert!(
        matches!(result, Err(Error::RoleMismatch { .. })),
        "Helper-initiated Unpair must be refused with RoleMismatch, got {result:?}"
    );
    assert_eq!(
        result.err().and_then(|err| err.channel_id()),
        Some(helper_init_channel),
        "the refusal names the channel it is about"
    );

    println!("Protocol unpairing flow test passed.");
}

/// A helper answers an accepted unpair with `OK` before it deletes. When the
/// share store fails to remove the channel, the helper reports
/// `RequestFailed(responded: true)` after `Unpaired` and keeps the channel;
/// processing the same request again finishes the delete and answers `OK`
/// once more, which the owner, already unpaired, can no longer open.
async fn run_unpair_delete_failure_retry_flow() {
    println!("=== Protocol unpair delete failure retry flow ===");

    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper_a = Peer::with_auto_accept(
        "helper-a",
        "https://helper-a.example.com",
        AutoAcceptPolicy::all(),
    );
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(4431)).await;
    pair(&mut owner, &mut helper_b, ChannelId(4432)).await;
    start_protect_round(&mut owner, 1).await;
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    assert!(
        !held_versions(&helper_a, channel_a).await.is_empty(),
        "helper-a holds a share before the unpair"
    );

    owner
        .protocol
        .start(DeRecFlow::Unpair {
            channel_id: channel_a,
            memo: None,
            linked_channel_id: None,
        })
        .await
        .expect("owner start(Unpair) failed");
    let outbound = owner.drain();
    assert_eq!(outbound.len(), 1, "the owner sends one unpair request");
    let request = outbound[0].1.clone();

    helper_a.protocol.share_store.fail_next_remove_channel = true;
    let first = helper_a
        .protocol
        .process(&request)
        .await
        .expect("a failed delete after the OK must not fail process");
    assert!(
        matches!(
            first.as_slice(),
            [
                ..,
                DeRecEvent::Unpaired { channel_id: u, acknowledged: true },
                DeRecEvent::RequestFailed {
                    channel_id: f,
                    action_kind: PendingActionKind::Unpair,
                    responded: true,
                    error_code,
                    ..
                },
            ] if *u == channel_a && *f == channel_a && error_code == "store_error"
        ),
        "expected Unpaired then RequestFailed(Unpair, responded, store_error), got {first:?}"
    );
    assert!(
        !held_versions(&helper_a, channel_a).await.is_empty(),
        "helper-a still holds its share after the failed delete"
    );
    let helper_sid = helper_a.protocol.secret_id();
    assert!(
        helper_a
            .protocol
            .channel_store
            .load(
                helper_sid,
                ChannelQuery::Helper {
                    channel_id: channel_a
                }
            )
            .await
            .expect("helper channel_store.load failed")
            .is_some(),
        "helper-a still holds the channel after the failed delete"
    );
    println!("  [helper-a] delete fails after OK → Unpaired + RequestFailed(store_error)  ✓");

    let replies = helper_a.drain();
    assert_eq!(replies.len(), 1, "helper-a answers the first request once");
    let owner_events = deliver(&mut owner, &replies[0].1).await;
    assert!(
        owner_events.iter().any(|e| matches!(
            e,
            DeRecEvent::Unpaired { channel_id, acknowledged: true } if *channel_id == channel_a
        )),
        "the owner sees the unpair acknowledged, got {owner_events:?}"
    );

    let second = helper_a
        .protocol
        .process(&request)
        .await
        .expect("processing the same request again must succeed");
    assert!(
        second.iter().any(|e| matches!(
            e,
            DeRecEvent::Unpaired { channel_id, acknowledged: true } if *channel_id == channel_a
        )),
        "processing the request again reports Unpaired, got {second:?}"
    );
    assert!(
        !second
            .iter()
            .any(|e| matches!(e, DeRecEvent::RequestFailed { .. })),
        "the second delete succeeds, got {second:?}"
    );
    assert!(
        held_versions(&helper_a, channel_a).await.is_empty(),
        "helper-a's share is gone after the retry"
    );
    assert!(
        helper_a
            .protocol
            .channel_store
            .load(
                helper_sid,
                ChannelQuery::Helper {
                    channel_id: channel_a
                }
            )
            .await
            .expect("helper channel_store.load failed")
            .is_none(),
        "helper-a's channel is gone after the retry"
    );
    let replies = helper_a.drain();
    assert_eq!(
        replies.len(),
        1,
        "helper-a answers the retried request again"
    );
    let late = owner.protocol.process(&replies[0].1).await;
    assert!(
        matches!(&late, Err(err) if err.channel_id == Some(channel_a)),
        "the owner no longer holds the channel's key, so the second OK is refused, got {late:?}"
    );
    println!("  [helper-a] same request processed again → share and channel deleted  ✓");

    println!("Protocol unpair delete failure retry flow test passed.");
}

/// Drives a full `UpdateChannelInfo` round-trip: Owner mutates local state via
/// `set_communication_info` / `set_own_transport`, broadcasts the update,
/// Helper auto-accepts via `accept(action)`, both sides emit
/// `ChannelInfoUpdated`, and the channel record on the responder reflects the
/// new metadata.
async fn run_update_channel_info_flow() {
    println!("=== Protocol UpdateChannelInfo flow ===");

    let channel_id = ChannelId(42);
    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");

    let channel_id = pair(&mut owner, &mut helper, channel_id).await;
    println!("Pairing complete — preparing UpdateChannelInfo broadcast");

    let new_uri = "https://owner.NEW.example.com".to_owned();
    let new_info: HashMap<String, String> = [
        ("name".to_owned(), "Owner-renamed".to_owned()),
        ("email".to_owned(), "owner.new@example.com".to_owned()),
    ]
    .into_iter()
    .collect();

    owner.protocol.set_communication_info(new_info.clone());
    owner
        .protocol
        .set_own_transports([new_uri.clone()])
        .expect("test fixture: valid URI should pass set_own_transport validation");
    owner.uri = new_uri.clone();

    owner
        .protocol
        .start(DeRecFlow::UpdateChannelInfo {
            target: Target::Single(channel_id),
            communication_info: Some(new_info.clone()),
            own_transports: vec![TransportProtocol {
                uri: new_uri.clone(),
                protocol: Protocol::Https.into(),
            }],
        })
        .await
        .expect("owner start(UpdateChannelInfo) failed");

    // The helper's request is processed without auto-accept so the pending
    // action itself can be read before it is resolved.
    let mut sent = owner.drain();
    assert_eq!(
        sent.len(),
        1,
        "the owner sends one UpdateChannelInfo request"
    );
    let mut events = helper
        .protocol
        .process(&sent.remove(0).1)
        .await
        .expect("helper process(UpdateChannelInfo) failed");
    let (action_channel, action) = match events.as_slice() {
        [DeRecEvent::ActionRequired { channel_id, action }] => (*channel_id, action.clone()),
        other => panic!("expected a single ActionRequired, got {other:?}"),
    };
    assert_eq!(
        action_channel, channel_id,
        "the action is tied to the channel the update arrived on"
    );
    let Action::Request(ChannelRequest::UpdateChannelInfo(request)) = action.action() else {
        panic!("expected ActionRequired(UpdateChannelInfo)");
    };
    assert_eq!(
        request
            .supported_transports
            .iter()
            .map(|t| t.uri.as_str())
            .collect::<Vec<_>>(),
        [new_uri.as_str()],
        "the action carries the announced endpoints"
    );
    let announced = action
        .updated_communication_info()
        .expect("the update carries communication info");
    for (key, value) in &announced {
        match key.as_str() {
            DEREC_MIN_PROTOCOL_VERSION_KEY
            | DEREC_DEPRECATED_BELOW_KEY
            | DEREC_KEY_ROTATION_KEY => {}
            DEREC_PROTOCOL_VERSION_KEY | DEREC_REPLICA_ID_KEY => {
                panic!("the announced info must not carry {key}, got {announced:?}")
            }
            _ => assert_eq!(
                new_info.get(key),
                Some(value),
                "the announced entry {key} = {value:?} was not announced, got {announced:?}"
            ),
        }
    }
    for key in [
        DEREC_MIN_PROTOCOL_VERSION_KEY,
        DEREC_DEPRECATED_BELOW_KEY,
        DEREC_KEY_ROTATION_KEY,
    ] {
        assert!(
            announced.contains_key(key),
            "the announced info must carry {key}, got {announced:?}"
        );
    }
    assert_eq!(
        strip_reserved(&announced),
        new_info,
        "the announced info carries exactly the free-form entries"
    );
    println!(
        "  ActionRequired(UpdateChannelInfo) carries the announced info plus readable reserved entries only  ✓"
    );
    events.append(
        &mut helper
            .protocol
            .accept(action)
            .await
            .expect("helper accept(UpdateChannelInfo) failed"),
    );
    events.append(&mut pump(&mut helper, &mut owner).await);

    let helper_updated = events.iter().any(|e| {
        matches!(
            e,
            DeRecEvent::ChannelInfoUpdated { channel_id: c, .. } if *c == channel_id
        )
    });
    assert!(
        helper_updated,
        "expected ChannelInfoUpdated on the Helper after accept"
    );

    let owner_updated = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ChannelInfoUpdated { channel_id: c, .. } if *c == channel_id))
        .count();
    assert!(
        owner_updated >= 2,
        "expected ChannelInfoUpdated on both Owner and Helper (got {owner_updated})"
    );

    let helper_sid = helper.protocol.secret_id();
    let helper_channel = helper
        .protocol
        .channel_store
        .load(helper_sid, ChannelQuery::Helper { channel_id })
        .await
        .expect("helper channel_store.load failed")
        .expect("helper channel must still exist after UpdateChannelInfo");
    assert_eq!(
        helper_channel.transports()[0].uri,
        new_uri,
        "helper's stored transport URI must reflect the announced update"
    );
    let stored_info = helper_channel.communication_info();
    for (key, value) in &new_info {
        assert_eq!(
            stored_info.get(key),
            Some(value),
            "helper's stored communication_info must mirror the announced map"
        );
    }
    for key in [
        DEREC_MIN_PROTOCOL_VERSION_KEY,
        DEREC_PROTOCOL_VERSION_KEY,
        DEREC_DEPRECATED_BELOW_KEY,
        DEREC_KEY_ROTATION_KEY,
    ] {
        assert!(
            stored_info.contains_key(key),
            "helper's stored communication_info must carry {key}, got {stored_info:?}"
        );
    }
    assert_eq!(
        strip_reserved(stored_info),
        new_info,
        "the update stores exactly the announced free-form entries"
    );

    let empty_result = owner
        .protocol
        .start(DeRecFlow::UpdateChannelInfo {
            target: Target::Single(channel_id),
            communication_info: None,
            own_transports: Vec::new(),
        })
        .await;
    assert!(
        matches!(empty_result, Err(Error::InvalidInput(_))),
        "expected InvalidInput when both fields are None, got {empty_result:?}"
    );

    println!("Protocol UpdateChannelInfo flow test passed.");
}

/// A Helper that dropped v2 under v4's `keepVersion` (v3) does not store v2
/// again when v2's request is delivered once more: it is ignored as
/// `Superseded`, unanswered.
async fn run_superseded_share_request_flow() {
    println!("=== Protocol superseded share request flow ===");

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 44);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(63)).await;
    pair(&mut owner, &mut helper_b, ChannelId(64)).await;

    assert_eq!(start_protect_round(&mut owner, 1).await, 1);
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    assert_eq!(start_protect_round(&mut owner, 2).await, 2);
    let mut v2_for_a = None;
    for (endpoint, bytes) in owner.drain() {
        let helper = if endpoint.uri == helper_a.uri {
            v2_for_a = Some(bytes.clone());
            &mut helper_a
        } else {
            &mut helper_b
        };
        deliver(helper, &bytes).await;
        for (_, reply) in helper.drain() {
            deliver(&mut owner, &reply).await;
        }
    }
    let v2_for_a = v2_for_a.expect("v2 was sent to helper-a");
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    for round in 3..=4 {
        assert_eq!(start_protect_round(&mut owner, round).await, round);
        pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    }
    assert_eq!(held_versions(&helper_a, channel_a).await, vec![3, 4]);

    let events = helper_a
        .protocol
        .process(&v2_for_a)
        .await
        .expect("helper-a process(v2 again) failed");
    assert!(
        matches!(
            events.as_slice(),
            [DeRecEvent::MessageIgnored { channel_id, reason: IgnoreReason::Superseded, .. }]
                if *channel_id == channel_a
        ),
        "v2 delivered again must be MessageIgnored(Superseded), got {events:?}"
    );
    assert_eq!(held_versions(&helper_a, channel_a).await, vec![3, 4]);
    assert!(
        helper_a.drain().is_empty(),
        "a superseded request is not answered"
    );
    println!(
        "  [helper-a] v2 delivered after v4 → MessageIgnored(Superseded), still holds [3, 4]  ✓"
    );

    println!("Protocol superseded share request flow test passed.");
}

/// Asserts the two halves of the `replyTo` contract:
///
/// 1. With `with_auto_reply_to(true)`, every outbound channel-mode request
///    carries `replyTo = own_transport` on its inner request body.
/// 2. When a request arrives carrying a `replyTo` that differs from the
///    channel's stored peer endpoint, the responder routes the response
///    to `replyTo` (not to the stored endpoint).
///
/// Half (1) covers the requester side; half (2) covers the responder side.
/// Together they prove the wire format and routing override both work
/// without needing the full replica topology (which lives behind the
/// replica feature epic).
async fn run_reply_to_flow() {
    println!("=== Protocol replyTo flow ===");

    let channel_id = ChannelId(7);
    let mut owner = Peer::with_auto_reply_to("owner-reply", "https://owner-reply.example.com");
    let mut helper = Peer::new("helper-reply", "https://helper-reply.example.com");

    let channel_id = pair(&mut owner, &mut helper, channel_id).await;

    owner
        .protocol
        .start(DeRecFlow::Discovery {
            target: Target::Single(channel_id),
        })
        .await
        .expect("owner start(Discovery) failed");

    let outbound = owner.drain();
    assert_eq!(
        outbound.len(),
        1,
        "expected exactly one outbound Discovery request, got {}",
        outbound.len()
    );
    let (dest, envelope_bytes) = &outbound[0];
    assert_eq!(
        dest.uri, "https://helper-reply.example.com",
        "outbound request must still route to the channel's stored helper endpoint"
    );

    let owner_sid = owner.protocol.secret_id();
    let SecretValue::SharedKey(shared_key) = owner
        .protocol
        .secret_store
        .load(owner_sid, channel_id, SecretKind::SharedKey)
        .await
        .expect("owner secret_store.load failed")
        .expect("owner shared_key must be present")
    else {
        panic!("expected SharedKey kind");
    };
    let inner = extract_inner_message(
        &DeRecMessage::decode(envelope_bytes.as_slice())
            .unwrap()
            .message,
        &shared_key,
    )
    .expect("inner decrypt failed");
    let MessageBody::GetSecretIdsVersionsRequest(req) = inner else {
        panic!("expected GetSecretIdsVersionsRequest, got {inner:?}");
    };
    // auto_reply_to now advertises every endpoint this device serves, so a
    // responder that cannot reach the first can fall back.
    assert!(
        !req.reply_to_transports.is_empty(),
        "auto_reply_to must populate replyToTransports"
    );
    assert_eq!(
        req.reply_to_transports[0].uri, "https://owner-reply.example.com",
        "replyToTransports must lead with the owner's own_transport"
    );

    let phantom_uri = "https://phantom-replica.example.com";
    let timestamp = current_timestamp();
    let phantom = TransportProtocol {
        uri: phantom_uri.to_owned(),
        protocol: Protocol::Https.into(),
    };
    let crafted = GetSecretIdsVersionsRequestMessage {
        timestamp: Some(timestamp),
        reply_to_transports: vec![phantom],
        // Owner ↔ helper exchange, so no member names itself.
        replica_id: None,
    };
    let crafted_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::GetSecretIdsVersionsRequest(crafted))
        .encrypt(&derec_library::types::ChannelKey::new(
            0,
            shared_key.clone(),
        ))
        .expect("encrypt failed")
        .build()
        .expect("build failed")
        .encode_to_vec();

    helper.drain();
    let _ = deliver(&mut helper, &crafted_envelope).await;

    let helper_outbound = helper.drain();
    assert_eq!(
        helper_outbound.len(),
        1,
        "expected exactly one outbound Discovery response, got {}",
        helper_outbound.len()
    );
    let (response_dest, _) = &helper_outbound[0];
    assert_eq!(
        response_dest.uri, phantom_uri,
        "responder must route to request.replyTo when set, not the channel's stored endpoint"
    );
    println!("  a reply_to naming another endpoint is answered there  ✓");

    // A device serves one address per protocol, so a reply_to listing more
    // is answered at the first entry of each protocol only.
    let listed: Vec<TransportProtocol> = (0..1_000)
        .map(|i| TransportProtocol {
            uri: format!("https://10.0.{}.{}/", i / 256, i % 256),
            protocol: Protocol::Https.into(),
        })
        .collect();
    let timestamp = current_timestamp();
    let crafted = GetSecretIdsVersionsRequestMessage {
        timestamp: Some(timestamp),
        reply_to_transports: listed.clone(),
        replica_id: None,
    };
    let crafted_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::GetSecretIdsVersionsRequest(crafted))
        .encrypt(&derec_library::types::ChannelKey::new(
            0,
            shared_key.clone(),
        ))
        .expect("encrypt failed")
        .build()
        .expect("build failed")
        .encode_to_vec();
    helper.transport.take_offered();
    let _ = deliver(&mut helper, &crafted_envelope).await;
    let helper_outbound = helper.drain();
    assert_eq!(helper_outbound.len(), 1, "one response");
    assert_eq!(
        helper_outbound[0].0, listed[0],
        "answered at the first entry"
    );
    assert_eq!(
        helper.transport.take_offered(),
        vec![1],
        "the transport is offered one endpoint, not the whole list"
    );
    println!("  a reply_to listing 1,000 HTTPS endpoints is answered at the first only  ✓");

    println!("Protocol replyTo flow test passed.");
}

/// A restored vault's endpoints are taken as written, plaintext included,
/// since the application chose the vault; only the first endpoint of each
/// protocol is kept, as a device serves one per protocol.
async fn run_restore_keeps_one_endpoint_per_protocol_flow() {
    println!("=== Protocol restore keeps one endpoint per protocol flow ===");

    let plaintext = TransportProtocol {
        uri: "http://helper-restore.example.com".to_owned(),
        protocol: Protocol::Https.into(),
    };
    let grpc = TransportProtocol {
        uri: "grpcs://helper-restore.example.com:443".to_owned(),
        protocol: Protocol::Grpc.into(),
    };
    let mut listed = vec![plaintext.clone(), grpc.clone()];
    listed.extend((0..100).map(|i| TransportProtocol {
        uri: format!("https://10.0.0.{i}/"),
        protocol: Protocol::Https.into(),
    }));
    let vault = Secret {
        helpers: vec![HelperInfo {
            channel_id: 350,
            transports: listed,
            shared_key: vec![0x35; 32],
            communication_info: HashMap::new(),
            weight: 1,
            key_epoch: 0,
        }],
        secrets: Vec::new(),
        replicas: None,
        threshold: None,
    };

    let mut device = Peer::new("restored", "https://restored-endpoints.example.com");
    let events = device
        .protocol
        .restore(&vault, 1, 1, &[])
        .await
        .expect("restore failed");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PeerNotRestored { .. })),
        "the helper is restored, got {events:?}"
    );
    let helper = device
        .protocol
        .channel_store
        .load(
            device.protocol.secret_id(),
            ChannelQuery::Helper {
                channel_id: ChannelId(350),
            },
        )
        .await
        .expect("channel load failed")
        .and_then(|record| record.as_helper().cloned())
        .expect("the helper channel is written");
    assert_eq!(
        helper.transports.to_vec(),
        vec![plaintext, grpc],
        "the first endpoint of each protocol, as written"
    );
    println!("  a vault listing 102 endpoints restores the first of each protocol  ✓");

    println!("Protocol restore keeps one endpoint per protocol flow test passed.");
}

/// Exercises the auto-publish-on-pair hook: once the application has
/// handed off a secret via `start(ProtectSecret)`, any subsequent
/// helper-pair (or replica-pair after fingerprint verification) makes
/// the freshly-paired peer eligible for shares without an explicit
/// follow-up call. The test pairs two helpers, calls `ProtectSecret`
/// once, then pairs a third helper and asserts that helper-c received
/// a share without any additional `start` call from the owner.
async fn run_auto_publish_on_pair_flow() {
    println!("=== Protocol auto-publish-on-pair flow ===");

    let channel_a = ChannelId(1);
    let channel_b = ChannelId(2);
    let channel_c = ChannelId(3);

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 0xABCDE);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");

    let _channel_a = pair(&mut owner, &mut helper_a, channel_a).await;
    let _channel_b = pair(&mut owner, &mut helper_b, channel_b).await;

    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![0x42],
                name: "secret".to_owned(),
                data: b"initial-payload".to_vec(),
            }],
            description: Some("initial publish".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");

    let initial = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let initial_stored = initial
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareStored { .. }))
        .count();
    assert_eq!(
        initial_stored, 2,
        "initial publish must store one share per helper (got {initial_stored})"
    );

    let contact = owner
        .protocol
        .create_contact(Some(channel_c), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact(helper-c) failed");
    helper_c
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::from([("name".to_owned(), "helper-c".to_owned())]),
        })
        .await
        .expect("helper-c start(Pairing) failed");
    let auto = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let channel_c = extract_paired_channel_id(auto.iter(), channel_c)
        .expect("helper-c PairingCompleted must fire during the auto-publish pump");

    let stored_on_c = auto.iter().any(
        |e| matches!(e, DeRecEvent::ShareStored { channel_id, .. } if *channel_id == channel_c),
    );
    assert!(
        stored_on_c,
        "helper-c must receive a share via the pair-completion auto-publish"
    );

    println!("Protocol auto-publish-on-pair flow test passed.");
}

fn discovered_from(events: &[DeRecEvent]) -> Vec<ChannelId> {
    let mut channels: Vec<ChannelId> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::SecretsDiscovered { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    channels.sort_by_key(|c| c.0);
    channels
}

async fn protect_now(owner: &mut Peer, payload: &[u8]) {
    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![0x42],
                name: "secret".to_owned(),
                data: payload.to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
}

/// Pair `helper` with `owner` and deliver everything that follows, keeping
/// every event both sides report. Returns the long-term channel and those
/// events.
async fn pair_and_settle(
    owner: &mut Peer,
    others: &mut [&mut Peer],
    channel_id: ChannelId,
) -> (ChannelId, Vec<DeRecEvent>) {
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");
    let helper = others.last_mut().expect("the new helper is last");
    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start(Pairing) failed");
    let mut peers: Vec<&mut Peer> = vec![owner];
    peers.extend(others.iter_mut().map(|p| &mut **p));
    let events = pump_many(&mut peers).await;
    let paired =
        extract_paired_channel_id(events.iter(), channel_id).expect("the pairing completes");
    (paired, events)
}

/// With sharing after pairing off and Discovery after pairing on, a new
/// helper is asked for its catalog instead of being shared with, and the
/// application shares once the helper has answered.
async fn run_confirm_then_share_flow() {
    println!("=== Protocol confirm-then-share flow ===");

    let mut owner = Peer::with_after_pairing("owner", "https://owner.example.com", false, true);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");

    let (channel_a, events_a) =
        pair_and_settle(&mut owner, &mut [&mut helper_a], ChannelId(1)).await;
    let (channel_b, events_b) = pair_and_settle(
        &mut owner,
        &mut [&mut helper_a, &mut helper_b],
        ChannelId(2),
    )
    .await;
    assert_eq!(discovered_from(&events_a), vec![channel_a], "{events_a:?}");
    assert_eq!(discovered_from(&events_b), vec![channel_b], "{events_b:?}");

    protect_now(&mut owner, b"first").await;
    let first = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    let mut expected = vec![(channel_a, 1), (channel_b, 1)];
    expected.sort_by_key(|(c, _)| c.0);
    assert_eq!(stored_versions(&first), expected);

    let (channel_c, confirmation) = pair_and_settle(
        &mut owner,
        &mut [&mut helper_a, &mut helper_b, &mut helper_c],
        ChannelId(3),
    )
    .await;
    assert_eq!(discovered_from(&confirmation), vec![channel_c]);
    assert!(
        stored_versions(&confirmation).is_empty(),
        "a pairing shares nothing while sharing after pairing is off: {confirmation:?}"
    );
    assert_eq!(latest_version(&owner).await, Some(1), "no version consumed");

    protect_now(&mut owner, b"second").await;
    let second = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let mut expected = vec![(channel_a, 2), (channel_b, 2), (channel_c, 2)];
    expected.sort_by_key(|(c, _)| c.0);
    assert_eq!(stored_versions(&second), expected);

    println!("  pairing confirmed through Discovery, then shared once by the application  ✓");
    println!("Protocol confirm-then-share flow test passed.");
}

async fn latest_version(peer: &Peer) -> Option<u32> {
    peer.protocol
        .user_secret_store
        .load_latest(peer.protocol.secret_id())
        .await
        .expect("user_secret_store.load_latest failed")
        .map(|snapshot| snapshot.version)
}

fn stored_versions(events: &[DeRecEvent]) -> Vec<(ChannelId, u32)> {
    let mut stored: Vec<(ChannelId, u32)> = events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::ShareStored {
                channel_id,
                version,
            } => Some((*channel_id, *version)),
            _ => None,
        })
        .collect();
    stored.sort_by_key(|(channel_id, _)| channel_id.0);
    stored
}

/// A publish the library starts on its own runs only once the helpers meet
/// the threshold: with `threshold = 3`, pairing the second helper after a
/// below-threshold `ProtectSecret` publishes nothing and consumes no version,
/// and pairing the third publishes the stored snapshot to all three.
async fn run_pairing_below_threshold_publishes_nothing_flow() {
    println!("=== Protocol pairing below threshold publishes nothing flow test ===");

    let mut owner = Peer::with_threshold("owner", "https://owner.example.com", 3);
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");

    pair(&mut owner, &mut helper_a, ChannelId(71)).await;
    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![7],
                name: "staged".to_owned(),
                data: b"stored before the helpers meet the threshold".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    pump_many(&mut [&mut owner, &mut helper_a]).await;
    assert_eq!(latest_version(&owner).await, Some(1));

    helper_start_pair(&mut owner, &mut helper_b, ChannelId(72)).await;
    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    assert!(
        stored_versions(&events).is_empty(),
        "two helpers cannot meet a threshold of 3, so nothing is shared: {events:?}"
    );
    assert_eq!(latest_version(&owner).await, Some(1), "no version consumed");
    println!("  second helper paired below the threshold: nothing published  ✓");

    helper_start_pair(&mut owner, &mut helper_c, ChannelId(73)).await;
    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    let stored = stored_versions(&events);
    assert_eq!(
        stored.len(),
        3,
        "every helper stores the snapshot: {stored:?}"
    );
    assert!(
        stored.iter().all(|(_, version)| *version == 2),
        "{stored:?}"
    );
    assert_eq!(latest_version(&owner).await, Some(2));
    println!("  third helper meets the threshold: v2 shared with all three  ✓");

    println!("Protocol pairing below threshold publishes nothing flow test passed.");
}

/// Removing a helper that holds a share republishes the latest snapshot to
/// the helpers that remain once the helper acknowledges, so the removed
/// helper's share belongs to a split nothing else is built on. A removal
/// that leaves the helpers below the threshold publishes nothing.
async fn run_unpair_republishes_flow() {
    println!("=== Protocol unpair republishes flow test ===");

    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper_a = Peer::new("helper-a", "https://helper-a.example.com");
    let mut helper_b = Peer::new("helper-b", "https://helper-b.example.com");
    let mut helper_c = Peer::new("helper-c", "https://helper-c.example.com");
    let channel_a = pair(&mut owner, &mut helper_a, ChannelId(81)).await;
    let channel_b = pair(&mut owner, &mut helper_b, ChannelId(82)).await;
    let channel_c = pair(&mut owner, &mut helper_c, ChannelId(83)).await;

    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![8],
                name: "republished".to_owned(),
                data: b"split again when a helper leaves".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");
    pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    assert_eq!(latest_version(&owner).await, Some(1));

    let started = owner
        .protocol
        .start(DeRecFlow::Unpair {
            channel_id: channel_c,
            memo: None,
            linked_channel_id: None,
        })
        .await
        .expect("owner start(Unpair) failed");
    assert!(
        !started
            .iter()
            .any(|e| matches!(e, DeRecEvent::ProtectSecretStarted { .. })),
        "nothing is published before the helper acknowledges: {started:?}"
    );
    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b, &mut helper_c]).await;
    assert!(
        events.iter().any(
            |e| matches!(e, DeRecEvent::Unpaired { channel_id, .. } if *channel_id == channel_c)
        ),
        "expected Unpaired for helper-c: {events:?}"
    );
    let mut expected = vec![(channel_a, 2), (channel_b, 2)];
    expected.sort_by_key(|(channel_id, _)| channel_id.0);
    assert_eq!(
        stored_versions(&events),
        expected,
        "the remaining helpers store v2 and the removed one nothing"
    );
    assert_eq!(latest_version(&owner).await, Some(2));
    println!("  helper-c acknowledged its removal: v2 republished to helper-a and helper-b  ✓");

    owner
        .protocol
        .start(DeRecFlow::Unpair {
            channel_id: channel_b,
            memo: None,
            linked_channel_id: None,
        })
        .await
        .expect("owner start(Unpair) failed");
    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;
    assert!(
        stored_versions(&events).is_empty(),
        "one helper cannot meet a threshold of 2, so nothing is shared: {events:?}"
    );
    assert_eq!(latest_version(&owner).await, Some(2), "no version consumed");
    println!("  removal below the threshold: nothing published  ✓");

    println!("Protocol unpair republishes flow test passed.");
}

/// `start(UnpairReplica)` announces the removal, drops the member and
/// publishes the roster that omits it, so the removal completes with no
/// further call: the source reports the removal at once and the destination
/// tears down when told. With no member left and no helper, the roster reaches
/// no one, so nothing is published and no version is consumed.
async fn run_replica_removal_publishes_the_roster_flow() {
    println!("=== Protocol replica removal publishes the roster flow test ===");

    let destination_id = 0xD0D0_D0D0_D0D0_D0D0u64;
    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://source.example.com",
        0xFADE,
        0x5050_5050_5050_5050,
    );
    let mut destination = Peer::with_replica_id(
        "destination",
        "https://destination.example.com",
        destination_id,
    );
    let replica_channel =
        pair_replica_handshake(&mut source, &mut destination, ChannelId(91)).await;
    cross_confirm_fingerprint(&mut source, &mut destination, replica_channel).await;
    pump(&mut source, &mut destination).await;

    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![9],
                name: "mirrored".to_owned(),
                data: b"held by both devices".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("source start(ProtectSecret) failed");
    pump(&mut source, &mut destination).await;
    let before = latest_version(&source)
        .await
        .expect("the source has published");

    let started = source
        .protocol
        .start(DeRecFlow::UnpairReplica {
            replica_id: destination_id,
            memo: Some("retired device".to_owned()),
        })
        .await
        .expect("source start(UnpairReplica) failed");
    assert!(
        started.iter().any(
            |e| matches!(e, DeRecEvent::ReplicaRemoved { replica_id } if *replica_id == destination_id)
        ),
        "the source reports the removal at once: {started:?}"
    );
    assert_eq!(
        latest_version(&source).await,
        Some(before),
        "with no member left and no helper, nothing is published"
    );

    let events = pump(&mut source, &mut destination).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::SelfRemovedFromGroup { .. })),
        "the destination must tear down when told: {events:?}"
    );
    println!("  removal completed with no ProtectSecret from the application  ✓");

    println!("Protocol replica removal publishes the roster flow test passed.");
}

/// Walks the 0→8 version progression that proves the multi-device
/// sync invariant: every roster change or user-secret update bumps
/// the secret version, every paired Replica Destination receives the
/// fresh snapshot, and Helpers only receive VSS shares once the
/// threshold is met.
///
/// Sequence:
/// ```text
/// 0. new()                                          → latest = None
/// 1. pair replica A                                 → v=1, replicas=1
/// 2. ProtectSecret([s1])                            → v=2, secrets=1
/// 3. pair replica B (bootstrap)                     → v=3, replicas=2
/// 4. pair helper #1 (below threshold)               → v=4, helpers=1
/// 5. pair helper #2 (below threshold)               → v=5, helpers=2
/// 6. ProtectSecret([s1, s2])                        → v=6, secrets=2
/// 7. pair helper #3 (threshold met, VSS split)      → v=7, helpers=3 + shares
/// 8. pair replica C (full bootstrap + fresh shares) → v=8, replicas=3 + shares
/// ```
async fn run_replica_sync_version_progression_flow() {
    println!("=== Protocol replica sync — version progression v0→v8 ===");

    const PROTECTED_SECRET_ID: u64 = 0xABBA;
    const THRESHOLD: usize = 3;
    let owner_replica_id: u64 = 0x0001;
    let replica_a_id: u64 = 0x000A;
    let replica_b_id: u64 = 0x000B;
    let replica_c_id: u64 = 0x000C;

    let mut owner = Peer::with_options(
        "owner",
        "https://owner.example.com",
        THRESHOLD,
        false,
        Some(owner_replica_id),
        PROTECTED_SECRET_ID,
    );
    let mut replica_a = Peer::with_options(
        "replica-a",
        "https://replica-a.example.com",
        THRESHOLD,
        false,
        Some(replica_a_id),
        PROTECTED_SECRET_ID,
    );
    let mut replica_b = Peer::with_options(
        "replica-b",
        "https://replica-b.example.com",
        THRESHOLD,
        false,
        Some(replica_b_id),
        PROTECTED_SECRET_ID,
    );
    let mut replica_c = Peer::with_options(
        "replica-c",
        "https://replica-c.example.com",
        THRESHOLD,
        false,
        Some(replica_c_id),
        PROTECTED_SECRET_ID,
    );
    let mut helper_1 = Peer::with_options(
        "helper-1",
        "https://helper-1.example.com",
        THRESHOLD,
        false,
        None,
        PROTECTED_SECRET_ID,
    );
    let mut helper_2 = Peer::with_options(
        "helper-2",
        "https://helper-2.example.com",
        THRESHOLD,
        false,
        None,
        PROTECTED_SECRET_ID,
    );
    let mut helper_3 = Peer::with_options(
        "helper-3",
        "https://helper-3.example.com",
        THRESHOLD,
        false,
        None,
        PROTECTED_SECRET_ID,
    );

    assert!(
        owner
            .protocol
            .user_secret_store
            .load_latest(PROTECTED_SECRET_ID)
            .await
            .unwrap()
            .is_none(),
        "step 0: a brand-new instance has no published secret snapshot"
    );
    println!("  step 0: user_secret_store latest = None  ✓");

    let cid_a = ChannelId(1);
    let cid_b = ChannelId(3);
    let cid_c = ChannelId(8);
    let cid_h1 = ChannelId(11);
    let cid_h2 = ChannelId(12);
    let cid_h3 = ChannelId(13);

    let cid_a = pair_replica_handshake(&mut owner, &mut replica_a, cid_a).await;
    cross_confirm_fingerprint(&mut owner, &mut replica_a, cid_a).await;
    let events = pump_many(&mut [&mut owner, &mut replica_a, &mut replica_b, &mut replica_c]).await;
    let received = find_replica_event(&events, cid_a)
        .expect("step 1: replica A must emit ReplicaSecretReceived");
    assert_eq!(received.version, 1, "step 1: replica A must receive v=1");
    assert!(
        received.installed,
        "step 1: A had no snapshot, so its first sync installs the secret"
    );
    assert_eq!(received.secret.helpers.len(), 0);
    assert_eq!(received.secret.secrets.len(), 0);
    assert_eq!(
        received
            .secret
            .replicas
            .as_ref()
            .map_or(0, |g| g.members.len()),
        2
    );
    assert_eq!(received.shares.len(), 0);
    assert_eq!(
        owner
            .protocol
            .user_secret_store
            .load_latest(PROTECTED_SECRET_ID)
            .await
            .unwrap()
            .map(|s| s.version),
        Some(1)
    );
    println!("  step 1: pair replica A → v=1, secret(h=0,s=0,r=2,shares=0)  ✓");

    let s1 = UserSecret {
        id: vec![0x01],
        name: "secret-one".to_owned(),
        data: b"first-user-secret".to_vec(),
    };
    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![s1.clone()],
            description: Some("v=2 explicit publish".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("ProtectSecret([s1]) failed");
    let events = pump_many(&mut [&mut owner, &mut replica_a, &mut replica_b, &mut replica_c]).await;
    let received = find_replica_event(&events, cid_a)
        .expect("step 2: replica A must emit ReplicaSecretReceived");
    assert_eq!(received.version, 2);
    assert_eq!(received.secret.helpers.len(), 0);
    assert_eq!(received.secret.secrets.len(), 1);
    assert_eq!(received.secret.secrets[0].data, s1.data);
    assert_eq!(
        received
            .secret
            .replicas
            .as_ref()
            .map_or(0, |g| g.members.len()),
        2
    );
    assert_eq!(received.shares.len(), 0);
    println!("  step 2: ProtectSecret([s1]) → v=2, secret(h=0,s=1,r=2,shares=0)  ✓");

    let cid_b = pair_replica_handshake(&mut owner, &mut replica_b, cid_b).await;
    cross_confirm_fingerprint(&mut owner, &mut replica_b, cid_b).await;
    let events = pump_many(&mut [&mut owner, &mut replica_a, &mut replica_b, &mut replica_c]).await;
    let received_a = find_replica_event(&events, cid_a).expect("step 3: A must observe v=3");
    let received_b =
        find_replica_event(&events, cid_b).expect("step 3: B must observe v=3 (bootstrap)");
    // A already held the secret, B did not: the same round is an update for
    // one member and an install for the other.
    assert!(
        !received_a.installed,
        "step 3: A already held the secret, so this is an update"
    );
    assert!(
        received_b.installed,
        "step 3: B is new to the secret, so this is an install"
    );
    for (label, received) in [("A", &received_a), ("B", &received_b)] {
        assert_eq!(received.version, 3, "step 3: replica {label} receives v=3");
        assert_eq!(received.secret.helpers.len(), 0);
        assert_eq!(received.secret.secrets.len(), 1);
        assert_eq!(received.secret.secrets[0].data, s1.data);
        assert_eq!(
            received
                .secret
                .replicas
                .as_ref()
                .map_or(0, |g| g.members.len()),
            3
        );
        assert_eq!(received.shares.len(), 0);
    }
    println!("  step 3: pair replica B → v=3, secret(h=0,s=1,r=3,shares=0) on A+B  ✓");

    helper_start_pair(&mut owner, &mut helper_1, cid_h1).await;
    let events = pump_many(&mut [
        &mut owner,
        &mut replica_a,
        &mut replica_b,
        &mut replica_c,
        &mut helper_1,
        &mut helper_2,
        &mut helper_3,
    ])
    .await;
    let cid_h1 = extract_paired_channel_id(events.iter(), cid_h1)
        .expect("step 4: PairingCompleted for helper #1 must fire");
    assert!(
        !events.iter().any(|e| matches!(
            e,
            DeRecEvent::ShareStored { channel_id, .. } if *channel_id == cid_h1
        )),
        "step 4: helper-1 must not store a share (1 < threshold 3)"
    );
    assert_hydrated(&replica_a, "A", 4, 1, 1, 3).await;
    assert_hydrated(&replica_b, "B", 4, 1, 1, 3).await;
    println!("  step 4: pair helper #1 → v=4, secret(h=1,s=1,r=3,shares=0)  ✓");

    helper_start_pair(&mut owner, &mut helper_2, cid_h2).await;
    let events = pump_many(&mut [
        &mut owner,
        &mut replica_a,
        &mut replica_b,
        &mut replica_c,
        &mut helper_1,
        &mut helper_2,
        &mut helper_3,
    ])
    .await;
    let cid_h2 = extract_paired_channel_id(events.iter(), cid_h2)
        .expect("step 5: PairingCompleted for helper #2 must fire");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ShareStored { .. })),
        "step 5: still below threshold, no helper stores a share"
    );
    assert_hydrated(&replica_a, "A", 5, 2, 1, 3).await;
    assert_hydrated(&replica_b, "B", 5, 2, 1, 3).await;
    println!("  step 5: pair helper #2 → v=5, secret(h=2,s=1,r=3,shares=0)  ✓");

    let s2 = UserSecret {
        id: vec![0x02],
        name: "secret-two".to_owned(),
        data: b"second-user-secret".to_vec(),
    };
    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![s1.clone(), s2.clone()],
            description: Some("v=6 explicit publish".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("ProtectSecret([s1, s2]) failed");
    let events = pump_many(&mut [
        &mut owner,
        &mut replica_a,
        &mut replica_b,
        &mut replica_c,
        &mut helper_1,
        &mut helper_2,
        &mut helper_3,
    ])
    .await;
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ShareStored { .. })),
        "step 6: still below threshold, no helper stores a share"
    );
    assert_hydrated(&replica_a, "A", 6, 2, 2, 3).await;
    assert_hydrated(&replica_b, "B", 6, 2, 2, 3).await;
    // Both user secrets reached the destination, not just the count.
    let snapshot_a = replica_a
        .protocol
        .user_secret_store
        .load_latest(replica_a.protocol.secret_id())
        .await
        .expect("load_latest")
        .expect("A holds a snapshot");
    assert!(snapshot_a.secrets.iter().any(|us| us.data == s1.data));
    assert!(snapshot_a.secrets.iter().any(|us| us.data == s2.data));
    println!("  step 6: ProtectSecret([s1, s2]) → v=6, secret(h=2,s=2,r=3,shares=0)  ✓");

    helper_start_pair(&mut owner, &mut helper_3, cid_h3).await;
    let events = pump_many(&mut [
        &mut owner,
        &mut replica_a,
        &mut replica_b,
        &mut replica_c,
        &mut helper_1,
        &mut helper_2,
        &mut helper_3,
    ])
    .await;
    let cid_h3 = extract_paired_channel_id(events.iter(), cid_h3)
        .expect("step 7: PairingCompleted for helper #3 must fire");
    for (label, cid) in [
        ("helper-1", cid_h1),
        ("helper-2", cid_h2),
        ("helper-3", cid_h3),
    ] {
        assert!(
            events.iter().any(|e| matches!(
                e,
                DeRecEvent::ShareStored { channel_id, version: 7, .. } if *channel_id == cid
            )),
            "step 7: {label} must emit ShareStored at v=7"
        );
    }
    assert_hydrated(&replica_a, "A", 7, 3, 2, 3).await;
    assert_hydrated(&replica_b, "B", 7, 3, 2, 3).await;
    println!(
        "  step 7: pair helper #3 → v=7, secret(h=3,s=2,r=3,shares=3); all 3 helpers ShareStored  ✓"
    );

    let cid_c = pair_replica_handshake(&mut owner, &mut replica_c, cid_c).await;
    cross_confirm_fingerprint(&mut owner, &mut replica_c, cid_c).await;
    let events = pump_many(&mut [
        &mut owner,
        &mut replica_a,
        &mut replica_b,
        &mut replica_c,
        &mut helper_1,
        &mut helper_2,
        &mut helper_3,
    ])
    .await;
    for (label, cid) in [
        ("helper-1", cid_h1),
        ("helper-2", cid_h2),
        ("helper-3", cid_h3),
    ] {
        assert!(
            events.iter().any(|e| matches!(
                e,
                DeRecEvent::ShareStored { channel_id, version: 8, .. } if *channel_id == cid
            )),
            "step 8: {label} must emit ShareStored at v=8 (fresh VSS round)"
        );
    }
    let received_c =
        find_replica_event(&events, cid_c).expect("step 8: replica C must observe v=8");
    assert_eq!(received_c.version, 8);
    assert_eq!(received_c.secret.helpers.len(), 3);
    assert_eq!(received_c.secret.secrets.len(), 2);
    assert_eq!(
        received_c
            .secret
            .replicas
            .as_ref()
            .map_or(0, |g| g.members.len()),
        4
    );
    assert_eq!(received_c.shares.len(), 3);
    assert_hydrated(&replica_a, "A", 8, 3, 2, 4).await;
    assert_hydrated(&replica_b, "B", 8, 3, 2, 4).await;
    assert_hydrated(&replica_c, "C", 8, 3, 2, 4).await;

    // Convergence: every device places every member on one channel, and it
    // is the same channel on all of them. A group that disagreed here would
    // still pass the per-device checks above while being unable to talk.
    let mut group_channels = BTreeSet::new();
    for (label, peer) in [
        ("owner", &owner),
        ("A", &replica_a),
        ("B", &replica_b),
        ("C", &replica_c),
    ] {
        let roster = peer
            .protocol
            .channel_store
            .replicas(peer.protocol.secret_id(), ReplicaFilter::default())
            .await
            .expect("replicas");
        let ids: BTreeSet<u64> = roster.iter().map(|m| m.channel_id.0).collect();
        assert_eq!(
            ids.len(),
            1,
            "{label} must place every member on one channel, got {ids:?}"
        );
        group_channels.extend(ids);
    }
    assert_eq!(
        group_channels.len(),
        1,
        "all devices must agree on the group channel, got {group_channels:?}"
    );

    println!(
        "  step 8: pair replica C → v=8, secret(h=3,s=2,r=4,shares=3) on A+B+C; all helpers refreshed  ✓"
    );

    println!("Protocol replica sync version progression flow test passed.");
}

/// Exercises the replica-group-key handover protocol.
///
/// All replica channels for a given `secret_id` must converge on a
/// single symmetric "group" key. The first replica pair on a fresh
/// Source defines K_group implicitly (its pair-handshake key IS the
/// group key); every subsequent newly-paired Destination starts on
/// an ephemeral pair-handshake key and is rotated to K_group during
/// its first `ProtectSecret` round via the
/// `ReplicaSecretPayload.shared_key` field.
///
/// Scenario:
///
/// 1. Source pairs Dest1 → K_group emerges as the Source↔Dest1 key.
/// 2. Source pairs Dest2 → on the verify_fingerprint auto-publish round,
///    Source's outbox carries one envelope encrypted with K_group (to
///    Dest1) and one encrypted with Dest2's K_ephemeral (to Dest2).
///    Dest2 receives the payload, swaps its stored key to K_group,
///    acks with K_group. After this round, all four channel entries
///    (Source→Dest1, Source→Dest2, Dest1's own, Dest2's own) hold
///    identical bytes.
/// 3. A follow-up `ProtectSecret` round encrypted with K_group reaches
///    Dest2 and is decrypted cleanly — proves the handover stuck.
async fn run_replica_group_key_handover_flow() {
    println!("=== Protocol replica group-key handover flow ===");

    let sid = 0xBEEFu64;
    let owner_replica_id = 0xC0DE_C0DE_C0DE_C0DEu64;
    let dest1_replica_id = 0xD1D1_D1D1_D1D1_D1D1u64;
    let dest2_replica_id = 0xD2D2_D2D2_D2D2_D2D2u64;
    let dest1_channel = ChannelId(1);
    let dest2_channel = ChannelId(2);

    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://source.example.com",
        sid,
        owner_replica_id,
    );
    let mut dest1 = Peer::with_options(
        "dest1",
        "https://dest1.example.com",
        2,
        false,
        Some(dest1_replica_id),
        sid,
    );
    let mut dest2 = Peer::with_options(
        "dest2",
        "https://dest2.example.com",
        2,
        false,
        Some(dest2_replica_id),
        sid,
    );

    let dest1_channel = pair_replica_handshake(&mut source, &mut dest1, dest1_channel).await;
    cross_confirm_fingerprint(&mut source, &mut dest1, dest1_channel).await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;

    let k_after_pair_1 = load_channel_key(&source, sid, dest1_channel).await;
    let k_on_dest1 = load_channel_key(&dest1, sid, dest1_channel).await;
    assert_eq!(
        k_after_pair_1, k_on_dest1,
        "after pair 1: Source and Dest1 must hold the same channel key (the implicit K_group)"
    );
    let k_group = k_after_pair_1.clone();
    println!("  step 1: pair Source↔Dest1 — K_group emerged, both sides agree  ✓");

    let dest2_channel = pair_replica_handshake(&mut source, &mut dest2, dest2_channel).await;
    let k_ephemeral_source = load_channel_key(&source, sid, dest2_channel).await;
    let k_ephemeral_dest2 = load_channel_key(&dest2, sid, dest2_channel).await;
    assert_eq!(
        k_ephemeral_source, k_ephemeral_dest2,
        "post-handshake (pre-handover): Source and Dest2 must share the same ephemeral key"
    );
    assert_ne!(
        k_ephemeral_source, k_group,
        "post-handshake: Dest2's ephemeral key must NOT equal K_group yet"
    );

    cross_confirm_fingerprint(&mut source, &mut dest2, dest2_channel).await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;

    // Handover moves Dest2 onto the group channel rather than copying the
    // group key onto its ephemeral one: the group is one channel and one key.
    // Source drops the ephemeral channel once Dest2 answers on the group
    // channel; Dest2 keeps it, recorded on Source's row, until Source reaches
    // it on the group channel.
    let k_source_group = load_channel_key(&source, sid, dest1_channel).await;
    let k_dest1 = load_channel_key(&dest1, sid, dest1_channel).await;
    let k_dest2 = load_channel_key(&dest2, sid, dest1_channel).await;
    assert_eq!(
        k_dest1, k_source_group,
        "Dest1 must hold K_group (matches Source's view)"
    );
    assert_eq!(
        k_dest2, k_source_group,
        "Dest2 must have adopted K_group at the group channel"
    );
    let k_group = k_source_group;
    assert_eq!(
        k_group, k_after_pair_1,
        "K_group is fixed at the first replica pairing and never re-derived"
    );

    assert!(
        channel_key(&source, sid, dest2_channel).await.is_none(),
        "Source must drop the ephemeral pairing channel's key once Dest2 answers on the group channel"
    );
    assert!(
        channel_key(&dest2, sid, dest2_channel).await.is_some(),
        "Dest2 must keep the ephemeral key until Source reaches it on the group channel"
    );
    assert_eq!(
        member_handover_channel(&dest2, sid, owner_replica_id).await,
        Some(dest2_channel),
        "Dest2 records the ephemeral channel on Source's row"
    );
    for (label, peer) in [("Source", &source), ("Dest1", &dest1), ("Dest2", &dest2)] {
        let roster = peer
            .protocol
            .channel_store
            .replicas(sid, ReplicaFilter::default())
            .await
            .expect("replicas");
        assert_eq!(roster.len(), 3, "{label} roster holds all three members");
        assert!(
            roster.iter().all(|m| m.channel_id == dest1_channel),
            "{label} must place every member on the group channel"
        );
    }
    println!("  step 2: pair Source↔Dest2 — group converged on one channel and K_group  ✓");

    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![0x42],
                name: "post-handover".to_owned(),
                data: b"k_group payload".to_vec(),
            }],
            description: Some("post-handover round".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("source start(ProtectSecret) failed");
    let post_events = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;

    // The follow-up round rides the group channel now, so the payload is
    // checked where it lands: in Dest2's own snapshot.
    assert!(
        post_events.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretReceived { channel_id: c, .. } if *c == dest1_channel
        )),
        "the post-handover round must arrive on the group channel"
    );
    let dest2_snapshot = dest2
        .protocol
        .user_secret_store
        .load_latest(sid)
        .await
        .expect("load_latest")
        .expect("Dest2 holds a snapshot");
    assert!(
        dest2_snapshot
            .secrets
            .iter()
            .any(|us| us.data == b"k_group payload"),
        "Dest2 must successfully decrypt the post-handover payload using K_group"
    );
    assert!(
        channel_key(&dest2, sid, dest2_channel).await.is_none(),
        "Dest2 must drop the ephemeral key once Source reaches it on the group channel"
    );
    assert_eq!(
        member_handover_channel(&dest2, sid, owner_replica_id).await,
        None
    );

    let k_source_final = load_channel_key(&source, sid, dest1_channel).await;
    assert_eq!(
        k_source_final, k_group,
        "K_group must remain stable across follow-up rounds (no spurious re-rotation)"
    );
    println!(
        "  step 3: follow-up ProtectSecret round encrypted with K_group; Dest2 decrypted cleanly  ✓"
    );

    println!("Protocol replica group-key handover flow test passed.");
}

/// A publish sent before the joiner's handover acknowledgement reaches the
/// source still reaches the joiner, and so does every later one when that
/// acknowledgement never arrives.
///
/// The joiner drops its ephemeral pairing channel as soon as it hydrates, so
/// the source must already address it on the group channel: the handover
/// acknowledgement here is lost in transit, and both following publishes
/// must still land.
async fn run_replica_publish_before_handover_ack_flow() {
    println!("=== Protocol replica publish before handover ack flow ===");

    let sid = 0xBEEFu64;
    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://source.example.com",
        sid,
        0xC0DE_C0DE_C0DE_C0DEu64,
    );
    let mut dest1 = Peer::with_options(
        "dest1",
        "https://dest1.example.com",
        2,
        false,
        Some(0xD1D1_D1D1_D1D1_D1D1u64),
        sid,
    );
    let mut dest2 = Peer::with_options(
        "dest2",
        "https://dest2.example.com",
        2,
        false,
        Some(0xD2D2_D2D2_D2D2_D2D2u64),
        sid,
    );

    let group_channel = pair_replica_handshake(&mut source, &mut dest1, ChannelId(1)).await;
    cross_confirm_fingerprint(&mut source, &mut dest1, group_channel).await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;

    let ephemeral = pair_replica_handshake(&mut source, &mut dest2, ChannelId(2)).await;
    cross_confirm_fingerprint(&mut source, &mut dest2, ephemeral).await;

    for (tp, bytes) in source.drain() {
        if tp.uri == dest1.uri {
            deliver(&mut dest1, &bytes).await;
        } else if tp.uri == dest2.uri {
            deliver(&mut dest2, &bytes).await;
        }
    }
    let lost_acks = dest2.drain();
    assert!(
        !lost_acks.is_empty(),
        "Dest2 must have acknowledged the handover before it is dropped"
    );
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;
    let source_id = 0xC0DE_C0DE_C0DE_C0DEu64;
    let dest2_id = 0xD2D2_D2D2_D2D2_D2D2u64;
    assert_eq!(member_channel(&source, sid, dest2_id).await, ephemeral);
    assert!(channel_key(&source, sid, ephemeral).await.is_some());
    assert_eq!(
        member_handover_channel(&dest2, sid, source_id).await,
        Some(ephemeral),
        "Dest2 keeps Source's handover channel while Source may still send there"
    );
    assert!(channel_key(&dest2, sid, ephemeral).await.is_some());
    println!("  step 1: handover delivered, Dest2's acknowledgement lost  ✓");

    // Source never saw the acknowledgement, so its next publish goes on the
    // ephemeral channel again. Dest2 still reads it there, and its answer on
    // the group channel completes the move on Source.
    publish(&mut source, b"resent on the ephemeral channel").await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;
    assert_holds(&dest2, sid, b"resent on the ephemeral channel").await;
    assert_eq!(member_channel(&source, sid, dest2_id).await, group_channel);
    assert!(
        channel_key(&source, sid, ephemeral).await.is_none(),
        "Source drops the ephemeral key once Dest2 answers on the group channel"
    );
    assert!(
        channel_key(&dest2, sid, ephemeral).await.is_some(),
        "Dest2 has not heard from Source on the group channel yet"
    );
    println!("  step 2: the resent copy is read on the ephemeral channel; Source moves Dest2  ✓");

    // Dest2 publishes before Source reaches it on the group channel. It
    // sends to every member on the group channel, so Source, which no longer
    // holds the ephemeral key, still reads it.
    publish(&mut dest2, b"published by the joiner").await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;
    assert_holds(&source, sid, b"published by the joiner").await;
    assert_holds(&dest1, sid, b"published by the joiner").await;
    println!("  step 3: Dest2's own publish reaches Source on the group channel  ✓");

    publish(&mut source, b"on the group channel").await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut dest2]).await;
    assert_holds(&dest2, sid, b"on the group channel").await;
    assert!(
        channel_key(&dest2, sid, ephemeral).await.is_none(),
        "Dest2 drops the ephemeral key once Source reaches it on the group channel"
    );
    assert_eq!(member_handover_channel(&dest2, sid, source_id).await, None);
    println!(
        "  step 4: Source reaches Dest2 on the group channel; Dest2 drops the ephemeral key  ✓"
    );

    println!("Protocol replica publish before handover ack flow test passed.");
}

/// A device joining an existing group whose pairing the source confirmed, and
/// whose application published, before the joiner confirmed. The joiner
/// ignores that copy, then confirms and asks: the answer arrives on the
/// pairing channel and carries the group key, and the next two publishes
/// complete the handover on both sides.
async fn run_replica_late_joiner_flow() {
    println!("=== Protocol replica late joiner flow ===");
    let sid = 0x1A7Eu64;
    let source_id = 0x5050_5050_5050_5050u64;
    let joiner_id = 0x1010_1010_1010_1010u64;
    let mut source =
        Peer::with_secret_id_and_replica_id("source", "https://source.example.com", sid, source_id);
    let mut dest1 = Peer::with_options(
        "dest1",
        "https://dest1.example.com",
        2,
        false,
        Some(0xD1D1_D1D1_D1D1_D1D1u64),
        sid,
    );
    let mut joiner = Peer::with_options(
        "joiner",
        "https://joiner.example.com",
        2,
        false,
        Some(joiner_id),
        sid,
    );

    let group_channel = pair_replica_handshake(&mut source, &mut dest1, ChannelId(1)).await;
    cross_confirm_fingerprint(&mut source, &mut dest1, group_channel).await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut joiner]).await;

    let ephemeral = pair_replica_handshake(&mut source, &mut joiner, ChannelId(2)).await;
    let joiner_fp = joiner
        .protocol
        .get_fingerprint(ephemeral)
        .await
        .expect("joiner fingerprint");
    source
        .protocol
        .verify_fingerprint(ephemeral, &joiner_fp)
        .await
        .expect("the source must accept the matching fingerprint");
    publish(&mut source, b"before the joiner confirmed").await;
    let early = pump_many(&mut [&mut source, &mut dest1, &mut joiner]).await;
    assert!(
        early.iter().any(|e| matches!(
            e,
            DeRecEvent::MessageIgnored {
                channel_id,
                reason: IgnoreReason::PendingVerification,
                ..
            } if *channel_id == ephemeral
        )),
        "the joiner ignores a copy that arrives before it confirms, got {early:?}"
    );
    assert_holds(&dest1, sid, b"before the joiner confirmed").await;
    assert!(
        joiner
            .protocol
            .user_secret_store
            .load_latest(sid)
            .await
            .expect("load_latest")
            .is_none()
    );
    println!(
        "  step 1: the source published before the joiner confirmed; the joiner ignored it  ✓"
    );

    let source_fp = source
        .protocol
        .get_fingerprint(ephemeral)
        .await
        .expect("source fingerprint");
    joiner
        .protocol
        .verify_fingerprint(ephemeral, &source_fp)
        .await
        .expect("the joiner must accept the matching fingerprint");
    joiner
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("joiner start(ReplicaDiscovery) failed");
    let caught_up = pump_many(&mut [&mut source, &mut dest1, &mut joiner]).await;
    assert!(
        caught_up
            .iter()
            .any(|e| matches!(e, DeRecEvent::ReplicaSecretInstalled { .. })),
        "the joiner installs the copy it asked for, got {caught_up:?}"
    );
    assert_holds(&joiner, sid, b"before the joiner confirmed").await;
    assert_eq!(
        load_channel_key(&joiner, sid, group_channel).await,
        load_channel_key(&source, sid, group_channel).await,
        "the answer carried the group key"
    );
    assert_eq!(member_channel(&joiner, sid, source_id).await, group_channel);
    assert_eq!(
        member_handover_channel(&joiner, sid, source_id).await,
        Some(ephemeral)
    );
    assert_eq!(member_channel(&source, sid, joiner_id).await, ephemeral);
    println!("  step 2: the joiner confirmed and asked; it holds the group key and the copy  ✓");

    publish(&mut source, b"after the joiner caught up").await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut joiner]).await;
    for peer in [&dest1, &joiner] {
        assert_holds(peer, sid, b"after the joiner caught up").await;
    }
    assert_eq!(member_channel(&source, sid, joiner_id).await, group_channel);
    assert!(channel_key(&source, sid, ephemeral).await.is_none());
    assert!(channel_key(&joiner, sid, ephemeral).await.is_some());
    println!(
        "  step 3: the next publish reaches the joiner on the pairing channel; the source moves it  ✓"
    );

    publish(&mut source, b"on the group channel").await;
    let _ = pump_many(&mut [&mut source, &mut dest1, &mut joiner]).await;
    for peer in [&dest1, &joiner] {
        assert_holds(peer, sid, b"on the group channel").await;
    }
    assert!(channel_key(&joiner, sid, ephemeral).await.is_none());
    assert_eq!(member_handover_channel(&joiner, sid, source_id).await, None);
    println!(
        "  step 4: the source reaches the joiner on the group channel; the joiner drops the pairing key  ✓"
    );

    println!("Protocol replica late joiner flow test passed.");
}

/// A send the transport reports as failed can still reach the member, which
/// then acknowledges. The round recorded that member as `behind` when the send
/// failed and was not waiting for it, so its summary keeps it there: a member
/// is listed once, and only the members the round sent to count as `synced`.
async fn run_replica_answer_after_a_failed_send_flow() {
    println!("=== Protocol replica answer after a failed send flow ===");
    let sid = 0x5E4Du64;
    let source_id = 0x4545_4545_4545_4545u64;
    let laptop_id = 0x4646_4646_4646_4646u64;
    let tablet_id = 0x4747_4747_4747_4747u64;
    let mut source = Peer::with_secret_id_and_replica_id(
        "source",
        "https://failed-send-source.example.com",
        sid,
        source_id,
    );
    let mut laptop = Peer::with_options(
        "laptop",
        "https://failed-send-laptop.example.com",
        2,
        false,
        Some(laptop_id),
        sid,
    );
    let mut tablet = Peer::with_options(
        "tablet",
        "https://failed-send-tablet.example.com",
        2,
        false,
        Some(tablet_id),
        sid,
    );

    let group = pair_replica_handshake(&mut source, &mut laptop, ChannelId(4451)).await;
    cross_confirm_fingerprint(&mut source, &mut laptop, group).await;
    let _ = pump_many(&mut [&mut source, &mut laptop, &mut tablet]).await;
    let joining = pair_replica_handshake(&mut source, &mut tablet, ChannelId(4452)).await;
    cross_confirm_fingerprint(&mut source, &mut tablet, joining).await;
    let _ = pump_many(&mut [&mut source, &mut laptop, &mut tablet]).await;
    for payload in [b"first".as_slice(), b"second".as_slice()] {
        publish(&mut source, payload).await;
        let _ = pump_many(&mut [&mut source, &mut laptop, &mut tablet]).await;
    }
    assert_holds(&tablet, sid, b"second").await;
    println!("  step 1: the laptop and the tablet are in the group  ✓");

    source.transport.deliver_but_fail_uri(tablet.uri.clone());
    let started = source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![0x42],
                name: "handover".to_owned(),
                data: b"third".to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("start(ProtectSecret) failed");
    assert!(
        started.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSyncFailed {
                replica_id,
                reason: ReplicaSyncFailureReason::DispatchFailed,
                ..
            } if *replica_id == tablet_id
        )),
        "the send to the tablet is reported as failed, got {started:?}"
    );
    println!("  step 2: the send to the tablet is reported failed, yet it arrives  ✓");

    // The tablet is listed before the laptop, so its acknowledgement reaches
    // the source while the round is still waiting on the laptop.
    let answered = pump_many(&mut [&mut source, &mut tablet, &mut laptop]).await;
    assert_holds(&tablet, sid, b"third").await;
    assert!(
        answered.iter().any(|e| matches!(
            e,
            DeRecEvent::ReplicaSecretAcked { from_replica_id, .. } if *from_replica_id == tablet_id
        )),
        "the tablet's acknowledgement still reaches the app, got {answered:?}"
    );
    let summary = answered
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSyncComplete { synced, behind, .. } => {
                Some((synced.clone(), behind.clone()))
            }
            _ => None,
        })
        .expect("the round reports its replica leg");
    assert_eq!(
        summary,
        (vec![laptop_id], vec![tablet_id]),
        "the round counts only the members it sent to, each once"
    );
    println!(
        "  step 3: ReplicaSyncComplete lists the laptop as synced and the tablet as behind only  ✓"
    );

    println!("Protocol replica answer after a failed send flow test passed.");
}

/// Helper: the replica ids a peer records, sorted.
async fn roster_ids(peer: &Peer, secret_id: u64) -> Vec<u64> {
    let mut ids: Vec<u64> = peer
        .protocol
        .channel_store
        .replicas(secret_id, ReplicaFilter::default())
        .await
        .expect("replicas")
        .iter()
        .map(|m| m.replica_id.get())
        .collect();
    ids.sort_unstable();
    ids
}

/// Removing a member: `UnpairReplica` drops it on the device that ran it and
/// publishes the roster without it; the removed device drops everything when
/// told and receives nothing afterwards; a device can also remove itself.
async fn run_replica_removal_flow() {
    println!("=== Protocol replica removal flow ===");
    let sid = 0x7E40u64;
    let a_id = 0x0A0A_0A0A_0A0A_0A0Au64;
    let b_id = 0x0B0B_0B0B_0B0B_0B0Bu64;
    let c_id = 0x0C0C_0C0C_0C0C_0C0Cu64;
    let mut a = Peer::with_secret_id_and_replica_id("a", "https://a.example.com", sid, a_id);
    let mut b = Peer::with_options("b", "https://b.example.com", 2, false, Some(b_id), sid);
    let mut c = Peer::with_options("c", "https://c.example.com", 2, false, Some(c_id), sid);

    let group = pair_replica_handshake(&mut a, &mut b, ChannelId(1)).await;
    cross_confirm_fingerprint(&mut a, &mut b, group).await;
    let _ = pump_many(&mut [&mut a, &mut b, &mut c]).await;
    let joining = pair_replica_handshake(&mut a, &mut c, ChannelId(2)).await;
    cross_confirm_fingerprint(&mut a, &mut c, joining).await;
    let _ = pump_many(&mut [&mut a, &mut b, &mut c]).await;
    publish(&mut a, b"before the removal").await;
    let _ = pump_many(&mut [&mut a, &mut b, &mut c]).await;
    for peer in [&b, &c] {
        assert_holds(peer, sid, b"before the removal").await;
    }

    let started = a
        .protocol
        .start(DeRecFlow::UnpairReplica {
            replica_id: c_id,
            memo: Some("retired tablet".to_owned()),
        })
        .await
        .expect("a start(UnpairReplica) failed");
    assert!(
        started
            .iter()
            .any(|e| matches!(e, DeRecEvent::ReplicaRemoved { replica_id } if *replica_id == c_id)),
        "the device running the removal drops the member at once, got {started:?}"
    );
    assert_eq!(roster_ids(&a, sid).await, vec![a_id, b_id]);
    let published = a.drain();
    assert!(
        published.iter().any(|(tp, _)| tp.uri == c.uri),
        "the removed member is told"
    );
    let to_c: Vec<Vec<u8>> = published
        .iter()
        .filter(|(tp, _)| tp.uri == c.uri)
        .map(|(_, bytes)| bytes.clone())
        .collect();
    assert_eq!(
        to_c.len(),
        1,
        "the removed member receives the notice and nothing else"
    );
    let mut seen_by_b = Vec::new();
    for (tp, bytes) in published {
        if tp.uri == b.uri {
            seen_by_b.extend(deliver(&mut b, &bytes).await);
        } else if tp.uri == c.uri {
            let events = deliver(&mut c, &bytes).await;
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SelfRemovedFromGroup { .. })),
                "the removed member drops everything when told, got {events:?}"
            );
        }
    }
    println!(
        "  step 1: removing a member drops it at once and publishes without it; it is told and drops everything  ✓"
    );

    seen_by_b.extend(pump_many(&mut [&mut a, &mut b, &mut c]).await);
    assert!(
        seen_by_b
            .iter()
            .any(|e| matches!(e, DeRecEvent::ReplicaRemoved { replica_id } if *replica_id == c_id)),
        "the remaining member drops it when the roster arrives, got {seen_by_b:?}"
    );
    assert_eq!(roster_ids(&b, sid).await, vec![a_id, b_id]);
    assert!(roster_ids(&c, sid).await.is_empty());
    assert!(
        c.protocol
            .user_secret_store
            .load_latest(sid)
            .await
            .expect("load_latest")
            .is_none(),
        "the removed member keeps no copy of the secret"
    );
    println!(
        "  step 2: the remaining member drops it with the roster; the removed member holds nothing  ✓"
    );

    publish(&mut a, b"after the removal").await;
    let after = a.drain();
    assert!(
        after.iter().all(|(tp, _)| tp.uri != c.uri),
        "nothing more is sent to the removed member"
    );
    for (tp, bytes) in after {
        if tp.uri == b.uri {
            deliver(&mut b, &bytes).await;
        }
    }
    let _ = pump_many(&mut [&mut a, &mut b, &mut c]).await;
    assert_holds(&b, sid, b"after the removal").await;
    println!("  step 3: a later publish reaches the remaining member only  ✓");

    let left = b
        .protocol
        .start(DeRecFlow::UnpairReplica {
            replica_id: b_id,
            memo: None,
        })
        .await
        .expect("b start(UnpairReplica) on itself failed");
    assert!(
        left.iter()
            .any(|e| matches!(e, DeRecEvent::SelfRemovedFromGroup { .. })),
        "a device removing itself publishes and then drops everything, got {left:?}"
    );
    assert!(roster_ids(&b, sid).await.is_empty());
    let mut farewell = Vec::new();
    for (tp, bytes) in b.drain() {
        if tp.uri == a.uri {
            farewell.extend(deliver(&mut a, &bytes).await);
        }
    }
    // The remaining member acknowledges the roster to a device that has
    // already dropped the channel, which refuses the acknowledgement as an
    // unknown channel.
    let mut late = 0;
    for (tp, bytes) in a.drain() {
        if tp.uri == b.uri {
            late += 1;
            let refused = b.protocol.process(&bytes).await;
            assert!(
                refused.is_err(),
                "an acknowledgement reaching the departed device finds no channel"
            );
        }
    }
    assert!(
        late > 0,
        "the remaining member acknowledges the departing roster"
    );
    assert!(
        farewell
            .iter()
            .any(|e| matches!(e, DeRecEvent::ReplicaRemoved { replica_id } if *replica_id == b_id)),
        "the remaining member drops the device that left, got {farewell:?}"
    );
    assert_eq!(roster_ids(&a, sid).await, vec![a_id]);
    println!(
        "  step 4: a device removing itself publishes the roster without it, then drops everything  ✓"
    );

    println!("Protocol replica removal flow test passed.");
}

/// A message produced by the 0.0.11 release, from
/// `library/tests/fixtures/legacy_messages.json`: accepted while the minimum
/// protocol version admits 0.0, and ignored unread once it is 0.1.
async fn run_legacy_message_and_minimum_version_flow() {
    println!("=== Protocol legacy message and minimum protocol version ===");
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../library/tests/fixtures/legacy_messages.json"
    ))
    .expect("legacy fixture is JSON");
    let field = |name: &str| fixture[name].as_str().expect(name).to_owned();
    let unhex = |s: String| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    };
    let secret_id: u64 = field("secret_id").parse().expect("secret_id");
    let channel = ChannelId(field("channel_id").parse().expect("channel_id"));
    let key: [u8; 32] = unhex(field("shared_key_hex"))
        .try_into()
        .expect("a 32-byte key");
    let request = unhex(field("store_share_request_hex"));

    let process = |floor: ProtocolVersion| {
        let request = request.clone();
        async move {
            let mut helper = Peer::with_min_protocol_version(
                "helper",
                "https://helper.example.com",
                secret_id,
                floor,
            );
            helper
                .protocol
                .channel_store
                .save(
                    secret_id,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: channel,
                        transports: vec![TransportProtocol {
                            uri: "https://owner.example.com".to_owned(),
                            protocol: Protocol::Https.into(),
                        }]
                        .try_into()
                        .expect("non-empty endpoints"),
                        communication_info: HashMap::new(),
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        peer_role: SenderKind::Owner,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed channel");
            helper
                .protocol
                .secret_store
                .save(
                    secret_id,
                    channel,
                    SecretValue::SharedKey(derec_library::types::SharedKey::new(key)),
                )
                .await
                .expect("seed key");
            helper
                .protocol
                .process(&request)
                .await
                .expect("the legacy message is processed")
        }
    };

    let accepted = process(ProtocolVersion { major: 0, minor: 0 }).await;
    assert!(
        !accepted.is_empty()
            && !accepted
                .iter()
                .any(|e| matches!(e, DeRecEvent::MessageIgnored { .. })),
        "a message from 0.0.11 is accepted by default, got {accepted:?}"
    );
    println!("  a message from 0.0.11 is accepted by default  ✓");

    let ignored = process(ProtocolVersion { major: 0, minor: 1 }).await;
    assert!(
        matches!(
            ignored.as_slice(),
            [DeRecEvent::MessageIgnored {
                reason: IgnoreReason::ProtocolVersionTooOld,
                ..
            }]
        ),
        "a message from 0.0.11 is ignored once the minimum is 0.1, got {ignored:?}"
    );
    println!("  a message from 0.0.11 is ignored once the minimum is 0.1  ✓");

    println!("Protocol legacy message and minimum protocol version flow test passed.");
}

/// Helper: read a channel's stored 32-byte `SharedKey`, or `None` when the
/// channel has no key — used to prove a torn-down channel really is gone.
async fn channel_key(
    peer: &Peer,
    secret_id: u64,
    channel_id: ChannelId,
) -> Option<derec_library::types::SharedKey> {
    use derec_library::protocol::DeRecSecretStore;
    match peer
        .protocol
        .secret_store
        .load(secret_id, channel_id, SecretKind::SharedKey)
        .await
        .expect("secret_store.load failed")
    {
        Some(SecretValue::SharedKey(k)) => Some(k),
        _ => None,
    }
}

/// Helper: publish one user secret carrying `payload`.
async fn publish(peer: &mut Peer, payload: &[u8]) {
    peer.protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![0x42],
                name: "handover".to_owned(),
                data: payload.to_vec(),
            }],
            description: None,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("start(ProtectSecret) failed");
}

/// Helper: assert a peer's latest snapshot carries `payload`.
async fn assert_holds(peer: &Peer, secret_id: u64, payload: &[u8]) {
    let snapshot = peer
        .protocol
        .user_secret_store
        .load_latest(secret_id)
        .await
        .expect("load_latest")
        .expect("a snapshot is held");
    assert!(
        snapshot.secrets.iter().any(|us| us.data == payload),
        "{} must hold the publish carrying {:?}",
        peer.label,
        String::from_utf8_lossy(payload)
    );
}

/// Helper: the channel a peer records `replica_id` on.
async fn member_channel(peer: &Peer, secret_id: u64, replica_id: u64) -> ChannelId {
    peer.protocol
        .channel_store
        .replicas(secret_id, ReplicaFilter::default())
        .await
        .expect("replicas")
        .into_iter()
        .find(|m| m.replica_id.get() == replica_id)
        .expect("member row")
        .channel_id
}

/// Helper: the channel a peer recorded `replica_id` as having handed the
/// group over on, if it is still in use.
async fn member_handover_channel(
    peer: &Peer,
    secret_id: u64,
    replica_id: u64,
) -> Option<ChannelId> {
    peer.protocol
        .channel_store
        .replicas(secret_id, ReplicaFilter::default())
        .await
        .expect("replicas")
        .into_iter()
        .find(|m| m.replica_id.get() == replica_id)
        .expect("member row")
        .handover_channel
}

/// Helper: load a channel's stored 32-byte `SharedKey` from a peer's
/// secret_store. Panics if missing — we only call this inside the
/// group-key flow after pairing/sync rounds have completed.
async fn load_channel_key(
    peer: &Peer,
    secret_id: u64,
    channel_id: ChannelId,
) -> derec_library::types::SharedKey {
    use derec_library::protocol::DeRecSecretStore;
    let v = peer
        .protocol
        .secret_store
        .load(secret_id, channel_id, SecretKind::SharedKey)
        .await
        .expect("secret_store.load failed")
        .expect("channel key must be present");
    match v {
        SecretValue::SharedKey(k) => k,
        _ => panic!("expected SecretValue::SharedKey"),
    }
}

/// Drive only the cryptographic pair handshake between an Owner and
/// a ReplicaDestination. Stops at the `Pending` state — the caller
/// must call `cross_confirm_fingerprint` afterwards to trigger the
/// auto-publish on the Pending→Paired transition.
async fn pair_replica_handshake(
    owner: &mut Peer,
    replica: &mut Peer,
    channel_id: ChannelId,
) -> ChannelId {
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");
    replica
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("replica start(Pairing, ReplicaDestination) failed");
    let round_1 = pump(replica, owner).await;
    let round_2 = pump(owner, replica).await;
    extract_paired_channel_id(round_1.iter().chain(round_2.iter()), channel_id)
        .expect("PairingCompleted for the transient channel_id must fire during the handshake")
}

/// Walk an event stream and return the long-term `channel_id` the peers
/// rotated to when pairing on `transient` completed. `None` if no
/// matching `PairingCompleted` is present.
fn extract_paired_channel_id<'a>(
    events: impl IntoIterator<Item = &'a DeRecEvent>,
    transient: ChannelId,
) -> Option<ChannelId> {
    events.into_iter().find_map(|e| match e {
        DeRecEvent::PairingCompleted {
            channel_id,
            pairing_channel_id,
            ..
        } if *pairing_channel_id == transient => Some(*channel_id),
        _ => None,
    })
}

async fn cross_confirm_fingerprint(owner: &mut Peer, replica: &mut Peer, channel_id: ChannelId) {
    let owner_fp = owner.protocol.get_fingerprint(channel_id).await.unwrap();
    let replica_fp = replica.protocol.get_fingerprint(channel_id).await.unwrap();
    assert_eq!(owner_fp, replica_fp);
    owner
        .protocol
        .verify_fingerprint(channel_id, &replica_fp)
        .await
        .expect("cross-fingerprint verification must succeed");
    replica
        .protocol
        .verify_fingerprint(channel_id, &owner_fp)
        .await
        .expect("cross-fingerprint verification must succeed");
    let is_helper = owner
        .protocol
        .channel_store
        .load(
            owner.protocol.secret_id(),
            ChannelQuery::Helper { channel_id },
        )
        .await
        .expect("owner channel load")
        .is_some();
    if !is_helper {
        publish_after_confirming(owner).await;
    }
}

/// What the owner's application does once both sides of a replica pairing
/// have confirmed: publish the latest snapshot, or an empty one when there is
/// none, so the joiner receives the vault, the roster and the group key.
async fn publish_after_confirming(source: &mut Peer) {
    let latest = source
        .protocol
        .user_secret_store
        .load_latest(source.protocol.secret_id())
        .await
        .expect("source load_latest failed");
    let (secrets, description) = latest
        .map(|s| (s.secrets, s.description))
        .unwrap_or_default();
    source
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets,
            description,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("the application's publish after confirming failed");
}

/// Drive only the helper-side `start(Pairing { kind: Helper })`. The
/// surrounding `pump_many` (called after this) actually delivers the
/// PairRequest to the owner and routes everything to quiescence,
/// including the auto-publish fan-out to any paired Replicas.
async fn helper_start_pair(owner: &mut Peer, helper: &mut Peer, channel_id: ChannelId) {
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");
    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start(Pairing) failed");
}

#[derive(Debug)]
struct ReceivedSecret {
    version: u32,
    secret: Secret,
    shares: Vec<ChannelShare>,
    /// `true` when this arrival created the secret on the device.
    installed: bool,
}

/// Assert a replica hydrated a round: its own snapshot and stores now match
/// what the source published.
///
/// Checked against the peer's stores rather than its events because members
/// share one group channel once they have hydrated — the arrival channel no
/// longer identifies who received what, and the stores are the thing the
/// group model actually promises.
async fn assert_hydrated(
    peer: &Peer,
    label: &str,
    version: u32,
    helpers: usize,
    secrets: usize,
    members: usize,
) {
    let sid = peer.protocol.secret_id();
    let snapshot = peer
        .protocol
        .user_secret_store
        .load_latest(sid)
        .await
        .expect("load_latest")
        .unwrap_or_else(|| panic!("replica {label} must hold a snapshot"));
    assert_eq!(
        snapshot.version, version,
        "replica {label} must hold v={version}"
    );
    assert_eq!(
        snapshot.secrets.len(),
        secrets,
        "replica {label} secret count"
    );

    let stored_helpers = peer
        .protocol
        .channel_store
        .helpers(sid, HelperFilter::default())
        .await
        .expect("helpers");
    assert_eq!(
        stored_helpers.len(),
        helpers,
        "replica {label} must have materialised every helper channel"
    );

    let roster = peer
        .protocol
        .channel_store
        .replicas(sid, ReplicaFilter::default())
        .await
        .expect("replicas");
    assert_eq!(
        roster.len(),
        members,
        "replica {label} roster size (includes itself)"
    );
    let sources = roster
        .iter()
        .filter(|m| m.role == ReplicaRole::Source)
        .count();
    assert_eq!(
        sources, 1,
        "replica {label} roster must name exactly one source"
    );
}

/// Look up the sync event for the channel id and return a typed view of its
/// fields. Returns `None` if no event for that channel was emitted in this
/// pump.
///
/// Matches both arrival events and records which fired: a device's first sync
/// for a `secret_id` installs the secret, every later one updates it.
fn find_replica_event(events: &[DeRecEvent], channel_id: ChannelId) -> Option<ReceivedSecret> {
    events.iter().find_map(|e| match e {
        DeRecEvent::ReplicaSecretInstalled {
            channel_id: cid,
            version,
            secret,
            shares,
            ..
        } if *cid == channel_id => Some(ReceivedSecret {
            version: *version,
            secret: secret.clone(),
            shares: shares.clone(),
            installed: true,
        }),
        DeRecEvent::ReplicaSecretReceived {
            channel_id: cid,
            version,
            secret,
            shares,
            ..
        } if *cid == channel_id => Some(ReceivedSecret {
            version: *version,
            secret: secret.clone(),
            shares: shares.clone(),
            installed: false,
        }),
        _ => None,
    })
}

/// Drives a sharing round end-to-end with the Helper configured to
/// auto-accept `StoreShare` requests. Asserts that the Helper's event
/// stream contains `AutoAccepted` + `ShareStored` (no `ActionRequired`
/// for the sharing action) and that the Owner receives its
/// `ShareConfirmed` ack.
///
/// Note: pairing is still gated by `ActionRequired` because the
/// `AutoAcceptPolicy` only opts in to `store_share`. A real deployment
/// that wants the full chain automated would set
/// `AutoAcceptPolicy::all()` (or flip `pairing: true` explicitly) —
/// see the policy's rustdoc for the per-flow trade-offs.
async fn run_auto_accept_flow() {
    println!("=== Protocol auto-accept flow test ===");

    let channel_a = ChannelId(1);
    let channel_b = ChannelId(2);
    let policy = AutoAcceptPolicy {
        store_share: true,
        ..Default::default()
    };

    let mut owner = Peer::with_secret_id("owner", "https://owner.example.com", 99);
    let mut helper_a = Peer::with_auto_accept("helper-a", "https://helper-a.example.com", policy);
    let mut helper_b = Peer::with_auto_accept("helper-b", "https://helper-b.example.com", policy);

    let channel_a = pair(&mut owner, &mut helper_a, channel_a).await;
    let channel_b = pair(&mut owner, &mut helper_b, channel_b).await;
    println!("Pairing complete — distributing a secret (helpers auto-accept StoreShare)");

    owner
        .protocol
        .start(DeRecFlow::ProtectSecret {
            secrets: vec![UserSecret {
                id: vec![1, 2, 3],
                name: "auto-accept smoke secret".to_owned(),
                data: b"auto-accepted-value".to_vec(),
            }],
            description: Some("auto-accept smoke".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner start(ProtectSecret) failed");

    let events = pump_many(&mut [&mut owner, &mut helper_a, &mut helper_b]).await;

    let auto_accepted_count = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                DeRecEvent::AutoAccepted {
                    action_kind: PendingActionKind::StoreShare,
                    ..
                }
            )
        })
        .count();
    assert_eq!(
        auto_accepted_count, 2,
        "expected AutoAccepted{{StoreShare}} on both helpers (got {auto_accepted_count})"
    );

    let action_required_for_store_share = events.iter().any(|e| {
        matches!(
            e,
            DeRecEvent::ActionRequired { action, .. }
                if action.kind() == PendingActionKind::StoreShare
        )
    });
    assert!(
        !action_required_for_store_share,
        "auto-accept should suppress ActionRequired{{StoreShare}}"
    );

    let stored_a = events
        .iter()
        .any(|e| matches!(e, DeRecEvent::ShareStored { channel_id: cid, .. } if *cid == channel_a));
    let stored_b = events
        .iter()
        .any(|e| matches!(e, DeRecEvent::ShareStored { channel_id: cid, .. } if *cid == channel_b));
    assert!(stored_a, "expected ShareStored on helper-a");
    assert!(stored_b, "expected ShareStored on helper-b");

    let confirmed = events
        .iter()
        .filter(|e| matches!(e, DeRecEvent::ShareConfirmed { .. }))
        .count();
    assert_eq!(
        confirmed, 2,
        "expected ShareConfirmed from both helpers (got {confirmed})"
    );

    println!("Protocol auto-accept flow test passed.");
}

/// Regression: `start(Pairing, Helper, fresh_contact)` on a channel
/// id that already finished pairing must error with
/// `Error::InvalidInput` rather than silently overwriting the
/// completed-pair state. Guards the defensive
/// `reject_start_on_paired_channel` check in
/// `handlers::pairing::pair::start` / `pre_pair::start`.
async fn run_start_pairing_rejects_already_paired_channel() {
    println!("=== Protocol start(Pairing) rejects already-Paired channel ===");

    let channel_id = ChannelId(1000);
    let policy = AutoAcceptPolicy::all();
    let mut owner = Peer::with_auto_accept("owner", "https://owner.example.com", policy);
    let mut helper = Peer::with_auto_accept("helper", "https://helper.example.com", policy);

    let channel_id = pair(&mut owner, &mut helper, channel_id).await;
    let secret_id = helper.protocol.secret_id();

    let channel_post_pair = helper
        .protocol
        .channel_store
        .load(secret_id, ChannelQuery::Helper { channel_id })
        .await
        .expect("load")
        .expect("channel exists");
    assert_eq!(channel_post_pair.status(), ChannelStatus::Paired);

    let fresh_contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact (round 2)");
    let result = helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact: fresh_contact,
            peer_communication_info: HashMap::new(),
        })
        .await;

    match result {
        Err(Error::ChannelAlreadyPaired { channel_id: cid }) => {
            assert_eq!(
                cid, channel_id,
                "ChannelAlreadyPaired must carry the offending channel id"
            );
        }
        other => panic!(
            "expected Err(ChannelAlreadyPaired) on start(Pairing) for already-Paired channel; got {other:?}"
        ),
    }

    let channel_post_double_start = helper
        .protocol
        .channel_store
        .load(secret_id, ChannelQuery::Helper { channel_id })
        .await
        .expect("load")
        .expect("channel exists");
    let shared_key = helper
        .protocol
        .secret_store
        .load(secret_id, channel_id, SecretKind::SharedKey)
        .await
        .expect("load SharedKey");
    let pairing_secret = helper
        .protocol
        .secret_store
        .load(secret_id, channel_id, SecretKind::PairingSecret)
        .await
        .expect("load PairingSecret");
    let pairing_contact = helper
        .protocol
        .secret_store
        .load(secret_id, channel_id, SecretKind::PairingContact)
        .await
        .expect("load PairingContact");

    assert_eq!(
        channel_post_double_start.status(),
        ChannelStatus::Paired,
        "channel.status must remain Paired after the rejected start"
    );
    assert!(
        shared_key.is_some(),
        "SharedKey must remain after the rejected start"
    );
    assert!(
        pairing_secret.is_none(),
        "PairingSecret must remain absent after the rejected start"
    );
    assert!(
        pairing_contact.is_none(),
        "PairingContact must remain absent after the rejected start"
    );

    let queued = helper.drain();
    assert!(
        queued.is_empty(),
        "rejected start must not queue any outbound envelope; got {} message(s)",
        queued.len()
    );

    println!(
        "  helper.start(Pairing) on already-Paired channel → Err(ChannelAlreadyPaired), no state change  ✓"
    );
    println!("Protocol start(Pairing) rejects already-Paired channel test passed.");
}

/// A device that created a contact and has not finished pairing it refuses
/// to scan another contact naming the same channel: the scanned contact
/// would replace its own, mode and timestamp included. The refusal is
/// `ContactInUse`, and the own contact, nothing sent, is left as it was.
async fn run_scan_over_own_contact_is_refused() {
    println!("=== Protocol start(Pairing) refuses a contact on the own contact's channel ===");

    let channel_id = ChannelId(1100);
    let policy = AutoAcceptPolicy::all();
    let mut owner = Peer::with_auto_accept("owner", "https://owner.example.com", policy);
    let mut other = Peer::with_auto_accept("other", "https://other.example.com", policy);
    let secret_id = owner.protocol.secret_id();

    let own = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::NoKeys, Some(7))
        .await
        .expect("owner.create_contact");
    let colliding = other
        .protocol
        .create_contact(Some(channel_id), ContactMode::HashedKeys, None)
        .await
        .expect("other.create_contact");

    let result = owner
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Owner,
            contact: colliding,
            peer_communication_info: HashMap::new(),
        })
        .await;
    match result {
        Err(Error::ContactInUse { channel_id: cid }) => assert_eq!(
            cid, channel_id,
            "ContactInUse must carry the own contact's channel id"
        ),
        other => panic!("expected Err(ContactInUse); got {other:?}"),
    }

    let stored = owner
        .protocol
        .secret_store
        .load(secret_id, channel_id, SecretKind::PairingContact)
        .await
        .expect("load PairingContact");
    assert!(
        matches!(stored, Some(SecretValue::PairingContact(ref contact)) if *contact == own),
        "the own contact must be left as it was"
    );
    let record = owner
        .protocol
        .channel_store
        .load(secret_id, ChannelQuery::Helper { channel_id })
        .await
        .expect("load");
    assert!(
        record.is_none(),
        "the refused scan must write no channel record"
    );
    let queued = owner.drain();
    assert!(
        queued.is_empty(),
        "the refused scan must send nothing; got {} message(s)",
        queued.len()
    );

    println!(
        "  owner scans a contact on its own contact's channel → Err(ContactInUse), own contact kept, nothing sent  ✓"
    );
    println!("Protocol start(Pairing) refuses a contact on the own contact's channel test passed.");
}

/// Keeps a peer's `name` entry alone, and refuses a name longer than
/// [`MAX_NAME`].
struct NameOnly;

const MAX_NAME: usize = 64;

impl DeRecCommunicationInfoValidator for NameOnly {
    fn validate(&self, received: ReceivedCommunicationInfo) -> CommunicationInfoFuture<'_> {
        let verdict = match received.entries.get("name") {
            Some(name) if name.len() > MAX_NAME => {
                Err(CommunicationInfoRejected::new("name is too long"))
            }
            name => Ok(name
                .map(|n| HashMap::from([("name".to_owned(), n.clone())]))
                .unwrap_or_default()),
        };
        Box::pin(future::ready(verdict))
    }
}

/// The free-form communication info `peer` stores for the helper on
/// `channel_id`.
async fn stored_free_form(peer: &Peer, channel_id: ChannelId) -> HashMap<String, String> {
    let record = peer
        .protocol
        .channel_store
        .load(
            peer.protocol.secret_id(),
            ChannelQuery::Helper { channel_id },
        )
        .await
        .expect("load")
        .and_then(|r| r.as_helper().cloned())
        .expect("the peer keeps the helper");
    strip_reserved(&record.communication_info)
}

/// End-to-end: an application's communication-info validator trims what a
/// peer sends before it is stored, and refuses an update it does not accept,
/// leaving the stored record as it was.
async fn run_communication_info_validator() {
    println!("=== Protocol communication-info validator trims and refuses a peer's entries ===");

    let mut owner = Peer::new("owner", "https://owner.example.com");
    let mut helper = Peer::new("helper", "https://helper.example.com");
    owner
        .protocol
        .set_communication_info_validator(Some(Box::new(NameOnly)));
    helper.protocol.set_communication_info(HashMap::from([
        ("name".to_owned(), "Bob".to_owned()),
        ("bio".to_owned(), "x".repeat(4096)),
    ]));

    let channel_id = pair(&mut owner, &mut helper, ChannelId(1110)).await;
    assert_eq!(
        stored_free_form(&owner, channel_id).await,
        HashMap::from([("name".to_owned(), "Bob".to_owned())]),
        "the owner stores the helper's entries as its validator left them"
    );
    println!("  helper pairs with a 4 kB bio → owner stores its name alone  ✓");

    helper
        .protocol
        .start(DeRecFlow::UpdateChannelInfo {
            target: Target::Single(channel_id),
            communication_info: Some(HashMap::from([("name".to_owned(), "x".repeat(100 * 1024))])),
            own_transports: Vec::new(),
        })
        .await
        .expect("helper start(UpdateChannelInfo)");
    for (_, bytes) in helper.drain() {
        let events = deliver(&mut owner, &bytes).await;
        assert!(
            events.iter().any(|e| matches!(
                e,
                DeRecEvent::RequestFailed { action_kind: PendingActionKind::UpdateChannelInfo, responded: true, status, error_code, .. }
                    if *status == StatusEnum::Rejected as i32 && error_code == "communication_info_rejected"
            )),
            "the owner refuses the update and has answered it; got {events:?}"
        );
    }
    let answers: Vec<DeRecEvent> = {
        let mut out = Vec::new();
        for (_, bytes) in owner.drain() {
            out.extend(deliver(&mut helper, &bytes).await);
        }
        out
    };
    assert!(
        answers.iter().any(|e| matches!(
            e,
            DeRecEvent::ChannelInfoUpdateRejected { status, memo, .. }
                if *status == StatusEnum::Rejected as i32 && memo == "name is too long"
        )),
        "the helper learns the update was rejected, and why; got {answers:?}"
    );
    assert_eq!(
        stored_free_form(&owner, channel_id).await,
        HashMap::from([("name".to_owned(), "Bob".to_owned())]),
        "a refused update leaves the stored record as it was"
    );
    println!(
        "  helper updates to a 100 kB name → owner refuses (REJECTED, reason sent), record unchanged  ✓"
    );
    println!("Protocol communication-info validator test passed.");
}

/// End-to-end: incompatible `ParameterRange` advertised by the two
/// sides causes the responder to auto-send a non-Ok `PairResponse`
/// (status = `IncompatibleParameterRange`) and report it locally as
/// `DeRecEvent::PairingRefused`. The initiator then receives the
/// rejection envelope and surfaces a typed `NonOkStatus` error.
async fn run_pairing_rejects_incompatible_parameter_range() {
    println!("=== Protocol pairing rejects incompatible parameter range ===");

    fn range(min_share_size: i64, max_share_size: i64) -> ParameterRange {
        ParameterRange {
            min_share_size,
            max_share_size,
            min_time_between_verifications: 0,
            max_time_between_verifications: i64::MAX,
            min_time_between_share_updates: 0,
            max_time_between_share_updates: i64::MAX,
            min_unresponsive_deletion_timeout: 0,
            max_unresponsive_deletion_timeout: i64::MAX,
            min_unresponsive_deactivation_timeout: 0,
            max_unresponsive_deactivation_timeout: i64::MAX,
        }
    }

    const EXPECTED_MEMO: &str = "`shareSize` range [10000000, 500000000] does not overlap \
         the accepted range [1000000000, 5000000000]";

    let mut owner = Peer::with_parameter_range(
        "owner",
        "https://owner.example.com",
        range(1_000_000_000, 5_000_000_000),
    );
    let mut helper = Peer::with_parameter_range(
        "helper",
        "https://helper.example.com",
        range(10_000_000, 500_000_000),
    );

    let channel_id = ChannelId(1);
    let contact = owner
        .protocol
        .create_contact(Some(channel_id), ContactMode::InlineKeys, None)
        .await
        .expect("owner.create_contact failed");

    helper
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper start(Pairing) failed");

    let pair_request = helper.drain();
    assert_eq!(pair_request.len(), 1);
    let pair_request_bytes = pair_request.into_iter().next().unwrap().1;

    let owner_events = owner
        .protocol
        .process(&pair_request_bytes)
        .await
        .expect("a pairing refusal is reported, not an error");
    match owner_events.as_slice() {
        [
            DeRecEvent::PairingRefused {
                status,
                memo,
                error_code,
                message,
                ..
            },
        ] => {
            assert_eq!(*status, StatusEnum::IncompatibleParameterRange as i32);
            assert_eq!(memo, EXPECTED_MEMO, "memo reads from the requester's side");
            assert_eq!(error_code, "incompatible_parameter_range");
            assert!(
                message.contains("shareSize"),
                "message names the field: {message}"
            );
        }
        other => panic!("expected PairingRefused, got {other:?}"),
    }
    println!(
        "  owner.process(PairRequest) → PairingRefused(IncompatibleParameterRange) with memo, error_code and message  ✓"
    );

    let pair_response = owner.drain();
    assert_eq!(
        pair_response.len(),
        1,
        "owner must auto-send exactly one rejection envelope after parameter mismatch"
    );
    let pair_response_bytes = pair_response.into_iter().next().unwrap().1;

    let helper_result = helper.protocol.process(&pair_response_bytes).await;
    match helper_result {
        Err(e) => {
            let (status, memo) = e.source.as_non_ok_status().unwrap_or_else(|| {
                panic!(
                    "expected PairingError::NonOkStatus on helper; got {:?}",
                    e.source
                )
            });
            assert_eq!(
                status,
                StatusEnum::IncompatibleParameterRange as i32,
                "helper must surface StatusEnum::IncompatibleParameterRange from the rejection"
            );
            assert_eq!(
                memo, EXPECTED_MEMO,
                "the helper reads the memo the owner sent"
            );
        }
        Ok(events) => {
            panic!(
                "expected helper.process to error on rejection envelope; got {} events",
                events.len()
            )
        }
    }
    println!(
        "  helper.process(PairResponse:rejected) → Err(NonOkStatus(IncompatibleParameterRange))  ✓"
    );

    println!("Protocol pairing rejects incompatible parameter range test passed.");
}

/// Expired-channel cleanup: the policy governs the automatic sweep inside
/// `process`, while `remove_expired_channels` is driven by the caller and
/// ignores the policy entirely.
///
/// Replica pairing is the scenario that motivates the option — both sides
/// sit in `Pending` until an out-of-band fingerprint comparison, which is
/// paced by a human rather than the protocol.
fn seeded_endpoint() -> TransportProtocol {
    TransportProtocol {
        uri: "https://peer.example.com".to_owned(),
        protocol: Protocol::Https as i32,
    }
}

fn seeded_member(channel_id: u64, replica_id: u64) -> ChannelRecord {
    ChannelRecord::Replica(ReplicaMember {
        channel_id: ChannelId(channel_id),
        replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
        transports: seeded_endpoint().into(),
        communication_info: HashMap::new(),
        role: ReplicaRole::Destination,
        status: ChannelStatus::Pending,
        created_at: 1_700_000_000,
        handover_channel: None,
    })
}

fn seeded_helper(channel_id: u64, status: ChannelStatus) -> ChannelRecord {
    ChannelRecord::Helper(HelperChannel {
        channel_id: ChannelId(channel_id),
        transports: seeded_endpoint().into(),
        communication_info: HashMap::new(),
        status,
        created_at: 1_700_000_000,
        peer_role: SenderKind::Helper,
        weight: 1,
    })
}

async fn seed_channel(peer: &mut Peer, record: ChannelRecord) {
    let sid = peer.protocol.secret_id();
    let channel_id = record.channel_id();
    peer.protocol
        .channel_store
        .save(sid, record)
        .await
        .expect("seed channel record");
    peer.protocol
        .secret_store
        .save(
            sid,
            channel_id,
            SecretValue::SharedKey(derec_library::types::SharedKey::new(std::array::from_fn(
                |i| (i * 11 + 5) as u8,
            ))),
        )
        .await
        .expect("seed channel key");
}

async fn has_channel_key(peer: &Peer, channel_id: u64) -> bool {
    peer.protocol
        .secret_store
        .load(
            peer.protocol.secret_id(),
            ChannelId(channel_id),
            SecretKind::SharedKey,
        )
        .await
        .expect("secret_store.load")
        .is_some()
}

/// A wrong comparison on a `Pending` replica pairing revokes it: neither the
/// member record nor the channel key survives.
async fn run_fingerprint_mismatch_flow() {
    println!("=== Protocol fingerprint mismatch flow test ===");

    let mut node = Peer::new("owner", "https://owner.example.com");
    let ChannelRecord::Replica(mut member) = seeded_member(5151, 0xcafe) else {
        unreachable!("seeded_member builds a replica row")
    };
    member.created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    seed_channel(&mut node, ChannelRecord::Replica(member)).await;

    let err = node
        .protocol
        .verify_fingerprint(ChannelId(5151), "0000-0000-0000-0000")
        .await
        .expect_err("a mismatched fingerprint must not verify");
    assert!(
        matches!(err, Error::FingerprintMismatch { .. }),
        "expected FingerprintMismatch, got {err:?}"
    );
    assert_eq!(
        err.channel_id(),
        Some(ChannelId(5151)),
        "the mismatch names the channel it is about"
    );
    println!("  verify_fingerprint(wrong) fails with FingerprintMismatch  ✓");

    let member = node
        .protocol
        .channel_store
        .load(
            node.protocol.secret_id(),
            ChannelQuery::Replica {
                channel_id: ChannelId(5151),
                replica_id: ReplicaId::new(0xcafe).expect("non-zero replica id"),
            },
        )
        .await
        .expect("channel_store.load");
    assert!(
        member.is_none(),
        "a failed comparison must remove the member record"
    );
    assert!(
        !has_channel_key(&node, 5151).await,
        "a failed comparison must remove the channel key"
    );
    println!("  member record and channel key removed  ✓");
    println!("Protocol fingerprint mismatch flow test passed.");
}

/// An expired `Pending` pairing goes with its channel key, for a helper and
/// for a replica peer alike; a `Paired` channel of the same age is kept.
async fn run_expired_pending_pairing_loses_its_key_flow() {
    println!("=== Protocol expired pending pairing loses its key flow test ===");

    let mut owner = Peer::with_expired_channel_cleanup(
        "owner",
        "https://owner.example.com",
        13,
        ExpiredChannelCleanup::Disabled,
    );
    seed_channel(&mut owner, seeded_helper(6161, ChannelStatus::Pending)).await;
    seed_channel(&mut owner, seeded_member(6162, 0xbeef)).await;
    seed_channel(&mut owner, seeded_helper(6163, ChannelStatus::Paired)).await;

    let removed = owner
        .protocol
        .remove_expired_channels(60)
        .await
        .expect("remove_expired_channels");
    assert!(
        removed.contains(&ChannelId(6161)) && removed.contains(&ChannelId(6162)),
        "both expired pending pairings must be swept, got {removed:?}"
    );
    assert!(
        !removed.contains(&ChannelId(6163)),
        "a paired channel is never swept"
    );

    let sid = owner.protocol.secret_id();
    for channel_id in [6161, 6162] {
        assert!(
            !has_channel_key(&owner, channel_id).await,
            "channel {channel_id}: an expired pending pairing must not leave its key"
        );
    }
    assert!(
        owner
            .protocol
            .channel_store
            .load(
                sid,
                ChannelQuery::Replica {
                    channel_id: ChannelId(6162),
                    replica_id: ReplicaId::new(0xbeef).expect("non-zero replica id"),
                },
            )
            .await
            .expect("channel_store.load")
            .is_none(),
        "the expired member record must be removed"
    );
    assert!(
        owner
            .protocol
            .channel_store
            .load(
                sid,
                ChannelQuery::Helper {
                    channel_id: ChannelId(6163)
                },
            )
            .await
            .expect("channel_store.load")
            .is_some()
            && has_channel_key(&owner, 6163).await,
        "the paired channel keeps its record and key"
    );
    println!("  expired pending helper and replica pairings swept with their keys  ✓");
    println!("  paired channel of the same age kept  ✓");
    println!("Protocol expired pending pairing loses its key flow test passed.");
}

/// A pairing has a lifetime, `Timeouts::pairing`, and both sides enforce it
/// without sending anything: the scanner refuses an expired contact, and the
/// creator ignores a request on one and refuses a late accept. Pairing
/// involves both parties, so the remedy is a fresh contact.
/// The scanner may give up on a pairing the creator can still accept: here its
/// expired-channel cleanup is shorter than the creator's pairing lifetime. The
/// creator then holds a channel the scanner does not. Nothing is reported on
/// the scanner when its wait ends; the creator's answer fails there as a
/// message on an unknown channel. The owner learns it from the new helper's
/// silence: its first share round times out on that helper.
async fn run_one_sided_pairing_flow() {
    println!("=== Protocol one-sided pairing flow ===");
    let mut owner = Peer::with_timeouts(
        "owner-one-sided",
        "https://one-sided-owner.example.com",
        Timeouts {
            sharing_round: Duration::from_secs(1),
            ..Default::default()
        },
    );
    let mut helper_a = Peer::new(
        "helper-one-sided-a",
        "https://one-sided-helper-a.example.com",
    );
    let mut helper_b = Peer::with_timeouts(
        "helper-one-sided-b",
        "https://one-sided-helper-b.example.com",
        Timeouts {
            expired_channels: ExpiredChannelCleanup::from_secs(1),
            ..Default::default()
        },
    );
    pair(&mut owner, &mut helper_a, ChannelId(4461)).await;
    publish(&mut owner, b"one-sided").await;
    let _ = pump(&mut owner, &mut helper_a).await;

    let contact = owner
        .protocol
        .create_contact(Some(ChannelId(4462)), ContactMode::InlineKeys, None)
        .await
        .expect("owner create_contact failed");
    helper_b
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .expect("helper-b start(Pairing) failed");
    let (_, request) = helper_b
        .drain()
        .pop()
        .expect("helper-b sent a pair request");
    let prompt = owner
        .protocol
        .process(&request)
        .await
        .expect("owner process(PairRequest) failed");
    let action = prompt
        .into_iter()
        .find_map(|event| match event {
            DeRecEvent::ActionRequired { action, .. } => Some(action),
            _ => None,
        })
        .expect("the owner is asked to accept the pairing");

    thread::sleep(Duration::from_millis(2100));
    let swept = helper_b.protocol.tick().await;
    assert!(
        helper_b.protocol.channel_store.helper_rows.is_empty(),
        "the helper's cleanup dropped its pending pairing"
    );
    assert!(
        !swept
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "nothing on the helper reports a completed pairing, got {swept:?}"
    );
    println!("  step 1: the helper's cleanup drops its pending pairing; nothing is reported  ✓");

    let accepted = owner
        .protocol
        .accept(action)
        .await
        .expect("the owner accepts within the pairing lifetime");
    assert!(
        accepted
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "the owner records the pairing, got {accepted:?}"
    );
    let channel_b = accepted
        .iter()
        .find_map(|e| match e {
            DeRecEvent::PairingCompleted { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .expect("PairingCompleted names the channel");
    println!("  step 2: the owner accepts within its lifetime and reports PairingCompleted  ✓");

    let mut refused = 0;
    for (tp, bytes) in owner.drain() {
        if tp.uri == helper_b.uri {
            let result = helper_b.protocol.process(&bytes).await;
            assert!(
                matches!(&result, Err(e) if matches!(e.source, Error::InvalidInput(_))),
                "the helper holds nothing for that channel, got {result:?}"
            );
            refused += 1;
        } else {
            let _ = deliver(&mut helper_a, &bytes).await;
        }
    }
    assert!(refused >= 1, "the owner's answer reached the helper");
    let _ = pump(&mut helper_a, &mut owner).await;
    assert!(helper_b.drain().is_empty(), "the helper answers nothing");
    println!("  step 3: the owner's messages fail on the helper as an unknown channel  ✓");

    thread::sleep(Duration::from_millis(2100));
    let timed_out = owner.protocol.tick().await;
    assert!(
        timed_out.iter().any(|e| matches!(
            e,
            DeRecEvent::ShareRejected {
                channel_id,
                reason: ShareRejectReason::TimedOut,
                ..
            } if *channel_id == channel_b
        )),
        "the owner's first round times out on the new helper, got {timed_out:?}"
    );
    println!("  step 4: the owner's first share round times out on the new helper  ✓");

    println!("Protocol one-sided pairing flow test passed.");
}

/// A party that learned a contact's channel and keys, but never saw the
/// contact itself, does not know its nonce. Its pre-pair and pairing requests
/// carry another one and are refused by the creator: no keys are published,
/// nothing is answered or recorded, and the real scanner pairs on the same
/// contact.
async fn run_pairing_without_the_contact_nonce_flow() {
    println!("=== Protocol pairing without the contact nonce flow ===");

    for (mode, channel) in [
        (ContactMode::InlineKeys, 4471u64),
        (ContactMode::HashedKeys, 4472u64),
    ] {
        let mut owner = Peer::new("owner-nonce", "https://nonce-owner.example.com");
        let mut intruder = Peer::new("intruder-nonce", "https://nonce-intruder.example.com");
        let mut helper = Peer::new("helper-nonce", "https://nonce-helper.example.com");
        let contact = owner
            .protocol
            .create_contact(Some(ChannelId(channel)), mode, None)
            .await
            .expect("owner create_contact failed");

        let mut guessed = contact.clone();
        guessed.nonce ^= 1;
        intruder
            .protocol
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Helper,
                contact: guessed,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("intruder start(Pairing) failed");
        let (_, request) = intruder.drain().pop().expect("the intruder sent a request");
        let refused = owner.protocol.process(&request).await;
        assert!(
            matches!(&refused, Err(e) if matches!(e.source, Error::Pairing(PairingError::ProtocolViolation(_)))),
            "{mode:?}: a request without the contact's nonce is refused, got {refused:?}"
        );
        assert!(
            owner.drain().is_empty(),
            "{mode:?}: the owner sends nothing"
        );
        assert!(
            owner.protocol.channel_store.helper_rows.is_empty(),
            "{mode:?}: no channel is recorded"
        );
        println!(
            "  [{mode:?}] a request without the contact's nonce is refused; nothing sent or recorded  ✓"
        );

        helper
            .protocol
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Helper,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("helper start(Pairing) failed");
        let events = pump(&mut helper, &mut owner).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
            "{mode:?}: the real scanner pairs on the same contact, got {events:?}"
        );
        println!("  [{mode:?}] the real scanner pairs on the same contact  ✓");
    }

    println!("Protocol pairing without the contact nonce flow test passed.");
}

async fn run_pairing_expiry_flow() {
    println!("=== Protocol pairing expiry flow ===");
    let short = Timeouts {
        pairing: Duration::from_secs(1),
        ..Default::default()
    };

    let mut creator_a = Peer::new("helper-expiry-a", "https://helper-expiry-a.example.com");
    let mut scanner_a = Peer::with_timeouts(
        "owner-expiry-a",
        "https://owner-expiry-a.example.com",
        short,
    );
    let stale_contact = creator_a
        .protocol
        .create_contact(Some(ChannelId(181)), ContactMode::InlineKeys, None)
        .await
        .expect("creator-a create_contact failed");

    let mut creator_b = Peer::with_timeouts(
        "helper-expiry-b",
        "https://helper-expiry-b.example.com",
        short,
    );
    let mut scanner_b = Peer::new("owner-expiry-b", "https://owner-expiry-b.example.com");
    let expiring_contact = creator_b
        .protocol
        .create_contact(Some(ChannelId(182)), ContactMode::InlineKeys, None)
        .await
        .expect("creator-b create_contact failed");

    let mut creator_c = Peer::with_timeouts(
        "helper-expiry-c",
        "https://helper-expiry-c.example.com",
        short,
    );
    let mut scanner_c = Peer::new("owner-expiry-c", "https://owner-expiry-c.example.com");
    let contact_c = creator_c
        .protocol
        .create_contact(Some(ChannelId(183)), ContactMode::InlineKeys, None)
        .await
        .expect("creator-c create_contact failed");
    scan_as_owner(&mut scanner_c, contact_c)
        .await
        .expect("scanner-c start(Pairing) failed");
    let (_, request) = scanner_c
        .drain()
        .pop()
        .expect("scanner-c sent a pair request");
    let prompt = creator_c
        .protocol
        .process(&request)
        .await
        .expect("creator-c process(PairRequest) failed");
    let late = prompt
        .into_iter()
        .find_map(|event| match event {
            DeRecEvent::ActionRequired { action, .. } => Some(action),
            _ => None,
        })
        .expect("creator-c is asked to accept the pairing");

    thread::sleep(Duration::from_millis(2100));

    let refused = scan_as_owner(&mut scanner_a, stale_contact).await;
    assert!(
        matches!(refused, Err(Error::Pairing(PairingError::Expired(_)))),
        "the scanner must refuse an expired contact, got {refused:?}"
    );
    assert!(
        scanner_a.drain().is_empty(),
        "nothing is sent for an expired contact"
    );
    println!(
        "  [owner] scanning a contact older than the window → Pairing(Expired), nothing sent  ✓"
    );

    scan_as_owner(&mut scanner_b, expiring_contact)
        .await
        .expect("scanner-b start(Pairing) failed");
    let (_, request) = scanner_b
        .drain()
        .pop()
        .expect("scanner-b sent a pair request");
    let events = creator_b
        .protocol
        .process(&request)
        .await
        .expect("creator-b process(PairRequest) failed");
    assert!(
        matches!(
            events.as_slice(),
            [DeRecEvent::MessageIgnored { channel_id, reason: IgnoreReason::Expired, .. }]
                if *channel_id == ChannelId(182)
        ),
        "a request on an expired contact must be MessageIgnored(Expired), got {events:?}"
    );
    assert!(
        creator_b.drain().is_empty(),
        "the creator does not answer it"
    );
    println!(
        "  [helper] request on its expired contact → MessageIgnored(Expired), nothing sent  ✓"
    );

    let refused = creator_c.protocol.accept(late).await;
    assert!(
        matches!(refused, Err(Error::Pairing(PairingError::Expired(_)))),
        "a late accept must be refused, got {refused:?}"
    );
    assert!(
        creator_c.drain().is_empty(),
        "a refused accept sends nothing"
    );
    assert!(
        creator_c.protocol.channel_store.helper_rows.is_empty(),
        "a refused accept records no channel"
    );
    println!(
        "  [helper] accepting after the window → Pairing(Expired), no channel, nothing sent  ✓"
    );

    let fresh = creator_c
        .protocol
        .create_contact(Some(ChannelId(184)), ContactMode::InlineKeys, None)
        .await
        .expect("creator-c create_contact (fresh) failed");
    scan_as_owner(&mut scanner_c, fresh)
        .await
        .expect("scanner-c start(Pairing) on the fresh contact failed");
    let events = pump(&mut scanner_c, &mut creator_c).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
        "a fresh contact pairs, got {events:?}"
    );
    println!("  [helper] a fresh contact pairs  ✓");

    println!("Protocol pairing expiry flow test passed.");
}

/// `start(Pairing)` as an Owner scanning `contact`.
async fn scan_as_owner(
    scanner: &mut Peer,
    contact: ContactMessage,
) -> Result<Vec<DeRecEvent>, Error> {
    scanner
        .protocol
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Owner,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
}

/// A joiner whose fingerprint is not yet confirmed is not a member: the
/// source neither lists it in the roster it publishes nor asks it in a
/// version check. A check whose only member stays silent concludes once its
/// budget elapses.
async fn run_unconfirmed_joiner_flow() {
    println!("=== Protocol replica unconfirmed joiner flow ===");

    let sid = 0xD15Cu64;
    let joiner_id = 0xD3D3_D3D3_D3D3_D3D3u64;
    let mut source = Peer::with_replica_and_timeouts(
        "source",
        "https://source.example.com",
        sid,
        0x5050_5050_5050_5050,
        Timeouts {
            get_share_response: Duration::from_secs(1),
            ..Default::default()
        },
    );
    let mut dest = Peer::with_options(
        "dest",
        "https://dest.example.com",
        2,
        false,
        Some(0xD1D1_D1D1_D1D1_D1D1),
        sid,
    );
    let mut joiner = Peer::with_options(
        "joiner",
        "https://joiner.example.com",
        2,
        false,
        Some(joiner_id),
        sid,
    );

    let group = pair_replica_handshake(&mut source, &mut dest, ChannelId(191)).await;
    cross_confirm_fingerprint(&mut source, &mut dest, group).await;
    pump_many(&mut [&mut source, &mut dest]).await;
    let protect = || DeRecFlow::ProtectSecret {
        secrets: vec![UserSecret {
            id: vec![0x19],
            name: "unconfirmed joiner".to_owned(),
            data: b"members only".to_vec(),
        }],
        description: None,
        weights: HashMap::new(),
        threshold: None,
    };
    source
        .protocol
        .start(protect())
        .await
        .expect("source start(ProtectSecret) failed");
    pump_many(&mut [&mut source, &mut dest]).await;

    pair_replica_handshake(&mut source, &mut joiner, ChannelId(192)).await;
    pump_many(&mut [&mut source, &mut dest, &mut joiner]).await;

    source
        .protocol
        .start(protect())
        .await
        .expect("source start(ProtectSecret) with a joiner pending failed");
    let events = pump_many(&mut [&mut source, &mut dest, &mut joiner]).await;
    let listed: Vec<u64> = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::ReplicaSecretReceived { secret, .. }
            | DeRecEvent::ReplicaSecretInstalled { secret, .. } => secret
                .replicas
                .as_ref()
                .map(|r| r.members.iter().map(|m| m.replica_id).collect()),
            _ => None,
        })
        .expect("the destination must receive the new version");
    assert_eq!(listed.len(), 2, "source and destination only: {listed:?}");
    assert!(
        !listed.contains(&joiner_id),
        "an unconfirmed joiner must not be published: {listed:?}"
    );
    println!("  the published roster leaves out the unconfirmed joiner  ✓");

    source
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("source start(ReplicaDiscovery) failed");
    let events = pump_many(&mut [&mut source, &mut dest, &mut joiner]).await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::ReplicaDiscoveryComplete { .. })),
        "the check concludes on the destination's answer: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, DeRecEvent::MessageIgnored { .. })),
        "the joiner must not be asked: {events:?}"
    );
    println!("  the version check skips the joiner and concludes at once  ✓");

    source
        .protocol
        .start(DeRecFlow::ReplicaDiscovery)
        .await
        .expect("source start(ReplicaDiscovery) failed");
    source.drain();
    assert!(
        source.protocol.tick().await.is_empty(),
        "the check waits out its window"
    );
    thread::sleep(Duration::from_millis(2100));
    let concluded = source.protocol.tick().await;
    assert!(
        matches!(
            concluded.as_slice(),
            [DeRecEvent::ReplicaDiscoveryComplete {
                fetched_from: None,
                ..
            }]
        ),
        "expected ReplicaDiscoveryComplete, got {concluded:?}"
    );
    assert!(
        source.protocol.tick().await.is_empty(),
        "the check is closed once concluded"
    );
    println!("  a silent member's check concludes on the timeout  ✓");

    println!("Protocol replica unconfirmed joiner flow test passed.");
}

async fn run_expired_channel_cleanup_flow() {
    let mut owner = Peer::with_expired_channel_cleanup(
        "owner",
        "https://owner.example.com",
        11,
        ExpiredChannelCleanup::Disabled,
    );
    let mut replica = Peer::with_expired_channel_cleanup(
        "replica",
        "https://replica.example.com",
        12,
        ExpiredChannelCleanup::Disabled,
    );

    let channel_id = pair_replica_handshake(&mut owner, &mut replica, ChannelId(0xEC_0001)).await;

    // Both ends are Pending until fingerprints are compared. With the
    // policy disabled nothing sweeps them, however much traffic arrives.
    let owner_removed = owner
        .protocol
        .remove_expired_channels(3600)
        .await
        .expect("owner remove_expired_channels");
    assert!(
        owner_removed.is_empty(),
        "a Pending channel younger than the threshold survives the sweep"
    );

    // Still usable afterwards: the fingerprint round-trip completes, which
    // it could not do had the sweep dropped the channel or its keys.
    cross_confirm_fingerprint(&mut owner, &mut replica, channel_id).await;

    // Paired channels are never swept, at any threshold.
    let after_pairing = owner
        .protocol
        .remove_expired_channels(0)
        .await
        .expect("owner remove_expired_channels after verification");
    assert!(
        after_pairing.is_empty(),
        "Paired channels are out of scope for the sweep"
    );

    println!("  ✓ expired channel cleanup: policy and manual sweep are independent");
}

/// The rules governing what a device may advertise about itself.
///
/// A device serves at most one endpoint per protocol, so a list of endpoints
/// is a preference order over *distinct* protocols rather than a pool of
/// interchangeable addresses. The builder and the runtime setters are held to
/// the same rule — a set can never reach a state the builder would refuse.
async fn run_own_transport_set_rules() {
    println!("=== Own-transport set rules ===");

    let build = |endpoints: &[&str]| {
        DeRecProtocolBuilder::new(DEFAULT_TEST_SECRET_ID)
            .with_channel_store(InMemoryChannelStore::default())
            .with_share_store(InMemoryShareStore::default())
            .with_secret_store(InMemorySecretStore::default())
            .with_user_secret_store(InMemoryUserSecretStore::default())
            .with_transport(InProcessTransport::new())
            .with_state_store(InMemoryStateStore::default())
            .with_own_transports(endpoints.to_vec())
            .with_threshold(2)
            .build()
    };

    // Each entry is individually well-formed; the *set* is not.
    let Err(err) = build(&["https://a.example", "https://b.example"]) else {
        panic!("two endpoints of one protocol must be refused");
    };
    assert!(
        matches!(
            err,
            Error::Transport(TransportValidationError::DuplicateProtocol { .. })
        ),
        "expected DuplicateProtocol, got {err:?}"
    );
    println!("  two endpoints of one protocol refused  ✓");

    let mut protocol = build(&["https://a.example", "grpcs://a.example:443"])
        .expect("distinct protocols are a valid advertisement");
    println!("  distinct protocols accepted  ✓");

    // The runtime setter applies the same rule as the builder.
    let err = protocol
        .set_own_transports(["https://a.example", "https://b.example"])
        .expect_err("a duplicate protocol must be refused at runtime too");
    assert!(
        matches!(
            err,
            Error::Transport(TransportValidationError::DuplicateProtocol { .. })
        ),
        "expected DuplicateProtocol, got {err:?}"
    );
    assert_eq!(
        protocol.own_transports.len(),
        2,
        "a refused set must leave the previous endpoints intact"
    );
    println!("  set_own_transports refuses a duplicate protocol  ✓");

    println!("Own-transport set rules passed.\n");
}
