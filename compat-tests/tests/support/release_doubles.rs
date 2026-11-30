// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

// In-memory store and transport doubles for a released `DeRecProtocol`,
// the ones that release's own tests drove it with.
//
// Included with `include!` into a module that names the release as `old` and its proto crate as
// `old_proto`; every release since 0.0.10 shares these store traits.
//
// Every double keeps its inner data behind `Arc<Mutex<...>>` so a test can
// hold a clone and inspect the persisted state afterwards.
//
// As in the release's own harness, the share store's `remove_channel` keeps
// every share and `latest_version` reports none: no assertion can rely on a
// release device dropping its shares.

use super::old::Error;
use super::old::protocol::types::{
    ChannelQuery, ChannelRecord, HelperChannel, HelperFilter, MissingPolicy, ReplicaFilter,
    ReplicaMember, SecretKind, SecretValue, Share, UserSecrets,
};
use super::old::protocol::{
    ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore,
    DeRecStateStore, DeRecTransport, DeRecUserSecretStore, SecretStoreError, SecretStoreFuture,
    ShareStoreFuture, StateItem, StateKey, StateKind, StateStoreFuture,
    TransportFuture,
};
use super::old::types::ChannelId;
use super::old_proto::TransportProtocol;
use std::collections::HashMap;
use std::future;
use std::sync::{Arc, Mutex};

/// Two maps, mirroring the two primary keys the trait defines, plus the
/// channel-link graph recovery walks.
#[derive(Default, Clone)]
pub struct InMemChannelStore {
    pub helper_rows: Arc<Mutex<HashMap<(u64, u64), HelperChannel>>>,
    pub member_rows: Arc<Mutex<HashMap<(u64, u64), ReplicaMember>>>,
    /// Undirected edges, stored both ways so a walk can start at either end.
    #[allow(clippy::type_complexity)]
    pub links: Arc<Mutex<HashMap<(u64, u64), Vec<u64>>>>,
}

impl DeRecChannelStore for InMemChannelStore {
    fn load(&self, sid: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        let found = match query {
            ChannelQuery::Helper { channel_id } => self
                .helper_rows
                .lock()
                .unwrap()
                .get(&(sid, channel_id.0))
                .cloned()
                .map(ChannelRecord::Helper),
            ChannelQuery::Replica { replica_id, .. } => self
                .member_rows
                .lock()
                .unwrap()
                .get(&(sid, replica_id.0))
                .cloned()
                .map(ChannelRecord::Replica),
        };
        Box::pin(future::ready(Ok(found)))
    }

    fn save(&mut self, sid: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        match record {
            ChannelRecord::Helper(h) => {
                self.helper_rows
                    .lock()
                    .unwrap()
                    .insert((sid, h.channel_id.0), h);
            }
            ChannelRecord::Replica(r) => {
                self.member_rows
                    .lock()
                    .unwrap()
                    .insert((sid, r.replica_id.0), r);
            }
        }
        Box::pin(future::ready(Ok(())))
    }

    fn remove(&mut self, sid: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        let removed = match query {
            ChannelQuery::Helper { channel_id } => self
                .helper_rows
                .lock()
                .unwrap()
                .remove(&(sid, channel_id.0))
                .is_some(),
            ChannelQuery::Replica { replica_id, .. } => self
                .member_rows
                .lock()
                .unwrap()
                .remove(&(sid, replica_id.0))
                .is_some(),
        };
        Box::pin(future::ready(Ok(removed)))
    }

    fn helpers(
        &self,
        sid: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        let v: Vec<HelperChannel> = self
            .helper_rows
            .lock()
            .unwrap()
            .iter()
            .filter(|((s, _), _)| *s == sid)
            .map(|(_, c)| c.clone())
            .filter(|c| filter.matches(&c.channel_id, c.status, &c.peer_role))
            .collect();
        Box::pin(future::ready(Ok(v)))
    }

    fn replicas(
        &self,
        sid: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        let v: Vec<ReplicaMember> = self
            .member_rows
            .lock()
            .unwrap()
            .iter()
            .filter(|((s, _), _)| *s == sid)
            .map(|(_, m)| m.clone())
            .filter(|m| filter.matches(&m.replica_id, m.status, &m.role))
            .collect();
        Box::pin(future::ready(Ok(v)))
    }

    fn link_channel(&mut self, sid: u64, a: ChannelId, b: ChannelId) -> ChannelStoreFuture<'_, ()> {
        let mut links = self.links.lock().unwrap();
        for (from, to) in [(a.0, b.0), (b.0, a.0)] {
            let edges = links.entry((sid, from)).or_default();
            if !edges.contains(&to) {
                edges.push(to);
            }
        }
        drop(links);
        Box::pin(future::ready(Ok(())))
    }

    /// Transitive closure including the start node — the same walk a SQL
    /// store expresses with a recursive CTE.
    fn linked_channels(&self, sid: u64, cid: ChannelId) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        let links = self.links.lock().unwrap();
        let mut seen = vec![cid.0];
        let mut queue = vec![cid.0];
        while let Some(node) = queue.pop() {
            for next in links.get(&(sid, node)).into_iter().flatten() {
                if !seen.contains(next) {
                    seen.push(*next);
                    queue.push(*next);
                }
            }
        }
        drop(links);
        Box::pin(future::ready(Ok(seen.into_iter().map(ChannelId).collect())))
    }
}

#[derive(Default, Clone)]
pub struct InMemSecretStore {
    #[allow(clippy::type_complexity)]
    pub data: Arc<Mutex<HashMap<(u64, u64, u8), SecretValue>>>,
    /// A kind whose removal fails, for exercising a backend failure after a
    /// response was sent.
    fail_remove: Arc<Mutex<Option<SecretKind>>>,
}

impl InMemSecretStore {
    pub fn set_fail_remove(&self, kind: Option<SecretKind>) {
        *self.fail_remove.lock().unwrap() = kind;
    }
}

impl DeRecSecretStore for InMemSecretStore {
    fn load(
        &self,
        sid: u64,
        cid: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        let v = self
            .data
            .lock()
            .unwrap()
            .get(&(sid, cid.0, kind as u8))
            .cloned();
        Box::pin(future::ready(Ok(v)))
    }
    fn load_many(
        &self,
        sid: u64,
        cids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        let data = self.data.lock().unwrap();
        let mut out = Vec::new();
        let mut missing = Vec::new();
        for c in cids {
            match data.get(&(sid, c.0, kind as u8)) {
                Some(v) => out.push((*c, v.clone())),
                None => missing.push(c.0),
            }
        }
        drop(data);
        if missing_policy == MissingPolicy::Fail && !missing.is_empty() {
            return Box::pin(future::ready(Err(SecretStoreError::MissingEntries {
                kind,
                channel_ids: missing,
            })));
        }
        Box::pin(future::ready(Ok(out)))
    }
    fn save(&mut self, sid: u64, cid: ChannelId, value: SecretValue) -> SecretStoreFuture<'_, ()> {
        let k = match &value {
            SecretValue::SharedKey(_) => SecretKind::SharedKey as u8,
            SecretValue::PairingSecret(_) => SecretKind::PairingSecret as u8,
            SecretValue::PairingContact(_) => SecretKind::PairingContact as u8,
        };
        self.data.lock().unwrap().insert((sid, cid.0, k), value);
        Box::pin(future::ready(Ok(())))
    }
    fn remove(&mut self, sid: u64, cid: ChannelId, kind: SecretKind) -> SecretStoreFuture<'_, ()> {
        if *self.fail_remove.lock().unwrap() == Some(kind) {
            return Box::pin(future::ready(Err(SecretStoreError::Backend(
                "secret store unavailable".into(),
            ))));
        }
        self.data.lock().unwrap().remove(&(sid, cid.0, kind as u8));
        Box::pin(future::ready(Ok(())))
    }
}

#[derive(Default, Clone)]
pub struct InMemShareStore {
    #[allow(clippy::type_complexity)]
    pub data: Arc<Mutex<HashMap<(u64, u64, u32), Share>>>,
    /// What [`DeRecShareStore::keep_version`] answers on every call; when
    /// unset it answers `version - 1`, the version distributed before.
    pub keep: Arc<Mutex<Option<u32>>>,
}

impl DeRecShareStore for InMemShareStore {
    fn load(&self, sid: u64, cid: ChannelId, versions: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
        let lock = self.data.lock().unwrap();
        let out: Vec<Share> = lock
            .iter()
            .filter(|((s, c, v), _)| {
                *s == sid && *c == cid.0 && (versions.is_empty() || versions.contains(v))
            })
            .map(|(_, s)| s.clone())
            .collect();
        Box::pin(future::ready(Ok(out)))
    }
    /// Ordered by `(version, channel_id)`, so a caller that depends on which
    /// row arrives first fails reproducibly rather than intermittently.
    fn load_many(
        &self,
        sid: u64,
        cids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let wanted: Vec<u64> = cids.iter().map(|c| c.0).collect();
        let lock = self.data.lock().unwrap();
        let mut out: Vec<(u64, Share)> = lock
            .iter()
            .filter(|((s, c, v), _)| {
                *s == sid && wanted.contains(c) && (versions.is_empty() || versions.contains(v))
            })
            .map(|((_, c, _), share)| (*c, share.clone()))
            .collect();
        out.sort_by_key(|(c, share)| (share.version, *c));
        Box::pin(future::ready(Ok(out
            .into_iter()
            .map(|(_, share)| share)
            .collect())))
    }
    fn load_all(&self, sid: u64, cids: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
        self.load_many(sid, cids, &[])
    }
    fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
        Box::pin(future::ready(Ok(None)))
    }
    fn save(&mut self, sid: u64, cid: ChannelId, share: Share) -> ShareStoreFuture<'_, ()> {
        let v = share.version;
        self.data.lock().unwrap().insert((sid, cid.0, v), share);
        Box::pin(future::ready(Ok(())))
    }
    fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
        Box::pin(future::ready(Ok(())))
    }
    fn remove_versions(
        &mut self,
        sid: u64,
        cid: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()> {
        self.data
            .lock()
            .unwrap()
            .retain(|(s, c, v), _| !(*s == sid && *c == cid.0 && versions.contains(v)));
        Box::pin(future::ready(Ok(())))
    }
    fn keep_version(&self, _: u64, version: u32) -> ShareStoreFuture<'_, u32> {
        let keep = self
            .keep
            .lock()
            .unwrap()
            .unwrap_or(version.saturating_sub(1));
        Box::pin(future::ready(Ok(keep)))
    }
}

#[derive(Default, Clone)]
pub struct InMemUserSecretStore {
    pub data: Arc<Mutex<HashMap<u64, UserSecrets>>>,
}

impl DeRecUserSecretStore for InMemUserSecretStore {
    fn load_latest(&self, sid: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        let v = self.data.lock().unwrap().get(&sid).cloned();
        Box::pin(future::ready(Ok(v)))
    }
    fn save_latest(&mut self, sid: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        self.data.lock().unwrap().insert(sid, value);
        Box::pin(future::ready(Ok(())))
    }
    fn remove(&mut self, sid: u64) -> ShareStoreFuture<'_, ()> {
        self.data.lock().unwrap().remove(&sid);
        Box::pin(future::ready(Ok(())))
    }
}

/// State store double that actually persists, keyed by
/// `(secret_id, StateKey)`. A flow that waits on a row it wrote, such as an
/// unpair awaiting its acknowledgement, needs this; [`InMemStateStore`]
/// forgets every write.
#[derive(Default, Clone)]
pub struct InMemPersistedStateStore {
    #[allow(clippy::type_complexity)]
    pub data: Arc<Mutex<HashMap<(u64, StateKey), StateItem>>>,
}
impl DeRecStateStore for InMemPersistedStateStore {
    fn save(&mut self, sid: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        self.data.lock().unwrap().insert((sid, item.key()), item);
        Box::pin(future::ready(Ok(())))
    }
    fn load(&self, sid: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        let v = self.data.lock().unwrap().get(&(sid, key)).cloned();
        Box::pin(future::ready(Ok(v)))
    }
    fn remove(&mut self, sid: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        let removed = self.data.lock().unwrap().remove(&(sid, key)).is_some();
        Box::pin(future::ready(Ok(removed)))
    }
    fn load_all(&self, sid: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        let v: Vec<StateItem> = self
            .data
            .lock()
            .unwrap()
            .iter()
            .filter(|((s, k), _)| *s == sid && k.kind() == kind)
            .map(|(_, i)| i.clone())
            .collect();
        Box::pin(future::ready(Ok(v)))
    }
}

/// Transport double that records every outbound `(endpoints, envelope)` in
/// send order, so a test can assert both *that* a message went out and
/// *what* it carried.
#[derive(Default, Clone)]
pub struct RecordingTransport {
    #[allow(clippy::type_complexity)]
    pub sent: Arc<Mutex<Vec<(Vec<TransportProtocol>, Vec<u8>)>>>,
    /// When set, every send is recorded and then reported as failed: the
    /// peer may have received it, but the transport could not confirm that.
    fail_after_record: Arc<Mutex<bool>>,
}

impl RecordingTransport {
    pub fn set_fail_after_record(&self, fail: bool) {
        *self.fail_after_record.lock().unwrap() = fail;
    }

    /// Endpoint URIs of everything sent so far, in send order.
    pub fn sent_uris(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(endpoints, _)| endpoints[0].uri.clone())
            .collect()
    }

    /// Raw envelopes sent so far, in send order.
    pub fn sent_envelopes(&self) -> Vec<Vec<u8>> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|(_, b)| b.clone())
            .collect()
    }
}

impl DeRecTransport for RecordingTransport {
    fn send(&self, endpoints: &[TransportProtocol], bytes: Vec<u8>) -> TransportFuture<'_> {
        assert!(
            !endpoints.is_empty(),
            "the library must never send to a peer with no endpoints"
        );
        self.sent.lock().unwrap().push((endpoints.to_vec(), bytes));
        if *self.fail_after_record.lock().unwrap() {
            return Box::pin(future::ready(Err(Error::InvalidInput(
                "transport could not confirm delivery",
            ))));
        }
        Box::pin(future::ready(Ok(())))
    }
}

