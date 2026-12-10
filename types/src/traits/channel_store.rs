// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The channel store interface and the future it returns.

use crate::models::{
    ChannelId, ChannelQuery, ChannelRecord, ChannelStoreError, HelperChannel, HelperFilter,
    ReplicaFilter, ReplicaMember,
};
use std::result;
use std::{future::Future, pin::Pin};

/// Type-erased future returned by [`DeRecChannelStore`] methods. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(target_arch = "wasm32")]
pub type ChannelStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, ChannelStoreError>> + 'a>>;
/// Type-erased future returned by [`DeRecChannelStore`] methods. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(not(target_arch = "wasm32"))]
pub type ChannelStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, ChannelStoreError>> + Send + 'a>>;

/// Fails to compile if `ChannelStoreFuture` loses `Send` on a native target. See the
/// assertion beside [`SecretStoreFuture`](super::SecretStoreFuture) for why the
/// bound is keyed on `target_arch`.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    const fn require_send<T: Send>() {}
    require_send::<ChannelStoreFuture<'static, ()>>();
};

/// Storage backend for paired channels.
///
/// Holds two kinds of record, keyed differently: [`HelperChannel`] by
/// `(secret_id, channel_id)` and [`ReplicaMember`] by
/// `(secret_id, replica_id)`. Because the keys differ, an implementation may
/// back each kind with its own table.
///
/// # Channel linking
///
/// The channel store also owns the **channel-link graph**: a record that two
/// channels belong to the same Owner identity (e.g. after a recovery
/// re-pairing). [`link_channel`](DeRecChannelStore::link_channel) records one
/// undirected, idempotent, transitive edge;
/// [`linked_channels`](DeRecChannelStore::linked_channels) returns a channel's
/// whole connected component. Linking moves no share data — it is pure
/// relationship metadata. Recovery/discovery resolves the linked set here, then
/// loads the corresponding shares via [`DeRecShareStore::load_many`](super::DeRecShareStore::load_many).
///
/// # Executor independence
///
/// Same as [`DeRecSecretStore`](super::DeRecSecretStore); methods return [`ChannelStoreFuture`].
pub trait DeRecChannelStore {
    /// Load the record addressed by `query`, or `Ok(None)` when none exists.
    ///
    /// The query is typed because the two kinds are keyed differently:
    /// [`HelperChannel`] by `(secret_id, channel_id)`, [`ReplicaMember`] by
    /// `(secret_id, replica_id)` — every member of a group shares one
    /// `channel_id`, so it cannot identify them.
    fn load(
        &self,
        secret_id: u64,
        query: ChannelQuery,
    ) -> ChannelStoreFuture<'_, Option<ChannelRecord>>;

    /// Persist a record, replacing any entry with the same key.
    fn save(&mut self, secret_id: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()>;

    /// Persist every record in `records`, in one call.
    ///
    /// The same as [`save`](DeRecChannelStore::save) applied to each record:
    /// each replaces any entry with the same key, and an empty list writes
    /// nothing. The library calls it when it writes several records at once,
    /// so a backend that can write them in one statement or transaction
    /// should.
    fn save_many(
        &mut self,
        secret_id: u64,
        records: Vec<ChannelRecord>,
    ) -> ChannelStoreFuture<'_, ()>;

    /// Remove the record addressed by `query`.
    ///
    /// Removing one [`ChannelQuery::Replica`] removes **that member only** —
    /// the group channel and every other member survive.
    fn remove(&mut self, secret_id: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool>;

    /// Remove every record `queries` addresses, in one call.
    ///
    /// The same addressing as [`remove`](DeRecChannelStore::remove), applied
    /// to each entry: a [`ChannelQuery::Replica`] removes that member only.
    /// Idempotent: an entry that names no record is skipped, not an error.
    /// The library calls it when it removes several records at once, so a
    /// backend that can delete them in one statement or transaction should.
    fn remove_many(
        &mut self,
        secret_id: u64,
        queries: &[ChannelQuery],
    ) -> ChannelStoreFuture<'_, ()>;

    /// The helper channels stored under `secret_id` that `filter` selects.
    ///
    /// [`HelperFilter`] addresses records by [`HelperChannel::channel_id`],
    /// and its `role` field is the **peer's**
    /// [`HelperChannel::peer_role`]. A [`Default`] filter selects every
    /// channel.
    ///
    /// **Returning everything under `secret_id` and ignoring the filter is
    /// correct.** The library re-applies it to whatever you return and drops
    /// what it excludes, so a superset is trimmed before anything acts on it.
    ///
    /// Pushing the filter into your query is an optimization: it saves
    /// transferring rows the caller discards, and costs you re-expressing
    /// these semantics in a query language. Get that wrong in the
    /// *under*-returning direction and nothing detects it — the protocol
    /// simply fails to act. Verify a pushdown against
    /// `library/tests/fixtures/channel_filter.json`, and see
    /// [`ChannelFilter`](crate::models::ChannelFilter) for why the
    /// two directions are not symmetric.
    fn helpers(
        &self,
        secret_id: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>>;

    /// The replica-group members under `secret_id` that `filter` selects,
    /// **including this device's own row** unless the filter excludes it.
    ///
    /// [`ReplicaFilter`] addresses records by [`ReplicaMember::replica_id`],
    /// and its `role` field is [`ReplicaMember::role`]. A [`Default`] filter
    /// selects every member.
    ///
    /// **Returning everything under `secret_id` and ignoring the filter is
    /// correct.** The library re-applies it to whatever you return and drops
    /// what it excludes, so a superset is trimmed before anything acts on it.
    ///
    /// Pushing the filter into your query is an optimization: it saves
    /// transferring rows the caller discards, and costs you re-expressing
    /// these semantics in a query language. Get that wrong in the
    /// *under*-returning direction and nothing detects it — the protocol
    /// simply fails to act. Verify a pushdown against
    /// `library/tests/fixtures/channel_filter.json`, and see
    /// [`ChannelFilter`](crate::models::ChannelFilter) for why the
    /// two directions are not symmetric.
    ///
    /// # Order selects the successor when the source leaves
    ///
    /// The returned order is otherwise insignificant, with one exception that
    /// makes it worth defining deliberately.
    ///
    /// A replica group has exactly one member holding
    /// [`ReplicaRole::Source`](crate::models::ReplicaRole::Source). When that member is
    /// removed, a successor must be chosen, and the protocol takes **the first
    /// element returned** for a filter that already excludes the departing
    /// member and admits only members not themselves leaving. Implementing
    /// `replicas` is therefore how an application
    /// chooses its own succession policy — order by an `added_at` column, by a
    /// user-chosen preference, by whatever a backend says — without the
    /// protocol having to model one.
    ///
    /// The choice is read **once**, on the single device that runs the removal,
    /// and is then published in the roster as
    /// [`ReplicaInfo::role`](crate::models::ReplicaInfo::role). Every other member reads
    /// the result rather than repeating the decision, so implementations on
    /// different devices need not — and generally will not — agree on order.
    /// Nothing else in the protocol consults it.
    ///
    /// An implementation that returns an arbitrary order is **correct**; it
    /// simply delegates the choice to whatever its storage happens to yield.
    /// Note that this is the default for the usual backings: `HashMap`
    /// iteration is unspecified and varies between runs, and so is a SQL
    /// `SELECT` with no `ORDER BY`. Add an explicit ordering to make the
    /// succession predictable.
    ///
    /// A source that is the group's only member leaves no successor, and the
    /// group dissolves with it.
    fn replicas(
        &self,
        secret_id: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>>;

    /// Link two channels as belonging to the same Owner identity.
    ///
    /// # Scope: the owner ↔ helper pair only
    ///
    /// The graph exists for one situation. An owner that lost its state
    /// re-pairs with a helper on a *fresh* channel, and the helper must still
    /// find the shares it stored under the old one. Linking the two lets
    /// [`Self::linked_channels`] reach them.
    ///
    /// **The library never writes links.** It is the helper-side application
    /// that recognises a returning owner — an out-of-band judgement the
    /// protocol cannot make — and records the link. The library only reads
    /// the graph, in three places, all helper-side responders: answering
    /// `GetSecretIdsVersions`, answering `GetShare`, and checking a linked
    /// unpair, which may only name a channel linked to the one it arrives
    /// on. A store may drop a channel's links when the channel is removed;
    /// a retried linked unpair of a channel already dropped is still
    /// answered.
    ///
    /// **Replica groups do not use it.** Members share one `channel_id` and
    /// are identified by [`ReplicaId`](crate::models::ReplicaId), so there is nothing to link: a member
    /// that changes channel during an admission handover keeps its row, and a
    /// catch-up resolves peers through the roster. The replica paths never
    /// consult this graph, and wiring them into it would conflate two
    /// unrelated notions of "the same peer".
    ///
    /// # Linking is expected to be one-to-one
    ///
    /// Linking rests on one assumption: **a helper holds at most one share
    /// per owner for a given `secret_id` and version.** Each new channel is
    /// therefore linked to the single old channel it replaces.
    ///
    /// The two readers depend on it. Answering `GetShare`, the helper loads
    /// the requested version across the whole linked set and answers with
    /// **one** share: the first whose `secret_id` matches, in the order
    /// [`DeRecShareStore::load_many`](super::DeRecShareStore::load_many) returns. The library imposes no order,
    /// so the share store implementation decides which share is served.
    /// Answering `GetSecretIdsVersions`, it reports each `(secret_id,
    /// version)` found across the linked set once. The library does not
    /// check the assumption; [`Self::linked_channels`] returns whatever
    /// graph the store holds.
    ///
    /// # Discouraged: one guardian acting as several helpers
    ///
    /// The protocol expects each share to go to a **different** helper:
    /// threshold security depends on a single compromised helper yielding
    /// at most one share. A single guardian acting as several helpers for
    /// the same owner is against the protocol's recommendation, since one
    /// compromise yields several shares. The library does not prevent it,
    /// but it breaks the assumption above, and resolving that is the
    /// application's responsibility.
    ///
    /// If several channels holding shares for the same owner are linked to
    /// one recovery channel, the helper still answers with one share. When
    /// every recovery channel is answered from the same share, the owner
    /// receives it more than once — reconstruction counts it once — and can
    /// fall below the threshold. An application that runs such a helper
    /// keeps each recovery channel resolving to a distinct share: either
    /// links stay one-to-one, or its share store's `load_many` returns, for
    /// each requesting channel, the share intended for it first, in a
    /// deterministic order.
    fn link_channel(
        &mut self,
        secret_id: u64,
        a: ChannelId,
        b: ChannelId,
    ) -> ChannelStoreFuture<'_, ()>;

    /// Every channel linked to `channel_id`, **including itself**.
    ///
    /// Read only on the helper side, to reach shares stored under a channel
    /// the owner has since replaced. See [`Self::link_channel`] for scope,
    /// and for why links are expected to be one-to-one: the helper answers
    /// a `GetShare` with a single share from this set.
    fn linked_channels(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ChannelStoreFuture<'_, Vec<ChannelId>>;
}

impl<T: DeRecChannelStore + ?Sized> DeRecChannelStore for Box<T> {
    fn load(
        &self,
        secret_id: u64,
        query: ChannelQuery,
    ) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        (**self).load(secret_id, query)
    }
    fn save(&mut self, secret_id: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        (**self).save(secret_id, record)
    }
    fn save_many(
        &mut self,
        secret_id: u64,
        records: Vec<ChannelRecord>,
    ) -> ChannelStoreFuture<'_, ()> {
        (**self).save_many(secret_id, records)
    }
    fn remove(&mut self, secret_id: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        (**self).remove(secret_id, query)
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        queries: &[ChannelQuery],
    ) -> ChannelStoreFuture<'_, ()> {
        (**self).remove_many(secret_id, queries)
    }
    fn helpers(
        &self,
        secret_id: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        (**self).helpers(secret_id, filter)
    }
    fn replicas(
        &self,
        secret_id: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        (**self).replicas(secret_id, filter)
    }
    fn link_channel(
        &mut self,
        secret_id: u64,
        a: ChannelId,
        b: ChannelId,
    ) -> ChannelStoreFuture<'_, ()> {
        (**self).link_channel(secret_id, a, b)
    }
    fn linked_channels(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        (**self).linked_channels(secret_id, channel_id)
    }
}

impl<T: DeRecChannelStore + ?Sized> DeRecChannelStore for &mut T {
    fn load(
        &self,
        secret_id: u64,
        query: ChannelQuery,
    ) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        (**self).load(secret_id, query)
    }
    fn save(&mut self, secret_id: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        (**self).save(secret_id, record)
    }
    fn save_many(
        &mut self,
        secret_id: u64,
        records: Vec<ChannelRecord>,
    ) -> ChannelStoreFuture<'_, ()> {
        (**self).save_many(secret_id, records)
    }
    fn remove(&mut self, secret_id: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        (**self).remove(secret_id, query)
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        queries: &[ChannelQuery],
    ) -> ChannelStoreFuture<'_, ()> {
        (**self).remove_many(secret_id, queries)
    }
    fn helpers(
        &self,
        secret_id: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        (**self).helpers(secret_id, filter)
    }
    fn replicas(
        &self,
        secret_id: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        (**self).replicas(secret_id, filter)
    }
    fn link_channel(
        &mut self,
        secret_id: u64,
        a: ChannelId,
        b: ChannelId,
    ) -> ChannelStoreFuture<'_, ()> {
        (**self).link_channel(secret_id, a, b)
    }
    fn linked_channels(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        (**self).linked_channels(secret_id, channel_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ChannelStatus, ReplicaId, ReplicaRole};
    use crate::traits::test_support::{Fake, calls, now, ready, through_a_borrow};
    use derec_proto::{Protocol, SenderKind, TransportProtocol};
    use std::collections::HashMap;

    fn endpoint() -> TransportProtocol {
        TransportProtocol {
            uri: "https://peer.example".to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    fn helper() -> ChannelRecord {
        ChannelRecord::Helper(HelperChannel {
            channel_id: ChannelId(7),
            transports: endpoint().into(),
            communication_info: HashMap::new(),
            peer_role: SenderKind::Helper,
            status: ChannelStatus::Paired,
            created_at: 0,
            weight: 1,
        })
    }

    impl DeRecChannelStore for Fake {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            self.record("load");
            ready(Some(helper()))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            self.record("save");
            ready(())
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            self.record("save_many");
            ready(())
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            self.record("remove");
            ready(true)
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            self.record("remove_many");
            ready(())
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            self.record("helpers");
            ready(Vec::new())
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            self.record("replicas");
            ready(vec![ReplicaMember {
                channel_id: ChannelId(9),
                replica_id: ReplicaId::new(3).expect("non-zero replica id"),
                transports: endpoint().into(),
                communication_info: HashMap::new(),
                role: ReplicaRole::Source,
                status: ChannelStatus::Paired,
                created_at: 0,
                handover_channel: None,
            }])
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            self.record("link_channel");
            ready(())
        }
        fn linked_channels(&self, _: u64, _: ChannelId) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            self.record("linked_channels");
            ready(vec![ChannelId(8)])
        }
    }

    const CHANNEL: ChannelId = ChannelId(7);

    fn channel_store(store: &mut impl DeRecChannelStore) {
        let query = ChannelQuery::Helper {
            channel_id: CHANNEL,
        };
        assert!(now(store.load(1, query)).unwrap().is_some());
        now(store.save(1, helper())).unwrap();
        now(store.save_many(1, vec![helper()])).unwrap();
        assert!(now(store.remove(1, query)).unwrap());
        now(store.remove_many(1, &[query])).unwrap();
        assert!(
            now(store.helpers(1, HelperFilter::default()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            now(store.replicas(1, ReplicaFilter::default()))
                .unwrap()
                .len(),
            1
        );
        now(store.link_channel(1, CHANNEL, ChannelId(8))).unwrap();
        assert_eq!(
            now(store.linked_channels(1, CHANNEL)).unwrap(),
            vec![ChannelId(8)]
        );
    }

    const CHANNEL_STORE: &[&str] = &[
        "load",
        "save",
        "save_many",
        "remove",
        "remove_many",
        "helpers",
        "replicas",
        "link_channel",
        "linked_channels",
    ];

    #[test]
    fn a_box_forwards_every_method() {
        assert_eq!(calls(Box::new, channel_store), CHANNEL_STORE);
    }

    #[test]
    fn a_type_erased_box_forwards_every_method() {
        let erase = |fake: Fake| -> Box<dyn DeRecChannelStore> { Box::new(fake) };
        assert_eq!(calls(erase, channel_store), CHANNEL_STORE);
    }

    #[test]
    fn a_borrow_forwards_every_method() {
        assert_eq!(through_a_borrow(|s| channel_store(s)), CHANNEL_STORE);
    }
}
