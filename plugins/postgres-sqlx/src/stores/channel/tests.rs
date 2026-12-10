// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::{HashMap, HashSet};
use std::error::Error;

use derec_proto::{Protocol, SenderKind, TransportProtocol};
use derec_types::models::{
    ChannelId, ChannelQuery, ChannelRecord, ChannelStatus, ChannelStoreError, HelperChannel,
    HelperFilter, ReplicaFilter, ReplicaId, ReplicaMember, ReplicaRole, Transports,
};
use derec_types::traits::DeRecChannelStore;

use super::PgChannelStore;
use crate::PostgresStores;
use crate::test_support::{drop_schema, fresh_stores, test_stores};

const SECRET: u64 = 11;

fn endpoint() -> Transports {
    TransportProtocol {
        uri: "https://peer.example".to_owned(),
        protocol: Protocol::Https as i32,
    }
    .into()
}

fn helper(channel_id: u64, status: ChannelStatus, peer_role: SenderKind) -> HelperChannel {
    HelperChannel {
        channel_id: ChannelId(channel_id),
        transports: endpoint(),
        communication_info: HashMap::new(),
        peer_role,
        status,
        created_at: 1_700_000_000,
        weight: 1,
    }
}

fn member(replica_id: u64, status: ChannelStatus, role: ReplicaRole) -> ReplicaMember {
    ReplicaMember {
        channel_id: ChannelId(500),
        replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
        transports: endpoint(),
        communication_info: HashMap::new(),
        role,
        status,
        created_at: 1_700_000_000,
        handover_channel: None,
    }
}

fn helper_query(channel_id: u64) -> ChannelQuery {
    ChannelQuery::Helper {
        channel_id: ChannelId(channel_id),
    }
}

fn replica_query(replica_id: u64) -> ChannelQuery {
    ChannelQuery::Replica {
        channel_id: ChannelId(500),
        replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
    }
}

fn helper_ids(helpers: &[HelperChannel]) -> HashSet<u64> {
    helpers.iter().map(|h| h.channel_id.0).collect()
}

fn replica_ids(members: &[ReplicaMember]) -> Vec<u64> {
    members.iter().map(|m| m.replica_id.get()).collect()
}

/// Every message in `err`'s source chain, outermost first.
fn chain(err: &dyn Error) -> Vec<String> {
    let mut messages = vec![err.to_string()];
    let mut source = err.source();
    while let Some(next) = source {
        messages.push(next.to_string());
        source = next.source();
    }
    messages
}

#[tokio::test]
async fn save_then_load_by_channel() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save(
            SECRET,
            ChannelRecord::Helper(helper(7, ChannelStatus::Paired, SenderKind::Helper)),
        )
        .await
        .expect("save helper");
    store
        .save(
            SECRET,
            ChannelRecord::Replica(member(3, ChannelStatus::Pending, ReplicaRole::Source)),
        )
        .await
        .expect("save member");

    let loaded = store
        .load(SECRET, helper_query(7))
        .await
        .expect("load helper");
    let Some(ChannelRecord::Helper(h)) = loaded else {
        panic!("expected a helper channel, got {loaded:?}");
    };
    assert_eq!(h.channel_id, ChannelId(7));
    assert_eq!(h.status, ChannelStatus::Paired);
    assert_eq!(h.peer_role, SenderKind::Helper);
    assert_eq!(h.transports, endpoint());

    let loaded = store
        .load(SECRET, replica_query(3))
        .await
        .expect("load member");
    let Some(ChannelRecord::Replica(m)) = loaded else {
        panic!("expected a replica member, got {loaded:?}");
    };
    assert_eq!(
        m.replica_id,
        ReplicaId::new(3).expect("non-zero replica id")
    );
    assert_eq!(m.role, ReplicaRole::Source);

    // A save at the same key replaces the record and its projected columns.
    store
        .save(
            SECRET,
            ChannelRecord::Helper(helper(7, ChannelStatus::Unpairing, SenderKind::Helper)),
        )
        .await
        .expect("resave helper");
    let unpairing = store
        .helpers(
            SECRET,
            HelperFilter {
                status: vec![ChannelStatus::Unpairing],
                ..Default::default()
            },
        )
        .await
        .expect("helpers");
    assert_eq!(helper_ids(&unpairing), HashSet::from([7]));

    assert!(
        store
            .load(SECRET, helper_query(8))
            .await
            .expect("load missing")
            .is_none()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_many_then_helpers_filtered_by_status_and_role() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                ChannelRecord::Helper(helper(1, ChannelStatus::Paired, SenderKind::Helper)),
                ChannelRecord::Helper(helper(2, ChannelStatus::Pending, SenderKind::Helper)),
                ChannelRecord::Helper(helper(3, ChannelStatus::Paired, SenderKind::Owner)),
                ChannelRecord::Helper(helper(4, ChannelStatus::Paired, SenderKind::Helper)),
                ChannelRecord::Replica(member(9, ChannelStatus::Paired, ReplicaRole::Source)),
            ],
        )
        .await
        .expect("save_many");

    let all = store
        .helpers(SECRET, HelperFilter::default())
        .await
        .expect("all helpers");
    assert_eq!(helper_ids(&all), HashSet::from([1, 2, 3, 4]));

    let paired_helpers = store
        .helpers(
            SECRET,
            HelperFilter {
                status: vec![ChannelStatus::Paired],
                role: Some(SenderKind::Helper),
                ..Default::default()
            },
        )
        .await
        .expect("paired helpers");
    assert_eq!(helper_ids(&paired_helpers), HashSet::from([1, 4]));

    let narrowed = store
        .helpers(
            SECRET,
            HelperFilter {
                ids: vec![ChannelId(1), ChannelId(2), ChannelId(3)],
                exclude: vec![ChannelId(1)],
                ..Default::default()
            },
        )
        .await
        .expect("narrowed helpers");
    assert_eq!(helper_ids(&narrowed), HashSet::from([2, 3]));

    let members = store
        .replicas(SECRET, ReplicaFilter::default())
        .await
        .expect("members");
    assert_eq!(replica_ids(&members), vec![9]);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn replicas_filtered() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                ChannelRecord::Replica(member(30, ChannelStatus::Paired, ReplicaRole::Destination)),
                ChannelRecord::Replica(member(10, ChannelStatus::Paired, ReplicaRole::Source)),
                ChannelRecord::Replica(member(
                    20,
                    ChannelStatus::Pending,
                    ReplicaRole::Destination,
                )),
                ChannelRecord::Replica(member(40, ChannelStatus::Paired, ReplicaRole::Destination)),
            ],
        )
        .await
        .expect("save_many");

    let all = store
        .replicas(SECRET, ReplicaFilter::default())
        .await
        .expect("all");
    assert_eq!(
        replica_ids(&all),
        vec![10, 20, 30, 40],
        "ordered by replica_id"
    );

    let paired_destinations = store
        .replicas(
            SECRET,
            ReplicaFilter {
                status: vec![ChannelStatus::Paired],
                role: Some(ReplicaRole::Destination),
                ..Default::default()
            },
        )
        .await
        .expect("paired destinations");
    assert_eq!(replica_ids(&paired_destinations), vec![30, 40]);

    let narrowed = store
        .replicas(
            SECRET,
            ReplicaFilter {
                ids: vec![
                    ReplicaId::new(10).expect("non-zero replica id"),
                    ReplicaId::new(20).expect("non-zero replica id"),
                    ReplicaId::new(40).expect("non-zero replica id"),
                ],
                exclude: vec![ReplicaId::new(20).expect("non-zero replica id")],
                ..Default::default()
            },
        )
        .await
        .expect("narrowed");
    assert_eq!(replica_ids(&narrowed), vec![10, 40]);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_returns_whether_a_row_went() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save(
            SECRET,
            ChannelRecord::Helper(helper(7, ChannelStatus::Paired, SenderKind::Helper)),
        )
        .await
        .expect("save helper");
    store
        .save(
            SECRET,
            ChannelRecord::Replica(member(3, ChannelStatus::Paired, ReplicaRole::Source)),
        )
        .await
        .expect("save member");
    store
        .link_channel(SECRET, ChannelId(7), ChannelId(8))
        .await
        .expect("link");

    assert!(store.remove(SECRET, helper_query(7)).await.expect("remove"));
    assert!(!store.remove(SECRET, helper_query(7)).await.expect("again"));
    assert!(
        store
            .remove(SECRET, replica_query(3))
            .await
            .expect("remove")
    );
    assert!(!store.remove(SECRET, replica_query(3)).await.expect("again"));

    // Removing a helper channel drops its links in both directions.
    let linked = store
        .linked_channels(SECRET, ChannelId(8))
        .await
        .expect("linked");
    assert_eq!(linked, vec![ChannelId(8)]);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_many() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                ChannelRecord::Helper(helper(1, ChannelStatus::Paired, SenderKind::Helper)),
                ChannelRecord::Helper(helper(2, ChannelStatus::Paired, SenderKind::Helper)),
                ChannelRecord::Helper(helper(3, ChannelStatus::Paired, SenderKind::Helper)),
                ChannelRecord::Replica(member(10, ChannelStatus::Paired, ReplicaRole::Source)),
                ChannelRecord::Replica(member(20, ChannelStatus::Paired, ReplicaRole::Source)),
            ],
        )
        .await
        .expect("save_many");
    store
        .link_channel(SECRET, ChannelId(1), ChannelId(3))
        .await
        .expect("link");

    store
        .remove_many(
            SECRET,
            &[helper_query(1), helper_query(2), replica_query(10)],
        )
        .await
        .expect("remove_many");

    let helpers = store
        .helpers(SECRET, HelperFilter::default())
        .await
        .expect("helpers");
    assert_eq!(helper_ids(&helpers), HashSet::from([3]));
    let members = store
        .replicas(SECRET, ReplicaFilter::default())
        .await
        .expect("members");
    assert_eq!(replica_ids(&members), vec![20]);
    let linked = store
        .linked_channels(SECRET, ChannelId(3))
        .await
        .expect("linked");
    assert_eq!(linked, vec![ChannelId(3)]);

    store
        .remove_many(SECRET, &[])
        .await
        .expect("empty remove_many");

    drop_schema(&stores).await;
}

#[tokio::test]
async fn link_channel_then_linked_channels_both_directions() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .link_channel(SECRET, ChannelId(1), ChannelId(2))
        .await
        .expect("link 1-2");
    store
        .link_channel(SECRET, ChannelId(3), ChannelId(2))
        .await
        .expect("link 3-2");
    store
        .link_channel(SECRET, ChannelId(1), ChannelId(2))
        .await
        .expect("link is idempotent");
    store
        .link_channel(SECRET, ChannelId(5), ChannelId(5))
        .await
        .expect("self link is a no-op");

    let component = HashSet::from([ChannelId(1), ChannelId(2), ChannelId(3)]);
    for start in [1, 2, 3] {
        let linked: HashSet<ChannelId> = store
            .linked_channels(SECRET, ChannelId(start))
            .await
            .expect("linked")
            .into_iter()
            .collect();
        assert_eq!(linked, component, "component seen from {start}");
    }
    assert_eq!(
        store
            .linked_channels(SECRET, ChannelId(5))
            .await
            .expect("linked"),
        vec![ChannelId(5)]
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn high_bit_ids_roundtrip() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());
    let secret_id = u64::MAX;
    let channel_id = 1u64 << 63;

    store
        .save(
            secret_id,
            ChannelRecord::Helper(helper(
                channel_id,
                ChannelStatus::Paired,
                SenderKind::Helper,
            )),
        )
        .await
        .expect("save");
    store
        .link_channel(secret_id, ChannelId(channel_id), ChannelId(u64::MAX - 1))
        .await
        .expect("link");

    let loaded = store
        .load(secret_id, helper_query(channel_id))
        .await
        .expect("load");
    let Some(ChannelRecord::Helper(h)) = loaded else {
        panic!("expected a helper channel, got {loaded:?}");
    };
    assert_eq!(h.channel_id, ChannelId(channel_id));

    let listed = store
        .helpers(
            secret_id,
            HelperFilter {
                ids: vec![ChannelId(channel_id)],
                ..Default::default()
            },
        )
        .await
        .expect("helpers");
    assert_eq!(helper_ids(&listed), HashSet::from([channel_id]));

    let linked: HashSet<ChannelId> = store
        .linked_channels(secret_id, ChannelId(channel_id))
        .await
        .expect("linked")
        .into_iter()
        .collect();
    assert_eq!(
        linked,
        HashSet::from([ChannelId(channel_id), ChannelId(u64::MAX - 1)])
    );

    let replica_id = 1u64 << 63;
    store
        .save_many(
            secret_id,
            vec![
                ChannelRecord::Replica(member(
                    replica_id,
                    ChannelStatus::Paired,
                    ReplicaRole::Destination,
                )),
                ChannelRecord::Replica(member(5, ChannelStatus::Paired, ReplicaRole::Source)),
            ],
        )
        .await
        .expect("save members");

    let loaded = store
        .load(secret_id, replica_query(replica_id))
        .await
        .expect("load member");
    let Some(ChannelRecord::Replica(m)) = loaded else {
        panic!("expected a replica member, got {loaded:?}");
    };
    assert_eq!(
        m.replica_id,
        ReplicaId::new(replica_id).expect("non-zero replica id")
    );

    let by_id = store
        .replicas(
            secret_id,
            ReplicaFilter {
                ids: vec![ReplicaId::new(replica_id).expect("non-zero replica id")],
                ..Default::default()
            },
        )
        .await
        .expect("replicas by id");
    assert_eq!(replica_ids(&by_id), vec![replica_id]);

    let excluded = store
        .replicas(
            secret_id,
            ReplicaFilter {
                exclude: vec![ReplicaId::new(replica_id).expect("non-zero replica id")],
                ..Default::default()
            },
        )
        .await
        .expect("replicas excluding");
    assert_eq!(replica_ids(&excluded), vec![5]);

    assert!(
        store
            .remove(secret_id, replica_query(replica_id))
            .await
            .expect("remove member")
    );
    assert!(
        store
            .load(secret_id, replica_query(replica_id))
            .await
            .expect("load after remove")
            .is_none()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn secret_ids_are_isolated() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save(
            1,
            ChannelRecord::Helper(helper(7, ChannelStatus::Paired, SenderKind::Helper)),
        )
        .await
        .expect("save under 1");
    store
        .save(
            2,
            ChannelRecord::Helper(helper(7, ChannelStatus::Pending, SenderKind::Owner)),
        )
        .await
        .expect("save under 2");

    let Some(ChannelRecord::Helper(first)) =
        store.load(1, helper_query(7)).await.expect("load under 1")
    else {
        panic!("missing under secret 1");
    };
    let Some(ChannelRecord::Helper(second)) =
        store.load(2, helper_query(7)).await.expect("load under 2")
    else {
        panic!("missing under secret 2");
    };
    assert_eq!(first.status, ChannelStatus::Paired);
    assert_eq!(second.status, ChannelStatus::Pending);

    assert!(store.remove(1, helper_query(7)).await.expect("remove"));
    assert!(
        store
            .load(2, helper_query(7))
            .await
            .expect("load under 2")
            .is_some()
    );
    assert!(
        store
            .helpers(3, HelperFilter::default())
            .await
            .expect("helpers under 3")
            .is_empty()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn corrupt_row_is_a_backend_error() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save(
            SECRET,
            ChannelRecord::Helper(helper(7, ChannelStatus::Paired, SenderKind::Helper)),
        )
        .await
        .expect("save");
    sqlx::query(&format!(
        "UPDATE \"{}\".\"channels\" SET data = '\\xff'::bytea",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("corrupt the row");

    let loaded = store.load(SECRET, helper_query(7)).await;
    assert!(
        matches!(loaded, Err(ChannelStoreError::Backend(_))),
        "got {loaded:?}"
    );
    let listed = store.helpers(SECRET, HelperFilter::default()).await;
    assert!(
        matches!(listed, Err(ChannelStoreError::Backend(_))),
        "got {listed:?}"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn unmigrated_schema_fails_with_run_migrations_hint() {
    let Some(stores) = fresh_stores().await else {
        return;
    };
    let store = PgChannelStore::new(stores.clone());

    let err = store
        .load(SECRET, helper_query(7))
        .await
        .expect_err("an unmigrated schema must fail");
    assert!(matches!(err, ChannelStoreError::Backend(_)), "got {err:?}");
    let messages = chain(&err);
    assert!(
        messages.iter().any(|m| m.contains("run migrations")),
        "no run-migrations hint in {messages:?}"
    );

    drop_schema(&stores).await;
}

/// Runs `sql` against the context's schema, with `{}` standing for it.
async fn alter(stores: &PostgresStores, sql: &str) {
    sqlx::query(&sql.replace("{}", &format!("\"{}\"", stores.schema())))
        .execute(stores.pool())
        .await
        .expect("alter the test schema");
}

#[tokio::test]
async fn remove_helper_is_atomic() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    store
        .save(
            SECRET,
            ChannelRecord::Helper(helper(7, ChannelStatus::Paired, SenderKind::Helper)),
        )
        .await
        .expect("save helper");
    // The link cleanup that follows the channel delete now fails.
    alter(&stores, "DROP TABLE {}.channel_links").await;

    let removed = store.remove(SECRET, helper_query(7)).await;
    assert!(
        matches!(removed, Err(ChannelStoreError::Backend(_))),
        "got {removed:?}"
    );
    assert!(
        store
            .load(SECRET, helper_query(7))
            .await
            .expect("load")
            .is_some(),
        "the channel delete was rolled back"
    );

    let removed = store.remove_many(SECRET, &[helper_query(7)]).await;
    assert!(
        matches!(removed, Err(ChannelStoreError::Backend(_))),
        "got {removed:?}"
    );
    assert!(
        store
            .load(SECRET, helper_query(7))
            .await
            .expect("load")
            .is_some(),
        "the batch delete was rolled back"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn link_channel_is_atomic() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgChannelStore::new(stores.clone());

    // Only the forward direction of the edge 1-2 satisfies this.
    alter(
        &stores,
        "ALTER TABLE {}.channel_links ADD CONSTRAINT forward_only CHECK (a < b)",
    )
    .await;
    let linked = store.link_channel(SECRET, ChannelId(1), ChannelId(2)).await;
    assert!(
        matches!(linked, Err(ChannelStoreError::Backend(_))),
        "got {linked:?}"
    );
    alter(
        &stores,
        "ALTER TABLE {}.channel_links DROP CONSTRAINT forward_only",
    )
    .await;

    assert_eq!(
        store
            .linked_channels(SECRET, ChannelId(1))
            .await
            .expect("linked"),
        vec![ChannelId(1)],
        "the forward row was rolled back"
    );

    drop_schema(&stores).await;
}
