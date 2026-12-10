// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::{BTreeSet, HashMap, HashSet};

use derec_proto::{GetShareResponseMessage, VerifyShareRequestMessage};
use derec_types::models::{
    ChannelId, CollectedShare, ReplicaId, SharingRoundState, StateItem, StateItemRecord, StateKey,
    StateKind, StateStoreError,
};
use derec_types::traits::DeRecStateStore;

use super::PgStateStore;
use crate::test_support::{drop_schema, fresh_stores, test_stores};

const SECRET: u64 = 11;

fn verification(channel: u64) -> StateItem {
    StateItem::PendingVerification {
        channel_id: ChannelId(channel),
        request: VerifyShareRequestMessage {
            secret_id: SECRET,
            version: 2,
            nonce: channel,
            ..Default::default()
        },
    }
}

fn recovery(secret_id: u64, version: u32) -> StateItem {
    StateItem::PendingRecovery {
        secret_id,
        version,
        shares: vec![CollectedShare {
            channel_id: ChannelId(1),
            response: GetShareResponseMessage::default(),
        }],
        pending: HashSet::from([ChannelId(2)]),
        started_at: 100,
    }
}

fn unpair(channel: u64) -> StateItem {
    StateItem::PendingUnpair {
        channel_id: ChannelId(channel),
        started_at: 200,
        drop_on_rejection: true,
    }
}

fn round_state(version: u32) -> SharingRoundState {
    SharingRoundState {
        version,
        pending: HashSet::from([ChannelId(1)]),
        confirmed: HashSet::from([ChannelId(2)]),
        failed: HashSet::new(),
        pending_replicas: HashSet::from([ReplicaId::new(u64::MAX).expect("non-zero replica id")]),
        synced_replicas: HashSet::new(),
        behind_replicas: HashSet::new(),
        started_at: 300,
        keep_version: Some(version.saturating_sub(1)),
        threshold: Some(3),
        threshold_met: None,
    }
}

/// A round that closed, keeping only its outcome.
fn closed_round(version: u32, threshold_met: bool) -> StateItem {
    StateItem::SharingRound(Box::new(SharingRoundState {
        threshold_met: Some(threshold_met),
        ..round_state(version)
    }))
}

fn round(version: u32) -> StateItem {
    StateItem::SharingRound(Box::new(round_state(version)))
}

fn discovery() -> StateItem {
    StateItem::PendingReplicaDiscovery {
        local_version: 4,
        pending: HashSet::from([ReplicaId::new(5).expect("non-zero replica id")]),
        reported: HashMap::from([(ReplicaId::new(6).expect("non-zero replica id"), 7)]),
        started_at: 400,
    }
}

/// `item` in its stored projection, for comparing items, which have no
/// `PartialEq`. Every set above holds at most one element, so the
/// projection's order is fixed.
fn record(item: &StateItem) -> serde_json::Value {
    serde_json::to_value(StateItemRecord::from(item)).expect("a record serializes")
}

fn records(items: &[StateItem]) -> BTreeSet<String> {
    items.iter().map(|i| record(i).to_string()).collect()
}

async fn loaded(store: &PgStateStore, key: StateKey) -> Option<serde_json::Value> {
    store
        .load(SECRET, key)
        .await
        .expect("load")
        .map(|item| record(&item))
}

#[tokio::test]
async fn save_then_load_each_state_kind() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    let items = [
        verification(1),
        recovery(u64::MAX, u32::MAX),
        unpair(1),
        round(u32::MAX),
        closed_round(7, true),
        closed_round(8, false),
        discovery(),
    ];
    for item in &items {
        store.save(SECRET, item.clone()).await.expect("save");
    }
    for item in &items {
        assert_eq!(
            loaded(&store, item.key()).await,
            Some(record(item)),
            "{:?} round-trips",
            item.kind()
        );
    }

    // Both channel-keyed kinds on channel 1 hold their own row.
    assert!(
        loaded(
            &store,
            StateKey::PendingVerification {
                channel_id: ChannelId(1)
            }
        )
        .await
        .is_some()
    );
    assert!(
        loaded(
            &store,
            StateKey::PendingUnpair {
                channel_id: ChannelId(1)
            }
        )
        .await
        .is_some()
    );

    let replacement = StateItem::PendingUnpair {
        channel_id: ChannelId(1),
        started_at: 999,
        drop_on_rejection: false,
    };
    store
        .save(SECRET, replacement.clone())
        .await
        .expect("save over the same key");
    assert_eq!(
        loaded(&store, replacement.key()).await,
        Some(record(&replacement)),
        "save replaces in full"
    );

    assert_eq!(
        loaded(&store, StateKey::SharingRound { version: 1 }).await,
        None
    );
    assert!(
        store
            .load(SECRET + 1, StateKey::PendingReplicaDiscovery)
            .await
            .expect("load another partition")
            .is_none()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_many() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    store.save(SECRET, round(1)).await.expect("save");
    let replacement = StateItem::SharingRound(Box::new(SharingRoundState {
        started_at: 1,
        ..round_state(1)
    }));
    let batch = vec![replacement.clone(), round(2), verification(3)];
    store
        .save_many(SECRET, batch.clone())
        .await
        .expect("save_many");
    store
        .save_many(SECRET, Vec::new())
        .await
        .expect("empty save_many");

    for item in &batch {
        assert_eq!(loaded(&store, item.key()).await, Some(record(item)));
    }

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_many_is_atomic() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    // The second item of the batch now fails to insert.
    sqlx::query(&format!(
        "ALTER TABLE \"{}\".\"protocol_state\" ADD CONSTRAINT verifications_only CHECK (kind = 0)",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("add the constraint");

    let batch = store
        .save_many(SECRET, vec![verification(1), unpair(1)])
        .await;
    assert!(
        matches!(batch, Err(StateStoreError::Backend(_))),
        "got {batch:?}"
    );
    assert_eq!(
        loaded(&store, verification(1).key()).await,
        None,
        "the first insert was rolled back"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_returns_whether_a_row_went() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    store.save(SECRET, unpair(1)).await.expect("save");
    store.save(SECRET, verification(1)).await.expect("save");

    assert!(store.remove(SECRET, unpair(1).key()).await.expect("remove"));
    assert!(
        !store
            .remove(SECRET, unpair(1).key())
            .await
            .expect("remove again"),
        "nothing left to remove"
    );
    assert!(
        !store
            .remove(SECRET + 1, verification(1).key())
            .await
            .expect("remove under another partition")
    );
    assert_eq!(loaded(&store, unpair(1).key()).await, None);
    assert_eq!(
        loaded(&store, verification(1).key()).await,
        Some(record(&verification(1))),
        "the other kind on the same channel stays"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_many() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                verification(1),
                verification(2),
                recovery(5, 1),
                recovery(5, 2),
                round(3),
                discovery(),
            ],
        )
        .await
        .expect("save_many");
    store
        .save(SECRET + 1, verification(1))
        .await
        .expect("save under another partition");

    store
        .remove_many(
            SECRET,
            &[
                verification(1).key(),
                recovery(5, 1).key(),
                StateKey::PendingReplicaDiscovery,
                StateKey::SharingRound { version: 99 },
            ],
        )
        .await
        .expect("remove_many");
    store
        .remove_many(SECRET, &[])
        .await
        .expect("empty remove_many");

    assert_eq!(loaded(&store, verification(1).key()).await, None);
    assert_eq!(loaded(&store, recovery(5, 1).key()).await, None);
    assert_eq!(
        loaded(&store, StateKey::PendingReplicaDiscovery).await,
        None
    );
    assert!(loaded(&store, verification(2).key()).await.is_some());
    assert!(loaded(&store, recovery(5, 2).key()).await.is_some());
    assert!(loaded(&store, round(3).key()).await.is_some());
    assert!(
        store
            .load(SECRET + 1, verification(1).key())
            .await
            .expect("load another partition")
            .is_some()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn load_all_by_kind() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                unpair(1),
                unpair(1u64 << 63),
                verification(1),
                round(1),
                round(2),
            ],
        )
        .await
        .expect("save_many");
    store
        .save(SECRET + 1, unpair(3))
        .await
        .expect("save under another partition");

    let unpairs = store
        .load_all(SECRET, StateKind::PendingUnpair)
        .await
        .expect("load_all");
    assert_eq!(records(&unpairs), records(&[unpair(1), unpair(1u64 << 63)]));

    let rounds = store
        .load_all(SECRET, StateKind::SharingRound)
        .await
        .expect("load_all");
    assert_eq!(records(&rounds), records(&[round(1), round(2)]));

    assert!(
        store
            .load_all(SECRET, StateKind::PendingRecovery)
            .await
            .expect("load_all empty kind")
            .is_empty()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn corrupt_row_is_a_backend_error() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgStateStore::new(stores.clone());

    store.save(SECRET, unpair(1)).await.expect("save");
    sqlx::query(&format!(
        "UPDATE \"{}\".\"protocol_state\" SET data = 'not json'::bytea",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("corrupt the row");

    let one = store.load(SECRET, unpair(1).key()).await;
    assert!(
        matches!(one, Err(StateStoreError::Backend(_))),
        "got {one:?}"
    );
    let all = store.load_all(SECRET, StateKind::PendingUnpair).await;
    assert!(
        matches!(all, Err(StateStoreError::Backend(_))),
        "got {all:?}"
    );

    // Valid JSON that is not a valid record fails the same way.
    sqlx::query(&format!(
        "UPDATE \"{}\".\"protocol_state\" SET data = '{{\"kind\":2}}'::bytea",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("corrupt the row");
    let one = store.load(SECRET, unpair(1).key()).await;
    assert!(
        matches!(one, Err(StateStoreError::Backend(_))),
        "got {one:?}"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn unmigrated_schema_is_a_backend_error() {
    let Some(stores) = fresh_stores().await else {
        return;
    };
    let store = PgStateStore::new(stores.clone());

    let loaded = store.load(SECRET, StateKey::PendingReplicaDiscovery).await;
    assert!(
        matches!(loaded, Err(StateStoreError::Backend(_))),
        "got {loaded:?}"
    );

    drop_schema(&stores).await;
}
