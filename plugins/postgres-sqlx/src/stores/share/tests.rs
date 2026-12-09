// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::{BTreeSet, HashSet};

use derec_types::models::{ChannelId, Share, ShareStoreError};
use derec_types::traits::DeRecShareStore;

use super::PgShareStore;
use crate::test_support::{drop_schema, fresh_stores, test_stores};

const SECRET: u64 = 11;
const CHANNEL: ChannelId = ChannelId(7);

fn share(version: u32) -> Share {
    Share {
        secret_id: SECRET,
        version,
        bytes: vec![version as u8, 0xaa],
        subshares: None,
        threshold: None,
    }
}

fn versions(shares: &[Share]) -> BTreeSet<u32> {
    shares.iter().map(|s| s.version).collect()
}

async fn stored_versions(store: &PgShareStore, channel_id: ChannelId) -> BTreeSet<u32> {
    versions(&store.load(SECRET, channel_id, &[]).await.expect("load"))
}

#[tokio::test]
async fn save_then_load_versions() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    for version in [1, 2, 3] {
        store
            .save(SECRET, CHANNEL, share(version))
            .await
            .expect("save");
    }

    assert_eq!(
        stored_versions(&store, CHANNEL).await,
        BTreeSet::from([1, 2, 3])
    );
    let picked = store
        .load(SECRET, CHANNEL, &[1, 3, 9])
        .await
        .expect("load versions");
    assert_eq!(versions(&picked), BTreeSet::from([1, 3]));
    let first = picked.iter().find(|s| s.version == 1).expect("v1");
    assert_eq!(first.bytes, vec![1, 0xaa]);
    assert_eq!(first.secret_id, SECRET);

    // The partition key and `share.secret_id` are independent.
    let foreign = Share {
        secret_id: 99,
        ..share(4)
    };
    store
        .save(SECRET, CHANNEL, foreign)
        .await
        .expect("save foreign");
    let loaded = store.load(SECRET, CHANNEL, &[4]).await.expect("load");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].secret_id, 99);
    assert!(
        store
            .load(99, CHANNEL, &[])
            .await
            .expect("load other partition")
            .is_empty()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_existing_version_overwrites() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    store.save(SECRET, CHANNEL, share(1)).await.expect("save");
    let replacement = Share {
        bytes: vec![0xbb, 0xcc],
        subshares: Some(2),
        threshold: Some(3),
        ..share(1)
    };
    store
        .save(SECRET, CHANNEL, replacement)
        .await
        .expect("save over the same slot");

    let loaded = store.load(SECRET, CHANNEL, &[]).await.expect("load");
    assert_eq!(loaded.len(), 1, "still one row");
    assert_eq!(loaded[0].bytes, vec![0xbb, 0xcc]);
    assert_eq!(loaded[0].subshares, Some(2));
    assert_eq!(loaded[0].threshold, Some(3));

    store
        .save_many(SECRET, vec![(CHANNEL, share(1))])
        .await
        .expect("save_many over the same slot");
    let loaded = store.load(SECRET, CHANNEL, &[]).await.expect("load");
    assert_eq!(loaded.len(), 1, "still one row");
    assert_eq!(loaded[0].bytes, vec![1, 0xaa]);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_many_is_atomic() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    // The second share of the batch now fails to insert.
    sqlx::query(&format!(
        "ALTER TABLE \"{}\".\"shares\" ADD CONSTRAINT below_two CHECK (version < 2)",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("add the constraint");

    let batch = store
        .save_many(SECRET, vec![(CHANNEL, share(1)), (CHANNEL, share(2))])
        .await;
    assert!(
        matches!(batch, Err(ShareStoreError::Backend(_))),
        "got {batch:?}"
    );
    assert!(
        stored_versions(&store, CHANNEL).await.is_empty(),
        "the first insert was rolled back"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn load_many_and_load_all() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                (ChannelId(1), share(1)),
                (ChannelId(1), share(2)),
                (ChannelId(2), share(1)),
                (ChannelId(3), share(2)),
            ],
        )
        .await
        .expect("save_many");
    store
        .save_many(SECRET, Vec::new())
        .await
        .expect("empty save_many");

    let all: HashSet<(u64, u32)> = store
        .load_many(SECRET, &[ChannelId(1), ChannelId(2)], &[])
        .await
        .expect("load_many")
        .into_iter()
        .map(|(c, s)| (c.0, s.version))
        .collect();
    assert_eq!(all, HashSet::from([(1, 1), (1, 2), (2, 1)]));

    let v2: HashSet<(u64, u32)> = store
        .load_many(SECRET, &[ChannelId(1), ChannelId(2), ChannelId(3)], &[2])
        .await
        .expect("load_many v2")
        .into_iter()
        .map(|(c, s)| (c.0, s.version))
        .collect();
    assert_eq!(v2, HashSet::from([(1, 2), (3, 2)]));

    assert!(
        store
            .load_many(SECRET, &[], &[])
            .await
            .expect("load_many none")
            .is_empty()
    );

    let loaded = store
        .load_all(SECRET, &[ChannelId(1), ChannelId(3)])
        .await
        .expect("load_all");
    assert_eq!(loaded.len(), 3);
    assert!(
        store
            .load_all(SECRET, &[])
            .await
            .expect("load_all none")
            .is_empty()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn latest_version() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    assert_eq!(store.latest_version(SECRET).await.expect("empty"), None);
    store
        .save_many(
            SECRET,
            vec![
                (ChannelId(1), share(3)),
                (ChannelId(2), share(5)),
                (ChannelId(1), share(4)),
            ],
        )
        .await
        .expect("save_many");
    store
        .save(SECRET + 1, ChannelId(1), share(9))
        .await
        .expect("save under another partition");

    assert_eq!(store.latest_version(SECRET).await.expect("latest"), Some(5));

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_versions_and_remove_versions_many() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    let mut entries = Vec::new();
    for channel in [1, 2, 3] {
        for version in [1, 2, 3] {
            entries.push((ChannelId(channel), share(version)));
        }
    }
    store.save_many(SECRET, entries).await.expect("save_many");
    store
        .save(SECRET + 1, ChannelId(1), share(1))
        .await
        .expect("save under another partition");

    store
        .remove_versions(SECRET, ChannelId(1), &[1, 2, 9])
        .await
        .expect("remove_versions");
    store
        .remove_versions(SECRET, ChannelId(1), &[])
        .await
        .expect("empty remove_versions");
    assert_eq!(
        stored_versions(&store, ChannelId(1)).await,
        BTreeSet::from([3])
    );

    store
        .remove_versions_many(
            SECRET,
            &[(ChannelId(2), vec![1, 3]), (ChannelId(3), vec![2])],
        )
        .await
        .expect("remove_versions_many");
    store
        .remove_versions_many(SECRET, &[])
        .await
        .expect("empty remove_versions_many");
    assert_eq!(
        stored_versions(&store, ChannelId(2)).await,
        BTreeSet::from([2])
    );
    assert_eq!(
        stored_versions(&store, ChannelId(3)).await,
        BTreeSet::from([1, 3])
    );
    assert_eq!(
        store
            .load(SECRET + 1, ChannelId(1), &[])
            .await
            .expect("other partition")
            .len(),
        1
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_channel() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                (ChannelId(1), share(1)),
                (ChannelId(1), share(2)),
                (ChannelId(2), share(1)),
            ],
        )
        .await
        .expect("save_many");

    store
        .remove_channel(SECRET, ChannelId(1))
        .await
        .expect("remove_channel");
    store
        .remove_channel(SECRET, ChannelId(1))
        .await
        .expect("remove_channel is idempotent");

    assert!(stored_versions(&store, ChannelId(1)).await.is_empty());
    assert_eq!(
        stored_versions(&store, ChannelId(2)).await,
        BTreeSet::from([1])
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn keep_version_returns_kept_version() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let store = PgShareStore::new(stores.clone());

    assert_eq!(store.keep_version(SECRET, 5).await.expect("keep"), 4);
    assert_eq!(store.keep_version(SECRET, 1).await.expect("keep"), 0);
    assert_eq!(store.keep_version(SECRET, 0).await.expect("keep"), 0);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn record_verification() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    store.save(SECRET, CHANNEL, share(1)).await.expect("save");
    store
        .record_verification(SECRET, CHANNEL, 1)
        .await
        .expect("every verification is accepted");

    drop_schema(&stores).await;
}

#[tokio::test]
async fn subshares_and_threshold_roundtrip() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    let owner_side = Share {
        subshares: Some(3),
        threshold: Some(u32::MAX),
        ..share(1)
    };
    store
        .save_many(SECRET, vec![(CHANNEL, owner_side), (CHANNEL, share(2))])
        .await
        .expect("save_many");

    let loaded = store.load(SECRET, CHANNEL, &[]).await.expect("load");
    let v1 = loaded.iter().find(|s| s.version == 1).expect("v1");
    assert_eq!(v1.subshares, Some(3));
    assert_eq!(v1.threshold, Some(u32::MAX));
    let v2 = loaded.iter().find(|s| s.version == 2).expect("v2");
    assert_eq!(v2.subshares, None);
    assert_eq!(v2.threshold, None);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn high_bit_ids_roundtrip() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());
    let partition = u64::MAX;
    let channel = ChannelId(1u64 << 63);
    let high = Share {
        secret_id: u64::MAX - 1,
        version: u32::MAX,
        bytes: vec![1],
        subshares: None,
        threshold: None,
    };

    store.save(partition, channel, high).await.expect("save");

    let loaded = store
        .load(partition, channel, &[u32::MAX])
        .await
        .expect("load");
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].secret_id, u64::MAX - 1);
    assert_eq!(loaded[0].version, u32::MAX);

    let many = store
        .load_many(partition, &[channel], &[])
        .await
        .expect("load_many");
    assert_eq!(many.len(), 1);
    assert_eq!(many[0].0, channel);
    assert_eq!(
        store.latest_version(partition).await.expect("latest"),
        Some(u32::MAX)
    );

    store
        .remove_versions_many(partition, &[(channel, vec![u32::MAX])])
        .await
        .expect("remove_versions_many");
    assert!(
        store
            .load(partition, channel, &[])
            .await
            .expect("load")
            .is_empty()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn corrupt_row_is_a_backend_error() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgShareStore::new(stores.clone());

    store.save(SECRET, CHANNEL, share(1)).await.expect("save");
    sqlx::query(&format!(
        "UPDATE \"{}\".\"shares\" SET subshares = -1",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("corrupt the row");

    let loaded = store.load(SECRET, CHANNEL, &[]).await;
    assert!(
        matches!(loaded, Err(ShareStoreError::Backend(_))),
        "got {loaded:?}"
    );
    let many = store.load_many(SECRET, &[CHANNEL], &[]).await;
    assert!(
        matches!(many, Err(ShareStoreError::Backend(_))),
        "got {many:?}"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn unmigrated_schema_is_a_backend_error() {
    let Some(stores) = fresh_stores().await else {
        return;
    };
    let store = PgShareStore::new(stores.clone());

    let loaded = store.load(SECRET, CHANNEL, &[]).await;
    assert!(
        matches!(loaded, Err(ShareStoreError::Backend(_))),
        "got {loaded:?}"
    );

    drop_schema(&stores).await;
}
