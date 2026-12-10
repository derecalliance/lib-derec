// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_types::models::{ShareStoreError, UserSecret, UserSecrets};
use derec_types::traits::DeRecUserSecretStore;

use super::PgUserSecretStore;
use crate::test_support::{drop_schema, fresh_stores, test_stores};

const SECRET: u64 = 11;

fn entry(name: &str) -> UserSecret {
    UserSecret {
        id: name.as_bytes().to_vec(),
        name: name.to_owned(),
        data: vec![1, 2, 3],
    }
}

fn snapshot(version: u32) -> UserSecrets {
    UserSecrets {
        version,
        secrets: vec![entry("wallet"), entry("notes")],
        description: Some(format!("v{version}")),
        author_replica_id: Some(u64::MAX),
        threshold: Some(3),
    }
}

#[tokio::test]
async fn save_latest_then_load_latest() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgUserSecretStore::new(stores.clone());

    store
        .save_latest(SECRET, snapshot(2))
        .await
        .expect("save_latest");
    let loaded = store.load_latest(SECRET).await.expect("load_latest");
    assert_eq!(loaded, Some(snapshot(2)));

    let bare = UserSecrets {
        version: u32::MAX,
        secrets: Vec::new(),
        description: None,
        author_replica_id: None,
        threshold: None,
    };
    store
        .save_latest(u64::MAX, bare.clone())
        .await
        .expect("save_latest bare");
    assert_eq!(
        store.load_latest(u64::MAX).await.expect("load_latest bare"),
        Some(bare)
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_latest_replaces() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgUserSecretStore::new(stores.clone());

    store.save_latest(SECRET, snapshot(1)).await.expect("v1");
    let next = UserSecrets {
        secrets: vec![entry("only")],
        description: None,
        author_replica_id: None,
        ..snapshot(2)
    };
    store.save_latest(SECRET, next.clone()).await.expect("v2");

    assert_eq!(
        store.load_latest(SECRET).await.expect("load_latest"),
        Some(next)
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgUserSecretStore::new(stores.clone());

    store.save_latest(SECRET, snapshot(1)).await.expect("save");
    store
        .save_latest(SECRET + 1, snapshot(1))
        .await
        .expect("save other");
    store.remove(SECRET).await.expect("remove");
    store.remove(SECRET).await.expect("remove is idempotent");

    assert_eq!(store.load_latest(SECRET).await.expect("load"), None);
    assert!(
        store
            .load_latest(SECRET + 1)
            .await
            .expect("load other")
            .is_some()
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn load_latest_on_empty_is_none() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let store = PgUserSecretStore::new(stores.clone());

    assert_eq!(store.load_latest(SECRET).await.expect("load"), None);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn corrupt_payload_is_a_backend_error() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgUserSecretStore::new(stores.clone());

    store.save_latest(SECRET, snapshot(1)).await.expect("save");
    sqlx::query(&format!(
        "UPDATE \"{}\".\"user_secrets\" SET payload = '\\xff'::bytea",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("corrupt the row");

    let loaded = store.load_latest(SECRET).await;
    assert!(
        matches!(loaded, Err(ShareStoreError::Backend(_))),
        "got {loaded:?}"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn unmigrated_schema_is_a_backend_error() {
    let Some(stores) = fresh_stores().await else {
        return;
    };
    let store = PgUserSecretStore::new(stores.clone());

    let loaded = store.load_latest(SECRET).await;
    assert!(
        matches!(loaded, Err(ShareStoreError::Backend(_))),
        "got {loaded:?}"
    );

    drop_schema(&stores).await;
}
