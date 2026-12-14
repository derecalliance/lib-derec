// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::BTreeSet;

use derec_proto::ContactMessage;
use derec_types::models::{
    ChannelId, KeyRing, MissingPolicy, PairingKeyMaterial, SecretKind, SecretStoreError,
    SecretValue, SharedKey,
};
use derec_types::traits::DeRecSecretStore;

use super::PgSecretStore;
use crate::codec::secret_kind_tag;
use crate::test_support::{drop_schema, fresh_stores, test_stores};

const SECRET: u64 = 11;
const CHANNEL: ChannelId = ChannelId(7);

fn shared_key(byte: u8) -> SecretValue {
    SecretValue::SharedKey(SharedKey::new([byte; 32]))
}

fn pairing_secret() -> SecretValue {
    SecretValue::PairingSecret(PairingKeyMaterial::from_bytes(vec![1, 2, 3, 4, 5]))
}

fn pairing_contact() -> SecretValue {
    SecretValue::PairingContact(ContactMessage {
        nonce: 42,
        ..Default::default()
    })
}

fn key_ring() -> SecretValue {
    let ring = KeyRing::from_parts(0, SharedKey::new([5u8; 32]), Vec::new(), Vec::new())
        .expect("a ring with no pins is valid");
    SecretValue::KeyRing(ring)
}

/// Whether `a` and `b` are the same kind holding the same value.
fn same(a: &SecretValue, b: &SecretValue) -> bool {
    match (a, b) {
        (SecretValue::SharedKey(a), SecretValue::SharedKey(b)) => a == b,
        (SecretValue::PairingSecret(a), SecretValue::PairingSecret(b)) => {
            a.as_bytes() == b.as_bytes()
        }
        (SecretValue::PairingContact(a), SecretValue::PairingContact(b)) => a == b,
        (SecretValue::KeyRing(a), SecretValue::KeyRing(b)) => a == b,
        _ => false,
    }
}

async fn has(
    store: &PgSecretStore,
    secret_id: u64,
    channel_id: ChannelId,
    kind: SecretKind,
) -> bool {
    store
        .load(secret_id, channel_id, kind)
        .await
        .expect("load")
        .is_some()
}

fn channels(entries: &[(ChannelId, SecretValue)]) -> BTreeSet<u64> {
    entries.iter().map(|(c, _)| c.0).collect()
}

#[tokio::test]
async fn save_then_load_each_kind() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    let cases = [
        (SecretKind::SharedKey, shared_key(7)),
        (SecretKind::PairingSecret, pairing_secret()),
        (SecretKind::PairingContact, pairing_contact()),
        (SecretKind::KeyRing, key_ring()),
    ];
    for (_, value) in &cases {
        store
            .save(SECRET, CHANNEL, value.clone())
            .await
            .expect("save");
    }
    for (kind, value) in &cases {
        let loaded = store
            .load(SECRET, CHANNEL, *kind)
            .await
            .expect("load")
            .expect("stored");
        assert!(same(value, &loaded), "{kind:?} round-trips");
    }

    store
        .save(SECRET, CHANNEL, shared_key(9))
        .await
        .expect("save over the same slot");
    let replaced = store
        .load(SECRET, CHANNEL, SecretKind::SharedKey)
        .await
        .expect("load")
        .expect("stored");
    assert!(same(&replaced, &shared_key(9)), "save overwrites");

    assert!(!has(&store, SECRET, ChannelId(8), SecretKind::SharedKey).await);
    assert!(!has(&store, SECRET + 1, CHANNEL, SecretKind::SharedKey).await);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn load_many_honours_missing_policy() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![(ChannelId(1), shared_key(1)), (ChannelId(2), shared_key(2))],
        )
        .await
        .expect("save_many");
    store
        .save(SECRET, ChannelId(3), pairing_secret())
        .await
        .expect("save another kind");
    let requested = [ChannelId(1), ChannelId(2), ChannelId(3), ChannelId(4)];

    let skipped = store
        .load_many(
            SECRET,
            &requested,
            SecretKind::SharedKey,
            MissingPolicy::Skip,
        )
        .await
        .expect("skip drops the missing channels");
    assert_eq!(channels(&skipped), BTreeSet::from([1, 2]));
    for (channel_id, value) in &skipped {
        assert!(same(value, &shared_key(channel_id.0 as u8)));
    }

    match store
        .load_many(
            SECRET,
            &requested,
            SecretKind::SharedKey,
            MissingPolicy::Fail,
        )
        .await
    {
        Err(SecretStoreError::MissingEntries { kind, channel_ids }) => {
            assert_eq!(kind, SecretKind::SharedKey);
            assert_eq!(
                channel_ids.into_iter().collect::<BTreeSet<_>>(),
                BTreeSet::from([3, 4])
            );
        }
        Err(other) => panic!("expected MissingEntries, got {other:?}"),
        Ok(_) => panic!("expected MissingEntries, got Ok"),
    }

    let complete = store
        .load_many(
            SECRET,
            &[ChannelId(2), ChannelId(1)],
            SecretKind::SharedKey,
            MissingPolicy::Fail,
        )
        .await
        .expect("nothing missing");
    assert_eq!(channels(&complete), BTreeSet::from([1, 2]));

    let repeated = store
        .load_many(
            SECRET,
            &[ChannelId(1), ChannelId(1)],
            SecretKind::SharedKey,
            MissingPolicy::Fail,
        )
        .await
        .expect("a repeated channel is not missing");
    assert_eq!(repeated.len(), 2);

    for policy in [MissingPolicy::Skip, MissingPolicy::Fail] {
        assert!(
            store
                .load_many(SECRET, &[], SecretKind::SharedKey, policy)
                .await
                .expect("no channels")
                .is_empty()
        );
    }

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_many() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    store
        .save(SECRET, ChannelId(1), shared_key(0))
        .await
        .expect("save");
    store
        .save_many(
            SECRET,
            vec![
                (ChannelId(1), shared_key(1)),
                (ChannelId(1), pairing_secret()),
                (ChannelId(2), key_ring()),
            ],
        )
        .await
        .expect("save_many");
    store
        .save_many(SECRET, Vec::new())
        .await
        .expect("empty save_many");

    let replaced = store
        .load(SECRET, ChannelId(1), SecretKind::SharedKey)
        .await
        .expect("load")
        .expect("stored");
    assert!(same(&replaced, &shared_key(1)), "save_many overwrites");
    assert!(has(&store, SECRET, ChannelId(1), SecretKind::PairingSecret).await);
    assert!(has(&store, SECRET, ChannelId(2), SecretKind::KeyRing).await);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn save_many_is_atomic() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    // The second entry of the batch now fails to insert.
    sqlx::query(&format!(
        "ALTER TABLE \"{}\".\"secrets\" ADD CONSTRAINT shared_keys_only CHECK (kind = {})",
        stores.schema(),
        secret_kind_tag(SecretKind::SharedKey)
    ))
    .execute(stores.pool())
    .await
    .expect("add the constraint");

    let batch = store
        .save_many(
            SECRET,
            vec![(CHANNEL, shared_key(1)), (CHANNEL, pairing_secret())],
        )
        .await;
    assert!(matches!(batch, Err(SecretStoreError::Backend(_))));
    assert!(
        !has(&store, SECRET, CHANNEL, SecretKind::SharedKey).await,
        "the first insert was rolled back"
    );

    drop_schema(&stores).await;
}

#[tokio::test]
async fn remove_and_remove_many() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    store
        .save_many(
            SECRET,
            vec![
                (ChannelId(1), shared_key(1)),
                (ChannelId(1), pairing_secret()),
                (ChannelId(2), shared_key(2)),
                (ChannelId(2), pairing_contact()),
                (ChannelId(3), shared_key(3)),
            ],
        )
        .await
        .expect("save_many");
    store
        .save(SECRET + 1, ChannelId(1), shared_key(1))
        .await
        .expect("save under another partition");

    store
        .remove(SECRET, ChannelId(1), SecretKind::SharedKey)
        .await
        .expect("remove");
    store
        .remove(SECRET, ChannelId(1), SecretKind::SharedKey)
        .await
        .expect("remove is idempotent");
    assert!(!has(&store, SECRET, ChannelId(1), SecretKind::SharedKey).await);
    assert!(has(&store, SECRET, ChannelId(1), SecretKind::PairingSecret).await);

    store
        .remove_many(
            SECRET,
            &[
                (ChannelId(2), SecretKind::SharedKey),
                (ChannelId(3), SecretKind::SharedKey),
                (ChannelId(9), SecretKind::KeyRing),
            ],
        )
        .await
        .expect("remove_many");
    store
        .remove_many(SECRET, &[])
        .await
        .expect("empty remove_many");
    assert!(!has(&store, SECRET, ChannelId(2), SecretKind::SharedKey).await);
    assert!(!has(&store, SECRET, ChannelId(3), SecretKind::SharedKey).await);
    assert!(has(&store, SECRET, ChannelId(2), SecretKind::PairingContact).await);
    assert!(has(&store, SECRET + 1, ChannelId(1), SecretKind::SharedKey).await);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn stored_value_starts_with_kind_tag() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    let cases = [
        (SecretKind::SharedKey, shared_key(7)),
        (SecretKind::PairingSecret, pairing_secret()),
        (SecretKind::PairingContact, pairing_contact()),
        (SecretKind::KeyRing, key_ring()),
    ];
    for (_, value) in &cases {
        store
            .save(SECRET, CHANNEL, value.clone())
            .await
            .expect("save");
    }

    for (kind, _) in cases {
        let (column, data): (i32, Vec<u8>) = sqlx::query_as(&format!(
            "SELECT kind, data FROM \"{}\".\"secrets\" WHERE kind = $1",
            stores.schema()
        ))
        .bind(secret_kind_tag(kind))
        .fetch_one(stores.pool())
        .await
        .expect("read the raw row");
        assert_eq!(column, secret_kind_tag(kind));
        assert_eq!(
            data.first().map(|tag| i32::from(*tag)),
            Some(secret_kind_tag(kind)),
            "{kind:?} blob starts with its kind tag"
        );
    }

    drop_schema(&stores).await;
}

#[tokio::test]
async fn high_bit_ids_roundtrip() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());
    let partition = u64::MAX;
    let channel = ChannelId(1u64 << 63);

    store
        .save(partition, channel, shared_key(3))
        .await
        .expect("save");

    assert!(has(&store, partition, channel, SecretKind::SharedKey).await);
    let many = store
        .load_many(
            partition,
            &[channel],
            SecretKind::SharedKey,
            MissingPolicy::Fail,
        )
        .await
        .expect("load_many");
    assert_eq!(many.len(), 1);
    assert_eq!(many[0].0, channel);

    match store
        .load_many(
            partition,
            &[ChannelId(u64::MAX)],
            SecretKind::SharedKey,
            MissingPolicy::Fail,
        )
        .await
    {
        Err(SecretStoreError::MissingEntries { channel_ids, .. }) => {
            assert_eq!(channel_ids, vec![u64::MAX]);
        }
        Err(other) => panic!("expected MissingEntries, got {other:?}"),
        Ok(_) => panic!("expected MissingEntries, got Ok"),
    }

    store
        .remove_many(partition, &[(channel, SecretKind::SharedKey)])
        .await
        .expect("remove_many");
    assert!(!has(&store, partition, channel, SecretKind::SharedKey).await);

    drop_schema(&stores).await;
}

#[tokio::test]
async fn corrupt_row_is_a_backend_error() {
    let Some(stores) = test_stores().await else {
        return;
    };
    let mut store = PgSecretStore::new(stores.clone());

    store
        .save(SECRET, CHANNEL, shared_key(1))
        .await
        .expect("save");
    sqlx::query(&format!(
        "UPDATE \"{}\".\"secrets\" SET data = '\\xee0102'::bytea",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("corrupt the row");

    let loaded = store.load(SECRET, CHANNEL, SecretKind::SharedKey).await;
    assert!(matches!(loaded, Err(SecretStoreError::Backend(_))));
    let many = store
        .load_many(
            SECRET,
            &[CHANNEL],
            SecretKind::SharedKey,
            MissingPolicy::Skip,
        )
        .await;
    assert!(matches!(many, Err(SecretStoreError::Backend(_))));

    drop_schema(&stores).await;
}

#[tokio::test]
async fn unmigrated_schema_is_a_backend_error() {
    let Some(stores) = fresh_stores().await else {
        return;
    };
    let store = PgSecretStore::new(stores.clone());

    let loaded = store.load(SECRET, CHANNEL, SecretKind::SharedKey).await;
    assert!(matches!(loaded, Err(SecretStoreError::Backend(_))));

    drop_schema(&stores).await;
}
