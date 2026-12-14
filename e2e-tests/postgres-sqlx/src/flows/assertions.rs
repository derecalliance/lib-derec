// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_library::protocol::{KeyRing, SecretKind};
use derec_postgres_sqlx::PostgresStores;
use derec_postgres_sqlx::sqlx;

use crate::db::u64_to_sql;

/// `"<schema>".<table>` for the peer whose stores these are.
fn table(stores: &PostgresStores, name: &str) -> String {
    format!("\"{}\".{name}", stores.schema())
}

pub async fn count_channels(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1",
        table(stores, "channels")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .expect("count_channels failed")
}

pub async fn channel_exists(stores: &PostgresStores, secret_id: u64, channel_id: u64) -> bool {
    let row: Option<i32> = sqlx::query_scalar(&format!(
        "SELECT 1 FROM {} WHERE secret_id = $1 AND channel_id = $2",
        table(stores, "channels")
    ))
    .bind(u64_to_sql(secret_id))
    .bind(u64_to_sql(channel_id))
    .fetch_optional(stores.pool())
    .await
    .expect("channel_exists failed");
    row.is_some()
}

pub async fn count_secrets(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1",
        table(stores, "secrets")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .expect("count_secrets failed")
}

pub async fn count_shares(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1",
        table(stores, "shares")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .expect("count_shares failed")
}

pub async fn count_shares_for_channel(
    stores: &PostgresStores,
    secret_id: u64,
    channel_id: u64,
) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1 AND channel_id = $2",
        table(stores, "shares")
    ))
    .bind(u64_to_sql(secret_id))
    .bind(u64_to_sql(channel_id))
    .fetch_one(stores.pool())
    .await
    .expect("count_shares_for_channel failed")
}

pub async fn count_channel_links(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1",
        table(stores, "channel_links")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .expect("count_channel_links failed")
}

pub async fn count_user_secrets(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1",
        table(stores, "user_secrets")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .expect("count_user_secrets failed")
}

/// Rows in `protocol_state` of kind `0` — `StateKind::PendingVerification`.
/// Reads the table directly so the assertion is about what is in the
/// database, not what the protocol reports.
pub async fn count_pending_verifications(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1 AND kind = 0",
        table(stores, "protocol_state")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .expect("count pending verifications failed")
}

/// Row counts for every table a peer writes, under one `secret_id`.
///
/// The e2e test asserts one of these after every step. Counting all seven
/// together is what makes an assertion meaningful: checking only the table a
/// step was expected to touch cannot catch a step that also wrote somewhere it
/// should not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tables {
    pub channels: i64,
    pub replica_members: i64,
    pub channel_links: i64,
    pub secrets: i64,
    pub shares: i64,
    pub user_secrets: i64,
    /// In-flight orchestrator state. Expected to be `0` whenever the wire is
    /// quiet: every started flow has either completed or timed out, and a
    /// non-zero count between steps means a flow leaked a row. A closed
    /// sharing round keeps a row holding only its outcome; it is not in
    /// flight and is not counted.
    pub protocol_state: i64,
}

async fn count_in(stores: &PostgresStores, name: &str, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1",
        table(stores, name)
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .unwrap_or_else(|e| panic!("counting {name} failed: {e}"))
}

/// Rows in `protocol_state` still in flight: every row but the closed
/// sharing rounds, which carry `threshold_met`.
async fn count_in_flight(stores: &PostgresStores, secret_id: u64) -> i64 {
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM {} WHERE secret_id = $1 AND NOT (kind = 3 AND convert_from(data, 'UTF8')::jsonb ? 'threshold_met')",
        table(stores, "protocol_state")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_one(stores.pool())
    .await
    .unwrap_or_else(|e| panic!("counting protocol_state failed: {e}"))
}

pub async fn snapshot(stores: &PostgresStores, secret_id: u64) -> Tables {
    Tables {
        channels: count_in(stores, "channels", secret_id).await,
        replica_members: count_in(stores, "replica_members", secret_id).await,
        channel_links: count_in(stores, "channel_links", secret_id).await,
        secrets: count_in(stores, "secrets", secret_id).await,
        shares: count_in(stores, "shares", secret_id).await,
        user_secrets: count_in(stores, "user_secrets", secret_id).await,
        protocol_state: count_in_flight(stores, secret_id).await,
    }
}

/// Assert every table at once, reporting each column that differs rather than
/// stopping at the first.
pub async fn assert_tables(
    stores: &PostgresStores,
    secret_id: u64,
    who: &str,
    step: &str,
    expected: Tables,
) {
    let actual = snapshot(stores, secret_id).await;
    if actual == expected {
        return;
    }
    let mut diffs = Vec::new();
    let cols: [(&str, i64, i64); 7] = [
        ("channels", expected.channels, actual.channels),
        (
            "replica_members",
            expected.replica_members,
            actual.replica_members,
        ),
        (
            "channel_links",
            expected.channel_links,
            actual.channel_links,
        ),
        ("secrets", expected.secrets, actual.secrets),
        ("shares", expected.shares, actual.shares),
        ("user_secrets", expected.user_secrets, actual.user_secrets),
        (
            "protocol_state",
            expected.protocol_state,
            actual.protocol_state,
        ),
    ];
    for (name, want, got) in cols {
        if want != got {
            diffs.push(format!("{name}: expected {want}, got {got}"));
        }
    }
    panic!(
        "[{step}] {who} table state wrong —\n    {}",
        diffs.join("\n    ")
    );
}

/// Distinct `version` values present in `shares` for this partition.
pub async fn share_versions(stores: &PostgresStores, secret_id: u64) -> Vec<i64> {
    sqlx::query_scalar(&format!(
        "SELECT DISTINCT version FROM {} WHERE secret_id = $1 ORDER BY version",
        table(stores, "shares")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_all(stores.pool())
    .await
    .expect("share_versions failed")
}

/// The `replica_id`s stored in this peer's roster, ascending.
pub async fn replica_ids(stores: &PostgresStores, secret_id: u64) -> Vec<u64> {
    sqlx::query_scalar::<_, i64>(&format!(
        "SELECT replica_id FROM {} WHERE secret_id = $1 ORDER BY replica_id",
        table(stores, "replica_members")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_all(stores.pool())
    .await
    .expect("replica_ids failed")
    .into_iter()
    .map(|id| id as u64)
    .collect()
}

/// The version recorded in `user_secrets`, if the peer holds a snapshot.
pub async fn snapshot_version(stores: &PostgresStores, secret_id: u64) -> Option<u32> {
    sqlx::query_scalar::<_, i64>(&format!(
        "SELECT version FROM {} WHERE secret_id = $1",
        table(stores, "user_secrets")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_optional(stores.pool())
    .await
    .expect("snapshot_version failed")
    .map(|version| version as u32)
}

/// The `threshold` column of the snapshot row: `None` when there is no row
/// or the column is NULL.
pub async fn snapshot_threshold(stores: &PostgresStores, secret_id: u64) -> Option<i64> {
    sqlx::query_scalar::<_, Option<i64>>(&format!(
        "SELECT threshold FROM {} WHERE secret_id = $1",
        table(stores, "user_secrets")
    ))
    .bind(u64_to_sql(secret_id))
    .fetch_optional(stores.pool())
    .await
    .expect("snapshot_threshold failed")
    .flatten()
}

/// The epoch of the `KeyRing` row (`kind = 3`) stored for `channel_id`,
/// read from the `secrets` table and decoded from its stored bytes: a kind
/// tag byte followed by the ring's own bytes.
pub async fn key_ring_epoch(stores: &PostgresStores, secret_id: u64, channel_id: u64) -> u32 {
    let blob: Vec<u8> = sqlx::query_scalar(&format!(
        "SELECT data FROM {} WHERE secret_id = $1 AND channel_id = $2 AND kind = $3",
        table(stores, "secrets")
    ))
    .bind(u64_to_sql(secret_id))
    .bind(u64_to_sql(channel_id))
    .bind(SecretKind::KeyRing as i32)
    .fetch_optional(stores.pool())
    .await
    .expect("key ring query failed")
    .unwrap_or_else(|| panic!("no KeyRing row for channel {channel_id}"));
    match blob.split_first() {
        Some((&tag, ring)) if tag == SecretKind::KeyRing as u8 => KeyRing::from_bytes(ring)
            .unwrap_or_else(|e| panic!("KeyRing row of channel {channel_id} does not decode: {e}"))
            .epoch(),
        _ => panic!("the kind 3 row of channel {channel_id} is not a KeyRing"),
    }
}
