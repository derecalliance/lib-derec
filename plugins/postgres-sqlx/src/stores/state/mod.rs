// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The state store: the orchestrator's protocol state.
//!
//! In-flight state binds each request to the response it expects.
//! Persisting it lets a response that arrives after a process restart be
//! matched to its request instead of being dropped as unsolicited. Closed
//! sharing rounds keep only their outcome here, which decides the
//! `keepVersion` of later rounds.

use derec_types::models::{StateItem, StateKey, StateKind, StateStoreError};
use derec_types::traits::{DeRecStateStore, StateStoreFuture};
use sqlx::PgExecutor;

use crate::codec::{decode_state, encode_state, state_key_columns, state_kind_tag, u64_to_sql};
use crate::context::PostgresStores;
use crate::schema::Schema;
use crate::stores::state_backend;

/// Protocol state, unique per `(secret_id, kind, sub_a, sub_b)`.
const PROTOCOL_STATE: &str = "protocol_state";

/// A [`DeRecStateStore`] over the `protocol_state` table of a
/// [`PostgresStores`] schema.
///
/// Each [`StateKey`] under a `secret_id` holds one item; saving replaces it
/// in full, and [`save_many`] writes all of its items or none. Items are
/// stored as the JSON of their
/// [`StateItemRecord`](derec_types::models::StateItemRecord), the encoding
/// every DeRec state backend shares.
///
/// Every call first checks the schema version once per [`PostgresStores`];
/// a schema that is not migrated fails with [`StateStoreError::Backend`]
/// carrying the reason.
///
/// [`save_many`]: DeRecStateStore::save_many
#[derive(Debug, Clone)]
pub struct PgStateStore {
    stores: PostgresStores,
}

impl PgStateStore {
    /// A state store over `stores`' pool and schema.
    pub fn new(stores: PostgresStores) -> Self {
        Self { stores }
    }
}

impl DeRecStateStore for PgStateStore {
    fn save(&mut self, secret_id: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(state_backend)?;
            upsert(self.stores.pool(), schema, secret_id, &item).await
        })
    }

    fn save_many(&mut self, secret_id: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(state_backend)?;
            let mut tx = self.stores.pool().begin().await.map_err(state_backend)?;
            for item in &items {
                upsert(&mut *tx, schema, secret_id, item).await?;
            }
            tx.commit().await.map_err(state_backend)
        })
    }

    fn load(&self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        let secret_id = u64_to_sql(secret_id);
        let (kind, sub_a, sub_b) = state_key_columns(&key);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(state_backend)?;
            let data: Option<Vec<u8>> = sqlx::query_scalar(&format!(
                "SELECT data FROM {}
                 WHERE secret_id = $1 AND kind = $2 AND sub_a = $3 AND sub_b = $4",
                schema.table(PROTOCOL_STATE)
            ))
            .bind(secret_id)
            .bind(kind)
            .bind(sub_a)
            .bind(sub_b)
            .fetch_optional(self.stores.pool())
            .await
            .map_err(state_backend)?;
            data.map(|bytes| decode_state(&bytes))
                .transpose()
                .map_err(state_backend)
        })
    }

    fn remove(&mut self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        let secret_id = u64_to_sql(secret_id);
        let (kind, sub_a, sub_b) = state_key_columns(&key);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(state_backend)?;
            let removed = sqlx::query(&format!(
                "DELETE FROM {}
                 WHERE secret_id = $1 AND kind = $2 AND sub_a = $3 AND sub_b = $4",
                schema.table(PROTOCOL_STATE)
            ))
            .bind(secret_id)
            .bind(kind)
            .bind(sub_a)
            .bind(sub_b)
            .execute(self.stores.pool())
            .await
            .map_err(state_backend)?;
            Ok(removed.rows_affected() > 0)
        })
    }

    fn remove_many(&mut self, secret_id: u64, keys: &[StateKey]) -> StateStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        let mut kinds = Vec::with_capacity(keys.len());
        let mut sub_a = Vec::with_capacity(keys.len());
        let mut sub_b = Vec::with_capacity(keys.len());
        for key in keys {
            let (kind, a, b) = state_key_columns(key);
            kinds.push(kind);
            sub_a.push(a);
            sub_b.push(b);
        }
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(state_backend)?;
            if kinds.is_empty() {
                return Ok(());
            }
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND (kind, sub_a, sub_b) IN \
                 (SELECT * FROM unnest($2::BIGINT[], $3::BIGINT[], $4::BIGINT[]))",
                schema.table(PROTOCOL_STATE)
            ))
            .bind(secret_id)
            .bind(&kinds)
            .bind(&sub_a)
            .bind(&sub_b)
            .execute(self.stores.pool())
            .await
            .map_err(state_backend)?;
            Ok(())
        })
    }

    fn load_all(&self, secret_id: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        let secret_id = u64_to_sql(secret_id);
        let kind = state_kind_tag(kind);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(state_backend)?;
            let rows: Vec<Vec<u8>> = sqlx::query_scalar(&format!(
                "SELECT data FROM {} WHERE secret_id = $1 AND kind = $2",
                schema.table(PROTOCOL_STATE)
            ))
            .bind(secret_id)
            .bind(kind)
            .fetch_all(self.stores.pool())
            .await
            .map_err(state_backend)?;
            rows.iter()
                .map(|bytes| decode_state(bytes))
                .collect::<Result<_, _>>()
                .map_err(state_backend)
        })
    }
}

/// Stores `item` at `(secret_id, item.key())`, replacing the item already
/// there.
async fn upsert<'e>(
    executor: impl PgExecutor<'e>,
    schema: &Schema,
    secret_id: u64,
    item: &StateItem,
) -> Result<(), StateStoreError> {
    let (kind, sub_a, sub_b) = state_key_columns(&item.key());
    let data = encode_state(item).map_err(state_backend)?;
    sqlx::query(&format!(
        "INSERT INTO {} (secret_id, kind, sub_a, sub_b, data)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (secret_id, kind, sub_a, sub_b) DO UPDATE SET
             data = EXCLUDED.data",
        schema.table(PROTOCOL_STATE)
    ))
    .bind(u64_to_sql(secret_id))
    .bind(kind)
    .bind(sub_a)
    .bind(sub_b)
    .bind(data)
    .execute(executor)
    .await
    .map_err(state_backend)?;
    Ok(())
}

#[cfg(test)]
mod tests;
