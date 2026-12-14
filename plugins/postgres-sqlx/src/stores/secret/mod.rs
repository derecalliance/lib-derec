// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The secret store: each channel's key material, per kind.

use std::collections::HashMap;

use derec_types::models::{ChannelId, MissingPolicy, SecretKind, SecretStoreError, SecretValue};
use derec_types::traits::{DeRecSecretStore, SecretStoreFuture};
use sqlx::PgExecutor;

use crate::codec::{
    CodecError, decode_secret_value, encode_secret_value, secret_kind_tag, secret_value_kind,
    sql_to_u64, u64_to_sql,
};
use crate::context::PostgresStores;
use crate::schema::Schema;
use crate::stores::secret_backend;

/// Key material, unique per `(secret_id, channel_id, kind)`.
const SECRETS: &str = "secrets";

/// A [`DeRecSecretStore`] over the `secrets` table of a [`PostgresStores`]
/// schema.
///
/// Each `(secret_id, channel_id, kind)` holds one value; saving at a slot
/// that is already taken replaces it, and [`save_many`] writes all of its
/// values or none. A value is stored as a one-byte [`SecretKind`] tag
/// followed by the value's own bytes; the key material is not encrypted by
/// this store, so protect the database accordingly.
///
/// Every call first checks the schema version once per [`PostgresStores`];
/// a schema that is not migrated fails with [`SecretStoreError::Backend`]
/// carrying the reason.
///
/// [`save_many`]: DeRecSecretStore::save_many
#[derive(Debug, Clone)]
pub struct PgSecretStore {
    stores: PostgresStores,
}

impl PgSecretStore {
    /// A secret store over `stores`' pool and schema.
    pub fn new(stores: PostgresStores) -> Self {
        Self { stores }
    }
}

impl DeRecSecretStore for PgSecretStore {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        let secret_id = u64_to_sql(secret_id);
        let channel_id = u64_to_sql(channel_id.0);
        let kind = secret_kind_tag(kind);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(secret_backend)?;
            let data: Option<Vec<u8>> = sqlx::query_scalar(&format!(
                "SELECT data FROM {} WHERE secret_id = $1 AND channel_id = $2 AND kind = $3",
                schema.table(SECRETS)
            ))
            .bind(secret_id)
            .bind(channel_id)
            .bind(kind)
            .fetch_optional(self.stores.pool())
            .await
            .map_err(secret_backend)?;
            data.map(|bytes| decode_secret_value(&bytes))
                .transpose()
                .map_err(secret_backend)
        })
    }

    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        let requested: Vec<ChannelId> = channel_ids.to_vec();
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(secret_backend)?;
            if requested.is_empty() {
                return Ok(Vec::new());
            }
            let channel_ids: Vec<i64> = requested.iter().map(|c| u64_to_sql(c.0)).collect();
            let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(&format!(
                "SELECT channel_id, data FROM {} \
                 WHERE secret_id = $1 AND kind = $2 AND channel_id = ANY($3::bigint[])",
                schema.table(SECRETS)
            ))
            .bind(secret_id)
            .bind(secret_kind_tag(kind))
            .bind(&channel_ids)
            .fetch_all(self.stores.pool())
            .await
            .map_err(secret_backend)?;

            let found: HashMap<ChannelId, SecretValue> = rows
                .into_iter()
                .map(|(channel_id, bytes)| {
                    Ok((
                        ChannelId(sql_to_u64(channel_id)),
                        decode_secret_value(&bytes)?,
                    ))
                })
                .collect::<Result<_, CodecError>>()
                .map_err(secret_backend)?;

            let mut result = Vec::with_capacity(requested.len());
            let mut missing = Vec::new();
            for channel_id in requested {
                match found.get(&channel_id) {
                    Some(value) => result.push((channel_id, value.clone())),
                    None => missing.push(channel_id.0),
                }
            }
            if missing_policy == MissingPolicy::Fail && !missing.is_empty() {
                return Err(SecretStoreError::MissingEntries {
                    kind,
                    channel_ids: missing,
                });
            }
            Ok(result)
        })
    }

    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        value: SecretValue,
    ) -> SecretStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(secret_backend)?;
            upsert(self.stores.pool(), schema, secret_id, channel_id, &value).await
        })
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, SecretValue)>,
    ) -> SecretStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(secret_backend)?;
            let mut tx = self.stores.pool().begin().await.map_err(secret_backend)?;
            for (channel_id, value) in &entries {
                upsert(&mut *tx, schema, secret_id, *channel_id, value).await?;
            }
            tx.commit().await.map_err(secret_backend)
        })
    }

    fn remove(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        let channel_id = u64_to_sql(channel_id.0);
        let kind = secret_kind_tag(kind);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(secret_backend)?;
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND channel_id = $2 AND kind = $3",
                schema.table(SECRETS)
            ))
            .bind(secret_id)
            .bind(channel_id)
            .bind(kind)
            .execute(self.stores.pool())
            .await
            .map_err(secret_backend)?;
            Ok(())
        })
    }

    fn remove_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, SecretKind)],
    ) -> SecretStoreFuture<'_, ()> {
        let (channel_ids, kinds): (Vec<i64>, Vec<i32>) = entries
            .iter()
            .map(|&(channel_id, kind)| (u64_to_sql(channel_id.0), secret_kind_tag(kind)))
            .unzip();
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(secret_backend)?;
            if channel_ids.is_empty() {
                return Ok(());
            }
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND (channel_id, kind) IN \
                 (SELECT * FROM unnest($2::BIGINT[], $3::INT[]))",
                schema.table(SECRETS)
            ))
            .bind(secret_id)
            .bind(&channel_ids)
            .bind(&kinds)
            .execute(self.stores.pool())
            .await
            .map_err(secret_backend)?;
            Ok(())
        })
    }
}

/// Stores `value` at `(secret_id, channel_id, value's kind)`, replacing the
/// value already there.
async fn upsert<'e>(
    executor: impl PgExecutor<'e>,
    schema: &Schema,
    secret_id: u64,
    channel_id: ChannelId,
    value: &SecretValue,
) -> Result<(), SecretStoreError> {
    let data = encode_secret_value(value).map_err(secret_backend)?;
    sqlx::query(&format!(
        "INSERT INTO {} (secret_id, channel_id, kind, data) VALUES ($1, $2, $3, $4)
         ON CONFLICT (secret_id, channel_id, kind) DO UPDATE SET data = EXCLUDED.data",
        schema.table(SECRETS)
    ))
    .bind(u64_to_sql(secret_id))
    .bind(u64_to_sql(channel_id.0))
    .bind(secret_kind_tag(secret_value_kind(value)))
    .bind(data)
    .execute(executor)
    .await
    .map_err(secret_backend)?;
    Ok(())
}

#[cfg(test)]
mod tests;
