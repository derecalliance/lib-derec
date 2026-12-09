// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The share store: every share this device holds, per channel and version.

use derec_types::models::{ChannelId, Share, ShareStoreError};
use derec_types::traits::{DeRecShareStore, ShareStoreFuture};
use sqlx::PgExecutor;

use crate::codec::{
    CodecError, sql_to_subshares, sql_to_threshold, sql_to_u64, sql_to_version, subshares_to_sql,
    threshold_to_sql, u64_to_sql, version_to_sql,
};
use crate::context::PostgresStores;
use crate::schema::Schema;
use crate::stores::share_backend;

/// Shares, unique per `(secret_id, channel_id, version)`.
const SHARES: &str = "shares";

/// The `share_secret_id, version, bytes, subshares, threshold` columns.
type ShareRow = (i64, i64, Vec<u8>, Option<i64>, Option<i64>);

/// [`ShareRow`] followed by `channel_id`.
type ChannelShareRow = (i64, i64, Vec<u8>, Option<i64>, Option<i64>, i64);

/// A [`DeRecShareStore`] over the `shares` table of a [`PostgresStores`]
/// schema.
///
/// Each `(secret_id, channel_id, version)` holds one share; saving at a slot
/// that is already taken replaces it, and [`save_many`] writes all of its
/// shares or none. [`Share::secret_id`] is kept in its own column, apart
/// from the `secret_id` partition the store is keyed on.
///
/// [`keep_version`] keeps the version just before the one being
/// distributed. [`record_verification`] accepts every verification.
///
/// Every call first checks the schema version once per [`PostgresStores`];
/// a schema that is not migrated fails with [`ShareStoreError::Backend`]
/// carrying the reason.
///
/// [`save_many`]: DeRecShareStore::save_many
/// [`keep_version`]: DeRecShareStore::keep_version
/// [`record_verification`]: DeRecShareStore::record_verification
#[derive(Debug, Clone)]
pub struct PgShareStore {
    stores: PostgresStores,
}

impl PgShareStore {
    /// A share store over `stores`' pool and schema.
    pub fn new(stores: PostgresStores) -> Self {
        Self { stores }
    }
}

impl DeRecShareStore for PgShareStore {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let versions: Vec<i64> = versions.iter().map(|v| version_to_sql(*v)).collect();
        let secret_id = u64_to_sql(secret_id);
        let channel_id = u64_to_sql(channel_id.0);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            let pool = self.stores.pool();
            let rows: Vec<ShareRow> = if versions.is_empty() {
                sqlx::query_as(&format!(
                    "SELECT share_secret_id, version, bytes, subshares, threshold FROM {} \
                     WHERE secret_id = $1 AND channel_id = $2",
                    schema.table(SHARES)
                ))
                .bind(secret_id)
                .bind(channel_id)
                .fetch_all(pool)
                .await
            } else {
                sqlx::query_as(&format!(
                    "SELECT share_secret_id, version, bytes, subshares, threshold FROM {} \
                     WHERE secret_id = $1 AND channel_id = $2 AND version = ANY($3::bigint[])",
                    schema.table(SHARES)
                ))
                .bind(secret_id)
                .bind(channel_id)
                .bind(&versions)
                .fetch_all(pool)
                .await
            }
            .map_err(share_backend)?;
            rows.into_iter()
                .map(row_to_share)
                .collect::<Result<_, _>>()
                .map_err(share_backend)
        })
    }

    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
        let channel_ids: Vec<i64> = channel_ids.iter().map(|c| u64_to_sql(c.0)).collect();
        let versions: Vec<i64> = versions.iter().map(|v| version_to_sql(*v)).collect();
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            if channel_ids.is_empty() {
                return Ok(Vec::new());
            }
            let pool = self.stores.pool();
            let rows: Vec<ChannelShareRow> = if versions.is_empty() {
                sqlx::query_as(&format!(
                    "SELECT share_secret_id, version, bytes, subshares, threshold, channel_id FROM {} \
                     WHERE secret_id = $1 AND channel_id = ANY($2::bigint[])",
                    schema.table(SHARES)
                ))
                .bind(secret_id)
                .bind(&channel_ids)
                .fetch_all(pool)
                .await
            } else {
                sqlx::query_as(&format!(
                    "SELECT share_secret_id, version, bytes, subshares, threshold, channel_id FROM {} \
                     WHERE secret_id = $1 AND channel_id = ANY($2::bigint[]) \
                     AND version = ANY($3::bigint[])",
                    schema.table(SHARES)
                ))
                .bind(secret_id)
                .bind(&channel_ids)
                .bind(&versions)
                .fetch_all(pool)
                .await
            }
            .map_err(share_backend)?;
            rows.into_iter()
                .map(
                    |(share_secret_id, version, bytes, subshares, threshold, channel_id)| {
                        let share =
                            row_to_share((share_secret_id, version, bytes, subshares, threshold))?;
                        Ok((ChannelId(sql_to_u64(channel_id)), share))
                    },
                )
                .collect::<Result<_, CodecError>>()
                .map_err(share_backend)
        })
    }

    fn load_all(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let channel_ids: Vec<i64> = channel_ids.iter().map(|c| u64_to_sql(c.0)).collect();
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            if channel_ids.is_empty() {
                return Ok(Vec::new());
            }
            let rows: Vec<ShareRow> = sqlx::query_as(&format!(
                "SELECT share_secret_id, version, bytes, subshares, threshold FROM {} \
                 WHERE secret_id = $1 AND channel_id = ANY($2::bigint[])",
                schema.table(SHARES)
            ))
            .bind(secret_id)
            .bind(&channel_ids)
            .fetch_all(self.stores.pool())
            .await
            .map_err(share_backend)?;
            rows.into_iter()
                .map(row_to_share)
                .collect::<Result<_, _>>()
                .map_err(share_backend)
        })
    }

    fn latest_version(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<u32>> {
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            let latest: Option<i64> = sqlx::query_scalar(&format!(
                "SELECT MAX(version) FROM {} WHERE secret_id = $1",
                schema.table(SHARES)
            ))
            .bind(secret_id)
            .fetch_one(self.stores.pool())
            .await
            .map_err(share_backend)?;
            latest
                .map(sql_to_version)
                .transpose()
                .map_err(share_backend)
        })
    }

    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        share: Share,
    ) -> ShareStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            upsert(self.stores.pool(), schema, secret_id, channel_id, &share).await
        })
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, Share)>,
    ) -> ShareStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            let mut tx = self.stores.pool().begin().await.map_err(share_backend)?;
            for (channel_id, share) in &entries {
                upsert(&mut *tx, schema, secret_id, *channel_id, share).await?;
            }
            tx.commit().await.map_err(share_backend)
        })
    }

    fn remove_channel(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ShareStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        let channel_id = u64_to_sql(channel_id.0);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND channel_id = $2",
                schema.table(SHARES)
            ))
            .bind(secret_id)
            .bind(channel_id)
            .execute(self.stores.pool())
            .await
            .map_err(share_backend)?;
            Ok(())
        })
    }

    fn remove_versions(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()> {
        let versions: Vec<i64> = versions.iter().map(|v| version_to_sql(*v)).collect();
        let secret_id = u64_to_sql(secret_id);
        let channel_id = u64_to_sql(channel_id.0);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            if versions.is_empty() {
                return Ok(());
            }
            sqlx::query(&format!(
                "DELETE FROM {} \
                 WHERE secret_id = $1 AND channel_id = $2 AND version = ANY($3::bigint[])",
                schema.table(SHARES)
            ))
            .bind(secret_id)
            .bind(channel_id)
            .bind(&versions)
            .execute(self.stores.pool())
            .await
            .map_err(share_backend)?;
            Ok(())
        })
    }

    fn remove_versions_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, Vec<u32>)],
    ) -> ShareStoreFuture<'_, ()> {
        let (channel_ids, versions): (Vec<i64>, Vec<i64>) = entries
            .iter()
            .flat_map(|(channel_id, versions)| {
                versions
                    .iter()
                    .map(move |v| (u64_to_sql(channel_id.0), version_to_sql(*v)))
            })
            .unzip();
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            if versions.is_empty() {
                return Ok(());
            }
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND (channel_id, version) IN \
                 (SELECT * FROM unnest($2::BIGINT[], $3::BIGINT[]))",
                schema.table(SHARES)
            ))
            .bind(secret_id)
            .bind(&channel_ids)
            .bind(&versions)
            .execute(self.stores.pool())
            .await
            .map_err(share_backend)?;
            Ok(())
        })
    }

    fn keep_version(&self, _secret_id: u64, version: u32) -> ShareStoreFuture<'_, u32> {
        Box::pin(async move {
            self.stores.ready().await.map_err(share_backend)?;
            Ok(version.saturating_sub(1))
        })
    }
}

/// A [`Share`] from the columns of a `shares` row.
fn row_to_share(
    (share_secret_id, version, bytes, subshares, threshold): ShareRow,
) -> Result<Share, CodecError> {
    Ok(Share {
        secret_id: sql_to_u64(share_secret_id),
        version: sql_to_version(version)?,
        bytes,
        subshares: sql_to_subshares(subshares)?,
        threshold: sql_to_threshold(threshold)?,
    })
}

/// Stores `share` at `(secret_id, channel_id, share.version)`, replacing the
/// share already there.
async fn upsert<'e>(
    executor: impl PgExecutor<'e>,
    schema: &Schema,
    secret_id: u64,
    channel_id: ChannelId,
    share: &Share,
) -> Result<(), ShareStoreError> {
    // `share.secret_id` is the Owner's id and differs from the partition
    // whenever this peer holds someone else's share, so it goes in its own
    // column rather than into the key. See `DeRecShareStore::save`.
    sqlx::query(&format!(
        "INSERT INTO {} (secret_id, channel_id, version, share_secret_id, bytes, subshares, threshold) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT ON CONSTRAINT shares_uniq DO UPDATE SET
             share_secret_id = EXCLUDED.share_secret_id,
             bytes           = EXCLUDED.bytes,
             subshares       = EXCLUDED.subshares,
             threshold       = EXCLUDED.threshold",
        schema.table(SHARES)
    ))
    .bind(u64_to_sql(secret_id))
    .bind(u64_to_sql(channel_id.0))
    .bind(version_to_sql(share.version))
    .bind(u64_to_sql(share.secret_id))
    .bind(&share.bytes)
    .bind(subshares_to_sql(share.subshares))
    .bind(threshold_to_sql(share.threshold))
    .execute(executor)
    .await
    .map_err(share_backend)?;
    Ok(())
}

#[cfg(test)]
mod tests;
