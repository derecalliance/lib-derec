// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The channel store: helper channels, replica-group members and the
//! channel-link graph.

use std::collections::{HashSet, VecDeque};

use derec_types::models::{
    ChannelId, ChannelQuery, ChannelRecord, ChannelStoreError, HelperChannel, HelperFilter,
    ReplicaFilter, ReplicaMember,
};
use derec_types::traits::{ChannelStoreFuture, DeRecChannelStore};
use sqlx::PgExecutor;

use crate::codec::{
    channel_status_tag, decode_helper, decode_member, encode_channel, replica_role_tag,
    sender_kind_tag, sql_to_u64, u64_to_sql,
};
use crate::context::PostgresStores;
use crate::schema::Schema;
use crate::stores::channel_backend;

/// Helper channels, keyed by `(secret_id, channel_id)`.
const CHANNELS: &str = "channels";

/// Replica-group members, keyed by `(secret_id, replica_id)`.
const REPLICA_MEMBERS: &str = "replica_members";

/// The channel-link graph, one row per direction of each edge.
const CHANNEL_LINKS: &str = "channel_links";

/// A [`DeRecChannelStore`] over the `channels`, `replica_members` and
/// `channel_links` tables of a [`PostgresStores`] schema.
///
/// Helper channels and replica members live in separate tables because they
/// are keyed differently: a member is addressed by `replica_id` alone, since
/// every member of a group shares one channel and a member keeps its identity
/// while its channel changes during a handover. Each record is stored as
/// JSON, with its status and role also projected into columns so filtered
/// listings are answered by the query.
///
/// Every call first checks the schema version once per [`PostgresStores`];
/// a schema that is not migrated fails with
/// [`ChannelStoreError::Backend`] carrying the reason.
#[derive(Debug, Clone)]
pub struct PgChannelStore {
    stores: PostgresStores,
}

impl PgChannelStore {
    /// A channel store over `stores`' pool and schema.
    pub fn new(stores: PostgresStores) -> Self {
        Self { stores }
    }
}

impl DeRecChannelStore for PgChannelStore {
    fn load(
        &self,
        secret_id: u64,
        query: ChannelQuery,
    ) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            let pool = self.stores.pool();
            match query {
                ChannelQuery::Helper { channel_id } => {
                    let data: Option<Vec<u8>> = sqlx::query_scalar(&format!(
                        "SELECT data FROM {} WHERE secret_id = $1 AND channel_id = $2",
                        schema.table(CHANNELS)
                    ))
                    .bind(secret_id)
                    .bind(u64_to_sql(channel_id.0))
                    .fetch_optional(pool)
                    .await
                    .map_err(channel_backend)?;
                    data.map(|bytes| decode_helper(&bytes).map(ChannelRecord::Helper))
                        .transpose()
                        .map_err(channel_backend)
                }
                ChannelQuery::Replica { replica_id, .. } => {
                    let data: Option<Vec<u8>> = sqlx::query_scalar(&format!(
                        "SELECT data FROM {} WHERE secret_id = $1 AND replica_id = $2",
                        schema.table(REPLICA_MEMBERS)
                    ))
                    .bind(secret_id)
                    .bind(u64_to_sql(replica_id.get()))
                    .fetch_optional(pool)
                    .await
                    .map_err(channel_backend)?;
                    data.map(|bytes| decode_member(&bytes).map(ChannelRecord::Replica))
                        .transpose()
                        .map_err(channel_backend)
                }
            }
        })
    }

    fn save(&mut self, secret_id: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            upsert(self.stores.pool(), schema, secret_id, &record).await
        })
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        records: Vec<ChannelRecord>,
    ) -> ChannelStoreFuture<'_, ()> {
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            let mut tx = self.stores.pool().begin().await.map_err(channel_backend)?;
            for record in &records {
                upsert(&mut *tx, schema, secret_id, record).await?;
            }
            tx.commit().await.map_err(channel_backend)
        })
    }

    fn remove(&mut self, secret_id: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            let pool = self.stores.pool();
            let affected = match query {
                ChannelQuery::Helper { channel_id } => {
                    let channel_id = u64_to_sql(channel_id.0);
                    let mut tx = pool.begin().await.map_err(channel_backend)?;
                    let removed = sqlx::query(&format!(
                        "DELETE FROM {} WHERE secret_id = $1 AND channel_id = $2",
                        schema.table(CHANNELS)
                    ))
                    .bind(secret_id)
                    .bind(channel_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(channel_backend)?;
                    sqlx::query(&format!(
                        "DELETE FROM {} WHERE secret_id = $1 AND (a = $2 OR b = $2)",
                        schema.table(CHANNEL_LINKS)
                    ))
                    .bind(secret_id)
                    .bind(channel_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(channel_backend)?;
                    tx.commit().await.map_err(channel_backend)?;
                    removed.rows_affected()
                }
                ChannelQuery::Replica { replica_id, .. } => sqlx::query(&format!(
                    "DELETE FROM {} WHERE secret_id = $1 AND replica_id = $2",
                    schema.table(REPLICA_MEMBERS)
                ))
                .bind(secret_id)
                .bind(u64_to_sql(replica_id.get()))
                .execute(pool)
                .await
                .map_err(channel_backend)?
                .rows_affected(),
            };
            Ok(affected > 0)
        })
    }

    fn remove_many(
        &mut self,
        secret_id: u64,
        queries: &[ChannelQuery],
    ) -> ChannelStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        let (helpers, members) = split_queries(queries);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            let mut tx = self.stores.pool().begin().await.map_err(channel_backend)?;
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND channel_id = ANY($2)",
                schema.table(CHANNELS)
            ))
            .bind(secret_id)
            .bind(&helpers)
            .execute(&mut *tx)
            .await
            .map_err(channel_backend)?;
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND (a = ANY($2) OR b = ANY($2))",
                schema.table(CHANNEL_LINKS)
            ))
            .bind(secret_id)
            .bind(&helpers)
            .execute(&mut *tx)
            .await
            .map_err(channel_backend)?;
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1 AND replica_id = ANY($2)",
                schema.table(REPLICA_MEMBERS)
            ))
            .bind(secret_id)
            .bind(&members)
            .execute(&mut *tx)
            .await
            .map_err(channel_backend)?;
            tx.commit().await.map_err(channel_backend)
        })
    }

    fn helpers(
        &self,
        secret_id: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        let secret_id = u64_to_sql(secret_id);
        let ids: Vec<i64> = filter.ids.iter().map(|c| u64_to_sql(c.0)).collect();
        let status: Vec<i16> = filter
            .status
            .iter()
            .map(|s| channel_status_tag(*s) as i16)
            .collect();
        let role: Option<i16> = filter.role.map(|r| sender_kind_tag(r) as i16);
        let exclude: Vec<i64> = filter.exclude.iter().map(|c| u64_to_sql(c.0)).collect();
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            // One statement whatever the filter holds: an empty array
            // restricts nothing, which is what an empty `ChannelFilter` field
            // means.
            let rows: Vec<Vec<u8>> = sqlx::query_scalar(&format!(
                "SELECT data FROM {}
                 WHERE secret_id = $1
                   AND (cardinality($2::bigint[]) = 0 OR channel_id = ANY($2))
                   AND (cardinality($3::smallint[]) = 0 OR status = ANY($3))
                   AND ($4::smallint IS NULL OR peer_role = $4)
                   AND NOT (channel_id = ANY($5::bigint[]))",
                schema.table(CHANNELS)
            ))
            .bind(secret_id)
            .bind(&ids)
            .bind(&status)
            .bind(role)
            .bind(&exclude)
            .fetch_all(self.stores.pool())
            .await
            .map_err(channel_backend)?;
            rows.iter()
                .map(|bytes| decode_helper(bytes))
                .collect::<Result<_, _>>()
                .map_err(channel_backend)
        })
    }

    fn replicas(
        &self,
        secret_id: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        let secret_id = u64_to_sql(secret_id);
        let ids: Vec<i64> = filter.ids.iter().map(|r| u64_to_sql(r.get())).collect();
        let status: Vec<i16> = filter
            .status
            .iter()
            .map(|s| channel_status_tag(*s) as i16)
            .collect();
        let role: Option<i16> = filter.role.map(|r| replica_role_tag(r) as i16);
        let exclude: Vec<i64> = filter.exclude.iter().map(|r| u64_to_sql(r.get())).collect();
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            // Ordered deliberately: this order picks the successor when the
            // group's source is removed, and an unordered SELECT would leave
            // that to the planner. See `DeRecChannelStore::replicas`.
            let rows: Vec<Vec<u8>> = sqlx::query_scalar(&format!(
                "SELECT data FROM {}
                 WHERE secret_id = $1
                   AND (cardinality($2::bigint[]) = 0 OR replica_id = ANY($2))
                   AND (cardinality($3::smallint[]) = 0 OR status = ANY($3))
                   AND ($4::smallint IS NULL OR role = $4)
                   AND NOT (replica_id = ANY($5::bigint[]))
                 ORDER BY replica_id",
                schema.table(REPLICA_MEMBERS)
            ))
            .bind(secret_id)
            .bind(&ids)
            .bind(&status)
            .bind(role)
            .bind(&exclude)
            .fetch_all(self.stores.pool())
            .await
            .map_err(channel_backend)?;
            rows.iter()
                .map(|bytes| decode_member(bytes))
                .collect::<Result<_, _>>()
                .map_err(channel_backend)
        })
    }

    fn link_channel(
        &mut self,
        secret_id: u64,
        a: ChannelId,
        b: ChannelId,
    ) -> ChannelStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        let a = u64_to_sql(a.0);
        let b = u64_to_sql(b.0);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            if a == b {
                return Ok(());
            }
            let insert = format!(
                "INSERT INTO {} (secret_id, a, b) VALUES ($1, $2, $3)
                 ON CONFLICT DO NOTHING",
                schema.table(CHANNEL_LINKS)
            );
            let mut tx = self.stores.pool().begin().await.map_err(channel_backend)?;
            for (from, to) in [(a, b), (b, a)] {
                sqlx::query(&insert)
                    .bind(secret_id)
                    .bind(from)
                    .bind(to)
                    .execute(&mut *tx)
                    .await
                    .map_err(channel_backend)?;
            }
            tx.commit().await.map_err(channel_backend)
        })
    }

    fn linked_channels(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        let secret_id = u64_to_sql(secret_id);
        let start = channel_id.0;
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(channel_backend)?;
            let neighbours = format!(
                "SELECT b FROM {} WHERE secret_id = $1 AND a = $2",
                schema.table(CHANNEL_LINKS)
            );
            let mut visited: HashSet<u64> = HashSet::new();
            let mut queue: VecDeque<u64> = VecDeque::from([start]);
            while let Some(current) = queue.pop_front() {
                if !visited.insert(current) {
                    continue;
                }
                let next: Vec<i64> = sqlx::query_scalar(&neighbours)
                    .bind(secret_id)
                    .bind(u64_to_sql(current))
                    .fetch_all(self.stores.pool())
                    .await
                    .map_err(channel_backend)?;
                queue.extend(
                    next.into_iter()
                        .map(sql_to_u64)
                        .filter(|id| !visited.contains(id)),
                );
            }
            Ok(visited.into_iter().map(ChannelId).collect())
        })
    }
}

/// The helper channel ids and the replica member ids `queries` address, as
/// SQL integers.
fn split_queries(queries: &[ChannelQuery]) -> (Vec<i64>, Vec<i64>) {
    let mut helpers = Vec::new();
    let mut members = Vec::new();
    for query in queries {
        match *query {
            ChannelQuery::Helper { channel_id } => helpers.push(u64_to_sql(channel_id.0)),
            ChannelQuery::Replica { replica_id, .. } => members.push(u64_to_sql(replica_id.get())),
        }
    }
    (helpers, members)
}

/// Inserts `record` at its own key, or replaces the record already there.
async fn upsert<'e>(
    executor: impl PgExecutor<'e>,
    schema: &Schema,
    secret_id: u64,
    record: &ChannelRecord,
) -> Result<(), ChannelStoreError> {
    let secret_id = u64_to_sql(secret_id);
    let bytes = encode_channel(record).map_err(channel_backend)?;
    match record {
        ChannelRecord::Helper(helper) => {
            let sql = format!(
                "INSERT INTO {} (secret_id, channel_id, status, peer_role, data)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (secret_id, channel_id) DO UPDATE SET
                     status = EXCLUDED.status,
                     peer_role = EXCLUDED.peer_role,
                     data = EXCLUDED.data",
                schema.table(CHANNELS)
            );
            sqlx::query(&sql)
                .bind(secret_id)
                .bind(u64_to_sql(helper.channel_id.0))
                .bind(channel_status_tag(helper.status) as i16)
                .bind(sender_kind_tag(helper.peer_role) as i16)
                .bind(bytes)
                .execute(executor)
                .await
        }
        ChannelRecord::Replica(member) => {
            let sql = format!(
                "INSERT INTO {}
                     (secret_id, replica_id, channel_id, status, role, data)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (secret_id, replica_id) DO UPDATE SET
                     channel_id = EXCLUDED.channel_id,
                     status = EXCLUDED.status,
                     role = EXCLUDED.role,
                     data = EXCLUDED.data",
                schema.table(REPLICA_MEMBERS)
            );
            sqlx::query(&sql)
                .bind(secret_id)
                .bind(u64_to_sql(member.replica_id.get()))
                .bind(u64_to_sql(member.channel_id.0))
                .bind(channel_status_tag(member.status) as i16)
                .bind(replica_role_tag(member.role) as i16)
                .bind(bytes)
                .execute(executor)
                .await
        }
    }
    .map_err(channel_backend)?;
    Ok(())
}

#[cfg(test)]
mod tests;
