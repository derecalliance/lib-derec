// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The user-secret store: the latest snapshot of the application's secrets,
//! one per `secret_id`.

use derec_types::models::UserSecrets;
use derec_types::traits::{DeRecUserSecretStore, ShareStoreFuture};

use crate::codec::{
    assemble_user_secrets, encode_user_secrets_payload, sql_to_threshold, sql_to_u64,
    sql_to_version, threshold_to_sql, u64_to_sql, version_to_sql,
};
use crate::context::PostgresStores;
use crate::stores::share_backend;

/// The latest user-secret snapshot, keyed by `secret_id`.
const USER_SECRETS: &str = "user_secrets";

/// The `version, description, payload, author_replica_id, threshold`
/// columns.
type UserSecretsRow = (i64, Option<String>, Vec<u8>, Option<i64>, Option<i64>);

/// A [`DeRecUserSecretStore`] over the `user_secrets` table of a
/// [`PostgresStores`] schema.
///
/// Holds one snapshot per `secret_id`; saving replaces it. The secret list
/// is stored as protobuf, the other fields in their own columns.
///
/// Every call first checks the schema version once per [`PostgresStores`];
/// a schema that is not migrated fails with
/// [`ShareStoreError::Backend`](derec_types::models::ShareStoreError::Backend)
/// carrying the reason.
#[derive(Debug, Clone)]
pub struct PgUserSecretStore {
    stores: PostgresStores,
}

impl PgUserSecretStore {
    /// A user-secret store over `stores`' pool and schema.
    pub fn new(stores: PostgresStores) -> Self {
        Self { stores }
    }
}

impl DeRecUserSecretStore for PgUserSecretStore {
    fn load_latest(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            let row: Option<UserSecretsRow> = sqlx::query_as(&format!(
                "SELECT version, description, payload, author_replica_id, threshold
                 FROM {} WHERE secret_id = $1",
                schema.table(USER_SECRETS)
            ))
            .bind(secret_id)
            .fetch_optional(self.stores.pool())
            .await
            .map_err(share_backend)?;
            row.map(|(version, description, payload, author, threshold)| {
                assemble_user_secrets(
                    sql_to_version(version)?,
                    description,
                    &payload,
                    author.map(sql_to_u64),
                    sql_to_threshold(threshold)?,
                )
            })
            .transpose()
            .map_err(share_backend)
        })
    }

    fn save_latest(&mut self, secret_id: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        let version = version_to_sql(value.version);
        let payload = encode_user_secrets_payload(&value.secrets);
        let author = value.author_replica_id.map(u64_to_sql);
        let threshold = threshold_to_sql(value.threshold);
        let description = value.description;
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            sqlx::query(&format!(
                "INSERT INTO {} (secret_id, version, description, payload, author_replica_id, threshold)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (secret_id) DO UPDATE SET
                     version           = EXCLUDED.version,
                     description       = EXCLUDED.description,
                     payload           = EXCLUDED.payload,
                     author_replica_id = EXCLUDED.author_replica_id,
                     threshold         = EXCLUDED.threshold",
                schema.table(USER_SECRETS)
            ))
            .bind(secret_id)
            .bind(version)
            .bind(description)
            .bind(payload)
            .bind(author)
            .bind(threshold)
            .execute(self.stores.pool())
            .await
            .map_err(share_backend)?;
            Ok(())
        })
    }

    fn remove(&mut self, secret_id: u64) -> ShareStoreFuture<'_, ()> {
        let secret_id = u64_to_sql(secret_id);
        Box::pin(async move {
            let schema = self.stores.ready_schema().await.map_err(share_backend)?;
            sqlx::query(&format!(
                "DELETE FROM {} WHERE secret_id = $1",
                schema.table(USER_SECRETS)
            ))
            .bind(secret_id)
            .execute(self.stores.pool())
            .await
            .map_err(share_backend)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
