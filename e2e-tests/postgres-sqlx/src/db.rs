// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::env;

use derec_postgres_sqlx::PostgresStores;
use derec_postgres_sqlx::sqlx;
use derec_postgres_sqlx::sqlx::PgPool;
use derec_postgres_sqlx::sqlx::postgres::PgPoolOptions;
use tokio::sync::OnceCell;
use uuid::Uuid;

/// Schema-name prefix. The startup-side cleanup walks
/// `information_schema.schemata` for everything matching this prefix
/// and drops it, so stale schemas from previous runs do not pile up.
const SCHEMA_PREFIX: &str = "peer_";

/// Upper bound on the shared pool. Every isolated database draws from the
/// same pool, so it is sized for the concurrent flows.
const MAX_CONNECTIONS: u32 = 32;

/// One pool for the whole run; every isolated database is a schema on it.
static POOL: OnceCell<PgPool> = OnceCell::const_new();

async fn shared_pool() -> PgPool {
    POOL.get_or_init(|| async {
        let url = env::var("DATABASE_URL").unwrap_or_else(|_| {
            panic!(
                "DATABASE_URL is not set. Start the database with \
                 `docker compose up -d --wait` in e2e-tests/postgres-sqlx and run with \
                 DATABASE_URL=postgres://postgres:postgres@localhost:15433/derec_test"
            )
        });
        PgPoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .connect(&url)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "failed to connect to Postgres at {url}: {e}\n\
                     Did you run `docker compose up -d --wait` in e2e-tests/postgres-sqlx?"
                )
            })
    })
    .await
    .clone()
}

pub struct Database {
    stores: PostgresStores,
}

impl Database {
    /// Open a fresh isolated database: a new `peer_*` schema on the shared
    /// pool, migrated through the plugin.
    pub async fn open_isolated() -> Self {
        let schema = format!("{SCHEMA_PREFIX}{}", Uuid::new_v4().simple());
        let stores = PostgresStores::builder()
            .pool(shared_pool().await)
            .schema(schema.as_str())
            .connect()
            .await
            .unwrap_or_else(|e| panic!("connecting stores for schema {schema} failed: {e}"));
        stores
            .run_migrations()
            .await
            .unwrap_or_else(|e| panic!("migrating schema {schema} failed: {e}"));
        Self { stores }
    }

    pub fn stores(&self) -> PostgresStores {
        self.stores.clone()
    }

    pub fn pool(&self) -> &PgPool {
        self.stores.pool()
    }
}

/// Drop every `peer_*` schema left over from previous runs. Called
/// once at the start of `main()` so accumulated schemas from earlier
/// invocations don't bloat the database. Errors are surfaced as
/// panics — this is a e2e-test harness, not production code.
pub async fn cleanup_stale_schemas() {
    let pool = shared_pool().await;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT schema_name::TEXT FROM information_schema.schemata WHERE schema_name LIKE $1",
    )
    .bind(format!("{SCHEMA_PREFIX}%"))
    .fetch_all(&pool)
    .await
    .expect("listing schemas failed");
    let count = names.len();
    for name in names {
        sqlx::query(&format!(r#"DROP SCHEMA "{name}" CASCADE"#))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("dropping schema {name} failed: {e}"));
    }
    if count > 0 {
        println!("[postgres-sqlx] dropped {count} stale schema(s) from previous runs");
    }
}

/// `u64` → `i64` with the same bit pattern, for `BIGINT` columns.
pub fn u64_to_sql(value: u64) -> i64 {
    value as i64
}
