// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use super::PostgresStores;
use crate::PostgresStoresError;
use crate::test_support::{database_url, drop_schema, fresh_stores, test_stores};

async fn execute(pg: &PostgresStores, sql: &str) {
    sqlx::query(sql)
        .execute(pg.pool())
        .await
        .expect("test statement");
}

#[tokio::test]
async fn run_migrations_from_empty_then_verify_ok() {
    let Some(pg) = fresh_stores().await else {
        return;
    };

    pg.run_migrations().await.expect("migrations from empty");
    pg.verify_schema().await.expect("schema verifies");

    drop_schema(&pg).await;
}

/// Records the target of every event, so a test can see what a call logged.
#[derive(Clone, Default)]
struct Targets(Arc<Mutex<Vec<String>>>);

impl Subscriber for Targets {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        self.0
            .lock()
            .unwrap()
            .push(event.metadata().target().to_owned());
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Migrating a schema that is already up to date is silent: the server's
/// "already exists, skipping" notices are not logged on every start.
#[tokio::test]
async fn run_migrations_on_a_migrated_schema_logs_no_server_notice() {
    let Some(pg) = test_stores().await else {
        return;
    };
    let targets = Targets::default();

    {
        let _guard = tracing::subscriber::set_default(targets.clone());
        pg.run_migrations().await.expect("second run");
    }

    let notices: Vec<String> = targets
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|target| target.as_str() == "sqlx::postgres::notice")
        .cloned()
        .collect();
    assert!(notices.is_empty(), "logged {} notice(s)", notices.len());

    drop_schema(&pg).await;
}

#[tokio::test]
async fn run_migrations_is_idempotent() {
    let Some(pg) = test_stores().await else {
        return;
    };

    pg.run_migrations().await.expect("second run");
    pg.run_migrations().await.expect("third run");
    pg.verify_schema().await.expect("schema verifies");

    drop_schema(&pg).await;
}

#[tokio::test]
async fn concurrent_run_migrations_both_succeed() {
    let Some(pg) = fresh_stores().await else {
        return;
    };

    let first = tokio::spawn({
        let pg = pg.clone();
        async move { pg.run_migrations().await }
    });
    let second = tokio::spawn({
        let pg = pg.clone();
        async move { pg.run_migrations().await }
    });

    first.await.expect("task").expect("first migration run");
    second.await.expect("task").expect("second migration run");
    pg.verify_schema().await.expect("schema verifies");

    drop_schema(&pg).await;
}

#[tokio::test]
async fn verify_on_empty_schema_is_not_initialised() {
    let Some(pg) = fresh_stores().await else {
        return;
    };

    match &pg.verify_schema().await {
        Err(error @ PostgresStoresError::NotInitialised { schema }) => {
            assert_eq!(schema, pg.schema());
            let message = error.to_string();
            assert!(message.contains("_sqlx_migrations"), "{message}");
            assert!(message.contains("skip_schema_check"), "{message}");
        }
        other => panic!("expected NotInitialised, got {other:?}"),
    }

    drop_schema(&pg).await;
}

#[tokio::test]
async fn verify_reports_missing_migration() {
    let Some(pg) = test_stores().await else {
        return;
    };
    let table = pg.inner.schema.table("_sqlx_migrations");
    execute(&pg, &format!("DELETE FROM {table} WHERE version = 4")).await;

    match pg.verify_schema().await {
        Err(PostgresStoresError::Behind {
            missing: 4,
            required: 4,
            ..
        }) => {}
        other => panic!("expected Behind, got {other:?}"),
    }

    drop_schema(&pg).await;
}

#[tokio::test]
async fn verify_reports_dirty_migration() {
    let Some(pg) = test_stores().await else {
        return;
    };
    let table = pg.inner.schema.table("_sqlx_migrations");
    execute(
        &pg,
        &format!("UPDATE {table} SET success = false WHERE version = 2"),
    )
    .await;

    match pg.verify_schema().await {
        Err(PostgresStoresError::Dirty { version: 2, .. }) => {}
        other => panic!("expected Dirty, got {other:?}"),
    }

    drop_schema(&pg).await;
}

#[tokio::test]
async fn verify_reports_checksum_mismatch() {
    let Some(pg) = test_stores().await else {
        return;
    };
    let table = pg.inner.schema.table("_sqlx_migrations");
    execute(
        &pg,
        &format!("UPDATE {table} SET checksum = '\\x00'::bytea WHERE version = 1"),
    )
    .await;

    match pg.verify_schema().await {
        Err(PostgresStoresError::ChecksumMismatch { version: 1, .. }) => {}
        other => panic!("expected ChecksumMismatch, got {other:?}"),
    }

    drop_schema(&pg).await;
}

#[tokio::test]
async fn verify_accepts_newer_applied_versions() {
    let Some(pg) = test_stores().await else {
        return;
    };
    let table = pg.inner.schema.table("_sqlx_migrations");
    execute(
        &pg,
        &format!(
            "INSERT INTO {table} (version, description, success, checksum, execution_time) \
             VALUES (9999, 'future', true, '\\x00'::bytea, 0)"
        ),
    )
    .await;

    pg.verify_schema().await.expect("newer versions accepted");

    drop_schema(&pg).await;
}

#[tokio::test]
async fn run_migrations_accepts_newer_applied_versions() {
    let Some(pg) = test_stores().await else {
        return;
    };
    let table = pg.inner.schema.table("_sqlx_migrations");
    execute(
        &pg,
        &format!(
            "INSERT INTO {table} (version, description, success, checksum, execution_time) \
             VALUES (9999, 'future', true, '\\x00'::bytea, 0)"
        ),
    )
    .await;

    pg.run_migrations()
        .await
        .expect("newer versions left alone");
    pg.verify_schema().await.expect("schema verifies");

    drop_schema(&pg).await;
}

#[tokio::test]
async fn from_pool_leaves_app_search_path_untouched() {
    let Some(url) = database_url() else { return };
    let app_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("app pool");
    let before: String = sqlx::query_scalar("SHOW search_path")
        .fetch_one(&app_pool)
        .await
        .expect("search_path");

    let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
    let pg = PostgresStores::builder()
        .pool(app_pool.clone())
        .schema(schema)
        .connect()
        .await
        .expect("context over the app pool");
    pg.run_migrations().await.expect("migrations");

    let after: String = sqlx::query_scalar("SHOW search_path")
        .fetch_one(&app_pool)
        .await
        .expect("search_path");
    assert_eq!(after, before);

    drop_schema(&pg).await;
}

#[tokio::test]
async fn from_pool_uses_the_default_schema() {
    let Some(url) = database_url() else { return };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("app pool");

    let pg = PostgresStores::from_pool(pool).await.expect("context");
    assert_eq!(pg.schema(), "derec");
}

#[tokio::test]
async fn connect_to_unreachable_database_fails_cleanly() {
    let attempt = PostgresStores::builder()
        .connect_options(PgConnectOptions::new().host("127.0.0.1").port(1))
        .pool_options(PgPoolOptions::new().acquire_timeout(Duration::from_secs(2)))
        .connect();

    match tokio::time::timeout(Duration::from_secs(10), attempt).await {
        Ok(Err(PostgresStoresError::Connect(_))) => {}
        Ok(other) => panic!("expected Connect, got {:?}", other.map(|_| ())),
        Err(_) => panic!("connect did not fail within 10 s"),
    }
}

#[tokio::test]
async fn invalid_schema_name_is_rejected_before_connecting() {
    match PostgresStores::builder().schema("Bad").connect().await {
        Err(PostgresStoresError::InvalidSchemaName(name)) => assert_eq!(name, "Bad"),
        other => panic!("expected InvalidSchemaName, got {:?}", other.map(|_| ())),
    }
}

#[tokio::test]
async fn ready_skips_the_check_when_disabled() {
    let Some(url) = database_url() else { return };
    let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
    let pg = PostgresStores::builder()
        .connect_options(url.parse().expect("DATABASE_URL"))
        .schema(schema)
        .skip_schema_check()
        .connect()
        .await
        .expect("context");

    pg.ready().await.expect("check skipped");
}

#[tokio::test]
async fn ready_does_not_cache_a_failure() {
    let Some(pg) = fresh_stores().await else {
        return;
    };

    assert!(matches!(
        pg.ready().await,
        Err(PostgresStoresError::NotInitialised { .. })
    ));
    pg.run_migrations().await.expect("migrations");
    pg.ready().await.expect("ready after migrating");

    drop_schema(&pg).await;
}

#[tokio::test]
async fn run_migrations_without_database_create_privilege() {
    let Some(url) = database_url() else { return };
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("admin pool");
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let role = format!("derec_lp_{suffix}");
    let schema = format!("t_{suffix}");
    for sql in [
        format!("CREATE ROLE \"{role}\" NOLOGIN"),
        format!("CREATE SCHEMA \"{schema}\" AUTHORIZATION \"{role}\""),
    ] {
        sqlx::query(&sql).execute(&admin).await.expect("setup");
    }

    let set_role = format!("SET ROLE \"{role}\"");
    let restricted = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _| {
            let set_role = set_role.clone();
            Box::pin(async move {
                sqlx::query(&set_role).execute(conn).await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("restricted pool");
    let pg = PostgresStores::builder()
        .pool(restricted.clone())
        .schema(schema.clone())
        .connect()
        .await
        .expect("context");
    let first = pg.run_migrations().await;
    let second = pg.run_migrations().await;
    let verified = pg.verify_schema().await;
    restricted.close().await;

    for sql in [
        format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"),
        format!("DROP ROLE IF EXISTS \"{role}\""),
    ] {
        sqlx::query(&sql).execute(&admin).await.expect("cleanup");
    }

    first.expect("migrations into a pre-created schema the role owns");
    second.expect("re-run with nothing pending");
    verified.expect("schema verifies");
}

#[test]
fn builder_debug_does_not_print_password() {
    let builder =
        PostgresStores::builder().connect_options(PgConnectOptions::new().password("hunter2"));

    assert!(!format!("{builder:?}").contains("hunter2"));
}
