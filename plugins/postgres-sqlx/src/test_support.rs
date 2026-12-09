// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Contexts over a real Postgres for the crate's tests, each in its own
//! throwaway schema so tests run in parallel without sharing rows.

use std::env;

use crate::PostgresStores;

/// `DATABASE_URL`, or `None` after printing why the test is skipped.
pub(crate) fn database_url() -> Option<String> {
    match env::var("DATABASE_URL") {
        Ok(url) => Some(url),
        Err(_) => {
            println!("skipping: DATABASE_URL not set");
            None
        }
    }
}

/// A context over `DATABASE_URL` in a new, unmigrated schema `t_<uuid>`.
pub(crate) async fn fresh_stores() -> Option<PostgresStores> {
    let url = database_url()?;
    let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
    let stores = PostgresStores::builder()
        .connect_options(url.parse().expect("DATABASE_URL is a Postgres URL"))
        .schema(schema)
        .connect()
        .await
        .expect("connect to DATABASE_URL");
    Some(stores)
}

/// [`fresh_stores`] with the crate's migrations applied.
pub(crate) async fn test_stores() -> Option<PostgresStores> {
    let stores = fresh_stores().await?;
    stores.run_migrations().await.expect("run migrations");
    Some(stores)
}

/// Drops the context's schema and everything in it.
pub(crate) async fn drop_schema(stores: &PostgresStores) {
    sqlx::query(&format!(
        "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
        stores.schema()
    ))
    .execute(stores.pool())
    .await
    .expect("drop test schema");
}
