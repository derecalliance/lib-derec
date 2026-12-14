// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! `PostgresStores` handed to the protocol builder.

use std::env;

use derec_library::protocol::{DeRecProtocolBuilder, DeRecStores, DeRecTransport, TransportFuture};
use derec_postgres_sqlx::{PostgresStores, sqlx};
use derec_proto::TransportProtocol;
use uuid::Uuid;

struct NoopTransport;

impl DeRecTransport for NoopTransport {
    fn send(&self, _endpoints: &[TransportProtocol], _message: Vec<u8>) -> TransportFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

/// A migrated `PostgresStores` in a new schema, or `None` after printing why
/// the test is skipped.
async fn migrated_stores() -> Option<PostgresStores> {
    let Ok(url) = env::var("DATABASE_URL") else {
        println!("skipping: DATABASE_URL not set");
        return None;
    };
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let options = url.parse().expect("DATABASE_URL is a Postgres URL");
    let pg = PostgresStores::builder()
        .connect_options(options)
        .schema(schema)
        .connect()
        .await
        .expect("connect to DATABASE_URL");
    pg.run_migrations().await.expect("run migrations");
    Some(pg)
}

async fn drop_schema(pg: &PostgresStores) {
    sqlx::query(&format!(
        "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
        pg.schema()
    ))
    .execute(pg.pool())
    .await
    .expect("drop test schema");
}

#[tokio::test]
async fn with_stores_builds_a_protocol() {
    let Some(pg) = migrated_stores().await else {
        return;
    };

    let protocol = DeRecProtocolBuilder::new(1)
        .with_stores(pg.clone())
        .with_transport(NoopTransport)
        .with_own_transports(["https://me.example"])
        .build();
    assert!(protocol.is_ok());

    drop_schema(&pg).await;
}

#[tokio::test]
async fn from_destructures_and_overrides_one_store() {
    let Some(pg) = migrated_stores().await else {
        return;
    };

    let DeRecStores { shares, .. } = pg.clone().into();
    let protocol = DeRecProtocolBuilder::new(1)
        .with_stores(pg.clone())
        .with_share_store(shares)
        .with_transport(NoopTransport)
        .with_own_transports(["https://me.example"])
        .build();
    assert!(protocol.is_ok());

    drop_schema(&pg).await;
}
