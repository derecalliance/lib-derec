// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! # DeRec Postgres stores (sqlx)
//!
//! Postgres implementations of the stores a DeRec protocol instance needs,
//! built on [`sqlx`].
//!
//! [`PostgresStores`] is the entry point: it holds the connection pool and
//! the schema the DeRec tables live in, and is cheap to clone.
//!
//! ```no_run
//! # async fn example(url: &str) -> Result<(), derec_postgres_sqlx::PostgresStoresError> {
//! use derec_postgres_sqlx::PostgresStores;
//!
//! let pg = PostgresStores::connect(url).await?;
//! pg.run_migrations().await?;
//! # Ok(())
//! # }
//! ```
//!
//! `PostgresStores` implements `IntoDeRecStores`, so it goes straight to
//! the protocol builder's `with_stores`:
//!
//! ```ignore
//! let protocol = DeRecProtocolBuilder::new(secret_id)
//!     .with_stores(pg)
//!     .with_transport(my_transport)
//!     .with_own_transports(["https://me.example.com"])
//!     .build()?;
//! ```
//!
//! [`PgChannelStore`], [`PgShareStore`], [`PgSecretStore`],
//! [`PgUserSecretStore`] and [`PgStateStore`] are the five stores it splits
//! into; each can also be built on its own with `new`. One
//! `PostgresStores` serves any number of `secret_id`s, and serialising
//! concurrent work on the same channel or secret is the application's job.
//!
//! # Key material at rest
//!
//! Key material is stored unencrypted. Protection at rest is the
//! application's responsibility.
//!
//! Connecting never touches the schema. Migrations run only when
//! [`PostgresStores::run_migrations`] is called, so an application that
//! migrates during deployment never calls it at runtime. The schema version
//! is checked once, on first use; [`PostgresStores::verify_schema`] runs the
//! same check on demand; the builder's `skip_schema_check` turns the
//! first-use check off for applications that manage the schema themselves.

mod codec;
mod context;
mod error;
mod schema;
mod stores;
#[cfg(test)]
mod test_support;

pub use sqlx;

pub use context::{PostgresStores, PostgresStoresBuilder};
pub use error::PostgresStoresError;
pub use stores::channel::PgChannelStore;
pub use stores::secret::PgSecretStore;
pub use stores::share::PgShareStore;
pub use stores::state::PgStateStore;
pub use stores::user_secret::PgUserSecretStore;

/// The DeRec schema migrations, embedded from the crate's `migrations/`
/// folder.
///
/// The same files ship as plain `.sql` in the published crate for teams that
/// manage migrations with another tool; run them in order with `search_path`
/// set to the target schema. [`PostgresStores::run_migrations`] applies this
/// migrator to the configured schema.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
