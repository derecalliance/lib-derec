// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Errors from setting up the Postgres stores: connecting, migrating and
//! checking the schema version.

use sqlx::migrate::MigrateError;

/// Why connecting, migrating or checking the DeRec schema failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PostgresStoresError {
    /// The schema name is not a lowercase Postgres identifier of at most 63
    /// characters (`[a-z_][a-z0-9_]*`).
    #[error(
        "invalid schema name {0:?}: use 1 to 63 lowercase letters, digits or underscores, not starting with a digit"
    )]
    InvalidSchemaName(String),

    /// The pool could not be opened, or a supplied pool could not reach the
    /// database.
    #[error(
        "could not connect to Postgres; check the connection settings and that the server is reachable"
    )]
    Connect(#[source] sqlx::Error),

    /// Applying the migrations failed.
    #[error("running the DeRec migrations failed")]
    Migrate(#[source] MigrateError),

    /// The schema holds no sqlx migration history (`_sqlx_migrations`):
    /// migrations were never run against it, or another tool manages it.
    #[error(
        "schema {schema} has no sqlx migration history (_sqlx_migrations); run migrations, or use skip_schema_check if another tool manages the schema"
    )]
    NotInitialised {
        /// The schema that was checked.
        schema: String,
    },

    /// A migration this crate ships has not been applied.
    #[error(
        "schema {schema} is missing migration {missing} (plugin needs {required}); run migrations"
    )]
    Behind {
        /// The schema that was checked.
        schema: String,
        /// The first migration version not applied.
        missing: i64,
        /// The newest migration version this crate ships.
        required: i64,
    },

    /// A migration started but did not finish.
    #[error(
        "schema {schema} has a failed migration {version}; repair the schema by hand, then run migrations"
    )]
    Dirty {
        /// The schema that was checked.
        schema: String,
        /// The version of the failed migration.
        version: i64,
    },

    /// An applied migration differs from the one this crate ships.
    #[error(
        "schema {schema} applied a different migration {version} than this plugin ships; the schema was migrated by another version or edited"
    )]
    ChecksumMismatch {
        /// The schema that was checked.
        schema: String,
        /// The version whose checksum differs.
        version: i64,
    },

    /// A query against the database failed.
    #[error("query against Postgres failed")]
    Query(#[source] sqlx::Error),
}
