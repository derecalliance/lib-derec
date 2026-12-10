// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The shared context every Postgres store works through: the pool, the
//! schema and the one-time schema version check.

use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use derec_types::traits::{DeRecStores, IntoDeRecStores};
use sqlx::error::BoxDynError;
use sqlx::migrate::{Migration, MigrationSource, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use tokio::sync::OnceCell;

use crate::MIGRATOR;
use crate::error::PostgresStoresError;
use crate::schema::Schema;
use crate::stores::channel::PgChannelStore;
use crate::stores::secret::PgSecretStore;
use crate::stores::share::PgShareStore;
use crate::stores::state::PgStateStore;
use crate::stores::user_secret::PgUserSecretStore;

/// Schema used when none is configured.
const DEFAULT_SCHEMA: &str = "derec";

/// Postgres error code for a relation that does not exist.
const UNDEFINED_TABLE: &str = "42P01";

/// Postgres error codes `CREATE SCHEMA IF NOT EXISTS` reports when another
/// session creates the same schema concurrently.
const CONCURRENT_SCHEMA_CREATION: [&str; 2] = ["23505", "42P06"];

/// Table in which sqlx records the applied migrations.
const MIGRATIONS_TABLE: &str = "_sqlx_migrations";

/// A connection pool and the schema the DeRec tables live in.
///
/// Cheap to clone: clones share the pool and the result of the schema
/// version check. Constructing one only connects; it never creates or
/// migrates the schema. Migrations run when [`run_migrations`] is called.
/// The schema version is checked once, on first use by a store, unless the
/// builder's [`skip_schema_check`] was set; [`verify_schema`] runs the same
/// check on demand.
///
/// Every query names the schema explicitly, so the pool's session settings
/// are never changed and a pool shared with the application stays as the
/// application configured it.
///
/// [`run_migrations`]: PostgresStores::run_migrations
/// [`verify_schema`]: PostgresStores::verify_schema
/// [`skip_schema_check`]: PostgresStoresBuilder::skip_schema_check
#[derive(Debug, Clone)]
pub struct PostgresStores {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    pool: PgPool,
    schema: Schema,
    check: bool,
    ready: OnceCell<()>,
}

impl PostgresStores {
    /// Opens a pool on `url` with default pool options, using the `derec`
    /// schema.
    ///
    /// # Errors
    ///
    /// [`PostgresStoresError::Connect`] if `url` is not a Postgres URL or the
    /// database cannot be reached.
    pub async fn connect(url: &str) -> Result<Self, PostgresStoresError> {
        let options = url
            .parse::<PgConnectOptions>()
            .map_err(PostgresStoresError::Connect)?;
        Self::builder().connect_options(options).connect().await
    }

    /// Wraps an existing pool, using the `derec` schema.
    ///
    /// The pool's session settings are left untouched. Use
    /// [`builder`](Self::builder) with [`PostgresStoresBuilder::pool`] for
    /// another schema.
    ///
    /// # Errors
    ///
    /// [`PostgresStoresError::Connect`] if the pool cannot reach the
    /// database.
    pub async fn from_pool(pool: PgPool) -> Result<Self, PostgresStoresError> {
        Self::builder().pool(pool).connect().await
    }

    /// A builder for full control over the connection, pool and schema.
    pub fn builder() -> PostgresStoresBuilder {
        PostgresStoresBuilder {
            connect_options: None,
            pool_options: None,
            pool: None,
            schema: DEFAULT_SCHEMA.to_owned(),
            check: true,
        }
    }

    /// Creates the schema if it does not exist and applies any pending
    /// migrations to it.
    ///
    /// A schema that already exists is used as is, so a role without the
    /// database-level `CREATE` privilege can migrate a schema created for
    /// it beforehand.
    ///
    /// Safe to call repeatedly and from several processes at once: sqlx
    /// serialises concurrent runs with a Postgres advisory lock. Runs on a
    /// dedicated connection whose `search_path` is set to the schema; that
    /// connection is closed afterwards instead of being returned to the
    /// pool.
    ///
    /// Applied migrations newer than this crate knows are left alone, so an
    /// older build can call this against a schema a newer build migrated.
    ///
    /// # Errors
    ///
    /// [`PostgresStoresError::Connect`] if no connection can be acquired,
    /// [`PostgresStoresError::Query`] if the schema cannot be created or
    /// selected, [`PostgresStoresError::Migrate`] if a migration fails.
    pub async fn run_migrations(&self) -> Result<(), PostgresStoresError> {
        let schema = self.inner.schema.as_str();
        let mut conn = self
            .inner
            .pool
            .acquire()
            .await
            .map_err(PostgresStoresError::Connect)?;
        conn.close_on_drop();

        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)")
                .bind(schema)
                .fetch_one(&mut *conn)
                .await
                .map_err(PostgresStoresError::Query)?;
        if !exists {
            let created = sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
                .execute(&mut *conn)
                .await;
            if let Err(error) = created
                && !is_concurrent_schema_creation(&error)
            {
                return Err(PostgresStoresError::Query(error));
            }
        }

        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&mut *conn)
            .await
            .map_err(PostgresStoresError::Query)?;
        // On an up-to-date schema the migrator's `IF NOT EXISTS` statements
        // raise "already exists, skipping" notices, which sqlx logs on every
        // start. This connection is closed below, so the setting never
        // reaches the pool.
        sqlx::query("SET client_min_messages TO warning")
            .execute(&mut *conn)
            .await
            .map_err(PostgresStoresError::Query)?;

        // Applied versions this build does not ship are accepted, so an
        // older build can run this against a schema a newer build migrated.
        let mut migrator = Migrator::new(ShippedMigrations)
            .await
            .map_err(PostgresStoresError::Migrate)?;
        migrator.set_ignore_missing(true);
        // `run_direct` keeps this future `Send` under `tokio::spawn`; `run`,
        // generic over `Acquire<'a>`, does not.
        migrator
            .run_direct(&mut *conn)
            .await
            .map_err(PostgresStoresError::Migrate)?;

        conn.close().await.map_err(PostgresStoresError::Query)
    }

    /// Checks that every migration this crate ships is applied, finished and
    /// unchanged in the schema.
    ///
    /// Applied migrations newer than this crate knows are accepted, so an
    /// older build keeps working against a schema a newer build migrated.
    ///
    /// # Errors
    ///
    /// [`PostgresStoresError::NotInitialised`] if the schema holds no
    /// migration history, [`PostgresStoresError::Behind`],
    /// [`PostgresStoresError::Dirty`] or
    /// [`PostgresStoresError::ChecksumMismatch`] for the first shipped
    /// migration that is missing, failed or different, and
    /// [`PostgresStoresError::Query`] if the history cannot be read.
    pub async fn verify_schema(&self) -> Result<(), PostgresStoresError> {
        let schema = self.inner.schema.as_str();
        let rows: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(&format!(
            "SELECT version, success, checksum FROM {}",
            self.inner.schema.table(MIGRATIONS_TABLE)
        ))
        .fetch_all(&self.inner.pool)
        .await
        .map_err(|error| {
            if database_error_code(&error).as_deref() == Some(UNDEFINED_TABLE) {
                PostgresStoresError::NotInitialised {
                    schema: schema.to_owned(),
                }
            } else {
                PostgresStoresError::Query(error)
            }
        })?;
        let applied: HashMap<i64, (bool, Vec<u8>)> = rows
            .into_iter()
            .map(|(version, success, checksum)| (version, (success, checksum)))
            .collect();

        let shipped = || {
            MIGRATOR
                .iter()
                .filter(|migration| !migration.migration_type.is_down_migration())
        };
        let required = shipped()
            .map(|migration| migration.version)
            .max()
            .unwrap_or(0);

        for migration in shipped() {
            match applied.get(&migration.version) {
                None => {
                    return Err(PostgresStoresError::Behind {
                        schema: schema.to_owned(),
                        missing: migration.version,
                        required,
                    });
                }
                Some((false, _)) => {
                    return Err(PostgresStoresError::Dirty {
                        schema: schema.to_owned(),
                        version: migration.version,
                    });
                }
                Some((true, checksum)) if checksum.as_slice() != &*migration.checksum => {
                    return Err(PostgresStoresError::ChecksumMismatch {
                        schema: schema.to_owned(),
                        version: migration.version,
                    });
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// The connection pool the stores use.
    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    /// The schema the DeRec tables live in.
    pub fn schema(&self) -> &str {
        self.inner.schema.as_str()
    }

    /// The validated schema for qualifying table names, once
    /// [`ready`](Self::ready) passed.
    pub(crate) async fn ready_schema(&self) -> Result<&Schema, PostgresStoresError> {
        self.ready().await?;
        Ok(&self.inner.schema)
    }

    /// Runs [`verify_schema`](Self::verify_schema) on first use, unless the
    /// check is skipped. A success is remembered by every clone; a failure
    /// is not, so the next call checks again.
    pub(crate) async fn ready(&self) -> Result<(), PostgresStoresError> {
        if !self.inner.check {
            return Ok(());
        }
        self.inner
            .ready
            .get_or_try_init(|| self.verify_schema())
            .await
            .map(|_| ())
    }
}

/// Builds a [`PostgresStores`] from native sqlx options.
///
/// Obtained from [`PostgresStores::builder`].
///
/// Its `Debug` output omits the connect options: they can carry a password.
pub struct PostgresStoresBuilder {
    connect_options: Option<PgConnectOptions>,
    pool_options: Option<PgPoolOptions>,
    pool: Option<PgPool>,
    schema: String,
    check: bool,
}

impl fmt::Debug for PostgresStoresBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresStoresBuilder")
            .field(
                "connect_options",
                &self.connect_options.as_ref().map(|_| "<redacted>"),
            )
            .field("pool_options", &self.pool_options)
            .field("pool", &self.pool)
            .field("schema", &self.schema)
            .field("check", &self.check)
            .finish()
    }
}

impl PostgresStoresBuilder {
    /// How to reach the database.
    ///
    /// Without it, [`PgConnectOptions::new`] is used, which reads the
    /// standard `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE` and
    /// related environment variables. Ignored when [`pool`](Self::pool) is
    /// set.
    pub fn connect_options(mut self, options: PgConnectOptions) -> Self {
        self.connect_options = Some(options);
        self
    }

    /// Pool sizing and timeouts. Ignored when [`pool`](Self::pool) is set.
    pub fn pool_options(mut self, options: PgPoolOptions) -> Self {
        self.pool_options = Some(options);
        self
    }

    /// Uses an existing pool instead of opening one. Its session settings
    /// are left untouched; [`connect_options`](Self::connect_options) and
    /// [`pool_options`](Self::pool_options) are then ignored.
    pub fn pool(mut self, pool: PgPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// The schema the DeRec tables live in; `derec` by default.
    ///
    /// Must be 1 to 63 lowercase letters, digits or underscores, not
    /// starting with a digit.
    pub fn schema(mut self, name: impl Into<String>) -> Self {
        self.schema = name.into();
        self
    }

    /// Turns off the schema version check the stores run on first use, for
    /// applications that manage the schema themselves.
    /// [`PostgresStores::verify_schema`] still runs when called.
    pub fn skip_schema_check(mut self) -> Self {
        self.check = false;
        self
    }

    /// Validates the schema name, then opens the pool, or checks that the
    /// supplied pool reaches the database. Never creates, migrates or checks
    /// the schema.
    ///
    /// # Errors
    ///
    /// [`PostgresStoresError::InvalidSchemaName`] before any connection is
    /// attempted, [`PostgresStoresError::Connect`] if the database cannot be
    /// reached.
    pub async fn connect(self) -> Result<PostgresStores, PostgresStoresError> {
        let schema = Schema::parse(&self.schema)?;
        let pool = match self.pool {
            Some(pool) => {
                sqlx::query("SELECT 1")
                    .execute(&pool)
                    .await
                    .map_err(PostgresStoresError::Connect)?;
                pool
            }
            None => self
                .pool_options
                .unwrap_or_default()
                .connect_with(self.connect_options.unwrap_or_default())
                .await
                .map_err(PostgresStoresError::Connect)?,
        };
        Ok(PostgresStores {
            inner: Arc::new(Inner {
                pool,
                schema,
                check: self.check,
                ready: OnceCell::new(),
            }),
        })
    }
}

impl IntoDeRecStores for PostgresStores {
    type Channels = PgChannelStore;
    type Shares = PgShareStore;
    type Secrets = PgSecretStore;
    type UserSecrets = PgUserSecretStore;
    type State = PgStateStore;

    fn into_stores(
        self,
    ) -> DeRecStores<PgChannelStore, PgShareStore, PgSecretStore, PgUserSecretStore, PgStateStore>
    {
        DeRecStores {
            channels: PgChannelStore::new(self.clone()),
            shares: PgShareStore::new(self.clone()),
            secrets: PgSecretStore::new(self.clone()),
            user_secrets: PgUserSecretStore::new(self.clone()),
            state: PgStateStore::new(self),
        }
    }
}

/// Splits into the five stores, which share this context's pool and schema
/// check.
impl From<PostgresStores>
    for DeRecStores<PgChannelStore, PgShareStore, PgSecretStore, PgUserSecretStore, PgStateStore>
{
    fn from(stores: PostgresStores) -> Self {
        stores.into_stores()
    }
}

/// The migrations [`MIGRATOR`] embeds, as a source for a [`Migrator`] whose
/// settings differ from the static one's.
#[derive(Debug)]
struct ShippedMigrations;

impl MigrationSource<'static> for ShippedMigrations {
    fn resolve(
        self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Migration>, BoxDynError>> + Send + 'static>> {
        Box::pin(async { Ok(MIGRATOR.iter().cloned().collect()) })
    }
}

/// The SQLSTATE of a database error, if `error` is one.
fn database_error_code(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|db| db.code())
        .map(|code| code.into_owned())
}

/// Whether `error` is a concurrent session winning the race to create the
/// schema, which leaves the schema in place.
fn is_concurrent_schema_creation(error: &sqlx::Error) -> bool {
    database_error_code(error)
        .is_some_and(|code| CONCURRENT_SCHEMA_CREATION.contains(&code.as_str()))
}

#[cfg(test)]
mod tests;
