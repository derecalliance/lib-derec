# derec-postgres-sqlx

![Crates.io](https://img.shields.io/crates/v/derec-postgres-sqlx)
![Docs.rs](https://docs.rs/derec-postgres-sqlx/badge.svg)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Postgres implementations of the stores a **DeRec protocol** instance needs,
built on [sqlx](https://crates.io/crates/sqlx).

An application depends on `derec-library` and this crate. The plugin itself
depends on `derec-types`, never on `derec-library`.

## Install

```bash
cargo add derec-library derec-postgres-sqlx
```

For the platform TLS instead of rustls:

```bash
cargo add derec-postgres-sqlx --no-default-features --features tls-native-tls
```

See [Features](#features) for the TLS options.

## Examples

Each example ends with a `PostgresStores` value, `pg`. Hand it to the
protocol builder with one call; the rest of the builder configuration is
the same whichever store backend the application uses:

```rust,ignore
let protocol = DeRecProtocolBuilder::new(secret_id)
    .with_stores(pg.clone())
    // ... the rest of the protocol configuration
    .build()?;
```

The examples go from the ready-to-use default to a fully customised
production setup.

### 1. Ready to use

A URL, the default `derec` schema and sqlx's default pool. Migrations run at
startup.

```rust,ignore
use derec_postgres_sqlx::PostgresStores;

let pg = PostgresStores::connect(&database_url).await?;
pg.run_migrations().await?;
```

### 2. Tuned pool and schema

The builder takes sqlx's own option types, so every sqlx setting is
available.

```rust,ignore
use std::time::Duration;

use derec_postgres_sqlx::PostgresStores;
use derec_postgres_sqlx::sqlx::postgres::{PgConnectOptions, PgPoolOptions};

let pg = PostgresStores::builder()
    .connect_options(database_url.parse::<PgConnectOptions>()?.application_name("wallet"))
    .pool_options(
        PgPoolOptions::new()
            .max_connections(20)
            .acquire_timeout(Duration::from_secs(5)),
    )
    .schema("wallet_derec")
    .connect()
    .await?;
pg.run_migrations().await?;
```

### 3. Sharing the application's pool

The plugin uses a pool the application already owns. It never changes
session settings on it: every query names the DeRec schema, so the
application's own queries are unaffected.

```rust,ignore
use derec_postgres_sqlx::PostgresStores;

// Default `derec` schema.
let pg = PostgresStores::from_pool(app_pool.clone()).await?;

// Or a schema of the application's choosing.
let pg = PostgresStores::builder()
    .pool(app_pool.clone())
    .schema("wallet_derec")
    .connect()
    .await?;

pg.run_migrations().await?;
```

When a pool is passed, `pool_options` is ignored.

### 4. Production: migrations at deploy time

A service with TLS, a tuned pool and a least-privilege role. The DBA
pre-creates the schema and makes the application role its owner; the role
needs no database-level `CREATE` privilege.

The deployment runs the migrations before new instances start. It is safe
to run from several replicas at once, and it does nothing when a newer
build has already migrated the schema (rolling deploys):

```rust,ignore
// src/bin/migrate.rs
use derec_postgres_sqlx::PostgresStores;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url = std::env::var("DATABASE_URL")?;
    PostgresStores::connect(&database_url).await?.run_migrations().await?;
    Ok(())
}
```

The service connects once at startup, shares the value across every request
and fails at boot if the schema is behind:

```rust,ignore
use std::time::Duration;

use derec_postgres_sqlx::PostgresStores;
use derec_postgres_sqlx::sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

let connect = database_url
    .parse::<PgConnectOptions>()?
    .application_name("derec-helper")
    .ssl_mode(PgSslMode::VerifyFull)
    .ssl_root_cert(&ca_cert_path);

let pool = PgPoolOptions::new()
    .max_connections(20)
    .min_connections(2)
    .acquire_timeout(Duration::from_secs(5))
    .idle_timeout(Duration::from_secs(300))
    .max_lifetime(Duration::from_secs(1800));

let pg = PostgresStores::builder()
    .connect_options(connect)
    .pool_options(pool)
    .schema("derec")
    .connect()
    .await?;

// Migrations ran in the deploy job: only check that this build's are there.
pg.verify_schema().await?;
```

Keep `pg` for the life of the process and build each protocol instance from
`pg.clone()`; clones share the pool.

### 5. Schema managed by another tool

Teams that apply the shipped `.sql` files with Flyway, Liquibase or similar
have no sqlx migration history, so they turn the version check off and never
call `run_migrations`:

```rust,ignore
use derec_postgres_sqlx::PostgresStores;
use derec_postgres_sqlx::sqlx::postgres::PgConnectOptions;

let pg = PostgresStores::builder()
    .connect_options(database_url.parse::<PgConnectOptions>()?)
    .schema("derec")
    .skip_schema_check()
    .connect()
    .await?;
```

Teams already using sqlx for their own migrations can apply `MIGRATOR`
instead and keep the check.

### 6. Wrapping one store

`PostgresStores` converts into the `DeRecStores` bundle, so the application
can wrap one store (metrics, caching) and keep the plugin's others:

```rust,ignore
use derec_library::protocol::{DeRecProtocolBuilder, DeRecStores};

let DeRecStores { shares, .. } = pg.clone().into();

let protocol = DeRecProtocolBuilder::new(secret_id)
    .with_stores(pg.clone())
    .with_share_store(Metered::new(shares))
    // ... the rest of the protocol configuration
    .build()?;
```

`Metered` stands for any wrapper the application writes around a store. The
five store types (`PgChannelStore`, `PgShareStore`, `PgSecretStore`,
`PgUserSecretStore`, `PgStateStore`) are public, so one can also be used
alone.

## Connecting

`PostgresStores` is cheap to clone; clones share the pool. Connecting never
creates, migrates or checks the schema. Every query names the schema
explicitly, so a pool shared with the application keeps its own session
settings.

Schema names are lowercase letters, digits and underscores, start with a
letter or underscore and are at most 63 characters; anything else is
rejected before connecting.

`sqlx` is re-exported as `derec_postgres_sqlx::sqlx`, so the application
uses the version this crate was built against.

## Migrations

```rust,ignore
pg.run_migrations().await?;
```

`run_migrations` creates the schema if needed and applies any pending
migrations. It is safe to call on every start and from several processes at
once. Applications that migrate during deployment call it from the
deployment job instead ([example 4](#4-production-migrations-at-deploy-time)).

A role without the database-level `CREATE` privilege can run them against
a schema created for it beforehand: an existing schema is never created
again.

The migrations are also exposed as `MIGRATOR` (a sqlx `Migrator`) and ship
as plain `.sql` files in `migrations/` for teams that manage the schema with
another tool. The files are unqualified: run them in order with
`search_path` set to the target schema. Applying them with another tool
leaves no `_sqlx_migrations` history, so the [schema version
check](#schema-version-check) fails on every store call; build with
`builder().skip_schema_check()` in that case, or apply them through
`MIGRATOR` instead.

## One `PostgresStores`, many secrets

Every row is keyed by `secret_id`, so a single `PostgresStores` serves any
number of protocol instances: build one `DeRecProtocolBuilder` per
`secret_id` from clones of the same value. Clones share the pool.

Serialising work on the same channel or secret is the application's job. The
stores keep each call atomic, but they do not coordinate callers that handle
the same `secret_id` concurrently.

## Key material at rest

**Key material is stored unencrypted.** Channel shared keys, the
secret-bearing columns and share contents are written to Postgres exactly as
the protocol hands them over. Protection at rest (disk or database
encryption, access control on the schema and its backups) is the
application's responsibility.

## Schema version check

The stores check the schema once, on first use. Every migration this crate
ships must be applied, finished and unchanged; migrations newer than the
crate knows are accepted, so future migrations stay backward compatible.

A failed check fails that store call with the store's generic backend error;
what to do (for example, run migrations) is in its `source()` chain, so log
the whole chain (`{:#}` under `anyhow`, or walk `Error::source`).

Call `pg.verify_schema().await?` at startup to fail fast instead: it returns
the `PostgresStoresError` itself, whose message says what to do.
Applications that manage the schema themselves turn the check off with
`builder().skip_schema_check()`.

## Features

| Feature          | Default | Effect                                   |
|------------------|---------|------------------------------------------|
| `tls-rustls`     | yes     | TLS to Postgres through rustls           |
| `tls-native-tls` | no      | TLS to Postgres through the platform TLS |

Disable default features for a build without TLS.

## Tests

The crate's tests run against a real Postgres and skip with
`skipping: DATABASE_URL not set` when `DATABASE_URL` is absent:

```bash
(cd e2e-tests/postgres-sqlx && docker compose up -d --wait)
DATABASE_URL=postgres://postgres:postgres@localhost:15433/derec_test \
  cargo test -p derec-postgres-sqlx
```

## License

Apache-2.0
