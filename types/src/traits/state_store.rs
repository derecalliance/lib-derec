// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The state store interface and the future it returns.

use crate::models::{StateItem, StateKey, StateKind, StateStoreError};
use std::result;
use std::{future::Future, pin::Pin};

/// Type-erased future returned by [`DeRecStateStore`] methods. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(target_arch = "wasm32")]
pub type StateStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, StateStoreError>> + 'a>>;
/// Type-erased future returned by [`DeRecStateStore`] methods. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(not(target_arch = "wasm32"))]
pub type StateStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, StateStoreError>> + Send + 'a>>;

/// Fails to compile if `StateStoreFuture` loses `Send` on a native target. See the
/// assertion beside [`SecretStoreFuture`](super::SecretStoreFuture) for why the
/// bound is keyed on `target_arch`.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    const fn require_send<T: Send>() {}
    require_send::<StateStoreFuture<'static, ()>>();
};

/// Durable storage for the orchestrator's protocol state.
///
/// The `DeRecProtocol` orchestrator produces short-lived state during
/// every flow — outstanding verification challenges, in-progress recovery
/// accumulators, and pending unpair acknowledgements — and keeps the outcome
/// of each closed sharing round, which decides the `keepVersion` of later
/// rounds. In long-running processes this state can live in memory; in
/// stateless deployments (serverless functions, load-balanced services with
/// instance churn) the state must survive across process boundaries or
/// replies will arrive to a live channel with nothing to bind them to. Lost
/// round outcomes are not an error: every older version then counts as one
/// whose outcome is unknown, and the version before the new one is kept.
///
/// Every backend chooses its own persistence layer — in-memory `HashMap`
/// for local development and tests, SQLite for edge or single-process
/// deployments, Redis / Postgres / DynamoDB for load-balanced or
/// serverless deployments.
///
/// # Contract
///
/// - [`save`](DeRecStateStore::save) is a **full-replacement upsert**.
///   No per-item merge or append semantic. Accumulator-style state
///   ([`StateItem::PendingRecovery`] and [`StateItem::SharingRound`])
///   grows via load-modify-save from the library.
/// - [`load`](DeRecStateStore::load) is a **pure read**. No side effects.
///   Returns `Ok(None)` when the row does not exist.
/// - [`remove`](DeRecStateStore::remove) is idempotent: removing a
///   missing entry is `Ok(false)`, and returning `Ok(true)` iff a row
///   was actually removed.
/// - [`load_all`](DeRecStateStore::load_all) returns every item of the
///   given kind under this `secret_id`, in no guaranteed order.
///
/// # Concurrency
///
/// The library guarantees at-most-once processing of any given inbound
/// response only in **single-instance deployments**. In multi-instance /
/// load-balanced deployments where two instances may hold a
/// `DeRecProtocol` against the same
/// `secret_id` at once:
///
/// - `load` + `remove` is not atomic across calls (two round-trips).
/// - Two instances processing the same inbound response can each `load`
///   the entry, each `remove` it, and each proceed with response
///   handling — producing **duplicate events** to the application.
/// - All library-emitted events (`ShareVerified`, `Unpaired`, etc.) are
///   idempotent from the application's perspective: on-wire state has
///   already settled, and a duplicate event does not corrupt anything.
/// - Concurrent inbound shares racing to modify a
///   [`StateItem::PendingRecovery`] accumulator, or concurrent inbound
///   store-share responses racing to update a
///   [`StateItem::SharingRound`] tally, can clobber each other via naive
///   load-modify-save. **The application layer is responsible for
///   serializing concurrent `process()` calls that touch the same
///   `(recovered secret_id, version)`** if this matters. Recoveries of
///   different secrets occupy separate rows and do not contend.
///
/// # Executor independence
///
/// Same as [`DeRecSecretStore`](super::DeRecSecretStore); methods return [`StateStoreFuture`].
///
/// # Concurrency (single-instance)
///
/// The protocol holds the store by `&mut Self`, so a single-instance
/// implementation never sees overlapping calls and needs no internal
/// synchronization. Multi-instance backends must provide their own
/// consistency guarantees.
pub trait DeRecStateStore {
    /// Insert or full-replace by `(secret_id, item.key())`. Idempotent —
    /// if the row already exists, the existing entry is replaced in place
    /// with the caller-supplied `item`.
    fn save(&mut self, secret_id: u64, item: StateItem) -> StateStoreFuture<'_, ()>;

    /// Persist every item in `items`, in one call.
    ///
    /// The same as [`save`](DeRecStateStore::save) applied to each item: each
    /// replaces any row with the same key, and an empty list writes nothing.
    /// The library calls it when it writes several rows at once, so a backend
    /// that can write them in one statement or transaction should.
    fn save_many(&mut self, secret_id: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()>;

    /// Read the item at `(secret_id, key)`. Returns `Ok(None)` when no
    /// row exists. No side effects.
    fn load(&self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>>;

    /// Remove the item at `(secret_id, key)`. Returns `Ok(true)` iff a
    /// row was removed. Idempotent — removing a missing entry is
    /// `Ok(false)`, not an error.
    fn remove(&mut self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, bool>;

    /// Remove the item at every key in `keys`, in one call.
    ///
    /// The same as [`remove`](DeRecStateStore::remove) applied to each key,
    /// and as idempotent: a key with no row is skipped. The library calls it
    /// when it drops several rows at once, so a backend that can delete them
    /// in one statement or transaction should.
    fn remove_many(&mut self, secret_id: u64, keys: &[StateKey]) -> StateStoreFuture<'_, ()>;

    /// Return every item of the given `kind` under this `secret_id`, in
    /// no guaranteed order.
    ///
    /// Used by the library to sweep timeouts (walk
    /// [`StateKind::PendingUnpair`], filter by
    /// [`StateItem::PendingUnpair::started_at`]) and for
    /// recovery-accumulator introspection. Data volume per kind is
    /// bounded by the number of channels or active reconstruction
    /// targets and is expected to be small.
    fn load_all(&self, secret_id: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>>;
}

impl<T: DeRecStateStore + ?Sized> DeRecStateStore for Box<T> {
    fn save(&mut self, secret_id: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        (**self).save(secret_id, item)
    }
    fn save_many(&mut self, secret_id: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
        (**self).save_many(secret_id, items)
    }
    fn load(&self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        (**self).load(secret_id, key)
    }
    fn remove(&mut self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        (**self).remove(secret_id, key)
    }
    fn remove_many(&mut self, secret_id: u64, keys: &[StateKey]) -> StateStoreFuture<'_, ()> {
        (**self).remove_many(secret_id, keys)
    }
    fn load_all(&self, secret_id: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        (**self).load_all(secret_id, kind)
    }
}

impl<T: DeRecStateStore + ?Sized> DeRecStateStore for &mut T {
    fn save(&mut self, secret_id: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        (**self).save(secret_id, item)
    }
    fn save_many(&mut self, secret_id: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
        (**self).save_many(secret_id, items)
    }
    fn load(&self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        (**self).load(secret_id, key)
    }
    fn remove(&mut self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        (**self).remove(secret_id, key)
    }
    fn remove_many(&mut self, secret_id: u64, keys: &[StateKey]) -> StateStoreFuture<'_, ()> {
        (**self).remove_many(secret_id, keys)
    }
    fn load_all(&self, secret_id: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        (**self).load_all(secret_id, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ChannelId;
    use crate::traits::test_support::{Fake, calls, now, ready, through_a_borrow};

    fn unpair() -> StateItem {
        StateItem::PendingUnpair {
            channel_id: ChannelId(7),
            started_at: 0,
            drop_on_rejection: false,
        }
    }

    impl DeRecStateStore for Fake {
        fn save(&mut self, _: u64, _: StateItem) -> StateStoreFuture<'_, ()> {
            self.record("save");
            ready(())
        }
        fn save_many(&mut self, _: u64, _: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
            self.record("save_many");
            ready(())
        }
        fn load(&self, _: u64, _: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
            self.record("load");
            ready(Some(unpair()))
        }
        fn remove(&mut self, _: u64, _: StateKey) -> StateStoreFuture<'_, bool> {
            self.record("remove");
            ready(true)
        }
        fn remove_many(&mut self, _: u64, _: &[StateKey]) -> StateStoreFuture<'_, ()> {
            self.record("remove_many");
            ready(())
        }
        fn load_all(&self, _: u64, _: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
            self.record("load_all");
            ready(vec![unpair()])
        }
    }

    const KEY: StateKey = StateKey::PendingUnpair {
        channel_id: ChannelId(7),
    };

    fn state_store(store: &mut impl DeRecStateStore) {
        now(store.save(1, unpair())).unwrap();
        now(store.save_many(1, vec![unpair()])).unwrap();
        assert!(now(store.load(1, KEY)).unwrap().is_some());
        assert!(now(store.remove(1, KEY)).unwrap());
        now(store.remove_many(1, &[KEY])).unwrap();
        assert_eq!(
            now(store.load_all(1, StateKind::PendingUnpair))
                .unwrap()
                .len(),
            1
        );
    }

    const STATE_STORE: &[&str] = &[
        "save",
        "save_many",
        "load",
        "remove",
        "remove_many",
        "load_all",
    ];

    #[test]
    fn a_box_forwards_every_method() {
        assert_eq!(calls(Box::new, state_store), STATE_STORE);
    }

    #[test]
    fn a_type_erased_box_forwards_every_method() {
        let erase = |fake: Fake| -> Box<dyn DeRecStateStore> { Box::new(fake) };
        assert_eq!(calls(erase, state_store), STATE_STORE);
    }

    #[test]
    fn a_borrow_forwards_every_method() {
        assert_eq!(through_a_borrow(|s| state_store(s)), STATE_STORE);
    }
}
