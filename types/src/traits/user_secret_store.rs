// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The user secret store interface.

use super::ShareStoreFuture;
use crate::models::UserSecrets;

/// Storage for the user-facing secret contents, keyed by `secret_id`.
///
/// One `secret_id` maps to at most one [`UserSecrets`] entry — the most
/// recent snapshot the application handed off via
/// `start(FlowKind::ProtectSecret)`. The publishes the library starts on
/// its own read from here: after a pairing (unless sharing after pairing is
/// off for a Helper), after an unpair, and after a replica removal.
///
/// # Executor independence
///
/// Methods return [`ShareStoreFuture`] — same `Send` rules as the other
/// store traits. The error type is reused from [`ShareStoreError`](crate::models::ShareStoreError)
/// because the persistence concerns overlap (latest-version bookkeeping,
/// IO failures); no separate error category was warranted.
///
/// # Concurrency
///
/// The protocol holds the store by `&mut Self`, so implementations never
/// see overlapping calls and need no internal synchronization.
pub trait DeRecUserSecretStore {
    /// Return the latest [`UserSecrets`] entry for `secret_id`, or
    /// `Ok(None)` if the application has never published for this
    /// `secret_id` on this instance.
    fn load_latest(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<UserSecrets>>;

    /// Persist `value` as the latest entry for `secret_id`, overwriting
    /// any prior entry. The store keeps only the latest snapshot — older
    /// versions are recoverable via the helper share quorum if needed.
    fn save_latest(&mut self, secret_id: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()>;

    /// Drop the entry for `secret_id`. Idempotent: removing a
    /// non-existent entry is `Ok(())`.
    fn remove(&mut self, secret_id: u64) -> ShareStoreFuture<'_, ()>;
}

impl<T: DeRecUserSecretStore + ?Sized> DeRecUserSecretStore for Box<T> {
    fn load_latest(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        (**self).load_latest(secret_id)
    }
    fn save_latest(&mut self, secret_id: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        (**self).save_latest(secret_id, value)
    }
    fn remove(&mut self, secret_id: u64) -> ShareStoreFuture<'_, ()> {
        (**self).remove(secret_id)
    }
}

impl<T: DeRecUserSecretStore + ?Sized> DeRecUserSecretStore for &mut T {
    fn load_latest(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        (**self).load_latest(secret_id)
    }
    fn save_latest(&mut self, secret_id: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        (**self).save_latest(secret_id, value)
    }
    fn remove(&mut self, secret_id: u64) -> ShareStoreFuture<'_, ()> {
        (**self).remove(secret_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::test_support::{Fake, calls, now, ready, through_a_borrow};

    fn user_secrets() -> UserSecrets {
        UserSecrets {
            version: 2,
            secrets: Vec::new(),
            description: None,
            author_replica_id: None,
            threshold: None,
        }
    }

    impl DeRecUserSecretStore for Fake {
        fn load_latest(&self, _: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
            self.record("load_latest");
            ready(Some(user_secrets()))
        }
        fn save_latest(&mut self, _: u64, _: UserSecrets) -> ShareStoreFuture<'_, ()> {
            self.record("save_latest");
            ready(())
        }
        fn remove(&mut self, _: u64) -> ShareStoreFuture<'_, ()> {
            self.record("remove");
            ready(())
        }
    }

    fn user_secret_store(store: &mut impl DeRecUserSecretStore) {
        assert_eq!(now(store.load_latest(1)).unwrap(), Some(user_secrets()));
        now(store.save_latest(1, user_secrets())).unwrap();
        now(store.remove(1)).unwrap();
    }

    const USER_SECRET_STORE: &[&str] = &["load_latest", "save_latest", "remove"];

    #[test]
    fn a_box_forwards_every_method() {
        assert_eq!(calls(Box::new, user_secret_store), USER_SECRET_STORE);
    }

    #[test]
    fn a_type_erased_box_forwards_every_method() {
        let erase = |fake: Fake| -> Box<dyn DeRecUserSecretStore> { Box::new(fake) };
        assert_eq!(calls(erase, user_secret_store), USER_SECRET_STORE);
    }

    #[test]
    fn a_borrow_forwards_every_method() {
        assert_eq!(
            through_a_borrow(|s| user_secret_store(s)),
            USER_SECRET_STORE
        );
    }
}
