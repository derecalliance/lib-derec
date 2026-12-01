// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The secret store interface and the future it returns.

use crate::models::{ChannelId, MissingPolicy, SecretKind, SecretStoreError, SecretValue};
use std::result;
use std::{future::Future, pin::Pin};

/// Type-erased future returned by [`DeRecSecretStore`] methods.
///
/// `Send` on every native target so multi-threaded executors (e.g.
/// `tokio::spawn`, an axum handler pool) can take it. Only `wasm32` drops the
/// bound, because its store adapters hold `JsValue`, which is not `Send`.
///
/// The condition is deliberately **`target_arch` alone, never a Cargo
/// feature** — see the `Send` contract note below. Sync backends can return
/// `Box::pin(std::future::ready(...))` at zero cost.
#[cfg(target_arch = "wasm32")]
pub type SecretStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, SecretStoreError>> + 'a>>;
/// Type-erased future returned by [`DeRecSecretStore`] methods.
///
/// `Send` on every native target so multi-threaded executors (e.g.
/// `tokio::spawn`, an axum handler pool) can take it. Only `wasm32` drops the
/// bound, because its store adapters hold `JsValue`, which is not `Send`.
///
/// The condition is deliberately **`target_arch` alone, never a Cargo
/// feature** — see the `Send` contract note below. Sync backends can return
/// `Box::pin(std::future::ready(...))` at zero cost.
#[cfg(not(target_arch = "wasm32"))]
pub type SecretStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, SecretStoreError>> + Send + 'a>>;

/// Fails to compile if `SecretStoreFuture` loses `Send` on a native target.
///
/// The bound is load-bearing for every threaded host — `tokio::spawn`, axum
/// and actix all require it.
///
/// The `Send` distinction must stay keyed on `target_arch`, never on a Cargo
/// feature. Features are additive and unified across an entire build graph, so
/// a feature-keyed bound is not a property of the crate that requested it: any
/// crate anywhere in the graph enabling it would strip `Send` from every other
/// consumer of the same build, and the resulting error would point at that
/// consumer's own code rather than at the cause. This assertion turns that
/// mistake into a build failure here instead.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    const fn require_send<T: Send>() {}
    require_send::<SecretStoreFuture<'static, ()>>();
};

/// Keychain-grade storage for the protocol's per-channel cryptographic state.
///
/// Holds three kinds of material (see [`SecretKind`]):
/// [`SecretKind::SharedKey`] and [`SecretKind::PairingSecret`] are
/// sensitive — implementations should persist them with keychain-grade
/// protection. [`SecretKind::PairingContact`] is a transient public-key blob
/// that only needs durable storage.
///
/// # VSS guarantee
///
/// Individual Verifiable Secret Sharing shares reveal **zero** information
/// about the original secret (information-theoretic security), so share
/// storage does **not** require this trait.
///
/// # Executor independence
///
/// Methods return [`SecretStoreFuture`] — a type-erased [`std::future::Future`]
/// that any executor can poll. Sync implementations return
/// `Box::pin(std::future::ready(...))` at zero cost; async implementations
/// return `Box::pin(async move { ... })`. No runtime is prescribed; see
/// [`SecretStoreFuture`] for the per-target `Send` rules.
///
/// # Concurrency
///
/// The protocol holds each store by `&mut Self`, so implementations never
/// see overlapping calls and need no internal synchronization.
pub trait DeRecSecretStore {
    /// Load a secret for the given `(secret_id, channel_id)` pair.
    ///
    /// `secret_id` partitions storage so a single backend can serve many
    /// secrets on the same device (Owner of N secrets, or Helper for N
    /// Owners). Returns `Ok(None)` when no entry of the requested
    /// [`SecretKind`] exists for this partition key.
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>>;

    /// Load secrets of the same [`SecretKind`] for several channels in
    /// one call, scoped to `secret_id`.
    ///
    /// Used by the protocol orchestrator when broadcasting a
    /// request (discovery, recovery, verification, sharing, unpairing) to
    /// keep the per-broadcast roundtrip count constant instead of linear
    /// in the number of paired channels.
    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>>;

    /// Persist a secret for the given `(secret_id, channel_id)` pair.
    ///
    /// The [`SecretKind`] is derived from the [`SecretValue`] variant.
    /// An existing entry of the same kind under the same partition is
    /// silently overwritten.
    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        value: SecretValue,
    ) -> SecretStoreFuture<'_, ()>;

    /// Persist every `(channel_id, value)` in `entries`, in one call.
    ///
    /// The same as [`save`](DeRecSecretStore::save) applied to each entry:
    /// an existing entry of the same kind under the same partition is
    /// overwritten, and an empty list writes nothing. The library calls it
    /// when it writes several secrets at once, so a backend that can write
    /// them in one statement or transaction should.
    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, SecretValue)>,
    ) -> SecretStoreFuture<'_, ()>;

    /// Remove a secret for the given `(secret_id, channel_id)` pair.
    /// Idempotent: removing a non-existent entry is `Ok(())`.
    fn remove(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, ()>;

    /// Remove every `(channel_id, kind)` secret in `entries`, in one call.
    ///
    /// The same as [`remove`](DeRecSecretStore::remove) applied to each
    /// entry, and as idempotent: an entry with nothing stored is skipped.
    /// The library calls it when it drops several secrets at once, so a
    /// backend that can delete them in one statement or transaction should.
    fn remove_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, SecretKind)],
    ) -> SecretStoreFuture<'_, ()>;
}

impl<T: DeRecSecretStore + ?Sized> DeRecSecretStore for Box<T> {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        (**self).load(secret_id, channel_id, kind)
    }
    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        (**self).load_many(secret_id, channel_ids, kind, missing_policy)
    }
    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        value: SecretValue,
    ) -> SecretStoreFuture<'_, ()> {
        (**self).save(secret_id, channel_id, value)
    }
    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, SecretValue)>,
    ) -> SecretStoreFuture<'_, ()> {
        (**self).save_many(secret_id, entries)
    }
    fn remove(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, ()> {
        (**self).remove(secret_id, channel_id, kind)
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, SecretKind)],
    ) -> SecretStoreFuture<'_, ()> {
        (**self).remove_many(secret_id, entries)
    }
}

impl<T: DeRecSecretStore + ?Sized> DeRecSecretStore for &mut T {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        (**self).load(secret_id, channel_id, kind)
    }
    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        (**self).load_many(secret_id, channel_ids, kind, missing_policy)
    }
    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        value: SecretValue,
    ) -> SecretStoreFuture<'_, ()> {
        (**self).save(secret_id, channel_id, value)
    }
    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, SecretValue)>,
    ) -> SecretStoreFuture<'_, ()> {
        (**self).save_many(secret_id, entries)
    }
    fn remove(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, ()> {
        (**self).remove(secret_id, channel_id, kind)
    }
    fn remove_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, SecretKind)],
    ) -> SecretStoreFuture<'_, ()> {
        (**self).remove_many(secret_id, entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PairingKeyMaterial, SharedKey};
    use crate::traits::test_support::{Fake, calls, now, ready, through_a_borrow};

    impl DeRecSecretStore for Fake {
        fn load(
            &self,
            _: u64,
            _: ChannelId,
            _: SecretKind,
        ) -> SecretStoreFuture<'_, Option<SecretValue>> {
            self.record("load");
            ready(Some(SecretValue::SharedKey(SharedKey::new([1; 32]))))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: SecretKind,
            _: MissingPolicy,
        ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
            self.record("load_many");
            ready(vec![(
                ChannelId(7),
                SecretValue::PairingSecret(PairingKeyMaterial::from_bytes(vec![1])),
            )])
        }
        fn save(&mut self, _: u64, _: ChannelId, _: SecretValue) -> SecretStoreFuture<'_, ()> {
            self.record("save");
            ready(())
        }
        fn save_many(
            &mut self,
            _: u64,
            _: Vec<(ChannelId, SecretValue)>,
        ) -> SecretStoreFuture<'_, ()> {
            self.record("save_many");
            ready(())
        }
        fn remove(&mut self, _: u64, _: ChannelId, _: SecretKind) -> SecretStoreFuture<'_, ()> {
            self.record("remove");
            ready(())
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, SecretKind)],
        ) -> SecretStoreFuture<'_, ()> {
            self.record("remove_many");
            ready(())
        }
    }

    const CHANNEL: ChannelId = ChannelId(7);

    /// Every method of the trait once, through `store`, checking what came back.
    fn secret_store(store: &mut impl DeRecSecretStore) {
        assert!(matches!(
            now(store.load(1, CHANNEL, SecretKind::SharedKey)),
            Ok(Some(SecretValue::SharedKey(_)))
        ));
        let many = now(store.load_many(
            1,
            &[CHANNEL],
            SecretKind::PairingSecret,
            MissingPolicy::Skip,
        ));
        assert_eq!(many.unwrap().len(), 1);
        now(store.save(1, CHANNEL, SecretValue::SharedKey(SharedKey::new([2; 32])))).unwrap();
        now(store.save_many(1, Vec::new())).unwrap();
        now(store.remove(1, CHANNEL, SecretKind::SharedKey)).unwrap();
        now(store.remove_many(1, &[(CHANNEL, SecretKind::KeyRing)])).unwrap();
    }

    const SECRET_STORE: &[&str] = &[
        "load",
        "load_many",
        "save",
        "save_many",
        "remove",
        "remove_many",
    ];

    #[test]
    fn a_box_forwards_every_method() {
        assert_eq!(calls(Box::new, secret_store), SECRET_STORE);
    }

    #[test]
    fn a_type_erased_box_forwards_every_method() {
        let erase = |fake: Fake| -> Box<dyn DeRecSecretStore> { Box::new(fake) };
        assert_eq!(calls(erase, secret_store), SECRET_STORE);
    }

    #[test]
    fn a_borrow_forwards_every_method() {
        assert_eq!(through_a_borrow(|s| secret_store(s)), SECRET_STORE);
    }
}
