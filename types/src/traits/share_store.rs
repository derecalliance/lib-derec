// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The share store interface and the future it returns.

use crate::models::{ChannelId, Share, ShareStoreError};
use std::future;
use std::result;
use std::{future::Future, pin::Pin};

/// Type-erased future returned by [`DeRecShareStore`] methods. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(target_arch = "wasm32")]
pub type ShareStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, ShareStoreError>> + 'a>>;
/// Type-erased future returned by [`DeRecShareStore`] methods. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(not(target_arch = "wasm32"))]
pub type ShareStoreFuture<'a, T> =
    Pin<Box<dyn Future<Output = result::Result<T, ShareStoreError>> + Send + 'a>>;

/// Fails to compile if `ShareStoreFuture` loses `Send` on a native target. See the
/// assertion beside [`SecretStoreFuture`](super::SecretStoreFuture) for why the
/// bound is keyed on `target_arch`.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    const fn require_send<T: Send>() {}
    require_send::<ShareStoreFuture<'static, ()>>();
};

/// Storage backend for secret shares.
///
/// Each entry is opaque protobuf bytes keyed by `(channel_id, secret_id, version)`.
/// The byte format depends on which side stored it; the store itself never
/// decodes:
///
/// - **Helper** stores the encoded [`derec_proto::StoreShareRequestMessage`]
///   received from the Owner. Recovery returns this whole message to the
///   library, and verification derives the share content from
///   `StoreShareRequestMessage.share`.
/// - **Owner** stores the encoded [`derec_proto::CommittedDeRecShare`] it
///   sent to each helper, so that the verification handler can replay the
///   commitment when validating each helper's response.
///
/// [`Share::subshares`] is the one field beside the bytes that carries
/// meaning: the library sets it on every owner-side row (the number of
/// subshares that Helper holds for that version) and leaves it `None` on
/// every helper-side row. Persist it as given, including `None`, and return
/// it unchanged. Owner rows written before the field existed read back as
/// `None`; the library never backfills them.
///
/// # Relation to channel linking
///
/// This store is a **pure keyed store** — it never sees the channel-link
/// graph. Linking lives in [`DeRecChannelStore`](super::DeRecChannelStore). Callers that need shares
/// across linked channels resolve the channel set via
/// [`DeRecChannelStore::linked_channels`](super::DeRecChannelStore::linked_channels) first, then pass it to
/// [`load_many`](DeRecShareStore::load_many).
///
/// # Why `secret_id` is required on filtered loads
///
/// Versions are namespaced by `secret_id`: the same `version` number can
/// legitimately exist for two different secrets (e.g. a helper holds v1 from
/// owner A and v1 from owner B). A version-only query would conflate them, so
/// [`load`](DeRecShareStore::load) and
/// [`load_many`](DeRecShareStore::load_many) both require `secret_id`.
/// [`load_all`](DeRecShareStore::load_all) — the lone exception — exists
/// for **discovery**, which by definition enumerates what's stored before any
/// `secret_id` is known.
///
/// # Executor independence
///
/// Same as [`DeRecSecretStore`](super::DeRecSecretStore); methods return [`ShareStoreFuture`].
pub trait DeRecShareStore {
    /// Load shares stored for `(secret_id, channel_id)`.
    ///
    /// - **Specific versions**: pass the versions you need in `versions`.
    ///   Missing versions are silently skipped.
    /// - **All versions**: pass an empty slice.
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>>;

    /// Load shares for several channels in one call, scoped to
    /// `secret_id`, each paired with the channel it is stored under.
    /// Recovery uses this with the set returned by
    /// [`DeRecChannelStore::linked_channels`](super::DeRecChannelStore::linked_channels), so it is a single
    /// round-trip regardless of how many channels are linked; the owner uses
    /// it to read the share it kept for each Helper of a round.
    ///
    /// # Ordering
    ///
    /// The order of the returned shares is unspecified, and an
    /// implementation backed by a database is free to return rows in
    /// whatever order its query plan produces. Callers must select the
    /// share they want by inspecting [`Share`] rather than by position.
    ///
    /// The one place position matters is answering `GetShare`: among the
    /// shares whose `secret_id` matches, the helper serves the first. With
    /// one-to-one links there is only one, so order is irrelevant. An
    /// implementation that links several share-holding channels for the
    /// same owner must return them in a deterministic order, the share
    /// intended for the requesting channel first; see
    /// [`DeRecChannelStore::link_channel`](super::DeRecChannelStore::link_channel).
    ///
    /// This matters because `secret_id` is a *partition*, not the secret
    /// being asked for: a Helper stores shares belonging to other people's
    /// secrets, so one partition can hold several secrets at the same
    /// version and a single call can legitimately return all of them. Only
    /// [`Share::secret_id`] distinguishes them.
    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>>;

    /// Load every share stored under `secret_id` across the given
    /// channels and every version. Used by Discovery to enumerate the
    /// helper's holdings for the active secret.
    fn load_all(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
    ) -> ShareStoreFuture<'_, Vec<Share>>;

    /// Return the highest version number stored for `secret_id` across
    /// all channels, or `None` if no shares exist yet for this secret.
    fn latest_version(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<u32>>;

    /// Persist a share for `(secret_id, channel_id)`.
    ///
    /// # Storage key
    ///
    /// `(secret_id, channel_id, share.version)`. Exactly one share
    /// exists per key — a version has exactly one writer.
    ///
    /// The protocol enforces that before calling here: a second write
    /// at an existing version carrying **different** content is refused
    /// with [`derec_proto::StatusEnum::VersionConflict`] and never
    /// reaches the store, while a byte-identical re-send is an
    /// idempotent retry. Implementations therefore overwrite on the
    /// three-tuple key and need no notion of who wrote a version.
    ///
    /// Helpers in particular hold no replica identity: `replica_id` is
    /// omitted from helper-bound requests entirely, so there is no
    /// writer to disambiguate. See
    /// `StoreShareRequestMessage.replicaId`.
    ///
    /// # `secret_id` is not `share.secret_id`
    ///
    /// The `secret_id` argument is the **partition** — this device's own
    /// namespace, and the value every `load` on this trait filters by.
    /// [`Share::secret_id`] names the secret the bytes belong to, which
    /// on a Helper is the *Owner's* id and routinely differs. Key on the
    /// argument; carry `share.secret_id` alongside as data.
    ///
    /// Keying on `share.secret_id` instead makes writes invisible to
    /// every read, since the reads filter on the partition — a store
    /// that silently discards everything it is given. Asserting the two
    /// are equal is just as wrong: it fires on the ordinary case of a
    /// Helper holding someone else's share.
    ///
    /// See [`Self::load_many`] for why one partition legitimately holds
    /// several secrets, and why `share.secret_id` is the only thing that
    /// tells them apart.
    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        share: Share,
    ) -> ShareStoreFuture<'_, ()>;

    /// Persist every `(channel_id, share)` in `entries`, in one call.
    ///
    /// The same as [`save`](DeRecShareStore::save) applied to each entry,
    /// keyed and refused the same way, and an empty list writes nothing. The
    /// library calls it when it writes several shares at once, so a backend
    /// that can write them in one statement or transaction should.
    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, Share)>,
    ) -> ShareStoreFuture<'_, ()>;

    /// Drop every share stored under `(secret_id, channel_id)`. Used
    /// when an unpair flow tears down a channel. Idempotent.
    fn remove_channel(&mut self, secret_id: u64, channel_id: ChannelId)
    -> ShareStoreFuture<'_, ()>;

    /// Drop the shares stored under `(secret_id, channel_id)` at each of
    /// `versions`. Idempotent: a version that is not stored is skipped
    /// and is not an error, and an empty slice is a no-op.
    ///
    /// Used by a Helper to apply `StoreShareRequestMessage.keepVersion`:
    /// once the incoming share is persisted, every version stored on the
    /// channel other than the incoming one and `keepVersion` is removed.
    /// Shares under other channels or other `secret_id` partitions must be
    /// left untouched.
    fn remove_versions(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()>;

    /// Drop, for each `(channel_id, versions)` in `entries`, the shares
    /// stored under `(secret_id, channel_id)` at those versions, in one
    /// call.
    ///
    /// The same as [`remove_versions`](Self::remove_versions) applied to
    /// each entry, and as idempotent: a version that is not stored is
    /// skipped. The library calls it when it drops shares on several
    /// channels at once, so a backend that can delete them in one statement
    /// or transaction should.
    fn remove_versions_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, Vec<u32>)],
    ) -> ShareStoreFuture<'_, ()>;

    /// Choose the one older version every Helper keeps after the Owner
    /// distributes `version` of `secret_id`.
    ///
    /// Called by the Owner once per sharing round, before anything is
    /// sent, on every round that distributes shares to Helpers: an
    /// application-started `ProtectSecret` and the library-started
    /// publishes (pair-completion and fingerprint confirmation) alike.
    /// The answer becomes `StoreShareRequestMessage.keepVersion`, the same
    /// value for every Helper in the round.
    ///
    /// A Helper that stores `version` keeps it and the returned version, and
    /// removes every other version it holds. `0` keeps no other version. An
    /// answer equal to or greater than `version` fails the round with
    /// `SharingError::InvalidKeepVersion`
    /// before anything is sent.
    ///
    /// # Which version to return
    ///
    /// Return the last version that is valid: the newest one whose
    /// `DeRecEvent::SharingComplete`
    /// reported `threshold_met`. If `version` never reaches threshold, that
    /// version is what the secret recovers from, so Helpers must still hold
    /// it. A version whose round is still open when `version` starts is
    /// removed from every Helper that stores `version`, unless it is the one
    /// returned here. Only the application knows which versions committed;
    /// nothing in the stores records it.
    ///
    /// # The owner's own proofs
    ///
    /// The answer also governs this store's owner-side rows. When a Helper
    /// confirms `version`, the library removes, through
    /// [`remove_versions`](Self::remove_versions), this device's rows for
    /// that channel other than `version` and the returned version: the
    /// Helper has removed those shares, so their proofs can no longer be
    /// answered. A Helper that refuses `version` or never answers keeps its
    /// older versions, and so do its rows here.
    ///
    /// Replica pushes never consult this, and a replica Destination never
    /// removes a version because of it.
    fn keep_version(&self, secret_id: u64, version: u32) -> ShareStoreFuture<'_, u32>;

    /// Record a verification challenge the helper is about to answer for
    /// `(secret_id, channel_id, version)`.
    ///
    /// Called once per accepted verification challenge, after the
    /// challenged share is found and before the helper answers, so an
    /// application can rate-limit verifications through its own share
    /// store. Returning
    /// [`ShareStoreError::Refused`] on a helper channel refuses the
    /// verification; the library answers
    /// the owner with the mapped status instead of the verification
    /// result.
    ///
    /// Default: accept every verification unconditionally.
    fn record_verification(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        version: u32,
    ) -> ShareStoreFuture<'_, ()> {
        let _ = (secret_id, channel_id, version);
        Box::pin(future::ready(Ok(())))
    }
}

impl<T: DeRecShareStore + ?Sized> DeRecShareStore for Box<T> {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        (**self).load(secret_id, channel_id, versions)
    }
    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
        (**self).load_many(secret_id, channel_ids, versions)
    }
    fn load_all(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        (**self).load_all(secret_id, channel_ids)
    }
    fn latest_version(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<u32>> {
        (**self).latest_version(secret_id)
    }
    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        share: Share,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).save(secret_id, channel_id, share)
    }
    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, Share)>,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).save_many(secret_id, entries)
    }
    fn remove_channel(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).remove_channel(secret_id, channel_id)
    }
    fn remove_versions(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()> {
        (**self).remove_versions(secret_id, channel_id, versions)
    }
    fn remove_versions_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, Vec<u32>)],
    ) -> ShareStoreFuture<'_, ()> {
        (**self).remove_versions_many(secret_id, entries)
    }
    fn keep_version(&self, secret_id: u64, version: u32) -> ShareStoreFuture<'_, u32> {
        (**self).keep_version(secret_id, version)
    }
    fn record_verification(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        version: u32,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).record_verification(secret_id, channel_id, version)
    }
}

impl<T: DeRecShareStore + ?Sized> DeRecShareStore for &mut T {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        (**self).load(secret_id, channel_id, versions)
    }
    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
        (**self).load_many(secret_id, channel_ids, versions)
    }
    fn load_all(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        (**self).load_all(secret_id, channel_ids)
    }
    fn latest_version(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<u32>> {
        (**self).latest_version(secret_id)
    }
    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        share: Share,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).save(secret_id, channel_id, share)
    }
    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, Share)>,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).save_many(secret_id, entries)
    }
    fn remove_channel(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).remove_channel(secret_id, channel_id)
    }
    fn remove_versions(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()> {
        (**self).remove_versions(secret_id, channel_id, versions)
    }
    fn remove_versions_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, Vec<u32>)],
    ) -> ShareStoreFuture<'_, ()> {
        (**self).remove_versions_many(secret_id, entries)
    }
    fn keep_version(&self, secret_id: u64, version: u32) -> ShareStoreFuture<'_, u32> {
        (**self).keep_version(secret_id, version)
    }
    fn record_verification(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        version: u32,
    ) -> ShareStoreFuture<'_, ()> {
        (**self).record_verification(secret_id, channel_id, version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::test_support::{Fake, calls, now, ready, through_a_borrow};

    fn share() -> Share {
        Share {
            secret_id: 1,
            version: 2,
            bytes: vec![3],
            subshares: None,
            threshold: None,
        }
    }

    impl DeRecShareStore for Fake {
        fn load(&self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
            self.record("load");
            ready(vec![share()])
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: &[u32],
        ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
            self.record("load_many");
            ready(vec![(ChannelId(7), share())])
        }
        fn load_all(&self, _: u64, _: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
            self.record("load_all");
            ready(vec![share()])
        }
        fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
            self.record("latest_version");
            ready(Some(2))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: Share) -> ShareStoreFuture<'_, ()> {
            self.record("save");
            ready(())
        }
        fn save_many(&mut self, _: u64, _: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
            self.record("save_many");
            ready(())
        }
        fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
            self.record("remove_channel");
            ready(())
        }
        fn remove_versions(&mut self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, ()> {
            self.record("remove_versions");
            ready(())
        }
        fn remove_versions_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, Vec<u32>)],
        ) -> ShareStoreFuture<'_, ()> {
            self.record("remove_versions_many");
            ready(())
        }
        fn keep_version(&self, _: u64, _: u32) -> ShareStoreFuture<'_, u32> {
            self.record("keep_version");
            ready(1)
        }
        fn record_verification(
            &mut self,
            _: u64,
            _: ChannelId,
            _: u32,
        ) -> ShareStoreFuture<'_, ()> {
            self.record("record_verification");
            ready(())
        }
    }

    const CHANNEL: ChannelId = ChannelId(7);

    fn share_store(store: &mut impl DeRecShareStore) {
        assert_eq!(now(store.load(1, CHANNEL, &[2])).unwrap().len(), 1);
        assert_eq!(now(store.load_many(1, &[CHANNEL], &[2])).unwrap().len(), 1);
        assert_eq!(now(store.load_all(1, &[CHANNEL])).unwrap().len(), 1);
        assert_eq!(now(store.latest_version(1)).unwrap(), Some(2));
        now(store.save(1, CHANNEL, share())).unwrap();
        now(store.save_many(1, vec![(CHANNEL, share())])).unwrap();
        now(store.remove_channel(1, CHANNEL)).unwrap();
        now(store.remove_versions(1, CHANNEL, &[1])).unwrap();
        now(store.remove_versions_many(1, &[(CHANNEL, vec![1])])).unwrap();
        assert_eq!(now(store.keep_version(1, 2)).unwrap(), 1);
        now(store.record_verification(1, CHANNEL, 2)).unwrap();
    }

    const SHARE_STORE: &[&str] = &[
        "load",
        "load_many",
        "load_all",
        "latest_version",
        "save",
        "save_many",
        "remove_channel",
        "remove_versions",
        "remove_versions_many",
        "keep_version",
        "record_verification",
    ];

    #[test]
    fn a_box_forwards_every_method() {
        assert_eq!(calls(Box::new, share_store), SHARE_STORE);
    }

    #[test]
    fn a_type_erased_box_forwards_every_method() {
        let erase = |fake: Fake| -> Box<dyn DeRecShareStore> { Box::new(fake) };
        assert_eq!(calls(erase, share_store), SHARE_STORE);
    }

    #[test]
    fn a_borrow_forwards_every_method() {
        assert_eq!(through_a_borrow(|s| share_store(s)), SHARE_STORE);
    }
}
