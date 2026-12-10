use super::*;
use crate::Result;
use crate::primitives::pairing::request;
use crate::protocol::context::local;
use crate::protocol::{
    DeRecEvent, DeRecFlow, DeRecProtocolConfig, ExpiredChannelCleanup, ExpiredChannelsConfig,
    StateItem, StateKey, StateStoreFuture, TimeoutsConfig,
};

use crate::protocol::tests::{
    InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore, InMemUserSecretStore,
    NoopTransport,
};
use crate::protocol::types::SecretValue;
use crate::protocol::{DeRecStores, IntoDeRecStores};
use derec_proto::Protocol;
use std::future;
use std::time::Duration;

/// A freshly-constructed builder carries `DEFAULT_THRESHOLD` until a
/// setter overrides it — the same constant the FFI config's serde
/// default reads, so both paths stay in lockstep by construction rather
/// than by convention.
#[test]
fn new_defaults_to_the_shared_constants() {
    let b = DeRecProtocolBuilder::new(0);
    assert_eq!(b.threshold, DEFAULT_THRESHOLD);
}

/// Boundary value: threshold == 2 is the minimum valid input.
#[test]
fn with_threshold_accepts_2() {
    let b = DeRecProtocolBuilder::new(0).with_threshold(2);
    assert_eq!(b.threshold, 2);
}

/// Builder round-trip: `with_auto_accept` stores the policy on the
/// builder so it lands on the eventual `DeRecProtocol`.
#[test]
fn with_auto_accept_round_trips_policy() {
    let policy = AutoAcceptPolicy {
        store_share: true,
        verify_share: true,
        ..Default::default()
    };
    let b = DeRecProtocolBuilder::new(0).with_auto_accept(policy);
    assert_eq!(b.auto_accept, policy);
}

/// Default builder leaves `auto_accept` empty (every flow off).
#[test]
fn auto_accept_defaults_to_empty_policy() {
    let b = DeRecProtocolBuilder::new(0);
    assert_eq!(b.auto_accept, AutoAcceptPolicy::default());
}

/// Higher thresholds (production default and beyond) pass through.
#[test]
fn with_threshold_accepts_3_and_above() {
    let b3 = DeRecProtocolBuilder::new(0).with_threshold(3);
    assert_eq!(b3.threshold, 3);
    let b_high = DeRecProtocolBuilder::new(0).with_threshold(100);
    assert_eq!(b_high.threshold, 100);
}

/// `with_threshold` is infallible — invalid values are accepted
/// here and surface as `Error::InvalidInput` at `build()` time.
/// This test only asserts the value round-trips into the builder.
#[test]
fn with_threshold_accepts_invalid_values_silently() {
    let b0 = DeRecProtocolBuilder::new(0).with_threshold(0);
    assert_eq!(b0.threshold, 0);
    let b1 = DeRecProtocolBuilder::new(0).with_threshold(1);
    assert_eq!(b1.threshold, 1);
}

/// The low-level [`DeRecProtocol::new`] constructor enforces the
/// threshold floor for callers that bypass the typed builder. We
/// construct via no-op stores so the type bound resolves with
/// concrete `DeRecChannelStore` etc. implementations.
#[test]
fn protocol_new_rejects_zero_threshold() {
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, HelperChannel, HelperFilter, MissingPolicy, ReplicaFilter,
        ReplicaMember, SecretKind, SecretValue, Share, UserSecrets,
    };
    use crate::protocol::{
        ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecTransport,
        DeRecUserSecretStore, SecretStoreFuture, ShareStoreFuture, TransportFuture,
    };
    use crate::types::ChannelId;
    use derec_proto::TransportProtocol;

    struct NoopChannelStore;
    impl DeRecChannelStore for NoopChannelStore {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn linked_channels(
            &self,
            _: u64,
            cid: ChannelId,
        ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            Box::pin(future::ready(Ok(vec![cid])))
        }
    }

    struct NoopShareStore;
    impl DeRecShareStore for NoopShareStore {
        fn load(&self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: &[u32],
        ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn load_all(&self, _: u64, _: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: Share) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions(&mut self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, Vec<u32>)],
        ) -> ShareStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    struct NoopSecretStore;
    impl DeRecSecretStore for NoopSecretStore {
        fn load(
            &self,
            _: u64,
            _: ChannelId,
            _: SecretKind,
        ) -> SecretStoreFuture<'_, Option<SecretValue>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: SecretKind,
            _: MissingPolicy,
        ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: SecretValue) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(
            &mut self,
            _: u64,
            _: Vec<(ChannelId, SecretValue)>,
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelId, _: SecretKind) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, SecretKind)],
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }

    struct NoopUserSecretStore;
    impl DeRecUserSecretStore for NoopUserSecretStore {
        fn load_latest(&self, _: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save_latest(&mut self, _: u64, _: UserSecrets) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
    }

    struct NoopTransport;
    impl DeRecTransport for NoopTransport {
        fn send(&self, _: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            Box::pin(future::ready(Ok(())))
        }
    }

    struct NoopStateStore;
    impl DeRecStateStore for NoopStateStore {
        fn save(&mut self, _: u64, _: StateItem) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn load(&self, _: u64, _: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn remove(&mut self, _: u64, _: StateKey) -> StateStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[crate::protocol::StateKey],
        ) -> StateStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn load_all(
            &self,
            _: u64,
            _: crate::protocol::StateKind,
        ) -> StateStoreFuture<'_, Vec<crate::protocol::StateItem>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
    }

    // threshold = 0 — `DeRecProtocol::new` returns
    // `Error::InvalidInput` rather than panicking.
    let result = DeRecProtocol::new(
        0,
        NoopChannelStore,
        NoopShareStore,
        NoopSecretStore,
        NoopUserSecretStore,
        NoopStateStore,
        NoopTransport,
        vec![TransportProtocol {
            uri: String::new(),
            protocol: 0,
        }],
        0, // ← invalid threshold
        Timeouts::default(),
    );
    assert!(matches!(result, Err(Error::InvalidInput(_))));
}

/// End-to-end: the typed builder propagates the threshold error
/// from `DeRecProtocol::new` instead of panicking, so callers can
/// handle invalid configurations uniformly via `Result`.
#[test]
fn build_rejects_zero_threshold_via_invalid_input() {
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, HelperChannel, HelperFilter, MissingPolicy, ReplicaFilter,
        ReplicaMember, SecretKind, SecretValue, Share, UserSecrets,
    };
    use crate::protocol::{
        ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecTransport,
        DeRecUserSecretStore, SecretStoreFuture, ShareStoreFuture, TransportFuture,
    };
    use crate::types::ChannelId;
    use derec_proto::TransportProtocol;

    struct NoopChannelStore;
    impl DeRecChannelStore for NoopChannelStore {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn linked_channels(
            &self,
            _: u64,
            cid: ChannelId,
        ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            Box::pin(future::ready(Ok(vec![cid])))
        }
    }
    struct NoopShareStore;
    impl DeRecShareStore for NoopShareStore {
        fn load(&self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: &[u32],
        ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn load_all(&self, _: u64, _: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: Share) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions(&mut self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, Vec<u32>)],
        ) -> ShareStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopSecretStore;
    impl DeRecSecretStore for NoopSecretStore {
        fn load(
            &self,
            _: u64,
            _: ChannelId,
            _: SecretKind,
        ) -> SecretStoreFuture<'_, Option<SecretValue>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: SecretKind,
            _: MissingPolicy,
        ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: SecretValue) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(
            &mut self,
            _: u64,
            _: Vec<(ChannelId, SecretValue)>,
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelId, _: SecretKind) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, SecretKind)],
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopUserSecretStore;
    impl DeRecUserSecretStore for NoopUserSecretStore {
        fn load_latest(&self, _: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save_latest(&mut self, _: u64, _: UserSecrets) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
    }
    struct NoopTransport;
    impl DeRecTransport for NoopTransport {
        fn send(&self, _: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            Box::pin(future::ready(Ok(())))
        }
    }

    struct NoopStateStore;
    impl DeRecStateStore for NoopStateStore {
        fn save(&mut self, _: u64, _: StateItem) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn load(&self, _: u64, _: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn remove(&mut self, _: u64, _: StateKey) -> StateStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[crate::protocol::StateKey],
        ) -> StateStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn load_all(
            &self,
            _: u64,
            _: crate::protocol::StateKind,
        ) -> StateStoreFuture<'_, Vec<crate::protocol::StateItem>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
    }

    let result = DeRecProtocolBuilder::new(0)
        .with_channel_store(NoopChannelStore)
        .with_share_store(NoopShareStore)
        .with_secret_store(NoopSecretStore)
        .with_user_secret_store(NoopUserSecretStore)
        .with_transport(NoopTransport)
        .with_state_store(NoopStateStore)
        .with_own_transports(["https://owner.example/derec"])
        .with_threshold(1)
        .build();
    assert!(matches!(result, Err(Error::InvalidInput(_))));
}

/// `with_own_transport` defers URI validation to `build()`, so a
/// malformed scheme surfaces as `crate::Error::Transport` rather
/// than panicking mid-chain or being silently accepted.
#[test]
fn build_rejects_malformed_own_transport_via_transport_error() {
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, HelperChannel, HelperFilter, MissingPolicy, ReplicaFilter,
        ReplicaMember, SecretKind, SecretValue, Share, UserSecrets,
    };
    use crate::protocol::{
        ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecTransport,
        DeRecUserSecretStore, SecretStoreFuture, ShareStoreFuture, TransportFuture,
    };
    use crate::types::ChannelId;
    use derec_proto::TransportProtocol;

    struct NoopChannelStore;
    impl DeRecChannelStore for NoopChannelStore {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn linked_channels(
            &self,
            _: u64,
            cid: ChannelId,
        ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            Box::pin(future::ready(Ok(vec![cid])))
        }
    }
    struct NoopShareStore;
    impl DeRecShareStore for NoopShareStore {
        fn load(&self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: &[u32],
        ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn load_all(&self, _: u64, _: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: Share) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions(&mut self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, Vec<u32>)],
        ) -> ShareStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopSecretStore;
    impl DeRecSecretStore for NoopSecretStore {
        fn load(
            &self,
            _: u64,
            _: ChannelId,
            _: SecretKind,
        ) -> SecretStoreFuture<'_, Option<SecretValue>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: SecretKind,
            _: MissingPolicy,
        ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: SecretValue) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(
            &mut self,
            _: u64,
            _: Vec<(ChannelId, SecretValue)>,
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelId, _: SecretKind) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, SecretKind)],
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopUserSecretStore;
    impl DeRecUserSecretStore for NoopUserSecretStore {
        fn load_latest(&self, _: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save_latest(&mut self, _: u64, _: UserSecrets) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
    }
    struct NoopTransport;
    impl DeRecTransport for NoopTransport {
        fn send(&self, _: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            Box::pin(future::ready(Ok(())))
        }
    }

    struct NoopStateStore;
    impl DeRecStateStore for NoopStateStore {
        fn save(&mut self, _: u64, _: StateItem) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn load(&self, _: u64, _: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn remove(&mut self, _: u64, _: StateKey) -> StateStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[crate::protocol::StateKey],
        ) -> StateStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn load_all(
            &self,
            _: u64,
            _: crate::protocol::StateKind,
        ) -> StateStoreFuture<'_, Vec<crate::protocol::StateItem>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
    }

    let result = DeRecProtocolBuilder::new(0)
        .with_channel_store(NoopChannelStore)
        .with_share_store(NoopShareStore)
        .with_secret_store(NoopSecretStore)
        .with_user_secret_store(NoopUserSecretStore)
        .with_transport(NoopTransport)
        .with_state_store(NoopStateStore)
        .with_own_transports(["ws://owner.example/derec"])
        .with_threshold(2)
        .build();
    assert!(matches!(
        result,
        Err(Error::Transport(
            TransportValidationError::UnknownScheme { .. }
        ))
    ));
}

/// `with_own_transport` fills the same slot as `with_own_transports`,
/// as a one-element list.
#[test]
fn single_own_transport_becomes_a_one_element_list() {
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, HelperChannel, HelperFilter, MissingPolicy, ReplicaFilter,
        ReplicaMember, SecretKind, SecretValue, Share, UserSecrets,
    };
    use crate::protocol::{
        ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecTransport,
        DeRecUserSecretStore, SecretStoreFuture, ShareStoreFuture, TransportFuture,
    };
    use crate::types::ChannelId;
    use derec_proto::{Protocol, TransportProtocol};

    struct NoopChannelStore;
    impl DeRecChannelStore for NoopChannelStore {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn linked_channels(
            &self,
            _: u64,
            cid: ChannelId,
        ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            Box::pin(future::ready(Ok(vec![cid])))
        }
    }
    struct NoopShareStore;
    impl DeRecShareStore for NoopShareStore {
        fn load(&self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: &[u32],
        ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn load_all(&self, _: u64, _: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: Share) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions(&mut self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, Vec<u32>)],
        ) -> ShareStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopSecretStore;
    impl DeRecSecretStore for NoopSecretStore {
        fn load(
            &self,
            _: u64,
            _: ChannelId,
            _: SecretKind,
        ) -> SecretStoreFuture<'_, Option<SecretValue>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: SecretKind,
            _: MissingPolicy,
        ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: SecretValue) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(
            &mut self,
            _: u64,
            _: Vec<(ChannelId, SecretValue)>,
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelId, _: SecretKind) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, SecretKind)],
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopUserSecretStore;
    impl DeRecUserSecretStore for NoopUserSecretStore {
        fn load_latest(&self, _: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save_latest(&mut self, _: u64, _: UserSecrets) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
    }
    struct NoopTransport;
    impl DeRecTransport for NoopTransport {
        fn send(&self, _: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            Box::pin(future::ready(Ok(())))
        }
    }
    struct NoopStateStore;
    impl DeRecStateStore for NoopStateStore {
        fn save(&mut self, _: u64, _: StateItem) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn load(&self, _: u64, _: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn remove(&mut self, _: u64, _: StateKey) -> StateStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[crate::protocol::StateKey],
        ) -> StateStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn load_all(
            &self,
            _: u64,
            _: crate::protocol::StateKind,
        ) -> StateStoreFuture<'_, Vec<crate::protocol::StateItem>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
    }

    let protocol = DeRecProtocolBuilder::new(0)
        .with_channel_store(NoopChannelStore)
        .with_share_store(NoopShareStore)
        .with_secret_store(NoopSecretStore)
        .with_user_secret_store(NoopUserSecretStore)
        .with_transport(NoopTransport)
        .with_state_store(NoopStateStore)
        .with_own_transports([transport::TransportProtocol::new(
            "https://me.example.com/derec",
            Protocol::Https,
        )])
        .with_threshold(2)
        .build()
        .expect("valid single-endpoint builder should build");
    assert_eq!(protocol.own_transports.len(), 1);
    assert_eq!(protocol.own_transports[0].protocol, Protocol::Https as i32);
}

/// The order the application passes is its preference order and must
/// survive verbatim — it is the order the peer is advertised in.
#[test]
fn own_transports_preserve_caller_order() {
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, HelperChannel, HelperFilter, MissingPolicy, ReplicaFilter,
        ReplicaMember, SecretKind, SecretValue, Share, UserSecrets,
    };
    use crate::protocol::{
        ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecTransport,
        DeRecUserSecretStore, SecretStoreFuture, ShareStoreFuture, TransportFuture,
    };
    use crate::types::ChannelId;
    use derec_proto::{Protocol, TransportProtocol};

    struct NoopChannelStore;
    impl DeRecChannelStore for NoopChannelStore {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn linked_channels(
            &self,
            _: u64,
            cid: ChannelId,
        ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            Box::pin(future::ready(Ok(vec![cid])))
        }
    }
    struct NoopShareStore;
    impl DeRecShareStore for NoopShareStore {
        fn load(&self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: &[u32],
        ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
        fn load_all(&self, _: u64, _: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn latest_version(&self, _: u64) -> ShareStoreFuture<'_, Option<u32>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: Share) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_channel(&mut self, _: u64, _: ChannelId) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions(&mut self, _: u64, _: ChannelId, _: &[u32]) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_versions_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, Vec<u32>)],
        ) -> ShareStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopSecretStore;
    impl DeRecSecretStore for NoopSecretStore {
        fn load(
            &self,
            _: u64,
            _: ChannelId,
            _: SecretKind,
        ) -> SecretStoreFuture<'_, Option<SecretValue>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn load_many(
            &self,
            _: u64,
            _: &[ChannelId],
            _: SecretKind,
            _: MissingPolicy,
        ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn save(&mut self, _: u64, _: ChannelId, _: SecretValue) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(
            &mut self,
            _: u64,
            _: Vec<(ChannelId, SecretValue)>,
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelId, _: SecretKind) -> SecretStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[(ChannelId, SecretKind)],
        ) -> SecretStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
    }
    struct NoopUserSecretStore;
    impl DeRecUserSecretStore for NoopUserSecretStore {
        fn load_latest(&self, _: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn save_latest(&mut self, _: u64, _: UserSecrets) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64) -> ShareStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
    }
    struct NoopTransport;
    impl DeRecTransport for NoopTransport {
        fn send(&self, _: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            Box::pin(future::ready(Ok(())))
        }
    }
    struct NoopStateStore;
    impl DeRecStateStore for NoopStateStore {
        fn save(&mut self, _: u64, _: StateItem) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn load(&self, _: u64, _: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
            Box::pin(future::ready(Ok(None)))
        }
        fn remove(&mut self, _: u64, _: StateKey) -> StateStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(
            &mut self,
            _: u64,
            _: &[crate::protocol::StateKey],
        ) -> StateStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn load_all(
            &self,
            _: u64,
            _: crate::protocol::StateKind,
        ) -> StateStoreFuture<'_, Vec<crate::protocol::StateItem>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
    }

    let protocol = DeRecProtocolBuilder::new(0)
        .with_channel_store(NoopChannelStore)
        .with_share_store(NoopShareStore)
        .with_secret_store(NoopSecretStore)
        .with_user_secret_store(NoopUserSecretStore)
        .with_transport(NoopTransport)
        .with_state_store(NoopStateStore)
        .with_own_transports(vec![
            transport::TransportProtocol::new("grpcs://me.example.com:443", Protocol::Grpc),
            transport::TransportProtocol::new("https://me.example.com/derec", Protocol::Https),
        ])
        .with_threshold(2)
        .build()
        .expect("valid multi-endpoint builder should build");
    assert_eq!(protocol.own_transports[0].protocol, Protocol::Grpc as i32);
    assert_eq!(protocol.own_transports[1].protocol, Protocol::Https as i32);
}

/// `with_own_transports` takes any iterator, so an empty one would leave
/// `own_transports[0]` — the primary endpoint the protocol indexes
/// unconditionally — with nothing to return.
#[test]
fn build_rejects_an_empty_own_transport_list() {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport,
    };

    let built = DeRecProtocolBuilder::new(0)
        .with_channel_store(InMemChannelStore::default())
        .with_share_store(InMemShareStore::default())
        .with_secret_store(InMemSecretStore::default())
        .with_user_secret_store(InMemUserSecretStore::default())
        .with_transport(NoopTransport)
        .with_state_store(InMemStateStore)
        .with_own_transports(Vec::<transport::TransportProtocol>::new())
        .with_threshold(2)
        .build();
    match built {
        Err(Error::InvalidInput(_)) => {}
        Err(other) => panic!("expected InvalidInput, got {other:?}"),
        Ok(_) => panic!("an application serving no endpoint must not build"),
    }
}

/// `0` is the wire's absent-value sentinel, so a device configured with it
/// would be indistinguishable from one that announced no identity.
#[test]
fn build_rejects_a_replica_id_of_zero() {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport,
    };
    use crate::types::InvalidReplicaId;

    let built = DeRecProtocolBuilder::new(0)
        .with_channel_store(InMemChannelStore::default())
        .with_share_store(InMemShareStore::default())
        .with_secret_store(InMemSecretStore::default())
        .with_user_secret_store(InMemUserSecretStore::default())
        .with_transport(NoopTransport)
        .with_state_store(InMemStateStore)
        .with_own_transports(["https://me.example"])
        .with_threshold(2)
        .with_replica_id(0)
        .build();
    match built {
        Err(Error::InvalidInput(message)) => assert_eq!(message, InvalidReplicaId::MESSAGE),
        Err(other) => panic!("expected InvalidInput, got {other:?}"),
        Ok(_) => panic!("a device configured with the reserved replica id must not build"),
    }
}

fn build_with_parameter_range(
    range: ParameterRange,
) -> Result<
    DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemStateStore,
        NoopTransport,
    >,
> {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport,
    };

    DeRecProtocolBuilder::new(0)
        .with_channel_store(InMemChannelStore::default())
        .with_share_store(InMemShareStore::default())
        .with_secret_store(InMemSecretStore::default())
        .with_user_secret_store(InMemUserSecretStore::default())
        .with_transport(NoopTransport)
        .with_state_store(InMemStateStore)
        .with_own_transports(["https://owner.example/derec"])
        .with_threshold(2)
        .with_parameter_range(range)
        .build()
}

fn build_with_max_subshares(
    threshold: usize,
    max_subshares: Option<u64>,
) -> Result<
    DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemStateStore,
        NoopTransport,
    >,
> {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport,
    };

    let builder = DeRecProtocolBuilder::new(0)
        .with_channel_store(InMemChannelStore::default())
        .with_share_store(InMemShareStore::default())
        .with_secret_store(InMemSecretStore::default())
        .with_user_secret_store(InMemUserSecretStore::default())
        .with_transport(NoopTransport)
        .with_state_store(InMemStateStore)
        .with_own_transports(["https://owner.example/derec"])
        .with_threshold(threshold);
    match max_subshares {
        Some(max) => builder.with_max_subshares(max).build(),
        None => builder.build(),
    }
}

#[test]
fn max_subshares_defaults_to_no_cap() {
    let b = DeRecProtocolBuilder::new(0);
    assert_eq!(b.max_subshares, None);
    let protocol = build_with_max_subshares(3, None).expect("no cap builds");
    assert_eq!(protocol.max_subshares, None);
}

#[test]
fn build_accepts_a_cap_at_or_above_the_threshold() {
    for max in [3, 4, 1_000] {
        let protocol = build_with_max_subshares(3, Some(max)).expect("a cap >= threshold");
        assert_eq!(protocol.max_subshares, Some(max));
    }
}

/// A cap below the threshold could never be met by a round that splits,
/// so every publish would fail; it is rejected at build time instead.
#[test]
fn build_rejects_a_cap_below_the_threshold() {
    for max in [0, 1, 2] {
        match build_with_max_subshares(3, Some(max)) {
            Err(Error::InvalidInput(msg)) => {
                assert!(msg.contains("max_subshares"), "{msg}")
            }
            Err(other) => panic!("expected InvalidInput, got {other:?}"),
            Ok(_) => panic!("a cap of {max} below threshold 3 must not build"),
        }
    }
}

#[test]
fn build_accepts_a_valid_parameter_range() {
    let range = ParameterRange {
        min_share_size: 1,
        max_share_size: 1_000_000,
        min_time_between_verifications: 60,
        max_time_between_verifications: 0,
        ..Default::default()
    };
    assert!(build_with_parameter_range(range).is_ok());
}

#[test]
fn build_accepts_an_all_zero_parameter_range() {
    assert!(build_with_parameter_range(ParameterRange::default()).is_ok());
}

#[test]
fn build_rejects_an_invalid_parameter_range_naming_the_field() {
    let cases = [
        ParameterRange {
            min_share_size: -1,
            ..Default::default()
        },
        ParameterRange {
            max_share_size: -1,
            ..Default::default()
        },
        ParameterRange {
            min_share_size: 11,
            max_share_size: 10,
            ..Default::default()
        },
    ];
    for range in cases {
        match build_with_parameter_range(range) {
            Err(Error::InvalidInput(msg)) => {
                assert!(msg.contains("shareSize"), "{msg}")
            }
            Err(other) => panic!("expected InvalidInput, got {other:?}"),
            Ok(_) => panic!("an invalid parameter range must not build"),
        }
    }
}

/// Normalization is the builder's single responsibility here: a zero
/// arriving by any construction path is clamped to one second, because a
/// zero would expire every `Pending` channel on the next `process()`
/// call — including pairings that had only just started.
#[test]
fn with_timeouts_expired_channels_clamps_zero_from_constructor() {
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        expired_channels: ExpiredChannelCleanup::from_secs(0),
        ..Default::default()
    });
    assert_eq!(
        b.timeouts.expired_channels,
        ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 }
    );
}

#[test]
fn with_timeouts_expired_channels_clamps_zero_from_new() {
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        expired_channels: ExpiredChannelCleanup::new(true, 0),
        ..Default::default()
    });
    assert_eq!(
        b.timeouts.expired_channels,
        ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 }
    );
}

#[test]
fn with_timeouts_expired_channels_clamps_zero_from_literal() {
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        expired_channels: ExpiredChannelCleanup::Enabled { timeout_in_secs: 0 },
        ..Default::default()
    });
    assert_eq!(
        b.timeouts.expired_channels,
        ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 }
    );
}

/// The three `Duration` budgets clamp to one second, for the same
/// reason the sweep does: wire timestamps carry whole seconds, so a
/// zero would mean "expire everything on the next pass" rather than
/// "no timeout".
#[test]
fn with_timeouts_clamps_every_duration_to_at_least_one_second() {
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        inbound_message: Duration::ZERO,
        sharing_round: Duration::ZERO,
        unpair_ack: Duration::from_millis(400),
        pairing: Duration::ZERO,
        ..Default::default()
    });
    assert_eq!(b.timeouts.inbound_message, Duration::from_secs(1));
    assert_eq!(b.timeouts.sharing_round, Duration::from_secs(1));
    assert_eq!(b.timeouts.unpair_ack, Duration::from_secs(1));
    assert_eq!(b.timeouts.pairing, Duration::from_secs(1));
}

/// Sub-second precision is truncated, not rounded — 2.5s is 2s.
#[test]
fn with_timeouts_truncates_sub_second_precision() {
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        sharing_round: Duration::from_millis(2500),
        ..Default::default()
    });
    assert_eq!(b.timeouts.sharing_round, Duration::from_secs(2));
}

/// Setting one field leaves the other three at their defaults — the
/// struct-update ergonomics every binding relies on.
#[test]
fn with_timeouts_leaves_unspecified_fields_at_their_defaults() {
    let d = Timeouts::default();
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        sharing_round: Duration::from_secs(30),
        ..Default::default()
    });
    assert_eq!(b.timeouts.sharing_round, Duration::from_secs(30));
    assert_eq!(b.timeouts.inbound_message, d.inbound_message);
    assert_eq!(b.timeouts.unpair_ack, d.unpair_ack);
    assert_eq!(b.timeouts.expired_channels, d.expired_channels);
}

#[test]
fn with_timeouts_expired_channels_preserves_disabled() {
    let b = DeRecProtocolBuilder::new(0).with_timeouts(Timeouts {
        expired_channels: ExpiredChannelCleanup::Disabled,
        ..Default::default()
    });
    assert_eq!(b.timeouts.expired_channels, ExpiredChannelCleanup::Disabled);
}

#[test]
fn builder_defaults_to_enabled_300() {
    let b = DeRecProtocolBuilder::new(0);
    assert_eq!(
        b.timeouts.expired_channels,
        ExpiredChannelCleanup::Enabled {
            timeout_in_secs: 300
        }
    );
}

/// `with_stores` must drive [`DeRecProtocol::start`] to the same
/// observable outcome as the five individual setters: given the same
/// contact, both builds produce the same `PairingStarted` channel id,
/// dispatch to the same endpoint, and persist the same shape of channel
/// record and pairing secret.
#[test]
fn with_stores_builds_like_the_five_setters() {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{ChannelQuery, ChannelRecord, ChannelStatus, SecretKind};
    use crate::types::ChannelId;
    use derec_proto::{ContactMode, Protocol, SenderKind, TransportProtocol};

    const SECRET_ID: u64 = 0x0005_EC57;
    const CHANNEL_ID: u64 = 99;

    let contact = request::create_contact(
        ChannelId(CHANNEL_ID),
        ContactMode::InlineKeys,
        vec![TransportProtocol {
            uri: "https://helper.example/derec".to_owned(),
            protocol: Protocol::Https.into(),
        }],
        None,
    )
    .expect("contact creation")
    .contact_message;

    run_async(async {
        let via_setters_transport = RecordingTransport::default();
        let mut via_setters = DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_state_store(InMemStateStore)
            .with_transport(via_setters_transport.clone())
            .with_own_transports(["https://owner-a.example"])
            .build()
            .expect("five-setter build");

        let via_stores_transport = RecordingTransport::default();
        let mut via_stores = DeRecProtocolBuilder::new(SECRET_ID)
            .with_stores(DeRecStores {
                channels: InMemChannelStore::default(),
                shares: InMemShareStore::default(),
                secrets: InMemSecretStore::default(),
                user_secrets: InMemUserSecretStore::default(),
                state: InMemStateStore,
            })
            .with_transport(via_stores_transport.clone())
            .with_own_transports(["https://owner-b.example"])
            .build()
            .expect("with_stores build");

        for (protocol, transport) in [
            (&mut via_setters, &via_setters_transport),
            (&mut via_stores, &via_stores_transport),
        ] {
            let events = protocol
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Owner,
                    contact: contact.clone(),
                    peer_communication_info: HashMap::new(),
                })
                .await
                .expect("pairing starts");

            assert_eq!(events.len(), 1, "exactly one PairingStarted: {events:?}");
            match &events[0] {
                DeRecEvent::PairingStarted {
                    channel_id, kind, ..
                } => {
                    assert_eq!(*channel_id, ChannelId(CHANNEL_ID));
                    assert_eq!(*kind, SenderKind::Owner);
                }
                other => panic!("expected PairingStarted, got {other:?}"),
            }

            assert_eq!(
                transport.sent_uris(),
                vec!["https://helper.example/derec".to_owned()],
                "pairing dispatches one request to the contact's endpoint"
            );

            let saved = protocol
                .channel_store
                .load(
                    SECRET_ID,
                    ChannelQuery::Helper {
                        channel_id: ChannelId(CHANNEL_ID),
                    },
                )
                .await
                .expect("channel load")
                .expect("channel record persisted");
            match saved {
                ChannelRecord::Helper(h) => {
                    assert_eq!(h.status, ChannelStatus::Pending);
                    assert_eq!(h.peer_role, SenderKind::Helper);
                }
                other => panic!("expected a Helper record, got {other:?}"),
            }

            let pairing_contact = protocol
                .secret_store
                .load(SECRET_ID, ChannelId(CHANNEL_ID), SecretKind::PairingContact)
                .await
                .expect("secret load")
                .expect("pairing contact persisted");
            assert!(matches!(pairing_contact, SecretValue::PairingContact(_)));
        }
    });
}

/// A type other than [`DeRecStores`] that implements [`IntoDeRecStores`]
/// is accepted by `with_stores` with no other store setter.
#[test]
fn with_stores_accepts_a_custom_into_derec_stores() {
    struct Bundle;

    impl IntoDeRecStores for Bundle {
        type Channels = InMemChannelStore;
        type Shares = InMemShareStore;
        type Secrets = InMemSecretStore;
        type UserSecrets = InMemUserSecretStore;
        type State = InMemStateStore;

        fn into_stores(
            self,
        ) -> DeRecStores<Self::Channels, Self::Shares, Self::Secrets, Self::UserSecrets, Self::State>
        {
            DeRecStores {
                channels: InMemChannelStore::default(),
                shares: InMemShareStore::default(),
                secrets: InMemSecretStore::default(),
                user_secrets: InMemUserSecretStore::default(),
                state: InMemStateStore,
            }
        }
    }

    DeRecProtocolBuilder::new(0)
        .with_stores(Bundle)
        .with_transport(NoopTransport)
        .with_own_transports(["https://owner.example/derec"])
        .build()
        .expect("build from a custom bundle");
}

/// Calling `with_stores` and then an individual setter replaces only
/// that one slot — the protocol ends up writing through the setter's
/// store, not the one `with_stores` put there.
#[test]
fn with_stores_then_a_setter_replaces_that_store() {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport, run_async,
    };
    use crate::protocol::types::Share;
    use crate::types::ChannelId;

    run_async(async {
        let discarded_shares = InMemShareStore::default();
        let discarded_handle = discarded_shares.clone();
        let kept_shares = InMemShareStore::default();
        let kept_handle = kept_shares.clone();

        let mut protocol = DeRecProtocolBuilder::new(0)
            .with_stores(DeRecStores {
                channels: InMemChannelStore::default(),
                shares: discarded_shares,
                secrets: InMemSecretStore::default(),
                user_secrets: InMemUserSecretStore::default(),
                state: InMemStateStore,
            })
            // Overrides only the share store `with_stores` set above.
            .with_share_store(kept_shares)
            .with_transport(NoopTransport)
            .with_own_transports(["https://owner.example"])
            .build()
            .expect("builder with an overridden store builds");

        protocol
            .share_store
            .save(
                0,
                ChannelId(1),
                Share {
                    secret_id: 0,
                    version: 1,
                    bytes: vec![0xAB],
                    subshares: None,
                    threshold: None,
                },
            )
            .await
            .expect("save through the store the protocol is actually wired to");

        let kept = kept_handle.load(0, ChannelId(1), &[1]).await.unwrap();
        assert_eq!(
            kept.len(),
            1,
            "the setter's store is the one the protocol writes through"
        );

        let discarded = discarded_handle.load(0, ChannelId(1), &[1]).await.unwrap();
        assert!(
            discarded.is_empty(),
            "with_stores's share store must not have been written to"
        );
    });
}

/// Every data setting the builder holds, in comparable form.
#[derive(Debug, PartialEq)]
struct Settings {
    threshold: usize,
    timeouts: Timeouts,
    unsafe_connection: Option<bool>,
    communication_info: HashMap<String, String>,
    auto_respond_on_failure: bool,
    min_protocol_version: ProtocolVersion,
    key_rotation: KeyRotation,
    sharing_after_pairing: bool,
    discovery_after_pairing: bool,
    unpair_ack: UnpairAck,
    auto_reply_to: bool,
    auto_accept: AutoAcceptPolicy,
    replica_id: Option<u64>,
    parameter_range: Option<ParameterRange>,
    max_subshares: Option<u64>,
    own_transports: Option<Option<Vec<transport::TransportProtocol>>>,
}

fn settings<Cs, Sh, Ss, Us, St, Tr>(b: &DeRecProtocolBuilder<Cs, Sh, Ss, Us, St, Tr>) -> Settings {
    Settings {
        threshold: b.threshold,
        timeouts: b.timeouts,
        unsafe_connection: b.unsafe_connection,
        communication_info: b.communication_info.clone(),
        auto_respond_on_failure: b.auto_respond_on_failure,
        min_protocol_version: b.min_protocol_version,
        key_rotation: b.key_rotation,
        sharing_after_pairing: b.sharing_after_pairing,
        discovery_after_pairing: b.discovery_after_pairing,
        unpair_ack: b.unpair_ack,
        auto_reply_to: b.auto_reply_to,
        auto_accept: b.auto_accept,
        replica_id: b.replica_id,
        parameter_range: b.parameter_range,
        max_subshares: b.max_subshares,
        own_transports: b.own_transports.as_ref().map(|r| r.as_ref().ok().cloned()),
    }
}

fn full_config() -> DeRecProtocolConfig {
    DeRecProtocolConfig {
        threshold: Some(4),
        max_subshares: Some(12),
        timeouts: Some(TimeoutsConfig {
            inbound_message_secs: Some(120),
            sharing_round_secs: Some(30),
            unpair_ack_secs: Some(45),
            get_share_response_secs: Some(900),
            pairing_secs: Some(240),
            expired_channels: Some(ExpiredChannelsConfig {
                enabled: false,
                timeout_in_secs: 600,
            }),
        }),
        parameter_range: Some(ParameterRange {
            min_share_size: 1,
            max_share_size: 4096,
            ..Default::default()
        }),
        auto_accept: Some(AutoAcceptPolicy {
            pairing: true,
            store_share: true,
            ..Default::default()
        }),
        auto_respond_on_failure: Some(true),
        key_rotation: Some(KeyRotation::Preferred),
        sharing_after_pairing: Some(false),
        discovery_after_pairing: Some(true),
        auto_reply_to: Some(true),
        unpair_ack: Some(UnpairAck::NotRequired),
        unsafe_connection: Some(true),
        communication_info: Some(HashMap::from([("name".to_owned(), "alice".to_owned())])),
        own_transports: Some(vec![
            transport::TransportProtocol::new("grpcs://me.example.com:443", Protocol::Grpc),
            transport::TransportProtocol::new("https://me.example.com/derec", Protocol::Https),
        ]),
        replica_id: Some(9_007_199_254_740_993),
        min_protocol_version: Some(ProtocolVersion { major: 0, minor: 1 }),
    }
}

/// A pairing shares the secret and sends no Discovery unless told
/// otherwise.
#[test]
fn after_pairing_switches_default_to_sharing_without_discovery() {
    let b = DeRecProtocolBuilder::new(0);
    assert!(b.sharing_after_pairing);
    assert!(!b.discovery_after_pairing);
}

#[test]
fn key_rotation_defaults_off() {
    assert_eq!(DeRecProtocolBuilder::new(0).key_rotation, KeyRotation::Off);
}

/// The minimum a device advertises is the higher of the supported floor
/// and the application's floor.
#[test]
fn effective_min_is_the_higher_of_floor_and_min_supported() {
    let build = |floor: Option<ProtocolVersion>| {
        let mut b = in_mem_builder().with_own_transports(["https://me.example.com"]);
        if let Some(v) = floor {
            b = b.with_min_protocol_version(v);
        }
        b.build().expect("builds")
    };
    let floor = ProtocolVersion { major: 0, minor: 1 };
    for built in [build(Some(floor)), build(None)] {
        assert_eq!(
            local!(built).min_protocol_version,
            built.effective_min_protocol_version()
        );
    }
    assert_eq!(build(Some(floor)).effective_min_protocol_version(), floor);
    assert_eq!(
        build(None).effective_min_protocol_version(),
        ProtocolVersion { major: 0, minor: 0 }
    );
}

/// An empty config is a no-op: every setting an earlier call made, and
/// every default, survives it.
#[test]
fn with_config_leaves_unset_fields_untouched() {
    let b = DeRecProtocolBuilder::new(0)
        .with_threshold(5)
        .with_replica_id(7)
        .with_auto_reply_to(true)
        .with_own_transports(["https://me.example.com"])
        .with_timeouts(Timeouts {
            sharing_round: Duration::from_secs(30),
            ..Default::default()
        });
    let before = settings(&b);
    let b = b.with_config(DeRecProtocolConfig::default());
    assert_eq!(settings(&b), before);

    let fresh = DeRecProtocolBuilder::new(0);
    let defaults = settings(&fresh);
    let fresh = fresh.with_config(DeRecProtocolConfig::default());
    assert_eq!(settings(&fresh), defaults);
}

/// Each set field lands exactly where its `with_*` setter would put it.
#[test]
fn with_config_matches_the_individual_setters() {
    let via_config = DeRecProtocolBuilder::new(0).with_config(full_config());
    let via_setters = DeRecProtocolBuilder::new(0)
        .with_threshold(4)
        .with_max_subshares(12)
        .with_timeouts(Timeouts {
            inbound_message: Duration::from_secs(120),
            sharing_round: Duration::from_secs(30),
            unpair_ack: Duration::from_secs(45),
            get_share_response: Duration::from_secs(900),
            pairing: Duration::from_secs(240),
            expired_channels: ExpiredChannelCleanup::Disabled,
        })
        .with_parameter_range(ParameterRange {
            min_share_size: 1,
            max_share_size: 4096,
            ..Default::default()
        })
        .with_auto_accept(AutoAcceptPolicy {
            pairing: true,
            store_share: true,
            ..Default::default()
        })
        .with_auto_respond_on_failure(true)
        .with_min_protocol_version(ProtocolVersion { major: 0, minor: 1 })
        .with_key_rotation(KeyRotation::Preferred)
        .with_sharing_after_pairing(false)
        .with_discovery_after_pairing(true)
        .with_auto_reply_to(true)
        .with_unpair_ack(UnpairAck::NotRequired)
        .with_unsafe_connection(true)
        .with_communication_info(HashMap::from([("name".to_owned(), "alice".to_owned())]))
        .with_own_transports(vec![
            transport::TransportProtocol::new("grpcs://me.example.com:443", Protocol::Grpc),
            transport::TransportProtocol::new("https://me.example.com/derec", Protocol::Https),
        ])
        .with_replica_id(9_007_199_254_740_993);
    assert_eq!(settings(&via_config), settings(&via_setters));
}

/// A general config, then a per-user config, then a setter: the last
/// write wins per field, and timeouts merge per field against what the
/// builder already holds rather than against the library default.
#[test]
fn with_config_layers_last_write_wins_per_field() {
    let general = DeRecProtocolConfig {
        threshold: Some(4),
        replica_id: Some(11),
        auto_reply_to: Some(true),
        timeouts: Some(TimeoutsConfig {
            sharing_round_secs: Some(30),
            ..Default::default()
        }),
        own_transports: Some(vec![transport::TransportProtocol::new(
            "https://general.example.com",
            Protocol::Https,
        )]),
        ..Default::default()
    };
    let per_user = DeRecProtocolConfig {
        threshold: Some(5),
        communication_info: Some(HashMap::from([("name".to_owned(), "bob".to_owned())])),
        timeouts: Some(TimeoutsConfig {
            inbound_message_secs: Some(120),
            ..Default::default()
        }),
        ..Default::default()
    };
    let b = DeRecProtocolBuilder::new(0)
        .with_config(general)
        .with_config(per_user)
        .with_threshold(6);
    let s = settings(&b);
    let d = Timeouts::default();

    assert_eq!(s.threshold, 6);
    assert_eq!(s.replica_id, Some(11));
    assert!(s.auto_reply_to);
    assert_eq!(
        s.communication_info.get("name").map(String::as_str),
        Some("bob")
    );
    assert_eq!(s.timeouts.sharing_round, Duration::from_secs(30));
    assert_eq!(s.timeouts.inbound_message, Duration::from_secs(120));
    assert_eq!(s.timeouts.unpair_ack, d.unpair_ack);
    assert_eq!(s.timeouts.expired_channels, d.expired_channels);
    assert_eq!(
        s.own_transports,
        Some(Some(vec![transport::TransportProtocol::new(
            "https://general.example.com",
            Protocol::Https,
        )]))
    );
    assert_eq!(s.unpair_ack, UnpairAck::Required);
}

/// A config's timeouts go through the same one-second clamp as
/// `with_timeouts`.
#[test]
fn with_config_timeouts_are_clamped_like_with_timeouts() {
    let b = DeRecProtocolBuilder::new(0).with_config(DeRecProtocolConfig {
        timeouts: Some(TimeoutsConfig {
            inbound_message_secs: Some(0),
            expired_channels: Some(ExpiredChannelsConfig {
                enabled: true,
                timeout_in_secs: 0,
            }),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert_eq!(b.timeouts.inbound_message, Duration::from_secs(1));
    assert_eq!(
        b.timeouts.expired_channels,
        ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 }
    );
}

type InMemBuilder = DeRecProtocolBuilder<
    BuilderSlotSetMarker<InMemChannelStore>,
    BuilderSlotSetMarker<InMemShareStore>,
    BuilderSlotSetMarker<InMemSecretStore>,
    BuilderSlotSetMarker<InMemUserSecretStore>,
    BuilderSlotSetMarker<InMemStateStore>,
    BuilderSlotSetMarker<NoopTransport>,
>;

fn in_mem_builder() -> InMemBuilder {
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport,
    };
    DeRecProtocolBuilder::new(0)
        .with_stores(DeRecStores {
            channels: InMemChannelStore::default(),
            shares: InMemShareStore::default(),
            secrets: InMemSecretStore::default(),
            user_secrets: InMemUserSecretStore::default(),
            state: InMemStateStore,
        })
        .with_transport(NoopTransport)
}

fn invalid_input_message<T>(result: Result<T>) -> &'static str {
    match result {
        Err(Error::InvalidInput(msg)) => msg,
        Err(other) => panic!("expected InvalidInput, got {other:?}"),
        Ok(_) => panic!("expected InvalidInput, got a built protocol"),
    }
}

/// A value set through a config meets exactly the validation the same
/// value meets through its setter.
#[test]
fn with_config_values_are_validated_at_build_like_the_setters() {
    let via_config = in_mem_builder()
        .with_config(DeRecProtocolConfig {
            threshold: Some(1),
            own_transports: Some(vec![transport::TransportProtocol::new(
                "https://me.example.com",
                Protocol::Https,
            )]),
            ..Default::default()
        })
        .build();
    let via_setter = in_mem_builder()
        .with_own_transports(["https://me.example.com"])
        .with_threshold(1)
        .build();
    assert_eq!(
        invalid_input_message(via_config),
        invalid_input_message(via_setter)
    );

    let via_config = in_mem_builder()
        .with_own_transports(["https://me.example.com"])
        .with_config(DeRecProtocolConfig {
            threshold: Some(3),
            max_subshares: Some(2),
            ..Default::default()
        })
        .build();
    let via_setter = in_mem_builder()
        .with_own_transports(["https://me.example.com"])
        .with_threshold(3)
        .with_max_subshares(2)
        .build();
    let msg = invalid_input_message(via_config);
    assert!(msg.contains("max_subshares"), "{msg}");
    assert_eq!(msg, invalid_input_message(via_setter));
}

/// Own transports are an ordinary setting: a builder that never names
/// one is refused at `build()` rather than at compile time.
#[test]
fn build_rejects_a_builder_with_no_own_transports() {
    let msg = invalid_input_message(in_mem_builder().build());
    assert!(msg.contains("own transports"), "{msg}");
    let msg = invalid_input_message(
        in_mem_builder()
            .with_config(DeRecProtocolConfig::default())
            .build(),
    );
    assert!(msg.contains("own transports"), "{msg}");
}

/// Own transports supplied only through a config build a protocol that
/// advertises them in the given order.
#[test]
fn with_config_own_transports_build_in_order() {
    let protocol = in_mem_builder()
        .with_config(full_config())
        .build()
        .expect("a full config builds");
    assert_eq!(protocol.threshold, 4);
    assert_eq!(protocol.max_subshares, Some(12));
    assert_eq!(
        protocol.replica_id,
        crate::types::ReplicaId::new(9_007_199_254_740_993)
    );
    assert_eq!(protocol.own_transports[0].protocol, Protocol::Grpc as i32);
    assert_eq!(protocol.own_transports[1].protocol, Protocol::Https as i32);
}

/// A protocol built from type-erased backends: `Box<dyn …>` stores and a
/// shared `Arc` transport satisfy the builder's bounds through the blanket
/// impls of the store and transport traits.
mod type_erased_backends {
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, NoopTransport, run_async,
    };
    use crate::protocol::{
        DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecStateStore, DeRecTransport,
        DeRecUserSecretStore,
    };
    use crate::protocol::{DeRecProtocol, DeRecProtocolBuilder};
    use crate::protocol::{StateItem, StateKey};
    use crate::types::ChannelId;
    use std::sync::Arc;

    const SECRET_ID: u64 = 0x0B0_9ED;

    /// A protocol whose backends are all type-erased. Naming this type at all
    /// is the point: without the blanket impls it does not satisfy the
    /// builder's bounds, and an application cannot choose a backend at run
    /// time without threading six type parameters everywhere.
    type ErasedProtocol = DeRecProtocol<
        Box<dyn DeRecChannelStore>,
        Box<dyn DeRecShareStore>,
        Box<dyn DeRecSecretStore>,
        Box<dyn DeRecUserSecretStore>,
        Box<dyn DeRecStateStore>,
        Arc<NoopTransport>,
    >;

    fn build_erased() -> ErasedProtocol {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(Box::new(InMemChannelStore::default()) as Box<dyn DeRecChannelStore>)
            .with_share_store(Box::new(InMemShareStore::default()) as Box<dyn DeRecShareStore>)
            .with_secret_store(Box::new(InMemSecretStore::default()) as Box<dyn DeRecSecretStore>)
            .with_user_secret_store(
                Box::new(InMemUserSecretStore::default()) as Box<dyn DeRecUserSecretStore>
            )
            .with_state_store(Box::new(InMemPersistedStateStore::default()) as Box<dyn DeRecStateStore>)
            .with_transport(Arc::new(NoopTransport))
            .with_own_transports(["https://erased.example.com"])
            .with_threshold(2)
            .build()
            .expect("a fully type-erased protocol must build")
    }

    /// The forwarding has to work through the pointer, not merely compile.
    /// A `&mut self` method reached through a `Box<dyn _>` is the case that
    /// would break if the impls forwarded to the wrong receiver.
    #[test]
    fn an_erased_protocol_reads_back_what_it_wrote() {
        run_async(async {
            let mut protocol = build_erased();

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingUnpair {
                        channel_id: ChannelId(4242),
                        started_at: 1_700_000_000,
                        drop_on_rejection: false,
                    },
                )
                .await
                .expect("save through Box<dyn DeRecStateStore>");

            let loaded = protocol
                .state_store
                .load(
                    SECRET_ID,
                    StateKey::PendingUnpair {
                        channel_id: ChannelId(4242),
                    },
                )
                .await
                .expect("load through Box<dyn DeRecStateStore>");
            assert!(
                loaded.is_some(),
                "the write must be visible through the box"
            );

            let removed = protocol
                .state_store
                .remove(
                    SECRET_ID,
                    StateKey::PendingUnpair {
                        channel_id: ChannelId(4242),
                    },
                )
                .await
                .expect("remove through Box<dyn DeRecStateStore>");
            assert!(removed, "remove reports it deleted the row");
        });
    }

    /// `tick` exercises several backends behind their boxes in one call, so a
    /// forwarding mistake in any of them surfaces here.
    #[test]
    fn an_erased_protocol_ticks() {
        run_async(async {
            let mut protocol = build_erased();
            let events = protocol.tick().await;
            assert!(events.is_empty(), "idle tick; got {events:?}");
        });
    }

    /// `&mut T` satisfies the bounds too, which is what lets a caller lend a
    /// store it still owns.
    #[test]
    fn a_borrowed_store_satisfies_the_bound() {
        fn assert_store<S: DeRecStateStore>() {}
        assert_store::<&mut InMemPersistedStateStore>();
        assert_store::<Box<InMemPersistedStateStore>>();
        assert_store::<Box<dyn DeRecStateStore>>();
    }

    /// A transport is the one thing worth sharing, and the only trait whose
    /// methods are all `&self` — so `Arc` works there and nowhere else.
    #[test]
    fn a_transport_can_be_shared_behind_an_arc() {
        fn assert_transport<T: DeRecTransport>() {}
        assert_transport::<Arc<NoopTransport>>();
        assert_transport::<Arc<dyn DeRecTransport>>();
        assert_transport::<Box<dyn DeRecTransport>>();
    }
}
