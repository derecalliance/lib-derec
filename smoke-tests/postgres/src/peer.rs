// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_library::protocol::types::Timeouts;
use derec_library::protocol::{
    AutoAcceptPolicy, DeRecEvent, DeRecProtocol, DeRecProtocolBuilder, ExpiredChannelCleanup,
    KeyRotation,
};
use derec_proto::TransportProtocol;
use std::mem;

use crate::db::SharedClient;
use crate::stores::{
    PostgresChannelStore, PostgresSecretStore, PostgresShareStore, PostgresStateStore,
    PostgresUserSecretStore,
};
use crate::transport::InProcessTransport;

pub const DEFAULT_TEST_SECRET_ID: u64 = 0xDE_2EC;

pub type PostgresProtocol = DeRecProtocol<
    PostgresChannelStore,
    PostgresShareStore,
    PostgresSecretStore,
    PostgresUserSecretStore,
    PostgresStateStore,
    InProcessTransport,
>;

pub struct Peer {
    pub label: &'static str,
    pub uri: String,
    pub protocol: PostgresProtocol,
    pub transport: InProcessTransport,
}

#[derive(Clone, Copy)]
pub struct PeerOptions {
    pub secret_id: u64,
    pub threshold: usize,
    pub replica_id: Option<u64>,
}

impl Default for PeerOptions {
    fn default() -> Self {
        Self {
            secret_id: DEFAULT_TEST_SECRET_ID,
            threshold: 2,
            replica_id: None,
        }
    }
}

impl Peer {
    pub fn new(client: SharedClient, label: &'static str, uri: &str) -> Self {
        Self::with_options(client, label, uri, PeerOptions::default())
    }

    pub fn with_secret_id(
        client: SharedClient,
        label: &'static str,
        uri: &str,
        secret_id: u64,
    ) -> Self {
        Self::with_options(
            client,
            label,
            uri,
            PeerOptions {
                secret_id,
                ..Default::default()
            },
        )
    }

    /// Construct a peer with the supplied per-flow auto-accept policy.
    /// Uses default `PeerOptions` for everything else.
    pub fn with_auto_accept(
        client: SharedClient,
        label: &'static str,
        uri: &str,
        policy: AutoAcceptPolicy,
    ) -> Self {
        Self::with_full_options(
            client,
            label,
            uri,
            PeerOptions::default(),
            policy,
            None,
            KeyRotation::Off,
        )
    }

    /// Construct a peer whose `Pending` channels are swept only by the
    /// caller-driven `remove_expired_channels`, never automatically.
    pub fn with_expired_channel_cleanup(
        client: SharedClient,
        label: &'static str,
        uri: &str,
        options: PeerOptions,
        policy: ExpiredChannelCleanup,
    ) -> Self {
        Self::with_full_options(
            client,
            label,
            uri,
            options,
            AutoAcceptPolicy::default(),
            Some(Timeouts {
                expired_channels: policy,
                ..Default::default()
            }),
            KeyRotation::Off,
        )
    }

    pub fn with_options(
        client: SharedClient,
        label: &'static str,
        uri: &str,
        options: PeerOptions,
    ) -> Self {
        Self::with_full_options(
            client,
            label,
            uri,
            options,
            AutoAcceptPolicy::default(),
            None,
            KeyRotation::Off,
        )
    }

    /// Construct a peer with key rotation `Preferred`. As an owner it advances
    /// each helper channel one key epoch per sharing round that reaches the
    /// threshold, as long as every peer it shares with rotates too.
    pub fn rotating(client: SharedClient, label: &'static str, uri: &str) -> Self {
        Self::with_key_rotation(client, label, uri, KeyRotation::Preferred)
    }

    /// Construct a peer with the given key-rotation stance.
    pub fn with_key_rotation(
        client: SharedClient,
        label: &'static str,
        uri: &str,
        key_rotation: KeyRotation,
    ) -> Self {
        Self::with_full_options(
            client,
            label,
            uri,
            PeerOptions::default(),
            AutoAcceptPolicy::default(),
            None,
            key_rotation,
        )
    }

    fn with_full_options(
        client: SharedClient,
        label: &'static str,
        uri: &str,
        options: PeerOptions,
        auto_accept: AutoAcceptPolicy,
        timeouts: Option<Timeouts>,
        key_rotation: KeyRotation,
    ) -> Self {
        let transport = InProcessTransport::new();
        let channel_store = PostgresChannelStore::new(client.clone());
        let share_store = PostgresShareStore::new(client.clone());
        let secret_store = PostgresSecretStore::new(client.clone());
        let user_secret_store = PostgresUserSecretStore::new(client.clone());
        let state_store = PostgresStateStore::new(client);

        let mut builder = DeRecProtocolBuilder::new(options.secret_id)
            .with_channel_store(channel_store)
            .with_share_store(share_store)
            .with_secret_store(secret_store)
            .with_user_secret_store(user_secret_store)
            .with_transport(transport.clone())
            .with_state_store(state_store)
            .with_own_transports([uri])
            .with_threshold(options.threshold)
            .with_auto_accept(auto_accept)
            .with_key_rotation(key_rotation);
        if let Some(rid) = options.replica_id {
            builder = builder.with_replica_id(rid);
        }
        if let Some(timeouts) = timeouts {
            builder = builder.with_timeouts(timeouts);
        }
        let protocol = builder
            .build()
            .expect("test fixture: builder.build() should succeed");

        Self {
            label,
            uri: uri.to_owned(),
            protocol,
            transport,
        }
    }

    pub fn drain(&self) -> Vec<(TransportProtocol, Vec<u8>)> {
        self.transport.drain()
    }
}

pub async fn deliver(peer: &mut Peer, bytes: &[u8]) -> Vec<DeRecEvent> {
    let mut collected = peer
        .protocol
        .process(bytes)
        .await
        .unwrap_or_else(|e| panic!("[{}] process() failed: {e}", peer.label));

    let mut i = 0;
    while i < collected.len() {
        let action = match mem::replace(&mut collected[i], DeRecEvent::NoOp) {
            DeRecEvent::ActionRequired { action, .. } => Some(action),
            other => {
                collected[i] = other;
                None
            }
        };
        if let Some(action) = action {
            let mut accept_events = peer
                .protocol
                .accept(action)
                .await
                .unwrap_or_else(|e| panic!("[{}] accept() failed: {e}", peer.label));
            collected.append(&mut accept_events);
        }
        i += 1;
    }

    collected
}

pub async fn pump_many(peers: &mut [&mut Peer]) -> Vec<DeRecEvent> {
    let mut all_events = Vec::new();
    loop {
        let mut pending: Vec<(usize, Vec<u8>)> = Vec::new();
        for src in 0..peers.len() {
            for (tp, bytes) in peers[src].drain() {
                let dest = peers
                    .iter()
                    .position(|p| p.uri == tp.uri)
                    .unwrap_or_else(|| {
                        let known = peers
                            .iter()
                            .map(|p| p.uri.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        panic!("no peer for destination uri {} (have {known})", tp.uri)
                    });
                pending.push((dest, bytes));
            }
        }
        if pending.is_empty() {
            break;
        }
        for (dest, bytes) in pending {
            let mut events = deliver(peers[dest], &bytes).await;
            all_events.append(&mut events);
        }
    }
    all_events
}
