// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Higher-level protocol orchestrator for the DeRec protocol.
//!
//! This module provides [`DeRecProtocol`], a stateful orchestrator that wraps the
//! core protocol flows. The caller supplies concrete implementations of:
//!
//! - [`DeRecChannelStore`] — paired-channel record storage
//! - [`DeRecShareStore`] — secret share storage
//! - [`DeRecSecretStore`] — cryptographic key storage
//! - [`DeRecUserSecretStore`] — secret-snapshot storage for replica auto-publish
//! - [`DeRecTransport`] — outbound message delivery
//!
//! The application feeds incoming wire bytes to [`DeRecProtocol::process`] and
//! reacts to the returned [`DeRecEvent`] values. All routing, state persistence,
//! and reply sending are handled internally.
//!
//! # Flows
//!
//! Each `DeRecProtocol::start(DeRecFlow::…)` entry point drives one
//! protocol flow:
//!
//! - **Pairing** — establish a channel + derive a shared key with a peer.
//! - **ProtectSecret** (sharing) — VSS-split the current secret to every
//!   paired Helper and ship the full secret to every paired Replica.
//! - **VerifyShares** — challenge a Helper to prove it still holds a
//!   specific stored share via a SHA-384 commitment (see
//!   [`StateItem::PendingVerification`](crate::protocol::types::StateItem)
//!   for the orchestrator-owned request/response binding row in the
//!   state store).
//! - **Discovery** — ask a Helper which `(secret_id, version)` tuples it
//!   currently holds for us. Frequently the precursor to `RecoverSecret`
//!   but useful for routine inventory too.
//! - **RecoverSecret** — collect enough Helper shares to reconstruct an
//!   earlier secret version.
//! - **Restore** — [`DeRecProtocol::restore`] commits a recovered
//!   [`crate::protocol::types::Secret`] into this `secret_id`'s stores:
//!   reseats canonical helper / replica channels at the recovered
//!   version and wipes the throwaway recovery-mode channels. Called on
//!   the same instance that ran recovery — it still holds the
//!   recovery-mode channels `restore` needs to unpair. Not a
//!   [`DeRecFlow`] variant — called once, directly on the protocol,
//!   after a `SecretRecovered` event surfaces.
//! - **UpdateChannelInfo** — broadcast updated `communication_info`
//!   and/or `supported_transports` to one or more paired peers. Either
//!   side may initiate. The accompanying setters
//!   [`DeRecProtocol::set_communication_info`] and
//!   [`DeRecProtocol::set_own_transports`] update local state first; the
//!   flow then announces the change. The endpoint-changeover discipline
//!   on `set_own_transports` is required reading before broadcasting a
//!   transport update — both endpoints must remain reachable through
//!   the changeover or in-flight traffic will be lost.
//! - **Unpair** — Owner-initiated channel teardown. Ack semantics are
//!   governed by [`DeRecProtocolBuilder::with_unpair_ack`](crate::protocol::DeRecProtocolBuilder::with_unpair_ack).
//!
//! See [`DeRecFlow`] for the per-variant role requirements and field
//! semantics.
//!
//! # Reserved `CommunicationInfo` keys
//!
//! `CommunicationInfo` is an opaque app-defined string map *except* for
//! entries under the `derec.*` namespace, which the library reserves
//! for its own use (e.g. carrying the sender's `replica_id` on
//! replica-mode pairing envelopes). Apps SHOULD NOT use this namespace;
//! the orchestrator silently auto-injects, extracts, and strips
//! `derec.*` entries at the protocol boundary. See
//! [`utils::reserved_keys`] for the current set of keys and their wire
//! encoding.
//!
//! # Serving a peer that has no address
//!
//! A phone, a browser tab, or anything behind NAT cannot be posted to. It
//! advertised *something* as its endpoint during pairing, but nothing can
//! reach it, so a push-style `send` drops the reply and the exchange stalls.
//! Nothing errors: `process` returned events, the handler looks successful,
//! and the peer simply never hears back.
//!
//! Such a deployment has to answer on the connection the request came in on,
//! which means capturing what the protocol emits instead of sending it. Two
//! things make that work:
//!
//! 1. **Build the protocol per request**, giving it a transport that collects
//!    into a buffer. Per-request construction is what makes a collector safe:
//!    the buffer belongs to one exchange and cannot mix with another's.
//! 2. **Match the reply by `trace_id`.** A single `process` call can emit
//!    *several* messages — admitting a helper also republishes to every other
//!    helper — and only one of them answers the caller holding the connection.
//!    Responses echo the inbound envelope's `trace_id`, so
//!    [`read_trace_id`](crate::derec_message::read_trace_id) separates the
//!    reply from genuine fan-out. Returning the whole buffer, or blindly
//!    returning its first entry, is the mistake this exists to prevent;
//!    everything that is not the reply still has to reach its own endpoint.
//!
//! ```
//! use std::sync::{Arc, Mutex};
//! use derec_library::derec_message::{apply_trace_id, read_trace_id};
//! use derec_library::protocol::{DeRecTransport, TransportFuture};
//! use derec_proto::{DeRecMessage, Protocol, TransportProtocol};
//! use prost::Message as _;
//!
//! /// A transport that keeps what the protocol emitted instead of sending it.
//! #[derive(Clone, Default)]
//! struct Collector(Arc<Mutex<Vec<(TransportProtocol, Vec<u8>)>>>);
//!
//! impl Collector {
//!     fn take(&self) -> Vec<(TransportProtocol, Vec<u8>)> {
//!         std::mem::take(&mut *self.0.lock().expect("collector poisoned"))
//!     }
//! }
//!
//! impl DeRecTransport for Collector {
//!     fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
//!         // The library offers every endpoint the peer advertised and takes
//!         // no view on which is used. A real transport would try them in
//!         // its own order and fall back; this one records the first.
//!         let entry = (endpoints[0].clone(), message);
//!         let out = Arc::clone(&self.0);
//!         Box::pin(async move {
//!             out.lock().expect("collector poisoned").push(entry);
//!             Ok(())
//!         })
//!     }
//! }
//!
//! /// Split what one `process` call emitted into the answer for this caller
//! /// and everything still owed to somebody else.
//! fn split_reply(
//!     inbound: &[u8],
//!     emitted: Vec<(TransportProtocol, Vec<u8>)>,
//! ) -> (Option<Vec<u8>>, Vec<(TransportProtocol, Vec<u8>)>) {
//!     // A zero trace_id means "no correlation requested", so it never
//!     // identifies a reply.
//!     let wanted = read_trace_id(inbound).unwrap_or(0);
//!     let (mut reply, mut elsewhere) = (None, Vec::new());
//!     for (endpoint, bytes) in emitted {
//!         let echoes = wanted != 0
//!             && read_trace_id(&bytes).map(|t| t == wanted).unwrap_or(false);
//!         if echoes && reply.is_none() {
//!             reply = Some(bytes);
//!         } else {
//!             elsewhere.push((endpoint, bytes));
//!         }
//!     }
//!     (reply, elsewhere)
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let envelope = || DeRecMessage::default().encode_to_vec();
//! let peer = TransportProtocol {
//!     uri: "https://peer.example".to_owned(),
//!     protocol: Protocol::Https as i32,
//! };
//!
//! let inbound = apply_trace_id(&envelope(), 0xA11CE)?;
//!
//! // Stand in for one `process` call: the answer to this caller, plus an
//! // unrelated message fanned out to another peer.
//! let collector = Collector::default();
//! let rt = tokio::runtime::Builder::new_current_thread().build()?;
//! rt.block_on(async {
//!     collector.send(std::slice::from_ref(&peer), apply_trace_id(&envelope(), 0xA11CE).unwrap()).await.unwrap();
//!     collector.send(std::slice::from_ref(&peer), apply_trace_id(&envelope(), 0xB0B).unwrap()).await.unwrap();
//! });
//!
//! let (reply, elsewhere) = split_reply(&inbound, collector.take());
//! assert!(reply.is_some(), "the echoed trace_id identifies the answer");
//! assert_eq!(elsewhere.len(), 1, "fan-out still has to be delivered");
//! # Ok(())
//! # }
//! ```
//!
//! The application then returns `reply` as the HTTP response body and pushes
//! `elsewhere` however it normally would. See the "Serving DeRec over
//! request/response transports" section of the crate README for the full
//! handler.
//!
//! Every SDK exposes the same correlation primitive: `Envelope.ReadTraceId`
//! (.NET), `envelope.ReadTraceID` (Go), `envelope_read_trace_id` (WASM /
//! TypeScript), `read_trace_id_from_envelope` (C FFI).

pub mod error;
pub mod events;
pub mod types;
pub mod utils;

pub(crate) mod actions;
pub(crate) mod auto_publish;
pub(crate) mod builder;
pub(crate) mod config;
pub(crate) mod context;
pub(crate) mod fingerprint;
pub(crate) mod flows;
mod handlers;
pub(crate) mod keychain;
#[cfg(feature = "serde")]
pub(crate) mod names;
pub(crate) mod obligation;
pub(crate) mod peer_capabilities;
pub(crate) mod process;
pub(crate) mod protocol_config;
pub(crate) mod stores;
pub(crate) mod sweeps;

/// In-memory store and transport doubles shared by the unit tests
/// throughout this module. Lives at the `protocol` level because the
/// doubles implement the [`DeRecChannelStore`]-family store interfaces
/// and the rigs build a whole [`DeRecProtocol`] — neither is specific to
/// [`handlers`].
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use crate::types::ChannelKey;
pub use builder::{DEFAULT_THRESHOLD, DeRecProtocolBuilder};
pub use config::KeyRotation;
pub use derec_primitives::keychain::ChannelKeyDerive;
use derec_proto::ParameterRange;
use derec_proto::TransportProtocol;
pub use derec_types::traits::{
    ChannelStoreFuture, CommunicationInfoFuture, CommunicationInfoOrigin,
    CommunicationInfoRejected, DeRecChannelStore, DeRecCommunicationInfoValidator,
    DeRecSecretStore, DeRecShareStore, DeRecStateStore, DeRecStores, DeRecTransport,
    DeRecUserSecretStore, IntoDeRecStores, ReceivedCommunicationInfo, SecretStoreFuture,
    ShareStoreFuture, StateStoreFuture, TransportFuture,
};
pub use error::{
    ChannelStoreError, ProcessError, Refusal, SecretStoreError, ShareStoreError, StateStoreError,
    TransportError,
};
pub use protocol_config::{DeRecProtocolConfig, ExpiredChannelsConfig, TimeoutsConfig};
use std::collections::HashMap;
pub use types::secret::{decode_secret, encode_secret};
pub use types::{
    ChannelQuery, ChannelRecord, ChannelShare, ChannelStatus, CollectedShare,
    ExpiredChannelCleanup, HelperChannel, HelperInfo, KeepRecoveryChannel, KeyRing, MissingPolicy,
    PairingKeyMaterial, ReplicaInfo, ReplicaMember, ReplicaRole, ReplicaSecretPayload, Secret,
    SecretKind, SecretValue, Share, StateItem, StateKey, StateKind, Target, UserSecret,
    UserSecrets,
};

pub use events::{
    Action, AutoAcceptPolicy, ChannelRequest, CorruptionReason, DeRecEvent, DeRecFlow,
    FailedRequest, IgnoreReason, NotRestoredReason, PendingAction, PendingActionKind,
    RecoverFailureReason, RecoveryCandidate, RecoveryHelper, ReplicaSyncFailureReason, ReplyTarget,
    ShareRejectReason, UnpairAck, VerifyFailureReason,
};
pub use handlers::restore::RestoreError;

use crate::protocol::types::Timeouts;
use crate::protocol_version::ProtocolVersion;
use crate::types::ReplicaId;
use crate::utils::now_secs;

/// Internal state of the single secret container managed by the protocol.
///
/// Created on the first `ProtectSecret` flow and reused (with incrementing
/// version) on every subsequent call.
/// Higher-level DeRec protocol orchestrator.
///
/// Generic over:
/// - `ChannelStore` — paired channel storage ([`DeRecChannelStore`])
/// - `ShareStore`   — share storage ([`DeRecShareStore`])
/// - `SecretStore`  — secret storage ([`DeRecSecretStore`])
/// - `Transport`    — outbound transport ([`DeRecTransport`])
///
/// The caller provides concrete implementations; the library imposes no
/// runtime or I/O requirements.
///
/// # Lifecycle
///
/// ```text
/// DeRecProtocolBuilder::new(secret_id).<setters>.build()?
///   │
///   ├── create_contact / start(Pairing)          → pairing
///   ├── start(ProtectSecret)                     → sharing
///   ├── start(VerifyShares)                      → verification
///   ├── start(Pairing { Owner })                 (recovery re-pair)
///   │     └── start(Discovery)                   → discovery       (emits SecretsDiscovered)
///   ├── start(RecoverSecret)                     → recovery        (emits SecretRecovered)
///   │     └── restore(&secret, version)          → commit recovered secret into canonical state
///   ├── start(UpdateChannelInfo)                 → endpoint/info update (either side)
///   ├── start(Unpair)                            → unpair          (Owner-initiated; ack
///   │                                                               semantics governed by
///   │                                                               [`DeRecProtocolBuilder::with_unpair_ack`](crate::protocol::DeRecProtocolBuilder::with_unpair_ack))
///   ├── start(ReplicaDiscovery)                         → replica catch-up (replica-only; asks the
///   │                                                                group whether this device
///   │                                                                is behind)
///   └── start(UnpairReplica)                     → replica removal (replica-only; voluntary
///                                                                   departure or eviction)
///
/// loop { process(incoming_bytes) → Vec<DeRecEvent> }
///
/// tick()  → Vec<DeRecEvent>   (time-driven only; no inbound message required)
/// ```
///
/// See [`DeRecFlow`] for the full set of orchestrator entry points
/// and the role each requires on the targeted channel(s).
pub struct DeRecProtocol<
    ChannelStore: DeRecChannelStore,
    ShareStore: DeRecShareStore,
    SecretStore: DeRecSecretStore,
    UserSecretStore: DeRecUserSecretStore,
    StateStore: DeRecStateStore,
    Transport: DeRecTransport,
> {
    /// Set via [`DeRecProtocolBuilder::with_channel_store`](crate::protocol::DeRecProtocolBuilder::with_channel_store).
    pub channel_store: ChannelStore,
    /// Set via [`DeRecProtocolBuilder::with_share_store`](crate::protocol::DeRecProtocolBuilder::with_share_store).
    pub share_store: ShareStore,
    /// Set via [`DeRecProtocolBuilder::with_secret_store`](crate::protocol::DeRecProtocolBuilder::with_secret_store).
    pub secret_store: SecretStore,
    /// Set via [`DeRecProtocolBuilder::with_user_secret_store`](crate::protocol::DeRecProtocolBuilder::with_user_secret_store).
    pub user_secret_store: UserSecretStore,
    /// Set via [`DeRecProtocolBuilder::with_state_store`](crate::protocol::DeRecProtocolBuilder::with_state_store). Holds
    /// in-flight orchestrator state (verification challenges, recovery
    /// accumulators, pending unpair acks) so stateless / load-balanced
    /// deployments preserve it across process restarts.
    pub state_store: StateStore,
    /// Set via [`DeRecProtocolBuilder::with_transport`](crate::protocol::DeRecProtocolBuilder::with_transport).
    pub transport: Transport,
    /// Set via [`DeRecProtocolBuilder::with_own_transports`](crate::protocol::DeRecProtocolBuilder::with_own_transports), in preference order.
    /// Never empty — `build()` refuses a builder with none set. The order is the application's and is never
    /// reinterpreted; the first entry is this device's primary endpoint.
    pub own_transports: Vec<TransportProtocol>,
    /// Configured via [`DeRecProtocolBuilder::with_unpair_ack`](crate::protocol::DeRecProtocolBuilder::with_unpair_ack).
    pub(crate) unpair_ack: UnpairAck,
    /// Configured via [`DeRecProtocolBuilder::with_threshold`](crate::protocol::DeRecProtocolBuilder::with_threshold).
    threshold: usize,
    /// Configured via [`Timeouts`].
    /// Configured via [`DeRecProtocolBuilder::with_timeouts`](crate::protocol::DeRecProtocolBuilder::with_timeouts).
    pub(crate) timeouts: Timeouts,
    /// Configured via [`DeRecProtocolBuilder::with_unsafe_connection`](crate::protocol::DeRecProtocolBuilder::with_unsafe_connection).
    pub(crate) unsafe_connection: bool,
    /// Configured via [`DeRecProtocolBuilder::with_communication_info`](crate::protocol::DeRecProtocolBuilder::with_communication_info).
    pub(crate) communication_info: HashMap<String, String>,
    /// Configured via [`DeRecProtocolBuilder::with_auto_respond_on_failure`](crate::protocol::DeRecProtocolBuilder::with_auto_respond_on_failure).
    pub(crate) auto_respond_on_failure: bool,
    /// Configured via [`DeRecProtocolBuilder::with_min_protocol_version`](crate::protocol::DeRecProtocolBuilder::with_min_protocol_version).
    pub(crate) min_protocol_version: ProtocolVersion,
    /// Whether the owner advances channel keys: helper channels in each
    /// sharing round that reaches the threshold, the group channel on each
    /// publish to replicas.
    ///
    /// Configured via [`DeRecProtocolBuilder::with_key_rotation`](crate::protocol::DeRecProtocolBuilder::with_key_rotation).
    pub(crate) key_rotation: KeyRotation,
    /// Configured via [`DeRecProtocolBuilder::with_sharing_after_pairing`](crate::protocol::DeRecProtocolBuilder::with_sharing_after_pairing).
    pub(crate) sharing_after_pairing: bool,
    /// Configured via [`DeRecProtocolBuilder::with_discovery_after_pairing`](crate::protocol::DeRecProtocolBuilder::with_discovery_after_pairing).
    pub(crate) discovery_after_pairing: bool,
    /// Configured via [`DeRecProtocolBuilder::with_auto_reply_to`](crate::protocol::DeRecProtocolBuilder::with_auto_reply_to).
    ///
    /// When `true`, every outbound request envelope carries
    /// [`own_transports`](Self::own_transports) in full, so the responder can
    /// fail over rather than being given one address to try. When `false`
    /// (the default), outbound requests leave it unset and the responder
    /// falls back to the channel's stored peer endpoint. See
    /// `replyToTransports` on each request proto for the wire-level
    /// semantics.
    pub(crate) auto_reply_to: bool,
    /// Configured via [`DeRecProtocolBuilder::with_auto_accept`](crate::protocol::DeRecProtocolBuilder::with_auto_accept).
    ///
    /// When a flow's field on the policy is `true`, [`Self::process`]
    /// invokes the equivalent of [`Self::accept`] internally for that
    /// flow and emits [`DeRecEvent::AutoAccepted`] in place of
    /// [`DeRecEvent::ActionRequired`].
    pub(crate) auto_accept: AutoAcceptPolicy,
    /// Configured via [`DeRecProtocolBuilder::with_replica_id`](crate::protocol::DeRecProtocolBuilder::with_replica_id).
    ///
    /// `Some(id)` enables this node to participate in replica-mode pairings
    /// (the id is auto-injected under `derec.replica_id` in outbound
    /// `PairRequest`/`PairResponse`, and required to honour inbound replica
    /// pairings). `None` disables replica flows entirely — any attempt to
    /// initiate or accept a replica-mode pairing returns
    /// [`Error::ReplicaIdNotConfigured`](crate::Error::ReplicaIdNotConfigured).
    pub(crate) replica_id: Option<ReplicaId>,
    /// Configured via [`DeRecProtocolBuilder::with_parameter_range`](crate::protocol::DeRecProtocolBuilder::with_parameter_range).
    ///
    /// `Some(range)` advertises the local node's acceptable bounds in
    /// outbound `PairRequest` / `PairResponse` envelopes and validates
    /// the peer's advertised range on inbound ones. `None` declares no
    /// constraints — every peer range is accepted and outbound
    /// envelopes omit the field.
    pub(crate) parameter_range: Option<ParameterRange>,
    /// Configured via [`DeRecProtocolBuilder::with_max_subshares`](crate::protocol::DeRecProtocolBuilder::with_max_subshares).
    ///
    /// `Some(max)` bounds the total subshares of every sharing round;
    /// `None` applies no bound.
    pub(crate) max_subshares: Option<u64>,
    /// Configured via [`DeRecProtocolBuilder::with_communication_info_validator`](crate::protocol::DeRecProtocolBuilder::with_communication_info_validator)
    /// or [`Self::set_communication_info_validator`].
    pub(crate) communication_info_validator: Option<Box<dyn DeRecCommunicationInfoValidator>>,
    /// Identifier of the single secret this protocol instance manages.
    ///
    /// Set at construction (`DeRecProtocolBuilder::new(secret_id)`) and
    /// never changes — apps that juggle multiple secrets instantiate one
    /// protocol per `secret_id`.
    secret_id: u64,
}
