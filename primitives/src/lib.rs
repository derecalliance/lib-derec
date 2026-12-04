// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! # DeRec primitives
//!
//! Stateless producers and readers for every DeRec protocol message. Each
//! flow module pairs a `request` and a `response` side: `produce` builds a
//! message and wraps it in its envelope, `extract` opens an envelope and
//! returns the message after checking the protocol's invariants, and the
//! last step of a flow (`process`, `recover`, …) turns what was received
//! into a result.
//!
//! - [`pairing`]: establishing a channel and its shared key.
//! - [`sharing`]: splitting a secret and storing a share with a Helper.
//! - [`verification`]: challenging a Helper to prove it holds its share.
//! - [`recovery`]: fetching shares back and rebuilding the secret.
//! - [`discovery`]: asking a Helper which secrets and versions it holds.
//! - [`unpairing`]: ending a channel.
//!
//! Shared by every flow:
//!
//! - [`derec_message`]: the plaintext envelope every message travels in.
//! - [`keychain`]: moving a channel key forward one epoch at a time.
//! - [`protocol_version`]: the version an envelope carries, and which ones a
//!   device accepts.
//! - [`transport`]: which advertised endpoints a device records.
//! - [`extensions`]: validation and accessors attached to `derec-proto`
//!   messages.
//! - [`utils`]: randomness, and the checks that bind a payload to its
//!   envelope.
//! - [`error`]: the error every primitive returns.
//!
//! ## Using this crate or `derec-library`
//!
//! The primitives keep no state: no stores, no timers, no transport. A
//! caller that depends on this crate alone tracks for itself which channels
//! exist, which keys and share versions they hold, and which requests are
//! outstanding.
//!
//! `derec-library` is that caller, ready-made: its `DeRecProtocol`
//! orchestrator drives these primitives over application-supplied stores and
//! transports, and it re-exports this crate's modules at the same paths
//! (`derec_library::primitives::pairing`, `derec_library::derec_message`,
//! …). Names such as `DeRecProtocol`, `DeRecProtocolBuilder`,
//! `DeRecTransport` and `DeRecEvent` in these docs refer to that crate.
//!
//! ## Channel keys and epochs
//!
//! After pairing, every message is encrypted under the channel's key, which
//! moves forward one epoch each time the owner rotates it; see
//! [`ChannelKey`](derec_types::models::ChannelKey). Each channel `produce`
//! takes a `ChannelKey` and stamps its epoch into the envelope's `sequence`.
//! Each `extract` takes the key alone: read the epoch with
//! [`derec_message::read_sequence`], then use the key held at that epoch or
//! derive it forward with [`keychain::ChannelKeyDerive::derive`].
//!
//! Tracking each channel's newest epoch, and the keys older secret versions
//! travelled under, is the caller's job.
//!
//! ## What a standalone caller supplies
//!
//! Interoperating with `derec-library` peers takes more than the messages.
//! A caller using this crate alone also implements what `derec-library`
//! keeps today: the recoverable secret's `secretData` format (`split` and
//! `recover` move opaque bytes), the capability entries pairing carries in
//! `CommunicationInfo` (a peer that omits them is read as a 0.x peer),
//! non-`Ok` responses for refusing a request (every `produce` here answers
//! `Ok`), the replica-mode `derec.replica_id` check, and per-channel epoch
//! tracking.
//!
//! ## Features
//!
//! - `serde`: `Serialize` and `Deserialize` for
//!   [`transport::TransportProtocol`], with `protocol` as the protobuf
//!   enum's `i32`. Always on for `wasm32`.
//! - `logging`: `tracing` spans and warnings on every refusal.

#![warn(missing_docs)]

pub mod derec_message;
pub mod discovery;
pub mod error;
pub mod extensions;
pub mod keychain;
pub mod pairing;
pub mod protocol_version;
pub mod recovery;
pub mod sharing;
pub mod transport;
pub mod unpairing;
pub mod utils;
pub mod verification;
