// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! # DeRec shared types
//!
//! The data and the store and transport interfaces every layer of a DeRec
//! implementation names: the primitives that seal and open messages, the
//! protocol that drives the flows, and the stores and transports an
//! application plugs in.
//!
//! - [`models`]: identifiers, keys, the records the stores persist, the
//!   orchestrator's in-flight state, the recoverable secret's data model, and
//!   the errors stores and transports report. Plain data; the behaviour
//!   around it, such as moving a [`ChannelKey`](models::ChannelKey) along its
//!   key chain or encoding a [`Secret`](models::Secret) for recovery, lives in
//!   the crates that implement the protocol.
//! - [`traits`]: the store and transport interfaces an application implements,
//!   and the futures they return.
//!
//! A store or transport implementation can depend on this crate alone: it
//! carries no cryptography and no codec.
//!
//! ## Features
//!
//! - `serde`: `Serialize` and `Deserialize` for the identifiers, keys and
//!   store records, and the serializable projections of the orchestrator
//!   state (`StateItemRecord`, `StateKeyRecord`). Identifiers and keys
//!   serialize exactly as the value they wrap.

pub mod models;
pub mod traits;
