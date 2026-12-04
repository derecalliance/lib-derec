// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Sharing flow primitives.
//!
//! Sharing splits a secret into one committed share per channel and
//! stores each with its Helper. The secret is encrypted, its key split by
//! verifiable secret sharing, and every share carries the ciphertext, a
//! commitment to the whole set and the Merkle proof binding it to that
//! commitment. Shares are versioned: a new version is confirmed before an
//! older one is dropped.
//!
//! # Submodules
//!
//! - [`request`] — Owner-side: [`request::split`] the secret and produce a
//!   store-share request per channel; Helper-side: read the request.
//! - [`response`] — Helper-side: check the share and answer; Owner-side:
//!   read the answer.

mod error;
pub use error::*;

/// Owner-side split and store-share request; Helper-side reading of it.
pub mod request;
/// Helper-side check and answer; Owner-side reading of the answer.
pub mod response;

#[cfg(test)]
mod tests;
