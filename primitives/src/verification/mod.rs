// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Verification flow primitives.
//!
//! Verification is a challenge and response: the Owner sends a fresh
//! nonce, and the Helper answers with a hash over the exact share bytes it
//! stores and that nonce. A matching hash proves the Helper still holds the
//! share unaltered; a missing or wrong one flags corruption or an inactive
//! Helper.
//!
//! # Submodules
//!
//! - [`request`] — Owner-side: produce the challenge; Helper-side: read it.
//! - [`response`] — Helper-side: answer it; Owner-side: read the answer
//!   and check it against the share sent.

mod error;
pub use error::*;

/// Owner-side challenge; Helper-side reading of it.
pub mod request;
/// Helper-side answer proving possession; Owner-side reading and checking of it.
pub mod response;

#[cfg(test)]
mod tests;
