// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Recovery flow primitives.
//!
//! Recovery fetches stored shares back from Helpers and rebuilds the
//! secret once enough of them agree. Every share must carry the same
//! commitment and ciphertext; a set that does not is refused rather than
//! reconstructed.
//!
//! # Submodules
//!
//! - [`request`] — Owner-side: ask a Helper for the share of one
//!   `(secret_id, version)`; Helper-side: read the request.
//! - [`response`] — Helper-side: answer with the stored share;
//!   Owner-side: read each answer and [`response::recover`] the secret.

mod error;
pub use error::*;

/// Owner-side request for a stored share; Helper-side reading of it.
pub mod request;
pub mod response;

#[cfg(test)]
mod tests;
