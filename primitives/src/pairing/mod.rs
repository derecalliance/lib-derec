// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Pairing flow primitives.
//!
//! Pairing establishes a channel between two parties and the shared key
//! every later message on it is encrypted under. One side creates a
//! contact and hands it over out of band; the other answers with a pair
//! request, and the contact's creator answers that with a pair response.
//! Each side derives the same shared key and the same rekeyed channel id.
//!
//! The contact's mode decides how the keys travel: inline in the contact,
//! committed to by a hash and fetched over a plaintext `PrePair` leg, or
//! fetched over that leg with no commitment at all, trust then resting on
//! the out-of-band channel alone.
//!
//! # Submodules
//!
//! - [`request`] — the contact, the `PrePair` request and the pair request.
//! - [`response`] — the `PrePair` response and the pair response, and
//!   processing each into the channel's shared key.
//! - [`parameter_range`] — the sharing parameters a party accepts, and the
//!   check that two parties' ranges overlap.

mod error;
pub use error::*;

use derec_cryptography::replica;
use derec_types::models::SharedKey;

pub mod parameter_range;
/// The contact, the `PrePair` request and the pair request.
pub mod request;
/// The `PrePair` response and the pair response, and processing each.
pub mod response;

#[cfg(test)]
mod tests;

/// The human-readable fingerprint of the shared key a pairing established.
///
/// Both ends derive the same value from the same key, so comparing it out of
/// band confirms nobody sat between them during the exchange. A
/// [`ContactMode::NoKeys`](derec_proto::ContactMode::NoKeys) pairing MUST be confirmed this way before the
/// channel is used: nothing else binds the keys it exchanged to the contact.
pub fn fingerprint(shared_key: &SharedKey) -> String {
    replica::fingerprint(shared_key.as_bytes())
}
