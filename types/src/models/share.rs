// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The entries a share store holds.

/// A single stored share entry, fully self-describing.
#[derive(Debug, Clone)]
pub struct Share {
    /// Numeric identifier of the secret this share belongs to.
    pub secret_id: u64,
    /// Version number of the secret.
    pub version: u32,
    /// Opaque protobuf bytes — see [`DeRecShareStore`](crate::traits::DeRecShareStore) for
    /// the per-side format.
    pub bytes: Vec<u8>,
    /// How many Shamir subshares this share carries. **Owner side only.**
    ///
    /// The library fills it on every share the owner side saves: the copy it
    /// keeps of what it sent each Helper, and the copies a replica
    /// Destination mirrors from its Source. It is the Helper's weight in the
    /// round that published this version, which a later round may change, so
    /// it is the only record of how many subshares a Helper holds for an
    /// older version.
    ///
    /// - Always `None` on a Helper's stored share: a Helper has no notion of
    ///   how many subshares it was given.
    /// - `None` on an owner row written before this field existed, meaning
    ///   the count was not recorded. The library never backfills it;
    ///   recomputing it from `bytes` is the application's concern.
    ///
    /// Stores persist it as given and return it unchanged.
    pub subshares: Option<u32>,
    /// The threshold `t` this version was split with. **Owner side only.**
    ///
    /// Written on the same shares as [`Share::subshares`]: the copy the owner
    /// keeps of what it sent each Helper carries the round's `t`, and a
    /// replica Destination's mirrored copies carry the roster's `t`. A later
    /// round may change `t`, so this is the only record of the `t` an older
    /// version needs to be recoverable.
    ///
    /// - Always `None` on a Helper's stored share.
    /// - `None` on an owner row written before this field existed. The library
    ///   never backfills it.
    ///
    /// Stores persist it as given and return it unchanged.
    pub threshold: Option<u32>,
}
