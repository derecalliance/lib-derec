// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The key chain: each epoch's key derived from the one before it.
//!
//! A channel starts under the key pairing established, K₀. When rotation is
//! on, the key moves forward one step per epoch:
//! K₍ₑ₊₁₎ = `HMAC-SHA256(Kₑ, "derec channel key v1" ‖ be32(e+1))`. The chain
//! only runs forward, so a key does not reveal the ones before it.
//!
//! `DeRecMessage.sequence` carries the epoch of the key a payload is
//! encrypted with. Deriving to open a message is bounded by
//! [`FORWARD_JUMP_LIMIT`] steps, which bounds the work a forged epoch can
//! cause. Which keys a party keeps, and when it moves to a newer epoch, is
//! the caller's state; `derec-library` keeps it per channel.

use crate::error::{Error, Result};
use derec_types::models::{ChannelKey, SharedKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// How many chain steps a party following the protocol derives from a held
/// key to open a message.
///
/// An epoch further than this above every held key has no usable key, and
/// the message is ignored.
pub const FORWARD_JUMP_LIMIT: u32 = 512;

/// Domain label mixed into every chain step.
const CHAIN_LABEL: &[u8] = b"derec channel key v1";

/// Moving a [`ChannelKey`] forward along its key chain:
/// K₍ₑ₊₁₎ = `HMAC-SHA256(Kₑ, "derec channel key v1" ‖ be32(e+1))`.
///
/// The chain only runs forward, so a key does not reveal the ones before it.
/// A channel that never rotates has no use for it and stays at epoch 0.
pub trait ChannelKeyDerive: Sized {
    /// The most epochs [`ChannelKeyDerive::derive`] moves a key in one call.
    /// It matches how far a party following the protocol derives to open a
    /// message, which bounds the work a forged `sequence` can cause.
    const MAX_DERIVE_STEPS: u32 = FORWARD_JUMP_LIMIT;

    /// The key at `epoch`, derived forward from this one.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if `epoch` is below this key's epoch, since
    /// the chain does not run backward, or more than
    /// [`ChannelKeyDerive::MAX_DERIVE_STEPS`] above it.
    fn derive(&self, epoch: u32) -> Result<Self>;
}

impl ChannelKeyDerive for ChannelKey {
    fn derive(&self, epoch: u32) -> Result<ChannelKey> {
        let Some(steps) = epoch.checked_sub(self.epoch()) else {
            return Err(Error::InvalidInput("a channel key derives forward only"));
        };
        if steps > Self::MAX_DERIVE_STEPS {
            return Err(Error::InvalidInput(
                "a channel key derives at most MAX_DERIVE_STEPS epochs at once",
            ));
        }
        Ok(ChannelKey::new(
            epoch,
            derive(self.key(), self.epoch(), epoch),
        ))
    }
}

type HmacSha256 = Hmac<Sha256>;

/// K₍ₑ₊₁₎ from Kₑ: `HMAC-SHA256(Kₑ, "derec channel key v1" ‖ be32(next_epoch))`.
///
/// `next_epoch` is the epoch of the key returned, one above `key`'s.
pub fn next_key(key: &SharedKey, next_epoch: u32) -> SharedKey {
    let mut mac =
        HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts a key of any length");
    mac.update(CHAIN_LABEL);
    mac.update(&next_epoch.to_be_bytes());
    SharedKey::new(mac.finalize().into_bytes().into())
}

/// Kₜₒ from K₍from₎ by chaining [`next_key`] over the epochs after `from`.
///
/// Unbounded: `to - from` steps are computed. A caller deriving for a
/// received message bounds the distance first, by [`FORWARD_JUMP_LIMIT`];
/// [`ChannelKeyDerive::derive`] is the bounded form. Returns `key` unchanged
/// when `to <= from`.
pub fn derive(key: &SharedKey, from: u32, to: u32) -> SharedKey {
    let mut key = key.clone();
    for epoch in from..to {
        key = next_key(&key, epoch + 1);
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> SharedKey {
        SharedKey::new([byte; 32])
    }

    #[test]
    fn next_key_matches_the_hmac_definition() {
        let base = key(1);
        let mut mac = Hmac::<Sha256>::new_from_slice(base.as_bytes()).unwrap();
        mac.update(b"derec channel key v1");
        mac.update(&5u32.to_be_bytes());
        let expected: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(next_key(&base, 5).as_bytes(), &expected);
    }

    #[test]
    fn next_key_differs_per_epoch_and_per_key() {
        assert_ne!(next_key(&key(1), 1), next_key(&key(1), 2));
        assert_ne!(next_key(&key(1), 1), next_key(&key(2), 1));
    }

    const K0: ChannelKey = ChannelKey::new(0, SharedKey::new([3u8; 32]));

    /// Deriving one epoch at a time and deriving straight to the target
    /// reach the same key: the chain has one key per epoch.
    #[test]
    fn derive_walks_the_chain_one_epoch_at_a_time() {
        let mut stepped = K0.clone();
        for epoch in 1..=5 {
            stepped = stepped.derive(epoch).expect("one step forward");
        }
        let direct = K0.derive(5).expect("five steps forward");

        assert_eq!(direct, stepped);
        assert_eq!(direct.epoch(), 5);
        assert_ne!(direct.key(), K0.key());
    }

    #[test]
    fn derive_to_its_own_epoch_is_the_same_key() {
        assert_eq!(K0.derive(0).expect("no steps"), K0);
    }

    /// The last epoch derives to itself and `derive` returns the key
    /// unchanged for a range that does not move forward, as documented,
    /// rather than overflowing past `u32::MAX`.
    #[test]
    fn derive_at_the_last_epoch_is_the_same_key() {
        let last = ChannelKey::new(u32::MAX, SharedKey::new([3u8; 32]));
        assert_eq!(last.derive(u32::MAX).expect("no steps"), last);
        assert_eq!(derive(&key(5), u32::MAX, u32::MAX), key(5));
        assert_eq!(derive(&key(5), 9, 4), key(5));
    }

    #[test]
    fn derive_refuses_an_earlier_epoch() {
        let k3 = K0.derive(3).expect("forward");
        assert!(matches!(k3.derive(2), Err(Error::InvalidInput(_))));
    }

    #[test]
    fn derive_is_bounded_by_max_derive_steps() {
        assert!(K0.derive(ChannelKey::MAX_DERIVE_STEPS).is_ok());
        assert!(matches!(
            K0.derive(ChannelKey::MAX_DERIVE_STEPS + 1),
            Err(Error::InvalidInput(_))
        ));
    }
}
