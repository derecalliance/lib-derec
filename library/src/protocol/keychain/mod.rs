//! The per-channel key chain and the keys a party holds.
//!
//! A channel starts under the key pairing established, K₀. When rotation is
//! on, the key moves forward one step per epoch: K₍ₑ₊₁₎ is
//! `HMAC-SHA256(Kₑ, label ‖ be32(e+1))`. The chain only runs forward, so a
//! key does not reveal the ones before it.
//!
//! `DeRecMessage.sequence` carries the epoch of the key a payload is
//! encrypted with. A party holds its newest key and one older key per pinned
//! secret version: a pin `(version, epoch)` records that the version
//! travelled under that epoch. A message from an epoch below the newest that
//! is not held is opened by deriving forward from the nearest held key below
//! it; a message from a newer epoch is opened by deriving forward from the
//! newest key, and the party then moves to that epoch. Either derivation is
//! bounded by [`FORWARD_JUMP_LIMIT`] steps, which bounds the work a forged
//! epoch can cause.
//!
//! # Retention
//!
//! Nothing is stored beyond the newest key and the keys the pins name: a key
//! is dropped when the last version that travelled under it is. Any secret
//! version a party still stores can therefore be answered, and a kept
//! version restores. Pairing negotiates nothing about retention.
//!
//! # Acceptance
//!
//! An epoch from 1 to [`FORWARD_JUMP_LIMIT`] steps above the newest key moves
//! the party forward once a payload decrypts under the derived key. An epoch
//! more than the limit above the newest key, below the oldest held key, or
//! more than the limit past the nearest held key below it has no usable key,
//! and the message is ignored. The envelope's `sequence` is not
//! authenticated: a forged value selects the wrong key, and decryption fails.
//!
//! # Forward secrecy
//!
//! Every key derives from the one before it, so a party holding Kₑ can
//! recompute every later key. Forward secrecy only covers epochs older than
//! the oldest key a party still holds. It is claimed against the compromise of
//! a helper device, or of a key alone, plus recorded transport traffic; it is
//! not claimed against the compromise of the owner device or of replica
//! devices, which hold the secret and the keys of the versions they store. A
//! compromised helper plus recorded traffic exposes the shares sent to that
//! helper from the oldest key it holds on. A key does not heal the chain:
//! the later keys stay derivable from it.

mod chain;
mod ring;

pub use chain::ChannelKeyDerive;
pub(crate) use ring::{KeyRingChain, Lookup};

/// How many chain steps a party will derive from a held key to open a
/// message.
pub(crate) const FORWARD_JUMP_LIMIT: u32 = 512;
