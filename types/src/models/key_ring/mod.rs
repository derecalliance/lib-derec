// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The keys a party holds for one channel, and their persisted encoding.

use super::SharedKey;
use std::fmt;

#[cfg(test)]
mod tests;

/// Version byte of the [`KeyRing`] encoding.
const RING_VERSION: u8 = 1;

/// The keys a party holds for one channel: the newest key and its epoch, the
/// pins, and the older keys the pins name.
///
/// `pins` are `(version, epoch)`, sorted by version with unique versions.
/// `old` are `(epoch, key)`, strictly ascending by epoch, every epoch below
/// the newest and named by some pin. Keys between two held keys are not
/// stored; they are derived when needed. The encoding counts each list in a
/// `u16`, so [`KeyRing::as_bytes`] refuses a ring holding more than
/// `u16::MAX` entries in either.
///
/// This is the data and its persisted form, which a secret store holds under
/// `SecretKind::KeyRing`. Moving along the key chain belongs to the crate that
/// implements the protocol.
///
/// With the `serde` feature, a deserialized ring is checked against the same
/// rules as [`KeyRing::from_bytes`].
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "RingFields"))]
pub struct KeyRing {
    epoch: u32,
    key: SharedKey,
    pins: Vec<(u32, u32)>,
    old: Vec<(u32, SharedKey)>,
}

/// Why a [`KeyRing`] could not be encoded, decoded or built.
///
/// The messages read exactly as `derec_library::Error::InvalidInput` and
/// `derec_library::Error::Invariant` print them, which is what the library
/// turns these into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyRingError {
    /// The bytes or parts break a rule of [`KeyRing::from_bytes`].
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    /// The ring holds more pins or old keys than its encoding can count.
    #[error("internal invariant violated: {0}")]
    Unencodable(&'static str),
}

impl KeyRing {
    /// A ring from its parts: the newest key at `epoch`, the pins as
    /// `(version, epoch)` and the old keys as `(epoch, key)`.
    ///
    /// # Errors
    ///
    /// [`KeyRingError::Invalid`] when a pin names an epoch above `epoch`, pin
    /// versions are duplicated or unsorted, an old epoch is not below `epoch`,
    /// old epochs are duplicated or unsorted, or an old key is named by no
    /// pin. The `u16` count limit is the encoding's, checked by
    /// [`KeyRing::as_bytes`].
    pub fn from_parts(
        epoch: u32,
        key: SharedKey,
        pins: Vec<(u32, u32)>,
        old: Vec<(u32, SharedKey)>,
    ) -> Result<Self, KeyRingError> {
        for (i, pin) in pins.iter().enumerate() {
            if pin.1 > epoch {
                return Err(KeyRingError::Invalid("key ring pin is above its epoch"));
            }
            if i > 0 && pins[i - 1].0 >= pin.0 {
                return Err(KeyRingError::Invalid(
                    "key ring pin versions are not strictly ascending",
                ));
            }
        }
        for (i, (old_epoch, _)) in old.iter().enumerate() {
            if *old_epoch >= epoch {
                return Err(KeyRingError::Invalid(
                    "key ring old key is not below its epoch",
                ));
            }
            if i > 0 && old[i - 1].0 >= *old_epoch {
                return Err(KeyRingError::Invalid(
                    "key ring old epochs are not strictly ascending",
                ));
            }
            if !pins.iter().any(|(_, e)| e == old_epoch) {
                return Err(KeyRingError::Invalid("key ring old key is named by no pin"));
            }
        }
        Ok(Self {
            epoch,
            key,
            pins,
            old,
        })
    }

    /// The epoch of the newest key.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The newest key.
    pub fn key(&self) -> &SharedKey {
        &self.key
    }

    /// The pins as `(version, epoch)`, sorted by version.
    pub fn pins(&self) -> &[(u32, u32)] {
        &self.pins
    }

    /// The older keys as `(epoch, key)`, ascending by epoch.
    pub fn old_keys(&self) -> &[(u32, SharedKey)] {
        &self.old
    }

    /// Encode as `[version u8][epoch u32 BE][key 32B][pin_count u16 BE]`,
    /// `pin_count` pins of `(version u32 BE, epoch u32 BE)`, `[old_count u16
    /// BE]` and `old_count` old keys of `(epoch u32 BE, key 32B)`.
    ///
    /// # Errors
    ///
    /// [`KeyRingError::Unencodable`] when the ring holds more pins or old keys
    /// than a `u16` count can express. Nothing is truncated.
    pub fn as_bytes(&self) -> Result<Vec<u8>, KeyRingError> {
        let pin_count = u16::try_from(self.pins.len()).map_err(|_| {
            KeyRingError::Unencodable("key ring holds more pins than its encoding can count")
        })?;
        let old_count = u16::try_from(self.old.len()).map_err(|_| {
            KeyRingError::Unencodable("key ring holds more old keys than its encoding can count")
        })?;
        let mut out = Vec::with_capacity(
            1 + 4 + SharedKey::LEN + 2 + self.pins.len() * 8 + 2 + self.old.len() * 36,
        );
        out.push(RING_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(self.key.as_bytes());
        out.extend_from_slice(&pin_count.to_be_bytes());
        for (version, epoch) in &self.pins {
            out.extend_from_slice(&version.to_be_bytes());
            out.extend_from_slice(&epoch.to_be_bytes());
        }
        out.extend_from_slice(&old_count.to_be_bytes());
        for (epoch, key) in &self.old {
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(key.as_bytes());
        }
        Ok(out)
    }

    /// Decode the encoding of [`KeyRing::as_bytes`].
    ///
    /// # Errors
    ///
    /// [`KeyRingError::Invalid`] when the version is unknown, the length does
    /// not match the counts, or the parts break a rule of
    /// [`KeyRing::from_parts`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyRingError> {
        let mut reader = Reader(bytes);
        if reader.take(1)?[0] != RING_VERSION {
            return Err(KeyRingError::Invalid("unknown key ring version"));
        }
        let epoch = reader.u32()?;
        let key = reader.key()?;

        let pin_count = reader.u16()?;
        let mut pins: Vec<(u32, u32)> = Vec::new();
        for _ in 0..pin_count {
            pins.push((reader.u32()?, reader.u32()?));
        }

        let old_count = reader.u16()?;
        let mut old: Vec<(u32, SharedKey)> = Vec::new();
        for _ in 0..old_count {
            old.push((reader.u32()?, reader.key()?));
        }
        if !reader.0.is_empty() {
            return Err(KeyRingError::Invalid("key ring has trailing bytes"));
        }
        Self::checked(epoch, key, pins, old)
    }

    /// A ring from its parts, refused when they break a rule of
    /// [`KeyRing::from_bytes`], the count limit included.
    fn checked(
        epoch: u32,
        key: SharedKey,
        pins: Vec<(u32, u32)>,
        old: Vec<(u32, SharedKey)>,
    ) -> Result<Self, KeyRingError> {
        if u16::try_from(pins.len()).is_err() || u16::try_from(old.len()).is_err() {
            return Err(KeyRingError::Invalid(
                "key ring holds more entries than its encoding can count",
            ));
        }
        Self::from_parts(epoch, key, pins, old)
    }
}

/// The serialized shape of a [`KeyRing`]: its fields, checked on the way in.
#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct RingFields {
    epoch: u32,
    key: SharedKey,
    pins: Vec<(u32, u32)>,
    old: Vec<(u32, SharedKey)>,
}

#[cfg(feature = "serde")]
impl TryFrom<RingFields> for KeyRing {
    type Error = KeyRingError;

    fn try_from(fields: RingFields) -> Result<Self, Self::Error> {
        Self::checked(fields.epoch, fields.key, fields.pins, fields.old)
    }
}

/// A cursor over the bytes of a [`KeyRing`] encoding.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], KeyRingError> {
        if self.0.len() < n {
            return Err(KeyRingError::Invalid("key ring is too short"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, KeyRingError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, KeyRingError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn key(&mut self) -> Result<SharedKey, KeyRingError> {
        let mut key = [0u8; SharedKey::LEN];
        key.copy_from_slice(self.take(SharedKey::LEN)?);
        Ok(SharedKey::new(key))
    }
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let old_epochs: Vec<u32> = self.old.iter().map(|(epoch, _)| *epoch).collect();
        f.debug_struct("KeyRing")
            .field("epoch", &self.epoch)
            .field("pins", &self.pins)
            .field("old_epochs", &old_epochs)
            .finish_non_exhaustive()
    }
}
