//! The keys a party holds for a channel, and how a message's epoch resolves
//! against them.

use super::FORWARD_JUMP_LIMIT;
use crate::types::{ChannelKey, SharedKey};
use crate::{Error, Result};
use derec_primitives::keychain::derive;
use derec_types::models::KeyRing;

/// What a channel's key ring has to say about a message's epoch.
pub(crate) enum Lookup {
    /// The key is the newest one or an old one the ring holds.
    Held(ChannelKey),
    /// The epoch is below the newest and not held: the key was derived from
    /// the nearest held key below it, and is not stored.
    Behind(ChannelKey),
    /// The epoch is ahead of the newest: the key was derived, and `advanced`
    /// is the ring once the party has moved to that epoch.
    Ahead { key: ChannelKey, advanced: KeyRing },
    /// The epoch is neither held nor within the forward limit of a held key.
    Unavailable,
}

/// The key chain over a channel's [`KeyRing`]: resolving a message's epoch,
/// moving forward, and keeping the old keys the pins name.
pub(crate) trait KeyRingChain: Sized {
    /// The ring of a channel that has just been paired: epoch 0 under `key`,
    /// no pins and no old keys.
    fn fresh(key: SharedKey) -> Self;

    /// The ring of a channel rebuilt from a published secret: `key` as the
    /// newest, with `version` pinned to its epoch.
    fn restored(key: &ChannelKey, version: u32) -> Self;

    /// The newest key and its epoch.
    fn current(&self) -> ChannelKey;

    /// Resolve the epoch carried by a message.
    fn lookup(&self, sequence: u32) -> Lookup;

    /// The key for `epoch` when the ring holds it or can derive it from an
    /// older held key. Never moves forward.
    #[allow(dead_code)]
    fn key_at(&self, epoch: u32) -> Option<ChannelKey>;

    /// The ring advanced by one epoch, or `None` at the last epoch. The previous
    /// newest key stays only when a pin names its epoch.
    fn advanced(&self) -> Option<Self>;

    /// The ring with the pin of `version` set to `key.epoch`, replacing an
    /// existing pin of that version. The key is stored when it is below the
    /// newest and not already held; old keys no pin names are then dropped.
    ///
    /// A key from an epoch above the newest cannot belong to this ring; the
    /// ring is returned unchanged.
    fn pinned(&self, version: u32, key: &ChannelKey) -> Self;

    /// The ring keeping only the pins whose version passes `keep`; old keys
    /// no pin names are then dropped. The newest key always stays.
    fn retain_pins(&self, keep: impl Fn(u32) -> bool) -> Self;

    /// The pin and old-key counts as the encoding writes them, or
    /// [`Error::Invariant`] when either does not fit in a `u16`.
    fn counts(&self) -> Result<(u16, u16)>;
}

impl KeyRingChain for KeyRing {
    fn fresh(key: SharedKey) -> Self {
        assemble(0, key, Vec::new(), Vec::new())
    }

    fn restored(key: &ChannelKey, version: u32) -> Self {
        assemble(key.epoch(), key.key().clone(), Vec::new(), Vec::new()).pinned(version, key)
    }

    fn current(&self) -> ChannelKey {
        ChannelKey::new(self.epoch(), self.key().clone())
    }

    fn lookup(&self, sequence: u32) -> Lookup {
        let epoch = self.epoch();
        if sequence == epoch {
            return Lookup::Held(self.current());
        }
        if sequence < epoch {
            if let Some((epoch, key)) = self.old_keys().iter().find(|(e, _)| *e == sequence) {
                return Lookup::Held(ChannelKey::new(*epoch, key.clone()));
            }
            let Some((base_epoch, base)) =
                self.old_keys().iter().rev().find(|(e, _)| *e < sequence)
            else {
                return Lookup::Unavailable;
            };
            if sequence - base_epoch > FORWARD_JUMP_LIMIT {
                return Lookup::Unavailable;
            }
            return Lookup::Behind(ChannelKey::new(
                sequence,
                derive(base, *base_epoch, sequence),
            ));
        }
        if sequence - epoch > FORWARD_JUMP_LIMIT {
            return Lookup::Unavailable;
        }
        let key = derive(self.key(), epoch, sequence);
        let mut old = self.old_keys().to_vec();
        if names(self.pins(), epoch) {
            old.push((epoch, self.key().clone()));
        }
        Lookup::Ahead {
            key: ChannelKey::new(sequence, key.clone()),
            advanced: assemble(sequence, key, self.pins().to_vec(), old),
        }
    }

    fn key_at(&self, epoch: u32) -> Option<ChannelKey> {
        match self.lookup(epoch) {
            Lookup::Held(key) | Lookup::Behind(key) => Some(key),
            Lookup::Ahead { .. } | Lookup::Unavailable => None,
        }
    }

    fn advanced(&self) -> Option<KeyRing> {
        match self.lookup(self.epoch().checked_add(1)?) {
            Lookup::Ahead { advanced, .. } => Some(advanced),
            _ => None,
        }
    }

    fn pinned(&self, version: u32, key: &ChannelKey) -> KeyRing {
        if key.epoch() > self.epoch() {
            return self.clone();
        }
        let mut pins = self.pins().to_vec();
        let mut old = self.old_keys().to_vec();
        match pins.binary_search_by_key(&version, |(v, _)| *v) {
            Ok(i) => pins[i].1 = key.epoch(),
            Err(i) => pins.insert(i, (version, key.epoch())),
        }
        if key.epoch() < self.epoch()
            && let Err(i) = old.binary_search_by_key(&key.epoch(), |(e, _)| *e)
        {
            old.insert(i, (key.epoch(), key.key().clone()));
        }
        drop_unnamed(&pins, &mut old);
        assemble(self.epoch(), self.key().clone(), pins, old)
    }

    fn retain_pins(&self, keep: impl Fn(u32) -> bool) -> KeyRing {
        let mut pins = self.pins().to_vec();
        let mut old = self.old_keys().to_vec();
        pins.retain(|(version, _)| keep(*version));
        drop_unnamed(&pins, &mut old);
        assemble(self.epoch(), self.key().clone(), pins, old)
    }

    fn counts(&self) -> Result<(u16, u16)> {
        let pins = u16::try_from(self.pins().len()).map_err(|_| {
            Error::Invariant("key ring holds more pins than its encoding can count")
        })?;
        let old = u16::try_from(self.old_keys().len()).map_err(|_| {
            Error::Invariant("key ring holds more old keys than its encoding can count")
        })?;
        Ok((pins, old))
    }
}

/// A ring from parts the chain operations built. Every operation keeps the
/// rules [`KeyRing::from_parts`] checks: pins never name an epoch above the
/// newest, and the old keys stay ascending, below the newest and named.
fn assemble(
    epoch: u32,
    key: SharedKey,
    pins: Vec<(u32, u32)>,
    old: Vec<(u32, SharedKey)>,
) -> KeyRing {
    KeyRing::from_parts(epoch, key, pins, old)
        .expect("the key chain operations keep every rule of a key ring")
}

/// Whether a pin names `epoch`.
fn names(pins: &[(u32, u32)], epoch: u32) -> bool {
    pins.iter().any(|(_, e)| *e == epoch)
}

/// Drop the old keys no pin names.
fn drop_unnamed(pins: &[(u32, u32)], old: &mut Vec<(u32, SharedKey)>) {
    old.retain(|(epoch, _)| pins.iter().any(|(_, e)| e == epoch));
}

#[cfg(test)]
mod tests {
    use super::*;
    use derec_primitives::keychain::next_key;

    fn key(byte: u8) -> SharedKey {
        SharedKey::new([byte; 32])
    }

    /// Kₑ of the chain that starts at `key(7)`.
    fn k(epoch: u32) -> SharedKey {
        (1..=epoch).fold(key(7), |key, e| next_key(&key, e))
    }

    /// A ring at `epoch` with the given pins, whose old keys are the chain keys
    /// of `old_epochs`. Callers name every old epoch in `pins`.
    fn ring(epoch: u32, pins: &[(u32, u32)], old_epochs: &[u32]) -> KeyRing {
        KeyRing::from_parts(
            epoch,
            k(epoch),
            pins.to_vec(),
            old_epochs.iter().map(|e| (*e, k(*e))).collect(),
        )
        .expect("a valid ring")
    }

    fn held(lookup: Lookup) -> ChannelKey {
        match lookup {
            Lookup::Held(key) => key,
            _ => panic!("expected Held"),
        }
    }

    fn behind(lookup: Lookup) -> ChannelKey {
        match lookup {
            Lookup::Behind(key) => key,
            _ => panic!("expected Behind"),
        }
    }

    fn old_epochs(ring: &KeyRing) -> Vec<u32> {
        ring.old_keys().iter().map(|(e, _)| *e).collect()
    }

    #[test]
    fn a_fresh_ring_is_epoch_zero_and_holds_only_its_key() {
        let fresh = KeyRing::fresh(key(7));
        assert_eq!(fresh.epoch(), 0);
        assert_eq!(fresh.current().epoch(), 0);
        assert_eq!(fresh.current().key(), &key(7));
        assert!(fresh.pins().is_empty());
        assert!(fresh.old_keys().is_empty());
    }

    #[test]
    fn lookup_returns_held_keys() {
        let ring = ring(9, &[(1, 4)], &[4]);
        let newest = held(ring.lookup(9));
        assert_eq!((newest.epoch(), newest.key()), (9, &k(9)));
        let pinned = held(ring.lookup(4));
        assert_eq!((pinned.epoch(), pinned.key()), (4, &k(4)));
        assert_eq!(ring.key_at(4).unwrap().key(), &k(4));
    }

    #[test]
    fn lookup_behind_derives_from_the_nearest_lower_held_key() {
        let ring = ring(16, &[(1, 1)], &[1]);
        let two = behind(ring.lookup(2));
        assert_eq!(two.epoch(), 2);
        assert_eq!(two.key(), &next_key(&k(1), 2));
        let fifteen = behind(ring.lookup(15));
        assert_eq!(fifteen.key(), &k(15));
        assert!(matches!(ring.lookup(0), Lookup::Unavailable));
        assert_eq!(ring.key_at(15).unwrap().key(), &k(15));
        assert!(ring.key_at(0).is_none());
    }

    #[test]
    fn lookup_behind_is_unavailable_beyond_the_limit() {
        let ring = ring(600, &[(1, 1)], &[1]);
        assert!(matches!(ring.lookup(513), Lookup::Behind(_)));
        assert!(matches!(ring.lookup(514), Lookup::Unavailable));
    }

    #[test]
    fn lookup_ahead_derives_and_keeps_only_a_pinned_previous_key() {
        let pinned = ring(1, &[(1, 1)], &[]);
        let Lookup::Ahead { key, advanced } = pinned.lookup(16) else {
            panic!("expected Ahead");
        };
        assert_eq!(key.epoch(), 16);
        assert_eq!(key.key(), &k(16));
        assert_eq!(advanced.epoch(), 16);
        assert_eq!(advanced.current().key(), &k(16));
        assert_eq!(advanced.pins(), pinned.pins());
        assert_eq!(old_epochs(&advanced), vec![1]);
        assert_eq!(advanced.old_keys()[0].1, k(1));

        let unpinned = ring(1, &[], &[]);
        let Lookup::Ahead { advanced, .. } = unpinned.lookup(16) else {
            panic!("expected Ahead");
        };
        assert!(advanced.old_keys().is_empty());
    }

    #[test]
    fn lookup_behind_derives_from_the_largest_held_key_below() {
        let ring = ring(1000, &[(1, 1), (2, 600)], &[1, 600]);
        let found = behind(ring.lookup(700));
        assert_eq!(found.key(), &k(700));
        assert_eq!(found.key(), &derive(&k(600), 600, 700));
        assert!(matches!(ring.lookup(514), Lookup::Unavailable));
    }

    #[test]
    fn lookup_ahead_keeps_existing_old_keys_in_order() {
        let ring = ring(20, &[(1, 2), (2, 9), (3, 20)], &[2, 9]);
        let Lookup::Ahead { advanced, .. } = ring.lookup(25) else {
            panic!("expected Ahead");
        };
        assert_eq!(old_epochs(&advanced), vec![2, 9, 20]);
        assert_eq!(advanced.old_keys()[2].1, k(20));
        assert_eq!(advanced.current().key(), &k(25));

        let unpinned = KeyRing::from_parts(
            ring.epoch(),
            ring.key().clone(),
            vec![(1, 2), (2, 9)],
            ring.old_keys().to_vec(),
        )
        .expect("a valid ring");
        let Lookup::Ahead { advanced, .. } = unpinned.lookup(25) else {
            panic!("expected Ahead");
        };
        assert_eq!(old_epochs(&advanced), vec![2, 9]);
    }

    #[test]
    fn lookup_beyond_the_forward_limit_is_unavailable() {
        let ring = ring(0, &[], &[]);
        assert!(matches!(ring.lookup(512), Lookup::Ahead { .. }));
        assert!(matches!(ring.lookup(513), Lookup::Unavailable));
        assert!(matches!(ring.lookup(u32::MAX), Lookup::Unavailable));

        let near_end = KeyRing::from_parts(u32::MAX - 10, key(7), vec![], vec![]).unwrap();
        assert!(matches!(near_end.lookup(u32::MAX), Lookup::Ahead { .. }));
    }

    #[test]
    fn advanced_is_none_at_the_last_epoch() {
        let ring = KeyRing::from_parts(u32::MAX, key(7), vec![], vec![]).unwrap();
        assert!(ring.advanced().is_none());
        assert!(matches!(ring.lookup(u32::MAX), Lookup::Held(_)));
        assert_eq!(ring_at(3).advanced().unwrap().epoch(), 4);
    }

    fn ring_at(epoch: u32) -> KeyRing {
        ring(epoch, &[], &[])
    }

    #[test]
    fn pinned_stores_a_behind_key_and_replaces_a_versions_pin() {
        let ring = ring(16, &[(1, 1)], &[1]);
        let two = behind(ring.lookup(2));
        let with_two = ring.pinned(2, &two);
        assert_eq!(with_two.pins(), &[(1, 1), (2, 2)]);
        assert_eq!(old_epochs(&with_two), vec![1, 2]);
        assert_eq!(with_two.old_keys()[1].1, k(2));

        let newest = with_two.current();
        let moved = with_two.pinned(2, &newest);
        assert_eq!(moved.pins(), &[(1, 1), (2, 16)]);
        assert_eq!(old_epochs(&moved), vec![1]);

        let ahead = ChannelKey::new(17, k(17));
        assert!(ring.pinned(3, &ahead) == ring);
    }

    #[test]
    fn retain_pins_drops_unnamed_old_keys() {
        let ring = ring(17, &[(1, 1), (16, 16), (17, 17)], &[1, 16]);
        let kept = ring.retain_pins(|version| version >= 16);
        assert_eq!(kept.pins(), &[(16, 16), (17, 17)]);
        assert_eq!(old_epochs(&kept), vec![16]);
        assert_eq!(kept.old_keys()[0].1, k(16));
        assert_eq!(kept.current().key(), &k(17));
    }
}
