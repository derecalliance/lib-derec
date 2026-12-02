// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The values a secret store holds.

use super::{KeyRing, SharedKey};
use derec_proto::ContactMessage;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

/// Kind of secret material stored by [`DeRecSecretStore`](crate::traits::DeRecSecretStore).
///
/// Each variant has its own lifecycle (see per-variant docs). Used as the
/// `kind` argument to [`DeRecSecretStore::load`](crate::traits::DeRecSecretStore::load) and
/// [`DeRecSecretStore::remove`](crate::traits::DeRecSecretStore::remove); on
/// [`DeRecSecretStore::save`](crate::traits::DeRecSecretStore::save) the kind is inferred from
/// the [`SecretValue`] variant and need not be passed.
///
/// # Discriminant stability
///
/// **The numeric values below are stable and safe to persist.** They will
/// not be renumbered, and new variants are appended rather than inserted.
///
/// This is a guarantee, not an implementation detail, because store
/// implementations legitimately need a compact tag for the secret they are
/// writing and `kind as u8` is the obvious one to reach for. A deployed
/// store's rows outlive any single version of this crate, so renumbering
/// would silently reinterpret data already at rest — and two of the three
/// variants carry variable-length payloads, so a swapped tag decodes into a
/// plausible wrong value rather than failing.
///
/// Note that [`SecretValue`]'s serde representation carries no such
/// guarantee (see its docs). Persisting the discriminant plus your own
/// payload encoding is the supported way to store secret material durably.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    /// The post-pairing symmetric channel key (see [`SecretValue::SharedKey`]).
    SharedKey = 0,
    /// The ephemeral ECIES / ML-KEM key material used during pairing.
    PairingSecret = 1,
    /// The [`ContactMessage`] a pairing runs against, stored transiently
    /// until pairing completes: by the party that scans a contact when it
    /// starts pairing, and by the contact creator for a `NoKeys` contact,
    /// which has no key material to store instead. Removed once the shared
    /// key is derived.
    PairingContact = 2,
    /// The channel's [`KeyRing`]: its newest shared
    /// key with the earlier keys and pins the rotation protocol keeps. The
    /// bytes are opaque to a store. A channel's [`SecretKind::SharedKey`] row
    /// mirrors the ring's newest key, but the ring is authoritative.
    KeyRing = 3,
}

/// How [`DeRecSecretStore::load_many`](crate::traits::DeRecSecretStore::load_many) handles channels
/// with no stored secret of the requested [`SecretKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingPolicy {
    /// Silently drop missing channels from the returned vector.
    ///
    /// Use when missing entries are an expected outcome — e.g. a `Target::Many`
    /// list that mixes paired and unpaired channels.
    Skip,
    /// Return [`SecretStoreError::MissingEntries`](super::SecretStoreError::MissingEntries) carrying
    /// the channel ids that had no entry.
    ///
    /// Use when every input id is expected to have an entry — e.g. after
    /// filtering to channels already known to
    /// [`DeRecChannelStore`](crate::traits::DeRecChannelStore). A miss signals a cross-store
    /// invariant violation.
    Fail,
}

/// Opaque, serialized pairing key material as held by
/// [`DeRecSecretStore`](crate::traits::DeRecSecretStore) under [`SecretValue::PairingSecret`].
///
/// This is the store-boundary form of the ephemeral key pair the pairing
/// handshake produces. The protocol deliberately exposes it as an opaque
/// byte blob rather than a cryptographic type, so a store implementation can
/// persist and reload it without depending on `derec-cryptography` or any
/// serialization framework: call [`as_bytes`](Self::as_bytes) to obtain the
/// bytes to persist on `save`, and hand the same bytes back to
/// [`from_bytes`](Self::from_bytes) on `load`.
///
/// The byte layout is a library-internal detail, is not part of the public
/// API, and may change between versions; treat the blob as opaque and never
/// interpret it.
///
/// The bytes are held in [`zeroize::Zeroizing`] so the plaintext key material
/// is wiped from memory on drop.
#[derive(Clone)]
pub struct PairingKeyMaterial(Zeroizing<Vec<u8>>);

impl PairingKeyMaterial {
    /// Wrap raw bytes previously obtained from [`as_bytes`](Self::as_bytes)
    /// and persisted by a store.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The opaque bytes to persist. Round-trips through
    /// [`from_bytes`](Self::from_bytes).
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

#[cfg(feature = "serde")]
impl Serialize for PairingKeyMaterial {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.0.as_slice().serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for PairingKeyMaterial {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(bytes)))
    }
}

/// Serde adapter for the prost [`ContactMessage`] carried by
/// [`SecretValue::PairingContact`]. prost messages have no native serde
/// support, so the value is (de)serialized through its canonical protobuf
/// byte encoding.
#[cfg(feature = "serde")]
mod contact_serde {
    use super::ContactMessage;
    use prost::Message as _;
    use serde::de;
    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};

    pub(super) fn serialize<S>(contact: &ContactMessage, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        contact.encode_to_vec().serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<ContactMessage, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        ContactMessage::decode(bytes.as_slice()).map_err(de::Error::custom)
    }
}

/// The payload returned by [`DeRecSecretStore::load`](crate::traits::DeRecSecretStore::load) and
/// passed to [`DeRecSecretStore::save`](crate::traits::DeRecSecretStore::save).
///
/// Variants are 1:1 with [`SecretKind`].
///
/// With the `serde` feature enabled, `Serialize` / `Deserialize` are
/// derived so a store implementation can persist an entry with any serde
/// format instead of hand-rolling a codec. This is an alternative to the
/// byte-level accessors on the individual payloads (e.g.
/// [`PairingKeyMaterial::as_bytes`] / [`PairingKeyMaterial::from_bytes`]);
/// implementors pick whichever fits their backend, and consumers that do
/// not use serde pay no dependency for it. The serde wire format is not
/// part of the public API and may change independently.
#[derive(Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum SecretValue {
    /// The post-pairing symmetric channel key. Established by pairing and used
    /// to authenticate and encrypt every subsequent message on the channel.
    SharedKey(SharedKey),
    /// The ephemeral ECIES / ML-KEM key material created by `start` and
    /// consumed when the pairing response arrives. Removed once the shared
    /// key is derived. Held as an opaque [`PairingKeyMaterial`] blob so
    /// store implementors never touch a cryptography primitive.
    PairingSecret(PairingKeyMaterial),
    /// The initiator's [`ContactMessage`], needed by
    /// the pairing response processing to derive the shared
    /// key. Ephemeral — removed after pairing completes.
    PairingContact(#[cfg_attr(feature = "serde", serde(with = "contact_serde"))] ContactMessage),
    /// The channel's key ring: the newest shared key and the earlier keys and
    /// pins of key rotation. Store it as the opaque bytes of
    /// [`KeyRing::as_bytes`].
    KeyRing(KeyRing),
}
