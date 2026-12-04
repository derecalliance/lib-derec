# derec-types

![Crates.io](https://img.shields.io/crates/v/derec-types)
![Docs.rs](https://docs.rs/derec-types/badge.svg)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Data types and store/transport interfaces shared by every layer of the
**DeRec protocol implementation**.

This crate holds the plain data every DeRec crate names, and the interfaces an
application implements to give the protocol storage and a way to reach its
peers. It has no cryptographic dependencies and no codec, so a store or
transport plugin depends on this crate alone and does not build the
cryptography stack.

Who depends on what:

- **An application** depends on `derec-library` alone. The library re-exports
  everything in this crate: `derec_library::types` for the identifiers and
  keys, `derec_library::protocol` for the traits and future aliases, and
  `derec_library::protocol` / `derec_library::protocol::types` for the rest.
  An application that implements its own stores or transport needs no other
  crate.
- **A store or transport plugin** depends on this crate alone, never on
  `derec-library`, so it builds neither the cryptography stack nor the
  protocol.
- **An application using a plugin** depends on `derec-library` and the
  plugin.
- **A consumer of the stateless message layer** depends on
  `derec-primitives`, which builds on this crate, without `derec-library`.

A plugin and the library must resolve to the same release of this crate:
two releases of `DeRecChannelStore` are two different traits, and a store
built against one does not plug into a protocol built against the other.
Every DeRec crate is released at the same version, so a plugin requires the
`derec-types` version that matches the `derec-library` it targets.

---

## `models`

Identifiers, keys and the protocol version:

- `ChannelId`: the channel between two paired parties, derived symmetrically
  from the pairing contact.
- `ReplicaId`: a device's stable identity within a replica group. `0` is
  reserved as the wire's absent-value sentinel and refused with
  `InvalidReplicaId`; text that is not a decimal `u64`, or is `0`, is refused
  with `ParseReplicaIdError`.
- `SharedKey`: the 32-byte key a pairing establishes. Wiped on drop, compared
  in constant time, and printed without key material.
- `ChannelKey`: a `SharedKey` together with its epoch in the channel's key
  chain. A channel that never rotates stays at epoch 0. Moving a key forward
  along the chain is implemented by `derec-primitives`
  (`derec_primitives::keychain::ChannelKeyDerive`, re-exported as
  `derec_library::protocol::ChannelKeyDerive`).
- `WeightedChannel`: a channel paired with the number of subshares it receives.
- `ProtocolVersion`: the DeRec protocol version an envelope carries, ordered
  by major then minor, with the `"<major>.<minor>"` text form (`Display` /
  `FromStr`, refused with `ParseProtocolVersionError`). Which versions a
  device speaks and accepts is implemented by `derec-primitives`
  (`derec_primitives::protocol_version`, re-exported as
  `derec_library::protocol_version`).

Store records and values:

- Channel store: `ChannelRecord` (`HelperChannel` or `ReplicaMember`),
  `ChannelStatus`, `ReplicaRole`, `ChannelQuery`, and the listing filters
  `ChannelFilter`, `HelperFilter` and `ReplicaFilter`. With `serde`, the
  records serialize in the stored shape tagged `CHANNEL_RECORD_SCHEMA_VERSION`.
- Secret store: `SecretKind`, `SecretValue`, `MissingPolicy`,
  `PairingKeyMaterial` and `KeyRing`, a channel's keys with their byte
  encoding (`as_bytes` / `from_bytes`). Moving along the key chain is
  implemented by `derec-primitives`.
- Share store: `Share`.
- User secret store: `UserSecrets`.
- State store: `StateItem`, `StateKey`, `StateKind`, `SharingRoundState` and
  `CollectedShare`; with `serde`, their serializable projections
  `StateItemRecord`, `StateKeyRecord` and `ReplicaDiscoveryReport`.
- The recoverable secret's data model: `Secret`, `HelperInfo`, `UserSecret`,
  `ReplicaInfo` and `Replicas`. Their recoverable encoding is implemented by
  `derec-library` (`derec_library::protocol::{encode_secret, decode_secret}`).

Errors:

- `ChannelStoreError`, `ShareStoreError` (with the `Refusal` a share store
  gives), `SecretStoreError` and `StateStoreError`: what a store reports.
- `TransportError`: what a transport reports when a message reached none of
  the peer's endpoints.
- `KeyRingError`: why a key ring did not encode, decode or build.

## `traits`

- `DeRecChannelStore`, `DeRecShareStore`, `DeRecSecretStore`,
  `DeRecUserSecretStore` and `DeRecStateStore`: the stores the protocol
  persists to.
- `DeRecTransport`: how the protocol reaches a peer.
- `ChannelStoreFuture`, `ShareStoreFuture`, `SecretStoreFuture`,
  `StateStoreFuture` and `TransportFuture`: the futures they return. `Send` on
  every native target; only `wasm32` drops the bound.

Each trait is implemented for `Box<T>` and `&mut T`, and `DeRecTransport` for
`Arc<T>` too, so a protocol can hold type-erased or shared backends.

## Features

- `serde`: `Serialize` and `Deserialize` for the identifiers, keys, channel
  records, filters, secret store values and key rings, and the serializable
  state projections. Identifiers and keys serialize exactly as the value they
  wrap.

`ReplicaRole` implements `Serialize` and `Deserialize` without the feature: it
rides inside the recoverable secret, which every build encodes. That is why
`serde` is a dependency of this crate whether or not the feature is on.

## License

Licensed under the Apache License, Version 2.0.
