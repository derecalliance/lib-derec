# derec-primitives

![Crates.io](https://img.shields.io/crates/v/derec-primitives)
![Docs.rs](https://docs.rs/derec-primitives/badge.svg)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Stateless producers and readers for every message of the
**DeRec protocol**: pairing, sharing, verification, recovery, discovery and
unpairing.

Each flow has a `request` and a `response` side. `produce` builds a message
and wraps it in its envelope; `extract` opens an envelope and returns the
message after checking the protocol's invariants (the envelope and payload
timestamps and protocol versions agree, the channel key decrypts it, the
fields its flow requires are present); the last step of a flow (`process`,
`recover`, …) turns what was received into a result.

The crate keeps no state. It has no stores, no timers and no transport: the
caller decides which channels exist, keeps their keys and share versions,
tracks outstanding requests, and moves the bytes.

Who depends on what:

- **An application that wants the protocol run for it** depends on
  `derec-library` alone. Its `DeRecProtocol` orchestrator drives these
  primitives over application-supplied stores and transports, and it
  re-exports this crate at the same paths (`derec_library::primitives::pairing`,
  `derec_library::derec_message`, `derec_library::transport`,
  `derec_library::protocol_version`, `derec_library::protocol::ChannelKeyDerive`)
  plus the error as `derec_library::primitives::{Error, Result}`.
- **A consumer of the message layer alone** — its own orchestrator, or an
  environment where `derec-library` does not fit — depends on this crate,
  with `derec-types` for the identifiers and keys and `derec-proto` for the
  messages.

Every DeRec crate is released at the same version; use the
`derec-primitives`, `derec-types` and `derec-proto` versions that match.

## What a standalone caller supplies

Interoperating with peers that run `derec-library` takes more than the
messages. These live in `derec-library` today, and a caller using this
crate alone implements them itself:

- **The recoverable secret's format.** `split` and `recover` move opaque
  bytes; the `secretData` encoding library apps write and read (a version
  byte, then gzip-compressed JSON) is `derec-library`'s
  `encode_secret` / `decode_secret`.
- **Capability advertisement.** Pairing carries a peer's protocol version,
  minimum version and key-rotation stance as reserved `derec.*` entries in
  `CommunicationInfo`. A peer that does not write them is read by library
  peers as a 0.x peer.
- **Refusing a request.** Every `produce` here answers with an `Ok` result;
  a Helper that refuses builds the non-`Ok` response itself.
- **Replica-mode checks.** The `derec.replica_id` entry a replica pairing
  must carry is checked by `derec-library`, not by the pairing primitives.
- **Epoch tracking.** Which keys a channel holds, and when it moves to a
  newer epoch; `keychain::ChannelKeyDerive` only derives.

---

## Modules

The flows:

- `pairing`: a contact message, the pair request and response that
  establish a channel's shared key, and the `PrePair` leg of the hashed-keys
  and no-keys contact modes.
- `sharing`: splitting a secret into one committed share per channel, and
  storing a share with a Helper.
- `verification`: challenging a Helper to prove it still holds the exact
  share bytes it was sent.
- `recovery`: fetching shares back and rebuilding the secret, refusing
  shares that disagree on their commitment.
- `discovery`: asking a Helper which secrets and versions it holds.
- `unpairing`: ending a channel.

Shared by every flow:

- `derec_message`: the plaintext envelope every message travels in.
- `keychain`: `ChannelKeyDerive`, moving a channel key forward one epoch.
- `protocol_version`: the version an envelope carries and which versions a
  device accepts.
- `transport`: `TransportPolicy`, which advertised endpoints a device
  records.
- `extensions`: validation and accessors attached to `derec-proto` messages.
- `utils`: randomness, and the checks binding a payload to its envelope.
- `error`: `Error` and `Result`, returned by every primitive.

## Features

- `serde`: `Serialize` and `Deserialize` for `transport::TransportProtocol`.
  Always on for `wasm32`.
- `logging`: `tracing` spans and warnings on every refusal.

## License

Licensed under the Apache License, Version 2.0.
