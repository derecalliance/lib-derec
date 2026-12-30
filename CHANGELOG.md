# Changelog

Notable changes to `derec-library`, `derec-proto`, `derec-cryptography`,
`derec-types`, `derec-primitives` and `derec-postgres-sqlx`, and to the .NET, Go, Node, React
Native and web SDKs built on them. The SDKs are built from `derec-interop`,
a crate in this repository that is not published.

Breaking changes are called out explicitly, with the migration alongside
them. The crates and the SDKs share a version, so an entry applies to all of
them unless it names a specific binding.

### 1.0.0-alpha.6

- **Corrections to earlier notes.**
  - The 1.0.0-alpha.2 entry on the after-pairing switches says "A replica
    pairing still publishes". On the 1.0 line it does not: confirming a
    replica's fingerprint publishes nothing on either device, and the
    application calls `start(ProtectSecret)` once both devices have
    confirmed.
  - Since 1.0.0-alpha.5 a `SharingRound` state row does not by itself mean
    an open round: a closed round keeps its row with `threshold_met` set.
    Code that looks for open rounds skips rows that carry `threshold_met`.
- **Security: dependency updates.** `ml-kem` 0.3.2 → 0.3.7 (`derec-cryptography`
  now requires at least 0.3.7), which removes memory reads indexed by secret
  values from ML-KEM key generation, encapsulation and decapsulation; it
  brings `ctutils` 0.4.2 → 0.4.9 (RUSTSEC-2026-0385). `serde_json` →
  1.0.157 (RUSTSEC-2026-0649, -0650, -0659), and yanked `serde` and
  `pin-project-lite` releases replaced. `make all` now fails on a known
  vulnerability or a yanked version among the workspace's dependencies
  (`cargo deny check advisories`, policy in `deny.toml`).
- **Fixed (.NET, Go, React Native): a panic aborted the application.** A
  panic that reaches a C function aborts the process, and no exported
  function caught one, so a library bug hit while processing a message
  would take the whole application down. Every exported function now
  catches a panic and fails the call with category `ffi`, code
  `invariant`, and a message starting `internal error: the library
  panicked:`; the protocol instance stays usable. The library still does
  not panic on any input; this only bounds the damage of a bug. In Node
  and the web a panic remains a JavaScript exception.
- **Changed (SDKs): an error's message names its cause.** A store backend
  error reached .NET, Go, Node, React Native and the web as its kind alone
  ("secret store backend error"), so the reason the application's own
  store gave was lost. The message now appends each cause in the error's
  chain that it does not already contain, for instance `secret store
  backend error: disk full`. Messages remain human-readable only; the
  category and code are unchanged.
- **Fixed: a replica copy without a roster was applied in part.** A copy
  of the secret that named no replica group but carried helpers, user
  secrets or a share map had its helper channels, keys and tracking shares
  written while its snapshot was not, and was still acknowledged and
  reported as `ReplicaSecretReceived`. No current device sends one, short of
  a channel store that lists no group member. Such a copy is now refused
  before anything is written, as `ReplicaSecretRefused` with
  `FORMAT_ERROR`. The farewell copy sent to a departing member, which names
  no group and holds nothing, is accepted as before.
- **Fixed: the contact creator did not check a pairing request's nonce.**
  The protocol requires a `PairRequest` to carry the nonce of the contact
  it answers, but the creator checked it only on a `NoKeys` `PrePairRequest`,
  and only once the application accepted it. Anyone who learned a contact's
  channel id, which travels in the clear, could fetch the creator's keys
  with a `PrePairRequest` and pair in place of the intended scanner. The
  creator now refuses a `PrePairRequest` or `PairRequest` whose nonce is not
  its contact's, in every mode, on arrival and on `accept`, with
  `PairingError::ProtocolViolation`; nothing is sent or recorded and the
  contact stays usable. A `NoKeys` `PrePairRequest` with another nonce is
  therefore no longer surfaced as `ActionRequired`. Every scanner already
  sends the contact's nonce, so no honest pairing is affected.
- **Fixed: a replica answer the round was not waiting for was counted.**
  A member's acknowledgement or refusal of a version moved it into the
  round's `synced` or `behind` list whether or not the round was still
  waiting for it. A member whose send the transport reported as failed,
  but which received the copy anyway and acknowledged it, was listed in
  both lists of `ReplicaSyncComplete`; and an answer to a round that sent
  to no member gave it a replica leg and its group-key cleanup. As for
  helpers, only a member the round is still waiting for now moves, so
  each member the round sent to is listed once and no other member is.
  The answer itself still reaches the application as `ReplicaSecretAcked`
  or `ReplicaSyncRejected`.
- **Fixed: a store that listed a channel twice broke the flows.** A
  `helpers` or `replicas` answer that repeated a channel (for instance a
  query joining another table) made `ProtectSecret` fail with
  `DuplicateChannelId` and sent other requests twice. The library now
  keeps the first row for each channel and drops the repeats, with a
  warning under the `logging` feature.
- **Fixed (.NET, Go): a secret of the wrong kind read as a missing one.** A secret store that answered a request with a record of
  another kind (one keyed without `kind`, so a channel's pairing material
  and its shared key share a row) made the channel read as not paired. Such
  a record is now refused with a store error naming both kinds. The
  JavaScript SDKs and Rust stores hand back untagged or typed values, so
  they are unaffected.
- **Fixed: a sharing round stored with a threshold below 2 counted as
  met.** A round is judged against the threshold saved on its state record.
  If the application's store returned `0` or `1` there (for instance a
  column that turns a missing value into `0`), every round closed as
  `threshold_met: true` after a single confirmation, and the next
  `keepVersion` told the Helpers to drop the older versions although the
  new one did not reach the threshold. The library never writes a
  threshold below 2, so such a round now closes as not met: the older
  versions stay with the Helpers and the application republishes. A
  missing threshold is unchanged: the builder's threshold applies.
- **Fixed: a channel record stored without a status loaded as `Paired`.**
  The library read a missing `status` on a stored helper or replica-member
  record as `Paired`, so a channel whose fingerprint the user never
  confirmed (every replica pairing, every `NoKeys` pairing) could be used
  as a confirmed one if the application's store or a data migration
  dropped the field. Such a record is now refused with a channel-store
  error. Every version of the library writes `status`, so a store that
  keeps the record as written is unaffected. Only the JavaScript SDKs
  (Node, Web, React Native) could hit this, since their stores hand the
  library the record's JSON; Go and .NET stores always carry the status.
  **Breaking (`derec-types`):** `ChannelStatus` no longer implements
  `Default`; name the status explicitly.
- **Fixed (.NET, Go): the macOS libraries named the build machine.** A
  macOS shared library records an install name, and the linker set it to
  the path the file was built at, so the Go module's and the NuGet
  package's macOS libraries carried the release account's name and home
  directory layout. The install name is now `@rpath/libderec_library.dylib`
  on every macOS build of `derec-interop`. `make all` now fails when any
  staged package contains a path of the build machine
  (`scripts/test-no-build-paths.sh`). Loading is unchanged: the SDKs load
  the library by the path they write it to.
- **Fixed: a replica copy or a restored vault could list any number of
  endpoints for a peer.** The endpoints a replica copy or a vault passed to
  `restore` lists for each Helper and member were recorded as written, and
  every later message to that peer was offered to all of them. Only the
  first endpoint of each transport protocol is now kept, as a device serves
  one per protocol, so an honest copy or vault is unchanged. The endpoints
  are otherwise still taken as written, without the transport policy, by
  decision: they come from another device of the same user or from a vault
  the application chose, and a device does not refuse its own user's copy
  because another of the user's devices runs a different policy. Noticing
  such a difference is the application's concern.
- **Changed: every endpoint list keeps the first endpoint of each
  protocol.** `Transports::new` (and `TryFrom<Vec<TransportProtocol>>`) now
  keeps the first endpoint of each transport protocol and drops later ones,
  so the rule holds for every list the library records: a peer's pairing or
  channel-update endpoints, a request's `replyToTransports`, a replica copy,
  a vault passed to `restore`, and a channel record read back from the
  store. The drop is silent. If a list names a protocol twice and the kept
  endpoint is not the one the peer answers on, that peer's flows fail to
  send or time out; the application can compare the `transports` in the
  peer's stored channel record with the endpoints the peer serves to find
  out. A list with one endpoint per protocol is unchanged.
- **Fixed: a request could have its answer sent to any number of hosts.**
  A request's `replyToTransports` was checked against the transport policy
  but not cut down, so a peer holding the channel key, a paired owner or
  helper or a replica-group member, could list thousands of addresses, on
  the responding device's own network included, and have one answer sent
  to all of them. `replyToTransports` now carries at most one endpoint per
  transport protocol, as a device serves one address per protocol: the
  responder keeps the first HTTPS and the first gRPC entry and drops the
  rest, as it already did for the endpoints it records at pairing. An
  honest requester, which lists its own endpoints, is unaffected. The
  library does not judge hosts; `DeRecTransport::send` now documents that a
  transport running on a server should refuse loopback, private and
  link-local destinations a peer names.
- **Fixed: an injected `PrePairResponse` could leave a `HashedKeys`
  pairing one-sided.** The contact's binding hash covers the creator's keys
  but not the fingerprint commitment that travels with them, and the
  `PrePair` leg is plaintext. Whoever answered the scanner's
  `PrePairRequest` first could return the creator's keys with a commitment
  of its own: the scanner accepted it and sent its `PairRequest`, the
  creator completed the pairing, and the scanner then refused the creator's
  `PairResponse` because its nonce did not open that commitment, leaving a
  channel only the creator held. A `HashedKeys` contact now carries the
  creator's commitment in the new `ContactMessage.prePairFingerprintCommitment`
  (field 11), and the scanner refuses a `PrePairResponse` whose commitment
  differs, with `PrePairHashMismatch` (`prepair_hash_mismatch`), as it does
  for keys that miss the binding hash. Nothing is stored for the refused
  answer, so the creator's own still pairs.
  - Compatible on the wire both ways. A scanner on an earlier version skips
    the field. A contact created by an earlier version has no field, and
    the scanner takes the commitment from the response alone, as before.
  - The field is valid only on a `HashedKeys` contact (32 bytes), and on an
    `InlineKeys` contact when equal to `fingerprintCommitment`, which is
    what a hashed contact filled in with its fetched keys holds. A `NoKeys`
    contact carrying it is refused.
  - An application that rebuilds a contact from its own parts, rather than
    passing the decoded contact through, must carry the new field: without
    it the contact still pairs, but without this check. The .NET
    (`PrePairFingerprintCommitment`), Go (`PrePairFingerprintCommitment`)
    and TypeScript (`pre_pair_fingerprint_commitment`) contact types carry
    it.
  - **Breaking (`derec-proto`, Rust source):** a `ContactMessage { .. }`
    struct literal must set `pre_pair_fingerprint_commitment` (or use
    `..Default::default()`).
  - **Breaking (`derec-primitives`):** `ContactMessageExt::hashed_keys`
    takes the creator's `FingerprintCommitment` as a fifth argument.
    `create_contact` passes it.
- **Fixed: one plaintext message could cancel a pairing in progress.** The
  pairing lifetime was also checked on the device that scanned a contact,
  when a `PrePairRequest` arrived for it. A `PrePairRequest` is plaintext,
  unauthenticated and needs only the channel id, so a third party could
  send one after the lifetime had passed and make the scanner drop the
  material it needed to read the creator's late answer, leaving a channel
  only the creator held. A `PrePairRequest` now reaches only the contact's
  creator and a `PrePairResponse` only the device that scanned it; on the
  other side each fails `process` with `InvalidInput`, as a message on an
  unknown channel would, and nothing is stored, removed or sent. A creator
  sent a `PrePairResponse` on its own contact used to fail with an internal
  `Invariant` error instead.
- **Fixed: a pairing request the library refuses on its own used up the
  contact.** A refusal under a protocol rule (protocol version, parameter
  range, key rotation, replica id) or by the communication-info validator
  dropped the contact's pairing secret. A pairing request is not
  authenticated, so anyone holding the contact could send one bad request
  and leave the intended peer's request unreadable, until the user showed a
  new contact. The refusal is still sent and reported as `PairingRefused`,
  but the contact now stays open until a pairing on it completes, the
  application rejects a request on it, or it outlives `Timeouts::pairing`.
  An application's own `reject` still closes the contact. The
  `RequestFailed` that may follow such a refusal now reports only a failed
  send.
- **Fixed: two devices configured with the same replica id could pair.**
  The collision check searched only the stored group members, and a device
  stores its own member row only once a pairing is confirmed. On a first
  pairing neither device had a row yet, so a peer announcing the device's
  own id passed, the pairing completed, and neither device ever sent the
  other a copy, since a device never sends to a member carrying its own id.
  The check now also compares the peer's id with the device's configured
  `with_replica_id`: the creator refuses the request with
  `REPLICA_ID_CONFLICT` before the application is asked, and a scanner that
  finds its own id in the response abandons the pairing with
  `ReplicaIdConflict`. Distinct ids are unaffected.
- **Fixed: a pairing envelope accepts its ephemeral key only at its fixed
  size and in its one encoding.** `envelope::decrypt` refuses an `epk_len`
  other than 65 with `InvalidFormat` instead of adding it to the offset. On
  32-bit builds (wasm32, 32-bit Android) a four-byte `FF FF FF FF` payload
  made that addition wrap and panicked the receiver of an open contact.
  `ecies::derive_shared_key` refuses a public key that is not 65 bytes
  (`InvalidSize`), the point at infinity, or any encoding other than the
  one `generate_key` writes, such as altered unused flag bits
  (`SerializationError`). An altered copy of a pairing message therefore no
  longer decrypts, so `encrypted_payload` identifies pairing messages as
  well as channel messages for duplicate detection. Every release writes
  exactly this encoding, so honest peers of every version are unaffected.
- **Changed: two devices at 1.0 or later bind the pairing ciphertexts into
  the channel key.** The pairing handshake key was the ML-KEM shared secret
  XOR the ECDH shared secret, which depends on the shared secrets alone and
  does not preserve IND-CCA security. It is now NIST SP 800-227's
  `KeyCombineCCAH`: `SHA3-256(k1 ‖ k2 ‖ ML-KEM ciphertext ‖ requester's ECDH
  key ‖ creator's ML-KEM key ‖ creator's ECDH key ‖
  "DeRec-pair-v1/ML-KEM-1024/secp256k1")`. No attack on the earlier combiner
  is known in DeRec's flow; the reasoning is in the library README's "The
  pairing handshake combiner" and the official docs' trust and threat model.
  - The protocol layer chooses on its own: each side reads the peer's
    `derec.protocol_version` from the encrypted pairing messages, and a peer
    below 1.0 is still paired by XOR. Existing channels keep their key.
  - **Breaking (`derec-cryptography`):** `finish_pairing_initiator` and
    `finish_pairing_responder` keep their signatures and derive the new
    key. `ResponderSecretKeyMaterial` gains `sent_request`, the request the
    responder sent, which the new key hashes; `pairing_request_message`
    fills it. `PairingSecretKeyMaterial` is now `#[non_exhaustive]`, so a
    `match` on it outside the crate needs a `_` arm. Stored responder
    material from earlier releases reads as the new
    `PairingSecretKeyMaterial::LegacyResponder` variant. A scanner that
    started a pairing before upgrading must pair again if the contact
    creator is at 1.0.
  - **Added, deprecated (`derec-cryptography`):**
    `finish_pairing_initiator_legacy`, `finish_pairing_responder_legacy`,
    `LegacyResponderSecretKeyMaterial` (with `From<&ResponderSecretKeyMaterial>`)
    and the `LegacyResponder` variant derive the XOR key for a peer below
    1.0. They are removed, with nothing else changing, once versions below
    1.0 are no longer supported.
  - **Changed (primitives, every SDK):** `primitives::pairing::response::produce`
    and `process` (FFI `produce_pair_response_message` /
    `process_pair_response_message`, WASM `pairing_response_produce` /
    `pairing_response_process`; `Pairing.Response.Produce`/`Process` in .NET,
    `pairing.Response.Produce`/`Process` in Go,
    `primitives.pairing.response.produce`/`process` in TypeScript) use the new
    combiner. Their signatures are unchanged.
  - **Added, deprecated:** `produce_legacy` and `process_legacy` (FFI
    `produce_pair_response_message_legacy` /
    `process_pair_response_message_legacy`, WASM
    `pairing_response_produce_legacy` / `pairing_response_process_legacy`;
    `ProduceLegacy`/`ProcessLegacy` in .NET and Go,
    `produce_legacy`/`process_legacy` in TypeScript) pair with a peer below
    1.0 by XOR. They are removed once versions below 1.0 are no longer
    supported. Both sides must use the same combiner; a mix fails the
    requester's channel-id check (`protocol_violation`).
  - Once every peer is at 1.0, `with_min_protocol_version(1.0)` refuses the
    rest, and no pairing uses XOR.
- **Fixed: another party could push a device's version to `u32::MAX` and
  stop it from publishing.** A single helper could report `u32::MAX` in
  Discovery, which the docs told the application to pass to `restore` as
  `newest_version`. A replica member could send a copy of the vault at
  `u32::MAX`. Either way, the next `start(ProtectSecret)` computed
  `u32::MAX + 1`. That panicked in a debug build. In a release build it
  wrapped to `0`, a version every helper ignores, and nothing said so.
  - The next version is now computed with an overflow check. At `u32::MAX`,
    `start(ProtectSecret)` fails with the new
    `SharingError::VersionExhausted` (code `68`, `version_exhausted`:
    `DeRecCode.VersionExhausted`, `derec.CodeVersionExhausted`) before
    anything is written or sent. An honest device never gets there. The way
    forward is a new vault, under a new `secret_id`.
  - `restore` refuses a `newest_version` of `u32::MAX` with
    `Error::InvalidInput`, and a replica copy at `u32::MAX` is refused with
    `FORMAT_ERROR` on a push and on a catch-up alike.
  - The guidance on `newest_version` changed. Use the newest version **at
    least two** helpers reported, not the newest any one helper reported.
    Recommend recovering the newest version a majority holds, let the owner
    choose, and publish once right after restoring. The reasoning, including
    why there is no lower ceiling and why a replica member is not defended
    against, is in the library README's "Versions set by another party" and
    the official docs' trust and threat model.
- **Fixed: scanning a contact on the channel of the device's own contact
  replaced that contact.** A device stores the contact it created and a
  contact it scanned in the same place, under the contact's `channel_id`,
  which the contact's creator chooses. Scanning a contact on the channel of
  an unfinished contact of its own replaced that contact, with its mode and
  timestamp. A third party able to read the channel id on the network, and to
  get the user to scan its contact in time, could turn a pending `NoKeys`
  pairing into one that needs no fingerprint. An `InlineKeys` scan also
  replaced the device's own key.
  - `start(Pairing)` now refuses such a contact with the new
    `Error::ContactInUse { channel_id }` (code `24`, `contact_in_use`:
    `DeRecCode.ContactInUse`, `derec.CodeContactInUse`, category `input`),
    and the error names the channel in every SDK. Nothing is written or sent.
    The remedy is a fresh contact from the peer. Scanning the same contact
    again is still allowed.
  - The docs now say what `NoKeys` is for: controlled settings, typically an
    institution serving the keys over TLS after its own checks, and not
    applications open to the general public. They recommend short contact
    lifetimes on the `NoKeys` side, a fingerprint comparison the user cannot
    skip, and turning `with_sharing_after_pairing` off when the application
    wants a step of its own before the first share. See the library README's
    "`NoKeys` is for controlled settings".
- **Fixed: an owner's own `max_share_size` could make its recovery fail, and
  one helper could make every share larger.** A share carries the whole
  vault, which holds every helper's `communication_info` as the helper sent
  it, with no limit on its size. Recovery set aside any share larger than the
  recovering device's own `parameter_range.max_share_size`, as a corrupted
  share (`Malformed`). One helper with a 100 kB contact detail, or secrets
  that simply grew, turned every honest helper's answer into a corruption at
  the moment the owner needed it, and nothing said a larger limit would help.
  *(behaviour change; the SDK constructor change is breaking for code that
  calls the C ABI directly)*
  - Recovery no longer applies a size limit. `max_share_size` is what a
    helper stores for others, as before. Each collected share's size is now
    reported as `share_size` on `RecoveryShareReceived`, in every SDK; the
    owner sees it, with the helpers' `communication_info` the recovered
    secret carries, and decides before `restore`. The application may edit a
    helper's `communication_info` in the recovered secret before passing it
    to `restore`.
  - New optional trait `DeRecCommunicationInfoValidator`
    (`ICommunicationInfoValidator` in .NET, `CommunicationInfoValidator` in
    Go and TypeScript), set with `with_communication_info_validator` or
    `set_communication_info_validator`. It is called whenever a peer's
    communication info arrives (pairing, both legs, and `UpdateChannelInfo`)
    and returns the entries to keep, or refuses the peer. A refusal is
    answered with `REJECTED` and the validator's reason, and reported with
    the new code `25`, `communication_info_rejected`
    (`Error::CommunicationInfoRejected { channel_id, reason }`,
    `DeRecCode.CommunicationInfoRejected`,
    `derec.CodeCommunicationInfoRejected`), which names the channel in every
    SDK.
  - `derec_protocol_new` takes an eleventh argument, the validator's
    callback table or null, and `derec_protocol_set_communication_info_validator`
    is new. The SDKs pass it for you.
  - The docs on bounding a recovered vault's decoding now point at the
    transport's message size limit, which `process` already requires, in
    place of `max_share_size`. See the library README's "A peer's
    communication info goes into every share" and "Shares grow, and recovery
    sets no size limit".

### 1.0.0-alpha.5

- **Changed: the library chooses `keepVersion`; the share store no longer
  answers it.** *(breaking for every store implementation, in every SDK)*

  The older version every Helper keeps next to a new one is a protocol
  rule: the newest older version whose sharing round did not fall short of
  its threshold. A version whose outcome this device never saw (a round
  still open, a version another replica member published, or one restored
  by recovery) is kept too. The library now applies that rule itself, so a
  store can no longer get it wrong: answering `version - 1`, as the e2e
  stores and the first cut of `derec-postgres-sqlx` did, let Helpers delete
  the last recoverable version after a round fell short.

  To apply it, a closed sharing round keeps its `SharingRound` state row
  with only its outcome, in a new optional `threshold_met` field of the
  state record (absent while the round is open). Closed rows below the
  newest version that met its threshold are removed, so at most a few
  remain per secret. Rows written by earlier versions are all open rounds
  and need no migration.

  **Migration:** delete `keep_version` (Rust), `keepVersion` (Node, web,
  React Native), `KeepVersion` (.NET, Go) from your share store. A store
  that decodes state records into its own types must carry `threshold_met`
  through a save and load; one that keeps the record as opaque JSON needs
  no change.

- **Changed: a `ReplicaId` cannot be `0`, however it is made.** *(breaking
  for Rust code that wrote `ReplicaId(n)` or read `.0`)*

  `0` is the wire's absent-value sentinel. `ReplicaId`'s field is now
  private: build one with `ReplicaId::try_from(n)` (refused with
  `InvalidReplicaId`) or `ReplicaId::new(n)` (`None` for `0`, usable in
  `const` items), and read it with `.get()` or `u64::from(id)`. A stored or
  received `0` no longer deserializes. `DeRecProtocolBuilder::build()` now
  refuses `with_replica_id(0)` with `InvalidInput` instead of building a
  device that announces the reserved id. The other SDKs keep passing a plain
  number and get the same refusal from `build()`.

- **Changed: a channel record cannot be built without an endpoint.**
  *(breaking for Rust code that builds `HelperChannel` or `ReplicaMember`)*

  `HelperChannel::transports` and `ReplicaMember::transports` are now
  `Transports`, a list that cannot be empty, instead of
  `Vec<TransportProtocol>`. Before, an empty list could be built and saved,
  and only failed when read back, taking every listing of that secret's
  channels with it. Build one with `Transports::new(vec)` (refused with
  `EmptyTransports` when empty) or from a single `TransportProtocol`
  (`endpoint.into()`); read it as a slice (`as_slice()`, iteration,
  indexing). The stored format and the other SDKs are unchanged.

  A replica copy whose roster names a helper or member with no endpoint is
  now refused with `FORMAT_ERROR` (`ReplicaSecretRefused`) instead of
  writing a channel that could not be read back. Restore already skipped
  such a helper (`PeerNotRestored` with `NoTransports`).

- **Added: `derec-postgres-sqlx`, Postgres implementations of the five
  stores.** *(Rust only)*

  `PostgresStores` connects to Postgres through sqlx, applies the schema
  with `run_migrations` (or from the shipped `.sql` files at deploy time),
  and implements `IntoDeRecStores`, so it goes straight to
  `DeRecProtocolBuilder::with_stores`. Key material is stored unencrypted;
  protection at rest is the application's responsibility.

- **Added: `IntoDeRecStores`, and `with_stores` accepts any implementor.**
  *(Rust only)*

  `DeRecProtocolBuilder::with_stores` now takes any type that implements
  the new `IntoDeRecStores` trait, so a storage backend that owns all five
  stores can be passed as one value. `DeRecStores` implements it as the
  identity, so existing `with_stores(DeRecStores { .. })` calls compile
  unchanged. `DeRecStores` and `IntoDeRecStores` are defined in
  `derec-types` and re-exported at `derec_library::protocol`, the same path
  `DeRecStores` already had.

- **Changed: `smoke-tests/` is now `e2e-tests/`.** *(repository only; no
  published API changes)*

  The end-to-end suites keep their content and move folder. The `make`
  targets `_smoke` and `_smoke-rust` become `_e2e` and `_e2e-rust`, and the
  Rust suite crates are renamed to `derec-*-e2e-test`. A new
  `e2e-tests/postgres-sqlx` suite runs the Postgres flows through
  `derec-postgres-sqlx` against its own Postgres container.

### 1.0.0-alpha.4

- **Changed: the SDK bindings move out of `derec-library` into
  `derec-interop`.** *(Rust only; breaking for Rust code that used
  `derec_library::interop`, the `ffi` feature, or serde on `wasm32` without
  the `serde` feature)*

  The C ABI that the .NET, Go and React Native SDKs call, the WebAssembly
  bindings behind the Node and web packages, the DTOs both share, and the
  event and pending-action codecs only they use now live in a new crate,
  `derec-interop`. It is built into every SDK and is not published to
  crates.io: none of it is meant to be used from Rust. `derec-library` is
  now a plain Rust library: no `cdylib` or `staticlib` output, no `ffi`
  feature, and no direct wasm-bindgen dependencies.

  Nothing changes for the SDKs: the C ABI, the WebAssembly exports, the
  TypeScript types, the error codes, the event and token formats, and the
  native library and `.wasm` file names are the same. The React Native
  `derec_ffi.h` drops two constants, `LATEST` and `DEFAULT_THRESHOLD`, that
  leaked from the library and that no SDK uses.

  Migration, Rust only:

  - Remove `features = ["ffi"]` from a `derec-library` dependency. A Rust
    application never needed it.
  - `derec_library::interop` is gone. Its DTOs were the shapes the SDK
    bindings hand their host language; a Rust application uses the protocol
    types directly.
  - On `wasm32`, serde on the protocol types (the state records and the
    canonical `DeRecProtocolConfig` JSON) now needs the `serde` feature, as
    on every other target. The target no longer turns it on.

### 1.0.0-alpha.3

- **Added: the `derec-primitives` crate.** *(Rust only; breaking for Rust
  code that matches on the error a primitive, `ChannelKeyDerive::derive` or
  a `derec_message` / `transport` / `protocol_version` function returns)*

  The stateless message layer moves out of `derec-library` into a new
  crate, `derec-primitives`: the six flows (`pairing`, `sharing`,
  `verification`, `recovery`, `discovery`, `unpairing`), the envelope
  (`derec_message`), `protocol_version`, `transport`, the key chain
  (`keychain::ChannelKeyDerive`), the validation attached to `derec-proto`
  messages that the flows use (`extensions`), and the randomness and
  envelope-binding checks (`utils`). It depends on `derec-proto`,
  `derec-types` and `derec-cryptography` only — no stores, no events, no
  bindings — and is a supported dependency on its own, for a caller that
  drives the protocol itself or works where `derec-library` does not fit.
  Its README lists what such a caller supplies to interoperate with
  `derec-library` peers.

  `derec-library` re-exports every moved module at its old path
  (`derec_library::primitives::pairing`, `derec_library::derec_message`,
  `derec_library::transport`, `derec_library::protocol_version`,
  `derec_library::protocol::ChannelKeyDerive`,
  `derec_library::extensions::{advertised_endpoints, transport_protocol}`),
  so existing imports keep working. Nothing the protocol produces or
  accepts changes, and every FFI and WASM function is unchanged. The
  generated React Native header `derec_ffi.h` loses two constants that
  had leaked into it from Rust, `SHARE_ALGORITHM_REPLICA_SECRET` and
  `MAX_TRANSPORT_URI_LEN`; no SDK uses them.

  The moved code returns its own error, `derec_primitives::error::Error`,
  re-exported as `derec_library::primitives::Error` with
  `derec_library::primitives::Result`. Its enums list only what a primitive
  raises, and they are exhaustive: a variant added or removed is a breaking
  change the compiler reports. The failures `derec-library` detects itself
  stay in `derec-library`'s own enums: a pairing that expired, a missing or
  unexpected `derec.replica_id`, a peer that cannot follow key rotation, a
  round over the subshare cap, a recovered secret that does not decode, and
  a peer on an unsupported protocol version. The envelope builder's
  `InvalidTimestamp`, which nothing raised, is removed.

  `derec-library` keeps its own error types, now defined in the library:
  `derec_library::Error` and the per-flow `PairingError`, `SharingError`,
  `RecoveryError`, `VerificationError`, `DiscoveryError` and
  `UnpairingError`, exported at the crate root. They hold every variant
  they held before, under the same names, and a primitive's error converts
  into them onto the variant of the same name, so `?` into a
  `derec_library::Result` keeps compiling and an error reports the same
  category and code in every SDK. **Migration:**
  - Code that matches `derec_library::Error` imports the per-flow type from
    the crate root (`use derec_library::PairingError;`) instead of
    `derec_library::primitives::pairing::PairingError`, which is now the
    primitives' type. The match arms stay as they are.
  - Code that matches on the error a primitive returns names
    `derec_library::primitives::Error` and the primitives' per-flow types,
    or converts it into a `derec_library::Error` first
    (`.map_err(Into::into)`).

  Validators the protocol layer shares with the primitives are now public
  and documented: `pairing::request::check_parameter_range`,
  `pairing::parameter_range::{validate, check_compatibility}`,
  `sharing::request::{validate_keep_version, validate_weight,
  total_subshares, SHARE_ALGORITHM_VSS}`,
  `sharing::response::{validate_share, validate_committed_share,
  ShareFault}`, `recovery::response::extract_share_from_response`,
  `derec_message::{open_channel_message, open_plaintext_message,
  decrypt_inner_message, decode_pairing_payload, fresh_trace_id}`,
  `extensions::advertised_endpoints::reply_to_owned`,
  `protocol_version::{ZERO, at_least_min_supported}`, the extension traits
  `ContactMessageExt`, `DeRecResultExt` and `VerifyShareResponseExt`, and
  `keychain::{FORWARD_JUMP_LIMIT, next_key, derive}`, and
  `utils::{random_u64, verify_timestamps, verify_protocol_version}`. Every
  public item of the crate is documented. They have no FFI or
  WASM export; the SDKs reach each through the primitive or the protocol
  that runs it.

  The publish order gains a step: `derec-proto`, `derec-cryptography`,
  `derec-types`, `derec-primitives`, then `derec-library`. Every crate moves
  to `1.0.0-alpha.3`.

### 1.0.0-alpha.2

This release includes every change in 0.1.0, listed in its own section below.

- **Added: the `derec-types` crate.** *(Rust only; breaking for Rust
  code that imports the store and transport traits through
  `derec_library::protocol::traits`, and for Rust callers of
  `ChannelKey::derive`,
  `Secret::encode` / `Secret::decode`, `KeyRing::as_bytes` /
  `KeyRing::from_bytes` and the `ProtocolVersion` readers)*

  `ChannelId`, `ReplicaId`, `SharedKey`, `ChannelKey` and `WeightedChannel`
  move to a new crate, `derec-types`, with no cryptographic dependencies, so
  a crate that only names a channel or holds a key, such as a store or
  transport plugin, does not build the cryptography stack.
  `derec_library::types` re-exports all five, so existing imports keep
  working. The `serde` feature of `derec-library` turns on the one of
  `derec-types`.

  The store and transport interfaces move with them, so a store or transport
  plugin can depend on `derec-types` alone. `derec_types::traits` holds
  `DeRecChannelStore`, `DeRecShareStore`, `DeRecSecretStore`,
  `DeRecUserSecretStore`, `DeRecStateStore` and `DeRecTransport` with their
  future aliases (`ChannelStoreFuture`, `ShareStoreFuture`,
  `SecretStoreFuture`, `StateStoreFuture`, `TransportFuture`).
  `derec-library` re-exports them at `derec_library::protocol`, so an
  application that implements its own stores or transport still depends on
  `derec-library` alone; the duplicate module
  `derec_library::protocol::traits` is removed. `derec_types::models` holds
  every type their signatures
  name: the identifiers and keys above, the channel records and filters
  (`ChannelRecord`, `HelperChannel`, `ReplicaMember`, `ChannelStatus`,
  `ReplicaRole`, `ChannelQuery`, `ChannelFilter`, `CHANNEL_RECORD_SCHEMA_VERSION`),
  the secret store values (`SecretKind`, `SecretValue`, `MissingPolicy`,
  `PairingKeyMaterial`, `KeyRing`), `Share`, the orchestrator state
  (`StateItem`, `StateKey`, `StateKind`, `SharingRoundState`,
  `CollectedShare`, and with `serde` `StateItemRecord` / `StateKeyRecord`),
  the recoverable secret's data model (`Secret`, `HelperInfo`, `UserSecret`,
  `ReplicaInfo`, `Replicas`, `UserSecrets`) and the store errors
  (`ChannelStoreError`, `ShareStoreError`, `SecretStoreError`,
  `StateStoreError`, `Refusal`). The identifiers and keys that were at the
  crate root are now under `derec_types::models`. `derec-library`
  re-exports every one of these types at its old path
  (`derec_library::protocol`, `derec_library::protocol::types`,
  `derec_library::protocol::types::secret`,
  `derec_library::protocol::types::state_record`,
  `derec_library::protocol::error`), so existing imports of them keep
  working, and every persisted format (channel record schema 4, state
  records, key ring bytes, the recoverable secret) is unchanged.

  Code that imported a trait through `derec_library::protocol::traits`
  imports it from `derec_library::protocol`; a store or transport plugin,
  which depends on `derec-types` alone, imports it from
  `derec_types::traits`:

  ```rust
  // before
  use derec_library::protocol::traits::{ChannelStoreFuture, DeRecChannelStore};
  // after, in an application
  use derec_library::protocol::{ChannelStoreFuture, DeRecChannelStore};
  // after, in a plugin
  use derec_types::traits::{ChannelStoreFuture, DeRecChannelStore};
  ```

  `HelperInfo::effective_weight` is now public: the weight a roster entry
  stands for, reading the `0` of a writer that predates the field as `1`. A
  store or plugin that counts subshares from a recovered roster uses it to
  count them the way the protocol does.

  **Deprecated: `derec_library::protocol::types::state_record`, removed at
  1.0.0.** The module only repeats `StateItemRecord`, `StateKeyRecord` and
  `ReplicaDiscoveryReport`. Importing through it warns; change the import to
  `derec_types::models` (add `derec-types` with its `serde` feature, at the
  same version as `derec-library`), or to `derec_library::protocol::types`
  to keep a single dependency:

  ```rust
  // before
  use derec_library::protocol::types::state_record::StateItemRecord;
  // after
  use derec_types::models::StateItemRecord;
  ```

  `DeRecTransport::send` now fails with `derec_types::models::TransportError`
  instead of the library's `Error`: `TransportError::SendFailed` when the
  message reached none of the peer's endpoints, or
  `TransportError::Backend(cause)` to carry why. The library reports both as
  `Error::TransportSendFailed`, as before, except that a library `Error`
  carried in `Backend` is reported as itself, so no SDK error changes.
  `TransportError` is re-exported as `derec_library::protocol::TransportError`.

  The recoverable encoding of a `Secret` stays in `derec-library` as two
  functions, `encode_secret(&secret)` and `decode_secret(bytes)`, in
  `derec_library::protocol::types::secret` and re-exported at
  `derec_library::protocol`. `Secret` no longer has an `encode` or `decode`
  of its own: the only ones left are `prost::Message`'s, which read and write
  the protobuf form, not the recoverable bytes.

  `KeyRing` is now the ring's data and its byte encoding. `as_bytes` and
  `from_bytes` fail with `derec_types::models::KeyRingError`, whose messages
  read exactly as the `Error::Invariant` and `Error::InvalidInput` they
  convert into with `?`. The ring's parts are readable with `key`, `pins`
  and `old_keys`, and a ring can be built from them with `from_parts`, which
  applies the decoding rules except the `u16` count limit, which `as_bytes`
  enforces.

  `ProtocolVersion` moves too: the struct, its order, its `"<major>.<minor>"`
  `Display` and `FromStr` are `derec_types::models::ProtocolVersion`, still
  re-exported as `derec_library::protocol_version::ProtocolVersion`. Parsing
  fails with `derec_types::models::ParseProtocolVersionError`, which `?`
  turns into the same `Error::InvalidInput` as before. The policy stays in
  `derec_library::protocol_version`: `CURRENT`, `MIN_SUPPORTED`,
  `DEPRECATED_BELOW`, and the readers `current()`, `min_supported()`,
  `deprecated_below()` and `accepts(major)`, now free functions instead of
  associated functions of `ProtocolVersion`. The SDKs are unchanged.

  `CHANNEL_RECORD_SCHEMA_VERSION` now lives in `derec-types` and is no longer
  in the C header (`derec_ffi.h`); the SDK bridges carry their own
  `ChannelRecordSchemaVersion`. The header also drops the opaque
  `typedef struct ProtocolVersion`, which no C function took; versions cross
  the C ABI as `DeRecProtocolVersion`, unchanged.

  `ChannelKey` is now plain data: `new`, `epoch`, `key`, and the new
  `into_key`. Moving a key along its chain is the `ChannelKeyDerive` trait in
  `derec_library::protocol`, implemented for `ChannelKey` with the same
  `derive` and `MAX_DERIVE_STEPS`.

  `ReplicaId::try_from(0)` now fails with `derec_types::models::InvalidReplicaId`
  instead of `Error::InvalidInput`. `?` into the library's `Error` still
  gives `Error::InvalidInput` with the same message, so no SDK error changes.

  `ChannelId` and `ReplicaId` now have their decimal text form as
  `Display` and `FromStr`, the form they take in SDK JSON,
  `communication_info` and stored records: `id.to_string()` writes it and
  `text.parse::<ChannelId>()` reads it back. Parsing a `ReplicaId` refuses
  `0` too, with `derec_types::models::ParseReplicaIdError`.

  Migration: add `use derec_library::protocol::ChannelKeyDerive;` where a
  `ChannelKey` is derived. Code matching `ReplicaId::try_from`'s error as
  `Error::InvalidInput` either converts it into the library's `Error` with
  `?` first or matches `InvalidReplicaId`. Code importing the identifiers or
  keys from `derec_types` directly imports them from `derec_types::models`.
  A transport returns `Err(TransportError::SendFailed)` where it returned
  `Err(Error::TransportSendFailed)`, and wraps any other error it returned in
  `TransportError::Backend(Box::new(error))`, which keeps a library `Error`
  unchanged. `secret.encode()` becomes `encode_secret(&secret)` and
  `Secret::decode(bytes)` becomes `decode_secret(bytes)`, both from
  `derec_library::protocol`; a `Secret::decode` left in place with
  `prost::Message` in scope still compiles and reads the bytes as protobuf.
  `ProtocolVersion::current()`, `ProtocolVersion::min_supported()`,
  `ProtocolVersion::deprecated_below()` and `ProtocolVersion::accepts(major)`
  become `protocol_version::current()`, `protocol_version::min_supported()`,
  `protocol_version::deprecated_below()` and `protocol_version::accepts(major)`
  (`use derec_library::protocol_version;`). Code matching the error of
  `str::parse::<ProtocolVersion>()` as `Error::InvalidInput` converts it with
  `?` first or matches `ParseProtocolVersionError`. Code matching the error
  of `KeyRing::as_bytes` or
  `KeyRing::from_bytes` as the library's `Error` converts it with `?` first or
  matches `KeyRingError`.

- **Changed: the unpair primitives name the channel to unpair in every
  SDK.** *(breaking; every SDK's primitives)*

  The Rust primitives `unpairing::request::produce` and
  `unpairing::response::produce` take the channel the unpair names, which is
  the envelope's channel for an ordinary unpair and a linked channel for a
  [linked unpair](library/README.md). The bindings used to fill it with the
  envelope's channel, so no SDK could send or answer a linked unpair through
  its primitives. Over FFI, `produce_unpair_request_message` and
  `produce_unpair_response_message` take `unpair_channel_id` as their last
  argument, and over WASM `unpairing_request_produce` and
  `unpairing_response_produce` do the same; each SDK's unpair primitives
  take it as a required argument.

  Migration: pass the channel the message travels on for an ordinary unpair,
  and the linked channel for a linked unpair.

- **Changed: the protocol version is 1.0, and 0.x peers stay supported.**
  *(every SDK)*

  `protocol_version::current()`, the version written into every envelope's
  `protocolVersionMajor` / `protocolVersionMinor`, is now `1.0`; 0.0.x wrote
  `0.0` and 0.1.0 `0.1`. A peer is accepted when its major lies between
  `MIN_SUPPORTED` and `CURRENT`, both included: `0` and `1`, so every 0.x
  release (0.0.10, 0.0.11, 0.1.0) keeps working with 1.0, as owner, helper
  or replica-group member. The minor is never a reason to refuse.
  `protocol_version::accepts(major)` answers it.

  - On every channel the library uses the newest protocol both ends
    support: each 1.0 behaviour is used toward a peer only when that peer
    supports it, and for an optional one has enabled it. There is no global
    legacy switch. The entries below list each such behaviour.
  - An authenticated request from a major above `CURRENT` is answered, in a
    response of the requested type, with the new status
    `INCOMPATIBLE_PROTOCOL_VERSION` (`15`), and is not acted on: a channel
    request is reported as `RequestFailed` (answered, or handed over as a
    token, per `auto_respond_on_failure`), and a `PairRequest` or
    `PrePairRequest` as `PairingRefused`.
  - A response from such a peer is not answered and fails `process` with
    the new `Error::IncompatibleProtocolVersion { peer_major, peer_minor }`,
    error code `incompatible_protocol_version` (`18`, FFI
    `DEREC_CODE_INCOMPATIBLE_PROTOCOL_VERSION`).
  - The application floor (`with_min_protocol_version`, from 0.1.0) is the
    opt-in cut-off for older releases within the range.

  Go's `CurrentProtocolVersion`, .NET's `ProtocolVersion.Current()` and
  `protocol_version()` in Node, web and React Native report the new value,
  and every SDK gains the status and the error code.

  Migration: none for the version itself; devices need not upgrade
  together. See the official docs, "Compatibility with older versions".

- **Added: peers advertise their version and key-rotation stance.**
  *(every SDK)*

  Every `PairRequestMessage` and `PairResponseMessage` a device sends, and
  every `UpdateChannelInfo` that carries `communication_info`, now carries
  four reserved `communication_info` entries:

  | Key | Value | A peer that sends none reads as |
  | --- | --- | --- |
  | `derec.min_protocol_version` | `"major.minor"`: the higher of `MIN_SUPPORTED` and the app floor | `0.0` |
  | `derec.protocol_version` | `"major.minor"`: `CURRENT` | `0.0` |
  | `derec.deprecated_below` | `"major.minor"`: `DEPRECATED_BELOW` | nothing deprecated (stored as `0.0`) |
  | `derec.key_rotation` | `"enabled"` or `"disabled"` | `"unsupported"` |

  - The receiver stores them in the peer's `HelperChannel` or
    `ReplicaMember` `communication_info`, with the default for any that is
    missing; every other `derec.*` key a peer sends is dropped, and any
    `derec.*` key an application passes in is stripped, as before. A record
    stored before this release carries none and reads as the defaults. The
    constants are in `protocol::utils::reserved_keys`
    (`DEREC_MIN_PROTOCOL_VERSION_KEY`, `DEREC_PROTOCOL_VERSION_KEY`,
    `DEREC_DEPRECATED_BELOW_KEY`, `DEREC_KEY_ROTATION_KEY`).
  - The entries live only on the stored channel record; pairing events
    carry none of them (see the next entry).
  - The published roster carries exactly these four entries on every
    helper and member row, normalised, and no other `derec.*` key. A
    restored or hydrated record therefore reads the capabilities the
    publisher stored, and a restored owner resumes rotation where they
    allow it.
  - The stored `derec.protocol_version` only rises. Once a message has
    passed every check (decrypted, authenticated, right channel and member)
    and been handled, an envelope version above the stored one raises it,
    even when the handling failed and a request was answered as
    `RequestFailed`; a message refused at the checks, or a response whose
    handling fails `process`, raises nothing. It is raised on the helper's
    record, or on the member's row when a replica message names its author
    (a group-channel message that names none raises nothing). The new
    `DeRecEvent::PeerVersionChanged { channel_id, replica_id, from, to }`
    reports it, ahead of the message's own events. Nothing lowers the
    stored version, so a peer that downgrades is still treated as the
    newer one.
  - `UpdateChannelInfo`: the receiver keeps its stored reserved entries,
    replaces the minimum, deprecation point and rotation stance with those
    the update states readably, and never takes `derec.protocol_version`
    or `derec.replica_id` from an update. The library never sends an update
    on its own: channels paired before the upgrade, or rebuilt by `restore`
    from a roster published before 1.0, read the peer as `0.0` until its
    next message raises the version or it re-advertises with an
    `UpdateChannelInfo` the application starts. Replica group members
    cannot re-advertise this way (`UpdateChannelInfo` reaches helper
    channels only); their version still rises with their messages.
  - A replica group formed before 1.0 stays at its current key epoch on
    all its channels, the group channel and every helper channel, after its
    members upgrade, even with `Preferred` on every device: a member's
    rotation stance comes from its pairing, or from a roster that member
    published (a publish carries only the publisher's own stance), and
    `UpdateChannelInfo` does not apply on the group channel. It stays there
    until every member has published at least once on 1.0, or has been
    removed and paired again; while only the source publishes, it never
    rotates.
  - A device that hydrates a roster takes each row's capabilities from the
    publisher's copy, the version excepted (it only rises), so a stance a
    helper re-advertised to one device can be replaced by the older one in
    another member's next roster.
  - `PendingAction::updated_communication_info()` (Rust) returns what
    accepting an `UpdateChannelInfo` stores: the free-form entries and the
    readable minimum, deprecation point and rotation stance, normalised.
    The SDKs' `updated_communication_info` field on `ActionRequired`
    carries the same map.
  - Version accessors in every SDK: `protocol_version::min_supported()` /
    `MIN_SUPPORTED` (`0.0`), `protocol_version::deprecated_below()` /
    `DEPRECATED_BELOW` (`0.0`),
    `DeRecProtocol::effective_min_protocol_version()`, and `FromStr` /
    `Display` for `"major.minor"`. .NET:
    `ProtocolVersion.MinSupported()`, `DeprecatedBelow()`, `Parse`,
    `CompareTo`, `protocol.EffectiveMinProtocolVersion()`, `ReservedKeys`.
    Go: `derec.MinSupportedProtocolVersion()`,
    `DeprecatedBelowProtocolVersion()`, `ParseProtocolVersion`,
    `CompareProtocolVersions`, `ReservedKeys()`,
    `p.EffectiveMinProtocolVersion()`. Node, web and React Native:
    `minSupportedProtocolVersion()`, `deprecatedBelowProtocolVersion()`,
    `parseProtocolVersion`, `compareProtocolVersions`, `reservedKeys()`,
    `protocol.effectiveMinProtocolVersion()`. FFI:
    `derec_protocol_min_supported_version`, `derec_protocol_deprecated_below`,
    `derec_protocol_version_parse`, `derec_protocol_version_compare`,
    `derec_protocol_effective_min_protocol_version`, `derec_reserved_keys`.
  - `PeerVersionChanged` in every SDK: .NET `PeerVersionChangedEvent`, Go
    `EventTypePeerVersionChanged`, Node, web and React Native
    `{ type: "PeerVersionChanged" }`, with `from` and `to` as
    `"major.minor"`.

  The library computes no compatibility status. An application warns its
  user from these data: a peer below its effective minimum or its
  `DEPRECATED_BELOW`, or its own `CURRENT` below a peer's minimum or
  deprecation point. The library README's "Compatibility warnings" lists
  the checks.

- **Changed: pairing events carry only the peer's free-form entries.**
  *(behaviour change; every SDK)*

  `peer_communication_info` on `PairingCompleted` and on a pairing
  `ActionRequired` (.NET `PeerCommunicationInfo`, Go
  `PeerCommunicationInfo`) carries only the free-form entries the peer
  sent. The four reserved entries it advertised are stored on its channel
  record and appear nowhere else; an application that needs the peer's
  version or rotation stance reads them from its channel store.

- **Changed: `with_key_rotation` takes `KeyRotation`, and both ends must
  rotate.** *(breaking; every SDK)*

  `DeRecProtocolBuilder::with_key_rotation(KeyRotation)` replaces the
  `bool`: `KeyRotation::Off` (default), `Preferred` or `Required`. In a
  config, `key_rotation` is `"off"`, `"preferred"` or `"required"`. .NET
  `WithKeyRotation(KeyRotation.Preferred)`; Go `Config.KeyRotation` is a
  `*protocol.KeyRotation` (`KeyRotationOff`, `KeyRotationPreferred`,
  `KeyRotationRequired`); Node, web and React Native
  `withKeyRotation("preferred")`. Over WASM any other name throws
  `invalid_key_rotation`; over FFI (.NET, Go, React Native) an unknown
  value in the config fails with `ffi_bad_proto` (category `ffi`).

  - `Off` advertises `disabled`, the other two `enabled`. A peer follows
    rotation when it advertised `enabled` and speaks 1.0 or later.
  - A helper channel advances only when this device's setting is not
    `Off`, the helper follows rotation, and every other replica group
    member follows it too; the group channel advances only when every
    other member does. A 0.x device drops the `key_epoch` a published
    secret records, so no channel such a device holds ever rotates. A
    channel whose condition stops holding stays on its current key.
  - `Required` refuses to pair with a peer that does not follow. On the
    request leg the responder answers with the new status
    `INCOMPATIBLE_KEY_ROTATION` (`16`) and reports `PairingRefused` with
    `error_code` `incompatible_key_rotation`; the requester's `process`
    fails with `non_ok_status` (peer status 16) and it keeps its `Pending`
    row until the expired-channel sweep. On the response leg the requester
    fails `process` with the new `PairingError::IncompatibleKeyRotation`
    (code `incompatible_key_rotation`, `50`, FFI
    `DEREC_CODE_INCOMPATIBLE_KEY_ROTATION`) and abandons its side: an owner
    closes the new channel with an ordinary unpair, a helper or replica
    sends nothing.
  - Whatever the setting, a replica below 1.0 is refused at pairing with
    status `16`, on either leg, once this device holds a channel key past
    epoch 0: it would drop the epoch of the key it is sent. The creator
    judges a request again when the application accepts it, since a
    publish in between can move a key: a refusal then answers with the
    same status, reports `PairingRefused` from `accept`, and keeps no
    member.
  - A peer advertising a `derec.min_protocol_version` above this device's
    `CURRENT` is refused the same way, with `INCOMPATIBLE_PROTOCOL_VERSION`.
  - The setting is checked at pairing only, and there is no recovery
    exemption: an owner set to `Required` cannot recover from helpers that
    do not follow rotation.

  Migration: replace `with_key_rotation(true)` with
  `with_key_rotation(KeyRotation::Preferred)` and `false` with `Off`; in a
  config, `true` with `"preferred"` and `false` with `"off"`.

- **Added: `Error::UnsupportedByPeer`; a linked unpair toward a peer below
  1.0 is refused.** *(every SDK)*

  A peer before 1.0 has no field naming the channel to unpair, so a linked
  unpair would make it unpair the channel the request travels on.
  `start(DeRecFlow::Unpair { linked_channel_id: Some(..), .. })` toward a
  helper whose stored version is below 1.0 now fails with
  `Error::UnsupportedByPeer { channel_id, feature: "linked_unpair" }`,
  code `unsupported_by_peer` (`19`, category `invalid_input`, FFI
  `DEREC_CODE_UNSUPPORTED_BY_PEER`), before anything is sent or stored. A
  channel paired before the upgrade reads `0.0`, so it is refused until the
  peer's first 1.0 message raises its stored version. .NET
  `DeRecCode.UnsupportedByPeer`, Go `derec.CodeUnsupportedByPeer`.

- **Changed: removing a 0.0.x replica member sends it an empty copy.**
  *(every SDK)*

  A member before 0.1 flags itself on its removal notice and leaves only on
  a roster that omits it. When the notice went out to such a member and the
  member is confirmed (`Paired`), the device removing it now sends it, after
  the notice, one copy that holds nothing — no secret, shares, group key or
  member — so it tears down. A member still `Pending` never held the vault:
  it is sent the notice alone, and no row or key is kept for it. It
  relies on in-order delivery after the notice; a member holding a newer
  version answers `VERSION_CONFLICT` and stays flagged. A late
  acknowledgement from a member already removed is ignored (`NoOp`) instead
  of failing `process`.

- **Changed: `verify_fingerprint` refuses an expired pending pairing.**
  *(behaviour change under the default settings; every SDK)*

  With expired-channel cleanup enabled (the default), `verify_fingerprint`
  on a `Pending` pairing older than the `expired_channels` window clears it,
  as the sweep would, and fails with `PairingError::Expired`
  (`pairing_expired`), whatever the fingerprint. Before, a confirmation
  between the deadline and the next sweep brought the expired pairing to
  `Paired`. With cleanup disabled nothing changes.

  Migration: pair again when it fails; tests that seed `Pending` records
  with an old `created_at` and then confirm them must use a recent one.

- **Changed: the FFI's text inputs are a pointer and a length.**
  *(breaking for direct C callers; .NET, Go and React Native)*

  `derec_protocol_verify_fingerprint` and `derec_protocol_version_parse`
  read a NUL-terminated C string, so every FFI SDK cut a string at an
  embedded NUL and the core compared or parsed a shorter value: a
  fingerprint with the right prefix and a NUL-joined suffix could confirm a
  channel. Both now take UTF-8 bytes and their length, like every other FFI
  input:

  ```c
  struct DeRecError derec_protocol_verify_fingerprint(
      struct DeRecProtocolHandle *handle, uint64_t channel_id,
      const uint8_t *fingerprint_ptr, size_t fingerprint_len);
  struct DeRecProtocolVersionResult derec_protocol_version_parse(
      const uint8_t *text_ptr, size_t text_len);
  ```

  The core sees the whole string: an embedded NUL makes a fingerprint a
  mismatch (`fingerprint_mismatch`) and a version text `invalid_input`. A
  null pointer with a non-zero length is `DEREC_CODE_FFI_NULL_PTR` and bytes
  that are not UTF-8 `DEREC_CODE_FFI_BAD_UTF8` (a fingerprint's was
  `DEREC_CODE_FFI_BAD_PROTO`); `derec_protocol_reject`'s memo, which also
  gave `DEREC_CODE_FFI_BAD_PROTO` for bytes that are not UTF-8, now gives
  `DEREC_CODE_FFI_BAD_UTF8` too. The .NET, Go and React Native wrappers pass
  the full string; their public signatures are unchanged. Node and web
  already passed the full string. .NET `VerifyFingerprintAsync` throws
  `ArgumentNullException` for a null fingerprint; before, it sent an empty
  fingerprint, which mismatched and revoked a `Pending` pairing.

  Migration: C callers pass the UTF-8 bytes and their length instead of a
  NUL-terminated string.

- **Fixed: .NET `ProtocolVersion.ToString()` writes `"major.minor"`.**
  *(.NET)*

  It wrote `"DeRec 1.0"`, which `ProtocolVersion.Parse` refuses; it now
  writes `"1.0"`, the text `Parse` reads back and the Rust `Display`
  writes.

  Migration: code that relied on the `DeRec ` prefix adds it itself.

- **Changed: React Native refuses a bad argument with a `DeRecError`.**
  *(React Native)*

  The native layer threw a plain `Error` for a wrong argument count, an
  integer outside its C type's range, or a value of the wrong type where a
  string, boolean or byte buffer was expected. It now throws
  `{ category: "ffi", code: "invalid_input", message }`. `createContact`'s
  flags, `start`'s flow kind and `reject`'s status were converted unchecked;
  they are range-checked too. An enum argument (contact mode, status, kind)
  is checked only against the `int32` range and is then judged by the
  library, which refuses an unknown value with `ffi_invalid_enum`, as in
  .NET and Go.

  Node and web do not report these the same way: some of their arguments
  are refused with category `"wasm"` and another code (`decode_error`,
  `invalid_status`). `compareProtocolVersions` with an out-of-range
  component is `invalid_input` in every JavaScript SDK.

  Migration: handle these as a `DeRecError` with code `invalid_input`.

- **Changed: a protocol built without a store or transport is the
  library's `invalid_input`.** *(every SDK)*

  The library reports the missing dependency itself, naming it (`a share
  store is required`), with category `input` and code `invalid_input`, the
  same in every SDK. Before, .NET threw `InvalidOperationException`, Go
  returned a plain error, Node and web threw `wasm` / `builder_missing`, and
  React Native a plain `Error`. .NET, Go and React Native now pass an unset
  store to `derec_protocol_new` as a null callback table, which the FFI
  refuses with this error instead of `DEREC_CODE_FFI_NULL_PTR`. The
  WASM-only code `builder_missing` is gone from the Node and web
  `DeRecErrorCode` unions.

  Migration: match a missing store on `invalid_input` (category `input`)
  instead of `builder_missing`, `InvalidOperationException` or the error
  text.

- **Fixed: Node and web refuse an out-of-range integer argument.**
  *(Node, web)*

  The primitives (`channel_key_derive`, every `*_produce` / `*_extract`
  helper taking an id, epoch, version, threshold or kind) and
  `withMinProtocolVersion` took wasm-bindgen `u32` / `u64` parameters,
  which wrap: `-1` became epoch `4294967295`, `-1n` channel id
  `18446744073709551615`, and `1.5` was truncated to `1`. They now refuse
  such a value with `{ category: "wasm", code: "invalid_input" }`, naming
  the argument. An enum argument (contact mode, kind) is checked against
  the `int32` range and then judged by its own check, as before. The
  TypeScript types are unchanged. In .NET and Go these arguments are
  unsigned types, so a negative value cannot be passed.

  Migration: none for valid input.

- **Policy: compatibility and deprecation.**

  Each release stays compatible with the releases its `MIN_SUPPORTED`
  covers; 0.x stays supported until about 1.5.x. A version on its way out
  is first placed below `DEPRECATED_BELOW`, which peers learn from
  `derec.deprecated_below`, one release before `MIN_SUPPORTED` passes it,
  and API on its way out is marked deprecated one release before removal.
  Every move of `MIN_SUPPORTED` or `DEPRECATED_BELOW` is recorded here. At
  1.0.0 nothing is deprecated.

- **Removed: the unused `result.proto` import in `derecsecret.proto`.**

  protoc warned about it while building the schema bundles. Nothing on the
  wire changes; the published schema and Go's embedded descriptor are
  regenerated. The React Native packaging script also stops printing
  cbindgen's expected warnings (an item behind an undefined `cfg`, a private
  constant skipped), which buried any warning that mattered.

- **Added: switches for what happens after a pairing.** *(every SDK)*

  A completed helper pairing used to start a share round on its own, always.
  Two builder options now decide what the owner does at that moment. Not
  breaking: the defaults keep today's behaviour.

  - `DeRecProtocolBuilder::with_sharing_after_pairing(bool)`, default `true`:
    a completed helper pairing — for a `NoKeys` helper, a confirmed
    fingerprint — starts a share round, as before. Off, the pairing only
    reports `PairingCompleted`, and the application publishes when it decides
    with `start(ProtectSecret)`; several helpers paired in a row then cost
    one round and one version instead of one per pairing.
  - `DeRecProtocolBuilder::with_discovery_after_pairing(bool)`, default
    `false`: the owner sends a Discovery request (`GetSecretIdsVersions`) to
    each newly paired helper (for `NoKeys`, at fingerprint confirmation). A
    helper that answers is confirmed; an empty list with status `Ok` is the
    normal answer from a fresh helper. A request that cannot be sent is
    reported as `DiscoveryFailed` and does not fail `process`, `accept` or
    `verify_fingerprint`.
  - The two are independent: with both on, Discovery and the share round
    both start, and the round does not wait for the Discovery answer. A new
    pairing not yet confirmed through Discovery is not to be trusted; the
    recommended pattern is sharing off, Discovery on, and
    `start(ProtectSecret)` after `SecretsDiscovered` from the new helpers.
  - Helper pairings only. A replica pairing still publishes, and the
    republish after an unpair stays on, with no switch.
  - Config keys `sharing_after_pairing` and `discovery_after_pairing`.
    .NET: `WithSharingAfterPairing` / `WithDiscoveryAfterPairing`. Node, web
    and React Native: `withSharingAfterPairing` /
    `withDiscoveryAfterPairing`. Go: `SharingAfterPairing` /
    `DiscoveryAfterPairing` on `DeRecProtocolConfig`.

- **Changed: timeouts are typed, and `Unpaired` says whether it was
  acknowledged.** *(breaking; every SDK)*

  A peer that did not answer in time used to be reported with the literal
  `"timeout"` in a text field, which an application had to string-match and
  which a helper's own free-text memo could also read. Each event now
  carries a typed `reason`, following `VerifySharesFailed`:

  - `RecoverSecretFailed` gains `reason: RecoverFailureReason`
    (`NoSharedKey`, `DispatchFailed`, `TimedOut`).
  - `ShareRejected` gains `reason: ShareRejectReason` (`Refused`,
    `TimedOut`); `status` and `memo` are the helper's answer only when
    `Refused`.
  - `ReplicaSyncFailed` gains `reason: ReplicaSyncFailureReason`
    (`DispatchFailed`, `TimedOut`), and its display text moves from
    `reason` to `error`.
  - `Unpaired` gains `acknowledged`: `true` when the peer answered `Ok` (or,
    on the responder, when this device did), `false` when no
    acknowledgement was asked for, when it timed out, or when the helper
    refused a restore's teardown. An application no longer tells an
    acknowledged unpair from a timed-out one by whether it came from
    `process` or `tick`.

  On the wire each `reason` is the variant name, as a string, and
  `acknowledged` a boolean; `enums.json` records the three enums.

  Migration: match on `reason` instead of comparing `error` or `memo` with
  `"timeout"`, read `ReplicaSyncFailed`'s text from `error`, and read
  `acknowledged` on `Unpaired` where the source of the event was used.

- **Changed: `restore` tears down its recovery channels whatever their
  helpers answer.** *(every SDK)*

  Under `UnpairAck::Required`, a helper refusing the unpair of a recovery
  channel used to return that channel to `Paired`, leaving a live channel at
  no roster id after the restore. Now the refusal is reported as
  `UnpairRejected` and the channel is dropped anyway, followed by `Unpaired`;
  an acceptance and the acknowledgement timeout end in `Unpaired` as before.
  The recovery channels' pending entries are saved in one state-store write
  and the channels are marked `Unpairing` in one channel-store write; under
  `UnpairAck::NotRequired` they are dropped in one call. Ordinary
  `start(Unpair)` is unchanged.

  - The pending-unpair state row gains `drop_on_rejection` (`true` for a
    restore's recovery channels; absent when `false`, and on older rows,
    which read as `false`). Node, web and React Native carry state rows as
    opaque bytes and need no change. Go's `StateItem` gains
    `DropOnRejection *bool` and .NET's `StateItem` gains
    `bool? DropOnRejection`; a custom store that copies fields must carry it.

- **Changed: `restore` keeps chosen recovery channels and drops the replica
  group.** *(breaking; every SDK)*

  Restore is for an owner that lost access to its other devices. It used to
  write every helper back on the channel named in the recovered roster —
  whose key every lost device still holds — and to rewrite the recovered
  replica group, which left a restored device unable to publish until it
  claimed a lost device's identity.

  - `restore` takes a fourth argument, the recovery channels to keep:
    `KeepRecoveryChannel { roster_channel_id, recovery_channel_id }`. For each
    pair the roster helper's old channel is not written; the recovery channel
    stays `Paired` with its own endpoint and key, takes the roster weight, and
    is not unpaired. Helpers not named restore on their old channel as before.
    An invalid pair is `RestoreError::InvalidKeptChannel` (code
    `invalid_input`), reported before any write.
  - The recovered replica group is never written. Each member is reported as
    `PeerNotRestored { reason: NotRestoredReason::ReplicaGroupDropped }`, and
    the restored device publishes as a lone owner. Devices the owner still
    has join again by pairing.
  - FFI: `derec_protocol_restore` params JSON gains a required
    `keep_recovery_channels` array of `{ roster_channel_id,
    recovery_channel_id }` (decimal strings). WASM: `restore` takes a fourth
    argument of the same shape. .NET, Go, Node, web and React Native gain a
    `KeepRecoveryChannel` type and a fourth `restore` parameter.

  **Migration:** pass an empty list to keep the previous helper behaviour.
  Code that read the restored replica group after `restore` must pair the
  devices again instead.

- **Added: linked unpair.** *(breaking on the wire; every SDK)*

  A restored owner retires its old helper channels from the recovery channel
  that replaces each one. `DeRecFlow::Unpair` gains `linked_channel_id`: the
  request travels on `channel_id` and asks the helper to unpair that older,
  linked channel, keeping `channel_id`. The helper accepts only when the
  older channel is linked to `channel_id` and a share is already stored on
  `channel_id`, and refuses with `FAIL` otherwise, whatever its auto-accept
  settings. Every event of the flow names the older channel, and
  `channel_id` is never set to `Unpairing`. Once the old channel is gone a
  lost device that still holds its key reaches no helper: the helper has no
  key to answer with, so the lost device only sees its rounds time out.

  - Wire: `UnpairRequestMessage.channelId` (field 6) names the channel to
    unpair and `UnpairResponseMessage.channelId` (field 3) echoes it, so the
    owner matches each answer to its own request. Every 1.0 sender sets
    both; a peer before 1.0 has no such field, and `0` means the channel the
    message arrived on, an ordinary unpair.
  - FFI flow params and the WASM `Unpair` flow accept an optional
    `linked_channel_id`; every SDK's `Unpair` params gain `linkedChannelId`.

  **Migration:** none for ordinary unpairs. A peer on an older version sends
  no `channelId`, which a 1.0.0 peer reads as the arrival channel; a linked
  unpair toward such a peer is refused locally with `UnsupportedByPeer`.

- **Added: Discovery names the channel that stores each version.**
  *(breaking on the wire; every SDK)*

  `GetSecretIdsVersionsResponseMessage.VersionList.VersionEntry.channelId`
  (field 3) names the channel the version's share is stored on. Every 1.0
  helper sets it; from a helper before 1.0 it is `0`, unknown, and such an
  entry maps nothing, so leave that helper out of `keep_recovery_channels`.
  A helper answers across every channel linked to the recovery channel, so
  this is how a recovering owner learns which old roster channel each
  recovery channel replaces — the mapping `restore` and the linked unpair
  need. A version stored on several linked channels names the lowest id.
  `SecretsDiscovered` version entries carry it as `channel_id`, and the
  discovery primitives' `VersionEntry` gains it. The FFI secret-list binary
  layout appends `[channel_id: u64 LE]` to every version.

  **Migration:** an application recovering an owner should keep the
  recovery channel for each roster helper Discovery maps, publish once, then
  unpair the old channels with a linked unpair. The library README's "Retire
  the old channels" walks through it.

- **Added: `save_many` on the channel and secret stores.**
  *(breaking; every SDK)*

  `DeRecChannelStore::save_many(secret_id, Vec<ChannelRecord>)` and
  `DeRecSecretStore::save_many(secret_id, Vec<(ChannelId, SecretValue)>)`
  save every entry in one call, with `save`'s semantics per entry; an empty
  list writes nothing. The library uses them when it writes several records
  at once, so a backend can write them in one statement or transaction:
  `restore` now writes every key ring in one secret-store call and every
  channel record in one channel-store call, and a sharing round that moves
  channels to a new epoch stores all the moved key rings in one call.
  `restore` writes the key rings first, so a failure between the two calls
  leaves no channel record behind and the restore can be retried.

  Over FFI `ChannelStoreCallbacks` and `SecretStoreCallbacks` each gain a
  `save_many` slot right after `save`. The channel slot takes a JSON array
  of `[channel_id, replica_id, record]` triples, the secret slot
  `[channel_id, kind, record]` triples: ids as decimal strings, `kind` as
  the number `save` takes, and `record` the JSON text `save` receives as
  its bytes, as a string. In Node, web and React Native they are
  `ChannelStore.saveMany(secretId, records)` with
  `[channelId, replicaId, bytes]` triples and
  `SecretStore.saveMany(secretId, entries)` with `[channelId, kind, value]`
  triples; in .NET
  `IChannelStore.SaveMany(secretId, IReadOnlyList<ChannelRecord>)` and
  `ISecretStore.SaveMany(secretId, IReadOnlyList<(ulong ChannelId, SecretValue Value)>)`;
  in Go `ChannelStore.SaveMany(secretID, []protocol.ChannelRecord)` and
  `SecretStore.SaveMany(secretID, []protocol.SecretValueEntry)`.

  Migration: implement both on every channel and secret store.

- **Added: `save_many` on the share and state stores.**
  *(breaking; every SDK)*

  `DeRecShareStore::save_many(secret_id, Vec<(ChannelId, Share)>)` and
  `DeRecStateStore::save_many(secret_id, Vec<StateItem>)` save every entry
  in one call, with `save`'s semantics per entry, refusals included; an
  empty list writes nothing. A replica device receiving a sync now stores
  every helper's tracking share in one share-store call, and `restore` saves
  the pending unpair entries of all its recovery channels in one state-store
  call. If that call fails, every recovery channel is reported as
  `UnpairFailed` and dropped at once.
  Distributing shares to helpers and sending verification challenges still
  write one row per channel, so a store failure stays isolated to that
  channel.

  Over FFI `ShareStoreCallbacks` and `StateStoreCallbacks` each gain a
  `save_many` slot right after `save`. The share slot takes a JSON array of
  `[channel_id, share]` pairs, the same pairs `load_many` returns, and
  answers with `save`'s return codes; the state slot takes a JSON array of
  the `StateItemRecord`s `save` takes one at a time. In Node, web and React
  Native they are `ShareStore.saveMany(secretId, entries)` with
  `[channelId, share]` pairs and `StateStore.saveMany(secretId, itemsJson)`
  with a JSON array of items; in .NET
  `IShareStore.SaveMany(secretId, IReadOnlyList<(ulong ChannelId, Share Share)>)`
  and `IStateStore.SaveMany(secretId, IReadOnlyList<StateItem>)`; in Go
  `ShareStore.SaveMany(secretID, []protocol.ShareEntry)` and
  `StateStore.SaveMany(secretID, []protocol.StateItem)`.

  Migration: implement both on every share and state store.

- **Changed: `restore` takes the newest version the helpers hold.**
  *(breaking; every SDK)*

  A helper ignores a `StoreShareRequest` for a version older than the newest
  it stores (`IgnoreReason::Superseded`, 0.0.11). A device that restored an
  older kept version committed its snapshot at that version, so its next
  publish was numbered below what the helpers held and reached none of them.
  `restore` now takes `newest_version`, the newest version any helper
  reported in Discovery: the recovered secrets are recorded at it, and the
  next publish is `newest_version + 1`. The keys of the restored channels
  stay pinned to the recovered version, which is what the helpers hold them
  for. A `newest_version` below the recovered version is `InvalidInput`.

  - Rust: `DeRecProtocol::restore(&secret, recovered_version, newest_version)`.
  - FFI: `derec_protocol_restore` params JSON gains a required
    `newest_version` beside `version`.
  - .NET `RestoreAsync(secret, version, newestVersion)`, Go
    `Restore(secret, version, newestVersion)`, Node, web and React Native
    `restore(secret, version, newestVersion)`.

  **Migration:** pass the highest version Discovery reported for the
  `secret_id`; pass the recovered version when that is the newest.

- **Added: shared-key rotation.** *(security; breaking for any custom store
  and for 0.0.x peers)*

  A channel's key used to stay the one pairing established for as long as the
  channel lived. It can now move forward: with rotation on, the owner advances
  each helper channel one epoch in every sharing round that reaches the
  threshold (a round below it advances none), and the replica group channel
  one epoch per publish, so a key taken from a helper later does not open the
  traffic that preceded the oldest key it still holds.

  - **Opt-in.** `DeRecProtocolBuilder::with_key_rotation`
    (`withKeyRotation` / `WithKeyRotation`), or `key_rotation` in a config;
    it takes a `KeyRotation` (see above). Off by default. Off keeps a
    channel on its current key; it never returns to the pairing key.
    Following a rotated peer needs no setting.
  - **The chain.** K(e+1) = HMAC-SHA256(K(e), `"derec channel key v1"` ||
    be32(e+1)), K(0) being the pairing key. `DeRecMessage.sequence` is now the
    epoch of the key the payload is encrypted under (0 at pairing); it was
    unused before. A receiver derives at most 512 steps from a key it holds,
    and a forged epoch changes no state.
  - **Retention follows stored versions.** A party holds its newest key and the
    key of every secret version it still stores, and drops a key when the last
    version under it goes. Any version kept with `keepVersion` therefore
    restores. The published secret records the `key_epoch` of each helper
    channel and of the replica group channel (JSON `key_epoch`, omitted when
    0), and the recovered-secret
    JSON the SDKs pass back carries it. The publishing device keeps an old key
    only for answers still in flight: when a helper fails or times out of a
    round, that round's pin on its channel goes, so a helper that receives
    requests but never answers leaves at most one pin behind. A helper the
    request cannot even be sent to, reported as `ProtectSecretFailed`, keeps
    one pin, and with rotation on one key, per such round until it is
    unpaired: an application that sees `ProtectSecretFailed` for the same
    helper round after round should tell the user the helper is unreachable
    and offer to unpair it, which drops its keys. On the replica group
    channel, a round that closes with a member behind keeps only the oldest
    pin, its own and newer ones. A publish refused before anything is sent
    moves no epoch.
  - **New secret kind: `SecretKind::KeyRing = 3`.** Every `DeRecSecretStore`
    implementation must persist it: the key ring is the authoritative copy,
    and the `SharedKey` row is a mirror written after it. Migration: store the
    `(kind, bytes)` row opaquely, with `bytes` of any length, and do not
    assume 32 bytes or validate the content. Rust implementors store
    `KeyRing::as_bytes`; in .NET (`SecretKind.KeyRing`), Go
    (`SecretKindKeyRing`), Node, web and React Native (kind `3`) the bytes
    arrive already encoded. A table or column that fixed the secret length at
    32 bytes, or limited `kind` to 0 to 2, must be widened. A channel with no
    `KeyRing` row is at epoch 0 under its `SharedKey`. `KeyRing::as_bytes`
    returns a `Result`: a ring with more than 65,535 pins or old keys is an
    `Error::Invariant`, and the protocol refuses to save it, rather than
    writing a truncated count. With the `serde` feature, a deserialized
    `KeyRing` is checked by the same rules as `KeyRing::from_bytes`. A store
    that answers a `KeyRing` query with another kind is an error, not epoch 0.
  - **`VerifyFailureReason::NoSharedKey` is reported** for a channel whose
    shared key or key ring the store answered with a value of another kind;
    Discovery, UpdateChannelInfo and RecoverSecret report their per-channel
    `*Failed` event for it, and ProtectSecret fails with `Error::Invariant`.
  - **New event reason: `IgnoreReason::KeyUnavailable`** (`"KeyUnavailable"`),
    reported as `MessageIgnored` when a message names an epoch whose key the
    device cannot obtain. Every SDK exposes it.
  - **Pending actions.** The token records the epoch it is answered under, and
    accepting or rejecting a token whose epoch's key can no longer be obtained
    fails with `InvalidInput` ("the action can no longer be answered: its
    channel key is no longer held"), and nothing is sent.
  - **Fingerprints** describe the pairing key. They are meaningful while a
    channel is `Pending`; after a rotation a fingerprint differs from the one
    shown at pairing.
  - **Peers before 1.0 are never rotated with.** Each peer advertises its
    stance at pairing, and a channel advances only when both ends rotate
    and every replica group member can follow; see `KeyRotation` above.
  - **Scope of the guarantee.** Every key derives from the one before it, so a
    party holding K(e) can compute every later key; forward secrecy covers
    only epochs older than the oldest key a party still holds. It is claimed
    against the compromise of a helper device, or of a key alone, plus
    recorded transport traffic. A compromised helper plus a recording exposes
    the shares sent to that helper from its oldest held key on; the threshold
    still applies. It is not claimed against the owner device or replica
    devices, which hold the plaintext secret and the keys of the versions they
    store. A key does not heal the chain, and the helper never starts a
    rotation.
  - **Primitives take the key's epoch.** *(breaking for every SDK's
    primitives)* An application driving the protocol through primitives
    could only send at epoch 0. Every channel `produce` now takes the epoch
    along with the key, and stamps it into the envelope's `sequence`:
    - Rust: `produce(.., &ChannelKey, ..)` in place of `&SharedKey`.
      `ChannelKey` is new and public in `derec_library::types`:
      `ChannelKey::new(epoch, key)`, `epoch()`, `key()`.
    - FFI, WASM and every SDK: a new `epoch` argument right after the shared
      key in every `produce_*` call, for discovery, recovery, sharing,
      unpairing and verification requests and responses. Pass `0` for a
      freshly paired channel.
    - `extract` calls are unchanged and take the key alone. Pairing
      primitives are unchanged; pairing envelopes always carry epoch 0.
    - `DeRecMessageBuilder::encrypt` takes `&ChannelKey` and sets `sequence`
      from it. `DeRecMessageBuilder::sequence` is removed: the epoch is set by
      encryption, so key and epoch cannot disagree.

    Two helpers let a primitives caller follow a rotated channel. They have
    the same spelling in every SDK:
    - **`read_sequence`** reads an envelope's epoch without decrypting it.
      Rust `derec_message::read_sequence`; .NET `Envelope.ReadSequence`; Go
      `envelope.ReadSequence`; Node/web/React Native `envelope.read_sequence`;
      C `read_sequence_from_envelope`.
    - **`derive`** returns the key at a later epoch. Rust
      `ChannelKey::derive`; .NET `ChannelKey.Derive`; Go `channelkey.Derive`;
      Node/web/React Native `channel_key.derive`; C `derive_channel_key`.
      It is forward only, and refuses more than 512 epochs in one call
      (`ChannelKey::MAX_DERIVE_STEPS`) as invalid input.

    To receive, read the sequence, then use the key held at that epoch or
    derive it, then call `extract`. Primitives keep no keys: tracking each
    channel's newest epoch, and the keys older versions travelled under, is
    the caller's job.

- **Changed: `SharedKey` is a type that wipes the key on drop.** *(security
  hardening; breaking for Rust only)*

  `SharedKey` was an alias for `[u8; 32]`, so the channel key was `Copy`:
  every move left another copy in memory, none of them was ever wiped, `Debug`
  printed the key, and `==` was not constant-time. It is now a newtype that
  is not `Copy` (an explicit `clone()` makes a copy), zeroes its bytes on
  drop, prints `SharedKey(<redacted>)` and compares in constant time. The
  pairing primitives return it, so the key is wrapped from the moment the
  library derives it.

  With the `serde` feature it serializes exactly as the `[u8; 32]` it wraps:
  keys already persisted through serde read back unchanged. .NET, Go, Node,
  web and React Native are unaffected; the key still crosses the binding
  boundary as 32 bytes.

  Migration (Rust):

  | Before | After |
  | --- | --- |
  | `let key: SharedKey = [7; 32];` | `SharedKey::new([7; 32])` or `[7; 32].into()` |
  | `let key: SharedKey = bytes.try_into()?;` | `SharedKey::try_from(bytes.as_slice())?` |
  | `key.to_vec()`, `&key[..]` | `key.as_bytes().to_vec()`, `key.as_bytes()` |
  | `SecretValue::SharedKey(*key)` | `SecretValue::SharedKey(key.clone())` |

  `derec_message::extract_inner_message` takes `&SharedKey`, as the
  primitives' `extract` calls do. `DeRecMessageBuilder::encrypt` and the
  primitives' `produce` calls take a `&ChannelKey`, which wraps a `SharedKey`
  with its epoch; see shared-key rotation above.

- **Fixed: `scripts/lib/build-env.sh` can be sourced from zsh.** Sourced
  from zsh it failed on `BASH_SOURCE` and silently dropped the repository's
  path remap. Sourced from any interactive shell it also left `set -euo
  pipefail` on in that shell. It now finds its own path under bash or zsh and
  sets no shell options; the packaging scripts set their own.

- **Changed: an `ActionRequired` token carries no shared key.** *(security
  fix; breaking for Rust; every SDK)*

  The token handed to the application to pass back to `accept` or `reject`
  held the channel's shared key in clear for `StoreShare`, `VerifyShare`,
  `Discovery`, `GetShare`, `Unpair` and `UpdateChannelInfo`. An application
  that queued, persisted or logged a token held a copy of the key outside
  its secret store. Now `accept` and `reject` load the key from the secret
  store when they run, as they already did for the pairing secret and for
  `RespondToFailure`.

  - A channel with no stored key can no longer be answered with a key copied
    into the token: `accept` and `reject` return `InvalidInput`, and nothing
    is stored or sent.
  - A token issued by any 0.0.x release is refused: `accept` and `reject`
    fail to decode it, with the same error as any malformed token (`decode_error` in
    Node and web, FFI code 103 `ffi_bad_proto` in .NET, Go and React Native), and
    nothing is sent, so its sender times out as for any unanswered request.
  - .NET, Go, Node, web and React Native pass the token through unchanged:
    no code change.

  **Migration (every SDK):** before upgrading, resolve every pending token
  with `accept` or `reject`, or drop it. A token still held after the upgrade
  cannot be resolved: drop it when its decode fails, and its sender treats
  the request as unanswered. An application that keeps tokens only in memory
  has none left after the restart that upgrades it.

  **Migration (Rust):** code that read `shared_key` from a `PendingAction`
  loads it from the secret store instead:

  ```rust
  // Before
  let PendingAction::GetShare { shared_key, .. } = &action else { return };

  // After
  let Some(SecretValue::SharedKey(shared_key)) = secret_store
      .load(secret_id, action.channel_id(), SecretKind::SharedKey)
      .await?
  else { return };
  ```

- **Changed: `PendingAction` is a struct around an `Action`.** *(breaking for
  Rust only)*

  `PendingAction` was an enum whose every variant repeated `channel_id` and
  `trace_id`. It is now a struct holding those once, read through
  `channel_id()` and `trace_id()`, and the decision itself through
  `action()`: an `Action` that is `Pairing`, `PrePair`, `Request(ChannelRequest)`
  or `RespondToFailure`. `ChannelRequest` holds the six requests on a paired
  channel. Only the library creates a `PendingAction`, so an action is
  resolved exactly as `process` raised it, and keeping it intact until then
  is the application's part. `kind()` is unchanged.

  .NET, Go, Node, web and React Native are unaffected: they hold the action
  as opaque bytes, and the `ActionRequired` fields they read are unchanged.

  **Migration (Rust):** match on `action.action()` instead of on the action
  itself. The arms keep their bodies:

  ```rust
  // Before
  match &action {
      PendingAction::StoreShare { request, .. } => {
          if request.share.len() > limit {
              protocol.reject(action, StatusEnum::SizeLimitExceeded, "too large").await?
          } else {
              protocol.accept(action).await?;
          }
      }
      PendingAction::Unpair { request, .. } => confirm_with_user(&request.memo),
      _ => { protocol.accept(action).await?; }
  }

  // After
  match action.action() {
      Action::Request(ChannelRequest::StoreShare(request)) => {
          if request.share.len() > limit {
              protocol.reject(action, StatusEnum::SizeLimitExceeded, "too large").await?
          } else {
              protocol.accept(action).await?;
          }
      }
      Action::Request(ChannelRequest::Unpair(request)) => confirm_with_user(&request.memo),
      _ => { protocol.accept(action).await?; }
  }
  ```

  | Before | After |
  | --- | --- |
  | `PendingAction::StoreShare { request, .. }` (and `VerifyShare`, `Discovery`, `GetShare`, `Unpair`, `UpdateChannelInfo`) | `Action::Request(ChannelRequest::StoreShare(request))` |
  | `PendingAction::Pairing { request, kind, .. }` | `Action::Pairing { request, kind, .. }` |
  | `PendingAction::PrePair { request, .. }` | `Action::PrePair(request)` |
  | `PendingAction::RespondToFailure { reply, request, .. }` | `Action::RespondToFailure { reply, request }` |
  | the `channel_id` / `trace_id` fields | `action.channel_id()` / `action.trace_id()` |

  Code that only needs the kind matches without destructuring:

  ```rust
  // Before
  matches!(event, DeRecEvent::ActionRequired { action: PendingAction::StoreShare { .. }, .. })

  // After
  matches!(event, DeRecEvent::ActionRequired { action, .. }
      if action.kind() == PendingActionKind::StoreShare)
  ```

  A `PendingAction` can no longer be built by hand: it has no public
  constructor, so the only actions `accept` and `reject` receive are those
  `process` raised.

- **Changed: a pending action is sealed, and an altered one is refused.**
  *(security fix; every SDK)*

  Nothing tied the action `accept` or `reject` received to the one `process`
  raised: a token edited, extended or built from scratch while the
  application held it was acted on as if the peer had sent it — an `Unpair`
  for any paired channel, a `StoreShare` whose `keepVersion` deletes held
  versions, an `UpdateChannelInfo` re-routing a channel. Now every action
  answered under a channel key carries a seal, an HMAC-SHA256 under a key
  derived from that channel's shared key, and `accept` and `reject` check it
  before anything is loaded, stored or sent. An action that was altered,
  built by hand or moved to another channel is refused with `InvalidInput`.
  Nothing is persisted for this: the key is the one the secret store already
  holds.

  - `Pairing` and `PrePair` carry no seal: their request is one anyone
    holding the contact can send anyway, and it is checked against the
    stored contact.
  - `RespondToFailure` is sealed under its reply channel's key. When that
    key cannot be read, `RequestFailed` carries no token, as it already did
    when the reply channel has no key.
  - The seal does not stop an action being resolved twice; resolving each
    once stays the application's part.
  - The token grows by 36 bytes: the 32-byte seal and the 4-byte epoch of
    the channel key the action is answered under, which the seal covers.
    .NET, Go, Node, web and React Native pass it through unchanged: no code
    change.
  - New dependency: `hmac` 0.13 (RustCrypto), on the `sha2` the library
    already uses.

  **Migration:** none beyond the earlier entries. An application that
  rebuilt, merged or rewrote tokens itself must hand back exactly the bytes
  `process` produced.

- **Fixed: an unpair whose teardown fails is finished later, and reported
  once.** *(bug fix; every SDK)*

  A pending unpair's entry was removed before its channel was dropped, and
  the drop ignored a failure to remove the channel's keys. So a teardown
  that failed left the channel record, keys and shares behind for good:
  neither the acknowledgement nor the timeout sweep would see the unpair
  again. A sweep whose entry removal failed reported `Unpaired` twice. Now
  the channel is dropped first, every removal's failure is reported, and the
  entry goes last; `Unpaired` is reported once both are done. A failure
  keeps the entry, so processing the same acknowledgement again (see the
  sharing-round entry below) or the next acknowledgement timeout finishes
  the teardown. A rejected or malformed acknowledgement keeps the entry the
  same way. Timed-out unpairs are dropped together, the keys and the
  records each in one store call.

- **Fixed: `accept` applies this helper's share-size range.** *(bug fix;
  every SDK)* The configured `minShareSize`/`maxShareSize` was enforced by
  `process` only. A `StoreShare` action whose share was altered before
  `accept` was stored whatever its size; it is now answered
  `SIZE_LIMIT_EXCEEDED` and nothing is stored.

- **Changed: removing a helper or a replica member publishes the next
  version.** *(behavior change; every SDK)*

  `start(Unpair)` only tore the channel down, leaving the remaining helpers
  on a split the removed helper still held a share of, and
  `start(UnpairReplica)` only announced the removal, which completed when the
  application next called `start(ProtectSecret)`. Now:

  - When an unpaired helper's channel is dropped and that helper held a share
    this device distributed, the latest snapshot is published to the helpers
    that remain, with the stored weights and threshold. Under
    `UnpairAck::Required` this happens on the helper's answer in `process`, or
    on the acknowledgement timeout in `process` or `tick`; under `NotRequired`,
    in `start(Unpair)` itself. The recovery channels `restore` unpairs never
    held a share and publish nothing.
  - `start(UnpairReplica)` publishes the roster that omits the member, as the
    latest snapshot or an empty payload when there is none. A group with
    nothing published can now complete a removal.

  Migration: drop any `start(ProtectSecret)` the application ran after an
  unpair or a replica removal, or it publishes one version more than needed.
  A publish error (`InvalidWeight`, for one) is now returned by
  `start(Unpair)`, `start(UnpairReplica)` and `process`, with the unpair
  already done; `tick` logs it.

- **Fixed: a publish the library starts on its own no longer runs below the
  threshold.** *(bug fix; every SDK)*

  Pairing or confirming a helper with a snapshot stored ran a round even when
  the helpers' weights stayed below the threshold: it split nothing, sent
  nothing and consumed a version. Those rounds, and the new unpair ones, now
  run only when the helpers meet the threshold or a replica member needs the
  roster. An explicit `start(ProtectSecret)` below the threshold is unchanged.

- **Added: `remove_many` on the channel, secret and state stores.**
  *(breaking; every SDK)*

  `DeRecChannelStore::remove_many` removes every record a list of
  `ChannelQuery` addresses in one call, with
  `remove`'s semantics per entry (a replica query removes that member only)
  and skipping entries that name no record. The library uses it when it
  removes several records at once, so a backend can delete them in one
  statement or transaction. The FFI `ChannelStoreCallbacks` gains a
  `remove_many` slot right after `remove`, taking a JSON array of
  `[channel_id, replica_id]` decimal-string pairs. Spelled `RemoveMany`
  (.NET, Go) and `removeMany(secretId, queries)` (Node, web, React Native).

  `DeRecSecretStore::remove_many(secret_id, &[(ChannelId, SecretKind)])` and
  `DeRecStateStore::remove_many(secret_id, &[StateKey])` do the same for
  secrets and state rows: `remove` per entry, skipping what is not stored.
  Over FFI each gets a `remove_many` slot right after `remove`: the secret
  slot takes a JSON array of `[channel_id, kind]` pairs (decimal-string id,
  numeric kind), the state slot a JSON array of the key records `remove`
  takes. In Node, web and React Native they are
  `SecretStore.removeMany(secretId, entries)` and
  `StateStore.removeMany(secretId, keysJson)`; in .NET
  `ISecretStore.RemoveMany(secretId, IReadOnlyList<(ulong ChannelId, SecretKind Kind)>)`
  and `IStateStore.RemoveMany(secretId, IReadOnlyList<StateKey>)`; in Go
  `SecretStore.RemoveMany(secretID, []protocol.SecretEntry)` and
  `StateStore.RemoveMany(secretID, []protocol.StateKey)`.

  Migration: implement all three on every store.

- **Fixed: the expired-channel sweep leaves nothing behind.** *(bug fix;
  every SDK)*

  Removing an expired `Pending` helper channel now also removes the unpair
  or verification state started on it, which was left to time out on its
  own. The sweep removes the channels' state, keys and pairing material
  before the records, each with one `remove_many` call per store, so a store
  failure partway leaves the record for the next sweep to retry rather than
  a key with nothing pointing at it.

- **Added: `DeRecShareStore::remove_versions_many`.** *(breaking; every SDK)*

  `remove_versions_many(secret_id, &[(ChannelId, Vec<u32>)])` drops, for
  each entry, the shares stored on that channel at those versions in one
  call: `remove_versions` per entry, skipping versions that are not stored.
  The owner uses it to drop the proofs its open sharing rounds gave up,
  failed and pruned alike, in one call per settling pass, where it made one
  call per helper channel per round. Over FFI the `ShareStoreCallbacks`
  gains a `remove_versions_many` slot right after `remove_versions`, taking
  a JSON array of `[channel_id, versions]` pairs (decimal-string id, array
  of version numbers). In .NET it is
  `IShareStore.RemoveVersionsMany(secretId, IReadOnlyList<(ulong ChannelId, uint[] Versions)>)`,
  in Go `ShareStore.RemoveVersionsMany(secretID, []protocol.ShareVersionsEntry)`,
  and in Node, web and React Native `ShareStore.removeVersionsMany(secretId, entries)`
  with `[channelId, versions]` pairs.

  Migration: implement it on every share store.

- **Changed: `DeRecShareStore::load_many` returns each share with its
  channel.** *(breaking; every SDK)*

  It returns `Vec<(ChannelId, Share)>` instead of `Vec<Share>`, so a caller
  loading several channels at once can tell which channel each share came
  from. The owner uses it to read every confirmed helper's tracking share in
  one call when a round completes, where it made one call per helper. Over
  FFI, the `load_many` callback's buffer becomes a JSON array of
  `[channel_id, share]` pairs (`channel_id` a decimal string, `share` the
  object it already returned); in Node, web and React Native `loadMany`
  resolves to `[channelId, share][]`; .NET `IShareStore.LoadMany` returns
  `IEnumerable<(ulong ChannelId, Share Share)>`; Go `ShareStore.LoadMany`
  returns `[]protocol.ShareEntry` (`ChannelID`, `Share`).

  Migration: return the channel each share is stored under alongside it.
  Every store already keys shares by channel.

- **Fixed: `ReplicaDiscovery` asks only `Paired` members.** *(bug fix;
  every SDK)*

  It asked every other member, `Pending` and `Unpairing` ones included, and
  waits for every member it reached with no timeout. A `Pending` member whose
  pairing expired, or a lost device flagged `Unpairing`, never answered, so
  the check never finished and no `ReplicaDiscoveryComplete` was emitted.

- **Fixed: a sharing round acts only on what it has stored.** *(bug fix;
  every SDK)*

  A store failure while settling a round was swallowed, mostly without a
  log, and the round went on as if the write had worked. A round whose save
  failed still dropped its failed helpers' proofs and reported their
  timeouts. A round whose removal failed was reported complete, and could
  be completed or timed out again later. A failed weight read reported
  `threshold_met: false` for a round that may have met it. Now a round
  reports its events and gives up its proofs only once its new state is
  stored. A round that cannot read its helpers' weights is kept as it is and
  completes on a later call. Each failure is logged.

  A state store failure while `process` records a message's answers on the
  open rounds is now returned as a `ProcessError`, carrying the call's
  events. It used to be logged only: the call succeeded, and the round
  later timed out a helper that had confirmed. Processing the same message
  again, within the inbound message timeout, records the answers; that call
  repeats only the message's own events, never a round's. `tick` still logs
  the failure and settles the round on its next call.

- **Removed: the transport adapters.** *(breaking; every SDK)*

  `SendOne`, `SequentialFailover` and `SingleEndpointTransport` (Rust, .NET's
  `ISendOne`, Go) and `SendOne`, `sequentialFailover` and
  `singleEndpointTransport` (Node, web, React Native) are gone. They assumed
  the message is dialed inside `send`, which is not how transports that
  collect messages during `process` and deliver them afterwards work. The
  `send` contract is unchanged: try the endpoints in the peer's order, stop at
  the first success, fail only when none worked.

  Migration: implement `DeRecTransport` (`ITransport`, `Transport`) directly,
  with the loop the adapter ran: dial each endpoint in order, return on the
  first success, and return the last error when every endpoint failed.

### 0.1.0

The protocol version on every message is now authenticated, an application
can stop accepting messages from older releases once it has migrated, a
device joining a replica group can no longer be stranded, and removing a
replica member completes in one call. Releasing the vault and the group key
to a new replica device is now the application's decision.

The wire stays compatible with 0.0.10 and 0.0.11 in both directions:
`compat-tests/` exchanges every message type, pairing included, with the
published crates of both releases. Two things are breaking: the automatic
publish on confirming a replica is gone, and the stored replica-member
record gains a field.

- **Added: the protocol version is authenticated.** *(every SDK)*

  The encrypted payload of every message is now a `DeRecPayload`: the
  `google.protobuf.Any` fields it always had (`type_url`, `value`) plus a
  copy of the envelope's `protocolVersionMajor` and `protocolVersionMinor`.
  The receiver checks the copy against the envelope, as it does the
  timestamp, and a message whose versions differ is reported as
  `MessageIgnored` with the new `IgnoreReason::ProtocolVersionMismatch`;
  the primitives' `extract` functions refuse it. Messages are written at
  protocol version 0.1. Together with the timestamp binding, every envelope
  field is now covered except `sequence` and `traceId`, neither of which
  the protocol reads; `channelId` selects the decryption key.

  An earlier release decodes the payload as `Any` and skips the copy, and a
  payload from an earlier release carries none, which reads as 0.0, the
  version such a release puts on its envelope: both directions stay
  compatible.

- **Added: a minimum protocol version.** *(every SDK)*

  `DeRecProtocolBuilder::with_min_protocol_version` (.NET
  `WithMinProtocolVersion`, Go `MinProtocolVersion`, TypeScript
  `withMinProtocolVersion`; `min_protocol_version` as `{major, minor}` in
  the config JSON), default 0.0. A message naming an older version is
  reported as `MessageIgnored` with the new `IgnoreReason::ProtocolVersionTooOld`
  and nothing in it is decrypted, stored or answered; pairing messages
  included.

  *Migration:* nothing to do while older peers remain. Once every peer runs
  0.1.0 or later, set the minimum to 0.1 to stop accepting messages from
  older releases. A message relabelled to an older version is refused
  either way, since its payload still carries its real version.

- **Removed: `message_id`.** *(breaking; every SDK)*

  Detecting a message delivered more than once is the application's job
  entirely, and the library no longer computes an identifier for it:
  `derec_message::message_id` is gone, with `message_id_from_envelope` (C),
  `envelope_message_id` (WASM), .NET `Envelope.ReadMessageId`, Go
  `envelope.ReadMessageID` and `envelope.message_id` (Node, web, React
  Native). The protocol's flows stay safe to receive twice and report
  conflicting copies.

  *Migration:* keep deduplicating in the application. Key on the envelope's
  encrypted `message` field, which cannot be changed without failing
  decryption and differs for every message; not on a hash of the raw
  envelope, whose `sequence` and `traceId` are not authenticated.
  `encrypted_payload` (below) reads that field.

- **Added: `encrypted_payload`.** *(every SDK)*

  Reads an envelope's encrypted `message` field, without the channel key,
  so an application can key duplicate detection on it without decoding the
  envelope itself: `derec_message::encrypted_payload` (Rust),
  `encrypted_payload_from_envelope` (C), `envelope_encrypted_payload`
  (WASM), .NET `Envelope.EncryptedPayload`, Go `envelope.EncryptedPayload`
  and `envelope.encrypted_payload` (Node, web, React Native). It returns the
  bytes as they arrived; how to key on them, and for how long, is the
  application's choice.

- **Changed: confirming a replica device publishes nothing.**
  *(breaking; every SDK)*

  `verify_fingerprint` on the source used to publish as soon as it confirmed
  a replica destination, sending the vault and the group key to a device
  whose user may not have confirmed yet. It now only records the
  confirmation. The confirmation of a helper paired with `NoKeys` still
  publishes as before.

  *Migration:* once the owner knows both devices confirmed, call
  `start(ProtectSecret)` with the current secrets (an empty `ProtectSecret`
  is enough when there is nothing to share yet). That call is the decision
  to release the vault and the group key to the new device.

- **Fixed: a device joining a replica group could be stranded.**
  *(bug fix; every SDK)*

  A copy that reached a joiner before its user confirmed was ignored, and
  the source had already moved the joiner to the group channel and dropped
  the pairing key, so nothing could reach it again. Now the source keeps
  the joiner on its pairing channel, and the pairing key, until the joiner
  answers on the group channel; a joiner that confirmed late catches up
  with `ReplicaDiscovery`, whatever the order. The joiner keeps the pairing
  key too, so a copy the source sends again after a lost acknowledgement is
  still read, and drops it once the source reaches it on the group channel.
  Each device always sends on the group channel once it holds the group
  key.

- **Changed: removing a replica member completes in one call, and the
  member receives nothing afterwards.** *(breaking; every SDK)*

  `start(UnpairReplica)` used to flag the member and wait: the application
  had to publish a roster without it, and the device running the removal
  kept sending every new version, secrets included, to the removed member
  until it answered. A lost or stolen device that never answered kept
  receiving new secrets indefinitely. Now:

  - the device running the removal drops the member at once, with any key
    only it used, reports `ReplicaRemoved`, and publishes the roster without
    it in the same call;
  - the removed member drops everything as soon as the notice naming it
    arrives (`SelfRemovedFromGroup`) and is on no distribution list again;
  - every other member flags it when told and drops it when the roster
    arrives (`ReplicaRemoved`), as before;
  - a device removing itself publishes the roster without itself, then drops
    everything; the acknowledgements of that publish reach it after it left
    and `process` fails them with an unknown-channel error, which can be
    disregarded.

  *Migration:* stop publishing after `UnpairReplica`; the call publishes.
  Members flagged as leaving no longer appear on any distribution list, so
  an application that filtered them out of its own reports can drop that.

- **Changed: the stored replica-member record gains `handover_channel`.**
  *(breaking for custom stores; Go, .NET)*

  On the device that joined through a member, the record names the
  pairing channel that member handed the group over on while it is still in
  use (Go `ReplicaMember.HandoverChannel`, .NET `ReplicaMember.HandoverChannel`,
  `handover_channel` in the record JSON, written only when set). The channel
  record schema moves to 4. A store that keeps records as opaque JSON, as
  the Rust and TypeScript SDKs do, needs no change; a Go or .NET store that
  maps record fields must persist this one. A build of 0.0.x refuses a
  record written by this version.

- **Fixed (security): a helper that refused the unpair after a restore
  received two shares.** *(bug fix; every SDK)*

  After `restore`, the device holds two channels to every helper it
  recovered from: the restored one and the recovery channel it collected
  the share on, which `restore` unpairs. Under `UnpairAck::Required` a helper
  that refused that unpair put the recovery channel back to `Paired`, so
  every later `ProtectSecret` sent that helper one share on each channel.
  With threshold 2 it could rebuild the vault alone, and in general
  `⌈t/2⌉` such helpers were enough instead of `t`. Now a refusal drops a
  recovery channel just like an acceptance or the timeout: `UnpairRejected`
  is reported, then `Unpaired`. `start(Unpair)` is unchanged: a refusal
  still returns that channel to `Paired`.

  The pending-unpair state record gains `drop_on_rejection` (Go
  `StateItem.DropOnRejection`, .NET `StateItem.DropOnRejection`, written
  only when `true`). A store that keeps state rows as opaque JSON, as the
  Rust and TypeScript SDKs do, needs no change; a Go or .NET store that maps
  state fields must persist this one, or the fix does not apply. A row
  written by 0.0.x reads as `false`.

- **Fixed: a `ProtectSecret` with no paired peer lost its secrets.**
  *(bug fix; every SDK)*

  With no helper and no replica paired, the call returned without saving
  the snapshot. It now saves it and consumes a version, as documented, so
  the first pairing afterwards publishes it.

- **Docs: messages are encrypted and authenticated, not signed.**
  Several proto comments described signatures. Every message payload is
  AES-256-GCM under the channel key (pairing messages: under the pairing
  handshake's keys); the comments, and the README section on replays,
  reflections and choosing the inbound window, now say so, along with which
  fields of a `DeRecShare` the Merkle commitment covers.

### 0.0.11

A security release. Recovery no longer accepts whichever group of shares
reconstructs first. It waits for an answer from every helper it asked, tries
every group, and when the answers disagree it reports the disagreement to
the application instead of choosing a side. Fewer than the threshold of
helpers can no longer have the owner silently recover a forged secret, and
with it a forged helper list. Pairing gains a lifetime, replica rosters list
only confirmed members, restore keeps the channels on which this device is
a helper, and every SDK gets `message_id` to detect replayed and reflected
messages.

No wire message changes: an owner on this version recovers from helpers on
0.0.10, and helpers need no upgrade. Two things in progress during the
upgrade must be redone: a contact created before it, and a replica pairing
not yet confirmed.

- **Fixed (security): one helper could forge the recovered secret.**
  *(bug fix; every SDK)*

  Recovery took the first group of matching shares that decrypted and needed
  only two subshares, which one weighted helper's share could hold on its
  own. A single helper could send its own complete split of a secret it
  made up, have the owner recover it, and — through the helper list inside
  it — have `restore` replace every real helper with ones it controlled. The
  honest helpers' shares were then reported as corrupted. A group now needs
  shares from at least two helpers, and the secret it reconstructs must fit
  the threshold it declares.

- **Changed: a recovery decides only once every helper has answered.**
  *(breaking; every SDK)*

  `SecretRecovered` used to arrive with the share that first completed a
  group. Now nothing is reconstructed until every helper asked has answered
  — a share, a refusal or a corrupted share — or until
  `get_share_response` has passed since the requests went out. On that
  timeout `tick` reports each silent helper as `RecoverSecretFailed` with
  error `"timeout"` and decides on the shares in hand. The timeout is a new
  field, `Timeouts::get_share_response` (`get_share_response_secs` in the
  config JSON; .NET `Timeouts.GetShareResponse`, Go
  `Timeouts.GetShareResponseSecs`, TypeScript `get_share_response_secs`),
  default 300 seconds. A recovery started with no helper to ask closes at
  once with `RecoveryIncomplete`.

  The `PendingRecovery` state row records the helpers still to answer and
  when the requests went out, as `pending` and `started_at` in the state
  JSON (`StateItem.Pending` and `StartedAt` in .NET and Go; the .NET
  `StateItem.PendingRecovery` factory takes both). A row written by an
  earlier version decodes as none pending, sent at `0`, so the next `tick`
  decides it on the shares it holds. A custom state store that keeps rows as
  opaque JSON needs no change; one that maps fields must carry `pending` and
  `started_at`.

  **Migration:** keep calling `tick` while a recovery is open, at an
  interval shorter than `get_share_response`, or a helper that never answers
  holds the decision until the next `process`. Do not count shares to
  predict when `SecretRecovered` arrives.

- **Added: `RecoveryDisputed`, `RecoveryConflict` and `RecoveryIncomplete`.**
  *(breaking; every SDK)*

  A recovery now ends in exactly one of four events:

  - `SecretRecovered { secret }` — one secret reconstructs, and every
    collected share is part of it;
  - `RecoveryDisputed { version, secret, supported_by, disputed_by }` — one
    secret reconstructs, but other helpers hold valid shares of a different
    split that does not. Either side can be the owner's: colluding helpers
    can forge a complete split, and the honest ones may be too few to
    reconstruct theirs;
  - `RecoveryConflict { version, candidates, disputed_by }` — two or more
    different secrets reconstruct; each candidate carries its `secret` and
    `supported_by`;
  - `RecoveryIncomplete { secret_id, version, shares_received }` — nothing
    reconstructs. The recovery is closed.

  `supported_by` and `disputed_by` name helpers as `RecoveryHelper
  { channel_id, communication_info }`, where `communication_info` is what
  the helper itself configured and advertised when it paired — not the
  `peer_communication_info` passed to `start(Pairing)`.

  **Migration:** handle all four. On `RecoveryDisputed` or
  `RecoveryConflict`, show the owner what each secret holds and which
  helpers stand behind it, and pass the one the owner confirms to `restore`
  exactly as the `secret` of `SecretRecovered`. Never restore either
  automatically. On `RecoveryIncomplete`, start the recovery again once more
  helpers are reachable.

- **Changed: a share that only disagrees is no longer reported as
  corrupted.** *(breaking; every SDK)*

  `CorruptionReason::Inconsistent` is removed. A valid share outside the
  recovered secret was reported as corrupted, with the advice to unpair its
  helper — but when a forged group wins, that share is the honest helper's.
  Such shares now appear in `disputed_by`. `CorruptionReason::Forged`
  (wire `"Forged"`) is added for what an honest split never produces: a
  group that reconstructs under one key but not to a secret, or to one whose
  declared threshold its own shares contradict, or a single share that
  reconstructs alone. `RecoveryShareCorrupted` therefore reports only what
  the shares themselves prove, and unpairing on it stays safe.

  **Migration:** replace any handling of `Inconsistent` with `Forged`. Do
  not unpair helpers named in `disputed_by` without the owner's decision.

- **Removed: `RecoveryShareError`.** *(breaking; every SDK)*

  Nothing emits it any more: a group whose reconstructed bytes do not decode
  is reported as `Forged`, and a recovery that reconstructs nothing ends in
  `RecoveryIncomplete`.

  **Migration:** remove its handler and handle `RecoveryIncomplete`.

- **Fixed (security): restore unpaired the owners this device helps.**
  *(bug fix; every SDK)*

  After a recovery, `restore` unpairs the recovery-mode channels it no
  longer needs. It picked them as every channel the recovered roster does
  not list, whatever the peer's role, so on a device that is also a helper
  for other owners it unpaired those channels too and deleted the shares it
  held for them — at once without a required acknowledgement, on the
  timeout with one, since an owner refuses an unpair from its helper. Those
  owners went on counting the device as a helper holding their share. Only
  channels whose peer is a helper are recovery channels now; a channel whose
  peer is an owner is left untouched, with its key and its share.

- **Fixed: one unfinished replica pairing could stop a device from
  protecting, for good.** *(bug fix; every SDK)*

  A device starting a replica pairing wrote its own row into the replica
  roster at once, pointing at the contact's channel, and a device holds a
  single own row. When that pairing never completed — declined, or one
  message lost — every `ProtectSecret` failed until the expiry sweep, since
  the row pointed at a channel with no key. A later pairing could not claim
  the row, so confirming it failed as well, and once the sweep deleted the
  stale row the device was left in a group with no row of its own, unable to
  protect again. The responder had the same problem with a pairing it
  accepted but whose peer never confirmed. A pairing in flight now leaves
  only its `Pending` placeholder, and a device writes its own row when it
  confirms a replica pairing's fingerprint: the first confirmed pairing
  fixes the group's channel, as before. A roster holding only unconfirmed
  peers is no group, so publishing to helpers is unaffected.

  **Migration:** this device's own row now appears in the channel store only
  after `verify_fingerprint`, not when the handshake completes; code that
  reads the roster in between sees only the peer. A replica pairing in
  progress during the upgrade must be started again.

- **Fixed (security): a contact on a replica group's channel could delete
  the group key.** *(bug fix; every SDK)*

  The creator of a contact chooses its channel identifier, and a replica
  group's identifier travels in the clear on every envelope of the group.
  Scanning a contact that reused it was accepted, since only a non-`Pending`
  helper record on the channel counted as in use. While that pairing was
  pending the device ignored the group's messages, and when it expired the
  sweep deleted every key stored under the channel, the group key with it;
  every later `ProtectSecret` failed and the group had to be re-created.
  `start(Pairing)` now refuses, with `ChannelAlreadyPaired`, a channel that
  holds a key or has a replica member recorded on it, and the expiry sweep
  removes a channel's key only once nothing else is recorded on the channel.

- **Changed (security): detecting replayed and reflected messages is the
  application's job, and every SDK gets the tool for it.** *(new API; every
  SDK)*

  Within the inbound window `process` handles every copy of a message it is
  given, and both ends of a channel encrypt under one key, so a message
  delivered back to its sender decrypts there as the peer's. An application
  could not tell copies apart: `sequence`, `traceId` and the protocol version
  are not authenticated, and an envelope can be re-encoded, so a copy can
  arrive as different bytes. `derec_message::message_id(envelope)` returns
  `{ id, timestamp }`, where `id` is a SHA-256 of the encrypted `message`
  field: the same for every copy of one message, different for every other.
  The contract is documented on `process` and in `derecmessage.proto`: keep
  the `id` of every envelope sent and accepted until
  `max(received or sent at, timestamp) + inbound_message`, keep that record
  across restarts (or hold inbound traffic for one window after starting),
  drop an inbound envelope whose `id` is kept, and reject a contact update
  older than the last one accepted on the channel. The `AutoAcceptPolicy` documentation no
  longer calls accepting `UpdateChannelInfo` safe because only the peer can
  send it.

  Exposed as `message_id_from_envelope` (C), `envelope_message_id` (wasm),
  `envelope.ReadMessageID` (Go), `Envelope.ReadMessageId` (.NET) and
  `envelope.message_id` (Node, web, React Native), next to the trace-id
  helpers.

- **Fixed (security): a delivered-again share request brought back a version
  the helper had dropped.** *(bug fix; every SDK)*

  A helper that had deleted a version under a newer request's `keepVersion`
  stored it again when the older request arrived a second time within the
  inbound window, replayed or held back. A `StoreShareRequest` for a version
  older than the newest one stored on the channel, and not stored itself, is
  now ignored as `MessageIgnored` with the new reason `Superseded`: it raises
  no `ActionRequired` and is not answered. An identical re-send of a version
  still held is acknowledged as before.

  **Migration:** code matching `IgnoreReason` exhaustively must handle
  `Superseded`.

- **Fixed (security): a late accept left a channel only one side held.**
  *(bug fix; new setting; every SDK)*

  A pairing request had no deadline at its creator, while the scanner drops
  its side of a pairing after `expired_channels`. A request accepted after
  that recorded a paired channel the scanner could not open: an owner then
  sent a share to it on every `ProtectSecret`, and a helper kept a channel to
  an owner that no longer knew it. A pairing now has a lifetime,
  `Timeouts::pairing` (default 30 s), and both sides enforce it without
  sending anything. The scanner's `start(Pairing)` refuses a contact older
  than the lifetime with the new `PairingError::Expired` (code
  `pairing_expired`). The creator reports a request on such a contact, or a
  request older than the lifetime, as `MessageIgnored` with
  `IgnoreReason::Expired` before any prompt, and `accept` refuses a request
  that outlived it with `PairingError::Expired`. The remedy is a fresh
  contact. The creator now keeps its contact in every mode, so it measures
  the contact's age on its own clock.

  Exposed as `timeouts.pairing_secs` in the shared config, `Timeouts.Pairing`
  (.NET), `Timeouts.PairingSecs` (Go) and `timeouts.pairing_secs` (Node, web,
  React Native), with the code `CodePairingExpired` (Go) and
  `DeRecCode.PairingExpired` (.NET).

  **Migration:** a scanner's `expired_channels` timeout should be at least
  `pairing` plus the time a response takes to arrive. A contact without a
  timestamp is refused, and a contact created before this version cannot be
  answered: create a new one. An application that carries contacts in its
  own format (a QR payload, a DTO) and rebuilds the `ContactMessage` from it
  must now carry the contact's `timestamp` too: until this version it was
  optional and unused, and a contact rebuilt without it is refused with
  `invalid_contact_message` ("contact carries no timestamp").

- **Fixed (security): a replica version check could hang, and a member could
  miss a removal.** *(bug fix; every SDK)*

  Until its fingerprint is confirmed and the group channel is handed over, a
  member that has just joined talks on its own pairing channel, under that
  channel's key, so for that window the group spans two channels and two
  keys. `start(ReplicaDiscovery)` sealed every question under the key of the
  first member in the roster, and `start(UnpairReplica)` sealed every notice
  under the key of the member being removed, so a member on the other
  channel could not read its message. Each message is now sealed under the
  key of the channel it travels on. A version check also no longer waits
  forever on a member that never answers: once `Timeouts::get_share_response`
  (default 300 s) has elapsed, `tick` or the next `process` concludes it on
  the versions already reported, with `ReplicaDiscoveryComplete`.

- **Fixed: the pairing hashes bound the two public keys only through a
  size check made elsewhere.** *(hardening; Rust)*

  `contact_binding_hash` (the `HashedKeys` commitment) and
  `fingerprint_commitment` concatenate the ML-KEM and ECIES public keys
  without their lengths, so moving bytes from the end of one key to the
  start of the other left the hash unchanged. Only ML-KEM's own size check,
  in a later step, refused such a split. Both functions now refuse keys of
  any size but the protocol's (1568 and 65 bytes) with
  `DerecPairingError::InvalidSize`, and return a `Result`; a `PrePair`
  response whose keys have the wrong sizes is refused with
  `PrePairHashMismatch`. The hashed bytes are unchanged, so pairing with
  0.0.10 devices still works. `InitiatorSecretKeyMaterial::fingerprint_commitment`
  and `ContactMessageExt::hashed_keys` return a `Result` too.

- **Docs: seeds passed to the cryptography primitives must be secret,
  random and fresh.** *(docs; Rust)*

  `vss::share`, `pairing::contact_message` and
  `pairing::pairing_request_message` are deterministic in their `entropy`
  argument, and their examples passed all zeros. With a guessable seed,
  anyone holding one share can test a guess of the secret, and anyone who
  knows a pairing seed holds the pairing keys. The docs now state that the
  seed must be secret, uniformly random and fresh for every call, and every
  example draws it from the operating system's generator. The library's own
  flows always did.

- **Docs: removing a replica member does not protect against a compromised
  device.** *(docs; every SDK)*

  The group key does not change when a member is removed, so removal relies
  on the removed device's library deleting its copy. A device whose storage
  was read keeps the key and can decrypt every later publication it
  obtains, including the one that completes its removal. `UnpairReplica`
  and `ReplicaRemoved` now say so in every SDK.

- **Fixed (hardening): decoding a recovered vault inflated all of it before
  checking it.** *(hardening; every SDK)*

  The vault decoder inflated the whole gzip stream into memory and only then
  parsed the JSON. In recovery the vault comes from shares that nothing
  authenticates, so a forged payload of about 1 MB could make a device
  allocate a gigabyte before being refused, or several gigabytes if it was
  valid JSON. The decoder now parses the JSON while the stream is being
  inflated: a payload that is not JSON is refused after its first bytes, and
  padding around the JSON is not buffered. Errors are unchanged. The format
  is unchanged, and v2 and v3 vaults decode as before.

- **Docs: the vault's compressed length and its decoding cost.** *(docs;
  every SDK)*

  The vault is one gzip stream that mixes the user's secrets and channel
  keys with contact details a helper chooses, and every helper learns its
  compressed length, so a corrupted helper could learn secrets slowly
  through that length. Decoding sets no memory limit: a valid-JSON vault
  receives the memory its largest value claims, up to about 1030 times its
  size, and running out kills a native process. The secret module docs, the
  library README and every SDK README now describe both, with the
  mitigations: keep auto-accept of `UpdateChannelInfo` off, and set
  `parameter_range.max_share_size` to bound decoding.

- **Fixed (security): an unconfirmed replica joiner was published as a
  member.** *(bug fix; every SDK)*

  A joiner whose fingerprint the publishing device had not confirmed was
  still listed in the roster it published, in each new version, in catch-up
  answers and in the vault. Every recipient installs a roster's members as
  `Paired`, so one member's unconfirmed pairing became an accepted
  membership on every other device, and could come back to the publisher
  through a later roster from another member. A roster now lists only
  confirmed members. For the same reason, an unconfirmed member can no
  longer be chosen to succeed a removed source, and a replica version check
  no longer asks it: it drops the question at its pending gate, so the check
  used to wait out `get_share_response` for nothing.

- **Changed: a failed transport send reports the same error in every SDK.**
  *(breaking for code matching the old text; every SDK)*

  When the application's transport delivered a message to none of a peer's
  endpoints, the C ABI bindings (Go, .NET, React Native) reported it as
  `invariant` / `invariant` with "internal invariant violated: transport send
  failed", and Node and web as `input` / `invalid_input` with "invalid input:
  transport.send promise rejected". Neither category was true, and the same
  failure read differently per SDK, including in `ProtectSecretFailed.error`.
  Every binding now reports the new `Error::TransportSendFailed`: category
  `transport` (16) and code `transport_send_failed` (123), with the text
  "transport send failed: the message reached none of the peer's endpoints".
  A Rust `DeRecTransport` should return the same variant when delivery fails.
  Code 122 stays retired. The constants are `DEREC_CATEGORY_TRANSPORT` /
  `DEREC_CODE_TRANSPORT_SEND_FAILED` (C), `CategoryTransport` /
  `CodeTransportSendFailed` (Go), `DeRecCategory.Transport` /
  `DeRecCode.TransportSendFailed` (.NET), and the `"transport"` /
  `"transport_send_failed"` names (TypeScript).

- **Added: SDK errors name the channel they are about.** *(every SDK —
  breaking for the C ABI: `DeRecError` gains two fields)*

  `ChannelAlreadyPaired`, `FingerprintMismatch` and `RoleMismatch` name a
  channel in Rust, and the SDKs dropped it: an app that re-scanned a contact
  for a channel it already holds learned only that some channel was paired,
  since the contact's creator chooses the id. Rust's `Error` gains a
  `channel_id()` method, and every SDK now carries the id on its error: `has_channel_id` /
  `channel_id` on the C `DeRecError`, `ChannelID *uint64` on Go's
  `derec.Error`, `DeRecException.ChannelId` (.NET) and `channel_id` (Node, web,
  React Native). The .NET and TypeScript fields already named the failing
  channel of a `process()` call and keep doing so; Go's `ProcessError.ChannelID`
  is unchanged and its inner `derec.Error` now carries the same id. Every
  result struct that embeds `DeRecError` grows by 16 bytes on 64-bit targets;
  `ffi_layout.json` and the React Native header are regenerated. Every smoke
  suite asserts the id on the re-scan, fingerprint-mismatch and helper-unpair
  refusals.

- **Tests: every SDK smoke suite covers what the Rust suite covers.**
  *(tests; every SDK)*

  The Go, .NET, Node, web and React Native smoke suites now exercise the
  behaviours they were missing against the Rust reference: a replica
  destination verifying the source's helpers, recovery past a corrupted share
  and past a helper without the version, one target failing while a round's
  fan-out continues, the group key handover and a lost handover
  acknowledgement, the roster describing every member, a responder answering
  at an inbound `replyTo`, the NoKeys wrong-nonce and HashedKeys tampered-hash
  refusals, a re-scan of a paired channel, and expired-channel cleanup with a
  pending pairing. Go also gained the auto-accept, unpair,
  `UpdateChannelInfo`, Discovery, replica sync and replica-id flows it lacked.
  The Rust suite in turn now covers what only the SDKs tested: `RequestFailed`
  answered through its token or by `auto_respond_on_failure`, an oversized
  share, `InvalidWeight`, verification verdicts, `ReplicaSecretRefused`, an
  undecodable request, and a republish after restore with the stored weights.
  The per-target failure flow asserts the exact transport error in every
  suite, and the expired-channel cleanup flow no longer depends on pairing
  and sweeping within the same clock second.

### 0.0.10

A body naming a group member is accepted only on that member's own channel,
so a paired helper can no longer act as a replica. A failed fingerprint
comparison revokes the pairing, and no channel key outlives an unconfirmed
pairing. The contact creator now commits to a random nonce before the
responder contributes to the channel key, so a man-in-the-middle can no
longer search offline for a key whose fingerprint matches. A helper keeps at
most two versions of a secret: the one being shared and the one the owner
names in `keepVersion`, which replaces `keepList`.

- **Fixed (security): a paired helper could overwrite an owner's stored
  secret.** *(bug fix; every SDK)*

  Whether a message came from a replica-group member was decided by the
  `replica_id` in its body, which the sender writes, and a member was looked
  up by that id alone, never against the channel the message arrived on. A
  helper could put any `replica_id` in a `GetShareResponse` on its own
  channel and have it hydrated as a catch-up: the owner's snapshot replaced,
  and helpers and keys of the helper's choosing stored as `Paired`, after
  which every `ProtectSecret` sent them a share. The same lookup let a
  helper push a copy of the secret with `StoreShareRequest`, flag a real
  member for eviction with `UnpairRequest`, or answer a replica discovery.
  A message naming a member is now refused unless that member is recorded on
  the channel it arrived on.

- **Fixed (security): a failed fingerprint comparison left a usable
  channel.** *(bug fix; every SDK)*

  A mismatch changed nothing, and the expired-channel sweep removed a
  `Pending` channel's record but not its key, so the channel decrypted the
  peer's messages again once the record was gone. A mismatch now revokes the
  `Pending` pairing — its records, channel key and pairing material are
  deleted — and the sweep removes the channel key with the record. For a
  replica channel the key goes once no member is recorded on it, and this
  device's own `Pending` row goes with it when no peer remains. A channel
  already `Paired` is never touched by a comparison; removing it is an
  unpair.

- **Changed: `verify_fingerprint` reports a mismatch as an error.**
  *(breaking; every SDK)*

  A mismatch fails with `FingerprintMismatch` (code `17`,
  `fingerprint_mismatch`, category `pairing`) — a possible
  man-in-the-middle — instead of returning `false`, and success returns
  nothing: Rust `Result<()>`, .NET `Task`, Go `error`, TypeScript
  `Promise<void>`. The C ABI drops the `out_matched` parameter of
  `derec_protocol_verify_fingerprint`.

  **Migration:** replace a check of the returned boolean with handling of
  the error. After a mismatch the `Pending` pairing no longer exists, so
  retrying the comparison on it fails; the devices must pair again.

- **Fixed (security): a man-in-the-middle could search offline for a
  matching fingerprint.** *(bug fix; wire change; every SDK)*

  The responder chose every random input of the handshake key after it had
  seen the creator's keys, and nothing fixed the creator's side first. On a
  `NoKeys` pairing, where the fingerprint comparison is the only defence, a
  man-in-the-middle could try key contributions locally and send the one
  whose fingerprint matched its other pairing, so its chance grew with the
  computation it spent instead of staying near 10⁻¹⁶ per attempt. The
  creator now draws a random 32-byte fingerprint nonce, publishes
  `SHA-256("DeRec fingerprint commitment v1" ‖ mlkemEncapsulationKey ‖
  eciesPublicKey ‖ nonce)` with its keys, and reveals the nonce in the pair
  response. The channel key is `SHA-256("DeRec channel key v1" ‖ handshakeKey
  ‖ nonce)`, and the fingerprint is computed from it. This applies to every
  contact mode; the fingerprint keeps its 16 digits.

- **Changed: pairing messages carry a fingerprint commitment and nonce.**
  *(breaking; wire change; every SDK)*

  `ContactMessage.fingerprintCommitment` (field 10, `InlineKeys` contacts
  only), `PrePairResponseMessage.fingerprintCommitment` (field 6) and
  `PairResponseMessage.fingerprintNonce` (field 9) are new and required. A
  pair response whose nonce does not open the commitment fails with
  `FingerprintCommitmentMismatch` (code `48`,
  `fingerprint_commitment_mismatch`, category `pairing`); a missing
  commitment or nonce fails as an invalid message. The result of
  `process_pre_pair` / `process_pre_pair_no_keys` gains
  `fingerprint_commitment` (the C ABI's
  `ProcessPrePairResponseMessageResult` gains a trailing
  `fingerprint_commitment` buffer), and `derec_cryptography`'s
  `finish_pairing_responder` takes the commitment and the revealed nonce.
  Stored initiator pairing material gains the nonce, so pairing material
  saved by an earlier version no longer loads.

  **Migration:** both devices must run this version to pair; an older peer
  cannot complete a handshake with a newer one. Pairings in progress during
  the upgrade must be started again. Code that builds the inline-keys
  contact from a PrePair result must also copy `fingerprint_commitment` into
  it. Channels already paired keep working: only the handshake changed.

- **Changed: `keepList` is replaced by a single `keepVersion`.**
  *(breaking; wire change; every SDK)*

  `StoreShareRequestMessage.keepList` (field 5, `repeated uint32`) becomes
  `keepVersion` (field 5, `uint32`): the one version, other than the one
  being shared, the helper keeps. Once the share is stored the helper deletes
  every other version it holds on the channel; `0` keeps no other version, and
  there is no longer a way to keep every version. A `keepVersion` that is not
  below the shared version fails the owner's round before anything is sent
  with `SharingError::InvalidKeepVersion` (code `67`, `invalid_keep_version`,
  category `sharing`), and a helper that receives one refuses it with
  `FORMAT_ERROR`. A request older than the helper's latest version on the
  channel still has its `keepVersion` ignored. The owner's own proofs follow
  the same rule when a helper confirms.

  `DeRecShareStore::keep_list(secret_id, version) -> Option<Vec<u32>>` is
  replaced by `keep_version(secret_id, version) -> u32` (.NET `KeepVersion`,
  Go `KeepVersion`, TypeScript `keepVersion`). The C ABI's
  `ShareStoreCallbacks.keep_list` becomes `keep_version`, which writes its
  answer to an `out_version` pointer, and `produce_store_share_request_message`
  takes one `keep_version` in place of `keep_list_ptr`/`keep_list_len`; the
  `sharing::request::produce` primitive takes a `u32` in every SDK. The
  sharing-round state row stores `keep_version` in place of `keep_list`
  (`StateItem.KeepVersion` in .NET and Go); a row written earlier removes no
  proof when it settles.

  **Migration:** both devices must run this version; an older peer cannot
  decode the new field. Implement `keep_version` to return the newest version
  whose `SharingComplete` reported `threshold_met`, or `0` before any did. An
  application that relied on helpers keeping every version (`None`) must
  expect them to hold at most two from now on.

### 0.0.9

Share commitments use a domain-separated Merkle hash, so one malicious helper
can no longer block a recovery without being identified. Every request on an
authenticated channel is answered exactly once, even when handling it fails.
Verification ends every challenged channel in exactly one verdict event, the
owner keeps proofs only for shares that are confirmed or still in an open
round, one builder call sets every store, and the envelope and inner-message
timestamps are one value, checked on receipt.

- **Fixed (security): a forged share could pass verification.**
  *(bug fix; every SDK)*

  Leaf and internal-node hashes had the same form, the split between a
  share's `x` and `y` was not bound, and a Merkle path of any length was
  accepted. A helper could return the two children of an internal node as a
  share's `(x, y)`, with the shorter path from that node to the root: it
  passed verification, recovery used it, reconstruction failed, and nothing
  named the helper. Leaves are now tagged `0x00` and length-prefix every
  coordinate (exact encoding in the next entry), internal nodes are
  `SHA-256(0x02 ‖ left ‖ right)`, unused leaf slots are leaf
  hashes of random bytes, and a share verifies only with a path of exactly
  the tree depth (7). A forged share now fails verification and is reported
  as an invalid proof.

  **Breaking — shares made before 0.0.9 are no longer readable.** The
  `DeRecShare` wire format changed (see the next entry), so an old share no
  longer decodes: a helper still holding one cannot answer a recovery
  request for that version, and an old share that reaches an owner is
  reported as malformed. After upgrading, an owner must share again
  (publish a new version) so every helper holds a share in the new format,
  before relying on recovery.

- **Fixed (security): a response could go to a `reply_to` the transport
  policy refused.** *(bug fix; every SDK)*

  A request whose `reply_to` failed the local transport policy (for
  example a plaintext endpoint without `unsafe_connection`) was refused,
  but the failure response was then sent to that same refused endpoint.
  Every response now uses only the `reply_to` endpoints the policy allows,
  and falls back to the channel's recorded endpoints when none remain.

- **Changed: every authenticated request is answered exactly once.**
  *(breaking; every SDK)*

  A request that arrives on an authenticated channel now gets exactly one
  response, even when handling it fails. A request counts as answered once
  its response is handed to the transport, and nothing the library does in
  that call sends on it again. That fixes the paths inside one call that
  could answer twice: a replica copy whose cleanup
  failed after the `OK` was sent, a refusal or replica answer whose send
  reported an error after delivering, and an accepted unpair or pairing that
  failed after its response and was then rejected by the application. The
  failure is reported as the new event `RequestFailed { channel_id,
  action_kind, responded, status, memo, error_code, message, action }` (.NET
  `RequestFailedEvent`, Go `EventTypeRequestFailed`, `"RequestFailed"` in
  TypeScript and React Native), and the call's other events, `AutoAccepted`
  included, are kept. `status` and `memo` are always present: the status
  and wire-safe memo sent, or that would have been; `error_code` and
  `message` describe the local error and never go on the wire.

  `auto_respond_on_failure` decides who answers. With it on, the library
  does: a failure with a protocol meaning keeps its status and memo
  (`REJECTED` for a role mismatch, `UNSUPPORTED_TRANSPORT_PROTOCOL`, an
  invalid update, an unknown share version, every refusal), and anything
  else (a store backend error, an internal error) is `FAIL` with the generic
  memo `"request could not be processed"`, so local error text no longer
  reaches the peer. Protocol refusals (`ShareRefused`,
  `ReplicaSecretRefused`, `PairingRefused`) are still answered in both
  modes. With it off (the default), nothing is sent: `responded`
  is `false` and `action` holds the new `PendingAction::RespondToFailure`
  token, of the new kind `PendingActionKind::Failed` (`"Failed"` in the
  SDKs). Pass it to `reject` with the status and memo to send; the event's
  own `status` and `memo` send exactly what the library would have sent
  with the option on. `accept`
  refuses it with `InvalidInput`, and no `AutoAcceptPolicy` covers it. With
  it on, the token is also handed over when no reply target could be
  resolved before any send. Two failures are reported without a token,
  because `reject` could never answer one: a request on a replica group
  channel that names no member and carries no `reply_to`, which has no
  reply target at all, and, with the option off, a replica copy that hands
  this device the group key and fails before `hydrate` stores that key. The
  library never expires a pending action, so a token nobody answers leaves
  its sender to time out. The library is also stateless, so resolving each
  token once is the application's part: rejecting the same token twice, or
  rejecting a copy of an action already accepted, sends a second response.

  A message that decrypts under the channel key but whose body does not
  decode, or that carries a `PairRequest` or `PrePairRequest` on a paired
  channel, is a request too. It is answered with an `ErrorResponseMessage`
  carrying `FORMAT_ERROR` and the memo `"message body could not be
  decoded"` (with `auto_respond_on_failure` off, through its token). A
  message that fails to decrypt, an expired message (older than the
  `inbound_message` window, which is the library's replay bound), a
  response, the pairing handshake and a replica group's removal notice are
  still never answered.

  `accept` now re-checks a persisted action before acting on it. A channel
  that is gone or no longer `Paired` fails the call with `InvalidInput`, and
  nothing is stored or sent; a peer that no longer holds the role the flow
  requires is a failed request with status `REJECTED`. In Rust,
  `PendingAction` is now `Clone`, so an application can keep a copy of an
  action it passes to `accept`.

  **Breaking — `process` and `accept` no longer fail for an answerable
  request.** A store error, a role mismatch, an undecodable body or any
  other failure of a request on an authenticated channel used to be an
  error from `process` (or `accept`); it is now `RequestFailed` in a
  successful result. An application that handled these failures in its
  error path must read them from the events, and, with
  `auto_respond_on_failure` off, pass each token to `reject`, or the sender
  is never answered. An application matching events or `PendingActionKind`
  exhaustively must handle the new values.

  **Behavior change — a responder whose `PairResponse` could not be sent
  completes the pairing.** The responder now reports `PairingCompleted`
  followed by `RequestFailed { action_kind: Pairing, responded: true }` when
  its `PairResponse` send fails, or when dropping the pairing secret after
  it fails, instead of failing `process()` with the channel persisted and no
  events. An application that reacted to that error must read the events
  instead.

  **Breaking (Rust): `From<&Error> for StatusEnum` is removed.** Mapping a
  local error to a wire status is the library's, applied when it answers a
  failed request; an application calling `reject` chooses its status
  itself.

- **Added: `ErrorResponseMessage` carries a timestamp, and a received one is
  an event.** *(breaking wire change; every SDK)*

  `ErrorResponseMessage` gains `google.protobuf.Timestamp timestamp = 2`,
  set to the envelope's timestamp like every other message. Without it,
  every received `ErrorResponse` failed the timestamp check and was ignored
  as `TimestampMismatch`. A received `ErrorResponseMessage` is now reported
  as `ErrorResponseReceived { channel_id, status, memo }` (.NET
  `ErrorResponseReceivedEvent`, Go `EventTypeErrorResponseReceived`,
  `"ErrorResponseReceived"` in TypeScript and React Native) and never
  answered.

  **Breaking — the `derec-proto` struct has a new field.** Rust code that
  builds an `ErrorResponseMessage` literal must set `timestamp` (or use
  `..Default::default()`). An `ErrorResponse` from a 0.0.8 peer carries no
  timestamp and is still ignored as `TimestampMismatch`.

- **Changed: a refused pairing is an event.** *(breaking; every SDK)*

  A `PairRequest` refused under a protocol rule, a parameter range that does
  not overlap this device's (`INCOMPATIBLE_PARAMETER_RANGE`) or a replica id
  already in the group (`REPLICA_ID_CONFLICT`), is still answered with that
  status whatever `auto_accept` or `auto_respond_on_failure` says, and no
  channel is created. The responder's `process` now returns `PairingRefused
  { channel_id, status, memo, error_code, message }` (.NET
  `PairingRefusedEvent`, Go `EventTypePairingRefused`, `"PairingRefused"` in
  TypeScript and React Native). `memo` is what the requester reads, written
  from its side; for a parameter range it names the field, the requester's
  range and the accepted one, as in
  `` `shareSize` range [10, 500] does not overlap the accepted range [1000, 5000] ``.
  `error_code` (`incompatible_parameter_range` or `replica_id_conflict`) and
  `message`, the full local description, carry the reason to the
  responder's application as `RequestFailed` does; neither is sent to the
  requester. Once the refusal is handed to the transport it is reported,
  even when that send or the cleanup of the pairing secret after it fails:
  the failure follows as `RequestFailed` with `action_kind` `Pairing` and
  `responded: true`. The initiator is unchanged: it fails with
  `non_ok_status` when the `PairResponse` arrives, carrying the refusal's
  status and memo. Any other failure of an inbound
  `PairRequest` is still an error, since no channel exists to answer on.

  **Breaking — the responder's refusal is no longer an error.** It used to
  fail `process` with `IncompatibleParameterRange` or `ReplicaIdConflict`;
  handle `PairingRefused` instead. An application matching events
  exhaustively must handle the new event.

- **Changed: a share carries a list of subshares.**
  *(breaking wire and `derec-cryptography` API change; no behavior change)*

  A share is what one helper holds; a subshare is one Shamir `(x, y)` pair,
  `y = f(x)`. A share now carries one or more subshares instead of exactly
  one pair, and the threshold `t` counts subshares.

  This prepares weighted helpers: an owner who trusts one helper more can
  give it more subshares, so it and fewer others can recover, while no single
  helper ever holds enough subshares to recover alone. This format change on
  its own gives every helper exactly one subshare; choosing weights is
  described in "Added: weighted helpers" below.

  - Wire: `DeRecShare.x` and `DeRecShare.y` are replaced by
    `repeated Subshare subshares = 2` (`Subshare { bytes x = 1; bytes y = 2; }`),
    and `secretId` and `version` move to 3 and 4.
  - Merkle leaf: one leaf per share, committing to its subshares in order:
    `SHA-256(0x00 ‖ u64_be(k) ‖ for each subshare: u64_be(len(x)) ‖ x ‖ u64_be(len(y)) ‖ y)`,
    with `k` the number of subshares. Internal nodes are unchanged.
  - `derec-cryptography`: `vss::share(threshold, weights: &[u64], msg, entropy)`
    returns one `VSSShare` per weight; `VSSShare` carries
    `subshares: Vec<Subshare>` in place of `x` and `y`. Every weight must be
    in `1..threshold`. There are at most 128 shares (one Merkle leaf each,
    tree depth 7); the weights' sum and the threshold are not themselves
    capped, so `2 <= threshold <= sum(weights)`. `verify` rejects a share
    with no subshares or a repeated x-coordinate.

- **Added: weighted helpers.** *(feature; every SDK)*

  `DeRecFlow::ProtectSecret` gains `weights`, a map from channel id to the
  number of subshares that helper receives. **Breaking (Rust source):** the
  field is required, so a `DeRecFlow::ProtectSecret { .. }` literal without
  it stops compiling; pass an empty map for every helper at one subshare. The
  map is the full assignment, not a patch: a paired helper not named in it
  gets one subshare, so an empty (or absent) map gives every helper one, as
  before, and resets any weights recorded earlier.

  Weights are sticky. Each round writes the weight it resolved for every
  paired helper to that helper's channel record, before anything is sent.
  Weights change only through `start(ProtectSecret)`; there is no getter or
  setter. The intended flow:
  - Weights are the user's choice. Before `start(ProtectSecret)`, the app
    shows the user each paired helper's current weight, pre-filled from its
    own channel store (the stored `HelperChannel.weight`), and passes the
    user's final choice as the whole map. Reading the stored weights first
    is the normal flow.
  - Every other `start(ProtectSecret)` the app makes, such as a republish
    after editing the secrets or the follow-up after `restore`, must pass
    the stored weights unchanged. A helper left out returns to `1`, which
    silently undoes the user's choice.
  - Only the publishes the library starts on its own (after pairing
    completes, after a fingerprint is confirmed) reuse the stored weights by
    themselves; a newly paired helper starts at `1`.

  - `HelperChannel` gains `weight: u32`, its last field.
    **Breaking (Rust source):** `HelperChannel` has no `Default`, so every
    struct literal must set `weight` (`1` for an ordinary helper) or it stops
    compiling. A record stored
    before this change reads as `1`, and so does a stored `0`, which only a
    writer that predates the field produces (for example a Go struct built
    without `Weight`); the channel record schema stays at version 3. .NET's
    `HelperChannel` and Go's `native.HelperChannel` gain a typed `Weight`,
    passed to and from the core unchanged. Node, web and
    React Native store the record as opaque bytes and need no change. Parsing
    a stored helper record to read `Helper.weight` is safe: it is a small
    integer, and the channel id comes from the store call's argument. What
    the `ChannelStore` warning forbids is re-serialising a parsed record;
    persist the original bytes.
  - The roster carries the weight: `HelperInfo` gains `weight` (protobuf tag
    7) and the v3 secret JSON a `weight` key per helper, omitted when `1`. An
    absent key decodes as `1` and a `0` is malformed. The v3 major does not
    change, and secrets encoded before this change decode unchanged.
    `restore` and replica hydration write each helper's roster weight into
    the `HelperChannel` they create, so a recovered or replica device
    publishes with the same weights. The `SecretRecovered` /
    `ReplicaSecretInstalled` / `ReplicaSecretReceived` events' `secret`
    carries `weight` on every helper, and `restore` reads it back (absent
    means `1`); the .NET, Go and TypeScript `Helper` types gain it.
  - Every resolved weight is checked against the current threshold before
    anything is written or sent, the stored ones included. Lowering
    `with_threshold` to or below a stored weight makes the next publish fail
    with `SharingError::InvalidWeight` and zero messages sent, for explicit
    and library-initiated publishes alike. The pairing-time publish returns
    the error from `process` (as a `ProcessError` carrying the message's
    events) or `accept`; the fingerprint-time publish returns it from
    `verify_fingerprint`, after the channel has been promoted. From
    `accept` the pairing has completed and its response was sent, but
    `PairingCompleted` is not returned; a retried `verify_fingerprint`
    returns `true` and publishes nothing. In every case
    `start(ProtectSecret)` with valid weights publishes.
  - After `restore`, the first `start(ProtectSecret)` passes the stored
    weights unchanged: `restore` wrote each roster `helpers[].weight` into
    the channel records, and a helper left out returns to `1`.

  `with_threshold` (`t`) now counts subshares, not helpers — with no
  weights the two are the same, as before. The split runs when the paired
  helpers' total weight is `>= t`; below that, helpers get nothing and
  replicas still get the secret-only composite, exactly as before.
  `SharingComplete.threshold_met` is `true` when the confirmed helpers'
  combined weight (not their count) is `>= t`; `confirmed_count` and
  `failed_count` keep counting helpers.

  Below `t`, `start(ProtectSecret)` still advances the version and saves the
  snapshot as latest — unchanged behavior, now documented. No helper gets a
  `ProtectSecretStarted` / `ProtectSecretFailed`, and with no replica paired
  either the call returns `Ok` with no events; it is not an error. An app
  can tell this apart from an actual round by summing the weights it is
  about to assign (or the stored weights, for a library-initiated publish)
  against `t` before calling, or by counting the returned helper events
  after calling. Weighted helpers make this more reachable than before: a
  configuration that relies on heavier helpers, e.g. two helpers at weight
  2 against `t = 3` (total weight 4), drops below threshold if a publish
  leaves both out of the weights map, resetting each to weight 1 under the
  full-assignment rule above, for a total of 2 — a restore follow-up
  publish that does not pass the stored weights unchanged is a typical
  case.

  Validation runs in `start`, before anything is sent or a version is
  consumed: every key must be a currently paired helper channel of this
  secret, and every weight must satisfy `1 <= weight < threshold`. An
  invalid entry fails the call as `SharingError::InvalidWeight { channel_id,
  weight }` (FFI/error code 65, `invalid_weight`), run even when the
  weights sum to less than the threshold.

  Recovery cost grows quadratically with the total number of subshares
  (measured in release mode on a laptop: about 0.2 s at 200, 5.5 s at 1,000
  and 87 s at 4,000 subshares per attempt), while splitting stays cheap, so
  nothing at sharing time reveals it. The new builder option
  `with_max_subshares(max)` caps a round's total: a `ProtectSecret` round
  above it — library-initiated publishes included, at their stored weights
  — fails in `start`, before anything is sent or a version is
  consumed, as `SharingError::TooManySubshares { subshares, max }`
  (FFI/error code 66, `too_many_subshares`). Unset means no cap, as before;
  a cap below the threshold fails `build()` with `InvalidInput`. Recovery
  applies no cap, since a recovering device cannot know the one the secret
  was shared under. The `vss::share` / `recover` and `request::split`
  primitives apply none either; callers bound the total themselves. Each SDK
  exposes the option as `WithMaxSubshares(ulong)` in .NET,
  `Config.MaxSubshares` (`*uint64`) in Go and `withMaxSubshares(bigint |
  number)` in Node/web/React Native, and the code as
  `DeRecCode.TooManySubshares` / `derec.CodeTooManySubshares`. The FFI
  `derec_protocol_new` config JSON carries it as `max_subshares`, a
  decimal-string `u64`; absent or `null` means no cap.

  `ProtectSecretStarted` and `ProtectSecretFailed` gain `weight`: the number
  of subshares sent (or meant to be sent) to that channel this round, which
  is also the weight now stored for it: its map entry, `1` for a helper the
  map does not name, or the stored weight on a library-initiated publish.

  The stateless `request::split` primitive takes its channels as
  `&[WeightedChannel]`, where `WeightedChannel = (ChannelId, u32)` pairs each
  channel with its weight; the caller lists every channel, an ordinary
  helper at weight `1`. Every weight must be in `1..threshold`. The FFI
  `protect_secret` export takes the same list as aligned `channels_ptr` /
  `weights_ptr` arrays of `channels_len` entries, and the WASM `split`
  export as an array of `[channelId, weight]` tuples. Each SDK carries the
  same pairing under a `WeightedChannel` type: a `[channelId, weight]`
  tuple in Node/web/React Native, a `WeightedChannel(ChannelId, Weight)`
  record struct in .NET, a `WeightedChannel{ChannelID, Weight}` struct in
  Go. `split`'s `threshold > channel_count` check is now
  `threshold > total subshares`.

  At recovery, the owner now applies its own configured `max_share_size` to
  each received share before decoding it, exactly as a helper already does
  for an inbound `StoreShareRequest`. An oversized share is reported as
  `RecoveryShareCorrupted { reason: Malformed }` and set aside; recovery
  still completes from the shares that fit. No configured limit means no
  cap, as before.

- **Added: the owner records each share's subshare count.**
  *(feature; every SDK)*

  A helper's weight can change between versions, and `HelperChannel.weight`
  only describes the latest round. The owner now records, on each share it
  stores, how many subshares that share carries, so it can tell how many
  subshares each verified helper holds for any version.

  - `Share` gains `subshares: Option<u32>`, its last field. The library sets
    it on every share the owner side saves: the copy it keeps of what it sent
    each helper, and the copies a replica Destination mirrors from its
    Source. It is always `None` on a helper's stored share; a helper has no
    notion of how many subshares it was given.
  - Owner shares stored before this change read back as `None`, meaning the
    count was not recorded. The library never backfills them; recomputing
    one from the stored bytes is the application's choice.
  - `ShareVerified` gains `subshares: Option<u32>`: the count on the owner's
    stored share for that channel and version, so it is the weight of the
    round that published the version, not the helper's current weight, and
    `None` when that share predates the field.
  - **Judging a version's recoverability:** sum `subshares` over the
    `ShareVerified` events for that version and compare the sum with their
    `ShareVerified.threshold` (see *the threshold is recorded*). If either
    value is `None` on any of those events, the result is unknown: a `None`
    count is not `0` or `1`.
  - Store records: the FFI/WASM share record gains `subshares`, omitted when
    there is none; absent or `null` reads as none. Every share store must
    persist it as given and return it unchanged (a nullable column in SQL).
    .NET's `Share` gains `uint? Subshares` (an optional, last positional
    parameter) and `ShareVerifiedEvent` `uint? Subshares`; Go's `Share` gains
    `Subshares *uint32` and `protocol.Event` `Subshares *uint32`; the Node,
    web and React Native `Share` gain `subshares?: number | null` and the
    `ShareVerified` event `subshares?: number`.

  **Breaking (Rust source):** a `Share { .. }` struct literal must set
  `subshares` (`None` when it is not an owner-side share) or it stops
  compiling, and a pattern that lists `ShareVerified`'s fields without `..`
  must name `subshares`.

- **Added: the threshold is recorded.**
  *(feature; every SDK)*

  The threshold `t` a version was split with used to be builder
  configuration only. No store held it and the roster did not carry it, so a
  restored device split its next publish at whatever its own configuration
  said, and an owner verifying an old version had no `t` to compare its
  verified subshares with. `t` is now data, like the helper weights.

  - **The round's `t`:** `DeRecFlow::ProtectSecret` gains
    `threshold: Option<u32>`. A round splits at that value when given,
    otherwise at the stored `UserSecrets::threshold`, otherwise at the
    builder's `with_threshold`, which is now the starting `t` for a secret
    with nothing stored. Apps that never pass `threshold` behave as before
    until something is stored. Publishes the library starts on its own never
    pass one, so they use the stored `t`.
  - **Validation:** the resolved `t` must be at least `2`
    (`SharingError::InvalidThreshold`), above every resolved weight
    (`SharingError::InvalidWeight`) and no greater than a
    `with_max_subshares` cap (`Error::InvalidInput`). Every check runs
    before a version is chosen; a failing round writes and sends nothing.
    The below-threshold rule (no split, the version still advances) and
    `SharingComplete.threshold_met` are judged against the round's own `t`.
  - **Stored `t`:** `UserSecrets` gains `threshold: Option<u32>`. Every
    publish writes the `t` it used on its own snapshot, saved after
    distribution, and no earlier snapshot is rewritten: a round that fails
    before its snapshot is saved leaves the previous `t` in place. A snapshot
    written before this change reads as `None`. The round state (`SharingRoundState`, and
    `StateItemRecord` on the wire) gains `threshold`, absent on rows written
    before this change, which are judged against the builder's `t`.
  - **Roster:** `Secret` gains `threshold: Option<u32>` (prost tag 4). In the
    v3 JSON encoding it is `threshold`, omitted when absent; a value below `2`
    is malformed. The v3 major stays and existing goldens are unchanged; a new
    golden vector holds a roster with a threshold. `SecretRecovered.secret`
    carries it, and every SDK passes it back to `restore`.
  - **Restore and hydration:** `restore` writes the roster's `t` into the
    snapshot, so the publish after a restore keeps it; pass `threshold` on
    `start(ProtectSecret)` to change it. A roster written before this change
    carries none, and the builder's `t` applies. Replica hydration writes the
    roster's `t` the same way, and a roster threshold below `2` is refused.
  - **Per version:** `Share` gains `threshold: Option<u32>`, with the same
    rules as `subshares`: set on owner-side shares only (the round's `t` on
    what the owner sends, the roster's `t` on a replica Destination's
    mirrored copies), `None` on a helper's share and on rows written before
    this change, and never backfilled. `ShareVerified` gains
    `threshold: Option<u32>`, read from the same owner row, so verifying an
    old version reports its own `t`.
  - **Store records and SDKs:** the FFI/WASM share and user-secret records
    gain `threshold`, omitted when there is none; absent or `null` reads as
    none. Every share and user-secret store must persist it as given (a
    nullable column in SQL), and a state store that maps `StateItemRecord`
    fields one by one must add `threshold`. .NET gains `Share.Threshold`,
    `UserSecrets.Threshold`, `StateItem.Threshold`,
    `ProtectSecretParams.Threshold`, `ShareVerifiedEvent.Threshold` and
    `Secret.Threshold`; Go gains the same fields as `*uint32`; Node, web and
    React Native gain `threshold` on `Share`, `UserSecrets`,
    `ProtectSecretParams`, the `ShareVerified` event and the recovered
    `secret`.
  - .NET now reads each helper's `weight` from a recovered secret, so
    `RestoreAsync` hands the roster's weights back instead of resetting every
    helper to 1.

  **Breaking (Rust source):** a `DeRecFlow::ProtectSecret { .. }` struct
  literal must set `threshold` (`None` keeps the stored or builder `t`); a
  `Share { .. }`, `UserSecrets { .. }`, `SharingRoundState { .. }` or
  `Secret { .. }` literal must set `threshold`; and a pattern that lists the
  fields of `ProtectSecret` or `ShareVerified` without `..` must name
  `threshold`.

- **Fixed: `restore` refused an explicit `null` `communication_info`.**
  *(bug fix; Node.js, web, every FFI SDK)*

  The recovered secret's helper and replica-member `communication_info` now
  read an explicit `null` as an empty map, as an absent key already was, so
  it follows the same rule as `transports` and `weight` beside it.

- **Fixed: a helper being unpaired could still receive a share.**
  *(behavior change; every SDK)*

  Under `UnpairAck::Required` (the default) an owner's helper channel kept
  the status `Paired` while the unpair awaited the helper's answer, so a
  `ProtectSecret` started in that window sent the departing helper a share
  and named it in the roster, and the helper then deleted it. The channel is
  now `ChannelStatus::Unpairing` from the moment the request is sent until the
  helper answers or the acknowledgement window elapses. It keeps its key, so
  the answer is read as before, but no flow selects it: not sharing,
  recovery, verification or channel-info updates. A non-`Ok` answer emits
  `UnpairRejected` and returns the channel to `Paired`. `start(Pairing)` on
  an `Unpairing` channel fails with `ChannelAlreadyPaired`, as on a `Paired`
  one. A channel still `Pending` is left as it is. `Unpairing` was already
  in every SDK's `ChannelStatus` for replica members; a channel store or UI
  that lists helper channels can now see it on a helper row too.

- **Changed: `restore` unpairs its recovery channels like any other
  unpair.** *(behavior change; every SDK)*

  `restore` forced `UnpairAck::NotRequired` on its recovery channels and
  dropped them as the requests went out, so each recovery helper's answer
  arrived on a channel that no longer existed and `process` failed with
  "unknown channel_id". It now follows the configured `unpair_ack`, through
  the same path as `start(Unpair)`. It returns an `UnpairStarted` per
  recovery channel; under the default `UnpairAck::Required` each channel is
  `Unpairing`, and its `Unpaired` arrives later, from `process` on the
  helper's answer or from the timeout sweep, instead of in `restore`'s
  return value. The publish that follows `restore` still reaches only the
  restored helpers. A request that cannot be sent is handled as before:
  `UnpairFailed`, then `Unpaired`, in `restore`'s events. With
  `UnpairAck::NotRequired` configured, `restore` behaves as it did.

- **Fixed (Go): `Restore` refused a helper built without a `Weight`.**
  *(bug fix; Go)*

  `protocol.Helper` sent an unset `Weight` as `0`, which restore refuses.
  It now leaves a zero `Weight` out, so restore reads it as `1`, as it does
  an omitted weight from every other SDK. A roster passed back from
  `SecretRecovered` is unaffected: it always carries its weights.

- **Changed: `build()` validates the configured parameter range.**
  *(behavior change; every SDK)*

  A value of `0` in a `ParameterRange` field means "no bound". For each of
  `shareSize`, `timeBetweenVerifications`, `timeBetweenShareUpdates`,
  `unresponsiveDeletionTimeout` and `unresponsiveDeactivationTimeout`, `min`
  and `max` must be `>= 0`, and `min <= max` unless `max` is `0` (no upper
  bound). A range that breaks either rule now fails `build()` with an
  `InvalidInput` error naming the field.

  **Behavior change — some ranges accepted before now fail.** A range with a
  negative value, or with `min` greater than a non-zero `max`, used to build
  and is now rejected; correct the range before upgrading.

- **Changed: pairing treats `0` as no bound and rejects a malformed peer range.**
  *(behavior change; every SDK)*

  The parameter-range overlap check now follows the same convention as
  `build()`: a `max` of `0` means no upper bound, so it overlaps any `min` on
  the other side (a `min` of `0` already meant no lower bound). A peer range
  that is malformed under the `build()` rules (a negative value, or `min`
  greater than a non-zero `max`) now fails pairing as
  `IncompatibleParameterRange` naming the field, with both sides' raw values;
  a responder reports it as `PairingRefused` (see "a refused pairing is an
  event" above).

  **Behavior change — some pairings flip.** A pairing that used to fail now
  succeeds when the only conflict was a `max` of `0`, e.g. a peer advertising
  `maxShareSize = 0` against a local `minShareSize > 0`. A pairing that used to
  pass now fails when the peer's range is malformed.

- **Added: helpers enforce share size, and the share store can refuse a share or a verification.**
  *(feature; every SDK)*

  A helper configured with a parameter range now checks each inbound
  `StoreShareRequest` against its own `minShareSize`/`maxShareSize` (inclusive;
  a `max` of `0` means no upper bound) and answers a share outside it with
  `SIZE_LIMIT_EXCEEDED`, memo `"share size is outside the helper's accepted
  range"`. The check runs before `ActionRequired` and before auto-accept, so
  the user is never asked. No configured range means no check.

  Frequency limits stay with the application, enforced through its share
  store. On a helper channel, `save` (reached only for a new share version; an
  idempotent re-send never calls it) and the new `record_verification` (called
  once per accepted verification challenge, after the challenged share is
  found) may refuse with a `Refusal`. The library answers the owner with the
  mapped status, and the helper's call returns `[NoOp]`:

  | `Refusal` | Status | Memo |
  |---|---|---|
  | `TooFrequent` | `TOO_FREQUENT` | `"refused by the helper: too frequent"` |
  | `SizeLimitExceeded` | `SIZE_LIMIT_EXCEEDED` | `"refused by the helper: size limit exceeded"` |
  | `Rejected` | `REJECTED` | `"refused by the helper"` |

  The owner sees `ShareRejected` or `ShareVerifyRejected` with that status. Any
  other store error is a failed request, reported as `RequestFailed` (see
  "every authenticated request is answered exactly once" above). How each
  SDK refuses:
  - **Rust:** return `Err(ShareStoreError::Refused(Refusal::TooFrequent))`.
  - **.NET:** throw `new ShareStoreRefusedException(ShareStoreRefusal.TooFrequent)`.
  - **Go:** return `&protocol.ShareStoreRefusedError{Refusal: protocol.RefusalTooFrequent}`.
  - **TypeScript (Node.js, web) and React Native:** throw or reject with
    `shareStoreRefusal("too_frequent")` (also `"size_limit_exceeded"`,
    `"rejected"`).
  - **FFI:** `save` and `record_verification` return `3`
    (`SizeLimitExceeded`), `4` (`TooFrequent`) or `10` (`Rejected`) to refuse;
    `0` is success and any other non-zero value a backend failure.

- **Breaking: share stores implement `record_verification`.**
  *(breaking; .NET, Go, TypeScript, React Native, FFI)*

  - **Rust:** `DeRecShareStore::record_verification` has a default body that
    accepts every verification; nothing to change.
  - **.NET:** add `void RecordVerification(ulong secretId, ulong channelId, uint version)`
    to every `IShareStore`.
  - **Go:** add `RecordVerification(secretID, channelID uint64, version uint32) error`
    to every `protocol.ShareStore`.
  - **TypeScript (Node.js, web) and React Native:** add
    `recordVerification(secretId: string, channelId: string, version: number): Promise<void>`
    to every `ShareStore`. In a plain-JS (non-TypeScript) app, nothing enforces
    this at compile time: a `ShareStore` without `recordVerification` makes
    every verification a store failure: with the default
    `auto_respond_on_failure = false`, the helper gets `RequestFailed`, and
    unless it answers the token the owner sees its challenges time out.
  - **FFI:** `ShareStoreCallbacks` gains a `record_verification` slot right
    after `keep_list`; every later field moves. `save`'s return codes `3`,
    `4` and `10` now mean a refusal (`SizeLimitExceeded`/`TooFrequent`/
    `Rejected`) rather than a backend failure; an FFI application that
    returned one of those values for a backend failure must change it.

  An application with no verification limit returns success.

- **Changed: one timestamp per message, checked on receipt.**
  *(behavior change; every SDK)*

  Every channel message now carries one timestamp, its send time, in both the
  outer envelope and the encrypted inner message; replies included. After
  decrypting, the receiver ignores a message whose two timestamps differ, or
  where either or both are absent, as `MessageIgnored` with the new reason
  `TimestampMismatch` (`IgnoreReason::TimestampMismatch` in Rust,
  `IgnoreReason.TimestampMismatch` in .NET, `IgnoreReasonTimestampMismatch`
  in Go, `"TimestampMismatch"` in TypeScript and React Native). Nothing is
  stored and nothing is sent back. `ErrorResponseMessage` carries the
  timestamp too (see its entry above).

  **Breaking — 0.0.8 peers' replies are ignored.** A 0.0.8 peer stamps the
  inner message of its replies separately from the envelope, so a 0.0.9 peer
  ignores them as `TimestampMismatch` and the flow they answer never
  completes. Upgrade both sides together. An application matching
  `IgnoreReason` exhaustively must handle the new value.

- **Fixed: the owner kept proofs of shares its helpers never confirmed.**
  *(bug fix; every SDK)*

  The owner stores a proof of each helper's share (the exact bytes it sent)
  to check that helper's verification answers. When a sharing round settled
  a channel as failed, the helper rejected the share (`ShareRejected`) or the
  round timed out, the proof stayed, so a later verification challenged a
  helper for a share it never held. The owner now deletes that channel's
  proof for the round's version when the round settles it as failed. A
  stored proof is now either confirmed by its helper or part of a round still
  open, and a late `ShareConfirmed` after the round settled is still emitted
  but stores nothing. A replica Destination never sees `SharingComplete`
  and keeps its proofs (next entry).

  **What an application must do:** verify only versions whose round
  completed (`SharingComplete`). A channel with no proof at the requested
  version now reports `VerifySharesFailed` with `NoProof` (next entry).

- **Fixed: the owner kept proofs of versions its helpers had dropped.**
  *(bug fix; every SDK)*

  A helper that stores a version deletes every other version the request's
  `keepList` leaves out, but the owner kept its proofs of those versions.
  Verifying one challenged helpers that no longer held it, and they answered
  `ShareVerifyRejected` (`UNKNOWN_SHARE_VERSION`). Now, when a helper
  confirms a version, the owner deletes its proofs for that channel whose
  versions the `keepList` sent in that round leaves out; the confirmed
  version always stays. Verifying a dropped version reports
  `VerifySharesFailed` with `NoProof` and sends no challenge. A helper that
  rejects the round or never answers keeps its older versions, and the owner
  keeps their proofs. With no keep list (`keep_list` returns `None`) nothing
  is deleted, as before.

  The owner errs towards keeping a proof when the order is uncertain: a
  confirmation removes nothing while the owner holds a newer proof for that
  channel (the helper ignores an older request's `keepList`), and a version
  whose round still waits on that helper keeps its proof. Such a proof goes
  with a later confirmation whose `keepList` leaves it out.

  A replica Destination never sees the helpers' answers, and it keeps every
  proof it receives: it never deletes one on its own, and freeing that
  storage is the application's concern. Verifying there a version that a
  helper refused, or later dropped under the `keepList`, gets
  `ShareVerifyRejected` (`UNKNOWN_SHARE_VERSION`) from that helper, where the
  Source reports `NoProof`. An application may delete such rows from the
  Destination's share store; verifying a version whose rows are gone then
  reports `VerifySharesFailed` with `NoProof`.

  The sharing-round state row carries the round's keep list, as `keep_list`
  in the state JSON (`StateItem.KeepList` in .NET and Go). A row written by
  an earlier version decodes with an empty list, so a round open across the
  upgrade removes no proof when it settles. A custom state store that keeps
  rows as opaque JSON needs no change; one that maps fields must carry
  `keep_list`.

- **Fixed: a helper stored an invalid share and never answered.**
  *(bug fix; every SDK)*

  A helper checked an inbound share's encoding and Merkle proof only after
  storing it and applying its `keepList`. A share that did not decode or did
  not verify was therefore kept, could remove the valid versions the
  `keepList` left out, and made `process` return an error: the owner got no
  `StoreShareResponse` and waited out the round, and the batch's other events
  (`AutoAccepted` included) were lost. The share is now checked before
  `ActionRequired` is raised and again when a `StoreShare` action is
  accepted, before anything is stored or removed. A share that does not
  decode is answered with `FORMAT_ERROR`, one that does not verify against
  its commitment (no subshares, a repeated `x`, or a wrong Merkle path) with
  `VERIFICATION_FAILED`, whatever `auto_respond_on_failure` says, and
  `process` returns normally. The owner sees `ShareRejected` with that status.

  The helper now reports every refusal the library makes on a share with the
  new event `ShareRefused { channel_id, version, status, memo }` (.NET
  `ShareRefusedEvent`, Go `EventTypeShareRefused`, `"ShareRefused"` in
  TypeScript and React Native), carrying what the owner was sent. Besides the
  two cases above, that covers a share outside the helper's size range
  (`SIZE_LIMIT_EXCEEDED`) and a different share at an already-stored version
  (`VERSION_CONFLICT`), which used to return `[NoOp]`. A refusal from the
  application's own share store still returns `[NoOp]`. An application
  matching events exhaustively must handle the new event.

- **Fixed: a group member applied part of a malformed copy of the secret and
  never answered.** *(bug fix; every SDK)*

  A member receiving a copy of the secret from another member wrote the
  roster's helper channels and keys before finding that its share map named a
  helper the roster did not list, leaving a partial copy behind, and stored
  the share map's entries without checking them. A copy that did not decode,
  or whose version or group key disagreed with the request, made `process`
  return an error: the publisher got an answer only with
  `auto_respond_on_failure` on, and the batch's events were lost. The whole
  copy is now checked before anything is written, each share map entry by the
  rule set a helper applies to a share. A copy that does not decode or is not
  self-consistent is answered with `FORMAT_ERROR`, one carrying a share that
  does not verify with `VERIFICATION_FAILED`, whatever
  `auto_respond_on_failure` says, and `process` returns normally. The
  publisher sees `ReplicaSyncRejected` with that status; a member refusing
  its admission handover answers on the group channel, under the group key
  the handover carried, since the admitter no longer holds the pairing key. A
  copy served by a catch-up is checked the same way; when refused, nothing is
  written, nothing is answered, and `process` returns normally.

  The receiving member reports the refusal with the new event
  `ReplicaSecretRefused { channel_id, from_replica_id, secret_id, version, status, memo }`
  (.NET `ReplicaSecretRefusedEvent`, Go `EventTypeReplicaSecretRefused`,
  `"ReplicaSecretRefused"` in TypeScript and React Native), carrying what the
  publisher was sent. An application matching events exhaustively must handle
  the new event.

- **Changed: every verification challenge ends in exactly one verdict event.**
  *(breaking; every SDK)*

  Each challenged channel now ends with exactly one of:

  | Event | Meaning |
  |---|---|
  | `ShareVerified { channel_id, version, subshares, threshold }` | The helper proved it holds the exact share. `subshares` is described under *the owner records each share's subshare count*, `threshold` under *the threshold is recorded*. |
  | `ShareVerifyInvalid { channel_id, version }` | **New.** The helper's proof does not match the share this device stored. |
  | `ShareVerifyRejected { channel_id, version, status, memo }` | The helper refused the challenge with a non-OK status. |
  | `VerifySharesFailed { channel_id, version, reason, error }` | No verdict could be reached on this device. |

  `VerifySharesFailed` gains `reason`, one of `"NoSharedKey"` (the channel
  has no shared key), `"NoProof"` (this device holds no proof of that
  channel's share at that version) or `"DispatchFailed"` (the challenge could
  not be sent, or the proof could not be loaded). Starting verification on a
  channel with no proof sends nothing and emits `VerifySharesFailed` with
  `NoProof` immediately; so does a response that arrives after the proof was
  removed. A non-OK response is `ShareVerifyRejected` whether or not a proof
  is held. A late response to an earlier challenge that a newer one replaced
  is ignored as `MessageIgnored` with the new reason `StaleResponse`, and the
  current challenge stays open, so its own answer still completes it. A
  response missing its `result` is still an error.

  **Breaking — a stale response used to be an error.** A response that did
  not bind to the outstanding challenge used to return `ProtocolViolation`
  (code 7) and consume the challenge; it is now `MessageIgnored { reason:
  StaleResponse }` and the challenge is kept.

  **Breaking — an invalid proof is an event, not an error.** `process()`
  used to fail on a proof that did not match; it now returns
  `ShareVerifyInvalid`. Treat it as a sign of a damaged or dishonest helper,
  where the old error handler did.

  **Breaking — `VerifySharesFailed.reason`.** The new field is
  `VerifyFailureReason` in Rust, a `VerifyFailureReason` string constant on
  `VerifySharesFailedEvent.Reason` in .NET, a `VerifyFailureReason*`
  constant on `Event.Reason` in Go, and the `VerifyFailureReason` union in
  TypeScript and React Native. A Rust application that destructures
  `VerifySharesFailed` must add `reason` or `..`, and an application
  matching `IgnoreReason` exhaustively must handle `StaleResponse`.

- **Added: one builder call sets every store.** *(feature; every SDK)*

  The five stores `build()` requires can be set in one call. Each individual
  store setter remains, and may be called again: the last call for a store
  wins, including one made after the bundle.
  - **Rust:** `with_stores(DeRecStores { channels, shares, secrets,
    user_secrets, state })`.
  - **.NET:** `WithStores(new DeRecStores(channelStore, shareStore,
    secretStore, userSecretStore, stateStore))`.
  - **TypeScript (Node.js, web) and React Native:** `withStores({
    channelStore, shareStore, secretStore, userSecretStore, stateStore })`,
    typed as the new `StoresInit` interface.
  - **Go:** see the next entry.

- **Breaking (Go): `protocol.New` takes a `protocol.Stores`.** *(breaking; Go)*

  `protocol.New(channelStore, shareStore, secretStore, userSecretStore,
  stateStore, transport, cfg)` is now `protocol.New(stores, transport, cfg)`.
  Migrate by bundling the five stores:

  ```go
  p, err := protocol.New(protocol.Stores{
  	Channel:    channelStore,
  	Share:      shareStore,
  	Secret:     secretStore,
  	UserSecret: userSecretStore,
  	State:      stateStore,
  }, transport, cfg)
  ```

- **Docs: the transport callouts say which answer is matched by trace id.**
  *(docs; every SDK)*

  The README transport notes now say that matching a reply by `trace_id`
  applies only to the `200 OK` answer on the same connection; a push carries
  no reply to match. `derecmessage.proto` now states the timestamp check, and
  `VerifyShares` after `restore` is documented as reporting `NoProof` per
  channel, not `InvalidInput`.

- **Added (Go): the gRPC transport service descriptor.** *(Go)*

  `derecpb` now includes `derectransport.pb.go`, generated from the optional
  `DeRecTransport` gRPC service, so the module carries generated code for every
  `.proto` it ships. It exports `File_derectransport_proto` and registers the
  service descriptor; it has no client or server code. A Go application that
  serves the transport over gRPC generates only the stubs
  (`protoc-gen-go-grpc`) with the messages mapped to `derecpb`, and must not
  generate `derectransport.pb.go` into its own package as well.

- **Docs: stale API and format descriptions corrected.** *(docs; every SDK)*
  - **Recoverable secret format:** the `protocol::types::secret` module
    documented major version 1 and the v2 schema; it now documents the
    current v3 schema (`transports`, `role` as `"Source"` / `"Destination"`),
    what changed from v2, and that majors 3 and 2 decode.
  - **Builder setters:** `with_auto_respond_on_failure` now says only
    failures after decryption are answered, with the status each maps to
    (the full contract is in "every authenticated request is answered
    exactly once" above). `with_auto_reply_to` names
    `replyToTransports`. `with_own_transports` says the library does not rank
    endpoints; peers try them in the listed order.
  - **`UpdateChannelInfo`:** reaches helper channels only, and replica
    members announce changes by publishing a new version. Removed mentions of
    the former `transport_protocol` field.
  - **Channel encryption:** the nonce is random per message, not derived from
    the channel id.
  - **Sizes and algorithms:** an InlineKeys contact is about 1.7 KB, not
    1.2 KB. The ML-KEM parameter set is ML-KEM-1024, not 768, in the
    `.proto` comments and the TypeScript declarations. The commitment Merkle
    tree uses SHA-256, not SHA-384, in `committedderecshare.proto`.
  - **`UnpairRequestMessage.replicaId`:** names the member being removed,
    not the sender.
  - **`SecretKind::PairingContact`:** is written by the party that scans a
    contact and by the creator of a `NoKeys` contact.
  - **TypeScript `DeRecError.channel_ids`:** refers to `restore_conflict`.

- **Added: `DeRecProtocolConfig` and `with_config`.** *(feature; every SDK)*

  Applications load settings as a whole: general settings from the
  environment or a config file, per-user settings from a user record.
  `DeRecProtocolConfig` is one serializable struct holding every builder
  data setting (threshold, max subshares, timeouts, parameter range,
  auto-accept, auto-respond-on-failure, auto-reply-to, unpair-ack,
  unsafe-connection, communication info, own transports, replica id), with
  every field optional. `with_config(config)` applies only the fields that
  are set; the per-option setters (`with_threshold`, `with_timeouts`, …)
  stay and still work one value at a time.

  **Canonical JSON**, shared by every SDK — the shape the FFI's
  `derec_protocol_new` already accepted, minus `secret_id`: keys are
  `snake_case`; `replica_id` and `max_subshares` (`u64`) are decimal
  strings; `timeouts` fields are whole seconds, each independently
  optional; nested objects (`timeouts`, `parameter_range`, `auto_accept`,
  `own_transports` entries) use their existing shapes. **Unknown keys are
  rejected at every nesting level**, so a misspelled key fails to parse
  instead of being silently ignored — Rust and WASM reject it where the
  config is parsed (`with_config`/`withConfig`, and the FFI's
  `derec_protocol_new`); .NET and Go reject it in their own JSON readers
  (`JsonException` / `json: unknown field`); React Native forwards every
  key as given and relies on the library's rejection at `build()`. `null`
  now means "unset" for every key, where the FFI's `derec_protocol_new`
  previously treated `null` as a parse error for some of them.

  **Layering:** a general config, then a per-user config, then individual
  setter calls — last write wins, per field. A nested object (e.g.
  `auto_accept`) is replaced as a whole unit by a later config that sets
  it, except `timeouts`, whose per-field seconds merge individually, so a
  later config that sets only `inbound_message_secs` keeps the
  `sharing_round_secs` an earlier config set.

  **Validation happens in `build()`**, with the same rules as the
  per-option setters — a `threshold` of `1` from a config fails exactly as
  `with_threshold(1)` does.

  Per SDK: Rust `DeRecProtocolBuilder::with_config(DeRecProtocolConfig)`;
  WASM, Node, web and React Native `withConfig(config)`; .NET
  `WithConfig(DeRecProtocolConfig)`; Go has no builder — `protocol.Config`
  embeds `DeRecProtocolConfig` (`Config{SecretID, DeRecProtocolConfig}`),
  and layering is `json.Unmarshal` of each layer into
  `cfg.DeRecProtocolConfig` in turn (not `Config`, which also carries
  `SecretID`), last write wins per field through a custom
  `UnmarshalJSON`.

- **Changed (breaking, Rust): `own_transports` leaves the builder's
  typestate.** *(breaking; Rust)*

  `DeRecProtocolBuilder` now has 6 type parameters, down from 7 — the
  `OwnTransport` slot is gone. `with_own_transports` is now an ordinary
  setter, callable repeatedly (the last call wins) and reachable from
  `with_config`. `build()` enforces the requirement at run time instead of
  compile time: no own transports set, or an empty list, now returns
  `InvalidInput("own transports must not be empty: …")` (the message is
  unchanged) rather than failing to compile. This matches what .NET, Go,
  TypeScript and React Native already did at run time. Code that names the
  builder's type parameters (in a type annotation, a type alias or a
  function signature) must drop the removed `OwnTransport` parameter.

- **Changed (breaking, Go): `Config`'s optional fields are now
  pointers.** *(breaking; Go)*

  The data fields of `protocol.Config` moved into an embedded
  `DeRecProtocolConfig`, so a struct literal must name it:
  `Config{SecretID: id, DeRecProtocolConfig: DeRecProtocolConfig{…}}`;
  promoted fields (`cfg.Threshold`, …) still read the same. `AutoAccept`,
  `UnpairAck`, `AutoRespondOnFailure`, `AutoReplyTo` and `UnsafeConnection`
  are now `*AutoAcceptPolicy` / `*UnpairAck` / `*bool`, so a layer can
  express "unset" — a config that used to set one of these to its
  zero value must now take its address.

- **Changed (breaking, TypeScript source): `SenderKind`, `ContactMode`,
  `FlowKind` and `StatusEnum` are declared as the frozen objects they are.**
  *(breaking; Node.js, Web)*

  The declarations said `enum`, which promises a reverse mapping
  (`StatusEnum[8]`) that the shipped objects never had, so the lookup
  type-checked and returned `undefined`. Each is now a `const` object plus a
  type of its values: `StatusEnum.Rejected` works as a value and as a type,
  `StatusEnum[8]` no longer compiles, and assigning an arbitrary `number` to
  a `StatusEnum` no longer compiles. React Native is unchanged: its enums
  are real TypeScript enums and keep the reverse mapping.

- **Changed (breaking, Rust): pairing import paths are shorter.**
  *(breaking; `derec-cryptography`)*

  `derec_cryptography::pairing::pairing_ecies` is now
  `derec_cryptography::pairing::ecies`, `pairing::pairing_mlkem` is now
  `pairing::mlkem`, and `pairing::envelope::DerecEncryptionError` is now
  `pairing::DerecEncryptionError`, next to `DerecPairingError`. Their
  contents are unchanged; only the import paths move. The SDKs do not expose
  these items and are unaffected.

- **Fixed: Node.js and Web events now match their declarations.**
  *(bug fix; Node.js, Web)*

  Byte fields on events (`ActionRequired.action`, `RequestFailed.action`, a
  recovered or synced secret's `shared_key`, `id` and `data`, a share's
  `committed_share`) arrived as plain arrays of numbers although
  `index.d.ts` declares `Uint8Array`; they are now `Uint8Array`. An absent
  `author_replica_id`, `held_author_replica_id` or
  `incoming_author_replica_id` arrived as `undefined` although it is declared
  `string | null`; it is now `null`, as it already was in React Native. Code
  that compared those fields with `=== undefined`, or treated byte fields as
  arrays, must be updated.

- **Changed: the Node.js and Web bindings reject malformed input instead of
  coercing it.** *(breaking; Node.js, Web)*

  Numeric arguments (`withThreshold`, `restore`'s version, `createContact`'s
  contact mode, `start`'s flow kind, `reject`'s status) must be integers in
  range: `withThreshold(-1)` and `withThreshold(2.7)` used to become
  4294967295 and 2, and now fail with `decode_error`. A `ProtectSecret`
  secret missing `id`, `name` or `data`, a `secrets` value that is not an
  array, and a non-string `description` or unpair `memo` are errors rather
  than empty or dropped values. The same applies to what an application's
  stores return: a version that is not a `u32`, a user-secret entry missing a
  field, a non-string `description` or `author_replica_id`, or a non-boolean
  from `ChannelStore.remove` or `StateStore.remove` is a store error. The FFI
  bindings already rejected all of these.

- **Changed: React Native primitives range-check their numeric arguments.**
  *(breaking; React Native)*

  Versions, thresholds, contact modes, message kinds, sender kinds and 64-bit
  ids passed to the primitives must be integers in range; a negative,
  fractional or out-of-range `number` (or an out-of-range `bigint`) is an
  error instead of being truncated.

- **Changed: secret material is wiped from memory after use.** *(hardening;
  every SDK)*

  `derec-cryptography` now zeroizes the intermediate secrets it handles: the
  AES key and seeds a split derives, the Shamir polynomial, a reconstructed
  key and its field elements, the ML-KEM and ECDH halves of a pairing key,
  and the ECDH scalar and shared point. Recovery also borrows subshares
  instead of copying them. `ml-kem`, `aes` and `aes-gcm` are built with their
  `zeroize` feature, so decapsulation keys and AES key schedules are wiped
  when dropped. Outputs are byte-for-byte unchanged; secrets returned to the
  caller remain the caller's to wipe.

- **Removed: expanded ML-KEM decapsulation keys.** *(breaking; every SDK)*

  0.0.8 deprecated the 3168-byte expanded form of a stored decapsulation
  key, which releases before 0.0.8 wrote, and planned its removal for
  0.0.13. It is removed now: `mlkem::decapsulate` accepts only the 64-byte
  seed form and returns `InvalidSize { expected: 64, got: 3168 }` for an
  expanded key. A pairing whose initiator stored its secret before 0.0.8 can
  no longer be finished by that initiator; start a new pairing.
  `mlkem::EXPANDED_DECAPSULATION_KEY_SIZE_IN_BYTES` is gone, and so is
  `DerecPairingError::MLKemDecapsulationError`, which only an invalid
  expanded key produced.

### 0.0.8

Every random value the library produces now comes straight from the operating
system's generator, and DeRec's own code uses a single `rand` (0.10).

- **Fixed (security): a forked process could repeat channel message nonces.**
  *(bug fix; every SDK)*

  Nonces, seeds and random ids were drawn from `rand`'s thread-local
  generator, which is not reseeded after `fork()`. A child process continued
  its parent's sequence, so two processes on one channel could encrypt with
  the same AES-GCM nonce and key. They are now drawn from the operating system
  generator directly, with nothing buffered in the process: the channel
  message nonce, the pairing envelope nonce and one-time key, the contact
  nonce, the verification challenge nonce, generated channel and replica ids,
  `trace_id`, and the 32-byte seeds behind key generation and secret
  splitting.

- **Changed: seeded generation uses ChaCha20.** *(hardening; every SDK)*

  Pairing key generation, Shamir coefficients and coordinates, and Merkle
  padding leaves used ChaCha8 seeded from fresh entropy. They now use
  ChaCha20.

- **Changed: one generation of `rand`.** *(dependencies; Rust)*

  `derec-cryptography` moves from `rand` 0.8, `rand_chacha` 0.3 and
  `rand_core` 0.6 to `rand` 0.10, and `ml-kem` from 0.2 to 0.3. Field elements
  are sampled from 64 random bytes reduced modulo the field order instead of
  through arkworks' `UniformRand`, which only accepts the old generator type.
  arkworks still depends on `rand` 0.8 internally; it has no access to the
  operating system's randomness and DeRec never calls it.
  - **Breaking for direct users of `derec-cryptography`:** the generator
    parameters of `pairing_ecies::generate_key`,
    `pairing_mlkem::generate_keypair`, `pairing_mlkem::encapsulate`,
    `shamir::share` and `build_merkle_tree` now take a `rand` 0.10
    `CryptoRng`.
  - **Stricter key checks:** `pairing_mlkem::encapsulate` rejects bytes that
    are not a valid encapsulation key, and `pairing_mlkem::decapsulate`
    rejects an expanded decapsulation key that fails validation.
  - **Compatibility:** wire formats are unchanged. Tests built from material
    produced by the previous release prove that stored decapsulation keys,
    pairings started on the previous release, and shares helpers already hold
    keep working.

- **Deprecated: expanded ML-KEM decapsulation keys, removed at 0.0.13.**
  *(deprecation; every SDK)*

  New pairing secrets store the ML-KEM decapsulation key as its 64-byte seed,
  the form FIPS 203 implementations have converged on, instead of the
  3168-byte expanded form; `pairing_mlkem::DECAPSULATION_KEY_SIZE_IN_BYTES` is
  now 64. Secrets stored before 0.0.8 hold the expanded form, so
  `pairing_mlkem::decapsulate` keeps accepting it, and with the `logging`
  feature it logs a warning each time it does.
  - **What an application must do:** nothing now. A pairing started before
    0.0.8 that is still pending at 0.0.13 can no longer complete; re-create
    its contact.
  - **Removed at 0.0.13:** the expanded form and
    `pairing_mlkem::EXPANDED_DECAPSULATION_KEY_SIZE_IN_BYTES`, deprecated now.
    The test suite fails once the version reaches 0.0.13 while they remain.

- **Removed: unused dependencies.** *(dependencies; Rust)*

  `k256` (from `derec-cryptography` and `derec-library`), the WASM-only
  `getrandom` 0.2 backend, and three dependencies of the Rust smoke test.
  `make all` now fails when a crate declares a dependency its code does not
  use (`cargo-shear`; see `DEVELOPMENT.md`).

- **Docs:** `VSSShare::merkle_path` holds SHA-256 hashes, not SHA-384.

### 0.0.7

Fixes to replica admission, broadcast flows, share retention, recovery and `process()` error reporting found against 0.0.6.

- **Fixed: admitting a second replica moved the group to the joiner's
  channel.** *(bug fix; every SDK)*

  When an existing member initiated the pairing, completing it re-pointed
  that member's own roster row onto the joiner's channel, so every admission
  redefined the group channel and its key, and earlier members stopped
  receiving mirrors. A member already in a group now keeps its row; only a
  device joining its first group moves onto the new channel.

- **Fixed: `UpdateChannelInfo` refused a move to a transport the receiver
  does not serve itself.** *(bug fix; every SDK)*

  Following a peer to a new endpoint only needs the receiver to reach it, and
  pairing never compares a peer's endpoints with the receiver's own. A device
  serving only gRPC could pair with an HTTPS peer but not follow that peer's
  move to a new HTTPS endpoint. The peer's endpoints are now filtered by the
  transport policy alone, when the update is accepted, as in pairing.
  `UpdateChannelInfoFailed` is now only an outbound dispatch failure.

- **Fixed: one Pending channel aborted `UpdateChannelInfo`, `Discovery` and
  `VerifyShares`.** *(bug fix; every SDK)*

  A pairing that never completed leaves a Pending channel with no shared key,
  and these flows targeted it anyway, so every later rename, address change,
  discovery or verification failed with `missing_shared_key`. They now target
  Paired channels only, as their documentation said; a Pending id named in a
  target is dropped.

- **Fixed: a new replica member missed publishes sent during its admission.**
  *(bug fix; every SDK)*

  The admitter's first copy to a joiner travels on their pairing channel and
  hands over the group channel and key; the joiner moves to the group channel
  and drops the pairing channel at once. The admitter kept addressing the
  joiner on the pairing channel until the joiner's acknowledgement came back,
  so any publish sent in between was lost, and if that acknowledgement never
  arrived every later publish from the admitter was lost too. The admitter
  now moves the joiner onto the group channel as soon as it sends the
  handover.

- **Fixed: a replica reported an identical copy as a conflict when the
  version it held had no author.** *(bug fix; every SDK)*

  A version restored from recovery, or published before the device had a
  replica id, carries no author, and a re-sent copy of it was reported as
  `ReplicaVersionConflict` — "two replicas published different copies" —
  though nothing differed. A held version with no author is now identified by
  its user secrets: the same secrets are a re-send, different ones are still
  a conflict. Versions with an author keep the author rule.

- **Fixed: helpers ignored `keepList`.** *(bug fix; breaking — every share
  store gains a method)*

  `StoreShareRequest.keepList` is the complete set of versions a helper
  should keep, and helpers kept every version forever instead. A helper now
  deletes the versions a request's `keepList` does not name, when that
  request is at least as new as anything it holds on the channel. An empty
  `keepList` keeps everything, an older (replayed) request's list is ignored,
  and the share the request carries is never deleted. Share stores implement
  the new idempotent `remove_versions(secret_id, channel_id, versions)` —
  .NET `IShareStore.RemoveVersions`, Go `ShareStore.RemoveVersions`,
  TypeScript `ShareStore.removeVersions` — and the C ABI
  `ShareStoreCallbacks` gains a `remove_versions` slot before `free_buffer`.

- **Added: the application decides which versions helpers keep.**
  *(new store method; breaking — every share store gains it)*

  The owner filled `keepList` with the last `keep_versions_count` version
  numbers, whether those rounds reached threshold or not, so a version the
  application abandoned stayed on helpers and in discovery. Only the
  application knows which versions committed — from `SharingComplete` — so
  the owner now asks the share store, once per round and before anything is
  sent, including the rounds the library starts itself:
  `keep_list(secret_id, version)` (.NET `IShareStore.KeepList`, Go
  `ShareStore.KeepList`, TypeScript `ShareStore.keepList`). A list is sent to
  every helper with the version being distributed added; `None` / `null`
  sends an empty `keepList`, so helpers keep every version they hold — an
  application that wants a cap returns it from `keep_list`. List every
  version that could still become the latest, meaning committed versions and
  those whose round is still open, and leave out only failed or rolled-back
  ones: helpers delete everything not listed. The C ABI `ShareStoreCallbacks` gains a `keep_list`
  slot before `free_buffer`.

- **Removed: `keep_versions_count`.** *(breaking; every SDK)*

  `keep_list` is now the only source of the owner's `keepList`. Removed Rust
  `DeRecProtocolBuilder::with_keep_versions_count` and
  `DEFAULT_KEEP_VERSIONS_COUNT`, .NET `WithKeepVersionsCount`, Go
  `Config.KeepVersionsCount` and TypeScript `withKeepVersionsCount`. The C ABI
  `derec_protocol_new` config ignores a `keep_versions_count` key still sent.
  An owner whose share store returns `None` used to cap helpers at the last
  three versions; helpers now keep every version unless the application lists
  the ones to keep.

- **Fixed: one helper's refusal blocked recovery for good.** *(bug fix; every
  SDK)*

  The owner collected a refused `GetShareResponse` (for example
  `UNKNOWN_SHARE_VERSION`) as if it were a share, and every later
  reconstruction attempt failed on it, so recovery never completed however
  many good shares arrived. A refusal is now set aside and reported as the new
  `RecoveryShareRefused { channel_id, version, status, memo }` event (.NET
  `RecoveryShareRefusedEvent`, Go `EventTypeRecoveryShareRefused`); it does
  not count towards `shares_received`, and the other helpers' shares complete
  the recovery.

- **Fixed: a corrupted recovery share blocked recovery, and the app could not
  tell which helper sent it.** *(bug fix; every SDK — breaking for code that
  builds `StateItem::PendingRecovery` directly, and for the .NET
  `StateItem.PendingRecovery` factory)*

  A helper that answered with a tampered or foreign share made every later
  reconstruction fail, so recovery succeeded only if enough good shares
  happened to arrive first. Each share is now checked on arrival; one that
  fails is set aside and reported as the new
  `RecoveryShareCorrupted { channel_id, version, reason }` event, with
  `reason` `Malformed` or `InvalidProof`. Shares valid on their own but
  disagreeing with the others are grouped by commitment root and ciphertext;
  the first group that reconstructs, largest first, yields the secret, and
  every share outside it is reported as `Inconsistent` alongside
  `SecretRecovered`. An honest helper never sends a corrupted share, so the
  application may treat the event as a sign of a damaged or compromised
  helper and offer to unpair it. The recovery state now records which channel
  each collected share came from (`StateItemRecord.share_channels`, Go and
  .NET `StateItem.ShareChannels`); a pending recovery saved by an older
  version re-collects its shares. A malformed share could also crash the
  owner: `vss::recover` now returns an error instead of panicking on a
  repeated or undecodable coordinate.

- **Fixed: a helper asked for a version it does not hold sent no answer.**
  *(bug fix; every SDK)*

  `accept` on a `GetShareRequest` or `VerifyShareRequest` for a share the
  helper does not hold failed with `InvalidInput` and sent nothing, so the
  owner waited for a timeout. The helper now answers `UNKNOWN_SHARE_VERSION`,
  as the protocol specifies, whether it accepts manually or automatically; the
  owner sees `RecoveryShareRefused` or `ShareVerifyRejected`.

- **Added: `ShareVerifyRejected { channel_id, version, status, memo }`.**
  *(new event; every SDK)*

  A helper that refused a verification challenge surfaced only as an error
  from `process()`, with no event, so the owner could not tell which helper
  said no. The refusal is now this event, mirroring `ShareRejected`. The
  challenge is consumed; checking that helper again takes a new
  `VerifyShares` round.

- **Fixed: a failing `process()` lost the timeouts it had settled.**
  *(bug fix; breaking — every SDK)*

  `process()` settles expired sharing-round and unpair deadlines, and saves
  them, before it handles the message. When the message then failed, those
  events were dropped and never reported again, and the round never closed.
  The error now carries every event produced before the failure: Rust
  `ProcessError::events`, .NET `DeRecException.Events`, Go
  `ProcessError.Events`, and `events` on the JavaScript `DeRecError`. Handle
  them as a successful call's events.
  - **Go:** `Process` now returns a `*protocol.ProcessError` with `ChannelID`,
    `Events` and `Err`. `errors.As(err, &derecErr)` still reaches the
    `*derec.Error`; a direct type assertion on `*derec.Error` no longer
    matches.
  - **FFI:** `derec_protocol_process` returns the new
    `DeRecProtocolProcessResult`, whose `events_json` is filled on failure
    too.

- **Fixed: .NET, Go and React Native did not say which channel a `process()`
  error came from.** *(bug fix; .NET, Go, React Native)*

  The core knew the channel, and the web and Node.js SDKs already reported it,
  but the FFI dropped it. `DeRecProtocolProcessResult` now carries
  `has_channel_id` and `channel_id`; .NET exposes `DeRecException.ChannelId`,
  Go `ProcessError.ChannelID`, and React Native `channel_id` on the thrown
  error. It is empty when the bytes were not a decodable envelope.

- **Docs: what an application must do on a replica version conflict.**

  The library README and the `ReplicaVersionConflict` / `ReplicaSyncRejected`
  docs in every SDK now state the rule: once either event reports a conflict,
  the device must not publish again until the user has resolved it, because a
  further `ProtectSecret` is a higher version that replaces every other
  member's copy. The README gives the steps — get the rival copy, merge,
  publish once — and notes that a member that was offline while another
  published reaches the same conflict without any simultaneous edit.

- **Docs: where the application asks the user.**

  Two decisions belong to the application, and the docs in every SDK now say
  so. Recovery and restore are separate steps: `SecretRecovered` writes
  nothing, so the application shows the recovered secret, or asks, before
  calling `restore`. On a replica destination, confirming the fingerprint is
  also the decision to adopt the group's vault — its publishes are installed
  as they arrive — so the application asks before calling
  `verify_fingerprint`, and declines by never confirming.

- **Docs: who may remove a replica member, and what the removed one sees.**

  `UnpairReplica` and `SelfRemovedFromGroup` in every SDK now state that any
  member may remove any member, the source included — so a lost or stolen
  source can be removed — with no role check, and that the application should
  ask the user first. They name the successor rule (the first remaining member
  in the channel store's replica order) and that the removed member is not
  asked and gets no warning: its partition is dropped automatically when a
  roster excluding it arrives, while the secret survives on the remaining
  members and the helpers.

- **Docs: how a replica member announces a new endpoint or
  `communication_info`.**

  `UpdateChannelInfo` reaches helper channels only; a replica member's values
  travel in the roster. The library README now describes the procedure:
  publish a new version, so every replica and the recoverable roster carry
  the new values, then run `UpdateChannelInfo` against the helpers, keeping
  the old endpoint serving until enough peers have the update. Helpers answer
  the announcing publish on the new endpoint when the protocol is built with
  auto reply-to and `set_own_transports` is called first; `ProtectSecret` has
  no per-round `reply_to`. The
  "Updating channel info post-pairing" section also drops its description of
  a servability refusal that no longer exists, and the removed
  `set_own_transport` / `transport_protocol` names. The SDK READMEs point to
  the procedure.

### 0.0.6

Two security fixes and fifteen defects. Every message on a channel was encrypted
under the same AES-GCM nonce, which exposes its contents and lets an attacker
forge messages. A replica destination acted on its source's roster before
confirming the fingerprint, so the check that stops a man-in-the-middle ran
after the fact. Replica catch-up did not work from any SDK but Rust, and a
pulled copy reported the wrong secret id. The Node.js and web SDKs could hang when two calls overlapped on one
`DeRecProtocol` instance, and the React Native SDK on iOS could silently produce
malformed messages. A published replica roster did not name, or list every
endpoint of, the device that published it. Dropped messages now surface as a
`MessageIgnored` event that says why. Replicas now detect two members
publishing the same version, instead of silently applying whichever copy
arrived last. A parity audit of every SDK against the core found eight more
defects: four that lose data or reachability (React Native helpers stored
shares under the wrong secret id and could not reach gRPC peers; .NET never
sent its `communication_info`; .NET and Go keyed every sharing round alike),
and four in error reporting and FFI signatures.

**Breaking:** the deprecation wave announced in 0.0.3 for removal at 0.0.5 is
removed, in every binding. See the first entry below for the migration.

- **Removed: the single-endpoint and `unsafe_http` spellings deprecated in
  0.0.3.** *(breaking; every SDK and the wire schema)*

  0.0.3 deprecated these for removal at 0.0.5, and 0.0.5 shipped them anyway.
  They are gone now, with nothing deprecated left behind.

  | Removed | Use instead |
  |---|---|
  | Rust `with_own_transport` · .NET `WithOwnTransport` · Go `Config.OwnTransportURI` / `OwnTransportProtocol` · Node.js / web / React Native `withOwnTransport` | `with_own_transports` · `WithOwnTransports` · `Config.OwnTransports` · `withOwnTransports`, with a one-element list |
  | Rust `set_own_transport` · .NET `SetOwnTransport` · Go `SetOwnTransport` · TS `setOwnTransport` · C `derec_protocol_set_own_transport` | `set_own_transports` and its counterparts, with the whole list |
  | Rust `with_unsafe_http` · .NET `WithUnsafeHttp` · Go `Config.UnsafeHTTP` · TS `withUnsafeHttp` | `with_unsafe_connection` and its counterparts, which gate both `http://` and `grpc://` |
  | `TransportValidationError::UnknownProtocol` | `TransportValidationError::UnsupportedProtocol` |
  | `transport_protocol` on the `UpdateChannelInfo` flow parameters | `own_transports` |

  `Error::ConflictingPlaintextOptIn` (FFI code `122`, `CONFLICTING_PLAINTEXT_OPT_IN`
  in TypeScript) existed only to reconcile `unsafe_http` with
  `unsafe_connection` and is removed with it; code `122` is retired and will
  not be reassigned. The FFI `derec_protocol_new` config no longer accepts
  `own_transport_uri`, `own_transport_protocol` or `unsafe_http`: pass
  `own_transports` and `unsafe_connection`.

  **On the wire,** the singular `transportProtocol` is gone from
  `ContactMessage`, `PairRequestMessage`, `PrePairRequestMessage` and
  `UpdateChannelInfoRequestMessage`, and the singular `replyTo` from the five
  request messages that carry `replyToTransports`. Their field numbers and
  names are `reserved`. The message DTOs drop their `transport_protocol` key
  accordingly. Peers on 0.0.3 through 0.0.5 already read the lists first, so
  they keep pairing and replying with 0.0.6; a peer older than 0.0.3, which
  reads only the singular fields, cannot. One exchange does not survive the
  mix: a 0.0.5-or-earlier peer refuses an `UpdateChannelInfo` that announces
  new endpoints without also carrying `communicationInfo`, because it decides
  whether the update is empty from the singular field. Upgrade both sides
  before moving endpoints, or send the update with `communication_info` set.

  The `advertisedEndpoints` and reply-to helpers stay in every SDK and now
  read the list alone.

- **Fixed (security): every message on a channel was encrypted with the same
  AES-GCM nonce.** *(bug fix; every SDK — wire-compatible)*

  Channel messages are encrypted under the pair's long-lived shared key, and
  the nonce was built from the channel id in bytes that the cipher never
  reads. So all messages on a channel used the same all-zero 96-bit nonce under
  the same key. With AES-GCM that is catastrophic: an eavesdropper learns the
  XOR of any two plaintexts, and can recover the authentication key and forge
  messages that pass the tag check. Each message now draws a fresh random
  nonce. Receivers already read the nonce from the ciphertext's first 12
  bytes, so old and new peers interoperate in both directions. Messages
  already exchanged under the reused nonce stay exposed; re-pairing rotates
  the key for any channel whose past traffic must be treated as compromised.

- **Fixed (security): a replica destination acted on its source before
  confirming the fingerprint.** *(bug fix; every SDK — wire-compatible)*

  The fingerprint comparison is the only defence against a man-in-the-middle on
  a replica channel. `process` ignored messages on a `Pending` channel, but it
  found the status only on a helper record. Replica members record theirs
  separately, so a replica channel was never gated. A destination that had not
  confirmed still took the source's first copy: it wrote the roster, helper
  keys and share map to its stores, marked every group member `Paired`, and
  acknowledged `Ok`. The source then reported the destination in sync. And
  because the roster marked the destination `Paired`, it became a full group
  member whether or not its user ever confirmed. This was easy to hit, because
  the source's own confirmation publishes the vault at once and that copy
  usually arrives first.

  A message on a channel with a `Pending` replica member is now ignored like
  one on a `Pending` helper channel: no store is written and nothing is sent
  back. Confirming does not replay the dropped copy. The destination pulls it
  after confirming, with `start(ReplicaDiscovery)`. Traffic on an established
  group channel is unaffected, because a pairing in progress leaves `Pending`
  rows only on its own pairing channel.

- **Added: `MessageIgnored { channel_id, reason, trace_id }`.** *(new event;
  every SDK — see the behavior change below)*

  A dropped message used to come back as a bare `NoOp`, which carries nothing
  and looks exactly like an acknowledgement. An application had no way to tell
  its user a copy was waiting on their confirmation. `reason` is
  `PendingVerification` or `Expired` (older than the inbound timeout).
  `trace_id` matches the peer's `*Started` event for the same round. The Rust
  type is `IgnoreReason`; the other SDKs get string labels, like
  `ActionRequired.action_kind` (Go `IgnoreReason*` constants, .NET
  `IgnoreReason` constants, a TypeScript `IgnoreReason` union).

  **Behavior change.** Messages dropped for either reason, including on a
  pending *helper* channel, now produce `MessageIgnored` instead of `NoOp`. Code
  that counted `NoOp`s to detect a drop should match `MessageIgnored` instead.
  `NoOp` remains for messages that genuinely have no effect, such as
  acknowledgements.

- **Fixed: a pulled replica copy reported the wrong `secret_id`.** *(bug fix;
  every SDK — wire-compatible)*

  `ReplicaSecretInstalled` and `ReplicaSecretReceived` carry the secret id of
  the vault being mirrored. A pushed copy reported the sender's id, but a copy
  pulled by `ReplicaDiscovery` reported the destination's own. An application
  that compares that id with its own to choose between "an update to my vault"
  and "an offer to take over another vault" therefore applied a pulled first
  copy silently, without the adoption prompt. With the fingerprint fix above, a
  pull is how a destination normally receives its first copy. Both paths now
  report the sender's id, which the serving member already put on the wire.

- **Fixed: replica catch-up (`ReplicaDiscovery`) never completed outside Rust.**
  *(bug fix; .NET, Go, Node.js, web and React Native — rows written by 0.0.5
  still decode)*

  An in-flight catch-up is stored as a state row. Its JSON put the device's
  local version in `version`, a field that is part of the row's key for other
  kinds but absent from this one's key. Every SDK store derives a row's key
  from those fields, as the store contract says, so the round was saved under
  one key and looked up under another. The answers then arrived as `NoOp` and
  the catch-up never finished. The Go and .NET SDKs had no support for this row
  kind at all: Go filed it under the sharing round's key and failed to encode
  it, and .NET threw on it.

  The local version now travels in its own `local_version` field, so an item's
  key fields always equal its key's. A test in the core pins that invariant for
  every state kind. Go and .NET decode and encode the row and key it correctly.
  Rust callers were unaffected, since Rust stores receive typed values.

- **Fixed: overlapping calls on one `DeRecProtocol` instance hung instead of
  queueing.** *(bug fix; Node.js and web only — **breaking** for the three
  `set*` setters, see below)*

  Every state-touching method took the instance mutably, and wasm-bindgen holds
  that borrow for the whole life of an async call. A second call issued while
  the first was awaiting a store or the transport — a `tick()` timer firing
  while `process()` handled an inbound message, which is the pattern `tick()`'s
  own documentation recommends — failed that borrow outside any promise. The
  page got an uncaught `recursive use of an object detected which would lead to
  unsafe aliasing in rust`, and the calls involved never settled, neither
  resolving nor rejecting, so a flow simply stalled until the application's own
  timeout. The FFI-based SDKs never had this: their handle has always
  serialized calls behind a mutex.

  Each instance now holds its state behind an async lock taken inside every
  call. Overlapping calls on one instance queue and run one at a time, in the
  order they were made. Applications that already serialized calls per instance
  keep working unchanged; that lock is now redundant. Distinct instances do not
  share the lock, so two instances bound to the same `secretId` and the same
  stores must still be serialized by the caller.

  Two consequences to be aware of:

  - A store or transport callback must not await a call on the instance that
    invoked it. That call queues behind the one waiting on the callback, and
    neither settles.
  - Calling `free()` while a call is in flight throws.

  **Breaking — migration.** `setCommunicationInfo`, `setOwnTransport` and
  `setOwnTransports` now return `Promise<void>`, because they queue behind
  in-flight calls like everything else. `await` them. A validation failure
  (`invalid_own_transport`, `invalid_protocol`, `invalid_communication_info`)
  now rejects the promise instead of throwing synchronously; a call site that
  does not await it turns that error into an unhandled rejection.

  ```ts
  // before
  protocol.setOwnTransports([{ uri, protocol: "https" }]);
  // after
  await protocol.setOwnTransports([{ uri, protocol: "https" }]);
  ```

  `secretId()` stays synchronous and never waits behind an in-flight call.

- **Fixed: the React Native SDK on iOS could emit malformed protocol
  messages.** *(bug fix; React Native iOS only — no API change)*

  The iOS static libraries were stripped of debug info with Apple's `strip -S`.
  Rust gives each copy of a symbol shared between codegen units a distinct
  `.llvm.<hash>` suffix; that tool drops the suffixes, so different function
  bodies ended up under one name and the app's linker bound some calls to the
  wrong one. The app still linked and ran, but some encodes came out wrong —
  most visibly a random `u64` written as a truncated protobuf varint — which
  the receiving side rejected with `protobuf_decode`. Which call failed varied
  from run to run with the random values involved, so the failure looked
  intermittent. Android was never affected: its libraries were already stripped
  with `llvm-strip`.

  The iOS libraries are now stripped with the same `llvm-strip --strip-debug`
  as Android, and packaging links every archive member into a stub executable
  (`-all_load`) per slice, so this failure mode stops the build instead of
  shipping. **React Native iOS apps on 0.0.5 or earlier should upgrade**;
  messages those builds sent may have been rejected by their peers.

- **Fixed: a replica roster described every member except the one that
  published it.** *(bug fix; every SDK — wire-compatible, no API change)*

  A device recorded each peer in its group with every endpoint and the
  `communication_info` that peer advertised at pairing, but recorded itself
  with only its primary endpoint and an empty `communication_info`. Each
  version's `Secret.replicas.members` is built from those records, so the
  member that wrote it had no name and a single address. Anything rebuilding
  the group from a `Secret` — a destination adopting a copy, a device
  restoring — could neither name that member nor reach it on its other
  endpoints. A device's own record now carries its full endpoint list and its
  `communication_info`, filtered as a peer would store it, and every publish
  fills both in from the instance's current configuration. Groups paired on
  an earlier version are corrected by their next publish.

- **Fixed: a replica silently replaced the version it held with a rival copy
  of it.** *(bug fix; every SDK — the replica wire payload gains a field, and
  `ShareStored` loses one)*

  Every member derives the next version from what it holds, so two members
  that change the group at the same time — one pairing a helper, another
  editing the secrets — both publish the same version. A replica applied
  whichever copy arrived last, and applied an older version over a newer one,
  without telling anyone. Helpers keep the first copy they receive, so the
  replica could end up tracking shares its helpers never held, and
  verification then reported healthy helpers as corrupt.

  Each version now records the member that published it. The replica payload
  carries `author_replica_id`, every publish sets it — whether the secrets or
  only the roster changed — and every member stores it with the version in its
  `UserSecrets` snapshot. A copy arriving by push or by catch-up is then
  compared with the one held:

  | Arriving copy | Result |
  |---|---|
  | Newer, or nothing held | Applied, as before |
  | Same version, same author | A re-send: acknowledged, nothing rewritten |
  | Same version, another or unknown author | Refused with `VERSION_CONFLICT`; the new `ReplicaVersionConflict` event reports both authors and the incoming state |
  | Older | Refused with `VERSION_CONFLICT`; nothing changes |

  Nothing is written on a conflict. The application resolves it by publishing
  the reconciled state with `ProtectSecret`, which writes the next version on
  every member and helper. The publisher whose copy was refused sees
  `ReplicaSyncRejected`.

  `ReplicaSecretReceived` and `ReplicaSecretInstalled` gain
  `author_replica_id`. `from_replica_id` keeps naming the member a copy came
  from, which on a catch-up is whoever answered rather than the author.

  **Store implementations must persist `author_replica_id`** on the
  `UserSecrets` snapshot (FFI and JavaScript stores: an optional decimal
  string). A store that drops it makes every copy of the held version look
  like a conflict. The SQLite and Postgres reference stores add it in a
  migration.

  `ShareStored` loses `replica_id`. A helper never learns which replica wrote
  a share — helper-bound requests carry no replica identity by design — so the
  field could only ever be empty.

- **SDK parity: what the core already offered is now reachable from every
  binding.** *(feature; breaking where noted)*

  | Change | SDKs |
  |---|---|
  | `StatusEnum`, and `reject(action, status: StatusEnum, memo)` — previously a bare number the docs could not name | Node.js, web, React Native |
  | `protocol_version()` / `CurrentProtocolVersion()` for audit and logs, read from the core | Go, Node.js, web, React Native (.NET already had `ProtocolVersion.Current()`) |
  | Readable error names from the core: `DeRecException.CategoryName` / `CodeName` (.NET), `Error.CategoryName()` / `CodeName()` (Go) | .NET, Go |
  | `reply_to` on the five request primitives — **breaking**: `Request.Produce` gains a trailing `replyTo` argument | Go |
  | `ContactMessage.FromProtoBytes` / `ToProtoBytes` are public, so an app can inspect a contact it received out of band; `ContactMessage` gains `Timestamp`, which encode/decode used to drop | .NET |
  | `nonce` on `primitives.pairing.request.create_contact` — typed in Node.js and web, and **fixed** in React Native, which ignored it, so a NoKeys contact could not be created there | Node.js, web, React Native |
  | `ActionRequired` carries what accepting would do: `trace_id` always; `share_size` on StoreShare (the size or quota decision `AutoAcceptPolicy.storeShare` defers to the application); the requested `share_secret_id` / `version` on GetShare; `unpair_memo` on Unpair; `updated_communication_info` / `updated_transports` on UpdateChannelInfo. .NET also gains the fields it dropped (`action_kind`, `peer_communication_info`, `sender_kind`, `version`, `share_description`, `share_secret_id`) and a `PendingActionKind` vocabulary | every SDK |
  | `generate_replica_id()`, minted by the core — which also stops it ever returning `0`, an invalid replica id. New C export: `derec_generate_replica_id` | every SDK |
  | A restore refused because channels already exist reports which ones as a list, not only in the message text: `derec_protocol_restore` returns `DeRecProtocolRestoreResult`, whose `conflicting_channel_ids_json` the SDKs surface on the restore error — **breaking** for direct C ABI callers | .NET, Go, React Native (Node.js and web already had `channel_ids`) |
  | NoKeys pre-pair primitives (`produce_pre_pair_no_keys`, `process_pre_pair_no_keys`) and a pairing `fingerprint(shared_key)` primitive, so a NoKeys pairing can be completed — and confirmed out of band, as the mode requires — without the protocol layer. New C exports: `produce_pre_pair_no_keys_response_message`, `process_pre_pair_no_keys_response_message`, `pairing_fingerprint` | every SDK |

  `derec.Error` in Go is now an alias of the same type, defined where the
  native layer can build it; fields, constants and `errors.As` are unchanged.

  `DeRecProtocol::replica_id()` is removed from the Rust API *(breaking:
  Rust)*. It returned the id the application itself passed to
  `with_replica_id`, which nothing in the protocol ever changes.

- **Fixed: a React Native helper stored every share under its own secret id.**
  *(bug fix; React Native)*

  A helper keeps the shares of other people's secrets in one partition and
  tells them apart by `Share.secretId`, the owner's id. The share store's
  `save` callback replaced it with the partition id, so discovery and recovery
  on a React Native helper could return the wrong secret, or none. The record's
  own `secret_id` now reaches the store unchanged.

- **Fixed: React Native could not reach gRPC peers.** *(bug fix; React Native)*

  Endpoints reached `Transport.send` with `protocol: "unknown"` for anything
  but HTTPS, because the binding kept its own name table. Protocol names now
  come from the core in both directions, through the new C exports
  `derec_transport_protocol_name` and `derec_transport_protocol_discriminant`;
  an endpoint whose protocol the core does not define fails the send instead of
  reaching the application with a name it cannot act on.

- **Fixed: .NET never told peers its `communication_info`.** *(bug fix; .NET)*

  `WithCommunicationInfo` was stored by the builder and never handed to the
  core, so pairing sent no name or contact details for a .NET device. It is now
  encoded and passed at construction, as the Go SDK already did.

- **Fixed: .NET and Go keyed every sharing round alike.** *(bug fix; .NET, Go —
  breaking for .NET: `StateKey.SharingRound()` now takes the round's version)*

  The core keys an in-flight sharing round by its version, so concurrent rounds
  keep separate rows. Both SDKs dropped the version from the key, so a store
  keyed on it let one round overwrite another and neither completed. The key
  now carries the version in both directions.

- **Fixed: .NET garbled non-ASCII text from the core on Windows.**
  *(bug fix; .NET)*

  Error messages and memos were decoded as ANSI rather than UTF-8.

- **Fixed: most Node.js and web methods reported every failure as
  `DEREC_ERROR`.** *(bug fix; Node.js, web)*

  `createContact`, `start`, `accept`, `reject`, `getFingerprint`,
  `verifyFingerprint`, `removeExpiredChannels` and `process` now raise the same
  structured `{ category, code }` error as `build` and `restore`. `process`
  errors keep their `channel_id`. `DeRecErrorCategory` gains `"state_store"`,
  which the core already emitted.

- **Fixed: error code 121 had no name.** *(bug fix; every FFI SDK)*

  `derec_error_code_name(121)` returned `"unknown"`; it now returns
  `"no_usable_endpoint"`. The test that guards this reads every code from the
  source instead of a hand-kept list, which is how 121 was missed.

- **Fixed: the .NET and Go store-share request passed two arguments the C
  function no longer takes.** *(bug fix; .NET, Go — breaking for .NET:
  `Sharing.Request.Produce` loses its unused `replicaId` argument)*

  It worked only because the calling convention ignores extra trailing
  arguments. Every other binding signature in both SDKs was checked against the
  generated header and matches.

- **Changed: the SDKs no longer decide anything the core decides.**
  *(behaviour change; every SDK — breaking for Go, see below)*

  Every default, range check and validation rule now lives only in the core,
  so a value the application passes reaches the library unchanged and every SDK
  rejects the same inputs with the same error.

  - **Defaults.** An optional builder setter that is not called leaves the
    library default in force. The .NET and web/Node.js builders no longer
    restate threshold and keep-versions (3), unpair-ack, the boolean flags or
    the auto-accept policy; React Native no longer fills in auto-accept or
    parameter-range fields.
  - **Go, breaking.** `Config.Threshold` and `Config.KeepVersionsCount` are
    `*uint32`: `nil` takes the default, and an explicit `0` reaches the
    library, which rejects it (it used to be dropped, and the default of 3 used
    instead). `Timeouts` takes whole seconds as `InboundMessageSecs`,
    `SharingRoundSecs` and `UnpairAckSecs` (`*uint64`) instead of
    `time.Duration`, which truncated sub-second values to 0.
  - **.NET timeouts.** `Timeouts` values cross unchanged; a negative or
    fractional number of seconds is refused at `Build()` (`FfiBadProto`)
    instead of being clamped to 0 or rounded down.
  - **Checks moved out of the wrappers.** .NET `SetOwnTransports([])` and a
    shared key that is not 32 bytes in the .NET sharing primitives now raise
    `DeRecException` (`InvalidInput`, `FfiBadSharedKey`) from the library
    instead of `ArgumentException`. Go store codecs no longer re-check
    records: shared-key length, per-kind required state fields, unknown kinds
    and channel-record variants are enforced only by the library, which now has
    tests for each.
  - **Legacy shapes.** .NET no longer reads `transport_uri`, a missing
    `protocol`, or `version` as a catch-up's `local_version`, and passes
    `StateItem` fields through as written (a null replica set stays null). The
    library never emits those shapes; reading rows written by older versions
    stays in the core.
  - **`unpairAck` names.** Web/Node.js `withUnpairAck` accepts exactly
    `"required"` or `"not_required"`; the aliases and case-insensitive matching
    are gone. React Native forwards the name and the library validates it.
  - **No logging from the library.** Web/Node.js `process()` no longer writes
    to `console.error`; failures arrive only through the rejected promise.

- **Changed: an application must give at least one own transport.**
  *(breaking for Go and React Native; every SDK now behaves alike)*

  A node with no endpoint cannot be reached by any peer: every pairing message
  advertises it, and every later reply is sent to it. The Rust builder, the
  Node.js/web SDKs and .NET already refused an empty list, but the FFI
  constructor used by Go and React Native accepted one and advertised a
  placeholder empty URI until `setOwnTransports` was called. `build()` / `New`
  now refuses an absent or empty list in every SDK with the library's
  `InvalidInput` error (.NET used to throw `InvalidOperationException`, and
  Node.js/web `BUILDER_MISSING`). `setOwnTransports` still replaces the list
  later, and still refuses an empty one.

- **Changed: every SDK reports the same error codes.** *(breaking; Node.js,
  web)*

  A library error is classified once, in the core, into a category and a
  code. The C ABI carries the numbers and the Node.js/web SDKs carry the names,
  both from that one table, so the same failure reads the same everywhere.
  Codes are lowercase snake_case, as React Native, .NET and Go already
  reported them. Node.js/web codes change:

  | Before | Now |
  |---|---|
  | Every code in `UPPER_SNAKE` | The same name in `lower_snake` (`INVALID_INPUT` → `invalid_input`) |
  | `CONFLICT` | `restore_conflict` |
  | `INVARIANT_VIOLATED` | `invariant` |
  | `DECODE_ERROR` / `ENCODE_ERROR` from the library (category `protobuf`) | `protobuf_decode` / `protobuf_encode` |
  | `PAIRING_ENCRYPTION` | `encryption` |
  | `CONTACT_MESSAGE_KEYGEN` / `PAIR_REQUEST_KEYGEN` | `keygen` |

  Errors a binding raises before a value reaches the library keep their own
  category: `wasm` in Node.js/web (for example `decode_error`,
  `invalid_unpair_ack`) and `ffi` in React Native, .NET and Go (the `ffi_*`
  codes).

- **Changed: a transport endpoint names its protocol everywhere an
  application sees one.** *(breaking; every SDK)*

  Node.js/web and React Native took `"https"` / `"grpc"` when building and in
  `setOwnTransports`, but `0` / `1` in `UpdateChannelInfo` params, in every
  event's `transports` / `updated_transports`, and in the `restore` input, so
  an endpoint read from an event could not be passed back as it was. Every
  app-facing endpoint is now `{ uri, protocol: "https" | "grpc" }`: the event
  JSON every SDK decodes carries the name, `restore` takes the name, and the
  TypeScript packages share one `Endpoint` type. .NET and Go decode the name
  into their typed protocol, through the core's
  `derec_transport_protocol_name` / `_discriminant`. FFI inputs
  (`own_transports`, `set_own_transports`, `UpdateChannelInfo` params) accept
  the name or the discriminant. Stored channel records and the primitives'
  message types keep the discriminant.

- **Changed: .NET and Go hand out typed ids, roles, statuses and sender
  kinds.** *(breaking;
  .NET, Go)*

  - Every `u64` id on an event, on the recovered `Secret` and on flow params
    is `ulong` / `uint64` instead of a decimal string, so an id from an event
    goes straight into a method that takes one. The JSON exchanged with the
    core is unchanged, and ids up to `u64::MAX` round-trip exactly.
  - A replica member's `Role` is the typed `ReplicaRole` instead of a
    string; any role other than `"Source"` / `"Destination"` fails to decode.
    .NET `ReplicaRole` serializes by name.
  - `RejectAsync` / `Reject` take the protobuf `StatusEnum` instead of a raw
    integer, as Rust and TypeScript do.
  - Go `PairingParams.Kind`, `Event.Kind` and `Event.SenderKind` are the typed
    `protocol.SenderKind` instead of `int32`, and `pairing.SenderKind` is the
    same type, as .NET and TypeScript have one `SenderKind`. The wire value is
    unchanged.
  - Go `Share` loses `ReplicaID`, which no other SDK has and the library
    never filled.
  - The `status` of `ShareRejected`, `UnpairRejected`, `PrePairRejected`,
    `ChannelInfoUpdateRejected`, `ReplicaSyncRejected` and `ReplicaSecretAcked`
    is the typed `StatusEnum` in every SDK (it was a raw integer in .NET, Go
    and the TypeScript typings), the same type `reject` takes.
  - .NET omits `communication_info` for a helper or member with no entries
    when it sends a recovered `Secret` to `RestoreAsync`, as the core does,
    instead of writing `{}`.
  - .NET and Go pass `CommunicationInfo` to the core as the config's
    `communication_info` JSON object instead of encoding the protobuf
    themselves, so only the core knows its wire format.

- **Changed: every secret store answers a broadcast in one call.**
  *(breaking; .NET, Go, React Native, FFI)*

  The core reads every channel's secret for a broadcast (protect-secret,
  discovery, verification, update-channel-info) through the store's batch
  read. Node.js/web already called the application's `loadMany`, but the C
  ABI had no slot for it: the FFI SDKs read one channel at a time, .NET and Go
  had no batch method, and React Native required a `loadMany` it never called.
  `SecretStoreCallbacks` now has a `load_many` slot right after `load`, and
  .NET `ISecretStore.LoadMany`, Go `SecretStore.LoadMany` and React Native
  `SecretStore.loadMany` are called once per broadcast. The store returns one
  entry per requested channel, in request order, with null where nothing is
  stored; the library pairs the entries with channels, refuses an answer of
  the wrong length, and decides whether a missing entry is an error.
  `loadMany` no longer takes a `missingPolicy` argument in TypeScript.

- **Fixed: Node.js/web could not release a protocol through the typings.**
  *(bug fix; Node.js, web, React Native)*

  `DeRecProtocol` and `DeRecProtocolBuilder` live in the library's memory,
  which the JavaScript garbage collector does not reclaim in time to rely on.
  The runtime had `free()`, but the TypeScript declarations omitted it, and a
  second call threw. Both classes now declare `free()` and
  `[Symbol.dispose]()` (so `using` works), releasing twice is a no-op as with
  .NET `Dispose` and Go `Close`, and React Native's `DeRecProtocol` gains
  `[Symbol.dispose]()` too.

- **Tests: the parity guards compare declarations, not names.** *(tests)*

  A guard passed when a name appeared anywhere in an SDK's file, which is how
  a secret-store `LoadMany` required by React Native but never called got
  through. The guards now read each declaration (interface, class, record,
  struct) and compare its members both ways against the Rust source: store
  interfaces and their parameter names, protocol and builder methods, and
  record fields. A store member an SDK declares but its bridge never calls
  fails. The expected surface is derived from the Rust `pub fn`s of the
  protocol, the builder and the primitives, so a public Rust item with no FFI
  or WASM export fails unless it is listed with a reason. The .NET smoke now
  checks every section of `wire_golden.json`, and every SDK fails when the
  fixture gains a section it does not check.
  TypeScript `ChannelStore.linkChannel` now names its edge ends `a`, `b`, as
  the Rust trait does; only the parameter names change.

  `make all` now also lints with every feature enabled, which reaches the C
  ABI layer and the logging call sites that the default-feature run skipped,
  and checks formatting and lints in the SQLite and Postgres smoke crates,
  which sit outside the workspace.

- **Changed: `restore` skips a peer it cannot reach instead of refusing the
  whole secret.** *(breaking; every SDK)*

  A channel with no transport endpoint is useless, and a recovered roster can
  legitimately carry one — a legacy v2 helper whose URI scheme this library
  does not serve. `restore` refused the whole secret for it. It now writes no
  channel for that helper or replica member, restores everything else, and
  reports each skipped peer as a new `PeerNotRestored { channel_id,
  replica_id?, reason: "NoTransports" }` event (.NET `PeerNotRestoredEvent`,
  Go `EventTypePeerNotRestored`). A channel already at a skipped peer's id is
  neither a conflict nor torn down. Skipped peers are still validated, and
  every key, replica id and role is now checked before any store write; a bad
  helper key used to be found after earlier helpers were saved. The restore
  input accepts an absent or `null` `transports` as an empty list.

- **Changed: the pairing primitives enforce parameter-range compatibility
  themselves.** *(breaking; every SDK)*

  Only the protocol handlers checked that two peers' parameter ranges
  overlap, so an application pairing through the primitives skipped a rule of
  the protocol. `request::extract` and `response::process` now take the local
  `ParameterRange` (C ABI: `extract_pair_request` /
  `process_pair_response_message` gain `parameter_range_ptr/len`; .NET, Go and
  TypeScript `Extract` / `Process` gain a parameter-range argument), and
  `response::produce` refuses a request whose range does not overlap. All
  refuse with `incompatible_parameter_range`. `check_compatibility` is no
  longer public, so no binding can skip it.

- **Changed: one contact codec, in the core, for every SDK.** *(breaking;
  every SDK)*

  The contact message leaves the device as bytes (a QR code) and comes back
  as the scanner's pairing input. The encoding lived in the bindings and
  differed by SDK: .NET encoded it with its own protobuf library, Go had only
  a validator and no typed contact. New `primitives::pairing::request::
  encode_contact` / `decode_contact` are the single codec, both refusing a
  contact that breaks its mode's invariants, exposed as
  `Pairing.Request.EncodeContact` / `DecodeContact` (.NET),
  `pairing.Request.EncodeContact` / `DecodeContact` with a typed
  `pairing.ContactMessage` (Go), and `primitives.pairing.request.
  encode_contact` / `decode_contact` (Node.js, web, React Native). Removed:
  `validate_contact_message` (C ABI), `pairing_contact_message_validate`
  (WASM), Go `pairing.Request.Validate`, and .NET `ContactMessage.
  ToProtoBytes` / `FromProtoBytes`. Bytes that are not a contact now fail with
  `protobuf_decode` everywhere.

- **Tests: the web smoke runs unattended in `make all`.** *(tests)*

  It ran only when someone opened it in a browser, so `make all` never
  exercised the web package. `smoke-tests/web/run_test.sh` now builds and
  type-checks the suite, serves it, and runs it in headless Chromium through
  Playwright — the page fetches the `.wasm` over HTTP as an application does —
  and fails unless the page reports `DEREC_SMOKE_RESULT: PASS`, the same
  convention as the React Native on-device run.

- **Removed: `UserSecrets.replicas`.** *(breaking; Rust)*

  The field was written on every publish, receive and restore but never read:
  the replica group a version carries is rebuilt from the channel store each
  round, and every binding already dropped it when loading a snapshot. It also
  carried the group's shared key, so a store persisting the whole snapshot
  kept a second copy of that key for nothing. No wire or storage format
  changes.

- **Fixed: Node.js/web `restore` errors had no or the wrong `category`.**
  *(bug fix; Node.js, web)*

  `restore_conflict` carried no `category`, and `already_restored` and
  `invariant` reported `wasm`. They now carry `input` / `invariant` like every
  other library error, and `DeRecError` declares the conflict's `channel_ids`.

- **Fixed: TypeScript declared `communication_info` as always present.**
  *(bug fix; Node.js, web, React Native)*

  The library omits an empty map, so the helper and replica-member
  `communication_info` fields of `SecretRecovered` and the replica events are
  now optional (`communication_info?:`). `restore` accepts the field absent.

- **Fixed: numeric ids were truncated or defaulted instead of rejected.**
  *(bug fix; Node.js, web, every FFI SDK)*

  `restore` read an empty `channel_id` or `replica_id` as 0; it now rejects an
  empty, absent or non-decimal id (`invalid_recovered_secret`), and WASM and
  FFI share one decoder. Node.js/web ids, flow kinds and versions given as a
  fractional, negative, non-finite or unsafe number now throw `decode_error`.
  `removeExpiredChannels` takes a `u64` (`bigint`, safe-integer `number` or
  decimal string) instead of a `u32`.

- **Fixed: React Native lost precision and set `communication_info` late.**
  *(bug fix; React Native)*

  `withParameterRange` bounds above 2^53 were rounded; they now cross as
  decimal strings. `withCommunicationInfo` applies at construction instead of
  through a setter queued after `build()`. The C++ layer no longer decodes
  `TransportProtocol` protobuf; endpoints arrive from the library as JSON.

- **Added: FFI config and transport helpers.** *(additive; FFI)*

  The `derec_protocol_new` config accepts a `communication_info` JSON object
  (rejected together with a non-empty proto buffer); `auto_accept` flows and
  `parameter_range` bounds are individually optional, and bounds may be decimal
  strings; `unpair_ack` accepts `"required"` / `"not_required"` as well as
  `0` / `1`. New `derec_transport_endpoints_json` decodes a transport `send`
  endpoint buffer into `[{ protocol, uri }]`.

- **Docs.** Corrected the FFI `derec_protocol_new` and `derec_protocol_restore`
  docs; the WASM API docs (example, flow kinds 0–8, event table, seven
  required setters); the restore error codes (`store_error`, not `STORAGE`);
  the web README's `init` import (a named export); the .NET README
  (`ContactMode.NoKeys`, replica example); the Go docs and README; and the
  React Native `Transport.send` signature.

### 0.0.5

Verification was reachable but not usable outside the simplest case: a replica
could not check the helpers holding the vault it mirrored, a member that caught
up by pulling could never check anything, and a restored owner accused healthy
helpers of holding corrupt data. Nothing here changes an API.

- **Fixed: a replica destination could not verify the helpers holding the vault
  it mirrored.** *(bug fix; no API change)*

  Verification is a round trip over exact bytes: a helper answers a challenge
  with `SHA-384(share ‖ nonce)` over the share it stores, and the owner
  recomputes that hash from the copy it recorded when it distributed. A
  destination records nothing when it distributes, because it never
  distributed — so the mirrored payload carries the per-helper share map for
  exactly this purpose.

  That map was decoded, surfaced on `ReplicaSecretReceived` /
  `ReplicaSecretInstalled`, and then dropped. Nothing wrote it to the share
  store. A destination that took over a mirrored vault could therefore
  challenge every helper and receive every answer, and reject all of them with
  `no committed share stored for this channel/version — cannot verify proof`.
  It held a secret it could read and recover from but not check — one of the
  four things an owner is expected to be able to do.

  `hydrate` now persists the map as owner-side tracking shares, under the
  local partition at the same `(channel_id, version)` keys the source used. A
  share naming a channel the roster does not list is refused rather than filed
  against a helper this device has no channel or key for.

  A second defect sat behind it. A helper holds exactly one endpoint per
  channel — the device that paired with it — so a challenge from a group member
  has to advertise its own endpoint or the answer is routed to whoever paired.
  For a destination verifying a mirrored vault that is the *source*, which
  drops the response as unsolicited while the challenger waits. `VerifyShares`
  now carries this device's endpoint whenever a replica group exists, matching
  what the helper leg of `ProtectSecret` has always done.

  An empty map stays legitimate: a round below `threshold` runs no split, so
  the source tracked nothing either and the version is equally unverifiable on
  both devices.

- **Fixed: a member that caught up by pulling could never verify its helpers.**
  *(bug fix; wire-compatible new field on the replica payload)*

  A member that falls behind pulls the current state from a peer instead of
  waiting for a push. That answer deliberately carried no share map, on the
  grounds that shares are derived per publishing round and a member does not
  persist them — which is no longer true, and made *how* a member became
  current decide whether it could verify anything.

  A catch-up answer now carries the share map, served from the answerer's own
  tracking rows. Whatever the answerer can verify, the asker can verify after
  hydrating.

  Fixing it exposed a version-keying hazard. A catch-up asks for one version
  and is answered with whatever the peer holds, so the two routinely differ,
  and `GetShareResponseMessage.version` echoes the *request*. Committing the
  answer under that value already mis-dated the snapshot; doing it to a share
  map would key a helper's share to a version it never held, and verification
  would then hash the wrong bytes and report a healthy helper as corrupt.
  `ReplicaSecretPayload` therefore gained a `version` field (tag 4) naming the
  version its `secret` and `shares` belong to, and the receiver commits that.
  A writer predating the field sends `0`, and the receiver falls back to the
  enclosing message's version — which is what that writer meant. On a push,
  where the sender writes both, a disagreement between the two is refused
  rather than guessed.

- **Fixed: `restore` wrote a fabricated tracking share, so verification accused
  healthy helpers of holding corrupt data.** *(bug fix; no API change)*

  Restore persisted an empty owner-side `Share` at the recovered version.
  Verification found that row, hashed zero bytes against the nonce, compared it
  with the helper's hash of the real share, and reported `verification proof is
  invalid` — blaming the helper for a mismatch the owner had manufactured. An
  application sweeping its helpers would mark every one of them corrupt and
  prompt the user to re-provision over nothing.

  The row is gone. Verification at the recovered version now reports honestly
  that this device holds no reference bytes. It cannot hold them: a proof is
  over the exact bytes a helper stores, and recovery cannot attribute a
  collected share to a canonical helper channel — the VSS x-coordinate is a
  random field element and `GetShareResponseMessage` carries no channel id.

  The way back to a verifiable state is to publish. `start(ProtectSecret)`
  derives `recovered_version + 1` from the snapshot restore commits, writes real
  tracking shares as it distributes, and verification at that version behaves
  as it does for an owner that never recovered. Note that a restored device
  whose roster carries a replica group cannot publish until the application
  configures a `replica_id` the roster names — restore does not adopt one,
  since claiming the lost device's identity is a takeover with its own
  convergence rules.

- **Fixed: `DeRecShareStore::save` documented an invariant that contradicted the
  rest of the trait, and three store implementations encoded it.**
  *(bug fix; no API change — but read this if you wrote a share store)*

  `save` said `share.secret_id` "must match the partition key `secret_id` —
  implementations may assert this". `load_many`, four methods above it, says the
  opposite and is the one that is right: `secret_id` is a **partition**, a
  helper holds shares belonging to other people's secrets, and
  `Share::secret_id` is the only thing that distinguishes them. The two are
  equal only when a device happens to hold its own secret.

  Both readings shipped. The SQLite and PostgreSQL reference stores added a
  `debug_assert_eq!` that fires on the ordinary case of a helper holding
  someone else's share. The Rust binding's in-memory store keyed rows on
  `share.secret_id` while every read filtered on the partition, so writes
  landed where no read looked — a store that silently discarded everything it
  was given, and with it every helper-side verification and recovery answer.

  The doc now states the rule the trait actually relies on, and all three
  implementations follow it. **If you wrote a share store, check that `save`
  keys on the `secret_id` argument and carries `share.secret_id` alongside as
  data.** An assertion that the two are equal should be removed.

### 0.0.4

- **The protocol schema now ships inside every published artifact.**
  *(new capability; no breaking change)*

  Nothing published before this release carried a usable copy of the `.proto`
  definitions. `derec-proto` did include them in its `.crate`, but nothing
  told a dependent where cargo had put them; the .NET, Go, Node, React Native
  and web packages shipped none at all. Anyone writing a gRPC transport, or
  generating types for a language with no DeRec SDK, had to copy the files
  out of a `lib-derec` checkout and keep them in step by hand — which is what
  consuming applications ended up doing, one of them with fifteen files.

  **Rust.** A default-off `descriptor` feature on `derec-proto` exposes the
  schema as a compiled file descriptor set: `descriptor::FILE_DESCRIPTOR_SET`
  is the full import closure, including the well-known types it imports, and
  `descriptor::transport_descriptor()` narrows that closure to
  `derectransport.proto`. Generating a `DeRecTransport` client and server no
  longer involves a `.proto` file at all:

  ```toml
  [dependencies]
  derec-proto = "0.0.4"

  [build-dependencies]
  derec-proto = { version = "0.0.4", features = ["descriptor"] }
  tonic-prost-build = "0.14"
  ```

  ```rust
  // build.rs
  tonic_prost_build::configure()
      .build_server(true)
      .build_client(true)
      .extern_path(".org.derecalliance.derec.protobuf", "::derec_proto")
      .compile_fds(derec_proto::descriptor::transport_descriptor())?;
  ```

  The `extern_path` is what binds the generated service to this crate's own
  `DeRecMessage`; without it you get a second, structurally identical message
  set that will not unify with the first. Because the feature carries bytes
  rather than file paths, it resolves the same way under `cargo vendor`, a
  relocated `CARGO_HOME`, registry mirrors and `--offline`.

  Enable it on the **build-dependency only**, as above. The descriptor is
  ~122 KB and `derec-library` compiles to WebAssembly for the Node.js and web
  SDKs; with resolver v2 or later, build-dependency features are not unified
  with normal-dependency ones, so the bytes stay in your build script and out
  of your binary. That is also why the feature is off by default.

  **Every other SDK.** Each package now carries the same schema as a flat
  directory of 18 `.proto` files plus the descriptor:

  | SDK | Where |
  |-----|-------|
  | Go | package `derecpb/schema` — `FileDescriptorSet []byte` and `Proto embed.FS` |
  | Node.js, web, React Native | `proto/` and `derec_descriptor.bin` at the package root |
  | .NET | `schema/proto/` and `schema/derec_descriptor.bin` in the `.nupkg` |

  Every import in the schema is a bare filename, so the flat directory
  resolves the whole closure with a single include root — `protoc -I proto`,
  with no second path to supply. The descriptor is compiled with source info,
  so code generated from it keeps the protocol's doc comments.

  The schema has no version of its own, deliberately: each bundle is
  generated from the sources of the artifact shipping it, so `0.0.4` of any
  package carries `0.0.4` of the schema and there is no second version line
  to reconcile.

### 0.0.3

> **Every symbol this release deprecates is removed in 0.0.5.** One horizon for
> the whole wave, in every binding: the singular `transportProtocol` proto field
> in all four messages, `with_own_transport` / `set_own_transport` and their SDK
> counterparts, `with_unsafe_http`, and
> `TransportValidationError::UnknownProtocol` (replaced by `UnsupportedProtocol`).
> Individual deprecation notes repeat the version so a compiler warning carries
> it, but there is only one date to plan against — nothing deprecated here
> survives past 0.0.5.
>
> *Correction:* 0.0.5 shipped with the wave still in place. It was removed in
> 0.0.6 — see that release.

- **Published binaries no longer embed the release machine's paths, and the
  React Native package is a quarter smaller.** *(no API change)*

  `panic!`, `unwrap()` and `expect()` compile their source location into the
  binary as ordinary read-only data, via `core::panic::Location`. For
  dependency and standard-library code that path is absolute, so every
  artifact carried strings like
  `/Users/<someone>/.cargo/registry/src/index.crates.io-*/serde_json-1.0.151/src/de.rs`
  — 63 in each wasm bundle, 70 in the Go shared libraries, over a thousand in
  each React Native archive. That leaks information about the build machine
  and is why two machines could not produce identical output from one commit.

  Every packaging script now passes `--remap-path-prefix`, from a shared
  `scripts/lib/build-env.sh` so a script run on its own behaves like the
  Makefile. All shipped artifacts now report zero.

  Separately, the React Native static archives ship without debug sections.
  Cargo's `profile.strip` cannot do this: it is a link-time setting, and a
  `.a` is an archive of object files that is never linked — which is why the
  Go and .NET shared libraries were already clean while the archives were not.
  The scripts strip them after staging instead, keeping the symbol table so
  the consuming app still links. The package goes from 171.8 MB unpacked
  (50.2 MB packed) to 129.0 MB (40.5 MB).

- **Removed `DeRecProtocol.ProcessAndAcceptAllAsync` from the .NET SDK.**
  *(breaking: .NET only)*

  It was a test helper on the shipped surface — its own doc said it mirrored
  the Node smoke suite's `processAll`, and that helper is private to the test
  in all four other SDKs. Every one of its 32 callers was in
  `smoke-tests/dotnet`, and it is now an extension method there, so those call
  sites are unchanged.

  It should not have been public. Accepting every `ActionRequired` whatever its
  kind defeats the point of that event, which is where an application applies
  its own admission control — share-size caps, rate limits, a user declining.
  `AutoAcceptPolicy` is the supported way to opt into automatic acceptance and
  is selective per flow kind, so this was also a second, weaker spelling of a
  feature the library already had.

  **Migration:** call `ProcessAsync` and accept the `ActionRequiredEvent`s you
  want, or build with `WithAutoAccept(AutoAcceptPolicy.All())` and let
  `ProcessAsync` handle them.

- **The SDK API surface is now guarded by a test.** *(no API change)*

  `enum_fixture.rs` holds the SDKs to the core's enum *members* and
  `dto_field_parity.rs` to its message *fields*. Neither covered the API — the
  protocol methods, builder options, flow parameter types and store methods —
  which is where the parity pass above found four divergences with every suite
  green, because nothing linked an SDK's method list to the core's.

  `api_surface_parity.rs` and `fixtures/api_surface.json` are that link, and
  check both directions. A method, option, flow or store method that exists in
  the core and is absent from the fixture fails; `DeRecFlow` is matched with no
  wildcard arm, so a new flow fails to *compile* there. Anything the fixture
  names and an SDK does not declare fails, naming the SDK.

  It matches declarations rather than identifiers, which is what makes it
  worth having: the gap that motivated it was Go holding `SecretID` as a field
  on the input `Config` while the constructed protocol had no such accessor, so
  a token search finds the name four times and reports a method that does not
  exist. For the TypeScript packages a helper must appear in *both* the
  declaration file and the runtime file — present in `index.d.ts` and absent
  from `index.js` type-checks and hands the caller `undefined`.

  **The same file now holds this document to the source.** Three further
  checks: every `SomeError::Variant` named in this changelog must resolve,
  every `#[deprecated]` must name the wave's single removal version, and every
  deprecated symbol must appear here at all. A retired spelling is allowed only
  where it explains its own rename, which the fixture records as a
  `replaced_by` that has to appear in the same paragraph — allowlisting the
  bare name would pass the defect this exists for, since describing
  `NoCommonTransport` as current behaviour was wrong precisely because it was
  named *alone*.

  Both defects it was written for shipped and were found by reading: a renamed
  error variant described as current, and a deprecation wave that named two
  removal versions because the notes were written weeks apart. On its first run
  it found a third — the deprecated C export
  `derec_protocol_set_own_transport` was absent from this document entirely, so
  a consumer hitting the compiler warning had nothing to search for.

  It reads this file and the deprecation notes; it does **not** read rustdoc.
  `cargo doc` catches broken intra-doc links but not names written in plain
  backticks, which is how the stale references fixed below were written.

- **SDK parity pass.** Four divergences closed after auditing every SDK's
  surface against the core.

  `channelFilterMatches` is now exported from the Node, web and React Native
  packages. .NET and Go already shipped a `Matches` helper on the filter; the
  three TypeScript surfaces did not, so a store that wanted to filter in memory
  had to re-derive the empty-means-unrestricted and exclude-after-`ids` rules by
  hand. That is the binding where a store is *most* likely to need it, since
  TypeScript cannot force the filter parameter to be taken at all.

  Go gained `DeRecProtocol.SecretID()`. The other four SDKs let you ask a
  constructed protocol which secret it manages; Go exposed it only on the
  `Config` you passed in, so a caller had to retain that value.

  Go gained `ReplicaDiscoveryParams`. .NET and the TypeScript surfaces each
  declare an empty params type for this flow deliberately, so that every
  `FlowKind` has one; Go took `nil` and nothing else. `Start` now accepts
  either.

  Go's `Start` doc comment listed the params types and omitted
  `UnpairReplicaParams` and `ReplicaDiscoveryParams`.

  Verified at parity and unchanged: all 14 protocol methods, all 15
  builder/config options, all 9 flow param types, all 6 store traits' methods,
  all 42 `DeRecEvent` variants, all 8 `AutoAcceptPolicy` fields, and the 6
  primitive families across all five SDKs.

- **The library now enforces `ChannelFilter` itself; a store that ignores it is
  slow, not wrong.** *(bug fix; the contract loosened, no API change)*

  0.0.3 shipped the filter with "implementations must apply it — it is not a
  hint", and the protocol then acted on the returned rows as though that held.
  It does not hold on the TypeScript bindings: TypeScript accepts a function of
  fewer parameters where more are declared, so a channel store written against
  0.0.2 satisfies the 0.0.3 `ChannelStore` interface and compiles clean under
  `--strict`. Rust, Go and .NET break at compile time; Node, web and React
  Native do not.

  Several call sites trusted the filter for correctness rather than speed:

  - the responding side of an unpair narrowed by `ids: vec![target]` and took
    the first row, so a non-filtering store would flag **a different member**
    as leaving — and the completing roster would then delete it. "Evict X"
    silently evicted Y.
  - `remove_expired_channels` narrowed by `status: [Pending]` and deleted what
    came back, so a non-filtering store would delete **paired** channels and
    their pairing secrets. It runs inside `process()` by default.
  - `reconcile` narrowed by `status: [Unpairing]`, which is half of the
    two-part removal safety rule; without it the rule was "absent" alone.
  - discovery's catch-up source and Source-election lookups took the first row
    of a by-id and a by-role listing.

  Every internal listing now goes through a wrapper that re-applies the filter
  to whatever the store returned. One mechanism, every binding, and a store
  that pushes the filter down loses nothing — the re-check is a no-op over rows
  that already satisfy it. Under the `logging` feature, a store that returns
  excluded rows is reported at `warn` — it only fires when a store is not
  honouring its contract, so it is silent for a correct one.

  **This is a one-way guarantee, not a validation of your store.** Dropping
  rows can enforce an upper bound — nothing the filter excluded is acted on —
  but it cannot recover a row you omitted. A store that returns *fewer* rows
  than the filter selects is still wrong, in a way nothing in the library can
  detect: the protocol simply fails to act, skipping a publish or missing a
  departure. Nor is the `secret_id` partition policed, since a record does not
  carry the key it is stored under.

  A JS store that deliberately ignores the filter is driven through the WASM
  bridge in the Node smoke suite, since the TypeScript hole is the case the
  backstop exists for and the Rust unit tests cannot reach it.

  **Nothing to change in your store**, and the guidance on what to write has
  been turned the right way up. The docs previously opened with "apply the
  filter in your query rather than listing everything and discarding rows",
  which points every implementer at the one direction that can fail silently.
  They now say what the backstop actually makes true: **returning every record
  under the `secret_id` is correct**, and pushing the filter into a query is an
  optimization to opt into when the transfer cost is worth re-expressing these
  semantics in a query language by hand.

  That asymmetry is the whole point. Returning too *many* rows costs only the
  transfer; returning too *few* is undetectable at runtime. Recommending the
  risky direction by default was backwards.

  **Conformance vectors ship for the direction that can go wrong.**
  `library/tests/fixtures/channel_filter.json` is a table of
  `(records, filter, expected)` cases covering the clauses a hand-written
  pushdown gets subtly wrong: empty-means-unrestricted per field, `role` as an
  optional rather than a list, `exclude` applied *after* and overriding `ids`,
  and ids above 2^53 where a binding that parses them as numbers matches the
  wrong record. Rust, Go, .NET and the TypeScript SDKs each drive the same
  table against their own predicate, so a binding that drifts fails against the
  fixture rather than against another binding. A store that pushes the filter
  down should be driven through it too — that is what makes the optimization
  checkable by the party who has to get it right.

- **Fixed: two deprecation notices showed no migration.** The `set_own_transport`
  and `with_own_transport` doc examples had an identical "before" and "after",
  from a search-and-replace that caught the wrong line too. Both now show the
  singular call being replaced by the plural one.

- **Fixed: two doc comments described an API that does not exist.** *(docs only)*

  `DeRecProtocol`'s `own_transports` and `auto_reply_to` fields both referred
  to a `first_own_transport()` accessor. It was planned during the
  transport-negotiation work and never landed, but the documentation written
  against it did. The `auto_reply_to` comment was stale twice over: it
  described the outbound `reply_to` as a single endpoint on the one field this
  release changed to a list, so it stated the opposite of what shipped.

- **Fixed: a replica destination reported every roster as a first install.**
  *(bug fix; no API change)*

  `ReplicaSecretInstalled` and `ReplicaSecretReceived` tell an application
  whether to run its first-install logic, and the choice is made by asking
  whether a user-secret snapshot already exists. That question was asked
  against the **sender's** `secret_id`, taken off the wire, while `hydrate`
  wrote the snapshot under the receiver's own `secret_id`. A destination is not
  required to have been configured with the sender's id — and typically is not
  — so the lookup landed in a partition this device never writes, came back
  empty every round, and every version arrived as `ReplicaSecretInstalled`.

  Two neighbouring reads had the same defect: the `was_source` check that
  decides whether a roster promoted this device, and the ephemeral-key cleanup
  after an admission handover. All three now use the local partition.

  Events and acknowledgements are unchanged: their `secret_id` is documented as
  echoing the inbound request, and still does.

- **Channel-store listings take a filter, so stores stop shipping rows the
  protocol discards.** *(breaking: `DeRecChannelStore` and every SDK's channel
  store, plus two FFI callback signatures)*

  `helpers()` and `replicas()` used to return everything under a `secret_id`,
  leaving the caller to filter by status and role — after the rows had already
  crossed the wire. Both now take a filter and push that work into the store:

  ```rust
  // before
  let members = channel_store.replicas(secret_id).await?;
  let targets: Vec<_> = members.into_iter()
      .filter(|m| m.status == ChannelStatus::Paired
                  && m.role == ReplicaRole::Destination
                  && Some(m.replica_id.0) != own)
      .collect();

  // after
  let targets = channel_store.replicas(secret_id, ReplicaFilter {
      status: vec![ChannelStatus::Paired],
      role: Some(ReplicaRole::Destination),
      exclude: own.map(ReplicaId).into_iter().collect(),
      ..Default::default()
  }).await?;
  ```

  The filter is one generic type with two aliases, so both listings have the
  same shape:

  ```rust
  pub struct ChannelFilter<Role, Id> {
      pub ids: Vec<Id>,                 // restrict to these; empty = all
      pub status: Vec<ChannelStatus>,   // allow-list; empty = any
      pub role: Option<Role>,           // None = any
      pub exclude: Vec<Id>,             // applied last, overrides `ids`
  }
  pub type ReplicaFilter = ChannelFilter<ReplicaRole, ReplicaId>;
  pub type HelperFilter  = ChannelFilter<SenderKind, ChannelId>;
  ```

  **Every empty value means "do not restrict", so `Default::default()` is the
  old unfiltered behaviour** — that is the whole migration for a caller that
  wants everything.

  **Returning everything and ignoring the filter is correct** — see the
  enforcement entry above, which is what makes that true. A store *may* express
  the filter as a query instead — a `WHERE` clause, a key-condition expression
  — to avoid moving rows the caller will drop, which costs bandwidth everywhere
  and real money on a metered backing such as DynamoDB that bills by bytes
  read. That is an optimization, and one to verify against the shipped
  conformance vectors: the library can drop rows you should not have returned
  but cannot recover one you never did. A backend that would rather not think
  about it can list and call `ChannelFilter::matches`, which is the same
  predicate the library re-checks with.

  Migrating an implementation:

  | binding | signature |
  | --- | --- |
  | Rust | `fn helpers(&self, secret_id: u64, filter: HelperFilter)` |
  | .NET | `IEnumerable<HelperChannel> ListHelpers(ulong secretId, HelperFilter filter)` |
  | Go | `ListHelpers(secretID uint64, filter HelperFilter) ([]HelperChannel, error)` |
  | Node / web / React Native | `listHelpers(secretId: string, filter: HelperFilter)` |

  `replicas` / `ListReplicas` / `listReplicas` change identically, taking a
  `ReplicaFilter`. Each binding ships a `Matches` helper and an unrestricted
  value (`Default::default()`, `HelperFilter.Any`, the zero struct, or an
  all-empty object).

  **FFI.** `list_helpers` and `list_replicas` gain a `(filter, filter_len)`
  pair carrying the filter as JSON, ahead of the existing out-parameters. The
  buffer is owned by the caller and valid only for the duration of the call.
  On the WASM bridges the filter arrives as a plain object, with ids as decimal
  strings.

  **Two lookups moved off listings entirely.** Where a caller wanted one member
  by id and had the channel to hand, it now calls `load(ChannelQuery::Replica)`
  rather than scanning a roster.

  The bundled SQLite and Postgres stores project `status` and `role` out of the
  record blob into indexed columns and filter in SQL, so the pushdown is real
  rather than a parameter nobody honours. **Their schemas changed**; the
  migrations in `smoke-tests/{sqlite,postgres}/migrations` are updated.


- **Two replica flows are renamed to the protocol's own vocabulary.**
  *(breaking: enum variants in every SDK, and one event's wire name)*

  Neither `SyncCheck` nor `RemoveReplica` named anything the protocol has.
  Each is an existing flow applied to the replica group rather than to a
  helper, and they are now named that way:

  | before | after |
  | --- | --- |
  | `DeRecFlow::SyncCheck` | `DeRecFlow::ReplicaDiscovery` |
  | `DeRecFlow::RemoveReplica` | `DeRecFlow::UnpairReplica` |
  | `DeRecEvent::SyncCheckComplete` | `DeRecEvent::ReplicaDiscoveryComplete` |
  | `StateKind::PendingSyncCheck` | `StateKind::PendingReplicaDiscovery` |
  | `SyncCheckReport` | `ReplicaDiscoveryReport` |

  A replica catch-up round travels as `GetSecretIdsVersions` — the discovery
  message family — and a replica removal travels as `UnpairRequest`. The names
  now say so, and match the `handlers/replicas/{discovery,unpairing}.rs`
  modules that implement them.

  Renamed to match across all five SDKs: `FlowKindReplicaDiscovery` /
  `FlowKindUnpairReplica` and `ReplicaDiscoveryParams` / `UnpairReplicaParams`
  (Go), the corresponding flow records and event types (.NET), and the
  `FlowKind` members, params interfaces and event union members (Node, web,
  React Native).

  **Wire impact is limited to one string.** The flow kind crosses the FFI as a
  number (`7` and `8`, unchanged), and `StateKind::PendingReplicaDiscovery`
  keeps discriminant `4`, so persisted state needs no migration. The one
  visible change is the event's `type` field: `"SyncCheckComplete"` becomes
  `"ReplicaDiscoveryComplete"`. Applications matching on that string must
  update it.

  `ReplicaRemoved` and `SelfRemovedFromGroup` keep their names: they describe
  what happened to the member, which is accurate whatever the flow that did it
  is called.


- **`parameter_range` is now configurable from every SDK.**

  The Rust builder has always had `with_parameter_range`, and the WASM
  builder bound it — but it was declared in no SDK's types, and the FFI
  config had no field for it at all. So the pair-negotiation bounds were
  reachable from Rust and nowhere else.

  `ProtocolConfig` gains an optional `parameter_range` object, and the
  setting surfaces as `WithParameterRange` (.NET), `Config.ParameterRange`
  (Go), and `withParameterRange` (Node, web, React Native).

  The WASM binding previously read camelCase keys (`minShareSize`); it now
  reads the snake_case keys of the `ParameterRange` interface every binding
  already declares, so one shape serves both transports. Nothing declared
  the camelCase form, so no typed consumer existed.

- **SDK parity fixes.**

  - `setOwnTransports` was missing from `packages/web`'s declarations. The
    runtime had it — web users just had no types for it.
  - .NET was missing the `StateStore` error category and five error codes:
    `RoleMismatch`, `ReplicaIdConflict`, `MalformedRecoveredSecret`,
    `TransportInvalid`, `NoUsableEndpoint`. Go was missing
    `ReplicaIDConflict` and `NoUsableEndpoint`. All three now enumerate the
    same 16 categories and 50 codes with the same values.
  - `action_kind` was typed as a bare `string` in Node, web and React
    Native, and had no constants in Go. Both now carry the eight-value
    vocabulary (`PendingActionKind` in TypeScript, `ActionKind*` in Go).


- **A device serves at most one endpoint per protocol.** *(breaking for
  configurations advertising two of the same)*

  The endpoint *is* the address peers reach that protocol on, so a second
  entry for the same protocol adds no reach — it contradicts the first, and
  nothing says two peers would resolve the contradiction alike. A list of
  endpoints is a preference order over *distinct* protocols.

  Enforced at two strengths. This device's own endpoints are **refused**:
  `DeRecProtocolBuilder::build` and `set_own_transports` return
  `Error::Transport(TransportValidationError::DuplicateProtocol { .. })`, a
  new variant. A duplicate there is a configuration mistake the application
  can fix, and dropping one silently would advertise something it never asked
  for. A peer's advertised endpoints are **filtered**, first entry winning,
  because the advertisement is untrusted input and failing a whole pairing
  over a resolvable contradiction would discard a usable endpoint.

  Applications advertising several addresses for one protocol must pick one.
  Advertising HTTPS *and* gRPC is unaffected — that is what the list is for.

- **`set_own_transport` now replaces only its own protocol's endpoint.**

  It previously replaced the entire list, so a device serving HTTPS and gRPC
  lost its gRPC endpoint when it re-pointed HTTPS. With one endpoint per
  protocol the argument identifies which entry it replaces, and the rest are
  left alone. The replaced entry keeps its position: changing an address is
  not a change of preference. An endpoint for a protocol not yet served is
  appended.

  This does not withdraw the deprecation — the method is still removed at
  0.0.5, and `set_own_transports` remains the way to change the whole set.
  It is now correct rather than a trap for whatever remains of its life.

  The deprecation reaches every binding in that binding's own mechanism, so
  the warning a consumer sees names a different symbol depending on where
  they stand: `derec_protocol_set_own_transport` in the C header, which
  carries a real `__attribute__((deprecated))` rather than a comment,
  `SetOwnTransport` in .NET and Go, and `setOwnTransport` in Node, web and
  React Native. All of them point at the plural form and all are removed at
  0.0.5.


- **Every `*Started` event now carries the `trace_id` of the round that
  produced it.** *(breaking for exhaustive `match` on `DeRecEvent`)*

  `start` draws one token per call and every request it dispatches carries
  that token on the wire, so a fan-out to five helpers is one trace rather
  than five. The peer echoes it on the response, which is what lets an
  application correlate a round end-to-end.

  Previously each dispatch drew its own token internally and dropped it: the
  caller was handed nothing, and a round had no identity. `ReplicaDiscovery`
  requests carried no `trace_id` at all and now do.

  Added to `PairingStarted`, `DiscoveryStarted`, `ProtectSecretStarted`,
  `VerifySharesStarted`, `RecoverSecretStarted`, `UnpairStarted` and
  `UpdateChannelInfoStarted`. Rust code matching these variants exhaustively
  must bind or ignore the new field; `..` in the pattern is the smallest
  change. On the SDKs the field is additive — it arrives as a decimal string
  (`trace_id` / `TraceId` / `TraceID`), following the same convention as
  `channel_id`, so it survives JS `Number.MAX_SAFE_INTEGER`.

  The `*Failed` events are unchanged: a request that never left carries no
  token to report.


- **`with_auto_respond_on_failure` now does something.**

  The setting shipped in 0.0.2 documented on all five SDKs and read by no
  code: enabling it changed nothing. It is now implemented.

  - **Disabled (the default)** — unchanged. An inbound failure returns
    `Err(ProcessError)` from `process()` and nothing goes on the wire; the
    application decides what to do.
  - **Enabled** — the peer is additionally sent a response carrying a non-`Ok`
    `DeRecResult`. `process()` still returns the same `Err`, so the setting
    governs a side effect rather than the local contract, and application
    error handling does not change with it.

  **Only authenticated failures are answered.** The reply is sent from a point
  where the request has already been decrypted under the channel key, which is
  what proves it came from the peer it names. A message that fails to decrypt
  gets no response at all: answering one would make the device an oracle for
  anyone able to send bytes at it. Role-gate and transport-policy refusals are
  answered, because those happen after decryption.

  Sending the response is best effort — if it fails, the original error still
  reaches the caller rather than being replaced by the delivery failure.

- **Fixed: three SDKs deprecated nothing where the others deprecated a
  symbol.** The single-endpoint setters were marked in some bindings and
  silently fine in others, so whether an application learned its call site
  disappears at 0.0.5 depended on which SDK it used. Now marked everywhere:
  `withOwnTransport` / `setOwnTransport` in the web package (`@deprecated`),
  `WithOwnTransport` in .NET (`[Obsolete]`), and `Config.OwnTransportURI` /
  `Config.OwnTransportProtocol` in Go (`Deprecated:`).

- **Fixed: `NoUsableEndpoint` reached the SDKs under two different names.**
  The WASM bridge reported it as the error code `NO_COMMON_TRANSPORT` while
  the C FFI — and therefore .NET and Go — reported
  `DEREC_CODE_NO_USABLE_ENDPOINT = 121`, so the same condition was
  unmatchable across bindings. The TypeScript code is now `NO_USABLE_ENDPOINT`
  to match the Rust variant and the FFI constant. Neither spelling shipped in
  0.0.2, so nothing depended on the old one.

- **Fixed (.NET): a contact lost its offer list when the SDK re-encoded it.**

  `DeRec.Library.ContactMessage` is the only place in any binding where a
  contact is decoded into a hand-written type and later serialized back — Go
  and the TypeScript SDKs pass the wire bytes through untouched. The record
  had no `SupportedTransports` member, so the round trip
  `CreateContact` → `ContactMessage` → `Request.Produce` silently dropped
  every endpoint but the deprecated singular one, and a .NET responder never
  learned more than one of the initiator's endpoints. `CreateContact` accepts
  a list, so the caller had every reason to believe it had advertised
  several.

  The record now carries `SupportedTransports`, populates it on decode and
  emits it on encode. Nothing detected this before because every test built
  contacts with a single endpoint, for which the lossy and correct paths
  agree; the .NET smoke suite now round-trips a two-endpoint contact and
  asserts both entries survive.

- **The legacy singular `transportProtocol` is deprecated everywhere, and
  `PrePairRequestMessage` gains `supportedTransports`.**

  A peer can serve more than one transport now that gRPC exists alongside
  HTTPS, and it discloses that at pairing. Every pairing message therefore
  carries the list: `ContactMessage` and `PairRequestMessage` already did,
  and `PrePairRequestMessage` joins them at tag 4.

  `UpdateChannelInfoRequestMessage` gains it too, at tag 4: announcing a move
  should be able to name every endpoint you moved to, not one. Its list
  replaces the receiver's stored set outright — unlike a request's `replyTo`,
  this one **is** persisted, because it is how a peer says it has moved.

  The singular `transportProtocol` on all four is marked
  `[deprecated = true]` and **scheduled for removal in v0.0.5**. Until then a
  sender populating the list MUST also fill the singular field with its first
  entry, which the library does for you. The deprecation surfaces as a real
  compiler warning in Rust (prost emits `#[deprecated]`) and in .NET
  (`CS0612`), and as `@deprecated` in the TypeScript declarations.

  **Reading the singular field is now a bug, and deprecation does not say
  so.** A deprecation notice communicates *this is going away*; it does not
  communicate *the meaning of reading this has changed*. This field's meaning
  narrowed from "the endpoint" to "one entry of a list, and possibly absent",
  so a reader that was correct in 0.0.2 now rejects — or fails to reach — a
  peer that advertises only `supportedTransports`. The name, type and runtime
  behaviour are all unchanged, so nothing in any type system points at the
  read sites.

  Every binding therefore ships the resolver the core already used
  internally, so there is a named thing to reach for instead of a field read:

  - **Rust** — `AdvertisedEndpoints::advertised_endpoints()`, implemented for
    all four message types.
  - **.NET** — `ContactMessage.AdvertisedEndpoints()`.
  - **Go** — `derecpb.AdvertisedEndpoints(msg)`, over any message satisfying
    `derecpb.EndpointAdvertiser`.
  - **Node / web / React Native** — `advertisedEndpoints(message)`.

  Each yields `supportedTransports` when non-empty and the singular field
  otherwise, reporting what was advertised rather than what is acceptable —
  the transport policy still decides what may be recorded. The per-field
  deprecation notes now state the reader obligation rather than only the
  removal date, and `api_surface_parity` holds every binding to declaring the
  resolver.

  **At least one of the two must be present.** A message naming no endpoint
  leaves the peer nowhere to reply, so it is refused at validation rather
  than failing later somewhere less obvious. This is enforced on
  `ContactMessage` and `PrePairRequestMessage`; `PairRequestMessage` already
  had it.

  Relatedly, a contact carrying **only** the list is now accepted.
  `validate_inputs` previously demanded the deprecated singular field and so
  refused a peer that had already moved past it — a forward-compatibility
  bug rather than a missing assertion.

  - **Rust** — `request::produce_pre_pair_request` takes
    `Vec<TransportProtocol>` instead of one endpoint.
  - **.NET** — `Pairing.Request.ProducePrePair` takes
    `IReadOnlyList<TransportProtocol>`.
  - **Node / web / React Native** — `pairing.request.produce_pre_pair` takes
    `TransportProtocol[]`.
  - **Go** — `Request.ProducePrePair`'s first argument is now a
    length-delimited sequence rather than one encoded message; the Go
    signature is unchanged (`[]byte`), only its contents.
  - **C FFI** — `produce_pre_pair_request_message` takes
    `transport_protocols_ptr` / `_len` carrying that sequence.

  For `UpdateChannelInfo` the flow parameters gain `own_transports` beside the
  deprecated `transport_protocol`, in every binding. The list takes precedence
  when both are set, and its first entry fills the singular field. Rust's
  `DeRecFlow::UpdateChannelInfo` renames the field to
  `own_transports: Vec<TransportProtocol>`; the JSON seam the SDKs use accepts
  either spelling, so an SDK predating the list keeps working until v0.0.5.

- **Breaking (request primitives): `reply_to` is a list.**

  A request could name only one address to be answered on, so enabling
  `with_auto_reply_to` actively *narrowed* delivery: without it a responder
  routes to every endpoint recorded for the channel, with it to exactly one.
  Turning on a convenience should not cost failover.

  Each of the five request types — `StoreShare`, `VerifyShare`,
  `GetSecretIdsVersions`, `GetShare`, `Unpair` — gains a
  `repeated TransportProtocol replyToTransports` on a **new tag** (10, 6, 6, 4
  and 5 respectively). The singular `replyTo` keeps its original tag, its
  original meaning, and is still populated with the list's **first** entry; it
  is `[deprecated = true]` and removed in v0.0.5.

  - **Rust** — `reply_to` on the message is `Vec<TransportProtocol>`; the
    `reply_to` parameter of every `request::produce` is
    `&[TransportProtocol]`. `&[]` replaces `None`, and
    `std::slice::from_ref(&endpoint)` reproduces `Some(endpoint)`.
  - **.NET** — `replyTo` is `IReadOnlyList<TransportProtocol>?`.
  - **Node / web / React Native** — `reply_to` takes `TransportProtocol[]`.
    It is a list, so it is omitted rather than `null` when unset; the JSON
    seam rejects `null` for it exactly as it does for `supported_transports`.
  - **C FFI** — `reply_to_ptr` / `reply_to_len` carry a length-delimited
    sequence rather than one encoded message. A zero length still means "no
    override".
  - **Go** — the primitives pass `reply_to` through as opaque bytes and are
    unaffected. `derecpb.ReplyToEndpoints` is available for an application
    that parses a request itself.

  Every binding's own surface still takes and returns **one list**. The wire
  pair is resolved on the way in and split on the way out inside the DTO
  layer, so no binding has to know the rule and none can get it wrong.

  **Wire compatibility.** A 0.0.2 peer reads tag 5 and skips the list tag it
  has never heard of, so it sees the first entry. A 0.0.2 peer *writing* one
  endpoint on tag 5 is read here as a one-element list, and an absent field
  stays absent — which means "route to the endpoints on file", not "answer me
  nowhere". All four behaviours are pinned by tests in `derec-proto`.

  **Why a new tag rather than re-tagging `replyTo` as repeated.** An earlier
  draft of this release did the latter, and it is wire-compatible in the read
  direction only. Protobuf merges a repeated submessage into a singular reader
  field-by-field, so a 0.0.2 peer decoding a multi-entry list sees the
  **last** entry — while the singular `transportProtocol` beside
  `supportedTransports`, and every other compatibility rule in this release,
  designates the **first** entry as the legacy-readable one. The same
  `own_transports` list feeds both paths when `with_auto_reply_to` is on, so
  no ordering an application chose could satisfy both: leading with HTTPS
  paired correctly and replied to an address a 0.0.2 peer could not dial;
  leading with gRPC did the reverse. Shipping that as an ordering convention
  for applications to follow was not a trade-off worth making when a new tag
  costs one field number. This is the shape `supportedTransports` (tag 9)
  already uses beside `transportProtocol` (tag 7).

  A reply-to still stands alone rather than joining the recorded endpoints.
  Those may belong to a different peer entirely — a replica talking to a
  helper paired with a sibling — so falling back to them would misroute
  rather than fail over.

- **Breaking (pairing primitives): `pairing.response.produce` no longer takes
  the responder's own transports, and returns every endpoint the requester
  advertised rather than one.**

  `produce` filters the requester's advertised endpoints and returns all the
  survivors, so it never needed the responder's own endpoints to rank them
  against. The result field is now a list:

  - **Rust** — `ProduceResult.peer_transport_protocol` → `peer_transports: Vec<TransportProtocol>`.
  - **.NET** — `ProduceResult.PeerTransportProtocol` → `PeerTransports: IReadOnlyList<TransportProtocol>`.
  - **Go** — `ProducedResponse.PeerTransportProtocol []byte` → `PeerTransports []Endpoint`,
    decoded rather than raw proto bytes; the `ownTransports` parameter is gone.
  - **Node / web / React Native** — the `own_transports` argument is gone and
    `peer_transport_protocol` → `peer_transports: TransportProtocol[]`.
  - **C FFI** — `produce_pair_response_message` drops `transport_protocols_ptr`
    / `transport_protocols_len`; the `peer_transports` result buffer carries a
    length-delimited sequence rather than a single encoded message.

  The Go and React Native bindings had not followed the FFI when it dropped
  those two arguments. Go passed them anyway, which left the library reading a
  stray pointer as its `unsafe_connection` flag and silently accepting
  plaintext peer endpoints in production builds; a regression test now covers
  the guardrail end to end. React Native was inconsistent with its own
  checked-in header and did not build. Regenerating that header is enforced by
  `scripts/prepare-react-native-package.sh`.

- **Breaking (all bindings): `DeRecTransport::send` takes a list of endpoints,
  and the library no longer chooses between them.**

  ```rust
  fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_>;
  ```

  A peer can advertise several endpoints. The library **filters** them —
  refusing plaintext and malformed ones through `TransportPolicy` — and hands
  the survivors over in the peer's own order. It does not rank them.

  Choosing which endpoint to dial, and failing over when one is unreachable,
  is transport mechanism and belongs to the application: only it knows which
  of its transports are healthy, cheap, or currently reachable. Delivery to
  any one endpoint is success; return an error only when the message reached
  none. `endpoints` is never empty, and every entry addresses the **same**
  peer — delivering to all of them sends one authenticated message several
  times, so stop at the first success.

  **Both adapters ship, so nobody writes that contract by hand.** The decision
  above stays with the application; the bookkeeping around it is identical
  everywhere and is now written and tested once per binding. Implement a
  one-endpoint dialer and wrap it:

  - `SequentialFailover` — tries each endpoint in the peer's order, stops at
    the first success, errors only when every endpoint failed. The default.
  - `SingleEndpointTransport` — uses the first and ignores the rest.

  Spelled `SendOne` + `SequentialFailover` / `SingleEndpointTransport` in Rust,
  .NET and Go, and `SendOne` + `sequentialFailover(dialer)` /
  `singleEndpointTransport(dialer)` in Node, web and React Native.

  The second adapter exists because `endpoints[0]` compiles, passes every
  test, and silently forfeits the failover the list was added to provide —
  and the migration note for this release said it "reproduces the old
  behaviour exactly", which reads as a green light. It still does reproduce
  it; the difference is that naming a type records the choice where an index
  reads as finished code, so a reviewer gets something to disagree with.

  An earlier draft of this release had the library pick one endpoint, ranking
  a peer's offers by the order the application had configured its *own*
  endpoints in. Those are unrelated decisions — "endpoints I serve" is not
  "my preference among a peer's" — and conflating them meant the library
  invented a policy the application never wrote. `Error::NoCommonTransport`
  became `Error::NoUsableEndpoint { offered }` for the same reason: with no
  intersection being computed, nothing is "common"; the error now means every
  endpoint a peer advertised was refused by policy.

  Reading what a peer advertised is `AdvertisedEndpoints::advertised_endpoints`
  (implemented for `ContactMessage` and `PairRequestMessage`, and falling back
  to the singular `transportProtocol` field for peers predating the offer
  list); filtering it is `TransportPolicy::admit_peer_endpoints`. Applications
  driving flows through `DeRecProtocol` never call either — they matter only
  when reaching past it to the primitives.

  Migration, per binding:
  - **Rust** — take `&[TransportProtocol]`; `endpoints[0]` reproduces the old
    behaviour exactly, and iterating them enables failover.
  - **.NET** — `ITransport.Send` takes `IReadOnlyList<TransportProtocol>`.
  - **Go** — `Transport.Send` takes `[]Endpoint`.
  - **Node / web / React Native** — the `send` callback's first argument is
    now an array of `{ uri, protocol }`.
  - **C FFI** — the `send` callback takes `(endpoints_ptr, endpoints_len)`
    carrying a length-delimited sequence of encoded `TransportProtocol`
    messages, replacing `(uri_ptr, uri_len, protocol)`.

  Channel records and the recovered-secret roster carry the full list too, so
  failover survives a restart. See the two format entries below.

- **Breaking (channel store): `HelperChannel.transport` and
  `ReplicaMember.transport` became `transports`, a list.**

  A peer can advertise several endpoints, so a channel records all of them
  in the order the peer offered. The library filters them through
  `TransportPolicy` and never ranks what survives — choosing between
  endpoints, and failing over when one is unreachable, belongs to the
  application implementing `DeRecTransport`.

  *Rust applications* get a compile error in their `DeRecChannelStore`
  implementation. The fix is mechanical: a stored single endpoint becomes
  `vec![endpoint]`, and a read that needed one takes the first.

  *SDK applications* store a JSON-encoded `ChannelRecord` produced by the
  library, so there is no compile error to catch this. **They do not have to
  migrate anything:** the deserializer accepts either spelling and lifts a
  lone `transport` object into a one-element list, so a record written by an
  older build loads unchanged.

  An earlier draft of this release left the old spelling unreadable, on the
  reasoning that a stale row must not deserialize into a channel that looks
  paired and has no endpoints. That reasoning is sound and is kept — it argues
  against defaulting the field to *empty*, which is a different thing from
  upcasting it. Lifting `transport` into `[transport]` yields a channel with
  the right endpoint; there was never a reason for the two to share an answer.
  A record naming no endpoint at all — absent under both spellings, or present
  and empty — is still a loud deserialization error, and now says which of the
  two it was. The same treatment the recoverable secret payload already got
  one type over, applied to the format that did not get it.

- **Channel records carry a schema version.**

  Every `HelperChannel` and `ReplicaMember` the library writes now leads with
  `"schema_version": 3`, and a record claiming a version this build does not
  understand is refused rather than read with the unknown fields dropped and
  written back truncated.

  Applications persist these records as opaque blobs whose shape the *library*
  owns, which is what made the `transport` → `transports` change a migration no
  application could write without knowing a schema it does not define. The
  marker is what lets the library keep doing that migration itself: a reader
  can tell a record apart by the shape it was written in rather than by
  guessing from which fields happen to be present. It has to exist *before*
  the next shape change, not after, which is why it lands now while it is free.

  A record written before the marker existed reads as version 0 and is
  upgraded on load, so nothing has to be rewritten ahead of time. The Go and
  .NET bridges rebuild this JSON from their own structs rather than passing
  the bytes through, so both stamp the marker too; the Rust test now asserts
  the exact serialized text, which is what makes a field added or reordered
  here fail on the core side instead of only in a hand-written SDK expectation
  that nothing cross-checked.

- **Recoverable secret payload format v3, with v2 still readable.**

  A roster entry now carries `transports`: every endpoint a peer advertised,
  each with its protocol discriminant, replacing v2's single `transport_uri`
  string. New secrets are written as v3.

  **v2 payloads keep decoding** — a secret protected before this release is
  still recoverable. Each stored URI is lifted into a one-element list, with
  the protocol derived from its scheme. A URI whose scheme names no known
  transport yields no endpoint rather than a guessed one.

  Storing the discriminant outright also retires a bug class: v2's bare URI
  forced recovery to *reconstruct* the protocol on every rehydration, which
  silently rewrote every non-HTTPS peer to HTTPS.

  The roster type follows in every binding. In .NET that is
  `HelperInfo.TransportUri` / `ReplicaInfo.TransportUri` becoming
  `Transports: IReadOnlyList<TransportProtocol>`; Go, Node, web and React
  Native already exposed `transports`. .NET's `TransportProtocol` now pins
  its JSON property names to `uri` / `protocol`, which is what the library
  reads when a recovered secret is handed back to `RestoreAsync`.

- **gRPC transport.** `Protocol` gains a second discriminant, `GRPC = 1`,
  alongside the existing `HTTPS = 0`. Recognized `TransportProtocol` URI
  schemes are, exactly: `https://`, `http://`, `grpcs://`, `grpc://`.
  `derec-proto` also gains a `DeRecTransport` gRPC service contract
  (`rpc Send(DeRecMessage) returns (google.protobuf.Empty)`) mirroring the
  library's existing `DeRecTransport` trait one-for-one, for applications
  that implement the gRPC side themselves — the library never opens a
  socket, and no `tonic` dependency enters `derec-proto` or `derec-library`.
- **Transport negotiation.** With two transports in the protocol, two peers
  need a way to land on one. `ContactMessage` and `PairRequestMessage` each
  gain a `repeated TransportProtocol supportedTransports` field carrying every
  endpoint the sender serves; the singular `transportProtocol` field stays and
  is what an implementation predating the list reads, so a peer that sends
  neither more nor less than it did before still pairs. Selection is local and
  needs no round trip: each side picks, from what the other offered, the first
  entry matching its **own** preference order —
  `DeRecProtocolBuilder::with_own_transports(…)` sets that order in Rust, and
  `WithOwnTransports` (.NET), `withOwnTransports` (Node.js / Web) and
  `Config.OwnTransports` (Go) are its equivalents. The existing
  single-endpoint `with_own_transport` and its SDK counterparts remain fully
  supported and mean a one-element list. Offers failing structure or scheme
  policy are skipped rather than fatal, so a peer advertising both a plaintext
  and a secure endpoint still pairs over the secure one; only an empty
  survivor set fails, as `Error::NoUsableEndpoint { offered }`, which names how
  many endpoints the peer actually sent rather than what survived filtering.
  SDKs surface that variant under one name in every binding: the error code
  `NO_USABLE_ENDPOINT` (Node / web / React Native) and
  `DEREC_CODE_NO_USABLE_ENDPOINT = 121` (C FFI, and therefore .NET and Go). At
  pairing the error is terminal — delivery is push-only, so a
  peer whose transport this application cannot speak also cannot be sent a
  rejection.
- **Behavior change: `UpdateChannelInfo` refuses an unservable transport
  switch.** An established peer announcing a move to a transport this side
  serves no endpoint for previously had that endpoint recorded verbatim,
  which silently pointed every later message at an address the application
  could not deliver to. It is now refused before the `ActionRequired` event:
  the handler returns `Error::NoUsableEndpoint` and the new
  `StatusEnum::UNSUPPORTED_TRANSPORT_PROTOCOL = 12` is sent back over the
  peer's still-working previous endpoint. Unlike the pairing case this is
  deliverable — the channel is already up — so the announcement fails loudly
  instead of silently. Applications relying on `UpdateChannelInfo` to record
  any endpoint a peer names must now serve the transport being switched to.
- **`unsafe_connection` supersedes `unsafe_http`, and setting both to
  disagreeing values is now an error.**
  `DeRecProtocolBuilder::with_unsafe_connection` is the new plaintext opt-in
  covering both gated schemes (`http://` and `grpc://`); the previous
  `with_unsafe_http` is deprecated but still functional. **Either flag alone
  is honored**, so an existing deployment that only knows the old one keeps
  its behavior after upgrading — that is the compatibility case, and it is
  undisturbed. The distinction is *presence*, not value: an SDK that never
  sets `unsafe_http` sends nothing, which must not override a deliberate
  `unsafe_connection`.

  Both present and disagreeing is refused at construction with
  `Error::ConflictingPlaintextOptIn { unsafe_http, unsafe_connection }`,
  naming both flags and the values given. An earlier draft resolved it by
  precedence — the deprecated flag won, with a `tracing` warning. That is
  right when a human wrote both values and wrong when a machine wrote one of
  them: generated config, defaults-merging and IaC layers routinely emit
  every field, so a defaulted `unsafe_http: false` would beat a deliberate
  `unsafe_connection: true`. Nothing would fail; plaintext endpoints would
  simply be refused, and the operator would be left debugging a flag that
  appeared to do nothing, with the only signal a log line a library consumer
  has probably not wired up. A five-second failure at startup is the better
  trade, and it disappears at 0.0.5 when `unsafe_http` is removed.

  Surfaced as `DEREC_CODE_CONFLICTING_PLAINTEXT_OPT_IN = 122` in the C FFI
  (and therefore `DeRecCode.ConflictingPlaintextOptIn` in .NET and
  `derec.CodeConflictingPlaintextOptIn` in Go), and as the error code
  `CONFLICTING_PLAINTEXT_OPT_IN` in Node, web and React Native.
- **Breaking (all bindings): the pairing primitives take a transport *list*,
  and there are no `_multi` siblings.** `request::create_contact`,
  `request::produce` and `response::produce` each take every endpoint the
  application serves, in its own preference order, rather than a single
  endpoint. The whole list is advertised in `supportedTransports`; the
  **first entry** also fills the legacy singular `transportProtocol` field
  for peers predating the offer list. That order is the application's and is
  never reinterpreted — an application that must pair with peers predating
  gRPC puts an HTTPS endpoint first, since those peers understand no other
  protocol discriminant.

  A transitional `create_contact_multi` / `produce_multi` split was
  considered and rejected. The singular-to-list change is not confined to
  these two functions: it touches the channel store trait, the transport
  trait, `HelperChannel` and `ReplicaMember`, the builder, and five proto
  messages. A deprecation train means carrying two spellings of all of that
  through 0.0.4 — to give a migration window to consumers of a version that
  has not shipped. The one consumer that exists migrated in 12 files against
  this working tree, and the `SequentialFailover` /
  `SingleEndpointTransport` adapters give an unmodified single-endpoint
  transport a working path without a parallel API surface. Had 0.0.3 been
  tagged, this would be a different answer.

  `response::produce` is the exception and moves the other way: it drops the
  responder's own transports entirely and takes a `TransportPolicy` instead,
  because it filters the requester's offers rather than ranking them against
  anything local. See the `pairing.response.produce` entry above for its full
  signature and per-binding result change.

  Migration (Rust): for `request::create_contact` and `request::produce`, wrap
  the existing argument — `transport` becomes `vec![transport]`. For
  `response::produce`, drop the endpoint argument and pass a policy;
  `TransportPolicy::new(false)` is the production posture.

  Migration (FFI / SDKs): the `create_contact_message` and
  `produce_pair_request_message` C entry points keep their shape but now
  read a **length-delimited** sequence of encoded `TransportProtocol`
  messages — each entry preceded by its protobuf varint byte length, the
  same framing protobuf uses for a repeated embedded message field.
  `produce_pair_response_message` moves the other way: it drops
  `transport_protocols_ptr` and `transport_protocols_len` and gains a
  `unsafe_connection` flag. The .NET, Go, Node, React Native and web surfaces
  were updated accordingly; each takes a list where it previously took one
  endpoint, except the pair-response entry point, which now takes none.

- **Breaking (Go SDK): `Config.UnsafeHTTP` changed from `bool` to `*bool`.**
  The `unsafe_connection` / `unsafe_http` conflict rule is presence-based —
  the library must be able to tell "the caller never set this field" apart
  from "the caller explicitly set it to false" — and a plain `bool` cannot
  represent that distinction: it would always serialize `false` when unset
  and silently override a deliberately-set `UnsafeConnection`. `Config.UnsafeHTTP`
  in `packages/go/protocol/protocol.go` is therefore `*bool`, matching the
  new `Config.UnsafeConnection` field. Existing code that writes
  `UnsafeHTTP: true` no longer compiles. Migration: take the address of a
  local bool, `allow := true; cfg.UnsafeHTTP = &allow`, or switch to the new
  field, `cfg.UnsafeConnection = &allow` (see `smoke-tests/go/protocol.go`
  for the updated call site).
- **Breaking (Rust): `DeRecProtocol::new`'s transport parameter changed from
  `TransportProtocol` to `Vec<TransportProtocol>`.** The builder now carries
  a preference-ordered list of every endpoint this application serves
  (`DeRecProtocolBuilder::with_own_transports`, alongside the existing
  single-endpoint `with_own_transport`), and `DeRecProtocol` stores that
  full list as `own_transports`. Constructing with a single endpoint and
  overwriting the field afterward was rejected as the fix, because it
  leaves a window where the protocol object is holding a one-element list
  it never actually validated against the caller's real configuration —
  worse than a compile-time break. Migration for a direct caller: wrap the
  existing argument, `TransportProtocol { .. }` becomes
  `vec![TransportProtocol { .. }]`. The documented construction path is
  `DeRecProtocolBuilder`, not this constructor, so direct callers of `new`
  should be rare.
- **Observable behavior change.** `TransportProtocol::try_from("ws://…")`,
  and any other URI whose scheme is outside `{https, http, grpcs, grpc}`,
  now returns `TransportValidationError::UnknownScheme` where it previously
  returned `SchemeMismatch { expected: "https://" }`. Both variants already
  existed, so this does not break compilation, but code that matches
  specifically on `SchemeMismatch` to detect an unsupported scheme now takes
  the `UnknownScheme` branch instead and should be updated.
