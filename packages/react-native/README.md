# DeRec React Native SDK

React Native bindings for `derec-library`, the Rust SDK implementing the
DeRec protocol.

DeRec enables decentralized recovery of secrets by distributing encrypted
shares across trusted helpers. This package exposes the Rust core to
JavaScript/TypeScript through a JSI (JavaScript Interface) native module —
all cryptography, protobuf handling and protocol validation run in native
code; the JS side only marshals arguments and results.

---

## Installation

```bash
npm install @derec-alliance/react-native
```

or with yarn:

```bash
yarn add @derec-alliance/react-native
```

iOS additionally requires a pod install:

```bash
cd ios && pod install
```

Autolinking picks up the podspec and the Android Gradle module automatically
via `react-native.config.js` — no manual native project edits are needed on
either platform.

---

## Requirements

| | |
|---|---|
| `react-native` | >= 0.76.0 |
| `react` | >= 18.2.0 |
| iOS deployment target | 13.4+ |
| Android `minSdk` | 24 |

This package ships a compiled C++/JSI native module (an iOS XCFramework and
per-ABI Android static libraries). **It cannot run inside Expo Go.** Expo Go
is a fixed, pre-built binary that only contains the native modules Expo
shipped with it — any package with custom native code, this one included,
requires an [Expo dev build](https://docs.expo.dev/develop/development-builds/introduction/)
(`npx expo run:ios` / `npx expo run:android`, or `eas build --profile
development`) instead. This is not specific to DeRec; it is true of every
React Native library that ships native code.

Plain (non-Expo) React Native projects are unaffected — a normal debug or
release build already includes whatever native modules are linked in.

---

## Protocol schema

The package ships the DeRec `.proto` schema under `schema/` so you can
generate code for any language without a `lib-derec` checkout:

- `schema/proto/` — the 18 schema files, flat. Every import is a bare
  filename, so a single include root resolves the whole closure:
  `protoc --proto_path=node_modules/@derec-alliance/react-native/schema/proto node_modules/@derec-alliance/react-native/schema/proto/*.proto`
- `schema/derec_descriptor.bin` — the same closure precompiled, well-known
  types included. Needs no include path at all. Compiled with
  `--include_source_info`, so code generated from it keeps the protocol's doc
  comments instead of emitting bare type declarations.

The schema is versioned with the package: `vX.Y.Z` carries exactly the schema
`vX.Y.Z` was built from.

---

## Quickstart: pairing two devices

`DeRecProtocol` is the orchestrator: it owns protocol state, drives flows to
completion, and reports progress as `DeRecEvent`s. Build one with
`DeRecProtocolBuilder`, supplying an implementation of each store interface
and a `Transport` for sending outbound messages:

```ts
import {
  ContactMode,
  DeRecProtocolBuilder,
  FlowKind,
  SenderKind,
} from '@derec-alliance/react-native';

// withStores sets all five stores in one call. Each with*Store setter is
// still available; the last call for a store wins.
const protocol = new DeRecProtocolBuilder(secretId) // bigint | number
  .withStores({
    channelStore: myChannelStore,
    shareStore: myShareStore,
    secretStore: mySecretStore,
    userSecretStore: myUserSecretStore,
    stateStore: myStateStore,
  })
  .withTransport(myTransport)
  .withOwnTransports([{ uri: 'https://owner.example.com', protocol: 'https' }])
  .withThreshold(2)
  .build();

// Out-of-band: hand `contact` to the peer (QR code, deep link, ...).
const contact = await protocol.createContact(null, ContactMode.InlineKeys);

// Peer side, once it has `contact`:
// const events = await peerProtocol.start(FlowKind.Pairing, {
//   kind: SenderKind.Helper,
//   contact,
// });

// Owner side, once the peer's response arrives over your transport:
const events = await protocol.process(responseBytes);
for (const event of events) {
  if (event.type === 'PairingCompleted') {
    // event.channel_id is the long-term id both sides rotated to.
  }
}
```

`protocol.free()` releases the native handle once the protocol instance is no
longer needed (safe to call more than once).

---

## Verification outcomes

`protocol.start(FlowKind.VerifyShares, …)` challenges each targeted helper,
and every challenged channel ends with exactly one event:

- `ShareVerified` — the helper proved it holds the exact share. `subshares`
  is how many subshares that helper holds for `version`, read from this
  device's stored share, so it is the weight of the round that published
  `version`, not the helper's current weight; it is absent when that share was
  stored before the count was recorded. `threshold` is the threshold that version was split with, from the
  same stored share, not the current one; it is absent when that share was
  stored before the threshold was recorded. To judge whether a version is
  recoverable, sum `subshares` over its `ShareVerified` events and compare the
  sum with their `threshold`. If either is absent on any of those events,
  the result is unknown: a absent count is not `0` or `1`. The count lives on `Share.subshares`, which the
  library sets on owner-side shares only (absent on a helper's share and never
  backfilled): your `ShareStore` must persist it as given and return it
  unchanged. `Share.threshold` follows the same rules, and must be
  persisted the same way.
- `ShareVerifyInvalid { channel_id, version }` — the helper's proof does not
  match the share this device stored. It is an event; `process()` does not
  reject.
- `ShareVerifyRejected { status, memo }` — the helper refused the challenge
  with a non-OK status.
- `VerifySharesFailed { reason, error }` — no verdict could be reached on
  this device. `reason` is a `VerifyFailureReason`: `'NoSharedKey'`,
  `'NoProof'` or `'DispatchFailed'`.

A stored proof is either confirmed by its helper or part of a sharing round
still open: when a round settles a channel as failed (a rejection or a
timeout), that channel's proof is deleted. A confirmation also deletes the
proofs of versions the helper dropped: a helper that stores a version
deletes every other version except that round's `keepVersion`, so when it
confirms, its proofs for those versions are deleted here too (the confirmed
version and `keepVersion` stay). A helper that rejects the round keeps its
older versions, and so do their proofs. A replica Destination never sees the helpers' answers, and it keeps every
proof it receives: it never deletes one on its own, and freeing that storage
is the app's concern. Verifying on a Destination a version that a helper
refused, or later dropped under a `keepVersion`, gets `ShareVerifyRejected`
(`UNKNOWN_SHARE_VERSION`) from that helper, where the Source reports
`NoProof`. The app may delete such rows from the Destination's share store;
verifying a version whose rows are gone then gives `VerifySharesFailed` with
`reason: 'NoProof'`. Verify only versions whose round
completed (`SharingComplete`). Starting verification on a channel with no
proof sends nothing and returns `VerifySharesFailed` with
`reason: 'NoProof'` at once. A late response to an earlier challenge is
ignored as `MessageIgnored` with `reason: 'StaleResponse'`, and the current
challenge stays open; a response missing its `result` is still an error.

Matching responses to requests is the app's concern. The library applies a
response that changes stored state only against the flow that asked for it,
and reports the rest as they arrive without matching them: `ShareConfirmed`
and `ShareRejected` (a sharing round counts only the helpers it is waiting
for), `SecretsDiscovered`, `ChannelInfoUpdated`, `ChannelInfoUpdateRejected`
and `ErrorResponseReceived`. An app that acts on these should record what it
started and match each event against it, and decide which versions committed
from `SharingComplete` with `threshold_met` rather than by counting
`ShareConfirmed`, since a helper can confirm twice or unasked. See [Matching
responses to requests is the application's
job](https://github.com/derecalliance/lib-derec/tree/main/library#matching-responses-to-requests-is-the-applications-job).

`ShareRejected.reason` is a `ShareRejectReason`: 'Refused' when the helper
answered with a non-OK status, in which case `status` and `memo` are its
answer, or 'TimedOut' when it did not answer within
`timeouts.sharing_round_secs`, in which case `tick()` reports it and `status`
and `memo` carry no answer from it. `ReplicaSyncFailed { replica_id, version,
reason, error }` reports a member that received no sync: `reason` is a
`ReplicaSyncFailureReason`, 'DispatchFailed' when nothing could be sent to
it or 'TimedOut' when it did not acknowledge within
`timeouts.sharing_round_secs`, and `error` is the failure rendered for
display.

Each collected share is reported as a `RecoveryShareReceived { channel_id,
shares_received, share_size }` event, `share_size` being the share's size in
bytes. Recovery sets no size limit on a share (see
[Shares grow, and recovery sets no size limit](#shares-grow-and-recovery-sets-no-size-limit)).

A recovery reconstructs nothing until every helper it asked has answered (a
share, a refusal or a corrupted share all count) or
`timeouts.get_share_response_secs` has passed since the requests went out;
each silent helper is then reported as `RecoverSecretFailed` with
`reason: 'TimedOut'` from `tick()` (`reason` 'NoSharedKey' or
'DispatchFailed' means the request was never sent; `error` carries the
cause). It then decides exactly once:

- `SecretRecovered` — one secret reconstructs and every collected share is
  part of it;
- `RecoveryDisputed { version, secret, supported_by, disputed_by }` — one
  secret reconstructs, but other helpers hold valid shares of a different
  split that does not. Either side can be the owner's: colluding helpers can
  forge a complete split, and the honest ones may be too few to reconstruct
  theirs. Show the owner what `secret` holds and who stands on each side, and
  pass it to `restore` only once they confirm it;
- `RecoveryConflict { version, candidates, disputed_by }` — two or more
  different secrets reconstruct. Each candidate carries the `secret` and
  `supported_by`. The library never picks: involve the owner, and pass the
  candidate they confirm to `restore`;
- `RecoveryIncomplete { secret_id, version, shares_received }` — nothing reconstructs.
  The recovery is closed; start it again to retry.

`supported_by` / `disputed_by` name helpers as `RecoveryHelper { channel_id,
communication_info }`, the `communication_info` being what the helper
advertised when it paired, so the app can tell the owner who is on each side.
That is the helper's own configured communication info, not the
`peer_communication_info` it passed to `start(Pairing)`: a helper that
configures none is named by its channel alone.

**After recovery: restore or join.** `SecretRecovered` writes nothing, so
decide before calling `restore`. Restore is for an owner that lost access to
its other devices. When the user still has one, do not restore: pair the new
device with it as a replica — pair, confirm the fingerprint, run
`start(FlowKind.ReplicaDiscovery)`.

`restore` never carries the recovered replica group forward. Each member is
reported as `PeerNotRestored` with `reason: "ReplicaGroupDropped"` (the group's
`channel_id` and the member's `replica_id`), in roster order, and the restored
device publishes as a lone owner. Tell the user which devices the group had —
`secret.replicas` names each member with the `communication_info` it
advertised when it paired — and that any of them still in reach joins this
device again by pairing. No message is sent to the old members; they lose
access to the helpers once the old helper channels are retired (see
[Retire the old channels](#retire-the-old-channels)). See
[Restore or join](https://derec-alliance.gitbook.io/docs/concepts/replicas/restore-or-join).

`restore(secret, version, newestVersion, keepRecoveryChannels)` takes the
recovered `version` and `newestVersion`, the newest version at least two
helpers reported in Discovery (`version` itself when that is newer). The
recovered secrets are recorded at `newestVersion`, so the next publish is
`newestVersion + 1`: a helper ignores a version older than the newest it
stores (`'Superseded'`). `keepRecoveryChannels` is a `KeepRecoveryChannel[]`
(`{ roster_channel_id, recovery_channel_id }`, decimal strings); pass `[]` to
restore every helper on its old channel. A pair that names a roster id that is
not a roster helper, a recovery id that is not a `"Paired"` helper channel
outside the roster, or an id another pair names rejects with `invalid_input`
before anything is written.

**Choosing the versions.** A Discovery report is the helper's word, with no
share behind it. Recommend recovering the newest version a majority of helpers
hold, and let the owner choose. Take `newestVersion` from the newest version **at least
two** helpers reported, or the recovered version when that is newer: a version
only one helper reports may be a lie meant to push this device's version out of
reach, and leaving it out costs at most that helper ignoring the next publish.
Tell the owner about a helper whose version no other helper matches, as a
suspicion, not proof. Publish once right after restoring. A `newestVersion` of
`2^32 - 1` is refused with `invalid_input`, since nothing could be published after
it. A device that does reach it, which an honest device never does, fails
every `start(FlowKind.ProtectSecret, …)` with `version_exhausted`; the way forward is a new vault, under a new
secret id. See
[Choose the versions to recover and restore](https://derec-alliance.gitbook.io/docs/getting-started/recommendations-for-applications#choose-the-versions-to-recover-and-restore)
and, for why the library bounds the version this way and no further,
[Versions set by another party](https://derec-alliance.gitbook.io/docs/concepts/trust-and-threat-model#versions-set-by-another-party).

Every channel message carries one timestamp, its send time, in both the
envelope and the inner message. A message whose two timestamps differ, or
where either or both are absent, is ignored as `MessageIgnored` with
`reason: 'TimestampMismatch'`; this includes replies from 0.0.8 peers.

Within the inbound window `process` handles every copy of a message it is
given, including one of this device's own messages delivered back to it: both
ends of a channel encrypt under one key, so a reflected message decrypts as if
the peer had sent it. The library bounds a message's age and keeps each flow
safe to repeat; it does not remember which messages it has seen. Detecting
replays and reflections is the app's job, since the app owns the transport,
and how it does so is its choice. `sequence` is not a replay counter. If the
app does detect duplicates, key on the envelope's encrypted `message` field:
it cannot be changed without failing decryption and differs for every
message, since each is sealed under a fresh random nonce;
`envelope.encrypted_payload` reads that field. Never key on a hash of the raw
envelope: `sequence` and `traceId` are not authenticated and an
envelope can be re-encoded, so a copy can arrive as different bytes. Keep each
key for the inbound window measured from the later of the envelope's arrival
(or send) and its `timestamp`, and keep the record across restarts. A sender
that retries by building the message again draws a new nonce, so its retry is
a new message. A helper ignores a `StoreShareRequest` for a version older than
the newest it stores on the channel, and not stored itself, as
`MessageIgnored` with `reason: "Superseded"`, unanswered. Reject a contact
update older than the last one you accepted on the channel, using the
`timestamp` of the envelope that raised it; that needs auto-accept off for
`UpdateChannelInfo`.

Choose `timeouts.inbound_message_secs` to cover the longest a message can take
to arrive plus the clock difference between devices (default 300 seconds; a
store-and-forward relay with devices offline for long periods may need an
hour); a longer window is a longer replay exposure, so a duplicate record must
cover all of it. What each flow does with a message it already handled is in
[Replays and
reflections](https://github.com/derecalliance/lib-derec/tree/main/library#replays-and-reflections).

The envelope's protocol version is copied into the encrypted payload and
checked like the timestamp, so it cannot be changed undetected: a message
whose copy differs is ignored as `MessageIgnored` with
`reason: 'ProtocolVersionMismatch'`. A message from an earlier release carries
no copy, which reads as 0.0, its envelope's version.
`withMinProtocolVersion(major, minor)` (default 0.0, every version;
`min_protocol_version` in the config JSON) stops accepting older releases:
once every peer runs 0.1.0 or later, raise it to 0.1, and a message naming an
older version is ignored as `MessageIgnored` with
`reason: 'ProtocolVersionTooOld'`: nothing in it is decrypted, stored or
answered.

A pairing has a lifetime, `timeouts.pairing_secs` (default 30). Both sides
enforce it and nothing is sent on expiry: `start(FlowKind.Pairing, …)` refuses
a contact older than it with code `pairing_expired`; the contact's creator
reports a request on such a contact, or a request older than the lifetime, as
`MessageIgnored` with reason `"Expired"` before any `ActionRequired`, and
`accept` refuses a request that outlived it with `pairing_expired`. Pairing
involves both parties, so treat an expiry as a retry and ask the user to scan
or share a fresh contact. Keep the scanner's `expired_channels` timeout at
least `pairing_secs` plus the time a response takes to arrive.

### Retire the old channels

After recovering, the device holds two channels to every helper that served a
share: the old one in the recovered roster, whose key every lost device still
holds, and the recovery channel it paired on, whose key only this device
holds. Keep the recovery channel and retire the old one, so the lost devices
are cut off from the helpers:

1. **Map the channels.** Every version a helper reports in Discovery
   (`SecretsDiscovered`) carries a `channel_id`: the channel its share is
   stored on. On a recovery channel that is the old roster channel it
   replaces. Use only an id that names a helper in the recovered roster.
2. **Restore keeping the recovery channels.** Pass one
   `{ roster_channel_id, recovery_channel_id }` per helper. Restore does not
   write the old channel, keeps the recovery channel with the roster weight,
   and does not unpair it. A helper that served no share has no recovery
   channel: it is restored on its old channel, and the app may unpair it
   before publishing.
3. **Publish.** `start(FlowKind.ProtectSecret, …)` stores a fresh version on
   every kept channel. Key `weights` by the kept recovery channel ids.
4. **Unpair the old channels.** Once a helper has confirmed the new version,
   `start(FlowKind.Unpair, { channel_id: recovery, linked_channel_id: old })`
   asks it to drop the old channel. The request travels on the recovery
   channel; the helper refuses it while no share is stored there, and while
   the old channel is not linked to it. The flow's events (`UnpairStarted`,
   `Unpaired`, `UnpairRejected`) name the old channel, and the recovery
   channel is never set to `"Unpairing"`. A `linked_channel_id` equal to
   `channel_id` rejects with `invalid_input`.

```ts
const keep = [{ roster_channel_id: oldChannelId, recovery_channel_id: recoveryChannelId }];
const restoreEvents = await protocol.restore(secret, version, newestVersion, keep);
// ... start(FlowKind.ProtectSecret, …) and wait for the helper's ShareConfirmed.
await protocol.start(FlowKind.Unpair, {
  channel_id: recoveryChannelId,
  linked_channel_id: oldChannelId,
});
```

A lost device that is still running gets no answer from a helper afterwards:
the helper holds no key for the old channel, so it cannot reply, and the
device's rounds time out.

`Unpaired { channel_id, acknowledged }` is reported on both sides once a
channel's state is dropped. `acknowledged` is `true` when both sides agreed
to the unpair: the peer answered `Ok` on the initiator, or this device
answered `Ok` on the responder. It is `false` when no acknowledgement was
asked for (unpair ack `"not_required"`), when `timeouts.unpair_ack_secs`
elapsed without an answer, or when the peer refused the teardown of a
recovery channel by `restore`, right after `UnpairRejected`.

### Protocol version helpers

`minSupportedProtocolVersion()` and `deprecatedBelowProtocolVersion()` return `{ major, minor }`; `parseProtocolVersion(text)` parses `"major.minor"` and throws `invalid_input` otherwise; `compareProtocolVersions(a, b)` returns `-1`, `0` or `1` and throws on a malformed version. `protocol.effectiveMinProtocolVersion()` resolves to the floor this device advertises. `reservedKeys()` returns the reserved `communication_info` key names (`min_protocol_version`, `protocol_version`, `deprecated_below`, `key_rotation`, `replica_id`). A `PeerVersionChanged` event reports a peer whose stored version was raised, with `from` and `to` as `"major.minor"`; `unsupported_by_peer` (a linked unpair toward a peer below 1.0, or one whose version this device has not yet learned) and `incompatible_key_rotation` are the new error codes.

### Key rotation

With `withKeyRotation('preferred')`, the owner advances each helper channel's key one epoch in every sharing round that reaches the threshold (a round below it advances none), and the replica group channel's key on every publish to replicas. Each step is K(e+1) = HMAC-SHA256(K(e), "derec channel key v1" || be32(e+1)). Rotation is off by default, and off keeps the channel on its current key. The envelope's `sequence` carries the epoch, and peers follow on their own, and a channel advances only when both ends rotate (`key_rotation` in a config is `'off'`, `'preferred'` or `'required'`; `'required'` also refuses to pair with a peer that does not rotate, with code `incompatible_key_rotation`; an unknown name passed to `withKeyRotation` is rejected with code `ffi_bad_proto`, not the `invalid_key_rotation` of the Node and web SDKs). A message under an epoch whose key the device cannot obtain is ignored as `MessageIgnored` with `reason: 'KeyUnavailable'`. A device keeps its newest key and the key of every secret version it still stores, so any kept version restores. The key ring is stored as a secret of kind `3` (`KeyRing`): persist its bytes as given, with any length, beside the kind-`0` shared key. Forward secrecy covers a compromised helper device, or a key alone, plus recorded traffic, and only for epochs older than the oldest key held; the owner and replica devices hold the plaintext secret and the keys of every version they store. No channel a peer before 1.0 holds is rotated: each peer advertises its stance at pairing, and a channel advances only when both ends, and every other replica group member, follow rotation.

#### Primitives on a rotated channel

`DeRecProtocol` tracks epochs for you. A caller driving the protocol through
`primitives.*` does it by hand:

- Every channel-encrypted `produce` (discovery, recovery, sharing, unpairing
  and verification, request and response) takes `epoch` right after
  `shared_key`: the epoch of that key in the channel's key chain, stamped into
  the envelope's `sequence`. It is `0` for a freshly paired channel. Pairing
  envelopes are always epoch `0`.
- `extract` takes the key alone. To receive, read the epoch with
  `envelope.read_sequence(bytes)`, use the key you hold at that epoch or derive
  it with `channel_key.derive(key, epoch, toEpoch)`, then `extract`.
- `channel_key.derive` runs forward only and at most 512 epochs per call; a
  `toEpoch` below `epoch` or more than 512 above it throws `invalid_input`.

```ts
const epoch = envelope.read_sequence(bytes);
const key = channel_key.derive(k0, 0, epoch);
const { request } = primitives.verification.request.extract(bytes, key);
```

#### Unpairing primitives

`unpairing.request.produce(channel_id, memo, shared_key, epoch, reply_to,
unpair_channel_id)` and `unpairing.response.produce(channel_id, shared_key,
epoch, unpair_channel_id)` take the channel to unpair last; pass `undefined`
for `reply_to` to route to the endpoints already recorded. For an ordinary
unpair `unpair_channel_id` is `channel_id`. A linked unpair asks the helper,
over `channel_id`, to unpair another channel linked to it: the request names
that channel and the response names it back, as `request.channel_id` and
`response.channel_id` after `extract`.

```ts
const { envelope: bytes } = primitives.unpairing.request.produce(
  recovery, "retire", key, 0, undefined, old,
);
const { request } = primitives.unpairing.request.extract(bytes, key);
// request.channel_id === old
```

#### Pairing primitives with a peer before 1.0

`pairing.response.produce` and `pairing.response.process` derive the handshake
key from the ML-KEM and ECDH shared secrets bound to their ciphertexts. A peer
before protocol version 1.0 knows only the older combiner, the ML-KEM shared
secret XOR the ECDH shared secret: pair with it through
`pairing.response.produce_legacy` and `pairing.response.process_legacy`, which
take the same arguments and return the same result. Both sides must use the
same combiner; a response produced by one and processed by the other makes
`process` throw `protocol_violation`. The legacy twins are deprecated and are
removed once versions before 1.0 are no longer supported. `DeRecProtocol`
picks the combiner itself.

### After a pairing

By default, when a helper pairing completes on the owner, the library starts a sharing round on its own: the latest snapshot is published as the next version to every paired helper, the new one included, with the stored weights and threshold. Two builder switches decide what happens at that moment instead:

| Setter | Config key | Default | When on |
|--------|------------|---------|---------|
| `withSharingAfterPairing(bool)` | `sharing_after_pairing` | `true` | Start a sharing round, as above. Off, the pairing only reports `PairingCompleted`, and the application publishes with `start(FlowKind.ProtectSecret, …)` when it decides. |
| `withDiscoveryAfterPairing(bool)` | `discovery_after_pairing` | `false` | Send a Discovery request to each newly paired helper. Its answer, `SecretsDiscovered`, confirms the channel; a freshly paired helper answers with an empty list. |

The two are independent: with both on, the sharing round does not wait for the Discovery answer. Both apply only to helper pairings, on the owner; for `NoKeys` they act when the fingerprint is confirmed. A replica pairing always publishes, since the joining device needs the vault. A Discovery request that cannot be sent is reported as `DiscoveryFailed`, and the pairing stays completed.

A new pairing that has not been confirmed through Discovery is not to be trusted. A pairing can complete that the user never meant: an `accept` that arrives late, two starts on one contact, or a scanner that lost its state after sending its request. Sharing to such a channel gives that peer a share of the secret and records it in the roster the secret carries (its channel key and endpoints), so every later recovery restores a channel to it. The safe pattern is to confirm, then share: build with sharing off and Discovery on, wait for `SecretsDiscovered` from each new helper, then publish with the stored weights.

```ts
const protocol = new DeRecProtocolBuilder(secretId)
  .withStores({ channelStore, shareStore, secretStore, userSecretStore, stateStore })
  .withTransport(transport)
  .withOwnTransports([{ uri: 'https://owner.example.com', protocol: 'https' }])
  .withSharingAfterPairing(false)
  .withDiscoveryAfterPairing(true)
  .build();

const awaitingConfirmation = new Set<string>();
for (const event of await protocol.process(bytes)) {
  if (event.type === 'PairingCompleted') {
    awaitingConfirmation.add(event.channel_id);
  } else if (event.type === 'SecretsDiscovered' && awaitingConfirmation.delete(event.channel_id)) {
    if (awaitingConfirmation.size === 0) {
      await protocol.start(FlowKind.ProtectSecret, { secrets, weights: storedWeights });
    }
  }
}
```

A helper that never answers is never shared to; unpair it, or pair again. Sharing off also suits pairing several helpers in a row, at onboarding say: pair them all, then publish once, for one round and one version instead of one per pairing.

The republish after an unpair is always on, whatever `sharing_after_pairing` says. An unpair is a request, not proof that the helper deleted anything: an unpaired helper may keep its share and its channel key, and only a fresh split, sent to the helpers that remain, makes that share useless.

---

## Checking a peer's communication info

A peer's `communication_info` is free-form, and the protocol sets no limit on
how many entries it holds or how long they are. An owner stores each helper's
entries and puts them in the vault that every share carries, so one helper's
entries make every helper's share larger. A `CommunicationInfoValidator` is
how an application holds peers to its own rules: which keys it keeps, and how
long they may be. It is optional.

```ts
import type { CommunicationInfoValidator } from '@derec-alliance/react-native';

const nameOnly: CommunicationInfoValidator = {
  validate(received) {
    const name = received.entries['name'];
    if (name !== undefined && name.length > 64) {
      return { rejected: 'name is too long' };
    }
    const entries: Record<string, string> = {};
    if (name !== undefined) entries['name'] = name;
    return { entries };
  },
};

const protocol = new DeRecProtocolBuilder(secretId)
  // ...stores, transport, endpoints...
  .withCommunicationInfoValidator(nameOnly)
  .build();

// Or at run time; `null` removes it.
await protocol.setCommunicationInfoValidator(nameOnly);
```

- **When it is called.** Whenever a peer's communication info arrives, before
  it is stored or offered to the application: a `PairRequest` for a contact
  this device created (on arrival and again on accept), a `PairResponse` to a
  contact it scanned, and an `UpdateChannelInfo` that carries communication
  info (on arrival and again on accept). `received` is a
  `ReceivedCommunicationInfo { channel_id, peer_kind, origin, entries }`:
  `origin` (`"pair_request"`, `"pair_response"` or `"update_channel_info"`)
  says which, `channel_id` (a decimal string) on which channel, and
  `peer_kind` the role the peer pairs as. Give the same answer for the same
  input: the call on accept is the one the stored record follows.
- **What it is given.** The peer's free-form entries. The reserved `derec.*`
  entries are the library's and are not included; a reserved key in the
  answer is dropped.
- **Keeping entries.** `validate` returns, or resolves to, `{ entries }`:
  what the application is shown (`ActionRequired`'s
  `peer_communication_info` / `updated_communication_info`) and what is
  stored.
- **Refusing the peer.** `{ rejected: reason }` is answered with status
  `REJECTED` and the reason as memo, whatever `withAutoRespondOnFailure` says:
  the validator is already the application's decision. The reason reaches the
  peer, so say what it can change. A refused `PairRequest` is reported as
  `PairingRefused`; a refused `PairResponse` makes `process()` reject and asks
  the peer to drop its side; a refused update is reported as an answered
  `RequestFailed` and leaves the stored record as it was. All three carry the
  error code `"communication_info_rejected"` (25) and the channel. A
  validator that throws, rejects or answers any other shape refuses the peer
  too.
- **Without one,** every peer's entries are stored as received.

`validate` runs on the JavaScript thread while the flow that received the
entries waits on the protocol's worker, as a store call does (see
[Threading model](#threading-model)), so it must not call a `DeRecProtocol`
method itself.

What is already stored is not judged again when a validator is set. The
owner can still trim a helper's entries when it restores: see
[Shares grow, and recovery sets no size limit](#shares-grow-and-recovery-sets-no-size-limit).

---

## When `process()` fails

`process()` settles expired deadlines (sharing-round and unpair timeouts)
before it handles the message, and those are never reported again. So when
the message then fails, the thrown `DeRecError` carries them: `events` holds
every event produced before the failure, and `channel_id` names the channel
the message came from (absent when the bytes were not a decodable envelope).
Handle the events as you would a successful call's, then the error:

```ts
try {
  handle(await protocol.process(bytes));
} catch (error) {
  const failure = error as DeRecError;
  handle(failure.events ?? []);
  report(failure.channel_id, failure);
}
```

An error about one channel names it in `channel_id`: `channel_already_paired`,
`contact_in_use`, `communication_info_rejected`, `fingerprint_mismatch`,
`role_mismatch`, `unsupported_by_peer`, and a failed `process()`.

A request this device fails to handle does not reject the call; see
[Failed requests](#failed-requests).

---

## Failed requests

Every request that arrives on an authenticated channel gets exactly one
response, even when handling it fails. Such a failure does not make
`process()` or `accept()` reject: it is reported as a `RequestFailed` event,
and the call's other events are kept.

- `action_kind` is the type of the request that failed, a
  `PendingActionKind` label (`"Failed"` when its body could not be decoded,
  or was a request type the channel cannot carry).
- `responded` is `true` when the library already sent the response.
- `status` is the `StatusEnum` that was sent, or would have been. It is
  always present. `memo` is the wire-safe memo sent with it, or that would
  have been, so `reject(action, status, memo)` sends exactly the response
  the library would have sent.
- `error_code` is the error's `DeRecErrorCode` and `message` a local
  description; neither goes on the wire.
- `action`, when `responded` is `false`, is the token that answers the
  request. Pass it to `reject`, which sends the one response; `accept`
  refuses it. The library never expires it. It is absent only when `reject`
  could never answer it: a request on a replica group channel that names no
  member and carries no `replyTo`, which has no reply target, or, with
  `withAutoRespondOnFailure` off, a replica copy that hands this device the
  group key and fails before that key is stored.

Resolve each token once. The library is stateless, so rejecting the same
token twice, or rejecting an action already accepted, sends a second
response.

Hand the token back exactly as you received it. It is sealed to its channel,
so `accept` and `reject` refuse one that was edited, rebuilt or moved to
another channel with a `DeRecError` whose `code` is `"invalid_input"`, and
nothing is stored or sent. A token raised under a channel key the device no longer holds, because the channel has moved on and no stored version keeps that key, is too late to answer and is refused the same way. A token issued by v0.0.10 does not decode
(`"ffi_bad_proto"`).

`withAutoRespondOnFailure` decides who answers. With it on, the library sends
the response itself (a known failure keeps its specific status; anything else
is `FAIL` with a generic memo). With it off (the default), nothing is sent and
the event carries the token:

```ts
for (const event of events) {
  if (event.type === "RequestFailed" && !event.responded && event.action) {
    await protocol.reject(event.action, event.status, event.memo);
  }
}
```

A message that decrypts under the channel key but whose body cannot be
decoded is answered with an `ErrorResponseMessage` (`FORMAT_ERROR` when the
library answers it; the status passed to `reject` otherwise). A peer that
answers this device that way is reported as an `ErrorResponseReceived` event
with `status` and `memo`; it is never answered.

An inbound `PairRequest` refused under a protocol rule (a parameter range that
does not overlap this device's, `INCOMPATIBLE_PARAMETER_RANGE`, a replica id
already in the group, `REPLICA_ID_CONFLICT`, or a protocol major version this
device does not accept, `INCOMPATIBLE_PROTOCOL_VERSION`, or a key-rotation stance that
refuses this device's, `INCOMPATIBLE_KEY_ROTATION`) is answered with that
status in every mode and reported as a `PairingRefused` event with `status` and
`memo`, the reason sent to the requester and written from its side; a
`PrePairRequest` from such a peer is refused the same way. `error_code`
(`incompatible_parameter_range`, `replica_id_conflict`,
`incompatible_protocol_version` or `incompatible_key_rotation`) and `message` carry
the local reason for logging or display, as on `RequestFailed`; they are never
sent. `process()` does not reject for it, and no channel is created. The
requester's `process()` rejects with code `non_ok_status`, whose `status` and
`memo` hold the refusal.

An inbound share the library refuses before any `ActionRequired` (undecodable,
failing its commitment, outside this device's share-size range, or conflicting
with the share stored at that version) is reported as a `ShareRefused` event
with the `status` and `memo` sent; the owner observes it as `ShareRejected`.

A replica group member's copy of the secret that does not decode or verify is
refused, nothing is written, and it is reported as a `ReplicaSecretRefused`
event with `status` and `memo`; on a push the publisher observes it as
`ReplicaSyncRejected`.

---

## Store interfaces

The application layer owns all persistence; the library never writes to disk
directly. `DeRecProtocolBuilder` takes one implementation of each interface
declared in `src/types.ts`:

- **`ChannelStore`** — pairing state: helper channels and replica-group
  membership, keyed by `(channelId, replicaId)`. `saveMany` saves every
  `[channelId, replicaId, bytes]` triple in one call, each addressed and
  encoded the way `save`'s arguments are and replacing whatever is stored
  under the same key; an empty list writes nothing. `removeMany` removes every
  record its `[channelId, replicaId]` pairs address in one call, each
  addressed the way `remove`'s arguments are, and skips entries that name no
  record. Write or delete them in one statement or transaction when your
  backend can.
- **`ShareStore`** — versioned VSS shares this device holds as a helper.
  `loadMany` resolves to `[channelId, share]` pairs, each share paired with
  the channel it is stored under. `saveMany` saves every `[channelId, share]`
  pair in one call, each addressed the way `save`'s arguments are and refused
  the same way; an empty list writes nothing. On an owner, the library
  chooses the one older version helpers keep besides the one being shared:
  the newest older version whose sharing round met its threshold; see
  [the owner's keep version](https://github.com/derecalliance/lib-derec/tree/main/library#the-owners-keep-version).
- **`SecretStore`** — small per-channel key material (shared keys, etc.),
  distinct from share bytes. `saveMany` saves every `[channelId, kind, value]`
  triple in one call, each addressed and encoded the way `save`'s arguments
  are and replacing whatever is stored under the same `(channelId, kind)`; an
  empty list writes nothing. `removeMany` removes every secret its
  `[channelId, kind]` pairs name in one call, each addressed the way
  `remove`'s arguments are, and skips entries with nothing stored.
- **`UserSecretStore`** — the most recent user-facing secret snapshot per
  `secretId`, used to auto-publish to newly paired peers.
- **`StateStore`** — in-flight orchestrator bookkeeping (pending
  verifications, recoveries, unpairs, sharing rounds, replica discoveries) so a
  multi-round flow survives an app restart. `saveMany` receives a JSON array
  of the items `save` takes one at a time, each replacing any row with the
  same key; an empty list writes nothing. `removeMany` receives a JSON
  array of the keys `remove` takes one at a time and skips keys with no row.
- **`Transport`** — outbound delivery.
  `send(endpoints: ReadonlyArray<{ protocol: string; uri: string }>, message: Uint8Array): Promise<void>`
  posts a wire-format envelope to a peer. `endpoints` is every address that
  peer advertised, in its own order (`protocol` is `"https"` or `"grpc"`);
  deliver once, to the first one that accepts it, and reject only when none
  did. It is a mailbox, not a request/response call, since not
  every peer (e.g. a phone behind NAT) can be dialed back. Recommended HTTP
  conventions (`POST`, `application/octet-stream` body, `202 Accepted`) and
  the same-connection pattern for unreachable peers are in
  [Transports](https://derec-alliance.gitbook.io/docs/protocol-specification/transports);
  they are recommendations, not protocol requirements.
- **`CommunicationInfoValidator`** (optional) — the application's check on
  the communication info every peer sends, set with
  `withCommunicationInfoValidator`; see
  [Checking a peer's communication info](#checking-a-peers-communication-info).

Every method is `async` and keyed by decimal-string ids — see the next
section for why that differs from `DeRecProtocol`'s own methods. Full field-
level contracts are documented as TSDoc on each interface in `src/types.ts`.

### Helpers and shares

- Each share goes to a **different** helper. Threshold security depends on it:
  compromising one helper must yield at most one share.
- The library hands out one share per channel per version, and every pairing
  produces its own channel. It cannot tell whether two channels lead to the
  same party; keeping helpers distinct is the application's job.
- **Discouraged:** a single guardian acting as several helpers for the same
  owner. It is against the protocol's recommendation, since one compromise
  yields several shares. The library does not prevent it, but channel linking
  then needs the application's help (below).
- **Channel linking is expected to be one-to-one.** After an owner re-pairs in
  recovery mode, the helper application links the new channel to the old one
  with `ChannelStore.linkChannel`. Linking assumes a helper holds **at most one share per owner
  for a given `secretId` and version**, so each recovery channel is linked to the
  single old channel it replaces. On `GetShare` the helper answers with
  **one** share from the linked set: the first whose `secretId` matches the
  request, in the order `ShareStore.loadMany` returns. The library imposes no order. If
  several channels holding shares for the same owner are linked to one
  recovery channel and every recovery channel is answered from the same
  share, the owner receives it more than once (it counts once) and can fall
  below the threshold. An application that runs such a helper keeps each
  recovery channel resolving to a distinct share: either links stay
  one-to-one, or its share store returns, for each requesting channel, the
  share intended for it first, in a deterministic order.

### Refusing a share or a verification

A helper enforces share size itself: with a parameter range configured, a
share outside its own `minShareSize`/`maxShareSize` (inclusive; a max of `0` means
unbounded) is answered with `SIZE_LIMIT_EXCEEDED` before any
`ActionRequired` or auto-accept. Frequency limits on share updates and
verifications are the application's to enforce, from its share store.

On a helper channel, throw (or reject with) `shareStoreRefusal(reason)` from
`ShareStore.save` or `saveMany` (a genuinely new share version) or
`ShareStore.recordVerification` (an accepted verification challenge) to
refuse it:

```ts
import { shareStoreRefusal } from "@derec-alliance/react-native";

async recordVerification(secretId: string, channelId: string, version: number) {
  if (limiter.tooSoon(channelId)) throw shareStoreRefusal("too_frequent");
}
```

The library answers the owner with the mapped status (`"too_frequent"` →
`TOO_FREQUENT`, `"size_limit_exceeded"` → `SIZE_LIMIT_EXCEEDED`,
`"rejected"` → `REJECTED`), and the owner sees `ShareRejected` or
`ShareVerifyRejected` with that `status`. Any other rejection is an ordinary
store failure, reported as a `RequestFailed` event (see
[Failed requests](#failed-requests)). Every `ShareStore` implements
`recordVerification`; an app with no limit resolves it. See
[Helper-side admission control](https://github.com/derecalliance/lib-derec/tree/main/library#helper-side-admission-control).

### Filtered listings

`listHelpers` and `listReplicas` receive a filter object — `ids`, `status`,
`role` and `exclude`, where every empty value means "do not restrict on this",
so an all-empty filter selects everything. `exclude` is applied last,
overriding `ids`. Ids are decimal strings, like every other `u64` here.

**Apply it in your query.** That is the point: a `WHERE` clause or a
key-condition expression instead of transferring rows the caller will discard.
That transfer costs bandwidth everywhere, and on a metered backing such as
DynamoDB, which bills by bytes read, it costs money.

**A store that ignores it is slow, not wrong.** The library re-applies the
filter to every listing before acting on it and drops anything the filter
excluded.

**That is a one-way guarantee, not a validation of your store.** Dropping rows
enforces an upper bound; it cannot recover a row you omitted. A store that
returns *fewer* rows than the filter selects is still wrong, in a way nothing
in the library can detect — the protocol simply fails to act. Applying the
filter faithfully is still your job.

The backstop matters here in particular: TypeScript accepts a function of fewer
parameters where more are declared, so a store written before the filter
existed still satisfies this interface and compiles without a diagnostic.

---

## Threading model

The native module runs each `DeRecProtocol` instance's flow logic (`start`,
`process`, `tick`, `accept`, `restore`, ...) on a dedicated worker thread, off
the JavaScript thread, precisely because that logic calls back into your
store and transport implementations — which are themselves JavaScript and
can take an unbounded amount of time (disk I/O, network requests). Those
methods return a `Promise`.

**Primitives are the exception.** The functions under `primitives.*` (and
`envelope.*` and `channel_key.*`) are pure byte transforms with no store or transport callbacks,
so they run synchronously, in-line, on the calling JavaScript thread —
including `primitives.sharing.request.split` (`protect_secret`), which does
real cryptographic work: Shamir secret splitting, AES-GCM encryption, and
Merkle tree construction over the shares. For a handful of small shares this
is fast; for larger secrets or higher share counts it will block rendering
for its duration. Applications that need this work off the JS thread should
drive it through `DeRecProtocol` (e.g. `start(FlowKind.ProtectSecret, ...)`)
instead of calling the primitive directly.

`split`'s `channels` argument is a `WeightedChannel[]` — `[channelId,
weight]` tuples, one per channel, letting a chosen channel hold more than
one subshare (e.g. a device the owner trusts more than the others). A
weight of `1` is an ordinary helper holding a single subshare, so with every
weight at `1`, `threshold` counts helpers as before. `ProtectSecretParams`
accepts an equivalent `weights: Map<bigint, number>` when driving the flow
through `DeRecProtocol`; `ProtectSecretStarted` and `ProtectSecretFailed`
report the resulting `weight` for the channel they name.

That map is the **full assignment, not a patch**: a paired helper it does not
name holds one subshare. Weights are recorded: each round writes the weight it gave every paired helper
to that helper's channel record before anything is sent, and the publishes the
library starts on its own (after pairing, after a fingerprint is confirmed)
reuse those weights; a newly paired helper starts at 1. The weights also travel
in the recovered secret (`helpers[].weight`), so `restore` and replica
hydration write them back into the channel records they create.

The threshold is recorded too. A round splits at `ProtectSecretParams.threshold` when
given, otherwise at the stored threshold (`UserSecrets.threshold`), and only otherwise
at `withThreshold`, which is therefore the starting threshold for a secret with
nothing stored. Every publish stores the threshold it used, the recovered
secret carries it (`secret.threshold`), and `restore` and replica
hydration put it back, so the publishes the library starts on its own and
the follow-up after `restore` keep it: leave `threshold` unset there. To
change it, pass `threshold` on `start(FlowKind.ProtectSecret, …)`. It must be at least 2,
above every weight, and no greater than a subshare cap; a round that fails
a check writes and sends nothing. Your `UserSecretStore` must persist the
snapshot's threshold as given.

The intended flow. Weights are the user's choice: before `start`, show the
user each paired helper's current weight, pre-filled from your `ChannelStore`,
and pass the user's final choice as the whole `weights` map. Reading the
stored weights first is the normal flow. Every other `start(FlowKind.ProtectSecret, ...)`
the app makes, such as a republish after editing the secrets or the follow-up
after `restore`, must pass the stored weights unchanged: a helper left out
returns to 1, which silently undoes the user's choice. Only the publishes the
library starts on its own (after pairing, after a fingerprint is confirmed)
reuse the stored weights by themselves.

A helper record is opaque JSON bytes, `{"Helper": {...}}`. Parsing one to read
`weight` is safe: it is a small integer, and the channel id comes from the
`channelId` argument your store received, never from the parsed object's
`channel_id` (a `u64` that `JSON.parse` can round). What the `ChannelStore`
docs forbid is re-serialising a parsed record; keep persisting the original
bytes.
A record handed back without its `status` field (dropped by a migration,
for example) is refused with a `channel_store` / `store_error` error rather
than read as `Paired`, since the channel's fingerprint may never have been
confirmed.

```ts
const weight = JSON.parse(new TextDecoder().decode(helperRecordBytes)).Helper.weight || 1;
```

When the builder's threshold applies (no threshold is stored), lowering it to
or below a stored weight makes the next publish fail
with code `invalid_weight` before anything is sent, until `ProtectSecret`
assigns valid weights.

That failure surfaces where the library started the publish, and in each
case nothing is sent:

- `process()` throws an error whose `events` keep the message's events,
  `PairingCompleted` included.
- `accept()` throws. The pairing has completed and its response was sent,
  but `PairingCompleted` is not returned.
- `verifyFingerprint()` throws. The promotion stands: calling it again
  resolves and publishes nothing.

Call `start` with `ProtectSecret` and valid weights to publish to every
helper.

**Below the threshold.** When the paired helpers' total weight is below the
threshold, `start` skips the split: no helper receives anything, so no
`ProtectSecretStarted` / `ProtectSecretFailed` comes back for one. A paired
replica still gets its usual secret-only copy and events; with none paired,
`start` resolves with no events at all — this is not an error. The version
still advances and the secrets/description are saved as the latest
snapshot, so the next publish that reaches threshold (including one the
library starts on its own) shares it. Sum the weights about to be assigned
against the threshold beforehand, or count the returned helper events
afterward, to tell the two cases apart. This is more reachable with
weighted helpers than with the default of 1: two helpers at weight 2 against
a threshold of 3 (total weight 4) drop below it when a publish leaves both
out of the weights map, resetting each to weight 1 for a total of 2 — a
risk for a restore follow-up publish that does not pass the stored weights
unchanged.

`withMaxSubshares(max)` on the builder caps the total subshares one round
splits the secret into — the sum of every helper's weight. Unset means no
cap. Recovery time grows quadratically with that total (about 0.2 s at 200,
5.5 s at 1,000 and 87 s at 4,000 subshares per attempt) while splitting stays
cheap, so this is the place to bound it. A round over the cap fails
`start(FlowKind.ProtectSecret, ...)` with code `too_many_subshares` before
anything is sent; publishes the library starts itself count the stored weights
and respect it too. A cap
below the threshold makes `build()` throw `invalid_input`. The cap applies at
sharing only, never at recovery: a recovering device cannot know the cap the
shares were made under.

**Do not call protocol methods from inside a store callback.** A store
method (`load`, `save`, `remove`, ...) is invoked as a callback into
JavaScript, with the protocol's worker blocked waiting for the promise that
callback returns. Calling a `DeRecProtocol` method from inside the body of
that callback would enqueue a new unit of work onto the very worker that is
already blocked waiting for you — an unbreakable deadlock. The binding
detects this and rejects the call with an explicit error instead of hanging.

The restriction is exactly that narrow: it applies to the store method's own
body, not to the whole window your returned promise is pending, and not to
other JavaScript code that merely runs at the same time. Protocol calls from
anywhere else are always safe — the worker is serial, so they simply run
after whatever is in flight.

---

## Known differences from `@derec-alliance/nodejs`

**The `DeRecErrorCategory` union differs from nodejs's.** This SDK's union
omits `"wasm"`, which a C-ABI binding can never emit, and adds `"ok"`,
`"ffi"` and `"state_store"`, which it can. A test pins the union to the crate's shared enum fixture so it stays in step
with the Rust enum.

**`DeRecError.code` is typed `DeRecErrorCode`.** It lists exactly the codes
`derec_error_code_name` can return — no WASM-only marshalling codes, since
this SDK never goes through WASM. A test pins it to the same shared enum
fixture as `DeRecErrorCategory`.

**An argument the native layer refuses is a `DeRecError` too.** A wrong
argument count, an integer outside its C type's range (an epoch, a version,
a channel id), or a value of the wrong type where a string, boolean or byte
buffer is expected throws `{ category: "ffi", code: "invalid_input",
message }`. An enum argument (a contact mode, a status, a kind) inside the
`int32` range is passed to the library, which refuses an unknown value with
`ffi_invalid_enum`, as in .NET and Go. nodejs does not report these
uniformly: some of its arguments are refused with category `"wasm"` and
another code (`decode_error`, `invalid_status`), others with
`invalid_input`; `compareProtocolVersions` with an out-of-range component
is `invalid_input` in both.

**Ids are decimal strings in stores, `bigint | number` on `DeRecProtocol`.**
Store interfaces (`ChannelStore`, `ShareStore`, event fields such as
`channel_id` / `replica_id`, etc.) use decimal strings for every `u64` id,
matching the TypeScript store contracts and avoiding the precision loss a
JS `number` would suffer above 2^53. `DeRecProtocol`'s own methods
(`createContact`, `getFingerprint`, `verifyFingerprint`, the builder's
`withReplicaId`, ...) instead take `bigint | number` directly, since those
call sites hand the id straight to the native layer rather than round-
tripping it through storage. Both conventions are deliberate; keep track of
which side of the boundary an id is on rather than assuming one form
everywhere.

---

## Configuration from a file or record

Applications usually load settings as a whole: general settings from the
environment or a config file, per-user settings from a user record.
`DeRecProtocolConfig` holds every data setting of the builder, each one
optional, and `withConfig` applies it in one call:

```ts
import { DeRecProtocolBuilder } from "@derec-alliance/react-native";
import type { DeRecProtocolConfig } from "@derec-alliance/react-native";

const general: DeRecProtocolConfig = JSON.parse(generalJson);
const perUser: DeRecProtocolConfig = JSON.parse(userRecordJson);

const protocol = new DeRecProtocolBuilder(secretId)
  .withChannelStore(channelStore)
  .withShareStore(shareStore)
  .withSecretStore(secretStore)
  .withUserSecretStore(userSecretStore)
  .withStateStore(stateStore)
  .withTransport(myTransport)
  .withConfig(general)   // 1. general settings
  .withConfig(perUser)   // 2. per-user settings
  .withThreshold(4)      // 3. individual setters
  .build();
```

- **Only set (present and non-`null`) fields are applied.** An absent or
  `null` field leaves whatever the builder already holds.
- **Last write wins, per field.** Nested objects replace the builder's value
  as a whole, except `timeouts`: each of its fields is merged separately, so
  a per-user config that sets only `inbound_message_secs` keeps the
  `sharing_round_secs` the general config set.
- **This binding assigns; it validates nothing.** Every key is forwarded
  verbatim, under its own spelling, into the same `snake_case` config JSON
  `build()` sends over the FFI. Rust applies the same rules a matching
  `with*` setter's value would and rejects an unknown key at any level — a
  misspelled key, or a value that fails validation, throws from `build()`
  rather than being silently ignored.
- **Stores, the transport and the constructor's `secretId` are not settings**
  and are not carried in the config.
- **A `secret_id` key in a config is ignored, not rejected.** `build()`
  assigns the constructor's `secretId` last, so a config carrying a
  `secret_id` key (for example a per-user record that includes it by
  mistake) never changes which secret this instance manages. Every other
  SDK rejects that key outright, since `DeRecProtocolConfig` has no
  `secret_id` field there and unknown keys fail.

The canonical JSON, shared by every SDK, is:

```json
{
  "threshold": 3,
  "max_subshares": "12",
  "timeouts": {
    "inbound_message_secs": 300,
    "sharing_round_secs": 60,
    "unpair_ack_secs": 60,
    "get_share_response_secs": 300,
    "pairing_secs": 30,
    "expired_channels": { "enabled": true, "timeout_in_secs": 300 }
  },
  "parameter_range": { "min_share_size": 1, "max_share_size": 4096 },
  "auto_accept": { "pairing": true, "store_share": true },
  "auto_respond_on_failure": false,
  "key_rotation": "off",
  "sharing_after_pairing": true,
  "discovery_after_pairing": false,
  "auto_reply_to": false,
  "unpair_ack": "required",
  "unsafe_connection": false,
  "communication_info": { "name": "alice" },
  "own_transports": [{ "uri": "https://me.example.com/derec", "protocol": "https" }],
  "replica_id": "9007199254740993"
}
```

Keys are `snake_case` and every key is optional. `replica_id` and
`max_subshares` are `u64` values written as decimal strings. Timeouts are
whole seconds. See the `DeRecProtocolConfig` doc comment in `src/types.ts` for
every field's accepted forms.

---

## Package contents

```text
lib/            compiled TypeScript output (index.js, index.d.ts, ...)
src/            TypeScript source
cpp/            JSI native module (shared by iOS and Android)
ios/            DeRecFFI.xcframework, iOS module glue
android/        Gradle module, JNI glue
DeRec.podspec
react-native.config.js
```

---

## Security considerations

### An unconfirmed replica member is not part of the group

Until a device confirms a member's fingerprint with `verifyFingerprint`, that
member is not part of the group as far as the device is concerned. It is left
out of every roster the device publishes (each new version, catch-up answers
and the vault itself), it is not asked in a replica version check, and it
cannot succeed a removed source. Every recipient installs a roster's members
as paired, so listing an unconfirmed one would admit it on their behalf.

### Every helper sees the vault's compressed length

The vault (the user's secrets, every helper's channel key and
`communication_info`, and the replica group key) is compressed as one gzip stream
before it is encrypted and split. Encryption keeps the length, so every
helper learns the compressed length of every version. A helper also chooses
part of what is compressed: its own `communication_info`, which it changes with
`UpdateChannelInfo`. When that text repeats part of a secret elsewhere in
the vault, the vault compresses better, so over many versions a corrupted
helper could learn another helper's channel key, the group key or the
user's secrets a few characters at a time (the side channel behind CRIME
and BREACH). Each guess costs a new version, which only the owner creates,
after a contact change the owner's application has to accept. Keep the `updateChannelInfo` auto-accept flag
off, and treat a helper that keeps changing its contact details as suspect.

### A peer's communication info goes into every share

The vault every share carries holds each helper's `communication_info`, as
the helper sent it. Nothing in the protocol bounds its size, so a single
helper can make every helper's share as large as it likes: with a 100 kB
"name", every share is over 100 kB. A helper that bounds what it stores
(`max_share_size`) then refuses the owner's shares with
`SIZE_LIMIT_EXCEEDED`, and the owner sees it at sharing time.

The library does not choose a limit, since what a reasonable contact detail
is depends on the application. An owner's application should set a
[validator](#checking-a-peers-communication-info) that keeps only the keys it
uses and bounds their length, and keep the `updateChannelInfo` auto-accept
flag off so a change of contact details is seen before it is stored.

### Shares grow, and recovery sets no size limit

A share carries the whole encrypted vault, so its size follows the owner's
secrets and every helper's communication info, and grows with them. The
owner's own `parameter_range.max_share_size` is what the device stores for
others as a helper; it is not a limit on the owner's shares, at sharing or at
recovery:

- **At sharing,** nothing compares a share with the owner's own limit. A
  secret is expected to grow.
- **At recovery,** a share is never set aside for its size. A limit chosen on
  the recovering device cannot know the size the secret was shared at, and
  would turn every honest helper's answer into a failure at the one moment
  the owner needs it.

Instead, each collected share's size is reported as `share_size` on
`RecoveryShareReceived`, and the recovered `secret` carries every helper's
`communication_info`. The flow is discovery, then recovery, then restore, and
the owner decides at the last step: when a share is larger than the
application expects, show the size and which helper's details account for
it, and ask the owner to confirm before calling `restore`. The application
may also edit a helper's `communication_info` in the recovered `secret`
before passing it to `restore`, for example to drop an oversized entry with
the owner's consent; `restore` stores what it is given.

### Decoding a recovered vault has no memory limit

In recovery the vault is decrypted from shares that nothing authenticates,
so a forged recovery group can deliver any payload, including one built to
exhaust memory. The decoder parses the vault while it inflates it: a
payload that is not JSON is refused after its first bytes, and padding is
not buffered. A payload that is valid JSON still receives the memory its
largest value claims, and gzip lets a payload claim up to about 1030 times
its own size. The library sets no limit. When memory runs out, the process is killed by the operating system or aborts inside the native library, with no error and no event. To bound it, cap the size of the messages your transport accepts, as `process` already requires: a share arrives in one message, so a vault can claim at most about 1030 times that cap. A recovering owner's shares grow with its secrets and with every helper's communication info, so choose the cap with that in mind, and let the owner raise it when a recovery needs more.

## License

Apache License 2.0

See `LICENSE` for details.
