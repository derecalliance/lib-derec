# DeRec Web SDK

Browser WebAssembly bindings for `derec-library`, the Rust SDK implementing the DeRec protocol.

DeRec enables decentralized recovery of secrets by distributing encrypted shares across trusted helpers.

---

## Installation

```bash
npm install @derec-alliance/web
```

or with yarn:

```bash
yarn add @derec-alliance/web
```

---

## Requirements

- Modern browser with WebAssembly support
- ES module support
- TypeScript (optional)

No native dependencies are required.

---

## Protocol schema

The package ships the DeRec `.proto` schema at its root so you can generate
code for any language without a `lib-derec` checkout:

- `proto/` — the 18 schema files, flat. Every import is a bare filename, so a
  single include root resolves the whole closure:
  `protoc --proto_path=node_modules/@derec-alliance/web/proto node_modules/@derec-alliance/web/proto/*.proto`
- `derec_descriptor.bin` — the same closure precompiled, well-known types
  included. Needs no include path at all. Compiled with
  `--include_source_info`, so code generated from it keeps the protocol's doc
  comments instead of emitting bare type declarations.

The schema is versioned with the package: `vX.Y.Z` carries exactly the schema
`vX.Y.Z` was built from.

---

## Design Overview

The Web SDK is a **thin binding layer** over the Rust implementation.

All core logic is executed in Rust:

- Protobuf serialization / deserialization
- Cryptography (pairing, encryption, verification)
- DeRecMessage envelope construction
- Protocol validation

The JavaScript API operates exclusively on:

```ts
Uint8Array
```

These represent **opaque wire-level protocol messages**.

---

## Initialization

```ts
import { init } from "@derec-alliance/web";

await init();
```

---

## Quick Example

```ts
import { init, primitives } from "@derec-alliance/web";

async function main() {
  await init();

  const channelId = 1n;            // u64 → bigint
  const secretId = 42n;            // u64 → bigint
  const version = 1;               // u32 → number
  const sharedKey = new Uint8Array(32); // established during pairing

  const result = primitives.verification.request.produce(channelId, secretId, version, sharedKey, 0);
  // result carries the encoded DeRecMessage envelope, ready to send over transport.
}

main();
```

---

## Pairing Flow

The `ContactMessage` is exchanged out-of-band (QR codes, existing messaging
channels, etc.). Two `ContactMode` values select how the public encryption
material is delivered:

| Mode | What the contact carries | Use when |
|---|---|---|
| `InlineKeys` (default) | Full ML-KEM encapsulation key + ECIES public key + a 32-byte fingerprint commitment | Out-of-band channel can carry the keys (NFC, messaging). |
| `HashedKeys` | Only a SHA-384 commitment to the keys | Channel is size-constrained (QR codes). Scanner fetches the actual keys via a plaintext `PrePair` round-trip and verifies them against the hash. |

After the handshake completes, **both modes** rekey the channel id. The
responder derives `SHA-384(u64_be(originalId) || sharedKey)[..8]` as a
`bigint`, includes it in the encrypted `PairResponseMessage`, and both sides
switch their local state to the new id. The new id never appears in plaintext
on the wire, so a passive observer who only saw pre-rekey traffic cannot link
the long-running channel to its pairing-time id.

### `InlineKeys` flow

```ts
import { init, ContactMode, primitives, SenderKind } from "@derec-alliance/web";

async function main() {
  await init();

  const channelId = 1n;

  // Step 1: Initiator creates the out-of-band ContactMessage.
  const contact = primitives.pairing.request.create_contact(
    channelId,
    ContactMode.InlineKeys,
    { protocol: 0, uri: "https://owner.example.com" },
  );

  // Step 2: Responder produces a pairing request from the contact.
  const request = primitives.pairing.request.produce(
    SenderKind.Helper,
    { protocol: 0, uri: "https://helper.example.com" },
    contact.contact_message,
    null, // optional CommunicationInfo
  );

  // Step 3: Initiator extracts the request and produces the response.
  const { request: pairRequest } =
    primitives.pairing.request.extract(request.envelope, contact.secret_key, null);
  const produced = primitives.pairing.response.produce(
    channelId,
    pairRequest,
    contact.secret_key,
    null,
  );

  // Step 4: Responder extracts and processes the response.
  const { response: pairResponse } =
    primitives.pairing.response.extract(produced.envelope, request.secret_key);
  const processed = primitives.pairing.response.process(
    request.initiator_contact_message,
    pairResponse,
    request.secret_key,
    null,
  );

  // Both sides hold the same shared key and rekeyed channel id.
  // produced.shared_key  ==  processed.shared_key
  // produced.channel_id  ==  processed.channel_id  !==  channelId
  //
  // Rename local channel state from `channelId` to `produced.channel_id`
  // before sending any further traffic.
}

main();
```

`produce` and `process` derive the handshake key by combining the ML-KEM and
ECDH shared secrets with a binding over the ciphertexts. Peers before protocol
version 1.0 only know the XOR combiner: pair with them through the deprecated
`primitives.pairing.response.produce_legacy` / `process_legacy` twins, which
take the same arguments and return the same result. Both sides must use the
same combiner; mixing them makes `process` fail with `protocol_violation`.

To reject the request, build a `PairResponseMessage` with a non-OK status and
encrypt it against `request.ecies_public_key` using the WASM-exposed pairing
envelope helpers. The higher-level `DeRecProtocol` orchestrator's `reject`
method does this for you. Rejected responses do not carry a meaningful
`channel_id` — the rekey only takes effect on `Ok` responses.

### `HashedKeys` flow (PrePair)

`HashedKeys` adds one plaintext round-trip before the regular `InlineKeys`
handshake. The scanner fetches the actual keys via `PrePair`, verifies them
against `contact.contact_binding_hash`, and then runs the normal pairing
flow on a synthesized contact with the keys filled in.

```ts
import {
  init,
  ContactMode,
  primitives,
  SenderKind,
  type ContactMessage,
} from "@derec-alliance/web";

async function main() {
  await init();

  const channelId = 7n;

  // Initiator: HASHED_KEYS contact (no inline keys, only the binding hash).
  // Transport URI MUST be ephemeral — PrePair envelopes are plaintext.
  const contact = primitives.pairing.request.create_contact(
    channelId,
    ContactMode.HashedKeys,
    { protocol: 0, uri: "https://relay.example.com/ephemeral" },
  );

  // Scanner: fetch keys via PrePair.
  const prePairReqEnv = primitives.pairing.request.produce_pre_pair(
    { protocol: 0, uri: "https://scanner.example.com/ephemeral" },
    contact.contact_message,
  );
  const { request: prePairReq } =
    primitives.pairing.request.extract_pre_pair(prePairReqEnv.envelope);
  const prePairRespEnv = primitives.pairing.response.produce_pre_pair(
    channelId, prePairReq, contact.secret_key,
  );
  const { response: prePairResp } =
    primitives.pairing.response.extract_pre_pair(prePairRespEnv.envelope);

  // Scanner validates the published keys against contact.contact_binding_hash,
  // and the commitment against contact.pre_pair_fingerprint_commitment.
  // Throws on mismatch (returns the keys, echoed nonce and fingerprint
  // commitment on match).
  const validated = primitives.pairing.response.process_pre_pair(
    contact.contact_message, prePairResp,
  );

  // Synthesize a "filled-in" contact and run the regular pairing flow. The
  // mode flip is required — `primitives.pairing.request.produce` enforces
  // `InlineKeys` and rejects a contact that still advertises `HashedKeys`.
  // The fingerprint commitment travels with the keys:
  // `primitives.pairing.response.process` checks the nonce the creator
  // reveals in its PairResponse against it (`fingerprint_commitment_mismatch`).
  const { contact_binding_hash: _omitBindingHash, ...contactBase } =
    contact.contact_message;
  const filledInContact: ContactMessage = {
    ...contactBase,
    contact_mode: ContactMode.InlineKeys,
    mlkem_encapsulation_key: validated.mlkem_encapsulation_key,
    ecies_public_key: validated.ecies_public_key,
    fingerprint_commitment: validated.fingerprint_commitment,
  };
  // ... continue with primitives.pairing.request.produce / extract /
  // primitives.pairing.response.produce / process against `filledInContact`
  // exactly as in the InlineKeys example.
}
```

After the PrePair exchange the application **must** swap the transport
endpoint to a long-term one via `UpdateChannelInfo`. The ephemeral endpoint
advertised in the `HashedKeys` contact is intended to be retired immediately
after pairing.

#### Using `DeRecProtocol` instead

The orchestrator handles the whole chain automatically:

- **Contact creator** — `protocol.createContact(channelId, ContactMode.HashedKeys)`
  returns the small contact (binding hash only). When the scanner's
  `PrePairRequest` arrives, `protocol.process(bytes)` emits an
  `ActionRequired` event with `action_kind: "PrePair"`. Call
  `protocol.accept(action)` to publish the keys (the library builds the
  response and routes it), or `protocol.reject(action, status, memo)` to
  refuse — `status` is a `StatusEnum` value such as `StatusEnum.Rejected`.
- **Scanner** — `protocol.start(FlowKind.Pairing, { kind, contact })` kicks
  off the plaintext PrePair leg. `start()` returns a `DeRecEvent[]`
  containing one `PairingStarted { channel_id, kind }` event that
  describes the dispatched handshake; the scanner auto-proceeds to
  `PairRequest`, and the application sees `PairingCompleted` only when
  the final response lands via `process()`. Failure modes:
    - Contact creator rejected → `DeRecEvent` with
      `type: "PrePairRejected"`, plus `status` / `memo`.
    - Binding-hash mismatch → `protocol.process(...)` throws a
      `DeRecException`-shape error whose `message` carries
      `"contact binding hash mismatch"`. This is security-relevant — the
      keys published by the peer do not match the commitment the scanner
      originally accepted.

This flow is covered end to end — happy path and tampered-hash — for every
SDK. See [End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

---

## Share Distribution (Sharing Flow)

```ts
import { init, primitives, type WeightedChannel } from "@derec-alliance/web";

async function main() {
  await init();

  const secretId = 42n;             // u64
  const secretData = new TextEncoder().encode("super-secret");
  const channelIds = [1n, 2n, 3n];
  // Every channel is listed with its own weight (how many subshares it
  // holds); 1 is an ordinary helper. threshold counts subshares, not
  // channels: with every weight at 1 this must satisfy
  // 2 <= threshold <= channelIds.length.
  const channels: WeightedChannel[] = channelIds.map((id) => [id, 1]);
  const threshold = 2;
  const version = 1;
  // sharedKeys: Map<bigint, Uint8Array> with the 32-byte channel keys

  const { shares } = primitives.sharing.request.split(
    channels,
    secretId,
    version,
    secretData,
    threshold,
  );
  // shares: Map<bigint, CommittedDeRecShare> — one committed share per helper.

  // Optionally hand a chosen channel more than one subshare — e.g. a device the
  // owner trusts more than the others. Every weight must satisfy
  // 1 <= weight < threshold.
  const weightedChannels: WeightedChannel[] = [[channelIds[0]!, 2], [channelIds[1]!, 1], [channelIds[2]!, 1]];
  const { shares: weighted } = primitives.sharing.request.split(
    weightedChannels,
    secretId,
    version,
    secretData,
    3,                               // threshold
  );

  // Wrap each share into an encrypted delivery envelope.
  for (const [channelId, committedShare] of shares) {
    const envelope = primitives.sharing.request.produce(
      channelId, version, secretId, committedShare, [], "", sharedKeys.get(channelId)!, 0,
    );
  }
}

main();
```

---

### Helper weights

`ProtectSecretParams.weights` (`Map<bigint | string, number>`) sets how many
subshares each paired helper holds. The map is the **full assignment, not a
patch**: a paired helper it does not name holds one subshare.
`ProtectSecretStarted` and
`ProtectSecretFailed` report the `weight` each channel was given.

Weights are recorded. Each round writes the weight it gave every paired helper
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
with code `invalid_weight` before anything is sent, until
`start(FlowKind.ProtectSecret, ...)` assigns valid weights.

That failure surfaces where the library started the publish, and in each
case nothing is sent:

- `process()` throws a `DeRecError` whose `events` keep the message's
  events, `PairingCompleted` included.
- `accept()` throws. The pairing has completed and its response was sent,
  but `PairingCompleted` is not returned.
- `verifyFingerprint()` throws. The promotion stands: calling it again
  resolves and publishes nothing.

Call `start(FlowKind.ProtectSecret, ...)` with valid weights to publish to
every helper.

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

### Capping the total subshares

`DeRecProtocolBuilder.withMaxSubshares(max)` caps the total subshares one
`start(FlowKind.ProtectSecret, ...)` round splits the secret into — the sum of
every helper's weight (`ProtectSecretParams.weights`). Unset means no cap.
Recovery time grows quadratically with that total (about 0.2 s at 200, 5.5 s
at 1,000 and 87 s at 4,000 subshares per attempt) while splitting stays cheap,
so this is the place to bound it. A round over the cap fails with code
`too_many_subshares` before anything is sent; publishes the library starts
itself count the stored weights and respect it too. A cap below the threshold makes `build()` throw
`invalid_input`. The cap applies at sharing only, never at recovery: a
recovering device cannot know the cap the shares were made under. The
`split` primitive applies no cap.

## Recovery Flow

```ts
import { init, primitives } from "@derec-alliance/web";

async function main() {
  await init();

  const secretId = 42n;         // u64
  const version = 1;            // u32

  // Owner side: produce the recovery request.
  const shareRequest = primitives.recovery.request.produce(
    1n,                         // channel ID
    secretId,
    version,
    sharedKey,
    0,                           // epoch of sharedKey
  );

  // Helper side: produce the response using the StoreShareRequest it persisted
  // at sharing time.
  const shareResponse = primitives.recovery.response.produce(
    secretId,
    1n,                         // channel ID
    storedShareEnvelope,
    shareRequest,
    sharedKey,
    0,                           // epoch of sharedKey
  );

  // Owner side: collect at least `threshold` responses and reconstruct.
  const recovered = primitives.recovery.response.recover(
    [
      { response: shareResponse, shared_key: sharedKey },
      // …additional helper responses…
    ],
    secretId,
    version,
  );
  // `recovered` is a Uint8Array carrying the reconstructed secret payload.
}

main();
```

When driving the protocol layer instead of the primitives, a helper that
answers with a share that cannot be part of the secret is reported as a
`RecoveryShareCorrupted` event (`reason`: `"Malformed"`, `"InvalidProof"` or
`"Forged"`); the share is set aside and never blocks the recovery from
the others. An honest helper never sends one, so treat it as a sign of a
damaged or compromised helper — for example, offer to unpair it. A share that
only disagrees with the others is never reported this way: it is a dispute,
not evidence against its helper.

Each collected share is reported as a `RecoveryShareReceived { channel_id,
shares_received, share_size }` event, `share_size` being the share's size in
bytes. Recovery sets no size limit on a share (see
[Shares grow, and recovery sets no size limit](#shares-grow-and-recovery-sets-no-size-limit)).

A recovery reconstructs nothing until every helper it asked has answered (a
share, a refusal or a corrupted share all count) or
`timeouts.get_share_response_secs` has passed since the requests went out;
each silent helper is then reported as `RecoverSecretFailed` with
`reason: "TimedOut"` from `tick()` (`reason` "NoSharedKey" or
"DispatchFailed" means the request was never sent; `error` carries the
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

The recovering device receives a `SecretRecovered` event carrying the typed
`secret`. Pass it
to `protocol.restore(secret, version, newestVersion, keepRecoveryChannels)` —
on the same `DeRecProtocol` instance that ran recovery, since it is the one
holding the recovery-mode channels — to commit canonical helper state, keep
the recovery channels named in `keepRecoveryChannels` in place of their
helpers' old channels (see "Retire the old channels" below; pass `[]` to keep
none) and wipe the other recovery-mode channels — at that point the device
resumes normal operation as if the secret had been protected here originally.
A helper with no endpoint in the recovered roster gets no channel;
`restore` returns a `PeerNotRestored` event for it (`reason: "NoTransports"`)
and restores the rest. `newestVersion` is the newest version at least two
helpers reported in Discovery (`version` itself when that is newer): the
recovered secrets are recorded at it, so the next publish is
`newestVersion + 1`. A helper ignores a version older than the newest it
stores (`"Superseded"`).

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

**Restore or join.** `SecretRecovered` writes nothing, so decide first.
Restore is for an owner that lost access to its other devices. When the user
still has one, do not restore: pair the new device with it as a replica —
pair, confirm the fingerprint, then run `start(FlowKind.ReplicaDiscovery)`.

`restore` never carries the recovered replica group forward. Each member is
reported as a `PeerNotRestored` event with `reason: "ReplicaGroupDropped"`
(`channel_id` is the group's channel, `replica_id` names the member), and the
restored device publishes as a lone owner. Tell the user which devices the
group had — `secret.replicas` names each member with the `communication_info`
it advertised when it paired — and that any of them still in reach joins this
device again by pairing. No message is sent to the old members; they lose
access to the helpers once the old helper channels are retired. See
[Restore or join](https://derec-alliance.gitbook.io/docs/concepts/replicas/restore-or-join).

```ts
const events = await protocol.process(responseBytes);
for (const ev of events) {
  if (ev.type === "SecretRecovered") {
    // `keep` pairs each roster helper with the recovery channel kept in its
    // place (see "Retire the old channels").
    await protocol.restore(ev.secret, recoveredVersion, newestVersion, keep);
  }
}
```

Errors surface as a `DeRecError` with a `category` and `code` —
`already_restored`, `restore_conflict` (with `channel_ids`), `invariant`,
`invalid_input` (`newestVersion` below `version` or `2^32 - 1`, or an invalid kept pair),
`invalid_recovered_secret` (a malformed `secret`), or `store_error` (a store call failed; `category`
names the store). `code` is typed `DeRecErrorCode`, the full union of every
code the library can report plus the WASM-marshalling codes this binding
raises itself (e.g. `decode_error`, `invalid_timeouts`). An error about one
channel names it in `channel_id`: `channel_already_paired`, `contact_in_use`,
`communication_info_rejected`, `fingerprint_mismatch`, `role_mismatch`, and a
failed `process()`.

> **Secret format:** the recoverable secret (the bytes helpers store and
> recovery reconstructs) is `[version byte] · payload` — v1's payload is
> **gzip (RFC 1952)** compressed **JSON**, with byte fields as **standard
> base64 with padding (RFC 4648 §4)** and `u64` fields as decimal strings.
> See the `derec-library` `protocol::types::secret` reference documentation
> for the full field schema.

### Retire the old channels

After recovering, the device holds two channels to every helper that served a
share: the old one in the recovered roster, whose key every lost device still
holds, and the recovery channel it paired on, whose key only this device
holds. Keep the recovery channel and retire the old one, so the lost devices
are cut off from the helpers:

1. **Map the channels.** Every version a helper reports in Discovery
   (`SecretsDiscovered`) names the channel its share is stored on
   (`versions[].channel_id`, a decimal string). On a recovery channel that is
   the old roster channel it replaces. Use only an id that names a helper in
   the recovered roster.
2. **Restore keeping the recovery channels.** Pass one
   `{ roster_channel_id, recovery_channel_id }` (`KeepRecoveryChannel`, both
   decimal strings) per helper. Restore does not write the old channel, keeps
   the recovery channel with the roster weight, and does not unpair it. A
   helper that served no share has no recovery channel: it is restored on its
   old channel, and the application may unpair it before publishing. A pair
   naming a roster id that is not a roster helper, a recovery id that is not a
   `"Paired"` helper channel outside the roster, or an id another pair names
   fails with `invalid_input`.
3. **Publish.** `start(FlowKind.ProtectSecret, …)` stores a fresh version on
   every kept channel. Key `weights` by the kept recovery channel ids.
4. **Unpair the old channels.** Once a helper has confirmed the new version,
   `start(FlowKind.Unpair, { channel_id: recovery, linked_channel_id: old })`
   asks it to drop the old channel. The request travels on the recovery
   channel; the helper refuses it (`UnpairRejected` with status `Fail`) while
   no share is stored there, and while the old channel is not linked to it.
   The flow's events (`UnpairStarted`, `Unpaired`, `UnpairRejected`) name the
   old channel.

```ts
const keep: KeepRecoveryChannel[] = [];
for (const ev of discoveryEvents) {
  if (ev.type !== "SecretsDiscovered") continue;
  const held = ev.secrets
    .find((s) => s.secret_id === secretId.toString())
    ?.versions.find((v) => v.version === recoveredVersion);
  if (held) keep.push({ roster_channel_id: held.channel_id, recovery_channel_id: ev.channel_id });
}
await protocol.restore(secret, recoveredVersion, newestVersion, keep);
// Publish on the kept channels, then once each helper has stored it:
for (const { roster_channel_id, recovery_channel_id } of keep) {
  await protocol.start(FlowKind.Unpair, {
    channel_id: recovery_channel_id,
    linked_channel_id: roster_channel_id,
  });
}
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

---

## Verification Flow

```ts
import { init, primitives } from "@derec-alliance/web";

async function main() {
  await init();

  // Owner side: produce the verification request.
  const requestEnvelope = primitives.verification.request.produce(channelId, secretId, version, sharedKey, 0);

  // Helper side: decrypt and extract the challenge fields.
  const req = primitives.verification.request.extract(requestEnvelope, sharedKey);
  // req.channel_id, req.secret_id, req.version, req.nonce

  // Helper side: produce the response.
  const responseEnvelope = primitives.verification.response.produce(
    channelId,
    req.secret_id,
    req.version,
    req.nonce,
    sharedKey,
    0,                           // epoch of sharedKey
    storedShareEnvelope
  );

  // Owner side: verify the response.
  const isValid = primitives.verification.response.process(responseEnvelope, sharedKey, storedShareEnvelope);

  console.log("Valid:", isValid);
}

main();
```

### Verification outcomes with `DeRecProtocol`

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
  throw.
- `ShareVerifyRejected { status, memo }` — the helper refused the challenge
  with a non-OK status.
- `VerifySharesFailed { reason, error }` — no verdict could be reached on
  this device. `reason` is a `VerifyFailureReason`: `"NoSharedKey"`,
  `"NoProof"` or `"DispatchFailed"`.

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
`reason: "NoProof"`. Verify only versions whose round
completed (`SharingComplete`). Starting verification on a channel with no
proof sends nothing and returns `VerifySharesFailed` with
`reason: "NoProof"` at once. A late response to an earlier challenge is
ignored as `MessageIgnored` with `reason: "StaleResponse"`, and the current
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

`ShareRejected.reason` is a `ShareRejectReason`: "Refused" when the helper
answered with a non-OK status, in which case `status` and `memo` are its
answer, or "TimedOut" when it did not answer within
`timeouts.sharing_round_secs`, in which case `tick()` reports it and `status`
and `memo` carry no answer from it. `ReplicaSyncFailed { replica_id, version,
reason, error }` reports a member that received no sync: `reason` is a
`ReplicaSyncFailureReason`, "DispatchFailed" when nothing could be sent to
it or "TimedOut" when it did not acknowledge within
`timeouts.sharing_round_secs`, and `error` is the failure rendered for
display.

Every channel message carries one timestamp, its send time, in both the
envelope and the inner message. A message whose two timestamps differ, or
where either or both are absent, is ignored as `MessageIgnored` with
`reason: "TimestampMismatch"`; this includes replies from 0.0.8 peers.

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
`reason: "ProtocolVersionMismatch"`. A message from an earlier release carries
no copy, which reads as 0.0, its envelope's version.
`withMinProtocolVersion(major, minor)` (default 0.0, every version;
`min_protocol_version` in the config JSON) stops accepting older releases:
once every peer runs 0.1.0 or later, raise it to 0.1, and a message naming an
older version is ignored as `MessageIgnored` with
`reason: "ProtocolVersionTooOld"`: nothing in it is decrypted, stored or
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

### Protocol version helpers

`minSupportedProtocolVersion()` and `deprecatedBelowProtocolVersion()` return `{ major, minor }`; `parseProtocolVersion(text)` parses `"major.minor"` and throws `invalid_input` otherwise; `compareProtocolVersions(a, b)` returns `-1`, `0` or `1` and throws `invalid_input` on a malformed version. `protocol.effectiveMinProtocolVersion()` resolves to the floor this device advertises. `reservedKeys()` returns the reserved `communication_info` key names (`min_protocol_version`, `protocol_version`, `deprecated_below`, `key_rotation`, `replica_id`). A `PeerVersionChanged` event reports a peer whose stored version was raised, with `from` and `to` as `"major.minor"`; `unsupported_by_peer` (a linked unpair toward a peer below 1.0, or one whose version this device has not yet learned) and `incompatible_key_rotation` are the new error codes.

### Key rotation

With `withKeyRotation("preferred")`, the owner advances each helper channel's key one epoch in every sharing round that reaches the threshold (a round below it advances none), and the replica group channel's key on every publish to replicas. Each step is K(e+1) = HMAC-SHA256(K(e), "derec channel key v1" || be32(e+1)). Rotation is off by default, and off keeps the channel on its current key. The envelope's `sequence` carries the epoch, and peers follow on their own, and a channel advances only when both ends rotate (`key_rotation` in a config is `"off"`, `"preferred"` or `"required"`; `"required"` also refuses to pair with a peer that does not rotate, with code `incompatible_key_rotation`; an unknown name passed to `withKeyRotation` is rejected with code `invalid_key_rotation`). A message under an epoch whose key the device cannot obtain is ignored as `MessageIgnored` with `reason: "KeyUnavailable"`. A device keeps its newest key and the key of every secret version it still stores, so any kept version restores. The key ring is stored as a secret of kind `3` (`KeyRing`): persist its bytes as given, with any length, beside the kind-`0` shared key. Forward secrecy covers a compromised helper device, or a key alone, plus recorded traffic, and only for epochs older than the oldest key held; the owner and replica devices hold the plaintext secret and the keys of every version they store. No channel a peer before 1.0 holds is rotated: each peer advertises its stance at pairing, and a channel advances only when both ends, and every other replica group member, follow rotation.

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
  .withOwnTransports([{ uri: "https://owner.example.com", protocol: "https" }])
  .withSharingAfterPairing(false)
  .withDiscoveryAfterPairing(true)
  .build();

const awaitingConfirmation = new Set<string>();
for (const event of await protocol.process(bytes)) {
  if (event.type === "PairingCompleted") {
    awaitingConfirmation.add(event.channel_id);
  } else if (event.type === "SecretsDiscovered" && awaitingConfirmation.delete(event.channel_id)) {
    if (awaitingConfirmation.size === 0) {
      await protocol.start(FlowKind.ProtectSecret, { secrets, weights: storedWeights });
    }
  }
}
```

A helper that never answers is never shared to; unpair it, or pair again. Sharing off also suits pairing several helpers in a row, at onboarding say: pair them all, then publish once, for one round and one version instead of one per pairing.

The republish after an unpair is always on, whatever `sharing_after_pairing` says. An unpair is a request, not proof that the helper deleted anything: an unpaired helper may keep its share and its channel key, and only a fresh split, sent to the helpers that remain, makes that share useless.

---

## Usage with Bundlers

Compatible with:

- Vite
- Webpack
- Rollup
- Next.js
- Parcel

```ts
import { init } from "@derec-alliance/web";

await init();
```

---

## CDN Usage

```html
<script type="module">
  import { init } from "https://cdn.jsdelivr.net/npm/@derec-alliance/web/+esm";

  await init();
</script>
```

---

## Refusing a share or a verification

A helper enforces share size itself: with a parameter range configured, a
share outside its own `min_share_size`/`max_share_size` (inclusive; a max of `0` means
unbounded) is answered with `SIZE_LIMIT_EXCEEDED` before any
`ActionRequired` or auto-accept. A share that does not decode
(`FORMAT_ERROR`), does not verify against its commitment
(`VERIFICATION_FAILED`) or differs from the one already stored at its version
(`VERSION_CONFLICT`) is refused the same way. Nothing is stored, and the
helper itself receives a `ShareRefused` event carrying the `status` and `memo`
the owner was answered with; the owner sees `ShareRejected`. Frequency limits
on share updates and verifications are the application's to enforce, from its
share store.

A replica destination checks a group member's copy of the secret the same
way: a copy that does not decode or is not self-consistent (`FORMAT_ERROR`), or
whose share map does not verify (`VERIFICATION_FAILED`), is refused before
anything is written, and the destination receives `ReplicaSecretRefused`. On a
push the publisher is answered with that `status` and `memo` and sees
`ReplicaSyncRejected`; a copy served by a catch-up is not answered.

On a helper channel, throw (or reject with) `shareStoreRefusal(reason)` from
`ShareStore.save` or `saveMany` (a genuinely new share version) or
`ShareStore.recordVerification` (an accepted verification challenge) to
refuse it:

```ts
import { shareStoreRefusal } from "@derec-alliance/web";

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

---

## Store filtered listings

`ChannelStore.listHelpers` and `ChannelStore.listReplicas` receive a filter
object — `ids`, `status`, `role` and `exclude`, where every empty value means
"do not restrict on this", so an all-empty filter selects everything.
`exclude` is applied last, overriding `ids`. Ids are decimal strings, like
every other `u64` on this bridge.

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

## Configuration from a file or record

Applications usually load settings as a whole: general settings from the
environment or a config file, per-user settings from a user record.
`DeRecProtocolConfig` holds every data setting of the builder, each one
optional, and `withConfig` applies it in one call:

```ts
import { DeRecProtocolBuilder } from "@derec-alliance/web";
import type { DeRecProtocolConfig } from "@derec-alliance/web";

const general: DeRecProtocolConfig = JSON.parse(generalJson);
const perUser: DeRecProtocolConfig = JSON.parse(userRecordJson);

const protocol = new DeRecProtocolBuilder(secretId)
  .withStores(stores)
  .withTransport(myTransport)
  .withConfig(general)   // 1. general settings
  .withConfig(perUser)   // 2. per-user settings
  .withThreshold(4)      // 3. individual setters
  .build();
```

- **Only set fields are applied.** An absent or `null` field leaves whatever
  the builder already holds.
- **Last write wins, per field.** WASM holds one config and layers every
  `withConfig` and per-option setter call into it field by field, so the
  later call always wins regardless of which form it took. Nested objects
  replace the builder's value as a whole, except `timeouts`: each of its
  fields is merged separately, so a per-user config that sets only
  `inbound_message_secs` keeps the `sharing_round_secs` the general config
  set.
- **Most rules are checked in `build()`**, with the same result whether the
  value came from `withConfig` or its own setter. A `threshold` of `1` from
  a config file fails exactly as `withThreshold(1)` does. A value that
  needs parsing rather than range-checking — the protocol name in an
  `own_transports` entry, the `unpair_ack` string — is resolved as soon as
  it is supplied, so `withOwnTransports`/`withUnpairAck` can throw straight
  from the call, and the same `own_transports`/`unpair_ack` key inside a
  `withConfig` argument can throw from that call instead.
- **Stores, the transport and the constructor's `secretId` are not settings**
  and are not carried in the config.
- **Unknown keys throw**, at any level — `decode_error` — instead of being
  silently ignored, so a misspelled key in a config file fails loudly.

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
`max_subshares` are `u64` values written as decimal strings — a `bigint`
throws `decode_error`; call `withReplicaId`/`withMaxSubshares` directly for a
`bigint`. Timeouts are whole seconds. See the `DeRecProtocolConfig` doc comment
in `index.d.ts` for every field's accepted forms.

---

## Package Contents

```text
derec_library_bg.wasm
derec_library.js
derec_library.d.ts
index.js
index.d.ts
```

- `.wasm` — compiled Rust core
- `derec_library.js` / `derec_library.d.ts` — raw wasm-bindgen bindings
- `index.js` / `index.d.ts` — `primitives.*` namespace assembly and TypeScript declarations

---

## Key Principles

- All protocol messages are opaque `Uint8Array`
- No protobuf types are exposed
- No cryptographic operations occur in JavaScript
- Rust is the single source of truth
- Every `DeRecProtocol` method that touches protocol state returns a
  `Promise`, including the `set*` setters. Overlapping calls on one
  instance — a `tick()` timer firing while `process()` handles a message —
  queue and run in the order they were made; they never collide. A store
  or transport callback must not await a call on the instance that
  invoked it, since that call waits behind the callback's own caller.

---

## Transport

`Transport.send(endpoints, message)` is a mailbox, not a request/response
call: a reply produced by `process()` is handed to `send`, addressed to the
peer, and is never returned by `process()`, so every participant needs a
reachable endpoint. Recommended HTTP conventions (not protocol requirements)
are `POST`, an `application/octet-stream` body, `202 Accepted`, and `200 OK`
with the reply body when answering an unreachable peer on the same
connection. Only that `200 OK` same-connection answer needs matching: pick
the reply that echoes the request's trace id with `envelope.read_trace_id`.
See [Transports](https://derec-alliance.gitbook.io/docs/protocol-specification/transports).

`endpoints` never holds two endpoints of one protocol: every list the library
records (from a peer, a replica copy, a vault passed to `restore`, or a stored
channel record) keeps only the **first** endpoint of each protocol and drops
the rest, silently. If a peer keeps failing or timing out, load its channel
record (`channelStore.load`) and compare its `transports` with the endpoints
the peer actually serves; the dropped one may be the right one. See
[One endpoint per protocol](https://derec-alliance.gitbook.io/docs/protocol-specification/transports#one-endpoint-per-protocol-the-first-one-wins).

## Checking a peer's communication info

A peer's `communicationInfo` is free-form, and the protocol sets no limit on
how many entries it holds or how long they are. An owner stores each helper's
entries and puts them in the vault that every share carries, so one helper's
entries make every helper's share larger. A `CommunicationInfoValidator` is
how an application holds peers to its own rules: which keys it keeps, and how
long they may be. It is optional.

```ts
import type { CommunicationInfoValidator } from "@derec-alliance/web";

const nameOnly: CommunicationInfoValidator = {
  validate(received) {
    const name = received.entries["name"];
    if (name !== undefined && name.length > 64) {
      return { rejected: "name is too long" };
    }
    const entries: Record<string, string> = {};
    if (name !== undefined) entries["name"] = name;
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
  says which, `channel_id` on which channel, and `peer_kind` the role the peer
  pairs as. Give the same answer for the same input: the call on accept is
  the one the stored record follows.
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

What is already stored is not judged again when a validator is set. The
owner can still trim a helper's entries when it restores: see
[Shares grow, and recovery sets no size limit](#shares-grow-and-recovery-sets-no-size-limit).

---

## Replica flows

Replicas mirror an Owner's secret onto a second device so the same secrets
remain reachable after device loss. Pairings are **unidirectional** — one
side runs as `SenderKind.ReplicaSource` (owns the secret), the other as
`SenderKind.ReplicaDestination` (receives it). Both must be constructed
with a stable `replicaId`:

```ts
// withStores sets all five stores in one call. Each with*Store setter is
// still available; the last call for a store wins.
const owner = new DeRecProtocolBuilder(secretId)
  .withStores({ channelStore, shareStore, secretStore, userSecretStore, stateStore })
  .withTransport(transport)
  .withOwnTransports([{ uri: "https://owner.example.com", protocol: "https" }])
  .withThreshold(2)
  .withCommunicationInfo({ name: "Owner" })
  .withReplicaId(0xAAAA_AAAA_AAAA_AAAAn)
  .build();
```

A typical Source↔Destination handshake:

```ts
const contact = await owner.createContact(channelId, ContactMode.InlineKeys);
await destination.start(FlowKind.Pairing, {
  kind: SenderKind.ReplicaDestination,
  contact,
});
// pump messages between the two protocols (drain transport → process)
```

The channel ends up in `Pending` and is NOT eligible as a
`ProtectSecret` target until both sides confirm a deterministic
fingerprint derived from the shared key:

```ts
const localFp = await owner.getFingerprint(channelId);
const peerFp  = await destination.getFingerprint(channelId); // out of band

await owner.verifyFingerprint(channelId, peerFp);
await destination.verifyFingerprint(channelId, localFp);
```

A mismatch rejects with code `fingerprint_mismatch` — a possible
man-in-the-middle. The `Pending` pairing is revoked (its records, channel key
and pairing material are deleted), so the devices must pair again.

Once paired, the Source includes the Destination as a `ProtectSecret`
target alongside helpers. Helpers receive the usual VSS share via
`StoreShareRequest`; the Destination receives the full secret as a
typed `ReplicaSecretReceived` event:

```ts
{
  type: "ReplicaSecretReceived",
  channel_id, from_replica_id, secret_id, version,
  secret: {
    helpers:  [...],   // every paired helper (channel_id, transport_uri, shared_key, ...)
    secrets:  [{ id, name, data }],
    replicas: [...],   // every paired destination (replica_id, sender_kind, ...)
    owner_replica_id,  // the Source's replica_id
  },
  shares: [{ channel_id, committed_share }, ...],  // helper channel_id → share bytes
}
```

`secret` + `shares` give the Destination everything it needs to act in the
Source's place during recovery.

End-to-end coverage lives in the repository's tests — see
[End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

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
(`"decode_error"`).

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

---

## Correlation and routing

Two cross-cutting metadata fields appear on every channel-mode exchange:

- **`traceId`** — opaque `bigint` on the outer envelope, used to correlate
  responses with requests. The `DeRecProtocol` orchestrator handles this
  end-to-end (random token on every outbound request, echo on every
  response). Primitive-only callers can manipulate it directly via
  `envelope.apply_trace_id(bytes, traceId)` and `envelope.read_trace_id(bytes)`.
- **`sequence`** — the epoch of the channel key that encrypted the envelope,
  read with `envelope.read_sequence(bytes)`. See
  [Primitives on a rotated channel](#primitives-on-a-rotated-channel).
- **`replyTo`** — optional `TransportProtocol` list on request bodies, telling
  the responder to route this exchange's response to alternate endpoints.
  Set it per call (every `primitives.*.request.produce` takes a trailing
  `reply_to` arg) or protocol-wide with the `autoReplyTo` constructor flag
  on `DeRecProtocol` (stamps this node's own transports into `replyTo` on
  every outbound request). Excludes pairing and `UpdateChannelInfo`, which
  already carry their own `supportedTransports` field.

The motivating case for `replyTo` is replicas: when Replica A sends a
request on a channel the helper paired with sibling Replica B, the
helper's stored peer endpoint points at B. `replyTo` lets A say "send the
response back to me," without rewriting channel state.

---

## Security considerations

### Replica destinations inherit Source trust

`ReplicaSecretReceived.secret` carries the full secret, which
embeds every helper's `channel_id` and `shared_key`. Anyone holding the
secret can therefore authenticate as the Source toward every helper.
This is intentional — it is what makes Destination-driven recovery
work — but it means a compromised Destination can impersonate the
Source against every helper paired at the time the secret was sent.
Pick Destinations with at least the trust level of the Source device
itself; do not treat them as opaque backups.

All replicas of one `secret_id` also share a single **group channel
key**: every replica channel's `SharedKey` entry in the secret store
holds the same 32 bytes, established at the first replica pair and
handed to every subsequent joiner via the
`ReplicaSecretPayload.shared_key` field on its first sync round.
Compromise of any one Destination therefore exposes that single key;
the protocol does not provide per-pair forward secrecy across replicas.

### `ContactMode.HashedKeys` requires an ephemeral transport URI

`HashedKeys` ships only a SHA-384 binding hash in the contact and
serves the actual public keys through a plaintext PrePair round-trip
on the contact creator's own transport. Any party that can reach that
URI before the legitimate scanner gets the keys. Use `HashedKeys` only
with a transport endpoint that is freshly minted for the pairing and
that you can retire as soon as the PrePair leg completes.
`ContactMode.InlineKeys` has no such constraint.

The recommended pattern is: pair on the ephemeral URI, then — as soon
as the pairing completes on the contact creator side — call
`setOwnTransports` with the permanent endpoint and start an
`UpdateChannelInfo` flow against the peer to announce the swap. Once
the peer acknowledges, retire the ephemeral URI. This keeps the
plaintext PrePair window tight while letting subsequent traffic ride
on the long-lived endpoint.

`UpdateChannelInfo` reaches helper channels only. A replica member that
changes its endpoint or `communication_info` publishes a new version first,
then updates its helpers; see [On a replica member](https://github.com/derecalliance/lib-derec/tree/main/library#on-a-replica-member).

### Replica fingerprint verification is mandatory

Replica channels are created with `status: "Pending"` and remain there
until both sides call `verifyFingerprint` with the value the peer
derived from the shared key — confirmed out of band. The orchestrator
enforces this: `start(FlowKind.ProtectSecret, ...)` throws when a
target is still `Pending`. Treat verification as a required step in
the pairing UX — a scanner that auto-pairs without it accepts a
MITM-vulnerable replica.

Until a device confirms, it ignores everything the peer sends on that
channel: `process` changes no store, sends nothing back, and returns
`{ type: "MessageIgnored", channel_id, reason: "PendingVerification",
trace_id }`. This matters most for a replica destination. Confirming
publishes nothing on either device: the source's application calls
`start(FlowKind.ProtectSecret, …)` once it knows both devices have confirmed.
A copy that arrives before the destination's user has confirmed is ignored,
and confirming does not replay it: once the destination's `verifyFingerprint`
resolves, call `start(FlowKind.ReplicaDiscovery)` to pull the copy
from the source.

Until a device confirms a member, that member is not part of the group as
far as the device is concerned. It is left out of every roster the device
publishes (each new version, catch-up answers and the vault itself), it is
not asked in a replica version check, and it cannot succeed a removed source.
Every recipient installs a roster's members as paired, so listing an
unconfirmed one would admit it on their behalf.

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

The vault every share carries holds each helper's `communicationInfo`, as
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
its own size. The library sets no limit. When memory runs out, the call fails with a WebAssembly trap (a `RuntimeError`), after which the protocol instance must not be used. To bound it, cap the size of the messages your transport accepts, as `process` already requires: a share arrives in one message, so a vault can claim at most about 1030 times that cap. A recovering owner's shares grow with its secrets and with every helper's communication info, so choose the cap with that in mind, and let the owner raise it when a recovery needs more.

### The `derec.*` namespace in `communicationInfo` is library-owned

`communicationInfo` is otherwise an opaque app-defined map, but every
key under the `derec.` prefix is reserved for the protocol. Today the
library owns `derec.replica_id`; future protocol additions will use
the same namespace. Application code must not write any `derec.*`
entry — the orchestrator silently overwrites or strips library-owned
keys at the protocol boundary, and app-set values are lost without
warning.

---

## Documentation

- DeRec Alliance: https://derec.org
- Protocol specification: https://derec-alliance.gitbook.io/docs/protocol-specification/protocol-overview
- Rust SDK: https://github.com/derecalliance/lib-derec

---

## License

Apache License 2.0

See `LICENSE` for details.
