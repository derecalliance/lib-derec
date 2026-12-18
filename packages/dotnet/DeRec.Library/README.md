# DeRec .NET SDK

.NET bindings for `derec-library`, the Rust SDK for the DeRec protocol.

DeRec enables decentralized recovery of secrets by distributing encrypted shares to trusted helpers.

---

## Installation

```bash
dotnet add package DeRec.Library
```

---

## Requirements

- .NET 10 or later (the package targets `net10.0`)

No additional native dependencies are required. The package includes the native DeRec library.

### Platform support

| Platform | Architectures | Status |
| --- | --- | --- |
| macOS | arm64, x64 | ✅ Supported — native library ships in the package |
| Linux | arm64, x64 | ✅ Supported — native library ships in the package |
| Windows | x64 | ⚠️ Not yet supported — see below |

**Windows is not supported by the published package yet.** The release build does
not produce a Windows native library, so no `win-x64` binary ships today. Package
support is *wired but dormant*: the `.csproj` already declares the
`runtimes/win-x64/native/derec_library.dll` slot behind an `Exists(...)` guard, so
it stays a no-op until a DLL is staged there. Automated Windows artifacts are
planned.

To produce and pack the Windows DLL yourself (no Windows machine is needed to
*build* it — only to *validate* that it loads):

1. Cross-compile the Rust core to Windows from any OS — e.g.
   `x86_64-pc-windows-msvc` via [`cargo-xwin`](https://github.com/rust-cross/cargo-xwin),
   or `x86_64-pc-windows-gnu` via MinGW.
2. Stage the resulting `derec_library.dll` at
   `packages/dotnet/DeRec.Library/runtimes/win-x64/native/`.
3. Run `dotnet pack` — the DLL is included automatically, and the produced package
   gains a `win-x64` runtime alongside the four Unix RIDs.

Cross-building alone does not confirm the artifact works at runtime; loading and
running it is only validated on a Windows environment (e.g. a Windows CI runner).

---

## Protocol schema

The package ships the DeRec `.proto` schema under `schema/` so you can
generate code for any language without a `lib-derec` checkout:

- `schema/proto/` — the 18 schema files, flat. Every import is a bare
  filename, so a single include root resolves the whole closure:
  `protoc --proto_path=<nuget-package-root>/schema/proto <nuget-package-root>/schema/proto/*.proto`
- `schema/derec_descriptor.bin` — the same closure precompiled, well-known
  types included. Needs no include path at all. Compiled with
  `--include_source_info`, so code generated from it keeps the protocol's doc
  comments instead of emitting bare type declarations.

The schema is versioned with the package: `vX.Y.Z` carries exactly the schema
`vX.Y.Z` was built from.

---

## Design Overview

The .NET SDK is a **thin interop layer** over the Rust implementation.

All of the following are handled internally in Rust:

- Protobuf serialization / deserialization
- Encryption / decryption
- DeRecMessage envelope construction
- Protocol validation

The .NET API operates on `byte[]` wire payloads and a small set of typed
result objects. Errors surface as [`DeRecException`](#error-handling).

---

## Quick Example

```csharp
using DeRec.Library;

var version = ProtocolVersion.Current();
Console.WriteLine($"DeRec {version.Major}.{version.Minor}");
```

---

## Example: Pairing Flow

The `ContactMessage` is exchanged out-of-band (QR codes, existing messaging
channels, etc.). Three `ContactMode` values select how the public encryption
material is delivered:

| Mode | What the contact carries | Use when |
|---|---|---|
| `ContactMode.InlineKeys` (default) | Full ML-KEM encapsulation key + ECIES public key + a 32-byte fingerprint commitment | Out-of-band channel can carry the keys (NFC, messaging). |
| `ContactMode.HashedKeys` | Only a SHA-384 commitment to the keys | Channel is size-constrained (QR codes). Scanner fetches the actual keys via a plaintext `PrePair` round-trip and verifies them against the hash. |
| `ContactMode.NoKeys` | Neither keys nor a commitment — only channel id, nonce and transports | Contact must be hand-typed or dictated, over a fully trusted out-of-band channel. Keys arrive via `PrePair` with nothing to check them against, so both sides confirm a fingerprint before the channel is usable. |

`Pairing.Request.EncodeContact` turns a `ContactMessage` into the bytes that
travel out of band, and `Pairing.Request.DecodeContact` turns them back. Both
refuse a contact whose fields do not match its mode.

After the handshake completes, **every mode** rekeys the channel id. The
responder derives `SHA-384(u64_be(originalId) || sharedKey)[..8]` as a
`ulong`, includes it in the encrypted `PairResponseMessage`, and both sides
switch their local state to the new id. The new id never appears in plaintext
on the wire, so a passive observer who only saw pre-rekey traffic cannot link
the long-running channel to its pairing-time id.

### `InlineKeys` flow

```csharp
using DeRec.Library;
using DeRec.Library.Primitives;

ulong channelId = 1;

// Step 1: Contact initiator creates the out-of-band ContactMessage.
var contact = Pairing.Request.CreateContact(
    channelId,
    ContactMode.InlineKeys,
    new[] { new TransportProtocol("https://example.com/alice") });

// Step 2: Contact responder produces the pairing request envelope.
var pairRequest = Pairing.Request.Produce(
    Pairing.SenderKind.Helper,
    new[] { new TransportProtocol("https://example.com/helper") },
    contact.ContactMessage);

// Step 3: Initiator extracts the request, then produces the response and derives the shared key.
var extractedRequest = Pairing.Request.Extract(pairRequest.Envelope, contact.SecretKeyMaterial);
var produced = Pairing.Response.Produce(
    channelId,
    extractedRequest.RequestProtoBytes,
    contact.SecretKeyMaterial);

// Step 4: Responder extracts the response, then derives the same shared key.
var extractedResponse = Pairing.Response.Extract(produced.Envelope, pairRequest.SecretKeyMaterial);
var processed = Pairing.Response.Process(
    pairRequest.InitiatorContactMessage,
    extractedResponse.ResponseProtoBytes,
    pairRequest.SecretKeyMaterial);

// Request.Extract, Response.Produce and Response.Process each take an optional
// serialized ParameterRange this side accepts, and refuse a peer range that does
// not overlap it with DeRecCode.IncompatibleParameterRange.
//
// Both sides hold the same shared key and rekeyed channel id.
// produced.SharedKey  ==  processed.SharedKey
// produced.ChannelId  ==  processed.ChannelId  !=  channelId
//
// Rename local channel state from `channelId` to `produced.ChannelId`
// before sending any further traffic.
```

`Response.Produce` and `Response.Process` combine the ML-KEM and ECDH shared
secrets into the handshake key by binding the ciphertexts. A peer that speaks a
protocol version before 1.0 knows only the XOR combiner: pair with it through
`Response.ProduceLegacy` / `Response.ProcessLegacy`, which take the same
arguments and return the same results. Both sides must use the same combiner;
mixing them makes `Process` throw `DeRecCode.ProtocolViolation` because the
rekeyed channel ids disagree. The legacy twins are `[Obsolete]` and are removed
once those versions are no longer supported. `DeRecProtocol` picks the
combiner itself.

To reject a pairing request, build a `PairResponseMessage` with a non-OK
`StatusEnum` and encrypt it against `request.ecies_public_key` using the
pairing envelope primitives. The higher-level `DeRecProtocol` orchestrator's
`reject` method does this for you. A typed `DeRecException`
(`Code == DeRecCode.NonOkStatus`, plus `PeerStatus` / `PeerMemo`) is thrown
from `Process` when the peer rejected. Rejected responses do not carry a
meaningful `ChannelId` — the rekey only takes effect on `Ok` responses.

### `HashedKeys` flow (PrePair)

`HashedKeys` adds one plaintext round-trip before the regular `InlineKeys`
handshake. The scanner fetches the actual keys via `PrePair`, verifies them
against `contact.ContactBindingHash`, and then runs the normal pairing flow
on a synthesized contact with the keys filled in.

```csharp
using DeRec.Library;
using DeRec.Library.Primitives;

ulong channelId = 7;

// Initiator: HASHED_KEYS contact (no inline keys, only the binding hash).
// Transport URI MUST be ephemeral — PrePair envelopes are plaintext.
var contact = Pairing.Request.CreateContact(
    channelId,
    ContactMode.HashedKeys,
    new[] { new TransportProtocol("https://relay.example.com/ephemeral") });

// Scanner: fetch keys via PrePair.
var prePairReqEnv = Pairing.Request.ProducePrePair(
    new[] { new TransportProtocol("https://scanner.example.com/ephemeral") },
    contact.ContactMessage);
var prePairReq = Pairing.Request.ExtractPrePair(prePairReqEnv.Envelope);
var prePairRespEnv = Pairing.Response.ProducePrePair(
    channelId, prePairReq.RequestProtoBytes, contact.SecretKeyMaterial);
var prePairResp = Pairing.Response.ExtractPrePair(prePairRespEnv.Envelope);

// Scanner validates the published keys against contact.ContactBindingHash.
// Throws DeRecException with Category=Pairing, Code=PrePairHashMismatch on
// mismatch (returns the keys, echoed nonce and fingerprint commitment on match).
var validated = Pairing.Response.ProcessPrePair(
    contact.ContactMessage, prePairResp.ResponseProtoBytes);

// Synthesize a "filled-in" contact and run the regular pairing flow. The
// mode flip is required — `Pairing.Request.Produce` enforces `InlineKeys`
// and rejects a contact that still advertises `HashedKeys`. The fingerprint
// commitment travels with the keys: `Pairing.Response.Process` checks the
// nonce the creator reveals in its PairResponse against it.
var filledInContact = contact.ContactMessage with
{
    ContactMode = ContactMode.InlineKeys,
    MlkemEncapsulationKey = validated.MlkemEncapsulationKey,
    EciesPublicKey = validated.EciesPublicKey,
    ContactBindingHash = null,
    FingerprintCommitment = validated.FingerprintCommitment,
};
// ... continue with Pairing.Request.Produce / Extract /
// Pairing.Response.Produce / Process against `filledInContact` exactly as
// in the InlineKeys example.
```

After the PrePair exchange the application **must** swap the transport
endpoint to a long-term one via `UpdateChannelInfo`. The ephemeral endpoint
advertised in the `HashedKeys` contact is intended to be retired immediately
after pairing.

`UpdateChannelInfo` reaches helper channels only. A replica member that
changes its endpoint or `CommunicationInfo` publishes a new version first,
then updates its helpers; see [On a replica member](https://github.com/derecalliance/lib-derec/tree/main/library#on-a-replica-member).

Catch the security-relevant binding-hash mismatch with a typed code:

```csharp
try
{
    var validated = Pairing.Response.ProcessPrePair(
        contact.ContactMessage, prePairResp.ResponseProtoBytes);
}
catch (DeRecException e)
    when (e.Category == DeRecCategory.Pairing
       && e.Code == DeRecCode.PrePairHashMismatch)
{
    // The keys published by the peer do not match the commitment the
    // scanner originally accepted — surface to the user as a failed scan,
    // do NOT proceed to a regular PairRequest.
}
```

### `NoKeys` flow (PrePair + fingerprint)

`NoKeys` uses the same `PrePair` round-trip, but the contact creator
generates its keys only when the request arrives, and the scanner has no
commitment to check them against. A man-in-the-middle on the plaintext leg
leaves the two sides with different shared keys, so both sides compare a
fingerprint of the shared key out of band before trusting the channel.
The creator's `PrePair` response also carries a commitment to a nonce it
reveals only in its `PairResponse`, and the channel key depends on that
nonce, so whoever answers the scanner cannot search offline for keys that
make the two fingerprints agree. `Pairing.Response.Process` refuses a nonce
that does not open the commitment with `DeRecCode.FingerprintCommitmentMismatch`.

```csharp
using DeRec.Library;
using DeRec.Library.Primitives;

ulong channelId = 4;
ulong nonce = 424242; // short enough to dictate; required for NoKeys

// Initiator: a NO_KEYS contact carries no keys and no secret key material.
var contact = Pairing.Request.CreateContact(
    channelId,
    ContactMode.NoKeys,
    new[] { new TransportProtocol("https://relay.example.com/ephemeral") },
    nonce);

// Scanner: ask for keys.
var prePairReqEnv = Pairing.Request.ProducePrePair(
    new[] { new TransportProtocol("https://scanner.example.com/ephemeral") },
    contact.ContactMessage);

// Initiator: match the request's nonce against the contact it issued, then
// generate keys. The returned SecretKeyMaterial is the initiator's for the
// rest of the handshake.
var prePairReq = Pairing.Request.ExtractPrePair(prePairReqEnv.Envelope);
var prePairResp = Pairing.Response.ProducePrePairNoKeys(
    channelId, prePairReq.RequestProtoBytes);
byte[] initiatorKeyMaterial = prePairResp.SecretKeyMaterial;

// Scanner: accept the keys (nothing to verify them against).
var extracted = Pairing.Response.ExtractPrePair(prePairResp.Envelope);
var accepted = Pairing.Response.ProcessPrePairNoKeys(
    contact.ContactMessage, extracted.ResponseProtoBytes);

var filledInContact = contact.ContactMessage with
{
    ContactMode = ContactMode.InlineKeys,
    MlkemEncapsulationKey = accepted.MlkemEncapsulationKey,
    EciesPublicKey = accepted.EciesPublicKey,
    ContactBindingHash = null,
    FingerprintCommitment = accepted.FingerprintCommitment,
};
// ... continue with the regular pairing flow against `filledInContact`,
// using `initiatorKeyMaterial` on the initiator side.

// Both sides then derive the fingerprint from their shared key and compare
// the two strings out of band (read aloud, shown on screen).
string fingerprint = Pairing.Fingerprint(sharedKey);
```

With the orchestrator, a `NoKeys` channel stays `ChannelStatus.Pending` —
not a publish target, not a recovery source, inbound traffic ignored —
until `VerifyFingerprintAsync` succeeds on both sides. Rate-limit inbound
`PrePairRequest`s per channel and expire outstanding `NoKeys` contacts on a
short timer.

This flow is covered end to end, including the tampered-hash assertion — see
[End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage). The
higher-level `DeRecProtocol` orchestrator is also available — see
[Using `DeRecProtocol` (orchestrator)](#using-derecprotocol-orchestrator).

---

## Example: Share Distribution

```csharp
using DeRec.Library;
using DeRec.Library.Primitives;

ulong secretId = 42;
byte[] secretData = System.Text.Encoding.UTF8.GetBytes("super-secret");
// Every channel is listed with its weight — the number of subshares its
// committed share carries. An ordinary Helper carries weight 1.
var channels = new[]
{
    new Sharing.WeightedChannel(1UL, 1),
    new Sharing.WeightedChannel(2UL, 1),
    new Sharing.WeightedChannel(3UL, 1),
};
// threshold counts subshares, not channels: with every weight 1 this must
// satisfy 2 <= threshold <= channels.Length.
ulong threshold = 2;
uint version = 1;

var splitResult = Sharing.Request.Split(secretId, secretData, channels, threshold, version);

// Optionally hand a chosen channel more than one subshare — e.g. a device the
// owner trusts more than the others. Every weight must satisfy
// 1 <= weight < threshold.
var weighted = Sharing.Request.Split(secretId, secretData,
    new[]
    {
        new Sharing.WeightedChannel(1UL, 2),
        new Sharing.WeightedChannel(2UL, 1),
        new Sharing.WeightedChannel(3UL, 1),
    },
    threshold: 3, version);

// channel ID → committed share bytes
var shares = splitResult.DeserializeShares();

// Wrap each share into an encrypted delivery envelope.
foreach (var (channelId, committedShare) in shares)
{
    var envelope = Sharing.Request.Produce(
        channelId,
        version,
        secretId,
        committedShare,
        keepVersion: 0,
        description: string.Empty,
        sharedKey: sharedKeys[channelId],
        epoch: 0);

    // Send envelope.Envelope over your transport. The helper extracts and
    // produces an acknowledgement; the owner extracts and processes it.
}
```

Every channel `Produce` (sharing, verification, recovery, discovery, unpairing; request and response) takes `epoch` right after the shared key: the epoch of that key in the channel's key chain, stamped into the envelope's `sequence`. Pass `0` for a freshly paired channel.

To receive on a channel that may have rotated, read the sequence, hold or derive the key at that epoch, then extract:

```csharp
uint sequence = Envelope.ReadSequence(envelope);              // epoch of the key that encrypted it
byte[] key = ChannelKey.Derive(heldKey, heldEpoch, sequence); // skip when you already hold the key at sequence
var req = Verification.Request.Extract(envelope, key);
```

`ChannelKey.Derive` only moves forward and is bounded at 512 steps per call; a target below `epoch` or further than 512 above it throws a `DeRecException` with `DeRecCode.InvalidInput`. `Extract` always takes the bare 32-byte key.

Unpairing names the channel to unpair explicitly: `Unpairing.Request.Produce(channelId, memo, sharedKey, epoch, unpairChannelId, replyTo)` and `Unpairing.Response.Produce(channelId, sharedKey, epoch, unpairChannelId)`. Pass `channelId` for an ordinary unpair. For a linked unpair the request travels on `channelId` and names a channel linked to it; the responder answers with the request's `UnpairChannelId`. `Extract` exposes the named channel as `UnpairChannelId` on both the request and the response.

---

## Example: Verification Flow

```csharp
using DeRec.Library;
using DeRec.Library.Primitives;

ulong channelId = 1;
ulong secretId = 42;
uint version = 1;
// sharedKey: 32 bytes established during pairing.
// storedShare: byte[] of the inner StoreShareRequestMessage the helper persisted.

// Owner side: produce the verification request.
DeRecMessage requestEnvelope =
    Verification.Request.Produce(channelId, secretId, version, sharedKey, epoch: 0);

// Helper side: extract and produce the proof response.
var req = Verification.Request.Extract(requestEnvelope, sharedKey);
DeRecMessage responseEnvelope = Verification.Response.Produce(
    channelId,
    req.RequestProtoBytes,
    sharedKey,
    epoch: 0,
    shareContent: storedShare);

// Owner side: extract and verify the SHA-384 proof.
var resp = Verification.Response.Extract(responseEnvelope, sharedKey);
bool isValid = Verification.Response.Process(resp.ResponseProtoBytes, storedShare);
```

`Process` returns `true` only when the proof matches the given share content.
A peer-side non-OK status surfaces as a `DeRecException`.

---

## Example: Recovery Flow

```csharp
using DeRec.Library;
using DeRec.Library.Primitives;

ulong secretId = 42;
uint version = 1;

// Owner side: produce one GetShareRequest per paired helper channel.
DeRecMessage shareRequest = Recovery.Request.Produce(channelId, secretId, version, sharedKey, epoch: 0);

// Helper side: extract, then produce the response using the StoreShareRequest
// proto bytes the helper persisted at sharing time (see `extract_store_share_request`).
var helperReq = Recovery.Request.Extract(shareRequest, sharedKey);
DeRecMessage shareResponse = Recovery.Response.Produce(
    channelId,
    helperReq.RequestProtoBytes,
    storedShareProtoBytes,
    sharedKey,
    epoch: 0);

// Owner side: extract each response, then reconstruct the secret from a
// threshold-sized set.
var helperResp = Recovery.Response.Extract(shareResponse, sharedKey);
byte[] recovered = Recovery.Response.Recover(
    new[] { helperResp.ResponseProtoBytes, /* …more helpers… */ },
    secretId,
    version);
```

When driving the orchestrator instead of the primitives, a helper that
answers with a share that cannot be part of the secret is reported as a
`RecoveryShareCorruptedEvent` (`Reason` is a `CorruptionReason` constant:
`Malformed`, `InvalidProof` or `Forged` — its group reconstructs under one
key, but not to a secret, or a single share reconstructs alone, reported with
the recovery's decision); the share is set aside and never blocks the
recovery from the others. An honest helper never sends one, so treat it as a
sign of a damaged or compromised helper — for example, offer to unpair it. A
share that only disagrees with the others is never reported this way: it is a
dispute, not evidence against its helper.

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
  with `IChannelStore.LinkChannel`. Linking assumes a helper holds **at most one share per owner
  for a given `secretId` and version**, so each recovery channel is linked to the
  single old channel it replaces. On `GetShare` the helper answers with
  **one** share from the linked set: the first whose `secretId` matches the
  request, in the order `IShareStore.LoadMany` returns. The library imposes no order. If
  several channels holding shares for the same owner are linked to one
  recovery channel and every recovery channel is answered from the same
  share, the owner receives it more than once (it counts once) and can fall
  below the threshold. An application that runs such a helper keeps each
  recovery channel resolving to a distinct share: either links stay
  one-to-one, or its share store returns, for each requesting channel, the
  share intended for it first, in a deterministic order.

Each helper's answer to a recovery request surfaces as
`RecoveryShareReceivedEvent`, `RecoveryShareRefusedEvent` or
`RecoveryShareCorruptedEvent`. A recovery reconstructs nothing until every
helper it asked has answered, or `Timeouts.GetShareResponse`
(`timeouts.get_share_response_secs`) has passed since the requests went out —
each silent helper is then reported as `RecoverSecretFailedEvent` with
`Reason` `RecoverFailureReason.TimedOut` by the next `TickAsync`
(`RecoverFailureReason.NoSharedKey` and `RecoverFailureReason.DispatchFailed`
mean the request was never sent; `Error` carries the cause). It then decides
exactly once:

- `SecretRecoveredEvent { Secret }` — one secret reconstructs and every
  collected share is part of it;
- `RecoveryDisputedEvent { Version, Secret, SupportedBy, DisputedBy }` — one
  secret reconstructs, but other helpers hold valid shares of a different
  split that does not. Either side can be the owner's: colluding helpers can
  forge a complete split, and the honest ones may be too few to reconstruct
  theirs. Show the owner what `Secret` holds and who stands on each side, and
  pass it to `RestoreAsync` only once they confirm it;
- `RecoveryConflictEvent { Version, Candidates, DisputedBy }` — two or more
  different secrets reconstruct. Each `RecoveryCandidate` carries the
  `Secret` and `SupportedBy`. The library never picks: involve the owner, and
  pass the candidate they confirm to `RestoreAsync`;
- `RecoveryIncompleteEvent { SecretId, Version, SharesReceived }` — nothing
  reconstructs. The recovery is closed; start it again to retry.

A recovery sets no size limit on the shares it collects: this device's own
`MaxShareSize` is what it stores for others, not a bound on its own shares. A
share carries the whole encrypted secret, which grows with the owner's secrets
and with every helper's communication info, so a limit chosen at recovery time
could leave the secret unrecoverable. `RecoveryShareReceivedEvent.ShareSize`
reports each collected share's size in bytes. Show it, together with the
helpers' communication info the recovered `Secret` carries, and let the owner
decide before passing the secret to `RestoreAsync`. The application may edit a
helper's `CommunicationInfo` in the recovered secret before restoring it.

`SupportedBy` / `DisputedBy` name helpers as `RecoveryHelper(ChannelId,
CommunicationInfo)`, the `CommunicationInfo` being what the helper advertised
when it paired, so the app can tell the owner who is on each side.
That is the helper's own configured communication info, not the peer
communication info it passed when starting the pairing: a helper that
configures none is named by its channel alone.

The recovering device receives a `SecretRecoveredEvent` carrying the typed
`Secret`. Pass it
to `protocol.RestoreAsync(secret, version, newestVersion, keepRecoveryChannels)` — on the same `DeRecProtocol`
that ran recovery, since it is the one holding the recovery-mode channels — to
commit helper state, keep the recovery channels named in
`keepRecoveryChannels` in place of their helpers' old channels (see
[Retire the old channels](#retire-the-old-channels); pass an empty list to keep
none) and wipe the other recovery-mode channels. A helper with no endpoint in
the recovered roster gets no channel; `RestoreAsync` returns a
`PeerNotRestoredEvent` for it (`Reason` is `NotRestoredReason.NoTransports`)
and restores the rest. The recovered replica group is never restored: each
member is returned as a `PeerNotRestoredEvent` with `ReplicaId` set and
`Reason` `NotRestoredReason.ReplicaGroupDropped`, in roster order. `newestVersion` is
the newest version at least two helpers reported in Discovery (`version` itself when
that is newer): the recovered secrets are recorded at it, so the next
publish is `newestVersion + 1`, since a helper ignores a version older than
the newest it stores (`IgnoreReason.Superseded`). Errors throw
`DeRecException` with `Code` in
{`AlreadyRestored`, `RestoreConflict`, `Invariant`, `InvalidInput`,
store-category code}; `InvalidInput` means `newestVersion` is below
`version` or is `uint.MaxValue`, or a `KeepRecoveryChannel` names a roster id that is not a helper
in the roster, a recovery id that is not a paired channel to a helper outside
the roster, or an id another pair names.

**Choosing the versions.** A Discovery report is the helper's word, with no
share behind it. Recommend recovering the newest version a majority of helpers
hold, and let the owner choose. Take `newestVersion` from the newest version **at least
two** helpers reported, or the recovered version when that is newer: a version
only one helper reports may be a lie meant to push this device's version out of
reach, and leaving it out costs at most that helper ignoring the next publish.
Tell the owner about a helper whose version no other helper matches, as a
suspicion, not proof. Publish once right after restoring. A `newestVersion` of
`2^32 - 1` is refused with `DeRecCode.InvalidInput`, since nothing could be published after
it. A device that does reach it, which an honest device never does, fails
every `ProtectSecret` with `DeRecCode.VersionExhausted` (68); the way forward is a new vault, under a new
secret id. See
[Choose the versions to recover and restore](https://derec-alliance.gitbook.io/docs/getting-started/recommendations-for-applications#choose-the-versions-to-recover-and-restore)
and, for why the library bounds the version this way and no further,
[Versions set by another party](https://derec-alliance.gitbook.io/docs/concepts/trust-and-threat-model#versions-set-by-another-party).
On `RestoreConflict`, `DeRecException.ConflictingChannelIds`
(`IReadOnlyList<ulong>`, empty for every other code) lists the existing
channels that collide with ids in the recovered `Secret` — clear exactly
those and retry:

```csharp
try
{
    await protocol.RestoreAsync(recovered.Secret, version, newestVersion, keep);
}
catch (DeRecException e) when (e.Code == DeRecCode.RestoreConflict)
{
    foreach (ulong channelId in e.ConflictingChannelIds)
    {
        // remove the stale channel at `channelId` from your stores, then retry
    }
}
```

**Restore or join.** `SecretRecoveredEvent` writes nothing, so decide first.
Restore is for an owner that lost access to its other devices. When the user
still has one, do not restore: pair the new device with it as a replica —
pair, confirm the fingerprint, then run
`StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())`.

`RestoreAsync` never carries the recovered replica group forward, and the
restored device publishes as a lone owner. Tell the user which devices the
group had — `Secret.Replicas.Members` names each member with the
`CommunicationInfo` it advertised when it paired — and that any of them still
in reach joins this device again by pairing. No message is sent to the old
members; they lose access to the helpers once the old helper channels are
retired. See
[Restore or join](https://derec-alliance.gitbook.io/docs/concepts/replicas/restore-or-join).

### Retire the old channels

After recovering, the device holds two channels to every helper that served a
share: the old one in the recovered roster, whose key every lost device still
holds, and the recovery channel it paired on, whose key only this device
holds. Keep the recovery channel and retire the old one, so the lost devices
are cut off from the helpers:

1. **Map the channels.** Every version a helper reports in Discovery
   (`SecretsDiscoveredEvent`) carries `DiscoveredSecretVersion.ChannelId`, the
   channel its share is stored on. On a recovery channel that is the old
   roster channel it replaces. Use only an id that names a helper in the
   recovered roster.
2. **Restore keeping the recovery channels.** Pass one
   `KeepRecoveryChannel(RosterChannelId, RecoveryChannelId)` per helper.
   Restore does not write the old channel, keeps the recovery channel with the
   roster weight, and does not unpair it. A helper that served no share has no
   recovery channel: it is restored on its old channel, and the app may unpair
   it before publishing.
3. **Publish.** `StartAsync(FlowKind.ProtectSecret, …)` stores a fresh version
   on every kept channel. Key `Weights` by the kept recovery channel ids.
4. **Unpair the old channels.** Once a helper has confirmed the new version,
   `StartAsync(FlowKind.Unpair, new UnpairParams { ChannelId = recovery,
   LinkedChannelId = old })` asks it to drop the old channel. The request
   travels on the recovery channel; the helper refuses it
   (`UnpairRejectedEvent` with `StatusEnum.Fail`) while no share is stored
   there, and while the old channel is not linked to it. The flow's events
   name the old channel.

`UnpairedEvent { ChannelId, Acknowledged }` is reported on both sides once a
channel's state is dropped. `Acknowledged` is `true` when both sides agreed to
the unpair: the peer answered `Ok` on the initiator, or this device answered
`Ok` on the responder. It is `false` when no acknowledgement was asked for
(`UnpairAck.NotRequired`), when `Timeouts.UnpairAck` elapsed without an
answer, or when the peer refused the teardown of a recovery channel by
`RestoreAsync`, right after `UnpairRejectedEvent`.

```csharp
// recoveryChannel → the old roster channel its share is stored on.
var oldChannelOf = new Dictionary<ulong, ulong>();
foreach (var ev in discoveryEvents.OfType<SecretsDiscoveredEvent>())
{
    var held = ev.Secrets.Single(s => s.SecretId == secretId)
        .Versions.Single(v => v.Version == version);
    oldChannelOf[ev.ChannelId] = held.ChannelId;
}
var keep = oldChannelOf
    .Select(kv => new KeepRecoveryChannel(RosterChannelId: kv.Value, RecoveryChannelId: kv.Key))
    .ToList();
await protocol.RestoreAsync(recovered.Secret, version, newestVersion, keep);

// Pass the stored weights, keyed by the kept channel ids (see Weights below).
await protocol.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
{
    Secrets = recovered.Secret.Secrets.ToArray(),
    Weights = storedWeights,
});
// ... once each helper has confirmed the new version:
foreach (var (recovery, old) in oldChannelOf)
{
    await protocol.StartAsync(FlowKind.Unpair, new UnpairParams
    {
        ChannelId = recovery,
        LinkedChannelId = old,
    });
}
```

A lost device that is still running gets no answer from a helper afterwards:
the helper holds no key for the old channel, so it cannot reply, and the
device's rounds time out.

> **Secret format:** the `recovered` bytes above (and the recoverable secret
> data underlying `Secret`) are `[version byte] · payload` — v1's payload is
> **gzip (RFC 1952)** compressed **JSON**, with byte fields as **standard
> base64 with padding (RFC 4648 §4)** and `u64` fields as decimal strings.
> See the `derec-library` `protocol::types::secret` reference documentation
> for the full field schema.

---

## Using `DeRecProtocol` (orchestrator)

The `DeRec.Library.Orchestrator` namespace provides a stateful
`DeRecProtocol` class that mirrors the Rust orchestrator and the
`@derec-alliance/nodejs` / `@derec-alliance/web` packages. It owns the
storage / transport callbacks and drives every flow through a single
`StartAsync` / `ProcessAsync` / `AcceptAsync` / `RejectAsync` surface —
events surface as typed `DeRecEvent` subclasses.

`StartAsync` returns `IReadOnlyList<DeRecEvent>` describing the requests
that were dispatched — a single `PairingStartedEvent` for
`FlowKind.Pairing`, or one `*StartedEvent` per targeted channel for
fan-out flows (`ProtectSecret`, `VerifyShares`, `RecoverSecret`,
`Discovery`, `UpdateChannelInfo`). Per-target transport failures on
fan-out flows surface as `*FailedEvent { ChannelId, Error }` in the
same list — a single failing target does not short-circuit the round.
Programmer errors (invalid input, missing preconditions, role
mismatch) throw `DeRecException` before any target-level event is
emitted. Follow-up peer-response events (`PairingCompletedEvent`,
`ShareConfirmedEvent`, `SecretRecoveredEvent`, …) still surface from
`ProcessAsync`.

Every u64 identifier an event or recovered `Secret` carries (`ChannelId`,
`PairingChannelId`, `SecretId`, `TraceId`, the replica ids, `Synced` /
`Behind`, `HelperInfo.ChannelId`, `ReplicaInfo.ReplicaId`) is a `ulong`, the
same type the methods take, and `ReplicaInfo.Role` is a `ReplicaRole`.
`RejectAsync` takes the protobuf `StatusEnum` the peer receives:

```csharp
await helper.RejectAsync(action.Action,
    Org.Derecalliance.Derec.Protobuf.StatusEnum.SizeLimitExceeded, "over quota");
```

The answer arrives typed the same way: `Status` on `ShareRejectedEvent`, `ShareRefusedEvent`,
`ShareVerifyRejectedEvent`, `RecoveryShareRefusedEvent`, `UnpairRejectedEvent`, `PrePairRejectedEvent`,
`ChannelInfoUpdateRejectedEvent`, `ReplicaSyncRejectedEvent`, `ReplicaSecretRefusedEvent` and
`ReplicaSecretAckedEvent` is that `StatusEnum`:

```csharp
if (ev is ShareRejectedEvent { Status: Org.Derecalliance.Derec.Protobuf.StatusEnum.SizeLimitExceeded } rejected)
    Console.WriteLine($"helper {rejected.ChannelId} is over quota: {rejected.Memo}");
```

`ShareRejectedEvent.Reason` is a `ShareRejectReason` constant: `Refused` when
the helper answered with a non-OK status, in which case `Status` and `Memo`
are its answer, or `TimedOut` when it did not answer within
`Timeouts.SharingRound`, in which case `TickAsync` reports it and `Status` and
`Memo` carry no answer from it. `ReplicaSyncFailedEvent { ReplicaId, Version,
Reason, Error }` reports a member that received no sync: `Reason` is a
`ReplicaSyncFailureReason` constant, `DispatchFailed` when nothing could be
sent to it or `TimedOut` when it did not acknowledge within
`Timeouts.SharingRound`, and `Error` is the failure rendered for display.

```csharp
using DeRec.Library;
using DeRec.Library.Orchestrator;
using DeRec.Library.Primitives;

// Your store implementations; e2e-tests/dotnet/InMemoryStores.cs has
// in-memory ones to copy.
var channelStore = new InMemoryChannelStore();
var shareStore   = new InMemoryShareStore();
var secretStore  = new InMemorySecretStore();
var transport    = new RecordingTransport();

// WithStores sets all five stores in one call. Each With*Store setter is
// still available; the last call for a store wins.
using var owner = new DeRecProtocolBuilder(secretId)
    .WithStores(new DeRecStores(
        channelStore,
        shareStore,
        secretStore,
        new InMemoryUserSecretStore(),
        new InMemoryStateStore()))
    .WithTransport(transport)
    .WithOwnTransports(new[] { new TransportProtocol("https://owner.example.com") })
    .Build();

// Pair (mirror this on the peer side).
byte[] contact = await helper.CreateContactAsync(channelId, ContactMode.InlineKeys);
var startEvents = await owner.StartAsync(FlowKind.Pairing, new PairingParams
{
    Kind = Pairing.SenderKind.Owner,
    Contact = contact,
});
var started = startEvents.OfType<PairingStartedEvent>().First();
Console.WriteLine($"dispatched pair on channel {started.ChannelId}");
// Hand the queued PairRequest from `owner`'s transport to `helper.ProcessAsync`,
// then the PairResponse back to `owner.ProcessAsync`, accepting any
// `ActionRequiredEvent` each returns — or build with
// `WithAutoAccept(AutoAcceptPolicy.All())` to have the library do it.
// Both sides surface `PairingCompletedEvent` when done.

// Protect a secret. The secret id is the one the protocol was built with,
// and the round targets every paired helper and confirmed replica
// destination. Threshold (set via WithThreshold) counts subshares, not
// helpers: with no Weights every helper gets one subshare, so the threshold is
// the number of helpers needed, as before.
var protectEvents = await owner.StartAsync(FlowKind.ProtectSecret, new ProtectSecretParams
{
    Secrets = new[]
    {
        new UserSecret { Id = new byte[] { 1 }, Name = "secret", Data = secretBytes },
    },
    Description = "initial backup",
    // Optional: give a chosen helper's channel more than one subshare so it
    // alone can cover more of the threshold. The map is the full assignment:
    // a helper it does not name holds one subshare, so pass the stored
    // weights (below). Every value must satisfy 1 <= weight < threshold.
    // Weights = new Dictionary<ulong, uint> { [helperChannelId] = 2 },
});
// One ProtectSecretStartedEvent per targeted channel (helper + replica);
// its Weight is that channel's subshare count — the Weights entry, or 1 when
// the map does not name it. Any ProtectSecretFailedEvent { ChannelId, Version, Weight, Error }
// here means that specific target's request could not be dispatched — the
// rest are still in flight.
// Peer responses arrive via ProcessAsync as ShareStoredEvent /
// ShareConfirmedEvent per helper + SharingCompleteEvent once the round
// closes.
```

Weights are recorded. Each round writes the weight it gave every paired helper
to that helper's `HelperChannel.Weight` in your `IChannelStore` before anything
is sent, and the publishes the library starts on its own (after pairing, after
a fingerprint is confirmed) reuse those weights; a newly paired helper starts
at 1. The weights also travel in the recovered secret (`HelperInfo.Weight`), so
`RestoreAsync` and replica hydration write them back into the channel records
they create. When the builder's threshold applies (no threshold is stored),
lowering it to or below a stored weight makes the next publish fail with
`DeRecCode.InvalidWeight` (65) before anything is sent, until `StartAsync`
assigns valid weights.

The threshold is recorded too. A round splits at `ProtectSecretParams.Threshold` when
given, otherwise at the stored threshold (`UserSecrets.Threshold`), and only otherwise
at `WithThreshold`, which is therefore the starting threshold for a secret with
nothing stored. Every publish stores the threshold it used, the recovered
secret carries it (`Secret.Threshold`), and `RestoreAsync` and replica
hydration put it back, so the publishes the library starts on its own and
the follow-up after `RestoreAsync` keep it: leave `Threshold` unset there. To
change it, pass `Threshold` on `StartAsync(FlowKind.ProtectSecret, …)`. It must be at least 2,
above every weight, and no greater than a subshare cap; a round that fails
a check writes and sends nothing. Your `IUserSecretStore` must persist the
snapshot's threshold as given.

That failure surfaces where the library started the publish, and in each
case nothing is sent:

- `ProcessAsync` throws a `DeRecException` whose `Events` keep the message's
  events, `PairingCompletedEvent` included.
- `AcceptAsync` throws. The pairing has completed and its response was sent,
  but `PairingCompletedEvent` is not returned.
- `VerifyFingerprintAsync` throws. The promotion stands: calling it again
  succeeds and publishes nothing.

Call `StartAsync` with `ProtectSecretParams` and valid `Weights` to publish
to every helper.

The intended flow. Weights are the user's choice: before `StartAsync`, show
the user each paired helper's current weight, pre-filled from the stored
`HelperChannel.Weight` in your `IChannelStore`, and pass the user's final
choice as the whole `Weights` map. Reading the stored weights first is the
normal flow. Every other `StartAsync(FlowKind.ProtectSecret, ...)` the app
makes, such as a republish after editing the secrets or the follow-up after
`RestoreAsync`, must pass the stored weights unchanged: a helper left out
returns to 1, which silently undoes the user's choice. Only the publishes
the library starts on its own (after pairing, after a fingerprint is
confirmed) reuse the stored weights by themselves.

**Below the threshold.** When the paired helpers' total weight is below the
threshold, `StartAsync` skips the split: no helper receives anything, so no
`ProtectSecretStartedEvent` / `ProtectSecretFailedEvent` comes back for one.
A paired replica still gets its usual secret-only copy and events; with none
paired, `StartAsync` returns an empty list — this is not an error. The
version still advances and the secrets/description are saved as the latest
snapshot, so the next publish that reaches threshold (including one the
library starts on its own) shares it. Sum the weights you are about to
assign against the threshold beforehand, or count the returned helper
events afterward, to tell the two cases apart. This is more reachable with
weighted helpers than with the default of 1: two helpers at weight 2 against
a threshold of 3 (total weight 4) drop below it when a publish leaves both
out of the weights map, resetting each to weight 1 for a total of 2 —
exactly what a restore follow-up publish risks if it does not pass the
stored weights unchanged.

`WithMaxSubshares(max)` on the builder caps the total subshares one round
splits the secret into — the sum of every helper's weight. Unset means no cap.
Recovery time grows quadratically with that total (about 0.2 s at 200, 5.5 s
at 1,000 and 87 s at 4,000 subshares per attempt) while splitting stays cheap,
so this is the place to bound it. A round over the cap fails `StartAsync`
with a `DeRecException` whose `Code` is `DeRecCode.TooManySubshares` (66)
before anything is sent; publishes the library starts itself count the stored
weights and respect it too.
A cap below the threshold makes `Build()` throw (`InvalidInput`). The cap
applies at sharing only, never at recovery: a recovering device cannot know
the cap the shares were made under.

#### Verification outcomes

`StartAsync(FlowKind.VerifyShares, …)` challenges each targeted helper, and
every challenged channel ends with exactly one of:

- `ShareVerifiedEvent` — the helper proved it holds the exact share.
  `Subshares` is how many subshares that helper holds for `Version`, read from
  this device's stored share, so it is the weight of the round that published
  `Version`, not the helper's current weight; it is `null` when that share was
  stored before the count was recorded. `Threshold` is the threshold that version was split with, from the
  same stored share, not the current one; it is `null` when that share was
  stored before the threshold was recorded. To judge whether a version is
  recoverable, sum `Subshares` over its `ShareVerifiedEvent` events and compare the
  sum with their `Threshold`. If either is `null` on any of those events,
  the result is unknown: a `null` count is not `0` or `1`. The count lives on `Share.Subshares`, which the
  library sets on owner-side shares only (`null` on a helper's share and never
  backfilled): your `IShareStore` must persist it as given and return it
  unchanged. `Share.Threshold` follows the same rules, and must be
  persisted the same way.
- `ShareVerifyInvalidEvent { ChannelId, Version }` — the helper's proof does
  not match the share this device stored. It is an event; `ProcessAsync`
  does not throw.
- `ShareVerifyRejectedEvent { Status, Memo }` — the helper refused the
  challenge with a non-OK status.
- `VerifySharesFailedEvent { Reason, Error }` — no verdict could be reached
  on this device. `Reason` is a `VerifyFailureReason` constant:
  `NoSharedKey`, `NoProof` or `DispatchFailed`.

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
refused, or later dropped under a `keepVersion`, gets
`ShareVerifyRejectedEvent` (`UNKNOWN_SHARE_VERSION`) from that helper, where
the Source reports `NoProof`. The app may delete such rows from the
Destination's share store; verifying a version whose rows are gone then
gives `VerifySharesFailedEvent` with `VerifyFailureReason.NoProof`. Verify only versions whose round
completed (`SharingCompleteEvent`). Starting verification on a channel with
no proof sends nothing and returns `VerifySharesFailedEvent` with
`VerifyFailureReason.NoProof` at once.

A late response to an earlier challenge is ignored as `MessageIgnoredEvent`
with `IgnoreReason.StaleResponse`, and the current challenge stays open. A
response missing its `result` is still an error.

Matching responses to requests is the app's concern. The library applies a
response that changes stored state only against the flow that asked for it,
and reports the rest as they arrive without matching them:
`ShareConfirmedEvent` and `ShareRejectedEvent` (a sharing round counts only
the helpers it is waiting for), `SecretsDiscoveredEvent`,
`ChannelInfoUpdatedEvent`, `ChannelInfoUpdateRejectedEvent` and
`ErrorResponseReceivedEvent`. An app that acts on these should record what it
started and match each event against it, and decide which versions committed
from `SharingCompleteEvent` with `ThresholdMet` rather than by counting
`ShareConfirmedEvent`, since a helper can confirm twice or unasked. See
[Matching responses to requests is the application's
job](https://github.com/derecalliance/lib-derec/tree/main/library#matching-responses-to-requests-is-the-applications-job).

Every channel message carries one timestamp, its send time, in both the
envelope and the inner message. A message whose two timestamps differ, or
where either or both are absent, is ignored as `MessageIgnoredEvent` with
`IgnoreReason.TimestampMismatch`; this includes replies from 0.0.8 peers.

Within the inbound window `ProcessAsync` handles every copy of a message it is
given, including one of this device's own messages delivered back to it.
Detecting both is the application's job, and how it does so is its choice.
The envelope's encrypted `message` field cannot be changed without failing
decryption and differs for every message, so it identifies one; never key on
a hash of the raw envelope, since `sequence` and `traceId` are not
authenticated and a copy can arrive as different bytes. A copy can arrive for
as long as the inbound window lasts, measured from the later of its arrival
and its envelope timestamp, including after a restart, so whatever record the
app keeps has to cover that span and survive restarts. A helper ignores a `StoreShareRequest` for a
version older than the newest it stores on the channel, and not stored
itself, as `MessageIgnoredEvent` with `IgnoreReason.Superseded`, unanswered.
The envelope's protocol version is copied into the encrypted payload and
checked like the timestamp, so it cannot be changed undetected: a message whose
copy differs is ignored as `MessageIgnoredEvent` with
`IgnoreReason.ProtocolVersionMismatch`. A message from an earlier release
carries no copy, which reads as 0.0, its envelope's version.
`WithMinProtocolVersion(major, minor)` (default 0.0, every version) stops
accepting older releases: once every peer runs 0.1.0 or later, raise it to
0.1, and a message naming an older version is ignored as `MessageIgnoredEvent`
with `IgnoreReason.ProtocolVersionTooOld`: nothing is decrypted, stored or
answered.
Reject a contact update older than the last one you accepted on the channel,
using the `Timestamp` of the envelope that raised it; that needs auto-accept
off for `UpdateChannelInfo`.

Replay protection inside the window is the application's job by design, since
the application owns the transport; `sequence` is not a replay counter.
Every message is encrypted under a fresh nonce, so a sender that retries by
building the message again sends a new message, and each flow is safe to
receive twice. Choose `Timeouts.InboundMessage` to cover the longest a message can take
to arrive plus the clock difference between devices (default 300 seconds; a
store-and-forward relay with devices offline for long periods may need an
hour); a longer window is a longer replay exposure, so a duplicate record
must cover all of it. Key that record on the envelope's encrypted `message`
field, which `Envelope.EncryptedPayload` reads without the channel key: it is
the same for every copy of one message and different for every other, while
the raw envelope bytes are not, since `sequence` and `traceId` are not
authenticated. How to key on it, and for how long, is your choice. What each flow does with a message it already handled is in
[Replays and
reflections](https://github.com/derecalliance/lib-derec/tree/main/library#replays-and-reflections).

A pairing has a lifetime, `Timeouts.Pairing` (default 30 s). Both sides
enforce it and nothing is sent on expiry: `StartAsync(FlowKind.Pairing, …)`
refuses a contact older than it with `DeRecCode.PairingExpired`; the contact's
creator reports a request on such a contact, or a request older than the
lifetime, as `MessageIgnoredEvent` with `IgnoreReason.Expired` before any
`ActionRequiredEvent`, and `AcceptAsync` refuses a request that outlived it
with `DeRecCode.PairingExpired`. Pairing involves both parties, so treat an
expiry as a retry and ask the user to scan or share a fresh contact. Keep the
scanner's `ExpiredChannels` timeout at least `Pairing` plus the time a response
takes to arrive.

### Protocol version helpers

`ProtocolVersion.Current()`, `ProtocolVersion.MinSupported()` and `ProtocolVersion.DeprecatedBelow()` return this build's version, the oldest it accepts and the version below which it deprecates its peers; `protocol.EffectiveMinProtocolVersion()` returns the minimum this instance advertises (the higher of `MinSupported()` and `WithMinProtocolVersion`). `ProtocolVersion.Parse(text)` parses `"major.minor"` and throws `DeRecException` (`DeRecCode.InvalidInput`) otherwise; `ProtocolVersion` implements `IComparable<ProtocolVersion>`, and its `ToString()` writes `"major.minor"` (`1.0`), the text `Parse` reads back. `ReservedKeys` exposes the reserved `communication_info` key names (`MinProtocolVersion`, `ProtocolVersion`, `DeprecatedBelow`, `KeyRotation`, `ReplicaId`), each the full `derec.` key: every stored `HelperChannel` and `ReplicaMember` carries the peer's four advertised entries, while `PairingCompletedEvent.PeerCommunicationInfo` and a pairing `ActionRequiredEvent` carry only the peer's free-form entries; hide keys starting with `derec.` when showing a stored map. `PeerVersionChangedEvent { ChannelId, ReplicaId, From, To }` reports a peer whose stored version was raised, with `From` and `To` as `"major.minor"`. `DeRecCode.UnsupportedByPeer` (`19`, a linked unpair toward a peer below 1.0) and `DeRecCode.IncompatibleKeyRotation` (`50`) are the new error codes, and `StatusEnum.IncompatibleKeyRotation` (`16`) the new status. See the library README's [Compatibility with older versions](https://github.com/derecalliance/lib-derec/tree/main/library#compatibility-with-older-versions).

### Key rotation

With `WithKeyRotation(KeyRotation.Preferred)`, the owner advances each helper channel's key one epoch in every sharing round that reaches the threshold (a round below it advances none), and the replica group channel's key on every publish to replicas. Each step is K(e+1) = HMAC-SHA256(K(e), "derec channel key v1" || be32(e+1)). Rotation is off by default, and off keeps the channel on its current key. The envelope's `sequence` carries the epoch, and peers follow on their own, and a channel advances only when both ends rotate (`KeyRotation` in `DeRecProtocolConfig` is `Off`, `Preferred` or `Required`, and `"off"`, `"preferred"` or `"required"` in the config JSON; `Required` also refuses to pair with a peer that does not rotate, with `DeRecCode.IncompatibleKeyRotation`; a `KeyRotation` value outside the three is rejected with `DeRecCode.FfiBadProto`). A message under an epoch whose key the device cannot obtain is ignored as `MessageIgnoredEvent` with `IgnoreReason.KeyUnavailable`. A device keeps its newest key and the key of every secret version it still stores, so any kept version restores. The key ring is stored as a secret of kind `SecretKind.KeyRing` (`3`): persist its bytes as given, with any length, beside the kind-`0` shared key. Forward secrecy covers a compromised helper device, or a key alone, plus recorded traffic, and only for epochs older than the oldest key held; the owner and replica devices hold the plaintext secret and the keys of every version they store. No channel a peer before 1.0 holds is rotated: each peer advertises its stance at pairing, and a channel advances only when both ends, and every other replica group member, follow rotation.

### After a pairing

Two builder settings decide what the owner does when a helper pairing completes (for `ContactMode.NoKeys`, when its fingerprint is confirmed). `WithSharingAfterPairing(bool)` (default `true`) starts a sharing round on its own: the latest snapshot goes out as the next version to every paired helper, the new one included. Off, nothing is published, and the application calls `StartAsync(FlowKind.ProtectSecret, …)` when it decides. `WithDiscoveryAfterPairing(bool)` (default `false`) sends the new helper a Discovery request; its answer, `SecretsDiscoveredEvent`, confirms the channel, and a request that cannot be sent is reported as `DiscoveryFailedEvent` without failing the pairing. The two are independent: with both on, the sharing round does not wait for the answer. Both apply to helper pairings only; a replica pairing always publishes. In a config they are `SharingAfterPairing` / `DiscoveryAfterPairing` (`sharing_after_pairing` / `discovery_after_pairing` in JSON).

A pairing not yet confirmed through Discovery is not to be trusted. A late `AcceptAsync`, two starts on one contact, or a scanner that lost its state after sending its request can complete a pairing the user never meant. Sharing to it gives that peer a share of the secret and records it in the roster the secret carries, so every later recovery restores a channel to it. The safe pattern is to confirm, then share: build with `WithSharingAfterPairing(false)` and `WithDiscoveryAfterPairing(true)`, pair the helper, wait for `SecretsDiscoveredEvent` from it (from each new helper, when several were paired), then call `StartAsync(FlowKind.ProtectSecret, …)` with the stored weights. A helper that never answers is never shared to; unpair it, or pair again.

With sharing on, every completed pairing starts its own round and consumes its own version. An application that pairs several helpers in a row, at onboarding say, can turn sharing off, pair them all, and publish once: one round and one version instead of one per pairing.

The republish after an unpair is always on: removing a helper that held a share republishes to the helpers that remain, whatever `WithSharingAfterPairing` says. An unpaired helper may keep its share and its channel key; only a fresh split sent to the helpers that remain makes that share useless, and the publish is how the owner's replicas learn the helper was removed.

### Checking a peer's communication info

A peer's communication info is free-form: the protocol sets no limit on how
many entries it holds or how long they are, and what it holds is the peer's
word. An owner stores each helper's entries and puts them in every share it
sends, so a helper can make every share as large as its entries. An owner
should bound them with an `ICommunicationInfoValidator`, set with
`WithCommunicationInfoValidator` on the builder or
`SetCommunicationInfoValidator` on the protocol (`null` removes it). It is
optional: without one, every peer's entries are stored as received.

```csharp
sealed class NameOnly : ICommunicationInfoValidator
{
    public CommunicationInfoVerdict Validate(ReceivedCommunicationInfo received) =>
        !received.Entries.TryGetValue("name", out var name)
            ? CommunicationInfoVerdict.Keep(new Dictionary<string, string>())
            : name.Length > 64
                ? CommunicationInfoVerdict.Reject("name is too long")
                : CommunicationInfoVerdict.Keep(new Dictionary<string, string> { ["name"] = name });
}
```

`Validate` is called whenever a peer's communication info arrives, before it
is stored or offered to the application: a `PairRequest` for a contact this
device created (on arrival and again on accept), a `PairResponse` to a contact
this device scanned, and an `UpdateChannelInfo` that carries communication
info (on arrival and again on accept). `ReceivedCommunicationInfo` carries the
`ChannelId`, the `PeerKind`, the `Origin` (`CommunicationInfoOrigin`) and the
peer's `Entries`, without the reserved `derec.*` ones. Give the same answer for
the same input: the call on accept is what the stored record follows.

- `CommunicationInfoVerdict.Keep(entries)` keeps those entries — the ones
  received, fewer, or shortened ones. They are what the application is shown
  and what is stored; a `derec.*` key among them is dropped.
- `CommunicationInfoVerdict.Reject(reason)` refuses the peer. It is answered
  with status `REJECTED` and `reason` as memo, whatever
  `WithAutoRespondOnFailure` says, and the refusal is reported with
  `DeRecCode.CommunicationInfoRejected` (`communication_info_rejected`, 25): as
  a `PairingRefusedEvent` for a `PairRequest`, as the `DeRecException`
  `ProcessAsync` throws for a `PairResponse`, and as a `RequestFailedEvent`
  (or the exception `AcceptAsync` throws) for an `UpdateChannelInfo`, whose
  stored record is left as it was. The reason reaches the peer, so say what
  it can change and nothing it should not learn.

A validator that throws, or returns `null`, refuses the peer the same way.

### Store interfaces

`DeRecProtocolBuilder` requires five application-supplied stores, bundled in a
`DeRecStores` for `WithStores` or set one by one with the `With*Store`
setters, plus an `ITransport`:

- `IChannelStore` — channel records, keyed by `(secretId, channelId,
  replicaId)`. A `replicaId` of `0` addresses the helper channel; any other
  value addresses that member of the replica group. `SaveMany` saves every
  `ChannelRecord` in one call, each replacing the record at its own address
  the way `Save` does; write them in one statement or transaction when your
  backend can. `RemoveMany` removes every record its `(ChannelId, ReplicaId)`
  queries address in one call, each addressed the same way, and skips entries
  that name no record; delete them in one statement or transaction when your
  backend can.
- `ISecretStore` — pairing/session secret material. `SaveMany` saves every
  `(ChannelId, Value)` entry in one call, each replacing the value the way
  `Save`'s arguments address it; write them in one statement or transaction
  when your backend can. `RemoveMany` removes every secret its
  `(ChannelId, Kind)` entries name in one call, each addressed the way
  `Remove`'s arguments are, and skips entries with nothing stored.
- `IShareStore` — stored shares. `LoadMany` returns each share paired with
  the channel it is stored under. `SaveMany` saves every `(ChannelId, Share)`
  entry in one call, each stored and refused the way `Save` would store or
  refuse it under its channel; write them in one statement or transaction
  when your backend can. `RemoveVersionsMany` drops the versions each
  `(ChannelId, Versions)` entry names under its channel in one call, skipping
  versions not stored. On an owner, the library chooses the one older
  version helpers keep besides the version being shared; see below.
- `IUserSecretStore` — the latest user-facing secret snapshot per
  `secretId`.
- `IStateStore` — in-flight orchestrator state (pending
  verification/recovery/unpair/sharing rounds). `SaveMany` saves every
  `StateItem` in one call, each replacing the row with the same key the way
  `Save` does; write them in one statement or transaction when your backend
  can. `RemoveMany` removes every row its `StateKey`s name in one call and
  skips keys with no row.
- `ITransport` — outbound delivery. Try the endpoints in the peer's order,
  stop at the first success, and throw only when none worked.

#### Filtered listings

`ListHelpers` and `ListReplicas` take a filter — `ids`, `status`, `role` and
`exclude`, where every empty value means "do not restrict on this", so an
all-empty filter selects everything. `exclude` is applied last, overriding
`ids`.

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

App-side responsibilities (mirrors the other SDKs):

- Implement the five stores and `ITransport` (see
  [Store interfaces](#store-interfaces)) with persistent backends. The library ships none: the in-memory stores
  in `e2e-tests/dotnet/InMemoryStores.cs` are a starting point to copy.
- Run a reachable endpoint. Delivery is push-only: a reply produced by
  `ProcessAsync` goes out through `ITransport`, addressed to the peer, and
  is never returned to the caller. Recommended HTTP conventions (not
  protocol requirements) are `POST`, an `application/octet-stream` body,
  `202 Accepted`, and `200 OK` with the reply body when answering an
  unreachable peer on the same connection. Only that `200 OK`
  same-connection answer needs matching: pick the reply that echoes the
  request's trace id with `Envelope.ReadTraceId`. See
  [Transports](https://derec-alliance.gitbook.io/docs/protocol-specification/transports).
- On an owner, the library chooses the one older version helpers keep
  besides the version being shared: the newest older version whose sharing
  round met its threshold. A closed round keeps its `IStateStore` row with
  its outcome in `StateItem.ThresholdMet` for this, so store every field as
  given; see
  [the owner's keep version](https://github.com/derecalliance/lib-derec/tree/main/library#the-owners-keep-version).
- After pairing, link old↔new channel IDs on the helper side
  (`channelStore.LinkChannel(secretId, oldId, newId)`) so recovery can fan
  out on the new pair while still surfacing shares stored under the old one.
  Links are one-to-one; see [Helpers and shares](#helpers-and-shares).

### Configuration from a file or record

Applications usually load settings as a whole: general settings from the
environment or a config file, per-user settings from a user record.
`DeRecProtocolConfig` holds every data setting of the builder, each one
optional, and `WithConfig` applies it in one call:

```csharp
using System.Text.Json;
using DeRec.Library;
using DeRec.Library.Orchestrator;

var general = JsonSerializer.Deserialize<DeRecProtocolConfig>(generalJson, DeRecJsonOptions.Wire)!;
var perUser = JsonSerializer.Deserialize<DeRecProtocolConfig>(userRecordJson, DeRecJsonOptions.Wire)!;

using var protocol = new DeRecProtocolBuilder(secretId)
    .WithStores(stores)
    .WithTransport(transport)
    .WithConfig(general)  // 1. general settings
    .WithConfig(perUser)  // 2. per-user settings
    .WithThreshold(4)     // 3. individual setters
    .Build();
```

- **Only set properties are applied.** A `null` property leaves whatever the
  builder already holds.
- **Last write wins, per setting.** Nested values replace the builder's value
  as a whole, except `Timeouts`: each timeout is merged separately, so a
  per-user config that sets only `inbound_message_secs` keeps the
  `sharing_round_secs` the general config set.
- **Validation happens in `Build()`**, with the same rules as the setters. A
  `threshold` of `1` from a config file fails exactly as `WithThreshold(1)`
  does.
- **Stores, the transport and the secret id are not settings** and are not
  carried in the config.

The record reads and writes the canonical JSON shared by every SDK
(`library/tests/fixtures/protocol_config.json` holds a full example):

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
  "replica_id": "9007199254740993",
  "min_protocol_version": { "major": 0, "minor": 1 }
}
```

Keys are `snake_case` and every key is optional. `replica_id` and
`max_subshares` are decimal strings, so values above 2^53 survive. Timeouts
are whole seconds. `min_protocol_version` is `{ "major", "minor" }`, both
numbers. **An unknown key fails the read** with a `JsonException`
naming it, at every level, so a misspelled setting is never silently dropped.
Serializing a `DeRecProtocolConfig` writes the same shape, which is also what
`Build()` sends to the library.

### Refusing a share or a verification

A helper enforces share size itself: with a parameter range configured, a
share outside its own `MinShareSize`/`MaxShareSize` (inclusive; a max of `0` means
unbounded) is answered with `SIZE_LIMIT_EXCEEDED` before any
`ActionRequired` or auto-accept. Frequency limits on share updates and
verifications are the application's to enforce, from its share store.

On a helper channel, throw `ShareStoreRefusedException` from
`IShareStore.Save` (a genuinely new share version) or
`IShareStore.RecordVerification` (an accepted verification challenge) to
refuse it:

```csharp
public void RecordVerification(ulong secretId, ulong channelId, uint version)
{
    if (rateLimiter.TooSoon(channelId))
        throw new ShareStoreRefusedException(ShareStoreRefusal.TooFrequent);
}
```

The library answers the owner with the mapped status (`TooFrequent` →
`TOO_FREQUENT`, `SizeLimitExceeded` → `SIZE_LIMIT_EXCEEDED`, `Rejected` →
`REJECTED`), and the owner sees `ShareRejectedEvent` or
`ShareVerifyRejectedEvent` with that status. Any other exception is an
ordinary store failure, reported as a `RequestFailedEvent` (see
[Failed requests](#failed-requests)). Every `IShareStore` implements `RecordVerification`;
an app with no limit leaves it empty. See
[Helper-side admission control](https://github.com/derecalliance/lib-derec/tree/main/library#helper-side-admission-control).

### Failed requests

Every request that arrives on an authenticated channel gets exactly one
response, even when handling it fails. Such a failure does not make
`ProcessAsync` or `AcceptAsync` throw: it is reported as a
`RequestFailedEvent`, and the call's other events are kept.

- `ActionKind` is the type of the request that failed, one of the
  `PendingActionKind` constants (`PendingActionKind.Failed` when its body
  could not be decoded, or was a request type the channel cannot carry).
- `Responded` is `true` when the library already sent the response.
- `Status` (`StatusEnum`) is the status that was sent, or would have been.
  It is always present. `Memo` is the wire-safe memo sent with it, or that
  would have been, so `RejectAsync(Action, Status, Memo)` sends exactly the
  response the library would have sent.
- `ErrorCode` is the error's stable code name and `Message` a local
  description; neither goes on the wire.
- `Action`, when `Responded` is `false`, is the token that answers the
  request. Pass it to `RejectAsync`, which sends the one response;
  `AcceptAsync` refuses it. The library never expires it. It is `null` only
  when `RejectAsync` could never answer it: a request on a replica group
  channel that names no member and carries no `replyTo`, which has no reply
  target, or, with `WithAutoRespondOnFailure` off, a replica copy that hands
  this device the group key and fails before that key is stored.

Resolve each token once. The library is stateless, so rejecting the same
token twice, or rejecting an action already accepted, sends a second
response.

Hand the token back exactly as you received it. It is sealed to its channel,
so `AcceptAsync` and `RejectAsync` refuse one that was edited, rebuilt or
moved to another channel with a `DeRecException` whose `Code` is
`DeRecCode.InvalidInput`, and nothing is stored or sent. A token raised under a channel key the device no longer holds, because the channel has moved on and no stored version keeps that key, is too late to answer and is refused the same way. A token issued by
v0.0.10 does not decode (`DeRecCode.FfiBadProto`).

`WithAutoRespondOnFailure` decides who answers. With it on, the library sends
the response itself (a known failure keeps its specific status; anything else
is `FAIL` with a generic memo). With it off (the default), nothing is sent and
the event carries the token:

```csharp
foreach (var failed in events.OfType<RequestFailedEvent>())
{
    if (!failed.Responded && failed.Action is byte[] token)
        await protocol.RejectAsync(token, failed.Status, failed.Memo);
}
```

A peer that answers with an `ErrorResponseMessage` (for example
`FORMAT_ERROR` for a body it could not decode) is reported as an
`ErrorResponseReceivedEvent` with `Status` and `Memo`; it is never answered.

An inbound `PairRequest` refused under a protocol rule (a parameter range that
does not overlap this device's, `INCOMPATIBLE_PARAMETER_RANGE`, a replica id
already in the group, `REPLICA_ID_CONFLICT`, or a protocol major version this
device does not accept, `INCOMPATIBLE_PROTOCOL_VERSION`, or a key-rotation stance that
refuses this device's, `INCOMPATIBLE_KEY_ROTATION`) is answered with that
status in every mode and reported as a `PairingRefusedEvent` with `Status` and
`Memo`, the reason sent to the requester and written from its side; a
`PrePairRequest` from such a peer is refused the same way. `ErrorCode`
(`incompatible_parameter_range`, `replica_id_conflict`,
`incompatible_protocol_version` or `incompatible_key_rotation`) and `Message` carry
the local reason for logging or display, as on `RequestFailedEvent`; they are
never sent. `ProcessAsync` does not throw for it, and no channel is created.
The requester's `ProcessAsync` throws a `DeRecException` with code
`non_ok_status`, whose `PeerStatus` and `PeerMemo` hold the refusal.

End-to-end coverage: see [End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

---

## Replica flows

Replicas mirror an Owner's secret onto a second device so the same secrets
remain reachable after device loss. Pairings are **unidirectional** —
one side runs as `SenderKind.ReplicaSource` (owns the secret), the other
as `SenderKind.ReplicaDestination` (receives it). Both `DeRecProtocol`
instances must be constructed with a stable `replicaId`. Mint it once with
`DeRecProtocolBuilder.GenerateReplicaId()` (never `0`), persist it, and pass
the same value on every start:

```csharp
ulong replicaId = DeRecProtocolBuilder.GenerateReplicaId(); // persist this

using var source = new DeRecProtocolBuilder(secretId)
    .WithChannelStore(channelStore)
    .WithShareStore(shareStore)
    .WithSecretStore(secretStore)
    .WithUserSecretStore(new InMemoryUserSecretStore())
    .WithStateStore(new InMemoryStateStore())
    .WithTransport(transport)
    .WithOwnTransports(new[] { new TransportProtocol("https://source.example.com") })
    .WithReplicaId(replicaId)
    .Build();

// The Source issues the contact; the Destination pairs as ReplicaDestination.
byte[] contact = await source.CreateContactAsync(channelId, ContactMode.InlineKeys);
await destination.StartAsync(FlowKind.Pairing, new PairingParams
{
    Kind = Pairing.SenderKind.ReplicaDestination,
    Contact = contact,
});
```

After the handshake, channels start in `Pending` and are not eligible as
`ProtectSecret` targets until both sides confirm a deterministic
fingerprint derived from the shared key:

```csharp
string localFp = await source.GetFingerprintAsync(channelId);
string peerFp  = await destination.GetFingerprintAsync(channelId); // out of band

await source.VerifyFingerprintAsync(channelId, peerFp);
await destination.VerifyFingerprintAsync(channelId, localFp);
```

A mismatch throws `DeRecException` with `DeRecCode.FingerprintMismatch` — a
possible man-in-the-middle. The `Pending` pairing is revoked (its records,
channel key and pairing material are deleted), so the devices must pair again.

Confirming publishes nothing. Once the Source's application knows both
devices have confirmed, it calls `StartAsync(FlowKind.ProtectSecret, …)`,
and that round and every later one include the Destination alongside the
helpers. Helpers receive the usual VSS share via
`StoreShareRequest`; the Destination receives the full secret. The first
copy of a `SecretId` surfaces as `ReplicaSecretInstalledEvent`, later
versions as `ReplicaSecretReceivedEvent`; both carry the same fields and
are already written to the stores when they surface:

```csharp
var ev = events.OfType<ReplicaSecretInstalledEvent>().First();
// ev.Secret.Helpers            — every paired helper (ChannelId, Transports, SharedKey, CommunicationInfo)
// ev.Secret.Secrets[i].Data    — the actual UserSecret bytes
// ev.Secret.Replicas.Members   — every group member, writer included (ReplicaId, Transports, Role, CommunicationInfo)
// ev.Secret.Replicas.Members.Single(m => m.Role == ReplicaRole.Source) — the Source
// ev.FromReplicaId             — the member that sent this copy
// ev.Shares                    — { ChannelId, CommittedShare } pairs keyed by helper channel id
```

`ev.Secret` + `ev.Shares` give the Destination everything it needs to act
in the Source's place during recovery. This is covered end to end — see
[End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

---

## Error Handling

All primitive methods throw `DeRecException` on failure. The exception carries
the typed FFI error envelope:

```csharp
try
{
    Pairing.Response.Process(contactMessage, responseProtoBytes, secretKeyMaterial);
}
catch (DeRecException ex) when (ex.Code == DeRecCode.NonOkStatus)
{
    // Peer rejected the pairing; details are on the exception.
    Console.WriteLine($"peer status={ex.PeerStatus}  memo={ex.PeerMemo}");
}
catch (DeRecException ex) when (ex.Code == DeRecCode.VersionMismatch)
{
    Console.WriteLine($"version mismatch: expected={ex.Expected}  got={ex.Got}");
}
```

`DeRecCategory` identifies the protocol phase (`Pairing`, `Sharing`, …);
`DeRecCode` identifies the specific reason (`NonOkStatus`, `VersionMismatch`,
`Invariant`, `ProtobufDecode`, …). Both are global — the same value means the
same thing across categories.

`DeRecException.ChannelId` (`ulong?`) names the channel an error is about:
set for `ChannelAlreadyPaired`, `ContactInUse`, `CommunicationInfoRejected`, `FingerprintMismatch` and `RoleMismatch`, and
on a failed `ProcessAsync` (below).

### When `ProcessAsync` fails

`ProcessAsync` settles expired deadlines (sharing-round and unpair
timeouts) before it handles the message, and those are never reported
again. So a failed call still carries them: `DeRecException.Events` holds
every event produced before the failure, and `DeRecException.ChannelId`
(`ulong?`) names the channel the message came from (`null` when the bytes
were not a decodable envelope). Handle the events as you would a successful
call's, then the error:

```csharp
try
{
    Handle(await protocol.ProcessAsync(bytes));
}
catch (DeRecException e)
{
    Handle(e.Events);
    Report(e.ChannelId, e);
}
```

---

## Key Principles

- Protocol messages cross the boundary as opaque `byte[]` / `DeRecMessage`
- No protobuf types are exposed in .NET
- No cryptography is performed in .NET
- Rust is the single source of truth for protocol logic

---

## Security considerations

### Replica destinations inherit Source trust

`ReplicaSecretReceivedEvent.Secret` carries the full `Secret`,
which embeds every helper's `ChannelId` and `SharedKey` under
`HelperInfo`. Anyone holding the secret can therefore authenticate as the
Source toward every helper. This is intentional — it is what makes
Destination-driven recovery work — but it means a compromised
Destination can impersonate the Source against every helper paired at
the time the secret was sent. Pick Destinations with at least the trust
level of the Source device itself; do not treat them as opaque backups.

All replicas of one `SecretId` also share a single **group channel
key**: every replica channel's `SharedKey` entry in the secret store
holds the same 32 bytes, established at the first replica pair and
handed to every subsequent joiner via the
`ReplicaSecretPayload.SharedKey` field on its first sync round.
Compromise of any one Destination therefore exposes that single key;
the protocol does not provide per-pair forward secrecy across replicas.

### `ContactMode.HashedKeys` requires an ephemeral transport URI

`HashedKeys` ships only a SHA-384 binding hash in the contact and
serves the actual public keys through a plaintext PrePair round-trip on
the contact creator's own transport. Any party that can reach that URI
before the legitimate scanner gets the keys. Use `HashedKeys` only with
a transport endpoint that is freshly minted for the pairing and that
you can retire as soon as the PrePair leg completes.
`ContactMode.InlineKeys` has no such constraint.

The recommended pattern is: pair on the ephemeral URI, then — as soon
as the pairing completes on the contact creator side — call
`SetOwnTransports` with the permanent endpoint and start an
`UpdateChannelInfo` flow against the peer to announce the swap. Once
the peer acknowledges, retire the ephemeral URI. This keeps the
plaintext PrePair window tight while letting subsequent traffic ride
on the long-lived endpoint.

### Replica fingerprint verification is mandatory

Replica channels are created in `ChannelStatus.Pending` and remain
there until both sides call `VerifyFingerprintAsync` with the value the
peer derived from the shared key — confirmed out of band. The
orchestrator enforces this: `StartAsync(FlowKind.ProtectSecret, ...)`
throws a `DeRecException(Category = DeRecCategory.InvalidInput)` when a
target is still `Pending`. Treat verification as a required step in the
pairing UX — a scanner that auto-pairs without it accepts a
MITM-vulnerable replica.

Until a device confirms, it ignores everything the peer sends on that
channel: `ProcessAsync` changes no store, sends nothing back, and returns a
`MessageIgnoredEvent` whose `Reason` is `IgnoreReason.PendingVerification`,
with `ChannelId` and `TraceId`. This matters most for a replica destination.
Confirming publishes nothing on either device: the source's application calls
`StartAsync(FlowKind.ProtectSecret, …)` once it knows both devices have
confirmed. A copy that arrives before the destination's user has confirmed is
ignored, and confirming does not replay it: once the destination's
`VerifyFingerprintAsync` succeeds, call
`StartAsync(FlowKind.ReplicaDiscovery, new ReplicaDiscoveryParams())` to pull
the copy from the source.

Until a device confirms a member, that member is not part of the group as
far as the device is concerned. It is left out of every roster the device
publishes (each new version, catch-up answers and the vault itself), it is
not asked in a replica version check, and it cannot succeed a removed source.
Every recipient installs a roster's members as paired, so listing an
unconfirmed one would admit it on their behalf.

### Every helper sees the vault's compressed length

The vault (the user's secrets, every helper's channel key and
`CommunicationInfo`, and the replica group key) is compressed as one gzip stream
before it is encrypted and split. Encryption keeps the length, so every
helper learns the compressed length of every version. A helper also chooses
part of what is compressed: its own `CommunicationInfo`, which it changes with
`UpdateChannelInfo`. When that text repeats part of a secret elsewhere in
the vault, the vault compresses better, so over many versions a corrupted
helper could learn another helper's channel key, the group key or the
user's secrets a few characters at a time (the side channel behind CRIME
and BREACH). Each guess costs a new version, which only the owner creates,
after a contact change the owner's application has to accept. Keep `AutoAcceptPolicy.UpdateChannelInfo`
off, and treat a helper that keeps changing its contact details as suspect.

### Decoding a recovered vault has no memory limit

In recovery the vault is decrypted from shares that nothing authenticates,
so a forged recovery group can deliver any payload, including one built to
exhaust memory. The decoder parses the vault while it inflates it: a
payload that is not JSON is refused after its first bytes, and padding is
not buffered. A payload that is valid JSON still receives the memory its
largest value claims, and gzip lets a payload claim up to about 1030 times
its own size. The library sets no limit. When memory runs out, the process is killed by the operating system or aborts inside the native library, with no error and no event. To bound it, cap the size of the messages your transport accepts, as `process` already requires: a share arrives in one message, so a vault can claim at most about 1030 times that cap. A recovering owner's shares grow with its secrets and with every helper's communication info, so choose the cap with that in mind, and let the owner raise it when a recovery needs more.

### The `derec.*` namespace in `CommunicationInfo` is library-owned

`CommunicationInfo` is otherwise an opaque app-defined map, but every
key under the `derec.` prefix is reserved for the protocol. Today the
library owns `derec.replica_id`; future protocol additions will use the
same namespace. Application code must not write any `derec.*` entry —
the orchestrator silently overwrites or strips library-owned keys at
the protocol boundary, and app-set values are lost without warning.

---

## Documentation

- DeRec Alliance: https://derec.org
- Protocol specification: https://derec-alliance.gitbook.io/docs/protocol-specification/protocol-overview
- Rust SDK repository: https://github.com/derecalliance/lib-derec

---

## License

Licensed under the Apache License, Version 2.0.

See the `LICENSE` file for details.
