# DeRec Go SDK

Go bindings for `derec-library`, the Rust SDK implementing the DeRec protocol.

DeRec enables decentralized recovery of secrets by distributing encrypted shares across trusted helpers.

---

## Installation

```bash
go get github.com/derecalliance/lib-derec/packages/go
```

---

## Requirements

- Go 1.23+
- **No cgo.** The bridge to the Rust core is pure Go, via [`ebitengine/purego`](https://github.com/ebitengine/purego) — no C compiler is required to build or consume this module.
- Supported platforms: `darwin`/`linux` × `amd64`/`arm64`. The compiled Rust core is embedded per-platform in the module; there are no external native dependencies to install.

---

## Protocol schema

The module ships the DeRec `.proto` schema under `derecpb/schema/` so you can
generate code for any language without a `lib-derec` checkout:

- `derecpb/schema/proto/` — the 18 schema files, flat. Every import is a bare
  filename, so a single include root resolves the whole closure:
  `protoc --proto_path=derecpb/schema/proto derecpb/schema/proto/*.proto`
- `derecpb/schema/derec_descriptor.bin` — the same closure precompiled,
  well-known types included. Needs no include path at all. Compiled with
  `--include_source_info`, so code generated from it keeps the protocol's doc
  comments instead of emitting bare type declarations.

Both are also reachable in-process, without touching the filesystem:

```go
import "github.com/derecalliance/lib-derec/packages/go/derecpb/schema"

_ = schema.FileDescriptorSet // []byte
_ = schema.Proto             // embed.FS rooted at "proto"
```

The schema is versioned with the module: `vX.Y.Z` carries exactly the schema
`vX.Y.Z` was built from.

---

## Design Overview

The Go SDK is a **thin binding layer** over the Rust implementation. All core logic is executed in Rust:

- Protobuf serialization / deserialization
- Cryptography (pairing, encryption, verification)
- DeRecMessage envelope construction
- Protocol validation

The Go API operates on `[]byte` wire messages plus a small set of typed Go structs (proto-decoded results, store domain types, events) — no protocol logic lives in Go. Errors surface as `*derec.Error`, carrying a `Category` and `Code` from the [`derec`](derec/error.go) package.

---

## Quick Example

```go
package main

import (
	"fmt"

	"github.com/derecalliance/lib-derec/packages/go/primitives/verification"
)

func main() {
	var (
		channelID uint64 = 1
		secretID  uint64 = 42
		version   uint32 = 1
		sharedKey        = make([]byte, 32) // established during pairing
	)

	envelope, err := verification.Request.Produce(channelID, secretID, version, sharedKey, 0, nil)
	if err != nil {
		panic(err)
	}
	// envelope carries the encoded DeRecMessage, ready to send over transport.

	req, err := verification.Request.Extract(envelope, sharedKey)
	if err != nil {
		panic(err)
	}
	fmt.Printf("challenge for channel %d\n", req.ChannelID)
}
```

---

## Pairing Flow

The `ContactMessage` is exchanged out-of-band (QR codes, existing messaging channels, etc.). The `pairing.ContactMode` values select how the public encryption material is delivered:

| Mode | What the contact carries | Use when |
|---|---|---|
| `ContactModeInlineKeys` (default) | Full ML-KEM encapsulation key + ECIES public key + fingerprint commitment | Out-of-band channel can carry the keys (NFC, messaging). |
| `ContactModeHashedKeys` | Only a SHA-384 commitment to the keys | Channel is size-constrained (QR codes). Scanner fetches the actual keys via a plaintext `PrePair` round-trip and verifies them against the hash. |
| `ContactModeNoKeys` | No key material and no hash | The contact must be small enough for a person to read out or type. The creator generates keys when a `PrePair` request arrives (`Response.ProducePrePairNoKeys` / `Response.ProcessPrePairNoKeys`). Nothing binds those keys to the contact, so the pairing must be confirmed by comparing fingerprints out of band before use — the orchestrator keeps the channel `Pending` until `VerifyFingerprint` succeeds. |

`pairing.Request.EncodeContact` turns a typed `pairing.ContactMessage` into the bytes that travel out of band, and `pairing.Request.DecodeContact` turns them back. Both refuse a contact whose fields do not match its mode.

In every mode the contact creator commits to a random 32-byte fingerprint nonce before it sees the scanner's keys: the 32-byte `FingerprintCommitment` travels with its keys (in the contact for `InlineKeys`, in the `PrePair` response otherwise) and the pairing response reveals the nonce. `pairing.Response.Process` refuses a response whose nonce does not open the commitment with `derec.CodeFingerprintCommitmentMismatch` — the response or the keys did not come from the party that made the commitment, a possible man-in-the-middle. A response without the nonce, or a `PrePair` response without the commitment, is refused with `derec.CodeInvalidPairResponseMessage`. A `ContactModeHashedKeys` contact also carries the creator's commitment, in `PrePairFingerprintCommitment`, because the binding hash does not cover it and the `PrePair` leg is plaintext: `pairing.Response.ProcessPrePair` refuses a `PrePair` response carrying any other commitment with `derec.CodePrepairHashMismatch`. A contact rebuilt from its parts must carry that field, or the check is skipped.

After the handshake completes, **every mode** rekeys the channel id: the responder derives a new id from the shared key, includes it in the encrypted pairing response, and both sides switch their local state to it. The new id never appears in plaintext on the wire.

### `InlineKeys` flow

```go
package main

import (
	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/primitives/pairing"
	"google.golang.org/protobuf/proto"
)

func transportBytes(uri string) []byte {
	wire, _ := proto.Marshal(&derecpb.TransportProtocol{
		Uri:      uri,
		Protocol: derecpb.Protocol_HTTPS,
	})
	return wire
}

func main() {
	const channelID = uint64(1)

	// Step 1: Initiator creates the out-of-band ContactMessage.
	aliceTransport := transportBytes("https://owner.example.com")
	created, err := pairing.Request.CreateContact(channelID, pairing.ContactModeInlineKeys, aliceTransport, nil)
	must(err)

	// Step 2: Responder produces a pairing request from the contact.
	bobTransport := transportBytes("https://helper.example.com")
	producedReq, err := pairing.Request.Produce(pairing.SenderKindHelper, bobTransport, created.ContactWireBytes, nil, nil)
	must(err)

	// Step 3: Initiator extracts the request and produces the response.
	extractedReq, err := pairing.Request.Extract(producedReq.Envelope, created.SecretKeyMaterial, nil)
	must(err)
	producedResp, err := pairing.Response.Produce(channelID, extractedReq.RequestProto, created.SecretKeyMaterial, nil, nil, false)
	must(err)

	// Step 4: Responder extracts and processes the response.
	extractedResp, err := pairing.Response.Extract(producedResp.Envelope, producedReq.SecretKeyMaterial)
	must(err)
	processed, err := pairing.Response.Process(producedReq.InitiatorContactMessage, extractedResp.ResponseProto, producedReq.SecretKeyMaterial, nil)
	must(err)

	// The nil arguments to Request.Extract, Response.Produce and
	// Response.Process are the serialized ParameterRange this side accepts.
	// Each of them refuses a peer range that does not overlap it with
	// derec.CodeIncompatibleParameterRange.
	//
	// Both sides hold the same shared key and rekeyed channel id.
	// producedResp.SharedKey   == processed.SharedKey
	// producedResp.ChannelID   == processed.ChannelID  !=  channelID
	//
	// Rename local channel state from `channelID` to the rekeyed id
	// before sending any further traffic.
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
```

`pairing.Response.Produce` and `pairing.Response.Process` derive the handshake key by combining the ML-KEM and ECDH shared secrets with a combiner that binds the ciphertexts. Peers that speak a protocol version before 1.0 know only the XOR combiner, which does not bind them: pair with such a peer through the deprecated `pairing.Response.ProduceLegacy` / `pairing.Response.ProcessLegacy`, which take the same arguments and return the same results. Both sides must use the same combiner; a legacy response finished with `Process` (or the reverse) is refused with `derec.CodeProtocolViolation`. The legacy twins are removed once those versions are no longer supported. `protocol.DeRecProtocol` picks the combiner itself.

To reject a pairing request, build a `PairResponseMessage` with a non-OK status encrypted against the peer's ECIES public key — the higher-level `protocol.DeRecProtocol`'s `Reject` method does this for you. A peer's non-OK response surfaces from `pairing.Response.Process` as a `*derec.Error` with `Code == derec.CodeNonOKStatus`, carrying `PeerStatus` / `PeerMemo`.

### `HashedKeys` flow (PrePair)

`ContactModeHashedKeys` adds one plaintext round-trip before the regular `InlineKeys` handshake: `pairing.Request.ProducePrePair` / `ExtractPrePair` and `pairing.Response.ProducePrePair` / `ExtractPrePair` / `ProcessPrePair`. The scanner fetches the real keys via `PrePair`, and `Response.ProcessPrePair` verifies them against the contact's binding hash before the caller synthesizes an `InlineKeys`-shaped contact and runs the normal handshake against it.

```go
validated, err := pairing.Response.ProcessPrePair(created.ContactWireBytes, extractedPrePairResp.ResponseProto)
if err != nil {
	var derecErr *derec.Error
	if errors.As(err, &derecErr) && derecErr.Code == derec.CodePrepairHashMismatch {
		// The keys published by the peer do not match the commitment the
		// scanner originally accepted. Do NOT proceed to a regular pairing
		// request — surface this to the user as a failed scan.
	}
	return err
}

// Synthesize the InlineKeys-shaped contact the pairing request is built from.
// FingerprintCommitment MUST be copied alongside the two keys, or the pairing
// response cannot be processed.
contact, err := pairing.Request.DecodeContact(created.ContactWireBytes)
if err != nil {
	return err
}
contact.ContactMode = pairing.ContactModeInlineKeys
contact.MlkemEncapsulationKey = validated.MlkemEncapsulationKey
contact.EciesPublicKey = validated.EciesPublicKey
contact.FingerprintCommitment = validated.FingerprintCommitment
contact.ContactBindingHash = nil
filledIn, err := pairing.Request.EncodeContact(contact)
if err != nil {
	return err
}
// filledIn feeds pairing.Request.Produce exactly like an InlineKeys contact.
```

`ContactModeNoKeys` fills the contact in the same way from `pairing.Response.ProcessPrePairNoKeys`.

The transport URI used for the `PrePair` leg **must** be ephemeral — `PrePair` envelopes are plaintext. Swap to a long-term endpoint via an `UpdateChannelInfo` flow once pairing completes. The repository's end-to-end tests carry a complete, compiling handshake — see [End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

---

## Share Distribution (Sharing)

```go
import "github.com/derecalliance/lib-derec/packages/go/primitives/sharing"

secretID := uint64(42)
secretData := []byte("super-secret")
// Every channel is listed with its weight — the number of subshares its
// committed share carries. An ordinary helper carries weight 1.
channels := []sharing.WeightedChannel{
	{ChannelID: 1, Weight: 1},
	{ChannelID: 2, Weight: 1},
	{ChannelID: 3, Weight: 1},
}
const threshold = 2 // the number of subshares that reconstruct the secret
const version = uint32(1)

shares, err := sharing.Request.Split(secretID, secretData, channels, threshold, version)
// shares: map[uint64][]byte — channel id -> one CommittedDeRecShare per helper.
```

`threshold` counts **subshares**, not helpers: with every weight 1, threshold is also the number of helpers needed to recover. Giving a channel a weight greater than 1 gives it that many subshares instead — a device the owner trusts more than the others. A channel's weight must fall within `1..threshold`; Split returns a `*derec.Error` with `Code == derec.CodeInvalidWeight` otherwise.

```go
// channel 1 holds 2 of the threshold's subshares
weighted := []sharing.WeightedChannel{
	{ChannelID: 1, Weight: 2},
	{ChannelID: 2, Weight: 1},
	{ChannelID: 3, Weight: 1},
}
shares, err := sharing.Request.Split(secretID, secretData, weighted, threshold, version)

for channelID, committedShare := range shares {
	envelope, err := sharing.Request.Produce(channelID, version, secretID, committedShare, nil, "", sharedKeys[channelID], 0, nil)
	// send envelope over your transport
}
```

Every channel `Produce` (sharing, verification, recovery, discovery, unpairing; request and response) takes `epoch uint32` right after the shared key: the epoch of that key in the channel's key chain, stamped into the envelope's `sequence`. Pass `0` for a freshly paired channel.

To receive on a channel that may have rotated, read the sequence, hold or derive the key at that epoch, then extract:

```go
seq, err := envelope.ReadSequence(wire)                 // epoch of the key that encrypted it
key, err := channelkey.Derive(heldKey, heldEpoch, seq)  // skip when you already hold the key at seq
req, err := verification.Request.Extract(wire, key)
```

`channelkey.Derive` only moves forward and is bounded at 512 steps per call; a target below `epoch` or further than 512 above it fails with `derec.CodeInvalidInput`. `Extract` always takes the bare 32-byte key.

Every request `Produce` (sharing, verification, recovery, discovery, unpairing) takes `replyTo []Endpoint`, its last argument except for unpairing: the endpoints, in preference order, the peer should answer on. `nil` means answer on the endpoints recorded for the channel.

Unpairing names the channel to unpair explicitly: `unpairing.Request.Produce(channelID, memo, sharedKey, epoch, replyTo, unpairChannelID)` and `unpairing.Response.Produce(channelID, sharedKey, epoch, unpairChannelID)`. Pass `channelID` for an ordinary unpair. For a linked unpair the request travels on `channelID` and names a channel linked to it; the responder answers with the request's `UnpairChannelID`. `Extract` exposes the named channel as `UnpairChannelID` on both the request and the response.

The helper side extracts with `sharing.Request.Extract`, persists the request, and answers with `sharing.Response.Produce` (returning the `CommittedShare`, `SecretID`, and `Version` it stored). The owner confirms with `sharing.Response.Extract` + `sharing.Response.Process`.

---

## Verification Flow

```go
import "github.com/derecalliance/lib-derec/packages/go/primitives/verification"

// Owner side: produce the challenge.
requestEnvelope, err := verification.Request.Produce(channelID, secretID, version, sharedKey, 0, nil)

// Helper side: decrypt and answer with proof of possession.
req, err := verification.Request.Extract(requestEnvelope, sharedKey)
responseEnvelope, err := verification.Response.Produce(channelID, req.RequestProto, sharedKey, 0, storedShareContent)

// Owner side: decrypt and verify the proof.
resp, err := verification.Response.Extract(responseEnvelope, sharedKey)
valid, err := verification.Response.Process(req.RequestProto, resp.ResponseProto, storedShareContent)
```

---

## Recovery Flow

```go
import "github.com/derecalliance/lib-derec/packages/go/primitives/recovery"

// Owner side: request the stored share from each paired helper.
requestEnvelope, err := recovery.Request.Produce(channelID, secretID, version, sharedKey, 0, nil)

// Helper side: answer using the StoreShareRequest proto it persisted at sharing time.
req, err := recovery.Request.Extract(requestEnvelope, sharedKey)
responseEnvelope, err := recovery.Response.Produce(channelID, req.RequestProto, storedShareProto, sharedKey, 0)

// Owner side: collect at least `threshold` responses and reconstruct.
recovered, err := recovery.Response.Recover([]recovery.ShareResponse{
	{Response: responseEnvelope, SharedKey: sharedKey},
	// …additional helper responses…
}, secretID, version)
// recovered is the reconstructed secret's raw bytes.
```

`Recover` requires every response to agree on the same Merkle root and ciphertext; an inconsistent or below-threshold set is reported as a `*derec.Error`, not a corrupted result.

> **Secret format:** `recovered` is `[version byte] · payload` — v1's payload
> is **gzip (RFC 1952)** compressed **JSON**, with byte fields as **standard
> base64 with padding (RFC 4648 §4)** and `u64` fields as decimal strings.
> See the `derec-library` `protocol::types::secret` reference documentation
> for the full field schema.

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
  with `ChannelStore.LinkChannel`. Linking assumes a helper holds **at most one share per owner
  for a given `secretID` and version**, so each recovery channel is linked to the
  single old channel it replaces. On `GetShare` the helper answers with
  **one** share from the linked set: the first whose `secretID` matches the
  request, in the order `ShareStore.LoadMany` returns. The library imposes no order. If
  several channels holding shares for the same owner are linked to one
  recovery channel and every recovery channel is answered from the same
  share, the owner receives it more than once (it counts once) and can fall
  below the threshold. An application that runs such a helper keeps each
  recovery channel resolving to a distinct share: either links stay
  one-to-one, or its share store returns, for each requesting channel, the
  share intended for it first, in a deterministic order.

---

## Discovery Flow

```go
import "github.com/derecalliance/lib-derec/packages/go/primitives/discovery"

// Owner side: ask a helper which secret ids/versions it holds.
requestEnvelope, err := discovery.Request.Produce(channelID, sharedKey, 0, nil)

// Helper side: decrypt and advertise its stored versions.
_, err = discovery.Request.Extract(requestEnvelope, sharedKey)
responseEnvelope, err := discovery.Response.Produce(channelID, []discovery.SecretVersionEntry{
	{SecretID: 0xABCD, Versions: []discovery.VersionEntry{
		// ChannelID: the channel this version's share is stored on.
		{Version: 1, Description: "wallet seed", ChannelID: channelID},
	}},
}, sharedKey, 0)

// Owner side: decrypt and read the advertised list.
resp, err := discovery.Response.Extract(responseEnvelope, sharedKey)
secretList, err := discovery.Response.Process(resp.ResponseProto)
```

---

## The `protocol.DeRecProtocol` Orchestrator

For applications that don't want to drive the primitive produce/extract/process surface by hand, `protocol.DeRecProtocol` is a stateful orchestrator that owns storage/transport callbacks and drives every flow through `Start` / `Process` / `Accept` / `Reject`. It mirrors the Rust orchestrator and the other DeRec SDKs.

### Store interfaces

`protocol.New` takes six application-supplied interfaces backing all persistence and transport — the five stores bundled in a `protocol.Stores`, plus the transport:

- `protocol.ChannelStore` — channel records, keyed by `(secretID, channelID, replicaID)`. A `replicaID` of `0` addresses the helper channel; any other value addresses that member of the replica group. `SaveMany` saves every `protocol.ChannelRecord` in one call, each replacing the record at its own address the way `Save` does; write them in one statement or transaction when your backend can. `RemoveMany` removes every record its `[]protocol.ChannelQuery` addresses in one call, each addressed the same way, and skips entries that name no record; delete them in one statement or transaction when your backend can
- `protocol.SecretStore` — pairing/session secret material. `SaveMany` saves every `protocol.SecretValueEntry` in one call, each replacing the value the way `Save`'s arguments address it; write them in one statement or transaction when your backend can. `RemoveMany` removes every secret its `[]protocol.SecretEntry` names in one call, each addressed the way `Remove`'s arguments are, and skips entries with nothing stored
- `protocol.ShareStore` — stored shares. `LoadMany` returns `[]protocol.ShareEntry`, each share paired with the channel it is stored under. `SaveMany` saves every `protocol.ShareEntry` in one call, each stored and refused the way `Save` would store or refuse it under its channel; write them in one statement or transaction when your backend can. `RemoveVersionsMany` drops the versions each `[]protocol.ShareVersionsEntry` names under its channel in one call, skipping versions not stored. On an owner, the library chooses the one older version helpers keep besides the version being shared: the newest older version whose sharing round met its threshold; see [the owner's keep version](https://github.com/derecalliance/lib-derec/tree/main/library#the-owners-keep-version).
- `protocol.UserSecretStore` — the latest user-facing secret snapshot per `secretID`
- `protocol.StateStore` — in-flight orchestrator state (pending verification/recovery/unpair/sharing rounds). `SaveMany` saves every `protocol.StateItem` in one call, each replacing the row with the same key the way `Save` does; write them in one statement or transaction when your backend can. `RemoveMany` removes every row its `[]protocol.StateKey` names in one call and skips keys with no row. A closed sharing round keeps its row with its outcome in `ThresholdMet`, which the library reads to choose later rounds' kept version; store every field as given
- `protocol.Transport` — outbound delivery (`Send(endpoints []protocol.Endpoint, message []byte) error`). Try the endpoints in the peer's order, stop at the first success, and return an error only when none worked

Delivery is push-only: a reply produced by `Process` is handed to `Transport.Send`, addressed to the peer's endpoint, and is never returned by `Process`, so every participant needs a reachable endpoint. Recommended HTTP conventions (not protocol requirements) are `POST`, an `application/octet-stream` body, `202 Accepted`, and `200 OK` with the reply body when answering an unreachable peer on the same connection. Only that `200 OK` same-connection answer needs matching: pick the reply that echoes the request's trace id with `envelope.ReadTraceID`. See [Transports](https://derec-alliance.gitbook.io/docs/protocol-specification/transports).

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

#### Refusing a share or a verification

A helper enforces share size itself: with a parameter range configured, a
share outside its own `MinShareSize`/`MaxShareSize` (inclusive; a max of `0` means
unbounded) is answered with `SIZE_LIMIT_EXCEEDED` before any
`ActionRequired` or auto-accept. Frequency limits on share updates and
verifications are the application's to enforce, from its share store.

On a helper channel, return a `*protocol.ShareStoreRefusedError` from
`ShareStore.Save` (a genuinely new share version) or
`ShareStore.RecordVerification` (an accepted verification challenge) to
refuse it:

```go
func (s *store) RecordVerification(secretID, channelID uint64, version uint32) error {
	if s.limiter.TooSoon(channelID) {
		return &protocol.ShareStoreRefusedError{Refusal: protocol.RefusalTooFrequent}
	}
	return nil
}
```

The library answers the owner with the mapped status (`RefusalTooFrequent` →
`TOO_FREQUENT`, `RefusalSizeLimitExceeded` → `SIZE_LIMIT_EXCEEDED`,
`RefusalRejected` → `REJECTED`), and the owner sees a `ShareRejected` or
`ShareVerifyRejected` event with that `Status`. Any other error is an
ordinary store failure, reported as an `EventTypeRequestFailed` event (see
[Failed requests](#failed-requests)). Every `ShareStore` implements `RecordVerification`;
an app with no limit returns `nil`. See
[Helper-side admission control](https://github.com/derecalliance/lib-derec/tree/main/library#helper-side-admission-control).

#### Checking a peer's communication info

A peer's communication info is free-form: the protocol sets no limit on how many entries it holds or how long they are, and what it holds is the peer's word. An owner stores each helper's entries and puts them in every share it sends, so a single helper can make every share as large as its entries (a 100 kB "name" makes every share over 100 kB). An owner should therefore bound what it accepts. The library does not choose a limit, since what a reasonable contact detail is depends on the application; it lets the application install a `protocol.CommunicationInfoValidator`:

```go
type nameOnly struct{}

// Validate keeps the peer's name alone and refuses a name over 64 bytes.
func (nameOnly) Validate(received protocol.ReceivedCommunicationInfo) (map[string]string, error) {
	name, ok := received.Entries["name"]
	if !ok {
		return map[string]string{}, nil
	}
	if len(name) > 64 {
		return nil, &protocol.CommunicationInfoRejected{Reason: "name is too long"}
	}
	return map[string]string{"name": name}, nil
}

err := p.SetCommunicationInfoValidator(nameOnly{}) // nil removes it
```

It is optional; without one, every peer's entries are stored as received. Go has no builder, so the validator is installed on a constructed `*protocol.DeRecProtocol` with `SetCommunicationInfoValidator`, which also replaces an earlier one; passing `nil` removes it.

`Validate` is called whenever a peer's communication info arrives, before it is stored or shown to the application: for a `PairRequest` on a contact this device created (when it arrives and again on `Accept`), for a `PairResponse` to a contact this device scanned, and for an `UpdateChannelInfo` that carries communication info (when it arrives and again on `Accept`). `received` carries the `ChannelID`, the peer's role (`PeerKind`), which message carried it (`Origin`: `CommunicationInfoOriginPairRequest`, `CommunicationInfoOriginPairResponse` or `CommunicationInfoOriginUpdateChannelInfo`) and the free-form `Entries`; the reserved `derec.*` entries are not included, the library handles those itself. Give the same answer for the same input: the second call, on `Accept`, is what the stored record follows.

- **Keep:** return the entries to keep and a `nil` error: those received, fewer, or shortened ones. That is what the application is shown and what is stored; a returned `derec.*` key is dropped.
- **Reject:** return a `*protocol.CommunicationInfoRejected` error. The peer is answered with status `REJECTED` and `Reason` as memo, whatever `AutoRespondOnFailure` says, so write a reason the peer can act on and nothing it should not learn. The refusal carries the code `derec.CodeCommunicationInfoRejected` (`communication_info_rejected`): on a `PairRequest` as `EventTypePairingRefused` (no record of the peer is kept); on a `PairResponse` as the error `Process` returns (the pairing is abandoned); on an `UpdateChannelInfo` as an `EventTypeRequestFailed` event with `Responded == true`, or as the error of `Accept` (the stored record is left as it was). The peer sees `EventTypeChannelInfoUpdateRejected` (or, for pairing, a `Process` error with `CodeNonOKStatus`) with the status and memo.
- Any other error, or a panic, also refuses the peer, with a reason the library chooses: it cannot tell which entries were meant to be kept.

Keep `AutoAcceptPolicy.UpdateChannelInfo` off as well, so a change of contact details is seen before it is stored. See [Checking a peer's communication info](https://github.com/derecalliance/lib-derec/tree/main/library#checking-a-peers-communication-info).

### Constructing an instance

```go
import (
	"github.com/derecalliance/lib-derec/packages/go/derecpb"
	"github.com/derecalliance/lib-derec/packages/go/protocol"
	"google.golang.org/protobuf/proto"
)

cfg := protocol.Config{
	SecretID: secretID,
	DeRecProtocolConfig: protocol.DeRecProtocolConfig{
		OwnTransports: []protocol.TransportProtocolParam{
			{URI: "https://owner.example.com", Protocol: int32(derecpb.Protocol_HTTPS)},
		},
		Threshold: proto.Uint32(2), // nil: library default (3)
		Timeouts: &protocol.Timeouts{
			SharingRoundSecs: proto.Uint64(30), // whole seconds; nil: library default
		},
	},
}

p, err := protocol.New(protocol.Stores{
	Channel:    channelStore,
	Share:      shareStore,
	Secret:     secretStore,
	UserSecret: userSecretStore,
	State:      stateStore,
}, transport, cfg)
if err != nil {
	panic(err)
}
defer p.Close()
```

`Config` is the per-instance `SecretID` plus an embedded `DeRecProtocolConfig` holding every data setting. Its fields are promoted, so `cfg.Threshold` reads and writes `cfg.DeRecProtocolConfig.Threshold`; only a composite literal has to name the embedded struct.

Every setting is optional and a pointer, so that "unset" and `0` (or `false`) stay distinct: `nil` takes the library default, and any value you set — `0` included — is passed to the library unchanged, which accepts or rejects it (a `Threshold` below 2 fails `protocol.New` with `derec.CodeInvalidInput`). `proto.Uint32` / `proto.Uint64` / `proto.Bool` build the pointer inline. `Timeouts` fields are whole seconds, the unit the library takes.

#### Configuration from a file or record

Applications usually load settings as a whole: general settings from the environment or a config file, per-user settings from a user record. `DeRecProtocolConfig` carries json tags for the canonical config JSON shared by every DeRec SDK, so each source is one `json.Unmarshal`. Go has no builder and no `WithConfig`; layering is one `json.Unmarshal` per layer into the same value, then plain assignments:

```go
cfg := protocol.Config{SecretID: secretID}
if err := json.Unmarshal(generalJSON, &cfg.DeRecProtocolConfig); err != nil { // 1. general settings
	return err
}
if err := json.Unmarshal(userRecordJSON, &cfg.DeRecProtocolConfig); err != nil { // 2. per-user settings
	return err
}
cfg.Threshold = proto.Uint32(4) // 3. individual settings

p, err := protocol.New(stores, transport, cfg)
```

- **Only the keys a layer carries are assigned.** An absent key, or `null`, leaves the value already held.
- **Last write wins, per setting**, exactly as the Rust `with_config` and the .NET / TypeScript `WithConfig` / `withConfig` layer. Nested values are replaced as a whole, except `timeouts`: each of its fields is merged separately, so a per-user record that sets only `inbound_message_secs` keeps the `sharing_round_secs` the general config set.
- **Validation happens in `protocol.New`**, with the same rules as setting the field directly. A `threshold` of `1` from a config file fails exactly as `cfg.Threshold = proto.Uint32(1)` does.
- **An unknown key fails `json.Unmarshal`** with an error naming it (`json: unknown field "treshold"`), at every level, so a misspelled setting is never silently dropped.
- **Marshal and unmarshal `cfg.DeRecProtocolConfig`, not `cfg`.** `json.Marshal(cfg)` writes `SecretID` beside the settings, and reading that back fails on `SecretID` as an unknown key: the secret id is per instance and is not part of the config JSON.
- **`encoding/json` matches keys case-insensitively.** A config with a wrong-case key (`"Threshold"` instead of `"threshold"`) still loads in Go — it matches the `Threshold` field — while every other SDK rejects it as an unknown key. Write the canonical `snake_case` keys even though Go would accept the wrong case.

The canonical JSON (`library/tests/fixtures/protocol_config.json` holds a full example):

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

Keys are `snake_case` and every key is optional. `replica_id` and `max_subshares` are decimal strings, so values above 2^53 survive. `json.Marshal` of a `DeRecProtocolConfig` writes the same shape, which is exactly what `protocol.New` sends to the library beside `secret_id`.

`channelStore`/`shareStore`/`secretStore`/`userSecretStore`/`stateStore`/`transport` are your application's implementations of the six interfaces above. The repository's end-to-end tests carry complete in-memory implementations of all six — see [End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

### Driving a flow

```go
// Contact creator (either Owner or Helper) mints a contact out-of-band.
contact, err := p.CreateContact(nil, protocol.ContactModeInlineKeys, nil)

// Peer starts the handshake from it.
events, err := peer.Start(protocol.FlowKindPairing, protocol.PairingParams{
	Kind:    protocol.SenderKindHelper,
	Contact: contact.ContactBytes,
})

// Feed inbound wire bytes from your transport to Process; it returns the
// events produced (peer confirmations, ActionRequired prompts, ...).
events, err = p.Process(inboundBytes)
for _, ev := range events {
	switch ev.Type {
	case protocol.EventTypePairingCompleted:
		// ev.ChannelID (uint64) now holds the rekeyed channel id.
	case protocol.EventTypeActionRequired:
		// Application decides: p.Accept(ev.Action), or
		// p.Reject(ev.Action, derecpb.StatusEnum_REJECTED, "not now").
		_, err = p.Accept(ev.Action)
	case protocol.EventTypeShareRejected:
		// ev.Reason is protocol.ShareRejectReasonRefused or
		// protocol.ShareRejectReasonTimedOut. On a refusal, ev.Status is the
		// derecpb.StatusEnum the helper answered with, e.g.
		// derecpb.StatusEnum_SIZE_LIMIT_EXCEEDED; ev.Memo explains it.
	}
}
```

#### Failed requests

Every request that arrives on an authenticated channel gets exactly one response, even when handling it fails. Such a failure does not make `Process` or `Accept` return an error: it is reported as an event with `Type == EventTypeRequestFailed`, and the call's other events are kept.

- `ActionKind` is the type of the request that failed, one of the `ActionKind*` constants (`ActionKindFailed` when its body could not be decoded, or was a request type the channel cannot carry).
- `Responded` is `true` when the library already sent the response.
- `Status` (`derecpb.StatusEnum`) is the status that was sent, or would have been. It is always present. `Memo` is the wire-safe memo sent with it, or that would have been, so `Reject(Action, Status, Memo)` sends exactly the response the library would have sent.
- `ErrorCode` is the error's stable code name and `Message` a local description; neither goes on the wire.
- `Action`, when `Responded` is `false`, is the token that answers the request. Pass it to `Reject`, which sends the one response; `Accept` refuses it. The library never expires it. It is `nil` only when `Reject` could never answer it: a request on a replica group channel that names no member and carries no `reply_to`, which has no reply target, or, with `AutoRespondOnFailure` off, a replica copy that hands this device the group key and fails before that key is stored.

Resolve each token once. The library is stateless, so rejecting the same token twice, or rejecting an action already accepted, sends a second response.

Hand the token back exactly as you received it. It is sealed to its channel, so `Accept` and `Reject` refuse one that was edited, rebuilt or moved to another channel with a `*derec.Error` whose `Code` is `derec.CodeInvalidInput`, and nothing is stored or sent. A token raised under a channel key the device no longer holds, because the channel has moved on and no stored version keeps that key, is too late to answer and is refused the same way. A token issued by v0.0.10 does not decode (`derec.CodeFFIBadProto`).

`Config.AutoRespondOnFailure` decides who answers. With it on, the library sends the response itself (a known failure keeps its specific status; anything else is `FAIL` with a generic memo). With it off (the default), nothing is sent and the event carries the token:

```go
for _, ev := range events {
	if ev.Type == protocol.EventTypeRequestFailed && !ev.Responded && ev.Action != nil {
		err = p.Reject(ev.Action, ev.Status, ev.Memo)
	}
}
```

A peer that answers with an `ErrorResponseMessage` (for example `FORMAT_ERROR` for a body it could not decode) is reported as `EventTypeErrorResponseReceived` with `Status` and `Memo`; it is never answered.

#### Refusals

Some inbound content is refused by the library itself, in every mode and regardless of `AutoAccept` or `AutoRespondOnFailure`; it never reaches an `ActionRequired` decision and nothing is stored. A helper that refuses a `StoreShareRequest` reports `EventTypeShareRefused` (`ChannelID`, `Version`, `Status`, `Memo`): `FORMAT_ERROR` for a malformed share, `VERIFICATION_FAILED` for one that does not verify against its commitment, `SIZE_LIMIT_EXCEEDED` for one outside its parameter range, or `VERSION_CONFLICT` for a different share already stored at that version. The owner sees `EventTypeShareRejected` with `Reason == ShareRejectReasonRefused` and the same `Status` and `Memo`; a helper that does not answer within `Timeouts.SharingRoundSecs` is reported by `Tick` with `ShareRejectReasonTimedOut`, and then `Status` and `Memo` carry no answer from it. A refusal your `ShareStore.Save` returns is your own decision and emits no `EventTypeShareRefused`. A replica member that refuses a group member's copy of the secret reports `EventTypeReplicaSecretRefused` (`ChannelID`, `FromReplicaID`, `SecretID`, `Version`, `Status`, `Memo`) and writes nothing; on a push the publisher is answered and sees `EventTypeReplicaSyncRejected` with the same values. A member that receives nothing is reported as `EventTypeReplicaSyncFailed` (`ReplicaID`, `Version`, `Reason`, `Error`): `Reason` is `ReplicaSyncFailureReasonDispatchFailed` when nothing could be sent to it, or `ReplicaSyncFailureReasonTimedOut` when it did not acknowledge within `Timeouts.SharingRoundSecs`, and `Error` is the failure rendered for display.

An inbound `PairRequest` refused under a protocol rule (a parameter range that does not overlap this device's, `INCOMPATIBLE_PARAMETER_RANGE`, a replica id already in the group, `REPLICA_ID_CONFLICT`, a protocol major version this device does not accept, `INCOMPATIBLE_PROTOCOL_VERSION`, or a key-rotation stance that refuses this device's, `INCOMPATIBLE_KEY_ROTATION`) is answered with that status in every mode and reported as `EventTypePairingRefused` with `Status` and `Memo`, the reason sent to the requester and written from its side; a `PrePairRequest` from such a peer is refused the same way. `ErrorCode` (`incompatible_parameter_range`, `replica_id_conflict`, `incompatible_protocol_version` or `incompatible_key_rotation`) and `Message` carry the local reason for logging or display, as on `EventTypeRequestFailed`; they are never sent. `Process` does not return an error for it, and no channel is created. The requester's `Process` fails with `CodeNonOKStatus`, and its `PeerStatus` and `PeerMemo` hold the status and memo.

When the core rejects a message, `Process` returns a `*protocol.ProcessError`. It settles expired deadlines (sharing-round and unpair timeouts) before it handles the message, and those are never reported again, so the error carries them: `Events` holds every event produced before the failure, and `ChannelID` (`*uint64`) names the channel the message came from (`nil` when the bytes were not a decodable envelope). Handle the events as you would a successful call's, then the error. The underlying `*derec.Error` is `Err`, and `errors.As` reaches it too:

```go
events, err = p.Process(inboundBytes)
var processErr *protocol.ProcessError
if errors.As(err, &processErr) {
	handle(processErr.Events)
	report(processErr.ChannelID, processErr.Err)
}
```

`Start` accepts a `FlowKind` plus the matching params struct: `protocol.PairingParams`, `protocol.DiscoveryParams`, `protocol.ProtectSecretParams`, `protocol.VerifySharesParams`, `protocol.RecoverSecretParams`, `protocol.UnpairParams`, `protocol.UpdateChannelInfoParams`, `protocol.ReplicaDiscoveryParams`, or `protocol.UnpairReplicaParams`. Fan-out flows (`FlowKindDiscovery`, `FlowKindVerifyShares`, `FlowKindUpdateChannelInfo`) take a `protocol.Target`, built with `protocol.TargetAll()`, `protocol.TargetOne(channelID)`, or `protocol.TargetMany(channelIDs...)`.

`ProtectSecretParams.Weights` (`map[uint64]uint32`, nil by default) gives chosen paired channels more than one subshare — key by the long-term channel id (what `pairPeers`/pairing returns), never the transient pairing/contact id. Each resulting `EventTypeProtectSecretStarted` and `EventTypeProtectSecretFailed` carries that channel's subshare count on `Event.Weight` (`*uint32`): the `Weights` entry for it, or `1` when the map does not name it. The map is the **full assignment, not a patch**: a helper it does not name holds one subshare.

Weights are recorded. Each round writes the weight it gave every paired helper to that helper's `HelperChannel.Weight` in your `ChannelStore` before anything is sent, and the publishes the library starts on its own (after pairing, after a fingerprint is confirmed) reuse those weights; a newly paired helper starts at 1. The weights also travel in the recovered secret (`Helper.Weight`), so `Restore` and replica hydration write them back into the channel records they create. When `Config.Threshold` applies (no threshold is stored), lowering it to or below a stored weight makes the next publish fail with `derec.CodeInvalidWeight` (65) before anything is sent, until `Start(ProtectSecret)` assigns valid weights.

The threshold is recorded too. A round splits at `ProtectSecretParams.Threshold` when
given, otherwise at the stored threshold (`UserSecrets.Threshold`), and only otherwise
at `Config.Threshold`, which is therefore the starting threshold for a secret with
nothing stored. Every publish stores the threshold it used, the recovered
secret carries it (`Secret.Threshold`), and `Restore` and replica
hydration put it back, so the publishes the library starts on its own and
the follow-up after `Restore` keep it: leave `Threshold` unset there. To
change it, pass `Threshold` on `Start(FlowKindProtectSecret, ...)`. It must be at least 2,
above every weight, and no greater than a subshare cap; a round that fails
a check writes and sends nothing. Your `UserSecretStore` must persist the
snapshot's threshold as given.

That failure surfaces where the library started the publish, and in each case nothing is sent:

- `Process` returns a `*ProcessError` whose `Events` keep the message's events, `EventTypePairingCompleted` included.
- `Accept` returns an error. The pairing has completed and its response was sent, but `EventTypePairingCompleted` is not returned.
- `VerifyFingerprint` returns an error. The promotion stands: calling it again returns `nil` and publishes nothing.

Call `Start(FlowKindProtectSecret, ...)` with valid `Weights` to publish to every helper.

The intended flow. Weights are the user's choice: before `Start`, show the user each paired helper's current weight, pre-filled from the stored `HelperChannel.Weight` in your `ChannelStore`, and pass the user's final choice as the whole `Weights` map. Reading the stored weights first is the normal flow. Every other `Start(FlowKindProtectSecret, ...)` the app makes, such as a republish after editing the secrets or the follow-up after `Restore`, must pass the stored weights unchanged: a helper left out returns to 1, which silently undoes the user's choice. Only the publishes the library starts on its own (after pairing, after a fingerprint is confirmed) reuse the stored weights by themselves.

**Below the threshold.** When the paired helpers' total weight is below `Threshold`, `Start` skips the split: no helper receives anything, so no `EventTypeProtectSecretStarted` / `EventTypeProtectSecretFailed` comes back for one. A paired replica still gets its usual secret-only copy and events; with none paired, `Start` returns no events at all — this is not an error. The version still advances and the secrets/description are saved as the latest snapshot, so the next publish that reaches threshold (including one the library starts on its own) shares it. Sum the weights about to be assigned against `Threshold` beforehand, or count the returned helper events afterward, to tell the two cases apart. This is more reachable with weighted helpers than with the default of 1: two helpers at weight 2 against a threshold of 3 (total weight 4) drop below it when a publish leaves both out of the weights map, resetting each to weight 1 for a total of 2 — a risk for a restore follow-up publish that does not pass the stored weights unchanged.

`Config.MaxSubshares` (`*uint64`, nil by default: no cap) caps the total subshares one round splits the secret into — the sum of every helper's weight. Recovery time grows quadratically with that total (about 0.2 s at 200, 5.5 s at 1,000 and 87 s at 4,000 subshares per attempt) while splitting stays cheap, so this is the place to bound it. A round over the cap fails `Start(ProtectSecret)` with a `*derec.Error` whose `Code` is `derec.CodeTooManySubshares` (66) before anything is sent; publishes the library starts itself count the stored weights and respect it too. A cap below `Threshold` makes `New` fail with `derec.CodeInvalidInput`. The cap applies at sharing only, never at recovery: a recovering device cannot know the cap the shares were made under.

`Process` returns `[]protocol.Event`, decoded from the same JSON event stream the Rust core emits — compare `Event.Type` against the `protocol.EventType*` constants (`EventTypePairingCompleted`, `EventTypeShareStored`, `EventTypeShareConfirmed`, `EventTypeSecretRecovered`, `EventTypeActionRequired`, …) rather than hand-typing the string. Every u64 identifier on an event (`ChannelID`, `PairingChannelID`, `SecretID`, `TraceID`, the replica ids, `Synced` / `Behind`) and inside the recovered `Secret` (`Helper.ChannelID`, `Replicas.ChannelID`, `Replica.ReplicaID`) is a `uint64`, `Replica.Role` is a `protocol.ReplicaRole` (`ReplicaRoleSource` / `ReplicaRoleDestination`), and `Event.Kind` / `Event.SenderKind` are a `protocol.SenderKind` (`SenderKindOwner` / `SenderKindHelper` / `SenderKindReplicaSource` / `SenderKindReplicaDestination`) — the same type as `pairing.SenderKind` and `PairingParams.Kind`.

`FlowKindVerifyShares` challenges each targeted helper, and every challenged channel ends with exactly one event:

- `EventTypeShareVerified` — the helper proved it holds the exact share.
  `Event.Subshares` is how many subshares that helper holds for `Version`,
  read from this device's stored share, so it is the weight of the round that
  published `Version`, not the helper's current weight; it is nil when that
  share was stored before the count was recorded. `Threshold` is the threshold that version was split with, from the
  same stored share, not the current one; it is nil when that share was
  stored before the threshold was recorded. To judge whether a version is
  recoverable, sum `Subshares` over its `ShareVerified` events and compare the
  sum with their `Threshold`. If either is nil on any of those events,
  the result is unknown: a nil count is not `0` or `1`. The count lives on `Share.Subshares`, which the
  library sets on owner-side shares only (nil on a helper's share and never
  backfilled): your `ShareStore` must persist it as given and return it
  unchanged. `Share.Threshold` follows the same rules, and must be
  persisted the same way.
- `EventTypeShareVerifyInvalid` (`ChannelID`, `Version`) — the helper's proof does not match the share this device stored. It is an event; `Process` returns no error.
- `EventTypeShareVerifyRejected` — the helper refused the challenge; `Status` and `Memo` say why.
- `EventTypeVerifySharesFailed` — no verdict could be reached on this device. `Reason` is one of `VerifyFailureReasonNoSharedKey`, `VerifyFailureReasonNoProof` or `VerifyFailureReasonDispatchFailed`, and `Error` carries the cause.

A stored proof is either confirmed by its helper or part of a sharing round still open: when a round settles a channel as failed (a rejection or a timeout), that channel's proof is deleted. A confirmation also deletes the proofs of versions the helper dropped: a helper that stores a version deletes every other version except that round's `keepVersion`, so when it confirms, its proofs for those versions are deleted here too (the confirmed version and the `keepVersion` stay). A helper that rejects the round keeps its older versions, and so do their proofs. A replica Destination never sees the helpers' answers, and it keeps every proof it receives: it never deletes one on its own, and freeing that storage is the app's concern. Verifying on a Destination a version that a helper refused, or later dropped under a `keepVersion`, gets `EventTypeShareVerifyRejected` (`UNKNOWN_SHARE_VERSION`) from that helper, where the Source reports `NoProof`. The app may delete such rows from the Destination's share store; verifying a version whose rows are gone then gives `EventTypeVerifySharesFailed` with `VerifyFailureReasonNoProof`. Verify only versions whose round completed (`EventTypeSharingComplete`). Starting verification on a channel with no proof sends nothing and returns `EventTypeVerifySharesFailed` with `VerifyFailureReasonNoProof` at once. A late response to an earlier challenge is ignored as `EventTypeMessageIgnored` with `IgnoreReasonStaleResponse`, and the current challenge stays open; a response missing its `result` is still an error.

Matching responses to requests is the app's concern. The library applies a response that changes stored state only against the flow that asked for it, and reports the rest as they arrive without matching them: `EventTypeShareConfirmed` and `EventTypeShareRejected` (a sharing round counts only the helpers it is waiting for), `EventTypeSecretsDiscovered`, `EventTypeChannelInfoUpdated`, `EventTypeChannelInfoUpdateRejected` and `EventTypeErrorResponseReceived`. An app that acts on these should record what it started and match each event against it, and decide which versions committed from `EventTypeSharingComplete` with `ThresholdMet` rather than by counting `EventTypeShareConfirmed`, since a helper can confirm twice or unasked. See [Matching responses to requests is the application's job](https://github.com/derecalliance/lib-derec/tree/main/library#matching-responses-to-requests-is-the-applications-job).

Every channel message carries one timestamp, its send time, in both the envelope and the inner message. A message whose two timestamps differ, or where either or both are absent, is ignored as `EventTypeMessageIgnored` with `IgnoreReasonTimestampMismatch`; this includes replies from 0.0.8 peers.

Within the inbound window `Process` handles every copy of a message it is given, including one of this device's own messages delivered back to it, since both ends of a channel encrypt under one key; `sequence` is not a replay counter and is not checked. Detecting both is the app's job, and how it does so is its choice. The envelope's encrypted `message` field cannot be changed without failing decryption and differs for every message, since each is sealed under a fresh random nonce, so it identifies a message; `envelope.EncryptedPayload` reads that field. `sequence` and `traceId` are not authenticated and an envelope can be re-encoded, so a copy can arrive as different bytes: never key on a hash of the raw envelope. A copy can arrive for as long as the inbound window lasts, measured from the later of its arrival and the envelope's `timestamp`, including after a restart, so keep the keys you record for that long and keep the record across restarts. A helper ignores a `StoreShareRequest` for a version older than the newest it stores on the channel, and not stored itself, as `EventTypeMessageIgnored` with `IgnoreReasonSuperseded`, unanswered. Reject a contact update older than the last one you accepted on the channel, using the `Timestamp` of the envelope that raised it; that needs auto-accept off for `UpdateChannelInfo`.

Replay protection inside the window is the application's job by design, since the application owns the transport: the library bounds a message's age and keeps each flow safe to repeat, but does not remember which messages it has seen. Choose `Timeouts.InboundMessageSecs` to cover the longest a message can take to arrive plus the clock difference between devices (default 300 seconds; a store-and-forward relay with devices offline for long periods may need an hour); a longer window is a longer replay exposure, so any record the app keeps must cover all of it. What each flow does with a message it already handled is in [Replays and reflections](https://github.com/derecalliance/lib-derec/tree/main/library#replays-and-reflections).

The envelope's protocol version is authenticated: the encrypted payload carries a copy of it, checked like the timestamp, and a message whose copy differs is ignored as `EventTypeMessageIgnored` with `IgnoreReasonProtocolVersionMismatch`. A message from an earlier release carries no copy, which reads as 0.0, its envelope's version. A message whose envelope names a protocol version older than `Config.MinProtocolVersion` (default 0.0, every version; `min_protocol_version` in the config JSON) is ignored as `EventTypeMessageIgnored` with `IgnoreReasonProtocolVersionTooOld`: nothing is decrypted, stored or answered. The minimum stops accepting older releases: raise it to 0.1 once every peer runs 0.1.0 or later.

### Protocol version helpers

`derec.CurrentProtocolVersion()`, `derec.MinSupportedProtocolVersion()` and `derec.DeprecatedBelowProtocolVersion()` return this build's version, the oldest it accepts and the version below which it deprecates its peers; `p.EffectiveMinProtocolVersion()` returns the minimum this instance advertises (the higher of the supported minimum and `Config.MinProtocolVersion`). `derec.ParseProtocolVersion(text)` parses `"major.minor"` and returns the library's error otherwise; `derec.CompareProtocolVersions(a, b)` is negative, zero or positive. `derec.ReservedKeys()` returns the reserved `communication_info` key names (`MinProtocolVersion`, `ProtocolVersion`, `DeprecatedBelow`, `KeyRotation`, `ReplicaID`), each the full `derec.` key: every stored `HelperChannel` and `ReplicaMember` carries the peer's four advertised entries, while `PeerCommunicationInfo` on `EventTypePairingCompleted` and on a pairing `EventTypeActionRequired` carries only the peer's free-form entries; hide keys starting with `derec.` when showing a stored map. `EventTypePeerVersionChanged` reports a peer whose stored version was raised, with `From` and `To` as `"major.minor"`. `derec.CodeUnsupportedByPeer` (`19`, a linked unpair toward a peer below 1.0) and `derec.CodeIncompatibleKeyRotation` (`50`) are the new error codes, and `derecpb.StatusEnum_INCOMPATIBLE_KEY_ROTATION` (`16`) the new status. See the library README's [Compatibility with older versions](https://github.com/derecalliance/lib-derec/tree/main/library#compatibility-with-older-versions).

### Key rotation

With the config's `KeyRotation` pointing at `protocol.KeyRotationPreferred`, the owner advances each helper channel's key one epoch in every sharing round that reaches the threshold (a round below it advances none), and the replica group channel's key on every publish to replicas. Each step is K(e+1) = HMAC-SHA256(K(e), "derec channel key v1" || be32(e+1)). Rotation is off by default, and off keeps the channel on its current key. The envelope's `sequence` carries the epoch, and peers follow on their own, and a channel advances only when both ends rotate (`KeyRotation` in `DeRecProtocolConfig` is `KeyRotationOff`, `KeyRotationPreferred` or `KeyRotationRequired`; `KeyRotationRequired` also refuses to pair with a peer that does not rotate, with `derec.CodeIncompatibleKeyRotation`; a `KeyRotation` value outside the three is rejected with `derec.CodeFFIBadProto`). A message under an epoch whose key the device cannot obtain is ignored as `EventTypeMessageIgnored` with `IgnoreReasonKeyUnavailable`. A device keeps its newest key and the key of every secret version it still stores, so any kept version restores. The key ring is stored as a secret of kind `protocol.SecretKindKeyRing` (`3`): persist its bytes as given, with any length, beside the kind-`0` shared key. Forward secrecy covers a compromised helper device, or a key alone, plus recorded traffic, and only for epochs older than the oldest key held; the owner and replica devices hold the plaintext secret and the keys of every version they store. No channel a peer before 1.0 holds is rotated: each peer advertises its stance at pairing, and a channel advances only when both ends, and every other replica group member, follow rotation.

### After a pairing

Two settings decide what the owner does when a helper pairing completes (for `ContactModeNoKeys`, when its fingerprint is confirmed). `SharingAfterPairing` (default `true`) starts a sharing round on its own: the latest snapshot goes out as the next version to every paired helper, the new one included. Off, nothing is published, and the application starts `FlowKindProtectSecret` when it decides. `DiscoveryAfterPairing` (default `false`) sends the new helper a Discovery request; its answer, `EventTypeSecretsDiscovered`, confirms the channel, and a request that cannot be sent is reported as `EventTypeDiscoveryFailed` without failing the pairing. The two are independent: with both on, the sharing round does not wait for the answer. Both apply to helper pairings only; a replica pairing always publishes.

A pairing not yet confirmed through Discovery is not to be trusted. A late `Accept`, two starts on one contact, or a scanner that lost its state after sending its request can complete a pairing the user never meant. Sharing to it gives that peer a share of the secret and records it in the roster the secret carries, so every later recovery restores a channel to it. The safe pattern is to confirm, then share: set `SharingAfterPairing: proto.Bool(false)` and `DiscoveryAfterPairing: proto.Bool(true)`, pair the helper, wait for `EventTypeSecretsDiscovered` from it (from each new helper, when several were paired), then call `Start(protocol.FlowKindProtectSecret, ...)` with the stored weights. A helper that never answers is never shared to; unpair it, or pair again.

With sharing on, every completed pairing starts its own round and consumes its own version. An application that pairs several helpers in a row, at onboarding say, can turn sharing off, pair them all, and publish once: one round and one version instead of one per pairing.

The republish after an unpair is always on: removing a helper that held a share republishes to the helpers that remain, whatever `SharingAfterPairing` says. An unpaired helper may keep its share and its channel key; only a fresh split sent to the helpers that remain makes that share useless, and the publish is how the owner's replicas learn the helper was removed.

A pairing has a lifetime, `Timeouts.PairingSecs` (default 30). Both sides enforce it and nothing is sent on expiry: `Start(FlowKindPairing, …)` refuses a contact older than it with `derec.CodePairingExpired`; the contact's creator reports a request on such a contact, or a request older than the lifetime, as `EventTypeMessageIgnored` with `IgnoreReasonExpired` before any `ActionRequired`, and `Accept` refuses a request that outlived it with `derec.CodePairingExpired`. Pairing involves both parties, so treat an expiry as a retry and ask the user to scan or share a fresh contact. Keep the scanner's `ExpiredChannels` timeout at least `PairingSecs` plus the time a response takes to arrive.

During recovery, each collected share is reported as `EventTypeRecoveryShareReceived` (`ChannelID`, `SharesReceived`, and `ShareSize`, the share's size in bytes). A recovery reconstructs nothing until every helper it asked has answered, or `Timeouts.GetShareResponseSecs` has passed since the requests went out (each silent helper is then reported by `Tick` as `EventTypeRecoverSecretFailed` with `Reason == RecoverFailureReasonTimedOut`; `RecoverFailureReasonNoSharedKey` and `RecoverFailureReasonDispatchFailed` mean the request was never sent, and `Error` carries the cause). It then decides exactly once:

- `EventTypeSecretRecovered` (`Secret`) — one secret reconstructs and every collected share is part of it.
- `EventTypeRecoveryDisputed` (`Version`, `Secret`, `SupportedBy`, `DisputedBy`) — one secret reconstructs, but other helpers hold valid shares of a different split that does not. Either side can be the owner's: colluding helpers can forge a complete split, and the honest ones may be too few to reconstruct theirs. Show the owner what `Secret` holds and who stands on each side, and pass it to `Restore` only once they confirm it.
- `EventTypeRecoveryConflict` (`Version`, `Candidates`, `DisputedBy`) — two or more different secrets reconstruct. Each `protocol.RecoveryCandidate` carries the `Secret` and `SupportedBy`. The library never picks: involve the owner, and pass the candidate they confirm to `Restore`.
- `EventTypeRecoveryIncomplete` (`SecretID`, `Version`, `SharesReceived`) — nothing reconstructs. The recovery is closed; start it again to retry.

`SupportedBy` / `DisputedBy` name helpers as `protocol.RecoveryHelper` (`ChannelID`, `CommunicationInfo`), the `CommunicationInfo` being what the helper advertised when it paired, so the app can tell the owner who is on each side. That is the helper's own configured communication info, not the peer communication info it passed when starting the pairing: a helper that configures none is named by its channel alone.

Shares that are each valid can still disagree, carrying different commitment roots or ciphertexts. They are grouped by `(root, ciphertext)` and every group is tried; a group is a secret only if it holds shares from at least two helpers, decrypts, decodes, and fits the threshold it declares. Any share outside the secret that is not corrupted is a dispute: it lands in `DisputedBy`, never in a corruption event.

A helper that answers with a non-OK status is reported as `EventTypeRecoveryShareRefused` (`Status`, `Memo`); it is not collected, but it is that helper's answer. A helper that answers with a share that cannot be part of the secret is reported as an event with `Type == EventTypeRecoveryShareCorrupted` and `Reason` one of `CorruptionReasonMalformed` or `CorruptionReasonInvalidProof` (judged as the share arrives), or `CorruptionReasonForged` (its group reconstructs under one key, but not to a secret, or a single share reconstructs alone — neither happens with an honest split; reported with the recovery's decision); the share is set aside and never blocks the recovery from the others. An honest helper never sends one, so treat it as a sign of a damaged or compromised helper — for example, offer to unpair it. A share that only disagrees with the others is never reported this way: it is a dispute, not evidence against its helper.

After recovery, pass the typed `Secret` from a `SecretRecovered` event (or, once the owner confirms it, a `RecoveryDisputed` event's or a `RecoveryConflict` candidate's) to `p.Restore(secret, version, newestVersion, keep)` on the same `*protocol.DeRecProtocol` that ran recovery — it is the one holding the recovery-mode channels — to commit canonical helper state, keep the recovery channels named in `keep` (`[]protocol.KeepRecoveryChannel`; `nil` keeps none) in place of their helpers' old channels, and wipe the other recovery-mode channels. `newestVersion` is the newest version at least two helpers reported in Discovery (`version` itself when that is newer): the recovered secrets are recorded at it, so the next publish is `newestVersion+1`, since a helper ignores a version older than the newest it stores (`IgnoreReasonSuperseded`). A helper with no endpoint in the recovered roster gets no channel; `Restore` returns an event with `Type == EventTypePeerNotRestored` and `Reason == NotRestoredReasonNoTransports` for it and restores the rest. If channels already exist at ids `Restore` is about to write, `Restore` fails with a `*derec.Error` whose `Code` is `derec.CodeRestoreConflict` and whose `ConflictingChannelIDs` (`[]uint64`) lists exactly those ids — clear them and retry. Do not pass the `Secret` of a `ReplicaSecretReceived` event: the device that received it has already hydrated it, so `Restore` fails with `derec.CodeAlreadyRestored`.

**Choosing the versions.** A Discovery report is the helper's word, with no share behind it. Recommend recovering the newest version a majority of helpers hold, and let the owner choose. Take `newestVersion` from the newest version **at least two** helpers reported, or the recovered version when that is newer: a version only one helper reports may be a lie meant to push this device's version out of reach, and leaving it out costs at most that helper ignoring the next publish. Tell the owner about a helper whose version no other helper matches, as a suspicion, not proof. Publish once right after restoring. A `newestVersion` of `2^32 - 1` is refused with `derec.CodeInvalidInput`, since nothing could be published after it. A device that does reach it, which an honest device never does, fails every `Start(protocol.FlowKindProtectSecret, ...)` with `derec.CodeVersionExhausted` (68); the way forward is a new vault, under a new secret id. See [Choose the versions to recover and restore](https://derec-alliance.gitbook.io/docs/getting-started/recommendations-for-applications#choose-the-versions-to-recover-and-restore) and, for why the library bounds the version this way and no further, [Versions set by another party](https://derec-alliance.gitbook.io/docs/concepts/trust-and-threat-model#versions-set-by-another-party).

**Shares grow, and recovery sets no size limit.** A share carries the whole encrypted vault, so its size follows the owner's secrets and every helper's communication info. The owner's own `ParameterRange.MaxShareSize` limits what it stores for others as a helper, not its own shares: recovery never sets a share aside for its size, since a limit chosen on the recovering device cannot know the size the secret was shared at. Instead, the owner decides before `Restore`: when a share is larger than the application expects, show its `ShareSize` and the helpers' `CommunicationInfo` from the recovered `Secret` that account for it, and ask the owner to confirm before calling `Restore`. The application may also edit a helper's `CommunicationInfo` in the recovered `Secret` before passing it to `Restore`, for example to drop an oversized entry with the owner's consent; `Restore` stores what it is given. See [Shares grow, and recovery sets no size limit](https://github.com/derecalliance/lib-derec/tree/main/library#shares-grow-and-recovery-sets-no-size-limit).

**Restore or join.** `SecretRecovered` writes nothing, so decide first. Restore is for an owner that lost access to its other devices. When the user still has one, do not restore: pair the new device with it as a replica — pair, confirm the fingerprint, then run `Start(protocol.FlowKindReplicaDiscovery, nil)`.

`Restore` never carries the recovered replica group forward. Each member is reported as an `EventTypePeerNotRestored` event with `Reason == NotRestoredReasonReplicaGroupDropped` (`ChannelID` is the group's channel, `ReplicaID` the member), in roster order, and the restored device publishes as a lone owner. Tell the user which devices the group had — `Secret.Replicas.Members` names each member with the `CommunicationInfo` it advertised when it paired — and that any of them still in reach joins this device again by pairing. No message is sent to the old members; they lose access to the helpers once the old helper channels are retired. See [Restore or join](https://derec-alliance.gitbook.io/docs/concepts/replicas/restore-or-join).

**Retire the old channels.** After recovering, the device holds two channels to every helper that served a share: the old one in the recovered roster, whose key every lost device still holds, and the recovery channel it paired on, whose key only this device holds. Keep the recovery channel and retire the old one, so the lost devices are cut off from the helpers:

1. **Map the channels.** Every version a helper reports in Discovery (`SecretsDiscovered`, `DiscoveredVersion.ChannelID`) names the channel its share is stored on. On a recovery channel that is the old roster channel it replaces. Use only an id that names a helper in the recovered roster.
2. **Restore keeping the recovery channels.** Pass one `protocol.KeepRecoveryChannel{RosterChannelID: old, RecoveryChannelID: recovery}` per helper. Restore does not write the old channel, keeps the recovery channel with the roster weight, and does not unpair it. A pair naming a roster id that is not a helper in the roster, a recovery id that is not a `Paired` channel to a helper outside the roster, or an id another pair names fails with `derec.CodeInvalidInput`. A helper that served no share has no recovery channel: it is restored on its old channel, and the application may unpair it before publishing.
3. **Publish.** `Start(protocol.FlowKindProtectSecret, ...)` stores a fresh version on every kept channel. Key `Weights` by the kept recovery channel ids.
4. **Unpair the old channels.** Once a helper has confirmed the new version, `Start(protocol.FlowKindUnpair, protocol.UnpairParams{ChannelID: recovery, LinkedChannelID: &old})` asks it to drop the old channel. The request travels on the recovery channel; the helper refuses it (`EventTypeUnpairRejected`, `FAIL`) while no share is stored there, and while the old channel is not linked to it. The flow's events (`UnpairStarted`, `Unpaired`, `UnpairRejected`) name the old channel.

`EventTypeUnpaired` fires on both sides once a channel's state is dropped. `Acknowledged` is `true` when both sides agreed to the unpair: the peer answered OK on the initiator, or this device answered OK on the responder. It is `false` when no acknowledgement was asked for (`UnpairAckNotRequired`), when `Timeouts.UnpairAckSecs` elapsed without an answer, or when the peer refused the teardown of a recovery channel by `Restore`, right after `EventTypeUnpairRejected`.

A lost device that is still running gets no answer from a helper afterwards: the helper holds no key for the old channel, so it cannot reply, and the device's rounds time out.

Reference: the repository's end-to-end tests drive a complete Owner + two Helpers pairing → protect-secret → recovery cycle — see [End-to-end test coverage](https://github.com/derecalliance/lib-derec#end-to-end-test-coverage).

---

## Package Layout

- [`derec`](derec/) — the shared error vocabulary: `derec.Error` (`Category`, `Code`, `Message`, `PeerStatus`, `PeerMemo`, `Expected`, `Got`, `ConflictingChannelIDs`, `ChannelID` — the channel the error is about, set for `CodeChannelAlreadyPaired`, `CodeContactInUse`, `CodeCommunicationInfoRejected`, `CodeFingerprintMismatch` and `CodeRoleMismatch` and on a failed `Process` — plus `CategoryName()`/`CodeName()` returning the library's stable names) and the `Category*`/`Code*` constants every fallible call can return; and `derec.CurrentProtocolVersion()`, the core's protocol version for audit logs.
- [`derecpb`](derecpb/) — generated protobuf Go types for the DeRec wire messages (`TransportProtocol`, `CommunicationInfo`, `ContactMessage`, …).
- [`primitives`](primitives/) — one package per flow (`pairing`, `sharing`, `verification`, `recovery`, `discovery`, `unpairing`, `envelope`), each exposing stateless `Request`/`Response` produce/extract/process functions operating on raw bytes.
- [`protocol`](protocol/) — the stateful `DeRecProtocol` orchestrator, its six store interfaces, `Config`, `FlowKind`/`ContactMode` constants, and the `Event` type.

`internal/native` is the purego/C-ABI bridge to the compiled Rust core. It is a Go-internal package — not part of this module's public API — and is never imported directly by consumers; use `derec`, `derecpb`, `primitives/*`, and `protocol` only.

---

## Security Considerations

### Replica destinations inherit Source trust

A recovered/synced `Secret` (carried by `ReplicaSecretReceived` and `SecretRecovered` events) embeds every helper's channel id and shared key. Anyone holding it can therefore authenticate as the Source toward every helper. This is intentional — it is what makes Destination-driven recovery work — but it means a compromised replica Destination can impersonate the Source against every helper paired at the time the secret was synced. Pick Destinations with at least the trust level of the Source device itself; do not treat them as opaque backups.

All replicas of one `secretID` also share a single **group channel key**: every replica channel's shared-key entry holds the same 32 bytes, established at the first replica pair and handed to every subsequent joiner. Compromise of any one Destination therefore exposes that single key; the protocol does not provide per-pair forward secrecy across replicas.

### `ContactModeHashedKeys` requires an ephemeral transport URI

`HashedKeys` ships only a SHA-384 binding hash in the contact and serves the actual public keys through a plaintext `PrePair` round-trip on the contact creator's own transport. Any party that can reach that URI before the legitimate scanner gets the keys. Use `HashedKeys` only with a transport endpoint that is freshly minted for the pairing and retired as soon as the `PrePair` leg completes. `ContactModeInlineKeys` has no such constraint.

The recommended pattern: pair on the ephemeral URI, then — as soon as pairing completes on the contact-creator side — call `SetOwnTransports` with the permanent endpoint and start an `UpdateChannelInfo` flow to announce the swap. This keeps the plaintext `PrePair` window tight while subsequent traffic rides on the long-lived endpoint.

`UpdateChannelInfo` reaches helper channels only. A replica member that changes its endpoint or `CommunicationInfo` publishes a new version first, then updates its helpers; see [On a replica member](https://github.com/derecalliance/lib-derec/tree/main/library#on-a-replica-member).

### Replica fingerprint verification is mandatory

Replica channels are created `Pending` and remain there until both sides call `VerifyFingerprint` with the value the peer derived from the shared key — confirmed out of band. The orchestrator enforces this: `Start(FlowKindProtectSecret, ...)` rejects a target that is still `Pending`. Treat verification as a required step in the pairing UX — a scanner that auto-pairs without it accepts a MITM-vulnerable replica.

Until a device confirms, it ignores everything the peer sends on that channel: `Process` changes no store, sends nothing back, and returns an event with `Type == EventTypeMessageIgnored` and `Reason == IgnoreReasonPendingVerification`, plus `ChannelID` and `TraceID`. This matters most for a replica destination. Confirming publishes nothing on either device: the source's application calls `Start(FlowKindProtectSecret, …)` once it knows both devices have confirmed. A copy that arrives before the destination's user has confirmed is ignored, and confirming does not replay it: once the destination's `VerifyFingerprint` returns `nil`, call `Start(FlowKindReplicaDiscovery, nil)` to pull the copy from the source.

Until a device confirms a member, that member is not part of the group as far as the device is concerned. It is left out of every roster the device publishes (each new version, catch-up answers and the vault itself), it is not asked in a replica version check, and it cannot succeed a removed source. Every recipient installs a roster's members as paired, so listing an unconfirmed one would admit it on their behalf.

### Every helper sees the vault's compressed length

The vault (the user's secrets, every helper's channel key and `CommunicationInfo`, and the replica group key) is compressed as one gzip stream before it is encrypted and split. Encryption keeps the length, so every helper learns the compressed length of every version. A helper also chooses part of what is compressed: its own `CommunicationInfo`, which it changes with `UpdateChannelInfo`. When that text repeats part of a secret elsewhere in the vault, the vault compresses better, so over many versions a corrupted helper could learn another helper's channel key, the group key or the user's secrets a few characters at a time (the side channel behind CRIME and BREACH). Each guess costs a new version, which only the owner creates, after a contact change the owner's application has to accept. Keep `AutoAcceptPolicy.UpdateChannelInfo` off, and treat a helper that keeps changing its contact details as suspect.

### Decoding a recovered vault has no memory limit

In recovery the vault is decrypted from shares that nothing authenticates, so a forged recovery group can deliver any payload, including one built to exhaust memory. The decoder parses the vault while it inflates it: a payload that is not JSON is refused after its first bytes, and padding is not buffered. A payload that is valid JSON still receives the memory its largest value claims, and gzip lets a payload claim up to about 1030 times its own size. The library sets no limit. When memory runs out, the process is killed by the operating system or aborts inside the native library, with no error and no event. To bound it, cap the size of the messages your transport accepts, as `process` already requires: a share arrives in one message, so a vault can claim at most about 1030 times that cap. A recovering owner's shares grow with its secrets and with every helper's communication info, so choose the cap with that in mind, and let the owner raise it when a recovery needs more.

### A peer's communication info goes into every share

Every share carries the vault, and the vault holds each helper's communication info as the helper sent it. Nothing in the protocol bounds its size, so one helper can make every helper's share as large as it likes, and a helper that bounds what it stores (`MaxShareSize`) then refuses the owner's shares with `SIZE_LIMIT_EXCEEDED`. An owner's application should install a validator that keeps only the keys it uses and bounds their length; see [Checking a peer's communication info](#checking-a-peers-communication-info).

### The `derec.*` `communicationInfo` namespace is library-owned

`CommunicationInfo` is otherwise an opaque application-defined map, but every key under the `derec.` prefix is reserved for the protocol. Application code must not write any `derec.*` entry — the orchestrator silently overwrites or strips library-owned keys at the protocol boundary, and app-set values are lost without warning.

---

## Documentation

- DeRec Alliance: https://derec.org
- Protocol specification: https://derec-alliance.gitbook.io/docs/protocol-specification/protocol-overview
- Rust SDK: https://github.com/derecalliance/lib-derec

---

## License

Apache License 2.0

See `LICENSE` for details.
