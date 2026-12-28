// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
//
// GENERATED FILE - DO NOT EDIT.
// Regenerate with: scripts/prepare-react-native-package.sh

#ifndef DEREC_FFI_H
#define DEREC_FFI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define DEREC_CATEGORY_OK 0

#define DEREC_CATEGORY_FFI 1

#define DEREC_CATEGORY_PAIRING 2

#define DEREC_CATEGORY_SHARING 3

#define DEREC_CATEGORY_RECOVERY 4

#define DEREC_CATEGORY_VERIFICATION 5

#define DEREC_CATEGORY_DISCOVERY 6

#define DEREC_CATEGORY_UNPAIRING 7

#define DEREC_CATEGORY_DEREC_MESSAGE 8

#define DEREC_CATEGORY_SECRET_STORE 9

#define DEREC_CATEGORY_CHANNEL_STORE 10

#define DEREC_CATEGORY_SHARE_STORE 11

#define DEREC_CATEGORY_INVALID_INPUT 12

#define DEREC_CATEGORY_PROTOBUF 13

#define DEREC_CATEGORY_INVARIANT 14

#define DEREC_CATEGORY_STATE_STORE 15

#define DEREC_CATEGORY_TRANSPORT 16

#define DEREC_CODE_OK 0

#define DEREC_CODE_NON_OK_STATUS 1

#define DEREC_CODE_VERSION_MISMATCH 2

#define DEREC_CODE_INVARIANT 3

#define DEREC_CODE_INVALID_INPUT 4

#define DEREC_CODE_PROTOBUF_DECODE 5

#define DEREC_CODE_PROTOBUF_ENCODE 6

#define DEREC_CODE_PROTOCOL_VIOLATION 7

#define DEREC_CODE_STORE_ERROR 8

#define DEREC_CODE_BUILDER_ERROR 9

/**
 * `SecretStore::load_many(.., MissingPolicy::Fail)` returned because one or
 * more channels had no `SharedKey` entry. The formatted `message` carries
 * the missing channel ids (e.g. `"secret store: missing SharedKey entries
 * for channel(s): [42, 7]"`). `category` is
 * [`DEREC_CATEGORY_SECRET_STORE`].
 */
#define DEREC_CODE_MISSING_SHARED_KEY 10

/**
 * Flow or inbound message attempted against a channel where this node holds
 * the wrong [`derec_proto::SenderKind`]. Surfaced as
 * [`DEREC_CATEGORY_INVALID_INPUT`].
 */
#define DEREC_CODE_ROLE_MISMATCH 11

/**
 * The protocol was constructed without `with_replica_id(..)` but a
 * replica-mode flow was attempted. Returned by every entry point that
 * requires local replica identity. `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_REPLICA_ID_NOT_CONFIGURED 12

/**
 * `start(Pairing)` was called for a `channel_id` that already has a
 * `Paired` channel record. Returned by both the inline-keys and
 * hashed-keys branches of `start`. `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_CHANNEL_ALREADY_PAIRED 13

/**
 * `derec_protocol_restore` precondition: a `UserSecrets` snapshot
 * already exists for the protocol's `secret_id`. The application must
 * clear it before retrying. `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_ALREADY_RESTORED 14

/**
 * `derec_protocol_restore` precondition: one or more channels live at
 * canonical helper / replica ids carried by the recovered `Secret`.
 * `DeRecError::message` formats the collision list as
 * `"restore conflict: channel(s) [a, b, ...]"`.
 * `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_RESTORE_CONFLICT 15

/**
 * A replica pairing named a `replica_id` already held by another member of
 * the group, this device included. Assignment is the application's, so this
 * is a configuration fault: assign a distinct id and pair again.
 * `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_REPLICA_ID_CONFLICT 16

/**
 * `derec_protocol_verify_fingerprint`: the fingerprint compared out of band
 * does not match the channel key — a possible man-in-the-middle. A `Pending`
 * pairing has been revoked; pair again. `DEREC_CATEGORY_PAIRING`.
 */
#define DEREC_CODE_FINGERPRINT_MISMATCH 17

/**
 * The peer's protocol major version is outside the range this device
 * accepts. A request from it was answered with
 * `INCOMPATIBLE_PROTOCOL_VERSION`; a response from it is not answered.
 * `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_INCOMPATIBLE_PROTOCOL_VERSION 18

/**
 * The peer speaks a protocol version older than 1.0 and cannot carry the
 * requested operation (a linked unpair), so it was refused before anything
 * was sent. The error names the channel. `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_UNSUPPORTED_BY_PEER 19

#define DEREC_CODE_ENCRYPTION 20

#define DEREC_CODE_KEYGEN 21

#define DEREC_CODE_FINISH_PAIRING_INITIATOR 22

#define DEREC_CODE_FINISH_PAIRING_RESPONDER 23

/**
 * `start(Pairing)` was given a contact whose `channel_id` is the one this
 * device's own unfinished contact uses; nothing is written or sent. Ask the
 * peer for a fresh contact. `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_CONTACT_IN_USE 24

/**
 * The application's communication-info validator refused what a peer sent;
 * the peer was told so with status `REJECTED` and the validator's reason.
 * `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_COMMUNICATION_INFO_REJECTED 25

#define DEREC_CODE_EMPTY_TRANSPORT_URI 40

#define DEREC_CODE_INVALID_CONTACT_MESSAGE 41

#define DEREC_CODE_INVALID_PAIR_REQUEST_MESSAGE 42

#define DEREC_CODE_INVALID_PAIR_RESPONSE_MESSAGE 43

/**
 * `HashedKeys` pairing — the scanner recomputed the SHA-384 binding hash
 * over the public keys published in `PrePairResponseMessage` and got a
 * digest that doesn't match `ContactMessage.contactBindingHash`. Surfaced
 * as [`DEREC_CATEGORY_PAIRING`]. Distinct from a generic
 * [`DEREC_CODE_PROTOCOL_VIOLATION`] so applications can flag this with
 * the security-relevant framing it deserves (the contact the user
 * scanned does not match the keys they would pair with).
 */
#define DEREC_CODE_PREPAIR_HASH_MISMATCH 44

/**
 * A replica-mode pairing arrived without the reserved
 * `derec.replica_id` key in `CommunicationInfo`.
 * `DEREC_CATEGORY_PAIRING`.
 */
#define DEREC_CODE_MISSING_REPLICA_ID 45

/**
 * A non-replica pairing carried the reserved `derec.replica_id` key in
 * `CommunicationInfo`. `DEREC_CATEGORY_PAIRING`.
 */
#define DEREC_CODE_UNEXPECTED_REPLICA_ID 46

/**
 * The peer's [`derec_proto::ParameterRange`] does not overlap the
 * locally-configured one on some field (e.g. `local.minShareSize >
 * peer.maxShareSize`). `DEREC_CATEGORY_PAIRING`. The
 * [`DeRecError::message`](DeRecError) carries the field name and
 * both `(min, max)` pairs.
 */
#define DEREC_CODE_INCOMPATIBLE_PARAMETER_RANGE 47

/**
 * The fingerprint nonce in a `PairResponseMessage` does not open the
 * commitment the contact creator published with its keys. Surfaced as
 * [`DEREC_CATEGORY_PAIRING`]; the pairing does not complete. Either the
 * response or the keys did not come from the party that made the
 * commitment, so applications can treat it as a possible
 * man-in-the-middle.
 */
#define DEREC_CODE_FINGERPRINT_COMMITMENT_MISMATCH 48

/**
 * The pairing outlived `Timeouts::pairing`: the scanner refuses a contact
 * older than it, and the contact's creator refuses to accept a request
 * that arrives after it. Surfaced as [`DEREC_CATEGORY_PAIRING`]; nothing is
 * sent to the peer, and a fresh contact starts a new pairing.
 */
#define DEREC_CODE_PAIRING_EXPIRED 49

/**
 * This device requires key rotation and the peer cannot follow it, or the
 * peer is a replica that predates key rotation (below 1.0) and this device
 * holds a channel key past epoch 0. The pairing is refused or abandoned.
 * `DEREC_CATEGORY_PAIRING`.
 */
#define DEREC_CODE_INCOMPATIBLE_KEY_ROTATION 50

#define DEREC_CODE_EMPTY_CHANNELS 60

#define DEREC_CODE_DUPLICATE_CHANNEL_ID 61

#define DEREC_CODE_INVALID_THRESHOLD 62

#define DEREC_CODE_EMPTY_SECRET_DATA 63

#define DEREC_CODE_VSS_SHARE_FAILED 64

#define DEREC_CODE_INVALID_WEIGHT 65

#define DEREC_CODE_TOO_MANY_SUBSHARES 66

#define DEREC_CODE_INVALID_KEEP_VERSION 67

#define DEREC_CODE_VERSION_EXHAUSTED 68

#define DEREC_CODE_EMPTY_RESPONSES 80

#define DEREC_CODE_EMPTY_COMMITTED_DEREC_SHARE 81

#define DEREC_CODE_DECODE_COMMITTED_DEREC_SHARE 82

#define DEREC_CODE_DECODE_DEREC_SHARE 83

#define DEREC_CODE_SECRET_ID_MISMATCH 84

#define DEREC_CODE_RECONSTRUCTION_FAILED 85

/**
 * VSS reconstruction succeeded but the resulting bytes did not decode as
 * the canonical `DeRecSecret` / `Secret` protobuf. Almost always a sign
 * of share corruption.
 */
#define DEREC_CODE_MALFORMED_RECOVERED_SECRET 86

#define DEREC_CODE_FFI_NULL_PTR 100

#define DEREC_CODE_FFI_BAD_LENGTH 101

#define DEREC_CODE_FFI_BAD_UTF8 102

#define DEREC_CODE_FFI_BAD_PROTO 103

#define DEREC_CODE_FFI_INVALID_ENUM 104

#define DEREC_CODE_FFI_BAD_SHARED_KEY 105

#define DEREC_CODE_FFI_NUL_IN_STRING 106

/**
 * Transport URI/protocol pair failed [`TransportProtocol::validate`](derec_library::transport::TransportProtocol::validate):
 * length cap, control character, unknown protocol discriminant, or
 * URI scheme that doesn't match the declared `Protocol`. Surfaced
 * as [`DEREC_CATEGORY_INVALID_INPUT`]. The
 * [`DeRecError::message`](DeRecError) carries the specific reason.
 */
#define DEREC_CODE_TRANSPORT_INVALID 120

/**
 * No transport is shared with the peer — its offered endpoints and this
 * application's served endpoints intersect to nothing. Always a local,
 * terminal error: push-only delivery means an unreachable peer also
 * cannot be told. `DEREC_CATEGORY_INVALID_INPUT`.
 */
#define DEREC_CODE_NO_USABLE_ENDPOINT 121

/**
 * The application's transport delivered a message to none of the peer's
 * endpoints: the `send` callback returned non-zero.
 * `DEREC_CATEGORY_TRANSPORT`.
 */
#define DEREC_CODE_TRANSPORT_SEND_FAILED 123

/**
 * Return codes for [`crate::ffi::protocol::stores::ShareStoreCallbacks::save`]
 * and `ShareStoreCallbacks::record_verification`: `0` is success, each of
 * these three refuses the write/verification with the matching
 * [`derec_library::protocol::Refusal`] variant, and any other non-zero value is an
 * ordinary backend failure. The values are the `StatusEnum` numbers the
 * helper answers the owner with, not FFI-local codes.
 */
#define DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED 3

#define DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT 4

#define DEREC_SHARE_STORE_REFUSED_REJECTED 10

/**
 * Discriminants selecting which message [`derec_decode_message_json`] and
 * [`derec_encode_message_json`] operate on.
 *
 * Mirrored in the shared enum fixture, which every SDK asserts against, so a
 * message added here cannot reach a binding as a silently unhandled value.
 */
#define DEREC_MESSAGE_KIND_PAIR_REQUEST 0

#define DEREC_MESSAGE_KIND_PAIR_RESPONSE 1

#define DEREC_MESSAGE_KIND_PRE_PAIR_REQUEST 2

#define DEREC_MESSAGE_KIND_PRE_PAIR_RESPONSE 3

#define DEREC_MESSAGE_KIND_GET_SECRET_IDS_VERSIONS_REQUEST 4

#define DEREC_MESSAGE_KIND_GET_SECRET_IDS_VERSIONS_RESPONSE 5

#define DEREC_MESSAGE_KIND_GET_SHARE_REQUEST 6

#define DEREC_MESSAGE_KIND_GET_SHARE_RESPONSE 7

#define DEREC_MESSAGE_KIND_STORE_SHARE_REQUEST 8

#define DEREC_MESSAGE_KIND_STORE_SHARE_RESPONSE 9

#define DEREC_MESSAGE_KIND_UNPAIR_REQUEST 10

#define DEREC_MESSAGE_KIND_UNPAIR_RESPONSE 11

#define DEREC_MESSAGE_KIND_VERIFY_SHARE_REQUEST 12

#define DEREC_MESSAGE_KIND_VERIFY_SHARE_RESPONSE 13

/**
 * Not a standalone message on the wire, but it crosses this FFI on its own
 * as the `transport_protocol` argument of `create_contact_message` and the
 * `peer_transports` result of `produce_pair_response_message`.
 */
#define DEREC_MESSAGE_KIND_TRANSPORT_PROTOCOL 14

/**
 * Crosses on its own as the `communication_info` argument of the pairing
 * produce calls. See [`DEREC_MESSAGE_KIND_TRANSPORT_PROTOCOL`].
 */
#define DEREC_MESSAGE_KIND_COMMUNICATION_INFO 15

/**
 * Crosses on its own as the `parameter_range` argument of the pairing
 * produce calls. See [`DEREC_MESSAGE_KIND_TRANSPORT_PROTOCOL`].
 */
#define DEREC_MESSAGE_KIND_PARAMETER_RANGE 16

/**
 * Crosses on its own as the `committed_share` argument of
 * `produce_store_share_request_message` and as the `committed_share_bytes`
 * result of `produce_store_share_response_message`.
 */
#define DEREC_MESSAGE_KIND_COMMITTED_DEREC_SHARE 17

/**
 * Numeric flow-kind identifiers — must match the dotnet `FlowKind` enum.
 */
#define FLOW_KIND_PAIRING 0

#define FLOW_KIND_DISCOVERY 1

#define FLOW_KIND_PROTECT_SECRET 2

#define FLOW_KIND_VERIFY_SHARES 3

#define FLOW_KIND_RECOVER_SECRET 4

#define FLOW_KIND_UNPAIR 5

#define FLOW_KIND_UPDATE_CHANNEL_INFO 6

/**
 * Replica catch-up. Takes no parameters: the group and this device's own
 * version are both read from the stores.
 */
#define FLOW_KIND_REPLICA_DISCOVERY 7

/**
 * Remove a member from the replica group. Params:
 * `{ "replica_id": "<decimal>", "memo": "<optional>" }`.
 */
#define FLOW_KIND_UNPAIR_REPLICA 8

/**
 * Opaque handle returned by [`derec_protocol_new`] and consumed by
 * every other entry point in this module. Holds the protocol instance + the
 * per-handle tokio runtime used to drive the async core synchronously.
 *
 * The `inner` protocol is wrapped in [`std::sync::Mutex`] so concurrent
 * FFI calls from different host threads (.NET worker pool, Node.js
 * worker_threads, etc.) are safe by construction. Each entry point
 * locks the mutex for the duration of its call, serializing access to
 * the protocol state — no `&mut DeRecProtocolHandle` is ever
 * materialized, so aliased `&mut` references (which would be immediate
 * undefined behavior) cannot arise even under contention. The tokio
 * `Runtime` itself is `Sync` and accepts `&self` `block_on`, but
 * holding the protocol lock across `block_on` also serializes runtime
 * invocations on the current-thread executor.
 */
typedef struct DeRecProtocolHandle DeRecProtocolHandle;

typedef struct DeRecError {
  int32_t category;
  int32_t code;
  /**
   * Owned C string. Null on success. Released by [`derec_free_error`].
   */
  char *message;
  /**
   * Valid when `code == DEREC_CODE_NON_OK_STATUS`.
   */
  int32_t peer_status;
  /**
   * Owned C string. Null when not applicable. Released by [`derec_free_error`].
   */
  char *peer_memo;
  /**
   * Valid when `code == DEREC_CODE_VERSION_MISMATCH`.
   */
  uint32_t expected;
  /**
   * Valid when `code == DEREC_CODE_VERSION_MISMATCH`.
   */
  uint32_t got;
  /**
   * Whether `channel_id` is set: the error names the channel it is about.
   */
  bool has_channel_id;
  /**
   * The channel the error is about. Valid when `has_channel_id`.
   */
  uint64_t channel_id;
} DeRecError;

typedef struct DeRecBuffer {
  uint8_t *ptr;
  size_t len;
} DeRecBuffer;

typedef struct DeriveChannelKeyResult {
  struct DeRecError error;
  /**
   * The 32-byte key at `to_epoch`. Empty on error.
   */
  struct DeRecBuffer key_bytes;
} DeriveChannelKeyResult;

typedef struct ProduceGetSecretIdsVersionsRequestMessageResult {
  struct DeRecError error;
  struct DeRecBuffer envelope_wire_bytes;
} ProduceGetSecretIdsVersionsRequestMessageResult;

typedef struct ExtractGetSecretIdsVersionsRequestResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * prost-encoded inner `GetSecretIdsVersionsRequestMessage` bytes.
   * Empty buffer when extraction fails. SDK consumers decode this
   * to inspect optional fields such as `reply_to`.
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractGetSecretIdsVersionsRequestResult;

typedef struct ProduceGetSecretIdsVersionsResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer envelope_wire_bytes;
} ProduceGetSecretIdsVersionsResponseMessageResult;

typedef struct ExtractGetSecretIdsVersionsResponseResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `GetSecretIdsVersionsResponseMessage` proto bytes for chaining
   * into [`process_get_secret_ids_versions_response_message`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractGetSecretIdsVersionsResponseResult;

typedef struct ProcessGetSecretIdsVersionsResponseMessageResult {
  struct DeRecError error;
  /**
   * Validated secret list in the format documented at the module level.
   */
  struct DeRecBuffer secret_list_bytes;
} ProcessGetSecretIdsVersionsResponseMessageResult;

typedef struct ApplyTraceIdResult {
  struct DeRecError error;
  /**
   * Re-encoded envelope bytes with `trace_id` overwritten. Empty on error.
   */
  struct DeRecBuffer wire_bytes;
} ApplyTraceIdResult;

typedef struct ReadTraceIdResult {
  struct DeRecError error;
  /**
   * Trace id read off the envelope. Zero on error (also zero if the
   * sender did not set one — the protobuf default is indistinguishable).
   */
  uint64_t trace_id;
} ReadTraceIdResult;

typedef struct ReadSequenceResult {
  struct DeRecError error;
  /**
   * Epoch of the channel key that encrypted the payload. Zero on error.
   */
  uint32_t sequence;
} ReadSequenceResult;

typedef struct EncryptedPayloadResult {
  struct DeRecError error;
  /**
   * The envelope's encrypted `message` field. Empty on error.
   */
  struct DeRecBuffer payload;
} EncryptedPayloadResult;

/**
 * Result of a message JSON codec call. `bytes` is UTF-8 JSON for
 * [`derec_decode_message_json`] and protobuf wire bytes for
 * [`derec_encode_message_json`]; it is empty when `error` is non-zero.
 */
typedef struct DeRecMessageJsonResult {
  struct DeRecError error;
  struct DeRecBuffer bytes;
} DeRecMessageJsonResult;

typedef struct CreateContactMessageResult {
  struct DeRecError error;
  struct DeRecBuffer contact_wire_bytes;
  /**
   * Opaque pairing secret key material. See module docs.
   */
  struct DeRecBuffer secret_key_material;
} CreateContactMessageResult;

typedef struct EncodeContactMessageResult {
  struct DeRecError error;
  /**
   * Proto-encoded `ContactMessage`, ready to publish out of band.
   */
  struct DeRecBuffer wire_bytes;
} EncodeContactMessageResult;

typedef struct DecodeContactMessageResult {
  struct DeRecError error;
  /**
   * UTF-8 JSON object. See [`encode_contact_message`] for the shape.
   */
  struct DeRecBuffer contact_json;
} DecodeContactMessageResult;

typedef struct ProducePairRequestMessageResult {
  struct DeRecError error;
  struct DeRecBuffer request_wire_bytes;
  struct DeRecBuffer initiator_contact_message_wire_bytes;
  /**
   * Opaque pairing secret key material. See module docs.
   */
  struct DeRecBuffer secret_key_material;
} ProducePairRequestMessageResult;

typedef struct ExtractPairRequestResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `PairRequestMessage` proto bytes for chaining into
   * [`produce_pair_response_message`].
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractPairRequestResult;

typedef struct ProducePairResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer response_wire_bytes;
  struct DeRecBuffer peer_transports;
  struct DeRecBuffer shared_key;
  /**
   * Post-handshake rekey channel id the responder is committing to.
   * Callers MUST atomically rename their local channel record from the
   * pre-rekey id (the one passed to `produce_pair_response_message`) to
   * this value as part of accepting the response. Zero on error.
   */
  uint64_t channel_id;
} ProducePairResponseMessageResult;

typedef struct ExtractPairResponseResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `PairResponseMessage` proto bytes for chaining into
   * [`process_pair_response_message`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractPairResponseResult;

/**
 * `shared_key` is populated only on success; empty on peer rejection (see
 * [`crate::ffi::error`]).
 */
typedef struct ProcessPairResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer shared_key;
  /**
   * Post-handshake rekey channel id — already validated against the
   * caller's own derivation. Callers MUST atomically rename their local
   * channel record from the pre-rekey id (the one in the contact) to
   * this value. Zero on error.
   */
  uint64_t channel_id;
} ProcessPairResponseMessageResult;

typedef struct ProducePrePairRequestMessageResult {
  struct DeRecError error;
  /**
   * Serialized outer plaintext `DeRecMessage` envelope carrying a
   * `PrePairRequestMessage`. Ready to send over transport.
   */
  struct DeRecBuffer envelope_wire_bytes;
} ProducePrePairRequestMessageResult;

typedef struct ExtractPrePairRequestResult {
  struct DeRecError error;
  /**
   * Channel identifier decoded from the outer envelope's routing field.
   */
  uint64_t channel_id;
  /**
   * Inner `PrePairRequestMessage` proto bytes for chaining into
   * [`produce_pre_pair_response_message`].
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractPrePairRequestResult;

typedef struct ProducePrePairResponseMessageResult {
  struct DeRecError error;
  /**
   * Serialized outer plaintext `DeRecMessage` envelope carrying a
   * `PrePairResponseMessage`. Ready to send over transport.
   */
  struct DeRecBuffer envelope_wire_bytes;
} ProducePrePairResponseMessageResult;

typedef struct ExtractPrePairResponseResult {
  struct DeRecError error;
  /**
   * Channel identifier decoded from the outer envelope's routing field.
   */
  uint64_t channel_id;
  /**
   * Inner `PrePairResponseMessage` proto bytes for chaining into
   * [`process_pre_pair_response_message`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractPrePairResponseResult;

typedef struct ProducePrePairNoKeysResponseMessageResult {
  struct DeRecError error;
  /**
   * Serialized outer plaintext `DeRecMessage` envelope carrying a
   * `PrePairResponseMessage` with freshly generated public keys.
   */
  struct DeRecBuffer envelope_wire_bytes;
  /**
   * The secret key material generated for this pairing. The caller MUST
   * persist it: the `PairRequestMessage` that follows is encrypted to it.
   */
  struct DeRecBuffer secret_key_material;
} ProducePrePairNoKeysResponseMessageResult;

/**
 * On success the two key buffers hold the validated public keys republished
 * by the contact creator. On failure (status non-Ok, hash mismatch, etc.)
 * both buffers are empty; consult `error`.
 */
typedef struct ProcessPrePairResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer mlkem_encapsulation_key;
  struct DeRecBuffer ecies_public_key;
  /**
   * Nonce echoed from the original `ContactMessage`. Zero on failure.
   */
  uint64_t nonce;
  /**
   * The creator's 32-byte commitment to its fingerprint nonce. Carry it
   * into the contact the pair request is built from, in
   * `fingerprint_commitment`, alongside the two keys.
   */
  struct DeRecBuffer fingerprint_commitment;
} ProcessPrePairResponseMessageResult;

typedef struct PairingFingerprintResult {
  struct DeRecError error;
  /**
   * NUL-terminated UTF-8 fingerprint. Free with
   * [`crate::ffi::common::derec_free_string`]. Null on failure.
   */
  char *fingerprint;
} PairingFingerprintResult;

/**
 * Result type for [`derec_protocol_new`].
 */
typedef struct DeRecProtocolNewResult {
  struct DeRecError error;
  /**
   * On success, the opaque handle. On error, null.
   */
  struct DeRecProtocolHandle *handle;
} DeRecProtocolNewResult;

/**
 * Caller-supplied callbacks for channel persistence.
 *
 * All function pointers are invoked synchronously from the protocol's
 * async core (the FFI shim drives futures with `block_on`). Buffer
 * ownership for any byte payload returned via out-parameters belongs
 * to the caller; the shim copies into a Rust `Vec` and then calls
 * [`Self::free_buffer`] to release the original allocation.
 *
 * Return code convention:
 * - `0` on success
 * - `1` on "not found" (only meaningful for `load`)
 * - any other value indicates a backend failure; the shim wraps it as
 *   [`ChannelStoreError::Backend`]
 *
 * # Addressing a record
 *
 * `load`, `save` and `remove` take a `(channel_id, replica_id)` pair. A
 * `replica_id` of `0` — the value [`derec_library::types::ReplicaId`] reserves as
 * "absent" — addresses the helper channel at `channel_id`.
 *
 * Any other value addresses that member of the replica group, and the member
 * is keyed by **`replica_id` alone**. The accompanying `channel_id` is
 * context, not part of the key: a member moves between channels during an
 * admission handover while remaining the same member, and a lookup that
 * required both to match would miss it exactly when the move needs to be
 * observed. Backends therefore keep two maps — helpers by `channel_id`,
 * members by `replica_id` — not one keyed by the pair.
 *
 * The `bytes` payload of `save`, and the buffer `load` returns, are a
 * JSON-encoded [`derec_library::protocol::types::ChannelRecord`]. `list_helpers` and
 * `list_replicas` return a JSON array of
 * [`derec_library::protocol::types::HelperChannel`] and
 * [`derec_library::protocol::types::ReplicaMember`] respectively.
 *
 * Both listing callbacks receive a `filter` buffer holding a JSON-encoded
 * [`derec_library::protocol::types::HelperFilter`] or
 * [`derec_library::protocol::types::ReplicaFilter`] — an object with `ids`, `status`,
 * `role` and `exclude`, where an empty array or a null `role` restricts
 * nothing. A backend should apply it in its query rather than by listing
 * everything and discarding rows; see
 * [`derec_library::protocol::types::ChannelFilter`]. The library re-applies it to
 * whatever comes back, so ignoring it is slow rather than wrong — but
 * returning fewer rows than it selects is wrong, and undetectable. The buffer is owned
 * by the caller and valid only for the duration of the call.
 *
 * `save_many` receives a JSON array of `[channel_id, replica_id, record]`
 * triples, one per record to save: the ids as decimal strings, addressed
 * the way `save`'s arguments are, and `record` the JSON text `save` receives
 * as its bytes, as a string. The buffer is owned by the caller and valid
 * only for the duration of the call.
 *
 * `remove_many` receives a JSON array of `[channel_id, replica_id]` pairs,
 * the ids as decimal strings, each addressing one record the way `remove`'s
 * arguments do (`replica_id` `"0"` for a helper channel). An entry
 * that names no record is skipped. The buffer is owned by the caller and
 * valid only for the duration of the call.
 *
 * The order `list_replicas` returns is significant in exactly one situation —
 * it selects the successor when the group's source is removed. See
 * [`derec_library::protocol::DeRecChannelStore::replicas`] for the full contract.
 */
typedef struct ChannelStoreCallbacks {
  void *user_data;
  int32_t (*load)(void *user_data,
                  uint64_t secret_id,
                  uint64_t channel_id,
                  uint64_t replica_id,
                  uint8_t **out_ptr,
                  size_t *out_len);
  int32_t (*save)(void *user_data,
                  uint64_t secret_id,
                  uint64_t channel_id,
                  uint64_t replica_id,
                  const uint8_t *bytes,
                  size_t len);
  int32_t (*save_many)(void *user_data,
                       uint64_t secret_id,
                       const uint8_t *records,
                       size_t records_len);
  int32_t (*remove)(void *user_data,
                    uint64_t secret_id,
                    uint64_t channel_id,
                    uint64_t replica_id,
                    uint32_t *out_existed);
  int32_t (*remove_many)(void *user_data,
                         uint64_t secret_id,
                         const uint8_t *queries,
                         size_t queries_len);
  int32_t (*list_helpers)(void *user_data,
                          uint64_t secret_id,
                          const uint8_t *filter,
                          size_t filter_len,
                          uint8_t **out_ptr,
                          size_t *out_len);
  int32_t (*list_replicas)(void *user_data,
                           uint64_t secret_id,
                           const uint8_t *filter,
                           size_t filter_len,
                           uint8_t **out_ptr,
                           size_t *out_len);
  int32_t (*link_channel)(void *user_data, uint64_t secret_id, uint64_t a, uint64_t b);
  int32_t (*linked_channels)(void *user_data,
                             uint64_t secret_id,
                             uint64_t channel_id,
                             uint8_t **out_ptr,
                             size_t *out_len);
  void (*free_buffer)(void *user_data, uint8_t *ptr, size_t len);
} ChannelStoreCallbacks;

/**
 * Caller-supplied callbacks for secret persistence.
 *
 * `load_many` receives the requested channel ids as a JSON array of
 * numbers and returns a JSON array with exactly one entry per requested id,
 * in the same order: the same `{kind, bytes}` record `load` returns, or
 * `null` when nothing of `kind` is stored for that channel. Whether a
 * missing entry is an error is decided by the library, not the callback.
 *
 * `save_many` receives a JSON array of `[channel_id, kind, record]`
 * triples, one per secret to save: the channel id as a decimal string, the
 * kind as the number `save` takes, and `record` the JSON text `save`
 * receives as its bytes, as a string. The buffer is owned by the caller and
 * valid only for the duration of the call.
 *
 * `remove_many` receives a JSON array of `[channel_id, kind]` pairs, the
 * channel id as a decimal string and the kind as the number `remove` takes,
 * each naming one secret to remove. An entry with nothing stored is skipped.
 * The buffer is owned by the caller and valid only for the duration of the
 * call.
 */
typedef struct SecretStoreCallbacks {
  void *user_data;
  int32_t (*load)(void *user_data,
                  uint64_t secret_id,
                  uint64_t channel_id,
                  uint32_t kind,
                  uint8_t **out_ptr,
                  size_t *out_len);
  int32_t (*load_many)(void *user_data,
                       uint64_t secret_id,
                       const uint8_t *channel_ids_json_ptr,
                       size_t channel_ids_json_len,
                       uint32_t kind,
                       uint8_t **out_ptr,
                       size_t *out_len);
  int32_t (*save)(void *user_data,
                  uint64_t secret_id,
                  uint64_t channel_id,
                  uint32_t kind,
                  const uint8_t *bytes,
                  size_t len);
  int32_t (*save_many)(void *user_data,
                       uint64_t secret_id,
                       const uint8_t *entries,
                       size_t entries_len);
  int32_t (*remove)(void *user_data, uint64_t secret_id, uint64_t channel_id, uint32_t kind);
  int32_t (*remove_many)(void *user_data,
                         uint64_t secret_id,
                         const uint8_t *entries,
                         size_t entries_len);
  void (*free_buffer)(void *user_data, uint8_t *ptr, size_t len);
} SecretStoreCallbacks;

/**
 * Caller-supplied callbacks for share persistence. Variable-length
 * arrays (`channel_ids[]`, `versions[]`) cross the FFI as JSON
 * strings, matching the `Vec<u8>` ↔ JSON-array convention used for
 * every other wire-format buffer in this module.
 *
 * A share crosses as the JSON object
 * `{ "secret_id": "<u64>", "version": <u32>, "bytes": [..], "subshares": <u32>, "threshold": <u32> }`.
 * `subshares` is the owner-side subshare count
 * ([`derec_library::protocol::types::Share::subshares`]) and `threshold` the
 * owner-side threshold the version was split with
 * ([`derec_library::protocol::types::Share::threshold`]). Each is omitted when there
 * is none, and absent or `null` reads as none. Store them as given and return
 * them unchanged.
 *
 * `load` and `load_all` return a JSON array of those objects. `load_many`
 * returns a JSON array of `[channel_id, share]` pairs, `channel_id` the
 * decimal string of the channel the share is stored under, so the caller can
 * tell which channel each share came from.
 *
 * `save_many` receives a JSON array of `[channel_id, share]` pairs, the
 * same pairs `load_many` returns: `channel_id` the decimal string of the
 * channel to store the share under, `share` the object above. The buffer is
 * owned by the caller and valid only for the duration of the call.
 *
 * `remove_versions_many` receives a JSON array of `[channel_id, versions]`
 * pairs, `channel_id` a decimal string and `versions` an array of numbers,
 * each naming the versions to remove on that channel. A version that is not
 * stored is skipped. The buffer is owned by the caller and valid only for the
 * duration of the call.
 *
 * `save`, `save_many` and `record_verification` share a return-code
 * convention: `0` is success; `3`/`4`/`10` (the
 * [`DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED`](crate::ffi::error::DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED) /
 * [`DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT`](crate::ffi::error::DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT) /
 * [`DEREC_SHARE_STORE_REFUSED_REJECTED`](crate::ffi::error::DEREC_SHARE_STORE_REFUSED_REJECTED)
 * constants) refuse the call with the matching
 * [`derec_library::protocol::Refusal`] variant; any other non-zero value is an
 * ordinary backend failure. `record_verification` is called once per
 * accepted verification challenge, after the challenged share is found and
 * before the helper answers — see
 * [`derec_library::protocol::DeRecShareStore::record_verification`].
 */
typedef struct ShareStoreCallbacks {
  void *user_data;
  int32_t (*load)(void *user_data,
                  uint64_t secret_id,
                  uint64_t channel_id,
                  const uint8_t *versions_json_ptr,
                  size_t versions_json_len,
                  uint8_t **out_ptr,
                  size_t *out_len);
  int32_t (*load_many)(void *user_data,
                       uint64_t secret_id,
                       const uint8_t *channel_ids_json_ptr,
                       size_t channel_ids_json_len,
                       const uint8_t *versions_json_ptr,
                       size_t versions_json_len,
                       uint8_t **out_ptr,
                       size_t *out_len);
  int32_t (*load_all)(void *user_data,
                      uint64_t secret_id,
                      const uint8_t *channel_ids_json_ptr,
                      size_t channel_ids_json_len,
                      uint8_t **out_ptr,
                      size_t *out_len);
  int32_t (*latest_version)(void *user_data,
                            uint64_t secret_id,
                            uint32_t *out_has_version,
                            uint32_t *out_version);
  int32_t (*save)(void *user_data,
                  uint64_t secret_id,
                  uint64_t channel_id,
                  const uint8_t *share_json_ptr,
                  size_t share_json_len);
  int32_t (*save_many)(void *user_data,
                       uint64_t secret_id,
                       const uint8_t *entries_json_ptr,
                       size_t entries_json_len);
  int32_t (*remove_channel)(void *user_data, uint64_t secret_id, uint64_t channel_id);
  int32_t (*remove_versions)(void *user_data,
                             uint64_t secret_id,
                             uint64_t channel_id,
                             const uint8_t *versions_json_ptr,
                             size_t versions_json_len);
  int32_t (*remove_versions_many)(void *user_data,
                                  uint64_t secret_id,
                                  const uint8_t *entries,
                                  size_t entries_len);
  int32_t (*record_verification)(void *user_data,
                                 uint64_t secret_id,
                                 uint64_t channel_id,
                                 uint32_t version);
  void (*free_buffer)(void *user_data, uint8_t *ptr, size_t len);
} ShareStoreCallbacks;

/**
 * Caller-supplied callbacks for the user-secret store. Methods cross
 * the FFI keyed by `secret_id`; the `UserSecrets` payload travels as a
 * JSON buffer matching [`UserSecretsRecord`]. Its `threshold` is the
 * recorded threshold ([`derec_library::protocol::types::UserSecrets::threshold`]),
 * omitted when there is none; store the buffer as given.
 */
typedef struct UserSecretStoreCallbacks {
  void *user_data;
  /**
   * `load_latest(secret_id, out_ptr, out_len)` — writes the JSON
   * payload (or `out_len = 0` if absent). Caller releases the buffer
   * via `free_buffer`.
   */
  int32_t (*load_latest)(void *user_data, uint64_t secret_id, uint8_t **out_ptr, size_t *out_len);
  /**
   * `save_latest(secret_id, value_json_ptr, value_json_len)`.
   */
  int32_t (*save_latest)(void *user_data,
                         uint64_t secret_id,
                         const uint8_t *value_json_ptr,
                         size_t value_json_len);
  /**
   * `remove(secret_id)` — idempotent.
   */
  int32_t (*remove)(void *user_data, uint64_t secret_id);
  void (*free_buffer)(void *user_data, uint8_t *ptr, size_t len);
} UserSecretStoreCallbacks;

/**
 * Caller-supplied callbacks for orchestrator in-flight state
 * ([`DeRecStateStore`]). The item and key travel as JSON buffers
 * matching [`StateItemRecord`] / [`StateKeyRecord`].
 *
 * # Return codes
 *
 * - `load`: `0` = found (record written), `1` = not found (empty
 *   payload), other = backend failure.
 * - `remove`: `0` = ok (`*out_removed` set to `0` or `1`), other =
 *   backend failure.
 * - `save` / `load_all`: `0` = ok, other = backend failure.
 * - `save_many`: `0` = ok, other = backend failure. The items arrive as a
 *   JSON array of the [`StateItemRecord`]s `save` takes one at a time.
 * - `remove_many`: `0` = ok, other = backend failure. The keys arrive as a
 *   JSON array of the [`StateKeyRecord`]s `remove` takes one at a time; a
 *   key with no row is skipped.
 */
typedef struct StateStoreCallbacks {
  void *user_data;
  int32_t (*save)(void *user_data,
                  uint64_t secret_id,
                  const uint8_t *item_json_ptr,
                  size_t item_json_len);
  int32_t (*save_many)(void *user_data,
                       uint64_t secret_id,
                       const uint8_t *items_json_ptr,
                       size_t items_json_len);
  int32_t (*load)(void *user_data,
                  uint64_t secret_id,
                  const uint8_t *key_json_ptr,
                  size_t key_json_len,
                  uint8_t **out_ptr,
                  size_t *out_len);
  int32_t (*remove)(void *user_data,
                    uint64_t secret_id,
                    const uint8_t *key_json_ptr,
                    size_t key_json_len,
                    uint32_t *out_removed);
  int32_t (*remove_many)(void *user_data,
                         uint64_t secret_id,
                         const uint8_t *keys_json_ptr,
                         size_t keys_json_len);
  int32_t (*load_all)(void *user_data,
                      uint64_t secret_id,
                      uint32_t kind,
                      uint8_t **out_ptr,
                      size_t *out_len);
  void (*free_buffer)(void *user_data, uint8_t *ptr, size_t len);
} StateStoreCallbacks;

/**
 * Caller-supplied transport callback.
 */
typedef struct TransportCallbacks {
  void *user_data;
  /**
   * Deliver `bytes` to a peer reachable at any of `endpoints`.
   *
   * `endpoints` is a length-delimited sequence of encoded
   * `TransportProtocol` messages — each entry preceded by its protobuf
   * varint byte length, the same framing protobuf uses for a repeated
   * embedded message field. They are the endpoints that peer advertised,
   * in the order it offered them, already filtered to those the library
   * will record.
   *
   * The library does not rank them. Which endpoint to dial, and whether
   * to fall back to another when one is unreachable, is the
   * implementation's choice. Return `0` once the message has reached any
   * one of them; non-zero only when it reached none.
   */
  int32_t (*send)(void *user_data,
                  const uint8_t *endpoints_ptr,
                  size_t endpoints_len,
                  const uint8_t *bytes,
                  size_t len);
} TransportCallbacks;

/**
 * Caller-supplied callbacks for a `DeRecCommunicationInfoValidator`.
 *
 * Installed with
 * [`derec_protocol_set_communication_info_validator`](crate::ffi::protocol::handle::config::derec_protocol_set_communication_info_validator).
 */
typedef struct CommunicationInfoValidatorCallbacks {
  void *user_data;
  /**
   * Judge a peer's communication info.
   *
   * `received` is the UTF-8 JSON object `{ "channel_id": "<u64>",
   * "peer_kind": <i32>, "origin": "pair_request" | "pair_response" |
   * "update_channel_info", "entries": { … } }`. Write the answer into
   * `out_ptr`/`out_len` as UTF-8 JSON: `{ "entries": { … } }` to keep
   * those entries, or `{ "rejected": "<reason>" }` to refuse the peer, and
   * return `0`. A non-zero return, or any other answer, refuses the peer:
   * the library cannot tell which entries were meant to be kept.
   */
  int32_t (*validate)(void *user_data,
                      const uint8_t *received_ptr,
                      size_t received_len,
                      uint8_t **out_ptr,
                      size_t *out_len);
  /**
   * Release a buffer `validate` wrote.
   */
  void (*free_buffer)(void *user_data, uint8_t *ptr, size_t len);
} CommunicationInfoValidatorCallbacks;

typedef struct DeRecProtocolVersion {
  uint32_t major;
  uint32_t minor;
} DeRecProtocolVersion;

/**
 * Result type for [`derec_protocol_version_parse`] and
 * `derec_protocol_effective_min_protocol_version`.
 */
typedef struct DeRecProtocolVersionResult {
  struct DeRecError error;
  /**
   * The version. Zeroed on error.
   */
  struct DeRecProtocolVersion version;
} DeRecProtocolVersionResult;

/**
 * Result type for [`derec_protocol_remove_expired_channels`].
 */
typedef struct DeRecRemovedChannelsResult {
  struct DeRecError error;
  /**
   * On success, a heap-owned UTF-8 JSON array of removed channel ids as
   * decimal strings — e.g. `["12","4096"]`. Decimal strings rather than
   * JSON numbers because `u64` ids exceed `Number.MAX_SAFE_INTEGER`;
   * this matches every other id crossing this boundary. Caller releases
   * via [`crate::ffi::common::derec_free_buffer`].
   */
  struct DeRecBuffer channels;
} DeRecRemovedChannelsResult;

/**
 * Result type for entry points that return a `Vec<DeRecEvent>`.
 */
typedef struct DeRecProtocolEventsResult {
  struct DeRecError error;
  /**
   * UTF-8 JSON array of events. See [`crate::ffi::protocol::events`]
   * for the per-variant shape. Caller releases via
   * [`derec_free_buffer`](crate::ffi::common::derec_free_buffer).
   */
  struct DeRecBuffer events_json;
} DeRecProtocolEventsResult;

/**
 * Result of [`derec_protocol_process`].
 *
 * A failed call still carries the events produced before the failure in
 * `events_json`, and names the channel the failing message came from.
 */
typedef struct DeRecProtocolProcessResult {
  struct DeRecError error;
  /**
   * UTF-8 JSON array of events, as on [`DeRecProtocolEventsResult`].
   * Filled on success and on failure.
   */
  struct DeRecBuffer events_json;
  /**
   * Whether `channel_id` is set. False on success and when the bytes
   * were not a decodable envelope.
   */
  bool has_channel_id;
  /**
   * The channel the failing message came from.
   */
  uint64_t channel_id;
} DeRecProtocolProcessResult;

/**
 * Result of [`derec_protocol_restore`].
 *
 * A restore refused because channels already exist at the recovered ids
 * reports which ones in `conflicting_channel_ids_json`, so the application
 * can clear exactly those and retry.
 */
typedef struct DeRecProtocolRestoreResult {
  struct DeRecError error;
  /**
   * UTF-8 JSON array of events, as on [`DeRecProtocolEventsResult`].
   */
  struct DeRecBuffer events_json;
  /**
   * UTF-8 JSON array of decimal-string channel ids. Non-empty only when
   * `error.code` is `DEREC_CODE_RESTORE_CONFLICT`. Caller releases via
   * [`derec_free_buffer`](crate::ffi::common::derec_free_buffer).
   */
  struct DeRecBuffer conflicting_channel_ids_json;
} DeRecProtocolRestoreResult;

/**
 * Result type for fingerprint accessors.
 */
typedef struct DeRecProtocolFingerprintResult {
  struct DeRecError error;
  /**
   * On success, owned C string (heap-allocated). Caller releases via
   * [`crate::ffi::common::derec_free_string`].
   */
  char *fingerprint;
} DeRecProtocolFingerprintResult;

/**
 * Result type for [`derec_protocol_create_contact`].
 */
typedef struct DeRecProtocolCreateContactResult {
  struct DeRecError error;
  /**
   * prost-encoded [`derec_proto::ContactMessage`] on success.
   * Caller releases via [`derec_free_buffer`](crate::ffi::common::derec_free_buffer).
   */
  struct DeRecBuffer contact_wire_bytes;
} DeRecProtocolCreateContactResult;

typedef struct ProduceGetShareRequestMessageResult {
  struct DeRecError error;
  struct DeRecBuffer request_wire_bytes;
} ProduceGetShareRequestMessageResult;

typedef struct ExtractGetShareRequestResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `GetShareRequestMessage` proto bytes for chaining into
   * [`produce_get_share_response_message`].
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractGetShareRequestResult;

typedef struct ProduceGetShareResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer response_wire_bytes;
} ProduceGetShareResponseMessageResult;

typedef struct ExtractGetShareResponseResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `GetShareResponseMessage` proto bytes. Accumulate across helpers
   * and pass to [`recover_from_share_responses`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractGetShareResponseResult;

typedef struct RecoverFromShareResponsesResult {
  struct DeRecError error;
  struct DeRecBuffer secret_data;
} RecoverFromShareResponsesResult;

typedef struct ProtectSecretResult {
  struct DeRecError error;
  /**
   * Committed shares in the format documented at the module level.
   */
  struct DeRecBuffer shares_wire_bytes;
} ProtectSecretResult;

typedef struct ProduceStoreShareRequestMessageResult {
  struct DeRecError error;
  struct DeRecBuffer wire_bytes;
} ProduceStoreShareRequestMessageResult;

typedef struct ExtractStoreShareRequestResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `StoreShareRequestMessage` proto bytes for chaining into
   * [`produce_store_share_response_message`].
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractStoreShareRequestResult;

/**
 * `committed_share_bytes` is the serialized [`CommittedDeRecShare`] the
 * helper should persist locally for later recovery responses.
 */
typedef struct ProduceStoreShareResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer wire_bytes;
  struct DeRecBuffer committed_share_bytes;
  uint64_t secret_id;
  uint32_t version;
} ProduceStoreShareResponseMessageResult;

typedef struct ExtractStoreShareResponseResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `StoreShareResponseMessage` proto bytes for chaining into
   * [`process_store_share_response_message`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractStoreShareResponseResult;

typedef struct ProcessStoreShareResponseMessageResult {
  struct DeRecError error;
} ProcessStoreShareResponseMessageResult;

typedef struct ProduceUnpairRequestMessageResult {
  struct DeRecError error;
  struct DeRecBuffer request_wire_bytes;
} ProduceUnpairRequestMessageResult;

typedef struct ExtractUnpairRequestResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Decrypted memo. Release with `derec_free_string`.
   */
  char *memo;
  /**
   * prost-encoded inner `UnpairRequestMessage` bytes. SDK consumers
   * decode this to inspect optional fields such as `reply_to`.
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractUnpairRequestResult;

typedef struct ProduceUnpairResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer response_wire_bytes;
} ProduceUnpairResponseMessageResult;

typedef struct ExtractUnpairResponseResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `UnpairResponseMessage` proto bytes for chaining into
   * [`process_unpair_response_message`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractUnpairResponseResult;

typedef struct ProcessUnpairResponseResult {
  struct DeRecError error;
} ProcessUnpairResponseResult;

typedef struct ProduceVerifyShareRequestMessageResult {
  struct DeRecError error;
  struct DeRecBuffer request_wire_bytes;
} ProduceVerifyShareRequestMessageResult;

typedef struct ExtractVerifyShareRequestResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `VerifyShareRequestMessage` proto bytes for chaining into
   * [`produce_verify_share_response_message`].
   */
  struct DeRecBuffer request_proto_bytes;
} ExtractVerifyShareRequestResult;

typedef struct ProduceVerifyShareResponseMessageResult {
  struct DeRecError error;
  struct DeRecBuffer response_wire_bytes;
} ProduceVerifyShareResponseMessageResult;

typedef struct ExtractVerifyShareResponseResult {
  struct DeRecError error;
  uint64_t channel_id;
  /**
   * Inner `VerifyShareResponseMessage` proto bytes for chaining into
   * [`process_verify_share_response_message`].
   */
  struct DeRecBuffer response_proto_bytes;
} ExtractVerifyShareResponseResult;

/**
 * `is_valid` is meaningful only on success. Peer rejection surfaces on
 * `error` (see [`crate::ffi::error`]).
 */
typedef struct VerifyShareResponseResult {
  struct DeRecError error;
  bool is_valid;
} VerifyShareResponseResult;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * The channel key at `to_epoch`, derived forward from `key`, the key at
 * `epoch`.
 *
 * Mirrors [`ChannelKeyDerive::derive`]: `to_epoch` below `epoch`, or
 * more than [`ChannelKeyDerive::MAX_DERIVE_STEPS`] above it, is
 * refused as invalid input.
 *
 * # Safety
 *
 * `key_ptr` must point to a readable byte range of length `key_len`.
 */
struct DeriveChannelKeyResult derive_channel_key(const uint8_t *key_ptr,
                                                 size_t key_len,
                                                 uint32_t epoch,
                                                 uint32_t to_epoch);

/**
 * Releases a [`DeRecBuffer`] previously returned by the SDK.
 *
 * Safe to call with a null pointer.
 *
 * # Safety
 *
 * `ptr` must have been allocated by the DeRec SDK and `len` must match the
 * original allocation length.
 */
void derec_free_buffer(uint8_t *ptr, size_t len);

/**
 * Releases a standalone C string previously returned by the SDK.
 *
 * For strings owned by a [`crate::ffi::error::DeRecError`], use
 * [`crate::ffi::error::derec_free_error`] which releases both owned strings
 * in one call. Safe to call with a null pointer.
 *
 * # Safety
 *
 * `ptr` must have been allocated by the DeRec SDK.
 */
void derec_free_string(char *ptr);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceGetSecretIdsVersionsRequestMessageResult produce_get_secret_ids_versions_request_message(uint64_t channel_id,
                                                                                                       const uint8_t *shared_key_ptr,
                                                                                                       size_t shared_key_len,
                                                                                                       uint32_t epoch,
                                                                                                       const uint8_t *reply_to_ptr,
                                                                                                       size_t reply_to_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractGetSecretIdsVersionsRequestResult extract_get_secret_ids_versions_request(const uint8_t *request_ptr,
                                                                                        size_t request_len,
                                                                                        const uint8_t *shared_key_ptr,
                                                                                        size_t shared_key_len);

/**
 * `secret_list_ptr` / `secret_list_len` must follow the binary format
 * documented at the module level.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceGetSecretIdsVersionsResponseMessageResult produce_get_secret_ids_versions_response_message(uint64_t channel_id,
                                                                                                         const uint8_t *secret_list_ptr,
                                                                                                         size_t secret_list_len,
                                                                                                         const uint8_t *shared_key_ptr,
                                                                                                         size_t shared_key_len,
                                                                                                         uint32_t epoch);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractGetSecretIdsVersionsResponseResult extract_get_secret_ids_versions_response(const uint8_t *response_ptr,
                                                                                          size_t response_len,
                                                                                          const uint8_t *shared_key_ptr,
                                                                                          size_t shared_key_len);

/**
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by
 * [`extract_get_secret_ids_versions_response`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessGetSecretIdsVersionsResponseMessageResult process_get_secret_ids_versions_response_message(const uint8_t *response_proto_ptr,
                                                                                                         size_t response_proto_len);

/**
 * Overwrite `trace_id` on an already-produced envelope and return the
 * re-encoded bytes.
 *
 * Mirrors [`derec_library::derec_message::apply_trace_id`]. Useful for FFI consumers
 * using primitives directly: the `produce_*_request_message` family emits
 * envelopes with `trace_id = 0`, so callers who want correlation produce +
 * then call this. The orchestrator does this automatically end-to-end.
 *
 * # Safety
 *
 * `envelope_ptr` must point to a readable byte range of length `envelope_len`.
 */
struct ApplyTraceIdResult apply_trace_id_to_envelope(const uint8_t *envelope_ptr,
                                                     size_t envelope_len,
                                                     uint64_t trace_id);

/**
 * Read `trace_id` off an envelope without touching the encrypted inner
 * payload. Pair with [`apply_trace_id_to_envelope`] for primitive-level
 * request/response correlation.
 *
 * # Safety
 *
 * `envelope_ptr` must point to a readable byte range of length `envelope_len`.
 */
struct ReadTraceIdResult read_trace_id_from_envelope(const uint8_t *envelope_ptr,
                                                     size_t envelope_len);

/**
 * Read `sequence` off an envelope without touching the encrypted inner
 * payload: the epoch of the channel key that encrypted it.
 *
 * Mirrors [`derec_library::derec_message::read_sequence`]. A caller using primitives
 * directly reads it to pick the key to pass to an `extract_*` call, deriving
 * it forward with `derive_channel_key` when the epoch is newer than the key
 * it holds.
 *
 * # Safety
 *
 * `envelope_ptr` must point to a readable byte range of length `envelope_len`.
 */
struct ReadSequenceResult read_sequence_from_envelope(const uint8_t *envelope_ptr,
                                                      size_t envelope_len);

/**
 * Read the encrypted `message` field off an envelope, without the channel
 * key: the part of an envelope the application's duplicate detection can
 * key on.
 *
 * Mirrors [`derec_library::derec_message::encrypted_payload`].
 *
 * # Safety
 *
 * `envelope_ptr` must point to a readable byte range of length `envelope_len`.
 */
struct EncryptedPayloadResult encrypted_payload_from_envelope(const uint8_t *envelope_ptr,
                                                              size_t envelope_len);

/**
 * Releases the owned strings carried by a [`DeRecError`]. After
 * returning, `error.message` and `error.peer_memo` are both null —
 * an accidental second call is a safe no-op.
 *
 * # Safety
 *
 * `error` must either be null (in which case this function is a
 * no-op) or point to a fully-initialized [`DeRecError`] produced by
 * the DeRec SDK. The function takes the value by pointer so it can
 * null out `message` and `peer_memo` after freeing them, neutralizing
 * the obvious double-free vector that a by-value signature creates
 * — callers that re-invoke `derec_free_error` on the same struct
 * then see a null-pointer no-op instead of corrupting the heap.
 */
void derec_free_error(struct DeRecError *error);

/**
 * Static NUL-terminated name for a `DEREC_CATEGORY_*` value.
 *
 * Returns `"unknown"` for unrecognized values. The returned pointer has
 * static lifetime and must **not** be freed.
 */
const char *derec_error_category_name(int32_t category);

/**
 * Static NUL-terminated name for a `DEREC_CODE_*` value.
 *
 * Returns `"unknown"` for unrecognized values. The returned pointer has
 * static lifetime and must **not** be freed.
 */
const char *derec_error_code_name(int32_t code);

/**
 * Decodes protobuf wire bytes into the JSON mirror of `kind`.
 *
 * The returned buffer is UTF-8 JSON and must be released with
 * `derec_free_buffer`.
 *
 * # Safety
 *
 * `proto_ptr` must point to `proto_len` readable bytes, or be null with
 * `proto_len` zero.
 */
struct DeRecMessageJsonResult derec_decode_message_json(int32_t kind,
                                                        const uint8_t *proto_ptr,
                                                        size_t proto_len);

/**
 * Encodes the JSON mirror of `kind` into protobuf wire bytes.
 *
 * The returned buffer must be released with `derec_free_buffer`.
 *
 * # Safety
 *
 * `json_ptr` must point to `json_len` readable bytes, or be null with
 * `json_len` zero.
 */
struct DeRecMessageJsonResult derec_encode_message_json(int32_t kind,
                                                        const uint8_t *json_ptr,
                                                        size_t json_len);

/**
 * Single entry point for all three modes:
 * - `contact_mode == 0` (`INLINE_KEYS`) — keys inlined in contact.
 * - `contact_mode == 1` (`HASHED_KEYS`) — binding hash inlined; keys via PrePair.
 * - `contact_mode == 2` (`NO_KEYS`) — no key material; keys generated on the
 *   fly by the responder when the `PrePairRequest` arrives.
 *
 * `has_nonce == 0` lets the library generate a fresh random `u64`.
 * `has_nonce == 1` uses the supplied `nonce` value verbatim; required for
 * `NO_KEYS` where callers typically pick a small human-typable value.
 *
 * On success `secret_key_material` is populated for `INLINE_KEYS` and
 * `HASHED_KEYS`; it is empty for `NO_KEYS` (no keys exist at
 * contact-creation time).
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct CreateContactMessageResult create_contact_message(uint64_t channel_id,
                                                         int32_t contact_mode,
                                                         const uint8_t *transport_protocols_ptr,
                                                         size_t transport_protocols_len,
                                                         uint32_t has_nonce,
                                                         uint64_t nonce);

/**
 * Encodes a JSON [`ContactMessageDto`] to `ContactMessage` proto wire bytes.
 * See [`derec_library::primitives::pairing::request::encode_contact`].
 *
 * The JSON shape is [`ContactMessageDto`]'s serde representation with one
 * adjustment applied at this seam: `channel_id` and `nonce` are decimal
 * strings, matching the `u64`-as-decimal-string convention every other FFI
 * JSON payload uses (see [`crate::ffi::protocol::flow`]) because a host
 * whose numbers are IEEE-754 doubles cannot round-trip a full-width `u64`.
 * A plain JSON number is also accepted for either field.
 *
 * # Safety
 *
 * `contact_json_ptr` must point to a readable range of `contact_json_len`
 * bytes (or be null with `len == 0`).
 */
struct EncodeContactMessageResult encode_contact_message(const uint8_t *contact_json_ptr,
                                                         size_t contact_json_len);

/**
 * Decodes proto-encoded `ContactMessage` wire bytes into the JSON
 * [`ContactMessageDto`] shape described on [`encode_contact_message`].
 * See [`derec_library::primitives::pairing::request::decode_contact`].
 *
 * # Safety
 *
 * `contact_wire_ptr` must point to a readable range of `contact_wire_len`
 * bytes (or be null with `len == 0`).
 */
struct DecodeContactMessageResult decode_contact_message(const uint8_t *contact_wire_ptr,
                                                         size_t contact_wire_len);

/**
 * `communication_info_ptr` may be null / zero-length to indicate no
 * communication info; otherwise it must be serialized [`CommunicationInfo`]
 * proto bytes. `parameter_range_ptr` follows the same convention and
 * carries serialized [`derec_proto::ParameterRange`] bytes.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProducePairRequestMessageResult produce_pair_request_message(int32_t sender_kind,
                                                                    const uint8_t *transport_protocols_ptr,
                                                                    size_t transport_protocols_len,
                                                                    const uint8_t *contact_message_ptr,
                                                                    size_t contact_message_len,
                                                                    const uint8_t *communication_info_ptr,
                                                                    size_t communication_info_len,
                                                                    const uint8_t *parameter_range_ptr,
                                                                    size_t parameter_range_len);

/**
 * `parameter_range_ptr` may be null / zero-length to declare no parameter
 * range; otherwise it must be serialized [`derec_proto::ParameterRange`]
 * proto bytes. See [`derec_library::primitives::pairing::request::extract`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractPairRequestResult extract_pair_request(const uint8_t *request_ptr,
                                                     size_t request_len,
                                                     const uint8_t *secret_key_material_ptr,
                                                     size_t secret_key_material_len,
                                                     const uint8_t *parameter_range_ptr,
                                                     size_t parameter_range_len);

/**
 * `request_proto_ptr` / `request_proto_len` must be the `request_proto_bytes`
 * returned by [`extract_pair_request`]. `communication_info_ptr` may be null /
 * zero-length to indicate no communication info.
 *
 * `parameter_range_ptr` may be null / zero-length to indicate no
 * parameter range; otherwise it must be serialized
 * [`derec_proto::ParameterRange`] proto bytes.
 *
 * The handshake key combines the ML-KEM and ECDH shared secrets by binding
 * the ciphertexts; answer a requester that speaks a protocol version before
 * 1.0 with [`produce_pair_response_message_legacy`]. See
 * [`derec_library::primitives::pairing::response::produce`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProducePairResponseMessageResult produce_pair_response_message(uint64_t channel_id,
                                                                      const uint8_t *request_proto_ptr,
                                                                      size_t request_proto_len,
                                                                      const uint8_t *secret_key_material_ptr,
                                                                      size_t secret_key_material_len,
                                                                      const uint8_t *communication_info_ptr,
                                                                      size_t communication_info_len,
                                                                      const uint8_t *parameter_range_ptr,
                                                                      size_t parameter_range_len,
                                                                      uint32_t unsafe_connection);

/**
 * [`produce_pair_response_message`] for a requester that speaks a protocol
 * version before 1.0: the handshake key is the ML-KEM shared secret XOR the
 * ECDH shared secret, the only combiner those versions know.
 *
 * Deprecated: removed once protocol versions before 1.0 are no longer
 * supported. See
 * [`derec_library::primitives::pairing::response::produce_legacy`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProducePairResponseMessageResult produce_pair_response_message_legacy(uint64_t channel_id,
                                                                             const uint8_t *request_proto_ptr,
                                                                             size_t request_proto_len,
                                                                             const uint8_t *secret_key_material_ptr,
                                                                             size_t secret_key_material_len,
                                                                             const uint8_t *communication_info_ptr,
                                                                             size_t communication_info_len,
                                                                             const uint8_t *parameter_range_ptr,
                                                                             size_t parameter_range_len,
                                                                             uint32_t unsafe_connection);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractPairResponseResult extract_pair_response(const uint8_t *response_ptr,
                                                       size_t response_len,
                                                       const uint8_t *secret_key_material_ptr,
                                                       size_t secret_key_material_len);

/**
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by [`extract_pair_response`].
 *
 * `parameter_range_ptr` may be null / zero-length to declare no parameter
 * range; otherwise it must be serialized [`derec_proto::ParameterRange`]
 * proto bytes. See [`derec_library::primitives::pairing::response::process`].
 *
 * The handshake key combines the ML-KEM and ECDH shared secrets by binding
 * the ciphertexts; finish a pairing with a contact creator that speaks a
 * protocol version before 1.0 with [`process_pair_response_message_legacy`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessPairResponseMessageResult process_pair_response_message(const uint8_t *contact_message_ptr,
                                                                      size_t contact_message_len,
                                                                      const uint8_t *response_proto_ptr,
                                                                      size_t response_proto_len,
                                                                      const uint8_t *secret_key_material_ptr,
                                                                      size_t secret_key_material_len,
                                                                      const uint8_t *parameter_range_ptr,
                                                                      size_t parameter_range_len);

/**
 * [`process_pair_response_message`] for a contact creator that speaks a
 * protocol version before 1.0: the handshake key is the ML-KEM shared secret
 * XOR the ECDH shared secret, the only combiner those versions know.
 *
 * Deprecated: removed once protocol versions before 1.0 are no longer
 * supported. See
 * [`derec_library::primitives::pairing::response::process_legacy`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessPairResponseMessageResult process_pair_response_message_legacy(const uint8_t *contact_message_ptr,
                                                                             size_t contact_message_len,
                                                                             const uint8_t *response_proto_ptr,
                                                                             size_t response_proto_len,
                                                                             const uint8_t *secret_key_material_ptr,
                                                                             size_t secret_key_material_len,
                                                                             const uint8_t *parameter_range_ptr,
                                                                             size_t parameter_range_len);

/**
 * Builds a plaintext `PrePairRequestMessage` envelope. Used by the scanner
 * when the contact was sent with `contact_mode == HASHED_KEYS`. The envelope
 * is unencrypted — no shared key exists yet — so the caller does not pass
 * secret key material here.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProducePrePairRequestMessageResult produce_pre_pair_request_message(const uint8_t *transport_protocols_ptr,
                                                                           size_t transport_protocols_len,
                                                                           const uint8_t *contact_message_ptr,
                                                                           size_t contact_message_len);

/**
 * Decodes a plaintext `PrePairRequestMessage` envelope.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractPrePairRequestResult extract_pre_pair_request(const uint8_t *envelope_ptr,
                                                            size_t envelope_len);

/**
 * Builds a plaintext `PrePairResponseMessage` envelope republishing the
 * initiator's public keys. The keys come from `secret_key_material` (which
 * retains them alongside the secrets in `HASHED_KEYS` flows).
 *
 * `request_proto_ptr` / `request_proto_len` must be the `request_proto_bytes`
 * returned by [`extract_pre_pair_request`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProducePrePairResponseMessageResult produce_pre_pair_response_message(uint64_t channel_id,
                                                                             const uint8_t *request_proto_ptr,
                                                                             size_t request_proto_len,
                                                                             const uint8_t *secret_key_material_ptr,
                                                                             size_t secret_key_material_len);

/**
 * Decodes a plaintext `PrePairResponseMessage` envelope.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractPrePairResponseResult extract_pre_pair_response(const uint8_t *envelope_ptr,
                                                              size_t envelope_len);

/**
 * Contact-creator side of a `NO_KEYS` pairing: generates key material and
 * answers the `PrePairRequestMessage` with its public half.
 *
 * The caller MUST first match the request's `nonce` against the contact it
 * issued — the only thing that authenticates a `NO_KEYS` request — and MUST
 * keep the resulting channel unusable until both sides confirm
 * [`pairing_fingerprint`] out of band.
 *
 * `request_proto_ptr` / `request_proto_len` must be the `request_proto_bytes`
 * returned by [`extract_pre_pair_request`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProducePrePairNoKeysResponseMessageResult produce_pre_pair_no_keys_response_message(uint64_t channel_id,
                                                                                           const uint8_t *request_proto_ptr,
                                                                                           size_t request_proto_len);

/**
 * Scanner side of a `NO_KEYS` pairing: accepts the contact creator's public
 * keys. There is no binding hash to check them against, so the channel this
 * leads to MUST stay unusable until both sides confirm
 * [`pairing_fingerprint`] out of band.
 *
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by [`extract_pre_pair_response`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessPrePairResponseMessageResult process_pre_pair_no_keys_response_message(const uint8_t *contact_message_ptr,
                                                                                     size_t contact_message_len,
                                                                                     const uint8_t *response_proto_ptr,
                                                                                     size_t response_proto_len);

/**
 * The human-readable fingerprint of a pairing's shared key. See
 * [`derec_library::primitives::pairing::fingerprint`].
 *
 * # Safety
 *
 * `shared_key_ptr` must point to `shared_key_len` readable bytes.
 */
struct PairingFingerprintResult pairing_fingerprint(const uint8_t *shared_key_ptr,
                                                    size_t shared_key_len);

/**
 * Scanner-side: validates a decoded `PrePairResponseMessage` against the
 * original `ContactMessage`'s SHA-384 binding hash. On success returns the
 * validated public keys and echoed nonce. On any failure (non-Ok status,
 * hash mismatch, nonce mismatch, missing fields) returns an error and
 * empty buffers.
 *
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by [`extract_pre_pair_response`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessPrePairResponseMessageResult process_pre_pair_response_message(const uint8_t *contact_message_ptr,
                                                                             size_t contact_message_len,
                                                                             const uint8_t *response_proto_ptr,
                                                                             size_t response_proto_len);

/**
 * Constructs a [`derec_library::protocol::DeRecProtocol`] with scalar config
 * bundled as JSON, for FFI callers that cannot pass many native
 * arguments in a single call — e.g. Go via `purego` (no cgo), which
 * panics with "too many stack arguments" past a handful of
 * parameters. Scalar configuration is bundled into a single JSON
 * buffer; `communication_info` travels either in that JSON or as a
 * separate proto-encoded `CommunicationInfo` buffer; the 6 store/transport callback structs
 * and the optional communication-info validator are still passed as individual pointers, since purego marshals
 * pointer-sized arguments natively.
 *
 * `config_json` is a JSON object holding `secret_id` plus the canonical
 * [`DeRecProtocolConfig`] JSON, all field names `snake_case`. `secret_id`
 * is the only required field. The rest is parsed as a
 * [`DeRecProtocolConfig`] and applied with
 * [`derec_library::protocol::DeRecProtocolBuilder::with_config`]: an omitted field
 * keeps [`derec_library::protocol::DeRecProtocolBuilder::new`]'s own default for
 * that setting, and a field that is present is used as given, including
 * `0`, and validated by the builder. A key the config does not define is
 * rejected with `DEREC_CODE_FFI_BAD_PROTO` rather than ignored.
 *
 * ```json
 * {
 *   "secret_id": "12345678901234567890",
 *   "own_transports": [{ "uri": "https://example.com/derec", "protocol": "https" }],
 *   "threshold": 3,
 *   "auto_respond_on_failure": false,
 *   "key_rotation": "off",
 *   "sharing_after_pairing": true,
 *   "discovery_after_pairing": false,
 *   "unpair_ack": 0,
 *   "auto_reply_to": false,
 *   "auto_accept": {
 *     "pairing": false,
 *     "pre_pair": false,
 *     "store_share": false,
 *     "verify_share": false,
 *     "discovery": false,
 *     "get_share": false,
 *     "unpair": false,
 *     "update_channel_info": false
 *   },
 *   "timeouts": {
 *     "inbound_message_secs": 300,
 *     "sharing_round_secs": 60,
 *     "unpair_ack_secs": 60,
 *     "get_share_response_secs": 300,
 *     "pairing_secs": 30,
 *     "expired_channels": { "enabled": true, "timeout_in_secs": 300 }
 *   },
 *   "unsafe_connection": false,
 *   "replica_id": null,
 *   "parameter_range": {
 *     "min_share_size": 0,
 *     "max_share_size": 0,
 *     "min_time_between_verifications": 0,
 *     "max_time_between_verifications": 0,
 *     "min_time_between_share_updates": 0,
 *     "max_time_between_share_updates": 0,
 *     "min_unresponsive_deletion_timeout": 0,
 *     "max_unresponsive_deletion_timeout": 0,
 *     "min_unresponsive_deactivation_timeout": 0,
 *     "max_unresponsive_deactivation_timeout": 0
 *   },
 *   "max_subshares": null
 * }
 * ```
 *
 * - `secret_id`: decimal-string `u64`.
 * - `own_transports`: every endpoint this application serves, in
 *   preference order — the order decides which of a peer's offered
 *   endpoints is used. `protocol` is its name (`"https"`, `"grpc"`) or
 *   its `derec_proto::Protocol` discriminant (`0`, `1`). Each entry is validated, and
 *   two entries of the same protocol are rejected. An unknown discriminant
 *   or an invalid URI is rejected with `DEREC_CODE_TRANSPORT_INVALID`.
 *   Required: an absent or empty list is refused, since a node with no
 *   endpoint cannot be reached by any peer.
 * - `threshold`: omitted means [`derec_library::protocol::DEFAULT_THRESHOLD`]. A
 *   `threshold` below `2` is rejected with `DEREC_CODE_INVALID_INPUT`.
 * - `unpair_ack`: `0` / `"required"` = Required, `1` / `"not_required"` =
 *   NotRequired; omitted means Required.
 *   Any other value is rejected with `DEREC_CODE_FFI_INVALID_ENUM`.
 * - `auto_respond_on_failure` / `auto_reply_to`: omitted means `false`.
 * - `key_rotation`: `"off"`, `"preferred"` or `"required"`. Unless `"off"`,
 *   each helper channel whose helper follows rotation advances one key epoch
 *   in every sharing round that reaches the threshold, and the replica group
 *   channel on every publish to replicas, in both cases only while every
 *   replica group member follows rotation too; `"required"` also refuses a
 *   pairing with a peer that cannot follow. Omitted means `"off"`.
 * - `sharing_after_pairing`: whether a completed pairing with a helper
 *   starts a sharing round on its own; omitted means `true`.
 * - `discovery_after_pairing`: whether a completed pairing with a helper
 *   sends it a Discovery request on its own; omitted means `false`.
 * - `timeouts`: the four waiting periods, in whole seconds. Each field is
 *   optional and omitted means the [`derec_library::protocol::types::Timeouts`]
 *   default. `expired_channels` is the automatic removal of `Pending`
 *   channels; both of its fields are always sent, and when `enabled` is
 *   `false` the timeout is ignored by the library.
 * - `unsafe_connection`: accept plaintext `http://` and `grpc://`
 *   endpoints. Development only; omitted means `false`.
 * - `replica_id`: decimal-string `u64`, or absent/`null` for "no
 *   replica id".
 * - `auto_accept`: each flow is individually optional; an omitted flow
 *   takes [`derec_library::protocol::AutoAcceptPolicy::default()`]'s value.
 * - `parameter_range`: the bounds advertised during pair negotiation,
 *   mirroring [`derec_proto::ParameterRange`]. Optional object; every bound
 *   is optional, omitted means `0` ("no constraint"), and each may be a JSON
 *   number or a decimal string.
 * - `communication_info`: optional flat JSON object of string keys to
 *   string values. Mutually exclusive with a non-empty
 *   `communication_info_ptr` buffer; omitted with an empty buffer means
 *   no entries.
 * - `max_subshares`: decimal-string `u64` capping the total subshares one
 *   sharing round may split the secret into, or absent/`null` for no cap.
 *   A cap below `threshold` is rejected by the builder with
 *   `DEREC_CODE_INVALID_INPUT`; a round over the cap fails with
 *   `DEREC_CODE_TOO_MANY_SUBSHARES`.
 *
 * # Safety
 *
 * - `config_json_ptr` must be valid for reads of `config_json_len`
 *   bytes.
 * - `communication_info_ptr` must be valid for reads of
 *   `communication_info_len` bytes when the length is non-zero.
 * - Each of the 6 store and transport callback pointers is null, or valid
 *   for reads of its pointee struct and outliving the returned handle. A
 *   null one is refused with `DEREC_CODE_INVALID_INPUT`, naming the missing
 *   store or transport.
 * - `communication_info_validator_cb` is null for no validator, or valid
 *   for reads of its pointee struct, whose `user_data` outlives the
 *   returned handle; see
 *   [`derec_protocol_set_communication_info_validator`](config::derec_protocol_set_communication_info_validator).
 * - The caller must invoke [`derec_protocol_free`] exactly once to
 *   release the returned handle.
 */
struct DeRecProtocolNewResult derec_protocol_new(const uint8_t *config_json_ptr,
                                                 size_t config_json_len,
                                                 const uint8_t *communication_info_ptr,
                                                 size_t communication_info_len,
                                                 const struct ChannelStoreCallbacks *channel_store_cb,
                                                 const struct SecretStoreCallbacks *secret_store_cb,
                                                 const struct ShareStoreCallbacks *share_store_cb,
                                                 const struct UserSecretStoreCallbacks *user_secret_store_cb,
                                                 const struct StateStoreCallbacks *state_store_cb,
                                                 const struct TransportCallbacks *transport_cb,
                                                 const struct CommunicationInfoValidatorCallbacks *communication_info_validator_cb);

/**
 * Release a handle previously returned by [`derec_protocol_new`].
 * Safe to call with a null pointer.
 *
 * # Safety
 *
 * `handle` must satisfy ALL of:
 *
 * - It is a pointer previously returned by [`derec_protocol_new`],
 *   or it is null.
 * - It has not already been freed (no double-free).
 * - **No other thread is executing any `derec_protocol_*` function on
 *   this handle while this call is in flight.** The interior
 *   [`std::sync::Mutex`] protects against aliased `&mut` references
 *   *within* the live allocation, but it cannot protect the
 *   allocation itself from being dropped — a concurrent
 *   `derec_protocol_process` / `accept` / `set_*` call that holds
 *   the lock would be reading freed memory the moment this function
 *   returns. Host bindings (.NET `Dispose`, Node.js / WASM
 *   teardown) are responsible for draining or cancelling in-flight
 *   calls before invoking `derec_protocol_free`.
 */
void derec_protocol_free(struct DeRecProtocolHandle *handle);

/**
 * Replace this node's local `communication_info` map. Does not contact
 * peers — follow up with `start(FlowKind::UpdateChannelInfo)` to
 * propagate. The body is the same JSON wire shape used elsewhere on
 * the FFI: a UTF-8 JSON object with string keys + string values.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `info_json_ptr`/`info_json_len` must
 * describe a readable byte range. Concurrent calls on the same
 * handle from different threads are safe: the handle's internal
 * mutex serializes them.
 */
struct DeRecError derec_protocol_set_communication_info(struct DeRecProtocolHandle *handle,
                                                        const uint8_t *info_json_ptr,
                                                        size_t info_json_len);

/**
 * Install, replace or, with a null `callbacks`, remove the check on the
 * communication info every peer sends. See
 * [`CommunicationInfoValidatorCallbacks`] for the JSON it is given and
 * answers, and
 * [`derec_library::protocol::DeRecCommunicationInfoValidator`] for when it is
 * called and what its answer does.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `callbacks` is null, or valid for reads of
 * a [`CommunicationInfoValidatorCallbacks`]; it is copied, and its
 * `user_data` must stay valid until the validator is replaced, removed or
 * the handle freed. Concurrent calls on the same handle from different
 * threads are safe: the handle's internal mutex serializes them.
 */
struct DeRecError derec_protocol_set_communication_info_validator(struct DeRecProtocolHandle *handle,
                                                                  const struct CommunicationInfoValidatorCallbacks *callbacks);

/**
 * Replace every endpoint this node advertises, in preference order.
 *
 * The runtime counterpart to the `own_transports` array accepted by
 * [`super::derec_protocol_new`]. A device serves at most one endpoint per
 * protocol, so this list is a preference order over distinct protocols and
 * two entries of the same protocol are rejected. Body is the same JSON
 * shape that config array uses — `[{"uri": "...", "protocol": "https"}, ...]`,
 * with `protocol` as its name or its `derec_proto::Protocol` discriminant.
 *
 * Every entry is validated before any is stored, so a malformed URI
 * leaves the previous set intact rather than half-applied.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `json_ptr`/`json_len` must describe a
 * readable byte range. Concurrent calls on the same handle from
 * different threads are safe: the handle's internal mutex serializes
 * them.
 */
struct DeRecError derec_protocol_set_own_transports(struct DeRecProtocolHandle *handle,
                                                    const uint8_t *json_ptr,
                                                    size_t json_len);

/**
 * The lowest protocol version this device advertises as its minimum. See
 * [`derec_library::protocol::DeRecProtocol::effective_min_protocol_version`].
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. Concurrent calls on the same handle
 * from different threads are safe: the handle's internal mutex
 * serializes them.
 */
struct DeRecProtocolVersionResult derec_protocol_effective_min_protocol_version(struct DeRecProtocolHandle *handle);

/**
 * Remove `Pending` channels older than `older_than_secs`. See
 * [`derec_library::protocol::DeRecProtocol::remove_expired_channels`] for the
 * semantics, including the strict `>` age boundary.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. Concurrent calls on the same handle
 * from different threads are safe: the handle's internal mutex
 * serializes them.
 */
struct DeRecRemovedChannelsResult derec_protocol_remove_expired_channels(struct DeRecProtocolHandle *handle,
                                                                         uint64_t older_than_secs);

/**
 * Start a new flow. `flow_kind` matches the constants in
 * [`crate::ffi::protocol::flow`]. `params_json_*` is a UTF-8 JSON blob
 * shaped to the matching `*ParamsJson` struct in that module.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `params_json_ptr`/`params_json_len`
 * must describe a readable byte range.
 */
struct DeRecProtocolEventsResult derec_protocol_start(struct DeRecProtocolHandle *handle,
                                                      uint32_t flow_kind,
                                                      const uint8_t *params_json_ptr,
                                                      size_t params_json_len);

/**
 * Process an inbound `DeRecMessage` envelope. See
 * [`derec_library::protocol::DeRecProtocol::process`]. On failure the result still
 * carries the events produced before it and the failing channel.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `message_ptr`/`message_len` must
 * describe a readable byte range.
 */
struct DeRecProtocolProcessResult derec_protocol_process(struct DeRecProtocolHandle *handle,
                                                         const uint8_t *message_ptr,
                                                         size_t message_len);

/**
 * Advance time-driven state without an inbound message. See
 * [`derec_library::protocol::DeRecProtocol::tick`].
 *
 * Intended for a scheduler — a timer, a cron job, a queue heartbeat —
 * in deployments where nothing else would ever evaluate timeouts. Safe
 * to call on an idle protocol: it returns an empty event array.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`].
 */
struct DeRecProtocolEventsResult derec_protocol_tick(struct DeRecProtocolHandle *handle);

/**
 * Accept a pending action from an `ActionRequired` event. See
 * [`derec_library::protocol::DeRecProtocol::accept`]. The `action_bytes` blob
 * is the exact payload the caller received in the event — the FFI
 * wire format is the encoding produced by
 * [`crate::pending_action_wire::serialize`].
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `action_ptr`/`action_len` must
 * describe a readable byte range.
 */
struct DeRecProtocolEventsResult derec_protocol_accept(struct DeRecProtocolHandle *handle,
                                                       const uint8_t *action_ptr,
                                                       size_t action_len);

/**
 * Reject a pending action from an `ActionRequired` event. See
 * [`derec_library::protocol::DeRecProtocol::reject`]. `status` matches
 * `derec_proto::StatusEnum` and `memo_ptr`/`memo_len` is an optional
 * UTF-8 string body (`memo_len == 0` for absent); a memo that is not UTF-8
 * is `DEREC_CODE_FFI_BAD_UTF8`.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `action_ptr`/`action_len` must
 * describe a readable byte range.
 */
struct DeRecError derec_protocol_reject(struct DeRecProtocolHandle *handle,
                                        const uint8_t *action_ptr,
                                        size_t action_len,
                                        int32_t status,
                                        const uint8_t *memo_ptr,
                                        size_t memo_len);

/**
 * Rebuild this protocol's `secret_id` namespace from a recovered
 * `Secret`. See [`derec_library::protocol::DeRecProtocol::restore`] for the
 * full contract and error semantics.
 *
 * `params_json_*` is a UTF-8 JSON blob of the shape:
 *
 * ```json
 * {
 *   "version": 7,
 *   "newest_version": 9,
 *   "recovered_secret": {
 *     "helpers": [{ "channel_id": "11",
 *                   "transports": [{ "uri": "https://helper.example", "protocol": "https" }],
 *                   "shared_key": [..32 bytes..],
 *                   "communication_info": {} }],
 *     "secrets": [{ "id": [..], "name": "...", "data": [..] }],
 *     "replicas": {
 *       "channel_id": "21",
 *       "members": [{ "replica_id": "51966",
 *                     "transports": [{ "uri": "https://replica.example", "protocol": "https" }],
 *                     "role": "Source", "communication_info": {} }],
 *       "shared_key": [..32 bytes..]
 *     },
 *     "threshold": 3
 *   }
 * }
 * ```
 *
 * `version` is the recovered version and `newest_version` the newest one any
 * helper reported, both required; see
 * [`DeRecProtocol::restore`](derec_library::protocol::DeRecProtocol::restore).
 *
 * Field names mirror `SecretWire` in `interop/src/events_wire/mod.rs` — the
 * same shape `SecretRecovered` carries, so the `secret` of that event can
 * be passed back unchanged. `channel_id` and `replica_id` are required
 * decimal `u64` strings; an absent, empty, or malformed id is rejected.
 * `transports` is every endpoint the peer advertised, in its preference
 * order; `protocol` is its name, `"https"` or `"grpc"`. An absent or
 * `null` `transports` reads as an empty list, and a helper or member with
 * no endpoint gets no channel: restore skips it and reports it as a
 * `PeerNotRestored` event. `role` is `"Source"` or `"Destination"`. An
 * absent or `null` `communication_info` reads as an empty map, and an
 * absent or `null` helper `weight` as `1`. `threshold` is the threshold the
 * secret was split with; absent or `null` is none, and a value below `2` is
 * rejected. Restore writes it into the snapshot.
 *
 * `replicas` is an **object**, not an array, and is omitted entirely when
 * the `secret_id` has no replica group. Every member of the group shares
 * the one `channel_id` and the one `shared_key` it carries, so neither is
 * repeated per member; a member is identified by `replica_id` alone, and
 * the group's source is the member whose `role` is `"Source"`.
 *
 * On success the result carries the events the restore produced, as
 * [`DeRecProtocolEventsResult`] does — one `PeerNotRestored` per skipped
 * helper or member among them. When channels already exist at ids
 * restore is about to write, `error.code` is
 * `DEREC_CODE_RESTORE_CONFLICT` and `conflicting_channel_ids_json` lists
 * exactly those ids; nothing is written, so the application can clear
 * them and retry.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. `params_json_ptr`/`params_json_len`
 * must describe a readable byte range.
 */
struct DeRecProtocolRestoreResult derec_protocol_restore(struct DeRecProtocolHandle *handle,
                                                         const uint8_t *params_json_ptr,
                                                         size_t params_json_len);

/**
 * Derive the human-readable fingerprint for a paired channel. See
 * [`derec_library::protocol::DeRecProtocol::get_fingerprint`].
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. Concurrent calls on the same handle
 * from different threads are safe: the handle's internal mutex
 * serializes them.
 */
struct DeRecProtocolFingerprintResult derec_protocol_get_fingerprint(struct DeRecProtocolHandle *handle,
                                                                     uint64_t channel_id);

/**
 * Verify a fingerprint against the channel's locally-derived one. See
 * [`derec_library::protocol::DeRecProtocol::verify_fingerprint`].
 *
 * Success means the comparison matched and the channel is confirmed. Every
 * other outcome is an error envelope; a mismatch is
 * [`DEREC_CODE_FINGERPRINT_MISMATCH`](crate::ffi::error::DEREC_CODE_FINGERPRINT_MISMATCH),
 * after which a `Pending` pairing has been revoked. There is no verdict to
 * read apart from the envelope, so a caller cannot mistake a failure for a
 * match.
 *
 * The fingerprint is the `fingerprint_len` UTF-8 bytes at
 * `fingerprint_ptr`. The whole buffer is compared, so an embedded NUL byte
 * is part of the fingerprint and never shortens it to a match. A null
 * `fingerprint_ptr` with a non-zero `fingerprint_len` is
 * `DEREC_CODE_FFI_NULL_PTR`; bytes that are not UTF-8 are
 * `DEREC_CODE_FFI_BAD_UTF8`.
 *
 * # Safety
 *
 * `handle` must be a valid pointer. `fingerprint_ptr`/`fingerprint_len`
 * must describe a readable byte range; `fingerprint_ptr` may be null when
 * `fingerprint_len` is zero. Concurrent calls on the same handle from
 * different threads are safe: the handle's internal mutex serializes them.
 */
struct DeRecError derec_protocol_verify_fingerprint(struct DeRecProtocolHandle *handle,
                                                    uint64_t channel_id,
                                                    const uint8_t *fingerprint_ptr,
                                                    size_t fingerprint_len);

/**
 * Generate an out-of-band contact message used to bootstrap pairing.
 * See [`derec_library::protocol::DeRecProtocol::create_contact`].
 *
 * `has_channel_id == 0` lets the library mint the channel id; `1`
 * supplies it via `channel_id`.
 *
 * # Safety
 *
 * `handle` must be a valid pointer returned by
 * [`super::derec_protocol_new`]. Concurrent calls on the same handle
 * from different threads are safe: the handle's internal mutex
 * serializes them.
 */
struct DeRecProtocolCreateContactResult derec_protocol_create_contact(struct DeRecProtocolHandle *handle,
                                                                      uint32_t has_channel_id,
                                                                      uint64_t channel_id,
                                                                      int32_t contact_mode,
                                                                      uint32_t has_nonce,
                                                                      uint64_t nonce);

/**
 * Decode the `endpoints` buffer a [`TransportCallbacks::send`] call
 * receives into a UTF-8 JSON array of `{"protocol": "...", "uri": "..."}`
 * objects, order preserved. `protocol` is the name
 * [`crate::ffi::protocol_names::derec_transport_protocol_name`] gives the
 * discriminant, the same endpoint shape the WASM SDKs hand to their
 * transport's `send`. An entry with an unknown protocol discriminant, or a
 * malformed buffer, is an error rather than a guessed name.
 *
 * Release `bytes` with [`crate::ffi::common::derec_free_buffer`].
 *
 * # Safety
 *
 * `endpoints_ptr` must be valid for reads of `endpoints_len` bytes when
 * `endpoints_len` is non-zero.
 */
struct DeRecMessageJsonResult derec_transport_endpoints_json(const uint8_t *endpoints_ptr,
                                                             size_t endpoints_len);

/**
 * Static NUL-terminated name (`"https"` or `"grpc"`) for a
 * `derec_proto::Protocol` discriminant.
 *
 * Returns NULL for a discriminant outside the defined protocols. The
 * returned pointer has static lifetime and must **not** be freed.
 */
const char *derec_transport_protocol_name(int32_t protocol);

/**
 * `derec_proto::Protocol` discriminant for a protocol name, compared
 * case-insensitively.
 *
 * Returns `-1` when the name is not valid UTF-8 or names no defined
 * protocol.
 *
 * # Safety
 *
 * `name_ptr`/`name_len` must describe a readable byte range, or `name_len`
 * must be zero.
 */
int32_t derec_transport_protocol_discriminant(const uint8_t *name_ptr, size_t name_len);

struct DeRecProtocolVersion derec_protocol_version(void);

/**
 * The oldest protocol version this SDK accepts from a peer. See
 * [`protocol_version::min_supported`].
 */
struct DeRecProtocolVersion derec_protocol_min_supported_version(void);

/**
 * The version below which a peer is still accepted but is slated for
 * removal. See [`protocol_version::deprecated_below`].
 */
struct DeRecProtocolVersion derec_protocol_deprecated_below(void);

/**
 * Parses `"<major>.<minor>"` from the `text_len` UTF-8 bytes at `text_ptr`.
 * The whole buffer is the text, so an embedded NUL byte is part of it and
 * makes it not a version. The error is `DEREC_CODE_FFI_NULL_PTR` for a null
 * `text_ptr` with a non-zero `text_len`, `DEREC_CODE_FFI_BAD_UTF8` for text
 * that is not UTF-8 and `DEREC_CODE_INVALID_INPUT` for text that is not a
 * version; the version is zeroed on error.
 *
 * # Safety
 *
 * `text_ptr`/`text_len` must describe a readable byte range; `text_ptr` may
 * be null when `text_len` is zero.
 */
struct DeRecProtocolVersionResult derec_protocol_version_parse(const uint8_t *text_ptr,
                                                               size_t text_len);

/**
 * Orders two versions: `-1` when `a` is older than `b`, `0` when equal, `1`
 * when newer.
 */
int32_t derec_protocol_version_compare(uint32_t a_major,
                                       uint32_t a_minor,
                                       uint32_t b_major,
                                       uint32_t b_minor);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceGetShareRequestMessageResult produce_get_share_request_message(uint64_t channel_id,
                                                                             uint64_t secret_id,
                                                                             uint32_t version,
                                                                             const uint8_t *shared_key_ptr,
                                                                             size_t shared_key_len,
                                                                             uint32_t epoch,
                                                                             const uint8_t *reply_to_ptr,
                                                                             size_t reply_to_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractGetShareRequestResult extract_get_share_request(const uint8_t *request_ptr,
                                                              size_t request_len,
                                                              const uint8_t *shared_key_ptr,
                                                              size_t shared_key_len);

/**
 * `request_proto_ptr` / `request_proto_len` must be the `request_proto_bytes`
 * returned by [`extract_get_share_request`].
 *
 * `stored_share_proto_ptr` / `stored_share_proto_len` must be the serialized
 * inner `StoreShareRequestMessage` the helper persisted at sharing time —
 * typically the `request_proto_bytes` returned by `extract_store_share_request`.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceGetShareResponseMessageResult produce_get_share_response_message(uint64_t channel_id,
                                                                               const uint8_t *request_proto_ptr,
                                                                               size_t request_proto_len,
                                                                               const uint8_t *stored_share_proto_ptr,
                                                                               size_t stored_share_proto_len,
                                                                               const uint8_t *shared_key_ptr,
                                                                               size_t shared_key_len,
                                                                               uint32_t epoch);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractGetShareResponseResult extract_get_share_response(const uint8_t *response_ptr,
                                                                size_t response_len,
                                                                const uint8_t *shared_key_ptr,
                                                                size_t shared_key_len);

/**
 * `responses_ptr` / `responses_len` must follow the binary format documented
 * at the module level.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct RecoverFromShareResponsesResult recover_from_share_responses(const uint8_t *responses_ptr,
                                                                    size_t responses_len,
                                                                    uint64_t secret_id,
                                                                    uint32_t version);

/**
 * A fresh replica identity. See [`derec_library::generate_replica_id`]: the caller
 * persists it once per device and passes the same value on every protocol
 * init. Never `0`, unless the library panicked (for instance when the
 * operating system's random source fails): `0` is not a valid replica id,
 * so a protocol init given it fails.
 */
uint64_t derec_generate_replica_id(void);

/**
 * The reserved `communication_info` key names as a UTF-8 JSON object mapping
 * each key's role (`min_protocol_version`, `protocol_version`,
 * `deprecated_below`, `key_rotation`, `replica_id`) to its key string.
 *
 * Returns an owned, NUL-terminated string; the caller releases it with
 * [`derec_free_string`](crate::ffi::common::derec_free_string). Null only
 * if the library panicked.
 */
char *derec_reserved_keys(void);

/**
 * Splits `secret_data` into one committed share per weighted channel; see
 * [`derec_library::primitives::sharing::request::split`] for the weight and threshold
 * rules. Channels are given as the aligned `channels_ptr` / `weights_ptr`
 * arrays described in the module-level "Weighted channels" section; the
 * result does not depend on the order they are listed in.
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable ranges:
 * `secret_data_len` bytes, and `channels_len` entries for each of
 * `channels_ptr` and `weights_ptr`.
 */
struct ProtectSecretResult protect_secret(uint64_t secret_id,
                                          const uint8_t *secret_data_ptr,
                                          size_t secret_data_len,
                                          const uint64_t *channels_ptr,
                                          const uint32_t *weights_ptr,
                                          size_t channels_len,
                                          size_t threshold,
                                          uint32_t version);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceStoreShareRequestMessageResult produce_store_share_request_message(uint64_t channel_id,
                                                                                 uint32_t version,
                                                                                 uint64_t secret_id,
                                                                                 const uint8_t *committed_share_ptr,
                                                                                 size_t committed_share_len,
                                                                                 uint32_t keep_version,
                                                                                 const uint8_t *description_ptr,
                                                                                 size_t description_len,
                                                                                 const uint8_t *shared_key_ptr,
                                                                                 size_t shared_key_len,
                                                                                 uint32_t epoch,
                                                                                 const uint8_t *reply_to_ptr,
                                                                                 size_t reply_to_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractStoreShareRequestResult extract_store_share_request(const uint8_t *request_ptr,
                                                                  size_t request_len,
                                                                  const uint8_t *shared_key_ptr,
                                                                  size_t shared_key_len);

/**
 * `request_proto_ptr` / `request_proto_len` must be the `request_proto_bytes`
 * returned by [`extract_store_share_request`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceStoreShareResponseMessageResult produce_store_share_response_message(uint64_t channel_id,
                                                                                   const uint8_t *request_proto_ptr,
                                                                                   size_t request_proto_len,
                                                                                   const uint8_t *shared_key_ptr,
                                                                                   size_t shared_key_len,
                                                                                   uint32_t epoch);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractStoreShareResponseResult extract_store_share_response(const uint8_t *response_ptr,
                                                                    size_t response_len,
                                                                    const uint8_t *shared_key_ptr,
                                                                    size_t shared_key_len);

/**
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by [`extract_store_share_response`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessStoreShareResponseMessageResult process_store_share_response_message(uint32_t version,
                                                                                   const uint8_t *response_proto_ptr,
                                                                                   size_t response_proto_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceUnpairRequestMessageResult produce_unpair_request_message(uint64_t channel_id,
                                                                        const uint8_t *memo_ptr,
                                                                        size_t memo_len,
                                                                        const uint8_t *shared_key_ptr,
                                                                        size_t shared_key_len,
                                                                        uint32_t epoch,
                                                                        const uint8_t *reply_to_ptr,
                                                                        size_t reply_to_len,
                                                                        uint64_t unpair_channel_id);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractUnpairRequestResult extract_unpair_request(const uint8_t *request_ptr,
                                                         size_t request_len,
                                                         const uint8_t *shared_key_ptr,
                                                         size_t shared_key_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceUnpairResponseMessageResult produce_unpair_response_message(uint64_t channel_id,
                                                                          const uint8_t *shared_key_ptr,
                                                                          size_t shared_key_len,
                                                                          uint32_t epoch,
                                                                          uint64_t unpair_channel_id);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractUnpairResponseResult extract_unpair_response(const uint8_t *response_ptr,
                                                           size_t response_len,
                                                           const uint8_t *shared_key_ptr,
                                                           size_t shared_key_len);

/**
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by [`extract_unpair_response`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProcessUnpairResponseResult process_unpair_response_message(const uint8_t *response_proto_ptr,
                                                                   size_t response_proto_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceVerifyShareRequestMessageResult produce_verify_share_request_message(uint64_t channel_id,
                                                                                   uint64_t secret_id,
                                                                                   uint32_t version,
                                                                                   const uint8_t *shared_key_ptr,
                                                                                   size_t shared_key_len,
                                                                                   uint32_t epoch,
                                                                                   const uint8_t *reply_to_ptr,
                                                                                   size_t reply_to_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractVerifyShareRequestResult extract_verify_share_request(const uint8_t *request_ptr,
                                                                    size_t request_len,
                                                                    const uint8_t *shared_key_ptr,
                                                                    size_t shared_key_len);

/**
 * `request_proto_ptr` / `request_proto_len` must be the `request_proto_bytes`
 * returned by [`extract_verify_share_request`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ProduceVerifyShareResponseMessageResult produce_verify_share_response_message(uint64_t channel_id,
                                                                                     const uint8_t *request_proto_ptr,
                                                                                     size_t request_proto_len,
                                                                                     const uint8_t *shared_key_ptr,
                                                                                     size_t shared_key_len,
                                                                                     uint32_t epoch,
                                                                                     const uint8_t *share_content_ptr,
                                                                                     size_t share_content_len);

/**
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct ExtractVerifyShareResponseResult extract_verify_share_response(const uint8_t *response_ptr,
                                                                      size_t response_len,
                                                                      const uint8_t *shared_key_ptr,
                                                                      size_t shared_key_len);

/**
 * Verify a `VerifyShareResponseMessage` against the originating
 * `VerifyShareRequestMessage` and the expected share content.
 *
 * `request_proto_ptr` / `request_proto_len` must carry the proto-
 * encoded [`derec_proto::VerifyShareRequestMessage`] the **owner**
 * previously produced for this challenge (kept by the caller in a
 * per-`channel_id` pending-verification map). The primitive
 * rejects any response whose `(nonce, secret_id, version)` triple
 * doesn't match — that's the anti-replay gate.
 *
 * `response_proto_ptr` / `response_proto_len` must be the
 * `response_proto_bytes` returned by [`extract_verify_share_response`].
 *
 * # Safety
 *
 * Non-null input pointers must point to the corresponding readable byte ranges.
 */
struct VerifyShareResponseResult process_verify_share_response_message(const uint8_t *request_proto_ptr,
                                                                       size_t request_proto_len,
                                                                       const uint8_t *response_proto_ptr,
                                                                       size_t response_proto_len,
                                                                       const uint8_t *share_content_ptr,
                                                                       size_t share_content_len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* DEREC_FFI_H */
