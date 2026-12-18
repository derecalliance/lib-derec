// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#include "Primitives.h"

#include <cmath>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "Convert.h"

using namespace facebook;

namespace derec {

void throwDeRecError(jsi::Runtime& rt, const DeRecError& error) {
  throwDeRecError(rt, error, {});
}

void throwDeRecError(jsi::Runtime& rt,
                     const DeRecError& error,
                     const std::vector<uint8_t>& conflictingChannelIdsJson) {
  throwDeRecError(rt, error, conflictingChannelIdsJson, {});
}

void throwDeRecError(jsi::Runtime& rt,
                     const DeRecError& error,
                     const std::vector<uint8_t>& conflictingChannelIdsJson,
                     const ProcessFailureDetails& process) {
  auto names = errorName(error.category, error.code);
  // `message` and `peer_memo` are Rust-owned strings; copy before releasing.
  std::string message =
      error.message == nullptr ? std::string() : std::string(error.message);
  std::string memo =
      error.peer_memo == nullptr ? std::string() : std::string(error.peer_memo);
  int32_t peerStatus = error.peer_status;
  uint32_t expected = error.expected;
  uint32_t got = error.got;
  bool hasChannelId = process.hasChannelId || error.has_channel_id;
  uint64_t channelId = process.hasChannelId ? process.channelId : error.channel_id;

  // Release both owned strings in one call, matching the ABI contract.
  DeRecError owned = error;
  derec_free_error(&owned);

  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "category", jsi::String::createFromUtf8(rt, names.first));
  payload.setProperty(rt, "code", jsi::String::createFromUtf8(rt, names.second));
  payload.setProperty(rt, "message", jsi::String::createFromUtf8(rt, message));
  if (peerStatus != 0) {
    payload.setProperty(rt, "status", jsi::Value(static_cast<int>(peerStatus)));
  }
  if (!memo.empty()) {
    payload.setProperty(rt, "memo", jsi::String::createFromUtf8(rt, memo));
  }
  if (expected != 0 || got != 0) {
    payload.setProperty(rt, "expected", jsi::Value(static_cast<int>(expected)));
    payload.setProperty(rt, "got", jsi::Value(static_cast<int>(got)));
  }
  if (!conflictingChannelIdsJson.empty()) {
    payload.setProperty(rt, "channel_ids",
                        jsi::Value::createFromJsonUtf8(rt, conflictingChannelIdsJson.data(),
                                                       conflictingChannelIdsJson.size()));
  }
  if (hasChannelId) {
    payload.setProperty(rt, "channel_id",
                        jsi::String::createFromUtf8(rt, std::to_string(channelId)));
  }
  if (!process.eventsJson.empty()) {
    payload.setProperty(rt, "events",
                        jsi::Value::createFromJsonUtf8(rt, process.eventsJson.data(),
                                                       process.eventsJson.size()));
  }
  throw jsi::JSError(rt, jsi::Value(rt, payload));
}

void throwArgumentError(jsi::Runtime& rt, const std::string& message) {
  auto names = errorName(DEREC_CATEGORY_FFI, DEREC_CODE_INVALID_INPUT);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "category", jsi::String::createFromUtf8(rt, names.first));
  payload.setProperty(rt, "code", jsi::String::createFromUtf8(rt, names.second));
  payload.setProperty(rt, "message", jsi::String::createFromUtf8(rt, message));
  throw jsi::JSError(rt, jsi::Value(rt, payload));
}

void requireArgs(jsi::Runtime& rt, const char* name, size_t count, size_t required) {
  if (count < required) {
    throwArgumentError(rt, std::string(name) + " expects " + std::to_string(required) +
                               " arguments");
  }
}

std::string asStringArg(jsi::Runtime& rt,
                        const char* name,
                        const char* argument,
                        const jsi::Value& value) {
  if (!value.isString()) {
    throwArgumentError(rt, std::string(name) + " expects " + argument + " to be a string");
  }
  return value.getString(rt).utf8(rt);
}

bool asBoolArg(jsi::Runtime& rt,
               const char* name,
               const char* argument,
               const jsi::Value& value) {
  if (!value.isBool()) {
    throwArgumentError(rt, std::string(name) + " expects " + argument + " to be a boolean");
  }
  return value.getBool();
}

ByteView asBytes(jsi::Runtime& rt, const jsi::Value& value) {
  if (value.isNull() || value.isUndefined()) {
    return ByteView{nullptr, 0};
  }
  auto reject = [&]() -> ByteView {
    throwArgumentError(rt, "expected an ArrayBuffer or a typed array");
  };
  if (!value.isObject()) {
    return reject();
  }
  auto object = value.asObject(rt);
  if (object.isArrayBuffer(rt)) {
    auto buffer = object.getArrayBuffer(rt);
    return ByteView{buffer.data(rt), buffer.size(rt)};
  }
  // Typed arrays expose their backing store via `buffer` plus offsets.
  jsi::Value backingValue = object.getProperty(rt, "buffer");
  if (!backingValue.isObject()) {
    return reject();
  }
  auto backingObject = backingValue.asObject(rt);
  if (!backingObject.isArrayBuffer(rt)) {
    return reject();
  }
  auto backing = backingObject.getArrayBuffer(rt);
  jsi::Value offsetValue = object.getProperty(rt, "byteOffset");
  jsi::Value lengthValue = object.getProperty(rt, "byteLength");
  if (!offsetValue.isNumber() || !lengthValue.isNumber()) {
    return reject();
  }
  double offset = offsetValue.getNumber();
  double length = lengthValue.getNumber();
  double size = static_cast<double>(backing.size(rt));
  if (!(offset >= 0.0) || !(length >= 0.0) || std::trunc(offset) != offset ||
      std::trunc(length) != length || offset + length > size) {
    return reject();
  }
  return ByteView{backing.data(rt) + static_cast<size_t>(offset), static_cast<size_t>(length)};
}

jsi::Value toArrayBuffer(jsi::Runtime& rt, const uint8_t* bytes, size_t len) {
  auto constructor = rt.global().getPropertyAsFunction(rt, "ArrayBuffer");
  auto result = constructor.callAsConstructor(rt, jsi::Value(static_cast<double>(len)))
                    .asObject(rt)
                    .getArrayBuffer(rt);
  if (len > 0 && bytes != nullptr) {
    std::memcpy(result.data(rt), bytes, len);
  }
  return jsi::Value(rt, result);
}

/// Build a genuine `Uint8Array` (not a bare `ArrayBuffer`) — every store
/// interface types its byte payloads as `Uint8Array`, and application code
/// is entitled to index or slice it directly.
jsi::Value toUint8ArrayVal(jsi::Runtime& rt, const uint8_t* bytes, size_t len) {
  jsi::Uint8Array arr(rt, len);
  if (len > 0 && bytes != nullptr) {
    jsi::ArrayBuffer buffer = arr.buffer(rt);
    std::memcpy(buffer.data(rt), bytes, len);
  }
  return jsi::Value(rt, std::move(arr));
}

jsi::Value toUint8ArrayVal(jsi::Runtime& rt, const std::vector<uint8_t>& bytes) {
  return toUint8ArrayVal(rt, bytes.data(), bytes.size());
}

uint64_t asU64(jsi::Runtime& rt, const jsi::Value& value) {
  auto reject = [&]() -> uint64_t {
    throwArgumentError(rt, "expected an integer in 0..=18446744073709551615");
  };
  if (value.isBigInt()) {
    jsi::BigInt big = value.getBigInt(rt);
    return big.isUint64(rt) ? big.getUint64(rt) : reject();
  }
  if (!value.isNumber()) {
    return reject();
  }
  double number = value.getNumber();
  // 18446744073709551616.0 is 2^64, the first double above `uint64_t`'s range.
  if (!(number >= 0.0) || number >= 18446744073709551616.0 || std::trunc(number) != number) {
    return reject();
  }
  return static_cast<uint64_t>(number);
}

namespace {

/// Read an integer losslessly: a `bigint` or `number` holding an integer in
/// `0..=max`. Anything else throws `<name> expects <expected>`, so a value is
/// never truncated, rounded, or wrapped on its way to the core.
uint64_t asBoundedInteger(jsi::Runtime& rt,
                          const char* name,
                          const jsi::Value& element,
                          uint64_t max,
                          const std::string& expected) {
  auto reject = [&]() -> uint64_t {
    throwArgumentError(rt, std::string(name) + " expects " + expected);
  };
  if (element.isBigInt()) {
    jsi::BigInt big = element.getBigInt(rt);
    if (!big.isUint64(rt)) {
      return reject();
    }
    uint64_t number = big.getUint64(rt);
    return number <= max ? number : reject();
  }
  if (!element.isNumber()) {
    return reject();
  }
  double number = element.getNumber();
  // 18446744073709551616.0 is 2^64, the first double above `uint64_t`'s range.
  if (!(number >= 0.0) || number >= 18446744073709551616.0 || std::trunc(number) != number) {
    return reject();
  }
  auto integer = static_cast<uint64_t>(number);
  return integer <= max ? integer : reject();
}

/// Read one element of an integer array with `asBoundedInteger`.
uint64_t asArrayInteger(jsi::Runtime& rt,
                        const char* name,
                        const jsi::Value& element,
                        uint64_t max,
                        const char* range) {
  return asBoundedInteger(rt, name, element, max, std::string("an array of integers in ") + range);
}

}  // namespace

uint64_t asScalarInteger(jsi::Runtime& rt,
                         const char* name,
                         const char* argument,
                         const jsi::Value& value,
                         uint64_t max) {
  return asBoundedInteger(rt, name, value, max,
                          std::string(argument) + " to be an integer in 0..=" + std::to_string(max));
}

int32_t asI32Arg(jsi::Runtime& rt,
                 const char* name,
                 const char* argument,
                 const jsi::Value& value) {
  constexpr int64_t kMin = std::numeric_limits<int32_t>::min();
  constexpr int64_t kMax = std::numeric_limits<int32_t>::max();
  auto reject = [&]() -> int32_t {
    throwArgumentError(rt, std::string(name) + " expects " + argument +
                               " to be an integer in -2147483648..=2147483647");
  };
  int64_t integer = 0;
  if (value.isBigInt()) {
    jsi::BigInt big = value.getBigInt(rt);
    if (!big.isInt64(rt)) {
      return reject();
    }
    integer = big.getInt64(rt);
  } else if (value.isNumber()) {
    double number = value.getNumber();
    if (!(number >= static_cast<double>(kMin) && number <= static_cast<double>(kMax)) ||
        std::trunc(number) != number) {
      return reject();
    }
    integer = static_cast<int64_t>(number);
  } else {
    return reject();
  }
  if (integer < kMin || integer > kMax) {
    return reject();
  }
  return static_cast<int32_t>(integer);
}

namespace {

/// Read the array argument of `name`, refusing anything but an array via
/// `throwArgumentError`.
jsi::Array asArrayArg(jsi::Runtime& rt, const char* name, const jsi::Value& value, const char* range) {
  if (!value.isObject() || !value.getObject(rt).isArray(rt)) {
    throwArgumentError(rt, std::string(name) + " expects an array of integers in " + range);
  }
  return value.getObject(rt).getArray(rt);
}

/// Read a JS array of `bigint`/`number` elements as a `uint64_t` vector.
/// Used for `protect_secret`'s `channels` argument.
std::vector<uint64_t> asU64Array(jsi::Runtime& rt, const char* name, const jsi::Value& value) {
  std::vector<uint64_t> out;
  if (value.isNull() || value.isUndefined()) {
    return out;
  }
  auto array = asArrayArg(rt, name, value, "0..=18446744073709551615");
  size_t length = array.size(rt);
  out.reserve(length);
  for (size_t i = 0; i < length; ++i) {
    out.push_back(asArrayInteger(rt, name, array.getValueAtIndex(rt, i),
                                 std::numeric_limits<uint64_t>::max(),
                                 "0..=18446744073709551615"));
  }
  return out;
}

/// Read a JS array of `number` elements as a `uint32_t` vector. Used for
/// `protect_secret`'s `weights` argument.
std::vector<uint32_t> asU32Array(jsi::Runtime& rt, const char* name, const jsi::Value& value) {
  std::vector<uint32_t> out;
  if (value.isNull() || value.isUndefined()) {
    return out;
  }
  auto array = asArrayArg(rt, name, value, "0..=4294967295");
  size_t length = array.size(rt);
  out.reserve(length);
  for (size_t i = 0; i < length; ++i) {
    out.push_back(static_cast<uint32_t>(
        asArrayInteger(rt, name, array.getValueAtIndex(rt, i),
                       std::numeric_limits<uint32_t>::max(), "0..=4294967295")));
  }
  return out;
}

/// `produce_get_secret_ids_versions_request_message(channelId: bigint,
///   sharedKey: ArrayBuffer, epoch: number, replyTo: ArrayBuffer|null)
///   -> ArrayBuffer`
jsi::Value produceGetSecretIdsVersionsRequestMessage(jsi::Runtime& rt,
                                                     const jsi::Value&,
                                                     const jsi::Value* args,
                                                     size_t count) {
  requireArgs(rt, "produce_get_secret_ids_versions_request_message", count, 4);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_get_secret_ids_versions_request_message", "epoch", args[2], std::numeric_limits<uint32_t>::max()));
  ByteView replyTo = asBytes(rt, args[3]);
  ProduceGetSecretIdsVersionsRequestMessageResult result =
      produce_get_secret_ids_versions_request_message(
          channelId, sharedKey.ptr, sharedKey.len, epoch, replyTo.ptr,
          replyTo.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.envelope_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_get_secret_ids_versions_request(request: ArrayBuffer,
///   sharedKey: ArrayBuffer) -> { channel_id, request_proto_bytes }`
jsi::Value extractGetSecretIdsVersionsRequest(jsi::Runtime& rt,
                                              const jsi::Value&,
                                              const jsi::Value* args,
                                              size_t count) {
  requireArgs(rt, "extract_get_secret_ids_versions_request", count, 2);
  ByteView request = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractGetSecretIdsVersionsRequestResult result =
      extract_get_secret_ids_versions_request(request.ptr, request.len,
                                               sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_get_secret_ids_versions_response_message(channelId: bigint,
///   secretList: ArrayBuffer, sharedKey: ArrayBuffer, epoch: number)
///   -> ArrayBuffer`
jsi::Value produceGetSecretIdsVersionsResponseMessage(jsi::Runtime& rt,
                                                      const jsi::Value&,
                                                      const jsi::Value* args,
                                                      size_t count) {
  requireArgs(rt, "produce_get_secret_ids_versions_response_message", count, 4);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView secretList = asBytes(rt, args[1]);
  ByteView sharedKey = asBytes(rt, args[2]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_get_secret_ids_versions_response_message", "epoch", args[3], std::numeric_limits<uint32_t>::max()));
  ProduceGetSecretIdsVersionsResponseMessageResult result =
      produce_get_secret_ids_versions_response_message(
          channelId, secretList.ptr, secretList.len, sharedKey.ptr, sharedKey.len,
          epoch);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.envelope_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_get_secret_ids_versions_response(response: ArrayBuffer,
///   sharedKey: ArrayBuffer) -> { channel_id, response_proto_bytes }`
jsi::Value extractGetSecretIdsVersionsResponse(jsi::Runtime& rt,
                                               const jsi::Value&,
                                               const jsi::Value* args,
                                               size_t count) {
  requireArgs(rt, "extract_get_secret_ids_versions_response", count, 2);
  ByteView response = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractGetSecretIdsVersionsResponseResult result =
      extract_get_secret_ids_versions_response(response.ptr, response.len,
                                                sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `process_get_secret_ids_versions_response_message(responseProto:
///   ArrayBuffer) -> ArrayBuffer`
jsi::Value processGetSecretIdsVersionsResponseMessage(jsi::Runtime& rt,
                                                      const jsi::Value&,
                                                      const jsi::Value* args,
                                                      size_t count) {
  requireArgs(rt, "process_get_secret_ids_versions_response_message", count, 1);
  ByteView responseProto = asBytes(rt, args[0]);
  ProcessGetSecretIdsVersionsResponseMessageResult result =
      process_get_secret_ids_versions_response_message(responseProto.ptr,
                                                         responseProto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.secret_list_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `apply_trace_id_to_envelope(envelope: ArrayBuffer, traceId: bigint)
///   -> ArrayBuffer`
jsi::Value applyTraceId(jsi::Runtime& rt,
                        const jsi::Value&,
                        const jsi::Value* args,
                        size_t count) {
  requireArgs(rt, "apply_trace_id_to_envelope", count, 2);
  ByteView envelope = asBytes(rt, args[0]);
  uint64_t traceId = asU64(rt, args[1]);

  ApplyTraceIdResult result =
      apply_trace_id_to_envelope(envelope.ptr, envelope.len, traceId);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `read_trace_id_from_envelope(envelope: ArrayBuffer) -> bigint`
jsi::Value readTraceId(jsi::Runtime& rt,
                       const jsi::Value&,
                       const jsi::Value* args,
                       size_t count) {
  requireArgs(rt, "read_trace_id_from_envelope", count, 1);
  ByteView envelope = asBytes(rt, args[0]);
  ReadTraceIdResult result =
      read_trace_id_from_envelope(envelope.ptr, envelope.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  return jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.trace_id));
}

/// `encrypted_payload_from_envelope(envelope: ArrayBuffer) -> ArrayBuffer`
jsi::Value encryptedPayload(jsi::Runtime& rt,
                            const jsi::Value&,
                            const jsi::Value* args,
                            size_t count) {
  requireArgs(rt, "encrypted_payload_from_envelope", count, 1);
  ByteView envelope = asBytes(rt, args[0]);
  EncryptedPayloadResult result =
      encrypted_payload_from_envelope(envelope.ptr, envelope.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.payload);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `read_sequence_from_envelope(envelope: ArrayBuffer) -> number` — the epoch
/// of the channel key that encrypted the envelope's payload.
jsi::Value readSequence(jsi::Runtime& rt,
                        const jsi::Value&,
                        const jsi::Value* args,
                        size_t count) {
  requireArgs(rt, "read_sequence_from_envelope", count, 1);
  ByteView envelope = asBytes(rt, args[0]);
  ReadSequenceResult result =
      read_sequence_from_envelope(envelope.ptr, envelope.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  return jsi::Value(static_cast<double>(result.sequence));
}

/// `derive_channel_key(key: ArrayBuffer, epoch: number, toEpoch: number)
///   -> ArrayBuffer` — the channel key at `toEpoch`, derived forward from
/// `key`, the key at `epoch`.
jsi::Value deriveChannelKey(jsi::Runtime& rt,
                            const jsi::Value&,
                            const jsi::Value* args,
                            size_t count) {
  requireArgs(rt, "derive_channel_key", count, 3);
  ByteView key = asBytes(rt, args[0]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "derive_channel_key", "epoch", args[1], std::numeric_limits<uint32_t>::max()));
  auto toEpoch = static_cast<uint32_t>(asScalarInteger(
      rt, "derive_channel_key", "to_epoch", args[2], std::numeric_limits<uint32_t>::max()));
  DeriveChannelKeyResult result =
      derive_channel_key(key.ptr, key.len, epoch, toEpoch);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.key_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `version() -> { major: number, minor: number }` — the protocol version the
/// core writes into every envelope it produces.
jsi::Value protocolVersion(jsi::Runtime& rt,
                           const jsi::Value&,
                           const jsi::Value*,
                           size_t) {
  DeRecProtocolVersion version = derec_protocol_version();
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "major", jsi::Value(static_cast<double>(version.major)));
  payload.setProperty(rt, "minor", jsi::Value(static_cast<double>(version.minor)));
  return jsi::Value(rt, payload);
}

jsi::Value versionObject(jsi::Runtime& rt, DeRecProtocolVersion version) {
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "major", jsi::Value(static_cast<double>(version.major)));
  payload.setProperty(rt, "minor", jsi::Value(static_cast<double>(version.minor)));
  return jsi::Value(rt, payload);
}

/// `min_supported_protocol_version() -> { major, minor }` — the oldest
/// protocol version the core still accepts.
jsi::Value minSupportedProtocolVersion(jsi::Runtime& rt,
                                       const jsi::Value&,
                                       const jsi::Value*,
                                       size_t) {
  return versionObject(rt, derec_protocol_min_supported_version());
}

/// `deprecated_below_protocol_version() -> { major, minor }` — versions
/// below it are deprecated.
jsi::Value deprecatedBelowProtocolVersion(jsi::Runtime& rt,
                                          const jsi::Value&,
                                          const jsi::Value*,
                                          size_t) {
  return versionObject(rt, derec_protocol_deprecated_below());
}

/// `parse_protocol_version(text: string) -> { major, minor }`
jsi::Value parseProtocolVersion(jsi::Runtime& rt,
                                const jsi::Value&,
                                const jsi::Value* args,
                                size_t count) {
  requireArgs(rt, "parse_protocol_version", count, 1);
  std::string text = asStringArg(rt, "parse_protocol_version", "text", args[0]);
  DeRecProtocolVersionResult result = derec_protocol_version_parse(
      reinterpret_cast<const uint8_t*>(text.data()), text.size());
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  return versionObject(rt, result.version);
}

/// `compare_protocol_versions(aMajor, aMinor, bMajor, bMinor) -> -1 | 0 | 1`
jsi::Value compareProtocolVersions(jsi::Runtime& rt,
                                   const jsi::Value&,
                                   const jsi::Value* args,
                                   size_t count) {
  requireArgs(rt, "compare_protocol_versions", count, 4);
  constexpr uint64_t kMax = std::numeric_limits<uint32_t>::max();
  auto aMajor = static_cast<uint32_t>(
      asScalarInteger(rt, "compare_protocol_versions", "a.major", args[0], kMax));
  auto aMinor = static_cast<uint32_t>(
      asScalarInteger(rt, "compare_protocol_versions", "a.minor", args[1], kMax));
  auto bMajor = static_cast<uint32_t>(
      asScalarInteger(rt, "compare_protocol_versions", "b.major", args[2], kMax));
  auto bMinor = static_cast<uint32_t>(
      asScalarInteger(rt, "compare_protocol_versions", "b.minor", args[3], kMax));
  return jsi::Value(static_cast<double>(
      derec_protocol_version_compare(aMajor, aMinor, bMajor, bMinor)));
}

/// `reserved_keys() -> object` — the library's reserved
/// communication-info key names, as the core's JSON object.
jsi::Value reservedKeys(jsi::Runtime& rt,
                        const jsi::Value&,
                        const jsi::Value*,
                        size_t) {
  std::string json = takeString(derec_reserved_keys());
  return jsi::Value::createFromJsonUtf8(
      rt, reinterpret_cast<const uint8_t*>(json.data()), json.size());
}

/// `generate_replica_id() -> bigint` — a fresh replica identity from the
/// core, never `0`. The application persists it once per device.
jsi::Value generateReplicaId(jsi::Runtime& rt,
                             const jsi::Value&,
                             const jsi::Value*,
                             size_t) {
  return jsi::Value(rt, jsi::BigInt::fromUint64(rt, derec_generate_replica_id()));
}

/// `create_contact_message(channelId: bigint, contactMode: number,
///   transportProtocols: ArrayBuffer, hasNonce: number, nonce: bigint)
///   -> { contact_wire_bytes, secret_key_material }`
jsi::Value createContactMessage(jsi::Runtime& rt,
                                const jsi::Value&,
                                const jsi::Value* args,
                                size_t count) {
  requireArgs(rt, "create_contact_message", count, 5);
  uint64_t channelId = asU64(rt, args[0]);
  auto contactMode = asI32Arg(rt, "create_contact_message", "contact_mode", args[1]);
  ByteView transportProtocols = asBytes(rt, args[2]);
  auto hasNonce = static_cast<uint32_t>(asScalarInteger(
      rt, "create_contact_message", "has_nonce", args[3], std::numeric_limits<uint32_t>::max()));
  uint64_t nonce = asU64(rt, args[4]);
  CreateContactMessageResult result = create_contact_message(
      channelId, contactMode, transportProtocols.ptr, transportProtocols.len,
      hasNonce, nonce);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> contactBytes = takeBuffer(result.contact_wire_bytes);
  std::vector<uint8_t> keyMaterial = takeBuffer(result.secret_key_material);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "contact_wire_bytes",
                      toArrayBuffer(rt, contactBytes.data(), contactBytes.size()));
  payload.setProperty(rt, "secret_key_material",
                      toArrayBuffer(rt, keyMaterial.data(), keyMaterial.size()));
  return jsi::Value(rt, payload);
}

/// `encode_contact_message(contactJson: ArrayBuffer) -> ArrayBuffer`
jsi::Value encodeContactMessage(jsi::Runtime& rt,
                                const jsi::Value&,
                                const jsi::Value* args,
                                size_t count) {
  requireArgs(rt, "encode_contact_message", count, 1);
  ByteView contactJson = asBytes(rt, args[0]);
  EncodeContactMessageResult result =
      encode_contact_message(contactJson.ptr, contactJson.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `decode_contact_message(contactWireBytes: ArrayBuffer) -> ArrayBuffer`
jsi::Value decodeContactMessage(jsi::Runtime& rt,
                                const jsi::Value&,
                                const jsi::Value* args,
                                size_t count) {
  requireArgs(rt, "decode_contact_message", count, 1);
  ByteView contactWire = asBytes(rt, args[0]);
  DecodeContactMessageResult result =
      decode_contact_message(contactWire.ptr, contactWire.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.contact_json);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `transport_protocol_discriminant(name: string) -> number`
///
/// The `derec_proto::Protocol` discriminant the crate assigns to `name`, or
/// `-1` when it names none; forwarded unchanged for Rust to validate.
jsi::Value transportProtocolDiscriminant(jsi::Runtime& rt,
                                         const jsi::Value&,
                                         const jsi::Value* args,
                                         size_t count) {
  requireArgs(rt, "transport_protocol_discriminant", count, 1);
  std::string name = asStringArg(rt, "transport_protocol_discriminant", "name", args[0]);
  return jsi::Value(static_cast<int>(derec_transport_protocol_discriminant(
      reinterpret_cast<const uint8_t*>(name.data()), name.size())));
}

/// `decode_message_json(kind: number, protoBytes: ArrayBuffer) -> ArrayBuffer`
///
/// Turns the opaque `*_proto_bytes` an `extract_*` call returns into the JSON
/// mirror of the message. `kind` is a `DEREC_MESSAGE_KIND_*` value; the
/// binding forwards it as an opaque scalar and never interprets it.
jsi::Value decodeMessageJson(jsi::Runtime& rt,
                             const jsi::Value&,
                             const jsi::Value* args,
                             size_t count) {
  requireArgs(rt, "decode_message_json", count, 2);
  auto kind = asI32Arg(rt, "decode_message_json", "kind", args[0]);
  ByteView proto = asBytes(rt, args[1]);
  DeRecMessageJsonResult result =
      derec_decode_message_json(kind, proto.ptr, proto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `encode_message_json(kind: number, json: ArrayBuffer) -> ArrayBuffer`
///
/// Inverse of `decode_message_json`, producing the protobuf bytes a
/// `produce_*` or `process_*` call expects.
jsi::Value encodeMessageJson(jsi::Runtime& rt,
                             const jsi::Value&,
                             const jsi::Value* args,
                             size_t count) {
  requireArgs(rt, "encode_message_json", count, 2);
  auto kind = asI32Arg(rt, "encode_message_json", "kind", args[0]);
  ByteView json = asBytes(rt, args[1]);
  DeRecMessageJsonResult result =
      derec_encode_message_json(kind, json.ptr, json.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `produce_pair_request_message(senderKind: number, transportProtocols:
///   ArrayBuffer, contactMessage: ArrayBuffer, communicationInfo:
///   ArrayBuffer|null, parameterRange: ArrayBuffer|null) ->
///   { request_wire_bytes, initiator_contact_message_wire_bytes,
///     secret_key_material }`
jsi::Value producePairRequestMessage(jsi::Runtime& rt,
                                     const jsi::Value&,
                                     const jsi::Value* args,
                                     size_t count) {
  requireArgs(rt, "produce_pair_request_message", count, 5);
  auto senderKind = asI32Arg(rt, "produce_pair_request_message", "sender_kind", args[0]);
  ByteView transportProtocols = asBytes(rt, args[1]);
  ByteView contactMessage = asBytes(rt, args[2]);
  ByteView communicationInfo = asBytes(rt, args[3]);
  ByteView parameterRange = asBytes(rt, args[4]);
  ProducePairRequestMessageResult result = produce_pair_request_message(
      senderKind, transportProtocols.ptr, transportProtocols.len,
      contactMessage.ptr, contactMessage.len, communicationInfo.ptr,
      communicationInfo.len, parameterRange.ptr, parameterRange.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> requestBytes = takeBuffer(result.request_wire_bytes);
  std::vector<uint8_t> contactBytes =
      takeBuffer(result.initiator_contact_message_wire_bytes);
  std::vector<uint8_t> keyMaterial = takeBuffer(result.secret_key_material);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "request_wire_bytes",
                      toArrayBuffer(rt, requestBytes.data(), requestBytes.size()));
  payload.setProperty(rt, "initiator_contact_message_wire_bytes",
                      toArrayBuffer(rt, contactBytes.data(), contactBytes.size()));
  payload.setProperty(rt, "secret_key_material",
                      toArrayBuffer(rt, keyMaterial.data(), keyMaterial.size()));
  return jsi::Value(rt, payload);
}

/// `extract_pair_request(request: ArrayBuffer, secretKeyMaterial: ArrayBuffer,
///   parameterRange: ArrayBuffer|null) -> { channel_id, request_proto_bytes }`
jsi::Value extractPairRequest(jsi::Runtime& rt,
                              const jsi::Value&,
                              const jsi::Value* args,
                              size_t count) {
  requireArgs(rt, "extract_pair_request", count, 3);
  ByteView request = asBytes(rt, args[0]);
  ByteView secretKeyMaterial = asBytes(rt, args[1]);
  ByteView parameterRange = asBytes(rt, args[2]);
  ExtractPairRequestResult result = extract_pair_request(
      request.ptr, request.len, secretKeyMaterial.ptr, secretKeyMaterial.len,
      parameterRange.ptr, parameterRange.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_pair_response_message(channelId: bigint, requestProto:
///   ArrayBuffer, secretKeyMaterial: ArrayBuffer, communicationInfo:
///   ArrayBuffer|null, parameterRange: ArrayBuffer|null,
///   unsafeConnection: boolean) ->
///   { response_wire_bytes, peer_transports, shared_key, channel_id }`
///
/// `peer_transports` is a length-delimited sequence of encoded
/// `TransportProtocol` messages — every endpoint the requester advertised,
/// in its own order, filtered to those the library will record. It crosses
/// this seam framed; the TypeScript layer decodes it.
///
/// The handshake key binds the ML-KEM and ECDH ciphertexts; a requester that
/// speaks a protocol version before 1.0 needs
/// `produce_pair_response_message_legacy`.
jsi::Value producePairResponseWith(
    jsi::Runtime& rt,
    const char* name,
    decltype(&produce_pair_response_message) produce,
    const jsi::Value* args,
    size_t count) {
  requireArgs(rt, name, count, 6);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView requestProto = asBytes(rt, args[1]);
  ByteView secretKeyMaterial = asBytes(rt, args[2]);
  ByteView communicationInfo = asBytes(rt, args[3]);
  ByteView parameterRange = asBytes(rt, args[4]);
  uint32_t unsafeConnection =
      asBoolArg(rt, name, "unsafe_connection", args[5]) ? 1u : 0u;
  ProducePairResponseMessageResult result = produce(
      channelId, requestProto.ptr, requestProto.len, secretKeyMaterial.ptr,
      secretKeyMaterial.len, communicationInfo.ptr, communicationInfo.len,
      parameterRange.ptr, parameterRange.len, unsafeConnection);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> responseBytes = takeBuffer(result.response_wire_bytes);
  std::vector<uint8_t> peerTransports = takeBuffer(result.peer_transports);
  std::vector<uint8_t> sharedKey = takeBuffer(result.shared_key);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "response_wire_bytes",
                      toArrayBuffer(rt, responseBytes.data(), responseBytes.size()));
  payload.setProperty(
      rt, "peer_transports",
      toArrayBuffer(rt, peerTransports.data(), peerTransports.size()));
  payload.setProperty(rt, "shared_key",
                      toArrayBuffer(rt, sharedKey.data(), sharedKey.size()));
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  return jsi::Value(rt, payload);
}

jsi::Value producePairResponseMessage(jsi::Runtime& rt,
                                      const jsi::Value&,
                                      const jsi::Value* args,
                                      size_t count) {
  return producePairResponseWith(rt, "produce_pair_response_message",
                                 produce_pair_response_message, args, count);
}

/// `produce_pair_response_message_legacy`: the same arguments and result as
/// `produce_pair_response_message`, for a requester that speaks a protocol
/// version before 1.0. The handshake key is the ML-KEM shared secret XOR the
/// ECDH shared secret, which does not bind the ciphertexts.
jsi::Value producePairResponseMessageLegacy(jsi::Runtime& rt,
                                            const jsi::Value&,
                                            const jsi::Value* args,
                                            size_t count) {
  return producePairResponseWith(rt, "produce_pair_response_message_legacy",
                                 produce_pair_response_message_legacy, args,
                                 count);
}

/// `extract_pair_response(response: ArrayBuffer, secretKeyMaterial:
///   ArrayBuffer) -> { channel_id, response_proto_bytes }`
jsi::Value extractPairResponse(jsi::Runtime& rt,
                               const jsi::Value&,
                               const jsi::Value* args,
                               size_t count) {
  requireArgs(rt, "extract_pair_response", count, 2);
  ByteView response = asBytes(rt, args[0]);
  ByteView secretKeyMaterial = asBytes(rt, args[1]);
  ExtractPairResponseResult result = extract_pair_response(
      response.ptr, response.len, secretKeyMaterial.ptr, secretKeyMaterial.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `process_pair_response_message(contactMessage: ArrayBuffer, responseProto:
///   ArrayBuffer, secretKeyMaterial: ArrayBuffer, parameterRange:
///   ArrayBuffer|null) -> { shared_key, channel_id }`
///
/// The handshake key binds the ML-KEM and ECDH ciphertexts; finishing a
/// pairing with a contact creator that speaks a protocol version before 1.0
/// needs `process_pair_response_message_legacy`.
jsi::Value processPairResponseWith(
    jsi::Runtime& rt,
    const char* name,
    decltype(&process_pair_response_message) process,
    const jsi::Value* args,
    size_t count) {
  requireArgs(rt, name, count, 4);
  ByteView contactMessage = asBytes(rt, args[0]);
  ByteView responseProto = asBytes(rt, args[1]);
  ByteView secretKeyMaterial = asBytes(rt, args[2]);
  ByteView parameterRange = asBytes(rt, args[3]);
  ProcessPairResponseMessageResult result = process(
      contactMessage.ptr, contactMessage.len, responseProto.ptr,
      responseProto.len, secretKeyMaterial.ptr, secretKeyMaterial.len,
      parameterRange.ptr, parameterRange.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> sharedKey = takeBuffer(result.shared_key);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "shared_key",
                      toArrayBuffer(rt, sharedKey.data(), sharedKey.size()));
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  return jsi::Value(rt, payload);
}

jsi::Value processPairResponseMessage(jsi::Runtime& rt,
                                      const jsi::Value&,
                                      const jsi::Value* args,
                                      size_t count) {
  return processPairResponseWith(rt, "process_pair_response_message",
                                 process_pair_response_message, args, count);
}

/// `process_pair_response_message_legacy`: the same arguments and result as
/// `process_pair_response_message`, for a contact creator that speaks a
/// protocol version before 1.0. The handshake key is the ML-KEM shared secret
/// XOR the ECDH shared secret, which does not bind the ciphertexts.
jsi::Value processPairResponseMessageLegacy(jsi::Runtime& rt,
                                            const jsi::Value&,
                                            const jsi::Value* args,
                                            size_t count) {
  return processPairResponseWith(rt, "process_pair_response_message_legacy",
                                 process_pair_response_message_legacy, args,
                                 count);
}

/// `produce_pre_pair_request_message(transportProtocols: ArrayBuffer,
///   contactMessage: ArrayBuffer) -> ArrayBuffer`
///
/// `transportProtocols` is a length-delimited sequence of encoded
/// `TransportProtocol` messages in the scanner's preference order.
jsi::Value producePrePairRequestMessage(jsi::Runtime& rt,
                                        const jsi::Value&,
                                        const jsi::Value* args,
                                        size_t count) {
  requireArgs(rt, "produce_pre_pair_request_message", count, 2);
  ByteView transportProtocols = asBytes(rt, args[0]);
  ByteView contactMessage = asBytes(rt, args[1]);
  ProducePrePairRequestMessageResult result = produce_pre_pair_request_message(
      transportProtocols.ptr, transportProtocols.len, contactMessage.ptr,
      contactMessage.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.envelope_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_pre_pair_request(envelope: ArrayBuffer) -> { channel_id,
///   request_proto_bytes }`
jsi::Value extractPrePairRequest(jsi::Runtime& rt,
                                 const jsi::Value&,
                                 const jsi::Value* args,
                                 size_t count) {
  requireArgs(rt, "extract_pre_pair_request", count, 1);
  ByteView envelope = asBytes(rt, args[0]);
  ExtractPrePairRequestResult result =
      extract_pre_pair_request(envelope.ptr, envelope.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_pre_pair_response_message(channelId: bigint, requestProto:
///   ArrayBuffer, secretKeyMaterial: ArrayBuffer) -> ArrayBuffer`
jsi::Value producePrePairResponseMessage(jsi::Runtime& rt,
                                         const jsi::Value&,
                                         const jsi::Value* args,
                                         size_t count) {
  requireArgs(rt, "produce_pre_pair_response_message", count, 3);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView requestProto = asBytes(rt, args[1]);
  ByteView secretKeyMaterial = asBytes(rt, args[2]);
  ProducePrePairResponseMessageResult result = produce_pre_pair_response_message(
      channelId, requestProto.ptr, requestProto.len, secretKeyMaterial.ptr,
      secretKeyMaterial.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.envelope_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_pre_pair_response(envelope: ArrayBuffer) -> { channel_id,
///   response_proto_bytes }`
jsi::Value extractPrePairResponse(jsi::Runtime& rt,
                                  const jsi::Value&,
                                  const jsi::Value* args,
                                  size_t count) {
  requireArgs(rt, "extract_pre_pair_response", count, 1);
  ByteView envelope = asBytes(rt, args[0]);
  ExtractPrePairResponseResult result =
      extract_pre_pair_response(envelope.ptr, envelope.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `process_pre_pair_response_message(contactMessage: ArrayBuffer,
///   responseProto: ArrayBuffer) -> { mlkem_encapsulation_key,
///   ecies_public_key, nonce, fingerprint_commitment }`
jsi::Value processPrePairResponseMessage(jsi::Runtime& rt,
                                         const jsi::Value&,
                                         const jsi::Value* args,
                                         size_t count) {
  requireArgs(rt, "process_pre_pair_response_message", count, 2);
  ByteView contactMessage = asBytes(rt, args[0]);
  ByteView responseProto = asBytes(rt, args[1]);
  ProcessPrePairResponseMessageResult result = process_pre_pair_response_message(
      contactMessage.ptr, contactMessage.len, responseProto.ptr,
      responseProto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> mlkemKey = takeBuffer(result.mlkem_encapsulation_key);
  std::vector<uint8_t> eciesKey = takeBuffer(result.ecies_public_key);
  std::vector<uint8_t> commitment = takeBuffer(result.fingerprint_commitment);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "mlkem_encapsulation_key",
                      toArrayBuffer(rt, mlkemKey.data(), mlkemKey.size()));
  payload.setProperty(rt, "ecies_public_key",
                      toArrayBuffer(rt, eciesKey.data(), eciesKey.size()));
  payload.setProperty(rt, "nonce",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.nonce)));
  payload.setProperty(rt, "fingerprint_commitment",
                      toArrayBuffer(rt, commitment.data(), commitment.size()));
  return jsi::Value(rt, payload);
}

/// `produce_pre_pair_no_keys_response_message(channelId: bigint,
///   requestProto: ArrayBuffer) -> { envelope_wire_bytes,
///   secret_key_material }`
jsi::Value producePrePairNoKeysResponseMessage(jsi::Runtime& rt,
                                               const jsi::Value&,
                                               const jsi::Value* args,
                                               size_t count) {
  requireArgs(rt, "produce_pre_pair_no_keys_response_message", count, 2);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView requestProto = asBytes(rt, args[1]);
  ProducePrePairNoKeysResponseMessageResult result =
      produce_pre_pair_no_keys_response_message(channelId, requestProto.ptr,
                                                requestProto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> envelope = takeBuffer(result.envelope_wire_bytes);
  std::vector<uint8_t> secretKeyMaterial = takeBuffer(result.secret_key_material);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "envelope_wire_bytes",
                      toArrayBuffer(rt, envelope.data(), envelope.size()));
  payload.setProperty(
      rt, "secret_key_material",
      toArrayBuffer(rt, secretKeyMaterial.data(), secretKeyMaterial.size()));
  return jsi::Value(rt, payload);
}

/// `process_pre_pair_no_keys_response_message(contactMessage: ArrayBuffer,
///   responseProto: ArrayBuffer) -> { mlkem_encapsulation_key,
///   ecies_public_key, nonce, fingerprint_commitment }`
jsi::Value processPrePairNoKeysResponseMessage(jsi::Runtime& rt,
                                               const jsi::Value&,
                                               const jsi::Value* args,
                                               size_t count) {
  requireArgs(rt, "process_pre_pair_no_keys_response_message", count, 2);
  ByteView contactMessage = asBytes(rt, args[0]);
  ByteView responseProto = asBytes(rt, args[1]);
  ProcessPrePairResponseMessageResult result =
      process_pre_pair_no_keys_response_message(contactMessage.ptr,
                                                contactMessage.len,
                                                responseProto.ptr,
                                                responseProto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> mlkemKey = takeBuffer(result.mlkem_encapsulation_key);
  std::vector<uint8_t> eciesKey = takeBuffer(result.ecies_public_key);
  std::vector<uint8_t> commitment = takeBuffer(result.fingerprint_commitment);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "mlkem_encapsulation_key",
                      toArrayBuffer(rt, mlkemKey.data(), mlkemKey.size()));
  payload.setProperty(rt, "ecies_public_key",
                      toArrayBuffer(rt, eciesKey.data(), eciesKey.size()));
  payload.setProperty(rt, "nonce",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.nonce)));
  payload.setProperty(rt, "fingerprint_commitment",
                      toArrayBuffer(rt, commitment.data(), commitment.size()));
  return jsi::Value(rt, payload);
}

/// `pairing_fingerprint(sharedKey: ArrayBuffer) -> string`
jsi::Value pairingFingerprint(jsi::Runtime& rt,
                              const jsi::Value&,
                              const jsi::Value* args,
                              size_t count) {
  requireArgs(rt, "pairing_fingerprint", count, 1);
  ByteView sharedKey = asBytes(rt, args[0]);
  PairingFingerprintResult result =
      pairing_fingerprint(sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::string fingerprint = takeString(result.fingerprint);
  return jsi::String::createFromUtf8(rt, fingerprint);
}

/// `produce_get_share_request_message(channelId: bigint, secretId: bigint,
///   version: number, sharedKey: ArrayBuffer, epoch: number, replyTo:
///   ArrayBuffer|null) -> ArrayBuffer`
jsi::Value produceGetShareRequestMessage(jsi::Runtime& rt,
                                         const jsi::Value&,
                                         const jsi::Value* args,
                                         size_t count) {
  requireArgs(rt, "produce_get_share_request_message", count, 6);
  uint64_t channelId = asU64(rt, args[0]);
  uint64_t secretId = asU64(rt, args[1]);
  auto version = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_get_share_request_message", "version", args[2], std::numeric_limits<uint32_t>::max()));
  ByteView sharedKey = asBytes(rt, args[3]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_get_share_request_message", "epoch", args[4], std::numeric_limits<uint32_t>::max()));
  ByteView replyTo = asBytes(rt, args[5]);
  ProduceGetShareRequestMessageResult result = produce_get_share_request_message(
      channelId, secretId, version, sharedKey.ptr, sharedKey.len, epoch,
      replyTo.ptr, replyTo.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_get_share_request(request: ArrayBuffer, sharedKey: ArrayBuffer)
///   -> { channel_id, request_proto_bytes }`
jsi::Value extractGetShareRequest(jsi::Runtime& rt,
                                  const jsi::Value&,
                                  const jsi::Value* args,
                                  size_t count) {
  requireArgs(rt, "extract_get_share_request", count, 2);
  ByteView request = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractGetShareRequestResult result = extract_get_share_request(
      request.ptr, request.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_get_share_response_message(channelId: bigint, requestProto:
///   ArrayBuffer, storedShareProto: ArrayBuffer, sharedKey: ArrayBuffer,
///   epoch: number) -> ArrayBuffer`
jsi::Value produceGetShareResponseMessage(jsi::Runtime& rt,
                                          const jsi::Value&,
                                          const jsi::Value* args,
                                          size_t count) {
  requireArgs(rt, "produce_get_share_response_message", count, 5);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView requestProto = asBytes(rt, args[1]);
  ByteView storedShareProto = asBytes(rt, args[2]);
  ByteView sharedKey = asBytes(rt, args[3]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_get_share_response_message", "epoch", args[4], std::numeric_limits<uint32_t>::max()));
  ProduceGetShareResponseMessageResult result = produce_get_share_response_message(
      channelId, requestProto.ptr, requestProto.len, storedShareProto.ptr,
      storedShareProto.len, sharedKey.ptr, sharedKey.len, epoch);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_get_share_response(response: ArrayBuffer, sharedKey: ArrayBuffer)
///   -> { channel_id, response_proto_bytes }`
jsi::Value extractGetShareResponse(jsi::Runtime& rt,
                                   const jsi::Value&,
                                   const jsi::Value* args,
                                   size_t count) {
  requireArgs(rt, "extract_get_share_response", count, 2);
  ByteView response = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractGetShareResponseResult result = extract_get_share_response(
      response.ptr, response.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `recover_from_share_responses(responses: ArrayBuffer, secretId: bigint,
///   version: number) -> ArrayBuffer`
jsi::Value recoverFromShareResponses(jsi::Runtime& rt,
                                     const jsi::Value&,
                                     const jsi::Value* args,
                                     size_t count) {
  requireArgs(rt, "recover_from_share_responses", count, 3);
  ByteView responses = asBytes(rt, args[0]);
  uint64_t secretId = asU64(rt, args[1]);
  auto version = static_cast<uint32_t>(asScalarInteger(
      rt, "recover_from_share_responses", "version", args[2], std::numeric_limits<uint32_t>::max()));
  RecoverFromShareResponsesResult result = recover_from_share_responses(
      responses.ptr, responses.len, secretId, version);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.secret_data);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `protect_secret(secretId: bigint, secretData: ArrayBuffer, channels:
///   (bigint|number)[], weights: number[], threshold: number, version:
///   number) -> ArrayBuffer`
jsi::Value protectSecret(jsi::Runtime& rt,
                         const jsi::Value&,
                         const jsi::Value* args,
                         size_t count) {
  requireArgs(rt, "protect_secret", count, 6);
  uint64_t secretId = asU64(rt, args[0]);
  ByteView secretData = asBytes(rt, args[1]);
  std::vector<uint64_t> channels = asU64Array(rt, "protect_secret", args[2]);
  std::vector<uint32_t> weights = asU32Array(rt, "protect_secret", args[3]);
  if (channels.size() != weights.size()) {
    throwArgumentError(rt, "protect_secret: channels and weights must have the same length");
  }
  auto threshold = static_cast<size_t>(asScalarInteger(
      rt, "protect_secret", "threshold", args[4], std::numeric_limits<size_t>::max()));
  auto version = static_cast<uint32_t>(asScalarInteger(
      rt, "protect_secret", "version", args[5], std::numeric_limits<uint32_t>::max()));
  ProtectSecretResult result = protect_secret(
      secretId, secretData.ptr, secretData.len, channels.data(),
      weights.data(), channels.size(), threshold, version);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.shares_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `produce_store_share_request_message(channelId: bigint, version: number,
///   secretId: bigint, committedShare: ArrayBuffer, keepVersion: number,
///   description: ArrayBuffer, sharedKey: ArrayBuffer, epoch: number,
///   replyTo: ArrayBuffer|null) -> ArrayBuffer`
jsi::Value produceStoreShareRequestMessage(jsi::Runtime& rt,
                                          const jsi::Value&,
                                          const jsi::Value* args,
                                          size_t count) {
  requireArgs(rt, "produce_store_share_request_message", count, 9);
  uint64_t channelId = asU64(rt, args[0]);
  auto version = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_store_share_request_message", "version", args[1], std::numeric_limits<uint32_t>::max()));
  uint64_t secretId = asU64(rt, args[2]);
  ByteView committedShare = asBytes(rt, args[3]);
  auto keepVersion = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_store_share_request_message", "keep_version", args[4], std::numeric_limits<uint32_t>::max()));
  ByteView description = asBytes(rt, args[5]);
  ByteView sharedKey = asBytes(rt, args[6]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_store_share_request_message", "epoch", args[7], std::numeric_limits<uint32_t>::max()));
  ByteView replyTo = asBytes(rt, args[8]);
  ProduceStoreShareRequestMessageResult result =
      produce_store_share_request_message(
          channelId, version, secretId, committedShare.ptr,
          committedShare.len, keepVersion,
          description.ptr, description.len, sharedKey.ptr, sharedKey.len,
          epoch, replyTo.ptr, replyTo.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_store_share_request(request: ArrayBuffer, sharedKey:
///   ArrayBuffer) -> { channel_id, request_proto_bytes }`
jsi::Value extractStoreShareRequest(jsi::Runtime& rt,
                                    const jsi::Value&,
                                    const jsi::Value* args,
                                    size_t count) {
  requireArgs(rt, "extract_store_share_request", count, 2);
  ByteView request = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractStoreShareRequestResult result = extract_store_share_request(
      request.ptr, request.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_store_share_response_message(channelId: bigint, requestProto:
///   ArrayBuffer, sharedKey: ArrayBuffer, epoch: number) -> { wire_bytes,
///   committed_share_bytes, secret_id, version }`
jsi::Value produceStoreShareResponseMessage(jsi::Runtime& rt,
                                           const jsi::Value&,
                                           const jsi::Value* args,
                                           size_t count) {
  requireArgs(rt, "produce_store_share_response_message", count, 4);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView requestProto = asBytes(rt, args[1]);
  ByteView sharedKey = asBytes(rt, args[2]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_store_share_response_message", "epoch", args[3], std::numeric_limits<uint32_t>::max()));
  ProduceStoreShareResponseMessageResult result =
      produce_store_share_response_message(channelId, requestProto.ptr,
                                            requestProto.len, sharedKey.ptr,
                                            sharedKey.len, epoch);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> wireBytes = takeBuffer(result.wire_bytes);
  std::vector<uint8_t> committedShareBytes =
      takeBuffer(result.committed_share_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "wire_bytes",
                      toArrayBuffer(rt, wireBytes.data(), wireBytes.size()));
  payload.setProperty(
      rt, "committed_share_bytes",
      toArrayBuffer(rt, committedShareBytes.data(), committedShareBytes.size()));
  payload.setProperty(rt, "secret_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.secret_id)));
  payload.setProperty(rt, "version",
                      jsi::Value(static_cast<double>(result.version)));
  return jsi::Value(rt, payload);
}

/// `extract_store_share_response(response: ArrayBuffer, sharedKey:
///   ArrayBuffer) -> { channel_id, response_proto_bytes }`
jsi::Value extractStoreShareResponse(jsi::Runtime& rt,
                                     const jsi::Value&,
                                     const jsi::Value* args,
                                     size_t count) {
  requireArgs(rt, "extract_store_share_response", count, 2);
  ByteView response = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractStoreShareResponseResult result = extract_store_share_response(
      response.ptr, response.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `process_store_share_response_message(version: number, responseProto:
///   ArrayBuffer) -> undefined`
jsi::Value processStoreShareResponseMessage(jsi::Runtime& rt,
                                           const jsi::Value&,
                                           const jsi::Value* args,
                                           size_t count) {
  requireArgs(rt, "process_store_share_response_message", count, 2);
  auto version = static_cast<uint32_t>(asScalarInteger(
      rt, "process_store_share_response_message", "version", args[0], std::numeric_limits<uint32_t>::max()));
  ByteView responseProto = asBytes(rt, args[1]);
  ProcessStoreShareResponseMessageResult result =
      process_store_share_response_message(version, responseProto.ptr,
                                            responseProto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  return jsi::Value::undefined();
}

/// `produce_unpair_request_message(channelId: bigint, memo: ArrayBuffer,
///   sharedKey: ArrayBuffer, epoch: number, replyTo: ArrayBuffer|null,
///   unpairChannelId: bigint) -> ArrayBuffer`
jsi::Value produceUnpairRequestMessage(jsi::Runtime& rt,
                                       const jsi::Value&,
                                       const jsi::Value* args,
                                       size_t count) {
  requireArgs(rt, "produce_unpair_request_message", count, 6);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView memo = asBytes(rt, args[1]);
  ByteView sharedKey = asBytes(rt, args[2]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_unpair_request_message", "epoch", args[3], std::numeric_limits<uint32_t>::max()));
  ByteView replyTo = asBytes(rt, args[4]);
  uint64_t unpairChannelId = asU64(rt, args[5]);
  ProduceUnpairRequestMessageResult result = produce_unpair_request_message(
      channelId, memo.ptr, memo.len, sharedKey.ptr, sharedKey.len, epoch,
      replyTo.ptr, replyTo.len, unpairChannelId);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_unpair_request(request: ArrayBuffer, sharedKey: ArrayBuffer) ->
///   { channel_id, memo, request_proto_bytes }`
jsi::Value extractUnpairRequest(jsi::Runtime& rt,
                                const jsi::Value&,
                                const jsi::Value* args,
                                size_t count) {
  requireArgs(rt, "extract_unpair_request", count, 2);
  ByteView request = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractUnpairRequestResult result = extract_unpair_request(
      request.ptr, request.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::string memo = takeString(result.memo);
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "memo", jsi::String::createFromUtf8(rt, memo));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_unpair_response_message(channelId: bigint, sharedKey:
///   ArrayBuffer, epoch: number, unpairChannelId: bigint) -> ArrayBuffer`
jsi::Value produceUnpairResponseMessage(jsi::Runtime& rt,
                                        const jsi::Value&,
                                        const jsi::Value* args,
                                        size_t count) {
  requireArgs(rt, "produce_unpair_response_message", count, 4);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_unpair_response_message", "epoch", args[2], std::numeric_limits<uint32_t>::max()));
  uint64_t unpairChannelId = asU64(rt, args[3]);
  ProduceUnpairResponseMessageResult result = produce_unpair_response_message(
      channelId, sharedKey.ptr, sharedKey.len, epoch, unpairChannelId);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_unpair_response(response: ArrayBuffer, sharedKey: ArrayBuffer)
///   -> { channel_id, response_proto_bytes }`
jsi::Value extractUnpairResponse(jsi::Runtime& rt,
                                 const jsi::Value&,
                                 const jsi::Value* args,
                                 size_t count) {
  requireArgs(rt, "extract_unpair_response", count, 2);
  ByteView response = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractUnpairResponseResult result = extract_unpair_response(
      response.ptr, response.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `process_unpair_response_message(responseProto: ArrayBuffer) ->
///   undefined`
jsi::Value processUnpairResponseMessage(jsi::Runtime& rt,
                                       const jsi::Value&,
                                       const jsi::Value* args,
                                       size_t count) {
  requireArgs(rt, "process_unpair_response_message", count, 1);
  ByteView responseProto = asBytes(rt, args[0]);
  ProcessUnpairResponseResult result = process_unpair_response_message(
      responseProto.ptr, responseProto.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  return jsi::Value::undefined();
}

/// `produce_verify_share_request_message(channelId: bigint, secretId:
///   bigint, version: number, sharedKey: ArrayBuffer, epoch: number,
///   replyTo: ArrayBuffer|null) -> ArrayBuffer`
jsi::Value produceVerifyShareRequestMessage(jsi::Runtime& rt,
                                           const jsi::Value&,
                                           const jsi::Value* args,
                                           size_t count) {
  requireArgs(rt, "produce_verify_share_request_message", count, 6);
  uint64_t channelId = asU64(rt, args[0]);
  uint64_t secretId = asU64(rt, args[1]);
  auto version = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_verify_share_request_message", "version", args[2], std::numeric_limits<uint32_t>::max()));
  ByteView sharedKey = asBytes(rt, args[3]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_verify_share_request_message", "epoch", args[4], std::numeric_limits<uint32_t>::max()));
  ByteView replyTo = asBytes(rt, args[5]);
  ProduceVerifyShareRequestMessageResult result =
      produce_verify_share_request_message(channelId, secretId, version,
                                            sharedKey.ptr, sharedKey.len, epoch,
                                            replyTo.ptr, replyTo.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_verify_share_request(request: ArrayBuffer, sharedKey:
///   ArrayBuffer) -> { channel_id, request_proto_bytes }`
jsi::Value extractVerifyShareRequest(jsi::Runtime& rt,
                                     const jsi::Value&,
                                     const jsi::Value* args,
                                     size_t count) {
  requireArgs(rt, "extract_verify_share_request", count, 2);
  ByteView request = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractVerifyShareRequestResult result = extract_verify_share_request(
      request.ptr, request.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.request_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "request_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `produce_verify_share_response_message(channelId: bigint, requestProto:
///   ArrayBuffer, sharedKey: ArrayBuffer, epoch: number, shareContent:
///   ArrayBuffer) -> ArrayBuffer`
jsi::Value produceVerifyShareResponseMessage(jsi::Runtime& rt,
                                            const jsi::Value&,
                                            const jsi::Value* args,
                                            size_t count) {
  requireArgs(rt, "produce_verify_share_response_message", count, 5);
  uint64_t channelId = asU64(rt, args[0]);
  ByteView requestProto = asBytes(rt, args[1]);
  ByteView sharedKey = asBytes(rt, args[2]);
  auto epoch = static_cast<uint32_t>(asScalarInteger(
      rt, "produce_verify_share_response_message", "epoch", args[3], std::numeric_limits<uint32_t>::max()));
  ByteView shareContent = asBytes(rt, args[4]);
  ProduceVerifyShareResponseMessageResult result =
      produce_verify_share_response_message(
          channelId, requestProto.ptr, requestProto.len, sharedKey.ptr,
          sharedKey.len, epoch, shareContent.ptr, shareContent.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_wire_bytes);
  return toArrayBuffer(rt, bytes.data(), bytes.size());
}

/// `extract_verify_share_response(response: ArrayBuffer, sharedKey:
///   ArrayBuffer) -> { channel_id, response_proto_bytes }`
jsi::Value extractVerifyShareResponse(jsi::Runtime& rt,
                                      const jsi::Value&,
                                      const jsi::Value* args,
                                      size_t count) {
  requireArgs(rt, "extract_verify_share_response", count, 2);
  ByteView response = asBytes(rt, args[0]);
  ByteView sharedKey = asBytes(rt, args[1]);
  ExtractVerifyShareResponseResult result = extract_verify_share_response(
      response.ptr, response.len, sharedKey.ptr, sharedKey.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  std::vector<uint8_t> bytes = takeBuffer(result.response_proto_bytes);
  auto payload = jsi::Object(rt);
  payload.setProperty(rt, "channel_id",
                      jsi::Value(rt, jsi::BigInt::fromUint64(rt, result.channel_id)));
  payload.setProperty(rt, "response_proto_bytes",
                      toArrayBuffer(rt, bytes.data(), bytes.size()));
  return jsi::Value(rt, payload);
}

/// `process_verify_share_response_message(requestProto: ArrayBuffer,
///   responseProto: ArrayBuffer, shareContent: ArrayBuffer) -> boolean`
jsi::Value processVerifyShareResponseMessage(jsi::Runtime& rt,
                                            const jsi::Value&,
                                            const jsi::Value* args,
                                            size_t count) {
  requireArgs(rt, "process_verify_share_response_message", count, 3);
  ByteView requestProto = asBytes(rt, args[0]);
  ByteView responseProto = asBytes(rt, args[1]);
  ByteView shareContent = asBytes(rt, args[2]);
  VerifyShareResponseResult result = process_verify_share_response_message(
      requestProto.ptr, requestProto.len, responseProto.ptr,
      responseProto.len, shareContent.ptr, shareContent.len);
  if (result.error.code != 0) {
    throwDeRecError(rt, result.error);
  }
  return jsi::Value(static_cast<bool>(result.is_valid));
}

void bind(jsi::Runtime& rt,
          jsi::Object& host,
          const char* name,
          size_t argCount,
          jsi::HostFunctionType body) {
  host.setProperty(rt, name,
                   jsi::Function::createFromHostFunction(
                       rt, jsi::PropNameID::forAscii(rt, name), argCount,
                       std::move(body)));
}

}  // namespace

void installPrimitives(jsi::Runtime& rt, jsi::Object& host) {
  bind(rt, host, "version", 0, protocolVersion);
  bind(rt, host, "min_supported_protocol_version", 0, minSupportedProtocolVersion);
  bind(rt, host, "deprecated_below_protocol_version", 0, deprecatedBelowProtocolVersion);
  bind(rt, host, "parse_protocol_version", 1, parseProtocolVersion);
  bind(rt, host, "compare_protocol_versions", 4, compareProtocolVersions);
  bind(rt, host, "reserved_keys", 0, reservedKeys);
  bind(rt, host, "generate_replica_id", 0, generateReplicaId);
  bind(rt, host, "produce_get_secret_ids_versions_request_message", 4,
       produceGetSecretIdsVersionsRequestMessage);
  bind(rt, host, "extract_get_secret_ids_versions_request", 2,
       extractGetSecretIdsVersionsRequest);
  bind(rt, host, "produce_get_secret_ids_versions_response_message", 4,
       produceGetSecretIdsVersionsResponseMessage);
  bind(rt, host, "extract_get_secret_ids_versions_response", 2,
       extractGetSecretIdsVersionsResponse);
  bind(rt, host, "process_get_secret_ids_versions_response_message", 1,
       processGetSecretIdsVersionsResponseMessage);
  bind(rt, host, "apply_trace_id_to_envelope", 2, applyTraceId);
  bind(rt, host, "read_trace_id_from_envelope", 1, readTraceId);
  bind(rt, host, "encrypted_payload_from_envelope", 1, encryptedPayload);
  bind(rt, host, "read_sequence_from_envelope", 1, readSequence);
  bind(rt, host, "derive_channel_key", 3, deriveChannelKey);
  bind(rt, host, "create_contact_message", 5, createContactMessage);
  bind(rt, host, "encode_contact_message", 1, encodeContactMessage);
  bind(rt, host, "decode_contact_message", 1, decodeContactMessage);
  bind(rt, host, "transport_protocol_discriminant", 1,
       transportProtocolDiscriminant);
  bind(rt, host, "decode_message_json", 2, decodeMessageJson);
  bind(rt, host, "encode_message_json", 2, encodeMessageJson);
  bind(rt, host, "produce_pair_request_message", 5, producePairRequestMessage);
  bind(rt, host, "extract_pair_request", 3, extractPairRequest);
  bind(rt, host, "produce_pair_response_message", 6, producePairResponseMessage);
  bind(rt, host, "extract_pair_response", 2, extractPairResponse);
  bind(rt, host, "produce_pair_response_message_legacy", 6,
       producePairResponseMessageLegacy);
  bind(rt, host, "process_pair_response_message", 4, processPairResponseMessage);
  bind(rt, host, "process_pair_response_message_legacy", 4,
       processPairResponseMessageLegacy);
  bind(rt, host, "produce_pre_pair_request_message", 2,
       producePrePairRequestMessage);
  bind(rt, host, "extract_pre_pair_request", 1, extractPrePairRequest);
  bind(rt, host, "produce_pre_pair_response_message", 3,
       producePrePairResponseMessage);
  bind(rt, host, "extract_pre_pair_response", 1, extractPrePairResponse);
  bind(rt, host, "process_pre_pair_response_message", 2,
       processPrePairResponseMessage);
  bind(rt, host, "produce_pre_pair_no_keys_response_message", 2,
       producePrePairNoKeysResponseMessage);
  bind(rt, host, "process_pre_pair_no_keys_response_message", 2,
       processPrePairNoKeysResponseMessage);
  bind(rt, host, "pairing_fingerprint", 1, pairingFingerprint);
  bind(rt, host, "produce_get_share_request_message", 6,
       produceGetShareRequestMessage);
  bind(rt, host, "extract_get_share_request", 2, extractGetShareRequest);
  bind(rt, host, "produce_get_share_response_message", 5,
       produceGetShareResponseMessage);
  bind(rt, host, "extract_get_share_response", 2, extractGetShareResponse);
  bind(rt, host, "recover_from_share_responses", 3, recoverFromShareResponses);
  bind(rt, host, "protect_secret", 6, protectSecret);
  bind(rt, host, "produce_store_share_request_message", 9,
       produceStoreShareRequestMessage);
  bind(rt, host, "extract_store_share_request", 2, extractStoreShareRequest);
  bind(rt, host, "produce_store_share_response_message", 4,
       produceStoreShareResponseMessage);
  bind(rt, host, "extract_store_share_response", 2, extractStoreShareResponse);
  bind(rt, host, "process_store_share_response_message", 2,
       processStoreShareResponseMessage);
  bind(rt, host, "produce_unpair_request_message", 6,
       produceUnpairRequestMessage);
  bind(rt, host, "extract_unpair_request", 2, extractUnpairRequest);
  bind(rt, host, "produce_unpair_response_message", 4,
       produceUnpairResponseMessage);
  bind(rt, host, "extract_unpair_response", 2, extractUnpairResponse);
  bind(rt, host, "process_unpair_response_message", 1,
       processUnpairResponseMessage);
  bind(rt, host, "produce_verify_share_request_message", 6,
       produceVerifyShareRequestMessage);
  bind(rt, host, "extract_verify_share_request", 2, extractVerifyShareRequest);
  bind(rt, host, "produce_verify_share_response_message", 5,
       produceVerifyShareResponseMessage);
  bind(rt, host, "extract_verify_share_response", 2, extractVerifyShareResponse);
  bind(rt, host, "process_verify_share_response_message", 3,
       processVerifyShareResponseMessage);
}

}  // namespace derec
