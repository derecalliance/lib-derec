// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#include "StoreCallbacks.h"

#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "Convert.h"
#include "Primitives.h"
#include "UserSecretsJson.h"

using namespace facebook;

namespace derec {

namespace {

// Struct-layout guards. Every field is pointer-sized, so a struct's
// size is exactly its member count times `sizeof(void*)` on every ABI this
// binding targets; a mismatch means `derec_ffi.h` grew or shrank a field
// this file has not been updated to match.

static_assert(sizeof(ChannelStoreCallbacks) == 11 * sizeof(void*),
              "ChannelStoreCallbacks layout changed; update the bindings");
static_assert(sizeof(SecretStoreCallbacks) == 8 * sizeof(void*),
              "SecretStoreCallbacks layout changed; update the bindings");
static_assert(sizeof(ShareStoreCallbacks) == 12 * sizeof(void*),
              "ShareStoreCallbacks layout changed; update the bindings");
static_assert(sizeof(UserSecretStoreCallbacks) == 5 * sizeof(void*),
              "UserSecretStoreCallbacks layout changed; update the bindings");
static_assert(sizeof(StateStoreCallbacks) == 8 * sizeof(void*),
              "StateStoreCallbacks layout changed; update the bindings");
static_assert(sizeof(TransportCallbacks) == 2 * sizeof(void*),
              "TransportCallbacks layout changed; update the bindings");
static_assert(sizeof(CommunicationInfoValidatorCallbacks) == 3 * sizeof(void*),
              "CommunicationInfoValidatorCallbacks layout changed; update the bindings");

/// Write `bytes` into a store callback's out-parameters. Returns `false`
/// only when the allocation itself failed; a genuinely empty `bytes` still
/// returns `true` with `*outPtr = nullptr, *outLen = 0` — that is the
/// documented "no payload" encoding, not an error. Callers MUST map a
/// `false` return to `kBackendFailure` rather than the success code they
/// were about to return: silently degrading an allocation failure into an
/// empty successful payload would make an out-of-memory condition
/// indistinguishable from a legitimate "not found", which can corrupt a
/// secret recovery exactly as a fabricated `1` would.
///
/// The buffer is allocated by this binding; Rust copies the contents and
/// returns the pointer through the same struct's `free_buffer`, so no
/// cross-allocator free can occur.
bool writeOut(const std::vector<uint8_t>& bytes, uint8_t** outPtr, size_t* outLen) {
  if (bytes.empty()) {
    *outPtr = nullptr;
    *outLen = 0;
    return true;
  }
  OwnedBytes owned = allocBytes(bytes.size());
  if (owned.ptr == nullptr) {
    *outPtr = nullptr;
    *outLen = 0;
    return false;
  }
  std::memcpy(owned.ptr, bytes.data(), bytes.size());
  *outPtr = owned.ptr;
  *outLen = owned.len;
  return true;
}

/// A decimal-string `jsi::Value`, matching every id parameter in
/// `src/types.ts` (`secretId`, `channelId`, `replicaId` are `string`, not
/// `bigint`, so real ids beyond `Number.MAX_SAFE_INTEGER` survive JS number
/// handling intact).
jsi::Value idVal(jsi::Runtime& rt, uint64_t id) {
  return jsi::Value(rt, jsi::String::createFromUtf8(rt, std::to_string(id)));
}

/// True only for a non-empty run of ASCII decimal digits.
///
/// Every `u64` id crosses this boundary as a decimal string, and the wire
/// JSON built below splices those strings in directly — as a bare integer
/// literal for a channel id, and inside quotes for a secret id — rather than
/// routing them through a JS number, which loses precision above 2^53. That
/// splice is only sound if the string really is nothing but digits: any other
/// content would produce malformed JSON, or inject application-chosen
/// structure into the document Rust then deserialises. The store contract
/// already says these are `u64`-as-decimal-string, so anything else is a
/// malformed store return, not a value to interpret.
bool isDecimalDigits(const std::string& text) {
  if (text.empty()) {
    return false;
  }
  for (char c : text) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  return true;
}

/// Append a byte range as a bare JSON array of decimal integers.
void appendByteArrayJson(std::string& text, const uint8_t* bytes, size_t len) {
  text += '[';
  for (size_t i = 0; i < len; ++i) {
    if (i != 0) text += ',';
    text += std::to_string(bytes[i]);
  }
  text += ']';
}

std::vector<uint8_t> secretValueRecordJson(uint32_t kind, const uint8_t* bytes, size_t len) {
  std::string text = "{\"kind\":" + std::to_string(kind) + ",\"bytes\":";
  appendByteArrayJson(text, bytes, len);
  text += '}';
  return std::vector<uint8_t>(text.begin(), text.end());
}

jsi::Array u32VectorToJsArray(jsi::Runtime& rt, const std::vector<uint32_t>& values) {
  jsi::Array arr(rt, values.size());
  for (size_t i = 0; i < values.size(); ++i) {
    arr.setValueAtIndex(rt, i, jsi::Value(static_cast<int>(values[i])));
  }
  return arr;
}

jsi::Array u64VectorToJsStringArray(jsi::Runtime& rt, const std::vector<uint64_t>& ids) {
  jsi::Array arr(rt, ids.size());
  for (size_t i = 0; i < ids.size(); ++i) {
    arr.setValueAtIndex(rt, i, jsi::Value(rt, jsi::String::createFromUtf8(rt, std::to_string(ids[i]))));
  }
  return arr;
}

// `ResultConverter`s. Each encodes a settled JS value into the private
// `CallResult.bytes` payload the calling extern "C" function decodes once
// `callSync` returns — a channel this file controls end to end, so each
// converter is free to define its own encoding.

/// Load-family convention: `null`/`undefined` is "absent" (code `1`); any
/// other value is read as bytes and passed through unmodified (code `0`).
/// Valid whenever the wire's out-parameter bytes are exactly what the JS
/// store returns, with no re-encoding needed.
CallResult toCallResult(jsi::Runtime& rt, const jsi::Value& value) {
  if (value.isNull() || value.isUndefined()) {
    return CallResult{1, {}};
  }
  ByteView view = asBytes(rt, value);
  return CallResult{0, std::vector<uint8_t>(view.ptr, view.ptr + view.len)};
}

/// For `save`/`remove`/`link`/`send`-family methods: the resolved value is
/// `undefined` (a `Promise<void>`) and carries no information. Success is
/// always code `0`; only a rejection (handled by `settleFromPromise`'s
/// `onErr`) becomes a backend failure. Never routes a value through the
/// load-family "null means absent" convention.
CallResult toVoidResult(jsi::Runtime&, const jsi::Value&) { return CallResult{0, {}}; }

/// Boolean-shaped outputs (`ChannelStore.remove`, `StateStore.remove`):
/// encode `true` as one byte, `false` as zero bytes. The calling function
/// derives `out_existed` / `out_removed` from `result.bytes.empty()`.
///
/// A non-boolean is a malformed store return, not a `false`: reporting it as
/// `false` would tell the protocol that a record it just asked to delete was
/// never there, which is a claim about storage this binding has no grounds to
/// make. It is a backend failure.
CallResult toBoolResult(jsi::Runtime&, const jsi::Value& value) {
  if (!value.isBool()) {
    return CallResult{kBackendFailure, {}};
  }
  return CallResult{0, value.asBool() ? std::vector<uint8_t>{1} : std::vector<uint8_t>{}};
}

/// `ShareStore.latestVersion(): Promise<number | null>`. Absent (`null`)
/// encodes as zero bytes; a version encodes as 4 little-endian bytes so the
/// calling function can rebuild `out_has_version` / `out_version`.
CallResult toVersionResult(jsi::Runtime&, const jsi::Value& value) {
  if (value.isNull() || value.isUndefined()) {
    return CallResult{0, {}};
  }
  auto version = static_cast<uint32_t>(value.asNumber());
  std::vector<uint8_t> bytes(4);
  bytes[0] = static_cast<uint8_t>(version & 0xFF);
  bytes[1] = static_cast<uint8_t>((version >> 8) & 0xFF);
  bytes[2] = static_cast<uint8_t>((version >> 16) & 0xFF);
  bytes[3] = static_cast<uint8_t>((version >> 24) & 0xFF);
  return CallResult{0, bytes};
}

/// `ChannelStore.linkedChannels(): Promise<string[]>`. Rust decodes this as
/// a bare JSON array of `u64`; an empty JS array is written as literally
/// empty bytes so Rust's own "nothing linked" fallback (defaulting to the
/// channel itself) applies, matching what an absent record would produce.
///
/// A non-array return is a backend failure. Reporting it as the empty result
/// would trigger that same fallback and silently narrow the set of channels a
/// share is linked to, which is a protocol-visible outcome invented by the
/// binding rather than read from storage.
CallResult toLinkedChannelsResult(jsi::Runtime& rt, const jsi::Value& value) {
  if (!value.isObject()) {
    return CallResult{kBackendFailure, {}};
  }
  jsi::Array arr = value.asObject(rt).asArray(rt);
  size_t n = arr.size(rt);
  if (n == 0) {
    return CallResult{0, {}};
  }
  std::string text = "[";
  for (size_t i = 0; i < n; ++i) {
    if (i != 0) text += ',';
    // Each element is a decimal-digit channel id string — already a valid
    // bare JSON integer literal, so splice it in verbatim rather than
    // routing it through a JS number, which loses precision above 2^53.
    std::string channelId = arr.getValueAtIndex(rt, i).asString(rt).utf8(rt);
    if (!isDecimalDigits(channelId)) {
      return CallResult{kBackendFailure, {}};
    }
    text += channelId;
  }
  text += ']';
  return CallResult{0, std::vector<uint8_t>(text.begin(), text.end())};
}

/// Appends one JS `Share` as the wire's `ShareRecord` JSON object. Returns
/// `false`, leaving `text` partially written, when the share cannot cross.
bool appendShareRecordJson(jsi::Runtime& rt, std::string& text, const jsi::Object& entry) {
  std::string secretIdStr = entry.getProperty(rt, "secretId").asString(rt).utf8(rt);
  if (!isDecimalDigits(secretIdStr)) {
    return false;
  }
  auto version = static_cast<uint32_t>(entry.getProperty(rt, "version").asNumber());
  ByteView bytes = asBytes(rt, entry.getProperty(rt, "bytes"));
  text += "{\"secret_id\":\"" + secretIdStr + "\",\"version\":" + std::to_string(version) +
          ",\"bytes\":";
  appendByteArrayJson(text, bytes.ptr, bytes.len);
  // `subshares` and `threshold`: `null`/`undefined` is none and is omitted,
  // as Rust omits it; anything else must be a `u32` to cross as one.
  for (const char* field : {"subshares", "threshold"}) {
    jsi::Value value = entry.getProperty(rt, field);
    if (value.isNull() || value.isUndefined()) continue;
    if (!value.isNumber()) {
      return false;
    }
    double number = value.asNumber();
    if (!(number >= 0 && number <= 4294967295.0) ||
        number != static_cast<double>(static_cast<uint32_t>(number))) {
      return false;
    }
    text += std::string(",\"") + field + "\":" + std::to_string(static_cast<uint32_t>(number));
  }
  text += '}';
  return true;
}

/// `ShareStore.{load,loadAll}(): Promise<Share[]>`. Encodes the resolved
/// array as the wire's `Vec<ShareRecord>` JSON.
///
/// A non-array return is a backend failure, never an empty list: "zero
/// shares, successfully" is exactly the report that turns an unreadable store
/// into a failed recovery with no error to trace it back to.
CallResult toShareListResult(jsi::Runtime& rt, const jsi::Value& value) {
  if (!value.isObject()) {
    return CallResult{kBackendFailure, {}};
  }
  jsi::Array arr = value.asObject(rt).asArray(rt);
  size_t n = arr.size(rt);
  std::string text = "[";
  for (size_t i = 0; i < n; ++i) {
    if (i != 0) text += ',';
    if (!appendShareRecordJson(rt, text, arr.getValueAtIndex(rt, i).asObject(rt))) {
      return CallResult{kBackendFailure, {}};
    }
  }
  text += ']';
  return CallResult{0, std::vector<uint8_t>(text.begin(), text.end())};
}

/// `ShareStore.loadMany(): Promise<[channelId: string, share: Share][]>`.
/// Encodes the resolved array as the wire's `Vec<(String, ShareRecord)>`
/// JSON: each entry a `[channel_id, share]` pair, `channel_id` the decimal
/// string kept as a JSON string, `share` encoded exactly as `load` encodes it.
///
/// A non-array return, or an entry that is not a two-element
/// `[decimal string, Share]` array, is a backend failure.
CallResult toShareEntryListResult(jsi::Runtime& rt, const jsi::Value& value) {
  if (!value.isObject()) {
    return CallResult{kBackendFailure, {}};
  }
  jsi::Array arr = value.asObject(rt).asArray(rt);
  size_t n = arr.size(rt);
  std::string text = "[";
  for (size_t i = 0; i < n; ++i) {
    if (i != 0) text += ',';
    jsi::Value entry = arr.getValueAtIndex(rt, i);
    if (!entry.isObject() || !entry.asObject(rt).isArray(rt)) {
      return CallResult{kBackendFailure, {}};
    }
    jsi::Array pair = entry.asObject(rt).asArray(rt);
    if (pair.size(rt) != 2) {
      return CallResult{kBackendFailure, {}};
    }
    jsi::Value channel = pair.getValueAtIndex(rt, 0);
    jsi::Value share = pair.getValueAtIndex(rt, 1);
    if (!channel.isString() || !share.isObject()) {
      return CallResult{kBackendFailure, {}};
    }
    std::string channelId = channel.asString(rt).utf8(rt);
    if (!isDecimalDigits(channelId)) {
      return CallResult{kBackendFailure, {}};
    }
    text += "[\"" + channelId + "\",";
    if (!appendShareRecordJson(rt, text, share.asObject(rt))) {
      return CallResult{kBackendFailure, {}};
    }
    text += ']';
  }
  text += ']';
  return CallResult{0, std::vector<uint8_t>(text.begin(), text.end())};
}

/// `SecretStore.load(): Promise<Uint8Array | null | undefined>`. `kind` is
/// captured by value so the returned bytes can be re-wrapped as the wire's
/// `SecretValueRecord`, whose `kind` field the FFI struct's `load` does not
/// otherwise carry back out.
ResultConverter makeSecretLoadResult(uint32_t kind) {
  return [kind](jsi::Runtime& rt, const jsi::Value& value) -> CallResult {
    if (value.isNull() || value.isUndefined()) {
      return CallResult{1, {}};
    }
    ByteView bytes = asBytes(rt, value);
    return CallResult{0, secretValueRecordJson(kind, bytes.ptr, bytes.len)};
  };
}

/// `SecretStore.loadMany(): Promise<Array<Uint8Array | null | undefined>>`.
/// Encodes the resolved array element by element, in order, as the wire's
/// `Vec<Option<SecretValueRecord>>` JSON: the record `load` builds, or `null`
/// for a `null`/`undefined` entry. The library pairs entries with the
/// requested ids and decides what a missing one means.
///
/// A non-array return is a backend failure, never an empty list.
ResultConverter makeSecretLoadManyResult(uint32_t kind) {
  return [kind](jsi::Runtime& rt, const jsi::Value& value) -> CallResult {
    if (!value.isObject()) {
      return CallResult{kBackendFailure, {}};
    }
    jsi::Array arr = value.asObject(rt).asArray(rt);
    size_t n = arr.size(rt);
    std::string text = "[";
    for (size_t i = 0; i < n; ++i) {
      if (i != 0) text += ',';
      jsi::Value entry = arr.getValueAtIndex(rt, i);
      if (entry.isNull() || entry.isUndefined()) {
        text += "null";
        continue;
      }
      ByteView bytes = asBytes(rt, entry);
      std::vector<uint8_t> record = secretValueRecordJson(kind, bytes.ptr, bytes.len);
      text.append(record.begin(), record.end());
    }
    text += ']';
    return CallResult{0, std::vector<uint8_t>(text.begin(), text.end())};
  };
}

/// `StateStore.loadAll(): Promise<Uint8Array[]>`. Each element is already
/// the exact item-JSON blob the wire expects; splice the raw bytes into an
/// array rather than re-parsing and re-serialising them.
///
/// A non-array return is a backend failure, never an empty list: an empty
/// list is a truthful claim that no state was persisted, and reporting it for
/// a store that simply did not answer correctly would let a restore silently
/// come up blank.
CallResult toStateLoadAllResult(jsi::Runtime& rt, const jsi::Value& value) {
  if (!value.isObject()) {
    return CallResult{kBackendFailure, {}};
  }
  jsi::Array arr = value.asObject(rt).asArray(rt);
  size_t n = arr.size(rt);
  std::string text = "[";
  for (size_t i = 0; i < n; ++i) {
    if (i != 0) text += ',';
    ByteView bv = asBytes(rt, arr.getValueAtIndex(rt, i));
    text.append(reinterpret_cast<const char*>(bv.ptr), bv.len);
  }
  text += ']';
  return CallResult{0, std::vector<uint8_t>(text.begin(), text.end())};
}

/// Reads the `refusal` property a `ShareStore.save`/`recordVerification`
/// throws, or rejects its promise with, to refuse the call — see
/// `shareStoreRefusal` in `src/types.ts`. Maps the wire string to the FFI
/// return code `interop/src/ffi/error.rs` names
/// `DEREC_SHARE_STORE_REFUSED_*`; a missing or unknown property is an
/// ordinary backend failure, never any other interpretation.
int32_t shareRefusalCode(jsi::Runtime& rt, const jsi::Value& value) {
  if (!value.isObject()) {
    return kBackendFailure;
  }
  jsi::Object obj = value.asObject(rt);
  if (!obj.hasProperty(rt, "refusal")) {
    return kBackendFailure;
  }
  jsi::Value refusal = obj.getProperty(rt, "refusal");
  if (!refusal.isString()) {
    return kBackendFailure;
  }
  std::string reason = refusal.asString(rt).utf8(rt);
  if (reason == "too_frequent") return DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT;
  if (reason == "size_limit_exceeded") return DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED;
  if (reason == "rejected") return DEREC_SHARE_STORE_REFUSED_REJECTED;
  return kBackendFailure;
}

/// `ResultConverter` form of `shareRefusalCode`, passed as `ShareStore.save`/
/// `recordVerification`'s `settleFromPromise` error converter and used
/// directly on a synchronous throw.
CallResult toShareRefusalResult(jsi::Runtime& rt, const jsi::Value& value) {
  return CallResult{shareRefusalCode(rt, value), {}};
}

/// The `Share` object `ShareStore.save`/`saveMany` hand to JavaScript.
jsi::Object shareToJs(jsi::Runtime& rt, const DecodedShare& decoded) {
  jsi::Object shareObj(rt);
  shareObj.setProperty(rt, "secretId", jsi::Value(rt, jsi::String::createFromUtf8(rt, decoded.secretId)));
  shareObj.setProperty(rt, "version", jsi::Value(static_cast<int>(decoded.version)));
  shareObj.setProperty(rt, "bytes", toUint8ArrayVal(rt, decoded.bytes));
  if (decoded.subshares) {
    shareObj.setProperty(rt, "subshares", jsi::Value(static_cast<double>(*decoded.subshares)));
  }
  if (decoded.threshold) {
    shareObj.setProperty(rt, "threshold", jsi::Value(static_cast<double>(*decoded.threshold)));
  }
  return shareObj;
}

/// A `JSON.parse`d `ShareRecord`, read the way `decodeShareRecord` reads the
/// raw buffer `ShareStore.save` receives: empty when `secret_id`, `version`
/// or `bytes` is absent or mistyped; `subshares` and `threshold` are
/// optional, and absent or `null` decodes as none.
std::optional<DecodedShare> decodeShareRecordValue(jsi::Runtime& rt, const jsi::Value& value) {
  if (!value.isObject()) {
    return std::nullopt;
  }
  jsi::Object record = value.asObject(rt);
  jsi::Value secretId = record.getProperty(rt, "secret_id");
  jsi::Value version = record.getProperty(rt, "version");
  jsi::Value bytes = record.getProperty(rt, "bytes");
  if (!secretId.isString() || !version.isNumber() || !bytes.isObject() || !bytes.asObject(rt).isArray(rt)) {
    return std::nullopt;
  }
  DecodedShare out;
  out.secretId = secretId.asString(rt).utf8(rt);
  out.version = static_cast<uint32_t>(version.asNumber());
  jsi::Array byteArray = bytes.asObject(rt).asArray(rt);
  size_t len = byteArray.size(rt);
  out.bytes.reserve(len);
  for (size_t i = 0; i < len; ++i) {
    jsi::Value b = byteArray.getValueAtIndex(rt, i);
    if (!b.isNumber()) {
      return std::nullopt;
    }
    out.bytes.push_back(static_cast<uint8_t>(b.asNumber()));
  }
  auto optionalUnsigned = [&rt, &record](const char* field) -> std::optional<uint32_t> {
    jsi::Value v = record.getProperty(rt, field);
    if (v.isNumber()) {
      return static_cast<uint32_t>(v.asNumber());
    }
    return std::nullopt;
  };
  out.subshares = optionalUnsigned("subshares");
  out.threshold = optionalUnsigned("threshold");
  return out;
}

/// `UserSecretStore.loadLatest(): Promise<UserSecrets | null | undefined>`.
CallResult toUserSecretsResult(jsi::Runtime& rt, const jsi::Value& value) {
  if (value.isNull() || value.isUndefined()) {
    return CallResult{1, {}};
  }
  return CallResult{0, userSecretsToWire(rt, value.asObject(rt))};
}

/// Releases a buffer this binding handed to Rust through an out-parameter.
/// Shared by every struct's `free_buffer` field — the signature is
/// identical across all six.
extern "C" void storeFreeBuffer(void* /*userData*/, uint8_t* ptr, size_t len) { freeBytes(ptr, len); }

/// `ChannelStore.load(secretId, channelId, replicaId) -> Uint8Array | null`
extern "C" int32_t channelStoreLoad(void* userData, uint64_t secretId, uint64_t channelId,
                                     uint64_t replicaId, uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, replicaId](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->channelStore();
        auto method = store->getPropertyAsFunction(rt, "load");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                  idVal(rt, replicaId));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toCallResult);
      });

  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `ChannelStore.save(secretId, channelId, replicaId, bytes) -> void`
extern "C" int32_t channelStoreSave(void* userData, uint64_t secretId, uint64_t channelId,
                                     uint64_t replicaId, const uint8_t* bytes, size_t len) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> payload(bytes, bytes + len);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, channelId, replicaId,
                                                payload](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->channelStore();
    auto method = store->getPropertyAsFunction(rt, "save");
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId), idVal(rt, replicaId),
                             toUint8ArrayVal(rt, payload));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `ChannelStore.saveMany(secretId, records) -> void`
///
/// `records` arrives as a JSON array of `[channelId, replicaId, record]`
/// triples and is handed to JavaScript as `[channelId, replicaId, bytes]`,
/// where `bytes` is the text of `record` exactly as `save` receives it. The
/// buffer is owned by the core and valid only for this call, so it is copied
/// before the promise is awaited.
extern "C" int32_t channelStoreSaveMany(void* userData, uint64_t secretId, const uint8_t* records,
                                         size_t recordsLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> recordsJson(records, records + recordsLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, recordsJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->channelStore();
    auto method = store->getPropertyAsFunction(rt, "saveMany");
    // Ids arrive as decimal strings — the core encodes them that way because
    // `JSON.parse` cannot hold a u64.
    jsi::Array triples = recordsJson.empty()
                             ? jsi::Array(rt, 0)
                             : jsonParseUtf8(rt, recordsJson.data(), recordsJson.size()).asObject(rt).asArray(rt);
    size_t count = triples.size(rt);
    jsi::Array recordsVal(rt, count);
    for (size_t i = 0; i < count; ++i) {
      jsi::Array triple = triples.getValueAtIndex(rt, i).asObject(rt).asArray(rt);
      std::string record = triple.getValueAtIndex(rt, 2).asString(rt).utf8(rt);
      std::vector<uint8_t> bytes(record.begin(), record.end());
      jsi::Array entry(rt, 3);
      entry.setValueAtIndex(rt, 0, triple.getValueAtIndex(rt, 0));
      entry.setValueAtIndex(rt, 1, triple.getValueAtIndex(rt, 1));
      entry.setValueAtIndex(rt, 2, toUint8ArrayVal(rt, bytes));
      recordsVal.setValueAtIndex(rt, i, std::move(entry));
    }
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), jsi::Value(rt, recordsVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `ChannelStore.remove(secretId, channelId, replicaId) -> boolean`
extern "C" int32_t channelStoreRemove(void* userData, uint64_t secretId, uint64_t channelId,
                                       uint64_t replicaId, uint32_t* outExisted) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, replicaId](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->channelStore();
        auto method = store->getPropertyAsFunction(rt, "remove");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                  idVal(rt, replicaId));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toBoolResult);
      });
  *outExisted = result.bytes.empty() ? 0 : 1;
  return result.code;
}

/// `ChannelStore.removeMany(secretId, queries) -> void`
///
/// `queries` arrives as a JSON array of `[channelId, replicaId]` pairs and is
/// handed to JavaScript as that array. The buffer is owned by the core and
/// valid only for this call, so it is copied before the promise is awaited.
extern "C" int32_t channelStoreRemoveMany(void* userData, uint64_t secretId, const uint8_t* queries,
                                           size_t queriesLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> queriesJson(queries, queries + queriesLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, queriesJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->channelStore();
    auto method = store->getPropertyAsFunction(rt, "removeMany");
    // Ids arrive as decimal strings — the core encodes them that way because
    // `JSON.parse` cannot hold a u64; see `query_pair` in
    // `interop/ffi/protocol/stores.rs`.
    jsi::Value queriesVal = queriesJson.empty()
                                ? jsi::Value(jsi::Array(rt, 0))
                                : jsonParseUtf8(rt, queriesJson.data(), queriesJson.size());
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), std::move(queriesVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `ChannelStore.listHelpers(secretId, filter) -> Uint8Array | null`
///
/// `filter` arrives as JSON and is handed to JavaScript as a plain object —
/// see `ChannelFilter` in the SDK's types. The buffer is owned by the core and
/// valid only for this call, so it is parsed before the promise is awaited.
extern "C" int32_t channelStoreListHelpers(void* userData, uint64_t secretId, const uint8_t* filter,
                                            size_t filterLen, uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> filterJson(filter, filter + filterLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, filterJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->channelStore();
    auto method = store->getPropertyAsFunction(rt, "listHelpers");
    // Ids arrive as decimal strings — the core encodes them that way because
    // `JSON.parse` cannot hold a u64; see `encode_filter` in
    // `interop/ffi/protocol/stores.rs`.
    jsi::Value filterVal = filterJson.empty()
                               ? jsi::Value(jsi::Object(rt))
                               : jsonParseUtf8(rt, filterJson.data(), filterJson.size());
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), std::move(filterVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toCallResult);
  });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `ChannelStore.listReplicas(secretId, filter) -> Uint8Array | null`
///
/// `filter` arrives as JSON and is handed to JavaScript as a plain object —
/// see `ChannelFilter` in the SDK's types. The buffer is owned by the core and
/// valid only for this call, so it is parsed before the promise is awaited.
extern "C" int32_t channelStoreListReplicas(void* userData, uint64_t secretId, const uint8_t* filter,
                                            size_t filterLen, uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> filterJson(filter, filter + filterLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, filterJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->channelStore();
    auto method = store->getPropertyAsFunction(rt, "listReplicas");
    // Ids arrive as decimal strings — the core encodes them that way because
    // `JSON.parse` cannot hold a u64; see `encode_filter` in
    // `interop/ffi/protocol/stores.rs`.
    jsi::Value filterVal = filterJson.empty()
                               ? jsi::Value(jsi::Object(rt))
                               : jsonParseUtf8(rt, filterJson.data(), filterJson.size());
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), std::move(filterVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toCallResult);
  });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `ChannelStore.linkChannel(secretId, a, b) -> void`
extern "C" int32_t channelStoreLinkChannel(void* userData, uint64_t secretId, uint64_t a, uint64_t b) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result =
      keepAlive->bridge().callSync([keepAlive, secretId, a, b](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->channelStore();
        auto method = store->getPropertyAsFunction(rt, "linkChannel");
        jsi::Value promise =
            method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, a), idVal(rt, b));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
      });
  return result.code;
}

/// `ChannelStore.linkedChannels(secretId, channelId) -> string[]`
extern "C" int32_t channelStoreLinkedChannels(void* userData, uint64_t secretId, uint64_t channelId,
                                               uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result =
      keepAlive->bridge().callSync([keepAlive, secretId, channelId](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->channelStore();
        auto method = store->getPropertyAsFunction(rt, "linkedChannels");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toLinkedChannelsResult);
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `SecretStore.load(secretId, channelId, kind) -> Uint8Array | null`
extern "C" int32_t secretStoreLoad(void* userData, uint64_t secretId, uint64_t channelId, uint32_t kind,
                                    uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, kind](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->secretStore();
        auto method = store->getPropertyAsFunction(rt, "load");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                  jsi::Value(static_cast<int>(kind)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), makeSecretLoadResult(kind));
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `SecretStore.loadMany(secretId, channelIds, kind) -> Array<Uint8Array | null>`
extern "C" int32_t secretStoreLoadMany(void* userData, uint64_t secretId, const uint8_t* channelIdsJsonPtr,
                                        size_t channelIdsJsonLen, uint32_t kind, uint8_t** outPtr,
                                        size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint64_t> channelIds = parseUnsignedJsonArray(channelIdsJsonPtr, channelIdsJsonLen);
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelIds, kind](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->secretStore();
        auto method = store->getPropertyAsFunction(rt, "loadMany");
        jsi::Value promise =
            method.callWithThis(rt, *store, idVal(rt, secretId),
                                 jsi::Value(rt, u64VectorToJsStringArray(rt, channelIds)),
                                 jsi::Value(static_cast<int>(kind)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle),
                                     makeSecretLoadManyResult(kind));
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `SecretStore.save(secretId, channelId, kind, value) -> void`
extern "C" int32_t secretStoreSave(void* userData, uint64_t secretId, uint64_t channelId, uint32_t kind,
                                    const uint8_t* bytes, size_t len) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> payload = decodeSecretValueBytes(bytes, len);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, channelId, kind,
                                                payload](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->secretStore();
    auto method = store->getPropertyAsFunction(rt, "save");
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                             jsi::Value(static_cast<int>(kind)), toUint8ArrayVal(rt, payload));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `SecretStore.saveMany(secretId, entries) -> void`
///
/// `entries` arrives as a JSON array of `[channelId, kind, record]` triples
/// and is handed to JavaScript as `[channelId, kind, value]`, where `value` is
/// read out of `record` exactly as `save` reads its bytes. The buffer is
/// owned by the core and valid only for this call, so it is copied before the
/// promise is awaited.
extern "C" int32_t secretStoreSaveMany(void* userData, uint64_t secretId, const uint8_t* entries,
                                        size_t entriesLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> entriesJson(entries, entries + entriesLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, entriesJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->secretStore();
    auto method = store->getPropertyAsFunction(rt, "saveMany");
    // Channel ids arrive as decimal strings — the core encodes them that way
    // because `JSON.parse` cannot hold a u64 — and kinds as the numbers
    // `save` takes.
    jsi::Array triples = entriesJson.empty()
                             ? jsi::Array(rt, 0)
                             : jsonParseUtf8(rt, entriesJson.data(), entriesJson.size()).asObject(rt).asArray(rt);
    size_t count = triples.size(rt);
    jsi::Array entriesVal(rt, count);
    for (size_t i = 0; i < count; ++i) {
      jsi::Array triple = triples.getValueAtIndex(rt, i).asObject(rt).asArray(rt);
      std::string record = triple.getValueAtIndex(rt, 2).asString(rt).utf8(rt);
      std::vector<uint8_t> value =
          decodeSecretValueBytes(reinterpret_cast<const uint8_t*>(record.data()), record.size());
      jsi::Array entry(rt, 3);
      entry.setValueAtIndex(rt, 0, triple.getValueAtIndex(rt, 0));
      entry.setValueAtIndex(rt, 1, triple.getValueAtIndex(rt, 1));
      entry.setValueAtIndex(rt, 2, toUint8ArrayVal(rt, value));
      entriesVal.setValueAtIndex(rt, i, std::move(entry));
    }
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), jsi::Value(rt, entriesVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `SecretStore.remove(secretId, channelId, kind) -> void`
extern "C" int32_t secretStoreRemove(void* userData, uint64_t secretId, uint64_t channelId,
                                      uint32_t kind) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, kind](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->secretStore();
        auto method = store->getPropertyAsFunction(rt, "remove");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                  jsi::Value(static_cast<int>(kind)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
      });
  return result.code;
}

/// `SecretStore.removeMany(secretId, entries) -> void`
///
/// `entries` arrives as a JSON array of `[channelId, kind]` pairs and is
/// handed to JavaScript as that array. The buffer is owned by the core and
/// valid only for this call, so it is copied before the promise is awaited.
extern "C" int32_t secretStoreRemoveMany(void* userData, uint64_t secretId, const uint8_t* entries,
                                          size_t entriesLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> entriesJson(entries, entries + entriesLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, entriesJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->secretStore();
    auto method = store->getPropertyAsFunction(rt, "removeMany");
    // Channel ids arrive as decimal strings — the core encodes them that way
    // because `JSON.parse` cannot hold a u64 — and kinds as the numbers
    // `remove` takes.
    jsi::Value entriesVal = entriesJson.empty()
                                ? jsi::Value(jsi::Array(rt, 0))
                                : jsonParseUtf8(rt, entriesJson.data(), entriesJson.size());
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), std::move(entriesVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `ShareStore.load(secretId, channelId, versions) -> Share[]`
extern "C" int32_t shareStoreLoad(void* userData, uint64_t secretId, uint64_t channelId,
                                   const uint8_t* versionsJsonPtr, size_t versionsJsonLen,
                                   uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint64_t> raw = parseUnsignedJsonArray(versionsJsonPtr, versionsJsonLen);
  std::vector<uint32_t> versions(raw.begin(), raw.end());
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, versions](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->shareStore();
        auto method = store->getPropertyAsFunction(rt, "load");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                  jsi::Value(rt, u32VectorToJsArray(rt, versions)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toShareListResult);
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `ShareStore.loadMany(secretId, channelIds, versions) -> [channelId, Share][]`
extern "C" int32_t shareStoreLoadMany(void* userData, uint64_t secretId, const uint8_t* channelIdsJsonPtr,
                                       size_t channelIdsJsonLen, const uint8_t* versionsJsonPtr,
                                       size_t versionsJsonLen, uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint64_t> channelIds = parseUnsignedJsonArray(channelIdsJsonPtr, channelIdsJsonLen);
  std::vector<uint64_t> rawVersions = parseUnsignedJsonArray(versionsJsonPtr, versionsJsonLen);
  std::vector<uint32_t> versions(rawVersions.begin(), rawVersions.end());
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelIds, versions](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->shareStore();
        auto method = store->getPropertyAsFunction(rt, "loadMany");
        jsi::Value promise =
            method.callWithThis(rt, *store, idVal(rt, secretId),
                                 jsi::Value(rt, u64VectorToJsStringArray(rt, channelIds)),
                                 jsi::Value(rt, u32VectorToJsArray(rt, versions)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toShareEntryListResult);
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `ShareStore.loadAll(secretId, channelIds) -> Share[]`
extern "C" int32_t shareStoreLoadAll(void* userData, uint64_t secretId, const uint8_t* channelIdsJsonPtr,
                                      size_t channelIdsJsonLen, uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint64_t> channelIds = parseUnsignedJsonArray(channelIdsJsonPtr, channelIdsJsonLen);
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelIds](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->shareStore();
        auto method = store->getPropertyAsFunction(rt, "loadAll");
        jsi::Value promise = method.callWithThis(
            rt, *store, idVal(rt, secretId), jsi::Value(rt, u64VectorToJsStringArray(rt, channelIds)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toShareListResult);
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `ShareStore.latestVersion(secretId) -> number | null`
extern "C" int32_t shareStoreLatestVersion(void* userData, uint64_t secretId, uint32_t* outHasVersion,
                                            uint32_t* outVersion) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->shareStore();
    auto method = store->getPropertyAsFunction(rt, "latestVersion");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVersionResult);
  });
  if (result.bytes.size() == 4) {
    *outHasVersion = 1;
    *outVersion = static_cast<uint32_t>(result.bytes[0]) | (static_cast<uint32_t>(result.bytes[1]) << 8) |
                  (static_cast<uint32_t>(result.bytes[2]) << 16) |
                  (static_cast<uint32_t>(result.bytes[3]) << 24);
  } else {
    *outHasVersion = 0;
    *outVersion = 0;
  }
  return result.code;
}

/// `ShareStore.save(secretId, channelId, share) -> void`
extern "C" int32_t shareStoreSave(void* userData, uint64_t secretId, uint64_t channelId,
                                   const uint8_t* shareJsonPtr, size_t shareJsonLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::optional<DecodedShare> parsed = decodeShareRecord(shareJsonPtr, shareJsonLen);
  if (!parsed) {
    return kBackendFailure;
  }
  // `share.secretId` is the record's own `secret_id`, not the partition
  // `secretId`: on a helper the share carries the owner's secret id, which is
  // what tells apart several secrets held in one partition.
  DecodedShare decoded = std::move(*parsed);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, channelId,
                                                decoded](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->shareStore();
    auto method = store->getPropertyAsFunction(rt, "save");
    jsi::Object shareObj = shareToJs(rt, decoded);
    // A refusal thrown synchronously (rather than via a rejected promise)
    // never reaches `settleFromPromise`'s `onErr`, so it is read here,
    // before it would otherwise fall into `JsCallbackBridge::callSync`'s
    // generic backend-failure catch.
    try {
      jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                jsi::Value(rt, shareObj));
      keepAlive->settleFromPromise(rt, std::move(promise), settle, toVoidResult, toShareRefusalResult);
    } catch (jsi::JSError& e) {
      settle(toShareRefusalResult(rt, e.value()));
    }
  });
  return result.code;
}

/// `ShareStore.saveMany(secretId, entries) -> void`
///
/// `entries` arrives as a JSON array of `[channelId, share]` pairs and is
/// handed to JavaScript as `[channelId, Share]`, where `Share` is built from
/// the record exactly as `save` builds it. A malformed record is a backend
/// failure and the store is not called. A refusal maps to the same FFI codes
/// as `save`. The buffer is owned by the core and valid only for this call,
/// so it is copied before the promise is awaited.
extern "C" int32_t shareStoreSaveMany(void* userData, uint64_t secretId, const uint8_t* entries,
                                       size_t entriesLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> entriesJson(entries, entries + entriesLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, entriesJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->shareStore();
    auto method = store->getPropertyAsFunction(rt, "saveMany");
    // Channel ids arrive as decimal strings — the core encodes them that way
    // because `JSON.parse` cannot hold a u64 — and are handed on unchanged.
    jsi::Array pairs = entriesJson.empty()
                           ? jsi::Array(rt, 0)
                           : jsonParseUtf8(rt, entriesJson.data(), entriesJson.size()).asObject(rt).asArray(rt);
    size_t count = pairs.size(rt);
    jsi::Array entriesVal(rt, count);
    for (size_t i = 0; i < count; ++i) {
      jsi::Array pair = pairs.getValueAtIndex(rt, i).asObject(rt).asArray(rt);
      std::optional<DecodedShare> decoded = decodeShareRecordValue(rt, pair.getValueAtIndex(rt, 1));
      if (!decoded) {
        settle(CallResult{kBackendFailure, {}});
        return;
      }
      jsi::Array entry(rt, 2);
      entry.setValueAtIndex(rt, 0, pair.getValueAtIndex(rt, 0));
      entry.setValueAtIndex(rt, 1, jsi::Value(rt, shareToJs(rt, *decoded)));
      entriesVal.setValueAtIndex(rt, i, std::move(entry));
    }
    // A refusal thrown synchronously is read here, as `save` reads it.
    try {
      jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), jsi::Value(rt, entriesVal));
      keepAlive->settleFromPromise(rt, std::move(promise), settle, toVoidResult, toShareRefusalResult);
    } catch (jsi::JSError& e) {
      settle(toShareRefusalResult(rt, e.value()));
    }
  });
  return result.code;
}

/// `ShareStore.recordVerification(secretId, channelId, version) -> void`
///
/// Called once per accepted verification challenge, after the challenged
/// share is found and before the helper answers — see
/// `DeRecShareStore::record_verification` on the Rust side. A refusal
/// (thrown, or a rejected promise, tagged with `shareStoreRefusal`'s
/// `refusal` property) maps to the matching FFI return code exactly as
/// `ShareStore.save` does; any other failure is an ordinary backend failure.
extern "C" int32_t shareStoreRecordVerification(void* userData, uint64_t secretId, uint64_t channelId,
                                                 uint32_t version) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, version](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->shareStore();
        auto method = store->getPropertyAsFunction(rt, "recordVerification");
        try {
          jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                    jsi::Value(static_cast<double>(version)));
          keepAlive->settleFromPromise(rt, std::move(promise), settle, toVoidResult,
                                       toShareRefusalResult);
        } catch (jsi::JSError& e) {
          settle(toShareRefusalResult(rt, e.value()));
        }
      });
  return result.code;
}

/// `ShareStore.removeChannel(secretId, channelId) -> void`
extern "C" int32_t shareStoreRemoveChannel(void* userData, uint64_t secretId, uint64_t channelId) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result =
      keepAlive->bridge().callSync([keepAlive, secretId, channelId](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->shareStore();
        auto method = store->getPropertyAsFunction(rt, "removeChannel");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
      });
  return result.code;
}

/// `ShareStore.removeVersions(secretId, channelId, versions) -> void`
extern "C" int32_t shareStoreRemoveVersions(void* userData, uint64_t secretId, uint64_t channelId,
                                             const uint8_t* versionsJsonPtr, size_t versionsJsonLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint64_t> raw = parseUnsignedJsonArray(versionsJsonPtr, versionsJsonLen);
  std::vector<uint32_t> versions(raw.begin(), raw.end());
  CallResult result = keepAlive->bridge().callSync(
      [keepAlive, secretId, channelId, versions](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->shareStore();
        auto method = store->getPropertyAsFunction(rt, "removeVersions");
        jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), idVal(rt, channelId),
                                                  jsi::Value(rt, u32VectorToJsArray(rt, versions)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
      });
  return result.code;
}

/// `ShareStore.removeVersionsMany(secretId, entries) -> void`
///
/// `entries` arrives as a JSON array of `[channelId, versions]` pairs and is
/// handed to JavaScript as that array. The buffer is owned by the core and
/// valid only for this call, so it is copied before the promise is awaited.
extern "C" int32_t shareStoreRemoveVersionsMany(void* userData, uint64_t secretId, const uint8_t* entries,
                                                 size_t entriesLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> entriesJson(entries, entries + entriesLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, entriesJson](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->shareStore();
    auto method = store->getPropertyAsFunction(rt, "removeVersionsMany");
    // Channel ids arrive as decimal strings — the core encodes them that way
    // because `JSON.parse` cannot hold a u64 — and versions as the number
    // arrays `removeVersions` takes.
    jsi::Value entriesVal = entriesJson.empty()
                                ? jsi::Value(jsi::Array(rt, 0))
                                : jsonParseUtf8(rt, entriesJson.data(), entriesJson.size());
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), std::move(entriesVal));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `UserSecretStore.loadLatest(secretId) -> UserSecrets | null`
extern "C" int32_t userSecretStoreLoadLatest(void* userData, uint64_t secretId, uint8_t** outPtr,
                                              size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->userSecretStore();
    auto method = store->getPropertyAsFunction(rt, "loadLatest");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toUserSecretsResult);
  });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `UserSecretStore.saveLatest(secretId, value) -> void`
extern "C" int32_t userSecretStoreSaveLatest(void* userData, uint64_t secretId,
                                              const uint8_t* valueJsonPtr, size_t valueJsonLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> payload(valueJsonPtr, valueJsonPtr + valueJsonLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, payload](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->userSecretStore();
    auto method = store->getPropertyAsFunction(rt, "saveLatest");
    jsi::Value userSecrets = userSecretsFromWire(rt, payload.data(), payload.size());
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), std::move(userSecrets));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `UserSecretStore.remove(secretId) -> void`
extern "C" int32_t userSecretStoreRemove(void* userData, uint64_t secretId) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->userSecretStore();
    auto method = store->getPropertyAsFunction(rt, "remove");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `StateStore.save(secretId, itemJson) -> void`
extern "C" int32_t stateStoreSave(void* userData, uint64_t secretId, const uint8_t* itemJsonPtr,
                                   size_t itemJsonLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> payload(itemJsonPtr, itemJsonPtr + itemJsonLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, payload](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->stateStore();
    auto method = store->getPropertyAsFunction(rt, "save");
    jsi::Value promise =
        method.callWithThis(rt, *store, idVal(rt, secretId), toUint8ArrayVal(rt, payload));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `StateStore.saveMany(secretId, itemsJson) -> void`
extern "C" int32_t stateStoreSaveMany(void* userData, uint64_t secretId, const uint8_t* itemsJsonPtr,
                                       size_t itemsJsonLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> items(itemsJsonPtr, itemsJsonPtr + itemsJsonLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, items](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->stateStore();
    auto method = store->getPropertyAsFunction(rt, "saveMany");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), toUint8ArrayVal(rt, items));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `StateStore.load(secretId, keyJson) -> Uint8Array | null`
extern "C" int32_t stateStoreLoad(void* userData, uint64_t secretId, const uint8_t* keyJsonPtr,
                                   size_t keyJsonLen, uint8_t** outPtr, size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> key(keyJsonPtr, keyJsonPtr + keyJsonLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, key](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->stateStore();
    auto method = store->getPropertyAsFunction(rt, "load");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), toUint8ArrayVal(rt, key));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toCallResult);
  });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `StateStore.remove(secretId, keyJson) -> boolean`
extern "C" int32_t stateStoreRemove(void* userData, uint64_t secretId, const uint8_t* keyJsonPtr,
                                     size_t keyJsonLen, uint32_t* outRemoved) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> key(keyJsonPtr, keyJsonPtr + keyJsonLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, key](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->stateStore();
    auto method = store->getPropertyAsFunction(rt, "remove");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), toUint8ArrayVal(rt, key));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toBoolResult);
  });
  *outRemoved = result.bytes.empty() ? 0 : 1;
  return result.code;
}

/// `StateStore.removeMany(secretId, keysJson) -> void`
extern "C" int32_t stateStoreRemoveMany(void* userData, uint64_t secretId, const uint8_t* keysJsonPtr,
                                         size_t keysJsonLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> keys(keysJsonPtr, keysJsonPtr + keysJsonLen);
  CallResult result = keepAlive->bridge().callSync([keepAlive, secretId, keys](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->stateStore();
    auto method = store->getPropertyAsFunction(rt, "removeMany");
    jsi::Value promise = method.callWithThis(rt, *store, idVal(rt, secretId), toUint8ArrayVal(rt, keys));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// `StateStore.loadAll(secretId, kind) -> Uint8Array[]`
extern "C" int32_t stateStoreLoadAll(void* userData, uint64_t secretId, uint32_t kind, uint8_t** outPtr,
                                      size_t* outLen) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  CallResult result =
      keepAlive->bridge().callSync([keepAlive, secretId, kind](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->runtime();
        auto store = keepAlive->stateStore();
        auto method = store->getPropertyAsFunction(rt, "loadAll");
        jsi::Value promise =
            method.callWithThis(rt, *store, idVal(rt, secretId), jsi::Value(static_cast<int>(kind)));
        keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toStateLoadAllResult);
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// `Transport.send(endpoints, message) -> void`
///
/// `endpoints` is every address the peer advertised, in the peer's order,
/// already filtered to those the library will record. The library does not
/// rank them: which to dial, and whether to fall back, is the JavaScript
/// implementation's choice. Delivery to any one of them is success.
extern "C" int32_t transportSend(void* userData, const uint8_t* endpointsPtr, size_t endpointsLen,
                                  const uint8_t* bytes, size_t len) {
  auto* self = static_cast<StoreBindings*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();

  // The crate decodes its own endpoint framing, names each protocol, and
  // fails the send on a discriminant it cannot name; this layer only parses
  // the JSON array `Transport.send` receives.
  DeRecMessageJsonResult decoded = derec_transport_endpoints_json(endpointsPtr, endpointsLen);
  if (decoded.error.code != 0) {
    derec_free_error(&decoded.error);
    return -1;
  }
  std::vector<uint8_t> endpointsJson = takeBuffer(decoded.bytes);

  std::vector<uint8_t> message(bytes, bytes + len);
  CallResult result = keepAlive->bridge().callSync([keepAlive, endpointsJson,
                                                message](std::function<void(CallResult)> settle) {
    jsi::Runtime& rt = keepAlive->runtime();
    auto store = keepAlive->transportStore();
    auto method = store->getPropertyAsFunction(rt, "send");
    jsi::Value endpointsJs = jsonParseUtf8(rt, endpointsJson.data(), endpointsJson.size());
    jsi::Value promise =
        method.callWithThis(rt, *store, endpointsJs, toUint8ArrayVal(rt, message));
    keepAlive->settleFromPromise(rt, std::move(promise), std::move(settle), toVoidResult);
  });
  return result.code;
}

/// The verdict `CommunicationInfoValidator.validate` returned, as the UTF-8
/// JSON the library parses: `JSON.stringify` of the value, unchanged. Which
/// shapes are a verdict is the library's decision; a value `JSON.stringify`
/// cannot encode (e.g. `undefined`) is a failure, which refuses the peer.
CallResult toVerdictResult(jsi::Runtime& rt, const jsi::Value& value) {
  jsi::Object json = rt.global().getPropertyAsObject(rt, "JSON");
  jsi::Value text = json.getPropertyAsFunction(rt, "stringify").call(rt, value);
  if (!text.isString()) {
    return CallResult{kBackendFailure, {}};
  }
  std::string utf8 = text.asString(rt).utf8(rt);
  return CallResult{0, std::vector<uint8_t>(utf8.begin(), utf8.end())};
}

/// `CommunicationInfoValidator.validate(received) -> verdict | Promise<verdict>`
///
/// `received` is the library's JSON object, parsed and handed over as is;
/// the verdict goes back as `JSON.stringify` of what `validate` returned or
/// resolved to. A throw, a rejection or an unencodable value is a non-zero
/// return, which the library treats as a refusal of the peer.
extern "C" int32_t communicationInfoValidatorValidate(void* userData, const uint8_t* receivedPtr,
                                                      size_t receivedLen, uint8_t** outPtr,
                                                      size_t* outLen) {
  auto* self = static_cast<CommunicationInfoValidatorBinding*>(userData);
  // Kept alive past this call so the lambda handed to `callSync` — which the
  // JavaScript CallInvoker's queue may still be holding after this object's
  // owner has released its own reference — has somewhere safe to run.
  auto keepAlive = self->shared_from_this();
  std::vector<uint8_t> received(receivedPtr, receivedPtr + receivedLen);
  CallResult result =
      keepAlive->stores().bridge().callSync([keepAlive, received](std::function<void(CallResult)> settle) {
        jsi::Runtime& rt = keepAlive->stores().runtime();
        auto validator = keepAlive->validator();
        auto method = validator->getPropertyAsFunction(rt, "validate");
        jsi::Value receivedJs = jsonParseUtf8(rt, received.data(), received.size());
        jsi::Value verdict = method.callWithThis(rt, *validator, receivedJs);
        keepAlive->stores().settleFromPromise(rt, std::move(verdict), std::move(settle),
                                              toVerdictResult);
      });
  if (result.code == 0) {
    if (!writeOut(result.bytes, outPtr, outLen)) {
      return kBackendFailure;
    }
  } else {
    *outPtr = nullptr;
    *outLen = 0;
  }
  return result.code;
}

/// Throws a `jsi::JSError` naming `name` if `fn` is null. Guards against a
/// callback struct silently shipping with an unset member — e.g. a future
/// field added to `derec_ffi.h` that this file forgot to wire up.
template <typename Fn>
void requireField(jsi::Runtime& rt, Fn fn, const char* qualifiedName) {
  if (fn == nullptr) {
    throw jsi::JSError(rt, std::string("StoreBindings: ") + qualifiedName + " is not set");
  }
}

/// Reads and retains the JS object stored at `stores[name]`: null when it is
/// absent, `null` or `undefined`, so the library reports the missing store;
/// a value that is not an object is refused via `throwArgumentError`.
std::shared_ptr<jsi::Object> optionalStore(jsi::Runtime& rt, jsi::Object& stores, const char* name) {
  jsi::Value value = stores.getProperty(rt, name);
  if (value.isUndefined() || value.isNull()) {
    return nullptr;
  }
  if (!value.isObject()) {
    throwArgumentError(rt, std::string("StoreBindings: store \"") + name + "\" is not an object");
  }
  return std::make_shared<jsi::Object>(value.asObject(rt));
}

}  // namespace

StoreBindings::StoreBindings(jsi::Runtime& rt, JsCallbackBridge& bridge,
                              std::shared_ptr<InstanceState> state)
    : rt_(rt), bridge_(bridge), instanceState_(std::move(state)) {}

void StoreBindings::settleFromPromise(jsi::Runtime& rt, jsi::Value value,
                                       std::function<void(CallResult)> settle,
                                       ResultConverter convert, ResultConverter convertError) {
  // A store may legitimately return a plain value; only route through
  // `then` when the result actually is a thenable.
  if (!value.isObject()) {
    settle(convert(rt, value));
    return;
  }
  auto object = value.asObject(rt);
  if (!object.hasProperty(rt, "then")) {
    settle(convert(rt, value));
    return;
  }

  auto shared = std::make_shared<std::function<void(CallResult)>>(std::move(settle));

  // A converter can throw (e.g. `asBytes` on a non-buffer, `asNumber()` on
  // a non-number, `asString()` on a non-string — all reachable when a
  // store resolves the wrong type, and all checked forms: the `get*`
  // variants only `assert`, so under NDEBUG they would read the wrong union
  // member instead of throwing). Left uncaught, that exception would
  // escape into the promise machinery without ever calling `settle`,
  // stranding the blocked worker for the full `kStoreTimeout` instead of
  // failing fast. The synchronous, non-thenable branch above is already
  // covered by `JsCallbackBridge::callSync`'s own try/catch; this `then`
  // branch runs later, on its own turn of the microtask queue, so it needs
  // the same guarantee here.
  auto onOk = jsi::Function::createFromHostFunction(
      rt, jsi::PropNameID::forAscii(rt, "onOk"), 1,
      [shared, convert](jsi::Runtime& rt, const jsi::Value&, const jsi::Value* args,
                         size_t count) -> jsi::Value {
        try {
          (*shared)(count > 0 ? convert(rt, args[0]) : convert(rt, jsi::Value::undefined()));
        } catch (...) {
          (*shared)(CallResult{kBackendFailure, {}});
        }
        return jsi::Value::undefined();
      });

  auto onErr = jsi::Function::createFromHostFunction(
      rt, jsi::PropNameID::forAscii(rt, "onErr"), 1,
      [shared, convertError](jsi::Runtime& rt, const jsi::Value&, const jsi::Value* args,
                              size_t count) -> jsi::Value {
        try {
          CallResult result = convertError != nullptr
                                   ? (count > 0 ? convertError(rt, args[0])
                                                : convertError(rt, jsi::Value::undefined()))
                                   : CallResult{kBackendFailure, {}};
          (*shared)(std::move(result));
        } catch (...) {
          (*shared)(CallResult{kBackendFailure, {}});
        }
        return jsi::Value::undefined();
      });

  object.getPropertyAsFunction(rt, "then").callWithThis(rt, object, std::move(onOk), std::move(onErr));
}

std::shared_ptr<StoreBindings> StoreBindings::create(jsi::Runtime& rt, jsi::Object& stores,
                                                      JsCallbackBridge& bridge,
                                                      std::shared_ptr<InstanceState> state) {
  std::shared_ptr<StoreBindings> bindings(new StoreBindings(rt, bridge, std::move(state)));

  bindings->channelStore_ = optionalStore(rt, stores, "channelStore");
  bindings->secretStore_ = optionalStore(rt, stores, "secretStore");
  bindings->shareStore_ = optionalStore(rt, stores, "shareStore");
  bindings->userSecretStore_ = optionalStore(rt, stores, "userSecretStore");
  bindings->stateStore_ = optionalStore(rt, stores, "stateStore");
  bindings->transport_ = optionalStore(rt, stores, "transport");

  auto* self = bindings.get();

  bindings->channelCallbacks_ = ChannelStoreCallbacks{
      self,                        // user_data
      channelStoreLoad,            // load
      channelStoreSave,            // save
      channelStoreSaveMany,        // save_many
      channelStoreRemove,          // remove
      channelStoreRemoveMany,      // remove_many
      channelStoreListHelpers,     // list_helpers
      channelStoreListReplicas,    // list_replicas
      channelStoreLinkChannel,     // link_channel
      channelStoreLinkedChannels,  // linked_channels
      storeFreeBuffer,             // free_buffer
  };
  bindings->secretCallbacks_ = SecretStoreCallbacks{
      self,                // user_data
      secretStoreLoad,     // load
      secretStoreLoadMany, // load_many
      secretStoreSave,     // save
      secretStoreSaveMany, // save_many
      secretStoreRemove,   // remove
      secretStoreRemoveMany, // remove_many
      storeFreeBuffer,     // free_buffer
  };
  bindings->shareCallbacks_ = ShareStoreCallbacks{
      self,                        // user_data
      shareStoreLoad,               // load
      shareStoreLoadMany,           // load_many
      shareStoreLoadAll,            // load_all
      shareStoreLatestVersion,      // latest_version
      shareStoreSave,               // save
      shareStoreSaveMany,           // save_many
      shareStoreRemoveChannel,      // remove_channel
      shareStoreRemoveVersions,     // remove_versions
      shareStoreRemoveVersionsMany, // remove_versions_many
      shareStoreRecordVerification, // record_verification
      storeFreeBuffer,              // free_buffer
  };
  bindings->userSecretCallbacks_ = UserSecretStoreCallbacks{
      self,                       // user_data
      userSecretStoreLoadLatest,  // load_latest
      userSecretStoreSaveLatest,  // save_latest
      userSecretStoreRemove,      // remove
      storeFreeBuffer,            // free_buffer
  };
  bindings->stateCallbacks_ = StateStoreCallbacks{
      self,               // user_data
      stateStoreSave,     // save
      stateStoreSaveMany, // save_many
      stateStoreLoad,     // load
      stateStoreRemove,   // remove
      stateStoreRemoveMany, // remove_many
      stateStoreLoadAll,  // load_all
      storeFreeBuffer,    // free_buffer
  };
  bindings->transportCallbacks_ = TransportCallbacks{
      self,          // user_data
      transportSend, // send
  };

  requireField(rt, bindings->channelCallbacks_.user_data, "ChannelStoreCallbacks.user_data");
  requireField(rt, bindings->channelCallbacks_.load, "ChannelStoreCallbacks.load");
  requireField(rt, bindings->channelCallbacks_.save, "ChannelStoreCallbacks.save");
  requireField(rt, bindings->channelCallbacks_.save_many, "ChannelStoreCallbacks.save_many");
  requireField(rt, bindings->channelCallbacks_.remove, "ChannelStoreCallbacks.remove");
  requireField(rt, bindings->channelCallbacks_.remove_many, "ChannelStoreCallbacks.remove_many");
  requireField(rt, bindings->channelCallbacks_.list_helpers, "ChannelStoreCallbacks.list_helpers");
  requireField(rt, bindings->channelCallbacks_.list_replicas, "ChannelStoreCallbacks.list_replicas");
  requireField(rt, bindings->channelCallbacks_.link_channel, "ChannelStoreCallbacks.link_channel");
  requireField(rt, bindings->channelCallbacks_.linked_channels, "ChannelStoreCallbacks.linked_channels");
  requireField(rt, bindings->channelCallbacks_.free_buffer, "ChannelStoreCallbacks.free_buffer");

  requireField(rt, bindings->secretCallbacks_.user_data, "SecretStoreCallbacks.user_data");
  requireField(rt, bindings->secretCallbacks_.load, "SecretStoreCallbacks.load");
  requireField(rt, bindings->secretCallbacks_.load_many, "SecretStoreCallbacks.load_many");
  requireField(rt, bindings->secretCallbacks_.save, "SecretStoreCallbacks.save");
  requireField(rt, bindings->secretCallbacks_.save_many, "SecretStoreCallbacks.save_many");
  requireField(rt, bindings->secretCallbacks_.remove, "SecretStoreCallbacks.remove");
  requireField(rt, bindings->secretCallbacks_.remove_many, "SecretStoreCallbacks.remove_many");
  requireField(rt, bindings->secretCallbacks_.free_buffer, "SecretStoreCallbacks.free_buffer");

  requireField(rt, bindings->shareCallbacks_.user_data, "ShareStoreCallbacks.user_data");
  requireField(rt, bindings->shareCallbacks_.load, "ShareStoreCallbacks.load");
  requireField(rt, bindings->shareCallbacks_.load_many, "ShareStoreCallbacks.load_many");
  requireField(rt, bindings->shareCallbacks_.load_all, "ShareStoreCallbacks.load_all");
  requireField(rt, bindings->shareCallbacks_.latest_version, "ShareStoreCallbacks.latest_version");
  requireField(rt, bindings->shareCallbacks_.save, "ShareStoreCallbacks.save");
  requireField(rt, bindings->shareCallbacks_.save_many, "ShareStoreCallbacks.save_many");
  requireField(rt, bindings->shareCallbacks_.remove_channel, "ShareStoreCallbacks.remove_channel");
  requireField(rt, bindings->shareCallbacks_.remove_versions, "ShareStoreCallbacks.remove_versions");
  requireField(rt, bindings->shareCallbacks_.remove_versions_many, "ShareStoreCallbacks.remove_versions_many");
  requireField(rt, bindings->shareCallbacks_.record_verification,
               "ShareStoreCallbacks.record_verification");
  requireField(rt, bindings->shareCallbacks_.free_buffer, "ShareStoreCallbacks.free_buffer");

  requireField(rt, bindings->userSecretCallbacks_.user_data, "UserSecretStoreCallbacks.user_data");
  requireField(rt, bindings->userSecretCallbacks_.load_latest, "UserSecretStoreCallbacks.load_latest");
  requireField(rt, bindings->userSecretCallbacks_.save_latest, "UserSecretStoreCallbacks.save_latest");
  requireField(rt, bindings->userSecretCallbacks_.remove, "UserSecretStoreCallbacks.remove");
  requireField(rt, bindings->userSecretCallbacks_.free_buffer, "UserSecretStoreCallbacks.free_buffer");

  requireField(rt, bindings->stateCallbacks_.user_data, "StateStoreCallbacks.user_data");
  requireField(rt, bindings->stateCallbacks_.save, "StateStoreCallbacks.save");
  requireField(rt, bindings->stateCallbacks_.save_many, "StateStoreCallbacks.save_many");
  requireField(rt, bindings->stateCallbacks_.load, "StateStoreCallbacks.load");
  requireField(rt, bindings->stateCallbacks_.remove, "StateStoreCallbacks.remove");
  requireField(rt, bindings->stateCallbacks_.remove_many, "StateStoreCallbacks.remove_many");
  requireField(rt, bindings->stateCallbacks_.load_all, "StateStoreCallbacks.load_all");
  requireField(rt, bindings->stateCallbacks_.free_buffer, "StateStoreCallbacks.free_buffer");

  requireField(rt, bindings->transportCallbacks_.user_data, "TransportCallbacks.user_data");
  requireField(rt, bindings->transportCallbacks_.send, "TransportCallbacks.send");

  return bindings;
}

CommunicationInfoValidatorBinding::CommunicationInfoValidatorBinding(
    std::shared_ptr<StoreBindings> stores, std::shared_ptr<jsi::Object> validator)
    : stores_(std::move(stores)), validator_(std::move(validator)) {}

std::shared_ptr<CommunicationInfoValidatorBinding> CommunicationInfoValidatorBinding::create(
    jsi::Runtime& rt, const jsi::Value& validator, std::shared_ptr<StoreBindings> stores) {
  if (validator.isUndefined() || validator.isNull()) {
    return nullptr;
  }
  if (!validator.isObject()) {
    throwArgumentError(rt, "CommunicationInfoValidator is not an object");
  }
  std::shared_ptr<CommunicationInfoValidatorBinding> binding(new CommunicationInfoValidatorBinding(
      std::move(stores), std::make_shared<jsi::Object>(validator.asObject(rt))));
  binding->callbacks_ = CommunicationInfoValidatorCallbacks{
      binding.get(),                       // user_data
      communicationInfoValidatorValidate,  // validate
      storeFreeBuffer,                     // free_buffer
  };
  requireField(rt, binding->callbacks_.user_data, "CommunicationInfoValidatorCallbacks.user_data");
  requireField(rt, binding->callbacks_.validate, "CommunicationInfoValidatorCallbacks.validate");
  requireField(rt, binding->callbacks_.free_buffer,
               "CommunicationInfoValidatorCallbacks.free_buffer");
  return binding;
}

}  // namespace derec
