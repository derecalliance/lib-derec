// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#pragma once

#include <jsi/jsi.h>

#include <cstdint>
#include <string>
#include <vector>

extern "C" {
#include "derec_ffi.h"
}

namespace derec {

/// Convert a failed `DeRecError` into a JavaScript exception and throw it.
/// The thrown value carries the same field names the WASM bindings emit, so
/// application error handling ports between the JavaScript SDKs unchanged.
[[noreturn]] void throwDeRecError(facebook::jsi::Runtime& rt, const DeRecError& error);

/// As above, additionally attaching `channel_ids` — the JSON array of
/// decimal-string ids in `conflictingChannelIdsJson`, verbatim — when that
/// buffer is non-empty. Only `restore` produces one.
[[noreturn]] void throwDeRecError(facebook::jsi::Runtime& rt,
                                  const DeRecError& error,
                                  const std::vector<uint8_t>& conflictingChannelIdsJson);

/// What a failed `derec_protocol_process` adds to its error: the events it
/// produced before failing, and the channel the failing message came from.
struct ProcessFailureDetails {
  std::vector<uint8_t> eventsJson;
  bool hasChannelId = false;
  uint64_t channelId = 0;
};

/// As above, additionally attaching `events` (the JSON array verbatim) when
/// `process.eventsJson` is non-empty, which only `process` produces.
/// `channel_id` (a decimal string) is `process.channelId` when
/// `process.hasChannelId` is set, else the error's own channel when it
/// names one.
[[noreturn]] void throwDeRecError(facebook::jsi::Runtime& rt,
                                  const DeRecError& error,
                                  const std::vector<uint8_t>& conflictingChannelIdsJson,
                                  const ProcessFailureDetails& process);

/// Throw the error an argument check in this bridge raises: the same
/// structured shape as `throwDeRecError`, with category `ffi`, code
/// `invalid_input` and `message` naming the argument. Raised only for an
/// argument of the wrong type, or outside its C type's range.
[[noreturn]] void throwArgumentError(facebook::jsi::Runtime& rt, const std::string& message);

/// Refuse a call with fewer than `required` arguments, via
/// `throwArgumentError`.
void requireArgs(facebook::jsi::Runtime& rt, const char* name, size_t count, size_t required);

/// Read the integer argument `argument` of `name`: a `bigint` or `number`
/// holding an integer in `0..=max`. Anything else is refused via
/// `throwArgumentError`, so a value is never truncated, rounded or wrapped.
uint64_t asScalarInteger(facebook::jsi::Runtime& rt,
                         const char* name,
                         const char* argument,
                         const facebook::jsi::Value& value,
                         uint64_t max);

/// Read the C `int32_t` argument `argument` of `name`: a `bigint` or
/// `number` holding an integer in `-2147483648..=2147483647`, forwarded
/// unchanged for the core to judge. Anything else is refused via
/// `throwArgumentError`.
int32_t asI32Arg(facebook::jsi::Runtime& rt,
                 const char* name,
                 const char* argument,
                 const facebook::jsi::Value& value);

/// Read the string argument `argument` of `name` as UTF-8; anything but a
/// string is refused via `throwArgumentError`.
std::string asStringArg(facebook::jsi::Runtime& rt,
                        const char* name,
                        const char* argument,
                        const facebook::jsi::Value& value);

/// Read the boolean argument `argument` of `name`; anything but a boolean is
/// refused via `throwArgumentError`.
bool asBoolArg(facebook::jsi::Runtime& rt,
               const char* name,
               const char* argument,
               const facebook::jsi::Value& value);

/// Read an `ArrayBuffer` or typed-array argument as a byte range.
/// Returns `{nullptr, 0}` for `null`/`undefined`; any other value is refused
/// via `throwArgumentError`.
struct ByteView {
  const uint8_t* ptr;
  size_t len;
};
ByteView asBytes(facebook::jsi::Runtime& rt, const facebook::jsi::Value& value);

/// Copy `bytes` into a fresh `ArrayBuffer`.
facebook::jsi::Value toArrayBuffer(facebook::jsi::Runtime& rt,
                                    const uint8_t* bytes,
                                    size_t len);

/// A genuine `Uint8Array` holding a copy of `bytes`.
facebook::jsi::Value toUint8ArrayVal(facebook::jsi::Runtime& rt,
                                     const uint8_t* bytes,
                                     size_t len);
facebook::jsi::Value toUint8ArrayVal(facebook::jsi::Runtime& rt,
                                     const std::vector<uint8_t>& bytes);

/// Read a `bigint` or `number` argument as a `uint64_t`; anything else is
/// refused via `throwArgumentError`.
uint64_t asU64(facebook::jsi::Runtime& rt, const facebook::jsi::Value& value);

/// Install every stateless FFI primitive as a host function on `host`, named
/// exactly after its C symbol.
void installPrimitives(facebook::jsi::Runtime& rt, facebook::jsi::Object& host);

}  // namespace derec
