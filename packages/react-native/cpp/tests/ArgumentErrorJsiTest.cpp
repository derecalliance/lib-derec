// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
//
// Runs against a real JSI runtime (Hermes), so `run_tests.sh` builds it only
// when a host Hermes build is available.

#include <hermes/hermes.h>

#include <memory>
#include <string>

#include "../Primitives.h"
#include "TestMain.h"

using namespace facebook;
using derec::testing::expect;

namespace {

/// Evaluates `call` against the installed primitives and returns
/// `"<category>/<code>: <message>"` of what it threw, or `"ok"`.
std::string thrownBy(const std::string& call) {
  auto rt = facebook::hermes::makeHermesRuntime();
  auto host = jsi::Object(*rt);
  derec::installPrimitives(*rt, host);
  rt->global().setProperty(*rt, "host", host);
  std::string js = "(function () { try { " + call +
                   "; return 'ok'; } catch (e) { return String(e && e.category) + '/' + "
                   "String(e && e.code) + ': ' + String(e && e.message); } })()";
  jsi::Value result =
      rt->evaluateJavaScript(std::make_shared<jsi::StringBuffer>(js), "arguments.js");
  return result.asString(*rt).utf8(*rt);
}

bool isArgumentError(const std::string& result) {
  return result.rfind("ffi/invalid_input: ", 0) == 0;
}

void expectArgumentError(const std::string& call) {
  std::string result = thrownBy(call);
  expect(isArgumentError(result), call + " is ffi/invalid_input: " + result);
}

}  // namespace

static void tooFewArgumentsAreRefused() {
  expectArgumentError("host.derive_channel_key(new Uint8Array(32).buffer, 0)");
  expectArgumentError("host.parse_protocol_version()");
}

static void integerArgumentsOutOfRangeAreRefused() {
  for (const char* epoch : {"-1", "4294967296", "1.5", "NaN", "'1'", "-1n", "null"}) {
    expectArgumentError(std::string("host.derive_channel_key(new Uint8Array(32).buffer, ") +
                        epoch + ", 0)");
  }
  expectArgumentError("host.protect_secret(-1, new Uint8Array([1]).buffer, [1], [1], 1, 1)");
}

static void integerArrayArgumentsAreRefused() {
  expectArgumentError("host.protect_secret(7, new Uint8Array([1]).buffer, [1], [1.5], 1, 1)");
  expectArgumentError("host.protect_secret(7, new Uint8Array([1]).buffer, 1, [1], 1, 1)");
  expectArgumentError("host.protect_secret(7, new Uint8Array([1]).buffer, [1, 2], [1], 1, 1)");
}

static void nonBufferArgumentsAreRefused() {
  for (const char* key : {"'key'", "42", "{}", "[1, 2]", "true"}) {
    expectArgumentError(std::string("host.derive_channel_key(") + key + ", 0, 1)");
  }
}

static void forgedViewsAreRefused() {
  for (const char* view : {"{buffer: new ArrayBuffer(4), byteOffset: 2, byteLength: 8}",
                           "{buffer: new ArrayBuffer(4), byteOffset: -1, byteLength: 2}",
                           "{buffer: new ArrayBuffer(4), byteOffset: 0.5, byteLength: 2}",
                           "{buffer: new ArrayBuffer(4), byteOffset: 0, byteLength: 1.5}",
                           "{buffer: {}, byteOffset: 0, byteLength: 0}"}) {
    expectArgumentError(std::string("host.derive_channel_key(") + view + ", 0, 1)");
  }
}

static void enumArgumentsInTheInt32RangeReachTheCore() {
  for (const char* mode : {"-1", "99", "-2147483648"}) {
    std::string result =
        thrownBy(std::string("host.create_contact_message(1, ") + mode + ", null, 0, 0)");
    expect(result.rfind("ffi/ffi_invalid_enum: ", 0) == 0,
           std::string("contact mode ") + mode + " is the core's ffi_invalid_enum: " + result);
  }
  for (const char* mode : {"2147483648", "-2147483649", "1.5", "'0'"}) {
    expectArgumentError(std::string("host.create_contact_message(1, ") + mode + ", null, 0, 0)");
  }
}

static void typedArraysAndArrayBuffersAreAccepted() {
  std::string fromBuffer = thrownBy("host.derive_channel_key(new Uint8Array(32).buffer, 0, 1)");
  expect(fromBuffer == "ok", "an ArrayBuffer key crosses: " + fromBuffer);
  std::string fromView =
      thrownBy("host.derive_channel_key(new Uint8Array(40).subarray(4, 36), 0, 1)");
  expect(fromView == "ok", "a typed-array view crosses: " + fromView);
}

static void nonStringArgumentsAreRefused() {
  expectArgumentError("host.transport_protocol_discriminant(1)");
  expectArgumentError("host.parse_protocol_version(null)");
}

static void nonBooleanArgumentsAreRefused() {
  expectArgumentError(
      "host.produce_pair_response_message(1, null, null, null, null, 1)");
  expectArgumentError(
      "host.produce_pair_response_message_legacy(1, null, null, null, null, 1)");
}

static void legacyPairResponseTwinsAreBound() {
  expectArgumentError("host.produce_pair_response_message_legacy(1, null, null, null, null)");
  expectArgumentError("host.process_pair_response_message_legacy(null, null, null)");
  expectArgumentError("host.process_pair_response_message_legacy('x', null, null, null)");
}

int main() {
  derec::testing::run("tooFewArgumentsAreRefused", tooFewArgumentsAreRefused);
  derec::testing::run("integerArgumentsOutOfRangeAreRefused", integerArgumentsOutOfRangeAreRefused);
  derec::testing::run("integerArrayArgumentsAreRefused", integerArrayArgumentsAreRefused);
  derec::testing::run("nonBufferArgumentsAreRefused", nonBufferArgumentsAreRefused);
  derec::testing::run("forgedViewsAreRefused", forgedViewsAreRefused);
  derec::testing::run("enumArgumentsInTheInt32RangeReachTheCore",
                      enumArgumentsInTheInt32RangeReachTheCore);
  derec::testing::run("typedArraysAndArrayBuffersAreAccepted",
                      typedArraysAndArrayBuffersAreAccepted);
  derec::testing::run("nonStringArgumentsAreRefused", nonStringArgumentsAreRefused);
  derec::testing::run("nonBooleanArgumentsAreRefused", nonBooleanArgumentsAreRefused);
  derec::testing::run("legacyPairResponseTwinsAreBound", legacyPairResponseTwinsAreBound);
  return derec::testing::summary();
}
