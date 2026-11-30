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

/// The host `version` function hands JavaScript the core's protocol version
/// as two integers, exactly as `derec_protocol_version` reports it.
static void versionIsTheCoresMajorMinor() {
  auto rt = facebook::hermes::makeHermesRuntime();
  auto host = jsi::Object(*rt);
  derec::installPrimitives(*rt, host);

  jsi::Value result =
      host.getPropertyAsFunction(*rt, "version").call(*rt);
  expect(result.isObject(), "version() returns an object");
  if (!result.isObject()) {
    return;
  }
  jsi::Object obj = result.asObject(*rt);
  jsi::Value major = obj.getProperty(*rt, "major");
  jsi::Value minor = obj.getProperty(*rt, "minor");
  expect(major.isNumber() && minor.isNumber(), "major and minor are numbers");
  if (!major.isNumber() || !minor.isNumber()) {
    return;
  }

  DeRecProtocolVersion core = derec_protocol_version();
  expect(major.asNumber() == static_cast<double>(core.major), "major matches the core");
  expect(minor.asNumber() == static_cast<double>(core.minor), "minor matches the core");
}

static void versionHelpersForwardToTheCore() {
  auto rt = facebook::hermes::makeHermesRuntime();
  auto host = jsi::Object(*rt);
  derec::installPrimitives(*rt, host);

  auto read = [&](const char* name, jsi::Value arg) {
    return host.getPropertyAsFunction(*rt, name).call(*rt, arg).asObject(*rt);
  };

  DeRecProtocolVersion minSupported = derec_protocol_min_supported_version();
  jsi::Object min = host.getPropertyAsFunction(*rt, "min_supported_protocol_version")
                        .call(*rt)
                        .asObject(*rt);
  expect(min.getProperty(*rt, "major").asNumber() == static_cast<double>(minSupported.major) &&
             min.getProperty(*rt, "minor").asNumber() == static_cast<double>(minSupported.minor),
         "min_supported_protocol_version matches the core");

  DeRecProtocolVersion deprecated = derec_protocol_deprecated_below();
  jsi::Object below = host.getPropertyAsFunction(*rt, "deprecated_below_protocol_version")
                          .call(*rt)
                          .asObject(*rt);
  expect(below.getProperty(*rt, "major").asNumber() == static_cast<double>(deprecated.major) &&
             below.getProperty(*rt, "minor").asNumber() == static_cast<double>(deprecated.minor),
         "deprecated_below_protocol_version matches the core");

  jsi::Object parsed =
      read("parse_protocol_version", jsi::String::createFromUtf8(*rt, "0.10"));
  expect(parsed.getProperty(*rt, "major").asNumber() == 0.0 &&
             parsed.getProperty(*rt, "minor").asNumber() == 10.0,
         "parse_protocol_version reads major.minor");

  bool threw = false;
  try {
    read("parse_protocol_version", jsi::String::createFromUtf8(*rt, "1.0.0"));
  } catch (const jsi::JSError&) {
    threw = true;
  }
  expect(threw, "parse_protocol_version throws on a malformed version");

  double order = host.getPropertyAsFunction(*rt, "compare_protocol_versions")
                     .call(*rt, 0.0, 9.0, 0.0, 10.0)
                     .asNumber();
  expect(order == -1.0, "compare_protocol_versions orders numerically");

  jsi::Object keys = host.getPropertyAsFunction(*rt, "reserved_keys").call(*rt).asObject(*rt);
  expect(keys.getProperty(*rt, "replica_id").isString() &&
             keys.getProperty(*rt, "key_rotation").isString(),
         "reserved_keys returns the core's key names");
}

/// Evaluates `call` against the installed primitives and returns
/// `"<category>/<code>"` of what it threw, or `"ok"`.
static std::string thrownBy(const std::string& call) {
  auto rt = facebook::hermes::makeHermesRuntime();
  auto host = jsi::Object(*rt);
  derec::installPrimitives(*rt, host);
  rt->global().setProperty(*rt, "host", host);
  std::string js = "(function () { try { " + call +
                   "; return 'ok'; } catch (e) { return String(e && e.category) + '/' + "
                   "String(e && e.code); } })()";
  jsi::Value result =
      rt->evaluateJavaScript(std::make_shared<jsi::StringBuffer>(js), "version.js");
  return result.asString(*rt).utf8(*rt);
}

static void parseReadsTheWholeString() {
  std::string result = thrownBy("host.parse_protocol_version('1.0\\u0000junk')");
  expect(result == "input/invalid_input",
         "a version text with an embedded NUL is the core's invalid_input: " + result);
}

static void parseRefusesANonString() {
  std::string result = thrownBy("host.parse_protocol_version(1)");
  expect(result == "ffi/invalid_input", "a non-string text is ffi/invalid_input: " + result);
}

static void compareRefusesAnOutOfRangeComponent() {
  for (const char* component : {"-1", "4294967296", "1.5", "'1'"}) {
    std::string result = thrownBy(std::string("host.compare_protocol_versions(") + component +
                                  ", 0, 1, 0)");
    expect(result == "ffi/invalid_input",
           std::string("component ") + component + " is ffi/invalid_input: " + result);
  }
}

int main() {
  derec::testing::run("parseReadsTheWholeString", parseReadsTheWholeString);
  derec::testing::run("parseRefusesANonString", parseRefusesANonString);
  derec::testing::run("compareRefusesAnOutOfRangeComponent", compareRefusesAnOutOfRangeComponent);
  derec::testing::run("versionIsTheCoresMajorMinor", versionIsTheCoresMajorMinor);
  derec::testing::run("versionHelpersForwardToTheCore", versionHelpersForwardToTheCore);
  return derec::testing::summary();
}
