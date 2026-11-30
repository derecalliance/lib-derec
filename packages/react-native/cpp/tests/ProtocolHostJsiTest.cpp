// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
//
// Runs against a real JSI runtime (Hermes), so `run_tests.sh` builds it only
// when a host Hermes build is available. Drives the installed `__DeRec` host
// object end to end: `protocol_new` and the `ProtocolHost` it returns.

#include <hermes/hermes.h>

#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

#include "../DeRecInstaller.h"
#include "../Invoker.h"
#include "TestMain.h"

using namespace facebook;
using derec::testing::expect;

namespace {

/// Queues the work the worker thread hands back, for the test to run on its
/// own (JavaScript) thread.
class QueueInvoker : public derec::Invoker {
 public:
  void invokeAsync(std::function<void()> work) override {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      queue_.push_back(std::move(work));
    }
    ready_.notify_one();
  }

  /// Runs one queued item, waiting up to `timeout` for it.
  bool runOne(std::chrono::milliseconds timeout) {
    std::function<void()> work;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      if (!ready_.wait_for(lock, timeout, [this] { return !queue_.empty(); })) {
        return false;
      }
      work = std::move(queue_.front());
      queue_.pop_front();
    }
    work();
    return true;
  }

 private:
  std::mutex mutex_;
  std::condition_variable ready_;
  std::deque<std::function<void()>> queue_;
};

constexpr const char* kStores =
    "var pendingImmediates = [];"
    "globalThis.setImmediate = function (f) { pendingImmediates.push(f); };"
    "function runImmediates() { while (pendingImmediates.length) { pendingImmediates.shift()(); } }"
    "var stores = { channelStore: {}, shareStore: {}, secretStore: {}, userSecretStore: {},"
    " stateStore: {}, transport: {} };"
    "var config = JSON.stringify({ secret_id: '1',"
    " own_transports: [{ uri: 'https://owner.example.com/derec', protocol: 'https' }] });"
    "function describe(e) { return String(e && e.category) + '/' + String(e && e.code); }";

struct Harness {
  std::unique_ptr<jsi::Runtime> rt = facebook::hermes::makeHermesRuntime();
  std::shared_ptr<QueueInvoker> invoker = std::make_shared<QueueInvoker>();

  Harness() {
    derec::install(*rt, invoker);
    eval(kStores);
  }

  ~Harness() { derec::invalidateAll(); }

  std::string eval(const std::string& js) {
    jsi::Value result =
        rt->evaluateJavaScript(std::make_shared<jsi::StringBuffer>(js), "protocol-host.js");
    return result.isString() ? result.asString(*rt).utf8(*rt) : std::string();
  }

  /// Settles the Promise `expression` returns and reports how: `"ok"` or
  /// `"<category>/<code>"`.
  std::string settle(const std::string& expression) {
    eval("globalThis.settled = undefined; (" + expression +
         ").then(function () { globalThis.settled = 'ok'; },"
         " function (e) { globalThis.settled = describe(e); });");
    for (int i = 0; i < 50; ++i) {
      rt->drainMicrotasks();
      eval("runImmediates();");
      std::string settled = eval("String(globalThis.settled)");
      if (settled != "undefined") {
        return settled;
      }
      invoker->runOne(std::chrono::milliseconds(100));
    }
    return "timeout";
  }
};

}  // namespace

static void aMissingStoreIsTheLibrarysError() {
  Harness h;
  std::string result = h.eval(
      "(function () { var partial = Object.assign({}, stores); delete partial.shareStore;"
      " try { __DeRec.protocol_new(config, null, partial); return 'ok'; }"
      " catch (e) { return describe(e); } })()");
  expect(result == "input/invalid_input",
         "protocol_new without a share store is the library's input/invalid_input: " + result);

  std::string nonObject = h.eval(
      "(function () { var bad = Object.assign({}, stores, { shareStore: 1 });"
      " try { __DeRec.protocol_new(config, null, bad); return 'ok'; }"
      " catch (e) { return describe(e); } })()");
  expect(nonObject == "ffi/invalid_input",
         "a share store that is not an object is ffi/invalid_input: " + nonObject);
}

static void createContactRangeChecks() {
  Harness h;
  h.eval("globalThis.p = __DeRec.protocol_new(config, null, stores);");
  for (const char* call : {"p.createContact(1.5, 0n, 0, 0, 0n)",
                           "p.createContact(0, 0n, 1.5, 0, 0n)",
                           "p.createContact(0, 0n, 2147483648, 0, 0n)",
                           "p.createContact(0, 0n, 0, -1, 0n)"}) {
    std::string result = h.eval(std::string("(function () { try { ") + call +
                                "; return 'ok'; } catch (e) { return describe(e); } })()");
    expect(result == "ffi/invalid_input", std::string(call) + " is ffi/invalid_input: " + result);
  }
  std::string negativeMode = h.settle("p.createContact(0, 0n, -1, 0, 0n)");
  expect(negativeMode == "ffi/ffi_invalid_enum",
         "a negative contact mode reaches the core as ffi_invalid_enum: " + negativeMode);
  h.eval("p.free && p.free();");
}

static void rejectAndStartRangeChecks() {
  Harness h;
  h.eval("globalThis.p = __DeRec.protocol_new(config, null, stores);");
  for (const char* call : {"p.reject(new Uint8Array([1]), 1.5, '')",
                           "p.reject(new Uint8Array([1]), 2147483648, '')",
                           "p.reject(new Uint8Array([1]), 0, 1)",
                           "p.start(-1, new Uint8Array(0))",
                           "p.verifyFingerprint(1n, 1)"}) {
    std::string result = h.eval(std::string("(function () { try { ") + call +
                                "; return 'ok'; } catch (e) { return describe(e); } })()");
    expect(result == "ffi/invalid_input", std::string(call) + " is ffi/invalid_input: " + result);
  }
}

int main() {
  derec::testing::run("aMissingStoreIsTheLibrarysError", aMissingStoreIsTheLibrarysError);
  derec::testing::run("createContactRangeChecks", createContactRangeChecks);
  derec::testing::run("rejectAndStartRangeChecks", rejectAndStartRangeChecks);
  return derec::testing::summary();
}
