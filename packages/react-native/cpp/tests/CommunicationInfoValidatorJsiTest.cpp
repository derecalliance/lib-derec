#include <hermes/hermes.h>

#include <functional>
#include <memory>
#include <string>

#include "../JsCallbackBridge.h"
#include "../StoreCallbacks.h"
#include "TestMain.h"

using namespace facebook;
using derec::testing::expect;

namespace {

class InlineInvoker : public derec::Invoker {
 public:
  void invokeAsync(std::function<void()> work) override { work(); }
};

const char* kStoresJs = R"JS(
var received = [];
var answer = { entries: { name: "Bob" } };
var fails = false;
var stores = {
  channelStore: {},
  secretStore: {},
  shareStore: {},
  userSecretStore: {},
  stateStore: {},
  transport: {},
};
var validator = {
  validate: function (r) {
    if (fails) { throw new Error("validator down"); }
    received.push(r);
    return answer;
  },
};
)JS";

struct Harness {
  std::unique_ptr<jsi::Runtime> rt = facebook::hermes::makeHermesRuntime();
  InlineInvoker invoker;
  std::shared_ptr<derec::InstanceState> state = std::make_shared<derec::InstanceState>();
  derec::JsCallbackBridge bridge{invoker, state};
  std::shared_ptr<derec::StoreBindings> bindings;
  std::shared_ptr<derec::CommunicationInfoValidatorBinding> validator;

  Harness() {
    rt->evaluateJavaScript(std::make_shared<jsi::StringBuffer>(kStoresJs), "stores.js");
    jsi::Object stores = rt->global().getPropertyAsObject(*rt, "stores");
    bindings = derec::StoreBindings::create(*rt, stores, bridge, state);
    validator = derec::CommunicationInfoValidatorBinding::create(
        *rt, rt->global().getProperty(*rt, "validator"), bindings);
  }

  void eval(const char* js) { rt->evaluateJavaScript(std::make_shared<jsi::StringBuffer>(js), "eval.js"); }

  std::string json(const char* global) {
    jsi::Value json = rt->global()
                          .getPropertyAsObject(*rt, "JSON")
                          .getPropertyAsFunction(*rt, "stringify")
                          .call(*rt, rt->global().getProperty(*rt, global));
    return json.asString(*rt).utf8(*rt);
  }
};

const char* kReceived =
    R"({"channel_id":"18446744073709551615","peer_kind":1,"origin":"pair_request","entries":{"name":"Bob","bio":"x"}})";

struct Answer {
  int32_t rc;
  std::string text;
};

Answer callValidate(Harness& h, const std::string& receivedJson) {
  const CommunicationInfoValidatorCallbacks* cb = h.validator->callbacks();
  uint8_t* out = nullptr;
  size_t len = 0;
  int32_t rc = cb->validate(cb->user_data, reinterpret_cast<const uint8_t*>(receivedJson.data()),
                            receivedJson.size(), &out, &len);
  std::string text(reinterpret_cast<const char*>(out), len);
  if (out != nullptr) {
    cb->free_buffer(cb->user_data, out, len);
  }
  return Answer{rc, text};
}

}  // namespace

static void receivedReachesJsAsParsedJson() {
  Harness h;
  Answer answer = callValidate(h, kReceived);
  expect(answer.rc == 0, "validate succeeds");
  expect(h.json("received") == std::string("[") + kReceived + "]",
         "the validator sees the library's object unchanged: " + h.json("received"));
}

static void keepVerdictIsReturnedAsJson() {
  Harness h;
  Answer answer = callValidate(h, kReceived);
  expect(answer.text == R"({"entries":{"name":"Bob"}})", "keep verdict is forwarded: " + answer.text);
}

static void rejectVerdictIsReturnedAsJson() {
  Harness h;
  h.eval(R"(answer = { rejected: "name is too long" };)");
  Answer answer = callValidate(h, kReceived);
  expect(answer.rc == 0, "a rejection is an answer, not a failure");
  expect(answer.text == R"({"rejected":"name is too long"})",
         "reject verdict is forwarded: " + answer.text);
}

static void otherShapesAreForwardedForTheLibraryToJudge() {
  Harness h;
  h.eval(R"(answer = { entries: {}, rejected: "both" };)");
  Answer answer = callValidate(h, kReceived);
  expect(answer.rc == 0, "the bridge does not judge the verdict's shape");
  expect(answer.text == R"({"entries":{},"rejected":"both"})",
         "the answer is forwarded verbatim: " + answer.text);
}

static void throwingValidatorFails() {
  Harness h;
  h.eval("fails = true;");
  Answer answer = callValidate(h, kReceived);
  expect(answer.rc == derec::kBackendFailure, "a throwing validator is a failure");
  expect(answer.text.empty(), "no answer is written on failure");
}

static void unencodableAnswerFails() {
  Harness h;
  h.eval("answer = undefined;");
  Answer answer = callValidate(h, kReceived);
  expect(answer.rc == derec::kBackendFailure, "an undefined answer is a failure");
}

static void missingValidatorIsNull() {
  Harness h;
  auto none = derec::CommunicationInfoValidatorBinding::create(*h.rt, jsi::Value::null(), h.bindings);
  expect(none == nullptr, "null installs no validator");
}

int main() {
  derec::testing::run("receivedReachesJsAsParsedJson", receivedReachesJsAsParsedJson);
  derec::testing::run("keepVerdictIsReturnedAsJson", keepVerdictIsReturnedAsJson);
  derec::testing::run("rejectVerdictIsReturnedAsJson", rejectVerdictIsReturnedAsJson);
  derec::testing::run("otherShapesAreForwardedForTheLibraryToJudge",
                      otherShapesAreForwardedForTheLibraryToJudge);
  derec::testing::run("throwingValidatorFails", throwingValidatorFails);
  derec::testing::run("unencodableAnswerFails", unencodableAnswerFails);
  derec::testing::run("missingValidatorIsNull", missingValidatorIsNull);
  return derec::testing::summary();
}
