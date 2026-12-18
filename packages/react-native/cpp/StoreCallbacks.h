// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#pragma once

#include <jsi/jsi.h>

#include <functional>
#include <memory>

#include "JsCallbackBridge.h"

extern "C" {
#include "derec_ffi.h"
}

namespace derec {

/// Converts a settled callback's resolved value (or a plain, non-thenable
/// return) into the opaque payload the blocked protocol worker decodes once
/// `JsCallbackBridge::callSync` returns. Each callback defines its own
/// encoding for this payload — raw bytes for a byte-returning store method,
/// a single flag byte for a boolean, four little-endian bytes for a version
/// — since `CallResult` itself has no opinion on what "bytes" means.
using ResultConverter =
    std::function<CallResult(facebook::jsi::Runtime&, const facebook::jsi::Value&)>;

/// Owns the six `#[repr(C)]` store/transport callback structs the protocol
/// invokes synchronously, and retains the JavaScript objects those callbacks
/// dispatch to so they outlive the protocol handle.
///
/// Every function-pointer field across the six structs is `user_data ==
/// this`; every struct that has a `free_buffer` field points it at
/// `storeFreeBuffer`, the sole releaser for buffers this binding allocates
/// via `allocBytes`.
///
/// Inherits `enable_shared_from_this` because a store callback's body is
/// captured by value into `JsCallbackBridge::callSync`'s argument, which in
/// turn is captured into the JavaScript `CallInvoker`'s own queue — a queue
/// this binding does not control and that can still hold a scheduled task
/// after `ProtocolHost::teardown` has drained its own worker and destroyed
/// its `StoreBindings`. Each trampoline captures `shared_from_this()` rather
/// than the raw `this` recovered from `user_data`, so the queued task keeps
/// this object (and the `shared_ptr<jsi::Object>` stores it holds) alive
/// until the task actually runs and releases its own copy — on the
/// JavaScript thread, which is where those references need to be dropped.
class StoreBindings : public std::enable_shared_from_this<StoreBindings> {
 public:
  /// `stores` must carry one property per store — `channelStore`,
  /// `shareStore`, `secretStore`, `userSecretStore`, `stateStore`,
  /// `transport` — each a JS object implementing the corresponding
  /// interface from `src/types.ts`. A store that is absent, `null` or
  /// `undefined` is left unset: its accessor below returns a null table,
  /// which `derec_protocol_new` refuses with the library's own error. A
  /// store that is present but not an object is refused via
  /// `throwArgumentError`. Throws a `jsi::JSError` if any callback struct
  /// ends up with an unset member (a build-time contract violation).
  static std::shared_ptr<StoreBindings> create(facebook::jsi::Runtime& rt,
                                                facebook::jsi::Object& stores,
                                                JsCallbackBridge& bridge,
                                                std::shared_ptr<InstanceState> state);

  /// Each callback table, or null when its store was not given.
  const ChannelStoreCallbacks* channel() const {
    return channelStore_ ? &channelCallbacks_ : nullptr;
  }
  const SecretStoreCallbacks* secret() const { return secretStore_ ? &secretCallbacks_ : nullptr; }
  const ShareStoreCallbacks* share() const { return shareStore_ ? &shareCallbacks_ : nullptr; }
  const UserSecretStoreCallbacks* userSecret() const {
    return userSecretStore_ ? &userSecretCallbacks_ : nullptr;
  }
  const StateStoreCallbacks* state() const { return stateStore_ ? &stateCallbacks_ : nullptr; }
  const TransportCallbacks* transport() const {
    return transport_ ? &transportCallbacks_ : nullptr;
  }

  facebook::jsi::Runtime& runtime() const { return rt_; }
  JsCallbackBridge& bridge() const { return bridge_; }
  const std::shared_ptr<InstanceState>& instanceState() const { return instanceState_; }

  const std::shared_ptr<facebook::jsi::Object>& channelStore() const { return channelStore_; }
  const std::shared_ptr<facebook::jsi::Object>& secretStore() const { return secretStore_; }
  const std::shared_ptr<facebook::jsi::Object>& shareStore() const { return shareStore_; }
  const std::shared_ptr<facebook::jsi::Object>& userSecretStore() const {
    return userSecretStore_;
  }
  const std::shared_ptr<facebook::jsi::Object>& stateStore() const { return stateStore_; }
  const std::shared_ptr<facebook::jsi::Object>& transportStore() const { return transport_; }

  /// Settle a callback body's promise (or plain, non-thenable return value)
  /// through `convert`, dispatching via `then` only when the value is
  /// actually thenable. `convert` runs on the JavaScript thread, with `rt`
  /// live, before `settle` is invoked — never after.
  ///
  /// `convertError`, when non-null, replaces the default "any rejection is a
  /// backend failure" handling: it runs on the rejected value instead, so a
  /// caller that needs to read something off that value (e.g.
  /// `ShareStore.save`'s `refusal` tag) can. Left null, a rejection settles
  /// with `kBackendFailure` exactly as before.
  void settleFromPromise(facebook::jsi::Runtime& rt, facebook::jsi::Value value,
                          std::function<void(CallResult)> settle, ResultConverter convert,
                          ResultConverter convertError = nullptr);

 private:
  StoreBindings(facebook::jsi::Runtime& rt, JsCallbackBridge& bridge,
                std::shared_ptr<InstanceState> state);

  facebook::jsi::Runtime& rt_;
  JsCallbackBridge& bridge_;
  std::shared_ptr<InstanceState> instanceState_;

  std::shared_ptr<facebook::jsi::Object> channelStore_;
  std::shared_ptr<facebook::jsi::Object> secretStore_;
  std::shared_ptr<facebook::jsi::Object> shareStore_;
  std::shared_ptr<facebook::jsi::Object> userSecretStore_;
  std::shared_ptr<facebook::jsi::Object> stateStore_;
  std::shared_ptr<facebook::jsi::Object> transport_;

  ChannelStoreCallbacks channelCallbacks_{};
  SecretStoreCallbacks secretCallbacks_{};
  ShareStoreCallbacks shareCallbacks_{};
  UserSecretStoreCallbacks userSecretCallbacks_{};
  StateStoreCallbacks stateCallbacks_{};
  TransportCallbacks transportCallbacks_{};
};

/// Bridges an application's `CommunicationInfoValidator` to the C ABI's
/// `CommunicationInfoValidatorCallbacks`. Runs on the same `JsCallbackBridge`
/// as the stores of the protocol it is installed on, so a `validate` call
/// hops to the JavaScript thread and back exactly as a store call does.
///
/// The library copies the callback struct but keeps calling through its
/// `user_data`, so the owning `ProtocolHost` retains every binding it
/// installs until the handle is freed.
class CommunicationInfoValidatorBinding
    : public std::enable_shared_from_this<CommunicationInfoValidatorBinding> {
 public:
  /// Null when `validator` is `null` or `undefined`: no validator. A value
  /// that is not an object is refused via `throwArgumentError`.
  static std::shared_ptr<CommunicationInfoValidatorBinding> create(
      facebook::jsi::Runtime& rt, const facebook::jsi::Value& validator,
      std::shared_ptr<StoreBindings> stores);

  const CommunicationInfoValidatorCallbacks* callbacks() const { return &callbacks_; }

  StoreBindings& stores() const { return *stores_; }
  const std::shared_ptr<facebook::jsi::Object>& validator() const { return validator_; }

 private:
  CommunicationInfoValidatorBinding(std::shared_ptr<StoreBindings> stores,
                                    std::shared_ptr<facebook::jsi::Object> validator);

  std::shared_ptr<StoreBindings> stores_;
  std::shared_ptr<facebook::jsi::Object> validator_;
  CommunicationInfoValidatorCallbacks callbacks_{};
};

}  // namespace derec
