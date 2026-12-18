// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

export { default as init } from "./derec_library.js";

import {
  DeRecProtocolWasm,
  DeRecProtocolBuilder as DeRecProtocolBuilderImpl,
  envelope_apply_trace_id,
  envelope_read_trace_id,
  envelope_encrypted_payload,
  envelope_read_sequence,
  channel_key_derive,
  protocol_version as protocolVersionImpl,
  minSupportedProtocolVersion as minSupportedProtocolVersionImpl,
  deprecatedBelowProtocolVersion as deprecatedBelowProtocolVersionImpl,
  parseProtocolVersion as parseProtocolVersionImpl,
  compareProtocolVersions as compareProtocolVersionsImpl,
  reservedKeys as reservedKeysImpl,
  generate_replica_id as generateReplicaIdImpl,
  shareStoreRefusal as shareStoreRefusalImpl,
} from "./derec_library.js";

/**
 * Whether a channel or member with these attributes survives `filter`.
 *
 * Every empty field means "do not restrict", `exclude` is applied after `ids`,
 * and the restrictions combine with AND — the same contract the core states on
 * `ChannelFilter`. A store whose backing cannot express the filter as a query
 * can list and call this; that is correct but transfers the rows the filter
 * exists to leave behind.
 *
 * `id` is a decimal string, as ids are everywhere on this bridge. `role` is the
 * peer's `SenderKind` name for `listHelpers` and the member's `ReplicaRole`
 * name for `listReplicas`.
 */
export function channelFilterMatches(filter, id, status, role) {
  if (!filter) return true;
  const ids = filter.ids ?? [];
  const statuses = filter.status ?? [];
  const exclude = filter.exclude ?? [];
  if (ids.length > 0 && !ids.includes(id)) return false;
  if (statuses.length > 0 && !statuses.includes(status)) return false;
  if (filter.role != null && filter.role !== role) return false;
  return !exclude.includes(id);
}

export function advertisedEndpoints(message) {
  if (!message) return [];
  return message.supported_transports ?? [];
}

export function protocol_version() {
  return protocolVersionImpl();
}

export function minSupportedProtocolVersion() {
  return minSupportedProtocolVersionImpl();
}

export function deprecatedBelowProtocolVersion() {
  return deprecatedBelowProtocolVersionImpl();
}

export function parseProtocolVersion(text) {
  return parseProtocolVersionImpl(text);
}

export function compareProtocolVersions(a, b) {
  return compareProtocolVersionsImpl(a, b);
}

export function reservedKeys() {
  return reservedKeysImpl();
}

export function generate_replica_id() {
  return generateReplicaIdImpl();
}

export function shareStoreRefusal(reason) {
  return shareStoreRefusalImpl(reason);
}

export const envelope = {
  apply_trace_id: envelope_apply_trace_id,
  read_trace_id: envelope_read_trace_id,
  encrypted_payload: envelope_encrypted_payload,
  read_sequence: envelope_read_sequence,
};

export const channel_key = {
  derive: channel_key_derive,
};

export const DeRecProtocol = DeRecProtocolWasm;
export const DeRecProtocolBuilder = DeRecProtocolBuilderImpl;

// A second `free()`, or one after `build()` consumed the builder, finds the
// handle already released; it returns instead of passing a null handle to the
// library, the same as .NET `Dispose` and Go `Close`.
function releaseOnce(Class) {
  const release = Class.prototype.free;
  Class.prototype.free = function free() {
    if (this.__wbg_ptr !== 0) release.call(this);
  };
  Class.prototype[Symbol.dispose] = function dispose() {
    this.free();
  };
}

releaseOnce(DeRecProtocol);
releaseOnce(DeRecProtocolBuilder);

export const SenderKind = Object.freeze({ Owner: 0, Helper: 1, ReplicaSource: 3, ReplicaDestination: 4 });

export const ContactMode = Object.freeze({ InlineKeys: 0, HashedKeys: 1, NoKeys: 2 });

export const FlowKind = Object.freeze({ Pairing: 0, Discovery: 1, ProtectSecret: 2, VerifyShares: 3, RecoverSecret: 4, Unpair: 5, UpdateChannelInfo: 6, ReplicaDiscovery: 7, UnpairReplica: 8 });

export const StatusEnum = Object.freeze({ Ok: 0, Partial: 1, Fail: 2, SizeLimitExceeded: 3, TooFrequent: 4, UnknownSecretId: 5, UnknownShareVersion: 6, DecryptionFailed: 7, VerificationFailed: 8, FormatError: 9, Rejected: 10, IncompatibleParameterRange: 11, UnsupportedTransportProtocol: 12, VersionConflict: 13, ReplicaIdConflict: 14, IncompatibleProtocolVersion: 15, IncompatibleKeyRotation: 16, RequestToClose: 99 });

import {
  discovery_request_produce,
  discovery_request_extract,
  discovery_response_produce,
  discovery_response_extract,
  discovery_response_process,
  pairing_request_create_contact,
  pairing_request_encode_contact,
  pairing_request_decode_contact,
  pairing_request_produce,
  pairing_request_extract,
  pairing_request_produce_pre_pair,
  pairing_request_extract_pre_pair,
  pairing_response_produce,
  pairing_response_produce_legacy,
  pairing_response_extract,
  pairing_response_process,
  pairing_response_process_legacy,
  pairing_response_produce_pre_pair,
  pairing_response_extract_pre_pair,
  pairing_response_process_pre_pair,
  pairing_response_produce_pre_pair_no_keys,
  pairing_response_process_pre_pair_no_keys,
  pairing_fingerprint,
  recovery_request_produce,
  recovery_request_extract,
  recovery_response_produce,
  recovery_response_extract,
  recovery_response_recover,
  sharing_request_split,
  sharing_request_produce,
  sharing_request_extract,
  sharing_response_produce,
  sharing_response_extract,
  sharing_response_process,
  unpairing_request_produce,
  unpairing_request_extract,
  unpairing_response_produce,
  unpairing_response_extract,
  unpairing_response_process,
  verification_request_produce,
  verification_request_extract,
  verification_response_produce,
  verification_response_extract,
  verification_response_process,
} from "./derec_library.js";

export const primitives = {
  discovery: {
    request: {
      produce: discovery_request_produce,
      extract: discovery_request_extract,
    },
    response: {
      produce: discovery_response_produce,
      extract: discovery_response_extract,
      process: discovery_response_process,
    },
  },
  pairing: {
    request: {
      create_contact: pairing_request_create_contact,
      encode_contact: pairing_request_encode_contact,
      decode_contact: pairing_request_decode_contact,
      produce: pairing_request_produce,
      extract: pairing_request_extract,
      produce_pre_pair: pairing_request_produce_pre_pair,
      extract_pre_pair: pairing_request_extract_pre_pair,
    },
    response: {
      produce: pairing_response_produce,
      produce_legacy: pairing_response_produce_legacy,
      extract: pairing_response_extract,
      process: pairing_response_process,
      process_legacy: pairing_response_process_legacy,
      produce_pre_pair: pairing_response_produce_pre_pair,
      extract_pre_pair: pairing_response_extract_pre_pair,
      process_pre_pair: pairing_response_process_pre_pair,
      produce_pre_pair_no_keys: pairing_response_produce_pre_pair_no_keys,
      process_pre_pair_no_keys: pairing_response_process_pre_pair_no_keys,
    },
    fingerprint: pairing_fingerprint,
  },
  recovery: {
    request: {
      produce: recovery_request_produce,
      extract: recovery_request_extract,
    },
    response: {
      produce: recovery_response_produce,
      extract: recovery_response_extract,
      recover: recovery_response_recover,
    },
  },
  sharing: {
    request: {
      split: sharing_request_split,
      produce: sharing_request_produce,
      extract: sharing_request_extract,
    },
    response: {
      produce: sharing_response_produce,
      extract: sharing_response_extract,
      process: sharing_response_process,
    },
  },
  unpairing: {
    request: {
      produce: unpairing_request_produce,
      extract: unpairing_request_extract,
    },
    response: {
      produce: unpairing_response_produce,
      extract: unpairing_response_extract,
      process: unpairing_response_process,
    },
  },
  verification: {
    request: {
      produce: verification_request_produce,
      extract: verification_request_extract,
    },
    response: {
      produce: verification_response_produce,
      extract: verification_response_extract,
      process: verification_response_process,
    },
  },
};
