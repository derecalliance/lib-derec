// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

/**
 * The stateless primitive surface, shaped identically to
 * `@derec-alliance/nodejs`.
 *
 * Primitives are synchronous: they are pure byte transforms with no store or
 * transport callbacks, so they run on the JavaScript thread. `sharing.request.
 * split` does real cryptographic work, which is why an application that needs
 * it off-thread should drive it through `DeRecProtocol` instead.
 *
 * Each function marshals between the typed surface and the C ABI's own shapes
 * — protobuf wire bytes for messages, hand-packed little-endian containers for
 * the three set-valued arguments. See `./messages` and `./binary`. Nothing
 * here interprets a protocol value: no defaulting, no clamping, no branching
 * on what a field contains.
 */

import {
  decodeCommittedShareEntries,
  decodeSecretList,
  encodeSecretList,
  encodeShareResponses,
} from './binary';
import { jsonFromBytes, jsonToBytes, utf8Encode } from './codec';
import {
  MessageKind,
  decodeMessage,
  encodeMessage,
  encodeOptionalMessage,
  plainMessage,
  reviveMessage,
} from './messages';
import { getNative } from './native';
import type {
  CommittedDeRecShare,
  CommunicationInfo,
  ContactMessage,
  ContactMode,
  CreateContactResult,
  DiscoveryProcessResult,
  GetSecretIdsVersionsRequestMessage,
  GetSecretIdsVersionsResponseMessage,
  GetShareRequestMessage,
  GetShareResponseMessage,
  PairRequestMessage,
  PairResponseMessage,
  PairingProcessResult,
  PairingRequestProduceResult,
  PairingResponseProduceResult,
  ParameterRange,
  PrePairRequestExtractResult,
  PrePairRequestMessage,
  PrePairResponseExtractResult,
  PrePairResponseMessage,
  ProcessPrePairResult,
  ProducePrePairNoKeysResult,
  ProducePrePairResult,
  ProduceResult,
  RecoverResult,
  SecretVersionEntry,
  SenderKind,
  SharingResponseProduceResult,
  SplitResult,
  StoreShareRequestMessage,
  StoreShareResponseMessage,
  TransportProtocol,
  UnpairRequestMessage,
  UnpairResponseMessage,
  UnpairingProcessResult,
  VerifyShareRequestMessage,
  VerifyShareResponseMessage,
  WeightedChannel,
} from './types';

/** Shape of the `__DeRec` host object: every member is a plain callable, since
 *  the JSI layer exposes host functions this way and TypeScript has no static
 *  knowledge of them. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type NativeHost = Record<string, (...args: any[]) => any>;

function call(name: string, ...args: unknown[]): unknown {
  return (getNative() as never as NativeHost)[name](...args);
}

function bytes(value: unknown): Uint8Array {
  return new Uint8Array(value as ArrayBuffer);
}

/** An omitted or empty list means "no override" for every reply-to argument;
 *  the C ABI reads a zero-length buffer as absent, and the responder then
 *  routes to the endpoints already recorded for the channel. */
function replyTo(value: TransportProtocol[] | undefined): Uint8Array {
  return value && value.length > 0 ? encodeTransportList(value) : new Uint8Array(0);
}

/**
 * Every contact crossing the native seam goes through the core's contact
 * codec, which also refuses a contact that violates the invariants of its
 * contact mode. Delegates to `pairing.request.encode_contact` /
 * `decode_contact`, defined below.
 */
function encodeContact(contact_message: ContactMessage): Uint8Array {
  return pairing.request.encode_contact(contact_message);
}

function decodeContact(wire: Uint8Array | ArrayBuffer): ContactMessage {
  return pairing.request.decode_contact(wire);
}

const discovery = {
  request: {
    produce(
      channel_id: bigint,
      shared_key: Uint8Array,
      epoch: number,
      reply_to?: TransportProtocol[],
    ): ProduceResult {
      const envelope = call(
        'produce_get_secret_ids_versions_request_message',
        channel_id,
        shared_key,
        epoch,
        replyTo(reply_to),
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { request: GetSecretIdsVersionsRequestMessage } {
      const result = call(
        'extract_get_secret_ids_versions_request',
        envelope_bytes,
        shared_key,
      ) as { request_proto_bytes: ArrayBuffer };
      return {
        request: decodeMessage<GetSecretIdsVersionsRequestMessage>(
          MessageKind.GetSecretIdsVersionsRequest,
          result.request_proto_bytes,
        ),
      };
    },
  },

  response: {
    produce(
      channel_id: bigint,
      secret_list: SecretVersionEntry[],
      shared_key: Uint8Array,
      epoch: number,
    ): ProduceResult {
      const envelope = call(
        'produce_get_secret_ids_versions_response_message',
        channel_id,
        encodeSecretList(secret_list),
        shared_key,
        epoch,
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { response: GetSecretIdsVersionsResponseMessage } {
      const result = call(
        'extract_get_secret_ids_versions_response',
        envelope_bytes,
        shared_key,
      ) as { response_proto_bytes: ArrayBuffer };
      return {
        response: decodeMessage<GetSecretIdsVersionsResponseMessage>(
          MessageKind.GetSecretIdsVersionsResponse,
          result.response_proto_bytes,
        ),
      };
    },

    process(response: GetSecretIdsVersionsResponseMessage): DiscoveryProcessResult {
      const packed = call(
        'process_get_secret_ids_versions_response_message',
        encodeMessage(MessageKind.GetSecretIdsVersionsResponse, response),
      );
      return { secret_list: decodeSecretList(packed as ArrayBuffer) };
    },
  },
};

/**
 * Frames a preference-ordered endpoint list for the native seam: each entry
 * preceded by its protobuf varint byte length. Order is preserved exactly.
 */
function encodeTransportList(transports: TransportProtocol[]): Uint8Array {
  const entries = transports.map((t) =>
    new Uint8Array(encodeMessage(MessageKind.TransportProtocol, t)),
  );
  const out: number[] = [];
  for (const entry of entries) {
    let len = entry.length;
    do {
      let b = len & 0x7f;
      len >>>= 7;
      if (len !== 0) b |= 0x80;
      out.push(b);
    } while (len !== 0);
    out.push(...entry);
  }
  return new Uint8Array(out);
}

/**
 * Reads the framing `encodeTransportList` writes. Order is the peer's and is
 * preserved exactly — the library filters a peer's endpoints but never ranks
 * them, so this order is the peer's own preference, not a recommendation.
 */
function decodeTransportList(framed: Uint8Array | ArrayBuffer): TransportProtocol[] {
  const buf = framed instanceof Uint8Array ? framed : new Uint8Array(framed);
  const out: TransportProtocol[] = [];
  let i = 0;
  while (i < buf.length) {
    let len = 0;
    let shift = 0;
    for (;;) {
      if (i >= buf.length) {
        throw new Error('truncated transport list: length prefix runs past the end');
      }
      const b = buf[i++]!;
      len |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    if (i + len > buf.length) {
      throw new Error('truncated transport list: entry runs past the end');
    }
    out.push(
      decodeMessage<TransportProtocol>(
        MessageKind.TransportProtocol,
        buf.subarray(i, i + len),
      ),
    );
    i += len;
  }
  return out;
}

/** Marshals `produce_pair_response_message` or its legacy twin. */
function producePairResponse(
  fn: 'produce_pair_response_message' | 'produce_pair_response_message_legacy',
  channel_id: bigint,
  request: PairRequestMessage,
  secret_key: Uint8Array,
  communication_info: CommunicationInfo | null,
  parameter_range: ParameterRange | null,
  unsafe_connection: boolean,
): PairingResponseProduceResult {
  const result = call(
    fn,
    channel_id,
    encodeMessage(MessageKind.PairRequest, request),
    secret_key,
    encodeOptionalMessage(MessageKind.CommunicationInfo, communication_info),
    encodeOptionalMessage(MessageKind.ParameterRange, parameter_range),
    unsafe_connection,
  ) as {
    response_wire_bytes: ArrayBuffer;
    peer_transports: ArrayBuffer;
    shared_key: ArrayBuffer;
    channel_id: bigint;
  };
  return {
    envelope: bytes(result.response_wire_bytes),
    peer_transports: decodeTransportList(result.peer_transports),
    shared_key: bytes(result.shared_key),
    channel_id: result.channel_id,
  };
}

/** Marshals `process_pair_response_message` or its legacy twin. */
function processPairResponse(
  fn: 'process_pair_response_message' | 'process_pair_response_message_legacy',
  contact_message: ContactMessage,
  response: PairResponseMessage,
  secret_key: Uint8Array,
  parameter_range: ParameterRange | null,
): PairingProcessResult {
  const result = call(
    fn,
    encodeContact(contact_message),
    encodeMessage(MessageKind.PairResponse, response),
    secret_key,
    encodeOptionalMessage(MessageKind.ParameterRange, parameter_range),
  ) as { shared_key: ArrayBuffer; channel_id: bigint };
  return { shared_key: bytes(result.shared_key), channel_id: result.channel_id };
}

const pairing = {
  request: {
    /** Creates an out-of-band `ContactMessage`. `nonce` omitted or `null`
     *  lets the library draw a random one; `ContactMode.NoKeys` requires the
     *  caller to supply it. */
    create_contact(
      channel_id: bigint,
      contact_mode: ContactMode | number,
      transport_protocols: TransportProtocol[],
      nonce?: bigint | number | null,
    ): CreateContactResult {
      // The C entry point carries `Option<u64>` as a presence flag plus a
      // value; an absent nonce clears the flag and the library draws one.
      const result = call(
        'create_contact_message',
        channel_id,
        contact_mode,
        encodeTransportList(transport_protocols),
        nonce == null ? 0 : 1,
        nonce ?? 0n,
      ) as { contact_wire_bytes: ArrayBuffer; secret_key_material: ArrayBuffer };
      return {
        contact_message: decodeContact(result.contact_wire_bytes),
        secret_key: bytes(result.secret_key_material),
      };
    },

    /** Serializes a `ContactMessage` to the bytes delivered out of band.
     *  Refuses a contact that violates the invariants of its contact mode or
     *  advertises no endpoint. */
    encode_contact(contact_message: ContactMessage): Uint8Array {
      return bytes(
        call('encode_contact_message', jsonToBytes(plainMessage(contact_message))),
      );
    },

    /** Parses out-of-band contact bytes back into a `ContactMessage`.
     *  Refuses bytes that are not a contact, or a contact that violates the
     *  invariants of its contact mode. */
    decode_contact(bytes: Uint8Array | ArrayBuffer): ContactMessage {
      const json = call('decode_contact_message', bytes) as ArrayBuffer;
      return reviveMessage(jsonFromBytes(json)) as ContactMessage;
    },

    produce(
      kind: SenderKind,
      transport_protocols: TransportProtocol[],
      contact_message: ContactMessage,
      communication_info: CommunicationInfo | null,
      parameter_range: ParameterRange | null,
    ): PairingRequestProduceResult {
      const result = call(
        'produce_pair_request_message',
        kind,
        encodeTransportList(transport_protocols),
        encodeContact(contact_message),
        encodeOptionalMessage(MessageKind.CommunicationInfo, communication_info),
        encodeOptionalMessage(MessageKind.ParameterRange, parameter_range),
      ) as {
        request_wire_bytes: ArrayBuffer;
        initiator_contact_message_wire_bytes: ArrayBuffer;
        secret_key_material: ArrayBuffer;
      };
      return {
        envelope: bytes(result.request_wire_bytes),
        initiator_contact_message: decodeContact(
          result.initiator_contact_message_wire_bytes,
        ),
        secret_key: bytes(result.secret_key_material),
      };
    },

    extract(
      envelope_bytes: Uint8Array,
      secret_key: Uint8Array,
      parameter_range: ParameterRange | null,
    ): { request: PairRequestMessage } {
      const result = call(
        'extract_pair_request',
        envelope_bytes,
        secret_key,
        encodeOptionalMessage(MessageKind.ParameterRange, parameter_range),
      ) as {
        request_proto_bytes: ArrayBuffer;
      };
      return {
        request: decodeMessage<PairRequestMessage>(
          MessageKind.PairRequest,
          result.request_proto_bytes,
        ),
      };
    },

    produce_pre_pair(
      own_transports: TransportProtocol[],
      contact_message: ContactMessage,
    ): ProducePrePairResult {
      const envelope = call(
        'produce_pre_pair_request_message',
        encodeTransportList(own_transports),
        encodeContact(contact_message),
      );
      return { envelope: bytes(envelope) };
    },

    extract_pre_pair(envelope_bytes: Uint8Array): PrePairRequestExtractResult {
      const result = call('extract_pre_pair_request', envelope_bytes) as {
        request_proto_bytes: ArrayBuffer;
      };
      return {
        request: decodeMessage<PrePairRequestMessage>(
          MessageKind.PrePairRequest,
          result.request_proto_bytes,
        ),
      };
    },
  },

  response: {
    /** The handshake key binds the ML-KEM and ECDH ciphertexts; answer a
     * requester that speaks a protocol version before 1.0 with
     * `produce_legacy`. */
    produce(
      channel_id: bigint,
      request: PairRequestMessage,
      secret_key: Uint8Array,
      communication_info: CommunicationInfo | null,
      parameter_range: ParameterRange | null,
      unsafe_connection = false,
    ): PairingResponseProduceResult {
      return producePairResponse(
        'produce_pair_response_message',
        channel_id,
        request,
        secret_key,
        communication_info,
        parameter_range,
        unsafe_connection,
      );
    },

    /** `produce` for a requester that speaks a protocol version before 1.0:
     * the handshake key is the ML-KEM shared secret XOR the ECDH shared
     * secret.
     *
     * @deprecated Pairs with peers before protocol version 1.0 through the
     * XOR combiner, which does not bind the ciphertexts; removed once those
     * versions are no longer supported. Use `produce`. */
    produce_legacy(
      channel_id: bigint,
      request: PairRequestMessage,
      secret_key: Uint8Array,
      communication_info: CommunicationInfo | null,
      parameter_range: ParameterRange | null,
      unsafe_connection = false,
    ): PairingResponseProduceResult {
      return producePairResponse(
        'produce_pair_response_message_legacy',
        channel_id,
        request,
        secret_key,
        communication_info,
        parameter_range,
        unsafe_connection,
      );
    },

    extract(
      envelope_bytes: Uint8Array,
      secret_key: Uint8Array,
    ): { response: PairResponseMessage } {
      const result = call('extract_pair_response', envelope_bytes, secret_key) as {
        response_proto_bytes: ArrayBuffer;
      };
      return {
        response: decodeMessage<PairResponseMessage>(
          MessageKind.PairResponse,
          result.response_proto_bytes,
        ),
      };
    },

    /** The handshake key binds the ML-KEM and ECDH ciphertexts; finish a
     * pairing with a contact creator that speaks a protocol version before
     * 1.0 with `process_legacy`. */
    process(
      contact_message: ContactMessage,
      response: PairResponseMessage,
      secret_key: Uint8Array,
      parameter_range: ParameterRange | null,
    ): PairingProcessResult {
      return processPairResponse(
        'process_pair_response_message',
        contact_message,
        response,
        secret_key,
        parameter_range,
      );
    },

    /** `process` for a contact creator that speaks a protocol version before
     * 1.0: the handshake key is the ML-KEM shared secret XOR the ECDH shared
     * secret.
     *
     * @deprecated Pairs with peers before protocol version 1.0 through the
     * XOR combiner, which does not bind the ciphertexts; removed once those
     * versions are no longer supported. Use `process`. */
    process_legacy(
      contact_message: ContactMessage,
      response: PairResponseMessage,
      secret_key: Uint8Array,
      parameter_range: ParameterRange | null,
    ): PairingProcessResult {
      return processPairResponse(
        'process_pair_response_message_legacy',
        contact_message,
        response,
        secret_key,
        parameter_range,
      );
    },

    produce_pre_pair(
      channel_id: bigint,
      request: PrePairRequestMessage,
      secret_key: Uint8Array,
    ): ProducePrePairResult {
      const envelope = call(
        'produce_pre_pair_response_message',
        channel_id,
        encodeMessage(MessageKind.PrePairRequest, request),
        secret_key,
      );
      return { envelope: bytes(envelope) };
    },

    extract_pre_pair(envelope_bytes: Uint8Array): PrePairResponseExtractResult {
      const result = call('extract_pre_pair_response', envelope_bytes) as {
        response_proto_bytes: ArrayBuffer;
      };
      return {
        response: decodeMessage<PrePairResponseMessage>(
          MessageKind.PrePairResponse,
          result.response_proto_bytes,
        ),
      };
    },

    process_pre_pair(
      contact_message: ContactMessage,
      response: PrePairResponseMessage,
    ): ProcessPrePairResult {
      const result = call(
        'process_pre_pair_response_message',
        encodeContact(contact_message),
        encodeMessage(MessageKind.PrePairResponse, response),
      ) as {
        mlkem_encapsulation_key: ArrayBuffer;
        ecies_public_key: ArrayBuffer;
        nonce: bigint;
        fingerprint_commitment: ArrayBuffer;
      };
      return {
        mlkem_encapsulation_key: bytes(result.mlkem_encapsulation_key),
        ecies_public_key: bytes(result.ecies_public_key),
        nonce: result.nonce,
        fingerprint_commitment: bytes(result.fingerprint_commitment),
      };
    },

    produce_pre_pair_no_keys(
      channel_id: bigint,
      request: PrePairRequestMessage,
    ): ProducePrePairNoKeysResult {
      const result = call(
        'produce_pre_pair_no_keys_response_message',
        channel_id,
        encodeMessage(MessageKind.PrePairRequest, request),
      ) as { envelope_wire_bytes: ArrayBuffer; secret_key_material: ArrayBuffer };
      return {
        envelope: bytes(result.envelope_wire_bytes),
        secret_key_material: bytes(result.secret_key_material),
      };
    },

    process_pre_pair_no_keys(
      contact_message: ContactMessage,
      response: PrePairResponseMessage,
    ): ProcessPrePairResult {
      const result = call(
        'process_pre_pair_no_keys_response_message',
        encodeContact(contact_message),
        encodeMessage(MessageKind.PrePairResponse, response),
      ) as {
        mlkem_encapsulation_key: ArrayBuffer;
        ecies_public_key: ArrayBuffer;
        nonce: bigint;
        fingerprint_commitment: ArrayBuffer;
      };
      return {
        mlkem_encapsulation_key: bytes(result.mlkem_encapsulation_key),
        ecies_public_key: bytes(result.ecies_public_key),
        nonce: result.nonce,
        fingerprint_commitment: bytes(result.fingerprint_commitment),
      };
    },
  },

  fingerprint(shared_key: Uint8Array): string {
    return call('pairing_fingerprint', shared_key) as string;
  },
};

const recovery = {
  request: {
    produce(
      channel_id: bigint,
      secret_id: bigint,
      version: number,
      shared_key: Uint8Array,
      epoch: number,
      reply_to?: TransportProtocol[],
    ): ProduceResult {
      const envelope = call(
        'produce_get_share_request_message',
        channel_id,
        secret_id,
        version,
        shared_key,
        epoch,
        replyTo(reply_to),
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { request: GetShareRequestMessage } {
      const result = call('extract_get_share_request', envelope_bytes, shared_key) as {
        request_proto_bytes: ArrayBuffer;
      };
      return {
        request: decodeMessage<GetShareRequestMessage>(
          MessageKind.GetShareRequest,
          result.request_proto_bytes,
        ),
      };
    },
  },

  response: {
    produce(
      channel_id: bigint,
      request: GetShareRequestMessage,
      stored_share_request: StoreShareRequestMessage,
      shared_key: Uint8Array,
      epoch: number,
    ): ProduceResult {
      const envelope = call(
        'produce_get_share_response_message',
        channel_id,
        encodeMessage(MessageKind.GetShareRequest, request),
        encodeMessage(MessageKind.StoreShareRequest, stored_share_request),
        shared_key,
        epoch,
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { response: GetShareResponseMessage } {
      const result = call('extract_get_share_response', envelope_bytes, shared_key) as {
        response_proto_bytes: ArrayBuffer;
      };
      return {
        response: decodeMessage<GetShareResponseMessage>(
          MessageKind.GetShareResponse,
          result.response_proto_bytes,
        ),
      };
    },

    recover(
      secret_id: bigint,
      version: number,
      responses: GetShareResponseMessage[],
    ): RecoverResult {
      const packed = encodeShareResponses(
        responses.map((response) => encodeMessage(MessageKind.GetShareResponse, response)),
      );
      const secret = call('recover_from_share_responses', packed, secret_id, version);
      return { secret_data: bytes(secret) };
    },
  },
};

const sharing = {
  request: {
    split(
      channels: WeightedChannel[],
      secret_id: bigint,
      version: number,
      secret_data: Uint8Array,
      threshold: number,
    ): SplitResult {
      const ids = channels.map(([channelId]) => BigInt(channelId));
      const weights = channels.map(([, weight]) => weight);
      const packed = call(
        'protect_secret',
        secret_id,
        secret_data,
        ids,
        weights,
        threshold,
        version,
      );
      const shares = new Map<bigint, CommittedDeRecShare>();
      for (const entry of decodeCommittedShareEntries(packed as ArrayBuffer)) {
        shares.set(
          entry.channelId,
          decodeMessage<CommittedDeRecShare>(MessageKind.CommittedDeRecShare, entry.shareProto),
        );
      }
      return { shares };
    },

    produce(
      channel_id: bigint,
      version: number,
      secret_id: bigint,
      committed_share: CommittedDeRecShare,
      keep_version: number,
      description: string,
      shared_key: Uint8Array,
      epoch: number,
      reply_to?: TransportProtocol[],
    ): ProduceResult {
      const envelope = call(
        'produce_store_share_request_message',
        channel_id,
        version,
        secret_id,
        encodeMessage(MessageKind.CommittedDeRecShare, committed_share),
        keep_version,
        utf8Encode(description),
        shared_key,
        epoch,
        replyTo(reply_to),
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { request: StoreShareRequestMessage } {
      const result = call('extract_store_share_request', envelope_bytes, shared_key) as {
        request_proto_bytes: ArrayBuffer;
      };
      return {
        request: decodeMessage<StoreShareRequestMessage>(
          MessageKind.StoreShareRequest,
          result.request_proto_bytes,
        ),
      };
    },
  },

  response: {
    produce(
      channel_id: bigint,
      request: StoreShareRequestMessage,
      shared_key: Uint8Array,
      epoch: number,
    ): SharingResponseProduceResult {
      const result = call(
        'produce_store_share_response_message',
        channel_id,
        encodeMessage(MessageKind.StoreShareRequest, request),
        shared_key,
        epoch,
      ) as {
        wire_bytes: ArrayBuffer;
        committed_share_bytes: ArrayBuffer;
        secret_id: bigint;
        version: number;
      };
      return {
        envelope: bytes(result.wire_bytes),
        committed_share: decodeMessage<CommittedDeRecShare>(
          MessageKind.CommittedDeRecShare,
          result.committed_share_bytes,
        ),
        secret_id: result.secret_id,
        version: result.version,
      };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { response: StoreShareResponseMessage } {
      const result = call('extract_store_share_response', envelope_bytes, shared_key) as {
        response_proto_bytes: ArrayBuffer;
      };
      return {
        response: decodeMessage<StoreShareResponseMessage>(
          MessageKind.StoreShareResponse,
          result.response_proto_bytes,
        ),
      };
    },

    process(version: number, response: StoreShareResponseMessage): void {
      call(
        'process_store_share_response_message',
        version,
        encodeMessage(MessageKind.StoreShareResponse, response),
      );
    },
  },
};

const unpairing = {
  request: {
    produce(
      channel_id: bigint,
      memo: string,
      shared_key: Uint8Array,
      epoch: number,
      reply_to: TransportProtocol[] | undefined,
      unpair_channel_id: bigint,
    ): ProduceResult {
      const envelope = call(
        'produce_unpair_request_message',
        channel_id,
        utf8Encode(memo),
        shared_key,
        epoch,
        replyTo(reply_to),
        unpair_channel_id,
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { request: UnpairRequestMessage } {
      const result = call('extract_unpair_request', envelope_bytes, shared_key) as {
        request_proto_bytes: ArrayBuffer;
      };
      return {
        request: decodeMessage<UnpairRequestMessage>(
          MessageKind.UnpairRequest,
          result.request_proto_bytes,
        ),
      };
    },
  },

  response: {
    produce(
      channel_id: bigint,
      shared_key: Uint8Array,
      epoch: number,
      unpair_channel_id: bigint,
    ): ProduceResult {
      const envelope = call(
        'produce_unpair_response_message',
        channel_id,
        shared_key,
        epoch,
        unpair_channel_id,
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { response: UnpairResponseMessage } {
      const result = call('extract_unpair_response', envelope_bytes, shared_key) as {
        response_proto_bytes: ArrayBuffer;
      };
      return {
        response: decodeMessage<UnpairResponseMessage>(
          MessageKind.UnpairResponse,
          result.response_proto_bytes,
        ),
      };
    },

    /**
     * `acknowledged` is `true` for every value this can return. The library's
     * `unpairing::response::process` yields `ProcessResult { acknowledged:
     * true }` on success and an error on a non-Ok peer status, and the C ABI
     * carries only the error — so a refusal arrives as a thrown `DeRecError`,
     * never as `acknowledged: false`. The field exists because
     * `@derec-alliance/nodejs` surfaces it, where serde serializes the same
     * constant.
     */
    process(response: UnpairResponseMessage): UnpairingProcessResult {
      call('process_unpair_response_message', encodeMessage(MessageKind.UnpairResponse, response));
      return { acknowledged: true };
    },
  },
};

const verification = {
  request: {
    produce(
      channel_id: bigint,
      secret_id: bigint,
      version: number,
      shared_key: Uint8Array,
      epoch: number,
      reply_to?: TransportProtocol[],
    ): ProduceResult {
      const envelope = call(
        'produce_verify_share_request_message',
        channel_id,
        secret_id,
        version,
        shared_key,
        epoch,
        replyTo(reply_to),
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { request: VerifyShareRequestMessage } {
      const result = call('extract_verify_share_request', envelope_bytes, shared_key) as {
        request_proto_bytes: ArrayBuffer;
      };
      return {
        request: decodeMessage<VerifyShareRequestMessage>(
          MessageKind.VerifyShareRequest,
          result.request_proto_bytes,
        ),
      };
    },
  },

  response: {
    produce(
      channel_id: bigint,
      request: VerifyShareRequestMessage,
      shared_key: Uint8Array,
      epoch: number,
      share_content: Uint8Array,
    ): ProduceResult {
      const envelope = call(
        'produce_verify_share_response_message',
        channel_id,
        encodeMessage(MessageKind.VerifyShareRequest, request),
        shared_key,
        epoch,
        share_content,
      );
      return { envelope: bytes(envelope) };
    },

    extract(
      envelope_bytes: Uint8Array,
      shared_key: Uint8Array,
    ): { response: VerifyShareResponseMessage } {
      const result = call('extract_verify_share_response', envelope_bytes, shared_key) as {
        response_proto_bytes: ArrayBuffer;
      };
      return {
        response: decodeMessage<VerifyShareResponseMessage>(
          MessageKind.VerifyShareResponse,
          result.response_proto_bytes,
        ),
      };
    },

    /** `request` must be the request the owner previously produced for this
     *  challenge. Responses whose `(nonce, secret_id, version)` triple does
     *  not match are rejected — that is the anti-replay gate. */
    process(
      request: VerifyShareRequestMessage,
      response: VerifyShareResponseMessage,
      share_content: Uint8Array,
    ): boolean {
      return call(
        'process_verify_share_response_message',
        encodeMessage(MessageKind.VerifyShareRequest, request),
        encodeMessage(MessageKind.VerifyShareResponse, response),
        share_content,
      ) as boolean;
    },
  },
};

/**
 * Every channel-encrypted `produce` takes `epoch` right after `shared_key`:
 * the epoch of `shared_key` in the channel's key chain, stamped into the
 * envelope's `sequence` so the receiver can pick the key. It is 0 for a
 * freshly paired channel. `extract` takes the key alone; read the epoch with
 * `envelope.read_sequence` and derive the key with `channel_key.derive`.
 */
export const primitives = {
  discovery,
  pairing,
  recovery,
  sharing,
  unpairing,
  verification,
};

/**
 * Envelope-level helpers that operate on raw `DeRecMessage` bytes without
 * touching the encrypted inner payload.
 */
export const envelope = {
  apply_trace_id(envelope_bytes: Uint8Array, trace_id: bigint): Uint8Array {
    return bytes(call('apply_trace_id_to_envelope', envelope_bytes, trace_id));
  },
  read_trace_id(envelope_bytes: Uint8Array): bigint {
    return call('read_trace_id_from_envelope', envelope_bytes) as bigint;
  },
  /**
   * Read the encrypted `message` field off an envelope, without the channel
   * key: the part of an envelope an application can key duplicate detection
   * on.
   *
   * It cannot be changed without failing decryption, and every message is
   * sealed under a fresh random nonce, so it is the same for every copy of
   * one message and different for every other message, even one with the
   * same body. The cleartext fields around it (`sequence`, `traceId`) are
   * not authenticated, and protobuf accepts more than one encoding of the
   * same envelope, so a copy can arrive as different bytes: a hash of the
   * raw envelope does not identify a message. How to key on these bytes (as
   * they are, or hashed) and for how long is the application's choice.
   *
   * The plaintext `PrePair` leg of `HashedKeys` pairing is the exception: its
   * `message` field is not encrypted, so a copy re-encoded inside it reads
   * differently. That leg is not authenticated at all; the contact's nonce
   * is what binds it.
   *
   * Throws when the bytes are not an envelope.
   */
  encrypted_payload(envelope_bytes: Uint8Array): Uint8Array {
    return bytes(call('encrypted_payload_from_envelope', envelope_bytes));
  },

  /**
   * Read `sequence` off an inbound envelope: the epoch of the channel key
   * that encrypted it. Pick or derive the key at that epoch before `extract`.
   */
  read_sequence(envelope_bytes: Uint8Array): number {
    return call('read_sequence_from_envelope', envelope_bytes) as number;
  },
};

/**
 * The channel key chain. A channel key moves forward one epoch at a time:
 * K(e+1) = HMAC-SHA256(K(e), "derec channel key v1" || be32(e+1)).
 */
export const channel_key = {
  /**
   * The 32-byte channel key at `to_epoch`, derived forward from `key`, the
   * key at `epoch`. Throws `invalid_input` when `to_epoch` is below `epoch`
   * or more than 512 epochs above it.
   */
  derive(key: Uint8Array, epoch: number, to_epoch: number): Uint8Array {
    return bytes(call('derive_channel_key', key, epoch, to_epoch));
  },
};
