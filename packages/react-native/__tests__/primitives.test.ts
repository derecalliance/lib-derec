import { primitives, envelope, channel_key } from '../src/primitives';
import { MessageKind } from '../src/messages';

interface HostCall {
  name: string;
  args: unknown[];
}

let calls: HostCall[] = [];

/**
 * Replies for the host functions that return a structured object rather than
 * a buffer. Keyed by host-function name; anything absent returns an empty
 * `ArrayBuffer`, which is what the buffer-returning entry points hand back.
 */
let replies: Record<string, unknown> = {};

/** JSON a `decode_message_json` call should hand back, per invocation order. */
let decodedMessages: unknown[] = [];

function utf8(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    out[i] = text.charCodeAt(i);
  }
  return out;
}

beforeEach(() => {
  calls = [];
  replies = {};
  decodedMessages = [];
  // @ts-expect-error test-only global
  globalThis.__DeRec = new Proxy(
    {},
    {
      get:
        (_target, name: string) =>
        (...args: unknown[]) => {
          calls.push({ name, args });
          if (name === 'decode_message_json') {
            const next = decodedMessages.shift() ?? {};
            return utf8(JSON.stringify(next)).buffer;
          }
          if (name === 'encode_message_json' || name === 'encode_contact_message') {
            return new Uint8Array([0xaa]).buffer;
          }
          if (name in replies) {
            return replies[name];
          }
          return new Uint8Array(0).buffer;
        },
    },
  );
});

afterEach(() => {
  // @ts-expect-error test-only global
  delete globalThis.__DeRec;
});

const find = (name: string): HostCall =>
  calls.find((c) => c.name === name) ?? (() => { throw new Error(`no call to ${name}`); })();

describe('namespace parity with @derec-alliance/nodejs', () => {
  it('exposes the same top-level groups', () => {
    expect(Object.keys(primitives).sort()).toEqual(
      ['discovery', 'pairing', 'recovery', 'sharing', 'unpairing', 'verification'].sort(),
    );
  });

  it('exposes the same pairing.request keys', () => {
    expect(Object.keys(primitives.pairing.request).sort()).toEqual(
      [
        'create_contact',
        'encode_contact',
        'decode_contact',
        'produce',
        'extract',
        'produce_pre_pair',
        'extract_pre_pair',
      ].sort(),
    );
  });
});

describe('message marshalling', () => {
  // The bug this guards against: an `extract` that returned the raw
  // `{ channel_id, request_proto_bytes }` the C ABI produces, instead of the
  // decoded message the nodejs SDK returns. Routing-only assertions could not
  // see the difference.
  it('decodes an extracted request rather than returning wire bytes', () => {
    replies.extract_pair_request = { request_proto_bytes: new Uint8Array([1, 2]).buffer };
    decodedMessages = [
      { sender_kind: 0, nonce: '42', mlkem_ciphertext: [7], ecies_public_key: [8] },
    ];

    const { request } = primitives.pairing.request.extract(
      new Uint8Array([9]),
      new Uint8Array(32),
      null,
    );

    expect(find('decode_message_json').args[0]).toBe(MessageKind.PairRequest);
    expect(request.nonce).toBe(42n);
    expect(request.mlkem_ciphertext).toBeInstanceOf(Uint8Array);
    expect(Array.from(request.mlkem_ciphertext)).toEqual([7]);
    // `request_proto_bytes` is an implementation detail of the C ABI and must
    // not leak into the typed surface.
    expect((request as unknown as Record<string, unknown>).request_proto_bytes).toBeUndefined();
  });

  // Parameter-range compatibility is decided in the core; the binding only
  // forwards the caller's range, and an absent one as an empty buffer.
  it('forwards the local parameter range to extract and process', () => {
    const range = {
      min_share_size: 1n,
      max_share_size: 2n,
      min_time_between_verifications: 0n,
      max_time_between_verifications: 0n,
      min_time_between_share_updates: 0n,
      max_time_between_share_updates: 0n,
      min_unresponsive_deletion_timeout: 0n,
      max_unresponsive_deletion_timeout: 0n,
      min_unresponsive_deactivation_timeout: 0n,
      max_unresponsive_deactivation_timeout: 0n,
    };
    replies.extract_pair_request = { request_proto_bytes: new Uint8Array().buffer };
    replies.process_pair_response_message = {
      shared_key: new Uint8Array(32).buffer,
      channel_id: 1n,
    };

    primitives.pairing.request.extract(new Uint8Array([9]), new Uint8Array(32), range);
    const extract = find('extract_pair_request');
    expect(extract.args).toHaveLength(3);
    expect(Array.from(extract.args[2] as Uint8Array)).toEqual([0xaa]);
    expect(
      calls.some(
        (c) => c.name === 'encode_message_json' && c.args[0] === MessageKind.ParameterRange,
      ),
    ).toBe(true);

    primitives.pairing.response.process(
      { channel_id: 1n, nonce: 2n, contact_mode: 0, supported_transports: [] } as never,
      { nonce: 2n } as never,
      new Uint8Array(32),
      null,
    );
    const process = find('process_pair_response_message');
    expect(process.args).toHaveLength(4);
    expect((process.args[3] as Uint8Array).length).toBe(0);
  });

  it('routes the legacy pairing-response twins to their own host functions', () => {
    const produceReply = {
      response_wire_bytes: new Uint8Array([1]).buffer,
      peer_transports: new Uint8Array(0).buffer,
      shared_key: new Uint8Array(32).buffer,
      channel_id: 5n,
    };
    const processReply = { shared_key: new Uint8Array(32).buffer, channel_id: 5n };
    replies.produce_pair_response_message = produceReply;
    replies.produce_pair_response_message_legacy = produceReply;
    replies.process_pair_response_message = processReply;
    replies.process_pair_response_message_legacy = processReply;
    const request = { sender_kind: 0, nonce: 2n } as never;
    const contact = {
      channel_id: 1n,
      nonce: 2n,
      contact_mode: 0,
      supported_transports: [],
    } as never;

    const produced = primitives.pairing.response.produce_legacy(
      1n, request, new Uint8Array(32), null, null, true,
    );
    const processed = primitives.pairing.response.process_legacy(
      contact, { nonce: 2n } as never, new Uint8Array(32), null,
    );
    primitives.pairing.response.produce(1n, request, new Uint8Array(32), null, null, true);
    primitives.pairing.response.process(contact, { nonce: 2n } as never, new Uint8Array(32), null);

    const legacyProduce = find('produce_pair_response_message_legacy').args;
    const produce = find('produce_pair_response_message').args;
    expect(legacyProduce).toHaveLength(6);
    expect(legacyProduce[0]).toBe(1n);
    expect(legacyProduce[5]).toBe(true);
    expect(legacyProduce).toEqual(produce);
    expect(find('process_pair_response_message_legacy').args).toEqual(
      find('process_pair_response_message').args,
    );
    expect(produced.channel_id).toBe(5n);
    expect(Array.from(produced.envelope)).toEqual([1]);
    expect(processed.channel_id).toBe(5n);
  });

  it('selects the right message kind for each extract', () => {
    replies.extract_verify_share_response = { response_proto_bytes: new Uint8Array().buffer };
    decodedMessages = [{ secret_id: '1', version: 1, nonce: '2', hash: [] }];
    primitives.verification.response.extract(new Uint8Array(), new Uint8Array(32));
    expect(find('decode_message_json').args[0]).toBe(MessageKind.VerifyShareResponse);
  });

  it('encodes an outbound message before handing it to the host', () => {
    primitives.sharing.response.process(3, {
      version: 3,
      secret_id: 5n,
      timestamp: undefined,
    } as never);
    expect(find('encode_message_json').args[0]).toBe(MessageKind.StoreShareResponse);
    expect(find('process_store_share_response_message').args[0]).toBe(3);
  });

  it('sends an empty buffer for an absent reply_to', () => {
    primitives.discovery.request.produce(1n, new Uint8Array(32), 0);
    const replyTo = find('produce_get_secret_ids_versions_request_message')
      .args[3] as Uint8Array;
    expect(replyTo).toBeInstanceOf(Uint8Array);
    expect(replyTo.length).toBe(0);
    // No encode call for an absent optional — the C ABI reads zero length as
    // "no override", so nothing is synthesized here.
    expect(calls.some((c) => c.name === 'encode_message_json')).toBe(false);
  });

  it('encodes a present reply_to as a framed TransportProtocol list', () => {
    primitives.discovery.request.produce(1n, new Uint8Array(32), 0, [
      { uri: 'https://x.example', protocol: 0 },
      { uri: 'grpcs://x.example:443', protocol: 1 },
    ]);
    const encoded = calls.filter((c) => c.name === 'encode_message_json');
    // One encode per entry: the list is framed, not a single message.
    expect(encoded).toHaveLength(2);
    expect(encoded[0]!.args[0]).toBe(MessageKind.TransportProtocol);
    expect(encoded[1]!.args[0]).toBe(MessageKind.TransportProtocol);
  });
});

describe('contact codec', () => {
  // The contact keeps its own entry points because they also enforce the
  // mode/field invariant; going through the generic codec would skip that.
  it('routes to the dedicated contact entry points', () => {
    primitives.pairing.request.encode_contact({
      channel_id: 1n,
      contact_mode: 0,
      nonce: 2n,
    } as never);
    expect(find('encode_contact_message')).toBeDefined();
    expect(calls.some((c) => c.name === 'encode_message_json')).toBe(false);
  });
});

describe('create_contact nonce', () => {
  // The C entry point carries `Option<u64>` as a presence flag plus a value.
  // A NoKeys contact is useless without the caller's nonce, so it has to
  // reach the host rather than be replaced by a library-generated one.
  beforeEach(() => {
    replies.create_contact_message = {
      contact_wire_bytes: new ArrayBuffer(0),
      secret_key_material: new ArrayBuffer(0),
    };
    replies.decode_contact_message = utf8(
      JSON.stringify({ channel_id: '3', contact_mode: 2, nonce: '424242' }),
    ).buffer;
  });

  it('forwards an explicit nonce with the presence flag set', () => {
    primitives.pairing.request.create_contact(3n, 2, [], 424242n);
    const { args } = find('create_contact_message');
    expect(args[3]).toBe(1);
    expect(args[4]).toBe(424242n);
  });

  it('clears the presence flag when no nonce is given', () => {
    primitives.pairing.request.create_contact(3n, 2, []);
    const { args } = find('create_contact_message');
    expect(args[3]).toBe(0);
  });

  it('clears the presence flag for a null nonce', () => {
    primitives.pairing.request.create_contact(3n, 2, [], null);
    const { args } = find('create_contact_message');
    expect(args[3]).toBe(0);
  });
});

describe('NoKeys pre-pair and fingerprint', () => {
  it('exposes the same pairing and pairing.response keys', () => {
    expect(Object.keys(primitives.pairing).sort()).toEqual(
      ['fingerprint', 'request', 'response'].sort(),
    );
    expect(Object.keys(primitives.pairing.response).sort()).toEqual(
      [
        'produce',
        'produce_legacy',
        'extract',
        'process',
        'process_legacy',
        'produce_pre_pair',
        'extract_pre_pair',
        'process_pre_pair',
        'produce_pre_pair_no_keys',
        'process_pre_pair_no_keys',
      ].sort(),
    );
  });

  it('forwards produce_pre_pair_no_keys and surfaces both buffers', () => {
    replies.produce_pre_pair_no_keys_response_message = {
      envelope_wire_bytes: new Uint8Array([1, 2]).buffer,
      secret_key_material: new Uint8Array([3, 4, 5]).buffer,
    };
    const result = primitives.pairing.response.produce_pre_pair_no_keys(7n, {
      nonce: 9n,
    } as never);
    const { args } = find('produce_pre_pair_no_keys_response_message');
    expect(args).toHaveLength(2);
    expect(args[0]).toBe(7n);
    expect(find('encode_message_json').args[0]).toBe(MessageKind.PrePairRequest);
    expect(Array.from(result.envelope)).toEqual([1, 2]);
    expect(Array.from(result.secret_key_material)).toEqual([3, 4, 5]);
  });

  it('forwards process_pre_pair_no_keys through the contact codec', () => {
    replies.process_pre_pair_no_keys_response_message = {
      mlkem_encapsulation_key: new Uint8Array([1]).buffer,
      ecies_public_key: new Uint8Array([2]).buffer,
      nonce: 424242n,
      fingerprint_commitment: new Uint8Array([9]).buffer,
    };
    const result = primitives.pairing.response.process_pre_pair_no_keys(
      { channel_id: 3n, contact_mode: 2, nonce: 424242n } as never,
      { nonce: 424242n } as never,
    );
    expect(find('encode_contact_message')).toBeDefined();
    expect(find('encode_message_json').args[0]).toBe(MessageKind.PrePairResponse);
    expect(find('process_pre_pair_no_keys_response_message').args).toHaveLength(2);
    expect(Array.from(result.mlkem_encapsulation_key)).toEqual([1]);
    expect(Array.from(result.ecies_public_key)).toEqual([2]);
    expect(result.nonce).toBe(424242n);
    expect(Array.from(result.fingerprint_commitment)).toEqual([9]);
  });

  it('forwards the shared key to pairing_fingerprint and returns its string', () => {
    replies.pairing_fingerprint = 'ABCD-EFGH';
    const key = new Uint8Array(32).fill(1);
    expect(primitives.pairing.fingerprint(key)).toBe('ABCD-EFGH');
    expect(find('pairing_fingerprint').args).toEqual([key]);
  });
});

describe('sharing.request.split', () => {
  // decodeCommittedShareEntries reads a leading u32 count; a four zero-byte
  // reply is an empty, well-formed committed-share map.
  beforeEach(() => {
    replies.protect_secret = new Uint8Array([0, 0, 0, 0]).buffer;
  });

  it('marshals weighted channels into aligned id and weight arrays', () => {
    primitives.sharing.request.split(
      [
        [1n, 2],
        [2n, 3],
      ],
      5n,
      1,
      new Uint8Array([9]),
      2,
    );
    const { args } = find('protect_secret');
    expect(args).toHaveLength(6);
    expect(args[0]).toBe(5n);
    expect(args[2]).toEqual([1n, 2n]);
    expect(args[3]).toEqual([2, 3]);
    expect(args[4]).toBe(2);
    expect(args[5]).toBe(1);
  });

  it('marshals a single unweighted channel', () => {
    primitives.sharing.request.split([[1n, 1]], 5n, 1, new Uint8Array([9]), 1);
    const { args } = find('protect_secret');
    expect(args[2]).toEqual([1n]);
    expect(args[3]).toEqual([1]);
  });

  it('marshals string channel ids to the same payload as bigint ids', () => {
    primitives.sharing.request.split(
      [
        ['1', 2],
        ['2', 3],
      ],
      5n,
      1,
      new Uint8Array([9]),
      2,
    );
    const { args } = find('protect_secret');
    expect(args[2]).toEqual([1n, 2n]);
    expect(args[3]).toEqual([2, 3]);
  });
});

describe('unpair channel', () => {
  // The C ABI takes the channel to unpair as the last argument of both
  // producers; it is the envelope channel for an ordinary unpair and another
  // channel linked to it for a linked unpair.
  it('forwards the envelope channel as the unpair channel for an ordinary unpair', () => {
    const key = new Uint8Array(32);
    primitives.unpairing.request.produce(5n, 'bye', key, 0, undefined, 5n);
    primitives.unpairing.response.produce(5n, key, 0, 5n);

    const request = find('produce_unpair_request_message').args;
    expect(request).toHaveLength(6);
    expect(request[0]).toBe(5n);
    expect(request[5]).toBe(5n);
    const response = find('produce_unpair_response_message').args;
    expect(response).toHaveLength(4);
    expect(response[0]).toBe(5n);
    expect(response[3]).toBe(5n);
  });

  it('forwards a linked channel distinct from the envelope channel', () => {
    const key = new Uint8Array(32);
    primitives.unpairing.request.produce(5n, 'bye', key, 0, undefined, 9n);
    primitives.unpairing.response.produce(5n, key, 0, 9n);

    const request = find('produce_unpair_request_message').args;
    expect(request[0]).toBe(5n);
    expect(request[5]).toBe(9n);
    const response = find('produce_unpair_response_message').args;
    expect(response[0]).toBe(5n);
    expect(response[3]).toBe(9n);
  });

  it('surfaces the named channel on the extracted request and response', () => {
    replies.extract_unpair_request = {
      channel_id: 5n,
      memo: 'bye',
      request_proto_bytes: new Uint8Array().buffer,
    };
    replies.extract_unpair_response = {
      channel_id: 5n,
      response_proto_bytes: new Uint8Array().buffer,
    };
    decodedMessages = [{ memo: 'bye', channel_id: '9' }, { channel_id: '9' }];

    const { request } = primitives.unpairing.request.extract(
      new Uint8Array([1]),
      new Uint8Array(32),
    );
    const { response } = primitives.unpairing.response.extract(
      new Uint8Array([1]),
      new Uint8Array(32),
    );

    expect(request.channel_id).toBe(9n);
    expect(response.channel_id).toBe(9n);
  });
});

describe('channel key epoch', () => {
  // The C ABI takes the epoch right after the shared key; a wrapper that
  // dropped or reordered it would stamp the wrong `sequence` on the envelope.
  it('forwards the epoch right after the shared key on every producer', () => {
    const key = new Uint8Array(32);
    const req = {} as never;
    primitives.discovery.request.produce(1n, key, 7);
    primitives.discovery.response.produce(1n, [], key, 7);
    primitives.recovery.request.produce(1n, 2n, 3, key, 7);
    primitives.recovery.response.produce(1n, req, req, key, 7);
    primitives.sharing.request.produce(1n, 3, 2n, req, 0, '', key, 7);
    replies.produce_store_share_response_message = {
      wire_bytes: new Uint8Array().buffer,
      committed_share_bytes: new Uint8Array().buffer,
      secret_id: 2n,
      version: 3,
    };
    primitives.sharing.response.produce(1n, req, key, 7);
    primitives.unpairing.request.produce(1n, 'bye', key, 7, undefined, 1n);
    primitives.unpairing.response.produce(1n, key, 7, 1n);
    primitives.verification.request.produce(1n, 2n, 3, key, 7);
    primitives.verification.response.produce(1n, req, key, 7, new Uint8Array([1]));

    const expectEpochAfterKey = (name: string, keyIndex: number) => {
      const { args } = find(name);
      expect(args[keyIndex]).toBe(key);
      expect(args[keyIndex + 1]).toBe(7);
    };
    expectEpochAfterKey('produce_get_secret_ids_versions_request_message', 1);
    expectEpochAfterKey('produce_get_secret_ids_versions_response_message', 2);
    expectEpochAfterKey('produce_get_share_request_message', 3);
    expectEpochAfterKey('produce_get_share_response_message', 3);
    expectEpochAfterKey('produce_store_share_request_message', 6);
    expectEpochAfterKey('produce_store_share_response_message', 2);
    expectEpochAfterKey('produce_unpair_request_message', 2);
    expectEpochAfterKey('produce_unpair_response_message', 1);
    expectEpochAfterKey('produce_verify_share_request_message', 3);
    expectEpochAfterKey('produce_verify_share_response_message', 2);
  });

  it('routes read_sequence and derive to their host functions', () => {
    replies.read_sequence_from_envelope = 3;
    expect(envelope.read_sequence(new Uint8Array([1]))).toBe(3);

    const key = new Uint8Array(32);
    channel_key.derive(key, 0, 3);
    expect(find('derive_channel_key').args).toEqual([key, 0, 3]);
  });
});
