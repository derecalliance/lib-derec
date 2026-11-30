import { getNative } from '../src/native';
import {
  compareProtocolVersions,
  deprecatedBelowProtocolVersion,
  generate_replica_id,
  minSupportedProtocolVersion,
  parseProtocolVersion,
  protocol_version,
  reservedKeys,
} from '../src';

describe('native host object', () => {
  afterEach(() => {
    // @ts-expect-error test-only global
    delete globalThis.__DeRec;
  });

  it('throws a clear error when the host object is absent', () => {
    expect(() => getNative()).toThrow(
      /DeRec native module is not installed/,
    );
  });

  it('returns the host object once installed', () => {
    // @ts-expect-error test-only global
    globalThis.__DeRec = { version: () => ({ major: 0, minor: 0 }) };
    expect(getNative().version()).toEqual({ major: 0, minor: 0 });
  });

  // The host reports the core's protocol version as two numbers; the package
  // entry hands them through unchanged, with no parsing or formatting here.
  it('protocol_version forwards the host major/minor', () => {
    // @ts-expect-error test-only global
    globalThis.__DeRec = { version: () => ({ major: 3, minor: 7 }) };
    expect(protocol_version()).toEqual({ major: 3, minor: 7 });
  });

  it('generate_replica_id forwards the host bigint', () => {
    // @ts-expect-error test-only global
    globalThis.__DeRec = { generate_replica_id: () => 0x1234_5678_9abc_def0n };
    expect(generate_replica_id()).toBe(0x1234_5678_9abc_def0n);
  });

  it('forwards the version helpers to the host without interpreting them', () => {
    const calls: unknown[][] = [];
    const reserved = {
      min_protocol_version: 'a',
      protocol_version: 'b',
      deprecated_below: 'c',
      key_rotation: 'd',
      replica_id: 'e',
    };
    // @ts-expect-error test-only global
    globalThis.__DeRec = {
      min_supported_protocol_version: () => ({ major: 0, minor: 0 }),
      deprecated_below_protocol_version: () => ({ major: 0, minor: 0 }),
      parse_protocol_version: (text: string) => {
        calls.push([text]);
        return { major: 9, minor: 8 };
      },
      compare_protocol_versions: (...args: number[]) => {
        calls.push(args);
        return -1;
      },
      reserved_keys: () => reserved,
    };
    expect(minSupportedProtocolVersion()).toEqual({ major: 0, minor: 0 });
    expect(deprecatedBelowProtocolVersion()).toEqual({ major: 0, minor: 0 });
    expect(parseProtocolVersion('anything')).toEqual({ major: 9, minor: 8 });
    expect(compareProtocolVersions({ major: 1, minor: 2 }, { major: 3, minor: 4 })).toBe(-1);
    expect(calls).toEqual([['anything'], [1, 2, 3, 4]]);
    expect(reservedKeys()).toBe(reserved);
  });
});
