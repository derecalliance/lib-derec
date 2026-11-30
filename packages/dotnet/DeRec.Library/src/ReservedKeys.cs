// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System.Runtime.InteropServices;
using System.Text.Json;
using DeRec.Library.Native;

namespace DeRec.Library;

/// <summary>
/// The communication-info keys the library reserves for itself. An
/// application's own entries must not use them: the library writes them into
/// the stored channel info of every peer, and drops any an application tries
/// to set. The names come from the library.
/// </summary>
public static class ReservedKeys
{
    private static readonly Lazy<IReadOnlyDictionary<string, string>> Names = new(Load);

    /// <summary>The lowest protocol version a peer accepts.</summary>
    public static string MinProtocolVersion => Names.Value["min_protocol_version"];

    /// <summary>The protocol version a peer speaks.</summary>
    public static string ProtocolVersion => Names.Value["protocol_version"];

    /// <summary>The version below which a peer deprecates its counterparts.</summary>
    public static string DeprecatedBelow => Names.Value["deprecated_below"];

    /// <summary>A peer's key-rotation stance: <c>unsupported</c>, <c>disabled</c> or <c>enabled</c>.</summary>
    public static string KeyRotation => Names.Value["key_rotation"];

    /// <summary>The replica id a peer carries.</summary>
    public static string ReplicaId => Names.Value["replica_id"];

    private static IReadOnlyDictionary<string, string> Load()
    {
        IntPtr ptr = Native.ReservedKeys.derec_reserved_keys();
        try
        {
            string json = Marshal.PtrToStringUTF8(ptr)
                ?? throw new InvalidOperationException("derec_reserved_keys returned null.");
            return JsonSerializer.Deserialize<Dictionary<string, string>>(json)
                ?? throw new InvalidOperationException("derec_reserved_keys returned no keys.");
        }
        finally
        {
            if (ptr != IntPtr.Zero)
                Native.Utils.derec_free_string(ptr);
        }
    }
}
