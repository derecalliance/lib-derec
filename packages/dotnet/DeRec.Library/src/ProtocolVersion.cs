// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System.Text;

using DeRec.Library.Native;

namespace DeRec.Library;

/// <summary>
/// A DeRec protocol version, <c>major.minor</c>. Parsing and ordering are the
/// library's: <see cref="Parse"/> and <see cref="CompareTo"/> call it.
/// </summary>
public readonly struct ProtocolVersion : IComparable<ProtocolVersion>
{
    public uint Major { get; }
    public uint Minor { get; }

    public ProtocolVersion(uint major, uint minor)
    {
        Major = major;
        Minor = minor;
    }

    public static ProtocolVersion Current()
    {
        DeRecProtocolVersion native = Native.ProtocolVersion.derec_protocol_version();
        return new ProtocolVersion(native.Major, native.Minor);
    }

    /// <summary>The oldest protocol version this library can still talk to.</summary>
    public static ProtocolVersion MinSupported()
    {
        DeRecProtocolVersion native = Native.ProtocolVersion.derec_protocol_min_supported_version();
        return new ProtocolVersion(native.Major, native.Minor);
    }

    /// <summary>
    /// The version below which peers are deprecated: a peer older than this
    /// still works but is expected to upgrade.
    /// </summary>
    public static ProtocolVersion DeprecatedBelow()
    {
        DeRecProtocolVersion native = Native.ProtocolVersion.derec_protocol_deprecated_below();
        return new ProtocolVersion(native.Major, native.Minor);
    }

    /// <summary>
    /// Parses <c>"major.minor"</c>, the form the wire and the stored
    /// <see cref="ReservedKeys.ProtocolVersion"/> entry use.
    /// </summary>
    /// <exception cref="DeRecException">The text is not a version.</exception>
    public static ProtocolVersion Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        var result = Native.ProtocolVersion.derec_protocol_version_parse(bytes, (UIntPtr)bytes.Length);
        DeRec.Library.Utils.ThrowIfError(result.Error);
        return new ProtocolVersion(result.Version.Major, result.Version.Minor);
    }

    /// <summary>Orders two versions: negative when older, zero when equal, positive when newer.</summary>
    public int CompareTo(ProtocolVersion other) =>
        Native.ProtocolVersion.derec_protocol_version_compare(Major, Minor, other.Major, other.Minor);

    public override string ToString() => $"{Major}.{Minor}";
}
