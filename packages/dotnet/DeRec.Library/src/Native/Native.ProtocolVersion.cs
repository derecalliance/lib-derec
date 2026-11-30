// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

using System.Runtime.InteropServices;

namespace DeRec.Library.Native;

[StructLayout(LayoutKind.Sequential)]
internal struct DeRecProtocolVersion
{
    public uint Major;
    public uint Minor;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DeRecProtocolVersionResult
{
    public DeRecError Error;
    public DeRecProtocolVersion Version;
}

internal static class ProtocolVersion
{
    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern DeRecProtocolVersion derec_protocol_version();

    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern DeRecProtocolVersion derec_protocol_min_supported_version();

    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern DeRecProtocolVersion derec_protocol_deprecated_below();

    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern DeRecProtocolVersionResult derec_protocol_version_parse(
        byte[] text, UIntPtr textLen);

    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern int derec_protocol_version_compare(
        uint aMajor, uint aMinor, uint bMajor, uint bMinor);

    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern DeRecProtocolVersionResult derec_protocol_effective_min_protocol_version(IntPtr handle);
}

internal static class ReservedKeys
{
    [DllImport("derec_library", CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr derec_reserved_keys();
}
