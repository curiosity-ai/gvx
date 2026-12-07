// Package-level functions of pkg/tcpip/tcpip.go, gathered in the static class
// named after the package (CLAUDE.md section 1.2). Each forwards to the type
// that owns the logic. `using static Gvx.Tcpip.Tcpip;` gives Go-like names.

using System.Threading;
using Gvx.Errors;

namespace Gvx.Tcpip;

public static partial class Tcpip
{
    /// <summary>tcpip.AddrFrom4.</summary>
    public static Address AddrFrom4(ReadOnlySpan<byte> addr) => Address.AddrFrom4Slice(addr);

    /// <summary>tcpip.AddrFrom4Slice: throws (Go panics) if len(addr) != 4.</summary>
    public static Address AddrFrom4Slice(ReadOnlySpan<byte> addr) => Address.AddrFrom4Slice(addr);

    /// <summary>tcpip.AddrFrom16.</summary>
    public static Address AddrFrom16(ReadOnlySpan<byte> addr) => Address.AddrFrom16Slice(addr);

    /// <summary>tcpip.AddrFrom16Slice: throws (Go panics) if len(addr) != 16.</summary>
    public static Address AddrFrom16Slice(ReadOnlySpan<byte> addr) => Address.AddrFrom16Slice(addr);

    /// <summary>tcpip.AddrFromSlice: the zero Address unless len(addr) is 4 or 16.</summary>
    public static Address AddrFromSlice(ReadOnlySpan<byte> addr) => Address.AddrFromSlice(addr);

    /// <summary>tcpip.FullPrefix.</summary>
    public static AddressWithPrefix FullPrefix(Address a) => Address.FullPrefix(a);

    /// <summary>tcpip.PrefixFrom.</summary>
    public static AddressWithPrefix PrefixFrom(Address a, int prefixLen) => Address.PrefixFrom(a, prefixLen);

    /// <summary>tcpip.MaskFrom (the argument is the bytes of the Go string).</summary>
    public static AddressMask MaskFrom(ReadOnlySpan<byte> str) => AddressMask.MaskFrom(str);

    /// <summary>tcpip.MaskFromBytes.</summary>
    public static AddressMask MaskFromBytes(ReadOnlySpan<byte> bs) => AddressMask.MaskFromBytes(bs);

    /// <summary>tcpip.NewSubnet.</summary>
    public static GoError? NewSubnet(Address a, AddressMask m, out Subnet subnet) => Subnet.NewSubnet(a, m, out subnet);

    /// <summary>tcpip.ParseMACAddress.</summary>
    public static GoError? ParseMACAddress(string s, out LinkAddress addr) => LinkAddress.ParseMACAddress(s, out addr);

    /// <summary>tcpip.GetRandMacAddr.</summary>
    public static LinkAddress GetRandMacAddr() => LinkAddress.GetRandMacAddr();

    /// <summary>tcpip.MonotonicTimeInfinite.</summary>
    public static MonotonicTime MonotonicTimeInfinite() => MonotonicTime.MonotonicTimeInfinite();

    /// <summary>tcpip.NewStdClock.</summary>
    public static IClock NewStdClock() => StdClock.NewStdClock();

    /// <summary>tcpip.NewHostClock.</summary>
    public static IClock NewHostClock() => StdClock.NewHostClock();

    /// <summary>tcpip.NewJob.</summary>
    public static Job NewJob(IClock c, Lock l, Action f) => Job.NewJob(c, l, f);
}
