// Port of pkg/tcpip/header/checksum.go, interfaces.go, and datagram.go.
//
// Go header types are named []byte slices with accessor methods. Here each is
// a readonly ref struct over Span<byte> with the Go method names. Accessors on
// a buffer that is too short throw, as Go index expressions panic.
//
// Package-level constants and functions live in the static class Header. Code
// under the Gvx namespace sees Gvx.Tcpip.Header as a namespace first, so use
// `using static Gvx.Tcpip.Header.Header;` and the bare Go names.

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Gvx.Tcpip;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Header;

/// <summary>Package-level constants and functions of pkg/tcpip/header.</summary>
public static partial class Header
{
    /// <summary>The maximum supported IP packet size, excluding jumbograms.</summary>
    public const int MaxIPPacketSize = 0xffff + 2 * IPv6MinimumSize;

    /// <summary>The maximum size of a datagram.</summary>
    public const int DatagramMaximumSize = 0xffff;

    /// <summary>
    /// PseudoHeaderChecksum: the checksum of the transport pseudo-header for
    /// the protocol, addresses, and transport length.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort PseudoHeaderChecksum(TransportProtocolNumber protocol, Address srcAddr, Address dstAddr, ushort totalLen)
    {
        ReadOnlySpan<byte> s = srcAddr.AsSlice();
        ReadOnlySpan<byte> d = dstAddr.AsSlice();
        if ((s.Length | d.Length) is 4 or 16 && s.Length == d.Length)
        {
            // One's complement addition is associative and 2^16 = 1 (mod 0xffff),
            // so summing 32-bit big-endian words and folding once equals Go's
            // word-by-word checksum, including the 0 versus 0xffff distinction.
            ulong acc = (ulong)totalLen + (byte)protocol;
            for (int i = 0; i < s.Length; i += 4)
            {
                acc += (ulong)BinaryPrimitives.ReadUInt32BigEndian(s[i..]) + BinaryPrimitives.ReadUInt32BigEndian(d[i..]);
            }
            acc = (acc >> 32) + (acc & 0xffffffff);
            acc = (acc >> 16) + (acc & 0xffff);
            acc = (acc >> 16) + (acc & 0xffff);
            return (ushort)((acc >> 16) + acc);
        }
        ushort xsum = Xsum.Calculate(s, 0);
        xsum = Xsum.Calculate(d, xsum);
        // The length and the protocol word are both 16-bit big-endian words, so
        // adding them directly equals checksumming their bytes.
        xsum = Xsum.Combine(xsum, totalLen);
        return Xsum.Combine(xsum, (byte)protocol);
    }

    /// <summary>checksumUpdate2ByteAlignedUint16: updates a 2-byte aligned 16-bit value in a checksum (RFC 1071 section 4).</summary>
    internal static ushort ChecksumUpdate2ByteAlignedUint16(ushort xsum, ushort old, ushort @new)
    {
        if (old == @new)
        {
            return xsum;
        }
        return Xsum.Combine(xsum, Xsum.Combine(@new, (ushort)~old));
    }

    /// <summary>checksumUpdate2ByteAlignedAddress: updates a 2-byte aligned address in a checksum.</summary>
    internal static ushort ChecksumUpdate2ByteAlignedAddress(ushort xsum, Address old, Address @new)
    {
        if (old.BitLen() != @new.BitLen())
        {
            ThrowPanic($"buffer lengths are different; old = {old.BitLen() / 8}, new = {@new.BitLen() / 8}");
        }
        if (old.BitLen() % 16 is int oldBytes && oldBytes != 0)
        {
            ThrowPanic($"buffer has an odd number of bytes; got = {oldBytes}");
        }
        ReadOnlySpan<byte> oldAddr = old.AsSlice();
        ReadOnlySpan<byte> newAddr = @new.AsSlice();
        for (int i = 0; i < oldAddr.Length; i += 2)
        {
            xsum = ChecksumUpdate2ByteAlignedUint16(xsum, BinaryPrimitives.ReadUInt16BigEndian(oldAddr[i..]), BinaryPrimitives.ReadUInt16BigEndian(newAddr[i..]));
        }
        return xsum;
    }

    /// <summary>IPVersion: the IP version of the packet in b, or -1 if b is empty.</summary>
    public static int IPVersion(ReadOnlySpan<byte> b)
    {
        if (b.Length < 1)
        {
            return -1;
        }
        return b[0] >> 4;
    }

    /// <summary>Throws the exception that stands for a Go panic with message.</summary>
    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void ThrowPanic(string message) => throw new InvalidOperationException(message);
}

/// <summary>Generic access to transport header fields (header.Transport).</summary>
public interface ITransport
{
    ushort SourcePort();

    ushort DestinationPort();

    ushort Checksum();

    void SetSourcePort(ushort port);

    void SetDestinationPort(ushort port);

    void SetChecksum(ushort xsum);

    /// <summary>The data carried in the transport buffer.</summary>
    Span<byte> Payload();
}

/// <summary>A transport header that supports checksum updates (header.ChecksummableTransport).</summary>
public interface IChecksummableTransport : ITransport
{
    void SetSourcePortWithChecksumUpdate(ushort port);

    void SetDestinationPortWithChecksumUpdate(ushort port);

    void UpdateChecksumPseudoHeaderAddress(Address old, Address @new, bool fullChecksum);
}

/// <summary>Generic access to network header fields (header.Network).</summary>
public interface INetwork
{
    Address SourceAddress();

    Address DestinationAddress();

    ushort Checksum();

    void SetSourceAddress(Address addr);

    void SetDestinationAddress(Address addr);

    void SetChecksum(ushort xsum);

    TransportProtocolNumber TransportProtocol();

    Span<byte> Payload();

    /// <summary>The type of service and flow label.</summary>
    (byte Tos, uint FlowLabel) TOS();

    void SetTOS(byte t, uint l);
}

/// <summary>A network header that supports checksum updates (header.ChecksummableNetwork).</summary>
public interface IChecksummableNetwork : INetwork
{
    void SetSourceAddressWithChecksumUpdate(Address addr);

    void SetDestinationAddressWithChecksumUpdate(Address addr);
}
