// Port of pkg/tcpip/link/tun/protocol.go and tun_unsafe.go.

using System.Buffers.Binary;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Tcpip.Link.Fdbased;

namespace Gvx.Tcpip.Link.Tun;

/// <summary>Fields of a packet information header (tun.PacketInfoFields).</summary>
public struct PacketInfoFields
{
    /// <summary>The flags.</summary>
    public ushort Flags;

    /// <summary>The network protocol.</summary>
    public NetworkProtocolNumber Protocol;
}

/// <summary>The 4-byte packet information header of tun devices (tun.PacketInfoHeader).</summary>
public readonly ref struct PacketInfoHeader(Span<byte> b)
{
    private const int OffsetFlags = 0;
    private const int OffsetProtocol = 2;

    private readonly Span<byte> _b = b;

    /// <summary>Encodes f (Encode).</summary>
    public void Encode(in PacketInfoFields f)
    {
        BinaryPrimitives.WriteUInt16BigEndian(_b[OffsetFlags..][..2], f.Flags);
        BinaryPrimitives.WriteUInt16BigEndian(_b[OffsetProtocol..][..2], (ushort)f.Protocol);
    }

    /// <summary>The flags (Flags).</summary>
    public ushort Flags() => BinaryPrimitives.ReadUInt16BigEndian(_b[OffsetFlags..]);

    /// <summary>The network protocol (Protocol).</summary>
    public NetworkProtocolNumber Protocol() => (NetworkProtocolNumber)BinaryPrimitives.ReadUInt16BigEndian(_b[OffsetProtocol..]);
}

/// <summary>Package-level functions and constants of pkg/tcpip/link/tun.</summary>
public static class Tun
{
    /// <summary>The size of a packet information header.</summary>
    public const int PacketInfoHeaderSize = 4;

    private const ushort IffTun = 0x1;
    private const ushort IffTap = 0x2;
    private const ushort IffNoPi = 0x1000;
    private const ulong Tunsetiff = 0x400454ca;
    private const int ORdwr = 0x2;

    /// <summary>Opens or creates the host TUN device name (Open). Linux only; other hosts report ENOSYS.</summary>
    public static Errno Open(string name, out int fd) => OpenDev(name, IffTun | IffNoPi, out fd);

    /// <summary>Opens or creates the host TAP device name (OpenTAP). Linux only; other hosts report ENOSYS.</summary>
    public static Errno OpenTAP(string name, out int fd) => OpenDev(name, IffTap | IffNoPi, out fd);

    private static Errno OpenDev(string name, ushort flags, out int fd)
    {
        fd = -1;
        if (!Fdbased.Fdbased.Supported)
        {
            return Errno.ENOSYS;
        }
        int f = Posix.Open("/dev/net/tun\0"u8, ORdwr, 0);
        if (f < 0)
        {
            return HostErrno.FromResult(f);
        }

        // struct ifreq: name [16]byte, flags uint16, padding [22]byte.
        Span<byte> ifr = stackalloc byte[40];
        ifr.Clear();
        byte[] nb = Encoding.UTF8.GetBytes(name);
        nb.AsSpan(0, Math.Min(nb.Length, 16)).CopyTo(ifr);
        BinaryPrimitives.WriteUInt16LittleEndian(ifr[16..], flags);
        int r = Posix.Ioctl(f, Tunsetiff, ifr);
        if (r < 0)
        {
            Posix.Close(f);
            return HostErrno.FromResult(r);
        }

        Errno err = FdbasedHost.SetNonblock(f);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(f);
            return err;
        }
        fd = f;
        return Errno.NOERRNO;
    }
}
