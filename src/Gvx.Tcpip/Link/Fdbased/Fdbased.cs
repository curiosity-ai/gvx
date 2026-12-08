// Port of the package-level functions of pkg/tcpip/link/fdbased/endpoint.go
// (IsSocketFD, IsPacketSocket, CreatePacketFanoutGroup,
// JoinPacketFanoutGroup) and the host calls they make.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Fdbased;

/// <summary>Package-level functions of pkg/tcpip/link/fdbased. The package builds on Linux only.</summary>
public static class Fdbased
{
    /// <summary>The number of packets in one sendmmsg batch (BatchSize).</summary>
    public const int BatchSize = Endpoint.BatchSize;

    /// <summary>The most packets one recvmmsg call reads (MaxMsgsPerRecv).</summary>
    public const int MaxMsgsPerRecv = 8;

    /// <summary>The view sizes of one inbound iovec buffer (BufConfig).</summary>
    public static readonly int[] BufConfig = [128, 256, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];

    internal const int SolPacket = 263;
    internal const int PacketFanout = 18;
    internal const int PacketRxRing = 5;
    internal const int PacketFanoutHash = 0;
    internal const int PacketFanoutFlagUniqueid = 0x2000;

    private static int s_fallbackFanoutID = Environment.ProcessId;

    /// <summary>Reports whether the build supports this package (Linux).</summary>
    public static bool Supported => OperatingSystem.IsLinux() || OperatingSystem.IsAndroid();

    /// <summary>Creates an endpoint over opts.FDs (New).</summary>
    public static ILinkEndpoint New(Options opts) => Endpoint.New(opts);

    /// <summary>Creates an injectable endpoint over fd (NewInjectable).</summary>
    public static InjectableEndpoint NewInjectable(int fd, uint mtu, LinkEndpointCapabilities capabilities) =>
        InjectableEndpoint.NewInjectable(fd, mtu, capabilities);

    /// <summary>Returns the name of a dispatch mode (PacketDispatchMode.String).</summary>
    public static string String(this PacketDispatchMode p) => p switch
    {
        PacketDispatchMode.Readv => "Readv",
        PacketDispatchMode.RecvMMsg => "RecvMMsg",
        PacketDispatchMode.PacketMMap => "PacketMMap",
        _ => $"unknown packet dispatch mode '{(long)p}'",
    };

    /// <summary>Reports whether fd is a socket (IsSocketFD). Throws with Go's message when fstat fails.</summary>
    public static bool IsSocketFD(int fd)
    {
        uint mode = FdbasedHost.FstatMode(fd, out Errno err);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"unix.Fstat({fd},...) failed: {err.HostMessage()}");
        }
        return (mode & 0xf000) == 0xc000;
    }

    /// <summary>Reports whether fd is an AF_PACKET socket (IsPacketSocket).</summary>
    public static bool IsPacketSocket(int fd, bool isSocket)
    {
        if (!isSocket)
        {
            return false;
        }
        ushort family = FdbasedHost.SockFamily(fd, out Errno err);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"unix.Getsockname({fd}) = {err.HostMessage()}");
        }
        return family == 17 /* AF_PACKET */;
    }

    /// <summary>Creates a PACKET_FANOUT group on fd and returns its id (CreatePacketFanoutGroup).</summary>
    public static int CreatePacketFanoutGroup(int fd)
    {
        const int fanoutType = PacketFanoutHash;
        int fanoutArg = (fanoutType | PacketFanoutFlagUniqueid) << 16;
        Errno err = FdbasedHost.SetsockoptInt(fd, SolPacket, PacketFanout, fanoutArg);
        if (err != Errno.NOERRNO)
        {
            // Some kernels lack PACKET_FANOUT_FLAG_UNIQUEID; use a fallback id.
            Errno uniqueIDErr = err;
            int fallbackID = Interlocked.Increment(ref s_fallbackFanoutID);
            fanoutArg = (fallbackID & 0xffff) | (fanoutType << 16);
            err = FdbasedHost.SetsockoptInt(fd, SolPacket, PacketFanout, fanoutArg);
            if (err != Errno.NOERRNO)
            {
                throw new IOException(
                    $"UNIQUEID failed ({uniqueIDErr.HostMessage()}); fallback fanout id {fanoutArg & 0xffff} also failed: {err.HostMessage()}");
            }
            return fanoutArg & 0xffff;
        }
        err = FdbasedHost.GetsockoptInt(fd, SolPacket, PacketFanout, out fanoutArg);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"getsockopt(PACKET_FANOUT) failed: {err.HostMessage()}");
        }
        return fanoutArg & 0xffff;
    }

    /// <summary>Joins fd to the fanout group fID (JoinPacketFanoutGroup).</summary>
    public static void JoinPacketFanoutGroup(int fd, int fID)
    {
        const int fanoutType = PacketFanoutHash;
        int fanoutArg = (fID & 0xffff) | (fanoutType << 16);
        Errno err = FdbasedHost.SetsockoptInt(fd, SolPacket, PacketFanout, fanoutArg);
        if (err != Errno.NOERRNO)
        {
            throw new IOException(err.HostMessage());
        }
    }
}

/// <summary>Host calls of the fdbased and tun packages.</summary>
internal static class FdbasedHost
{
    private const int FGetfl = 3;
    private const int FSetfl = 4;
    private const int ONonblock = 0x800;

    /// <summary>Sets O_NONBLOCK (unix.SetNonblock).</summary>
    public static Errno SetNonblock(int fd)
    {
        int fl = Posix.Fcntl(fd, FGetfl, 0);
        if (fl < 0)
        {
            return HostErrno.FromResult(fl);
        }
        return HostErrno.FromResult(Posix.Fcntl(fd, FSetfl, fl | ONonblock));
    }

    /// <summary>Returns st_mode of fd (unix.Fstat).</summary>
    public static uint FstatMode(int fd, out Errno err)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(fd, "\0"u8, st, 0x1000 /* AT_EMPTY_PATH */);
        if (r < 0)
        {
            err = HostErrno.FromResult(r);
            return 0;
        }
        err = Errno.NOERRNO;
        // st_mode follows st_nlink on amd64 and st_ino on the generic arm64 layout.
        return BinaryPrimitives.ReadUInt32LittleEndian(st[(RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 24 : 16)..]);
    }

    /// <summary>
    /// Returns the address family of fd's socket name (unix.Getsockname). Families Go cannot
    /// convert to a Sockaddr report EAFNOSUPPORT, as Go does.
    /// </summary>
    public static ushort SockFamily(int fd, out Errno err)
    {
        Span<byte> sa = stackalloc byte[128];
        sa.Clear();
        int r = Posix.Getsockname(fd, sa, out _);
        if (r < 0)
        {
            err = HostErrno.FromResult(r);
            return 0;
        }
        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(sa);
        err = family switch
        {
            1 or 2 or 10 or 16 or 17 or 24 or 29 or 30 or 31 or 38 or 40 or 44 => Errno.NOERRNO,
            _ => Errno.EAFNOSUPPORT,
        };
        return family;
    }

    /// <summary>setsockopt(2) with an int value (unix.SetsockoptInt).</summary>
    public static Errno SetsockoptInt(int fd, int level, int name, int v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(b, v);
        return HostErrno.FromResult(Posix.Setsockopt(fd, level, name, b));
    }

    /// <summary>getsockopt(2) with an int value (unix.GetsockoptInt).</summary>
    public static Errno GetsockoptInt(int fd, int level, int name, out int v)
    {
        Span<byte> b = stackalloc byte[4];
        int r = Posix.Getsockopt(fd, level, name, b, out _);
        v = BinaryPrimitives.ReadInt32LittleEndian(b);
        return HostErrno.FromResult(r);
    }
}
