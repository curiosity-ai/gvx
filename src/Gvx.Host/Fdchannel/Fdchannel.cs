// Port of pkg/fdchannel/fdchannel_unsafe.go and fdchannel_windows.go.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Fdchannel;

/// <summary>A malformed control message, with Go's error text.</summary>
public sealed class FdchannelException(string message) : IOException(message);

/// <summary>Package functions of fdchannel.</summary>
public static class Fdchannel
{
    /// <summary>Returns a connected AF_UNIX SOCK_SEQPACKET pair owned by the caller. Windows returns ENOSYS.</summary>
    public static Errno NewConnectedSockets(out int fd0, out int fd1)
    {
        if (OperatingSystem.IsWindows())
        {
            fd0 = fd1 = -1;
            return Errno.ENOSYS;
        }
        // SOCK_SEQPACKET is 5 on both hosts; SOCK_CLOEXEC exists on Linux only.
        int type = OperatingSystem.IsMacOS() ? 5 : 5 | 0x80000;
        int r = Posix.Socketpair(1, type, 0, out fd0, out fd1);
        if (r < 0)
        {
            fd0 = fd1 = -1;
            return HostErrno.FromResult(r);
        }
        if (OperatingSystem.IsMacOS())
        {
            Posix.Fcntl(fd0, 2, 1); // F_SETFD FD_CLOEXEC
            Posix.Fcntl(fd1, 2, 1);
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// Sends descriptors to, and receives them from, a connected Endpoint over a
/// blocking SOCK_SEQPACKET socket (Go: fdchannel.Endpoint).
/// </summary>
public sealed class Endpoint
{
    private static readonly bool s_darwin = OperatingSystem.IsMacOS();
    private static readonly bool s_windows = OperatingSystem.IsWindows();

    // Linux: 16-byte cmsghdr aligned to 8; macOS: 12-byte cmsghdr aligned to 4.
    private static readonly int CmsgHdrLen = s_darwin ? 12 : 16;
    private static readonly int CmsgLen = CmsgHdrLen + 4;
    private static readonly int CmsgSpace = s_darwin ? 16 : 24;
    private static readonly int SolSocket = s_darwin ? 0xffff : 1;
    private const int ScmRights = 1;
    private static readonly int MsgTrunc = s_darwin ? 0x10 : 0x20;
    private static readonly int MsgDontwait = s_darwin ? 0x80 : 0x40;

    private int _sockfd;
    private Msghdr _msghdr;
    private byte[] _cmsg = [];

    /// <summary>Creates an Endpoint that owns sockfd (Go: NewEndpoint).</summary>
    public Endpoint(int sockfd) => Init(sockfd);

    /// <summary>Takes ownership of sockfd, a blocking AF_UNIX SOCK_SEQPACKET socket.</summary>
    public void Init(int sockfd)
    {
        _sockfd = sockfd;
        if (s_windows)
        {
            return;
        }
        _cmsg = GC.AllocateArray<byte>(CmsgSpace, pinned: true);
        _msghdr = default;
        _msghdr.Control = Marshal.UnsafeAddrOfPinnedArrayElement(_cmsg, 0);
    }

    /// <summary>Closes the socket. No other method may run after Destroy.</summary>
    public void Destroy()
    {
        if (!s_windows)
        {
            Posix.Close(_sockfd);
        }
        _sockfd = -1;
    }

    /// <summary>Unblocks current and future calls on both Endpoints. Safe to call concurrently.</summary>
    public void Shutdown()
    {
        if (!s_windows)
        {
            Posix.Shutdown(_sockfd, 2);
        }
    }

    /// <summary>Sends the open file description of fd to the peer.</summary>
    public Errno SendFD(int fd)
    {
        if (s_windows)
        {
            return Errno.ENOSYS;
        }
        WriteHeader(CmsgLen, SolSocket, ScmRights);
        BinaryPrimitives.WriteInt32LittleEndian(_cmsg.AsSpan(CmsgHdrLen), fd);
        _msghdr.SetControllen(CmsgLen);
        long r = Posix.Sendmsg(_sockfd, ref _msghdr, 0);
        return HostErrno.FromResult(r);
    }

    /// <summary>
    /// Receives a descriptor, which the caller then owns. Throws
    /// <see cref="FdchannelException"/> for a malformed control message.
    /// </summary>
    public Errno RecvFD(out int fd) => Recv(false, out fd);

    /// <summary>Like RecvFD, but returns EAGAIN instead of blocking.</summary>
    public Errno RecvFDNonblock(out int fd) => Recv(true, out fd);

    private Errno Recv(bool nonblock, out int fd)
    {
        fd = -1;
        if (s_windows)
        {
            return Errno.ENOSYS;
        }
        _msghdr.SetControllen(CmsgLen);
        long r = Posix.Recvmsg(_sockfd, ref _msghdr, nonblock ? MsgTrunc | MsgDontwait : MsgTrunc);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        if ((long)_msghdr.Controllen != CmsgLen)
        {
            throw new FdchannelException($"received control message has incorrect length: got {_msghdr.Controllen}, wanted {CmsgLen}");
        }
        int level = BinaryPrimitives.ReadInt32LittleEndian(_cmsg.AsSpan(CmsgHdrLen - 8));
        int type = BinaryPrimitives.ReadInt32LittleEndian(_cmsg.AsSpan(CmsgHdrLen - 4));
        if (level != SolSocket || type != ScmRights)
        {
            throw new FdchannelException(
                $"received control message has incorrect (level, type): got ({level}, {type}), wanted ({SolSocket}, {ScmRights})");
        }
        fd = BinaryPrimitives.ReadInt32LittleEndian(_cmsg.AsSpan(CmsgHdrLen));
        return Errno.NOERRNO;
    }

    private void WriteHeader(int len, int level, int type)
    {
        Span<byte> h = _cmsg;
        if (s_darwin)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(h, (uint)len);
        }
        else
        {
            BinaryPrimitives.WriteUInt64LittleEndian(h, (ulong)len);
        }
        BinaryPrimitives.WriteInt32LittleEndian(h[(CmsgHdrLen - 8)..], level);
        BinaryPrimitives.WriteInt32LittleEndian(h[(CmsgHdrLen - 4)..], type);
    }
}
