// Ports pkg/gvx/control/scm_unix.go, scm_other.go, fd_unix.go, fd_other.go,
// peercred_linux.go, peercred_darwin.go, and peercred_other.go: SCM_RIGHTS
// descriptor passing and same-user peer checks on Unix domain sockets.
// Linux and macOS pass descriptors; other hosts report CodeUnsupported.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.GvxControl;

/// <summary>SCM_RIGHTS helpers (Go: SendFDs, RecvFDs, closeFD).</summary>
public static class Scm
{
    private const int EINTR = 4;
    private static int EAGAIN => OperatingSystem.IsMacOS() || OperatingSystem.IsIOS() ? 35 : 11;

    /// <summary>Whether the host passes descriptors (Go: linux || darwin builds).</summary>
    public static bool HostSupported => OperatingSystem.IsLinux() || OperatingSystem.IsAndroid() || OperatingSystem.IsMacOS();

    private static int Fd(NetConn conn) => (int)conn.Socket!.Handle;

    /// <summary>
    /// SendFDs writes one sentinel byte with SCM_RIGHTS descriptors over a
    /// Unix domain connection.
    /// </summary>
    public static void SendFDs(NetConn conn, int[] fds)
    {
        if (!HostSupported)
        {
            throw ProtoException.New(ErrorCode.Unsupported, "file descriptor passing is unsupported on this host OS");
        }
        if (!conn.IsUnix)
        {
            throw ProtoException.New(ErrorCode.Unsupported, "file descriptor passing requires a Unix domain socket");
        }
        if (fds.Length == 0)
        {
            return;
        }
        byte[] oob = UnixSocket.UnixRights(fds);
        int fd = Fd(conn);
        while (true)
        {
            int e = UnixSocket.SendMsg(fd, [0], oob, out long n);
            if (e == 0)
            {
                if (n != 1)
                {
                    throw new RunscException("short SCM_RIGHTS write");
                }
                return;
            }
            if (e == EINTR)
            {
                continue;
            }
            if (e == EAGAIN && UnixSocket.Poll(fd, -1, true, out _) is 0 or EINTR)
            {
                continue;
            }
            throw new RunscException($"send SCM_RIGHTS: write unix {conn.RemoteAddr}: sendmsg: {HostErrno.FromHost(e).HostMessage()}");
        }
    }

    /// <summary>
    /// RecvFDs reads one sentinel byte and its SCM_RIGHTS descriptors. The
    /// caller owns every returned descriptor.
    /// </summary>
    public static int[] RecvFDs(NetConn conn, int maxFDs)
    {
        if (!HostSupported)
        {
            throw ProtoException.New(ErrorCode.Unsupported, "file descriptor passing is unsupported on this host OS");
        }
        if (!conn.IsUnix)
        {
            throw ProtoException.New(ErrorCode.Unsupported, "file descriptor passing requires a Unix domain socket");
        }
        if (maxFDs <= 0)
        {
            maxFDs = 4;
        }
        Span<byte> sentinel = stackalloc byte[1];
        byte[] oob = new byte[UnixSocket.CmsgSpace(4 * maxFDs)];
        int fd = Fd(conn);
        long n;
        int oobn;
        int flags;
        int readErr;
        while (true)
        {
            n = UnixSocket.RecvMsgFlags(fd, sentinel, oob, 0, out oobn, out flags);
            readErr = n < 0 ? (int)-n : 0;
            if (readErr == EINTR)
            {
                continue;
            }
            if (readErr == EAGAIN && UnixSocket.Poll(fd, -1, false, out _) is 0 or EINTR)
            {
                continue;
            }
            break;
        }
        // Parse any control messages so received descriptors close on every error path.
        var fds = new List<int>();
        string? parseErr = null;
        if (readErr == 0 && oobn > 0)
        {
            if (UnixSocket.ParseUnixRights(oob.AsSpan(0, oobn), fds) != 0)
            {
                parseErr = "parse SCM_RIGHTS control message: invalid argument";
            }
        }
        if (readErr != 0)
        {
            CloseFDs([.. fds]);
            throw new RunscException($"recv SCM_RIGHTS: read unix {conn.RemoteAddr}: recvmsg: {HostErrno.FromHost(readErr).HostMessage()}");
        }
        if ((flags & UnixSocket.MsgCtrunc) != 0)
        {
            CloseFDs([.. fds]);
            throw new RunscException("truncated SCM_RIGHTS control message");
        }
        if (n != 1)
        {
            CloseFDs([.. fds]);
            throw new RunscException("short SCM_RIGHTS read");
        }
        if (parseErr is not null)
        {
            CloseFDs([.. fds]);
            throw new RunscException(parseErr);
        }
        if (fds.Count > maxFDs)
        {
            CloseFDs([.. fds]);
            throw new RunscException($"received {fds.Count} SCM_RIGHTS fds (max {maxFDs})");
        }
        foreach (int d in fds)
        {
            // F_SETFD, FD_CLOEXEC on both Linux and macOS.
            Posix.Fcntl(d, 2, 1);
        }
        return [.. fds];
    }

    /// <summary>closeFD over each descriptor; a no-op on hosts without descriptor passing.</summary>
    public static void CloseFDs(int[]? fds)
    {
        if (fds is null || !HostSupported)
        {
            return;
        }
        foreach (int fd in fds)
        {
            if (fd >= 0)
            {
                UnixSocket.Close(fd);
            }
        }
    }

    private static readonly Lazy<uint> s_processEUID = new(() => (uint)Posix.Geteuid());

    /// <summary>
    /// Captures the effective user id before host lockdown, as Go does at
    /// package initialization.
    /// </summary>
    public static void CaptureProcessEUID() => _ = s_processEUID.Value;

    /// <summary>
    /// VerifyPeerCredentials checks that a Unix domain socket peer runs as
    /// the server's effective user (SO_PEERCRED on Linux, LOCAL_PEERCRED on
    /// macOS). Other connections and hosts pass.
    /// </summary>
    public static void VerifyPeerCredentials(NetConn conn)
    {
        if (!conn.IsUnix || !(OperatingSystem.IsLinux() || OperatingSystem.IsAndroid() || OperatingSystem.IsMacOS()))
        {
            return;
        }
        int fd = Fd(conn);
        uint peerUID;
        if (OperatingSystem.IsMacOS())
        {
            // struct xucred: cr_version, cr_uid, cr_ngroups, cr_groups[16].
            Span<byte> buf = stackalloc byte[76];
            int e = UnixSocket.GetSockOpt(fd, 0 /* SOL_LOCAL */, 1 /* LOCAL_PEERCRED */, buf, out _);
            if (e != 0)
            {
                throw new RunscException("LOCAL_PEERCRED: " + HostErrno.FromHost(e).HostMessage());
            }
            peerUID = BinaryPrimitives.ReadUInt32LittleEndian(buf[4..]);
        }
        else
        {
            // struct ucred: pid, uid, gid.
            Span<byte> buf = stackalloc byte[12];
            int e = UnixSocket.GetSockOpt(fd, 1 /* SOL_SOCKET */, 17 /* SO_PEERCRED */, buf, out _);
            if (e != 0)
            {
                throw new RunscException("SO_PEERCRED: " + HostErrno.FromHost(e).HostMessage());
            }
            peerUID = BinaryPrimitives.ReadUInt32LittleEndian(buf[4..]);
        }
        uint want = s_processEUID.Value;
        if (peerUID != want)
        {
            throw new RunscException($"unauthorized peer uid {peerUID} (want {want})");
        }
    }
}
