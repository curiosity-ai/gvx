// The stateify code of pkg/sentry/socket/hostinet (hostinet_state_autogen.go
// and save_restore.go). Host socket fds cannot cross a checkpoint, so a
// restored socket has no host socket (fd -1), except a listening socket,
// which beforeSave records and Stack.Restore listens on again.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Waiter;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using M = Gvx.Sentry.StateModel.Sentry.Socket.Hostinet;
using MInet = Gvx.Sentry.StateModel.Sentry.Inet;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Socket.Hostinet;

public sealed partial class Stack
{
    internal M.Stack ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Stack m))
        {
            return m;
        }
        m = s.Add(this, new M.Stack());
        m.supportsIPv6 = _supportsIPv6;
        m.tcpRecovery = (int)_tcpRecovery;
        m.tcpRecvBufSize = BufModel(_tcpRecvBufSize);
        m.tcpSendBufSize = BufModel(_tcpSendBufSize);
        m.tcpSACKEnabled = _tcpSACKEnabled;
        m.portRange = [_portRange.Start, _portRange.End];
        m.allowRawSockets = _allowRawSockets;
        m.ipv6KeepAddrOnDown = _ipv6KeepAddrOnDown;
        return m;
    }

    internal static Stack? Load(ModelLoader l, M.Stack? m) => l.Obj(m, _ => new Stack(), (st, m) =>
    {
        st._supportsIPv6 = m.supportsIPv6;
        st._tcpRecvBufSize = BufFromModel(m.tcpRecvBufSize);
        st._tcpSendBufSize = BufFromModel(m.tcpSendBufSize);
        st._tcpSACKEnabled = m.tcpSACKEnabled;
        st._portRange = (m.portRange[0], m.portRange[1]);
        st._allowRawSockets = m.allowRawSockets;
        st._ipv6KeepAddrOnDown = m.ipv6KeepAddrOnDown;
    });

    private static MInet.TCPBufferSize BufModel(Inet.TCPBufferSize b) => new() { Min = b.Min, Default = b.Default, Max = b.Max };

    private static Inet.TCPBufferSize BufFromModel(MInet.TCPBufferSize b) => new() { Min = b.Min, Default = b.Default, Max = b.Max };
}

public sealed partial class Socket
{
    // The sockets restored with a saved listener, which Stack.Restore
    // listens on again (Go: restoredListeners).
    private static readonly Lock s_restoredMu = new();
    private static List<Socket> s_restoredListeners = [];

    // Set by BeforeSave if the socket listens (Go: savedListener).
    private M.ListenerState? _savedListener;

    internal M.Socket ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Socket m))
        {
            return m;
        }
        BeforeSave();
        m = s.Add(this, new M.Socket());
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new StateModel.Sentry.Vfs.LockFD { locks = Locks()?.ToModel(s) };
        m.SendReceiveTimeout = new StateModel.Sentry.Socket.SendReceiveTimeout
        {
            send = S.I64(_timeouts.SendTimeout()),
            recv = S.I64(_timeouts.RecvTimeout()),
        };
        m.family = _family;
        m.stype = _stype.Value;
        m.protocol = _protocol;
        lock (_persistentEventMu)
        {
            ulong pem = Volatile.Read(ref _persistentEventMask);
            m.persistentEventMask = S.U64(pem);
            // The queue links the persistent entry, so its model exists first.
            s.Add(_persistentEntry, m.persistentEntry);
            m.persistentEntry.eventListener = pem == 0 ? null : s.IfaceByValue(NoopListener.Instance);
            m.persistentEntry.mask = pem == 0 ? 0 : (ulong)_persistentEntry.Mask;
        }
        m.queue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(_queue, s);
        m.recvClosed = S.B(Volatile.Read(ref _recvClosed) != 0);
        m.listenBacklog = S.I32(Volatile.Read(ref _listenBacklog));
        m.savedListener = _savedListener;
        return m;
    }

    internal static Socket? Load(ModelLoader l, M.Socket? m) => l.Obj(m, m =>
    {
        var so = new Socket(m.family, new Abi.SockType((int)m.stype), m.protocol, -1);
        so.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, so.Vfsfd);
        if (m.persistentEventMask.value != 0)
        {
            so._persistentEntry.Init(NoopListener.Instance, (EventMask)m.persistentEntry.mask);
        }
        l.Add(m.persistentEntry, so._persistentEntry);
        return so;
    }, (so, m) =>
    {
        so.Vfsfd.FromModel(l, m.vfsfd);
        so._timeouts.SetSendTimeout(m.SendReceiveTimeout.send.value);
        so._timeouts.SetRecvTimeout(m.SendReceiveTimeout.recv.value);
        so._persistentEventMask = m.persistentEventMask.value;
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, so._queue);
        so._recvClosed = (int)m.recvClosed.Uint32.value;
        so._listenBacklog = m.listenBacklog.value;
        so._savedListener = m.savedListener;
        // Go: afterLoad.
        if (so._savedListener is not null)
        {
            lock (s_restoredMu)
            {
                s_restoredListeners.Add(so);
            }
        }
    });

    // Go: beforeSave. Records what re-creating a listening socket needs.
    private void BeforeSave()
    {
        _savedListener = null;
        if (_fd < 0)
        {
            return;
        }
        if (GetInt(Linux.SOL_SOCKET, Linux.SO_ACCEPTCONN, out int accepting) != 0 || accepting == 0)
        {
            return;
        }
        Span<byte> addr = stackalloc byte[SizeofSockaddr];
        if (Posix.Getsockname(_fd, addr, out int addrLen) < 0)
        {
            Log.Warningf($"getsockname on listening host socket failed during save");
            return;
        }
        var l = new M.ListenerState
        {
            addr = new GoSlice<byte>(addr.ToArray(), Math.Min(addrLen, SizeofSockaddr)),
            backlog = Volatile.Read(ref _listenBacklog),
        };
        if (GetInt(Linux.SOL_SOCKET, Linux.SO_REUSEADDR, out int v) == 0)
        {
            l.reuseAddr = v;
        }
        if (GetInt(Linux.SOL_SOCKET, Linux.SO_REUSEPORT, out v) == 0)
        {
            l.reusePort = v;
        }
        if (_family == Linux.AF_INET6 && GetInt(Linux.SOL_IPV6, Linux.IPV6_V6ONLY, out v) == 0)
        {
            l.v6Only = v;
        }
        // x/sys/unix GetsockoptString: the value up to its first NUL.
        Span<byte> dev = stackalloc byte[256];
        if (Posix.Getsockopt(_fd, Linux.SOL_SOCKET, Linux.SO_BINDTODEVICE, dev, out int devLen) >= 0)
        {
            ReadOnlySpan<byte> d = dev[..devLen];
            int nul = d.IndexOf((byte)0);
            l.bindToDevice = new ByteString((nul < 0 ? d : d[..nul]).ToArray());
        }
        _savedListener = l;
    }

    private int GetInt(int level, int name, out int v)
    {
        Span<byte> b = stackalloc byte[4];
        int r = Posix.Getsockopt(_fd, level, name, b, out _);
        v = r < 0 ? 0 : BinaryPrimitives.ReadInt32LittleEndian(b);
        return r < 0 ? r : 0;
    }

    /// <summary>Re-creates the host sockets of the restored listening sockets (Go: restoreListeners).</summary>
    internal static void RestoreListeners()
    {
        List<Socket> sockets;
        lock (s_restoredMu)
        {
            sockets = s_restoredListeners;
            s_restoredListeners = [];
        }
        foreach (Socket so in sockets)
        {
            string? err = so.RestoreListener();
            if (err is not null)
            {
                Log.Warningf($"Failed to restore listening host socket (family={so._family}, addr={Convert.ToHexStringLower(so._savedListener!.addr.Span)}): {err}");
                so._savedListener = null;
            }
        }
    }

    // Go: restoreListener. Leaves the socket without a host socket if any
    // host call fails.
    private string? RestoreListener()
    {
        M.ListenerState l = _savedListener!;
        int fd = Posix.Socket((int)_family, (int)_stype.Value | SOCK_NONBLOCK | SOCK_CLOEXEC, (int)_protocol);
        if (fd < 0)
        {
            return $"creating socket: {HostErr(fd)}";
        }
        string? err = null;
        if (l.reuseAddr != 0 && SetInt(fd, Linux.SOL_SOCKET, Linux.SO_REUSEADDR, l.reuseAddr) is { } e1)
        {
            err = $"setting SO_REUSEADDR: {e1}";
        }
        else if (l.reusePort != 0 && SetInt(fd, Linux.SOL_SOCKET, Linux.SO_REUSEPORT, l.reusePort) is { } e2)
        {
            err = $"setting SO_REUSEPORT: {e2}";
        }
        else if (_family == Linux.AF_INET6 && SetInt(fd, Linux.SOL_IPV6, Linux.IPV6_V6ONLY, l.v6Only) is { } e3)
        {
            err = $"setting IPV6_V6ONLY: {e3}";
        }
        else if (l.bindToDevice.Length != 0 && Posix.Setsockopt(fd, Linux.SOL_SOCKET, Linux.SO_BINDTODEVICE, l.bindToDevice.Span) is var r4 && r4 < 0)
        {
            err = $"setting SO_BINDTODEVICE to {GoText.Quote(l.bindToDevice.ToString())}: {HostErr(r4)}";
        }
        else if (Posix.BindRaw(fd, l.addr.Span) is var r5 && r5 < 0)
        {
            err = $"binding: {HostErr(r5)}";
        }
        else if (Posix.ListenRaw(fd, l.backlog) is var r6 && r6 < 0)
        {
            err = $"listening: {HostErr(r6)}";
        }
        else if (FdnotifierPkg.AddFD(fd, _queue) is var e7 && e7 != Errno.NOERRNO)
        {
            err = $"registering with fdnotifier: {e7.HostMessage()}";
        }
        if (err is not null)
        {
            Posix.Close(fd);
            return err;
        }
        _fd = fd;
        _savedListener = null;
        return null;
    }

    private static string? SetInt(int fd, int level, int name, int v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(b, v);
        int r = Posix.Setsockopt(fd, level, name, b);
        return r < 0 ? HostErr(r) : null;
    }

    private static string HostErr(long r) => Gvx.Host.HostErrno.FromResult(r).HostMessage();
}

/// <summary>Interface dispatch of the hostinet models.</summary>
internal static class HostinetModels
{
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        Stack st => st.ToModel(s),
        Socket so => so.ToModel(s),
        _ => null,
    };

    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Stack st => Stack.Load(l, st),
        M.Socket so => Socket.Load(l, so),
        _ => null,
    };
}
