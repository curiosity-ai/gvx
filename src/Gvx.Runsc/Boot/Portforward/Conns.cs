// Ports of runsc/boot/portforward/portforward_fd_rw.go,
// portforward_hostinet.go, and portforward_netstack.go: the connections a
// Proxy copies between.

using System.Globalization;
using Gvx.Errors;
using Gvx.Fdnotifier;

using Gvx.Interop;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Tcpip;
using Gvx.Usermem;
using Gvx.Waiter;
using HostFD = Gvx.Fd.FD;
using TcpProto = Gvx.Tcpip.Transport.Tcp.Tcp;
using Ipv4Proto = Gvx.Tcpip.Network.Ipv4.Ipv4;
using TcpipError = Gvx.Tcpip.Error;
using WaitQueue = Gvx.Waiter.Queue;

namespace Gvx.Runsc.Boot.Portforward;

/// <summary>Package functions of runsc/boot/portforward.</summary>
public static class Portforward
{
    /// <summary>Returns a connection over a sentry file (Go: NewFileDescriptionConn).</summary>
    public static IProxyConn NewFileDescriptionConn(FileDescription file) => new FileDescriptionConn(file);

    /// <summary>
    /// Connects to 127.0.0.1:port on the host (Go: NewHostInetConn).
    /// Throws with Go's error text on failure.
    /// </summary>
    public static IProxyConn NewHostInetConn(ushort port) => HostInetConn.Connect(port);

    /// <summary>
    /// Connects a netstack TCP endpoint to 127.0.0.1:port (Go:
    /// NewNetstackConn). Throws with Go's error text on failure.
    /// </summary>
    public static IProxyConn NewNetstackConn(Gvx.Tcpip.Stack.Stack stack, ushort port) => NetstackConn.Connect(stack, port);

    internal static IOSequence Seq(byte[] buf, int offset, int count) =>
        new(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(new Addr((ulong)offset), new Addr((ulong)(offset + count)))), default);
}

/// <summary>A connection over a vfs.FileDescription (Go: fileDescriptionConn).</summary>
internal sealed class FileDescriptionConn(FileDescription file) : IProxyConn
{
    private int _once;

    public string Name() => "fileDescriptionConn";

    public Errno Read(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
    {
        Entry? waitEntry = null;
        Notification? ch = null;
        try
        {
            Errno err = file.Read(ctx, Portforward.Seq(buf, offset, count), default, out long rn);
            while (err == Errno.EWOULDBLOCK)
            {
                if (waitEntry is null)
                {
                    waitEntry = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr, out ch);
                    file.EventRegister(waitEntry);
                }
                if (!cancel.Wait(ch!, token))
                {
                    n = 0;
                    return GoErr.EOF;
                }
                err = file.Read(ctx, Portforward.Seq(buf, offset, count), default, out rn);
            }
            if (rn == 0 && err == Errno.NOERRNO)
            {
                n = 0;
                return GoErr.EOF;
            }
            n = (int)rn;
            return err;
        }
        finally
        {
            if (waitEntry is not null)
            {
                file.EventUnregister(waitEntry);
            }
        }
    }

    public Errno Write(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
    {
        Entry? waitEntry = null;
        Notification? ch = null;
        try
        {
            Errno err = file.Write(ctx, Portforward.Seq(buf, offset, count), default, out long wn);
            while (err == Errno.EWOULDBLOCK)
            {
                if (waitEntry is null)
                {
                    waitEntry = Entry.NewChannelEntry(EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr, out ch);
                    file.EventRegister(waitEntry);
                }
                if (!cancel.Wait(ch!, token))
                {
                    n = 0;
                    return GoErr.EOF;
                }
                err = file.Write(ctx, Portforward.Seq(buf, offset, count), default, out wn);
            }
            n = (int)wn;
            return err;
        }
        finally
        {
            if (waitEntry is not null)
            {
                file.EventUnregister(waitEntry);
            }
        }
    }

    public void Close(IContext ctx)
    {
        if (Interlocked.Exchange(ref _once, 1) == 0)
        {
            file.DecRef(ctx);
        }
    }
}

/// <summary>A connection to a port on the host loopback interface (Go: hostInetConn).</summary>
internal sealed class HostInetConn : IProxyConn
{
    private const int AfInet = 2;
    private const int SockStream = 1;
    private const int IpprotoTcp = 6;
    private const int SolSocket = 1;
    private const int SoError = 4;
    private const int SockNonblock = 0x800;
    private const int SockCloexec = 0x80000;

    private readonly WaitQueue _wq = new();
    private readonly HostFD _fd;
    private readonly ushort _port;
    private int _once;

    private HostInetConn(HostFD fd, ushort port)
    {
        _fd = fd;
        _port = port;
    }

    internal static HostInetConn Connect(ushort port)
    {
        int sfd = Posix.Socket(AfInet, SockStream | SockNonblock | SockCloexec, IpprotoTcp);
        if (sfd < 0)
        {
            throw new PortforwardException(((Errno)(uint)(-sfd)).Message(), (Errno)(uint)(-sfd));
        }
        var s = new HostInetConn(HostFD.New(sfd), port);
        var cu = Cleanup.Make(() => s._fd.Close());
        try
        {
            Errno e = Fdnotifier.Fdnotifier.AddFD(sfd, s._wq);
            if (e != Errno.NOERRNO)
            {
                throw new PortforwardException(e.Message(), e);
            }
            cu.Add(() => Fdnotifier.Fdnotifier.RemoveFD(sfd));
            // struct sockaddr_in for 127.0.0.1:port, Linux layout.
            Span<byte> sa = stackalloc byte[16];
            sa.Clear();
            sa[0] = AfInet;
            sa[2] = (byte)(port >> 8);
            sa[3] = (byte)port;
            sa[4] = 127;
            sa[7] = 1;
            int r = Posix.ConnectRaw(sfd, sa);
            if (r < 0)
            {
                var errno = (Errno)(uint)(-r);
                if (errno != Errno.EINPROGRESS)
                {
                    throw new PortforwardException($"unix.Connect: {errno.Message()}", errno);
                }
                Entry waitEntry = Entry.NewChannelEntry(EventMask.WritableEvents, out Notification notify);
                s.EventRegister(waitEntry);
                try
                {
                    if ((Fdnotifier.Fdnotifier.NonBlockingPoll(sfd, EventMask.WritableEvents) & EventMask.WritableEvents) == 0)
                    {
                        notify.Receive();
                    }
                }
                finally
                {
                    s.EventUnregister(waitEntry);
                }
                Span<byte> v = stackalloc byte[4];
                r = Posix.Getsockopt(sfd, SolSocket, SoError, v, out _);
                int val = BitConverter.ToInt32(v);
                if (r < 0)
                {
                    var ge = (Errno)(uint)(-r);
                    throw new PortforwardException($"unix.GetSockoptInt: {ge.Message()}", ge);
                }
                if (val != 0)
                {
                    var ve = (Errno)(uint)val;
                    throw new PortforwardException($"unix.GetSockoptInt: {ve.Message()}", ve);
                }
            }
            cu.Release();
            return s;
        }
        finally
        {
            cu.Clean();
        }
    }

    public string Name() => $"localhost:port:{_port.ToString(CultureInfo.InvariantCulture)}";

    public Errno Read(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
    {
        Entry? e = null;
        Notification? ch = null;
        try
        {
            Errno err = _fd.Read(buf.AsSpan(offset, count), out long rn);
            while (!token.IsCancellationRequested && err == Errno.EWOULDBLOCK)
            {
                if (e is null)
                {
                    e = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventHUp | EventMask.EventErr, out ch);
                    EventRegister(e);
                }
                if (!cancel.Wait(ch!, token))
                {
                    n = 0;
                    return GoErr.EOF;
                }
                if (token.IsCancellationRequested)
                {
                    n = 0;
                    return Errno.ECANCELED;
                }
                err = _fd.Read(buf.AsSpan(offset, count), out rn);
            }
            n = (int)rn;
            return err;
        }
        finally
        {
            if (e is not null)
            {
                EventUnregister(e);
            }
        }
    }

    public Errno Write(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
    {
        Entry? e = null;
        Notification? ch = null;
        try
        {
            Errno err = _fd.Write(buf.AsSpan(offset, count), out long wn);
            while (!token.IsCancellationRequested && err == Errno.EWOULDBLOCK)
            {
                if (e is null)
                {
                    e = Entry.NewChannelEntry(EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr, out ch);
                    EventRegister(e);
                }
                if (!cancel.Wait(ch!, token))
                {
                    n = 0;
                    return GoErr.EOF;
                }
                if (token.IsCancellationRequested)
                {
                    n = 0;
                    return Errno.ECANCELED;
                }
                err = _fd.Write(buf.AsSpan(offset, count), out wn);
            }
            n = (int)wn;
            return err;
        }
        finally
        {
            if (e is not null)
            {
                EventUnregister(e);
            }
        }
    }

    private void EventRegister(Entry e)
    {
        _wq.EventRegister(e);
        Fdnotifier.Fdnotifier.UpdateFD((int)_fd.FD);
    }

    private void EventUnregister(Entry e)
    {
        _wq.EventUnregister(e);
        Fdnotifier.Fdnotifier.UpdateFD((int)_fd.FD);
    }

    public void Close(IContext ctx)
    {
        if (Interlocked.Exchange(ref _once, 1) == 0)
        {
            Fdnotifier.Fdnotifier.RemoveFD((int)_fd.FD);
            _fd.Close();
        }
    }
}

/// <summary>A netstack TCP connection to 127.0.0.1 (Go: netstackConn).</summary>
internal sealed class NetstackConn : IProxyConn
{
    private readonly IEndpoint _ep;
    private readonly ushort _port;
    private readonly WaitQueue _wq;
    private int _once;

    private NetstackConn(IEndpoint ep, ushort port, WaitQueue wq)
    {
        _ep = ep;
        _port = port;
        _wq = wq;
    }

    internal static NetstackConn Connect(Gvx.Tcpip.Stack.Stack stack, ushort port)
    {
        var wq = new WaitQueue();
        TcpipError? tcpErr = stack.NewEndpoint(TcpProto.ProtocolNumber, Ipv4Proto.ProtocolNumber, wq, out IEndpoint? ep);
        if (tcpErr is not null)
        {
            throw new PortforwardException($"creating endpoint: {tcpErr}");
        }
        var n = new NetstackConn(ep!, port, wq);
        Entry waitEntry = Entry.NewChannelEntry(EventMask.WritableEvents, out Notification notify);
        wq.EventRegister(waitEntry);
        try
        {
            tcpErr = ep!.Connect(new FullAddress { Addr = Address.AddrFrom4(127, 0, 0, 1), Port = port });
            if (tcpErr is ErrConnectStarted)
            {
                notify.Receive();
                tcpErr = ep.LastError();
            }
        }
        finally
        {
            wq.EventUnregister(waitEntry);
        }
        if (tcpErr is not null)
        {
            throw new PortforwardException($"connecting endpoint: {tcpErr}");
        }
        return n;
    }

    public string Name() => $"netstack:port:{_port.ToString(CultureInfo.InvariantCulture)}";

    public Errno Read(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
    {
        n = 0;
        Entry? e = null;
        Notification? ch = null;
        try
        {
            var b = new SliceWriter(buf.AsMemory(offset, count));
            TcpipError? tcpErr = _ep.Read(b, default, out ReadResult res);
            while (tcpErr is ErrWouldBlock && !token.IsCancellationRequested)
            {
                if (e is null)
                {
                    e = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventIn | EventMask.EventHUp | EventMask.EventErr, out ch);
                    _wq.EventRegister(e);
                    tcpErr = _ep.Read(b, default, out res);
                    continue;
                }
                if (!cancel.Wait(ch!, token))
                {
                    return GoErr.EOF;
                }
                if (token.IsCancellationRequested)
                {
                    return Errno.ECANCELED;
                }
                tcpErr = _ep.Read(b, default, out res);
            }
            if (tcpErr is not null || res.Total == 0)
            {
                return GoErr.EOF;
            }
            n = (int)res.Total;
            return Errno.NOERRNO;
        }
        finally
        {
            if (e is not null)
            {
                _wq.EventUnregister(e);
            }
        }
    }

    public Errno Write(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
    {
        n = 0;
        Entry? e = null;
        Notification? ch = null;
        try
        {
            var b = new BytesPayloader(buf.AsMemory(offset, count));
            var opts = new Gvx.Tcpip.WriteOptions { Atomic = true };
            TcpipError? tcpErr = _ep.Write(b, opts, out long res);
            while (tcpErr is ErrWouldBlock && !token.IsCancellationRequested)
            {
                if (e is null)
                {
                    e = Entry.NewChannelEntry(EventMask.WritableEvents | EventMask.EventIn | EventMask.EventHUp | EventMask.EventErr, out ch);
                    _wq.EventRegister(e);
                    tcpErr = _ep.Write(b, opts, out res);
                    continue;
                }
                if (!cancel.Wait(ch!, token))
                {
                    return GoErr.EOF;
                }
                if (token.IsCancellationRequested)
                {
                    return Errno.ECANCELED;
                }
                tcpErr = _ep.Write(b, opts, out res);
            }
            if (tcpErr is not null)
            {
                return GoErr.EOF;
            }
            n = (int)res;
            return Errno.NOERRNO;
        }
        finally
        {
            if (e is not null)
            {
                _wq.EventUnregister(e);
            }
        }
    }

    public void Close(IContext ctx)
    {
        if (Interlocked.Exchange(ref _once, 1) == 0)
        {
            _ep.Close();
        }
    }
}

/// <summary>A port forwarding error with Go's message text.</summary>
public sealed class PortforwardException(string message, Errno errno = Errno.NOERRNO) : Exception(message)
{
    /// <summary>The errno behind the error, or NOERRNO.</summary>
    public Errno Errno { get; } = errno;
}
