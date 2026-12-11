// Port of pkg/tcpip/link/vxlan/socket.go: the netstack UDP socket that VXLAN
// links of one stack, protocol, and port share. A reader thread replaces the
// reader goroutine.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using SyncNotification = Gvx.Sync.Notification;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Tcpip.Link.Vxlan;

/// <summary>A UDP socket shared by the links of one VNI space (vxlan.udpSocket).</summary>
internal sealed class UdpSocket
{
    private const long ReceiveBufferSize = 4 << 20;

    // sockets: the open sockets per stack, keyed by protocol and port. The table lock is
    // s_socketsMu, as Go's sockets mutex.
    private static readonly Lock s_socketsMu = new();
    private static readonly ConditionalWeakTable<StackT, Dictionary<(NetworkProtocolNumber, ushort), UdpSocket>> s_sockets = [];

    private readonly StackT _stack;
    private readonly (NetworkProtocolNumber Proto, ushort Port) _key;
    private IEndpoint _ep = null!;
    private readonly WaiterQueue _wq = new();
    private int _stopped;
    private readonly SyncNotification _done = new();
    private readonly ManualResetEventSlim _exited = new();
    private readonly Lock _mu = new();
    private readonly Dictionary<uint, Endpoint> _links = [];
    private int _refs;

    private UdpSocket(StackT s, (NetworkProtocolNumber, ushort) key)
    {
        _stack = s;
        _key = key;
    }

    // Returns the socket for e's protocol and port, opening it on first use (acquireSocket).
    public static GoError? Acquire(StackT stk, Endpoint e, out UdpSocket? sock)
    {
        sock = null;
        var key = (e.Proto, e.Cfg.Port);
        lock (s_socketsMu)
        {
            Dictionary<(NetworkProtocolNumber, ushort), UdpSocket> m = s_sockets.GetOrCreateValue(stk);
            if (!m.TryGetValue(key, out UdpSocket? s))
            {
                GoError? err = Open(stk, key, out s);
                if (err is not null)
                {
                    return err;
                }
                m[key] = s!;
            }
            lock (s!._mu)
            {
                if (s._links.ContainsKey(e.Cfg.VNI))
                {
                    if (s._refs == 0)
                    {
                        s.Stop();
                        m.Remove(key);
                    }
                    return Vxlan.ErrDuplicate;
                }
                s._links[e.Cfg.VNI] = e;
                s._refs++;
            }
            sock = s;
            return null;
        }
    }

    // Binds a netstack UDP endpoint to the port and starts the reader (openSocket).
    private static GoError? Open(StackT stk, (NetworkProtocolNumber Proto, ushort Port) key, out UdpSocket? sock)
    {
        sock = null;
        var s = new UdpSocket(stk, key);
        Error? terr = stk.NewEndpoint(Gvx.Tcpip.Transport.Udp.Udp.ProtocolNumber, key.Proto, s._wq, out IEndpoint? ep);
        if (terr is not null)
        {
            return new StackError(terr);
        }
        if (key.Proto == H.IPv6ProtocolNumber)
        {
            ep!.SocketOptions().SetV6Only(true);
        }
        ep!.SocketOptions().SetReceiveBufferSize(ReceiveBufferSize, false);
        if (ep.Bind(new FullAddress { Port = key.Port }) is { } berr)
        {
            ep.Close();
            return new StackError(berr);
        }
        s._ep = ep;
        new Thread(s.Run) { IsBackground = true, Name = "vxlan-socket" }.Start();
        sock = s;
        return null;
    }

    // Wakes the reader and closes the endpoint once (stop).
    private void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 0)
        {
            _done.Notify();
            _ep.Close();
        }
    }

    // Stops every socket of stk and waits for the readers (CloseStack).
    public static void CloseStack(StackT stk)
    {
        var closing = new List<UdpSocket>();
        lock (s_socketsMu)
        {
            if (s_sockets.TryGetValue(stk, out Dictionary<(NetworkProtocolNumber, ushort), UdpSocket>? m))
            {
                foreach (UdpSocket s in m.Values)
                {
                    s.Stop();
                    closing.Add(s);
                }
                m.Clear();
            }
        }
        foreach (UdpSocket s in closing)
        {
            s._exited.Wait();
        }
    }

    // Forgets a socket whose reader ended and unregisters its links (evictClosed).
    private void EvictClosed()
    {
        var links = new List<Endpoint>();
        lock (s_socketsMu)
        {
            if (s_sockets.TryGetValue(_stack, out Dictionary<(NetworkProtocolNumber, ushort), UdpSocket>? m)
                && m.TryGetValue(_key, out UdpSocket? cur) && ReferenceEquals(cur, this))
            {
                m.Remove(_key);
            }
            lock (_mu)
            {
                links.AddRange(_links.Values);
                _links.Clear();
                _refs = 0;
            }
        }
        foreach (Endpoint e in links)
        {
            Vxlan.DeleteNIC(e.StackRef, e.Cfg.ID);
        }
    }

    // Drops e from the socket; the last link stops it (release).
    public void Release(Endpoint e)
    {
        bool last;
        lock (s_socketsMu)
        {
            lock (_mu)
            {
                if (_links.TryGetValue(e.Cfg.VNI, out Endpoint? cur) && ReferenceEquals(cur, e))
                {
                    _links.Remove(e.Cfg.VNI);
                    _refs--;
                }
                last = _refs == 0;
            }
            if (last)
            {
                if (s_sockets.TryGetValue(_stack, out Dictionary<(NetworkProtocolNumber, ushort), UdpSocket>? m))
                {
                    m.Remove(_key);
                }
                Stop();
            }
        }
        if (last)
        {
            _exited.Wait();
        }
    }

    private sealed class SliceWriter : Gvx.Io.IWriter
    {
        public byte[] B = new byte[2048];
        public int N;

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            if (N + p.Length > B.Length)
            {
                Array.Resize(ref B, Math.Max(B.Length * 2, N + p.Length));
            }
            p.CopyTo(B.AsSpan(N));
            N += p.Length;
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    // Reads datagrams and hands them to the links until stopped (run).
    private void Run()
    {
        try
        {
            Entry we = Entry.NewChannelEntry(EventMask.ReadableEvents, out SyncNotification notify);
            _wq.EventRegister(we);
            try
            {
                var w = new SliceWriter();
                while (true)
                {
                    w.N = 0;
                    Error? err = _ep.Read(w, new ReadOptions { NeedRemoteAddr = true }, out ReadResult res);
                    if (err is not null)
                    {
                        if (err is not ErrWouldBlock)
                        {
                            return;
                        }
                        if (SyncNotification.ReceiveAny(notify, _done, -1) == 1)
                        {
                            return;
                        }
                        continue;
                    }
                    Deliver(w.B.AsSpan(0, w.N), res.RemoteAddr.Addr);
                }
            }
            finally
            {
                _wq.EventUnregister(we);
            }
        }
        finally
        {
            EvictClosed();
            _exited.Set();
        }
    }

    // Routes one datagram to the link of its VNI (deliver).
    private void Deliver(ReadOnlySpan<byte> payload, Address src)
    {
        if (payload.Length < Vxlan.HeaderLen)
        {
            return;
        }
        uint vni = (uint)(payload[4] << 16 | payload[5] << 8 | payload[6]);
        Endpoint? e;
        lock (_mu)
        {
            _links.TryGetValue(vni, out e);
        }
        if (e is null)
        {
            return;
        }
        if (Vxlan.ParseHeader(payload, e.Cfg.GBP, out _, out ReadOnlySpan<byte> frame))
        {
            e.Receive(frame, src);
        }
    }
}
