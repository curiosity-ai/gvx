// Port of pkg/netbackend/udp_sessions.go, udp_sendbuf_darwin.go,
// udp_sendbuf_other.go, and the datagram pumps of nat_forwarder.go
// (pumpDatagrams, relayDatagrams): the activity clock that ends idle UDP
// relays and the bounded table of NAT UDP sessions.
//
// Go reads time.Now; the port reads DateTime.UtcNow, the clock gonet
// deadlines use.

using System.Net.Sockets;
using Gvx.Errors;

namespace Gvx.Netbackend;

/// <summary>
/// The last activity of a UDP relay in both directions. An in-flight send
/// keeps both directions alive, including time spent waiting for bandwidth (activityClock).
/// </summary>
internal sealed class ActivityClock
{
    private readonly Lock _mu = new();
    private long _last = DateTime.UtcNow.Ticks;
    private int _pending;
    private bool _stopped;
    private GoContext? _ctx;
    private Action? _cancel;

    public bool BeginSend()
    {
        lock (_mu)
        {
            if (_stopped)
            {
                return false;
            }
            _pending++;
            return true;
        }
    }

    public void FinishSend(bool attempted)
    {
        lock (_mu)
        {
            _pending--;
            if (attempted)
            {
                _last = DateTime.UtcNow.Ticks;
            }
        }
    }

    public bool SendContext(GoContext ctx, out GoContext? sendCtx)
    {
        lock (_mu)
        {
            sendCtx = null;
            if (_stopped)
            {
                return false;
            }
            _ctx ??= GoContext.WithCancel(ctx, out _cancel);
            sendCtx = _ctx;
            return true;
        }
    }

    /// <summary>The read deadline for idle (in nanoseconds), as a UTC DateTime.</summary>
    public DateTime Deadline(long idle)
    {
        lock (_mu)
        {
            long idleTicks = idle / 100;
            long deadline = _last + idleTicks;
            if (_pending != 0)
            {
                long now = DateTime.UtcNow.Ticks;
                if (now >= deadline)
                {
                    return new DateTime(now + idleTicks, DateTimeKind.Utc);
                }
            }
            return new DateTime(deadline, DateTimeKind.Utc);
        }
    }

    public bool Expire(long idle)
    {
        lock (_mu)
        {
            if (!_stopped && _pending == 0 && (DateTime.UtcNow.Ticks - _last) * 100 >= idle)
            {
                _stopped = true;
            }
            return _stopped;
        }
    }

    public void Stop()
    {
        Action? cancel;
        lock (_mu)
        {
            _stopped = true;
            cancel = _cancel;
            _cancel = null;
        }
        cancel?.Invoke();
    }

    public (long Last, bool Pending) LastActivity()
    {
        lock (_mu)
        {
            return (_last, _pending != 0);
        }
    }
}

/// <summary>One relayed UDP flow of the guest (udpSession).</summary>
internal sealed class UdpSession(INetConn guest, INetConn host, ActivityClock clock)
{
    public readonly INetConn Guest = guest;
    public readonly INetConn Host = host;
    public readonly ActivityClock Clock = clock;

    public void Close()
    {
        Clock.Stop();
        Guest.Close();
        Host.Close();
    }
}

/// <summary>
/// Bounds the count of live UDP sessions. A new session in a full table
/// evicts the session with the oldest datagram (udpSessionTable).
/// </summary>
internal sealed class UdpSessionTable(long max)
{
    private readonly Lock _mu = new();
    private readonly HashSet<UdpSession> _sessions = [];

    public void Add(UdpSession s)
    {
        UdpSession? victim = null;
        lock (_mu)
        {
            if (_sessions.Count >= max)
            {
                long oldest = 0;
                bool pending = false;
                // Go walks a map; any minimum is one of its outcomes.
                foreach (UdpSession c in _sessions)
                {
                    (long last, bool inFlight) = c.Clock.LastActivity();
                    if (victim is null || (pending && !inFlight) || (pending == inFlight && last < oldest))
                    {
                        victim = c;
                        oldest = last;
                        pending = inFlight;
                    }
                }
                _sessions.Remove(victim!);
            }
            _sessions.Add(s);
        }
        victim?.Close();
    }

    public void Remove(UdpSession s)
    {
        lock (_mu)
        {
            _sessions.Remove(s);
        }
    }

    public int Len()
    {
        lock (_mu)
        {
            return _sessions.Count;
        }
    }
}

/// <summary>
/// Writes relayed datagrams to one side. An unshaped datagram goes straight
/// to the connection, so the relay allocates nothing per datagram.
/// </summary>
internal sealed class DatagramSender(GoContext ctx, ActivityClock clock, BandwidthShaper? shaper, BandwidthDirection dir, INetConn dst)
{
    public GoError? Send(byte[] buf, int n)
    {
        if (!shaper.Enabled(dir))
        {
            return Write(buf, n).Err;
        }
        return Shaped(buf, n);
    }

    // A closure is allocated on entry to the method that holds it, so the
    // shaped path lives in its own method.
    private GoError? Shaped(byte[] buf, int n) => UdpRelay.SendRelayDatagram(ctx, clock, shaper, dir, n, () => Write(buf, n));

    private (int N, GoError? Err) Write(byte[] buf, int n)
    {
        if (ctx.Err() is not null)
        {
            return (0, NetConns.ErrClosed);
        }
        GoError? err = dst is GonetUdpNetConn g ? g.Write(buf.AsMemory(0, n), out int w) : dst.Write(buf.AsSpan(0, n), out w);
        return (w, err);
    }
}

/// <summary>The UDP relay pumps of pkg/netbackend.</summary>
internal static class UdpRelay
{
    /// <summary>maxUDPDatagram: the largest UDP payload that a relay reads.</summary>
    public const int MaxUDPDatagram = 65535;

    /// <summary>maxTransientUDPErrors: consecutive read errors that end a UDP session.</summary>
    public const int MaxTransientUDPErrors = 8;

    private const int UdpSendBufferBytes = 1 << 17;

    /// <summary>widenUDPSend: macOS raises the send buffer of a UDP socket; other hosts do nothing.</summary>
    public static void WidenUDPSend(object c)
    {
        if (!OperatingSystem.IsMacOS())
        {
            return;
        }
        Socket? s = c switch
        {
            SocketNetConn sc => sc.Socket,
            Socket so => so,
            _ => null,
        };
        try
        {
            if (s is not null)
            {
                s.SendBufferSize = UdpSendBufferBytes;
            }
        }
        catch (SocketException)
        {
        }
    }

    /// <summary>
    /// pumpDatagrams: reads datagrams from src and passes each to send until
    /// the session expires or src closes.
    /// </summary>
    public static void PumpDatagrams(INetConn src, Func<byte[], int, GoError?> send, ActivityClock clock, long idle)
    {
        byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(MaxUDPDatagram);
        try
        {
            int transient = 0;
            while (true)
            {
                if (src.SetReadDeadline(clock.Deadline(idle)) is not null)
                {
                    return;
                }
                GoError? err = src is GonetUdpNetConn g ? g.Read(buf.AsMemory(0, MaxUDPDatagram), out int n) : src.Read(buf.AsSpan(0, MaxUDPDatagram), out n);
                if (err is not null)
                {
                    if (err.Is(NetConns.ErrClosed) || err.Is(GoError.EOF))
                    {
                        return;
                    }
                    if (NetConns.IsTimeout(err))
                    {
                        if (clock.Expire(idle))
                        {
                            return;
                        }
                    }
                    else if (++transient >= MaxTransientUDPErrors)
                    {
                        return;
                    }
                    continue;
                }
                transient = 0;
                if (!clock.BeginSend())
                {
                    return;
                }
                err = send(buf, n);
                clock.FinishSend(!(err is not null && (err.Is(Bandwidth.ErrQueueFull) || err.Is(NetConns.ErrClosed))));
                if (err is not null && err.Is(NetConns.ErrClosed))
                {
                    return;
                }
            }
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>sendRelayDatagram: writes one datagram, through the shaper when it is enabled.</summary>
    public static GoError? SendRelayDatagram(GoContext ctx, ActivityClock clock, BandwidthShaper? shaper, BandwidthDirection dir, int n, Func<(int, GoError?)> write)
    {
        if (!shaper.Enabled(dir))
        {
            return write().Item2;
        }
        if (!clock.SendContext(ctx, out GoContext? sendCtx))
        {
            return NetConns.ErrClosed;
        }
        (_, GoError? err) = shaper.ShapeDatagram(sendCtx!, dir, n, write);
        if (sendCtx!.Err() is not null)
        {
            return NetConns.ErrClosed;
        }
        return err;
    }

    /// <summary>
    /// relayDatagramsWithClock: relays datagrams between guestConn and
    /// hostConn until both directions idle, either closes, or ctx ends.
    /// </summary>
    public static void RelayDatagrams(GoContext ctx, INetConn guestConn, INetConn hostConn, long idle, ActivityClock clock, BandwidthShaper? shaper)
    {
        int once = 0;
        void CloseBoth()
        {
            if (Interlocked.Exchange(ref once, 1) == 0)
            {
                clock.Stop();
                guestConn.Close();
                hostConn.Close();
            }
        }
        Func<bool> stop = ctx.AfterFunc(CloseBoth);
        try
        {
            void Pump(BandwidthDirection dir, INetConn dst, INetConn src)
            {
                try
                {
                    PumpDatagrams(src, new DatagramSender(ctx, clock, shaper, dir, dst).Send, clock, idle);
                }
                finally
                {
                    CloseBoth();
                }
            }
            var t = new Thread(() => Pump(BandwidthDirection.TX, hostConn, guestConn)) { IsBackground = true, Name = "netbe-udp-tx" };
            t.Start();
            Pump(BandwidthDirection.RX, guestConn, hostConn);
            t.Join();
        }
        finally
        {
            stop();
        }
    }
}
