// Port of pkg/tcpip/link/channel/channel.go.
//
// Go's queue is a buffered channel. Here a lock-protected ring stands in for
// it: Write never blocks, Read polls, and ReadContext waits until a packet
// arrives, the queue closes, or the token cancels. As with a Go channel of
// size 0, a write to a zero-size queue succeeds only when a reader waits.

using System.Threading;
using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Channel;

/// <summary>Notified when a packet is written to the queue (channel.Notification).</summary>
public interface INotification
{
    /// <summary>Called when a packet is written to the queue.</summary>
    void WriteNotify();
}

/// <summary>A registered notification (channel.NotificationHandle).</summary>
public sealed class NotificationHandle
{
    internal NotificationHandle(INotification n) => N = n;

    internal readonly INotification N;
}

/// <summary>The packet queue of a channel endpoint (channel.queue).</summary>
internal sealed class PacketQueue
{
    private readonly object _cmu = new();
    private readonly int _capacity;
    private readonly Queue<PacketBuffer> _c = new();
    private int _waitingReaders;

    // _mu guards _notify and _closed.
    private RWMutex _mu;
    private NotificationHandle[] _notify = [];
    private bool _closed;

    internal PacketQueue(int capacity) => _capacity = capacity;

    /// <summary>Closes the queue; later writes fail (Close).</summary>
    internal void Close()
    {
        _mu.Lock();
        _closed = true;
        _mu.Unlock();
        lock (_cmu)
        {
            Monitor.PulseAll(_cmu);
        }
    }

    /// <summary>The next packet, or null without blocking (Read).</summary>
    internal PacketBuffer? Read()
    {
        lock (_cmu)
        {
            return _c.TryDequeue(out PacketBuffer? p) ? p : null;
        }
    }

    /// <summary>The next packet; waits until one arrives, the queue closes, or ct cancels (ReadContext).</summary>
    internal PacketBuffer? ReadContext(CancellationToken ct)
    {
        // A queued packet needs no cancellation registration.
        if (Read() is { } ready)
        {
            return ready;
        }
        using CancellationTokenRegistration reg = ct.Register(static s =>
        {
            object m = s!;
            lock (m)
            {
                Monitor.PulseAll(m);
            }
        }, _cmu);
        lock (_cmu)
        {
            _waitingReaders++;
            try
            {
                while (true)
                {
                    if (_c.TryDequeue(out PacketBuffer? p))
                    {
                        return p;
                    }
                    if (ct.IsCancellationRequested || IsClosed())
                    {
                        return null;
                    }
                    Monitor.Wait(_cmu);
                }
            }
            finally
            {
                _waitingReaders--;
            }
        }
    }

    private bool IsClosed()
    {
        _mu.RLock();
        bool c = _closed;
        _mu.RUnlock();
        return c;
    }

    /// <summary>Queues a clone of pkt without blocking (Write).</summary>
    internal Error? Write(PacketBuffer pkt)
    {
        _mu.RLock();
        if (_closed)
        {
            _mu.RUnlock();
            return ErrClosedForSend.Instance;
        }

        bool wrote = false;
        PacketBuffer p = pkt.Clone();
        lock (_cmu)
        {
            if (_c.Count < _capacity || _c.Count < _waitingReaders)
            {
                _c.Enqueue(p);
                wrote = true;
                Monitor.Pulse(_cmu);
            }
        }
        if (!wrote)
        {
            p.DecRef();
        }
        NotificationHandle[] notify = _notify;
        _mu.RUnlock();

        if (wrote)
        {
            foreach (NotificationHandle h in notify)
            {
                h.N.WriteNotify();
            }
            return null;
        }
        return ErrNoBufferSpace.Instance;
    }

    /// <summary>The number of queued packets (Num).</summary>
    internal int Num()
    {
        lock (_cmu)
        {
            return _c.Count;
        }
    }

    internal NotificationHandle AddNotify(INotification notify)
    {
        _mu.Lock();
        try
        {
            var h = new NotificationHandle(notify);
            _notify = [.. _notify, h];
            return h;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    internal void RemoveNotify(NotificationHandle handle)
    {
        _mu.Lock();
        _notify = Array.FindAll(_notify, h => h != handle);
        _mu.Unlock();
    }

    /// <summary>The capacity of the queue (Go: cap(q.c)).</summary>
    internal int Capacity => _capacity;

    /// <summary>
    /// The queued packets, the notifications, and whether the queue is closed,
    /// for a checkpoint (Go: saveC and the saved fields). The packets stay
    /// queued unless the queue is closed, as saveC puts them back.
    /// </summary>
    internal (PacketBuffer[] Packets, NotificationHandle[] Notify, bool Closed) Save()
    {
        _mu.Lock();
        try
        {
            lock (_cmu)
            {
                PacketBuffer[] pkts = [.. _c];
                if (_closed)
                {
                    _c.Clear();
                }
                return (pkts, _notify, _closed);
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Queues the saved packets of a checkpoint and closes a closed queue (Go: loadC and afterLoad).</summary>
    internal void Load(IEnumerable<PacketBuffer> packets, bool closed)
    {
        lock (_cmu)
        {
            foreach (PacketBuffer p in packets)
            {
                _c.Enqueue(p);
            }
        }
        if (closed)
        {
            Close();
        }
    }
}

/// <summary>
/// A link endpoint that queues outbound packets for the user to read and
/// lets the user inject inbound packets (channel.Endpoint).
/// </summary>
public sealed class Endpoint : ILinkEndpoint, IGSOEndpoint
{
    /// <summary>The capabilities of the endpoint (LinkEPCapabilities).</summary>
    public LinkEndpointCapabilities LinkEPCapabilities;

    /// <summary>The GSO kind of the endpoint (SupportedGSOKind).</summary>
    public SupportedGSO SupportedGSOKind;

    private RWMutex _mu;
    private INetworkDispatcher? _dispatcher;
    private LinkAddress _linkAddr;
    private uint _mtu;
    private readonly PacketQueue _q;

    internal Endpoint(int size, uint mtu, LinkAddress linkAddr)
    {
        _q = new PacketQueue(size);
        _mtu = mtu;
        _linkAddr = linkAddr;
    }

    /// <summary>Closes the queue and drops the queued packets (Close).</summary>
    public void Close()
    {
        _q.Close();
        Drain();
    }

    /// <summary>The next outbound packet, or null (Read). The caller owns its reference.</summary>
    public PacketBuffer? Read() => _q.Read();

    /// <summary>The next outbound packet; waits until one arrives or ct cancels (ReadContext).</summary>
    public PacketBuffer? ReadContext(CancellationToken ct) => _q.ReadContext(ct);

    /// <summary>Drops every queued packet and returns their number (Drain).</summary>
    public long Drain()
    {
        long c = 0;
        for (PacketBuffer? pkt = Read(); pkt is not null; pkt = Read())
        {
            pkt.DecRef();
            c++;
        }
        return c;
    }

    /// <summary>The number of queued outbound packets (NumQueued).</summary>
    public long NumQueued() => _q.Num();

    /// <summary>Delivers an inbound packet to the dispatcher (InjectInbound).</summary>
    public void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        d?.DeliverNetworkPacket(protocol, pkt);
    }

    public void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        _dispatcher = dispatcher;
        _mu.Unlock();
    }

    public bool IsAttached()
    {
        _mu.RLock();
        try
        {
            return _dispatcher is not null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public uint MTU()
    {
        _mu.RLock();
        uint m = _mtu;
        _mu.RUnlock();
        return m;
    }

    public void SetMTU(uint mtu)
    {
        _mu.Lock();
        _mtu = mtu;
        _mu.Unlock();
    }

    public LinkEndpointCapabilities Capabilities() => LinkEPCapabilities;

    public uint GSOMaxSize() => 1 << 15;

    public SupportedGSO SupportedGSO() => SupportedGSOKind;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _linkAddr;
        _mu.RUnlock();
        return a;
    }

    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        _linkAddr = addr;
        _mu.Unlock();
    }

    /// <summary>Queues clones of the packets. Stops at a full queue (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        n = 0;
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            Error? err = _q.Write(pkt);
            if (err is not null)
            {
                if (err is not ErrNoBufferSpace && n == 0)
                {
                    return err;
                }
                break;
            }
            n++;
        }
        return null;
    }

    public void Wait()
    {
    }

    /// <summary>Registers a write notification (AddNotify).</summary>
    public NotificationHandle AddNotify(INotification notify) => _q.AddNotify(notify);

    /// <summary>Removes a write notification (RemoveNotify).</summary>
    public void RemoveNotify(NotificationHandle handle) => _q.RemoveNotify(handle);

    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareNone;

    public void AddHeader(PacketBuffer pkt)
    {
    }

    public bool ParseHeader(PacketBuffer pkt) => true;

    public void SetOnCloseAction(Action? action)
    {
    }

    /// <summary>The packet queue, for checkpoints.</summary>
    internal PacketQueue Queue => _q;

    /// <summary>The dispatcher, the link address, and the MTU, for checkpoints.</summary>
    internal (INetworkDispatcher? Dispatcher, LinkAddress LinkAddr, uint Mtu) SaveFields()
    {
        _mu.RLock();
        try
        {
            return (_dispatcher, _linkAddr, _mtu);
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}

/// <summary>Functions of package channel.</summary>
public static class Channel
{
    /// <summary>Creates an endpoint with a queue of size packets (New).</summary>
    public static Endpoint New(long size, uint mtu, LinkAddress linkAddr) => new((int)size, mtu, linkAddr);
}
