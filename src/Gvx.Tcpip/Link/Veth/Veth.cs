// Port of pkg/tcpip/link/veth/veth.go and save_restore_xplat.go.
//
// Go's backlog is a buffered channel drained by a goroutine. Here it is a
// bounded BlockingCollection drained by a background thread. A Go channel of
// size 0 takes a packet only when the goroutine waits for one; this port
// gives such a backlog room for one packet.

using System.Collections.Concurrent;
using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Veth;

/// <summary>A queued packet for an endpoint (veth.vethPacket).</summary>
internal readonly record struct VethPacket(Endpoint E, NetworkProtocolNumber Protocol, PacketBuffer Pkt);

/// <summary>The state the two ends share (veth.veth).</summary>
internal sealed class VethPair
{
    // The packets of every pair that are queued or being delivered. Go's
    // synctest.Wait waits for the delivering goroutine; tests that replay a
    // bubble wait until this is zero.
    private static long s_inFlight;

    /// <summary>The packets of all pairs that are queued or being delivered.</summary>
    internal static long InFlight => Interlocked.Read(ref s_inFlight);

    internal static void AddInFlight(long n) => Interlocked.Add(ref s_inFlight, n);

    internal RWMutex Mu;
    internal bool Closed;
    internal BlockingCollection<VethPacket>? BacklogQueue;
    internal uint Mtu;
    internal readonly Endpoint[] Endpoints = new Endpoint[2];

    internal void Close()
    {
        Mu.Lock();
        bool closed = Closed;
        Closed = true;
        Mu.Unlock();
        if (closed)
        {
            return;
        }
        foreach (Endpoint e in Endpoints)
        {
            Action? action = e.TakeOnCloseAction();
            action?.Invoke();
        }
        BacklogQueue?.CompleteAdding();
    }

    internal void StartDrain(BlockingCollection<VethPacket> q)
    {
        var t = new Thread(() =>
        {
            foreach (VethPacket p in q.GetConsumingEnumerable())
            {
                try
                {
                    p.E.InjectInbound(p.Protocol, p.Pkt);
                    p.Pkt.DecRef();
                }
                finally
                {
                    AddInFlight(-1);
                }
            }
        })
        { IsBackground = true, Name = "veth" };
        t.Start();
    }
}

/// <summary>One end of a virtual ethernet pair (veth.Endpoint).</summary>
public sealed class Endpoint : ILinkEndpoint, IGSOEndpoint
{
    private Endpoint _peer = null!;
    private readonly VethPair _veth;
    private RWMutex _mu;
    private INetworkDispatcher? _dispatcher;
    private LinkAddress _linkAddr;
    private Action? _onCloseAction;

    private Endpoint(VethPair veth, LinkAddress linkAddr)
    {
        _veth = veth;
        _linkAddr = linkAddr;
    }

    /// <summary>Creates a connected pair with random link addresses (NewPair).</summary>
    internal static (Endpoint, Endpoint) NewPair(uint mtu, uint backlogQueueSize)
    {
        var veth = new VethPair
        {
            BacklogQueue = new BlockingCollection<VethPacket>(Math.Max(1, (int)backlogQueueSize)),
            Mtu = mtu,
        };
        var a = new Endpoint(veth, Tcpip.GetRandMacAddr());
        var b = new Endpoint(veth, Tcpip.GetRandMacAddr());
        a._peer = b;
        b._peer = a;
        veth.Endpoints[0] = a;
        veth.Endpoints[1] = b;
        veth.StartDrain(veth.BacklogQueue);
        return (a, b);
    }

    /// <summary>The peer, the pair, the dispatcher, and the link address, for checkpoints.</summary>
    internal (Endpoint Peer, VethPair Veth, INetworkDispatcher? Dispatcher, LinkAddress LinkAddr) SaveFields()
    {
        _mu.RLock();
        try
        {
            return (_peer, _veth, _dispatcher, _linkAddr);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>
    /// A loaded pair without its backlog, which Restore starts (Go: the
    /// stateify load of veth and its endpoints).
    /// </summary>
    internal static (Endpoint, Endpoint) LoadPair(uint mtu, bool closed, LinkAddress a, LinkAddress b)
    {
        var veth = new VethPair { Mtu = mtu, Closed = closed };
        var ea = new Endpoint(veth, a);
        var eb = new Endpoint(veth, b);
        ea._peer = eb;
        eb._peer = ea;
        veth.Endpoints[0] = ea;
        veth.Endpoints[1] = eb;
        return (ea, eb);
    }

    internal Action? TakeOnCloseAction()
    {
        _mu.Lock();
        Action? a = _onCloseAction;
        _onCloseAction = null;
        _mu.Unlock();
        return a;
    }

    /// <summary>Closes both ends (Close).</summary>
    public void Close() => _veth.Close();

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
        bool a = _dispatcher is not null;
        _mu.RUnlock();
        return a;
    }

    public uint MTU()
    {
        _veth.Mu.RLock();
        uint m = _veth.Mtu;
        _veth.Mu.RUnlock();
        return m;
    }

    public void SetMTU(uint mtu)
    {
        _veth.Mu.Lock();
        _veth.Mtu = mtu;
        _veth.Mu.Unlock();
    }

    public LinkEndpointCapabilities Capabilities() =>
        LinkEndpointCapabilities.CapabilityRXChecksumOffload | LinkEndpointCapabilities.CapabilitySaveRestore | LinkEndpointCapabilities.CapabilityTXChecksumOffload;

    public uint GSOMaxSize() => Tcpip.GVisorGSOMaxSize;

    public SupportedGSO SupportedGSO() => Stack.SupportedGSO.GVisorGSOSupported;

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

    /// <summary>Queues deep copies of the packets for the peer (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        n = 0;
        _veth.Mu.RLock();
        try
        {
            if (_veth.Closed)
            {
                return null;
            }
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                Gvx.Buffer payload = pkt.ToBuffer();
                PacketBuffer newPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = payload.DeepClone() });
                payload.Release();
                VethPair.AddInFlight(1);
                if (!_veth.BacklogQueue!.TryAdd(new VethPacket(_peer, pkt.NetworkProtocolNumber, newPkt)))
                {
                    VethPair.AddInFlight(-1);
                    newPkt.DecRef();
                    return ErrNoBufferSpace.Instance;
                }
                n++;
            }
            return null;
        }
        finally
        {
            _veth.Mu.RUnlock();
        }
    }

    public void Wait()
    {
    }

    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareNone;

    public void AddHeader(PacketBuffer pkt)
    {
    }

    public bool ParseHeader(PacketBuffer pkt) => true;

    public void SetOnCloseAction(Action? action)
    {
        _mu.Lock();
        _onCloseAction = action;
        _mu.Unlock();
    }

    /// <summary>Restarts the backlog after a restore when none runs (Restore).</summary>
    public void Restore()
    {
        VethPair v = _veth;
        v.Mu.Lock();
        if (v.Closed || v.BacklogQueue is not null)
        {
            v.Mu.Unlock();
            return;
        }
        var q = new BlockingCollection<VethPacket>(Veth.DefaultBacklogSize);
        v.BacklogQueue = q;
        v.Mu.Unlock();
        v.StartDrain(q);
    }
}

/// <summary>Functions and constants of package veth.</summary>
public static class Veth
{
    /// <summary>The default size of the backlog queue (DefaultBacklogSize).</summary>
    public const int DefaultBacklogSize = 1000;

    /// <summary>Creates a connected pair (NewPair).</summary>
    public static (Endpoint, Endpoint) NewPair(uint mtu, uint backlogQueueSize) => Endpoint.NewPair(mtu, backlogQueueSize);
}
