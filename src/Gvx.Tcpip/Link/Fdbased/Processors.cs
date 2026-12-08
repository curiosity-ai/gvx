// Port of pkg/tcpip/link/fdbased/processors.go.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Sleep;
using Gvx.Tcpip.Hash.Jenkins;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Link.Fdbased;

/// <summary>Delivers the packets of some connections through GRO (fdbased.processor).</summary>
internal sealed class Processor
{
    public readonly Lock Mu = new();
    public PacketBufferList Pkts;
    public Endpoint E = null!;
    public readonly GRO Gro = new();
    public readonly Sleeper Sleeper = new();
    public readonly Waker PacketWaker = new();
    public readonly Waker CloseWaker = new();

    // The processor loop of a multi-processor manager (start).
    public void Start(CountdownEvent wg)
    {
        try
        {
            while (true)
            {
                Waker? w = Sleeper.Fetch(true);
                if (ReferenceEquals(w, PacketWaker))
                {
                    DeliverPackets();
                }
                else if (ReferenceEquals(w, CloseWaker))
                {
                    lock (Mu)
                    {
                        Pkts.Reset();
                    }
                    return;
                }
            }
        }
        finally
        {
            wg.Signal();
        }
    }

    // Moves the queued packets through GRO to the endpoint's dispatcher (deliverPackets).
    public void DeliverPackets()
    {
        Gro.Dispatcher = E.DispatcherLocked();
        if (Gro.Dispatcher is null)
        {
            lock (Mu)
            {
                Pkts.Reset();
            }
            return;
        }

        Mu.Enter();
        while (Pkts.Len() > 0)
        {
            PacketBuffer pkt = Pkts.PopFront()!;
            Mu.Exit();
            Gro.Enqueue(pkt);
            pkt.DecRef();
            Mu.Enter();
        }
        Mu.Exit();
        Gro.Flush();
    }
}

/// <summary>Spreads inbound packets over processors by connection (fdbased.processorManager).</summary>
internal sealed class ProcessorManager
{
    private readonly Processor[] _processors;
    private readonly uint _seed;
    private readonly CountdownEvent _wg;
    private readonly bool[] _ready;

    public ProcessorManager(Options opts, Endpoint e)
    {
        _seed = Gvx.Rand.Uint32();
        int n = checked((int)opts.ProcessorsPerChannel);
        _ready = new bool[n];
        _processors = new Processor[n];
        _wg = new CountdownEvent(n);
        for (int i = 0; i < n; i++)
        {
            var p = new Processor { E = e };
            p.Sleeper.AddWaker(p.PacketWaker);
            p.Sleeper.AddWaker(p.CloseWaker);
            p.Gro.Init(opts.GRO);
            _processors[i] = p;
        }
    }

    // Starts a thread per processor when there is more than one (start).
    public void Start()
    {
        if (_processors.Length <= 1)
        {
            return;
        }
        foreach (Processor p in _processors)
        {
            new Thread(() => p.Start(_wg)) { IsBackground = true, Name = "fdbased-processor" }.Start();
        }
    }

    // Hashes the connection of a packet with the manager's seed (connectionHash).
    private uint ConnectionHash(scoped in ConnectionID cid)
    {
        Span<byte> payload = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(payload, cid.SrcPort);
        BinaryPrimitives.WriteUInt16LittleEndian(payload[2..], cid.DstPort);
        var h = new Sum32(_seed);
        h.Write(payload);
        h.Write(cid.SrcAddr);
        h.Write(cid.DstAddr);
        return h.Hash();
    }

    // Queues pkt on the processor of its connection (queuePacket).
    public void QueuePacket(PacketBuffer pkt, bool hasEthHeader)
    {
        uint pIdx = 0;
        if (_processors.Length > 1 || !hasEthHeader)
        {
            bool nonConnectionPkt = TcpipConnectionID(pkt, out ConnectionID cid);
            if (!hasEthHeader)
            {
                if (nonConnectionPkt)
                {
                    // If there's no eth header this should be a standard tcpip packet. If
                    // it isn't the packet is invalid so drop it.
                    return;
                }
                pkt.NetworkProtocolNumber = cid.Proto;
            }
            if (_processors.Length > 1 && !nonConnectionPkt)
            {
                pIdx = ConnectionHash(cid) % (uint)_processors.Length;
            }
        }

        Processor p = _processors[pIdx];
        lock (p.Mu)
        {
            p.Pkts.PushBack(pkt.IncRef());
        }
        _ready[pIdx] = true;
    }

    private ref struct ConnectionID
    {
        public ReadOnlySpan<byte> SrcAddr;
        public ReadOnlySpan<byte> DstAddr;
        public ushort SrcPort;
        public ushort DstPort;
        public NetworkProtocolNumber Proto;
    }

    // Returns the connection of a TCP/IP packet; true means not a connection packet (tcpipConnectionID).
    private static bool TcpipConnectionID(PacketBuffer pkt, out ConnectionID cid)
    {
        cid = default;
        if (!pkt.Data().PullUp(1, out Span<byte> h))
        {
            return true;
        }

        const int tcpSrcDstPortLen = 4;
        switch (H.IPVersion(h))
        {
            case H.IPv4Version:
            {
                int hdrLen = new IPv4(h).HeaderLength();
                if (hdrLen < H.IPv4MinimumSize)
                {
                    return true;
                }
                if (!pkt.Data().PullUp(hdrLen + tcpSrcDstPortLen, out h))
                {
                    return true;
                }
                var ipHdr = new IPv4(h[..hdrLen]);
                Span<byte> tcpHdr = h[hdrLen..][..tcpSrcDstPortLen];
                cid.SrcAddr = ipHdr.SourceAddressSlice();
                cid.DstAddr = ipHdr.DestinationAddressSlice();
                // All fragment packets need to be processed by the same goroutine, so
                // only record the TCP ports if this is not a fragment packet.
                if (ipHdr.IsValid(pkt.Data().Size()) && !ipHdr.More() && ipHdr.FragmentOffset() == 0)
                {
                    cid.SrcPort = BinaryPrimitives.ReadUInt16BigEndian(tcpHdr);
                    cid.DstPort = BinaryPrimitives.ReadUInt16BigEndian(tcpHdr[2..]);
                }
                cid.Proto = H.IPv4ProtocolNumber;
                break;
            }
            case H.IPv6Version:
            {
                if (!pkt.Data().PullUp(H.IPv6FixedHeaderSize + tcpSrcDstPortLen, out h))
                {
                    return true;
                }
                var ipHdr = new IPv6(h);
                cid.SrcAddr = ipHdr.SourceAddressSlice();
                cid.DstAddr = ipHdr.DestinationAddressSlice();
                cid.Proto = H.IPv6ProtocolNumber;

                // First check if there are any extension headers.
                if (!H.IsExtensionHeader(ipHdr.NextHeader()))
                {
                    Span<byte> tcpHdr = h[H.IPv6FixedHeaderSize..][..tcpSrcDstPortLen];
                    cid.SrcPort = BinaryPrimitives.ReadUInt16BigEndian(tcpHdr);
                    cid.DstPort = BinaryPrimitives.ReadUInt16BigEndian(tcpHdr[2..]);
                }
                else
                {
                    // Walk the extension headers; skip the ports of fragments. The later
                    // PullUp may move the data, so keep copies of the addresses.
                    cid.SrcAddr = cid.SrcAddr.ToArray();
                    cid.DstAddr = cid.DstAddr.ToArray();
                    Gvx.Buffer dataBuf = pkt.Data().ToBuffer();
                    dataBuf.TrimFront(H.IPv6MinimumSize);
                    IPv6PayloadIterator it = H.MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)ipHdr.NextHeader(), dataBuf);
                    try
                    {
                        bool isFragment = false;
                        while (true)
                        {
                            GoError? err = it.Next(out IPv6PayloadHeader? hdr, out bool done);
                            if (done || err is not null)
                            {
                                break;
                            }
                            if (hdr is IPv6FragmentExtHdr fh && !fh.IsAtomic())
                            {
                                isFragment = true;
                            }
                            hdr!.Release();
                        }
                        if (!isFragment)
                        {
                            int off = (int)it.HeaderOffset();
                            if (!pkt.Data().PullUp(off + tcpSrcDstPortLen, out h))
                            {
                                return true;
                            }
                            Span<byte> tcpHdr = h[off..][..tcpSrcDstPortLen];
                            cid.SrcPort = BinaryPrimitives.ReadUInt16BigEndian(tcpHdr);
                            cid.DstPort = BinaryPrimitives.ReadUInt16BigEndian(tcpHdr[2..]);
                        }
                    }
                    finally
                    {
                        it.Release();
                    }
                }
                break;
            }
            default:
                return true;
        }
        return false;
    }

    // Stops the processor threads (close).
    public void Close()
    {
        if (_processors.Length < 2)
        {
            return;
        }
        foreach (Processor p in _processors)
        {
            p.CloseWaker.Assert();
        }
    }

    // Wakes the processors with queued packets, or delivers inline with one processor (wakeReady).
    public void WakeReady()
    {
        for (int i = 0; i < _ready.Length; i++)
        {
            if (!_ready[i])
            {
                continue;
            }
            Processor p = _processors[i];
            if (_processors.Length > 1)
            {
                p.PacketWaker.Assert();
            }
            else
            {
                p.DeliverPackets();
            }
            _ready[i] = false;
        }
    }
}
