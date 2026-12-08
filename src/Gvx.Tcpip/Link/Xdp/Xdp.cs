// Port of pkg/tcpip/link/xdp/endpoint.go.
//
// Go's Attach(nil) takes the write lock and then calls IsAttached, which
// takes the read lock, so it deadlocks; and its dispatch loop treats a stop
// as "continue", so it never ends. The port stops and waits for the dispatch
// thread like fdbased does. See docs/port/divergences.md.

using System.Threading;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Link.Fdbased;
using Gvx.Tcpip.Stack;
using ControlBlock = Gvx.Xdp.ControlBlock;
using H = Gvx.Tcpip.Header.Header;
using RWMutex = Gvx.Sync.RWMutex;
using StopFd = Gvx.Tcpip.Link.StopFD.StopFD;
using XDPDesc = Gvx.Xdp.XDPDesc;
using XdpOpts = Gvx.Xdp.Opts;
using XdpPkg = Gvx.Xdp.Xdp;

namespace Gvx.Tcpip.Link.Xdp;

/// <summary>Options of an AF_XDP endpoint (xdp.Options).</summary>
public sealed class Options
{
    /// <summary>The AF_XDP socket.</summary>
    public int FD;

    /// <summary>Called when the dispatch loop ends.</summary>
    public Action<Error?>? ClosedFunc;

    /// <summary>The link address of the endpoint.</summary>
    public LinkAddress Address;

    /// <summary>Adds CapabilitySaveRestore.</summary>
    public bool SaveRestore;

    /// <summary>Adds CapabilityTXChecksumOffload.</summary>
    public bool TXChecksumOffload;

    /// <summary>Adds CapabilityRXChecksumOffload.</summary>
    public bool RXChecksumOffload;

    /// <summary>The interface index of the device.</summary>
    public long InterfaceIndex;

    /// <summary>Whether this endpoint binds the socket; otherwise another process does.</summary>
    public bool Bind;

    /// <summary>Generic receive offload (unused, as in Go).</summary>
    public bool GRO;

    /// <summary>The RX queue the socket is attached to.</summary>
    public uint QueueID;
}

/// <summary>A link endpoint backed by an AF_XDP socket (xdp.endpoint).</summary>
public sealed class Endpoint : ILinkEndpoint
{
    private readonly int _fd;
    private readonly LinkEndpointCapabilities _caps;
    private readonly Action<Error?>? _closed;
    private RWMutex _mu;
    private INetworkDispatcher? _networkDispatcher;
    private Thread? _thread;
    private readonly ControlBlock _control;
    private StopFd _stopFD;
    private LinkAddress _addr;

    /// <summary>Creates an endpoint over a set-up control block. Tests pass rings in plain memory.</summary>
    internal Endpoint(int fd, ControlBlock control, StopFd stopFD, LinkEndpointCapabilities caps, Action<Error?>? closed, LinkAddress addr)
    {
        _fd = fd;
        _control = control;
        _stopFD = stopFD;
        _caps = caps;
        _closed = closed;
        _addr = addr;
    }

    /// <summary>The control block of the socket.</summary>
    internal ControlBlock Control => _control;

    /// <summary>
    /// Starts the thread that reads packets and dispatches them, or with a null
    /// dispatcher stops it and waits (Attach).
    /// </summary>
    public void Attach(INetworkDispatcher? networkDispatcher)
    {
        _mu.Lock();
        if (networkDispatcher is null && _networkDispatcher is not null)
        {
            _stopFD.Stop();
            _mu.Unlock();
            Wait();
            _mu.Lock();
            _networkDispatcher = null;
            _mu.Unlock();
            return;
        }
        if (networkDispatcher is not null && _networkDispatcher is null)
        {
            _networkDispatcher = networkDispatcher;
            _thread = new Thread(DispatchLoop) { IsBackground = true, Name = "xdp-dispatch" };
            _thread.Start();
        }
        _mu.Unlock();
    }

    private void DispatchLoop()
    {
        var views = new List<View>();
        while (true)
        {
            Error? err = Dispatch(views, out bool cont);
            if (err is not null || !cont)
            {
                _closed?.Invoke(err);
                return;
            }
        }
    }

    /// <summary>Reports whether a dispatcher is attached (IsAttached).</summary>
    public bool IsAttached()
    {
        _mu.RLock();
        bool a = _networkDispatcher is not null;
        _mu.RUnlock();
        return a;
    }

    /// <summary>Returns the fixed MTU (MTU).</summary>
    public uint MTU() => Xdp.MTU;

    /// <summary>Has no effect (SetMTU).</summary>
    public void SetMTU(uint mtu)
    {
    }

    /// <summary>Returns the capabilities (Capabilities).</summary>
    public LinkEndpointCapabilities Capabilities() => _caps;

    /// <summary>Returns the Ethernet header length (MaxHeaderLength).</summary>
    public ushort MaxHeaderLength() => H.EthernetMinimumSize;

    /// <summary>Returns the link address (LinkAddress).</summary>
    public LinkAddress LinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _addr;
        _mu.RUnlock();
        return a;
    }

    /// <summary>Sets the link address (SetLinkAddress).</summary>
    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        _addr = addr;
        _mu.Unlock();
    }

    /// <summary>Waits for the dispatch thread to end (Wait).</summary>
    public void Wait() => Volatile.Read(ref _thread)?.Join();

    /// <summary>Adds an Ethernet header (AddHeader).</summary>
    public void AddHeader(PacketBuffer pkt)
    {
        var eth = new Header.Ethernet(pkt.LinkHeader().Push(H.EthernetMinimumSize));
        eth.Encode(new EthernetFields
        {
            SrcAddr = pkt.EgressRoute.LocalLinkAddress,
            DstAddr = pkt.EgressRoute.RemoteLinkAddress,
            Type = pkt.NetworkProtocolNumber,
        });
    }

    /// <summary>Consumes the Ethernet header (ParseHeader).</summary>
    public bool ParseHeader(PacketBuffer pkt) => pkt.LinkHeader().Consume(H.EthernetMinimumSize, out _);

    /// <summary>Returns ARPHardwareEther (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareEther;

    /// <summary>
    /// Copies the packets into UMEM frames and posts them to the TX ring
    /// (WritePackets). Without room for all of them it writes none.
    /// </summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        ReadOnlySpan<PacketBuffer> list = pkts.AsSlice();
        int count = list.Length;
        // Callers come through fifo, which sends at most fifo.BatchSize packets.
        Span<XDPDesc> batch = count <= Qdisc.Fifo.Fifo.BatchSize ? stackalloc XDPDesc[Qdisc.Fifo.Fifo.BatchSize] : new XDPDesc[count];
        Gvx.Xdp.Umem umem = _control.UMEM;
        umem.Lock();
        _control.Completion.FreeAll(umem);
        uint nReserved = _control.TX.Reserve(umem, (uint)count, out uint index);
        if (nReserved == 0)
        {
            umem.Unlock();
            n = 0;
            return ErrNoBufferSpace.Instance;
        }
        // Allocate UMEM space up front.
        for (int i = 0; i < count; i++)
        {
            batch[i] = new XDPDesc(umem.AllocFrame(), (uint)list[i].Size());
        }
        for (int i = 0; i < count; i++)
        {
            Span<byte> frame = umem.Get(batch[i]);
            (ViewList views, int pktOffset) = list[i].AsViewList();
            View? view = views.Front;
            for (; view is not null && pktOffset >= view.Size; view = view.Next)
            {
                pktOffset -= view.Size;
            }
            int offset = 0;
            ReadOnlySpan<byte> first = view!.AsSlice()[pktOffset..];
            first.CopyTo(frame[offset..]);
            offset += first.Length;
            for (view = view.Next; view is not null; view = view.Next)
            {
                ReadOnlySpan<byte> s = view.AsSlice();
                s.CopyTo(frame[offset..]);
                offset += s.Length;
            }
            _control.TX.Set(index + (uint)i, batch[i]);
        }
        // Notify the kernel that there are packets to write.
        _control.TX.Notify();
        umem.Unlock();
        n = count;
        return null;
    }

    /// <summary>
    /// Waits for the socket and delivers received packets until stopped
    /// (dispatch). Returns whether to continue.
    /// </summary>
    internal Error? Dispatch(List<View> views, out bool cont)
    {
        while (true)
        {
            bool stopped = Gvx.Rawfile.Rawfile.BlockingPollUntilStopped(_stopFD.EFD, _fd, 0x1 | 0x8 /* POLLIN|POLLERR */, out Errno errno);
            if (errno != Errno.NOERRNO)
            {
                if (errno == Errno.EINTR)
                {
                    continue;
                }
                cont = !stopped;
                return Tcpip.TranslateErrno(errno);
            }
            if (stopped)
            {
                cont = false;
                return null;
            }
            DrainRX(views);
        }
    }

    /// <summary>Delivers packets until the RX ring is empty (the inner loop of dispatch).</summary>
    internal void DrainRX(List<View> views)
    {
        Gvx.Xdp.Umem umem = _control.UMEM;
        while (true)
        {
            uint nReceived = _control.RX.Peek(out uint rxIndex);
            if (nReceived == 0)
            {
                return;
            }
            views.Clear();
            // Copy the packets out quickly so the frames go back to the kernel.
            umem.Lock();
            for (uint i = 0; i < nReceived; i++)
            {
                XDPDesc descriptor = _control.RX.Get(rxIndex + i);
                Span<byte> data = umem.Get(descriptor);
                views.Add(View.NewWithData(data));
                umem.FreeFrame(descriptor.Addr);
            }
            _control.Fill.FillAll(umem);
            umem.Unlock();

            _mu.RLock();
            INetworkDispatcher? d = _networkDispatcher;
            _mu.RUnlock();
            for (int i = 0; i < (int)nReceived; i++)
            {
                View view = views[i];
                NetworkProtocolNumber netProto = new Header.Ethernet(view.AsSlice()).Type();
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithView(view) });
                // AF_XDP packets always have a link header.
                if (!ParseHeader(pkt))
                {
                    throw new InvalidOperationException("ParseHeader(_) must succeed");
                }
                d!.DeliverNetworkPacket(netProto, pkt);
                pkt.DecRef();
            }
            _control.RX.Release(nReceived);
        }
    }

    /// <summary>Closes the stop descriptor (Close). The stack calls it after Attach(null).</summary>
    public void Close()
    {
        _mu.Lock();
        _stopFD.Close();
        _mu.Unlock();
    }

    /// <summary>Has no effect (SetOnCloseAction).</summary>
    public void SetOnCloseAction(Action? action)
    {
    }
}

/// <summary>Functions and constants of package xdp (link endpoints).</summary>
public static class Xdp
{
    /// <summary>Sized so packets fit in a 2048-byte XDP frame (MTU).</summary>
    public const uint MTU = 1500;

    /// <summary>Creates an endpoint from an AF_XDP socket (New). Errors throw IOException with Go's text.</summary>
    public static ILinkEndpoint New(Options opts)
    {
        LinkEndpointCapabilities caps = LinkEndpointCapabilities.CapabilityResolutionRequired;
        if (opts.RXChecksumOffload)
        {
            caps |= LinkEndpointCapabilities.CapabilityRXChecksumOffload;
        }
        if (opts.TXChecksumOffload)
        {
            caps |= LinkEndpointCapabilities.CapabilityTXChecksumOffload;
        }
        if (opts.SaveRestore)
        {
            caps |= LinkEndpointCapabilities.CapabilitySaveRestore;
        }
        Errno err = FdbasedHost.SetNonblock(opts.FD);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"unix.SetNonblock({opts.FD}) failed: {err.HostMessage()}");
        }
        StopFd stopFD = StopFd.New();

        // A 2 MiB UMEM of 1024 frames, as the PACKET_MMAP dispatcher uses.
        // Each queue has 512 descriptors, so RX and TX cannot starve each other.
        const uint FrameSize = 2048;
        const uint UmemSize = 1 << 21;
        const uint NFrames = UmemSize / FrameSize;
        var xdpOpts = new XdpOpts { NFrames = NFrames, FrameSize = FrameSize, NDescriptors = NFrames / 2, Bind = opts.Bind };
        ControlBlock control;
        try
        {
            control = XdpPkg.NewFromSocket(opts.FD, (uint)opts.InterfaceIndex, opts.QueueID, xdpOpts);
        }
        catch (IOException e)
        {
            stopFD.Close();
            throw new IOException($"failed to create AF_XDP dispatcher: {e.Message}");
        }
        var ep = new Endpoint(opts.FD, control, stopFD, caps, opts.ClosedFunc, opts.Address);
        control.UMEM.Lock();
        control.Fill.FillAll(control.UMEM);
        control.UMEM.Unlock();
        return ep;
    }
}
