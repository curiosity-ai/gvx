// Port of pkg/tcpip/link/tun/device.go and the tunEndpointRefs instantiation
// in tun_endpoint_refs.go (template pkg/refs/refs_template.go).
//
// Go's tunEndpoint embeds *channel.Endpoint and overrides some methods. The
// C# channel endpoint is sealed, so TunEndpoint wraps it and forwards the
// rest. The context arguments of Release and SetIff are unused in Go and
// dropped here.

using Gvx.Errors;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Link.Channel;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using ChannelEndpoint = Gvx.Tcpip.Link.Channel.Endpoint;
using H = Gvx.Tcpip.Header.Header;
using PacketSocketEndpoint = Gvx.Tcpip.Link.PacketSocket.Endpoint;
using RWMutex = Gvx.Sync.RWMutex;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Tcpip.Link.Tun;

/// <summary>Flags of a tun device (tun.Flags).</summary>
public record struct Flags
{
    /// <summary>The device is a TUN (layer 3) device.</summary>
    public bool TUN;

    /// <summary>The device is a TAP (layer 2) device.</summary>
    public bool TAP;

    /// <summary>Packets carry no packet information header.</summary>
    public bool NoPacketInfo;

    /// <summary>Creating a device that exists fails.</summary>
    public bool Exclusive;
}

/// <summary>An open /dev/net/tun of the sandbox (tun.Device).</summary>
public sealed class Device : INotification
{
    private const uint DefaultDevMtu = 1500;
    private const uint MaxMTU = 65535;
    private const long DefaultDevOutQueueLen = 1024;

    private RWMutex _mu;
    private TunEndpoint? _endpoint;
    private NotificationHandle? _notifyHandle;
    private Flags _flags;

    /// <summary>The waiter queue of the device (the embedded waiter.Queue).</summary>
    public WaiterQueue Queue { get; } = new();

    /// <summary>Registers a waiter (waiter.Queue.EventRegister).</summary>
    public void EventRegister(Entry e) => Queue.EventRegister(e);

    /// <summary>Unregisters a waiter (waiter.Queue.EventUnregister).</summary>
    public void EventUnregister(Entry e) => Queue.EventUnregister(e);

    /// <summary>Notifies waiters (waiter.Queue.Notify).</summary>
    public void Notify(EventMask mask) => Queue.Notify(mask);

    /// <summary>Makes the device survive closing its descriptors, or not (SetPersistent).</summary>
    public Errno SetPersistent(bool v)
    {
        _mu.Lock();
        try
        {
            if (_endpoint is null)
            {
                return Errno.EBADFD;
            }
            return _endpoint.SetPersistent(v);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Releases the device's endpoint (Release).</summary>
    public void Release()
    {
        _mu.Lock();
        try
        {
            if (_endpoint is not null)
            {
                _endpoint.Drain();
                _endpoint.RemoveNotify(_notifyHandle!);
                _endpoint.DecRef();
                _endpoint = null;
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Creates or attaches to the NIC named name (SetIff).</summary>
    public Errno SetIff(Gvx.Tcpip.Stack.Stack s, string name, Flags flags)
    {
        _mu.Lock();
        try
        {
            if (_endpoint is not null)
            {
                return Errno.EINVAL;
            }

            // Input validation.
            if ((flags.TAP && flags.TUN) || (!flags.TAP && !flags.TUN))
            {
                return Errno.EINVAL;
            }

            string prefix = flags.TAP ? "tap" : "tun";
            LinkEndpointCapabilities linkCaps = LinkEndpointCapabilities.CapabilitySaveRestore;
            if (flags.TAP)
            {
                linkCaps |= LinkEndpointCapabilities.CapabilityResolutionRequired;
            }

            Errno err = AttachOrCreateNIC(s, name, prefix, linkCaps, flags, out TunEndpoint? endpoint);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _endpoint = endpoint;
            _notifyHandle = endpoint!.AddNotify(this);
            _flags = flags;
            return Errno.NOERRNO;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private static Errno AttachOrCreateNIC(Gvx.Tcpip.Stack.Stack s, string name, string prefix, LinkEndpointCapabilities linkCaps, Flags flags, out TunEndpoint? endpoint)
    {
        while (true)
        {
            // 1. Attach to an existing endpoint of the same name.
            if (name != "" && !flags.Exclusive)
            {
                ILinkEndpoint? linkEP = s.GetLinkEndpointByName(name);
                if (linkEP is not null)
                {
                    if (linkEP is not PacketSocketEndpoint packetEndpoint || packetEndpoint.Child() is not TunEndpoint existing)
                    {
                        // Not a NIC created by tun device.
                        endpoint = null;
                        return Errno.EOPNOTSUPP;
                    }
                    if (!existing.TryIncRef())
                    {
                        // Race detected: NIC got deleted in between.
                        continue;
                    }
                    endpoint = existing;
                    return Errno.NOERRNO;
                }
            }

            // 2. Create a new NIC.
            NICID id = s.NextNICID();
            var created = new TunEndpoint(Channel.Channel.New(DefaultDevOutQueueLen, DefaultDevMtu, default), name, prefix == "tap");
            created.Inner.LinkEPCapabilities = linkCaps;
            if (created.Name == "")
            {
                created.Name = $"{prefix}{(int)id}";
            }
            Error? cerr = s.CreateNICWithOptions(id, PacketSocket.PacketSocket.New(created), new NICOptions
            {
                Name = created.Name,
                Kind = "tun",
                Multicast = true,
                MinMTU = H.IPv4MinimumMTU,
                MaxMTU = MaxMTU - created.MaxHeaderLength(),
            });
            switch (cerr)
            {
                case null:
                    endpoint = created;
                    return Errno.NOERRNO;
                case ErrDuplicateNICID:
                    // Race detected: a NIC has been created in between.
                    created.DecRef();
                    if (!flags.Exclusive)
                    {
                        continue;
                    }
                    endpoint = null;
                    return Errno.EEXIST;
                default:
                    created.DecRef();
                    endpoint = null;
                    return Errno.EINVAL;
            }
        }
    }

    /// <summary>The MTU of the device (MTU).</summary>
    public Errno MTU(out uint mtu)
    {
        mtu = 0;
        _mu.RLock();
        TunEndpoint? endpoint = _endpoint;
        _mu.RUnlock();
        if (endpoint is null)
        {
            return Errno.EBADFD;
        }
        if (!endpoint.IsAttached())
        {
            return Errno.EIO;
        }
        mtu = endpoint.MTU();
        return Errno.NOERRNO;
    }

    /// <summary>Injects one packet into the netstack (Write). n is the bytes consumed.</summary>
    public Errno Write(View data, out long n)
    {
        n = 0;
        _mu.RLock();
        TunEndpoint? endpoint = _endpoint;
        Flags flags = _flags;
        _mu.RUnlock();
        if (endpoint is null)
        {
            return Errno.EBADFD;
        }
        if (!endpoint.IsAttached())
        {
            return Errno.EIO;
        }

        long dataLen = data.Size;
        n = dataLen;
        View? pktInfoHdrView = null;
        View? ethHdrView = null;
        try
        {
            if (!flags.NoPacketInfo)
            {
                // Packet information.
                if (dataLen < Tun.PacketInfoHeaderSize)
                {
                    // Ignore bad packet.
                    return Errno.NOERRNO;
                }
                pktInfoHdrView = data.Clone();
                pktInfoHdrView.CapLength(Tun.PacketInfoHeaderSize);
                data.TrimFront(Tun.PacketInfoHeaderSize);
            }

            // Ethernet header (TAP only).
            if (flags.TAP)
            {
                if (data.Size < H.EthernetMinimumSize)
                {
                    // Ignore bad packet.
                    return Errno.NOERRNO;
                }
                ethHdrView = data.Clone();
                ethHdrView.CapLength(H.EthernetMinimumSize);
                data.TrimFront(H.EthernetMinimumSize);
            }

            // Try to determine network protocol number, default zero.
            NetworkProtocolNumber protocol = 0;
            if (pktInfoHdrView is not null)
            {
                protocol = new PacketInfoHeader(pktInfoHdrView.AsSlice()).Protocol();
            }
            else if (ethHdrView is not null)
            {
                protocol = new Header.Ethernet(ethHdrView.AsSlice()).Type();
            }
            else if (flags.TUN)
            {
                // TUN interface with IFF_NO_PI enabled, thus we need to determine
                // protocol from version field.
                if (data.Size == 0)
                {
                    return Errno.NOERRNO;
                }
                int version = data.AsSlice()[0] >> 4;
                if (version == 4)
                {
                    protocol = H.IPv4ProtocolNumber;
                }
                else if (version == 6)
                {
                    protocol = H.IPv6ProtocolNumber;
                }
            }

            int ethLen = ethHdrView?.Size ?? 0;
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = ethLen,
                Payload = Gvx.Buffer.MakeWithView(data.Clone()),
            });
            try
            {
                if (ethHdrView is not null)
                {
                    ethHdrView.AsSlice().CopyTo(pkt.LinkHeader().Push(ethLen));
                }
                else
                {
                    pkt.LinkHeader().Push(0);
                }
                endpoint.InjectInbound(protocol, pkt);
            }
            finally
            {
                pkt.DecRef();
            }
            return Errno.NOERRNO;
        }
        finally
        {
            pktInfoHdrView?.Release();
            ethHdrView?.Release();
        }
    }

    /// <summary>Reads one outbound packet (Read). Returns EWOULDBLOCK (EAGAIN) when none is queued.</summary>
    public Errno Read(out View? v)
    {
        v = null;
        _mu.RLock();
        TunEndpoint? endpoint = _endpoint;
        bool noPacketInfo = _flags.NoPacketInfo;
        _mu.RUnlock();
        if (endpoint is null)
        {
            return Errno.EBADFD;
        }

        PacketBuffer? pkt = endpoint.Read();
        if (pkt is null)
        {
            return Errno.EWOULDBLOCK;
        }
        v = EncodePkt(pkt, noPacketInfo);
        pkt.DecRef();
        return Errno.NOERRNO;
    }

    // Encodes an outbound packet, with a packet information header unless noPacketInfo (encodePkt).
    private static View EncodePkt(PacketBuffer pkt, bool noPacketInfo)
    {
        if (noPacketInfo)
        {
            return pkt.ToView();
        }
        View view = View.New(Tun.PacketInfoHeaderSize + pkt.Size());
        view.Grow(Tun.PacketInfoHeaderSize);
        new PacketInfoHeader(view.AsSlice()).Encode(new PacketInfoFields { Protocol = pkt.NetworkProtocolNumber });
        View pktView = pkt.ToView();
        view.Write(pktView.AsSlice());
        pktView.Release();
        return view;
    }

    /// <summary>The name of the attached NIC, or empty (Name).</summary>
    public string Name()
    {
        _mu.RLock();
        try
        {
            return _endpoint?.Name ?? "";
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The flags given to SetIff (Flags).</summary>
    public Flags Flags()
    {
        _mu.RLock();
        Flags f = _flags;
        _mu.RUnlock();
        return f;
    }

    /// <summary>Readable when packets are queued; always writable (Readiness).</summary>
    public EventMask Readiness(EventMask mask)
    {
        if ((mask & EventMask.ReadableEvents) != 0)
        {
            _mu.RLock();
            TunEndpoint? endpoint = _endpoint;
            _mu.RUnlock();
            if (endpoint is not null && endpoint.NumQueued() == 0)
            {
                mask &= ~EventMask.ReadableEvents;
            }
        }
        return mask & (EventMask.ReadableEvents | EventMask.WritableEvents);
    }

    /// <summary>Notifies readers that a packet is queued (WriteNotify).</summary>
    public void WriteNotify() => Notify(EventMask.ReadableEvents);
}

/// <summary>The link endpoint of a tun device (tun.tunEndpoint).</summary>
public sealed class TunEndpoint : ILinkEndpoint, IGSOEndpoint
{
    private readonly Lock _mu = new();
    private Action? _onCloseAction;
    private bool _persistent;
    private bool _closed;
    private long _refs = 1;

    internal TunEndpoint(ChannelEndpoint inner, string name, bool isTap)
    {
        Inner = inner;
        Name = name;
        IsTap = isTap;
    }

    /// <summary>The channel endpoint Go embeds.</summary>
    public ChannelEndpoint Inner { get; }

    /// <summary>The NIC name.</summary>
    public string Name { get; internal set; }

    /// <summary>Whether this is a TAP endpoint.</summary>
    public bool IsTap { get; }

    /// <summary>The reference count (ReadRefs).</summary>
    public long ReadRefs() => Interlocked.Read(ref _refs);

    /// <summary>Takes a reference (IncRef). Throws on a released endpoint, as Go panics.</summary>
    public void IncRef()
    {
        if (Interlocked.Increment(ref _refs) <= 1)
        {
            throw new InvalidOperationException("Incrementing non-positive count on tun.tunEndpoint");
        }
    }

    /// <summary>Takes a reference unless the count is zero (TryIncRef).</summary>
    public bool TryIncRef()
    {
        long v = Interlocked.Read(ref _refs);
        while (v > 0)
        {
            long old = Interlocked.CompareExchange(ref _refs, v + 1, v);
            if (old == v)
            {
                return true;
            }
            v = old;
        }
        return false;
    }

    /// <summary>Drops a reference; the last one closes the endpoint (DecRef).</summary>
    public void DecRef()
    {
        long v = Interlocked.Decrement(ref _refs);
        if (v < 0)
        {
            throw new InvalidOperationException("Decrementing non-positive ref count on tun.tunEndpoint");
        }
        if (v == 0)
        {
            Close();
        }
    }

    internal Errno SetPersistent(bool v)
    {
        _mu.Enter();
        if (_closed)
        {
            _mu.Exit();
            return Errno.EBADFD;
        }
        if (_persistent == v)
        {
            _mu.Exit();
            return Errno.NOERRNO;
        }
        if (v)
        {
            IncRef();
        }
        _persistent = v;
        _mu.Exit();
        if (!v)
        {
            DecRef();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Closes the endpoint once (Close).</summary>
    public void Close()
    {
        _mu.Enter();
        if (_closed)
        {
            _mu.Exit();
            return;
        }
        _closed = true;
        bool decref = _persistent;
        _persistent = false;
        Action? action = _onCloseAction;
        _onCloseAction = null;
        _mu.Exit();
        if (decref)
        {
            DecRef();
        }
        action?.Invoke();
        Inner.Close();
    }

    /// <summary>Sets the action Close runs (SetOnCloseAction).</summary>
    public void SetOnCloseAction(Action? action)
    {
        lock (_mu)
        {
            _onCloseAction = action;
        }
    }

    /// <summary>Ether for TAP, None for TUN (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => IsTap ? Header.ARPHardwareType.ARPHardwareEther : Header.ARPHardwareType.ARPHardwareNone;

    /// <summary>Pushes an ethernet header on TAP endpoints (AddHeader).</summary>
    public void AddHeader(PacketBuffer pkt)
    {
        if (!IsTap)
        {
            return;
        }
        var eth = new Header.Ethernet(pkt.LinkHeader().Push(H.EthernetMinimumSize));
        eth.Encode(new EthernetFields
        {
            SrcAddr = pkt.EgressRoute.LocalLinkAddress,
            DstAddr = pkt.EgressRoute.RemoteLinkAddress,
            Type = pkt.NetworkProtocolNumber,
        });
    }

    /// <summary>14 for TAP, 0 for TUN (MaxHeaderLength).</summary>
    public ushort MaxHeaderLength() => IsTap ? (ushort)H.EthernetMinimumSize : (ushort)0;

    // The rest forwards to the embedded channel endpoint.

    /// <inheritdoc/>
    public uint MTU() => Inner.MTU();

    /// <inheritdoc/>
    public void SetMTU(uint mtu) => Inner.SetMTU(mtu);

    /// <inheritdoc/>
    public LinkAddress LinkAddress() => Inner.LinkAddress();

    /// <inheritdoc/>
    public void SetLinkAddress(LinkAddress addr) => Inner.SetLinkAddress(addr);

    /// <inheritdoc/>
    public LinkEndpointCapabilities Capabilities() => Inner.Capabilities();

    /// <inheritdoc/>
    public void Attach(INetworkDispatcher? dispatcher) => Inner.Attach(dispatcher);

    /// <inheritdoc/>
    public bool IsAttached() => Inner.IsAttached();

    /// <inheritdoc/>
    public void Wait() => Inner.Wait();

    /// <inheritdoc/>
    public bool ParseHeader(PacketBuffer pkt) => Inner.ParseHeader(pkt);

    /// <inheritdoc/>
    public Error? WritePackets(PacketBufferList pkts, out long n) => Inner.WritePackets(pkts, out n);

    /// <inheritdoc/>
    public uint GSOMaxSize() => Inner.GSOMaxSize();

    /// <inheritdoc/>
    public SupportedGSO SupportedGSO() => Inner.SupportedGSO();

    /// <summary>Reads an outbound packet (channel.Endpoint.Read).</summary>
    public PacketBuffer? Read() => Inner.Read();

    /// <summary>Drops the queued outbound packets (channel.Endpoint.Drain).</summary>
    public long Drain() => Inner.Drain();

    /// <summary>The number of queued outbound packets (channel.Endpoint.NumQueued).</summary>
    public long NumQueued() => Inner.NumQueued();

    /// <summary>Delivers an inbound packet (channel.Endpoint.InjectInbound).</summary>
    public void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt) => Inner.InjectInbound(protocol, pkt);

    /// <summary>Registers a write notification (channel.Endpoint.AddNotify).</summary>
    public NotificationHandle AddNotify(INotification notify) => Inner.AddNotify(notify);

    /// <summary>Removes a write notification (channel.Endpoint.RemoveNotify).</summary>
    public void RemoveNotify(NotificationHandle handle) => Inner.RemoveNotify(handle);
}
