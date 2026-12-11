// Port of pkg/tcpip/link/vxlan/vxlan.go.
//
// Go tracks transmit nesting per goroutine id; the port tracks it per
// thread. Go keys its registries on weak stack pointers; the port uses
// ConditionalWeakTable. Save and restore of the endpoint (beforeSave,
// afterLoad, Restore) are not ported, as for the stack.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using RWMutex = Gvx.Sync.RWMutex;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Link.Vxlan;

/// <summary>The configuration of a VXLAN link (vxlan.Config).</summary>
public sealed record class Config
{
    /// <summary>The NIC id of the link itself.</summary>
    public NICID ID { get; set; }

    /// <summary>The VXLAN network identifier.</summary>
    public uint VNI { get; set; }

    /// <summary>The UDP port; 0 means DefaultPort.</summary>
    public ushort Port { get; set; }

    /// <summary>The local underlay address; empty means any.</summary>
    public Address Local { get; set; }

    /// <summary>The default remote; empty means none.</summary>
    public Address Group { get; set; }

    /// <summary>The underlay NIC for the initial MTU.</summary>
    public NICID Link { get; set; }

    /// <summary>The TTL of encapsulated packets; 0 means DefaultTTL.</summary>
    public byte TTL { get; set; }

    /// <summary>The TOS of encapsulated packets.</summary>
    public byte TOS { get; set; }

    /// <summary>1 sets the don't-fragment bit.</summary>
    public byte DF { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool TTLInherit { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public uint Label { get; set; }

    /// <summary>Learn source MACs from received frames.</summary>
    public bool Learning { get; set; }

    /// <summary>Seconds before learned entries expire; 0 never.</summary>
    public uint AgeingSeconds { get; set; }

    /// <summary>The most FDB entries; 0 means no limit.</summary>
    public uint Limit { get; set; }

    /// <summary>The source port range; both zero means the default range.</summary>
    public ushort PortLow { get; set; }

    /// <summary>The source port range; both zero means the default range.</summary>
    public ushort PortHigh { get; set; }

    /// <summary>Compute UDP checksums over IPv4.</summary>
    public bool UDPCsum { get; set; }

    /// <summary>Send zero UDP checksums over IPv6.</summary>
    public bool UDPZeroCsum6Tx { get; set; }

    /// <summary>Netlink attributes, stored only.</summary>
    public bool UDPZeroCsum6Rx { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool Proxy { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool RSC { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool L2Miss { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool L3Miss { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool RemcsumTx { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool RemcsumRx { get; set; }

    /// <summary>Netlink attribute, stored only.</summary>
    public bool RemcsumNoPartial { get; set; }

    /// <summary>Accept the group-based policy extension on receive.</summary>
    public bool GBP { get; set; }

    /// <summary>The MTU; 0 derives it from the underlay.</summary>
    public uint MTU { get; set; }

    /// <summary>The link address; empty picks a random one.</summary>
    public LinkAddress Address { get; set; }

    /// <summary>The largest MTU the underlay allows (MaxMTU).</summary>
    public uint MaxMTU() => IPv6() ? Vxlan.MaxPacket - Vxlan.Overhead6 : Vxlan.MaxPacket - Vxlan.Overhead4;

    /// <summary>Reports whether the underlay is IPv6 (IPv6).</summary>
    public bool IPv6() => Local.Len() == H.IPv6AddressSize || Group.Len() == H.IPv6AddressSize;

    internal Address AnyAddress() => IPv6() ? Gvx.Tcpip.Address.AddrFrom16(new byte[16]) : Gvx.Tcpip.Address.AddrFrom4(0, 0, 0, 0);
}

/// <summary>A netstack error from the UDP socket (vxlan.StackError).</summary>
public sealed class StackError(Error err) : GoError("vxlan: " + err.ToString())
{
    /// <summary>The netstack error.</summary>
    public Error Err { get; } = err;
}

/// <summary>Package-level constants, errors, and functions of pkg/tcpip/link/vxlan.</summary>
public static class Vxlan
{
    /// <summary>The Linux default UDP port of VXLAN (DefaultPort).</summary>
    public const ushort DefaultPort = 8472;

    /// <summary>The largest VNI (MaxVNI).</summary>
    public const uint MaxVNI = (1 << 24) - 1;

    /// <summary>The default ageing time in seconds (DefaultAgeing).</summary>
    public const uint DefaultAgeing = 300;

    /// <summary>The default TTL (DefaultTTL).</summary>
    public const byte DefaultTTL = 64;

    /// <summary>The encapsulation overhead over IPv4 (Overhead4).</summary>
    public const uint Overhead4 = 50;

    /// <summary>The encapsulation overhead over IPv6 (Overhead6).</summary>
    public const uint Overhead6 = 70;

    /// <summary>The smallest MTU (MinMTU).</summary>
    public const uint MinMTU = 68;

    internal const uint MaxPacket = 65535;
    internal const int MaxTransmitNesting = 8;
    internal const int HeaderLen = 8;
    internal const byte FlagVNI = 0x08;
    internal const byte FlagGBP = 0x80;
    internal const byte GbpFlags2 = 0x48;
    internal const uint DefaultPortLow = 32768;
    internal const uint DefaultPortHigh = 60999;

    /// <summary>NUD_REACHABLE.</summary>
    public const ushort NUDReachable = 0x02;

    /// <summary>NUD_NOARP.</summary>
    public const ushort NUDNoARP = 0x40;

    /// <summary>NUD_PERMANENT.</summary>
    public const ushort NUDPermanent = 0x80;

    /// <summary>NTF_SELF.</summary>
    public const byte NTFSelf = 0x02;

    /// <summary>The MTU is outside the range of the link (ErrBadMTU).</summary>
    public static readonly GoError ErrBadMTU = new("vxlan: MTU is outside the range of the link");

    /// <summary>Another link has the same VNI and port (ErrDuplicate).</summary>
    public static readonly GoError ErrDuplicate = new("vxlan: another link has the same VNI and port");

    /// <summary>The FDB entry exists (ErrExists).</summary>
    public static readonly GoError ErrExists = new("vxlan: FDB entry exists");

    /// <summary>The FDB entry does not exist (ErrNotFound).</summary>
    public static readonly GoError ErrNotFound = new("vxlan: FDB entry not found");

    /// <summary>The FDB operation does not apply to the entry (ErrNotSupported).</summary>
    public static readonly GoError ErrNotSupported = new("vxlan: FDB operation not supported for the entry");

    /// <summary>The remote address family does not match the link (ErrBadAddress).</summary>
    public static readonly GoError ErrBadAddress = new("vxlan: remote address family does not match the link");

    /// <summary>The FDB state is neither permanent nor reachable (ErrBadState).</summary>
    public static readonly GoError ErrBadState = new("vxlan: FDB state is neither permanent nor reachable");

    /// <summary>The FDB is full (ErrNoSpace).</summary>
    public static readonly GoError ErrNoSpace = new("vxlan: FDB is full");

    internal static readonly LinkAddress ZeroMAC = new([0, 0, 0, 0, 0, 0]);

    /// <summary>The clock of the forwarding tables, in Unix nanoseconds (Go: time.Now).</summary>
    public static Func<long> Now { get; set; } = () => (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;

    // NICs that are VXLAN links, per stack, so transmit never loops into one.
    private static readonly ConditionalWeakTable<StackT, HashSet<NICID>> s_vxlanNICs = [];

    [ThreadStatic]
    private static int t_transmitNesting;

    internal static void AddNIC(StackT s, NICID id)
    {
        HashSet<NICID> set = s_vxlanNICs.GetOrCreateValue(s);
        lock (set)
        {
            set.Add(id);
        }
    }

    internal static void DeleteNIC(StackT? s, NICID id)
    {
        if (s is not null && s_vxlanNICs.TryGetValue(s, out HashSet<NICID>? set))
        {
            lock (set)
            {
                set.Remove(id);
            }
        }
    }

    internal static bool IsNIC(StackT s, NICID id)
    {
        if (!s_vxlanNICs.TryGetValue(s, out HashSet<NICID>? set))
        {
            return false;
        }
        lock (set)
        {
            return set.Contains(id);
        }
    }

    internal static bool EnterTransmit()
    {
        if (t_transmitNesting >= MaxTransmitNesting)
        {
            return false;
        }
        t_transmitNesting++;
        return true;
    }

    internal static void LeaveTransmit() => t_transmitNesting--;

    /// <summary>Creates a VXLAN link endpoint and opens or shares its UDP socket (New).</summary>
    public static GoError? New(StackT s, Config cfg, out Endpoint? ep) => Endpoint.Create(s, cfg, out ep);

    /// <summary>Stops every socket of s and waits for their readers (CloseStack).</summary>
    public static void CloseStack(StackT s) => UdpSocket.CloseStack(s);

    // Splits a VXLAN header from b (parseHeader).
    internal static bool ParseHeader(ReadOnlySpan<byte> b, bool gbp, out uint vni, out ReadOnlySpan<byte> frame)
    {
        vni = 0;
        frame = default;
        if (b.Length < HeaderLen)
        {
            return false;
        }
        byte flags = b[0];
        byte flags2 = b[1];
        if ((flags & FlagVNI) == 0)
        {
            return false;
        }
        flags &= unchecked((byte)~FlagVNI);
        if (gbp)
        {
            flags &= unchecked((byte)~FlagGBP);
            flags2 &= unchecked((byte)~GbpFlags2);
        }
        else if (b[2] != 0 || b[3] != 0)
        {
            return false;
        }
        if (flags != 0 || flags2 != 0 || b[7] != 0)
        {
            return false;
        }
        vni = (uint)(b[4] << 16 | b[5] << 8 | b[6]);
        frame = b[HeaderLen..];
        return true;
    }
}

/// <summary>A VXLAN link endpoint (vxlan.Endpoint).</summary>
public sealed class Endpoint : ILinkEndpoint
{
    private readonly WeakReference<StackT> _stack;
    private Config _cfg;
    internal readonly NetworkProtocolNumber Proto;
    private readonly Fdb _table = new();
    private UdpSocket? _sock;
    private bool _nicRegistered;
    private ulong _hookID;
    private uint _mtu;
    private int _closed;
    private RWMutex _mu;
    private INetworkDispatcher? _dispatcher;
    private LinkAddress _linkAddr;
    private Action? _onClose;

    private Endpoint(StackT s, Config cfg, NetworkProtocolNumber proto)
    {
        _stack = new WeakReference<StackT>(s);
        _cfg = cfg;
        Proto = proto;
        _linkAddr = cfg.Address;
    }

    internal StackT? StackRef => _stack.TryGetTarget(out StackT? s) ? s : null;

    internal Config Cfg => _cfg;

    internal static GoError? Create(StackT s, Config cfg, out Endpoint? ep)
    {
        ep = null;
        if (cfg.VNI > Vxlan.MaxVNI)
        {
            return new GoError($"vxlan: VNI {cfg.VNI} is larger than {Vxlan.MaxVNI}");
        }
        if (cfg.Local.Len() != 0 && cfg.Group.Len() != 0 && cfg.Local.Len() != cfg.Group.Len())
        {
            return Vxlan.ErrBadAddress;
        }
        cfg = cfg with { };
        if (cfg.Port == 0)
        {
            cfg.Port = Vxlan.DefaultPort;
        }
        if (cfg.Local.Len() == 0 || cfg.Group.Len() == 0)
        {
            Address unspecified = cfg.AnyAddress();
            if (cfg.Local.Len() == 0)
            {
                cfg.Local = unspecified;
            }
            if (cfg.Group.Len() == 0)
            {
                cfg.Group = unspecified;
            }
        }
        var e = new Endpoint(s, cfg, cfg.IPv6() ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber);
        if (e._linkAddr.Length == 0)
        {
            e._linkAddr = Tcpip.GetRandMacAddr();
        }
        e._cfg = cfg with { Address = e._linkAddr };
        if (cfg.MTU != 0 && (cfg.MTU < Vxlan.MinMTU || cfg.MTU > cfg.MaxMTU()))
        {
            return Vxlan.ErrBadMTU;
        }
        e._mtu = e.InitialMTU(s);
        if (!cfg.Group.Unspecified())
        {
            if (H.IsV4MulticastAddress(cfg.Group) || H.IsV6MulticastAddress(cfg.Group))
            {
                return Vxlan.ErrNotSupported;
            }
            var r = new Remote { IP = cfg.Group, Port = cfg.Port, VNI = cfg.VNI, Link = cfg.Link };
            if (e._table.Update(Vxlan.ZeroMAC, Vxlan.NUDReachable | Vxlan.NUDPermanent, Vxlan.NTFSelf, r, new UpdateMode { Create = true, Excl = true }, Vxlan.Now(), 0, cfg.Limit) is { } uerr)
            {
                return uerr;
            }
        }
        GoError? serr = UdpSocket.Acquire(s, e, out UdpSocket? sock);
        if (serr is not null)
        {
            return serr;
        }
        e._sock = sock;
        e.RegisterRuntime(s);
        ep = e;
        return null;
    }

    private void RegisterRuntime(StackT s)
    {
        if (_nicRegistered)
        {
            return;
        }
        Vxlan.AddNIC(s, _cfg.ID);
        var we = new WeakReference<Endpoint>(this);
        _hookID = s.RegisterLifecycleHooks(
            () =>
            {
                if (we.TryGetTarget(out Endpoint? ep))
                {
                    ep.SuspendSocket();
                }
            },
            () =>
            {
                if (we.TryGetTarget(out Endpoint? ep))
                {
                    ep.ResumeSocket();
                }
            });
        _nicRegistered = true;
    }

    // Releases the socket before a save (suspendSocket).
    private void SuspendSocket()
    {
        _mu.Lock();
        UdpSocket? sock = _sock;
        _sock = null;
        _mu.Unlock();
        sock?.Release(this);
    }

    // Reacquires the socket after a resume (resumeSocket).
    private void ResumeSocket()
    {
        if (Volatile.Read(ref _closed) != 0 || StackRef is not { } s)
        {
            return;
        }
        _mu.Lock();
        if (_sock is not null)
        {
            _mu.Unlock();
            return;
        }
        _mu.Unlock();

        if (UdpSocket.Acquire(s, this, out UdpSocket? sock) is not null)
        {
            return;
        }
        _mu.Lock();
        if (Volatile.Read(ref _closed) != 0 || _sock is not null)
        {
            _mu.Unlock();
            sock!.Release(this);
            return;
        }
        _sock = sock;
        _mu.Unlock();
    }

    private uint InitialMTU(StackT s)
    {
        if (_cfg.MTU != 0)
        {
            return _cfg.MTU;
        }
        uint capMTU = _cfg.MaxMTU();
        uint overhead = _cfg.IPv6() ? Vxlan.Overhead6 : Vxlan.Overhead4;
        if (_cfg.Link != 0 && s.SingleNICInfo(_cfg.Link, out NICInfo info) && info.MTU > overhead)
        {
            return Math.Min(info.MTU - overhead, capMTU);
        }
        return 1500 - overhead;
    }

    /// <summary>The configuration, with defaults filled in (Config).</summary>
    public Config Config() => _cfg with { };

    /// <summary>A snapshot of the forwarding table, sorted by MAC (FDB).</summary>
    public List<FDBEntry> FDB() => _table.Snapshot(Vxlan.Now(), Ageing());

    private long Ageing() => (long)_cfg.AgeingSeconds * 1_000_000_000;

    private GoError? NormalizeRemote(ref Remote r)
    {
        switch (r.IP.Len())
        {
            case 0:
                r = r with { IP = _cfg.AnyAddress() };
                return null;
            case H.IPv4AddressSize:
            case H.IPv6AddressSize:
                return r.IP.Len() != _cfg.AnyAddress().Len() ? Vxlan.ErrBadAddress : null;
            default:
                return Vxlan.ErrBadAddress;
        }
    }

    /// <summary>Adds or changes a forwarding entry (FDBUpdate).</summary>
    public GoError? FDBUpdate(LinkAddress mac, ushort state, byte flags, Remote r, UpdateMode mode)
    {
        if ((state & (Vxlan.NUDPermanent | Vxlan.NUDReachable)) == 0)
        {
            return Vxlan.ErrBadState;
        }
        if (NormalizeRemote(ref r) is { } err)
        {
            return err;
        }
        return _table.Update(mac, state, flags, r, mode, Vxlan.Now(), Ageing(), _cfg.Limit);
    }

    /// <summary>Removes a remote, or the whole entry when r has no address (FDBDelete).</summary>
    public GoError? FDBDelete(LinkAddress mac, Remote r)
    {
        if (NormalizeRemote(ref r) is { } err)
        {
            return err;
        }
        return _table.Remove(mac, r);
    }

    // Encapsulates one frame to every remote of its destination (transmit).
    private void Transmit(PacketBuffer pkt)
    {
        Gvx.Buffer frame = pkt.ToBuffer();
        try
        {
            Span<byte> hdr = stackalloc byte[64];
            int n = frame.ReadAt(hdr, 0);
            if (n < H.EthernetMinimumSize)
            {
                return;
            }
            var remotes = new List<Remote>(4);
            _table.Lookup(new LinkAddress(hdr[..6]), Vxlan.Now(), Ageing(), remotes);
            if (remotes.Count == 0)
            {
                return;
            }
            ushort sport = SourcePort(hdr[..n]);
            foreach (Remote r in remotes)
            {
                Send(ref frame, r, sport);
            }
        }
        finally
        {
            frame.Release();
        }
    }

    private void Send(ref Gvx.Buffer frame, Remote r, ushort sport)
    {
        if (r.IP.Unspecified() || StackRef is not { } stk)
        {
            return;
        }
        Address local = default;
        if (!_cfg.Local.Unspecified())
        {
            local = _cfg.Local;
        }
        if (stk.FindRoute(0, local, r.IP, Proto, false, out Gvx.Tcpip.Stack.Route? route) is not null)
        {
            return;
        }
        try
        {
            // Never encapsulate into another VXLAN link of this stack.
            if (Vxlan.IsNIC(stk, route!.OutgoingNIC()))
            {
                return;
            }
            Gvx.Buffer payload = frame.Clone();
            Span<byte> vh = stackalloc byte[Vxlan.HeaderLen];
            vh.Clear();
            vh[0] = Vxlan.FlagVNI;
            vh[4] = (byte)(r.VNI >> 16);
            vh[5] = (byte)(r.VNI >> 8);
            vh[6] = (byte)r.VNI;
            payload.Prepend(View.NewWithData(vh));
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = route.MaxHeaderLength() + H.UDPMinimumSize,
                Payload = payload,
            });
            try
            {
                if (pkt.Size() + H.UDPMinimumSize > H.UDPMaximumPacketSize)
                {
                    return;
                }
                var udp = new UDP(pkt.TransportHeader().Push(H.UDPMinimumSize));
                pkt.TransportProtocolNumber = H.UDPProtocolNumber;
                ushort length = (ushort)pkt.Size();
                udp.Encode(new UDPFields { SrcPort = sport, DstPort = r.Port, Length = length });
                bool v6 = Proto == H.IPv6ProtocolNumber;
                if (route.RequiresTXTransportChecksum() && ((v6 && !_cfg.UDPZeroCsum6Tx) || (!v6 && _cfg.UDPCsum)))
                {
                    ushort xsum = udp.CalculateChecksum(Gvx.Tcpip.Checksum.Combine(
                        H.PseudoHeaderChecksum(H.UDPProtocolNumber, route.LocalAddress(), route.RemoteAddress(), length),
                        pkt.Data().Checksum()));
                    if (xsum != 0xffff)
                    {
                        xsum = (ushort)~xsum;
                    }
                    udp.SetChecksum(xsum);
                }
                byte ttl = _cfg.TTL;
                if (ttl == 0)
                {
                    ttl = Vxlan.DefaultTTL;
                }
                route.WritePacket(new NetworkHeaderParams { Protocol = H.UDPProtocolNumber, TTL = ttl, TOS = _cfg.TOS, DF = _cfg.DF == 1 }, pkt);
            }
            finally
            {
                pkt.DecRef();
            }
        }
        finally
        {
            route!.Release();
        }
    }

    // Hashes the inner flow into the source port range (sourcePort).
    internal ushort SourcePort(ReadOnlySpan<byte> frame)
    {
        uint low = _cfg.PortLow;
        uint high = _cfg.PortHigh;
        if (low == 0 && high == 0)
        {
            low = Vxlan.DefaultPortLow;
            high = Vxlan.DefaultPortHigh;
        }
        if (high < low)
        {
            (low, high) = (high, low);
        }
        ulong h = 14695981039346656037;
        void Mix(ReadOnlySpan<byte> b)
        {
            foreach (byte c in b)
            {
                h = (h ^ c) * 1099511628211;
            }
        }
        Mix(frame[..12]);
        if (frame.Length >= 14)
        {
            var proto = (NetworkProtocolNumber)(ushort)(frame[12] << 8 | frame[13]);
            ReadOnlySpan<byte> rest = frame[14..];
            if (proto == H.IPv4ProtocolNumber && rest.Length >= H.IPv4MinimumSize)
            {
                int ihl = (rest[0] & 0x0f) * 4;
                Mix(rest[9..10]);
                Mix(rest[12..20]);
                if ((rest[9] == (byte)H.TCPProtocolNumber || rest[9] == (byte)H.UDPProtocolNumber) && ihl >= H.IPv4MinimumSize && rest.Length >= ihl + 4)
                {
                    Mix(rest[ihl..(ihl + 4)]);
                }
            }
            else if (proto == H.IPv6ProtocolNumber && rest.Length >= H.IPv6MinimumSize)
            {
                Mix(rest[6..7]);
                Mix(rest[8..40]);
                if ((rest[6] == (byte)H.TCPProtocolNumber || rest[6] == (byte)H.UDPProtocolNumber) && rest.Length >= H.IPv6MinimumSize + 4)
                {
                    Mix(rest[H.IPv6MinimumSize..(H.IPv6MinimumSize + 4)]);
                }
            }
        }
        return (ushort)(low + (uint)((h >> 32) ^ h) % (high - low + 1));
    }

    // Learns the source and delivers one decapsulated frame (receive).
    internal void Receive(ReadOnlySpan<byte> frame, Address src)
    {
        if (frame.Length < H.EthernetMinimumSize)
        {
            return;
        }
        var eth = new Header.Ethernet(System.Runtime.InteropServices.MemoryMarshal.CreateSpan(
            ref System.Runtime.InteropServices.MemoryMarshal.GetReference(frame), frame.Length));
        if (_cfg.Learning)
        {
            LinkAddress mac = eth.SourceAddress();
            if (mac != Vxlan.ZeroMAC && !H.IsMulticastEthernetAddress(mac))
            {
                var r = new Remote { IP = src, Port = _cfg.Port, VNI = _cfg.VNI };
                if (!_table.Learn(mac, r, _cfg.Limit, Vxlan.Now(), Ageing()))
                {
                    return;
                }
            }
        }
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        if (d is null)
        {
            return;
        }
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
        try
        {
            if (!ParseHeader(pkt))
            {
                return;
            }
            LinkAddress dst = eth.DestinationAddress();
            if (dst == H.EthernetBroadcastAddress)
            {
                pkt.PktType = PacketType.PacketBroadcast;
            }
            else if (H.IsMulticastEthernetAddress(dst))
            {
                pkt.PktType = PacketType.PacketMulticast;
            }
            else if (dst == LinkAddress())
            {
                pkt.PktType = PacketType.PacketHost;
            }
            else
            {
                pkt.PktType = PacketType.PacketOtherHost;
            }
            d.DeliverNetworkPacket(eth.Type(), pkt);
        }
        finally
        {
            pkt.DecRef();
        }
    }

    /// <summary>The MTU (MTU).</summary>
    public uint MTU() => Volatile.Read(ref _mtu);

    /// <summary>Sets the MTU (SetMTU).</summary>
    public void SetMTU(uint mtu) => Volatile.Write(ref _mtu, mtu);

    /// <summary>The ethernet header length (MaxHeaderLength).</summary>
    public ushort MaxHeaderLength() => H.EthernetMinimumSize;

    /// <summary>The link address (LinkAddress).</summary>
    public LinkAddress LinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _linkAddr;
        _mu.RUnlock();
        return a;
    }

    /// <summary>Sets the link address (SetLinkAddress).</summary>
    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        _linkAddr = addr;
        _mu.Unlock();
    }

    /// <summary>Resolution required, save and restore (Capabilities).</summary>
    public LinkEndpointCapabilities Capabilities() =>
        LinkEndpointCapabilities.CapabilityResolutionRequired | LinkEndpointCapabilities.CapabilitySaveRestore;

    /// <summary>Sets the dispatcher (Attach).</summary>
    public void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        _dispatcher = dispatcher;
        _mu.Unlock();
    }

    /// <summary>Reports whether a dispatcher is attached (IsAttached).</summary>
    public bool IsAttached()
    {
        _mu.RLock();
        bool b = _dispatcher is not null;
        _mu.RUnlock();
        return b;
    }

    /// <summary>Encapsulates and sends each packet; deep nesting drops them (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        if (!Vxlan.EnterTransmit())
        {
            n = pkts.Len();
            return null;
        }
        try
        {
            n = 0;
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                Transmit(pkt);
                n++;
            }
            return null;
        }
        finally
        {
            Vxlan.LeaveTransmit();
        }
    }

    /// <summary>Does nothing (Wait).</summary>
    public void Wait()
    {
    }

    /// <summary>Always Ether (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareEther;

    /// <summary>Pushes an ethernet header (AddHeader).</summary>
    public void AddHeader(PacketBuffer pkt) =>
        new Header.Ethernet(pkt.LinkHeader().Push(H.EthernetMinimumSize)).Encode(new EthernetFields
        {
            SrcAddr = pkt.EgressRoute.LocalLinkAddress,
            DstAddr = pkt.EgressRoute.RemoteLinkAddress,
            Type = pkt.NetworkProtocolNumber,
        });

    /// <summary>Consumes the ethernet header (ParseHeader).</summary>
    public bool ParseHeader(PacketBuffer pkt) => pkt.LinkHeader().Consume(H.EthernetMinimumSize, out _);

    /// <summary>Sets the action Close runs (SetOnCloseAction).</summary>
    public void SetOnCloseAction(Action? action)
    {
        _mu.Lock();
        _onClose = action;
        _mu.Unlock();
    }

    /// <summary>Unregisters the link and releases its socket once (Close).</summary>
    public void Close()
    {
        if (Interlocked.CompareExchange(ref _closed, 1, 0) != 0)
        {
            return;
        }
        StackT? s = StackRef;
        if (s is not null && _hookID != 0)
        {
            s.UnregisterLifecycleHooks(_hookID);
            _hookID = 0;
        }
        _nicRegistered = false;
        Vxlan.DeleteNIC(s, _cfg.ID);
        _mu.Lock();
        Action? action = _onClose;
        _onClose = null;
        UdpSocket? sock = _sock;
        _sock = null;
        _mu.Unlock();
        action?.Invoke();
        sock?.Release(this);
    }
}
