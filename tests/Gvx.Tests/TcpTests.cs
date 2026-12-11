// Differential tests for pkg/tcpip/transport/tcp, replaying
// tests/golden/tcp/tcp.txt from oracle/golden_tcp.go. Each operation line
// carries its inputs; the test runs it on two C# stacks wired like the
// oracle's and compares every packet, waiter event, probe snapshot, endpoint
// state, and counter. Scenarios marked v6=1 run the same driver over IPv6.
// dangling.txt adds the slots in the dangling endpoint registry after each
// operation.

using System.Globalization;
using System.Reflection;
using System.Text;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Time;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;
using ITimer = Gvx.Tcpip.ITimer;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tests;

/// <summary>
/// A manual clock that fires timers in time order and then in the order
/// they were armed (tcpClock in oracle/golden_tcp.go).
/// </summary>
internal sealed class TcpTestClock : IClock
{
    private readonly Lock _mu = new();
    private long _now;
    private ulong _seq;
    private readonly List<TcpTestTimer> _timers = [];

    internal TcpTestClock(long now) => _now = now;

    internal long NowNs
    {
        get
        {
            lock (_mu)
            {
                return _now;
            }
        }
    }

    public DateTime Now() => DateTime.UnixEpoch.AddTicks(NowNs / 100);

    public MonotonicTime NowMonotonic() => MonotonicTime.FromNanoseconds(NowNs);

    public ITimer AfterFunc(Duration d, Action f)
    {
        var t = new TcpTestTimer(this, f);
        lock (_mu)
        {
            ArmLocked(t, d);
        }
        return t;
    }

    private void ArmLocked(TcpTestTimer t, Duration d)
    {
        _seq++;
        t.Seq = _seq;
        t.At = _now + d.Nanoseconds();
        if (t.At < _now)
        {
            t.At = _now;
        }
        if (!t.Active)
        {
            t.Active = true;
            _timers.Add(t);
        }
    }

    private TcpTestTimer? Next(long until)
    {
        lock (_mu)
        {
            TcpTestTimer? best = null;
            _timers.RemoveAll(t => !t.Active);
            foreach (TcpTestTimer t in _timers)
            {
                if (t.At <= until && (best is null || t.At < best.At || (t.At == best.At && t.Seq < best.Seq)))
                {
                    best = t;
                }
            }
            if (best is not null)
            {
                best.Active = false;
                if (best.At > _now)
                {
                    _now = best.At;
                }
            }
            return best;
        }
    }

    /// <summary>Fires due timers up to now+d, calling settle after each.</summary>
    internal void Advance(long d, Action settle)
    {
        long until;
        lock (_mu)
        {
            until = _now + d;
        }
        while (Next(until) is { } t)
        {
            t.F();
            settle();
        }
        lock (_mu)
        {
            _now = until;
        }
    }

    internal sealed class TcpTestTimer(TcpTestClock c, Action f) : ITimer
    {
        internal readonly Action F = f;
        internal long At;
        internal ulong Seq;
        internal bool Active;

        public bool Stop()
        {
            lock (c._mu)
            {
                bool was = Active;
                Active = false;
                return was;
            }
        }

        public void Reset(Duration d)
        {
            lock (c._mu)
            {
                c.ArmLocked(this, d);
            }
        }
    }
}

/// <summary>A link whose written packets go to a callback (tcpLink).</summary>
internal sealed class TcpTestLink(uint mtu, Action<byte[]> output) : ILinkEndpoint
{
    public INetworkDispatcher? Disp;
    private uint _mtu = mtu;

    public uint MTU() => _mtu;

    public void SetMTU(uint mtu) => _mtu = mtu;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress() => default;

    public void SetLinkAddress(LinkAddress addr)
    {
    }

    public LinkEndpointCapabilities Capabilities() => LinkEndpointCapabilities.CapabilityNone;

    public void Attach(INetworkDispatcher? dispatcher) => Disp = dispatcher;

    public bool IsAttached() => Disp is not null;

    public void Wait()
    {
    }

    public ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

    public void AddHeader(PacketBuffer pkt)
    {
    }

    public bool ParseHeader(PacketBuffer pkt) => true;

    public void Close()
    {
    }

    public void SetOnCloseAction(Action? action)
    {
    }

    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        foreach (PacketBuffer p in pkts.AsSlice())
        {
            View v = p.ToView();
            output(v.AsSlice().ToArray());
            v.Release();
        }
        n = pkts.Len();
        return null;
    }
}

/// <summary>The payload of a write: byte i is i*7+seed (tcpPayload).</summary>
internal sealed class TcpTestPayload(int n, byte seed) : IPayloader
{
    private int _off;

    public long Len() => n - _off;

    public Errno Read(Span<byte> b, out int k)
    {
        if (_off >= n)
        {
            k = 0;
            return GoErr.EOF;
        }
        k = 0;
        while (k < b.Length && _off < n)
        {
            b[k] = (byte)((byte)(_off * 7) + seed);
            k++;
            _off++;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Collects written bytes (strings.Builder in the oracle).</summary>
internal sealed class TcpTestSink : IWriter
{
    public readonly List<byte> Bytes = [];

    public Errno Write(ReadOnlySpan<byte> p, out int n)
    {
        foreach (byte b in p)
        {
            Bytes.Add(b);
        }
        n = p.Length;
        return Errno.NOERRNO;
    }
}

public class TcpTests
{
    private static readonly Address AddrA = Address.AddrFrom4(10, 0, 0, 1);
    private static readonly Address AddrB = Address.AddrFrom4(10, 0, 0, 2);
    private static readonly Address Addr6A = Address.AddrFrom16([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    private static readonly Address Addr6B = Address.AddrFrom16([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    private static readonly string[] Sides = ["A", "B"];

    internal static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    internal static uint Fnv(ReadOnlySpan<byte> b)
    {
        uint h = 2166136261;
        foreach (byte x in b)
        {
            h ^= x;
            h *= 16777619;
        }
        return h;
    }

    /// <summary>The length of the IP header of a wire packet (tcpIHL).</summary>
    private static int Ihl(byte[] b) => b[0] >> 4 == 6 ? H.IPv6MinimumSize : (b[0] & 0xf) * 4;

    internal static string Pkt(byte[] b)
    {
        int ihl = Ihl(b);
        if (b.Length < ihl + H.TCPMinimumSize)
        {
            return "short:" + Convert.ToHexStringLower(b);
        }
        int thl = (b[ihl + 12] >> 4) * 4;
        int end = Math.Min(ihl + thl, b.Length);
        return string.Create(CultureInfo.InvariantCulture, $"{Convert.ToHexStringLower(b.AsSpan(0, end))}/{b.Length - end}/{Fnv(b.AsSpan(end)):x8}");
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string F64(double f) => BitConverter.DoubleToUInt64Bits(f).ToString("x", CultureInfo.InvariantCulture);

    private static long Mono(MonotonicTime t) => t.Sub(default).Nanoseconds();

    private static long D(Duration d) => d.Nanoseconds();

    private static string Blocks(SACKBlock[]? b)
    {
        if (b is null)
        {
            return "nil";
        }
        return "[" + string.Join(",", b.Select(x => $"{x.Start.Raw}-{x.End.Raw}")) + "]";
    }

    internal static string ProbeLine(string side, TCPEndpointState s)
    {
        TCPSenderState sn = s.Sender;
        TCPFastRecoveryState fr = sn.FastRecovery;
        TCPRACKState rk = sn.RACKState;
        TCPCubicState cu = sn.Cubic;
        TCPReceiverState rc = s.Receiver;
        TCPRcvBufState rb = s.RcvBufState;
        RcvBufAutoTuneParams ap = rb.RcvAutoParams;
        TCPSndBufState sb = s.SndBufState;
        var sbld = new StringBuilder();
        sbld.Append(CultureInfo.InvariantCulture, $" probe {side} {s.ID.LocalPort}>{s.ID.RemotePort} seg={Mono(s.SegTime)} ts={B(s.Inner.SendTSOk)}/{B(s.Inner.SACKPermitted)}/{s.Inner.RecentTS} ");
        sbld.Append(CultureInfo.InvariantCulture, $"snd={Mono(sn.LastSendTime)}/{sn.DupAckCount}/{sn.SndCwnd}/{sn.Ssthresh}/{sn.SndCAAckCount}/{sn.Outstanding}/{sn.SackedOut}/{sn.SndWnd.Raw}/{sn.SndUna.Raw}/{sn.SndNxt.Raw}/");
        sbld.Append(CultureInfo.InvariantCulture, $"{sn.RTTMeasureSeqNum.Raw}/{Mono(sn.RTTMeasureTime)}/{B(sn.Closed)}/{D(sn.RTO)}/{D(sn.RTTState.SRTT)}/{D(sn.RTTState.RTTVar)}/{B(sn.RTTState.SRTTInited)}/{sn.MaxPayloadSize}/{sn.SndWndScale} ");
        sbld.Append(CultureInfo.InvariantCulture, $"fr={B(fr.Active)}/{fr.First.Raw}/{fr.Last.Raw}/{fr.MaxCwnd}/{fr.HighRxt.Raw}/{fr.RescueRxt.Raw} ");
        sbld.Append(CultureInfo.InvariantCulture, $"rack={Mono(rk.XmitTime)}/{rk.EndSequence.Raw}/{rk.FACK.Raw}/{D(rk.RTT)}/{B(rk.Reord)}/{B(rk.DSACKSeen)}/{D(rk.ReoWnd)}/{rk.ReoWndIncr}/{rk.ReoWndPersist}/{rk.RTTSeq.Raw} ");
        sbld.Append(CultureInfo.InvariantCulture, $"cubic={F64(cu.WLastMax)}/{F64(cu.WMax)}/{Mono(cu.T)}/{D(cu.TimeSinceLastCongestion)}/{F64(cu.C)}/{F64(cu.K)}/{F64(cu.Beta)}/{F64(cu.WC)}/{F64(cu.WEst)}/");
        sbld.Append(CultureInfo.InvariantCulture, $"{cu.EndSeq.Raw}/{D(cu.CurrRTT)}/{D(cu.LastRTT)}/{cu.SampleCount}/{Mono(cu.LastAck)}/{Mono(cu.RoundStart)}/{sn.MaxSentAck.Raw} ");
        sbld.Append(CultureInfo.InvariantCulture, $"rts={sn.RetransmitTS}/{B(sn.SpuriousRecovery)} rcv={rc.RcvNxt.Raw}/{rc.RcvAcc.Raw}/{rc.RcvWndScale}/{rc.PendingBufUsed} ");
        sbld.Append(CultureInfo.InvariantCulture, $"rb={rb.RcvBufUsed}/{B(rb.RcvClosed)}/{Mono(ap.MeasureTime)}/{ap.CopiedBytes}/{ap.PrevCopiedBytes}/{ap.RcvBufSize}/{D(ap.RTT)}/{D(ap.RTTVar)}/{ap.RTTMeasureSeqNumber.Raw}/{Mono(ap.RTTMeasureTime)}/{B(ap.Disabled)} ");
        sbld.Append(CultureInfo.InvariantCulture, $"sb={sb.SndBufSize}/{sb.SndBufUsed}/{B(sb.SndClosed)}/{sb.PacketTooBigCount}/{sb.SndMTU}/{sb.AutoTuneSndBufDisabled} ");
        sbld.Append(CultureInfo.InvariantCulture, $"sack={Blocks(s.SACK.Blocks)}/{Blocks(s.SACK.ReceivedBlocks)}/{s.SACK.MaxSACKED.Raw}");
        return sbld.ToString();
    }

    /// <summary>Every StatCounter of a stats object in field order (tcpStatValues).</summary>
    internal static string StatValues(object v)
    {
        var out_ = new List<string>();
        Walk(out_, v);
        return string.Join("/", out_);
    }

    private static void Walk(List<string> out_, object v)
    {
        foreach (FieldInfo fi in v.GetType().GetFields(BindingFlags.Public | BindingFlags.Instance).OrderBy(f => f.MetadataToken))
        {
            object? f = fi.GetValue(v);
            if (fi.FieldType == typeof(StatCounter))
            {
                out_.Add(((StatCounter)f!).Value().ToString(CultureInfo.InvariantCulture));
            }
            else if (f is not null && !fi.FieldType.IsPrimitive && !fi.FieldType.IsEnum && (fi.FieldType.Namespace ?? "").StartsWith("Gvx.Tcpip", StringComparison.Ordinal))
            {
                Walk(out_, f);
            }
        }
    }

    private sealed class Slot
    {
        // Null for a slot reserved by a CreateEndpoint call in progress.
        public IEndpoint? Ep;
        public Queue Wq = null!;
        public int Side;
    }

    private sealed class World
    {
        public TcpTestClock Clock = null!;
        public readonly StackT[] Stacks = new StackT[2];
        public readonly TcpTestLink[] Links = new TcpTestLink[2];
        public readonly List<byte[]>[] Wire = [[], []];
        public readonly Slot?[] Slots = new Slot?[8];
        public readonly List<string> Log = [];
        public readonly Lock LogMu = new();
        public bool Sort;
        public bool Corrupt;
        public bool V6;
        public bool Dangle;
        public Forwarder? Fwd;
        public readonly System.Collections.Concurrent.BlockingCollection<ForwarderRequest> FwdCh = new(1);
        public long FwdMax;
        public readonly List<ForwarderRequest> FwdPending = [];
        public readonly HashSet<TransportEndpointID> FwdMirror = [];
        public readonly List<Create> Creates = [];

        public Address Addr(int side) => V6 ? side == 0 ? Addr6A : Addr6B : side == 0 ? AddrA : AddrB;

        public NetworkProtocolNumber NetProto => V6 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber;

        public void Add(string s)
        {
            lock (LogMu)
            {
                Log.Add(s);
            }
        }

        public void Settle()
        {
            foreach (StackT s in Stacks)
            {
                TcpProtocol.FromStack(s).Dispatcher.Quiesce();
            }
        }

        public void Barrier()
        {
            Settle();
            Clock.Advance(0, Settle);
        }
    }

    /// <summary>A ForwarderRequest.CreateEndpoint call in progress (tcpCreate).</summary>
    private sealed class Create
    {
        public int Slot;
        public ForwarderRequest Req = null!;
        public Queue Wq = null!;
        public readonly ManualResetEventSlim Done = new();
        public IEndpoint? Ep;
        public Error? Err;
        public bool Notified;
    }

    /// <summary>Wraps Forwarder.HandlePacket and waits for the handler it predicts (fwdHandle).</summary>
    private static bool FwdHandle(World w, TransportEndpointID id, PacketBuffer pkt)
    {
        var h = new TCP(pkt.TransportHeader().Slice());
        TCPFlags f = h.Flags();
        bool spawn = !w.Corrupt && f.Contains(H.TCPFlagSyn) && !f.Contains(H.TCPFlagAck) && !w.FwdMirror.Contains(id) && w.FwdMirror.Count < w.FwdMax;
        bool ok = w.Fwd!.HandlePacket(id, pkt);
        if (spawn)
        {
            w.FwdMirror.Add(id);
            ForwarderRequest req = w.FwdCh.Take();
            w.FwdPending.Add(req);
            w.Add($" fwdreq {req.ID().RemotePort}>{req.ID().LocalPort}");
        }
        return ok;
    }

    /// <summary>Collects CreateEndpoint calls whose queue was notified (finishCreates).</summary>
    private static void FinishCreates(World w, bool all)
    {
        var kept = new List<Create>();
        foreach (Create c in w.Creates)
        {
            bool n;
            lock (w.LogMu)
            {
                n = c.Notified;
            }
            if (!n && !all)
            {
                kept.Add(c);
                continue;
            }
            c.Done.Wait();
            w.Add($" fwdep {c.Slot} {ErrName(c.Err)}");
            w.Slots[c.Slot] = c.Err is null ? new Slot { Ep = c.Ep, Wq = c.Wq, Side = 1 } : null;
            TransportEndpointID id = c.Req.ID();
            c.Req.Complete(false);
            w.FwdMirror.Remove(id);
        }
        w.Creates.Clear();
        w.Creates.AddRange(kept);
    }

    /// <summary>Acts on the oldest pending forwarder request (fwdOp).</summary>
    private static string FwdOp(World w, string action, int slot)
    {
        if (w.FwdPending.Count == 0)
        {
            return "none";
        }
        ForwarderRequest req = w.FwdPending[0];
        w.FwdPending.RemoveAt(0);
        if (action is "reset" or "drop")
        {
            TransportEndpointID id = req.ID();
            req.Complete(action == "reset");
            w.FwdMirror.Remove(id);
            return "ok";
        }
        var c = new Create { Slot = slot, Req = req, Wq = new Queue() };
        c.Wq.EventRegister(Entry.NewFunctionEntry((EventMask)0xffff, m =>
        {
            lock (w.LogMu)
            {
                c.Notified = true;
                w.Log.Add($" ev {slot} {(ulong)m:x}");
            }
        }));
        w.Slots[slot] = new Slot { Side = -1 };
        int before;
        lock (w.LogMu)
        {
            before = w.Wire[1].Count;
        }
        var t = new Thread(() =>
        {
            c.Err = req.CreateEndpoint(c.Wq, out c.Ep);
            c.Done.Set();
        })
        { IsBackground = true };
        t.Start();
        while (true)
        {
            if (c.Done.IsSet)
            {
                w.Creates.Add(c);
                lock (w.LogMu)
                {
                    c.Notified = true;
                }
                return "started";
            }
            int n;
            lock (w.LogMu)
            {
                n = w.Wire[1].Count;
            }
            if (n > before)
            {
                w.Creates.Add(c);
                return "started";
            }
            Thread.Sleep(1);
        }
    }

    private static void NewStack(World w, int side, Dictionary<string, long> cfg)
    {
        string sd = Sides[side];
        string cc = cfg["cc" + sd] == 0 ? "reno" : "cubic";
        var s = StackT.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [w.V6 ? Ipv6.NewProtocol : Ipv4.NewProtocol],
            TransportProtocols = [Tcp.NewProtocolWithProcessors("reno", st => w.Add(ProbeLine(sd, st)), 1)],
            Clock = w.Clock,
            RandSource = new SplitMixSource((ulong)(cfg["seed"] * 2 + side)),
            SecureRNG = new IpTestReader((ulong)(cfg["seed"] * 2 + side + 1000)),
        });
        var link = new TcpTestLink((uint)cfg["mtu"], b =>
        {
            lock (w.LogMu)
            {
                w.Wire[side].Add(b);
                w.Log.Add($" pkt {sd} {Pkt(b)}");
            }
        });
        Assert.Null(s.CreateNIC((NICID)1, link));
        Address addr = w.Addr(side);
        int prefix = w.V6 ? 64 : 24;
        Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = w.NetProto, AddressWithPrefix = new AddressWithPrefix(addr, prefix) }, default));
        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addr, prefix).Subnet(), NIC = (NICID)1 }]);
        var opts = new List<ISettableTransportProtocolOption>
        {
            new TCPSACKEnabled { Value = cfg["sack" + sd] != 0 },
            new TCPRecovery { Value = (int)cfg["rack" + sd] },
            new TCPDelayedACKEnabled { Value = cfg["dack" + sd] != 0 },
            new TCPModerateReceiveBufferOption { Value = cfg["mod" + sd] != 0 },
            new TCPAlwaysUseSynCookies { Value = cfg["cookie" + sd] != 0 },
            new TCPTimeWaitTimeoutOption { Value = cfg["tw"] * Duration.Millisecond },
            new CongestionControlOption { Value = cc },
            new TCPDelayEnabled { Value = cfg["nagle" + sd] != 0 },
        };
        if (cfg["buf"] != 0)
        {
            opts.Add(new TCPReceiveBufferSizeRangeOption { Min = 4096, Default = cfg["buf"], Max = 4 << 20 });
            opts.Add(new TCPSendBufferSizeRangeOption { Min = 4096, Default = cfg["buf"], Max = 4 << 20 });
        }
        foreach (ISettableTransportProtocolOption o in opts)
        {
            Assert.Null(s.SetTransportProtocolOption(Tcp.ProtocolNumber, o));
        }
        w.Stacks[side] = s;
        w.Links[side] = link;
    }

    private static void NewSlot(World w, int i, int side, IEndpoint ep, Queue wq)
    {
        var sl = new Slot { Ep = ep, Wq = wq, Side = side };
        wq.EventRegister(Entry.NewFunctionEntry((EventMask)0xffff, m => w.Add($" ev {i} {(ulong)m:x}")));
        w.Slots[i] = sl;
    }

    private static string States(World w)
    {
        var b = new List<string>();
        for (int i = 0; i < w.Slots.Length; i++)
        {
            if (w.Slots[i] is { Ep: { } ep })
            {
                b.Add($"{i}:{((TcpState)ep.State()).String()}");
            }
        }
        return " st " + string.Join(" ", b);
    }

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static string Exec(World w, string[] f)
    {
        Slot Sl(int i) => w.Slots[I(f[i])]!;
        switch (f[0])
        {
            case "adv":
                w.Clock.Advance(long.Parse(f[1], CultureInfo.InvariantCulture), w.Settle);
                return "ok";
            case "deliver":
                return Deliver(w, I(f[1]), I(f[2]), f[3]);
            case "new":
            {
                int side = I(f[2]);
                var wq = new Queue();
                Error? err = w.Stacks[side].NewEndpoint(Tcp.ProtocolNumber, w.NetProto, wq, out IEndpoint? ep);
                if (err is not null)
                {
                    return ErrName(err);
                }
                NewSlot(w, I(f[1]), side, ep!, wq);
                return "ok";
            }
            case "bind":
            {
                Slot sl = Sl(1);
                Address addr = f[3] == "0" ? default : w.Addr(sl.Side);
                return ErrName(sl.Ep!.Bind(new FullAddress { Addr = addr, Port = (ushort)I(f[2]) }));
            }
            case "listen":
                return ErrName(Sl(1).Ep!.Listen(I(f[2])));
            case "connect":
            {
                Slot sl = Sl(1);
                Address peer = w.Addr(1 - sl.Side);
                return ErrName(sl.Ep!.Connect(new FullAddress { Addr = peer, Port = (ushort)I(f[2]) }));
            }
            case "accept":
            {
                Slot sl = Sl(1);
                Error? err = sl.Ep!.Accept(out FullAddress addr, out IEndpoint? ep, out Queue? wq);
                if (err is not null)
                {
                    return ErrName(err);
                }
                NewSlot(w, I(f[2]), sl.Side, ep!, wq!);
                return $"ok {addr.Addr}:{addr.Port}";
            }
            case "write":
            {
                Slot sl = Sl(1);
                var p = new TcpTestPayload(I(f[2]), (byte)I(f[3]));
                Error? err = sl.Ep!.Write(p, new WriteOptions { Atomic = f[4] == "1" }, out long n);
                return $"{n} {ErrName(err)}";
            }
            case "read":
            {
                Slot sl = Sl(1);
                var sink = new TcpTestSink();
                Error? err = sl.Ep!.Read(new LimitedWriter { W = sink, N = I(f[2]) }, new ReadOptions { Peek = f[3] == "1" }, out ReadResult res);
                return $"{res.Count}/{res.Total} {Fnv(sink.Bytes.ToArray()):x8} {ErrName(err)}";
            }
            case "shut":
            {
                Slot sl = Sl(1);
                w.Sort = sl.Ep!.State() == (uint)TcpState.StateListen;
                return ErrName(sl.Ep!.Shutdown((ShutdownFlags)I(f[2])));
            }
            case "close":
            {
                Slot sl = Sl(1);
                w.Sort = sl.Ep!.State() == (uint)TcpState.StateListen;
                sl.Ep!.Close();
                return "ok";
            }
            case "abort":
            {
                Slot sl = Sl(1);
                w.Sort = sl.Ep!.State() == (uint)TcpState.StateListen;
                sl.Ep!.Abort();
                return "ok";
            }
            case "rdy":
                return ((ulong)Sl(1).Ep!.Readiness((EventMask)0xffff)).ToString("x", CultureInfo.InvariantCulture);
            case "opt":
                return Opt(w, Sl(1).Ep!, f[2], I(f[3]));
            case "info":
                return Info(Sl(1).Ep!);
            case "err":
                return ErrName(Sl(1).Ep!.LastError());
            case "fwdinit":
                w.FwdMax = I(f[2]);
                w.Fwd = Forwarder.NewForwarder(w.Stacks[1], I(f[1]), w.FwdMax, r => w.FwdCh.Add(r));
                w.Stacks[1].SetTransportProtocolHandler(Tcp.ProtocolNumber, (id, pkt) => FwdHandle(w, id, pkt));
                return "ok";
            case "fwd":
                return FwdOp(w, f[1], I(f[2]));
            default:
                throw new InvalidOperationException("unknown op " + f[0]);
        }
    }

    private static string Opt(World w, IEndpoint ep, string name, int v)
    {
        SocketOptions ops = ep.SocketOptions();
        bool b = v != 0;
        switch (name)
        {
            case "delay":
                ops.SetDelayOption(b);
                break;
            case "cork":
                ops.SetCorkOption(b);
                break;
            case "quickack":
                ops.SetQuickAck(b);
                break;
            case "keepalive":
                ops.SetKeepAlive(b);
                break;
            case "rcvbuf":
                ops.SetReceiveBufferSize(v, true);
                break;
            case "sndbuf":
                ops.SetSendBufferSize(v, true);
                break;
            case "linger":
                ops.SetLinger(new LingerOption { Enabled = v >= 0, Timeout = Math.Max(v, 0) * Duration.Second });
                break;
            case "keepidle":
                return ErrName(ep.SetSockOpt(new KeepaliveIdleOption { Value = v * Duration.Millisecond }));
            case "keepintvl":
                return ErrName(ep.SetSockOpt(new KeepaliveIntervalOption { Value = v * Duration.Millisecond }));
            case "usertimeout":
                return ErrName(ep.SetSockOpt(new TCPUserTimeoutOption { Value = v * Duration.Millisecond }));
            case "lingertimeout":
            {
                var o = new TCPLingerTimeoutOption { Value = v * Duration.Millisecond };
                Error? err = ep.SetSockOpt(o);
                return $"{ErrName(err)} {o.Value.Nanoseconds()}";
            }
            case "deferaccept":
                return ErrName(ep.SetSockOpt(new TCPDeferAcceptOption { Value = v * Duration.Millisecond }));
            case "cc":
                return ErrName(ep.SetSockOpt(new CongestionControlOption { Value = new[] { "reno", "cubic", "vegas" }[v] }));
            case "keepcnt":
                return ErrName(ep.SetSockOptInt(SockOptInt.KeepaliveCountOption, v));
            case "maxseg":
                return ErrName(ep.SetSockOptInt(SockOptInt.MaxSegOption, v));
            case "clamp":
                return ErrName(ep.SetSockOptInt(SockOptInt.TCPWindowClampOption, v));
            case "ttl":
                return ErrName(ep.SetSockOptInt(w.V6 ? SockOptInt.IPv6HopLimitOption : SockOptInt.IPv4TTLOption, v));
            case "tos":
                return ErrName(ep.SetSockOptInt(w.V6 ? SockOptInt.IPv6TrafficClassOption : SockOptInt.IPv4TOSOption, v));
            case "syncnt":
                return ErrName(ep.SetSockOptInt(SockOptInt.TCPSynCountOption, v));
            case "get":
            {
                var out_ = new List<string>();
                var opts = new List<SockOptInt> { SockOptInt.KeepaliveCountOption, SockOptInt.IPv4TOSOption, SockOptInt.MaxSegOption, SockOptInt.ReceiveQueueSizeOption,
                    SockOptInt.IPv4TTLOption, SockOptInt.TCPSynCountOption, SockOptInt.TCPWindowClampOption };
                if (w.V6)
                {
                    opts.Add(SockOptInt.IPv6TrafficClassOption);
                    opts.Add(SockOptInt.IPv6HopLimitOption);
                }
                foreach (SockOptInt o in opts)
                {
                    Error? err = ep.GetSockOptInt(o, out long x);
                    out_.Add($"{x}:{ErrName(err)}");
                }
                var ki = new KeepaliveIdleOption();
                var kv = new KeepaliveIntervalOption();
                var ut = new TCPUserTimeoutOption();
                var cc = new CongestionControlOption();
                var lt = new TCPLingerTimeoutOption();
                var da = new TCPDeferAcceptOption();
                ep.GetSockOpt(ki);
                ep.GetSockOpt(kv);
                ep.GetSockOpt(ut);
                ep.GetSockOpt(cc);
                ep.GetSockOpt(lt);
                ep.GetSockOpt(da);
                out_.Add($"{ki.Value.Nanoseconds()}/{kv.Value.Nanoseconds()}/{ut.Value.Nanoseconds()}/{cc.Value}/{lt.Value.Nanoseconds()}/{da.Value.Nanoseconds()}");
                out_.Add($"{ops.GetReceiveBufferSize()}/{ops.GetSendBufferSize()}");
                return string.Join(" ", out_);
            }
            default:
                throw new InvalidOperationException("unknown option " + name);
        }
        return "ok";
    }

    private static string Info(IEndpoint ep)
    {
        var i = new TCPInfoOption();
        Error? err = ep.GetSockOpt(i);
        Error? lerr = ep.GetLocalAddress(out FullAddress la);
        Error? rerr = ep.GetRemoteAddress(out FullAddress ra);
        return $"{ErrName(err)} {i.RTT.Nanoseconds()}/{i.RTTVar.Nanoseconds()}/{i.RTO.Nanoseconds()}/{(byte)i.State}/{(long)i.CcState}/{i.SndCwnd}/{i.SndMss}/{i.TotalRetrans}/{i.SndSsthresh}/{B(i.ReorderSeen)}/{B(i.Timestamps)}/{B(i.SACKPermitted)} {la.Addr}:{la.Port}/{ErrName(lerr)} {ra.Addr}:{ra.Port}/{ErrName(rerr)}";
    }

    private static string Deliver(World w, int side, int idx, string mode)
    {
        List<byte[]> q = w.Wire[side];
        if (idx >= q.Count)
        {
            return "empty";
        }
        byte[] b = (byte[])q[idx].Clone();
        w.Corrupt = mode == "c";
        if (mode != "u")
        {
            q.RemoveAt(idx);
        }
        if (mode == "x")
        {
            return "dropped";
        }
        int ihl = Ihl(b);
        if (mode == "c")
        {
            b[ihl + 16] ^= 0x40;
        }
        else if (mode.StartsWith('m'))
        {
            string[] p = mode[1..].Split('/');
            int flags = I(p[0]);
            long dseq = long.Parse(p[1], CultureInfo.InvariantCulture);
            long dack = long.Parse(p[2], CultureInfo.InvariantCulture);
            var tcp = new TCP(b.AsSpan(ihl));
            if (flags >= 0)
            {
                tcp.SetFlags((byte)flags);
            }
            tcp.SetSequenceNumber(tcp.SequenceNumber() + (uint)dseq);
            tcp.SetAckNumber(tcp.AckNumber() + (uint)dack);
            if (tcp.Flags().Contains(H.TCPFlagRst))
            {
                b = b[..(ihl + tcp.DataOffset())];
                if (w.V6)
                {
                    new IPv6(b).SetPayloadLength((ushort)(b.Length - ihl));
                }
                else
                {
                    var ip = new IPv4(b);
                    ip.SetTotalLength((ushort)b.Length);
                    ip.SetChecksum(0);
                    ip.SetChecksum((ushort)~ip.CalculateChecksum());
                }
            }
            tcp = new TCP(b.AsSpan(ihl));
            tcp.SetChecksum(0);
            Address src, dst;
            if (w.V6)
            {
                src = new IPv6(b).SourceAddress();
                dst = new IPv6(b).DestinationAddress();
            }
            else
            {
                src = new IPv4(b).SourceAddress();
                dst = new IPv4(b).DestinationAddress();
            }
            ushort xsum = H.PseudoHeaderChecksum(H.TCPProtocolNumber, src, dst, (ushort)(b.Length - ihl));
            tcp.SetChecksum((ushort)~Xsum.Calculate(b.AsSpan(ihl), xsum));
        }
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(b) });
        w.Links[1 - side].Disp!.DeliverNetworkPacket(w.NetProto, pkt);
        pkt.DecRef();
        return Pkt(b);
    }

    /// <summary>The slots whose endpoints are in the dangling registry (tcpDangling).</summary>
    private static string Dangling(World w)
    {
        var set = new HashSet<IEndpoint>(Tcpip.Tcpip.GetDanglingEndpoints(), ReferenceEqualityComparer.Instance);
        var b = new List<string>();
        for (int i = 0; i < w.Slots.Length; i++)
        {
            if (w.Slots[i] is { Ep: { } ep } && set.Contains(ep))
            {
                b.Add(i.ToString(CultureInfo.InvariantCulture));
            }
        }
        return " dangling " + string.Join(",", b);
    }

    [Fact]
    public void Connections() => Replay("tcp.txt", true, false, 76);

    [Fact]
    public void DanglingRegistry() => Replay("dangling.txt", false, true, 2);

    private static void Replay(string name, bool segOverhead, bool dangle, int want)
    {
        string path = Golden.PathOf("tcp", name);
        using var reader = new StreamReader(path);
        string? line = reader.ReadLine();
        if (segOverhead)
        {
            Assert.Equal($"segoverhead {Tcp.SegOverheadSize}", line);
            line = reader.ReadLine();
        }
        int scenarios = 0;
        while (line is not null)
        {
            Assert.StartsWith("scenario ", line);
            var cfg = new Dictionary<string, long>();
            foreach (string kv in line["scenario ".Length..].Split(' '))
            {
                string[] p = kv.Split('=');
                cfg[p[0]] = long.Parse(p[1], CultureInfo.InvariantCulture);
            }
            line = RunScenario(reader, cfg, scenarios, dangle);
            scenarios++;
        }
        Assert.Equal(want, scenarios);
    }

    private static string? RunScenario(StreamReader reader, Dictionary<string, long> cfg, int sc, bool dangle)
    {
        var w = new World { Dangle = dangle };
        string? line = reader.ReadLine();
        Assert.NotNull(line);
        w.Clock = new TcpTestClock(cfg["clock"]);
        w.V6 = cfg.GetValueOrDefault("v6") != 0;
        NewStack(w, 0, cfg);
        NewStack(w, 1, cfg);
        try
        {
            while (line is not null && line.StartsWith("op ", StringComparison.Ordinal))
            {
                string op = line[3..];
                var expected = new List<string>();
                line = reader.ReadLine();
                while (line is not null && line.StartsWith(' '))
                {
                    expected.Add(line);
                    line = reader.ReadLine();
                }

                lock (w.LogMu)
                {
                    w.Log.Clear();
                }
                w.Sort = false;
                string res = Exec(w, op.Split(' '));
                w.Barrier();
                FinishCreates(w, false);
                List<string> lines;
                lock (w.LogMu)
                {
                    lines = [.. w.Log];
                }
                if (w.Sort)
                {
                    lines.Sort(StringComparer.Ordinal);
                }
                var actual = new List<string> { " = " + res };
                actual.AddRange(lines);
                actual.Add(States(w));
                if (w.Dangle)
                {
                    actual.Add(Dangling(w));
                }
                Assert.True(expected.SequenceEqual(actual), $"scenario {sc} op {op}\nexpected:\n{string.Join("\n", expected)}\nactual:\n{string.Join("\n", actual)}");
            }

            FinishCreates(w, true);
            for (int i = 0; i < 2; i++)
            {
                Assert.Equal($"stats {Sides[i]} {StatValues(w.Stacks[i].Stats().TCP)} {w.Stacks[i].Stats().DroppedPackets.Value()}", line);
                line = reader.ReadLine();
            }
            for (int i = 0; i < w.Slots.Length; i++)
            {
                if (w.Slots[i] is { Ep: { } ep })
                {
                    Assert.Equal($"epstats {i} {StatValues(ep.Stats())}", line);
                    line = reader.ReadLine();
                }
            }
            if (w.Dangle)
            {
                foreach (Slot? sl in w.Slots)
                {
                    sl?.Ep?.Abort();
                }
                w.Barrier();
                Assert.Equal("dangling" + Dangling(w)[" dangling".Length..], line);
                line = reader.ReadLine();
            }
            Assert.Equal("end", line);
            return reader.ReadLine();
        }
        finally
        {
            foreach (Slot? sl in w.Slots)
            {
                sl?.Ep?.Abort();
            }
            w.Barrier();
            foreach (StackT s in w.Stacks)
            {
                s.Close();
                s.Wait();
            }
        }
    }
}
