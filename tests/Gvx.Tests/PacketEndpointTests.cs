// Replays tests/golden/packetep/packet.txt, produced by
// oracle/golden_packetep.go, against Gvx.Tcpip.Transport.Packet. Each line
// holds an operation and its parameters; the test performs it and rebuilds
// the whole line.

using System.Globalization;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using Gvx.Waiter;
using ChannelEp = Gvx.Tcpip.Link.Channel.Endpoint;
using H = Gvx.Tcpip.Header.Header;
using PacketPkg = Gvx.Tcpip.Transport.Packet.Packet;

namespace Gvx.Tests;

public sealed class PacketEndpointTests
{
    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static string B(bool b) => b ? "true" : "false";

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static string Hex(ReadOnlySpan<byte> b) => b.IsEmpty ? "-" : Convert.ToHexStringLower(b);

    private static LinkAddress Mac(string s)
    {
        if (s.Length == 0)
        {
            return default;
        }
        Assert.Null(LinkAddress.ParseMACAddress(s, out LinkAddress a));
        return a;
    }

    private sealed class Collect : IWriter
    {
        public readonly List<byte> Bytes = [];

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Bytes.AddRange(p.ToArray());
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    private sealed class FakeMMap(List<string> log) : IPacketMMapEndpoint
    {
        private uint _handled;

        public bool HandlePacket(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt)
        {
            if (pkt.Size() % 2 != 0)
            {
                return false;
            }
            _handled++;
            log.Add($"mmap:{(uint)nicID}:{(uint)netProto}:{pkt.Size()}");
            return true;
        }

        public void Close() => log.Add("mmapclose");

        public EventMask Readiness(EventMask mask) => _handled > 0 ? mask & EventMask.EventIn : 0;

        public TpacketStats Stats() => new() { Packets = _handled, Dropped = 7 };
    }

    private sealed class Scenario
    {
        public Stack S = null!;
        public ManualClock Clock = null!;
        public readonly List<ChannelEp> Chans = [];
        public readonly List<IEndpoint> Eps = [];
        public readonly List<string> Log = [];
        public readonly List<string> Events = [];

        public string Drain()
        {
            var o = new List<string>();
            for (int i = 0; i < Chans.Count; i++)
            {
                for (PacketBuffer? p = Chans[i].Read(); p is not null; p = Chans[i].Read())
                {
                    View v = p.ToView();
                    o.Add($"out{i + 1}:{(uint)p.NetworkProtocolNumber}:{p.Mark}:{Hex(v.AsSlice())}");
                    v.Release();
                    p.DecRef();
                }
            }
            o.AddRange(Log);
            o.AddRange(Events);
            Log.Clear();
            Events.Clear();
            return o.Count == 0 ? "-" : string.Join(',', o);
        }
    }

    private static long Nanos(DateTime t) => t == default ? 0 : (t - DateTime.UnixEpoch).Ticks * 100;

    [Fact]
    public void MatchesGo()
    {
        Scenario? sc = null;
        int lineNo = 0;
        foreach (string line in Golden.Lines("packetep", "packet.txt"))
        {
            lineNo++;
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "stack":
                {
                    sc = new Scenario { Clock = ManualClock.NewManualClock() };
                    sc.S = Stack.New(new Options
                    {
                        NetworkProtocols = [_ => new TnProtocol(noRes: true)],
                        Clock = sc.Clock,
                        AllowPacketEndpointWrite = f[1] == "true",
                    });
                    got = $"stack {f[1]}";
                    break;
                }
                case "rcvopt":
                {
                    long def = L(f[1]);
                    Error? err = sc!.S.SetOption(new ReceiveBufferSizeOption { Min = 4096, Default = def, Max = 1 << 20 });
                    got = $"rcvopt {def} => {ErrName(err)}";
                    break;
                }
                case "nic":
                {
                    var id = (NICID)L(f[1]);
                    bool deliver = f[2] == "true";
                    ChannelEp ch = Gvx.Tcpip.Link.Channel.Channel.New(64, 1500, new LinkAddress([2, 0, 0, 0, 0, (byte)id]));
                    Error? err = sc!.S.CreateNICWithOptions(id, Gvx.Tcpip.Link.Ethernet.Ethernet.New(ch), new NICOptions { DeliverLinkPackets = deliver });
                    sc.Chans.Add(ch);
                    got = $"nic {f[1]} {f[2]} => {ErrName(err)}";
                    break;
                }
                case "new":
                {
                    int idx = sc!.Eps.Count;
                    var wq = new Queue();
                    Scenario s = sc;
                    Entry e = Entry.NewFunctionEntry(EventMask.EventIn | EventMask.EventOut | EventMask.EventHUp | EventMask.EventErr,
                        m => s.Events.Add($"ev{idx}:{(ulong)m}"));
                    wq.EventRegister(e);
                    sc.Eps.Add(PacketPkg.NewEndpoint(sc.S, f[2] == "true", (NetworkProtocolNumber)L(f[3]), wq));
                    got = $"new {idx} {f[2]} {f[3]} => {sc.Drain()}";
                    break;
                }
                default:
                    got = Op(sc!, f);
                    break;
            }
            Assert.True(line == got, $"line {lineNo}\nwant: {line}\ngot:  {got}");
        }
    }

    private static string Op(Scenario sc, string[] f)
    {
        int i = f[0] == "in" ? 0 : (int)L(f[1]);
        IEndpoint ep = sc.Eps.Count > 0 ? sc.Eps[i] : null!;
        switch (f[0])
        {
            case "bind":
            {
                Error? err = ep.Bind(new FullAddress { NIC = (NICID)L(f[2]), Port = (ushort)L(f[3]) });
                return $"bind {f[1]} {f[2]} {f[3]} => {ErrName(err)} {sc.Drain()}";
            }
            case "in":
            {
                int nic = (int)L(f[1]);
                long us = L(f[2]);
                byte[] frame = Convert.FromHexString(f[3]);
                sc.Clock.Advance(new Duration(us * 1000));
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
                sc.Chans[nic - 1].InjectInbound(0, pkt);
                pkt.DecRef();
                return $"in {f[1]} {f[2]} {f[3]} => {sc.Drain()}";
            }
            case "write":
            {
                var opts = new WriteOptions();
                if (f[2] != "-")
                {
                    string[] t = f[2].Split('/');
                    opts.To = new FullAddress { NIC = (NICID)L(t[0]), LinkAddr = Mac(t[1]), Port = (ushort)L(t[2]) };
                }
                long mark = L(f[3]);
                if (mark != 0)
                {
                    ep.SocketOptions().SetMark((uint)mark);
                }
                byte[] data = f[4] == "-" ? [] : f[4].StartsWith("big", StringComparison.Ordinal) ? new byte[L(f[4][3..])] : Convert.FromHexString(f[4]);
                Error? err = ep.Write(new BytesPayloader(data), opts, out long n);
                return $"write {f[1]} {f[2]} {f[3]} {f[4]} => {n} {ErrName(err)} {sc.Drain()}";
            }
            case "read":
            {
                var opts = new ReadOptions { Peek = f[2] == "true", NeedRemoteAddr = f[3] == "true", NeedLinkPacketInfo = f[4] == "true" };
                var buf = new Collect();
                Error? err = ep.Read(buf, opts, out ReadResult res);
                return $"read {f[1]} {f[2]} {f[3]} {f[4]} => {res.Count}/{res.Total}/{B(res.ControlMessages.HasTimestamp)}/{Nanos(res.ControlMessages.Timestamp)}/" +
                    $"{(uint)res.RemoteAddr.NIC}/{res.RemoteAddr.LinkAddr}/{res.RemoteAddr.Port}/{(uint)res.LinkPacketInfo.Protocol}/{(long)res.LinkPacketInfo.PktType}/" +
                    $"{Hex(buf.Bytes.ToArray())} {ErrName(err)} {sc.Drain()}";
            }
            case "ready":
                return $"ready {f[1]} => {(ulong)ep.Readiness(EventMask.EventIn | EventMask.EventOut | EventMask.EventHUp)} {sc.Drain()}";
            case "opt":
            {
                var parts = new List<string>();
                Error? err = ep.GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long v);
                parts.Add($"q{v}/{ErrName(err)}");
                err = ep.GetSockOptInt(SockOptInt.SendQueueSizeOption, out v);
                parts.Add($"sq{v}/{ErrName(err)}");
                long ver = L(f[5][3..f[5].IndexOf('/')]);
                parts.Add($"ver{ver}/{ErrName(ep.SetSockOptInt(SockOptInt.PacketMMapVersionOption, ver))}");
                long res = L(f[6][3..f[6].IndexOf('/')]);
                parts.Add($"res{res}/{ErrName(ep.SetSockOptInt(SockOptInt.PacketMMapReserveOption, res))}");
                parts.Add($"other/{ErrName(ep.SetSockOptInt(SockOptInt.ReceiveQueueSizeOption, 1))}");
                parts.Add($"req/{ErrName(ep.SetSockOpt(new TpacketReq()))}");
                parts.Add($"detach/{ErrName(ep.SetSockOpt(new SocketDetachFilterOption()))}");
                parts.Add($"keep/{ErrName(ep.SetSockOpt(new KeepaliveIdleOption()))}");
                var st = new TpacketStats { Packets = 99, Dropped = 99 };
                err = ep.GetSockOpt(st);
                parts.Add($"st{st.Packets}.{st.Dropped}/{ErrName(err)}");
                parts.Add($"gkeep/{ErrName(ep.GetSockOpt(new KeepaliveIdleOption()))}");
                return $"opt {f[1]} => {string.Join(' ', parts)} {sc.Drain()}";
            }
            case "close":
                ep.Close();
                return $"close {f[1]} => {sc.Drain()}";
            case "rcvbuf":
            {
                long v = L(f[2]);
                ep.SocketOptions().SetReceiveBufferSize(v, false);
                return $"rcvbuf {f[1]} {f[2]} => {ep.SocketOptions().GetReceiveBufferSize()} {sc.Drain()}";
            }
            case "info":
            {
                Error? lerr = ep.GetLocalAddress(out FullAddress la);
                Error? rerr = ep.GetRemoteAddress(out _);
                var info = (TransportEndpointInfo)ep.Info();
                var st = (TransportEndpointStats)ep.Stats();
                Error? aerr = ep.Accept(out _, out _, out _);
                return $"info {f[1]} => {(uint)la.NIC}/{la.Port}/{ErrName(lerr)} {ErrName(rerr)} {(uint)info.NetProto} {ErrName(ep.LastError())} {ep.State()} " +
                    $"{st.PacketsReceived.Value()}/{st.ReceiveErrors.ClosedReceiver.Value()}/{st.ReceiveErrors.ReceiveBufferOverflow.Value()}/{st.ReadErrors.ReadClosed.Value()} " +
                    $"{sc.S.Stats().DroppedPackets.Value()} {ErrName(ep.Connect(default))} {ErrName(ep.Disconnect())} {ErrName(ep.Shutdown(ShutdownFlags.ShutdownRead))} " +
                    $"{ErrName(ep.Listen(1))} {ErrName(aerr)} {sc.Drain()}";
            }
            case "mmap":
            {
                var mep = (IMappablePacketEndpoint)ep;
                var m = new FakeMMap(sc.Log);
                PacketMMapOpts o = mep.GetPacketMMapOpts(new TpacketReq(), f[4] == "true");
                bool had = mep.GetPacketMMapEndpoint() is not null;
                mep.SetPacketMMapEndpoint(m);
                return $"mmap {f[1]} => {B(had)} {B(o.IsRx)} {B(o.Cooked)} {o.Version} {o.Reserve} {sc.Drain()}";
            }
            default:
                throw new InvalidOperationException(f[0]);
        }
    }
}
