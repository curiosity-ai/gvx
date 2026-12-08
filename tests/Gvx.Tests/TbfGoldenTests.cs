// Differential tests for pkg/tcpip/link/qdisc/tbf. They replay
// tests/golden/tbf/tbf.txt from oracle/tbf_golden_test.go, which runs the Go
// discipline in synctest bubbles. The replay creates the discipline without
// its thread and runs the dispatcher after each operation and after each
// timer, with a manual clock that fires timers in time order.

using Gvx.Tcpip;
using Gvx.Tcpip.Link.Qdisc.Tbf;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using ChannelLink = Gvx.Tcpip.Link.Channel.Channel;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using TcpipTimer = Gvx.Tcpip.ITimer;

namespace Gvx.Tests;

public class TbfGoldenTests
{
    /// <summary>A manual clock whose timers fire in time order, then arm order.</summary>
    private sealed class TbfClock : IClock
    {
        private sealed class Timer(TbfClock c, Action f) : TcpipTimer
        {
            public long At;
            public long Seq;
            public bool Active;
            public readonly Action F = f;

            public bool Stop()
            {
                bool was = Active;
                Active = false;
                c._timers.Remove(this);
                return was;
            }

            public void Reset(Duration d) => throw new NotSupportedException();
        }

        private readonly List<Timer> _timers = [];
        private long _seq;
        public long NowNs;

        public DateTime Now() => DateTime.UnixEpoch.AddTicks(NowNs / 100);

        public MonotonicTime NowMonotonic() => MonotonicTime.FromNanoseconds(NowNs);

        public TcpipTimer AfterFunc(Duration d, Action f)
        {
            var t = new Timer(this, f) { At = NowNs + d.Nanoseconds(), Seq = ++_seq, Active = true };
            _timers.Add(t);
            return t;
        }

        /// <summary>Moves time forward by d, firing due timers and settling after each.</summary>
        public void Advance(long d, Action settle)
        {
            long until = NowNs + d;
            while (true)
            {
                Timer? next = null;
                foreach (Timer t in _timers)
                {
                    if (t.At <= until && (next is null || t.At < next.At || (t.At == next.At && t.Seq < next.Seq)))
                    {
                        next = t;
                    }
                }
                if (next is null)
                {
                    break;
                }
                NowNs = next.At;
                next.Active = false;
                _timers.Remove(next);
                next.F();
                settle();
            }
            NowNs = until;
        }
    }

    /// <summary>A channel endpoint that records the batches written to it.</summary>
    private sealed class Lower(ChannelEP c, TbfClock? clock, bool record = true) : ILinkEndpoint, IGSOEndpoint
    {
        private readonly List<string> _out = [];

        public Error? WritePackets(PacketBufferList pkts, out long n)
        {
            if (!record)
            {
                n = pkts.Len();
                return null;
            }
            var sizes = new List<string>();
            foreach (PacketBuffer p in pkts.AsSlice())
            {
                sizes.Add(p.Size().ToString());
            }
            lock (_out)
            {
                _out.Add($"@{clock!.NowNs}:{string.Join(',', sizes)}");
            }
            n = pkts.Len();
            return null;
        }

        public string Take()
        {
            lock (_out)
            {
                string s = _out.Count == 0 ? "-" : string.Join(' ', _out);
                _out.Clear();
                return s;
            }
        }

        public uint MTU() => c.MTU();

        public void SetMTU(uint mtu) => c.SetMTU(mtu);

        public ushort MaxHeaderLength() => c.MaxHeaderLength();

        public LinkAddress LinkAddress() => c.LinkAddress();

        public void SetLinkAddress(LinkAddress addr) => c.SetLinkAddress(addr);

        public LinkEndpointCapabilities Capabilities() => c.Capabilities();

        public void Attach(INetworkDispatcher? dispatcher) => c.Attach(dispatcher);

        public bool IsAttached() => c.IsAttached();

        public void Wait() => c.Wait();

        public Gvx.Tcpip.Header.ARPHardwareType ARPHardwareType() => c.ARPHardwareType();

        public void AddHeader(PacketBuffer pkt) => c.AddHeader(pkt);

        public bool ParseHeader(PacketBuffer pkt) => c.ParseHeader(pkt);

        public void Close() => c.Close();

        public void SetOnCloseAction(Action? action) => c.SetOnCloseAction(action);

        public uint GSOMaxSize() => c.GSOMaxSize();

        public SupportedGSO SupportedGSO() => c.SupportedGSO();
    }

    private static ILinkEndpoint MakeLower(string kind, uint mtu)
    {
        ChannelEP c = ChannelLink.New(4, mtu, default);
        c.SupportedGSOKind = kind switch
        {
            "host" or "eth" => SupportedGSO.HostGSOSupported,
            "gvisor" => SupportedGSO.GVisorGSOSupported,
            _ => SupportedGSO.GSONotSupported,
        };
        return kind == "eth" ? EthernetLink.New(c) : new Lower(c, null);
    }

    private static string ErrName(Error? e) => e is null ? "ok" : e.GetType().Name;

    [Fact]
    public void TbfGolden()
    {
        string[] lines = Golden.Lines("tbf", "tbf.txt");
        int i = 0;
        int news = 0;
        for (; lines[i].StartsWith("new ", StringComparison.Ordinal); i++)
        {
            string[] f = lines[i].Split(' ');
            ulong rate = ulong.Parse(f[1]);
            uint burst = uint.Parse(f[2]);
            string got;
            try
            {
                Tbf.New(MakeLower(f[3], 1500), new TbfClock(), rate, burst, 4).Close();
                got = "ok";
            }
            catch (ArgumentException e)
            {
                got = "err " + e.Message;
            }
            Assert.Equal(lines[i], $"new {f[1]} {f[2]} {f[3]} => {got}");
            news++;
        }
        Assert.Equal(4 * 8 * 10, news);

        int runs = 0;
        while (i < lines.Length)
        {
            string[] head = lines[i++].Split(' ');
            Assert.Equal("run", head[0]);
            ulong rate = ulong.Parse(head[1]);
            uint burst = uint.Parse(head[2]);
            uint queueLen = uint.Parse(head[3]);
            uint mtu = uint.Parse(head[4]);
            var clock = new TbfClock();
            var lower = new Lower(ChannelLink.New(4, mtu, default), clock);
            Discipline q = Tbf.Create(lower, clock, rate, burst, queueLen, startThread: false);

            string Write(int size)
            {
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(new byte[size]) });
                try
                {
                    return ErrName(q.WritePacket(pkt));
                }
                finally
                {
                    pkt.DecRef();
                }
            }

            while (lines[i] != "end")
            {
                string want = lines[i++];
                string[] f = want[..want.IndexOf(" =>", StringComparison.Ordinal)].Split(' ');
                string res;
                switch (f[0])
                {
                    case "write":
                        res = Write(int.Parse(f[1]));
                        q.Drain();
                        break;
                    case "burst":
                        res = string.Join(',', f[1].Split(',').Select(s =>
                        {
                            string r = Write(int.Parse(s));
                            q.Drain();
                            return r;
                        }));
                        break;
                    case "advance":
                        clock.Advance(long.Parse(f[1]), q.Drain);
                        res = "ok";
                        break;
                    case "close":
                        q.Close();
                        q.Drain();
                        res = "ok";
                        break;
                    default:
                        throw new InvalidDataException(want);
                }
                Assert.Equal(want, $"{string.Join(' ', f)} => {res} | {lower.Take()}");
            }
            i++;
            runs++;
        }
        Assert.Equal(40, runs);
    }

    [Fact]
    public void ThreadedDispatcherSends()
    {
        var clock = new TbfClock();
        var lower = new Lower(ChannelLink.New(4, 1500, default), clock);
        IQueueingDiscipline q = Tbf.New(lower, clock, 1_000_000, 3000, 8);
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(new byte[100]) });
        Assert.Null(q.WritePacket(pkt));
        pkt.DecRef();
        DateTime deadline = DateTime.UtcNow.AddMinutes(1);
        string got;
        while ((got = lower.Take()) == "-")
        {
            Assert.True(DateTime.UtcNow < deadline);
            Thread.Sleep(1);
        }
        Assert.Equal("@0:100", got);
        q.Close();
        PacketBuffer late = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(new byte[100]) });
        Assert.IsType<ErrClosedForSend>(q.WritePacket(late));
        late.DecRef();
    }

    [Fact]
    public void BatchesSplitAtBatchSize()
    {
        // Go's batching needs writes that race the dispatcher, so the golden
        // cannot pin it. Queue 60 packets before the dispatcher runs.
        var clock = new TbfClock();
        var lower = new Lower(ChannelLink.New(4, 1500, default), clock);
        Discipline q = Tbf.Create(lower, clock, 1_000_000_000, 1_000_000, 64, startThread: false);
        for (int k = 0; k < 60; k++)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(new byte[10]) });
            Assert.Null(q.WritePacket(pkt));
            pkt.DecRef();
        }
        q.Drain();
        string want = "@0:" + string.Join(',', Enumerable.Repeat("10", Tbf.BatchSize)) + " @0:" + string.Join(',', Enumerable.Repeat("10", 60 - Tbf.BatchSize));
        Assert.Equal(want, lower.Take());
        q.Close();
        q.Drain();
    }

    [Fact]
    public void WriteAndDispatchDoNotAllocate()
    {
        var clock = new TbfClock();
        var lower = new Lower(ChannelLink.New(4, 1500, default), clock, record: false);
        Discipline q = Tbf.Create(lower, clock, 1_000_000_000, 1_000_000, 64, startThread: false);
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(new byte[64]) });
        void Once()
        {
            _ = q.WritePacket(pkt);
            q.Drain();
            clock.NowNs += 1000;
        }
        Once();
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int k = 0; k < 1000; k++)
        {
            Once();
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        pkt.DecRef();
        q.Close();
        q.Drain();
    }
}
