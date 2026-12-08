// Differential tests for pkg/tcpip/network/internal/fragmentation, replaying
// tests/golden/fragmentation/fragmentation.txt from oracle/fragshadow.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Network.Internal.Fragmentation;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using Frag = Gvx.Tcpip.Network.Internal.Fragmentation.Fragmentation;

namespace Gvx.Tests;

public class FragmentationTests
{
    private static readonly FragmentID[] FragIDs =
    [
        new(Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), 1, 17),
        new(Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), 2, 17),
        new(Address.AddrFrom4(10, 0, 0, 3), Address.AddrFrom4(10, 0, 0, 2), 1, 6),
    ];

    private sealed class TimeoutLog : ITimeoutHandler
    {
        public readonly List<string> Log = [];

        public void OnReassemblyTimeout(PacketBuffer? pkt) =>
            Log.Add(pkt is null ? "to:nil" : "to:" + Hx(pkt.Data().AsRange().ToSlice()));
    }

    private static PacketBuffer NewPkt(byte[] payload, int reserve = 0) =>
        PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = reserve, Payload = Gvx.Buffer.MakeWithData(payload) });

    [Fact]
    public void Golden()
    {
        Frag f = null!;
        ManualClock clock = null!;
        var log = new TimeoutLog();
        string? pending = null;

        TcpipGolden.Handler Op(Func<string[], string> fn) => fields =>
        {
            if (pending is not null)
            {
                return "<log Go did not print: " + pending + ">";
            }
            string res = fn(fields);
            if (log.Log.Count > 0)
            {
                pending = string.Join(",", log.Log);
                log.Log.Clear();
            }
            return res;
        };

        Replay("fragmentation", "fragmentation.txt", 5000, new()
        {
            ["fsize"] = _ => PacketBuffer.PacketBufferStructSize.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["fnew"] = Op(fl =>
            {
                clock = ManualClock.NewManualClock();
                f = Frag.NewFragmentation((ushort)L(fl[1]), (int)L(fl[2]), (int)L(fl[3]), new Duration(L(fl[4])), clock, Bool(fl[5]) ? log : null);
                return "ok";
            }),
            ["fproc"] = Op(fl =>
            {
                PacketBuffer pkt = NewPkt(Unhex(fl[6]));
                GoError? err = f.Process(FragIDs[L(fl[1])], (ushort)L(fl[2]), (ushort)L(fl[3]), Bool(fl[4]), (byte)L(fl[5]), pkt, out PacketBuffer? res, out byte p, out bool done);
                pkt.DecRef();
                string outS = err is null ? "nil" : err.Message;
                if (res is not null)
                {
                    outS += " " + Hx(res.Data().AsRange().ToSlice());
                    res.DecRef();
                }
                return $"{outS} {p} {B(done)}";
            }),
            ["fadvance"] = Op(fl =>
            {
                clock.Advance(new Duration(L(fl[1])));
                return "ok";
            }),
            ["frelease"] = Op(_ =>
            {
                f.Release();
                return "ok";
            }),
            ["fsplit"] = Op(fl =>
            {
                int th = (int)L(fl[1]);
                string[] parts = fl[6].Split(':');
                PacketBuffer pkt = NewPkt(Unhex(parts[1]), th);
                pkt.Mark = (uint)L(fl[5]);
                Unhex(parts[0]).CopyTo(pkt.TransportHeader().Push(th));
                PacketFragmenter pf = PacketFragmenter.MakePacketFragmenter(pkt, (uint)L(fl[3]), (int)L(fl[4]));
                var frags = new List<string> { pf.RemainingFragmentCount().ToString(System.Globalization.CultureInfo.InvariantCulture) };
                while (pf.RemainingFragmentCount() > 0)
                {
                    PacketBuffer fp = pf.BuildNextFragment(out int off, out int copied, out bool more);
                    frags.Add($"{off}/{copied}/{B(more)}/{fp.AvailableHeaderBytes()}/{fp.Mark}/{Hx(fp.Data().AsRange().ToSlice())}");
                    fp.DecRef();
                }
                pf.Release();
                pkt.DecRef();
                return string.Join(",", frags);
            }),
            ["flog"] = _ =>
            {
                string? s = pending;
                pending = null;
                return s ?? "<no log>";
            },
        });
    }
}
