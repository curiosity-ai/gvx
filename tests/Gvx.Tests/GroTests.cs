// Differential tests for pkg/tcpip/stack/gro. They replay
// tests/golden/iptables/gro.txt from oracle/golden_gro.go.

using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;

namespace Gvx.Tests;

/// <summary>The groRecorder of the oracle.</summary>
internal sealed class GroRecorder : INetworkDispatcher
{
    public readonly List<string> Out = [];
    public long N;

    public bool Record = true;

    public void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        N++;
        if (Record)
        {
            Out.Add($"{(ulong)protocol}:{pkt.GROSegmentSize}:{B(pkt.RXChecksumValidated)}:{Hx(pkt.Data().AsRange().ToSlice())}");
        }
    }

    public void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
    }

    public string Take()
    {
        if (Out.Count == 0)
        {
            return "-";
        }
        string s = string.Join(",", Out);
        Out.Clear();
        return s;
    }
}

public class GroTests
{
    private static string State(GRO g) => g.ToString().Replace(" ", "_", StringComparison.Ordinal).Replace("\n", "|", StringComparison.Ordinal);

    [Fact]
    public void Golden()
    {
        GRO? g = null;
        var rec = new GroRecorder();
        Replay("iptables", "gro.txt", 2000, new()
        {
            ["gro"] = f =>
            {
                g = new GRO();
                g.Init(Bool(f[1]));
                g.Dispatcher = rec;
                rec.Out.Clear();
                return "ok";
            },
            ["flush"] = f =>
            {
                g!.Flush();
                return $"{rec.Take()} {State(g)}";
            },
            ["enq"] = f =>
            {
                byte[] b = Unhex(f[4]);
                int split = (int)L(f[3]);
                Gvx.Buffer buf = Gvx.Buffer.MakeWithData(b.AsSpan(0, split));
                if (split < b.Length)
                {
                    buf.Append(Gvx.View.NewWithData(b.AsSpan(split)));
                }
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = buf });
                pkt.NetworkProtocolNumber = (NetworkProtocolNumber)L(f[1]);
                pkt.RXChecksumValidated = Bool(f[2]);
                g!.Enqueue(pkt);
                pkt.DecRef();
                return $"{rec.Take()} {State(g)}";
            },
        });
    }
}
