// Differential tests for pkg/tcpip/stack PacketBuffer (stage a), replaying
// tests/golden/stack/packet.txt from oracle/golden_stack_packet.go.

using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using StackPkg = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tests;

public class StackPacketTests
{
    private static PacketHeader Hdr(PacketBuffer pk, string c) => c switch
    {
        "v" => pk.VirtioNetHeader(),
        "l" => pk.LinkHeader(),
        "n" => pk.NetworkHeader(),
        _ => pk.TransportHeader(),
    };

    private static string State(PacketBuffer pk)
    {
        View v = pk.ToView();
        string all = Hx(v.AsSlice());
        v.Release();
        string hs = string.Join(".", new[] { "v", "l", "n", "t" }.Select(c => Hx(Hdr(pk, c).Slice())));
        byte[]? data = pk.Data().AsRange().ToSlice();
        return $"{pk.Size()}/{pk.HeaderSize()}/{pk.ReservedHeaderBytes()}/{pk.AvailableHeaderBytes()}/{pk.Data().Size()}/{all}/{hs}/{Hx(data)}";
    }

    private static Gvx.Buffer ViewsBuffer(string spec)
    {
        Gvx.Buffer b = default;
        if (spec == "-")
        {
            return b;
        }
        foreach (string v in spec.Split('.'))
        {
            b.Append(View.NewWithData(Unhex(v)));
        }
        return b;
    }

    private static string Panics(Func<string> fn)
    {
        try
        {
            return fn();
        }
        catch (InvalidOperationException e)
        {
            return "panic " + e.Message;
        }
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

    private static string Op(PacketBuffer pk, string op)
    {
        string[] p = op.Split(':');
        switch (p[0])
        {
            case "push":
                return Panics(() =>
                {
                    byte[] data = Unhex(p[2]);
                    data.CopyTo(Hdr(pk, p[1]).Push(data.Length));
                    return State(pk);
                });
            case "cons":
                return Panics(() =>
                {
                    bool ok = Hdr(pk, p[1]).Consume((int)L(p[2]), out Span<byte> v);
                    return $"{B(ok)}:{Hx(v)}|{State(pk)}";
                });
            case "dpull":
            {
                bool ok = pk.Data().PullUp((int)L(p[1]), out Span<byte> v);
                return $"{B(ok)}:{Hx(v)}|{State(pk)}";
            }
            case "dcons":
            {
                bool ok = pk.Data().Consume((int)L(p[1]), out Span<byte> v);
                return $"{B(ok)}:{Hx(v)}|{State(pk)}";
            }
            case "dtrim":
                pk.Data().TrimFront((int)L(p[1]));
                return State(pk);
            case "dcap":
                return Panics(() =>
                {
                    pk.Data().CapLength((int)L(p[1]));
                    return State(pk);
                });
            case "readto":
            {
                var sw = new Collect();
                Errno err = pk.Data().ReadTo(sw, Bool(p[1]), out int n);
                string e = err == Errno.NOERRNO ? "<nil>" : err.ToString();
                return $"{n}:{e}:{Hx(sw.Bytes.ToArray())}|{State(pk)}";
            }
            case "readfrom":
            {
                Gvx.Buffer b = ViewsBuffer(p[1]);
                int got = pk.Data().ReadFrom(ref b, (int)L(p[2]));
                string s = $"{got}:{b.Size}|{State(pk)}";
                b.Release();
                return s;
            }
            case "merge":
            {
                Gvx.Buffer b = ViewsBuffer(p[1]);
                pk.Data().MergeBuffer(ref b);
                return State(pk);
            }
            case "clone":
            {
                PacketBuffer c = pk.Clone();
                string s = State(c);
                c.DecRef();
                return s;
            }
            case "inbound":
            {
                PacketBuffer c = pk.CloneToInbound();
                string s = State(c);
                c.DecRef();
                return s;
            }
            case "deep":
                return Panics(() =>
                {
                    PacketBuffer c = pk.DeepCopyForForwarding((int)L(p[1]));
                    try
                    {
                        return State(c);
                    }
                    finally
                    {
                        c.DecRef();
                    }
                });
            case "since":
            {
                View? v = StackPkg.PayloadSince(Hdr(pk, p[1]));
                string vs = v is null ? "nil" : Hx(v.AsSlice());
                v?.Release();
                Gvx.Buffer b = StackPkg.BufferSince(Hdr(pk, p[1]));
                string s = $"{vs}:{Hx(b.Flatten())}";
                b.Release();
                return s;
            }
            case "range":
            {
                Tcpip.Stack.Range rg = pk.Data().AsRange().SubRange((int)L(p[1])).Capped((int)L(p[2]));
                return $"{rg.Size()}:{Hx(rg.ToSlice())}";
            }
            case "slices":
            {
                string parts = string.Join(".", pk.AsSlices().Select(s => Hx(s)));
                Gvx.Buffer b = pk.ToBuffer();
                string s = $"{parts}:{Hx(b.Flatten())}:{pk.Data().Checksum()}";
                b.Release();
                return s;
            }
            default:
                throw new FormatException(op);
        }
    }

    [Fact]
    public void Golden()
    {
        Replay("stack", "packet.txt", 600, new()
        {
            ["pkt"] = f =>
            {
                PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
                {
                    ReserveHeaderBytes = (int)L(f[1]),
                    Payload = ViewsBuffer(f[2]),
                });
                var outs = new List<string> { State(pk) };
                if (f[3] != "-")
                {
                    // Ops are comma separated; op arguments never contain commas.
                    outs.AddRange(f[3].Split(',').Select(op => Op(pk, op)));
                }
                pk.DecRef();
                return string.Join(",", outs);
            },
            ["reserve"] = f =>
            {
                PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
                {
                    ReserveHeaderBytes = (int)L(f[1]),
                    Payload = Gvx.Buffer.MakeWithData([1, 2, 3]),
                });
                string s = Panics(() =>
                {
                    pk.ReserveHeaderBytes((int)L(f[2]));
                    return State(pk);
                });
                pk.DecRef();
                return s;
            },
            ["exp"] = f =>
            {
                byte[] all = Unhex(f[3]);
                PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(all) });
                pk.NetworkProtocolNumber = (NetworkProtocolNumber)L(f[1]);
                pk.NetworkHeader().Consume((int)L(f[2]), out _);
                bool ok = pk.ExperimentOptionValue(out ushort v);
                pk.DecRef();
                return $"{v} {B(ok)}";
            },
            ["list"] = f =>
            {
                PacketBufferList l = default;
                var outs = new List<string>();
                foreach (string op in f[1].Split(','))
                {
                    if (op == "pop")
                    {
                        PacketBuffer? p = l.PopFront();
                        if (p is null)
                        {
                            outs.Add("nil");
                        }
                        else
                        {
                            outs.Add($"{p.Data().Size()}:{l.Len()}");
                            p.DecRef();
                        }
                        continue;
                    }
                    int n = (int)L(op[5..]);
                    l.PushBack(PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(new byte[n]) }));
                    outs.Add(l.Len().ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                var sizes = new List<string>();
                foreach (PacketBuffer p in l.AsSlice())
                {
                    sizes.Add(p.Data().Size().ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                l.Reset();
                return $"{string.Join(",", outs)} {string.Join(".", sizes)} {l.Len()}";
            },
            ["structsize"] = _ => PacketBuffer.PacketBufferStructSize.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["headertype"] = f => ((HeaderType)L(f[1])).String(),
        });
    }
}

public class StackPacketAllocationTests
{
    private static readonly byte[] Frame = new byte[14 + 20 + 20 + 64];

    private static int Cycle()
    {
        PacketBuffer pk = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Frame) });
        pk.LinkHeader().Consume(14, out _);
        pk.NetworkHeader().Consume(20, out _);
        pk.TransportHeader().Consume(20, out _);
        PacketBuffer c = pk.Clone();
        int n = c.Data().Size() + pk.HeaderSize();
        c.DecRef();
        pk.DecRef();

        PacketBuffer o = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = 54, Payload = Gvx.Buffer.MakeWithData(Frame.AsSpan(0, 64)) });
        o.TransportHeader().Push(20).Clear();
        o.NetworkHeader().Push(20).Clear();
        o.LinkHeader().Push(14).Clear();
        n += o.Size();
        o.DecRef();
        return n;
    }

    [Fact]
    public void ConsumeCloneAndPushDoNotAllocate()
    {
        long acc = 0;
        for (int i = 0; i < 100; i++)
        {
            acc += Cycle();
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            acc += Cycle();
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0, allocated);
        Assert.NotEqual(0, acc);
    }
}
