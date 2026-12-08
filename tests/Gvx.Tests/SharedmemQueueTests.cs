// Differential tests for pkg/tcpip/link/sharedmem/pipe and queue. They replay
// tests/golden/fdlink/pipe.txt and queue.txt from oracle/golden_fdlink.go and
// compare every result, ring hash, and the final ring memory.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Tcpip.Link.Sharedmem.Queue;
using static Gvx.Tests.TcpipGolden;
using PipeRx = Gvx.Tcpip.Link.Sharedmem.Pipe.Rx;
using PipeTx = Gvx.Tcpip.Link.Sharedmem.Pipe.Tx;
using QueueRx = Gvx.Tcpip.Link.Sharedmem.Queue.Rx;
using QueueTx = Gvx.Tcpip.Link.Sharedmem.Queue.Tx;
using Q = Gvx.Tcpip.Link.Sharedmem.Queue.Queue;

namespace Gvx.Tests;

/// <summary>Pinned memory for pipe tests.</summary>
internal sealed class FdlPinned
{
    public readonly byte[] Bytes;

    public FdlPinned(int n) => Bytes = GC.AllocateArray<byte>(n, pinned: true);

    public nint Addr => Marshal.UnsafeAddrOfPinnedArrayElement(Bytes, 0);

    public static string Fnv(ReadOnlySpan<byte> b)
    {
        ulong h = 14695981039346656037;
        foreach (byte c in b)
        {
            h ^= c;
            h *= 1099511628211;
        }
        return h.ToString("x16");
    }
}

public class SharedmemQueueTests
{
    private static string Slice(bool ok, Span<byte> b) => ok ? Hx(b) : "nil";

    [Fact]
    public void PipeGolden()
    {
        string[] lines = File.ReadAllLines(Golden.PathOf("fdlink", "pipe.txt"));
        int i = 0;
        int runs = 0;
        while (i < lines.Length)
        {
            string[] head = lines[i++].Split(' ');
            Assert.Equal("pipe", head[0]);
            int size = int.Parse(head[1]);
            var mem = new FdlPinned(size);
            PipeTx tx = default;
            PipeRx rx = default;
            tx.Init(mem.Addr, size);
            rx.Init(mem.Addr, size);
            byte fill = 0;
            while (!lines[i].StartsWith("end ", StringComparison.Ordinal))
            {
                string want = lines[i++];
                string[] f = want.Split(' ');
                string res;
                switch (f[0])
                {
                    case "push":
                        if (tx.TryPush(ulong.Parse(f[1]), out Span<byte> b))
                        {
                            for (int k = 0; k < b.Length; k++)
                            {
                                b[k] = ++fill;
                            }
                            res = b.Length.ToString();
                        }
                        else
                        {
                            res = "nil";
                        }
                        break;
                    case "tflush":
                        tx.Flush();
                        res = "ok";
                        break;
                    case "tabort":
                        tx.Abort();
                        res = "ok";
                        break;
                    case "cap":
                        res = tx.Capacity(ulong.Parse(f[1])).ToString();
                        break;
                    case "pull":
                        bool ok = rx.TryPull(out Span<byte> p);
                        res = Slice(ok, p);
                        break;
                    case "rflush":
                        rx.Flush();
                        res = "ok";
                        break;
                    case "rabort":
                        rx.Abort();
                        res = "ok";
                        break;
                    default:
                        throw new InvalidDataException(want);
                }
                Assert.Equal(want, $"{f[0]} {f[1]} => {res} {FdlPinned.Fnv(tx.Bytes())}");
            }
            Assert.Equal(lines[i++], $"end {Hx(tx.Bytes())}");
            runs++;
        }
        Assert.Equal(60, runs);
    }

    [Fact]
    public void QueueGolden()
    {
        string[] lines = File.ReadAllLines(Golden.PathOf("fdlink", "queue.txt"));
        int i = 0;
        int runs = 0;
        var outBufs = new List<RxBuffer>();
        while (i < lines.Length)
        {
            string headLine = lines[i++];
            string[] head = headLine.Split(' ');
            int txSize = int.Parse(head[1]);
            int rxSize = int.Parse(head[2]);
            var txb = new FdlPinned(txSize);
            var rxb = new FdlPinned(rxSize);
            var shared = new FdlPinned(8);
            PipeRx peerRx = default;
            PipeTx peerTx = default;
            peerRx.Init(txb.Addr, txSize);
            peerTx.Init(rxb.Addr, rxSize);
            string State() => $"{FdlPinned.Fnv(txb.Bytes)} {FdlPinned.Fnv(rxb.Bytes)} {BinaryPrimitives.ReadUInt32LittleEndian(shared.Bytes)}";
            QueueTx tq = default;
            QueueRx rq = default;
            if (head[0] == "txq")
            {
                tq.Init(txb.Addr, txSize, rxb.Addr, rxSize, shared.Addr);
            }
            else
            {
                rq.Init(txb.Addr, txSize, rxb.Addr, rxSize, shared.Addr);
                Assert.Equal(headLine, $"rxq {txSize} {rxSize} => {rq.PostedBuffersLimit()}");
            }
            while (!lines[i].StartsWith("end ", StringComparison.Ordinal))
            {
                string want = lines[i++];
                int arrow = want.IndexOf(" => ", StringComparison.Ordinal);
                string[] f = want[..arrow].Split(' ');
                string line;
                switch (f[0])
                {
                    case "enq":
                    {
                        ulong id = ulong.Parse(f[1]);
                        uint total = uint.Parse(f[2]);
                        TxBuffer? headBuf = null;
                        uint cnt = 0;
                        if (f[3] != "-")
                        {
                            foreach (string s in f[3].Split(',', StringSplitOptions.RemoveEmptyEntries))
                            {
                                string[] p = s.Split('.');
                                headBuf = new TxBuffer { Offset = ulong.Parse(p[0]), Size = uint.Parse(p[1]), Next = headBuf };
                                cnt++;
                            }
                        }
                        line = $"enq {f[1]} {f[2]} {f[3]} => {B(tq.Enqueue(id, total, cnt, headBuf))}";
                        break;
                    }
                    case "ppull" when head[0] == "txq":
                    {
                        if (!peerRx.TryPull(out Span<byte> b))
                        {
                            line = "ppull => nil";
                        }
                        else if (b.Length < 16)
                        {
                            line = $"ppull => short {Hx(b)}";
                        }
                        else
                        {
                            TxPacketInfo info = Q.DecodeTxPacketHeader(b);
                            string s = $"{info.ID} {info.Size} {info.Reserved} {info.BufferCount}";
                            for (int k = 0; k < info.BufferCount; k++)
                            {
                                TxBuffer d = Q.DecodeTxBufferHeader(b, k);
                                s += $" {d.Offset}.{d.Size}";
                            }
                            line = "ppull => " + s;
                        }
                        peerRx.Flush();
                        break;
                    }
                    case "pdone":
                    {
                        int n = int.Parse(f[1]);
                        ulong id = ulong.Parse(f[2]);
                        if (!peerTx.TryPush((ulong)n, out Span<byte> b))
                        {
                            line = $"pdone {n} {id} => nil";
                            break;
                        }
                        if (n == 8)
                        {
                            Q.EncodeTxCompletion(b, id);
                        }
                        else
                        {
                            for (int k = 0; k < b.Length; k++)
                            {
                                b[k] = (byte)(id >> (8 * (k % 8)));
                            }
                        }
                        peerTx.Flush();
                        line = $"pdone {n} {id} => ok";
                        break;
                    }
                    case "completed":
                    {
                        bool ok = tq.CompletedPacket(out ulong id);
                        line = $"completed => {id} {B(ok)}";
                        break;
                    }
                    case "notif":
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(shared.Bytes, uint.Parse(f[1]));
                        line = $"notif {f[1]} => {B(tq.NotificationsEnabled())}";
                        break;
                    }
                    case "post":
                    {
                        var bufs = new List<RxBuffer>();
                        if (f[1] != "-")
                        {
                            foreach (string s in f[1].Split(',', StringSplitOptions.RemoveEmptyEntries))
                            {
                                string[] p = s.Split('.');
                                bufs.Add(new RxBuffer { Offset = ulong.Parse(p[0]), Size = uint.Parse(p[1]), ID = ulong.Parse(p[2]), UserData = ulong.Parse(p[3]) });
                            }
                        }
                        line = $"post {f[1]} => {B(rq.PostBuffers(CollectionsMarshal.AsSpan(bufs)))}";
                        break;
                    }
                    case "ppull":
                    {
                        bool flush = f[1] == "true";
                        if (!peerRx.TryPull(out Span<byte> b))
                        {
                            line = $"ppull {f[1]} => nil";
                        }
                        else
                        {
                            RxBuffer d = Q.DecodeRxBufferHeader(b);
                            line = $"ppull {f[1]} => {b.Length} {d.Offset} {d.Size} {d.ID} {d.UserData}";
                        }
                        if (flush)
                        {
                            peerRx.Flush();
                        }
                        break;
                    }
                    case "pfill":
                    {
                        int sz = int.Parse(f[1]);
                        uint total = uint.Parse(f[2]);
                        if (!peerTx.TryPush((ulong)sz, out Span<byte> b))
                        {
                            line = $"pfill {sz} {total} => nil";
                            break;
                        }
                        if (sz >= 8)
                        {
                            string[] parts = f[3].Split(':');
                            Q.EncodeRxCompletion(b, total, uint.Parse(parts[0]));
                            int k = 0;
                            foreach (string s in parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries))
                            {
                                string[] p = s.Split('.');
                                Q.EncodeRxCompletionBuffer(b, k++, new RxBuffer { Offset = ulong.Parse(p[0]), Size = uint.Parse(p[1]), ID = ulong.Parse(p[2]), UserData = ulong.Parse(p[3]) });
                            }
                        }
                        else
                        {
                            b.Fill((byte)total);
                        }
                        peerTx.Flush();
                        line = $"pfill {sz} {total} {f[3]} => ok";
                        break;
                    }
                    case "deq":
                    {
                        outBufs.Clear();
                        uint n = rq.Dequeue(outBufs);
                        string s = $"{outBufs.Count} {n}";
                        foreach (RxBuffer b in outBufs)
                        {
                            s += $" {b.Offset}.{b.Size}.{b.ID}.{b.UserData}";
                        }
                        line = "deq => " + s;
                        break;
                    }
                    case "enable":
                        rq.EnableNotification();
                        line = "enable => ok";
                        break;
                    case "disable":
                        rq.DisableNotification();
                        line = "disable => ok";
                        break;
                    default:
                        throw new InvalidDataException(want);
                }
                Assert.Equal(want, $"{line} {State()}");
            }
            Assert.Equal(lines[i++], $"end {Hx(txb.Bytes)} {Hx(rxb.Bytes)}");
            runs++;
        }
        Assert.Equal(40, runs);
    }
}
