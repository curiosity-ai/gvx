// Differential tests for Gvx.Rawfile (Go: pkg/rawfile) against tests/golden/rawfile.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Interop;
using RF = Gvx.Rawfile.Rawfile;

namespace Gvx.Tests;

public sealed class RawfileGoldenTests
{
    private static string E(Errno e) => HostScript.Err(e);

    private static byte[] Pinned(byte[] src)
    {
        byte[] p = GC.AllocateArray<byte>(src.Length, pinned: true);
        src.CopyTo(p, 0);
        return p;
    }

    private static int[] Lens(string list) => [.. list.Split(',').Select(HostScript.Atoi)];

    // Iovecs over consecutive pieces of one pinned array; empty pieces get a zero Iovec.
    private static Iovec[] Pieces(byte[] pinned, int[] lens)
    {
        var iovs = new Iovec[lens.Length];
        int off = 0;
        for (int i = 0; i < lens.Length; i++)
        {
            iovs[i] = lens[i] == 0 ? default : RF.IovecFromBytes(pinned, off, lens[i]);
            off += lens[i];
        }
        return iovs;
    }

    private static void Later(int ms, Action a) => new Thread(() =>
    {
        Thread.Sleep(ms);
        a();
    }) { IsBackground = true }.Start();

    internal static readonly Dictionary<string, HostOp> Ops = new()
    {
        ["nbwrite"] = (s, a) => E(RF.NonBlockingWrite(s.Raw(a[0]), HostScript.Pattern(HostScript.Atoi(a[2]), HostScript.Atoi(a[1])))),
        ["nbwritev"] = (s, a) =>
        {
            int[] lens = Lens(a[2]);
            byte[] data = Pinned(HostScript.Pattern(lens.Sum(), HostScript.Atoi(a[1])));
            var iovs = new List<Iovec>();
            var keep = new List<byte[]>();
            int off = 0;
            foreach (int l in lens)
            {
                RF.AppendIovecFromBytes(iovs, data, off, l, RF.MaxIovs, keep);
                off += l;
            }
            return E(RF.NonBlockingWriteIovec(s.Raw(a[0]), iovs.ToArray()));
        },
        ["blockingread"] = (s, a) =>
        {
            var b = new byte[HostScript.Atoi(a[1])];
            Errno e = RF.BlockingRead(s.Raw(a[0]), b, out long n);
            return $"{n} {E(e)} {HostScript.Digest(b.AsSpan(0, (int)Math.Max(n, 0)))}";
        },
        ["bgwrite"] = (s, a) =>
        {
            int fd = s.Raw(a[0]);
            byte[] data = HostScript.Pattern(HostScript.Atoi(a[2]), HostScript.Atoi(a[1]));
            Later(HostScript.Atoi(a[3]), () => Posix.Write(fd, data));
            return "0";
        },
        ["blockingpoll"] = (s, a) =>
        {
            Span<PollEvent> ev = [new PollEvent { FD = s.Raw(a[0]), Events = (short)HostScript.Atoi(a[1]) }];
            int ms = HostScript.Atoi(a[2]);
            Timespec[] ts = ms >= 0 ? [new Timespec { Sec = ms / 1000, Nsec = ms % 1000 * 1_000_000L }] : [];
            // Retry EINTR, as the oracle does: a GC signal can interrupt ppoll.
            Errno e = RF.BlockingPoll(ev, ts, out long n);
            while (e == Errno.EINTR)
            {
                e = RF.BlockingPoll(ev, ts, out n);
            }
            return $"{n} {E(e)} 0x{(ushort)ev[0].Revents:x}";
        },
        ["eventfd"] = (s, a) =>
        {
            int fd = Posix.Eventfd(0, HostScript.OCloexec | HostScript.ONonblock);
            if (fd < 0)
            {
                return HostScript.ErrOf(fd);
            }
            s.Put(a[0], fd);
            return "0";
        },
        ["bgsignal"] = (s, a) =>
        {
            int fd = s.Raw(a[0]);
            Later(HostScript.Atoi(a[1]), () =>
            {
                byte[] b = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(b, 1);
                Posix.Write(fd, b);
            });
            return "0";
        },
        ["pollstop"] = (s, a) =>
        {
            bool stopped = RF.BlockingPollUntilStopped(s.Raw(a[0]), s.Raw(a[1]), (short)HostScript.Atoi(a[2]), out Errno e);
            while (e == Errno.EINTR)
            {
                stopped = RF.BlockingPollUntilStopped(s.Raw(a[0]), s.Raw(a[1]), (short)HostScript.Atoi(a[2]), out e);
            }
            return $"{(stopped ? "true" : "false")} {E(e)}";
        },
        ["readvstop"] = (s, a) =>
        {
            int[] lens = Lens(a[2]);
            byte[] buf = GC.AllocateArray<byte>(lens.Sum(), pinned: true);
            Errno e = RF.BlockingReadvUntilStopped(s.Raw(a[0]), s.Raw(a[1]), Pieces(buf, lens), out long n);
            return $"{n} {E(e)} {HostScript.Digest(buf.AsSpan(0, (int)Math.Max(n, 0)))}";
        },
        ["recvmmsgstop"] = (s, a) =>
        {
            int count = HostScript.Atoi(a[2]), size = HostScript.Atoi(a[3]);
            byte[] buf = GC.AllocateArray<byte>(count * size, pinned: true);
            Iovec[] iovs = GC.AllocateArray<Iovec>(count, pinned: true);
            var msgs = new MMsgHdr[count];
            for (int i = 0; i < count; i++)
            {
                iovs[i] = RF.IovecFromBytes(buf, i * size, size);
                msgs[i].Msg.Iov = System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(iovs, i);
                msgs[i].Msg.SetIovlen(1);
            }
            Errno e = RF.BlockingRecvMMsgUntilStopped(s.Raw(a[0]), s.Raw(a[1]), msgs, out long n);
            var outs = new List<string> { n.ToString(System.Globalization.CultureInfo.InvariantCulture), E(e) };
            for (int i = 0; i < n; i++)
            {
                outs.Add($"{msgs[i].Len}:{HostScript.Digest(buf.AsSpan(i * size, (int)msgs[i].Len))}");
            }
            return string.Join(' ', outs);
        },
        ["sendmmsg"] = (s, a) =>
        {
            int count = HostScript.Atoi(a[1]), seed = HostScript.Atoi(a[2]), size = HostScript.Atoi(a[3]);
            Iovec[] iovs = GC.AllocateArray<Iovec>(count, pinned: true);
            var keep = new List<byte[]>();
            var msgs = new MMsgHdr[count];
            for (int i = 0; i < count; i++)
            {
                byte[] p = Pinned(HostScript.Pattern(size + i, seed + i));
                keep.Add(p);
                iovs[i] = RF.IovecFromBytes(p);
                msgs[i].Msg.Iov = System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(iovs, i);
                msgs[i].Msg.SetIovlen(1);
            }
            Errno e = RF.NonBlockingSendMMsg(s.Raw(a[0]), msgs, out long n);
            GC.KeepAlive(keep);
            var outs = new List<string> { n.ToString(System.Globalization.CultureInfo.InvariantCulture), E(e) };
            for (int i = 0; i < Math.Max(n, 0); i++)
            {
                outs.Add(msgs[i].Len.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            return string.Join(' ', outs);
        },
        ["appendiov"] = (s, a) =>
        {
            int max = HostScript.Atoi(a[0]);
            int[] lens = Lens(a[1]);
            byte[] data = Pinned(HostScript.Pattern(lens.Sum(), 99));
            var iovs = new List<Iovec>();
            var keep = new List<byte[]>();
            int off = 0;
            foreach (int l in lens)
            {
                RF.AppendIovecFromBytes(iovs, data, off, l, max, keep);
                off += l;
            }
            var all = new List<byte>();
            foreach (Iovec iov in iovs)
            {
                all.AddRange(Posix.SpanAt(iov.Base, (int)iov.Len).ToArray());
            }
            GC.KeepAlive(keep);
            return $"{iovs.Count} {string.Join(',', iovs.Select(i => i.Len))} {HostScript.Digest(all.ToArray())}";
        },
        ["getmtu"] = (s, a) =>
        {
            Errno e = RF.GetMTU(a[0], out uint mtu);
            return $"{mtu} {E(e)}";
        },
    };

    [Fact]
    public void Script() => HostScript.Run("rawfile", "script.txt", Ops);

    [Fact]
    public void LoopbackMtu()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/sys/class/net/lo/mtu"), "needs Linux loopback");
        Assert.Equal(Errno.NOERRNO, RF.GetMTU("lo", out uint mtu));
        Assert.Equal(uint.Parse(File.ReadAllText("/sys/class/net/lo/mtu").Trim(), System.Globalization.CultureInfo.InvariantCulture), mtu);
    }

    [Fact]
    public void EmptyArgumentsPanicOnLinux()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux build panics");
        Assert.Throws<IndexOutOfRangeException>(() => RF.IovecFromBytes(new byte[1], 0, 0));
        Assert.Throws<IndexOutOfRangeException>(() => RF.NonBlockingWriteIovec(-1, []));
        Assert.Throws<IndexOutOfRangeException>(() => RF.NonBlockingSendMMsg(-1, [], out _));
    }

    [Fact]
    public void NonBlockingWriteAndBlockingReadDoNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux pipe");
        Assert.Equal(0, Posix.Pipe2(HostScript.OCloexec | HostScript.ONonblock, out int r, out int w));
        try
        {
            byte[] buf = new byte[64];
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    if (RF.NonBlockingWrite(w, buf) != Errno.NOERRNO || RF.BlockingRead(r, buf, out long n) != Errno.NOERRNO || n != 64)
                    {
                        throw new InvalidOperationException();
                    }
                }
            });
            Assert.Equal(0, bytes);
        }
        finally
        {
            Posix.Close(r);
            Posix.Close(w);
        }
    }
}
