// Replays tests/golden/pipe/trace.txt, written by oracle/golden_pipe.go from
// the real pkg/sentry/kernel/pipe code on an anonymous VFS mount.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using Xunit;
using PipeT = Gvx.Sentry.Kernel.Pipe.Pipe;

namespace Gvx.Tests;

public sealed class PipeGoldenTests
{
    /// <summary>A regular in-memory file whose reads and writes move at most limit bytes.</summary>
    private sealed class PmFile(long limit) : FileDescriptionImpl
    {
        public readonly FileDescription Vfsfd = new();
        public byte[] Data = [];

        public override void Release(IContext ctx)
        {
        }

        public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
        {
            stat = default;
            return DentryMetadataFileDescriptionImpl.Stat();
        }

        public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

        public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n) => PWrite(ctx, src, Data.Length, opts, out n);

        public override Errno PWrite(IContext ctx, IOSequence src, long off, WriteOptions opts, out long n)
        {
            var buf = new byte[Math.Min(src.NumBytes, limit)];
            Errno err = src.CopyIn(ctx, buf, out int c);
            long end = off + c;
            if (end > Data.Length)
            {
                Array.Resize(ref Data, (int)end);
            }
            buf.AsSpan(0, c).CopyTo(Data.AsSpan((int)off));
            n = c;
            return err;
        }

        public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
        {
            Errno err = PRead(ctx, dst, 0, opts, out n);
            Data = Data[(int)n..];
            return err;
        }

        public override Errno PRead(IContext ctx, IOSequence dst, long off, ReadOptions opts, out long n)
        {
            if (off >= Data.Length)
            {
                n = 0;
                return GoErr.EOF;
            }
            long m = Math.Min(Math.Min(dst.NumBytes, limit), Data.Length - off);
            Errno err = dst.CopyOut(ctx, Data.AsSpan((int)off, (int)m), out int c);
            n = c;
            return err;
        }
    }

    private sealed class Listener(List<string> o, string name) : IEventListener
    {
        public void NotifyEvent(EventMask m) => o.Add($"  ev {name} {IpcTestContext.Hex((ulong)m)}");
    }

    private sealed class Ent(string name, FileDescription fd)
    {
        public readonly string Name = name;
        public readonly FileDescription Fd = fd;
        public readonly VFSPipeFD Pfd = (VFSPipeFD)fd.Impl();
        public Entry? E;
    }

    private sealed class Scenario
    {
        public IpcTestContext Ctx = null!;
        public VirtualFilesystem Vfs = null!;
        public VirtualDentry Vd;
        public VFSPipe Vp = null!;
        public FileDescription R2 = null!;
        public FileDescription W2 = null!;
        public readonly List<Ent> Fds = [];
        public readonly List<FileDescription> FileFds = [];
        public int NextFD;
        public int Files;

        public Ent Get(string name) => Fds.First(e => e.Name == name);

        public string Add(FileDescription fd)
        {
            var e = new Ent($"f{NextFD++}", fd);
            Fds.Add(e);
            return e.Name;
        }

        public void Close()
        {
            foreach (FileDescription fd in FileFds)
            {
                fd.DecRef(Ctx);
            }
            R2.DecRef(Ctx);
            W2.DecRef(Ctx);
            Vd.DecRef(Ctx);
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string Err(Errno e) => e == Errno.NOERRNO ? "ok" : e == GoErr.EOF ? "EOF" : $"err={(int)e}";

    private static byte[] Text(long n, uint seed)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(((uint)i * 7) + seed);
        }
        return b;
    }

    private static string Fnv(ReadOnlySpan<byte> b)
    {
        ulong h = 14695981039346656037;
        foreach (byte c in b)
        {
            h ^= c;
            h *= 1099511628211;
        }
        return h.ToString("x", CultureInfo.InvariantCulture);
    }

    private static uint Hex32(string s) => Convert.ToUInt32(s, 16);

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    [Fact]
    public void Trace()
    {
        string[] lines = Golden.Lines("pipe", "trace.txt");
        Scenario? sc = null;
        var outp = new List<string>();
        int i = 0, ops = 0;
        while (i < lines.Length)
        {
            string line = lines[i++];
            outp.Clear();
            Run(ref sc, line.Split(' '), outp);
            foreach (string o in outp)
            {
                Assert.True(i < lines.Length, $"missing output for {line}");
                Assert.Equal(lines[i], o);
                i++;
            }
            Assert.True(i >= lines.Length || (!lines[i].StartsWith("= ", StringComparison.Ordinal) && !lines[i].StartsWith("  ", StringComparison.Ordinal)), $"unconsumed output after {line}: {(i < lines.Length ? lines[i] : "")}");
            ops++;
        }
        sc?.Close();
        Assert.True(ops > 4000);
    }

    private static void Run(ref Scenario? scn, string[] f, List<string> o)
    {
        if (f[0] == "scenario")
        {
            scn?.Close();
            var s = new Scenario { Ctx = new IpcTestContext { Creds = IpcTestContext.MakeCreds()[0] } };
            s.Ctx.Clock.Store(Gvx.Sentry.Ktime.Ktime.FromNanoseconds(1_700_000_000_000_000_000));
            s.Ctx.Extra[Linux.CtxSignalNoInfoFuncKey] = new Func<Signal, Errno>(sig =>
            {
                o.Add($"  sig {sig.Value}");
                return Errno.NOERRNO;
            });
            s.Vfs = new VirtualFilesystem();
            Assert.Equal(Errno.NOERRNO, s.Vfs.Init(s.Ctx));
            s.Vd = s.Vfs.NewAnonVirtualDentry("pipe");
            s.Vp = new VFSPipe(f[2] == "true", L(f[3]));
            var vp2 = new VFSPipe(false, 8192);
            Assert.Equal(Errno.NOERRNO, vp2.ReaderWriterPair(s.Ctx, s.Vd.Mount, s.Vd.Dentry, 0, out FileDescription? r2, out FileDescription? w2));
            s.R2 = r2!;
            s.W2 = w2!;
            scn = s;
            return;
        }
        Scenario sc = scn!;
        IpcTestContext ctx = sc.Ctx;
        switch (f[0])
        {
            case "pair":
                {
                    Errno err = sc.Vp.ReaderWriterPair(ctx, sc.Vd.Mount, sc.Vd.Dentry, Hex32(f[1]), out FileDescription? r, out FileDescription? w);
                    o.Add(err != Errno.NOERRNO ? $"= {Err(err)}" : $"= {sc.Add(r!)} {sc.Add(w!)}");
                    return;
                }
            case "open":
                {
                    Errno err = sc.Vp.Open(ctx, sc.Vd.Mount, sc.Vd.Dentry, Hex32(f[1]), new FileLocks(), out FileDescription? fd);
                    o.Add(err != Errno.NOERRNO ? $"= {Err(err)}" : $"= {sc.Add(fd!)}");
                    return;
                }
            case "write":
                {
                    Ent e = sc.Get(f[1]);
                    Errno err = e.Fd.Write(ctx, IOSequence.OfBytes(Text(L(f[2]), uint.Parse(f[3]))), default, out long c);
                    o.Add($"= {c} {Err(err)}");
                    return;
                }
            case "read":
                {
                    Ent e = sc.Get(f[1]);
                    var buf = new byte[L(f[2])];
                    Errno err = e.Fd.Read(ctx, IOSequence.OfBytes(buf), default, out long c);
                    o.Add($"= {c} {Err(err)} {Fnv(buf.AsSpan(0, (int)c))}");
                    return;
                }
            case "ready":
                o.Add($"= {IpcTestContext.Hex((ulong)sc.Get(f[1]).Fd.Readiness(EventMask.AllEvents | EventMask.EventInternal))}");
                return;
            case "watch":
                {
                    Ent e = sc.Get(f[1]);
                    e.E = new Entry(new Listener(o, e.Name), (EventMask)Convert.ToUInt64(f[2], 16));
                    Errno err = e.Fd.EventRegister(e.E);
                    o.Add($"= {Err(err)}");
                    return;
                }
            case "close":
                {
                    Ent e = sc.Get(f[1]);
                    if (e.E is not null)
                    {
                        e.Fd.EventUnregister(e.E);
                    }
                    e.Fd.DecRef(ctx);
                    sc.Fds.Remove(e);
                    o.Add("= ok");
                    return;
                }
            case "ioctl":
                {
                    Ent e = sc.Get(f[1]);
                    var buf = new byte[4];
                    SyscallArguments args = default;
                    args[1] = new SyscallArgument(Hex32(f[2]));
                    args[2] = new SyscallArgument(0);
                    Errno err = e.Fd.Ioctl(ctx, new BytesIO(buf), 0, args, out ulong ret);
                    o.Add($"= {ret} {Err(err)} {Convert.ToHexStringLower(buf)}");
                    return;
                }
            case "setsize":
                {
                    Ent e = sc.Get(f[1]);
                    Errno err = e.Pfd.SetPipeSize(L(f[2]), out long got);
                    o.Add($"= {got} {Err(err)} size={e.Pfd.PipeSize()}");
                    return;
                }
            case "splice":
                {
                    Ent e = sc.Get(f[1]);
                    bool tee = f[2] == "true", toOther = f[3] == "true";
                    VFSPipeFD p2r = (VFSPipeFD)sc.R2.Impl(), p2w = (VFSPipeFD)sc.W2.Impl();
                    VFSPipeFD dst = p2w, src = e.Pfd;
                    if (!toOther)
                    {
                        dst = e.Pfd;
                        src = p2r;
                    }
                    Errno err = tee ? PipeT.Tee(ctx, dst, src, L(f[4]), out long c) : PipeT.Splice(ctx, dst, src, L(f[4]), out c);
                    o.Add($"= {c} {Err(err)} other={IpcTestContext.Hex((ulong)sc.R2.Readiness(EventMask.AllEvents))}");
                    return;
                }
            case "drain":
                {
                    var buf = new byte[1 << 17];
                    Errno err = sc.R2.Read(ctx, IOSequence.OfBytes(buf), default, out long c);
                    o.Add($"= {c} {Err(err)} {Fnv(buf.AsSpan(0, (int)c))}");
                    return;
                }
            case "splicefile":
                {
                    Ent e = sc.Get(f[1]);
                    bool toFile = f[2] == "true";
                    var pm = new PmFile(L(f[3]));
                    if (!toFile)
                    {
                        pm.Data = Text(70000, (uint)sc.Files);
                    }
                    Assert.Equal(Errno.NOERRNO, pm.Vfsfd.Init(pm, Linux.O_RDWR, ctx.Creds, sc.Vd.Mount, sc.Vd.Dentry, default));
                    sc.Files++;
                    sc.FileFds.Add(pm.Vfsfd);
                    long n = L(f[4]), off = L(f[5]);
                    Errno err = toFile ? e.Pfd.SpliceToNonPipe(ctx, pm.Vfsfd, off, n, out long c) : e.Pfd.SpliceFromNonPipe(ctx, pm.Vfsfd, off, n, out c);
                    o.Add($"= {c} {Err(err)} file={pm.Data.Length} {Fnv(pm.Data)}");
                    return;
                }
            case "writeto":
                {
                    Ent e = sc.Get(f[1]);
                    var ms = new MemoryStream();
                    Errno err = e.Pfd.Pipe().WriteTo(ctx, ms, L(f[3]), f[2] == "true", out long c);
                    o.Add($"= {c} {Err(err)} {Fnv(ms.ToArray())}");
                    return;
                }
            case "readfrom":
                {
                    Ent e = sc.Get(f[1]);
                    var ms = new MemoryStream(Text(L(f[3]), 3));
                    Errno err = e.Pfd.Pipe().ReadFrom(ctx, ms, L(f[2]), out long c);
                    o.Add($"= {c} {Err(err)}");
                    return;
                }
            case "seekish":
                {
                    Ent e = sc.Get(f[1]);
                    var buf = new byte[8];
                    Errno err = e.Fd.PRead(ctx, IOSequence.OfBytes(buf), 0, default, out long c);
                    Errno err2 = e.Fd.PWrite(ctx, IOSequence.OfBytes(buf), 0, default, out long c2);
                    Errno err3 = e.Fd.Allocate(ctx, 0, 0, 10);
                    o.Add($"= {c} {Err(err)} {c2} {Err(err2)} {Err(err3)} epollable={B(e.Fd.Epollable())}");
                    return;
                }
            case "closeall":
                {
                    foreach (Ent e in sc.Fds)
                    {
                        if (e.E is not null)
                        {
                            e.Fd.EventUnregister(e.E);
                        }
                    }
                    foreach (Ent e in sc.Fds)
                    {
                        e.Fd.DecRef(ctx);
                    }
                    sc.Fds.Clear();
                    o.Add("= ok");
                    return;
                }
            default:
                Assert.Fail($"unknown op {string.Join(' ', f)}");
                return;
        }
    }

    [Fact]
    public void WriteReadAndSpliceDoNotAllocate()
    {
        var ctx = new IpcTestContext { Creds = IpcTestContext.MakeCreds()[0] };
        var vfsObj = new VirtualFilesystem();
        Assert.Equal(Errno.NOERRNO, vfsObj.Init(ctx));
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("pipe");
        var vp = new VFSPipe(false, PipeT.DefaultPipeSize);
        var vp2 = new VFSPipe(false, PipeT.DefaultPipeSize);
        Assert.Equal(Errno.NOERRNO, vp.ReaderWriterPair(ctx, vd.Mount, vd.Dentry, 0, out FileDescription? r, out FileDescription? w));
        Assert.Equal(Errno.NOERRNO, vp2.ReaderWriterPair(ctx, vd.Mount, vd.Dentry, 0, out FileDescription? r2, out FileDescription? w2));
        IOSequence src = IOSequence.OfBytes(new byte[512]);
        IOSequence dst = IOSequence.OfBytes(new byte[512]);
        var pr = (VFSPipeFD)r!.Impl();
        var pw2 = (VFSPipeFD)w2!.Impl();
        bool ok = true;
        // Warm up the buffers to full size so growth does not count.
        ok &= w!.Write(ctx, IOSequence.OfBytes(new byte[PipeT.DefaultPipeSize]), default, out _) == Errno.NOERRNO;
        ok &= r.Read(ctx, IOSequence.OfBytes(new byte[PipeT.DefaultPipeSize]), default, out _) == Errno.NOERRNO;
        ok &= w2.Write(ctx, IOSequence.OfBytes(new byte[PipeT.DefaultPipeSize]), default, out _) == Errno.NOERRNO;
        ok &= r2!.Read(ctx, IOSequence.OfBytes(new byte[PipeT.DefaultPipeSize]), default, out _) == Errno.NOERRNO;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 64; i++)
            {
                ok &= w.Write(ctx, src, default, out long n) == Errno.NOERRNO && n == 512;
                ok &= PipeT.Splice(ctx, pw2, pr, 512, out n) == Errno.NOERRNO && n == 512;
                ok &= r2.Read(ctx, dst, default, out n) == Errno.NOERRNO && n == 512;
            }
        });
        Assert.True(ok);
        Assert.Equal(0, bytes);
        r.DecRef(ctx);
        w.DecRef(ctx);
        r2.DecRef(ctx);
        w2.DecRef(ctx);
        vd.DecRef(ctx);
    }
}
