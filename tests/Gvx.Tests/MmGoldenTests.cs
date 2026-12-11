// Replays tests/golden/mm/trace.txt, written by oracle/golden_mm.go from the
// real pkg/sentry/mm code over a memfd-backed MemoryFile and a fake
// platform whose address space records MapFile and Unmap calls.

using System.Buffers;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Usage;
using Gvx.Usermem;
using Xunit;
using FileMode = Gvx.Abi.FileMode;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;
using MmPkg = Gvx.Sentry.Mm.Mm;
using PgallocCtx = Gvx.Sentry.Pgalloc.ContextID;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using ShmCtx = Gvx.Sentry.Kernel.Shm.ContextID;
using ShmRegistry = Gvx.Sentry.Kernel.Shm.Registry;
using ShmSeg = Gvx.Sentry.Kernel.Shm.Shm;

namespace Gvx.Tests;

/// <summary>Collects the address space and mappable calls of one operation.</summary>
internal sealed class MmTestLog
{
    public readonly List<string> Lines = [];

    public void Add(string s) => Lines.Add(s);

    public static string X(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    public static string B(bool b) => b ? "true" : "false";
}

/// <summary>Names the objects of a scenario as the oracle does.</summary>
internal sealed class MmTestNames
{
    public MemoryFile Mf = null!;
    public readonly Dictionary<object, string> ByObj = new(ReferenceEqualityComparer.Instance);

    public string File(IFile f) => ReferenceEquals(f, Mf) ? "mf" : f.GetType().Name;

    public string Obj(object? o)
    {
        if (o is null)
        {
            return "-";
        }
        if (ByObj.TryGetValue(o, out string? s))
        {
            return s;
        }
        return o.GetType().Name switch
        {
            "AioMappable" => "*mm.aioMappable",
            "SpecialMappable" => "*mm.SpecialMappable",
            "RegularFile" => "*tmpfs.regularFile",
            "FileDescription" => "*vfs.FileDescription",
            string n => n,
        };
    }
}

/// <summary>A fake platform for memory manager tests (Go: mmPlatform in the oracle).</summary>
internal class MmTestPlatform(bool asio, ulong mapUnit, MmTestLog log, MmTestNames names) : IPlatform
{
    private int _nextAS;

    /// <summary>Whether address spaces own the spare pages of host blocks.</summary>
    public bool HostBlock { get; init; }

    public bool SupportsAddressSpaceIO() => asio;

    public bool DetectsCPUPreemption() => false;

    public bool HaveGlobalMemoryBarrier() => false;

    public ulong MapUnit() => mapUnit;

    public Addr MinUserAddress() => 0x10000;

    public Addr MaxUserAddress() => 0x7fffffff0000;

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        MmTestAddressSpace a = HostBlock ? new MmTestHBAddressSpace(_nextAS++, log, names) : new MmTestAddressSpace(_nextAS++, log, names);
        log.Add($"as{a.Id} new {MmTestLog.B(opts.DisableSyscallPatching)}");
        addressSpace = a;
        return null;
    }

    public PlatformContext NewContext(IContext ctx) => throw new NotSupportedException();

    public Exception? PreemptCPU(int cpu) => throw new NotSupportedException();

    public Exception? PreemptAllCPUs() => throw new NotSupportedException();

    public Exception? GlobalMemoryBarrier() => throw new NotSupportedException();

    public ISeccompInfo SeccompInfo() => throw new NotSupportedException();

    public long ConcurrencyCount() => 1;

    public bool HasCPUNumbers() => false;

    public long NumCPUs() => 1;
}

/// <summary>A fake platform with address holes.</summary>
internal sealed class MmTestHolePlatform(bool asio, ulong mapUnit, MmTestLog log, MmTestNames names, AddrRange[] holes)
    : MmTestPlatform(asio, mapUnit, log, names), IAddressHolePlatform
{
    public AddrRange[] UserAddressHoles() => holes;
}

/// <summary>A fake platform that maps 16 KiB host blocks.</summary>
internal sealed class MmTestHBPlatform(bool asio, ulong mapUnit, MmTestLog log, MmTestNames names)
    : MmTestPlatform(asio, mapUnit, log, names), IHostBlockPlatform
{
    public ulong HostBlockSize() => 0x4000;
}

/// <summary>A fake address space that owns the spare pages of host blocks.</summary>
internal sealed class MmTestHBAddressSpace(int id, MmTestLog log, MmTestNames names) : MmTestAddressSpace(id, log, names), IHostBlockOwner
{
    public void AdoptHostBlock(Addr addr, IFile f, FileRange fr, byte spare) =>
        Log.Add($"as{Id} adopt {MmTestLog.X(addr.Value)} {Names.File(f)} {MmTestLog.X(fr.Start)}-{MmTestLog.X(fr.End)} {spare.ToString("x", CultureInfo.InvariantCulture)}");

    public void ReleaseHostBlocks(AddrRange ar) =>
        Log.Add($"as{Id} releasehb {MmTestLog.X(ar.Start.Value)}-{MmTestLog.X(ar.End.Value)}");
}

/// <summary>
/// A fake address space that records calls and serves AddressSpace I/O
/// from the pages it maps (Go: mmAS in the oracle).
/// </summary>
internal class MmTestAddressSpace(int id, MmTestLog log, MmTestNames names) : IAddressSpace
{
    public readonly int Id = id;
    protected readonly MmTestLog Log = log;
    protected readonly MmTestNames Names = names;
    private readonly Dictionary<ulong, (IFile F, ulong Off, AccessType At)> _pages = [];

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        Log.Add($"as{Id} map {MmTestLog.X(addr.Value)} {Names.File(f)} {MmTestLog.X(fr.Start)}-{MmTestLog.X(fr.End)} {at} {MmTestLog.B(precommit)}");
        for (ulong off = 0; off < fr.Length(); off += HostArch.PageSize)
        {
            _pages[addr.Value + off] = (f, fr.Start + off, at);
        }
        return null;
    }

    public void Unmap(Addr addr, ulong length)
    {
        Log.Add($"as{Id} unmap {MmTestLog.X(addr.Value)} {MmTestLog.X(length)}");
        ulong end = addr.Value + length;
        foreach (ulong a in _pages.Keys.ToArray())
        {
            if (a >= addr.Value && a < end)
            {
                _pages.Remove(a);
            }
        }
    }

    public void Release() => Log.Add($"as{Id} release");

    public void PreFork()
    {
    }

    public void PostFork()
    {
    }

    public Exception? PrepareForPtrace(IContext ctx, IMemoryManager mm) => null;

    public Exception? UserModifiedGS(IContext ctx, IMemoryManager mm) => null;

    private Exception? GetBlock(Addr addr, AccessType at, out Block b)
    {
        b = default;
        if (!_pages.TryGetValue(addr.RoundDown().Value, out var pg) || !pg.At.SupersetOf(at))
        {
            return new SegmentationFault(addr);
        }
        Assert.Equal(Errno.NOERRNO, pg.F.MapInternal(new FileRange(pg.Off, pg.Off + HostArch.PageSize), at, out BlockSeq bs));
        b = bs.Head().DropFirst64(addr.PageOffset());
        return null;
    }

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n)
    {
        n = 0;
        while (n < src.Length)
        {
            Exception? err = GetBlock(addr + (ulong)n, AccessType.WriteOnly, out Block b);
            if (err is not null)
            {
                return err;
            }
            Span<byte> d = b.ToSpan();
            int c = Math.Min(d.Length, src.Length - n);
            src.Slice(n, c).CopyTo(d);
            n += c;
        }
        return null;
    }

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n)
    {
        n = 0;
        while (n < dst.Length)
        {
            Exception? err = GetBlock(addr + (ulong)n, AccessType.ReadOnly, out Block b);
            if (err is not null)
            {
                return err;
            }
            Span<byte> s = b.ToSpan();
            int c = Math.Min(s.Length, dst.Length - n);
            s[..c].CopyTo(dst.Slice(n, c));
            n += c;
        }
        return null;
    }

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n)
    {
        n = 0;
        while (n < toZero)
        {
            Exception? err = GetBlock(addr + n, AccessType.WriteOnly, out Block b);
            if (err is not null)
            {
                return err;
            }
            b = b.TakeFirst64(toZero - n);
            b.ToSpan().Clear();
            n += (ulong)b.Len;
        }
        return null;
    }

    private Exception? AtomicBlock(Addr addr, AccessType at, out Block b)
    {
        if (addr.PageOffset() > HostArch.PageSize - 4)
        {
            b = default;
            return new AddressSpaceIOUnavailable();
        }
        return GetBlock(addr, at, out b);
    }

    public Exception? SwapUint32(Addr addr, uint value, out uint old)
    {
        old = 0;
        Exception? err = AtomicBlock(addr, AccessType.ReadWrite, out Block b);
        return err ?? AtomicErr(Block.SwapUint32(b, value, out old));
    }

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev)
    {
        prev = 0;
        Exception? err = AtomicBlock(addr, AccessType.ReadWrite, out Block b);
        return err ?? AtomicErr(Block.CompareAndSwapUint32(b, old, value, out prev));
    }

    public Exception? LoadUint32(Addr addr, out uint value)
    {
        value = 0;
        Exception? err = AtomicBlock(addr, AccessType.ReadOnly, out Block b);
        return err ?? AtomicErr(Block.LoadUint32(b, out value));
    }

    private static Exception? AtomicErr(Errno e) => e == Errno.NOERRNO ? null : new LinuxErrorException(e);
}

/// <summary>A file-like Mappable over a MemoryFile range (Go: mmTestMappable in the oracle).</summary>
internal sealed class MmTestMappable(string name, MemoryFile mf, FileRange fr, ulong dev, ulong ino, bool huge, MmTestLog log)
    : IMappable, IMappingIdentity
{
    public long Refs = 1;

    public void IncRef() => Refs++;

    public void DecRef(IContext ctx)
    {
        Refs--;
        if (Refs == 0)
        {
            mf.DecRef(fr);
        }
    }

    public string MappedName(IContext ctx) => "/tmp/" + name;

    public ulong DeviceID() => dev;

    public ulong InodeID() => ino;

    public Errno Msync(IContext ctx, MappableRange mr)
    {
        log.Add($"{name} msync {MmTestLog.X(mr.Start)}-{MmTestLog.X(mr.End)}");
        return Errno.NOERRNO;
    }

    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        log.Add($"{name} add {MmTestLog.X(ar.Start.Value)}-{MmTestLog.X(ar.End.Value)} {MmTestLog.X(offset)} {MmTestLog.B(writable)}");
        return Errno.NOERRNO;
    }

    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) =>
        log.Add($"{name} remove {MmTestLog.X(ar.Start.Value)}-{MmTestLog.X(ar.End.Value)} {MmTestLog.X(offset)} {MmTestLog.B(writable)}");

    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable)
    {
        log.Add($"{name} copy {MmTestLog.X(srcAR.Start.Value)}-{MmTestLog.X(srcAR.End.Value)} {MmTestLog.X(dstAR.Start.Value)}-{MmTestLog.X(dstAR.End.Value)} {MmTestLog.X(offset)} {MmTestLog.B(writable)}");
        return Errno.NOERRNO;
    }

    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        log.Add($"{name} translate {MmTestLog.X(required.Start)}-{MmTestLog.X(required.End)} {MmTestLog.X(optional.Start)}-{MmTestLog.X(optional.End)} {at}");
        Errno err = Errno.NOERRNO;
        busError = false;
        if (required.End > fr.Length())
        {
            err = Errno.EFAULT;
            busError = true;
        }
        AccessType perms = at with { Read = true };
        MappableRange source = optional.Intersect(new MappableRange(0, fr.Length()));
        var list = new List<Translation>();
        for (ulong s = source.Start; s < source.End;)
        {
            ulong e = Math.Min((s + 0x4000) & ~0x3fffUL, source.End);
            list.Add(new Translation(new MappableRange(s, e), mf, fr.Start + s, perms));
            s = e;
        }
        ts = [.. list];
        return err;
    }

    public bool MayUseHugepages() => huge;

    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
}

public sealed class MmGoldenTests
{
    private const ulong Window = 0x40000000;
    private const ulong WindowSize = 32 << 20;

    private static readonly CultureInfo C = CultureInfo.InvariantCulture;

    private static ulong Hx(string s) => ulong.Parse(s, NumberStyles.HexNumber, C);

    private static int I(string s) => int.Parse(s, C);

    private static string X(ulong v) => v.ToString("x", C);

    private static string D(long v) => v.ToString(C);

    private static int Bit(bool b) => b ? 1 : 0;

    internal static string Err(Errno e)
    {
        if (e == Errno.NOERRNO)
        {
            return "ok";
        }
        if (MemmapPkg.IsBusError(e))
        {
            return "bus" + Err(MemmapPkg.UnwrapBusError(e));
        }
        return "e" + ((uint)e).ToString(C);
    }

    internal static byte[] Pattern(int n, int seed)
    {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(i * 31 + seed);
        }
        return b;
    }

    internal static ulong Fnv(ReadOnlySpan<byte> b, ulong h = 0xcbf29ce484222325)
    {
        foreach (byte c in b)
        {
            h ^= c;
            h *= 0x100000001b3;
        }
        return h;
    }

    private static AccessType Perms(string s) => new(s[0] == 'r', s[1] == 'w', s[2] == 'x');

    private sealed class Scenario : IDisposable
    {
        public MemoryFile Mf = null!;
        public MmTestLog Log = new();
        public MmTestNames Names = new();
        public IpcTestContext Ctx = null!;
        public List<MemoryManager> Mms = [];
        public List<object> Maps = [];
        public List<PinnedRange[]> Pins = [];
        public ShmRegistry ShmReg = null!;
        public List<ShmSeg> Shms = [];
        public List<string> Out = [];
        public int Op;

        public void Dispose() => Mf.Destroy();

        public void Flush(string res)
        {
            Mf.SetReleaserHeldForTest(false);
            Assert.Equal(Errno.NOERRNO, Mf.WaitReleaserIdle(TestContext.Current.CancellationToken));
            Mf.SetReleaserHeldForTest(true);
            foreach (string l in Log.Lines)
            {
                Out.Add("> " + l);
            }
            Log.Lines.Clear();
            Out.Add("= " + res);
        }

        public string Refs()
        {
            var parts = new List<string>();
            foreach (object m in Maps)
            {
                parts.Add(m switch
                {
                    SpecialMappable sp => D(sp.ReadRefs()),
                    MmTestMappable tm => D(tm.Refs),
                    _ => "?",
                });
            }
            foreach (ShmSeg sh in Shms)
            {
                parts.Add(D(sh.ReadRefs()));
            }
            return string.Join(",", parts);
        }
    }

    [Fact]
    public void TraceMatchesGo()
    {
        if (!OperatingSystem.IsLinux() || Environment.SystemPageSize != 4096)
        {
            return;
        }
        string[] lines = Golden.Lines("mm", "trace.txt");
        Scenario? sc = null;
        int i = 0, ops = 0;
        try
        {
            while (i < lines.Length)
            {
                string line = lines[i++];
                var outp = new List<string>();
                if (sc is not null)
                {
                    sc.Out = outp;
                }
                Run(ref sc, line, outp);
                foreach (string o in outp)
                {
                    Assert.True(i < lines.Length, $"missing output for {line}");
                    if (lines[i] != o)
                    {
                        Assert.Fail($"line {i + 1} after `{line}`: want `{lines[i]}`, got `{o}`");
                    }
                    i++;
                }
                if (i < lines.Length && IsOutput(lines[i]))
                {
                    Assert.Fail($"unconsumed output after {line} at line {i + 1}: {lines[i]}");
                }
                ops++;
            }
        }
        finally
        {
            sc?.Dispose();
        }
        Assert.True(ops > 7000);
    }

    private static bool IsOutput(string l) =>
        l.StartsWith("= ", StringComparison.Ordinal) || l.StartsWith("> ", StringComparison.Ordinal) || l.StartsWith("| ", StringComparison.Ordinal) ||
        l.StartsWith("# ", StringComparison.Ordinal) || l.StartsWith("dump ", StringComparison.Ordinal) || l.StartsWith("smaps ", StringComparison.Ordinal);

    private static void Run(ref Scenario? scn, string line, List<string> o)
    {
        string[] f = line.Split(' ');
        if (f[0] == "scenario")
        {
            scn?.Dispose();
            scn = NewScenario(f, o);
            return;
        }
        Scenario sc = scn!;
        IpcTestContext ctx = sc.Ctx;
        switch (f[0])
        {
            case "mappable":
                NewMappable(sc, f);
                return;
            case "end":
                End(sc, o);
                return;
            case "dumpall":
                DumpAll(sc, true, false, o);
                StepDone(sc, o);
                return;
        }
        int mi = f.Length > 1 && int.TryParse(f[1], C, out int v) ? v : 0;
        MemoryManager m = sc.Mms.Count > mi ? sc.Mms[mi] : sc.Mms[0];
        switch (f[0])
        {
            case "mmap":
                MMap(sc, m, f);
                break;
            case "munmap":
                sc.Flush(Err(m.MUnmap(ctx, Hx(f[2]), Hx(f[3]))));
                break;
            case "mprotect":
                sc.Flush(Err(m.MProtect(Hx(f[2]), Hx(f[3]), Perms(f[4]), f[5] == "1")));
                break;
            case "mremap":
                {
                    Errno err = m.MRemap(ctx, Hx(f[2]), Hx(f[3]), Hx(f[4]), new MRemapOpts((MRemapMoveMode)I(f[5]), Hx(f[6])), out Addr a);
                    sc.Flush($"{Err(err)} {X(a.Value)}");
                    break;
                }
            case "brksetup":
                m.BrkSetup(ctx, Hx(f[2]));
                sc.Flush("ok");
                break;
            case "brk":
                {
                    Errno err = m.Brk(ctx, Hx(f[2]), out Addr a);
                    sc.Flush($"{Err(err)} {X(a.Value)}");
                    break;
                }
            case "mlock":
                sc.Flush(Err(m.MLock(ctx, Hx(f[2]), Hx(f[3]), (MLockMode)I(f[4]))));
                break;
            case "mlockall":
                sc.Flush(Err(m.MLockAll(ctx, new MLockAllOpts(f[2] == "1", f[3] == "1", (MLockMode)I(f[4])))));
                break;
            case "decommit":
                sc.Flush(Err(m.Decommit(Hx(f[2]), Hx(f[3]))));
                break;
            case "dontfork":
                sc.Flush(Err(m.SetDontFork(Hx(f[2]), Hx(f[3]), f[4] == "1")));
                break;
            case "dontdump":
                sc.Flush(Err(m.SetDontDump(Hx(f[2]), Hx(f[3]), f[4] == "1")));
                break;
            case "anonname":
                {
                    int q1 = line.IndexOf('"', StringComparison.Ordinal);
                    int q2 = line.LastIndexOf('"');
                    string name = line[(q1 + 1)..q2];
                    bool nil = line[(q2 + 2)..] == "1";
                    sc.Flush(Err(m.SetVMAAnonName(Hx(f[2]), Hx(f[3]), name, nil)));
                    break;
                }
            case "setnuma":
                sc.Flush(Err(m.SetNumaPolicy(Hx(f[2]), Hx(f[3]), new NumaPolicy(I(f[4])), Hx(f[5]))));
                break;
            case "getnuma":
                {
                    Errno err = m.NumaPolicy(Hx(f[2]), out NumaPolicy pol, out ulong mask);
                    sc.Flush($"{Err(err)} {D(pol.Value)} {X(mask)}");
                    break;
                }
            case "msync":
                sc.Flush(Err(m.MSync(ctx, Hx(f[2]), Hx(f[3]), new MSyncOpts(f[4] == "1", f[5] == "1"))));
                break;
            case "populate":
                sc.Flush(m.PopulateSubBlock(ctx, Hx(f[2])) ? "true" : "false");
                break;
            case "fault":
                sc.Flush(Err(m.HandleUserFault(ctx, Hx(f[2]), Perms(f[3]), 0)));
                break;
            case "copyout":
            case "copyin":
            case "zeroout":
            case "vec":
            case "atomic":
            case "ensure":
                Io(sc, m, f);
                break;
            case "fork":
                {
                    Exception? err = m.Fork(ctx, out MemoryManager? m2);
                    if (err is null)
                    {
                        sc.Mms.Add(m2!);
                    }
                    sc.Flush(err is null ? "ok" : Err(MemoryManager.ErrnoOf(err)));
                    break;
                }
            case "exit":
                sc.Mms[mi].DecUsers(ctx);
                sc.Mms.RemoveAt(mi);
                sc.Flush("ok");
                break;
            case "unpin":
                {
                    int j = I(f[1]);
                    MmPkg.Unpin(sc.Pins[j]);
                    sc.Pins.RemoveAt(j);
                    sc.Flush("ok");
                    break;
                }
            case "pin":
                {
                    ulong addr = Hx(f[2]);
                    ulong length = Hx(f[3]);
                    if (addr + length < addr)
                    {
                        sc.Flush("skip");
                        break;
                    }
                    Errno err = m.Pin(ctx, new AddrRange(addr, addr + length), Perms(f[4]), f[5] == "1", out PinnedRange[] prs);
                    var parts = prs.Select(pr => $"{X(pr.Source.Start.Value)}-{X(pr.Source.End.Value)}:{sc.Names.File(pr.File)}:{X(pr.Offset)}");
                    if (prs.Length > 0)
                    {
                        sc.Pins.Add(prs);
                    }
                    sc.Flush($"{Err(err)} [{string.Join(" ", parts)}]");
                    break;
                }
            case "futexkey":
                {
                    Errno err = m.GetSharedFutexKey(ctx, Hx(f[2]), out var key);
                    if (err != Errno.NOERRNO)
                    {
                        sc.Flush(Err(err));
                        break;
                    }
                    sc.Flush($"ok {D((long)key.Kind)} {sc.Names.Obj(key.Mappable)} {sc.Names.Obj(key.MappingIdentity)} {X(key.Offset)}");
                    key.MappingIdentity?.DecRef(ctx);
                    break;
                }
            case "aionew":
                {
                    Errno err = m.NewAIOContext(ctx, uint.Parse(f[2], C), out ulong id);
                    sc.Flush($"{Err(err)} {X(id)}");
                    break;
                }
            case "aiolookup":
                {
                    bool ok = m.LookupAIOContext(ctx, Hx(f[2]), out AIOContext? c);
                    string res = "-";
                    if (ok)
                    {
                        Errno err = c!.Prepare();
                        res = Err(err);
                        if (err == Errno.NOERRNO)
                        {
                            c.FinishRequest(7);
                            bool pok = c.PopRequest(out object? d);
                            res += $" {d} {(pok ? "true" : "false")} {(c.Dead() ? "true" : "false")}";
                        }
                    }
                    sc.Flush($"{(ok ? "true" : "false")} {res}");
                    break;
                }
            case "aiodestroy":
                {
                    AIOContext? c = m.DestroyAIOContext(ctx, Hx(f[2]));
                    sc.Flush(c is null ? "nil" : $"{(c.Dead() ? "true" : "false")} {(c.WaitChannel() is null ? "true" : "false")}");
                    break;
                }
            case "mapstack":
                {
                    Errno err = m.MapStack(ctx, out AddrRange ar);
                    sc.Flush($"{Err(err)} {X(ar.Start.Value)}-{X(ar.End.Value)}");
                    break;
                }
            case "shmget":
                {
                    Errno err = sc.ShmReg.FindOrCreate(ctx, 1, 0, Hx(f[1]), (FileMode)Convert.ToUInt32("666", 8), true, true, false, out ShmSeg? sh);
                    if (err == Errno.NOERRNO)
                    {
                        sc.Shms.Add(sh!);
                        sc.Names.ByObj[sh!] = $"shm{sc.Shms.Count - 1}";
                    }
                    sc.Flush(Err(err));
                    break;
                }
            case "shmat":
                {
                    ShmSeg sh = sc.Shms[I(f[2])];
                    Errno err = sh.ConfigureAttach(ctx, Hx(f[3]), new Gvx.Sentry.Kernel.Shm.AttachOpts { Readonly = f[4] == "1", Remap = f[5] == "1" }, out MMapOpts? opts);
                    if (err != Errno.NOERRNO)
                    {
                        sc.Flush(Err(err));
                        break;
                    }
                    err = m.MMap(ctx, opts!, out Addr a);
                    sc.Flush($"{Err(err)} {X(a.Value)}");
                    break;
                }
            case "shmdt":
                sc.Flush(Err(m.DetachShm(ctx, Hx(f[2]))));
                break;
            case "query":
                {
                    ulong addr = Hx(f[2]);
                    Errno err = m.FindVMARange(addr, out AddrRange ar);
                    sc.Flush($"{Err(err)} {X(ar.Start.Value)}-{X(ar.End.Value)} {X(m.VirtualMemorySize())} {X(m.VirtualMemorySizeRange(new AddrRange(Window, Window + WindowSize)))} " +
                        $"{X(m.ResidentSetSize())} {X(m.MaxResidentSetSize())} {X(m.VirtualDataSize())} {Bit(m.HasMappingIn(new AddrRange(addr, addr + 0x10000)))} {D((long)m.ExecImageAt(ctx, addr).Kind)}");
                    break;
                }
            default:
                throw new InvalidOperationException($"unknown op {line}");
        }
        StepDone(sc, o);
    }

    // After each step the oracle prints a hash of the state, and every 50th
    // step the full dump.
    private static void StepDone(Scenario sc, List<string> o)
    {
        DumpAll(sc, sc.Op % 50 == 49, false, o);
        sc.Op++;
    }

    private static void NewMappable(Scenario sc, string[] f)
    {
        string name = f[1];
        ulong pages = ulong.Parse(f[2], C);
        int seed = I(f[3]);
        Assert.Equal(Errno.NOERRNO, sc.Mf.Allocate(pages * HostArch.PageSize, new AllocOpts { Kind = MemoryKind.Anonymous }, out FileRange fr));
        Assert.Equal(Errno.NOERRNO, sc.Mf.MapInternal(fr, AccessType.WriteOnly, out BlockSeq bs));
        Assert.Equal(Errno.NOERRNO, BlockSeq.CopySeq(bs, BlockSeq.Of(Block.FromSafeSlice(Pattern((int)fr.Length(), seed))), out _));
        object mp;
        if (name == "sp")
        {
            mp = new SpecialMappable("[special]", sc.Mf, fr);
        }
        else
        {
            ulong i = (ulong)I(name[2..]);
            mp = new MmTestMappable(name, sc.Mf, fr, (i << 20) | 3, 100 + i, i == 2, sc.Log);
        }
        sc.Names.ByObj[mp] = name;
        sc.Maps.Add(mp);
        sc.Flush("ok");
    }

    private static void End(Scenario sc, List<string> o)
    {
        DumpAll(sc, true, true, o);
        MemoryManager m0 = sc.Mms[0];
        o.Add("smaps 0");
        var buf = new ArrayBufferWriter<byte>();
        m0.ReadSmapsDataInto(sc.Ctx, buf);
        m0.ReadMapsDataInto(sc.Ctx, m0.MapsCallbackFuncForBuffer(buf));
        string text = Encoding.UTF8.GetString(buf.WrittenSpan) + m0.ToString();
        if (text.EndsWith('\n'))
        {
            text = text[..^1];
        }
        foreach (string l in text.Split('\n'))
        {
            o.Add("| " + l);
        }
        foreach (PinnedRange[] prs in sc.Pins)
        {
            MmPkg.Unpin(prs);
        }
        for (int i = 0; i < sc.Mms.Count; i++)
        {
            sc.Mms[i].DecUsers(sc.Ctx);
            sc.Flush($"exit {i}");
        }
        foreach (object mp in sc.Maps)
        {
            ((IMappingIdentity)mp).DecRef(sc.Ctx);
        }
        foreach (ShmSeg sh in sc.Shms)
        {
            sh.DecRef(sc.Ctx);
        }
        sc.Flush($"teardown {sc.Refs()}");
    }

    private static Scenario NewScenario(string[] f, List<string> o)
    {
        // scenario N huge= asio= mapunit= holes= root= as= ml= data= stack= dir=
        var kv = f.Skip(2).Select(s => s.Split('=')).ToDictionary(p => p[0], p => p[1]);
        var sc = new Scenario { Out = o };
        sc.Mf = PgallocGoldenTests.NewFile(kv["huge"] == "1", MemoryLocked.NewMemoryLocked());
        // As in the oracle, the releaser runs only while Flush waits for it.
        sc.Mf.SetReleaserHeldForTest(true);
        sc.Names.Mf = sc.Mf;
        bool asio = kv["asio"] == "1";
        ulong mapUnit = Hx(kv["mapunit"]);
        bool hb = kv.ContainsKey("hb");
        MmTestPlatform plat = hb ? new MmTestHBPlatform(asio, mapUnit, sc.Log, sc.Names) { HostBlock = true }
            : kv["holes"] == "0"
            ? new MmTestPlatform(asio, mapUnit, sc.Log, sc.Names)
            : new MmTestHolePlatform(asio, mapUnit, sc.Log, sc.Names,
                [new AddrRange(Window + 0x800000, Window + 0xa00000), new AddrRange(0x3f0000000000, 0x3f0040000000)]);
        Credentials[] creds = IpcTestContext.MakeCreds();
        var ls = new LimitSet();
        ls.SetUnchecked(LimitType.AS, new Limit(Hx(kv["as"]), Hx(kv["as"])));
        ls.SetUnchecked(LimitType.MemoryLocked, new Limit(Hx(kv["ml"]), Hx(kv["ml"])));
        ls.SetUnchecked(LimitType.Data, new Limit(Hx(kv["data"]), Hx(kv["data"])));
        ls.SetUnchecked(LimitType.Stack, new Limit(Hx(kv["stack"]), Hx(kv["stack"])));
        sc.Ctx = new IpcTestContext { Creds = kv["root"] == "1" ? creds[0] : creds[1] };
        sc.Ctx.Extra[LimitsPkg.CtxLimits] = ls;
        sc.Ctx.Extra[PgallocCtx.CtxMemoryFile] = sc.Mf;
        sc.Ctx.Extra[ShmCtx.CtxDeviceID] = 7u;
        sc.ShmReg = new ShmRegistry(creds[0].UserNamespace);
        Assert.Null(MemoryManager.NewMemoryManager(plat, sc.Mf, out MemoryManager? m));
        m!.SetLayoutForTest(new Gvx.Sentry.Arch.MmapLayout(0x10000, 0x7fffffff0000, 0x2aaaaaaab000, 0x7f0000000000, (Gvx.Sentry.Arch.MmapDirection)I(kv["dir"]), 1));
        sc.Mms.Add(m);
        sc.Flush("new");
        return sc;
    }

    private static void MMap(Scenario sc, MemoryManager m, string[] f)
    {
        var opts = new MMapOpts();
        string mname = f[2];
        if (mname != "-")
        {
            object mp = sc.Maps[mname == "sp" ? 0 : I(mname[2..])];
            opts.Mappable = (IMappable)mp;
            opts.MappingIdentity = (IMappingIdentity)mp;
        }
        opts.Length = Hx(f[3]);
        opts.Addr = Hx(f[4]);
        opts.Offset = Hx(f[5]);
        opts.Fixed = f[6][0] == '1';
        opts.Unmap = f[6][1] == '1';
        opts.NoReplace = f[6][2] == '1';
        opts.Map32Bit = f[6][3] == '1';
        opts.Perms = Perms(f[7]);
        opts.MaxPerms = Perms(f[8]);
        opts.Private = f[9][0] == '1';
        opts.GrowsDown = f[9][1] == '1';
        opts.Stack = f[9][2] == '1';
        opts.PlatformEffect = (MMapPlatformEffect)I(f[10]);
        opts.RequirePlatformEffect = f[11] == "1";
        opts.MLockMode = (MLockMode)I(f[12]);
        opts.Name = f[13][1..^1];
        opts.NameMut = (NameMut)I(f[14]);
        opts.EagerForkCopy = f[15][0] == '1';
        opts.Sealed = f[15][1] == '1';
        opts.Force = f[15][2] == '1';
        Errno err = m.MMap(sc.Ctx, opts, out Addr a);
        sc.Flush($"{Err(err)} {X(a.Value)}");
    }

    private static void Io(Scenario sc, MemoryManager m, string[] f)
    {
        IContext ctx = sc.Ctx;
        switch (f[0])
        {
            case "copyout":
                {
                    var opts = new IOOpts(f[5] == "1");
                    Errno err = m.CopyOut(ctx, Hx(f[2]), Pattern((int)Hx(f[3]), I(f[4])), opts, out int c);
                    sc.Flush($"{Err(err)} {X((ulong)c)}");
                    break;
                }
            case "copyin":
                {
                    var opts = new IOOpts(f[4] == "1");
                    byte[] buf = new byte[(int)Hx(f[3])];
                    Errno err = m.CopyIn(ctx, Hx(f[2]), buf, opts, out int c);
                    sc.Flush($"{Err(err)} {X((ulong)c)} {X(Fnv(buf))}");
                    break;
                }
            case "zeroout":
                {
                    var opts = new IOOpts(f[4] == "1");
                    Errno err = m.ZeroOut(ctx, Hx(f[2]), (long)Hx(f[3]), opts, out long c);
                    sc.Flush($"{Err(err)} {X((ulong)c)}");
                    break;
                }
            case "vec":
                {
                    bool outDir = f[2] == "1";
                    int seed = I(f[3]);
                    var opts = new IOOpts(f[4] == "1");
                    var ars = new List<AddrRange>();
                    foreach (string p in f.Skip(5))
                    {
                        string[] q = p.Split(':');
                        ulong a = Hx(q[0]);
                        ars.Add(new AddrRange(a, a + Hx(q[1])));
                    }
                    var seq = AddrRangeSeq.FromSlice([.. ars]);
                    int total = (int)seq.NumBytes;
                    if (outDir)
                    {
                        var rd = new BlockSeqReaderBox(BlockSeq.Of(Block.FromSafeSlice(Pattern(total, seed))));
                        Errno err = m.CopyOutFrom(ctx, seq, rd, opts, out long c);
                        sc.Flush($"{Err(err)} {X((ulong)c)}");
                    }
                    else
                    {
                        byte[] buf = new byte[total];
                        var wr = new BlockSeqWriterBox(BlockSeq.Of(Block.FromSafeSlice(buf)));
                        Errno err = m.CopyInTo(ctx, seq, wr, opts, out long c);
                        sc.Flush($"{Err(err)} {X((ulong)c)} {X(Fnv(buf))}");
                    }
                    break;
                }
            case "atomic":
                {
                    ulong addr = Hx(f[2]);
                    var opts = new IOOpts(f[6] == "1");
                    uint old = (uint)Hx(f[4]);
                    uint nv = (uint)Hx(f[5]);
                    uint v;
                    Errno err = I(f[3]) switch
                    {
                        0 => m.SwapUint32(ctx, addr, nv, opts, out v),
                        1 => m.CompareAndSwapUint32(ctx, addr, old, nv, opts, out v),
                        _ => m.LoadUint32(ctx, addr, opts, out v),
                    };
                    sc.Flush($"{Err(err)} {X(v)}");
                    break;
                }
            default:
                {
                    var opts = new IOOpts(f[4] == "1");
                    Errno err = m.EnsurePMAsExist(ctx, Hx(f[2]), (long)Hx(f[3]), opts, out long c);
                    sc.Flush($"{Err(err)} {X((ulong)c)}");
                    break;
                }
        }
    }

    private sealed class BlockSeqReaderBox(BlockSeq bs) : Safemem.IReader
    {
        private BlockSeqReader _r = new(bs);

        public Errno ReadToBlocks(BlockSeq dsts, out ulong n) => _r.ReadToBlocks(dsts, out n);
    }

    private sealed class BlockSeqWriterBox(BlockSeq bs) : Safemem.IWriter
    {
        private BlockSeqWriter _w = new(bs);

        public Errno WriteFromBlocks(BlockSeq srcs, out ulong n) => _w.WriteFromBlocks(srcs, out n);
    }

    /// <summary>Returns the oracle's dump lines of m.</summary>
    internal static List<string> DumpState(MemoryManager m, MmTestNames names)
    {
        var o = new List<string>();
        for (var v = m._vmas.FirstSegment(); v.Ok; v = v.NextSegment())
        {
            var x = v.Value;
            o.Add($"v {X(v.Start)}-{X(v.End)} {names.Obj(x.Mappable)} off={X(x.Off)} {x.RealPerms}/{x.EffectivePerms}/{x.MaxPerms} " +
                $"p{Bit(x.Private)} gd{Bit(x.GrowsDown)} st{Bit(x.IsStack)} df{Bit(x.DontFork)} dd{Bit(x.DontDump)} ef{Bit(x.EagerForkCopy)} se{Bit(x.Sealed)} " +
                $"ml{D((long)x.MLockMode)} numa={D(x.NumaPolicy.Value)}/{X(x.NumaNodemask)} id={names.Obj(x.Id)} name={GoText.Quote(x.Name)} nm={D((long)x.NameMut)} lf={X(x.LastFault)}");
        }
        for (var p = m._pmas.FirstSegment(); p.Ok; p = p.NextSegment())
        {
            var x = p.Value;
            o.Add($"p {X(p.Start)}-{X(p.End)} {names.File(x.File!)} off={X(x.Off)} {x.TranslatePerms}/{x.EffectivePerms}/{x.MaxPerms} " +
                $"cow{Bit(x.NeedCOW)} p{Bit(x.Private)} h{Bit(x.Huge)} im{Bit(!x.InternalMappings.IsEmpty)}");
        }
        o.Add($"c as={X(m._usageAS)} locked={X(m._lockedAS)} data={X(m._dataAS)} rss={X(m._curRSS)} maxrss={X(m._maxRSS)} def={D((long)m._defMLockMode)} " +
            $"brk={X(m._brk.Start.Value)}-{X(m._brk.End.Value)} pinned={Bit(m._hasPinned)}");
        return o;
    }

    private static void DumpAll(Scenario sc, bool full, bool maps, List<string> o)
    {
        var all = new List<string>();
        for (int i = 0; i < sc.Mms.Count; i++)
        {
            MemoryManager m = sc.Mms[i];
            all.Add($"dump {i}");
            foreach (string l in DumpState(m, sc.Names))
            {
                all.Add("| " + l);
            }
            if (maps)
            {
                m.ReadMapsDataInto(sc.Ctx, (start, end, perms, priv, offset, devMajor, devMinor, inode, path) =>
                    all.Add($"| {X(start.Value)} {X(end.Value)} {perms}{priv} {X(offset)} {D(devMajor)}:{D(devMinor)} {inode.ToString(C)} {path}"));
            }
        }
        if (full)
        {
            o.AddRange(all);
        }
        ulong h = 0xcbf29ce484222325;
        foreach (string l in all)
        {
            h = Fnv(Encoding.UTF8.GetBytes(l + "\n"), h);
        }
        o.Add($"# {X(h)} refs {sc.Refs()}");
    }
}
