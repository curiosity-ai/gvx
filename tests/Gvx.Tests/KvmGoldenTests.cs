// Replays tests/golden/kvm/kvm.txt, produced by oracle/golden_kvm.go from a
// shadow build of pkg/sentry/platform/kvm over the scripted host of
// oracle/kvmshadow. The scenarios below are the C# twins of
// oracle/kvmshadow/emit.go and run the port over KvmEmHost.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;
using Gvx.Ring0.Amd64;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Safemem;
using Gvx.Seccomp;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Kvm;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using L = Gvx.Abi.Linux;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using R0 = Gvx.Ring0.Amd64.Ring0;
using UContext64 = Gvx.Sentry.Arch.Amd64.UContext64;

namespace Gvx.Tests;

/// <summary>A memory manager that names its address space and serves instruction reads (emMM).</summary>
internal sealed class KvmEmMM(IAddressSpace? @as) : IMemoryManager
{
    public byte[]? Ins;

    public IAddressSpace? AddressSpace() => @as;

    public Errno CopyIn(Gvx.IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n)
    {
        if (Ins is null)
        {
            n = 0;
            return Errno.EFAULT;
        }
        n = Math.Min(dst.Length, Ins.Length);
        Ins.AsSpan(0, n).CopyTo(dst);
        return Errno.NOERRNO;
    }

    public Errno CopyOut(Gvx.IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n) => throw new NotSupportedException();

    public Errno ZeroOut(Gvx.IContext ctx, Addr addr, long toZero, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno CopyOutFrom(Gvx.IContext ctx, AddrRangeSeq ars, IReader src, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno CopyInTo(Gvx.IContext ctx, AddrRangeSeq ars, IWriter dst, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno SwapUint32(Gvx.IContext ctx, Addr addr, uint value, IOOpts opts, out uint old) => throw new NotSupportedException();

    public Errno CompareAndSwapUint32(Gvx.IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) => throw new NotSupportedException();

    public Errno LoadUint32(Gvx.IContext ctx, Addr addr, IOOpts opts, out uint value) => throw new NotSupportedException();

    public Errno MMap(Gvx.IContext ctx, MMapOpts opts, out Addr addr) => throw new NotSupportedException();

    public Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset) => throw new NotSupportedException();

    public Errno WithPinnedMappings(Gvx.IContext ctx, Addr addr, long length, Func<BlockSeq, Errno> f) => throw new NotSupportedException();
}

/// <summary>The scenarios of oracle/kvmshadow/emit.go.</summary>
internal sealed class KvmEmScenarios(KvmEmHost h)
{
    private const ulong ENOMEM = 12;

    private readonly List<object> _keep = [];

    private static string X(ulong v) => KvmEmHost.X(v);

    private static string B(bool v) => KvmEmHost.B(v);

    private void P(string s) => h.P(s);

    private static string Err(Exception? e) => e is null ? "nil" : e.Message;

    private void Try(Action fn)
    {
        try
        {
            fn();
        }
        catch (KvmThrowException e)
        {
            P($"throw {e.Message}");
        }
        catch (KvmEmExit e)
        {
            P($"exit {e.Code}");
        }
        catch (InvalidOperationException e)
        {
            P($"panic {e.Message}");
        }
    }

    private static void Layout(ulong vbits, ulong pbits)
    {
        R0.VirtualAddressBits = vbits;
        R0.PhysicalAddressBits = pbits;
        R0.UserspaceSize = 1UL << (int)(vbits - 1);
        R0.MaximumUserAddress = (R0.UserspaceSize - 1) & ~(Gvx.HostArch.PageSize - 1);
        R0.KernelStartAddress = ulong.MaxValue - (R0.UserspaceSize - 1);
    }

    private const string FillMaps = """
        8000000000-8000010000 r-xp 00000000 08:01 100                        /fake/sentry
        8000010000-8000020000 rw-p 00010000 08:01 100                        /fake/sentry
        7e0000000000-7e0000002000 ---s 00000000 00:01 7                      /dev/zero (deleted)
        7ffff7ff9000-7ffff7ffd000 r--p 00000000 00:00 0                      [vvar]
        7ffff7ffd000-7ffff7fff000 r-xp 00000000 00:00 0                      [vdso]
        7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0                      [stack]
        ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0              [vsyscall]

        """;

    private const string EngineMaps = """
        8000000000-8000010000 r-xp 00000000 08:01 100                        /fake/sentry
        8000010000-8000020000 rw-p 00010000 08:01 100                        /fake/sentry
        9000000000-9000004000 r--p 00000000 00:00 0                          [vvar]
        9000004000-9000006000 r-xp 00000000 00:00 0                          [vdso]
        7e0000000000-7e0000002000 ---s 00000000 00:01 7                      /dev/zero (deleted)
        ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0              [vsyscall]

        """;

    public void Run()
    {
        Kvm.DieTrampolineAddr = 0xdead000;
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        Pagetables.DisableLA57();
        Kvm.ForceMappingEntireAddressSpace = true;
        Maps();
        Fill();
        Slots();
        Validate();
        Segments();
        CpuidTable();
        MaxVCPU();
        SystemTime();
        States();
        Vectors();
        Bluepill();
        Engines();
    }

    private void PrintVR(VirtualRegion vr) =>
        P($"vr {X(vr.Virtual)} {X(vr.Length)} {vr.AccessType} shared={B(vr.Shared)} off={X(vr.Offset)} {Gvx.GoText.Quote(vr.Filename)}");

    private void Maps()
    {
        string[] texts =
        [
            "00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon\n" +
                "00e03000-00e24000 rw-p 00000000 00:00 0           [heap]\n" +
                "7f0000000000-7f0000021000 rw-s 00001000 fd:01 99 /tmp/a file (deleted)\n" +
                "7f0000021000-7f0000022000 ---p 00000000 00:00 0 \n" +
                "7f0000022000-7f0000023000 rwxp 00000000 00:00 0\n" +
                "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]",
            "00400000-00452000 r-xp 00000000 08:02 173521 /bin/x\nnot a maps line\n",
            "00400000-00452000 r-zp 00000000 08:02 173521 /bin/x\n",
            "",
        ];
        for (int i = 0; i < texts.Length; i++)
        {
            string t = texts[i];
            P($"maps {i}");
            h.Maps = t;
            Exception? err = Kvm.ApplyVirtualRegions(vr =>
            {
                PrintVR(vr);
                return false;
            });
            P($"apply err={Err(err)}");
            err = Kvm.ParseVirtualRegions(Encoding.Latin1.GetBytes(t), out List<VirtualRegion> vrs);
            if (err is not null)
            {
                vrs = [];
            }
            foreach (VirtualRegion vr in vrs)
            {
                PrintVR(vr);
            }
            P($"parse n={vrs.Count} err={Err(err)}");
        }
        h.Maps = texts[0];
        int n = 0;
        _ = Kvm.ApplyVirtualRegions(_ =>
        {
            n++;
            return n == 2;
        });
        P($"stop after {n}");
        foreach (string name in new[] { "[heap]", "/tmp", "[vdso]" })
        {
            Exception? err = Kvm.FindRegionStartingWith(name, out KvmRegion r);
            P($"find {Gvx.GoText.Quote(name)} {X(r.Virtual)} {X(r.Length)} err={Err(err)}");
        }
        Exception? ierr = Kvm.ParseVirtualRegions("00500000-00400000 r-xp 00000000 08:02 1 /x\n"u8, out List<VirtualRegion> inv);
        P($"inverted n={(ierr is null ? inv.Count : 0)} err={Err(ierr)}");
    }

    private void PrintPhys(PhysicalRegion[] prs)
    {
        foreach (PhysicalRegion pr in prs)
        {
            P($"phys {X(pr.Virtual)} {X(pr.Length)} -> {X(pr.Physical)} mmio={B(pr.Mmio)} ro={B(pr.ReadOnly)}");
        }
    }

    private void Fill()
    {
        var fails = Enumerable.Repeat(ENOMEM, 64).ToList();
        (string Name, ulong V, ulong P, string Maps, List<ulong> Mmaps, bool Excl, ulong Mmio)[] cases =
        [
            ("engine", 48, 48, EngineMaps, [], false, 0x7e0000000000),
            ("one", 48, 46, FillMaps, [0x10000000000], false, 0x7e0000000000),
            ("halves", 48, 40, FillMaps, [ENOMEM, 0x400000000000, 0x7f00003000, ENOMEM, ENOMEM, ENOMEM, ENOMEM, ENOMEM, ENOMEM, ENOMEM, ENOMEM, 0x7f80ffffd000], true, 0),
            ("nofill", 40, 40, FillMaps, [], true, 0x7e0000000000),
            ("fail", 48, 40, FillMaps, fails, false, 0),
            ("la57", 57, 46, FillMaps + "100000000000000-100000000001000 rw-p 00000000 00:00 0 [extended]\n", [0x200000000000000], false, 0),
        ];
        foreach (var c in cases)
        {
            P($"fill {c.Name}");
            Layout(c.V, c.P);
            Kvm.InitFaultBlocks();
            h.Maps = c.Maps;
            h.Mmaps = [.. c.Mmaps];
            Kvm.ExcludeVvarRegion = c.Excl;
            Kvm.IoeventfdMapping = c.Mmio;
            Kvm.RegionsInExtendedSpace = [];
            Try(() =>
            {
                List<SpecialVirtualRegion> sp = Kvm.FillAddressSpace();
                foreach (SpecialVirtualRegion s in sp)
                {
                    P($"special {s.Filename} {X(s.Virtual)} {X(s.Length)} mmio={B(s.Mmio)}");
                }
                PhysicalRegion[] prs = Kvm.ComputePhysicalRegions(sp);
                PrintPhys(prs);
                Kvm.PhysicalRegions = prs;
                foreach (ulong v in new ulong[] { 0, 0x1000, 0x8000000000, 0x7e0000000000, 0x7e0000001fff, 0x10000000000, 0x7ffffffde000, 0x7ffffffff000, 0x7fffffffe000 })
                {
                    bool ok = Kvm.TranslateToPhysical(v, out ulong ph, out ulong l);
                    P($"translate {X(v)} -> {X(ph)} {X(l)} {B(ok)}");
                }
                foreach (bool big in new[] { false, true })
                {
                    if (big)
                    {
                        Kvm.ArchOverrideFaultBlocks();
                    }
                    else
                    {
                        Kvm.InitFaultBlocks();
                    }
                    foreach (PhysicalRegion pr in prs)
                    {
                        foreach (ulong ph in new[] { pr.Physical, pr.Physical + (pr.Length / 2) + 0x123, pr.Physical + pr.Length - 1 })
                        {
                            int r = Kvm.CalculateBluepillFault(ph, out ulong vs, out ulong ps, out ulong l);
                            P($"fault big={B(big)} {X(ph)} -> {X(vs)} {X(ps)} {X(l)} {B(r >= 0)}");
                        }
                    }
                    int r1 = Kvm.CalculateBluepillFault(1, out ulong vs1, out ulong ps1, out ulong l1);
                    P($"fault big={B(big)} 0x1 -> {X(vs1)} {X(ps1)} {X(l1)} {B(r1 >= 0)}");
                }
            });
            P($"left mmaps={h.Mmaps.Count}");
        }
        Kvm.ExcludeVvarRegion = false;
        Kvm.IoeventfdMapping = 0;
        Kvm.RegionsInExtendedSpace = [];
        h.Mmaps = [];
    }

    private static readonly PhysicalRegion[] SlotRegions =
    [
        new(new KvmRegion(0x1000, 0x3ffff000), 0x100001000),
        new(new KvmRegion(0x7e0000000000, 0x2000), 0x200000000, Mmio: true),
        new(new KvmRegion(0x7f0000000000, 0x400000000), 0x400000000),
        new(new KvmRegion(0x7f8000000000, 0x1000000), 0x800000000, ReadOnly: true),
    ];

    private Machine BareMachine(int slots)
    {
        var m = new Machine(100) { MaxSlots = slots, UsedSlots = new ulong[slots] };
        h.Fds[100] = "vm";
        return m;
    }

    private static string Used(ulong[] used) => "[" + string.Join(' ', used.Select(X)) + "]";

    private void Slots()
    {
        Layout(48, 40);
        Kvm.InitFaultBlocks();
        Kvm.PhysicalRegions = SlotRegions;
        Machine m = BareMachine(4);
        void Step(string name, ulong ph, ulong l)
        {
            P($"mapPhysical {name} {X(ph)} {X(l)}");
            Try(() => m.MapPhysical(ph, l));
            P($"next={m.NextSlot} used={Used(m.UsedSlots)}");
        }
        Step("first", 0x100001000, 0x1000);
        Step("again", 0x100002000, 0x10000);
        Step("mmio", 0x200000000, 0x2000);
        h.Errs = new() { ["SET_USER_MEMORY_REGION"] = [Errno.EEXIST] };
        Step("exists", 0x400000000, 0x1000);
        Step("span", 0x400000000, 0x400000000);
        Step("readonly", 0x800000000, 0x1000);
        foreach (ulong v in new ulong[] { 0x1000, 0x7e0000000000, 0x7f0000000000, 0x7f0200000000, 0x7f8000000000, 0x5 })
        {
            P($"hasMapped {X(v)} {B(Kvm.HasMappedVirtualAddr(m, v))}");
        }
        foreach (ulong v in new ulong[] { 0, 1 << 30, 0x7f0000000000, 0x7f8000000000 })
        {
            bool ok = Kvm.UnmappedVirtualHint(m, v, out ulong hint);
            P($"hint {X(v)} -> {X(hint)} {B(ok)}");
        }
        bool nok = Kvm.UnmappedVirtualHint((KvmPlatform?)null, 0, out ulong nh);
        P($"nil kvm {B(Kvm.HasMappedVirtualAddr((KvmPlatform?)null, 0x1000))} {X(nh)} {B(nok)}");
        foreach (Errno e in new[] { Errno.EINVAL, Errno.ENOMEM, Errno.EFAULT, Errno.E2BIG })
        {
            Machine m2 = BareMachine(4);
            h.Errs = new() { ["SET_USER_MEMORY_REGION"] = [e] };
            P($"slot errno {(int)e}");
            Try(() => m2.MapPhysical(0x100001000, 0x1000));
            P($"next={m2.NextSlot}");
        }
        h.Errs = null;
        P("unknown");
        Try(() => m.MapPhysical(0x1, 0x1000));
        foreach (KvmRegion vr in new KvmRegion[] { new(0, 0), new(0x1000, 0x2000), new(0x3fff0000, 0x7f0000010000), new(0x7f0000001000, ulong.MaxValue - 0x7f0000000fff) })
        {
            foreach (PhysicalSpan sp in Kvm.PhysicalIntersections(vr, SlotRegions))
            {
                P($"span {X(vr.Virtual)} {X(vr.Length)}: {X(sp.Virtual)} {X(sp.Physical)} {X(sp.Length)}");
            }
        }
    }

    private void Validate()
    {
        Layout(48, 40);
        Kvm.InitFaultBlocks();
        Kvm.PhysicalRegions = SlotRegions;
        Machine m = BareMachine(8);
        h.Fds[7] = "maps";
        string[] texts =
        [
            "00001000-00003000 r-xp 00000000 08:02 1 /bin/x\n" +
                "00100000-00200000 rw-p 00000000 00:00 0 [stack]\n" +
                "7f0000000000-7f0000001000 r--p 00000000 00:00 0 [vdso]\n" +
                "7f0000001000-7f0000002000 r--p 00000000 00:00 0 [vvar]\n" +
                "7f4000000000-7f4000001000 rw-p 00000000 00:00 0 unmapped\n" +
                "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n",
            "00001000-00003000 rwxp 00000000 08:02 1 /bin/x\n",
            "zz\n",
        ];
        for (int i = 0; i < texts.Length; i++)
        {
            h.FdMaps = texts[i];
            Exception? err = m.ReadAndValidateMappedRegions(7, out List<ValidatedRegion> vrs);
            if (err is not null)
            {
                vrs = [];
            }
            P($"validate {i} n={vrs.Count} err={Err(err)}");
            foreach (ValidatedRegion vr in vrs)
            {
                foreach (PhysicalSpan sp in vr.Spans)
                {
                    P($"valid {vr.AccessType} {X(sp.Virtual)} {X(sp.Physical)} {X(sp.Length)}");
                }
            }
        }
        h.FdMaps = texts[0];
        m.Kernel.PageTables = PageTables.New(new RuntimeAllocator());
        P($"sync err={Err(m.SyncMappedRegionsFromFD(7))}");
        Lookup("sync", m.Kernel.PageTables, 0x1000);
        Lookup("sync", m.Kernel.PageTables, 0x100000);
    }

    private void Lookup(string name, PageTables pt, ulong addr)
    {
        (Addr v, ulong phys, ulong size, MapOpts opts) = pt.Lookup(new Addr(addr), false);
        if (size == 0)
        {
            P($"lookup {name} {h.Sym(addr)} none");
            return;
        }
        ulong pa = phys + (addr - v.Value);
        P($"lookup {name} {h.Sym(addr)} -> {h.Phys(pa)} {opts.AccessType} g={B(opts.Global)} u={B(opts.User)} mt={(int)opts.MemoryType}");
    }

    private void Segments()
    {
        var tss = new SegmentDescriptor { Bits0 = 0x56780067, Bits1 = 0x12008934 };
        var g = new SegmentDescriptor { Bits0 = 0xc000ffff, Bits1 = 0xab | (0x2 << 8) | (1 << 12) | (3 << 13) | (1 << 15) | (0xf << 16) | (1 << 20) | (1 << 22) | (1u << 23) };
        (string Name, SegmentDescriptor D, ushort Sel)[] descs =
        [
            ("kcode", R0.KernelCodeSegment, R0.Kcode),
            ("kdata", R0.KernelDataSegment, R0.Kdata),
            ("udata", R0.UserDataSegment, R0.Udata),
            ("ucode64", R0.UserCodeSegment64, R0.Ucode64),
            ("ucode32", R0.UserCodeSegment32, R0.Ucode32),
            ("tss", tss, R0.Tss),
            ("g", g, 0x2b),
            ("null", default, 0),
        ];
        foreach ((string name, SegmentDescriptor d, ushort sel) in descs)
        {
            var s = new Gvx.Sentry.Platform.Kvm.Segment { Base = 0x55, Limit = 0x66 };
            s.Load(d, sel);
            P($"segment {name} {h.Seg(s)}");
        }
        var c = new Gvx.Sentry.Platform.Kvm.Segment();
        c.Clear();
        P($"segment clear {h.Seg(c)}");
    }

    private void CpuidTable()
    {
        var t = new CpuidEntries();
        t.Set(new In(1), new Out(1, 2, 3, 4));
        t.Set(new In(7, 1), new Out(5, 0, 0, 0));
        t.Set(new In(1), new Out(9, 0, 0, 0));
        foreach (In @in in new[] { new In(1), new In(7, 1), new In(7), new In(2) })
        {
            P($"cpuid {X(@in.Eax)} {X(@in.Ecx)} -> {t.Query(@in)} nr={t.Nr}");
        }
        t.Nr = KvmConst.KVM_NR_CPUID_ENTRIES;
        Try(() => t.Set(new In(3), default));
    }

    private void MaxVCPU()
    {
        (long Ext, int Procs, long Cores)[] cases = [(-1, 4, 0), (255, 1, 0), (255, 2, 4), (255, 2, 200), (16, 8, 0), (2, 1, 4)];
        foreach ((long ext, int procs, long cores) in cases)
        {
            Machine m = BareMachine(1);
            m.ApplicationCores = cores;
            h.Procs = procs;
            h.Ext = [];
            if (ext >= 0)
            {
                h.Ext[KvmConst.KVM_CAP_MAX_VCPUS] = (ulong)ext;
            }
            P($"maxvcpu ext={ext} procs={procs} cores={cores}");
            m.GetMaxVCPU();
            P($"max={m.MaxVCPUs}");
        }
    }

    private Vcpu BareVCPU(Machine m, int id)
    {
        var c = new Vcpu(m, id, 200 + id);
        h.Fds[c.Fd] = $"vcpu{id}";
        h.Reg($"cpu{id}", c.Self, 1);
        h.Reg($"state{id}", c.StateAddress, 4);
        Kvm.VcpusBySelf[c.Self] = c;
        return c;
    }

    private void UnregVCPU(int id)
    {
        foreach (string n in new[] { "cpu", "state", "sigstk", "fp", "run" })
        {
            h.Unreg($"{n}{id}");
        }
    }

    private void SystemTime()
    {
        Kvm.BitsForScaling = 48;
        List<ulong> legacy = [1000, 1100, 2000, 1900, 3000, 3090, 4000, 4120, 5000, 5100, 6000, 6100, 7000, 7100, 8000, 8100, 9000, 9100, 10000, 10100, 11000, 11100, 12000, 12100, 13000, 13105];
        (string Name, bool Control, Dictionary<string, List<Errno>>? Errs, List<ulong> Tscs)[] cases =
        [
            ("offset", false, null, []),
            ("legacy", false, new() { ["SET_DEVICE_ATTR"] = [Errno.ENXIO] }, [.. legacy]),
            ("legacy-fail", false, new() { ["SET_DEVICE_ATTR"] = [Errno.ENXIO], ["SET_MSRS"] = [Errno.NOERRNO, Errno.NOERRNO, Errno.EPERM] }, [.. legacy]),
            ("scaled", true, new() { ["SET_DEVICE_ATTR"] = [Errno.ENXIO] }, [0x100000000000, 0x100000400000, 0x100000400000]),
            ("nofreq", true, new() { ["SET_DEVICE_ATTR"] = [Errno.ENXIO], ["GET_TSC_KHZ"] = [Errno.EIO] }, [.. legacy]),
            ("noscale", true, new() { ["SET_DEVICE_ATTR"] = [Errno.ENXIO], ["SET_TSC_KHZ"] = [Errno.EINVAL] }, [.. legacy]),
            ("scaled-fail", true, new() { ["SET_DEVICE_ATTR"] = [Errno.ENXIO], ["SET_MSRS"] = [Errno.EPERM] }, [0x100000000000, 0x100000400000]),
        ];
        foreach (var sc in cases)
        {
            Machine m = BareMachine(1);
            m.TscControl = sc.Control;
            m.TscOffset = 0x1000;
            Vcpu c = BareVCPU(m, 0);
            h.Errs = sc.Errs;
            h.Tscs = sc.Tscs;
            h.TscKhz = 2000000;
            P($"systime {sc.Name}");
            Exception? err = null;
            Try(() => err = c.SetSystemTime());
            P($"systime err={Err(err)} left={h.Tscs.Count}");
            UnregVCPU(0);
        }
        h.Errs = null;
        h.Tscs = [];
    }

    private (Machine, Vcpu[]) StateMachine()
    {
        Machine m = BareMachine(1);
        m.MaxVCPUs = 3;
        m.VCPUsByID = new Vcpu[3];
        var cs = new Vcpu[3];
        for (int i = 0; i < 3; i++)
        {
            cs[i] = BareVCPU(m, i);
            m.VCPUsByID[i] = cs[i];
        }
        return (m, cs);
    }

    private void States()
    {
        (Machine m, Vcpu[] cs) = StateMachine();
        Vcpu Get(ulong tid)
        {
            h.TidValue = tid;
            Vcpu c = m.Get();
            P($"get tid={tid} -> c{c.Id} state={c.LoadState()} fs={X(c.CPU.Registers().Fs_base)} gs={X(c.CPU.Registers().Gs_base)} tid={c.Tid}");
            return c;
        }
        void Put(Vcpu c)
        {
            m.Put(c);
            P($"put c{c.Id} state={c.LoadState()}");
        }
        Kvm.HasFSGSBASE = false;
        Vcpu c0 = Get(11);
        Put(c0);
        Put(Get(11));
        Kvm.HasFSGSBASE = true;
        Vcpu c1 = Get(12);
        Vcpu c2 = Get(13);
        Kvm.HasFSGSBASE = false;
        Put(Get(14));
        cs[0].StoreState(Vcpu.StateGuest);
        h.WaitHook = () => cs[0].StoreState(Vcpu.StateReady);
        Put(Get(15));
        h.WaitHook = null;
        Put(c1);
        Put(c2);
        foreach (ulong t in m.VCPUsByTID.Keys.OrderBy(k => k))
        {
            P($"bytid {t} -> c{m.VCPUsByTID[t].Id}");
        }
        P($"used={m.UsedVCPUs}");

        foreach (uint st in new[] { Vcpu.StateUser, Vcpu.StateUser | Vcpu.StateGuest, Vcpu.StateUser | Vcpu.StateWaiter, Vcpu.StateUser | Vcpu.StateGuest | Vcpu.StateWaiter, Vcpu.StateReady })
        {
            Vcpu c = cs[1];
            c.StoreState(st);
            P($"unlock from {st}");
            Try(c.Unlock);
            P($"state={c.LoadState()}");
        }
        cs[2].StoreState(Vcpu.StateReady);
        cs[2].Lock();
        P($"lock state={cs[2].LoadState()}");

        Action<Vcpu> Exit(bool user, bool guest) => c =>
        {
            c.StoreState(Vcpu.StateReady);
            if (user)
            {
                c.AddUserExit();
            }
            if (guest)
            {
                c.AddGuestExit();
            }
        };
        (uint St, bool Force, List<Errno> Tg, Action<Vcpu>? Hook)[] bcs =
        [
            (Vcpu.StateReady, false, [], null),
            (Vcpu.StateWaiter, true, [], null),
            (Vcpu.StateUser, false, [], Exit(true, false)),
            (Vcpu.StateUser | Vcpu.StateWaiter, false, [], Exit(true, false)),
            (Vcpu.StateGuest, false, [], null),
            (Vcpu.StateGuest, true, [Errno.EAGAIN], Exit(true, true)),
            (Vcpu.StateUser | Vcpu.StateGuest, false, [], Exit(true, false)),
            (Vcpu.StateGuest | Vcpu.StateWaiter, false, [], null),
            (Vcpu.StateGuest | Vcpu.StateWaiter, true, [], Exit(true, true)),
            (Vcpu.StateUser | Vcpu.StateGuest | Vcpu.StateWaiter, true, [], Exit(true, true)),
            (9, false, [], null),
        ];
        foreach (var b in bcs)
        {
            Vcpu c = cs[0];
            c.Tid = 77;
            c.StoreState(b.St);
            h.TgkillErrs = [.. b.Tg];
            h.WaitHook = b.Hook is null ? null : () => b.Hook(c);
            P($"bounce {b.St} force={B(b.Force)}");
            Try(() =>
            {
                if (b.Force)
                {
                    c.BounceToHost();
                }
                else
                {
                    c.BounceToKernel();
                }
            });
            P($"state={c.LoadState()} exits={c.UserExits}/{c.GuestExits}");
        }
        h.WaitHook = null;
        h.TgkillErrs = [];

        m.MaxVCPUs = 70;
        DirtySet ds = m.NewDirtySet();
        var big = new Vcpu(m, 66, 266);
        P($"dirty len={ds.VCPUMasks.Length}");
        var byId = new Vcpu[70];
        Array.Copy(m.VCPUsByID, byId, 3);
        byId[66] = big;
        m.VCPUsByID = byId;
        P($"mark {B(ds.Mark(cs[0]))} {B(ds.Mark(cs[2]))} {B(ds.Mark(cs[0]))} {B(ds.Mark(big))}");
        ds.ForEach(m, c => P($"dirty c{c.Id}"));
        ds.ForEach(m, c => P($"dirty again c{c.Id}"));
        for (int i = 0; i < 3; i++)
        {
            UnregVCPU(i);
        }
    }

    private static string Info(in SignalInfo info) => $"signo={info.Signo} code={info.Code} addr={X(info.Addr())}";

    private void Vectors()
    {
        Layout(48, 40);
        Machine m = BareMachine(1);
        Vcpu c = BareVCPU(m, 0);
        c.PCIDs = PCIDs.New(Vcpu.FixedKernelPCID + 1, Vcpu.PoolPCIDs);
        PageTables pt = PageTables.New(new RuntimeAllocator());
        PageTables pt2 = PageTables.New(new RuntimeAllocator());
        KvmEmVec[] vecs =
        [
            new(Vector.Syscall), new(Vector.SyscallInt80),
            new(Vector.PageFault, 0x1234, 0, true),
            new(Vector.PageFault, 0x2345, 2, true),
            new(Vector.PageFault, 0x3456, 0x10, true),
            new(Vector.PageFault, 0x4567, 2, false),
            new(Vector.Debug, Dr6: 0x4000), new(Vector.Debug, Dr6: 0x2), new(Vector.Debug, Dr6: 0),
            new(Vector.Breakpoint), new(Vector.GeneralProtectionFault), new(Vector.SegmentNotPresent),
            new(Vector.BoundRangeExceeded), new(Vector.InvalidTSS), new(Vector.StackSegmentFault),
            new(Vector.InvalidOpcode), new(Vector.DivideByZero), new(Vector.Overflow),
            new(Vector.X87FloatingPointException), new(Vector.SIMDFloatingPointException),
            new(Vector.VirtualizationException), new(Vector.AlignmentCheck),
            new(Vector.NMI, 0x5678, 2, true),
            new(Vector.DoubleFault), new(Vector.MachineCheck), new((Vector)0x77),
        ];
        var regs = new PtraceRegs { Rip = 0x401000, Rsp = 0x7fff0000 };
        for (int i = 0; i < vecs.Length; i++)
        {
            KvmEmVec v = vecs[i];
            h.Vecs = [v];
            var opts = new SwitchOpts { Registers = regs, PageTables = i == 3 ? pt2 : pt, FullRestore = i % 2 == 1 };
            P($"vector {X((uint)v.Vector)}");
            Try(() =>
            {
                var info = default(SignalInfo);
                AccessType at = c.SwitchToUser(opts, ref info, out Exception? err);
                P($"-> {at} err={Err(err)} {Info(info)}");
            });
        }
        ulong[] bads = [1UL << 47, 0xffff800000000000 - 1];
        for (int i = 0; i < bads.Length; i++)
        {
            for (int f = 0; f < 4; f++)
            {
                PtraceRegs r = regs;
                switch (f)
                {
                    case 0:
                        r.Rip = bads[i];
                        break;
                    case 1:
                        r.Rsp = bads[i];
                        break;
                    case 2:
                        r.Fs_base = bads[i];
                        break;
                    default:
                        r.Gs_base = bads[i];
                        break;
                }
                var info = default(SignalInfo);
                AccessType at = c.SwitchToUser(new SwitchOpts { Registers = r, PageTables = pt }, ref info, out Exception? err);
                P($"noncanonical {i} {f} -> {at} err={Err(err)} {Info(info)}");
            }
        }
        UnregVCPU(0);
    }

    private void KernelRanges(Kernel k)
    {
        h.Unreg("entries");
        h.Unreg("idt");
        h.Reg("entries", k.EntryAddress(0), (ulong)(k.EntryCount * Gvx.Ring0.Amd64.Layout.EntrySize));
        h.Reg("idt", k.IDTAddress, 4096);
    }

    private void Bluepill()
    {
        Layout(48, 40);
        var k = new Kernel();
        k.Init(1, new Dictionary<Vector, ulong>());
        KernelRanges(k);
        Machine m = BareMachine(1);
        m.VCPUsByID = new Vcpu[1];
        Vcpu c = BareVCPU(m, 0);
        c.CPU.Init(k, 0, c);
        m.VCPUsByID[0] = c;
        h.Reg("fp0", c.FpStateAddress, 1);
        Kvm.RunDataSize = 0x3000;
        if (Kvm.MapRunData(c.Fd, out RunData run) is { } merr)
        {
            throw merr;
        }
        c.RunData = run;
        ulong kflags = R0.KernelFlagsSet;
        ulong uflags = R0.UserFlagsSet | 0x200;
        KvmEmRun Hlt() => new() { Exit = KvmConst.KVM_EXIT_HLT };
        KvmEmRun R(Errno e = default, uint exit = 0, ulong[]? data = null, byte ready = 0, byte iff = 0, ulong sig = 0, Errno sigErr = default) =>
            new() { Errno = e, Exit = exit, Data = data ?? new ulong[4], Ready = ready, IfFlag = iff, Sig = sig, SigErr = sigErr };
        (string Name, uint State, List<KvmEmRun> Runs, UserRegs Regs, ulong Rsp, Dictionary<string, List<Errno>>? Errs)[] cases =
        [
            ("hlt", Vcpu.StateUser, [Hlt()], default, 0, null),
            ("waiter", Vcpu.StateUser | Vcpu.StateWaiter, [R(Errno.EINTR, sigErr: Errno.EAGAIN), R(Errno.EINTR, sig: 17), R(exit: KvmConst.KVM_EXIT_IRQ_WINDOW_OPEN), Hlt()], default, 0, null),
            ("stop", Vcpu.StateUser, [R(Errno.EINTR, ready: 1, iff: 1, sig: 17), Hlt()], new UserRegs { RFLAGS = uflags }, 0, null),
            ("kernel-flags", Vcpu.StateUser, [R(Errno.EINTR, ready: 1, iff: 1, sig: 17), Hlt()], new UserRegs { RFLAGS = kflags | 0x200 }, 0, null),
            ("if-off", Vcpu.StateUser, [R(Errno.EINTR, ready: 1, sig: 17)], default, 0, null),
            ("bad-signal", Vcpu.StateUser, [R(Errno.EINTR, sig: 5)], default, 0, null),
            ("wait-error", Vcpu.StateUser, [R(Errno.EINTR, sigErr: Errno.EINVAL)], default, 0, null),
            ("sigbus", Vcpu.StateUser, [R(Errno.EFAULT), Hlt()], default, 0, null),
            ("enosys", Vcpu.StateUser, [R(Errno.ENOSYS)], default, 0, null),
            ("enomem", Vcpu.StateUser, [R(Errno.ENOMEM)], default, 0, null),
            ("enospc", Vcpu.StateUser, [R(Errno.ENOSPC)], default, 0, null),
            ("e2big", Vcpu.StateUser, [R(Errno.E2BIG)], default, 0, null),
            ("io", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_IO, data: [0x10001, 2, 3, 4])], new UserRegs { RIP = 0x401000, RSP = 0x7fff0000, RBP = 0x7fff0100, RFLAGS = uflags }, 0, null),
            ("exception", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_EXCEPTION, data: [0xd, 0, 0, 0])], new UserRegs { RIP = 0x501000, RSP = 0x6fff0000, RBP = 0x6fff0100, RFLAGS = kflags }, 0, null),
            ("internal", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_INTERNAL_ERROR, data: [1, 0, 0, 0]), Hlt()], default, 0, null),
            ("hypercall", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_HYPERCALL)], default, 0, null),
            ("debug", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_DEBUG)], default, 0, null),
            ("mmio", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_MMIO, data: [0xfee00000, 0, 0, 0])], default, 0, null),
            ("shutdown", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_SHUTDOWN)], default, 0, null),
            ("fail-entry", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_FAIL_ENTRY, data: [0x80000021, 7, 8, 9])], default, 0, null),
            ("unknown", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_ARM_NISV, data: [5, 6, 7, 8])], default, 0, null),
            ("bad-state", Vcpu.StateReady, [Hlt()], default, 0, null),
            ("sanity", Vcpu.StateUser, [Hlt()], default, 0xffff800000001000, null),
            ("die-regs", Vcpu.StateUser, [R(exit: KvmConst.KVM_EXIT_IO)], default, 0, new() { ["GET_REGS"] = [Errno.EIO] }),
            ("sigbus-noshadow", Vcpu.StateUser, [R(Errno.EFAULT), Hlt()], default, 0, null),
        ];
        for (int i = 0; i < cases.Length; i++)
        {
            var bc = cases[i];
            h.Runs = bc.Runs;
            h.Regs = bc.Regs;
            h.Errs = bc.Errs;
            h.Shadow = (byte)(bc.Name == "sigbus-noshadow" ? 0 : 1);
            c.StoreState(bc.State);
            RunData rd = c.RunData;
            rd.RequestInterruptWindow = 0;
            var uc = new UContext64();
            ref Gvx.Sentry.Arch.Amd64.SignalContext64 mc = ref uc.MContext;
            mc.Rax = c.Self;
            (mc.Rbx, mc.Rcx, mc.Rdx, mc.Rsi, mc.Rdi) = (0x11, 0x12, 0x13, 0x14, 0x15);
            (mc.R8, mc.R9, mc.R10, mc.R11, mc.R12, mc.R13, mc.R14, mc.R15) = (0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f);
            (mc.Rbp, mc.Rsp, mc.Rip, mc.Eflags) = (0x7ffe0100, 0x7ffe0000, 0x400100 + (ulong)i, 0x246);
            if (bc.Rsp != 0)
            {
                mc.Rsp = bc.Rsp;
            }
            P($"bluepill {bc.Name}");
            try
            {
                Kvm.BluepillHandler(ref uc);
            }
            catch (KvmThrowException e)
            {
                P($"throw {e.Message}");
            }
            catch (KvmEmExit e)
            {
                P($"exit {e.Code}");
            }
            ref PtraceRegs regs = ref c.CPU.Registers();
            P($"state={c.LoadState()} exits={c.GuestExits} req={rd.RequestInterruptWindow} msg={Gvx.GoText.Quote(c.DieMessage)}");
            mc = ref uc.MContext;
            P($"ctx rax={h.Sym(mc.Rax)} rbx={h.Sym(mc.Rbx)} rcx={X(mc.Rcx)} rsp={X(mc.Rsp)} rbp={X(mc.Rbp)} rip={X(mc.Rip)} r9={X(mc.R9)} r10={X(mc.R10)} r11={X(mc.R11)} r12={X(mc.R12)} r13={X(mc.R13)} r14={X(mc.R14)} eflags={X(mc.Eflags)} fp={h.Sym(mc.Fpstate)}");
            P($"cpu rip={X(regs.Rip)} rsp={X(regs.Rsp)} eflags={X(regs.Eflags)} cs={X(regs.Cs)} ds={X(regs.Ds)} ss={X(regs.Ss)}");
            c.DieState.Message = "";
        }
        h.Runs = [];
        h.Errs = null;
        P("kernel-syscall");
        c.CPU.Registers().Rax = 3;
        c.KernelException((Vector)Kvm.Bounce);
        P($"eflags={X(c.CPU.Registers().Eflags)}");
        UnregVCPU(0);
        h.Unreg("entries");
        h.Unreg("idt");
    }

    // Part two: engines.

    private nint Aligned(string name, int n)
    {
        byte[] buf = GC.AllocateArray<byte>(n + 0x1000, pinned: true);
        _keep.Add(buf);
        nint a = (nint)(((ulong)Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0) + 0xfff) & ~0xfffUL);
        h.Reg(name, (ulong)a, (ulong)n);
        return a;
    }

    private static CpuidEntry[] CpuidTableEntries() =>
    [
        new(0, 0, 0xd, 0x756e6547, 0x6c65746e, 0x49656e69),
        new(1, 0, 0x906ea, 0x800, (1 << 0) | (1 << 1) | (1 << 9) | (1 << 12) | (1 << 13) | (1 << 17) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 25) | (1 << 26) | (1 << 28), 0x178bfbff),
        new(7, 0, 0, (1 << 0) | (1 << 7) | (1 << 20), 1 << 2, 0),
        new(0xd, 0, 0x7, 0x340, 0x340, 0),
        new(0xd, 1, 0x1, 0, 0, 0),
        new(0x80000000, 0, 0x80000008, 0, 0, 0),
        new(0x80000001, 0, 0, 0, 1, (1 << 11) | (1 << 20) | (1 << 27) | (1 << 29)),
        new(0x80000008, 0, 0x3030, 0, 0, 0),
    ];

    private void EngineHost()
    {
        Layout(48, 48);
        R0.PhysicalAddressBits = 0;
        Kvm.InitFaultBlocks();
        CpuidEntry[] t = CpuidTableEntries();
        var hostTable = new CpuidEntries();
        foreach (CpuidEntry en in t)
        {
            hostTable.Set(new In(en.Function, en.Index), new Out(en.Eax, en.Ebx, en.Ecx, en.Edx));
        }
        h.Feats = new FeatureSet(hostTable);
        h.Cpuid = t;
        h.Maps = EngineMaps;
        h.Mmaps = [0x7e0000000000];
        h.Procs = 1;
        h.TscKhz = 2000000;
        h.Ext = new() { [KvmConst.KVM_CAP_MAX_VCPUS] = 255, [KvmConst.KVM_CAP_MAX_MEMSLOTS] = 32764, [KvmConst.KVM_CAP_TSC_CONTROL] = 1 };
        h.Errs = new() { ["GET_SUPPORTED_CPUID"] = [Errno.ENOMEM] };
        Kvm.OnKernelInit = m => KernelRanges(m.Kernel);
        Kvm.OnKernelTables = m => h.Tables.Add(("kernel", m.Kernel.PageTables!));
    }

    private FD Device()
    {
        int n = Posix.Open("/dev/null"u8, 0x80000, 0);
        Assert.True(n >= 0);
        h.Fds[n] = "dev";
        return FD.New(n);
    }

    private KvmPlatform NewKvm(bool deferred)
    {
        h.Tables.Clear();
        KvmPlatform? k;
        Exception? err = deferred
            ? Kvm.NewDeferredMmap(Device(), new KvmConfig { ApplicationCores = 1 }, out k)
            : Kvm.New(Device(), new KvmConfig { ApplicationCores = 1 }, out k);
        if (err is not null)
        {
            throw err;
        }
        _keep.Add(k!);
        foreach (Vcpu c in k!.Machine.VCPUsByID)
        {
            h.Reg($"cpu{c.Id}", c.Self, 1);
            h.Reg($"state{c.Id}", c.StateAddress, 4);
        }
        Machine m = k.Machine;
        P($"machine vcpus={m.MaxVCPUs} slots={m.MaxSlots} tsc={B(m.TscControl)} freq={m.TscFrequency} used={m.UsedVCPUs} next={m.NextSlot}");
        return k;
    }

    private void Destroy(KvmPlatform k)
    {
        P("destroy");
        k.Machine.Destroy();
        foreach (Vcpu c in k.Machine.VCPUsByID)
        {
            UnregVCPU(c.Id);
        }
        P($"pool len={Kvm.MachinePoolLen}");
    }

    private Exception? Filter(RuleSet rs)
    {
        P($"filter rules={rs.Rules.Size()} action={rs.Action}");
        return null;
    }

    private void PhysProbe(KvmPlatform k)
    {
        Machine m = k.Machine;
        PageTables kpt = m.Kernel.PageTables!, upt = m.UpperSharedPageTables;
        foreach (string name in new[] { "entries", "idt", "run0", "run2" })
        {
            foreach ((string n, ulong b, _) in h.Ranges.ToArray())
            {
                if (n == name)
                {
                    Lookup("kernel", kpt, b);
                    Lookup("kernel", kpt, R0.KernelStartAddress + b);
                    Lookup("upper", upt, R0.KernelStartAddress + b);
                }
            }
        }
        foreach (ulong a in new ulong[] { 0x8000000000, 0x8000010000, 0x9000004000, 0x9000000000, 0x7e0000000000, 0x10000000000, 0x1000 })
        {
            Lookup("kernel", kpt, a);
            Lookup("upper", upt, R0.KernelStartAddress + a);
        }
        P($"ready only={B(((KvmAllocator)upt.Allocator).Cpu is null)}");
    }

    private void Engines()
    {
        EngineHost();
        h.SlotDefer = true;

        P("engine deferred-ensure");
        KvmPlatform k = NewKvm(true);
        P($"needs trap={B(k.NeedsDeferredMmapTrap())} seal={Err(k.SealError())}");
        PhysProbe(k);
        nint file = Aligned("file", 0x10000);
        Assert.Null(k.NewAddressSpace(default, out IAddressSpace? @as));
        h.TidValue = 21;
        P($"mapfile err={Err(@as!.MapFile(new Addr(0x400000), new KvmEmFile(file), new FileRange(0, 0x4000), AccessType.ReadWrite, false))}");
        var kas = (KvmAddressSpace)@as;
        Lookup("as", kas.PageTables, 0x400000);
        Lookup("as", kas.PageTables, 0x403000);
        Lookup("as", kas.PageTables, 0x404000);
        h.Quiet = true;
        h.Calls = new(StringComparer.Ordinal);
        Exception? err = k.EnsureFullAddressSpaceMapped();
        h.Quiet = false;
        foreach ((string key, int count) in h.Calls)
        {
            P($"calls {key} {count}");
        }
        P($"ensure err={Err(err)} needs trap={B(k.NeedsDeferredMmapTrap())} next={k.Machine.NextSlot}");
        P($"ensure again err={Err(k.EnsureFullAddressSpaceMapped())}");
        P($"seal err={Err(k.SealWithMmapTrap(7, Filter))}");
        @as.Release();
        Destroy(k);

        P("engine deferred-seal");
        k = NewKvm(true);
        P($"seal missing fd err={Err(k.SealWithMmapTrap(-1, Filter))}");
        h.FdMaps = "8000000000-8000010000 r-xp 00000000 08:01 100 /fake/sentry\n" +
            "8000010000-8000020000 rw-p 00010000 08:01 100 /fake/sentry\n" +
            "a000100000-a000200000 rw-p 00000000 00:00 0 [stack]\n";
        P($"seal err={Err(k.SealWithMmapTrap(7, Filter))}");
        P($"needs trap={B(k.NeedsDeferredMmapTrap())} seal={Err(k.SealError())}");
        P($"seal again err={Err(k.SealWithMmapTrap(7, Filter))}");
        P($"ensure err={Err(k.EnsureFullAddressSpaceMapped())}");
        Lookup("kernel", k.Machine.Kernel.PageTables!, 0x8000000000);
        Destroy(k);

        h.SlotDefer = false;
        P("engine full");
        k = NewKvm(false);
        P($"needs trap={B(k.NeedsDeferredMmapTrap())} unit={X(k.MapUnit())} min={X(k.MinUserAddress().Value)} max={X(k.MaxUserAddress().Value)} " +
            $"conc={k.ConcurrencyCount()} cpunums={B(k.HasCPUNumbers())} preempt={B(k.DetectsCPUPreemption())} tsc={X(k.TSCOffset())}");
        bool ok = k.TSCFrequency(out ulong freq);
        P($"freq={freq} {B(ok)}");
        PhysProbe(k);
        Assert.Null(k.NewAddressSpace(default, out @as));
        kas = (KvmAddressSpace)@as!;
        h.TidValue = 41;
        P($"mapfile err={Err(@as!.MapFile(new Addr(0x400000), new KvmEmFile(file), new FileRange(0, 0x4000), AccessType.ReadWrite, false))}");
        Lookup("as", kas.PageTables, 0x401000);
        P($"mapfile again err={Err(@as.MapFile(new Addr(0x401000), new KvmEmFile(file), new FileRange(0x8000, 0xa000), AccessType.ReadOnly, true))}");
        Lookup("as", kas.PageTables, 0x401000);
        Lookup("as", kas.PageTables, 0x402000);
        P("unmap");
        @as.Unmap(new Addr(0x402000), 0x1000);
        Lookup("as", kas.PageTables, 0x402000);
        Lookup("as", kas.PageTables, 0x403000);
        Switches(k, @as);
        h.TidValue = 51;
        Vcpu c51 = k.Machine.Get();
        k.Machine.VCPUsByID[1].StoreState(Vcpu.StateUser);
        h.TidValue = 52;
        Vcpu c52 = k.Machine.Get();
        P($"get c{c51.Id} c{c52.Id}");
        k.Machine.Put(c51);
        k.Machine.Put(c52);
        k.Machine.VCPUsByID[1].StoreState(Vcpu.StateReady);
        P($"preempt {Err(k.PreemptCPU(1))}");
        P($"preempt all {Err(k.PreemptAllCPUs())}");
        P("cpunums");
        Try(() => k.NumCPUs());
        @as.Release();
        Lookup("as", kas.PageTables, 0x400000);
        Destroy(k);
    }

    private void Switches(KvmPlatform k, IAddressSpace @as)
    {
        PlatformContext pc = k.NewContext(null!);
        var mm = new KvmEmMM(@as);
        Amd64Context ac = Amd64Context.New(ArchKind.AMD64);
        ac.Regs.Rip = 0x401000;
        ac.Regs.Rsp = 0x7fff0000;
        ac.Regs.Rax = 39;
        void Sw(string name, int rseq, params KvmEmVec[] vecs)
        {
            h.Vecs = [.. vecs];
            P($"switch {name}");
            Try(() =>
            {
                Exception? err = pc.Switch(null!, mm, ac, rseq, out SignalInfo? info, out AccessType at);
                string s = info is { } i ? Info(i) : "nil";
                P($"-> {at} err={Err(err)} {s} last={pc.LastCPUNumber()} left={h.Vecs.Count}");
            });
        }
        Sw("syscall", -1, new KvmEmVec(Vector.Syscall));
        Sw("fault", -1, new KvmEmVec(Vector.PageFault, 0x404000, 2, true));
        Sw("rseq-ok", 0, new KvmEmVec(Vector.Syscall));
        Sw("rseq-moved", 2, new KvmEmVec(Vector.Syscall));
        Sw("gpf", -1, new KvmEmVec(Vector.GeneralProtectionFault));
        mm.Ins = [0x0f, 0x0b];
        Sw("gpf-ud", -1, new KvmEmVec(Vector.GeneralProtectionFault));
        pc.Interrupt();
        Sw("interrupted", -1, new KvmEmVec(Vector.Syscall));
        h.TidValue = 42;
        Sw("other-thread", -1, new KvmEmVec(Vector.Syscall));
        ((KvmContext)pc).NotifyInterrupt();
        pc.Preempt();
        Sw("preempted", -1, new KvmEmVec(Vector.Syscall));
        var kas = (KvmAddressSpace)@as;
        Vcpu c1 = k.Machine.VCPUsByID[1];
        P($"touch {B(kas.Touch(c1))} {B(kas.Touch(c1))}");
        c1.Active = kas;
        c1.StoreState(Vcpu.StateGuest);
        P("invalidate");
        kas.Invalidate();
        c1.StoreState(Vcpu.StateReady);
        c1.Active = null;
    }
}

// Shares the amd64 page table and ring0 globals with the ring0 tests.
[Collection(Ring0Collection.Name)]
public sealed class KvmGoldenTests
{
    [Fact]
    public void MatchesGo()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 || !OperatingSystem.IsLinux())
        {
            return;
        }
        string want = File.ReadAllText(Golden.PathOf("kvm", "kvm.txt"));
        var h = new KvmEmHost();
        (ulong vb, ulong pb, ulong us, ulong mu, ulong ks) = (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress);
        Func<ulong, ulong> oldXgetbv = R0.XGetBv;
        bool la57 = Pagetables.La57Enabled;
        R0.XGetBv = _ => 0x2e7;
        Kvm.ResetForTest(h);
        try
        {
            new KvmEmScenarios(h).Run();
        }
        finally
        {
            Kvm.ResetForTest(Kvm.DefaultHost());
            (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress) = (vb, pb, us, mu, ks);
            R0.XGetBv = oldXgetbv;
            Pagetables.La57Enabled = la57;
            Pagetables.ResetLayout();
        }
        string got = h.Out.ToString();
        if (got != want)
        {
            string[] g = got.Split('\n'), w = want.Split('\n');
            int i = 0;
            while (i < g.Length && i < w.Length && g[i] == w[i])
            {
                i++;
            }
            Assert.Fail($"line {i + 1}:\nwant {(i < w.Length ? w[i] : "<eof>")}\ngot  {(i < g.Length ? g[i] : "<eof>")}\ncontext:\n{string.Join('\n', w.Skip(Math.Max(0, i - 3)).Take(4))}");
        }
    }
}

// The engine hot paths allocate nothing over the scripted host.
[Collection(Ring0Collection.Name)]
public sealed class KvmAllocTests
{
    [Fact]
    public void GetPutAndMapUnmapDoNotAllocate()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 || !OperatingSystem.IsLinux())
        {
            return;
        }
        (ulong vb, ulong pb, ulong us, ulong mu, ulong ks) = (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress);
        Func<ulong, ulong> oldXgetbv = R0.XGetBv;
        bool la57 = Pagetables.La57Enabled;
        try
        {
            var b = new KvmEmBench();
            b.GetPut();
            b.MapUnmap();
            Assert.Equal(0L, Alloc.Min(b.GetPut));
            Assert.Equal(0L, Alloc.Min(b.MapUnmap));
            b.K.Machine.Destroy();
        }
        finally
        {
            Kvm.ResetForTest(Kvm.DefaultHost());
            (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress) = (vb, pb, us, mu, ks);
            R0.XGetBv = oldXgetbv;
            Pagetables.La57Enabled = la57;
            Pagetables.ResetLayout();
        }
    }
}

// Boots a machine on the host's /dev/kvm: VM, vCPUs, memory slots, page
// tables, and an address space. Guest entry is not ported, so nothing runs
// in the guest. Skips without /dev/kvm.
[Collection(Ring0Collection.Name)]
public sealed class KvmRealHostTests
{
    [Fact]
    public void BootsMachineOnDevKvm()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && File.Exists("/dev/kvm"), "needs /dev/kvm on linux/amd64");
        (ulong vb, ulong pb, ulong us, ulong mu, ulong ks) = (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress);
        Func<ulong, ulong> oldXgetbv = R0.XGetBv;
        try
        {
            Kvm.ResetForTest(Kvm.DefaultHost());
            Kvm.ForceMappingEntireAddressSpace = true;
            R0.PhysicalAddressBits = 40;
            Gvx.Cpuid.Amd64.Cpuid.Initialize();
            int fd = Posix.Open("/dev/kvm"u8, 2 | 0x80000, 0);
            Assert.SkipUnless(fd >= 0, "cannot open /dev/kvm");
            Assert.Null(Kvm.New(FD.New(fd), new KvmConfig { ApplicationCores = 1 }, out KvmPlatform? k));
            Assert.True(k!.ConcurrencyCount() > 0);
            Assert.Null(k.NewAddressSpace(default, out IAddressSpace? @as));
            byte[] buf = GC.AllocateArray<byte>(0x3000, pinned: true);
            nint a = (nint)(((ulong)Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0) + 0xfff) & ~0xfffUL);
            Assert.Null(@as!.MapFile(new Addr(0x400000), new KvmEmFile(a), new FileRange(0, 0x1000), AccessType.ReadWrite, false));
            Assert.True(k.HasMappedVirtualAddr((ulong)a));
            @as.Unmap(new Addr(0x400000), 0x1000);
            @as.Release();
            k.Machine.Destroy();
        }
        finally
        {
            Kvm.ResetForTest(Kvm.DefaultHost());
            (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress) = (vb, pb, us, mu, ks);
            R0.XGetBv = oldXgetbv;
            Pagetables.ResetLayout();
        }
    }
}
