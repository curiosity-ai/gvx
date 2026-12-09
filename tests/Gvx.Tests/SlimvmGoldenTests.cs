// Replays tests/golden/slimvm/slimvm.txt, produced by oracle/golden_slimvm.go
// from a shadow build of pkg/sentry/platform/slimvm over the scripted host
// of oracle/slimvmshadow. The scenarios below are the C# twins of
// oracle/slimvmshadow/emit.go and run the port over SlimvmEmHost.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;
using Gvx.Ring0.Amd64;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Slimvm;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using L = Gvx.Abi.Linux;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using R0 = Gvx.Ring0.Amd64.Ring0;
using Ring0Pkg = Gvx.Ring0.Ring0;
using SVcpu = Gvx.Sentry.Platform.Slimvm.Vcpu;
using UContext64 = Gvx.Sentry.Arch.Amd64.UContext64;

namespace Gvx.Tests;

/// <summary>The scenarios of oracle/slimvmshadow/emit.go.</summary>
internal sealed class SlimvmEmScenarios(SlimvmEmHost h)
{
    private readonly List<object> _keep = [];
    private Kernel _kernel = null!;

    private static string X(ulong v) => SlimvmEmHost.X(v);

    private static string B(bool v) => SlimvmEmHost.B(v);

    private void P(string s) => h.P(s);

    private static string Err(Exception? e) => e is null ? "nil" : e.Message;

    private void Try(Action fn)
    {
        try
        {
            fn();
        }
        catch (SlimvmThrowException e)
        {
            P($"throw {e.Message}");
        }
        catch (SlimvmEmExit e)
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

    private nint Aligned(string name, int n)
    {
        byte[] buf = GC.AllocateArray<byte>(n + 0x1000, pinned: true);
        _keep.Add(buf);
        nint a = (nint)(((ulong)Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0) + 0xfff) & ~0xfffUL);
        h.Reg(name, (ulong)a, (ulong)n);
        return a;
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
        P($"lookup {name} {h.Sym(addr)} -> {h.Phys(pa)} {opts.AccessType} g={B(opts.Global)} u={B(opts.User)}");
    }

    private static string Info(in SignalInfo info) => $"signo={info.Signo} code={info.Code} addr={X(info.Addr())}";

    private static FeatureSet Features()
    {
        var s = new Static();
        s.Set(new In(0), new Out(0xd, 0x756e6547, 0x6c65746e, 0x49656e69));
        s.Set(new In(1), new Out(0x906ea, 0x800, (1 << 0) | (1 << 1) | (1 << 9) | (1 << 12) | (1 << 13) | (1 << 17) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 25) | (1 << 26) | (1 << 28), 0x178bfbff));
        s.Set(new In(7), new Out(0, (1 << 0) | (1 << 7) | (1 << 20), 1 << 2, 0));
        s.Set(new In(0xd), new Out(0x7, 0x340, 0x340, 0));
        s.Set(new In(0xd, 1), new Out(0x1, 0, 0, 0));
        s.Set(new In(0x80000000), new Out(0x80000008, 0, 0, 0));
        s.Set(new In(0x80000001), new Out(0, 0, 1, (1 << 11) | (1 << 20) | (1 << 27) | (1 << 29)));
        s.Set(new In(0x80000008), new Out(0x3030, 0, 0, 0));
        return new FeatureSet(s);
    }

    public void Run()
    {
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        Pagetables.DisableLA57();
        Slimvm.NrDummyBytes = 0x2000;
        Slimvm.DummyBytes = Aligned("dummy", 0x2000);
        PhysMap();
        MaxVCPU();
        IDs();
        PCIDs();
        States();
        Vectors();
        Bluepill();
        Engines();
    }

    private void PrintPhys()
    {
        foreach (SlimvmPhysicalRegion pr in Slimvm.PhysicalRegions)
        {
            P($"phys {X(pr.Virtual)} {X(pr.Length)} -> {X(pr.Physical)}");
        }
    }

    private void PhysMap()
    {
        const ulong enomem = 12;
        var exhaust = Enumerable.Repeat(enomem, 40).ToList();
        (string Name, ulong V, ulong Pb, List<ulong> Mmaps)[] cases =
        [
            ("none", 48, 48, []),
            ("fill", 40, 38, [enomem, enomem, 0x4600000000, 0x1000000000, 0x5800000000, 0x2200000000, 0x6a00000000, 0x3400000000]),
            ("exhaust", 40, 38, exhaust),
        ];
        foreach ((string name, ulong vb, ulong pb, List<ulong> mmaps) in cases)
        {
            P($"fill {name}");
            Layout(vb, pb);
            h.Mmaps = mmaps;
            Slimvm.PhysicalRegions = [];
            Try(() =>
            {
                List<SlimvmRegion> ex = Slimvm.FillAddressSpace();
                foreach (SlimvmRegion r in ex)
                {
                    P($"excluded {X(r.Virtual)} {X(r.Length)}");
                }
                Slimvm.PhysicalRegions = Slimvm.ComputePhysicalRegions(ex);
            });
            P($"left mmaps={h.Mmaps.Count}");
            PrintPhys();
            foreach (ulong v in (ulong[])[0, 0x1000, 0x1000000000, 0x1040008000, 0x2200001234, 0x7ffffff000, 0x7fffffe000, 0x7ffffffffe000])
            {
                bool ok = Slimvm.TranslateToPhysical(v, out ulong ph, out ulong l);
                P($"translate {X(v)} -> {X(ph)} {X(l)} {B(ok)}");
            }
            foreach (SlimvmPhysicalRegion pr in Slimvm.PhysicalRegions)
            {
                foreach (ulong ph in (ulong[])[pr.Physical, pr.Physical + 0x1234, pr.Physical + pr.Length - 1])
                {
                    bool ok = Slimvm.CalculateBluepillFault(ph, out ulong vs, out ulong ps, out ulong l);
                    P($"fault {X(ph)} -> {X(vs)} {X(ps)} {X(l)} {B(ok)}");
                }
            }
            bool ok1 = Slimvm.CalculateBluepillFault(1, out ulong vs1, out ulong ps1, out ulong l1);
            P($"fault 0x1 -> {X(vs1)} {X(ps1)} {X(l1)} {B(ok1)}");
        }
        Layout(48, 48);
        Slimvm.PhysicalRegions = Slimvm.ComputePhysicalRegions([new(0, 0x10000), new(0x40000000, 0x1000), new(0x7f0000000000, 0xffffff000)]);
        P("synthetic");
        PrintPhys();
        var m = new Machine();
        foreach (SlimvmPhysicalRegion pr in Slimvm.PhysicalRegions)
        {
            m.MapPhysical(pr.Physical, pr.Length);
        }
        m.MapPhysical(Slimvm.PhysicalRegions[0].Physical, 0x1000);
        foreach (SlimvmMemoryRegion r in m.MemoryRegions)
        {
            P($"region gpa={X(r.GuestPhysAddr)} size={X(r.MemorySize)} uaddr={X(r.UserspaceAddr)}");
        }
        P("unknown");
        Try(() => m.MapPhysical(1, 0x1000));
        Slimvm.PhysicalRegions = [];
    }

    private void MaxVCPU()
    {
        foreach ((int procs, int cores) in ((int, int)[])[(1, 0), (2, 4), (4, 1), (1000, 0), (0, 0), (100, 2000)])
        {
            var m = new Machine { ApplicationCores = cores };
            h.Procs = procs;
            m.GetMaxVCPU();
            P($"maxvcpu procs={procs} cores={cores} -> {m.MaxVCPUs}");
        }
    }

    private void IDs()
    {
        var m = new Machine { MaxVCPUs = 3 };
        m.AllocatedVCPUIDs = new Bitmap(SlimvmConst.SLIMVM_NR_VCPUS);
        for (int i = 0; i < 4; i++)
        {
            bool ok = m.AllocateVCPUID(out int id);
            P($"allocate {id} {B(ok)}");
        }
        m.FreeVCPUID(1);
        bool ok2 = m.AllocateVCPUID(out int id2);
        P($"allocate after free {id2} {B(ok2)}");
        foreach (int bad in (int[])[-1, SlimvmConst.SLIMVM_NR_VCPUS])
        {
            Try(() => m.FreeVCPUID(bad));
        }
    }

    private void PCIDs()
    {
        Slimvm.HasGuestPCID = false;
        Slimvm.InitPCIDs();
        P($"pcids off len={Slimvm.PcidCache.Count}");
        Slimvm.HasGuestPCID = true;
        Slimvm.InitPCIDs();
        P($"pcids len={Slimvm.PcidCache.Count} first={Slimvm.PcidCache[0]} last={Slimvm.PcidCache[^1]}");
        ushort a = 0, b = 0;
        ushort x1 = Slimvm.AssignPCID(ref a);
        ushort x2 = Slimvm.AssignPCID(ref a);
        ushort x3 = Slimvm.AssignPCID(ref b);
        P($"assign {x1} {x2} {x3}");
        Slimvm.DropPCID(0);
        Slimvm.DropPCID(a);
        ushort c = 0;
        ushort x4 = Slimvm.AssignPCID(ref c);
        P($"assign after drop {x4} len={Slimvm.PcidCache.Count}");
        var bm = default(SlimvmPcidBitmap);
        bm.Set(5);
        bm.Set(4095);
        bm.Set(64);
        P($"bitmap {B(bm.Test(5))} {B(bm.Test(4095))} {B(bm.Test(64))} {B(bm.Test(6))}");
        bm.Clear(5);
        P($"bitmap cleared {B(bm.Test(5))} {X(bm.Word(1))} {X(bm.Word(63))}");
        Slimvm.PcidCache.Clear();
        Slimvm.InitPCIDs();
    }

    private SVcpu BareVCPU(Machine m, int id)
    {
        var c = new SVcpu(m, id);
        c.CPU.Init(_kernel, id, c);
        c.Config.Vcpu = (ulong)(300 + id);
        h.Reg($"cpu{id}", c.Self, 1);
        h.Reg($"state{id}", c.StateAddress, 4);
        h.Reg($"fp{id}", c.FpStateAddress, 1);
        Slimvm.VcpusBySelf[c.Self] = c;
        return c;
    }

    private void UnregVCPU(int id)
    {
        foreach (string n in (string[])["cpu", "state", "fp"])
        {
            h.Unreg($"{n}{id}");
        }
    }

    private void KernelRanges(Kernel k)
    {
        h.Unreg("entries");
        h.Unreg("idt");
        h.Reg("entries", k.EntryAddress(0), (ulong)(k.EntryCount * Gvx.Ring0.Amd64.Layout.EntrySize));
        h.Reg("idt", k.IDTAddress, 4096);
    }

    private struct Collect(List<int> ids) : IVcpuVisitor
    {
        public readonly void Visit(SVcpu c) => ids.Add(c.Id);
    }

    private void States()
    {
        Layout(48, 40);
        _kernel = new Kernel();
        _kernel.Init(3, new Dictionary<Vector, ulong>());
        KernelRanges(_kernel);
        var m = new Machine { MaxVCPUs = 3 };
        var cs = new List<SVcpu>();
        for (int i = 0; i < 3; i++)
        {
            cs.Add(BareVCPU(m, i));
        }
        m.VCPUs[11] = cs[0];
        m.VCPUs[12] = cs[1];
        m.VCPUs[13] = cs[2];

        foreach (uint st in (uint[])[SVcpu.StateUser, SVcpu.StateUser | SVcpu.StateGuest, SVcpu.StateUser | SVcpu.StateWaiter, SVcpu.StateUser | SVcpu.StateGuest | SVcpu.StateWaiter, SVcpu.StateReady])
        {
            SVcpu c1 = cs[1];
            c1.StoreState(st);
            P($"unlock from {st}");
            Try(c1.Unlock);
            P($"state={c1.LoadState()}");
        }
        SVcpu c = cs[2];
        c.StoreState(SVcpu.StateReady);
        c.Lock();
        P($"lock state={c.LoadState()}");
        c.StoreState(SVcpu.StateReady);

        Action<SVcpu> Exit(bool user, bool guest) => v =>
        {
            v.StoreState(SVcpu.StateReady);
            if (user)
            {
                v.AddUserExit();
            }
            if (guest)
            {
                v.AddGuestExit();
            }
        };
        int n = 0;
        Action<SVcpu> twice = v =>
        {
            n++;
            if (n == 2)
            {
                Exit(true, true)(v);
            }
        };
        const uint U = SVcpu.StateUser, G = SVcpu.StateGuest, W = SVcpu.StateWaiter;
        (uint St, bool Force, Errno[] Tg, Errno[] Waits, Action<SVcpu>? Hook, Action<SVcpu>? Kill)[] bcs =
        [
            (0, false, [], [], null, null),
            (W, true, [], [], null, null),
            (U, false, [], [], Exit(true, false), null),
            (U | W, false, [], [], Exit(true, false), null),
            (U | W, false, [], [Errno.ETIMEDOUT], twice, null),
            (G, false, [], [], null, null),
            (G, true, [Errno.EAGAIN, Errno.NOERRNO, Errno.ESRCH], [], null, twice),
            (U | G, false, [], [], Exit(true, false), null),
            (U | G, false, [Errno.ESRCH], [], Exit(true, false), null),
            (U | G, false, [Errno.EPERM], [], null, null),
            (G | W, false, [], [], null, null),
            (G | W, true, [], [Errno.EINTR], Exit(true, true), null),
            (G, true, [Errno.EPERM], [], null, null),
            (U | G | W, true, [], [Errno.EINVAL], null, null),
            (9, false, [], [], null, null),
        ];
        foreach ((uint st, bool force, Errno[] tg, Errno[] waits, Action<SVcpu>? hook, Action<SVcpu>? kill) in bcs)
        {
            SVcpu c0 = cs[0];
            c0.Tid = 77;
            c0.StoreState(st);
            h.TgkillErrs = [.. tg];
            h.WaitErrs = [.. waits];
            n = 0;
            h.WaitHook = hook is null ? null : () => hook(c0);
            h.KillHook = kill is null ? null : () => kill(c0);
            P($"bounce {st} force={B(force)}");
            Try(() =>
            {
                if (force)
                {
                    c0.BounceToHost();
                }
                else
                {
                    c0.BounceToKernel();
                }
            });
            P($"state={c0.LoadState()} exits={c0.UserExits}/{c0.GuestExits}");
        }
        h.WaitHook = null;
        h.KillHook = null;
        h.TgkillErrs = [];
        h.WaitErrs = [];
        cs[0].StoreState(SVcpu.StateReady);

        cs[0].StoreState(SVcpu.StateUser);
        cs[1].StoreState(SVcpu.StateUser);
        m.AllocatedVCPUIDs = new Bitmap(SlimvmConst.SLIMVM_NR_VCPUS);
        for (int i = 0; i < 3; i++)
        {
            m.AllocateVCPUID(out _);
        }
        h.TidValue = 14;
        SVcpu got = m.Get();
        P($"steal c{got.Id} state={got.LoadState()} tid={got.Tid} fs={X(got.CPU.Registers().Fs_base)} gs={X(got.CPU.Registers().Gs_base)}");
        h.TidValue = 11;
        got = m.Get();
        P($"exact c{got.Id} state={got.LoadState()}");
        foreach (ulong t in m.VCPUs.Keys.Order())
        {
            P($"bytid {t} -> c{m.VCPUs[t].Id}");
        }
        m.Put(got);
        P($"put state={got.LoadState()}");
        cs[1].StoreState(SVcpu.StateReady);
        cs[2].StoreState(SVcpu.StateReady);

        var ds = default(SlimvmDirtySet);
        var big = new SVcpu(m, 70);
        m.VCPUs[70] = big;
        bool m1 = ds.Mark(cs[0]), m2 = ds.Mark(cs[2]), m3 = ds.Mark(cs[0]), m4 = ds.Mark(big);
        P($"mark {B(m1)} {B(m2)} {B(m3)} {B(m4)}");
        for (int round = 0; round < 2; round++)
        {
            var ids = new List<int>();
            var v = new Collect(ids);
            ds.ForEach(m, ref v);
            ids.Sort();
            P($"dirty [{string.Join(' ', ids)}]");
        }
        for (int i = 0; i < 3; i++)
        {
            UnregVCPU(i);
        }
    }

    private void Vectors()
    {
        Layout(48, 40);
        var m = new Machine();
        SVcpu c = BareVCPU(m, 0);
        PageTables pt = PageTables.New(new RuntimeAllocator());
        SlimvmEmVec[] vecs =
        [
            new(Vector.Syscall), new(Vector.SyscallInt80),
            new(Vector.PageFault, 0x1234, 0, true),
            new(Vector.PageFault, 0x2345, 2, true),
            new(Vector.PageFault, 0x3456, 0x10, true),
            new(Vector.PageFault, 0x4567, 2, false),
            new(Vector.Debug), new(Vector.Breakpoint), new(Vector.GeneralProtectionFault),
            new(Vector.SegmentNotPresent), new(Vector.BoundRangeExceeded), new(Vector.InvalidTSS),
            new(Vector.StackSegmentFault), new(Vector.InvalidOpcode), new(Vector.DivideByZero),
            new(Vector.Overflow), new(Vector.X87FloatingPointException), new(Vector.SIMDFloatingPointException),
            new(Vector.VirtualizationException), new(Vector.AlignmentCheck),
            new(Vector.NMI, 0x5678, 2, true),
            new(Vector.DeviceNotAvailable), new(Vector.DoubleFault), new(Vector.MachineCheck), new((Vector)0x77),
        ];
        var regs = new PtraceRegs { Rip = 0x401000, Rsp = 0x7fff0000 };
        var @as = new SlimvmAddressSpace(m, pt);
        for (int i = 0; i < vecs.Length; i++)
        {
            Slimvm.HasGuestPCID = i >= 4;
            if (i == 2)
            {
                c.Active = @as;
            }
            c.CpuidFaultingEnable = i % 3 % 2;
            SlimvmEmVec v = vecs[i];
            h.Vecs = [v];
            var opts = new SwitchOpts { Registers = regs, PageTables = pt, FullRestore = i % 2 == 1 };
            P($"vector {X((uint)v.Vector)}");
            Try(() =>
            {
                var info = default(SignalInfo);
                AccessType at = c.SwitchToUser(opts, ref info, out Exception? err);
                P($"-> {at} err={Err(err)} {Info(info)} full={B(c.FullRestore)} faulting={c.CpuidFaultingEnable} pcid={@as.Pcid}");
            });
            c.FullRestore = false;
        }
        Slimvm.DropPCID(@as.Pcid);
        c.Active = null;
        Slimvm.HasGuestPCID = false;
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

    private void Bluepill()
    {
        Layout(48, 40);
        var m = new Machine();
        SVcpu c = BareVCPU(m, 0);
        c.Config.SandboxID = 0x5a;
        ulong kflags = R0.KernelFlagsSet;
        SlimvmEmRun hlt = new(Status: SlimvmConst.SLIMVM_EXIT_HLT);
        static SlimvmEmRun E(Errno e) => new(e);
        static SlimvmEmRun S(long s) => new(Status: s);
        static Dictionary<string, List<Errno>> Er(string k, Errno e) => new() { [k] = [e] };
        (string Name, uint State, SlimvmEmRun[] Runs, Dictionary<string, List<Errno>>? Errs, long[] Now, long Oom, Action? Hook)[] cases =
        [
            ("hlt", SVcpu.StateUser, [hlt], null, [], 0, null),
            ("waiter", SVcpu.StateUser | SVcpu.StateWaiter, [E(Errno.EINTR), S(SlimvmConst.SLIMVM_EXIT_INTR), S(SlimvmConst.SLIMVM_EXIT_INTERNAL_ERROR), hlt], null, [], 0, null),
            ("nmi", SVcpu.StateUser, [E(Errno.EFAULT), hlt], null, [], 0, null),
            ("nmi-fail", SVcpu.StateUser, [E(Errno.EFAULT)], Er("NMI", Errno.EINVAL), [], 0, null),
            ("enomem", SVcpu.StateUser, [E(Errno.ENOMEM), hlt], null, [100], 0, null),
            ("enomem-again", SVcpu.StateUser, [E(Errno.ENOMEM), E(Errno.ENOMEM), hlt], null, [130, 150], 0, null),
            ("enomem-expired", SVcpu.StateUser, [E(Errno.ENOMEM), hlt], null, [300], 9, null),
            ("enomem-repeat", SVcpu.StateUser, [E(Errno.ENOMEM)], null, [310], 5, null),
            ("enomem-madvise", SVcpu.StateUser, [E(Errno.ENOMEM)], Er("madvise", Errno.EINVAL), [], 0, null),
            ("enomem-time", SVcpu.StateUser, [E(Errno.ENOMEM)], Er("gettimeofday", Errno.EFAULT), [], 0, null),
            ("run-failed", SVcpu.StateUser, [E(Errno.EINVAL)], null, [], 0, null),
            ("exception", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_EXCEPTION)], null, [], 0, null),
            ("io", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_IO)], null, [], 0, null),
            ("hypercall", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_HYPERCALL)], null, [], 0, null),
            ("debug", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_DEBUG)], null, [], 0, null),
            ("mmio", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_MMIO)], null, [], 0, null),
            ("shutdown", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_SHUTDOWN)], null, [], 0, null),
            ("fail-entry", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_FAIL_ENTRY)], null, [], 0, null),
            ("msr-write", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_MSR_WRITE)], null, [], 0, null),
            ("irq-window", SVcpu.StateUser, [S(SlimvmConst.SLIMVM_EXIT_IRQ_WINDOW_OPEN)], null, [], 0, null),
            ("unknown", SVcpu.StateUser, [S(0x77)], null, [], 0, null),
            ("bad-state", SVcpu.StateReady, [hlt], null, [], 0, null),
            ("exit-waiter", SVcpu.StateUser, [hlt], null, [], 0, () => c.StoreState(SVcpu.StateUser | SVcpu.StateGuest | SVcpu.StateWaiter)),
            ("exit-bad-state", SVcpu.StateUser, [hlt], null, [], 0, () => c.StoreState(SVcpu.StateReady)),
        ];
        for (int i = 0; i < cases.Length; i++)
        {
            var bc = cases[i];
            h.Runs = [.. bc.Runs];
            h.Errs = bc.Errs;
            h.Now = [.. bc.Now];
            h.RunHook = bc.Hook;
            c.StoreState(bc.State);
            if (bc.Oom != 0)
            {
                c.OOMCount = bc.Oom;
            }
            var frame = default(UContext64);
            frame.MContext.Rax = c.Self;
            (frame.MContext.Rbx, frame.MContext.Rcx, frame.MContext.Rdx, frame.MContext.Rsi, frame.MContext.Rdi) = (0x11, 0x12, 0x13, 0x14, 0x15);
            (frame.MContext.R8, frame.MContext.R9, frame.MContext.R10, frame.MContext.R11) = (0x18, 0x19, 0x1a, 0x1b);
            (frame.MContext.R12, frame.MContext.R13, frame.MContext.R14, frame.MContext.R15) = (0x1c, 0x1d, 0x1e, 0x1f);
            (frame.MContext.Rbp, frame.MContext.Rsp, frame.MContext.Rip, frame.MContext.Eflags) = (0x7ffe0100, 0x7ffe0000, 0x400100 + (ulong)i, 0x246 | kflags);
            P($"bluepill {bc.Name}");
            Try(() => Slimvm.BluepillHandler(ref frame));
            ref PtraceRegs regs = ref c.CPU.Registers();
            ref var mc = ref frame.MContext;
            P($"state={c.LoadState()} exits={c.GuestExits} oom={c.OOMCount}/{c.OOMLastTS} left={h.Runs.Count}");
            P($"ctx rax={h.Sym(mc.Rax)} rbx={X(mc.Rbx)} rcx={X(mc.Rcx)} rsp={X(mc.Rsp)} rbp={X(mc.Rbp)} rip={X(mc.Rip)} r8={X(mc.R8)} r15={X(mc.R15)} eflags={X(mc.Eflags)} fp={h.Sym(mc.Fpstate)}");
            P($"cpu rip={X(regs.Rip)} rsp={X(regs.Rsp)} eflags={X(regs.Eflags)} cs={X(regs.Cs)} ds={X(regs.Ds)} es={X(regs.Es)} ss={X(regs.Ss)}");
        }
        h.Runs = [];
        h.Errs = null;
        h.Now = [];
        h.RunHook = null;

        P("kernel hooks");
        ref PtraceRegs r = ref c.CPU.Registers();
        (r.Rip, r.Rax, r.Eflags) = (0x5000, ulong.MaxValue, 0x3202);
        c.KernelSyscall();
        r.Rax = 3;
        c.KernelSyscall();
        P($"rip={X(r.Rip)}");
        c.KernelException((Vector)Slimvm.Bounce);
        P($"eflags={X(r.Eflags)}");
        c.KernelException(Vector.PageFault);
        P($"eflags={X(r.Eflags)}");
        UnregVCPU(0);
    }

    // ---------------------------------------------------------------- part two

    private FD Device()
    {
        int n = Posix.Open("/dev/null"u8, 0x80000, 0);
        Assert.True(n >= 0);
        return FD.New(n);
    }

    private SlimvmPlatform? New(string sandbox, long cores)
    {
        h.Tables.Clear();
        if (Slimvm.New(new Options { DeviceFile = Device(), SandboxID = sandbox, ApplicationCores = cores }, out SlimvmPlatform? k) is { } err)
        {
            P($"new err={Err(err)}");
            return null;
        }
        _keep.Add(k!);
        Machine m = k!.Machine;
        h.Tables.Add(("kernel", m.Kernel.PageTables!));
        P($"machine sandbox={X((ulong)m.SandboxID)} vcpus={m.MaxVCPUs} cores={m.ApplicationCores} regions={m.MemoryRegions.Count}");
        foreach (SlimvmMemoryRegion r in m.MemoryRegions)
        {
            P($"region gpa={X(r.GuestPhysAddr)} size={X(r.MemorySize)} uaddr={X(r.UserspaceAddr)}");
        }
        return k;
    }

    private SVcpu Get(SlimvmPlatform k, ulong tid)
    {
        h.TidValue = tid;
        SVcpu c = k.Machine.Get();
        if (!h.Name(c.Self, out _))
        {
            h.Reg($"cpu{c.Id}", c.Self, 1);
            h.Reg($"state{c.Id}", c.StateAddress, 4);
        }
        P($"get tid={tid} -> c{c.Id} state={c.LoadState()} tid={c.Tid} fs={X(c.CPU.Registers().Fs_base)} gs={X(c.CPU.Registers().Gs_base)} host={c.Config.Vcpu} vmcall={B(VMCALL(c))}");
        return c;
    }

    private static bool VMCALL(SVcpu c) => c.CPU.EnableVMCALLValue != 0;

    private void Engines()
    {
        Layout(48, 48);
        R0.PhysicalAddressBits = 0;
        h.Feats = Features();
        h.Procs = 1;
        Slimvm.PhysicalRegions = [];
        Slimvm.OnKernelInit = m => KernelRanges(m.Kernel);

        h.Errs = new() { ["SET_TSS_ADDR"] = [Errno.EINVAL] };
        P("engine tss-error");
        New("", 1);
        h.Errs = null;
        P($"ring0 vbits={R0.VirtualAddressBits} pbits={R0.PhysicalAddressBits} max={X(R0.MaximumUserAddress)} kstart={X(R0.KernelStartAddress)} vendor={Ring0Pkg.CPUVendor} pcid={B(Slimvm.HasGuestPCID)}");
        PrintPhys();

        P("engine main");
        SlimvmPlatform k = New("0123abcdef99", 1)!;
        Machine m = k.Machine;
        P($"platform unit={X(k.MapUnit())} min={X(k.MinUserAddress().Value)} max={X(k.MaxUserAddress().Value)} conc={k.ConcurrencyCount()} asio={B(k.SupportsAddressSpaceIO())} coop={B(k.CooperativelySchedulesAddressSpace())} preempt={B(k.DetectsCPUPreemption())} cpunums={B(k.HasCPUNumbers())}");
        k.HealthCheck();
        foreach (ulong a in (ulong[])[0x1000, 0x8000000000, 0x7ffffffff000, 0x7fffffffe000])
        {
            Lookup("kernel", m.Kernel.PageTables!, a);
            Lookup("upper", m.UpperSharedPageTables, R0.KernelStartAddress | a);
        }
        foreach (string name in (string[])["entries", "idt"])
        {
            foreach ((string n, ulong b, ulong _) in h.Ranges.ToList())
            {
                if (n == name)
                {
                    Lookup("kernel", m.Kernel.PageTables!, b);
                    Lookup("kernel", m.Kernel.PageTables!, R0.KernelStartAddress | b);
                }
            }
        }
        P("cpunums");
        Try(() => k.NumCPUs());
        P("preempt-all");
        Try(() => k.PreemptAllCPUs());
        P("preempt");
        Try(() => k.PreemptCPU(0));

        SVcpu c0 = Get(k, 21);
        m.Put(c0);
        P($"put c{c0.Id} state={c0.LoadState()}");
        c0 = Get(k, 21);
        m.Put(c0);
        SVcpu c1 = Get(k, 22);
        SVcpu c2 = Get(k, 23);
        m.Put(c1);
        m.Put(c2);

        nint file = Aligned("file", 0x10000);
        Assert.Null(k.NewAddressSpace(default, out IAddressSpace? @as));
        var kas = (SlimvmAddressSpace)@as!;
        h.Tables.Add(("as", kas.PageTables));
        P($"mapfile err={Err(@as!.MapFile(new Addr(0x400000), new KvmEmFile(file), new FileRange(0, 0x4000), AccessType.ReadWrite, false))}");
        Lookup("as", kas.PageTables, 0x400000);
        Lookup("as", kas.PageTables, 0x403000);
        Lookup("as", kas.PageTables, 0x404000);
        P($"mapfile again err={Err(@as.MapFile(new Addr(0x401000), new KvmEmFile(file), new FileRange(0x8000, 0xa000), AccessType.ReadOnly, true))}");
        Lookup("as", kas.PageTables, 0x401000);
        Lookup("as", kas.PageTables, 0x402000);
        @as.Unmap(new Addr(0x402000), 0x1000);
        P("unmapped");
        Lookup("as", kas.PageTables, 0x402000);
        Lookup("as", kas.PageTables, 0x403000);

        PlatformContext pc = k.NewContext(null!);
        var mm = new KvmEmMM(@as);
        Amd64Context ac = Amd64Context.New(ArchKind.AMD64);
        ref PtraceRegs regs = ref ac.StateData().Regs;
        (regs.Rip, regs.Rsp, regs.Rax) = (0x401000, 0x7fff0000, 39);
        void Sw(string name, params SlimvmEmVec[] vecs)
        {
            h.Vecs = [.. vecs];
            P($"switch {name}");
            Try(() =>
            {
                Exception? err = pc.Switch(null!, mm, ac, -1, out SignalInfo? info, out AccessType at);
                string s = info is { } i ? Info(i) : "nil";
                P($"-> {at} err={Err(err)} {s} pcid={kas.Pcid} left={h.Vecs.Count}");
            });
        }
        h.TidValue = 21;
        Sw("syscall", new SlimvmEmVec(Vector.Syscall));
        Sw("again", new SlimvmEmVec(Vector.Syscall));
        Sw("fault", new SlimvmEmVec(Vector.PageFault, 0x404000, 2, true));
        Sw("breakpoint", new SlimvmEmVec(Vector.Breakpoint));
        Sw("after-breakpoint", new SlimvmEmVec(Vector.Syscall));
        Sw("gpf", new SlimvmEmVec(Vector.GeneralProtectionFault));
        mm.Ins = [0x0f, 0x0b];
        Sw("gpf-ud", new SlimvmEmVec(Vector.GeneralProtectionFault));
        pc.Interrupt();
        Sw("interrupted");
        h.TidValue = 22;
        Sw("other-thread", new SlimvmEmVec(Vector.Syscall));
        ((SlimvmContext)pc).NotifyInterrupt();
        pc.Preempt();
        Sw("preempted", new SlimvmEmVec(Vector.Syscall));
        pc.Release();

        c1.Active = kas;
        bool t1 = kas.Touch(c1), t2 = kas.Touch(c1);
        P($"touch {B(t1)} {B(t2)}");
        c1.StoreState(SVcpu.StateUser | SVcpu.StateGuest);
        c1.Tid = 22;
        h.WaitHook = () =>
        {
            c1.StoreState(SVcpu.StateReady);
            c1.AddUserExit();
        };
        P("invalidate");
        kas.Invalidate();
        h.WaitHook = null;
        c1.Active = null;
        P($"state={c1.LoadState()}");

        ushort pcid = kas.Pcid;
        @as.Release();
        P($"released pcid={pcid} cached={B(Slimvm.PcidCache[^1] == pcid)} len={Slimvm.PcidCache.Count}");
        Lookup("as", kas.PageTables, 0x400000);

        m.VCPUs[21].StoreState(SVcpu.StateUser);
        m.VCPUs[22].StoreState(SVcpu.StateUser);
        SVcpu got = Get(k, 24);
        m.Put(got);
        m.VCPUs[21].StoreState(SVcpu.StateReady);
        m.VCPUs[22].StoreState(SVcpu.StateReady);

        P("destroy");
        m.Destroy();
        foreach (ulong tid in (ulong[])[21, 22, 24])
        {
            SVcpu c = m.VCPUs[tid];
            P($"destroyed tid={tid} c{c.Id} vmcall={B(VMCALL(c))} state={c.LoadState()}");
        }
        for (int i = 0; i < 3; i++)
        {
            UnregVCPU(i);
        }

        P("engine second");
        h.Procs = 2;
        SlimvmPlatform k2 = New("zz", 4)!;
        h.Errs = new() { ["CREATE_VCPU"] = [Errno.EINVAL] };
        h.TidValue = 31;
        Try(() => k2.Machine.Get());
        h.Errs = null;
        bool ok = k2.Machine.AllocatedVCPUIDs.TryFirstZero(0, out uint id);
        P($"first free id={id} err={(ok ? "nil" : "bitmap is full")}");
    }
}

// Shares the amd64 page table and ring0 globals with the ring0 tests.
[Collection(Ring0Collection.Name)]
public sealed class SlimvmGoldenTests
{
    [Fact]
    public void MatchesGo()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 || !OperatingSystem.IsLinux())
        {
            return;
        }
        string want = File.ReadAllText(Golden.PathOf("slimvm", "slimvm.txt"));
        var h = new SlimvmEmHost();
        string got;
        using (new SlimvmGlobals())
        {
            Slimvm.ResetForTest(h);
            new SlimvmEmScenarios(h).Run();
            got = h.Out.ToString();
        }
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

/// <summary>Saves and restores the ring0, page table, and slimvm globals a scenario changes.</summary>
internal sealed class SlimvmGlobals : IDisposable
{
    private readonly (ulong, ulong, ulong, ulong, ulong) _layout = (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress);
    private readonly Func<ulong, ulong> _xgetbv = R0.XGetBv;
    private readonly bool _la57 = Pagetables.La57Enabled;
    private readonly ulong _vendor = Ring0Pkg.CPUVendor;
    private readonly nint _dummy = Slimvm.DummyBytes;
    private readonly int _nrDummy = Slimvm.NrDummyBytes;

    public SlimvmGlobals()
    {
        R0.XGetBv = _ => 0x2e7;
        Ring0Pkg.CPUVendor = 0;
    }

    public void Dispose()
    {
        Slimvm.ResetForTest(Slimvm.DefaultHost());
        (R0.VirtualAddressBits, R0.PhysicalAddressBits, R0.UserspaceSize, R0.MaximumUserAddress, R0.KernelStartAddress) = _layout;
        R0.XGetBv = _xgetbv;
        Pagetables.La57Enabled = _la57;
        Pagetables.ResetLayout();
        Ring0Pkg.CPUVendor = _vendor;
        Slimvm.DummyBytes = _dummy;
        Slimvm.NrDummyBytes = _nrDummy;
    }
}

// The engine hot paths allocate nothing over the scripted host.
[Collection(Ring0Collection.Name)]
public sealed class SlimvmAllocTests
{
    [Fact]
    public void GetPutAndMapUnmapDoNotAllocate()
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64 || !OperatingSystem.IsLinux())
        {
            return;
        }
        using (new SlimvmGlobals())
        {
            var b = new SlimvmEmBench();
            b.GetPut();
            b.MapUnmap();
            Assert.Equal(0L, Alloc.Min(b.GetPut));
            Assert.Equal(0L, Alloc.Min(b.MapUnmap));
            b.K.Machine.Destroy();
        }
    }
}

// Sets up a machine on the host's /dev/slimvm: global state, page tables, a
// vCPU, and an address space. Guest entry is not ported, so nothing runs in
// the guest. Skips without /dev/slimvm.
[Collection(Ring0Collection.Name)]
public sealed class SlimvmRealHostTests
{
    [Fact]
    public void BootsMachineOnDevSlimvm()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && File.Exists("/dev/slimvm"), "needs /dev/slimvm on linux/amd64");
        using (new SlimvmGlobals())
        {
            Slimvm.ResetForTest(Slimvm.DefaultHost());
            Slimvm.DummyBytes = 0;
            R0.PhysicalAddressBits = 0;
            Gvx.Cpuid.Amd64.Cpuid.Initialize();
            int fd = Posix.Open("/dev/slimvm"u8, 2 | 0x80000, 0);
            Assert.SkipUnless(fd >= 0, "cannot open /dev/slimvm");
            Assert.Null(Slimvm.New(new Options { DeviceFile = FD.New(fd), ApplicationCores = 1, SandboxID = "0123abcd" }, out SlimvmPlatform? k));
            Assert.True(k!.ConcurrencyCount() > 0);
            SVcpu c = k.Machine.Get();
            k.Machine.Put(c);
            Assert.Null(k.NewAddressSpace(default, out IAddressSpace? @as));
            byte[] buf = GC.AllocateArray<byte>(0x3000, pinned: true);
            nint a = (nint)(((ulong)Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0) + 0xfff) & ~0xfffUL);
            Assert.Null(@as!.MapFile(new Addr(0x400000), new KvmEmFile(a), new FileRange(0, 0x1000), AccessType.ReadWrite, false));
            @as.Unmap(new Addr(0x400000), 0x1000);
            @as.Release();
            k.Machine.Destroy();
        }
    }
}
