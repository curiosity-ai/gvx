// The scripted host of the slimvm golden replay: the C# twin of
// oracle/slimvmshadow/host.go. It prints one line per host call, in the same
// format, and answers from the scenario's script. Addresses print through
// Sym: registered allocations as name+offset, kernel addresses as
// K|name+offset, guest physical addresses of registered allocations as
// P:name+offset, and the rest in hex.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Ring0.Amd64;
using Gvx.Sentry.Platform.Kvm;
using Gvx.Sentry.Platform.Slimvm;
using L = Gvx.Abi.Linux;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using R0 = Gvx.Ring0.Amd64.Ring0;

// The benchmark project links this file without SlimvmGoldenTests, which sets
// the scenario fields, so the compiler there sees them as never assigned.
#pragma warning disable CS0649

namespace Gvx.Tests;

/// <summary>The panic value of exit_group.</summary>
internal sealed class SlimvmEmExit(int code) : Exception($"exit {code}")
{
    public int Code { get; } = code;
}

internal readonly record struct SlimvmEmRun(Errno Errno = default, long Status = 0);

internal readonly record struct SlimvmEmVec(Vector Vector, ulong Cr2 = 0, ulong Code = 0, bool User = false);

internal sealed class SlimvmEmHost : ISlimvmHost
{
    public readonly StringBuilder Out = new();
    public bool Silent { get; set; }
    public int Pid = 4242;
    public ulong TidValue;
    public int Procs;
    public FeatureSet Feats;
    public List<ulong> Mmaps = [];
    public Dictionary<string, List<Errno>>? Errs;
    public List<SlimvmEmVec> Vecs = [];
    private ulong _cr2;
    private ulong _code;
    private bool _user;
    public List<SlimvmEmRun> Runs = [];
    public List<long> Now = [];
    public Action? WaitHook;
    public Action? KillHook;
    public Action? RunHook;
    public List<Errno> WaitErrs = [];
    public List<Errno> TgkillErrs = [];
    public ulong NextID = 300;

    public readonly List<(string Name, ulong Base, ulong Size)> Ranges = [];
    public readonly List<(string Name, PageTablesT Pt)> Tables = [];

    public static string X(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    public static string B(bool v) => v ? "true" : "false";

    public void P(string s) => Out.Append(s).Append('\n');

    private void Pf(string s)
    {
        if (Silent)
        {
            return;
        }
        Out.Append("  ").Append(s).Append('\n');
    }

    public void Reg(string name, ulong @base, ulong size) => Ranges.Add((name, @base, size));

    public void Unreg(string name)
    {
        int i = Ranges.FindIndex(r => r.Name == name);
        if (i >= 0)
        {
            Ranges.RemoveAt(i);
        }
    }

    public bool Name(ulong v, out string s)
    {
        foreach ((string name, ulong b, ulong size) in Ranges)
        {
            if (v >= b && v - b < size)
            {
                s = v == b ? name : $"{name}+{X(v - b)}";
                return true;
            }
        }
        s = "";
        return false;
    }

    public string Sym(ulong v)
    {
        if (Name(v, out string s))
        {
            return s;
        }
        ulong k = R0.KernelStartAddress;
        if (k != 0 && v >= k && Name(v - k, out s))
        {
            return "K|" + s;
        }
        return X(v);
    }

    public string Phys(ulong p)
    {
        foreach (SlimvmPhysicalRegion pr in Slimvm.PhysicalRegions)
        {
            if (p >= pr.Physical && p - pr.Physical < pr.Length)
            {
                if (Name(pr.Virtual + (p - pr.Physical), out string s))
                {
                    return "P:" + s;
                }
                break;
            }
        }
        foreach ((string name, PageTablesT pt) in Tables)
        {
            if (pt.CR3(false, 0) == p)
            {
                return "P:root(" + name + ")";
            }
        }
        return X(p);
    }

    private Errno Err(string name)
    {
        if (Errs is not null && Errs.TryGetValue(name, out List<Errno>? q) && q.Count > 0)
        {
            Errno e = q[0];
            q.RemoveAt(0);
            return e;
        }
        return Errno.NOERRNO;
    }

    private static T Pop<T>(List<T> q, T dflt)
    {
        if (q.Count == 0)
        {
            return dflt;
        }
        T v = q[0];
        q.RemoveAt(0);
        return v;
    }

    private ulong FsBase() => 0x7f0000000000 + (TidValue << 12);

    public int Getpid() => Pid;

    public ulong Tid() => TidValue;

    public int Gomaxprocs() => Procs;

    public FeatureSet HostFeatureSet() => Feats;

    public ulong AddrOfStart() => 0xffff800000123000;

    public ulong ReadCR2()
    {
        Pf($"readCR2 -> {X(_cr2)}");
        return _cr2;
    }

    public (ulong Code, bool User) ErrorCode(Gvx.Sentry.Platform.Slimvm.Vcpu c) => (_code, _user);

    public bool SetCPUIDFaulting(bool on)
    {
        Pf($"cpuid faulting {B(on)}");
        return true;
    }

    public void HaltAndWriteFSBase(ref PtraceRegs regs) => Pf($"halt rip={X(regs.Rip)} rax={X(regs.Rax)}");

    public Exception? ReplaceSignalHandler(int sig)
    {
        Pf($"replace signal handler {sig}");
        return null;
    }

    public void Bluepill(Gvx.Sentry.Platform.Slimvm.Vcpu c) => Pf($"bluepill c{c.Id}");

    public Vector SwitchToUser(Gvx.Sentry.Platform.Slimvm.Vcpu c, in SwitchOpts o)
    {
        SlimvmEmVec v = Vecs[0];
        Vecs.RemoveAt(0);
        (_cr2, _code, _user) = (v.Cr2, v.Code, v.User);
        Pf($"switch c{c.Id} upcid={o.UserPCID} kpcid={o.KernelPCID} flush={B(o.Flush)} full={B(o.FullRestore)} -> {X((uint)v.Vector)}");
        return v.Vector;
    }

    public Errno Tgkill(int pid, int tid, int sig)
    {
        Errno e = Pop(TgkillErrs, Errno.NOERRNO);
        Pf($"tgkill {pid} {tid} {sig} -> {(int)e}");
        KillHook?.Invoke();
        return e;
    }

    public ulong Mmap(ulong addr, ulong length, int prot, int flags, int fd, ulong offset, out Errno errno)
    {
        if (Mmaps.Count == 0)
        {
            throw new InvalidOperationException("emHost: no scripted mmap answer");
        }
        ulong r = Pop(Mmaps, 0UL);
        if (r < 4096)
        {
            Pf($"mmap {X(addr)} {X(length)} {prot} {X((ulong)flags)} {fd} {offset} -> {r}");
            errno = (Errno)(int)r;
            return 0;
        }
        Pf($"mmap {X(addr)} {X(length)} {prot} {X((ulong)flags)} {fd} {offset} -> {X(r)}");
        errno = Errno.NOERRNO;
        return r;
    }

    public Errno FutexWake(ulong addr)
    {
        Pf($"futex wake {Sym(addr)}");
        return Errno.NOERRNO;
    }

    public Errno FutexWait(ulong addr, uint val, long timeoutSec)
    {
        Errno e = Pop(WaitErrs, Errno.NOERRNO);
        Pf($"futex wait {Sym(addr)} {val} {timeoutSec} -> {(int)e}");
        WaitHook?.Invoke();
        return e;
    }

    public ulong ArchPrctlGet(int code, out Errno errno)
    {
        ulong v = FsBase();
        string name = "fs";
        if (code == L.ARCH_GET_GS)
        {
            v += 0x800;
            name = "gs";
        }
        Pf($"arch_prctl get_{name} -> {X(v)}");
        errno = Errno.NOERRNO;
        return v;
    }

    public Errno Madvise(ulong addr, ulong length, int advice)
    {
        Errno e = Err("madvise");
        Pf($"madvise {Sym(addr)} {X(length)} {advice} -> {(int)e}");
        return e;
    }

    public long Gettimeofday(out Errno errno)
    {
        errno = Err("gettimeofday");
        long now = Pop(Now, 0L);
        Pf($"gettimeofday -> {now} {(int)errno}");
        return now;
    }

    public void WriteStderr(ReadOnlySpan<byte> b) => Pf($"write 2 {Gvx.GoText.Quote(b)}");

    public void ExitGroup(int code)
    {
        Pf($"exit_group {code}");
        throw new SlimvmEmExit(code);
    }

    private string Seg(in Gvx.Sentry.Platform.Kvm.Segment s) =>
        $"{Sym(s.Base)}/{X(s.Limit)}/{X(s.Selector)}/{s.Typ}/{s.Present}/{s.DPL}/{s.DB}/{s.S}/{s.L}/{s.G}/{s.AVL}/{s.Unusable}";

    private static string CPUName(SlimvmEmHost h, ulong rax, ulong cfg) =>
        Slimvm.VcpusBySelf.TryGetValue(rax, out Gvx.Sentry.Platform.Slimvm.Vcpu? v) && v.ConfigAddress == cfg ? "self" : h.Sym(rax);

    public ulong Ioctl(int fd, ulong request, ulong arg, out Errno errno)
    {
        switch (request)
        {
            case SlimvmConst.SLIMVM_SET_TSS_ADDR:
                errno = Err("SET_TSS_ADDR");
                Pf($"ioctl fd SET_TSS_ADDR {X(arg)} -> {(int)errno}");
                return 0;
            case SlimvmConst.SLIMVM_CREATE_VCPU:
            {
                SlimvmConfig cfg = Marshal.PtrToStructure<SlimvmConfig>((nint)arg);
                UserRegs u = cfg.UserRegs;
                SystemRegs s = cfg.SysRegs;
                errno = Err("CREATE_VCPU");
                ulong r = 0;
                if (errno == Errno.NOERRNO)
                {
                    r = NextID++;
                }
                Pf($"ioctl fd CREATE_VCPU sandbox={X((ulong)cfg.SandboxID)} vcpu={cfg.Vcpu} -> {r} {(int)errno}");
                ulong other = u.RBX | u.RCX | u.RDX | u.RSI | u.RDI | u.RBP | u.R8 | u.R9 | u.R10 | u.R11 | u.R12 | u.R13 | u.R14 | u.R15;
                Pf($"  regs rax={CPUName(this, u.RAX, arg)} rsp={Sym(u.RSP)} rip={X(u.RIP)} rflags={X(u.RFLAGS)} other={X(other)}");
                Pf($"  sregs cs={Seg(s.CS)} ds={Seg(s.DS)} es={Seg(s.ES)} fs={Seg(s.FS)} gs={Seg(s.GS)} ss={Seg(s.SS)}");
                Pf($"  sregs tr={Seg(s.TR)} ldt={Seg(s.LDT)} gdt={Sym(s.GDT.Base)}/{X(s.GDT.Limit)} idt={Sym(s.IDT.Base)}/{X(s.IDT.Limit)}");
                var bitmap = new string[4];
                for (int i = 0; i < 4; i++)
                {
                    bitmap[i] = X((ulong)Marshal.ReadInt64((nint)arg, 144 + 280 + (8 * i)));
                }
                Pf($"  sregs cr0={X(s.CR0)} cr2={X(s.CR2)} cr3={Phys(s.CR3)} cr4={X(s.CR4)} cr8={X(s.CR8)} efer={X(s.EFER)} apic={X(s.ApicBase)} bitmap=[{string.Join(' ', bitmap)}]");
                Pf($"  status={cfg.Status} pf={X(cfg.PagefaultPhysical)} regions={cfg.MemoryRegionNum}");
                for (ulong i = 0; i < cfg.MemoryRegionNum; i++)
                {
                    SlimvmMemoryRegion mr = Marshal.PtrToStructure<SlimvmMemoryRegion>((nint)(cfg.MemoryRegionAddr + (24 * i)));
                    Pf($"  region gpa={X(mr.GuestPhysAddr)} size={X(mr.MemorySize)} uaddr={X(mr.UserspaceAddr)}");
                }
                return r;
            }
            case SlimvmConst.SLIMVM_RUN:
            {
                SlimvmEmRun s = Runs[0];
                Runs.RemoveAt(0);
                Marshal.WriteInt64((nint)arg, SlimvmConfig.StatusOffset, s.Status);
                RunHook?.Invoke();
                ulong vcpu = (ulong)Marshal.ReadInt64((nint)arg, SlimvmConfig.VcpuOffset);
                long sandbox = Marshal.ReadInt64((nint)arg, 456);
                Pf($"ioctl fd RUN vcpu={vcpu} sandbox={X((ulong)sandbox)} -> {(int)s.Errno} status={X((ulong)s.Status)}");
                errno = s.Errno;
                return 0;
            }
            case SlimvmConst.SLIMVM_NMI:
                errno = Err("NMI");
                Pf($"ioctl fd NMI vcpu={(ulong)Marshal.ReadInt64((nint)arg)} -> {(int)errno}");
                return 0;
        }
        throw new InvalidOperationException($"emHost: unexpected ioctl {X(request)}");
    }
}

/// <summary>
/// A booted machine and an address space over the silent scripted host: the
/// C# twin of oracle/testdata/slimvmbench/export.go, for the benchmarks and
/// the allocation tests.
/// </summary>
internal sealed class SlimvmEmBench
{
    public readonly SlimvmEmHost Host = new() { Silent = true };
    public readonly SlimvmPlatform K;
    public readonly Gvx.Sentry.Platform.IAddressSpace As;
    private readonly KvmEmFile _file;
    private readonly byte[] _buf = GC.AllocateArray<byte>(0x11000, pinned: true);

    public SlimvmEmBench()
    {
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        Slimvm.ResetForTest(Host);
        Gvx.Ring0.Pagetables.Amd64.Pagetables.DisableLA57();
        R0.VirtualAddressBits = 48;
        R0.PhysicalAddressBits = 0;
        R0.XGetBv = _ => 0x2e7;
        var s = new Static();
        s.Set(new In(0), new Out(0xd, 0x756e6547, 0x6c65746e, 0x49656e69));
        s.Set(new In(1), new Out(0x906ea, 0x800, (1 << 0) | (1 << 9) | (1 << 17) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 26), 0x178bfbff));
        s.Set(new In(7), new Out(0, (1 << 0) | (1 << 7) | (1 << 20), 1 << 2, 0));
        s.Set(new In(0x80000000), new Out(0x80000008, 0, 0, 0));
        s.Set(new In(0x80000001), new Out(0, 0, 1, (1 << 11) | (1 << 20) | (1 << 29)));
        s.Set(new In(0x80000008), new Out(0x3030, 0, 0, 0));
        Host.Feats = new FeatureSet(s);
        Host.Procs = 1;
        int n = Gvx.Interop.Posix.Open("/dev/null"u8, 0x80000, 0);
        if (Slimvm.New(new Gvx.Sentry.Platform.Options { DeviceFile = Gvx.Fd.FD.New(n), ApplicationCores = 1 }, out SlimvmPlatform? k) is { } err)
        {
            throw err;
        }
        K = k!;
        if (K.NewAddressSpace(default, out Gvx.Sentry.Platform.IAddressSpace? @as) is { } aerr)
        {
            throw aerr;
        }
        As = @as!;
        nint a = (nint)(((ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_buf, 0) + 0xfff) & ~0xfffUL);
        _file = new KvmEmFile(a);
        Host.TidValue = 7;
    }

    /// <summary>Acquires and releases the vCPU of the calling thread.</summary>
    public void GetPut()
    {
        Gvx.Sentry.Platform.Slimvm.Vcpu c = K.Machine.Get();
        K.Machine.Put(c);
    }

    /// <summary>Maps 64 KiB of the file and unmaps it again.</summary>
    public void MapUnmap()
    {
        if (As.MapFile(new Gvx.Addr(0x400000), _file, new Gvx.Sentry.Memmap.FileRange(0, 0x10000), Gvx.AccessType.ReadWrite, false) is { } err)
        {
            throw err;
        }
        As.Unmap(new Gvx.Addr(0x400000), 0x10000);
    }
}
