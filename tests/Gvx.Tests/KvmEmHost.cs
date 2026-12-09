// The scripted host of the kvm golden replay: the C# twin of
// oracle/kvmshadow/host.go. It prints one line per host call, in the same
// format, and answers from the scenario's script. Addresses print through
// Sym: registered allocations as name+offset, kernel addresses as
// K|name+offset, guest physical addresses of registered allocations as
// P:name+offset, and the rest in hex.

// The benchmark project links this file without KvmGoldenTests, which sets
// the scenario fields, so the compiler there sees them as never assigned.
#pragma warning disable CS0649

using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Ring0.Amd64;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Kvm;
using L = Gvx.Abi.Linux;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Tests;

/// <summary>The panic value of exit_group.</summary>
internal sealed class KvmEmExit(int code) : Exception($"exit {code}")
{
    public int Code { get; } = code;
}

internal sealed class KvmEmRun
{
    public Errno Errno;
    public uint Exit;
    public ulong[] Data = new ulong[4];
    public byte Ready;
    public byte IfFlag;
    public ulong Sig;
    public Errno SigErr;
}

internal readonly record struct KvmEmVec(Vector Vector, ulong Cr2 = 0, ulong Code = 0, bool User = false, ulong Dr6 = 0);

internal sealed class KvmEmHost : IKvmHost
{
    public readonly StringBuilder Out = new();
    public bool Quiet;
    public bool Silent { get; set; }
    public SortedDictionary<string, int> Calls = new(StringComparer.Ordinal);
    public int Pid = 4242;
    public ulong TidValue;
    public ushort Cs = 3;
    public List<ulong> Tscs = [];
    public ulong Tsc;
    public ulong TscStep { get; set; }
    public int Procs;
    public FeatureSet Feats;
    public string Maps = "";
    public string FdMaps = "";
    private int _mapsPos;
    public List<ulong> Mmaps = [];
    public Dictionary<string, List<Errno>>? Errs;
    public Dictionary<ulong, ulong> Ext = [];
    public CpuidEntry[] Cpuid = [];
    public ulong RunSize = 0x3000;
    public ulong TscKhz;
    public List<KvmEmVec> Vecs = [];
    private ulong _cr2;
    private ulong _code;
    private bool _user;
    private ulong _dr6;
    public List<KvmEmRun> Runs = [];
    private KvmEmRun? _lastRun;
    public UserRegs Regs;
    public byte Shadow;
    public Action? WaitHook;
    public List<Errno> TgkillErrs = [];
    public int VmFd = 100;
    public readonly Dictionary<int, nint> RunMem = [];
    private readonly List<byte[]> _keep = [];

    public readonly List<(string Name, ulong Base, ulong Size)> Ranges = [];
    public readonly Dictionary<int, string> Fds = [];
    public readonly List<(string Name, PageTablesT Pt)> Tables = [];
    public bool SlotDefer;

    public static string X(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    public static string B(bool v) => v ? "true" : "false";

    public void P(string s) => Out.Append(s).Append('\n');

    private void Pf(string s)
    {
        if (Silent)
        {
            return;
        }
        if (Quiet)
        {
            string[] f = s.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string key = string.Join(' ', f.Take(3));
            Calls[key] = Calls.GetValueOrDefault(key) + 1;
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

    private bool Name(ulong v, out string s)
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
        foreach (PhysicalRegion pr in Kvm.PhysicalRegions)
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

    public string Fd(int fd) => Fds.TryGetValue(fd, out string? s) ? s : $"fd{fd}";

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

    private ulong FsBase() => 0x7f0000000000 + (TidValue << 12);

    private static string Sha(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b)[..8]);

    private static readonly Dictionary<ulong, string> ReqNames = new()
    {
        [KvmConst.KVM_CREATE_VM] = "CREATE_VM", [KvmConst.KVM_GET_VCPU_MMAP_SIZE] = "GET_VCPU_MMAP_SIZE",
        [KvmConst.KVM_CREATE_VCPU] = "CREATE_VCPU", [KvmConst.KVM_SET_TSS_ADDR] = "SET_TSS_ADDR", [KvmConst.KVM_RUN] = "RUN",
        [KvmConst.KVM_NMI] = "NMI", [KvmConst.KVM_CHECK_EXTENSION] = "CHECK_EXTENSION", [KvmConst.KVM_GET_TSC_KHZ] = "GET_TSC_KHZ",
        [KvmConst.KVM_SET_TSC_KHZ] = "SET_TSC_KHZ", [KvmConst.KVM_INTERRUPT] = "INTERRUPT", [KvmConst.KVM_SET_MSRS] = "SET_MSRS",
        [KvmConst.KVM_SET_USER_MEMORY_REGION] = "SET_USER_MEMORY_REGION", [KvmConst.KVM_IOEVENTFD] = "IOEVENTFD",
        [KvmConst.KVM_SET_REGS] = "SET_REGS", [KvmConst.KVM_SET_SREGS] = "SET_SREGS", [KvmConst.KVM_GET_REGS] = "GET_REGS",
        [KvmConst.KVM_GET_SREGS] = "GET_SREGS", [KvmConst.KVM_GET_SUPPORTED_CPUID] = "GET_SUPPORTED_CPUID",
        [KvmConst.KVM_SET_CPUID2] = "SET_CPUID2", [KvmConst.KVM_SET_SIGNAL_MASK] = "SET_SIGNAL_MASK",
        [KvmConst.KVM_GET_VCPU_EVENTS] = "GET_VCPU_EVENTS", [KvmConst.KVM_SET_VCPU_EVENTS] = "SET_VCPU_EVENTS",
        [KvmConst.KVM_SET_DEVICE_ATTR] = "SET_DEVICE_ATTR",
    };

    public string Seg(in Gvx.Sentry.Platform.Kvm.Segment s) =>
        $"{Sym(s.Base)}/{X(s.Limit)}/{X(s.Selector)}/{s.Typ}/{s.Present}/{s.DPL}/{s.DB}/{s.S}/{s.L}/{s.G}/{s.AVL}/{s.Unusable}";

    private string Slot(ulong gpa, ulong size, ulong uaddr)
    {
        if (SlotDefer)
        {
            foreach ((string name, ulong b, _) in Ranges)
            {
                if (name == "file" && b >= uaddr && b - uaddr < size)
                {
                    return "blk:file";
                }
            }
        }
        return $"gpa={X(gpa)} size={X(size)} uaddr={X(uaddr)}";
    }

    private string RegVal(int fd, ulong v)
    {
        if (v != 0 && Kvm.VcpusBySelf.TryGetValue(v, out Vcpu? c) && c.Fd == fd)
        {
            return "cpu" + c.Id.ToString(CultureInfo.InvariantCulture);
        }
        return Sym(v);
    }

    public ulong Ioctl(int fd, ulong request, ulong arg, out Errno errno)
    {
        string name = ReqNames[request];
        string f = Fd(fd);
        Errno e = Err(name);
        ulong r = 0;
        string detail = "";
        switch (request)
        {
            case KvmConst.KVM_CREATE_VM:
                if (e == Errno.NOERRNO)
                {
                    r = (ulong)VmFd;
                    Fds[VmFd] = "vm";
                }
                break;
            case KvmConst.KVM_GET_VCPU_MMAP_SIZE:
                r = RunSize;
                break;
            case KvmConst.KVM_CHECK_EXTENSION:
                detail = " " + X(arg);
                if (Ext.TryGetValue(arg, out ulong v) && e == Errno.NOERRNO)
                {
                    r = v;
                }
                else if (e == Errno.NOERRNO)
                {
                    e = Errno.EINVAL;
                }
                break;
            case KvmConst.KVM_CREATE_VCPU:
                detail = $" {arg}";
                if (e == Errno.NOERRNO)
                {
                    r = 200 + arg;
                    Fds[(int)r] = $"vcpu{arg}";
                }
                break;
            case KvmConst.KVM_SET_TSS_ADDR:
            case KvmConst.KVM_SET_TSC_KHZ:
                detail = " " + X(arg);
                break;
            case KvmConst.KVM_GET_TSC_KHZ:
                if (e == Errno.NOERRNO)
                {
                    r = TscKhz;
                }
                break;
            case KvmConst.KVM_NMI:
                break;
            case KvmConst.KVM_RUN:
            {
                var run = new RunData(RunMem[fd]);
                KvmEmRun s = Runs[0];
                Runs.RemoveAt(0);
                _lastRun = s;
                detail = $" req={run.RequestInterruptWindow}";
                e = s.Errno;
                run.ExitReason = s.Exit;
                run.ReadyForInterruptInjection = s.Ready;
                run.IfFlag = s.IfFlag;
                for (int i = 0; i < 4; i++)
                {
                    run.SetData(i, s.Data[i]);
                }
                Pf($"ioctl {f} {name}{detail} -> {(int)e} exit={X(s.Exit)}");
                errno = e;
                return 0;
            }
            default:
                throw new InvalidOperationException($"emHost: unexpected ioctl {X(request)}");
        }
        Pf($"ioctl {f} {name}{detail} -> {X(r)} {(int)e}");
        errno = e;
        return e != Errno.NOERRNO ? 0 : r;
    }

    public Errno IoctlBuf(int fd, ulong request, Span<byte> buf)
    {
        string name = ReqNames[request];
        string f = Fd(fd);
        Errno e = Err(name);
        string detail = "";
        switch (request)
        {
            case KvmConst.KVM_GET_SUPPORTED_CPUID:
            {
                uint nr = MemoryMarshal.Read<uint>(buf);
                detail = $" nr={nr}";
                if (e == Errno.NOERRNO)
                {
                    uint n = (uint)Cpuid.Length;
                    MemoryMarshal.Write(buf, in n);
                    MemoryMarshal.AsBytes(Cpuid.AsSpan()).CopyTo(buf[8..]);
                }
                break;
            }
            case KvmConst.KVM_SET_USER_MEMORY_REGION:
            {
                UserMemoryRegion u = MemoryMarshal.Read<UserMemoryRegion>(buf);
                detail = $" slot={u.Slot} flags={u.Flags} {Slot(u.GuestPhysAddr, u.MemorySize, u.UserspaceAddr)}";
                break;
            }
            case KvmConst.KVM_SET_SIGNAL_MASK:
            {
                SignalMaskArg d = MemoryMarshal.Read<SignalMaskArg>(buf);
                detail = $" len={d.Length} {X(d.Mask1)} {X(d.Mask2)}";
                break;
            }
            case KvmConst.KVM_SET_CPUID2:
            {
                uint nr = MemoryMarshal.Read<uint>(buf);
                detail = $" nr={nr} {Sha(buf.Slice(8, (int)nr * 40))}";
                break;
            }
            case KvmConst.KVM_SET_MSRS:
            {
                ModelControlRegisters m = MemoryMarshal.Read<ModelControlRegisters>(buf);
                var sb = new StringBuilder($" n={m.Nmsrs}");
                for (int i = 0; i < (int)m.Nmsrs; i++)
                {
                    sb.Append(' ').Append(X(m.Entries[i].Index)).Append('=').Append(X(m.Entries[i].Data));
                }
                detail = sb.ToString();
                break;
            }
            case KvmConst.KVM_SET_SREGS:
            {
                SystemRegs s = MemoryMarshal.Read<SystemRegs>(buf);
                detail = $" cs={Seg(s.CS)} ds={Seg(s.DS)} es={Seg(s.ES)} fs={Seg(s.FS)} gs={Seg(s.GS)} ss={Seg(s.SS)} tr={Seg(s.TR)} ldt={Seg(s.LDT)} " +
                    $"gdt={Sym(s.GDT.Base)}/{X(s.GDT.Limit)} idt={Sym(s.IDT.Base)}/{X(s.IDT.Limit)} cr0={X(s.CR0)} cr2={X(s.CR2)} cr3={Phys(s.CR3)} " +
                    $"cr4={X(s.CR4)} cr8={X(s.CR8)} efer={X(s.EFER)} apic={X(s.ApicBase)}";
                break;
            }
            case KvmConst.KVM_SET_REGS:
            {
                UserRegs u = MemoryMarshal.Read<UserRegs>(buf);
                detail = $" rax={RegVal(fd, u.RAX)} rbx={X(u.RBX)} rcx={X(u.RCX)} rdx={X(u.RDX)} rsi={X(u.RSI)} rdi={X(u.RDI)} rsp={Sym(u.RSP)} rbp={X(u.RBP)} " +
                    $"r8={X(u.R8)} r9={X(u.R9)} r10={X(u.R10)} r11={X(u.R11)} r12={X(u.R12)} r13={X(u.R13)} r14={X(u.R14)} r15={X(u.R15)} rip={X(u.RIP)} rflags={X(u.RFLAGS)}";
                break;
            }
            case KvmConst.KVM_GET_REGS:
                if (e == Errno.NOERRNO)
                {
                    MemoryMarshal.Write(buf, in Regs);
                }
                break;
            case KvmConst.KVM_SET_DEVICE_ATTR:
            {
                DeviceAttr d = MemoryMarshal.Read<DeviceAttr>(buf);
                ulong val = MemoryMarshal.Read<ulong>(HostMemory.Span((nint)d.Addr, 8));
                detail = $" group={d.Group} attr={d.Attr} val={X(val)}";
                break;
            }
            case KvmConst.KVM_INTERRUPT:
                detail = $" {MemoryMarshal.Read<uint>(buf)}";
                break;
            case KvmConst.KVM_GET_VCPU_EVENTS:
                if (e == Errno.NOERRNO)
                {
                    var ev = new VcpuEvents { InterruptShadow = Shadow, Flags = 0x10 };
                    MemoryMarshal.Write(buf, in ev);
                }
                break;
            case KvmConst.KVM_SET_VCPU_EVENTS:
            {
                VcpuEvents ev = MemoryMarshal.Read<VcpuEvents>(buf);
                detail = $" shadow={ev.InterruptShadow} flags={X(ev.Flags)}";
                break;
            }
            default:
                throw new InvalidOperationException($"emHost: unexpected ioctl {X(request)}");
        }
        Pf($"ioctl {f} {name}{detail} -> 0x0 {(int)e}");
        return e;
    }

    public ulong Mmap(ulong addr, ulong length, int prot, int flags, int fd, ulong offset, out Errno errno)
    {
        if (Fds.TryGetValue(fd, out string? name) && name.StartsWith("vcpu", StringComparison.Ordinal))
        {
            Errno e = Err("mmap");
            if (e != Errno.NOERRNO)
            {
                Pf($"mmap {X(addr)} {X(length)} {prot} {X((ulong)flags)} {name} {offset} -> {(int)e}");
                errno = e;
                return 0;
            }
            byte[] buf = GC.AllocateArray<byte>((int)length + 0x1000, pinned: true);
            _keep.Add(buf);
            ulong a = ((ulong)Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0) + 0xfff) & ~0xfffUL;
            RunMem[fd] = (nint)a;
            Reg("run" + name[4..], a, length);
            Pf($"mmap {X(addr)} {X(length)} {prot} {X((ulong)flags)} {name} {offset} -> {Sym(a)}");
            errno = Errno.NOERRNO;
            return a;
        }
        if (Mmaps.Count == 0)
        {
            throw new InvalidOperationException("emHost: no scripted mmap answer");
        }
        ulong r = Mmaps[0];
        Mmaps.RemoveAt(0);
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

    public Errno Munmap(ulong addr, ulong length)
    {
        Pf($"munmap {Sym(addr)} {X(length)}");
        return Errno.NOERRNO;
    }

    public Errno Close(int fd)
    {
        Pf($"close {Fd(fd)}");
        return Errno.NOERRNO;
    }

    public Errno FutexWake(Vcpu c)
    {
        Pf($"futex wake {Sym(c.StateAddress)}");
        return Errno.NOERRNO;
    }

    public Errno FutexWait(Vcpu c, uint state)
    {
        Pf($"futex wait {Sym(c.StateAddress)} {state}");
        WaitHook?.Invoke();
        return Errno.NOERRNO;
    }

    public Errno Tgkill(int pid, int tid, int sig)
    {
        Errno e = Errno.NOERRNO;
        if (TgkillErrs.Count > 0)
        {
            e = TgkillErrs[0];
            TgkillErrs.RemoveAt(0);
        }
        Pf($"tgkill {pid} {tid} {sig} -> {(int)e}");
        return e;
    }

    public Errno Sigaltstack(Vcpu c)
    {
        Pf($"sigaltstack sigstk{c.Id}");
        return Errno.NOERRNO;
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

    public Errno Sigprocmask(int how, ulong mask)
    {
        Pf($"sigprocmask {how} {X(mask)}");
        return Errno.NOERRNO;
    }

    public void SchedYield() => Pf("sched_yield");

    public ulong SigTimedWait(ulong mask, out Errno errno)
    {
        KvmEmRun r = _lastRun!;
        Pf($"sigtimedwait {X(mask)} -> {r.Sig} {(int)r.SigErr}");
        errno = r.SigErr;
        return r.Sig;
    }

    public void WriteStderr(ReadOnlySpan<byte> b) => Pf($"write 2 {Gvx.GoText.Quote(b)}");

    public void ExitGroup(int code)
    {
        Pf($"exit_group {code}");
        throw new KvmEmExit(code);
    }

    public long Seek(int fd, long offset, int whence, out Errno errno)
    {
        Pf($"seek {Fd(fd)} {offset} {whence}");
        _mapsPos = (int)offset;
        errno = Errno.NOERRNO;
        return offset;
    }

    public int Read(int fd, Span<byte> buf, out Errno errno)
    {
        byte[] src = Encoding.Latin1.GetBytes(FdMaps);
        int n = Math.Min(buf.Length, src.Length - _mapsPos);
        src.AsSpan(_mapsPos, n).CopyTo(buf);
        _mapsPos += n;
        Pf($"read {Fd(fd)} {buf.Length} -> {n}");
        errno = Errno.NOERRNO;
        return n;
    }

    public byte[] ReadMaps() => Encoding.Latin1.GetBytes(Maps);

    public int Getpid() => Pid;

    public ulong Tid() => TidValue;

    public ulong Rdtsc()
    {
        if (Tscs.Count > 0)
        {
            ulong v = Tscs[0];
            Tscs.RemoveAt(0);
            return v;
        }
        ulong t = Tsc;
        Tsc += TscStep;
        return t;
    }

    public int Gomaxprocs() => Procs;

    public FeatureSet HostFeatureSet() => Feats;

    public ulong RdFsBase() => FsBase();

    public ulong RdGsBase() => FsBase() + 0x800;

    public ushort GetCS() => Cs;

    public ulong AddrOfStart() => 0xffff800000123000;

    public void Bluepill(Vcpu c)
    {
        if (!Silent)
        {
            Pf($"bluepill c{c.Id}");
        }
    }

    public Vector SwitchToUser(Vcpu c, in SwitchOpts opts)
    {
        KvmEmVec v = Vecs[0];
        Vecs.RemoveAt(0);
        (_cr2, _code, _user, _dr6) = (v.Cr2, v.Code, v.User, v.Dr6);
        Pf($"switch c{c.Id} upcid={opts.UserPCID} kpcid={opts.KernelPCID} flush={B(opts.Flush)} full={B(opts.FullRestore)} -> {X((uint)v.Vector)}");
        return v.Vector;
    }

    public ulong ReadCR2()
    {
        Pf($"readCR2 -> {X(_cr2)}");
        return _cr2;
    }

    public (ulong Code, bool User) ErrorCode(Vcpu c) => (_code, _user);

    public ulong ReadDR6()
    {
        Pf($"rdDR6 -> {X(_dr6)}");
        return _dr6;
    }

    public void WriteDR6(ulong v) => Pf($"wrDR6 {X(v)}");

    public Exception? ReplaceSigsys()
    {
        Pf("replace SIGSYS handler");
        return null;
    }

    public void InstallMmapTrap() => Pf("install mmap trap");

    public void TraceMachinePool(uint index) => Pf($"machinePool {index}");
}

/// <summary>A memory file over pinned host memory (emFile).</summary>
internal sealed class KvmEmFile(nint mem) : IFile
{
    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        bs = BlockSeq.Of(Block.FromSafePointer(mem + (nint)fr.Start, (int)(fr.End - fr.Start)));
        return Errno.NOERRNO;
    }

    public MemoryType MemoryType() => Gvx.MemoryType.WriteBack;

    public void IncRef(FileRange fr, uint memCgID) => throw new NotSupportedException();

    public void DecRef(FileRange fr) => throw new NotSupportedException();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotSupportedException();

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotSupportedException();

    public Errno DataFD(FileRange fr, out long fd) => throw new NotSupportedException();

    public long FD() => throw new NotSupportedException();
}

/// <summary>
/// A booted machine over the silent scripted host, for the benchmarks and
/// the allocation tests (oracle/testdata/kvmbench/export.go).
/// </summary>
internal sealed class KvmEmBench
{
    private const string BenchMaps = "8000000000-8000010000 r-xp 00000000 08:01 100 /fake/sentry\n" +
        "7e0000000000-7e0000002000 ---s 00000000 00:01 7 /dev/zero (deleted)\n";

    public readonly KvmEmHost Host = new() { Silent = true };
    public readonly KvmPlatform K;
    public readonly IAddressSpace As;
    private readonly KvmEmFile _file;
    private readonly byte[] _buf = GC.AllocateArray<byte>(0x11000, pinned: true);

    public KvmEmBench()
    {
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        Kvm.ResetForTest(Host);
        Gvx.Ring0.Pagetables.Amd64.Pagetables.DisableLA57();
        Kvm.ForceMappingEntireAddressSpace = true;
        R0.VirtualAddressBits = 48;
        R0.PhysicalAddressBits = 0;
        R0.XGetBv = _ => 0x2e7;
        Host.Cpuid =
        [
            new(0, 0, 0xd, 0x756e6547, 0x6c65746e, 0x49656e69),
            new(1, 0, 0x906ea, 0x800, (1 << 0) | (1 << 9) | (1 << 17) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 26), 0x178bfbff),
            new(7, 0, 0, (1 << 0) | (1 << 7) | (1 << 20), 1 << 2, 0),
            new(0x80000000, 0, 0x80000008, 0, 0, 0),
            new(0x80000001, 0, 0, 0, 1, (1 << 11) | (1 << 20) | (1 << 29)),
            new(0x80000008, 0, 0x3030, 0, 0, 0),
        ];
        Host.Feats = new FeatureSet(new CpuidEntries());
        Host.Maps = BenchMaps;
        Host.Mmaps = [0x7e0000000000];
        Host.Procs = 1;
        Host.TscKhz = 2000000;
        Host.Ext = new() { [KvmConst.KVM_CAP_MAX_VCPUS] = 255, [KvmConst.KVM_CAP_MAX_MEMSLOTS] = 32764, [KvmConst.KVM_CAP_TSC_CONTROL] = 1 };
        int n = Posix.Open("/dev/null"u8, 0x80000, 0);
        if (Kvm.New(Gvx.Fd.FD.New(n), new KvmConfig { ApplicationCores = 1 }, out KvmPlatform? k) is { } err)
        {
            throw err;
        }
        K = k!;
        if (K.NewAddressSpace(default, out IAddressSpace? @as) is { } aerr)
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
        Vcpu c = K.Machine.Get();
        K.Machine.Put(c);
    }

    /// <summary>Maps 64 KiB of the file and unmaps it again.</summary>
    public void MapUnmap()
    {
        if (As.MapFile(new Addr(0x400000), _file, new FileRange(0, 0x10000), AccessType.ReadWrite, false) is { } err)
        {
            throw err;
        }
        As.Unmap(new Addr(0x400000), 0x10000);
    }
}
