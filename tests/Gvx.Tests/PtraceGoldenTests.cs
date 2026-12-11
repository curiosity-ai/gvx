// Replays tests/golden/ptrace (oracle/golden_ptrace.go) for
// pkg/sentry/platform/ptrace and its stubfilter package: the seccomp
// programs, the stub machine code, the register helpers of both
// architectures, and an end-to-end run of guest code through the engine
// with real ptrace.

using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Ptrace;
using Gvx.Sentry.Platform.Ptrace.Stubfilter;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Amd64Regs = Gvx.Abi.Amd64.PtraceRegs;
using ArchKind = Gvx.Sentry.Arch.Arch;
using Arm64Regs = Gvx.Sentry.Arch.Arm64.Registers;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using Plat = Gvx.Sentry.Platform.Platform;
using PtraceAmd64 = Gvx.Sentry.Platform.Ptrace.Amd64;
using PtraceArm64 = Gvx.Sentry.Platform.Ptrace.Arm64;
using SeccompProgram = Gvx.Seccomp.Program;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

/// <summary>
/// Runs work on one background thread that never exits. A traced stub
/// thread dies with its tracer thread (PTRACE_O_EXITKILL), and its death
/// kills this process through the stub's exit signal.
/// </summary>
internal static class PtraceTracer
{
    private static readonly BlockingCollection<Action> s_work = Start();

    private static BlockingCollection<Action> Start()
    {
        var q = new BlockingCollection<Action>();
        var th = new Thread(() =>
        {
            foreach (Action a in q.GetConsumingEnumerable())
            {
                a();
            }
        })
        {
            IsBackground = true,
            Name = "ptrace-test-tracer",
        };
        th.Start();
        return q;
    }

    public static T Run<T>(Func<T> f)
    {
        T result = default!;
        ExceptionDispatchInfo? error = null;
        using var done = new ManualResetEventSlim();
        s_work.Add(() =>
        {
            try
            {
                result = f();
            }
            catch (Exception e)
            {
                error = ExceptionDispatchInfo.Capture(e);
            }
            finally
            {
                done.Set();
            }
        });
        done.Wait();
        error?.Throw();
        return result;
    }
}

public sealed class PtraceGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string X(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    private static string Words(IEnumerable<uint> ws) => string.Join(",", ws.Select(w => w.ToString("x8", CultureInfo.InvariantCulture)));

    private static Amd64Regs ParseAmd64(string s)
    {
        string[] f = s.Split(',');
        Assert.Equal(27, f.Length);
        var r = default(Amd64Regs);
        Span<ulong> v = MemoryMarshal.Cast<Amd64Regs, ulong>(new Span<Amd64Regs>(ref r));
        for (int i = 0; i < f.Length; i++)
        {
            v[i] = H(f[i]);
        }
        return r;
    }

    private static string FmtAmd64(in Amd64Regs r) =>
        string.Join(",", MemoryMarshal.Cast<Amd64Regs, ulong>(new ReadOnlySpan<Amd64Regs>(in r)).ToArray().Select(X));

    private static Arm64Regs ParseArm64(string s)
    {
        string[] f = s.Split(',');
        Assert.Equal(35, f.Length);
        var r = default(Arm64Regs);
        Span<ulong> v = MemoryMarshal.Cast<Arm64Regs, ulong>(new Span<Arm64Regs>(ref r));
        for (int i = 0; i < f.Length; i++)
        {
            v[i] = H(f[i]);
        }
        return r;
    }

    private static string FmtArm64(in Arm64Regs r) =>
        string.Join(",", MemoryMarshal.Cast<Arm64Regs, ulong>(new ReadOnlySpan<Arm64Regs>(in r)).ToArray().Select(X));

    private static SyscallArgument[] Args(string s) =>
        s == "-" ? [] : [.. s.Split(',').Select(a => new SyscallArgument(H(a)))];

    private static string Insns(SeccompProgram p)
    {
        Gvx.Bpf.Instruction[] insns = p.Build(out _);
        string body = string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"));
        return $"{insns.Length} {body}";
    }

    [Fact]
    public void Filters()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        string[] lines = Golden.Lines("ptrace", "filters.txt");
        var o = new List<string>();
        foreach (SeccompAction a in Stubfilter.DefaultActions)
        {
            string name = Stubfilter.ProgramName(a);
            o.Add($"action {a} {name}");
            o.Add($"build {name} {Insns(Stubfilter.Program(a))}");
            PcsProgram p = PrecompiledSeccomp.Precompile(name, [], _ => Stubfilter.Program(a));
            o.Add($"pre {p.Name} {p.VarOffsets.Count} {Words(p.Bytecode32)}");
        }
        foreach (PcsProgram p in Stubfilter.PrecompiledPrograms())
        {
            o.Add($"stubpre {p.Name} {Words(p.Bytecode32)}");
        }
        Assert.Equal(lines, o);
    }

    [Fact]
    public void StubMachineCode()
    {
        string[] lines = Golden.Lines("ptrace", "stubs.txt");
        Assert.Equal(2, lines.Length);
        Assert.Equal($"stub amd64 {StubCode.StubAmd64.Length} {Convert.ToHexStringLower(StubCode.StubAmd64)}", lines[0]);
        byte[] arm = MemoryMarshal.AsBytes(StubCode.StubArm64).ToArray();
        Assert.Equal($"stub arm64 {arm.Length} {Convert.ToHexStringLower(arm)}", lines[1]);
        Assert.True(StubCode.StubAmd64.Length <= StubCode.TrampolineOffset);
    }

    private static string WaitLine(uint s)
    {
        var w = new HostWaitStatus(s);
        return $"ws {X(s)} {B(w.Stopped())} {w.StopSignal()} {w.TrapCause()} {B(w.Exited())} {B(w.Signaled())} {w.ExitStatus()} {w.Signal()} {B(w.Continued())}";
    }

    [Fact]
    public void Amd64Helpers()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        foreach (string line in Golden.Lines("ptrace", "amd64.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "const":
                    got = $"const {RestartErrno.ERESTARTSYS} {RestartErrno.ERESTARTNOINTR} {RestartErrno.ERESTARTNOHAND} {RestartErrno.ERESTART_RESTARTBLOCK} {PtraceAmd64.InitRegsRipAdjustment} 80";
                    break;
                case "misc":
                    // The platform methods that need no host state.
                    got = $"misc 0 {long.MaxValue} false false {string.Join(",", Precompiled.ProgramNames())}";
                    break;
                case "csr":
                {
                    Amd64Regs init = ParseAmd64(f[1]);
                    Amd64Regs r = PtraceAmd64.CreateSyscallRegs(in init, ulong.Parse(f[2], CultureInfo.InvariantCulture), Args(f[3]));
                    got = $"csr {f[1]} {f[2]} {f[3]} {FmtAmd64(in r)}";
                    break;
                }
                case "usr":
                {
                    Amd64Regs r = ParseAmd64(f[1]);
                    PtraceAmd64.UpdateSyscallRegs(ref r);
                    got = $"usr {f[1]} {FmtAmd64(in r)}";
                    break;
                }
                case "srv":
                {
                    var r = default(Amd64Regs);
                    r.Rax = H(f[1]);
                    ulong v = PtraceAmd64.SyscallReturnValue(in r, out ulong errno);
                    got = $"srv {f[1]} {X(v)} {errno}";
                    break;
                }
                case "step":
                {
                    var r = default(Amd64Regs);
                    r.Eflags = H(f[1]);
                    got = $"step {f[1]} {B(PtraceAmd64.IsSingleStepping(in r))}";
                    break;
                }
                case "dump":
                {
                    Amd64Regs r = ParseAmd64(f[1]);
                    got = $"dump {f[1]} {GoText.Quote(PtraceAmd64.DumpRegs(in r))}";
                    break;
                }
                case "patch":
                {
                    Amd64Regs r = ParseAmd64(f[1]);
                    var si = new SignalInfo { Signo = int.Parse(f[2], CultureInfo.InvariantCulture), Code = int.Parse(f[3], CultureInfo.InvariantCulture) };
                    si.SetAddr(H(f[4]));
                    PtraceAmd64.PatchSignalInfo(ref r, ref si);
                    got = $"patch {f[1]} {f[2]} {f[3]} {f[4]} {FmtAmd64(in r)} {si.Signo} {si.Code} {X(si.Addr())}";
                    break;
                }
                case "ppid":
                {
                    Amd64Regs r = ParseAmd64(f[1]);
                    PtraceAmd64.InitChildProcessPPID(ref r, int.Parse(f[2], CultureInfo.InvariantCulture));
                    got = $"ppid {f[1]} {f[2]} {FmtAmd64(in r)}";
                    break;
                }
                case "adj":
                {
                    Amd64Regs r = ParseAmd64(f[1]);
                    PtraceAmd64.AdjustInitRegsRip(ref r);
                    got = $"adj {f[1]} {FmtAmd64(in r)}";
                    break;
                }
                case "reset":
                {
                    Amd64Regs init = ParseAmd64(f[1]);
                    Amd64Regs r = ParseAmd64(f[2]);
                    PtraceAmd64.ResetSysemuRegs(ref r, in init);
                    got = $"reset {f[1]} {f[2]} {FmtAmd64(in r)}";
                    break;
                }
                case "fp":
                {
                    var a = new ArchContext { FpLen = long.Parse(f[2], CultureInfo.InvariantCulture), UseXsave = f[1] == "true" };
                    got = $"fp {f[1]} {f[2]} {X(a.FloatingPointRegSet())} {a.FloatingPointLength()}";
                    break;
                }
                case "ws":
                    got = WaitLine((uint)H(f[1]));
                    break;
                case "seccomp":
                {
                    var info = new PtraceSeccomp();
                    string[] keys = [.. info.Variables()!.Keys.Order(StringComparer.Ordinal)];
                    got = $"seccomp {info.ConfigKey()} {string.Join(",", keys)} {info.HottestSyscalls()?.Length ?? 0}";
                    break;
                }
                case "rules":
                {
                    Values vars = new PtraceSeccomp().Variables()!.Copy();
                    vars.SetUint64(PtraceSeccomp.SelfPIDVarName, 0x1234567890);
                    got = $"rules {GoText.Quote(new PtraceSeccomp().SyscallFilters(vars).ToString())}";
                    break;
                }
                case "precompiled" when f[1] == "nope":
                    got = $"precompiled nope {B(Precompiled.GetPrecompiled("nope", out _))}";
                    break;
                case "precompiled":
                {
                    bool ok = Precompiled.GetPrecompiled(f[1], out PcsProgram? p);
                    got = $"precompiled {f[1]} {B(ok)} {p!.VarOffsets.Count} {Words(p.Bytecode32)}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void Arm64Helpers()
    {
        foreach (string line in Golden.Lines("ptrace", "arm64.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "const":
                    got = $"const {PtraceArm64.InitRegsRipAdjustment}";
                    break;
                case "csr":
                {
                    Arm64Regs init = ParseArm64(f[1]);
                    Arm64Regs r = PtraceArm64.CreateSyscallRegs(in init, ulong.Parse(f[2], CultureInfo.InvariantCulture), Args(f[3]));
                    got = $"csr {f[1]} {f[2]} {f[3]} {FmtArm64(in r)}";
                    break;
                }
                case "usr":
                {
                    Arm64Regs r = ParseArm64(f[1]);
                    PtraceArm64.UpdateSyscallRegs(ref r);
                    got = $"usr {f[1]} {FmtArm64(in r)}";
                    break;
                }
                case "srv":
                {
                    var r = default(Arm64Regs);
                    r.Regs[0] = H(f[1]);
                    ulong v = PtraceArm64.SyscallReturnValue(in r, out ulong errno);
                    got = $"srv {f[1]} {X(v)} {errno}";
                    break;
                }
                case "step":
                {
                    var r = default(Arm64Regs);
                    r.Pstate = H(f[1]);
                    got = $"step {f[1]} {B(PtraceArm64.IsSingleStepping(in r))}";
                    break;
                }
                case "dump":
                {
                    Arm64Regs r = ParseArm64(f[1]);
                    got = $"dump {f[1]} {GoText.Quote(PtraceArm64.DumpRegs(in r))}";
                    break;
                }
                case "patch":
                {
                    Arm64Regs r = ParseArm64(f[1]);
                    var si = new SignalInfo { Signo = int.Parse(f[2], CultureInfo.InvariantCulture), Code = int.Parse(f[3], CultureInfo.InvariantCulture) };
                    si.SetAddr(H(f[4]));
                    PtraceArm64.PatchSignalInfo(ref r, ref si);
                    got = $"patch {f[1]} {f[2]} {f[3]} {f[4]} {FmtArm64(in r)} {si.Signo} {si.Code} {X(si.Addr())}";
                    break;
                }
                case "ppid":
                {
                    Arm64Regs r = ParseArm64(f[1]);
                    PtraceArm64.InitChildProcessPPID(ref r, int.Parse(f[2], CultureInfo.InvariantCulture));
                    got = $"ppid {f[1]} {f[2]} {FmtArm64(in r)}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void TaskSizeSearch()
    {
        const ulong page = 0x1000;
        // A hardware size answers with one extra probe.
        var probes = new List<ulong>();
        ulong real = 0x7ffffffff000;
        Assert.Equal(real, TaskSize.Search(page, [0xfffffffffff000, real], s => { probes.Add(s); return s <= real; }));
        Assert.Equal([0xfffffffffff000UL, real, real + page], probes);
        // A size between listed sizes is narrowed page by page.
        real = 0x7fff_f000_0000;
        Assert.Equal(real, TaskSize.Search(page, [0xfffffffffff000, 0x7ffffffff000], s => s <= real));
        // Less than every listed size: the search starts at 4 GiB.
        real = 0x2_0000_0000;
        Assert.Equal(real, TaskSize.Search(page, [0xfffffffffff000, 0x7ffffffff000], s => s <= real));
        Assert.Throws<InvalidOperationException>(() => TaskSize.Search(page, [0x7ffffffff000], s => false));
        if (OperatingSystem.IsLinux())
        {
            Assert.Contains(TaskSize.Value, TaskSize.FeasibleTaskSizes);
        }
    }

    private static string Acc(AccessType at) => $"{(at.Read ? 'r' : '-')}{(at.Write ? 'w' : '-')}{(at.Execute ? 'x' : '-')}";

    // The flags that guest code determines; see ptFlagsMask in the oracle.
    private const ulong FlagsMask = 0xfd5;

    /// <summary>Creates the platform on the tracer thread, or skips the test when the host denies ptrace.</summary>
    internal static PTrace NewPlatformOrSkip()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64, "the ptrace platform runs on linux/amd64 only");
        // The Sentry initializes the host feature set at boot.
        X86.Initialize();
        string? why = null;
        PTrace? p = PtraceTracer.Run(() =>
        {
            try
            {
                Exception? err = PTrace.New(out PTrace? platform);
                why = err?.Message;
                return platform;
            }
            catch (InvalidOperationException e)
            {
                why = e.Message;
                return null;
            }
        });
        Assert.SkipWhen(p is null, $"this host does not allow the ptrace platform: {why}");
        return p!;
    }

    [Fact]
    public void EndToEnd()
    {
        PTrace p = NewPlatformOrSkip();
        string[] lines = Golden.Lines("ptrace", "e2e.txt");
        string[] code = lines[0].Split(' ');
        Assert.Equal("code", code[0]);
        ulong codeAddr = H(code[1]), stackAddr = H(code[2]);
        byte[] bytes = Convert.FromHexString(code[3]);
        List<string> o = PtraceTracer.Run(() => Scenario(p, codeAddr, stackAddr, bytes));
        o.Insert(0, lines[0]);
        Assert.Equal(lines, o);
    }

    private static List<string> Scenario(PTrace p, ulong codeAddr, ulong stackAddr, byte[] code)
    {
        const ulong page = 0x1000;
        var o = new List<string>();
        int fd = Posix.MemfdCreate("ptrace-e2e\0"u8, 0);
        Assert.True(fd >= 0);
        Assert.Equal(0, Posix.Ftruncate(fd, 2 * (long)page));
        Assert.Equal(code.Length, Posix.Pwrite(fd, code, 0));
        var f = new PtraceMemfdFile(fd);
        var ctx = new PtraceHostCtx();
        void MapAll(IAddressSpace a)
        {
            Assert.Null(a.MapFile(new Addr(codeAddr), f, new FileRange(0, page), AccessType.ReadExecute, false));
            Assert.Null(a.MapFile(new Addr(stackAddr), f, new FileRange(page, 2 * page), AccessType.ReadWrite, true));
        }
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? addressSpace));
        IAddressSpace a1 = addressSpace!;
        MapAll(a1);
        var mm = new PtraceMm { As = a1 };
        var c = (PtraceContext)p.NewContext(ctx);
        Amd64Context ac = Amd64Context.New(ArchKind.AMD64);

        void Sw(string label)
        {
            Exception? err = c.Switch(ctx, mm, ac, 0, out SignalInfo? si, out AccessType at);
            string kind = "sys";
            int signo = 0, sicode = 0;
            ulong addr = 0;
            if (ReferenceEquals(err, Plat.ErrContextSignal))
            {
                kind = "sig";
                signo = si!.Value.Signo;
                sicode = si.Value.Code;
                addr = si.Value.Addr();
            }
            else if (err is not null)
            {
                kind = "err";
            }
            string codeText = sicode.ToString(CultureInfo.InvariantCulture);
            if (signo == (int)Plat.SignalInterrupt.Value)
            {
                codeText = sicode > 0 ? "k" : "u";
                addr = 0;
            }
            Amd64Regs r = ac.Regs;
            r.Eflags &= FlagsMask;
            r.R11 &= FlagsMask;
            string fp = Convert.ToHexStringLower(ac.FloatingPointData().Bytes[160..168]);
            o.Add($"sw {label} {kind} {signo} {codeText} {X(addr)} {Acc(at)} {fp} {FmtAmd64(in r)}");
        }
        void Start(ulong off)
        {
            ac.Regs.Rip = codeAddr + off;
            ac.Regs.Rsp = stackAddr + page - 64;
        }

        Start(0);
        Sw("syscall");
        ac.Regs.Rax = 1234;
        Sw("int3");
        Start(0x10);
        Sw("fp");
        Start(0x70);
        ac.Regs.Rax = 0x55;
        Sw("stack");
        Start(0x30);
        Sw("read1");
        Sw("read2");
        a1.Unmap(new Addr(0x600000), page);
        Sw("read3");
        Start(0x40);
        Sw("exec");
        Start(0x60);
        Sw("write1");
        Sw("write2");
        Start(0);
        c.Interrupt();
        Sw("pending");
        Start(0x50);
        using (var done = new CancellationTokenSource())
        {
            Task interrupter = Task.Run(async () =>
            {
                while (!done.IsCancellationRequested)
                {
                    await Task.Delay(50).ConfigureAwait(false);
                    if (c.Thread is not null)
                    {
                        c.Interrupt();
                        return;
                    }
                }
            });
            Sw("async");
            done.Cancel();
            interrupter.Wait();
        }

        // Pool accounting: a released subprocess returns to the pool unmapped.
        o.Add($"pool before {PoolLen()}");
        a1.Release();
        for (int i = 0; PoolLen() == 0 && i < 1000; i++)
        {
            Thread.Sleep(10);
        }
        o.Add($"pool released {PoolLen()}");
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a2));
        o.Add($"pool reuse {B(ReferenceEquals(a1, a2))} {PoolLen()}");
        mm.As = a2;
        Start(0);
        Sw("unmapped");
        MapAll(a2!);
        Start(0);
        Sw("remapped");
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a3));
        o.Add($"pool new {B(ReferenceEquals(a3, a2))} {PoolLen()}");
        MapAll(a3!);
        mm.As = a3;
        Start(0);
        Sw("fresh");
        Posix.Close(fd);
        return o;
    }

    private static int PoolLen() => Subprocess.PoolLength;

    [Fact]
    public void SwitchDoesNotAllocate()
    {
        PTrace p = NewPlatformOrSkip();
        long allocated = PtraceTracer.Run(() =>
        {
            int fd = Posix.MemfdCreate("ptrace-alloc\0"u8, 0);
            Assert.Equal(0, Posix.Ftruncate(fd, 0x1000));
            // mov eax, 39; syscall
            Posix.Pwrite(fd, [0xb8, 0x27, 0, 0, 0, 0x0f, 0x05], 0);
            Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a));
            Assert.Null(a!.MapFile(new Addr(0x400000), new PtraceMemfdFile(fd), new FileRange(0, 0x1000), AccessType.ReadExecute, false));
            var ctx = new PtraceHostCtx();
            var mm = new PtraceMm { As = a };
            PlatformContext c = p.NewContext(ctx);
            Amd64Context ac = Amd64Context.New(ArchKind.AMD64);
            bool ok = true;
            for (int i = 0; i < 4; i++)
            {
                ac.Regs.Rip = 0x400000;
                ok &= c.Switch(ctx, mm, ac, 0, out _, out _) is null;
            }
            long best = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    ac.Regs.Rip = 0x400000;
                    ok &= c.Switch(ctx, mm, ac, 0, out _, out _) is null;
                }
            });
            Assert.True(ok);
            // Not released: EndToEnd counts the pool of released subprocesses.
            Posix.Close(fd);
            return best;
        });
        Assert.Equal(0, allocated);
    }

    // Switch skips PTRACE_SETREGSET of the floating point state when the
    // thread already holds the same bytes (a divergence from Go, which sets
    // it on every resume). The guest must still see every change the Sentry
    // makes, and keep its own changes when the Sentry makes none.
    [Fact]
    public void FloatingPointStateReachesGuest()
    {
        PTrace p = NewPlatformOrSkip();
        List<string> got = PtraceTracer.Run(() =>
        {
            var o = new List<string>();
            int fd = Posix.MemfdCreate("ptrace-fp\0"u8, 0);
            Assert.Equal(0, Posix.Ftruncate(fd, 0x1000));
            // 0x0: movq rax, xmm0; syscall. 0x10: movq xmm0, rbx; syscall.
            Posix.Pwrite(fd, [0x66, 0x48, 0x0f, 0x7e, 0xc0, 0x0f, 0x05], 0);
            Posix.Pwrite(fd, [0x66, 0x48, 0x0f, 0x6e, 0xc3, 0x0f, 0x05], 0x10);
            Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a));
            Assert.Null(a!.MapFile(new Addr(0x400000), new PtraceMemfdFile(fd), new FileRange(0, 0x1000), AccessType.ReadExecute, false));
            var ctx = new PtraceHostCtx();
            var mm = new PtraceMm { As = a };
            PlatformContext c = p.NewContext(ctx);
            Amd64Context ac = Amd64Context.New(ArchKind.AMD64);
            void SetXmm0(ulong v)
            {
                Span<byte> fp = ac.FloatingPointData().Bytes;
                System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(fp[160..], v);
                // XSTATE_BV of the XSAVE header: the SSE state is not in its
                // initial configuration, or the kernel loads zeros.
                fp[512] |= 2;
            }
            ulong Xmm0() => System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(ac.FloatingPointData().Bytes[160..]);
            void Run(ulong rip, string label)
            {
                ac.Regs.Rip = 0x400000 + rip;
                Exception? err = c.Switch(ctx, mm, ac, 0, out _, out _);
                o.Add($"{label} {err is null} {ac.Regs.Rax:x} {Xmm0():x}");
            }
            SetXmm0(0x1111);
            Run(0, "set");
            Run(0, "same");
            SetXmm0(0x2222);
            Run(0, "changed");
            ac.Regs.Rbx = 0x3333;
            Run(0x10, "guest-sets");
            Run(0, "guest-kept");
            SetXmm0(0x2222);
            Run(0, "sentry-restores");
            Posix.Close(fd);
            return o;
        });
        Assert.Equal(
            [
                "set True 1111 1111",
                "same True 1111 1111",
                "changed True 2222 2222",
                "guest-sets True 2222 3333",
                "guest-kept True 3333 3333",
                "sentry-restores True 2222 2222",
            ],
            got);
    }

    [Fact]
    public void PlatformBasics()
    {
        PTrace p = NewPlatformOrSkip();
        Assert.False(p.SupportsAddressSpaceIO());
        Assert.Equal(0UL, p.MapUnit());
        Assert.Equal(long.MaxValue, p.ConcurrencyCount());
        Assert.False(p.HasCPUNumbers());
        Assert.False(p.DetectsCPUPreemption());
        // The stub sits at the top of the address space, page aligned.
        Assert.True(p.MaxUserAddress().Value <= TaskSize.Value);
        Assert.Equal(0UL, p.MaxUserAddress().Value % 0x1000);
        Assert.Equal(p.MaxUserAddress().Value + 0x1000, Stub.End);
        PTrace.Register();
        Assert.Null(Plat.Lookup(PTrace.Name, out IConstructor? ctor));
        Assert.Single(ctor!.PrecompiledSeccompInfo());
    }
}
