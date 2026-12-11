// Differential tests of the linux/arm64 paths of the systrap engine against
// tests/golden/systrapa64 (oracle/golden_systrapa64.go): the machine code of
// stub_arm64.s, lib_arm64.s, and icache_xplat_arm64.s, the register helpers
// of subprocess_arm64.go, the registers of detach in syscall_thread_arm64.go,
// the platform filters of filters.go and filters_arm64.go, cputicksFreq,
// rseqSig, and hostarch.ESRAccessType. The helpers are pure, so they run on
// every host. The engine itself runs on linux/arm64 only: EngineArm64 runs a
// guest there, in a child process as the amd64 engine tests do, and skips on
// other hosts.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using A64Registers = Gvx.Sentry.Arch.Arm64.Registers;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using LinuxAbi = Gvx.Abi.Linux;
using Plat = Gvx.Sentry.Platform.Platform;
using SeccompProgram = Gvx.Seccomp.Program;

namespace Gvx.Tests;

public sealed class SystrapLinuxArm64GoldenTests
{
    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static Dictionary<string, byte[]> Stubs()
    {
        var d = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string line in Golden.Lines("systrapa64", "stubs.txt"))
        {
            string[] f = line.Split(' ');
            Assert.Equal("stub", f[0]);
            Assert.Equal("arm64", f[1]);
            byte[] b = Convert.FromHexString(f[4]);
            Assert.Equal(int.Parse(f[3], CultureInfo.InvariantCulture), b.Length);
            d[f[2]] = b;
        }
        return d;
    }

    [Fact]
    public void StubCode()
    {
        Assert.Equal(Stubs()["initStubProcess"], LinuxStubCode.InitStubProcessArm64.ToArray());
    }

    [Fact]
    public void TrampolineHelpers()
    {
        Dictionary<string, byte[]> go = Stubs();
        ReadOnlySpan<byte> page = ForkTrampolineArm64.Code;
        ReadOnlySpan<byte> ret = [0xc0, 0x03, 0x5f, 0xd6];
        // Go stores the result through the frame; the C-ABI helpers return
        // it in x0. The instructions before the store are the same.
        Assert.Equal(go["cputicks"][..8], page.Slice(ForkTrampolineArm64.Cputicks, 8).ToArray());
        Assert.Equal(ret.ToArray(), page.Slice(ForkTrampolineArm64.Cputicks + 8, 4).ToArray());
        Assert.Equal(go["getCNTFRQ"][..4], page.Slice(ForkTrampolineArm64.Cntfrq, 4).ToArray());
        Assert.Equal(ret.ToArray(), page.Slice(ForkTrampolineArm64.Cntfrq + 4, 4).ToArray());
        Assert.Equal(go["readDCZID"][..4], page.Slice(ForkTrampolineArm64.Dczid, 4).ToArray());
        Assert.Equal(ret.ToArray(), page.Slice(ForkTrampolineArm64.Dczid + 4, 4).ToArray());
        // flushICache loads its two arguments from the frame first.
        byte[] flush = go["flushICache"][8..];
        Assert.Equal(flush, page.Slice(ForkTrampolineArm64.FlushIcache, flush.Length).ToArray());
        // The sysmsg signals and an empty sigaction close the page.
        Assert.Equal(new byte[] { 31, 7, 8, 4, 17, 5, 11, 0 }, page.Slice(ForkTrampolineArm64.Sigs, 8).ToArray());
        Assert.Equal(ForkTrampolineArm64.Sigaction + 32, ForkTrampolineArm64.End);
        Assert.Equal(ForkTrampolineArm64.End, page.Length);
        Assert.True(page.Length <= 4096);
    }

    private static A64Registers ParseRegs(string s)
    {
        string[] f = s.Split(',');
        Assert.Equal(35, f.Length);
        var r = default(A64Registers);
        for (int i = 0; i < 31; i++)
        {
            r.Regs[i] = H(f[i]);
        }
        r.Sp = H(f[31]);
        r.Pc = H(f[32]);
        r.Pstate = H(f[33]);
        r.TPIDR_EL0 = H(f[34]);
        return r;
    }

    private static string Regs(in A64Registers r)
    {
        var parts = new string[35];
        for (int i = 0; i < 31; i++)
        {
            parts[i] = r.Regs[i].ToString("x", CultureInfo.InvariantCulture);
        }
        parts[31] = r.Sp.ToString("x", CultureInfo.InvariantCulture);
        parts[32] = r.Pc.ToString("x", CultureInfo.InvariantCulture);
        parts[33] = r.Pstate.ToString("x", CultureInfo.InvariantCulture);
        parts[34] = r.TPIDR_EL0.ToString("x", CultureInfo.InvariantCulture);
        return string.Join(",", parts);
    }

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void Helpers()
    {
        int n = 0;
        foreach (string line in Golden.Lines("systrapa64", "helpers.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "const":
                    Assert.Equal(
                        $"const {SystrapArm64.InitRegsRipAdjustment} {LinuxStub.NewStub} {LinuxStub.RunSyscallLoop} {LinuxStub.RunSeccompLoop} {SystrapArm64.RseqSig:x} {UsertrapStateArm64.TrapTableSize()} {SystrapArm64.TypicalCNTFRQ}",
                        line);
                    break;
                case "csr":
                {
                    A64Registers init = ParseRegs(f[1]);
                    ulong[] args = f[3] == "-" ? [] : f[3].Split(',').Select(H).ToArray();
                    A64Registers got = SystrapArm64.CreateSyscallRegs(in init, ulong.Parse(f[2], CultureInfo.InvariantCulture), args);
                    Assert.Equal(f[4], Regs(in got));
                    break;
                }
                case "usr":
                {
                    A64Registers r = ParseRegs(f[1]);
                    SystrapArm64.UpdateSyscallRegs(ref r, (ContextState)uint.Parse(f[2], CultureInfo.InvariantCulture));
                    Assert.Equal(f[3], Regs(in r));
                    break;
                }
                case "srv":
                {
                    var r = default(A64Registers);
                    r.Regs[0] = H(f[1]);
                    Errno e = SystrapArm64.SyscallReturnValue(in r, out ulong v);
                    // Errno holds 32 bits; Go's unix.Errno holds the whole
                    // negated register (docs/port/divergences.md). Real
                    // errnos fit, and larger values keep their low half.
                    ulong goErrno = ulong.Parse(f[3], CultureInfo.InvariantCulture);
                    Assert.Equal($"srv {f[1]} {f[2]} {goErrno & uint.MaxValue}", $"srv {f[1]} {v:x} {(ulong)e}");
                    break;
                }
                case "dump":
                {
                    A64Registers r = ParseRegs(f[1]);
                    Assert.Equal(line[(line.IndexOf('"', StringComparison.Ordinal))..], GoText.Quote(SystrapArm64.DumpRegs(in r)));
                    break;
                }
                case "adj":
                {
                    A64Registers r = ParseRegs(f[1]);
                    SystrapArm64.AdjustInitRegsRip(ref r);
                    Assert.Equal(f[2], Regs(in r));
                    break;
                }
                case "ppid":
                {
                    A64Registers r = ParseRegs(f[1]);
                    SystrapArm64.InitChildProcessPPID(ref r);
                    Assert.Equal(f[3], Regs(in r));
                    break;
                }
                case "patch":
                {
                    A64Registers r = ParseRegs(f[1]);
                    var si = new SignalInfo { Signo = int.Parse(f[2], CultureInfo.InvariantCulture) };
                    si.SetAddr(H(f[3]));
                    bool patched = SystrapArm64.MaybePatchSignalInfo(ref r, ref si);
                    Assert.Equal($"{f[4]} {f[5]} {f[6]} {f[7]}", $"{B(patched)} {Regs(in r)} {si.Signo} {si.Addr():x}");
                    break;
                }
                case "esr":
                {
                    AccessType at = SystrapArm64.SigErrorToAccessType(H(f[1]));
                    Assert.Equal($"esr {f[1]} {B(at.Read)} {B(at.Write)} {B(at.Execute)}", line);
                    break;
                }
                case "tls":
                {
                    // Go: restoreArchSpecificState copies the TLS of the task
                    // into the context; retrieveArchSpecificState copies it back.
                    Arm64Context ac = Arm64Context.New(ArchKind.ARM64);
                    Assert.True(ac.SetTLS(H(f[1])));
                    ulong saved = ac.TLS();
                    Assert.Equal(H(f[1]), saved);
                    Assert.True(ac.SetTLS(H(f[2])));
                    Assert.Equal(H(f[3]), ac.TLS());
                    break;
                }
                case "detach":
                {
                    A64Registers init = ParseRegs(f[1]);
                    int tgid = int.Parse(f[2], CultureInfo.InvariantCulture);
                    int tid = int.Parse(f[3], CultureInfo.InvariantCulture);
                    ulong stubAddr = H(f[4]);
                    uint state = (uint)H(f[5]);
                    int notify = int.Parse(f[6], CultureInfo.InvariantCulture);
                    ulong off = H(f[7]);
                    A64Registers got = SystrapArm64.DetachRegs(in init, stubAddr, state, notify >= 0, off);
                    Assert.Equal(f[8], Regs(in got));
                    // tgkill(tgid, tid, SIGCONT), then PTRACE_DETACH.
                    string calls = $"{NrArm64.Tgkill}:{(ulong)(long)tgid}:{(ulong)(long)tid}:{StubThread.SIGCONT}," +
                        $"{NrArm64.Ptrace}:{LinuxAbi.PTRACE_DETACH}:{(ulong)(long)tid}:0";
                    Assert.Equal(f[9], calls);
                    break;
                }
                case "freq":
                    Assert.Equal(ulong.Parse(f[2], CultureInfo.InvariantCulture), SystrapArm64.CputicksFreq(long.Parse(f[1], CultureInfo.InvariantCulture)));
                    break;
                case "hot":
                    ulong[]? hot = SystrapSeccomp.HottestSyscallsFor(true);
                    Assert.Equal(line, $"hot [{string.Join(" ", hot ?? [])}]");
                    break;
                case "rules":
                    Assert.Equal(line, "rules " + GoText.Quote(SystrapSeccomp.SyscallFiltersFor(true, Vars()).ToString()));
                    break;
                case "archrules":
                    Assert.Equal(line, "archrules " + GoText.Quote(SystrapArm64.ArchSyscallFilters().ToString()));
                    break;
                case "build":
                {
                    var prog = new SeccompProgram
                    {
                        RuleSets = [new RuleSet { Rules = SystrapSeccomp.SyscallFiltersFor(true, Vars()), Action = SeccompAction.Allow }],
                        Options = new ProgramOptions
                        {
                            DefaultAction = SeccompAction.Trap,
                            BadArchAction = SeccompAction.KillProcess,
                            HotSyscalls = SystrapSeccomp.HottestSyscallsFor(true) ?? [],
                            // The oracle builds on linux/amd64.
                            AuditArch = LinuxAbi.AUDIT_ARCH_X86_64,
                        },
                    };
                    Bpf.Instruction[] insns = prog.Build(out _);
                    string body = string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"));
                    Assert.Equal(line, $"build {insns.Length} {body}");
                    break;
                }
                default:
                    Assert.Fail($"unknown line {line}");
                    break;
            }
            n++;
        }
        Assert.True(n > 250);
    }

    private static Values Vars()
    {
        var vars = new Values();
        vars.SetUint64(SystrapSeccomp.SysmsgThreadPriorityVarName, 1);
        vars.SetUint64(SystrapSeccomp.SelfPIDVarName, 4242);
        return vars;
    }

    [Fact]
    public void ThreadContextLayout()
    {
        // The FP state and its flag start both layouts at the same offsets,
        // so the engine reaches them without the architecture; only the
        // tail moves with the register set.
        Assert.Equal(SharedContext.TailOffset(false) + (HostRegs.Arm64PtraceSize - HostRegs.Amd64Size), SharedContext.TailOffset(true));
        var r = default(HostRegs);
        r.Arm64.Pc = 0x1234;
        r.Arm64.TPIDR_EL0 = 7;
        Assert.Equal(0x1234UL, r.Arm64R.Pc);
        r.Amd64.Rip = 0x99;
        Assert.Equal(0x99UL, r.Amd64R.Rip);
        Assert.Equal(LinuxArch.IsArm64 ? HostRegs.Arm64PtraceSize : HostRegs.Amd64Size, r.PrstatusBytes.Length);
    }

    // The engine on an arm64 host, in a child process as SystrapEngineGoldenTests does.
    private const string ChildEnv = "GVX_SYSTRAP_A64_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    private static bool EngineHost => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    [Fact]
    public async Task EngineArm64InChildProcess()
    {
        Assert.SkipUnless(EngineHost, "the arm64 paths of the systrap engine run on linux/arm64 hosts only");
        Assert.SkipWhen(InChild, "this is the child process");
        string dll = typeof(SystrapLinuxArm64GoldenTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-method", typeof(SystrapLinuxArm64GoldenTests).FullName + "." + nameof(EngineArm64)])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[ChildEnv] = "1";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        using Process child = Process.Start(psi)!;
        Task<string> err = child.StandardError.ReadToEndAsync(timeout.Token);
        Task<string> output = child.StandardOutput.ReadToEndAsync(timeout.Token);
        try
        {
            await child.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            child.Kill(entireProcessTree: true);
            throw;
        }
        string text = await output + await err;
        Assert.True(child.ExitCode == 0 && text.Contains("Errors: 0, Failed: 0,", StringComparison.Ordinal), $"systrap arm64 engine test in the child exited {child.ExitCode}:\n{text}");
    }

    /// <summary>
    /// Runs "mov x8, #172; svc #0; mov x1, #42; brk #0" in a stub: the first
    /// switch stops at the getpid syscall, the second at the breakpoint.
    /// </summary>
    [Fact]
    public void EngineArm64()
    {
        Assert.SkipUnless(EngineHost, "the arm64 paths of the systrap engine run on linux/arm64 hosts only");
        Assert.SkipUnless(InChild, $"runs in its own process through {nameof(EngineArm64InChildProcess)}");
        Gvx.Cpuid.Arm64.Cpuid.Initialize();
        SystrapPlatform? p = null;
        string? why = null;
        try
        {
            why = SystrapPlatform.New(new Options(), out p)?.Message;
        }
        catch (InvalidOperationException e)
        {
            why = e.Message;
        }
        Assert.SkipWhen(p is null, $"this host does not allow the systrap platform: {why}");
        ulong page = (ulong)Environment.SystemPageSize;
        const ulong codeAddr = 0x400000;
        const ulong stackAddr = 0x800000;
        byte[] code = [0x88, 0x15, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x41, 0x05, 0x80, 0xd2, 0x00, 0x00, 0x20, 0xd4];
        int fd = Posix.MemfdCreate("systrap-a64\0"u8, 0);
        Assert.True(fd >= 0);
        Assert.Equal(0, Posix.Ftruncate(fd, 2 * (long)page));
        Assert.Equal(code.Length, Posix.Pwrite(fd, code, 0));
        var f = new SystrapMemfdFile(fd);
        var ctx = new PtraceHostCtx();
        Assert.Null(p!.NewAddressSpace(default, out IAddressSpace? a));
        Assert.Null(a!.MapFile(new Addr(codeAddr), f, new FileRange(0, page), AccessType.ReadExecute, false));
        Assert.Null(a.MapFile(new Addr(stackAddr), f, new FileRange(page, 2 * page), AccessType.ReadWrite, true));
        var mm = new SystrapMm { As = a };
        var c = (SystrapContext)p.NewContext(ctx);
        Arm64Context ac = Arm64Context.New(ArchKind.ARM64);
        ac.Regs.Pc = codeAddr;
        ac.Regs.Sp = stackAddr + page;

        Exception? err = c.Switch(ctx, mm, ac, 0, out SignalInfo? si, out _);
        Assert.Null(err);
        Assert.Equal(172UL, ac.Regs.Regs[8]);
        Assert.Equal(codeAddr + 8, ac.Regs.Pc);

        ac.Regs.Regs[0] = 1234;
        err = c.Switch(ctx, mm, ac, 0, out si, out _);
        Assert.Same(Plat.ErrContextSignal, err);
        Assert.Equal((int)LinuxAbi.SIGTRAP, si!.Value.Signo);
        Assert.Equal(42UL, ac.Regs.Regs[1]);
        Assert.Equal(1234UL, ac.Regs.Regs[0]);
        Assert.Equal(codeAddr + 12, ac.Regs.Pc);
        c.Release();
        a.Release();
    }
}
