// Replays tests/golden/systrapeng (oracle/golden_systrapeng.go) for the
// Linux engine of pkg/sentry/platform/systrap: the stub machine code, the
// platform syscall filters, and an end-to-end run of guest code through the
// engine with real stub processes.

using System.Globalization;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Interop;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Systrap;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Amd64Regs = Gvx.Abi.Amd64.PtraceRegs;
using ArchKind = Gvx.Sentry.Arch.Arch;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using Plat = Gvx.Sentry.Platform.Platform;
using SeccompProgram = Gvx.Seccomp.Program;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

public sealed class SystrapEngineGoldenTests
{
    // The flags that guest code determines; see systrapengFlagsMask in the oracle.
    private const ulong FlagsMask = 0xfd5;

    private static string X(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    private static ulong H(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Acc(AccessType at) => $"{(at.Read ? 'r' : '-')}{(at.Write ? 'w' : '-')}{(at.Execute ? 'x' : '-')}";

    private static string FmtAmd64(in Amd64Regs r) =>
        string.Join(",", MemoryMarshal.Cast<Amd64Regs, ulong>(new ReadOnlySpan<Amd64Regs>(in r)).ToArray().Select(X));

    [Fact]
    public void StubCode()
    {
        string[] f = Golden.Lines("systrapeng", "stubs.txt")[0].Split(' ');
        Assert.Equal("initStubProcess", f[2]);
        byte[] want = Convert.FromHexString(f[4]);
        Assert.Equal(int.Parse(f[3], CultureInfo.InvariantCulture), want.Length);
        Assert.Equal(want, LinuxStubCode.InitStubProcessAmd64.ToArray());
    }

    [Fact]
    public void Filters()
    {
        string[] lines = Golden.Lines("systrapeng", "filters.txt");
        var info = new SystrapSeccomp();
        var vars = new Values();
        vars.SetUint64(SystrapSeccomp.SysmsgThreadPriorityVarName, 1);
        vars.SetUint64(SystrapSeccomp.SelfPIDVarName, 4242);
        var prog = new SeccompProgram
        {
            RuleSets = [new RuleSet { Rules = info.SyscallFilters(vars), Action = SeccompAction.Allow }],
            Options = new ProgramOptions
            {
                DefaultAction = SeccompAction.Trap,
                BadArchAction = SeccompAction.KillProcess,
                HotSyscalls = info.HottestSyscalls()!,
            },
        };
        Bpf.Instruction[] insns = prog.Build(out _);
        string body = string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"));
        string[] got =
        [
            $"key {info.ConfigKey()}",
            $"hot [{string.Join(" ", info.HottestSyscalls()!)}]",
            $"build {insns.Length} {body}",
        ];
        Assert.Equal(lines, got);
    }

    [Fact]
    public void ParseMaps()
    {
        const string maps = "1000-2000 r-xp 0 0:0 0 /a\n3000-4000 rw-p 0 0:0 0\n\n9000-a000 r--p 0 0:0 0\n";
        List<MapsRegion> r = LinuxStub.ParseMaps(maps, 0x1800, 0x8000, 0x800);
        Assert.Equal([new MapsRegion(0x2000, 0x3000), new MapsRegion(0x4000, 0x8000)], r);
        Assert.Empty(LinuxStub.ParseMaps(maps, 0x1800, 0x8000, 0x10000));
    }

    /// <summary>Creates the platform, or skips the test when the host cannot run it.</summary>
    internal static SystrapPlatform NewPlatformOrSkip()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64, "the systrap Linux engine runs on linux/amd64 only");
        // The Sentry initializes the host feature set at boot.
        X86.Initialize();
        string? why = null;
        SystrapPlatform? p = null;
        try
        {
            Exception? err = SystrapPlatform.New(new Options(), out p);
            why = err?.Message;
        }
        catch (InvalidOperationException e)
        {
            why = e.Message;
        }
        Assert.SkipWhen(p is null, $"this host does not allow the systrap platform: {why}");
        return p!;
    }

    [Fact]
    public void EndToEnd()
    {
        SystrapPlatform p = NewPlatformOrSkip();
        string[] lines = Golden.Lines("systrapeng", "e2e.txt");
        string[] code = lines[0].Split(' ');
        Assert.Equal("code", code[0]);
        List<string> o = Scenario(p, H(code[1]), H(code[2]), Convert.FromHexString(code[3]));
        o.Insert(0, lines[0]);
        Assert.Equal(lines, o);
    }

    private static List<string> Scenario(SystrapPlatform p, ulong codeAddr, ulong stackAddr, byte[] code)
    {
        const ulong page = 0x1000;
        var o = new List<string>();
        int fd = Posix.MemfdCreate("systrap-e2e\0"u8, 0);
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
        o.Add($"platform {p.MapUnit()} {B(p.SupportsAddressSpaceIO())} {B(p.HasCPUNumbers())} {B(p.DetectsCPUPreemption())} {p.MaxUserAddress().Value % page}");
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a1));
        MapAll(a1!);
        var mm = new PtraceMm { As = a1 };
        var c = (SystrapContext)p.NewContext(ctx);
        Amd64Context ac = Amd64Context.New(ArchKind.AMD64);

        void SwC(PlatformContext c, Amd64Context ac, string label)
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
            if (c.PullFullState(mm.As!, ac) is not null)
            {
                kind = "pullerr";
            }
            Amd64Regs r = ac.Regs;
            r.Eflags &= FlagsMask;
            r.R11 &= FlagsMask;
            string fp = Convert.ToHexStringLower(ac.FloatingPointData().Bytes[160..168]);
            o.Add($"sw {label} {kind} {signo} {codeText} {X(addr)} {Acc(at)} {fp} {FmtAmd64(in r)}");
        }
        void Sw(string label) => SwC(c, ac, label);
        void Start(Amd64Context ac, ulong off)
        {
            ac.Regs.Rip = codeAddr + off;
            ac.Regs.Rsp = stackAddr + page - 64;
        }

        Start(ac, 0);
        Sw("syscall");
        ac.Regs.Rax = 1234;
        Sw("int3");
        Start(ac, 0x10);
        Sw("fp");
        // The Sentry changes the FP state; the guest reads it back.
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(ac.FloatingPointData().Bytes[160..], 0x0102030405060708);
        c.FullStateChanged();
        Start(ac, 0x80);
        Sw("fpin");
        Start(ac, 0x70);
        ac.Regs.Rax = 0x55;
        Sw("stack");
        Start(ac, 0x30);
        Sw("read1");
        Sw("read2");
        a1!.Unmap(new Addr(0x600000), page);
        Sw("read3");
        Start(ac, 0x40);
        Sw("exec");
        Start(ac, 0x60);
        Sw("write1");
        Sw("write2");
        Start(ac, 0x90);
        Sw("fpe");
        Start(ac, 0xa0);
        Sw("ill");
        Start(ac, 0xb0);
        Sw("args");
        Start(ac, 0);
        c.Interrupt();
        Sw("pending");
        Start(ac, 0x50);
        using (var done = new CancellationTokenSource())
        {
            Task interrupter = Task.Run(async () =>
            {
                while (!done.IsCancellationRequested)
                {
                    await Task.Delay(10).ConfigureAwait(false);
                    // Interrupt once a stub thread runs the context.
                    SharedContext? sc = c.SharedContext;
                    if (sc is not null && sc.ThreadID() != Subprocess.InvalidThreadID && sc.IsAcked())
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

        // A second context in the same address space.
        var c2 = (SystrapContext)p.NewContext(ctx);
        Amd64Context ac2 = Amd64Context.New(ArchKind.AMD64);
        Start(ac2, 0);
        SwC(c2, ac2, "second");
        Start(ac, 0);
        Sw("first");

        // A released subprocess returns to the pool, unmapped, once its
        // contexts let it go.
        o.Add($"pool before {Subprocess.PoolLength}");
        a1.Release();
        o.Add($"pool released {Subprocess.PoolLength}");
        c2.Release();
        c.Release();
        o.Add($"pool contexts {Subprocess.PoolLength}");
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a2));
        o.Add($"pool reuse {B(ReferenceEquals(a1, a2))} {Subprocess.PoolLength}");
        mm.As = a2;
        Start(ac, 0);
        Sw("unmapped");
        MapAll(a2!);
        Start(ac, 0);
        Sw("remapped");
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a3));
        o.Add($"pool new {B(ReferenceEquals(a3, a2))} {Subprocess.PoolLength}");
        MapAll(a3!);
        mm.As = a3;
        Start(ac, 0);
        Sw("fresh");
        // Moving the context released its slot in a2.
        a2!.Release();
        o.Add($"pool moved {Subprocess.PoolLength}");
        c.Release();
        a3!.Release();
        Posix.Close(fd);
        return o;
    }

    [Fact]
    public void SwitchDoesNotAllocate()
    {
        SystrapPlatform p = NewPlatformOrSkip();
        int fd = Posix.MemfdCreate("systrap-alloc\0"u8, 0);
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
        for (int i = 0; i < 100; i++)
        {
            ac.Regs.Rip = 0x400000;
            ok &= c.Switch(ctx, mm, ac, 0, out _, out _) is null;
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            ac.Regs.Rip = 0x400000;
            ok &= c.Switch(ctx, mm, ac, 0, out _, out _) is null;
        }
        long after = GC.GetAllocatedBytesForCurrentThread();
        Assert.True(ok);
        // Not released: EndToEnd counts the pool of released subprocesses.
        Posix.Close(fd);
        Assert.Equal(0, after - before);
    }
}
