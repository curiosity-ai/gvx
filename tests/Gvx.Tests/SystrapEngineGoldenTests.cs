// Replays tests/golden/systrapeng (oracle/golden_systrapeng.go) for the
// Linux engine of pkg/sentry/platform/systrap: the stub machine code, the
// platform syscall filters, and an end-to-end run of guest code through the
// engine with real stub processes.

using System.Diagnostics;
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
using LinuxAbi = Gvx.Abi.Linux;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using Plat = Gvx.Sentry.Platform.Platform;
using SeccompProgram = Gvx.Seccomp.Program;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

/// <summary>The memory manager of the scenario; it records the populate calls of the sub-block layer.</summary>
internal sealed class SystrapMm : IMemoryManager, ISubBlockPopulator
{
    public IAddressSpace? As;

    public readonly List<ulong> Populated = [];

    public bool PopulateSubBlock(Gvx.IContext ctx, Addr addr)
    {
        Populated.Add(addr.Value);
        return false;
    }

    public Errors.Errno CopyIn(Gvx.IContext ctx, Addr addr, Span<byte> dst, Usermem.IOOpts opts, out int n)
    {
        n = 0;
        return Errors.Errno.EFAULT;
    }

    public Errors.Errno CopyOut(Gvx.IContext ctx, Addr addr, ReadOnlySpan<byte> src, Usermem.IOOpts opts, out int n) => throw new NotImplementedException();

    public Errors.Errno ZeroOut(Gvx.IContext ctx, Addr addr, long toZero, Usermem.IOOpts opts, out long n) => throw new NotImplementedException();

    public Errors.Errno CopyOutFrom(Gvx.IContext ctx, AddrRangeSeq ars, Gvx.Safemem.IReader src, Usermem.IOOpts opts, out long n) => throw new NotImplementedException();

    public Errors.Errno CopyInTo(Gvx.IContext ctx, AddrRangeSeq ars, Gvx.Safemem.IWriter dst, Usermem.IOOpts opts, out long n) => throw new NotImplementedException();

    public Errors.Errno SwapUint32(Gvx.IContext ctx, Addr addr, uint value, Usermem.IOOpts opts, out uint old) => throw new NotImplementedException();

    public Errors.Errno CompareAndSwapUint32(Gvx.IContext ctx, Addr addr, uint old, uint value, Usermem.IOOpts opts, out uint prev) => throw new NotImplementedException();

    public Errors.Errno LoadUint32(Gvx.IContext ctx, Addr addr, Usermem.IOOpts opts, out uint value) => throw new NotImplementedException();

    public Errors.Errno MMap(Gvx.IContext ctx, MMapOpts opts, out Addr addr) => throw new NotImplementedException();

    public IAddressSpace? AddressSpace() => As;

    public Errors.Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset) => throw new NotImplementedException();

    public Errors.Errno WithPinnedMappings(Gvx.IContext ctx, Addr addr, long length, Func<Gvx.Safemem.BlockSeq, Errors.Errno> f) => throw new NotImplementedException();
}

/// <summary>A memmap.File over a memfd: DataFD, and MapInternal for the sub-block layer.</summary>
internal sealed class SystrapMemfdFile(int fd) : IFile
{
    private readonly Dictionary<ulong, nint> _maps = [];

    public void IncRef(FileRange fr, uint memCgID) => throw new NotImplementedException();

    public void DecRef(FileRange fr) => throw new NotImplementedException();

    public Errors.Errno MapInternal(FileRange fr, AccessType at, out Gvx.Safemem.BlockSeq bs)
    {
        if (!_maps.TryGetValue(fr.Start, out nint addr))
        {
            long r = Posix.Mmap(0, 0x1000, Abi.Linux.PROT_READ | Abi.Linux.PROT_WRITE, Abi.Linux.MAP_SHARED, fd, (long)fr.Start);
            if (r < 0)
            {
                bs = default;
                return (Errors.Errno)(uint)-r;
            }
            addr = (nint)r;
            _maps[fr.Start] = addr;
        }
        bs = Gvx.Safemem.BlockSeq.Of(Gvx.Safemem.Block.FromSafePointer(addr, (int)fr.Length()));
        return Errors.Errno.NOERRNO;
    }

    public MemoryType MemoryType() => Gvx.MemoryType.WriteBack;

    public Errors.Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotImplementedException();

    public Errors.Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotImplementedException();

    public Errors.Errno DataFD(FileRange fr, out long fd1)
    {
        fd1 = fd;
        return Errors.Errno.NOERRNO;
    }

    public long FD() => fd;
}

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
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "the golden filters and hot syscall list are linux/amd64; SystrapSeccomp builds the host architecture's");
        string[] lines = Golden.Lines("systrapeng", "filters.txt");
        var info = new SystrapSeccomp();
        var vars = new Values();
        vars.SetUint64(SystrapSeccomp.SysmsgThreadPriorityVarName, 1);
        vars.SetUint64(SystrapSeccomp.SelfPIDVarName, 4242);
        // The golden is linux/amd64: build the amd64 rules on every host, as
        // SystrapLinuxArm64GoldenTests builds the arm64 ones.
        ulong[] hot = SystrapSeccomp.HottestSyscallsFor(false)!;
        var prog = new SeccompProgram
        {
            RuleSets = [new RuleSet { Rules = SystrapSeccomp.SyscallFiltersFor(false, vars), Action = SeccompAction.Allow }],
            Options = new ProgramOptions
            {
                DefaultAction = SeccompAction.Trap,
                BadArchAction = SeccompAction.KillProcess,
                HotSyscalls = hot,
                AuditArch = LinuxAbi.AUDIT_ARCH_X86_64,
            },
        };
        Bpf.Instruction[] insns = prog.Build(out _);
        string body = string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"));
        string[] got =
        [
            $"key {info.ConfigKey()}",
            $"hot [{string.Join(" ", hot)}]",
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

    // Go runs one platform per process. The systrap engine leaves its stub and
    // seccomp state in the process for good, which stops the ptrace engine
    // from starting later (and the other way round). So the engine tests run
    // only in a child process of the test binary, which EngineInChildProcess
    // starts with this variable set.
    private const string ChildEnv = "GVX_SYSTRAP_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    private static bool EngineHost => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64;

    [Fact]
    public async Task EngineInChildProcess()
    {
        Assert.SkipUnless(EngineHost, "the systrap Linux engine runs on linux/amd64 only");
        Assert.SkipWhen(InChild, "this is the child process");
        string dll = typeof(SystrapEngineGoldenTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-class", typeof(SystrapEngineGoldenTests).FullName!])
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
        Assert.True(child.ExitCode == 0 && text.Contains("Errors: 0, Failed: 0,", StringComparison.Ordinal), $"systrap engine tests in the child exited {child.ExitCode}:\n{text}");
    }

    /// <summary>Creates the platform, or skips the test when the host cannot run it.</summary>
    internal static SystrapPlatform NewPlatformOrSkip()
    {
        Assert.SkipUnless(EngineHost, "the systrap Linux engine runs on linux/amd64 only");
        Assert.SkipUnless(InChild, $"runs in its own process through {nameof(EngineInChildProcess)}");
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

    [Fact]
    public void EndToEndSubBlocks()
    {
        SystrapPlatform p = NewPlatformOrSkip();
        string[] lines = Golden.Lines("systrapeng", "e2e_subblocks.txt");
        string[] code = lines[0].Split(' ');
        // Address spaces made from here on use the layer (Go: GVX_SYSTRAP_SUBBLOCKS=1).
        bool forced = SubBlockLayer.Forced;
        SubBlockLayer.Forced = true;
        List<string> o;
        try
        {
            o = Scenario(p, H(code[1]), H(code[2]), Convert.FromHexString(code[3]));
        }
        finally
        {
            SubBlockLayer.Forced = forced;
        }
        o.Insert(0, lines[0]);
        Assert.Equal(lines, o);
    }

    private static List<string> Scenario(SystrapPlatform p, ulong codeAddr, ulong stackAddr, byte[] code)
    {
        const ulong page = 0x1000;
        var o = new List<string>();
        // The Go run starts with an empty pool; destroy what earlier tests left.
        while (SubprocessPool.FetchAvailable() is { } idle)
        {
            idle.DestroyIdle();
        }
        int fd = Posix.MemfdCreate("systrap-e2e\0"u8, 0);
        Assert.True(fd >= 0);
        Assert.Equal(0, Posix.Ftruncate(fd, 2 * (long)page));
        Assert.Equal(code.Length, Posix.Pwrite(fd, code, 0));
        var f = new SystrapMemfdFile(fd);
        var ctx = new PtraceHostCtx();
        void MapAll(IAddressSpace a)
        {
            Assert.Null(a.MapFile(new Addr(codeAddr), f, new FileRange(0, page), AccessType.ReadExecute, false));
            Assert.Null(a.MapFile(new Addr(stackAddr), f, new FileRange(page, 2 * page), AccessType.ReadWrite, true));
        }
        o.Add($"platform {p.MapUnit()} {B(p.SupportsAddressSpaceIO())} {B(p.HasCPUNumbers())} {B(p.DetectsCPUPreemption())} {p.MaxUserAddress().Value % page}");
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a1));
        MapAll(a1!);
        var mm = new SystrapMm { As = a1 };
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
        if (SubBlockLayer.Forced)
        {
            // The populate calls of the sub-block layer, in address order.
            string addrs = string.Join(",", mm.Populated.Distinct().Order().Select(X));
            o.Add($"populate {mm.Populated.Count} {addrs}");
        }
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
        void Run()
        {
            for (int i = 0; i < 200; i++)
            {
                ac.Regs.Rip = 0x400000;
                ok &= c.Switch(ctx, mm, ac, 0, out _, out _) is null;
            }
        }
        Run();
        // When the host is loaded, the dispatcher can time out and start a
        // new sysmsg thread, which allocates (in Go too). That is a slow
        // path, so only windows that created no thread count; at least one
        // window must be clean, and its switches must not allocate.
        var sp = (Subprocess)a;
        long best = long.MaxValue;
        int clean = 0;
        for (int window = 0; window < 10 && best != 0; window++)
        {
            long threads = Volatile.Read(ref sp.NumSysmsgThreads);
            long bytes = Alloc.Bytes(Run);
            if (Volatile.Read(ref sp.NumSysmsgThreads) == threads)
            {
                clean++;
                best = Math.Min(best, bytes);
            }
        }
        Assert.True(ok);
        // Not released: EndToEnd counts the pool of released subprocesses.
        Posix.Close(fd);
        Assert.True(clean > 0, "every window started a sysmsg thread");
        Assert.Equal(0, best);
    }

    [Fact]
    public void RefreshSourceForLockdownKeepsTheWorkerOnFailure()
    {
        SystrapPlatform p = NewPlatformOrSkip();
        Exception? err = p.RefreshSourceForLockdown(() => new InvalidOperationException("no landlock"));
        Assert.Equal("systrap: refresh source stub for lockdown: no landlock", err?.Message);
        // The old worker still serves new address spaces.
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? a));
        Assert.NotNull(a);
    }

    [Fact]
    public void PlatformBasics()
    {
        SystrapPlatform p = NewPlatformOrSkip();
        Assert.Equal(Gvx.Gomaxprocs.Gomaxprocs.Base(), p.ConcurrencyCount());
        Assert.Equal(0UL, p.HostBlockSize());
        // The stub lies above the largest guest address, at a random place.
        Assert.True(p.MaxUserAddress().Value < LinuxStub.Start);
        Assert.True(LinuxStub.End <= Gvx.Sentry.Platform.Ptrace.TaskSize.Value);
        Assert.Equal(LinuxStub.Start, LinuxStub.InitProcess);
        SystrapPlatform.Register();
        Assert.Null(Plat.Lookup(SystrapPlatform.Name, out IConstructor? ctor));
        Assert.IsType<SystrapSeccomp>(Assert.Single(ctor!.PrecompiledSeccompInfo()));
        Values? vars = new SystrapSeccomp().Variables();
        Assert.Equal((ulong)Environment.ProcessId, vars!.GetUint64(SystrapSeccomp.SelfPIDVarName));
    }
}
