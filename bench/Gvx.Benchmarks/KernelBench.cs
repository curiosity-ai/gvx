using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Time;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using OS = Gvx.Abi.OS;
using IArchContext = Gvx.Sentry.Arch.IArchContext;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using MemutilPkg = Gvx.Memutil.Memutil;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using PlatformPkg = Gvx.Sentry.Platform.Platform;
using TaskContext = Gvx.IContext;
using TmpfsType = Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType;
using VDSO = Gvx.Sentry.Loader.VDSO;
using Vdso = Gvx.Sentry.Loader.Vdso;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_kernel_test.go: a kernel with one created (not
// started) init task on a fake platform. Each invocation repeats its
// operation 1024 times, as in Go.

[Config(typeof(PortConfig))]
public class KernelBench
{
    private KernelT _k = null!;
    private KTask _t = null!;
    private FDTable _fdt = null!;
    private FileDescription _r = null!;
    private TaskContext _sctx = null!;
    private PIDNamespace _root = null!;
    private TimerID _timer;
    private SyscallArguments _seccompArgs;
    private static readonly SignalSet s_usr1 = Linux.SignalSetOf(new Signal(Linux.SIGUSR1));

    /// <summary>Builds a kernel with a created init task (Go: kernelBenchSetup).</summary>
    internal static (KernelT K, KTask T) Setup(Func<UserNamespace, Gvx.Sentry.Inet.Namespace>? netns = null)
    {
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        if (SyscallTable.Lookup(OS.Linux, Sentry.Arch.Arch.AMD64) is null)
        {
            SyscallTable.Register(new SyscallTable { OS = OS.Linux, Arch = Sentry.Arch.Arch.AMD64 });
        }
        MemutilPkg.CreateMemFD("kernel-bench", 0, out long memfd);
        if (MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile");
        }
        var k = new KernelT(new BenchPlatform());
        k.SetMemoryFile(mf!);
        if (Vdso.PrepareVDSO(mf!, out VDSO? vdso) != Errno.NOERRNO ||
            mf!.Allocate(4096, new AllocOpts { Kind = MemoryKind.System }, out var fr) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("vdso");
        }
        var tk = new Timekeeper();
        var parameters = new VDSOParamPage(mf, fr);
        tk.SetClocks(new CalibratedClocks(false), parameters);
        var userNS = UserNamespace.NewRootUserNamespace();
        var creds = Credentials.NewRootCredentials(userNS);
        if (k.Init(new InitKernelArgs
        {
            FeatureSetAmd64 = Gvx.Cpuid.Amd64.Cpuid.HostFeatureSet(),
            Timekeeper = tk,
            RootUserNamespace = userNS,
            ApplicationCores = 4,
            Vdso = vdso,
            VdsoParams = parameters,
            RootUTSNamespace = new UTSNamespace("host", "domain", userNS),
            RootIPCNamespace = new IPCNamespace(userNS),
            RootPIDNamespace = PIDNamespace.NewRoot(userNS),
            RootNetworkNamespace = netns?.Invoke(userNS),
            MaxFDLimit = KernelConsts.MaxFdLimit,
        }) is { } ierr)
        {
            throw new InvalidOperationException(ierr);
        }
        var sctx = k.SupervisorContext();
        var vfsObj = k.VFS();
        vfsObj.MustRegisterFilesystemType("tmpfs", new TmpfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        if (vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", new MountOptions(), k, out var mntns) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mntns");
        }
        var root = mntns!.Root(sctx);
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/init"u8) };
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_CREAT | Linux.O_WRONLY), Mode = (FileMode)493 };
        if (vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out var initFD) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("open");
        }
        initFD!.Write(sctx, IOSequence.OfBytes(Elf()), default, out _);
        initFD.DecRef(sctx);
        root.DecRef(sctx);
        var fdTable = k.NewFDTable();
        if (k.CreateProcess(new CreateProcessArgs
        {
            Filename = "/init",
            Argv = ["/init"],
            WorkingDirectory = "/",
            Credentials = creds,
            FDTable = fdTable,
            MountNamespace = mntns,
            Limits = new LimitSet(),
            MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
            UTSNamespace = k.RootUTSNamespace()!,
            IPCNamespace = k.RootIPCNamespace()!,
            PIDNamespace = k.RootPIDNamespace(),
            Origin = TaskOrigin.OriginExec,
        }, out var tg, out _) is { } cerr)
        {
            throw new InvalidOperationException(cerr);
        }
        fdTable.DecRef(sctx);
        return (k, tg!.Leader()!);
    }

    private static byte[] Elf()
    {
        var b = new byte[120];
        new byte[] { 0x7f, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1 }.CopyTo(b, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(18), 62);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(24), 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(32), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(52), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(54), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), 1);
        var ph = b.AsSpan(64);
        BinaryPrimitives.WriteUInt32LittleEndian(ph, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 5);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[16..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[24..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[32..], 120);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[40..], 120);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[48..], 0x10000);
        return b;
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        (_k, _t) = Setup();
        _sctx = _k.SupervisorContext();
        if (Pipefs.NewConnectedPipeFDs(_sctx, _k.PipeMount()!, 0, out var r, out var w) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("pipe");
        }
        _r = r!;
        _fdt = _t.FDTable()!;
        if (_fdt.NewFDs(_sctx, 0, [r!, w!], default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("fds");
        }
        _t.SetSignalMask(s_usr1);
        _root = _k.RootPIDNamespace();
        var prog = Gvx.Bpf.Bpf.Compile(
        [
            Gvx.Bpf.Bpf.Stmt(Gvx.Bpf.Bpf.Ld | Gvx.Bpf.Bpf.Abs | Gvx.Bpf.Bpf.W, 0),
            Gvx.Bpf.Bpf.Jump(Gvx.Bpf.Bpf.Jmp | Gvx.Bpf.Bpf.Jeq | Gvx.Bpf.Bpf.K, 62, 0, 3),
            Gvx.Bpf.Bpf.Stmt(Gvx.Bpf.Bpf.Ld | Gvx.Bpf.Bpf.Abs | Gvx.Bpf.Bpf.W, 24),
            Gvx.Bpf.Bpf.Jump(Gvx.Bpf.Bpf.Jmp | Gvx.Bpf.Bpf.Jeq | Gvx.Bpf.Bpf.K, (uint)Linux.SIGUSR1, 0, 1),
            Gvx.Bpf.Bpf.Stmt(Gvx.Bpf.Bpf.Ret | Gvx.Bpf.Bpf.K, Linux.SECCOMP_RET_ERRNO | 1),
            Gvx.Bpf.Bpf.Stmt(Gvx.Bpf.Bpf.Ret | Gvx.Bpf.Bpf.K, Linux.SECCOMP_RET_ALLOW),
        ], false);
        if (_t.AppendSyscallFilter(SyscallFilter.NewSyscallFilter(prog), false) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("seccomp");
        }
        _seccompArgs[0] = new SyscallArgument(1);
        _seccompArgs[1] = new SyscallArgument((ulong)Linux.SIGUSR1);
        if (_t.IntervalTimerCreate(_k.MonotonicClock(), new Sigevent { Notify = Linux.SIGEV_NONE }, out _timer) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("timer_create");
        }
    }

    [Benchmark(Description = "Kernel/SignalSendDequeue")]
    public void SignalSendDequeue()
    {
        var info = new SignalInfo { Signo = (int)Linux.SIGUSR1, Code = (int)Linux.SI_TKILL };
        for (int j = 0; j < 1024; j++)
        {
            if (_t.SendSignal(info) != Errno.NOERRNO || _t.Sigtimedwait(s_usr1, 0, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("signal");
            }
        }
    }

    [Benchmark(Description = "Kernel/FDTableGet")]
    public void FDTableGet()
    {
        for (int j = 0; j < 1024; j++)
        {
            _fdt.Get(j & 1, out _)!.DecRef(_sctx);
        }
    }

    [Benchmark(Description = "Kernel/FDTableSet")]
    public void FDTableSet()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (_fdt.NewFDAt(_sctx, 5, _r, new FDFlags((j & 1) != 0), out var old) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("set");
            }
            old?.DecRef(_sctx);
        }
    }

    [Benchmark(Description = "Kernel/TimerArmDisarm")]
    public void TimerArmDisarm()
    {
        var arm = new Itimerspec { Value = new Timespec { Sec = 1 } };
        for (int j = 0; j < 1024; j++)
        {
            if (_t.IntervalTimerSettime(_timer, arm, false, out _) != Errno.NOERRNO ||
                _t.IntervalTimerSettime(_timer, default, false, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("settime");
            }
        }
    }

    [Benchmark(Description = "Kernel/SeccompEvaluate")]
    public void SeccompEvaluate()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (_t.EvaluateSyscallFilters(62, _seccompArgs, new Addr(0x400000)) != (Linux.SECCOMP_RET_ERRNO | 1))
            {
                throw new InvalidOperationException("bad verdict");
            }
        }
    }

    [Benchmark(Description = "Kernel/SeccompCached")]
    public void SeccompCached()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (_t.EvaluateSyscallFilters(39, _seccompArgs, new Addr(0x400000)) != Linux.SECCOMP_RET_ALLOW)
            {
                throw new InvalidOperationException("bad verdict");
            }
        }
    }

    [Benchmark(Description = "Kernel/TaskWithID")]
    public void TaskWithID()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (_root.TaskWithID(1 + (j & 1)) is null && (j & 1) == 0)
            {
                throw new InvalidOperationException("no task");
            }
        }
    }

    private sealed class BenchPlatform : IPlatform
    {
        public bool SupportsAddressSpaceIO() => false;

        public bool DetectsCPUPreemption() => false;

        public bool HaveGlobalMemoryBarrier() => false;

        public ulong MapUnit() => 0;

        public Addr MinUserAddress() => new(4096);

        public Addr MaxUserAddress() => new(0x0000_7fff_ffff_f000);

        public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
        {
            addressSpace = new BenchAS();
            return null;
        }

        public PlatformContext NewContext(TaskContext ctx) => new BenchCtx();

        public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

        public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

        public Exception? GlobalMemoryBarrier() => null;

        public ISeccompInfo SeccompInfo() => new StaticSeccompInfo { PlatformName = "bench" };

        public long ConcurrencyCount() => long.MaxValue;

        public bool HasCPUNumbers() => false;

        public long NumCPUs() => NoCPUNumbers.NumCPUs();
    }

    private sealed class BenchCtx : PlatformContext
    {
        public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
        {
            info = null;
            at = default;
            return PlatformPkg.ErrContextInterrupt;
        }

        public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac) => null;

        public void FullStateChanged()
        {
        }

        public void Interrupt()
        {
        }

        public void Preempt()
        {
        }

        public void Release()
        {
        }

        public void PrepareSleep()
        {
        }

        public void PrepareUninterruptibleSleep()
        {
        }

        public void PrepareStop()
        {
        }

        public void PrepareExecve()
        {
        }

        public void PrepareExit()
        {
        }

        public int LastCPUNumber() => NoCPUNumbers.LastCPUNumber();
    }

    private sealed class BenchAS : IAddressSpace
    {
        public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit) => null;

        public void Unmap(Addr addr, ulong length)
        {
        }

        public void Release()
        {
        }

        public void PreFork()
        {
        }

        public void PostFork()
        {
        }

        public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm) => null;

        public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm) => null;

        public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

        public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

        public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

        public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

        public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

        public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
    }
}
