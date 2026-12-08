// Port of pkg/sentry/platform/whpx/whpx.go: a platform on the Windows
// Hypervisor Platform (WinHvPlatform.dll) for windows/amd64 and
// windows/arm64.
//
// The partition runs only application code. Each virtual processor starts in
// long mode on amd64 and at EL1 on arm64 with a generated stub. A system call
// or a fault enters the stub, which spills the registers into a per-processor
// CommPage and exits to the host. The Sentry reads the CommPage, runs the
// system call, and resumes the stub.
//
// Go selects the architecture at build time from GOARCH. The port selects it
// at run time from the process architecture, and tests may override it.

using System.Runtime.InteropServices;
using Gvx.Seccomp;
using Gvx.Sentry.Platform.Hvcommon;
using ArchKind = Gvx.Sentry.Arch.Arch;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    /// <summary>The registration key (PlatformName).</summary>
    public const string PlatformName = "whpx";

    /// <summary>Whether the process runs on arm64: Go's runtime.GOARCH == "arm64".</summary>
    internal static readonly bool HostArm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    /// <summary>Registers the platform type, as Go's package init does. Idempotent.</summary>
    public static void Register() => Platform.Register(PlatformName, new Constructor());

    /// <summary>Creates a platform with default options (New).</summary>
    public static Exception? New(out WhpxPlatform? p) => NewWithOptions(new WhpxOptions(), out p);

    /// <summary>
    /// Creates a platform (NewWithOptions). It fails closed: a host that cannot
    /// run the partition, including every non-Windows host, returns an error
    /// that wraps ErrUnsupported or the failing call.
    /// </summary>
    public static Exception? NewWithOptions(WhpxOptions opts, out WhpxPlatform? p)
    {
        p = null;
        if (CheckPageSize(Gvx.HostArch.PageSize) is { } err)
        {
            return err;
        }
        if (NewBackend(out IBackend? be) is { } berr)
        {
            return berr;
        }
        return WhpxPlatform.NewPlatform(be!, opts, out p);
    }

    /// <summary>Verifies that the Sentry page size equals the partition page size (checkPageSize).</summary>
    internal static Exception? CheckPageSize(ulong sentryPage)
    {
        if (sentryPage != PageSize)
        {
            return new WrappedError(
                $"{ErrUnsupported.Message}: the Sentry page size is {sentryPage} bytes and the partition maps {PageSize}-byte pages",
                ErrUnsupported);
        }
        return null;
    }

    /// <summary>Verifies that the host can run the partition (checkHost).</summary>
    internal static Exception? CheckHost(bool arm64, HostFeatures f)
    {
        if (!f.HypervisorPresent)
        {
            return new WrappedError($"{ErrUnsupported.Message}: the hypervisor is not present", ErrUnsupported);
        }
        if (!arm64)
        {
            // The floating-point state moves through the XSAVE state calls.
            if ((f.XsaveFeatures & XsaveFeatXsave) == 0)
            {
                return new WrappedError(
                    $"{ErrUnsupported.Message}: WHvCapabilityCodeProcessorXsaveFeatures does not report XsaveSupport", ErrUnsupported);
            }
            return null;
        }
        const uint minBuild = 26100, minUBR = 3915;
        if (f.WindowsBuild < minBuild || (f.WindowsBuild == minBuild && f.WindowsUBR < minUBR))
        {
            return new WrappedError(
                $"{ErrUnsupported.Message}: windows/arm64 needs build {minBuild}.{minUBR} or newer, found {f.WindowsBuild}.{f.WindowsUBR}",
                ErrUnsupported);
        }
        if (!f.Arm64Support)
        {
            return new WrappedError($"{ErrUnsupported.Message}: WHvCapabilityCodeFeatures does not report Arm64Support", ErrUnsupported);
        }
        return null;
    }

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Exception? err = Whpx.New(out WhpxPlatform? p);
            platform = p;
            return err;
        }

        public ISeccompInfo[] PrecompiledSeccompInfo() => [new StaticSeccompInfo { PlatformName = PlatformName }];
    }
}

/// <summary>Platform options (Go: Options). The internal members are the test hooks of Go's unexported fields.</summary>
public sealed class WhpxOptions
{
    /// <summary>
    /// Runs on every Switch on the thread that runs guest code, to bind a
    /// restricted token. It must be cheap and idempotent.
    /// </summary>
    public Func<Exception?>? ThreadInit { get; set; }

    // The processor count of the partition (processors).
    internal int Processors;

    // The host XSAVE layout and the Sentry image size (xsaveLayout, fpLimit).
    internal XsaveLayout? XsaveLayout;
    internal int FpLimit;

    internal bool SkipHaltProbe;
    internal bool SkipCounterCalib;

    internal Func<ulong>? HostCounter;
    internal Action? CounterCalibWait;

    // Port-only test hooks: Go fixes these at build time or reads the host
    // CPU. Null means the host value.
    internal bool? Arm64;
    internal uint? CpuPABits;
    internal bool? HostFSGSBase;
    internal int? NumCPU;
}

/// <summary>The platform.Platform on the Windows Hypervisor Platform (Platform).</summary>
public sealed partial class WhpxPlatform : IPlatform
{
    internal readonly IBackend Be;
    internal readonly WhpxOptions Opts;
    internal readonly bool Arm64;
    internal readonly int VpCount;
    internal readonly PartitionInfo Info;

    /// <summary>amd64 guests run with CR4.FSGSBASE, so the stubs save and restore FS_BASE and GS_BASE.</summary>
    internal readonly bool Fsgsbase;

    // The startup HLT probe confirmed that WHP resumes past HLT without
    // register writes; HaltExitAtInsn records whether halt exits report the
    // HLT address rather than the next one.
    internal bool HaltAutoResume;
    internal bool HaltExitAtInsn;

    internal readonly GuestVector Vec;
    internal readonly int FpSize;
    internal readonly uint GpaBits;
    internal readonly ulong GpaEnd;
    internal GpaAllocator? Gpa;
    internal MemoryMap? Mem;
    internal PtPool? Pool;
    internal KernelRegion? Kernel;

    private long _nextASID;
    private long _icGen;
    private long _icFlushed;

    /// <summary>Guards the fields below and the Busy flag of every processor; the monitor of its condition.</summary>
    internal readonly object Mu = new();
    private List<Vcpu> _vps = [];
    private readonly List<uint> _freeIdx = [];
    private bool _creating;
    private bool _closed;
    private AcquireWaiter? _waitHead;
    private AcquireWaiter? _waitTail;
    private int _waiters;

    private int _closing;

    /// <summary>Keeps page-table memory alive while an address space uses it.</summary>
    internal readonly ReaderWriterLockSlim TablesMu = new(LockRecursionPolicy.NoRecursion);
    internal bool TablesFreed;

    private WhpxPlatform(IBackend be, WhpxOptions opts, bool arm64, PartitionInfo info, bool fsgsbase, GuestVector vec, int fpSize, uint gpaBits)
    {
        Be = be;
        Opts = opts;
        Arm64 = arm64;
        VpCount = (int)info.VpCount;
        Info = info;
        Fsgsbase = fsgsbase;
        Vec = vec;
        FpSize = fpSize;
        GpaBits = gpaBits;
        GpaEnd = 1UL << (int)gpaBits;
        _icGen = 1;
    }

    internal List<Vcpu> VPs => _vps;

    internal bool Closing => Volatile.Read(ref _closing) != 0;

    internal ulong NextASID() => (ulong)Interlocked.Increment(ref _nextASID);

    internal ulong ICGen => (ulong)Interlocked.Read(ref _icGen);

    internal ulong ICFlushed => (ulong)Interlocked.Read(ref _icFlushed);

    internal void BumpICGen() => Interlocked.Increment(ref _icGen);

    /// <summary>Builds a platform on a backend; closes the partition on failure (newPlatform).</summary>
    internal static Exception? NewPlatform(IBackend be, WhpxOptions opts, out WhpxPlatform? pOut)
    {
        pOut = null;
        bool arm64 = opts.Arm64 ?? Whpx.HostArm64;
        if (be.Features(out HostFeatures feats) is { } ferr)
        {
            return new WrappedError("whpx: query capabilities: " + ferr.Message, ferr);
        }
        if (Whpx.CheckHost(arm64, feats) is { } herr)
        {
            return herr;
        }

        int vpCount = opts.Processors;
        if (vpCount <= 0)
        {
            vpCount = Math.Min(Math.Max(opts.NumCPU ?? Environment.ProcessorCount, 1), Whpx.MaxVPs);
        }
        uint cpuPABits = opts.CpuPABits ?? Whpx.HostCPUPABits(arm64);
        PartitionConfig cfg = new((uint)vpCount, Whpx.SelectGPABits(arm64, feats.PhysicalAddressBits, cpuPABits), 0, 0);
        int fpSize = ArchKind.FPSIMDBodySize;
        GuestVector vec = default;
        if (!arm64)
        {
            XsaveLayout? layout = opts.XsaveLayout;
            int fpLimit = opts.FpLimit;
            if (layout is null)
            {
                (layout, fpLimit) = Whpx.HostVectorState();
            }
            vec = Whpx.SelectGuestVector(feats.XsaveFeatures, layout, fpLimit);
            cfg.XsaveFeatures = vec.XsaveFeatures;
            cfg.ClearProcFeatures = vec.ClearProcFeatures;
            fpSize = vec.ImageSize;
        }
        if (be.CreatePartition(cfg, out PartitionInfo info) is { } cerr)
        {
            return new WrappedError("whpx: create partition: " + cerr.Message, cerr);
        }
        uint gpaBits = Whpx.SelectGPABits(arm64, info.PhysicalAddressBits, cpuPABits);
        bool fsgsbase = !arm64 && feats.FsgsbaseSupport && (opts.HostFSGSBase ?? Whpx.HostSupportsFSGSBase(arm64));
        WhpxPlatform p = new(be, opts, arm64, info, fsgsbase, vec, fpSize, gpaBits);
        Exception? err = p.Init();
        if (err is not null)
        {
            return ErrorChain.Join(err, p.Teardown());
        }
        pOut = p;
        return null;
    }

    private Exception? Init()
    {
        if (!Arm64)
        {
            ulong missing = Whpx.MissingFeatures(Vec.Xcr0, Info.XsaveFeatures);
            if (missing != 0)
            {
                return new Exception($"whpx: the partition dropped XSAVE features 0x{missing:x} that XCR0 0x{Vec.Xcr0:x} needs");
            }
        }

        Whpx.ArchInit(Arm64);
        Gpa = new GpaAllocator(Whpx.GpaWindowBase, Whpx.GpaTableEnd);
        Mem = new MemoryMap(Be, Whpx.GpaTableEnd, GpaEnd);
        Pool = new PtPool(Be, Gpa);
        if (KernelRegion.Build(Be, Gpa, Pool, Arm64, Fsgsbase, VpCount, out Kernel) is { } kerr)
        {
            return new WrappedError("whpx: build kernel region: " + kerr.Message, kerr);
        }
        for (int i = VpCount - 1; i >= 0; i--)
        {
            _freeIdx.Add((uint)i);
        }
        if ((!Arm64 || !Opts.SkipCounterCalib) && _freeIdx.Count > 0)
        {
            // Bring-up checks the XSAVE layout on amd64, probes HLT
            // auto-advance, and calibrates the guest counter offset. VP 0
            // stays in VPs so the first Switch avoids recreating it.
            uint index = _freeIdx[^1];
            _freeIdx.RemoveAt(_freeIdx.Count - 1);
            if (Vcpu.New(this, index, out Vcpu? v) is { } verr)
            {
                _freeIdx.Add(index);
                return verr;
            }
            if (!Arm64 && !Opts.SkipHaltProbe && ProbeHaltAutoResume(v!))
            {
                if (v!.Destroy() is { } derr)
                {
                    _freeIdx.Add(index);
                    return derr;
                }
                if (Vcpu.New(this, index, out v) is { } nerr)
                {
                    _freeIdx.Add(index);
                    return nerr;
                }
            }
            if (!Opts.SkipCounterCalib)
            {
                CalibrateCounter(v!);
            }
            _vps.Add(v!);
            if (!Opts.SkipCounterCalib && SupportsHostVDSO() && _freeIdx.Count > 0)
            {
                // Verify a second processor at startup, so hosts with
                // unsynchronized per-VP counters fail closed.
                uint idx1 = _freeIdx[^1];
                _freeIdx.RemoveAt(_freeIdx.Count - 1);
                if (Vcpu.New(this, idx1, out Vcpu? v1) is { } v1err)
                {
                    _freeIdx.Add(idx1);
                    return v1err;
                }
                _vps.Add(v1!);
            }
        }
        return null;
    }

    /// <summary>Advances icFlushed to at least gen after IC IALLUIS completes (noteICFlushed).</summary>
    internal void NoteICFlushed(ulong gen)
    {
        while (true)
        {
            long cur = Interlocked.Read(ref _icFlushed);
            if ((ulong)cur >= gen)
            {
                return;
            }
            if (Interlocked.CompareExchange(ref _icFlushed, (long)gen, cur) == cur)
            {
                return;
            }
        }
    }

    /// <summary>Releases the resources of a platform whose processors are stopped (teardown).</summary>
    internal Exception? Teardown()
    {
        TablesMu.EnterWriteLock();
        TablesFreed = true;
        TablesMu.ExitWriteLock();
        List<Exception?> errs = [];
        foreach (Vcpu v in _vps)
        {
            errs.Add(v.Destroy());
        }
        _vps = [];
        if (Mem is not null)
        {
            errs.Add(Mem.Close());
        }
        if (Kernel is not null)
        {
            errs.Add(Kernel.Release(Be, Gpa!));
        }
        if (Pool is not null)
        {
            errs.Add(Pool.Release());
        }
        errs.Add(Be.ClosePartition());
        return ErrorChain.Join([.. errs]);
    }

    /// <summary>Stops every processor and deletes the partition, waiting for running Switch calls (Close).</summary>
    public Exception? Close()
    {
        List<Vcpu> vps;
        lock (Mu)
        {
            if (_closed)
            {
                return null;
            }
            _closed = true;
            Volatile.Write(ref _closing, 1);
            WakeAllWaitersLocked(Whpx.ErrClosed);
            Monitor.PulseAll(Mu);
            while (_creating)
            {
                Monitor.Wait(Mu);
            }
            vps = [.. _vps];
        }

        // A processor in the guest leaves after the cancel; a later entry sees
        // the closing flag and returns.
        foreach (Vcpu v in vps)
        {
            v.KickAndWait();
        }
        lock (Mu)
        {
            while (AnyBusy(vps))
            {
                Monitor.Wait(Mu);
            }
            _vps = [];
        }

        List<Exception?> errs = [];
        foreach (Vcpu v in vps)
        {
            errs.Add(v.Destroy());
        }
        errs.Add(Teardown());
        return ErrorChain.Join([.. errs]);
    }

    private static bool AnyBusy(List<Vcpu> vps)
    {
        foreach (Vcpu v in vps)
        {
            if (v.Busy)
            {
                return true;
            }
        }
        return false;
    }

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public bool HaveGlobalMemoryBarrier() => true;

    /// <summary>
    /// Cancels every processor that runs guest code and waits until each left
    /// its Switch (GlobalMemoryBarrier). The order comes from the atomics on
    /// InGuest and Epoch, not from the cancel.
    /// </summary>
    public Exception? GlobalMemoryBarrier()
    {
        Be.FlushProcessWriteBuffers();
        List<Vcpu> vps;
        lock (Mu)
        {
            vps = [.. _vps];
        }
        foreach (Vcpu v in vps)
        {
            v.KickRunning();
        }
        foreach (Vcpu v in vps)
        {
            v.KickAndWait();
        }
        return null;
    }

    /// <summary>One fault maps up to 2 MiB (MapUnit).</summary>
    public ulong MapUnit() => 2 << 20;

    public Addr MinUserAddress() => new(Whpx.MinUserAddr);

    public Addr MaxUserAddress() => new(MaxUser());

    internal ulong MaxUser() => Arm64 ? Whpx.MaxUserAddrA64 : Whpx.MaxUserAddrX64;

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        Exception? err = WhpxAddressSpace.New(this, out WhpxAddressSpace? @as);
        addressSpace = @as;
        return err;
    }

    public IContext NewContext(TaskContext ctx) => new WhpxContext(this);

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public ISeccompInfo SeccompInfo() => new StaticSeccompInfo { PlatformName = Whpx.PlatformName };

    /// <summary>The processor count of the partition (ConcurrencyCount).</summary>
    public long ConcurrencyCount() => VpCount;

    public bool HasCPUNumbers() => NoCPUNumbers.HasCPUNumbers();

    public long NumCPUs() => NoCPUNumbers.NumCPUs();
}
