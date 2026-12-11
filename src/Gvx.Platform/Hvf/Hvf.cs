// Port of pkg/sentry/platform/hvf/hvf.go, vm_other.go, stats_darwin.go, the
// VM lifetime of vm_darwin.go, and entitlement_darwin.go: a macOS
// Hypervisor.framework platform. A 4 KiB Stage-1 table sits over 16 KiB
// Stage-2 host mappings, and an EL1 stub exchanges guest state with the
// Sentry through a shared page.
//
// The engine runs on darwin/arm64. On any other host New returns
// ErrUnsupportedOS, as Go's vm_other.go does.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Gvx.Abi;
using Gvx.Cpuid.Arm64;
using Gvx.Seccomp;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Hvcommon;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Hvf;

public static partial class Hvf
{
    /// <summary>The variable that stops the signed re-execution (envSigned).</summary>
    internal const string EnvSigned = "GVX_HVF_SIGNED";

    private static readonly Lock s_vmMu = new();
    private static VmState? s_vm;
    private static int s_refs;
    private static Exception? s_deathErr;

    /// <summary>Registers the platform type, as Go's package init does. Idempotent.</summary>
    public static void Register() => Platform.Register(PlatformName, new Constructor());

    /// <summary>Whether Hypervisor.framework and every entry point resolved (FrameworkSymbolsLoaded).</summary>
    public static bool FrameworkSymbolsLoaded() => OperatingSystem.IsMacOS() && HvCalls.FrameworkSymbolsLoaded();

    /// <summary>
    /// Creates a platform on the process-wide VM (New). It fails when the VM
    /// cannot exist, for example without the hypervisor entitlement.
    /// </summary>
    public static Exception? New(out HvfPlatform? p)
    {
        p = null;
        if (AcquireVM(out VmState? vm) is { } err)
        {
            return err;
        }
        p = new HvfPlatform(vm!);
        return null;
    }

    /// <summary>Returns the shared VM, creating it on first use (acquireVM).</summary>
    internal static Exception? AcquireVM(out VmState? vm)
    {
        vm = null;
        if (!OperatingSystem.IsMacOS() || RuntimeInformation.ProcessArchitecture != Architecture.Arm64)
        {
            return ErrUnsupportedOS;
        }
        lock (s_vmMu)
        {
            if (s_deathErr is not null)
            {
                return new WrappedError("hvf: previous VM could not be destroyed: " + s_deathErr.Message, s_deathErr);
            }
            if (s_vm is null)
            {
                if (CreateVMWithEntitlement() is { } cerr)
                {
                    return cerr;
                }
                if (NewVMState(out VmState? v) is { } nerr)
                {
                    return ErrorChain.Join(nerr, HvCalls.VMDestroy());
                }
                s_vm = v;
            }
            s_refs++;
            vm = s_vm;
            return null;
        }
    }

    /// <summary>Drops one platform reference and destroys the VM with the last one (releaseVM).</summary>
    internal static Exception? ReleaseVM(VmState v)
    {
        if (!OperatingSystem.IsMacOS())
        {
            return ErrUnsupportedOS;
        }
        lock (s_vmMu)
        {
            s_refs--;
            if (s_refs > 0)
            {
                v.Regions.EvictIdle();
                return null;
            }
            s_vm = null;
            if (v.Shutdown(HvCalls.VMDestroy) is { } err)
            {
                s_deathErr = err;
                return err;
            }
            return null;
        }
    }

    [SupportedOSPlatform("macos")]
    private static Exception? NewVMState(out VmState? v)
    {
        v = null;
        if (HvCalls.DefaultIPABits(out uint bits) is { } e1)
        {
            return e1;
        }
        if (HvCalls.VMMaxVCPUs(out int maxVCPUs) is { } e2)
        {
            return e2;
        }
        if (HvCalls.DefaultFeatureRegisters(out IDRegisters ids) is { } e3)
        {
            return e3;
        }
        if (VmState.NewOn(new HvBackend(), bits, maxVCPUs, out v) is { } e4)
        {
            return e4;
        }
        v!.FeatureIDs = ids;
        v.CalibrateCounter();
        return null;
    }

    /// <summary>
    /// Creates the VM (createVMWithEntitlement). Go then re-executes a signed
    /// copy of the binary once per process when the framework denies it; the
    /// port reports the denial instead (see docs/port/divergences.md).
    /// </summary>
    [SupportedOSPlatform("macos")]
    private static Exception? CreateVMWithEntitlement()
    {
        Exception? err = HvCalls.VMCreate();
        if (err is null)
        {
            return null;
        }
        if (!HvCode(err, out uint code) || (code != HvErrGeneral && code != HvErrDenied))
        {
            return err;
        }
        return ErrorChain.Join(err, SignAndReexec());
    }

    /// <summary>The first step of Go's signAndReexec, which refuses a second signing (signAndReexec).</summary>
    internal static Exception SignAndReexec()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable(EnvSigned)))
        {
            return new Exception($"hvf: {EnvSigned} is set, so the process does not sign itself again");
        }
        return new Exception(
            "hvf: the process lacks the com.apple.security.hypervisor entitlement; sign the host executable with it");
    }

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Exception? err = Hvf.New(out HvfPlatform? p);
            platform = p;
            return err;
        }

        public ISeccompInfo[] PrecompiledSeccompInfo() => [new StaticSeccompInfo { PlatformName = PlatformName }];
    }
}

/// <summary>The platform.Platform on Hypervisor.framework (Platform).</summary>
public sealed class HvfPlatform : IPlatform
{
    internal readonly VmState VM;
    private readonly Lazy<Exception?> _close;

    internal HvfPlatform(VmState vm)
    {
        VM = vm;
        _close = new Lazy<Exception?>(() => Hvf.ReleaseVM(vm));
    }

    /// <summary>Stops this platform's use of the VM, destroying it with the last user. Idempotent.</summary>
    public Exception? Close() => _close.Value;

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public bool HaveGlobalMemoryBarrier() => true;

    /// <summary>
    /// Returns after every vCPU that ran guest code left the guest once
    /// (GlobalMemoryBarrier). It orders guest code only: macOS has no call
    /// that forces a barrier on every thread of a process.
    /// </summary>
    public Exception? GlobalMemoryBarrier()
    {
        VM.MemoryBarrier();
        return null;
    }

    public ulong MapUnit() => Hvf.MapUnitSize;

    public Addr MinUserAddress() => new(Hvf.MinUserAddr);

    public Addr MaxUserAddress() => new(Hvf.MaxUserAddress);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        Exception? err = HvfAddressSpace.New(VM, out HvfAddressSpace? @as);
        addressSpace = @as;
        return err;
    }

    public IContext NewContext(TaskContext ctx) => new HvfContext(this);

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public ISeccompInfo SeccompInfo() => new StaticSeccompInfo { PlatformName = Hvf.PlatformName };

    /// <summary>The vCPU limit of the VM (ConcurrencyCount).</summary>
    public long ConcurrencyCount()
    {
        int n = VM.Concurrency();
        return n > 0 ? n : long.MaxValue;
    }

    public bool HasCPUNumbers() => NoCPUNumbers.HasCPUNumbers();

    public long NumCPUs() => NoCPUNumbers.NumCPUs();

    /// <summary>Whether the VM verified a synchronized guest CNTVCT_EL0 domain for the VDSO.</summary>
    public bool SupportsHostVDSO() => VM.SupportsHostVDSO();

    /// <summary>The guest counter offset, its generation, and whether it is valid (GuestCounterState).</summary>
    public (long Offset, ulong Gen, bool Ok) GuestCounterState() => VM.GuestCounterState();

    /// <summary>The guest CNTVCT_EL0 domain read directly (GuestCycles).</summary>
    public (long Cycles, bool Ok) GuestCycles() => VM.GuestCycles();

    /// <summary>Refreshes the counter offset after host sleep (CheckCounterDrift).</summary>
    public void CheckCounterDrift() => VM.CheckCounterDrift();

    /// <summary>The number of Stage-2 regions the process-wide VM maps now (Stage2RegionCount).</summary>
    public long Stage2RegionCount() => VM.Regions.RegionCount();

    /// <summary>
    /// The CPU features that guests can use (GuestFeatureSet): a host feature
    /// stays only when the guest ID registers report it.
    /// </summary>
    public FeatureSet GuestFeatureSet(FeatureSet host) => host.RestrictToGuestIDRegisters(GuestIDRegisters(VM.FeatureIDs));

    /// <summary>The values that EL0 reads from the AT_HWCAP ID registers (guestIDRegisters).</summary>
    internal static GuestIDRegisters GuestIDRegisters(IDRegisters ids)
    {
        ulong Read(uint crm, uint op2)
        {
            ids.EmulateSysRegRead(new SysRegISS(true, 0, 3, 0, 0, crm, op2), out ulong v);
            return v;
        }
        return new GuestIDRegisters(Read(4, 0), Read(6, 0), Read(6, 1), Read(7, 2));
    }
}

/// <summary>
/// The platform.Context (Context). A Context owns no vCPU; each Switch
/// borrows a worker for one guest run, and every exit copies the full state
/// back into ac.
/// </summary>
internal sealed class HvfContext : IContext
{
    private readonly HvfPlatform _platform;
    private int _interrupted;
    internal readonly ContextHW HW = new();

    internal HvfContext(HvfPlatform p) => _platform = p;

    internal bool InterruptPending => Volatile.Read(ref _interrupted) != 0;

    /// <summary>Consumes a pending interrupt (interrupted.CompareAndSwap(true, false)).</summary>
    internal bool ConsumeInterrupt() => Interlocked.CompareExchange(ref _interrupted, 0, 1) == 1;

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = AccessType.NoAccess;
        if (ConsumeInterrupt())
        {
            return Platform.ErrContextInterrupt;
        }
        if (mm?.AddressSpace() is not HvfAddressSpace @as)
        {
            return Hvf.ErrNoAddressSpace;
        }
        return SwitchContext(ctx, mm, @as, (Arm64Context)ac, out info, out at);
    }

    /// <summary>Runs one guest slice on a pooled vCPU (switchContext).</summary>
    private Exception? SwitchContext(TaskContext ctx, IMemoryManager mm, HvfAddressSpace @as, Arm64Context ac, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = AccessType.NoAccess;
        ulong ptID = @as.PT.ID;
        WorkerPool pool = _platform.VM.Pool;
        if (pool.Acquire(this, ptID, out VcpuWorker? w) is { } err)
        {
            return ErrorChain.Is(err, Hvf.ErrInterruptedWait) ? Platform.ErrContextInterrupt : err;
        }
        // Publish the worker before the request: Interrupt then cancels it or
        // sets the flag that the worker tests before it enters the guest.
        HW.LastWorker = w;
        HW.Worker = w;

        SwitchReq r = HW.Req;
        r.Ctx = ctx;
        r.MM = mm;
        r.C = this;
        r.As = @as;
        r.AC = ac;
        r.Done = false;
        bool woke = w!.Submit(r);
        r.Await(woke);

        HW.Worker = null;
        pool.Release(w, ptID);

        info = r.Info;
        at = r.At;
        Exception? rerr = r.Err;
        r.Ctx = null;
        r.MM = null;
        r.C = null;
        r.As = null;
        r.AC = null;
        r.Info = null;
        r.Err = null;
        return rerr;
    }

    /// <summary>Every exit copies the full state into ac, so there is nothing to pull (PullFullState).</summary>
    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac) => null;

    public void FullStateChanged()
    {
    }

    /// <summary>Sets the flag before the cancel, so the worker never misses it (Interrupt).</summary>
    public void Interrupt()
    {
        Volatile.Write(ref _interrupted, 1);
        HW.Cancel();
    }

    public void Preempt() => Interrupt();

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
