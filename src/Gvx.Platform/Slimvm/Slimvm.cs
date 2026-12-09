// Port of pkg/sentry/platform/slimvm/slimvm.go: the platform type, its
// constructor, and registration.
//
// The guest entry (bluepill, ring0 SwitchToUser) is Go assembly that runs
// the Sentry itself in guest mode. The port keeps the host side over
// ISlimvmHost: on /dev/slimvm (LinuxSlimvmHost) it sets up the machine,
// creates vCPUs, and builds page tables, but Switch reports that guest entry
// is not ported (see docs/port/divergences.md).

using System.Text;
using Gvx.Abi;
using Gvx.Fd;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Sentry.Hostmm;
using Gvx.Timing;
using R0 = Gvx.Ring0.Amd64.Ring0;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>A SlimVM-based platform (SlimVM).</summary>
public sealed class SlimvmPlatform : IPlatform
{
    private readonly UseHostProcessMemoryBarrier _barrier;

    internal readonly Machine Machine;

    internal SlimvmPlatform(Machine machine, HostMemBarrier barrier)
    {
        Machine = machine;
        _barrier = new UseHostProcessMemoryBarrier(barrier);
    }

    public bool SupportsAddressSpaceIO() => false;

    /// <summary>Address spaces are not scheduled cooperatively (CooperativelySchedulesAddressSpace).</summary>
    public bool CooperativelySchedulesAddressSpace() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public bool HaveGlobalMemoryBarrier() => _barrier.HaveGlobalMemoryBarrier();

    public Exception? GlobalMemoryBarrier() => _barrier.GlobalMemoryBarrier();

    /// <summary>16 MiB: MapFile creates page table entries greedily (MapUnit).</summary>
    public ulong MapUnit() => 16 << 20;

    public Addr MinUserAddress() => new(Gvx.HostArch.PageSize);

    public Addr MaxUserAddress() => new(R0.MaximumUserAddress);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        PageTables pageTables = PageTables.NewWithUpper(new SlimvmAllocator(), Machine.UpperSharedPageTables, R0.KernelStartAddress);
        addressSpace = new SlimvmAddressSpace(Machine, pageTables);
        return null;
    }

    public IContext NewContext(TaskContext ctx) => new SlimvmContext(Machine);

    public long ConcurrencyCount() => Machine.MaxVCPUs;

    /// <summary>Takes and drops the machine lock (HealthCheck).</summary>
    public void HealthCheck()
    {
        Machine.Mu.RLock();
        Machine.Mu.RUnlock();
    }

    public bool HasCPUNumbers() => NoCPUNumbers.HasCPUNumbers();

    public long NumCPUs() => NoCPUNumbers.NumCPUs();

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public ISeccompInfo SeccompInfo() => SlimvmSeccomp.SeccompInfo();
}

public static partial class Slimvm
{
    /// <summary>The registration key.</summary>
    public const string PlatformName = "slimvm";

    /// <summary>The host the engine runs on; tests install a scripted one.</summary>
    internal static ISlimvmHost Host = DefaultHost();

    /// <summary>The host of this process: LinuxSlimvmHost on Linux.</summary>
    internal static ISlimvmHost DefaultHost() => OperatingSystem.IsLinux() ? new LinuxSlimvmHost() : null!;

    /// <summary>The device of the last New (slimvmFD, slimvmFile).</summary>
    internal static int SlimvmFD;

    internal static FD? SlimvmFile;

    private static readonly Lock GlobalMu = new();
    private static bool _globalDone;
    private static Exception? _globalErr;
    private static int _registered;

    /// <summary>Test hooks that see the ring0 kernel and the kernel page tables as newMachine creates them.</summary>
    internal static Action<Machine>? OnKernelInit;

    /// <summary>Registers the platform type (init). Idempotent.</summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref _registered, 1) != 0)
        {
            return;
        }
        Platform.Register(PlatformName, new Constructor());
    }

    /// <summary>The sandbox id for the module: the first eight bytes in hex, or zero (part of New).</summary>
    internal static long ParseSandboxID(string sandboxID)
    {
        byte[] b = Encoding.UTF8.GetBytes(sandboxID);
        _ = Gvx.GoText.TryParseInt(b.AsSpan(0, Math.Min(8, b.Length)), 16, out long sid);
        return sid;
    }

    /// <summary>Creates the platform on an open /dev/slimvm (New).</summary>
    public static Exception? New(Options opts, out SlimvmPlatform? k)
    {
        k = null;
        Task<HostMemBarrier> mbCh = Hostmm.Hostmm.Probe(true);
        SlimvmFile = opts.DeviceFile ?? throw new InvalidOperationException("slimvm: no device file");
        SlimvmFD = (int)SlimvmFile.FD;
        lock (GlobalMu)
        {
            if (!_globalDone)
            {
                if (OperatingSystem.IsLinux() && Host is LinuxSlimvmHost)
                {
                    Kvm.LinuxKvmHost.InstallXGetBv();
                }
                EnsureDummyBytes();
                // Go drops the error of updateGlobalOnce.
                _ = UpdateGlobalOnce();
                _globalDone = true;
            }
        }
        if (_globalErr is not null)
        {
            return _globalErr;
        }
        opts.StartupTimer.Reached("slimvm global state initialized");
        long sid = ParseSandboxID(opts.SandboxID);
        if (Machine.New(sid, opts.ApplicationCores, opts.StartupTimer, out Machine? machine) is { } err)
        {
            return err;
        }
        opts.StartupTimer.Reached("slimvm machine created");
        opts.StartupTimer.Reached("waiting for membarrier");
        HostMemBarrier memBarrier = mbCh.GetAwaiter().GetResult();
        opts.StartupTimer.Reached("host membarrier probed");
        k = new SlimvmPlatform(machine!, memBarrier);
        return null;
    }

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Exception? err = Slimvm.New(opts, out SlimvmPlatform? k);
            platform = k;
            return err;
        }

        public ISeccompInfo[] PrecompiledSeccompInfo() => SlimvmSeccomp.PrecompiledSeccompInfo();
    }

    /// <summary>Restores the process-wide state of the package, for tests that boot machines over a scripted host.</summary>
    internal static void ResetForTest(ISlimvmHost host)
    {
        Host = host;
        _globalDone = false;
        _globalErr = null;
        PhysicalRegions = [];
        HasGuestPCID = false;
        PcidCache.Clear();
        VcpusBySelf.Clear();
        SlimvmFD = 0;
        SlimvmFile = null;
        OnKernelInit = null;
    }
}
