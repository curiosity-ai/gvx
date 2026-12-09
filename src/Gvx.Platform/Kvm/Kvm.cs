// Port of pkg/sentry/platform/kvm/kvm.go, config.go, machine_nocgo_xplat.go,
// mmap_defer_amd64_nocgo_xplat.go, mmap_slots_xplat.go, and the ioeventfd
// mapping of ioeventfd.go: the platform type, its constructor, and the
// deferred mmap trap of the gvx build.
//
// The guest entry (bluepill, ring0 SwitchToUser) is Go assembly that runs
// the Sentry itself in guest mode. The port keeps the host side over
// IKvmHost: on /dev/kvm (LinuxKvmHost) it creates the VM, the vCPUs, the
// memory slots, and the page tables, but Switch reports that guest entry is
// not ported (see docs/port/divergences.md).

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Timing;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Seccomp;
using MmapfilterPkg = Gvx.Sentry.Platform.Kvm.Mmapfilter.Mmapfilter;
using Gvx.Sentry.Hostmm;
using R0 = Gvx.Ring0.Amd64.Ring0;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>Configuration of one platform instance (Config).</summary>
public sealed class KvmConfig
{
    public long ApplicationCores { get; set; }

    public bool UseCPUNums { get; set; }

    public Gvx.Timing.Timer? StartupTimer { get; set; }

    public PinRing? PinRing { get; set; }

    public ulong TSCOffset { get; set; }
}

/// <summary>A KVM-based platform (KVM).</summary>
public sealed class KvmPlatform : IPlatform
{
    private readonly UseHostProcessMemoryBarrier _barrier;

    internal readonly Machine Machine;

    internal KvmPlatform(Machine machine, HostMemBarrier barrier)
    {
        Machine = machine;
        _barrier = new UseHostProcessMemoryBarrier(barrier);
    }

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => true;

    public bool HaveGlobalMemoryBarrier() => _barrier.HaveGlobalMemoryBarrier();

    public Exception? GlobalMemoryBarrier() => _barrier.GlobalMemoryBarrier();

    /// <summary>16 MiB: MapFile creates page table entries greedily (MapUnit).</summary>
    public ulong MapUnit() => 16 << 20;

    public Addr MinUserAddress() => new(Gvx.HostArch.PageSize);

    public Addr MaxUserAddress() => new(R0.MaximumUserAddress);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        PageTables pageTables = PageTables.NewWithUpper(new KvmAllocator(), Machine.UpperSharedPageTables, R0.KernelStartAddress);
        addressSpace = new KvmAddressSpace(Machine, pageTables, Machine.NewDirtySet());
        return null;
    }

    public IContext NewContext(TaskContext ctx) => new KvmContext(Machine);

    public long ConcurrencyCount() => Machine.MaxVCPUs;

    public bool HasCPUNumbers() => Machine.UseCPUNums;

    public long NumCPUs()
    {
        if (!HasCPUNumbers())
        {
            throw new InvalidOperationException("platform is not configured to use CPU numbers");
        }
        return Machine.MaxVCPUs;
    }

    public Exception? PreemptAllCPUs()
    {
        foreach (Vcpu c in Machine.VCPUsByID)
        {
            c.LastCtx = null;
            c.BounceToHost();
        }
        return null;
    }

    public Exception? PreemptCPU(int cpu)
    {
        Vcpu c = Machine.VCPUsByID[cpu];
        c.LastCtx = null;
        c.BounceToHost();
        return null;
    }

    public ISeccompInfo SeccompInfo() => KvmSeccomp.SeccompInfo();

    public ulong TSCOffset() => Machine.TscOffset;

    public bool TSCFrequency(out ulong hz)
    {
        hz = Machine.TscFrequency;
        return hz != 0;
    }

    /// <summary>Reports whether a memory slot backs host address virtual (HasMappedVirtualAddr).</summary>
    public bool HasMappedVirtualAddr(ulong @virtual) => Kvm.HasMappedVirtualAddr(this, @virtual);

    /// <summary>A page-aligned host address at or above minAddr in no slot (UnmappedVirtualHint).</summary>
    public bool UnmappedVirtualHint(ulong minAddr, out ulong hint) => Kvm.UnmappedVirtualHint(this, minAddr, out hint);

    /// <summary>Whether lockdown must seal the mmap trap (NeedsDeferredMmapTrap).</summary>
    public bool NeedsDeferredMmapTrap() => Kvm.NeedsDeferredMmapTrap(this);

    /// <summary>The error of a failed seal, or null (SealError).</summary>
    public Exception? SealError() => Kvm.SealError(this);

    /// <summary>Maps every physical region of a deferred machine (EnsureFullAddressSpaceMapped).</summary>
    public Exception? EnsureFullAddressSpaceMapped() => Kvm.EnsureFullAddressSpaceMapped(this);

    /// <summary>Installs the mmap trap and maps the regions of /proc/self/maps (SealWithMmapTrap).</summary>
    public Exception? SealWithMmapTrap(int mapsFD, Func<RuleSet, Exception?> installFilter) => Kvm.SealWithMmapTrap(this, mapsFD, installFilter);
}

public static partial class Kvm
{
    /// <summary>The registration key.</summary>
    public const string PlatformName = "kvm";

    /// <summary>The host the engine runs on; tests install a scripted one.</summary>
    internal static IKvmHost Host = DefaultHost();

    /// <summary>The host of this process: LinuxKvmHost on Linux.</summary>
    internal static IKvmHost DefaultHost() => OperatingSystem.IsLinux() ? new LinuxKvmHost() : null!;

    private static readonly Lock GlobalMu = new();
    private static bool _globalDone;
    private static Exception? _globalErr;
    private static int _registered;

    /// <summary>
    /// Registers the platform type and runs machine_nocgo_xplat.go's init: the
    /// gvx build maps the whole address space and sizes guest physical memory
    /// from the host CPU. Idempotent.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref _registered, 1) != 0)
        {
            return;
        }
        ForceMappingEntireAddressSpace = true;
        var fs = new FeatureSet(new Native());
        ulong bits = fs.PhysicalAddressBits();
        R0.PhysicalAddressBits = bits is >= 36 and < 40 ? bits : 40;
        Platform.Register(PlatformName, new Constructor());
    }

    /// <summary>Creates the platform on an open /dev/kvm (New).</summary>
    public static Exception? New(FD deviceFile, KvmConfig config, out KvmPlatform? k)
    {
        k = null;
        if (Gvx.HostArch.CheckHostPageSize() is { } perr)
        {
            return new Exception($"KVM platform: {perr}");
        }
        Task<HostMemBarrier> mbCh = Hostmm.Hostmm.Probe(true);
        int fd = (int)deviceFile.FD;
        InitIoeventfdMMIO();
        lock (GlobalMu)
        {
            if (!_globalDone)
            {
                if (OperatingSystem.IsLinux() && Host is LinuxKvmHost)
                {
                    LinuxKvmHost.InstallXGetBv();
                }
                _globalErr = UpdateGlobalOnce(fd);
                _globalDone = true;
            }
        }
        if (_globalErr is not null)
        {
            return _globalErr;
        }
        config.StartupTimer?.Reached("kvm global state initialized");
        ulong vm;
        while (true)
        {
            vm = Host.Ioctl(fd, KvmConst.KVM_CREATE_VM, 0, out Errno errno);
            if (errno == Errno.EINTR)
            {
                continue;
            }
            if (errno != Errno.NOERRNO)
            {
                return new Exception($"creating VM: {errno.HostMessage()}");
            }
            break;
        }
        deviceFile.Close();
        config.StartupTimer?.Reached("kvm VM created");
        config.PinRing.Add((int)vm);
        if (Machine.New((int)vm, config, out Machine? machine) is { } err)
        {
            return err;
        }
        config.StartupTimer?.Reached("kvm machine created");
        config.StartupTimer?.Reached("waiting for membarrier");
        HostMemBarrier memBarrier = mbCh.GetAwaiter().GetResult();
        config.StartupTimer?.Reached("host membarrier probed");
        k = new KvmPlatform(machine!, memBarrier);
        return null;
    }

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Gvx.Log.Infof($"UseCPUNums: {(opts.UseCPUNums ? "true" : "false")}");
            platform = null;
            if (opts.DeviceFile is null)
            {
                return new Exception("kvm: no device file");
            }
            Exception? err = Kvm.New(opts.DeviceFile, new KvmConfig
            {
                ApplicationCores = opts.ApplicationCores,
                UseCPUNums = opts.UseCPUNums,
                StartupTimer = opts.StartupTimer,
                PinRing = opts.PinRing,
                TSCOffset = opts.TSCOffset,
            }, out KvmPlatform? k);
            platform = k;
            return err;
        }

        public ISeccompInfo[] PrecompiledSeccompInfo() => [KvmSeccomp.SeccompInfo()];
    }

    // ioeventfd.go: the MMIO page that ioeventfds write to.
    private const int MaxIoeventfds = 1024;
    private static int _ioeventfdOnce;

    /// <summary>The address of the ioeventfd MMIO mapping (ioeventfdMMIO.mapping).</summary>
    internal static ulong IoeventfdMapping;

    internal static Bitmap IoeventfdInuse;

    /// <summary>Maps the ioeventfd MMIO page once (initIoeventfdMMIO).</summary>
    internal static void InitIoeventfdMMIO()
    {
        if (Interlocked.Exchange(ref _ioeventfdOnce, 1) != 0)
        {
            return;
        }
        const int protNone = 0, mapSharedAnon = 0x01 | 0x20;
        ulong mapping = Host.Mmap(0, MaxIoeventfds * 8, protNone, mapSharedAnon, -1, 0, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            Gvx.Log.Warningf($"Failed to create ioeventfdMMIOAllocator mapping: {errno.HostMessage()}");
            return;
        }
        IoeventfdMapping = mapping;
        IoeventfdInuse = new Bitmap(MaxIoeventfds);
    }

    // mmap_slots_xplat.go.

    internal static bool HasMappedVirtualAddr(KvmPlatform? k, ulong @virtual)
    {
        if (k is null)
        {
            return false;
        }
        if (!TranslateToPhysical(@virtual, out ulong physical, out _))
        {
            return false;
        }
        int i = CalculateBluepillFault(physical, out _, out ulong physicalStart, out _);
        if (i < 0 || PhysicalRegions[i].Mmio)
        {
            return false;
        }
        return k.Machine.HasSlot(physicalStart);
    }

    internal static bool UnmappedVirtualHint(KvmPlatform? k, ulong minAddr, out ulong hint)
    {
        hint = 0;
        if (k is null)
        {
            return false;
        }
        return UnmappedVirtualHint(k.Machine, minAddr, out hint);
    }

    internal static bool UnmappedVirtualHint(Machine m, ulong minAddr, out ulong hint)
    {
        hint = 0;
        if (minAddr < 1 << 30)
        {
            minAddr = 1 << 30;
        }
        foreach (PhysicalRegion pr in PhysicalRegions)
        {
            if (pr.Mmio || pr.Length == 0)
            {
                continue;
            }
            for (ulong off = 0; off < pr.Length;)
            {
                ulong phys = pr.Physical + off;
                int i = CalculateBluepillFault(phys, out ulong virtStart, out ulong physStart, out ulong blockLen);
                if (i < 0 || blockLen == 0)
                {
                    break;
                }
                if (virtStart >= minAddr && blockLen >= 64 << 10 && (virtStart & (Gvx.HostArch.PageSize - 1)) == 0 && !m.HasSlot(physStart))
                {
                    hint = virtStart;
                    return true;
                }
                ulong nextOff = (physStart - pr.Physical) + blockLen;
                if (nextOff <= off)
                {
                    break;
                }
                off = nextOff;
            }
        }
        return false;
    }

    internal static bool HasMappedVirtualAddr(Machine m, ulong @virtual)
    {
        if (!TranslateToPhysical(@virtual, out ulong physical, out _))
        {
            return false;
        }
        int i = CalculateBluepillFault(physical, out _, out ulong physicalStart, out _);
        if (i < 0 || PhysicalRegions[i].Mmio)
        {
            return false;
        }
        return m.HasSlot(physicalStart);
    }

    // mmap_defer_amd64_nocgo_xplat.go.

    private enum MmapMode : byte
    {
        FullMapped,
        Deferred,
        Sealed,
        SealFailed,
    }

    private sealed class DeferredEntry
    {
        public MmapMode Mode;
        public Exception? SealErr;
    }

    private const ulong DeferredFaultBlockSize = 8UL << 30;
    private static readonly Lock DeferredMmapMu = new();
    private static readonly ConditionalWeakTable<KvmPlatform, DeferredEntry> DeferredMmapEntries = [];
    private static int _sigsysOnce;
    private static Exception? _sigsysErr;

    private static DeferredEntry? LookupDeferredEntryLocked(KvmPlatform? k) =>
        k is not null && DeferredMmapEntries.TryGetValue(k, out DeferredEntry? e) ? e : null;

    /// <summary>
    /// Creates the platform with the mmap trap deferred to lockdown
    /// (NewDeferredMmap): the machine maps memory slots on demand until
    /// SealWithMmapTrap or EnsureFullAddressSpaceMapped.
    /// </summary>
    public static Exception? NewDeferredMmap(FD deviceFile, KvmConfig config, out KvmPlatform? k)
    {
        Cpuid.Amd64.Cpuid.Initialize();
        lock (DeferredMmapMu)
        {
            if (FaultBlockSize != DeferredFaultBlockSize)
            {
                return New(deviceFile, config, out k);
            }
            SeccompMmapRulesOnceDone();
            bool prevForce = ForceMappingEntireAddressSpace;
            ForceMappingEntireAddressSpace = false;
            try
            {
                if (New(deviceFile, config, out k) is { } err)
                {
                    return err;
                }
            }
            finally
            {
                ForceMappingEntireAddressSpace = prevForce;
            }
            DeferredMmapEntries.AddOrUpdate(k!, new DeferredEntry { Mode = MmapMode.Deferred });
            return null;
        }
    }

    internal static bool NeedsDeferredMmapTrap(KvmPlatform? k)
    {
        if (k is null)
        {
            return false;
        }
        lock (DeferredMmapMu)
        {
            DeferredEntry? entry = LookupDeferredEntryLocked(k);
            return entry is not null && entry.Mode == MmapMode.Deferred;
        }
    }

    internal static Exception? SealError(KvmPlatform? k)
    {
        if (k is null)
        {
            return null;
        }
        lock (DeferredMmapMu)
        {
            DeferredEntry? entry = LookupDeferredEntryLocked(k);
            return entry is null || entry.Mode != MmapMode.SealFailed ? null : entry.SealErr;
        }
    }

    internal static Exception? EnsureFullAddressSpaceMapped(KvmPlatform? k)
    {
        if (k is null)
        {
            return null;
        }
        lock (DeferredMmapMu)
        {
            DeferredEntry? entry = LookupDeferredEntryLocked(k);
            if (entry is null)
            {
                return null;
            }
            switch (entry.Mode)
            {
                case MmapMode.SealFailed:
                    return entry.SealErr;
                case MmapMode.Deferred:
                    break;
                default:
                    return null;
            }
            if (FaultBlockSize != DeferredFaultBlockSize)
            {
                return new Exception($"kvm: faultBlockSize changed from 0x{DeferredFaultBlockSize:x} to 0x{FaultBlockSize:x} while deferred VM is active");
            }
            DisableAsyncPreemption();
            try
            {
                foreach (PhysicalRegion r in PhysicalRegions)
                {
                    if (!r.Mmio)
                    {
                        k.Machine.MapPhysical(r.Physical, r.Length);
                    }
                }
            }
            finally
            {
                EnableAsyncPreemption();
            }
            entry.Mode = MmapMode.FullMapped;
            return null;
        }
    }

    internal static Exception? SealWithMmapTrap(KvmPlatform? k, int mapsFD, Func<RuleSet, Exception?> installFilter)
    {
        if (k is null)
        {
            return installFilter(new RuleSet());
        }
        lock (DeferredMmapMu)
        {
            DeferredEntry? entry = LookupDeferredEntryLocked(k);
            if (entry is null)
            {
                return installFilter(new RuleSet());
            }
            switch (entry.Mode)
            {
                case MmapMode.SealFailed:
                    return entry.SealErr;
                case MmapMode.Deferred:
                    break;
                default:
                    return installFilter(new RuleSet());
            }
            if (FaultBlockSize != DeferredFaultBlockSize)
            {
                return new Exception($"kvm: faultBlockSize changed from 0x{DeferredFaultBlockSize:x} to 0x{FaultBlockSize:x} before sealing");
            }
            if (mapsFD < 0)
            {
                return new Exception("kvm: missing /proc/self/maps descriptor for deferred mmap sealing");
            }
            if (k.Machine.ReadAndValidateMappedRegions(mapsFD, out _) is { } verr)
            {
                return new Exception($"kvm: validate /proc/self/maps before sealing: {verr.Message}", verr);
            }
            if (Interlocked.Exchange(ref _sigsysOnce, 1) == 0)
            {
                _sigsysErr = Host.ReplaceSigsys();
            }
            if (_sigsysErr is not null)
            {
                return new Exception($"kvm: replace SIGSYS handler: {_sigsysErr.Message}", _sigsysErr);
            }
            RuleSet trapRule = MmapfilterPkg.Program(null).RuleSets[0];
            if (installFilter(trapRule) is { } ferr)
            {
                return ferr;
            }
            if (k.Machine.SyncMappedRegionsFromFD(mapsFD) is { } serr)
            {
                entry.Mode = MmapMode.SealFailed;
                entry.SealErr = new Exception($"kvm: map pre-lockdown regions after sealing: {serr.Message}", serr);
                return entry.SealErr;
            }
            entry.Mode = MmapMode.Sealed;
            return null;
        }
    }

    /// <summary>Reads all of the /proc/self/maps descriptor (readAllFromProcMapsFD).</summary>
    private static Exception? ReadAllFromProcMapsFD(int mapsFD, out byte[] data)
    {
        data = [];
        _ = Host.Seek(mapsFD, 0, 0, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            return new KvmErrnoException(errno);
        }
        var @out = new List<byte>();
        byte[] buf = new byte[32 * 1024];
        while (true)
        {
            int n = Host.Read(mapsFD, buf, out errno);
            if (n > 0)
            {
                @out.AddRange(buf.AsSpan(0, n));
            }
            if (errno == Errno.EINTR)
            {
                continue;
            }
            if (errno != Errno.NOERRNO)
            {
                return new KvmErrnoException(errno);
            }
            if (n == 0)
            {
                data = [.. @out];
                return null;
            }
        }
    }

    internal static Exception? ReadAllMaps(int mapsFD, out byte[] data) => ReadAllFromProcMapsFD(mapsFD, out data);

    /// <summary>Restores the process-wide state of the package, for tests that boot machines over a scripted host.</summary>
    internal static void ResetForTest(IKvmHost host)
    {
        Host = host;
        _globalDone = false;
        _globalErr = null;
        CpuidSupported = NewCpuidSupported();
        _ioeventfdOnce = 0;
        IoeventfdMapping = 0;
        ResetMmapTrapOnce();
        _sigsysOnce = 0;
        _sigsysErr = null;
        ResetMachinePool();
        PhysicalRegions = [];
        InitFaultBlocks();
        ForceMappingEntireAddressSpace = false;
        ExcludeVvarRegion = false;
        RegionsInExtendedSpace = [];
        HasFSGSBASE = false;
        HasGuestPCID = false;
        BitsForScaling = 0;
        RunDataSize = 0;
        DieTrampolineAddr = 0;
        VcpusBySelf.Clear();
        OnKernelInit = null;
        OnKernelTables = null;
    }
}

public sealed partial class Machine
{
    /// <summary>Parses /proc/self/maps and intersects it with guest memory (readAndValidateMappedRegions).</summary>
    internal Exception? ReadAndValidateMappedRegions(int mapsFD, out List<ValidatedRegion> @out)
    {
        @out = [];
        if (Kvm.ReadAllMaps(mapsFD, out byte[] raw) is { } err)
        {
            return err;
        }
        if (Kvm.ParseVirtualRegions(raw, out List<VirtualRegion> vregions) is { } perr)
        {
            return perr;
        }
        foreach (VirtualRegion v in vregions)
        {
            VirtualRegion vr = v;
            if (Kvm.ExcludeVirtualRegion(vr) || vr.Filename == "[vsyscall]")
            {
                continue;
            }
            if (vr.Filename == "[vdso]" && ShadowVDSO is { Length: > 0 })
            {
                continue;
            }
            if (vr.Filename == "[stack]" && vr.Virtual >= 1 << 20)
            {
                vr = vr with { Region = new KvmRegion(vr.Virtual - (1 << 20), vr.Length + (1 << 20)) };
            }
            List<PhysicalSpan> vrSpans = Kvm.PhysicalIntersections(vr.Region, Kvm.PhysicalRegions);
            if (vrSpans.Count == 0)
            {
                continue;
            }
            if (vr.AccessType.Execute && vr.AccessType.Write)
            {
                return new Exception($"executable mapping cannot be writable: [{vr.Virtual:x},{vr.Virtual + vr.Length:x}) {vr.Filename}");
            }
            @out.Add(new ValidatedRegion(vr.AccessType, vrSpans));
        }
        return null;
    }

    /// <summary>Maps the executable regions and the slots of /proc/self/maps (syncMappedRegionsFromFD).</summary>
    internal Exception? SyncMappedRegionsFromFD(int mapsFD)
    {
        if (ReadAndValidateMappedRegions(mapsFD, out List<ValidatedRegion> validated) is { } err)
        {
            return err;
        }
        var spans = new List<PhysicalSpan>();
        foreach (ValidatedRegion vr in validated)
        {
            if (vr.AccessType.Execute)
            {
                foreach (PhysicalSpan sp in vr.Spans)
                {
                    Kernel.PageTables!.Map(new Addr(sp.Virtual), sp.Length, new MapOpts(vr.AccessType, false, false, default), sp.Physical);
                }
            }
            spans.AddRange(vr.Spans);
        }
        Kvm.DisableAsyncPreemption();
        try
        {
            foreach (PhysicalSpan sp in spans)
            {
                MapPhysical(sp.Physical, sp.Length);
            }
        }
        finally
        {
            Kvm.EnableAsyncPreemption();
        }
        return null;
    }
}
