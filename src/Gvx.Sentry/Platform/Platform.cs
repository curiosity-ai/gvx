// Port of pkg/sentry/platform: platform.go, context.go, context_error_xplat.go,
// addrhole_xplat.go, and exec_image_xplat.go. The interfaces that platform
// engines (kvm, systrap, whpx, hvf) implement, the registry, and helpers.
//
// Go errors are Exception values (null on success), as in hvcommon; memory
// manager calls return Errno, as the rest of the Sentry does. Go mixin
// structs (NoCPUNumbers, NoAddressSpaceIO, ...) become static helper classes
// whose members implementers call.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Safemem;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Secio;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Hostmm;
using Gvx.Sentry.Memmap;
using Gvx.Usermem;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform;

/// <summary>Execution contexts and address spaces for the Sentry (Go: platform.Platform).</summary>
public interface IPlatform
{
    /// <summary>Whether address spaces of this platform support the AddressSpaceIO methods. Constant for the platform's life.</summary>
    bool SupportsAddressSpaceIO();

    /// <summary>Whether contexts can reliably return ErrContextCPUPreempted.</summary>
    bool DetectsCPUPreemption();

    /// <summary>Whether GlobalMemoryBarrier is supported.</summary>
    bool HaveGlobalMemoryBarrier();

    /// <summary>
    /// The alignment of optional mappings into address spaces. Zero means the
    /// cost of MapFile does not depend on the page count; otherwise a power
    /// of two multiple of the page size.
    /// </summary>
    ulong MapUnit();

    /// <summary>The minimum mappable address.</summary>
    Addr MinUserAddress();

    /// <summary>The maximum mappable address.</summary>
    Addr MaxUserAddress();

    /// <summary>Returns a new memory context.</summary>
    Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace);

    /// <summary>Returns a new execution context.</summary>
    IContext NewContext(TaskContext ctx);

    /// <summary>
    /// Makes concurrent and next Switch calls on cpu return
    /// ErrContextCPUPreempted. Needs DetectsCPUPreemption and HasCPUNumbers.
    /// </summary>
    Exception? PreemptCPU(int cpu);

    /// <summary>Makes concurrent and next Switch calls of every context return ErrContextCPUPreempted.</summary>
    Exception? PreemptAllCPUs();

    /// <summary>Blocks until every thread that runs application code passes a full memory barrier, as membarrier(2) does.</summary>
    Exception? GlobalMemoryBarrier();

    /// <summary>Seccomp information about this platform.</summary>
    ISeccompInfo SeccompInfo();

    /// <summary>The maximum number of contexts that run in parallel.</summary>
    long ConcurrencyCount();

    /// <summary>Whether the platform assigns CPU numbers to contexts.</summary>
    bool HasCPUNumbers();

    /// <summary>The number of CPUs of the platform.</summary>
    long NumCPUs();
}

/// <summary>A platform that offsets the guest TSC (Go: TSCAdjustablePlatform).</summary>
public interface ITSCAdjustablePlatform
{
    /// <summary>The offset applied to the guest TSC, as a two's complement count of host TSC cycles.</summary>
    ulong TSCOffset();

    /// <summary>The host TSC frequency in Hz, and whether the platform knows it.</summary>
    bool TSCFrequency(out ulong hz);
}

/// <summary>DetectsCPUPreemption and PreemptAllCPUs for platforms without preemption detection.</summary>
public static class NoCPUPreemptionDetection
{
    public static bool DetectsCPUPreemption() => false;

    public static Exception? PreemptAllCPUs() =>
        throw new InvalidOperationException("This platform does not support CPU preemption detection");
}

/// <summary>HasCPUNumbers and its dependent methods for platforms without CPU numbers.</summary>
public static class NoCPUNumbers
{
    public static bool HasCPUNumbers() => false;

    public static long NumCPUs() => throw new InvalidOperationException("platform does not support CPU numbers");

    public static Exception? PreemptCPU(int cpu) =>
        throw new InvalidOperationException("platform does not support preempting a specific CPU");

    public static int LastCPUNumber() => throw new InvalidOperationException("context does not support last CPU number");
}

/// <summary>
/// HaveGlobalMemoryBarrier and GlobalMemoryBarrier through the host global
/// memory barrier. MemBarrier comes from Hostmm.Probe(false).
/// </summary>
public readonly record struct UseHostGlobalMemoryBarrier(HostMemBarrier MemBarrier)
{
    public bool HaveGlobalMemoryBarrier() => MemBarrier.HaveGlobalMemoryBarrier();

    public Exception? GlobalMemoryBarrier() => Platform.FromErrno(MemBarrier.GlobalMemoryBarrier());
}

/// <summary>
/// HaveGlobalMemoryBarrier and GlobalMemoryBarrier through a process-local
/// barrier when the host has one, else the global one. Only for platforms
/// that run application code in the Sentry's mm. MemBarrier comes from
/// Hostmm.Probe(true).
/// </summary>
public readonly record struct UseHostProcessMemoryBarrier(HostMemBarrier MemBarrier)
{
    public bool HaveGlobalMemoryBarrier() => MemBarrier.HaveProcessMemoryBarrier() || MemBarrier.HaveGlobalMemoryBarrier();

    public Exception? GlobalMemoryBarrier() => Platform.FromErrno(
        MemBarrier.HaveProcessMemoryBarrier() ? MemBarrier.ProcessMemoryBarrier() : MemBarrier.GlobalMemoryBarrier());
}

/// <summary>The memory manager above an address space (Go: platform.MemoryManager).</summary>
public interface IMemoryManager : IIO
{
    /// <summary>Establishes a memory mapping.</summary>
    Errno MMap(TaskContext ctx, MMapOpts opts, out Addr addr);

    /// <summary>The address space bound to the memory manager, or null.</summary>
    IAddressSpace? AddressSpace();

    /// <summary>Finds a vma with the given name.</summary>
    Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset);

    /// <summary>
    /// Calls f with the internal mappings of a range. An unmap or replace of
    /// the range waits until f returns, so f must not call back into the
    /// memory manager.
    /// </summary>
    Errno WithPinnedMappings(TaskContext ctx, Addr addr, long length, Func<BlockSeq, Errno> f);
}

/// <summary>The execution context of one thread (Go: platform.Context).</summary>
public interface IContext
{
    /// <summary>
    /// Resumes the thread of ac in mm's address space and blocks while it
    /// runs. Returns null for a system call, ErrContextSignal with info and
    /// at set, ErrContextInterrupt, or ErrContextCPUPreempted.
    /// </summary>
    Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at);

    /// <summary>Pulls the full register and floating point state of the thread.</summary>
    Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac);

    /// <summary>Reports that the Sentry changed the thread state, which it now holds in full.</summary>
    void FullStateChanged();

    /// <summary>Makes a concurrent Switch return ErrContextInterrupt.</summary>
    void Interrupt();

    /// <summary>Interrupts a concurrent Switch.</summary>
    void Preempt();

    /// <summary>Releases the context's resources.</summary>
    void Release();

    /// <summary>Called when the thread enters interruptible sleep.</summary>
    void PrepareSleep();

    /// <summary>Called when the thread enters uninterruptible sleep.</summary>
    void PrepareUninterruptibleSleep();

    /// <summary>Called when the thread enters a task stop.</summary>
    void PrepareStop();

    /// <summary>Called on execve, before the memory manager changes.</summary>
    void PrepareExecve();

    /// <summary>Called on exit, before the memory manager is released.</summary>
    void PrepareExit();

    /// <summary>The CPU number the context last ran on.</summary>
    int LastCPUNumber();
}

/// <summary>An error of Context.Switch with an approximate Linux errno (Go: ContextError).</summary>
public sealed class ContextError(Exception err, Errno errno) : Exception(err.Message, err)
{
    /// <summary>The underlying error.</summary>
    public Exception Err { get; } = err;

    /// <summary>The Linux errno that approximates the error.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>A virtual address space in which a context runs (Go: platform.AddressSpace).</summary>
public interface IAddressSpace : IAddressSpaceIO
{
    /// <summary>
    /// Creates a shared mapping of fr of f at addr, replacing overlapping
    /// mappings. precommit asks for eager commitment and is advisory.
    /// </summary>
    Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit);

    /// <summary>Unmaps the range.</summary>
    void Unmap(Addr addr, ulong length);

    /// <summary>Releases the address space.</summary>
    void Release();

    /// <summary>Called before the address space is copied.</summary>
    void PreFork();

    /// <summary>Called after the address space is copied.</summary>
    void PostFork();

    /// <summary>Disables transformations that ptrace inspection cannot see through.</summary>
    Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm);

    /// <summary>Reports that the user modified the GS register.</summary>
    Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm);
}

/// <summary>Options of Platform.NewAddressSpace.</summary>
public record struct AddressSpaceOptions(bool DisableSyscallPatching);

/// <summary>I/O through the mappings of an address space (Go: AddressSpaceIO).</summary>
public interface IAddressSpaceIO
{
    Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n);

    Exception? CopyIn(Addr addr, Span<byte> dst, out int n);

    Exception? ZeroOut(Addr addr, ulong toZero, out ulong n);

    Exception? SwapUint32(Addr addr, uint value, out uint old);

    Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev);

    Exception? LoadUint32(Addr addr, out uint value);
}

/// <summary>AddressSpaceIO methods for platforms without AddressSpaceIO: each throws.</summary>
public static class NoAddressSpaceIO
{
    private const string Text = "This platform does not support AddressSpaceIO";

    public static Exception? CopyOut(out int n) => throw new InvalidOperationException(Text);

    public static Exception? CopyIn(out int n) => throw new InvalidOperationException(Text);

    public static Exception? ZeroOut(out ulong n) => throw new InvalidOperationException(Text);

    public static Exception? SwapUint32(out uint old) => throw new InvalidOperationException(Text);

    public static Exception? CompareAndSwapUint32(out uint prev) => throw new InvalidOperationException(Text);

    public static Exception? LoadUint32(out uint value) => throw new InvalidOperationException(Text);
}

/// <summary>AddressSpaceIO failed on an unmapped page or one with too few permissions.</summary>
public sealed class SegmentationFault(Addr addr)
    : Exception("segmentation fault at 0x" + addr.Value.ToString("x", CultureInfo.InvariantCulture))
{
    /// <summary>The faulting address.</summary>
    public Addr Addr { get; } = addr;
}

/// <summary>AddressSpaceIO cannot serve this operation; the caller falls back to other I/O.</summary>
public sealed class AddressSpaceIOUnavailable() : Exception("platform.AddressSpaceIO currently unavailable");

/// <summary>Seccomp-bpf data for a platform (Go: SeccompInfo).</summary>
public interface ISeccompInfo
{
    /// <summary>The runtime values of the named variables of the syscall rules.</summary>
    Values? Variables();

    /// <summary>A string that identifies the configuration that the syscall rules derive from.</summary>
    string ConfigKey();

    /// <summary>The syscalls that only this platform makes. The rules depend on vars.</summary>
    SyscallRules SyscallFilters(Values? vars);

    /// <summary>Up to a dozen syscall numbers that the platform calls most, most frequent first.</summary>
    ulong[]? HottestSyscalls();
}

/// <summary>SeccompInfo for platforms without configuration or variables.</summary>
public sealed class StaticSeccompInfo : ISeccompInfo
{
    /// <summary>The platform name.</summary>
    public string PlatformName { get; init; } = "";

    /// <summary>The platform's syscall filters.</summary>
    public SyscallRules Filters { get; init; } = null!;

    /// <summary>The syscalls the platform calls most, most frequent first.</summary>
    public ulong[]? HotSyscalls { get; init; }

    public Values? Variables() => null;

    public string ConfigKey() => PlatformName;

    public SyscallRules SyscallFilters(Values? vars) => Filters;

    public ulong[]? HottestSyscalls() => HotSyscalls;
}

/// <summary>Platform initialization options (Go: platform.Options).</summary>
public sealed class Options
{
    /// <summary>The device file to use, such as /dev/kvm.</summary>
    public FD? DeviceFile { get; set; }

    /// <summary>Whether systrap must not patch syscall instructions.</summary>
    public bool DisableSyscallPatching { get; set; }

    /// <summary>Whether the systrap fast path is off.</summary>
    public bool DisableFastPath { get; set; }

    /// <summary>The number of vCPUs KVM creates.</summary>
    public long ApplicationCores { get; set; }

    /// <summary>Whether KVM CPU numbers serve as Sentry CPU numbers.</summary>
    public bool UseCPUNums { get; set; }

    /// <summary>The sandbox identifier that slimvm passes to its kernel module.</summary>
    public string SandboxID { get; set; } = "";

    /// <summary>The sandbox startup timer.</summary>
    public Gvx.Timing.Timer? StartupTimer { get; set; }

    /// <summary>Collects host descriptors that are expensive to release.</summary>
    public PinRing? PinRing { get; set; }

    /// <summary>The offset to apply to the guest TSC (KVM only).</summary>
    public ulong TSCOffset { get; set; }
}

/// <summary>A platform type (Go: platform.Constructor).</summary>
public interface IConstructor
{
    /// <summary>Returns a new platform instance.</summary>
    Exception? New(Options opts, out IPlatform? platform);

    /// <summary>SeccompInfo values worth precompiling into the Sentry.</summary>
    ISeccompInfo[] PrecompiledSeccompInfo();
}

/// <summary>Context.Value keys of the package.</summary>
public enum ContextID
{
    /// <summary>The key for a Platform.</summary>
    CtxPlatform,
}

/// <summary>A platform with gaps inside its guest address range (Go: AddressHolePlatform).</summary>
public interface IAddressHolePlatform
{
    /// <summary>The gaps, ascending, disjoint, and non-empty. Constant while the platform runs.</summary>
    AddrRange[] UserAddressHoles();
}

/// <summary>What backs an address (Go: MappingKind).</summary>
public enum MappingKind : long
{
    /// <summary>No virtual memory area holds the address.</summary>
    MappingUnmapped,

    /// <summary>No file backs the area.</summary>
    MappingAnonymous,

    /// <summary>The Sentry provides the area, as for the vDSO.</summary>
    MappingSpecial,

    /// <summary>A file backs the area.</summary>
    MappingFile,
}

/// <summary>What backs an executable address (Go: ExecImage).</summary>
public sealed class ExecImage
{
    public MappingKind Kind { get; init; }

    // The remaining fields are set for MappingFile only.
    public ulong Device { get; init; }

    public ulong Inode { get; init; }

    /// <summary>The file offset that the address maps.</summary>
    public ulong Offset { get; init; }

    /// <summary>Reads the whole file at absolute offsets. The caller calls Release when done.</summary>
    public IReaderAt? File { get; init; }

    public Action? Release { get; init; }
}

/// <summary>Reports what backs an address (Go: ExecImageProvider).</summary>
public interface IExecImageProvider
{
    ExecImage ExecImageAt(TaskContext ctx, Addr addr);
}

/// <summary>Maps a readable area at an address into the active address space (Go: SubBlockPopulator).</summary>
public interface ISubBlockPopulator
{
    bool PopulateSubBlock(TaskContext ctx, Addr addr);
}

/// <summary>A platform that maps host blocks larger than a guest page (Go: HostBlockPlatform).</summary>
public interface IHostBlockPlatform
{
    /// <summary>The host block size in bytes, or zero when the host maps single guest pages.</summary>
    ulong HostBlockSize();
}

/// <summary>An address space that owns spare pages of host blocks (Go: HostBlockOwner).</summary>
public interface IHostBlockOwner
{
    /// <summary>Gives the address space one reference on each spare page of fr; bit i of spare marks page i.</summary>
    void AdoptHostBlock(Addr addr, IFile f, FileRange fr, byte spare);

    /// <summary>Stops the use of spare pages in host blocks that overlap ar.</summary>
    void ReleaseHostBlocks(AddrRange ar);
}

/// <summary>Package-level declarations of pkg/sentry/platform.</summary>
public static partial class Platform
{
    /// <summary>Context.Switch was interrupted by a signal.</summary>
    public static readonly Exception ErrContextSignal = new("interrupted by signal");

    /// <summary>Context.Switch was interrupted by Context.Interrupt.</summary>
    public static readonly Exception ErrContextInterrupt = new("interrupted by platform.Context.Interrupt()");

    /// <summary>Context.Switch ran on another CPU, or the CPU may have run another context, or PreemptAllCPUs ran.</summary>
    public static readonly Exception ErrContextCPUPreempted = new("interrupted by CPU preemption");

    /// <summary>The signal reserved for Context.Interrupt implementations.</summary>
    public static readonly Signal SignalInterrupt = new(Linux.SIGCHLD);

    private static readonly Lock s_mu = new();
    private static readonly Dictionary<string, IConstructor> s_platforms = new(StringComparer.Ordinal);

    /// <summary>Registers a platform type.</summary>
    public static void Register(string name, IConstructor platform)
    {
        lock (s_mu)
        {
            s_platforms[name] = platform;
        }
    }

    /// <summary>The registered platform names, sorted.</summary>
    public static string[] List()
    {
        lock (s_mu)
        {
            string[] names = [.. s_platforms.Keys];
            Array.Sort(names, StringComparer.Ordinal);
            return names;
        }
    }

    /// <summary>Looks up a platform constructor by name.</summary>
    public static Exception? Lookup(string name, out IConstructor? constructor)
    {
        lock (s_mu)
        {
            if (s_platforms.TryGetValue(name, out constructor))
            {
                return null;
            }
        }
        return new Exception($"unknown platform: {name}");
    }

    /// <summary>The Platform stored in ctx, or null.</summary>
    public static IPlatform? FromContext(TaskContext ctx) => ctx.Value(ContextID.CtxPlatform) as IPlatform;

    /// <summary>Wraps err with errno, or returns null for a null err.</summary>
    public static ContextError? NewContextError(Exception? err, Errno errno) =>
        err is null ? null : new ContextError(err, errno);

    /// <summary>Wraps err with EIO.</summary>
    public static ContextError? NewIOContextError(Exception? err) => NewContextError(err, Errno.EIO);

    internal static Exception? FromErrno(Errno e) => e == Errno.NOERRNO ? null : new LinuxErrorException(e);
}
