// Port of the host-dependent files of pkg/sentry/platform: mmap_min_addr.go
// (Linux), mmap_min_addr_android_xplat.go, mmap_min_addr_darwin.go,
// mmap_min_addr_windows.go, mmap_min_addr_measure_xplat.go, cpuid_amd64.go,
// and cpuid_arm64.go. Go picks one file per build; the port picks at run
// time from the host OS and the architecture of the arch context.

using System.Globalization;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Amd64State = Gvx.Sentry.Arch.Amd64.State;
using TaskContext = Gvx.IContext;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sentry.Platform;

/// <summary>MinUserAddress from the system minimum map address (Go: MMapMinAddr).</summary>
public static class MMapMinAddr
{
    public static Addr MinUserAddress() => Platform.SystemMMapMinAddr();
}

public static partial class Platform
{
    private const string SystemMMapMinAddrSource = "/proc/sys/vm/mmap_min_addr";

    // The guest minimum on macOS and Windows hosts.
    private const ulong DefaultMMapMinAddr = 0x10000;

    // measureMMapMinAddr probes below this address only.
    public const ulong ProbeMMapMinAddrLimit = 0x10000;

    private static readonly Lazy<ulong> s_systemMMapMinAddr = new(InitSystemMMapMinAddr);

    /// <summary>The minimum address that the host lets a process map.</summary>
    public static Addr SystemMMapMinAddr() => new(s_systemMMapMinAddr.Value);

    private static ulong InitSystemMMapMinAddr()
    {
        if (OperatingSystem.IsMacOS() || OperatingSystem.IsIOS() || OperatingSystem.IsWindows())
        {
            return DefaultMMapMinAddr;
        }
        if (OperatingSystem.IsAndroid())
        {
            // SELinux denies an Android app the read, so measure instead.
            try
            {
                if (ulong.TryParse(System.IO.File.ReadAllText(SystemMMapMinAddrSource).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out ulong v))
                {
                    return v;
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
            return MeasureMMapMinAddr();
        }
        string text;
        try
        {
            text = System.IO.File.ReadAllText(SystemMMapMinAddrSource);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"couldn't open {SystemMMapMinAddrSource}: {e.Message}", e);
        }
        if (!ulong.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out ulong hostMMapMinAddr))
        {
            throw new InvalidOperationException($"couldn't parse {text} from {SystemMMapMinAddrSource}: strconv.ParseUint: parsing \"{text.Trim()}\": invalid syntax");
        }
        return PageRoundUpMMapMinAddr(hostMMapMinAddr);
    }

    /// <summary>Rounds addr up to a page, or returns it unchanged when that overflows.</summary>
    public static ulong PageRoundUpMMapMinAddr(ulong addr)
    {
        ulong rounded = HostArch.PageRoundUp(addr, out bool ok);
        return ok ? rounded : addr;
    }

    /// <summary>
    /// Finds the lowest page that the kernel lets this process map, by
    /// mapping PROT_NONE pages with MAP_FIXED_NOREPLACE (Linux only).
    /// </summary>
    public static ulong MeasureMMapMinAddr()
    {
        const ulong protNone = 0, mapPrivate = 0x2, mapAnonymous = 0x20, mapFixedNoReplace = 0x100000;
        const long eexist = 17;
        ulong page = (ulong)Environment.SystemPageSize;
        for (ulong addr = page; addr < ProbeMMapMinAddrLimit; addr += page)
        {
            long got = Posix.RawSyscall6(Gvx.Host.Sysno.Mmap, addr, page, protNone, mapPrivate | mapAnonymous | mapFixedNoReplace, ulong.MaxValue, 0);
            if (got == -eexist)
            {
                return addr;
            }
            if (got < 0)
            {
                continue;
            }
            Posix.RawSyscall6(Gvx.Host.Sysno.Munmap, (ulong)got, page, 0, 0, 0, 0);
            // A kernel without MAP_FIXED_NOREPLACE takes the address as a hint.
            if ((ulong)got == addr)
            {
                return addr;
            }
        }
        return ProbeMMapMinAddrLimit;
    }

    // A context with the task's values that never blocks as a task does
    // (Go: emulationContext, taskWrapper plus context.NoTask).
    private sealed class EmulationContext(TaskContext inner) : NoTask, TaskContext
    {
        public object? Value(object key) => inner.Value(key);
    }

    /// <summary>
    /// Emulates a faulting CPUID instruction at the instruction pointer of an
    /// amd64 context and advances past it. Returns false when the
    /// instruction is not CPUID, cannot be read, or ac is not amd64.
    /// </summary>
    public static bool TryCPUIDEmulate(TaskContext ctx, IMemoryManager mm, IArchContext ac)
    {
        if (ac is not Amd64Context c)
        {
            return false;
        }
        Amd64State s = c.StateData();
        ReadOnlySpan<byte> want = Amd64Context.CPUIDInstruction;
        Span<byte> inst = stackalloc byte[want.Length];
        var tasklessCtx = new EmulationContext(ctx);
        if (mm.CopyIn(tasklessCtx, new Addr(s.Regs.Rip), inst, new IOOpts(IgnorePermissions: true), out _) != Errno.NOERRNO)
        {
            return false;
        }
        if (!inst.SequenceEqual(want))
        {
            return false;
        }
        FeatureSet fs = X86.FromContext(ctx);
        Out o = fs.Query(new In((uint)s.Regs.Rax, (uint)s.Regs.Rcx));
        s.Regs.Rax = o.Eax;
        s.Regs.Rbx = o.Ebx;
        s.Regs.Rcx = o.Ecx;
        s.Regs.Rdx = o.Edx;
        s.Regs.Rip += (ulong)inst.Length;
        return true;
    }
}
