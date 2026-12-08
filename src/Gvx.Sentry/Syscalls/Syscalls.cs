// Port of pkg/sentry/syscalls/syscalls.go: constructors for syscall table
// entries, including the *Point variants that carry seccheck callbacks.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls;

/// <summary>Syscall table entry constructors (Go: package syscalls).</summary>
public static class Syscalls
{
    /// <summary>A fully supported syscall (Go: Supported).</summary>
    public static Syscall Supported(string name, SyscallFn fn) => new()
    {
        Name = name,
        Fn = fn,
        SupportLevel = SyscallSupportLevel.SupportFull,
        Note = "Fully Supported.",
    };

    /// <summary>A partially supported syscall (Go: PartiallySupported).</summary>
    public static Syscall PartiallySupported(string name, SyscallFn fn, string note, string[]? urls) => new()
    {
        Name = name,
        Fn = fn,
        SupportLevel = SyscallSupportLevel.SupportPartial,
        Note = note,
        URLs = urls,
    };

    /// <summary>A fully supported syscall with a seccheck point (Go: SupportedPoint).</summary>
    public static Syscall SupportedPoint(string name, SyscallFn fn, SyscallToProto cb)
    {
        var sys = Supported(name, fn);
        sys.PointCallback = cb;
        return sys;
    }

    /// <summary>A partially supported syscall with a seccheck point (Go: PartiallySupportedPoint).</summary>
    public static Syscall PartiallySupportedPoint(string name, SyscallFn fn, SyscallToProto cb, string note, string[]? urls)
    {
        var sys = PartiallySupported(name, fn, note, urls);
        sys.PointCallback = cb;
        return sys;
    }

    /// <summary>A syscall that always fails with err (Go: Error).</summary>
    public static Syscall Error(string name, Errno err, string note, string[]? urls) => new()
    {
        Name = name,
        Fn = (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            UnimplementedCounter.Increment(sysno);
            rval = 0;
            ctrl = null;
            return err;
        },
        SupportLevel = SyscallSupportLevel.SupportUnimplemented,
        Note = Prefix(note) + "Returns " + GoText.Quote(err.Message()) + ".",
        URLs = urls,
    };

    /// <summary>A syscall that reports an unimplemented event and fails with err (Go: ErrorWithEvent).</summary>
    public static Syscall ErrorWithEvent(string name, Errno err, string note, string[]? urls) => new()
    {
        Name = name,
        Fn = (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            UnimplementedCounter.EmitEvent(t, sysno);
            rval = 0;
            ctrl = null;
            return err;
        },
        SupportLevel = SyscallSupportLevel.SupportUnimplemented,
        Note = Prefix(note) + "Returns " + GoText.Quote(err.Message()) + ".",
        URLs = urls,
    };

    /// <summary>
    /// A syscall that fails with EPERM without capability c and ENOSYS with
    /// it (Go: CapError).
    /// </summary>
    public static Syscall CapError(string name, Capability c, string note, string[]? urls) => new()
    {
        Name = name,
        Fn = (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            rval = 0;
            ctrl = null;
            if (!t.HasRootCapability(c))
            {
                return Errno.EPERM;
            }
            UnimplementedCounter.EmitEvent(t, sysno);
            return Errno.ENOSYS;
        },
        SupportLevel = SyscallSupportLevel.SupportUnimplemented,
        Note = Prefix(note) + "Returns " + GoText.Quote(Errno.EPERM.Message()) + " if the process does not have " + c + "; " +
            GoText.Quote(Errno.ENOSYS.Message()) + " otherwise.",
        URLs = urls,
    };

    private static string Prefix(string note) => note == "" ? "" : note + "; ";
}

/// <summary>
/// Counts unimplemented syscalls by number (Go: IncrementUnimplementedSyscallCounter
/// and Kernel.EmitUnimplementedEvent). The event channel message is not sent.
/// </summary>
public static class UnimplementedCounter
{
    private const ulong MaxSyscallNum = 2000;
    private static readonly long[] s_counts = new long[MaxSyscallNum + 2];

    /// <summary>Increments the count of sysno.</summary>
    public static void Increment(ulong sysno)
    {
        if (sysno > MaxSyscallNum)
        {
            sysno = MaxSyscallNum + 1;
        }
        Interlocked.Increment(ref s_counts[sysno]);
    }

    /// <summary>Records an unimplemented syscall by t.</summary>
    public static void EmitEvent(KTask t, ulong sysno) => Increment(sysno);

    /// <summary>The count of sysno; numbers above the maximum share one slot.</summary>
    public static long Count(ulong sysno) => Volatile.Read(ref s_counts[Math.Min(sysno, MaxSyscallNum + 1)]);
}
