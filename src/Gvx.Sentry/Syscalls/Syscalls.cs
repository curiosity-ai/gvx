// Port of pkg/sentry/syscalls/syscalls.go: constructors for syscall table
// entries, including the *Point variants that carry seccheck callbacks.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Metric;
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
/// Counts unimplemented syscalls by number (Go: IncrementUnimplementedSyscallCounter).
/// <see cref="EmitEvent"/> also sends the kernel's UnimplementedSyscall event
/// (Go: Kernel.EmitUnimplementedEvent).
/// </summary>
public static class UnimplementedCounter
{
    private const ulong MaxSyscallNum = 2000;
    private static readonly long[] s_counts = new long[MaxSyscallNum + 2];

    /// <summary>The /unimplemented_syscalls metric and its field values (Go: unimplementedSyscallCounter).</summary>
    private sealed class Metric
    {
        public readonly FieldValue[] Numbers;
        public readonly Uint64Metric Counter;

        public Metric(MetricSet set)
        {
            // Go: the allowed values are "0" to "2000", then "-1" for numbers out of range.
            Numbers = new FieldValue[MaxSyscallNum + 2];
            for (ulong i = 0; i <= MaxSyscallNum; i++)
            {
                Numbers[i] = new FieldValue(i.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            Numbers[^1] = new FieldValue("-1");
            var md = new Uint64Metadata
            {
                Cumulative = true,
                Sync = true,
                Description = "Number of times the application tried to call an unimplemented syscall, broken down by syscall number",
                Fields = [Field.New("sysno", Numbers)],
            };
            if (set.NewUint64Metric("/unimplemented_syscalls", md, out Uint64Metric? m) is { } err)
            {
                throw new InvalidOperationException($"Unable to create metric \"/unimplemented_syscalls\": {err.Message}");
            }
            Counter = m!;
        }
    }

    private static readonly Lazy<Metric> s_metric = new(() => new Metric(MetricSet.Default));

    /// <summary>
    /// Creates the /unimplemented_syscalls metric in <see cref="MetricSet.Default"/>,
    /// as Go's RegisterSyscallTable does for the first table. Boot code calls it
    /// before metric initialization.
    /// </summary>
    public static void Register() => _ = s_metric.Value;

    /// <summary>Increments the count of sysno.</summary>
    public static void Increment(ulong sysno)
    {
        if (sysno > MaxSyscallNum)
        {
            sysno = MaxSyscallNum + 1;
        }
        Interlocked.Increment(ref s_counts[sysno]);
        if (s_metric.IsValueCreated)
        {
            Metric m = s_metric.Value;
            m.Counter.Increment(m.Numbers[(int)sysno]);
        }
    }

    /// <summary>Records an unimplemented syscall by t and emits its event (Go: t.Kernel().EmitUnimplementedEvent).</summary>
    public static void EmitEvent(KTask t, ulong sysno) => t.Kernel().EmitUnimplementedEvent(t, sysno);

    /// <summary>The count of sysno; numbers above the maximum share one slot.</summary>
    public static long Count(ulong sysno) => Volatile.Read(ref s_counts[Math.Min(sysno, MaxSyscallNum + 1)]);
}
