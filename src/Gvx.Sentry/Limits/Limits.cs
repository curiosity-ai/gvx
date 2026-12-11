// Port of pkg/sentry/limits/limits.go, linux.go, and context.go.

using System.Collections.Frozen;
using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Sentry.Limits;

/// <summary>A resource limit type (Go <c>limits.LimitType</c>).</summary>
public enum LimitType : long
{
    CPU,
    FileSize,
    Data,
    Stack,
    Core,
    Rss,
    ProcessCount,
    NumberOfFiles,
    MemoryLocked,
    AS,
    Locks,
    SignalsPending,
    MessageQueueBytes,
    Nice,
    RealTimePriority,
    Rttime,
}

/// <summary>Methods of <see cref="LimitType"/>.</summary>
public static class LimitTypeExtensions
{
    /// <summary>The limit name as /proc/[pid]/limits prints it.</summary>
    public static string Name(this LimitType lt) => lt switch
    {
        LimitType.CPU => "Max cpu time",
        LimitType.FileSize => "Max file size",
        LimitType.Data => "Max data size",
        LimitType.Stack => "Max stack size",
        LimitType.Core => "Max core file size",
        LimitType.Rss => "Max resident set",
        LimitType.ProcessCount => "Max processes",
        LimitType.NumberOfFiles => "Max open files",
        LimitType.MemoryLocked => "Max locked memory",
        LimitType.AS => "Max address space",
        LimitType.Locks => "Max file locks",
        LimitType.SignalsPending => "Max pending signals",
        LimitType.MessageQueueBytes => "Max msgqueue size",
        LimitType.Nice => "Max nice priority",
        LimitType.RealTimePriority => "Max realtime priority",
        LimitType.Rttime => "Max realtime timeout",
        _ => "unknown",
    };

    /// <summary>The unit of the limit as /proc/[pid]/limits prints it.</summary>
    public static string Unit(this LimitType lt) => lt switch
    {
        LimitType.CPU => "seconds",
        LimitType.FileSize or LimitType.Data or LimitType.Stack or LimitType.Core or LimitType.Rss => "bytes",
        LimitType.ProcessCount => "processes",
        LimitType.NumberOfFiles => "files",
        LimitType.MemoryLocked or LimitType.AS or LimitType.MessageQueueBytes => "bytes",
        LimitType.Locks => "locks",
        LimitType.SignalsPending => "signals",
        LimitType.Rttime => "us",
        _ => "",
    };
}

/// <summary>A soft and hard limit pair (Go <c>limits.Limit</c>).</summary>
public record struct Limit(ulong Cur, ulong Max);

/// <summary>
/// The resource limits of a task (Go <c>limits.LimitSet</c>). Go keeps a map;
/// this keeps the 16 known types in a fixed array and others in a dictionary,
/// which behaves the same and allocates nothing on Get.
/// </summary>
public sealed partial class LimitSet
{
    private const int Known = 16;

    private readonly Lock _mu = new();
    private readonly Limit[] _data = new Limit[Known];
    private uint _present;
    private Dictionary<LimitType, Limit>? _other;

    /// <summary>Returns a new empty set (Go <c>NewLimitSet</c>).</summary>
    public LimitSet()
    {
    }

    private bool TryGet(LimitType t, out Limit v)
    {
        if ((ulong)t < Known)
        {
            v = _data[(int)t];
            return (_present & (1u << (int)t)) != 0;
        }
        if (_other is { } o)
        {
            return o.TryGetValue(t, out v);
        }
        v = default;
        return false;
    }

    private void Put(LimitType t, Limit v)
    {
        if ((ulong)t < Known)
        {
            _data[(int)t] = v;
            _present |= 1u << (int)t;
            return;
        }
        (_other ??= [])[t] = v;
    }

    /// <summary>Returns a deep copy (Go <c>GetCopy</c>).</summary>
    public LimitSet GetCopy()
    {
        lock (_mu)
        {
            var c = new LimitSet();
            _data.CopyTo(c._data, 0);
            c._present = _present;
            if (_other is { } o)
            {
                c._other = new Dictionary<LimitType, Limit>(o);
            }
            return c;
        }
    }

    /// <summary>Returns the limit of type t, or infinity if unset.</summary>
    public Limit Get(LimitType t)
    {
        lock (_mu)
        {
            return TryGet(t, out Limit s) ? s : new Limit(Limits.Infinity, Limits.Infinity);
        }
    }

    /// <summary>Returns the soft limit of t, capped at max.</summary>
    public ulong GetCapped(LimitType t, ulong max)
    {
        Limit s = Get(t);
        if (s.Cur == Limits.Infinity || s.Cur > max)
        {
            return max;
        }
        return s.Cur;
    }

    /// <summary>Sets the limit of t without checks.</summary>
    public void SetUnchecked(LimitType t, Limit v)
    {
        lock (_mu)
        {
            Put(t, v);
        }
    }

    /// <summary>
    /// Sets the limit of t and returns the previous value in old. If t is
    /// already set, unprivileged callers may not raise the hard limit (EPERM),
    /// and the soft limit may not exceed the hard limit (EINVAL).
    /// </summary>
    public Errno Set(LimitType t, Limit v, bool privileged, out Limit old)
    {
        lock (_mu)
        {
            if (TryGet(t, out Limit cur))
            {
                if (cur.Max < v.Max && !privileged)
                {
                    old = default;
                    return Errno.EPERM;
                }
                if (v.Cur > v.Max)
                {
                    old = default;
                    return Errno.EINVAL;
                }
            }
            old = cur;
            Put(t, v);
            return Errno.NOERRNO;
        }
    }
}

/// <summary>Package-level members of pkg/sentry/limits.</summary>
public static class Limits
{
    /// <summary>The maximum possible limit value.</summary>
    public const ulong Infinity = ulong.MaxValue;

    /// <summary>The Context.Value key of a <see cref="LimitSet"/>.</summary>
    public static readonly object CtxLimits = new();

    /// <summary>Every limit type, in order.</summary>
    public static ReadOnlySpan<LimitType> AllLimitTypes =>
    [
        LimitType.CPU, LimitType.FileSize, LimitType.Data, LimitType.Stack, LimitType.Core, LimitType.Rss,
        LimitType.ProcessCount, LimitType.NumberOfFiles, LimitType.MemoryLocked, LimitType.AS, LimitType.Locks,
        LimitType.SignalsPending, LimitType.MessageQueueBytes, LimitType.Nice, LimitType.RealTimePriority,
        LimitType.Rttime,
    ];

    /// <summary>Maps Linux RLIMIT_* numbers to limit types.</summary>
    public static readonly FrozenDictionary<long, LimitType> FromLinuxResource = new Dictionary<long, LimitType>
    {
        [Linux.RLIMIT_CPU] = LimitType.CPU,
        [Linux.RLIMIT_FSIZE] = LimitType.FileSize,
        [Linux.RLIMIT_DATA] = LimitType.Data,
        [Linux.RLIMIT_STACK] = LimitType.Stack,
        [Linux.RLIMIT_CORE] = LimitType.Core,
        [Linux.RLIMIT_RSS] = LimitType.Rss,
        [Linux.RLIMIT_NPROC] = LimitType.ProcessCount,
        [Linux.RLIMIT_NOFILE] = LimitType.NumberOfFiles,
        [Linux.RLIMIT_MEMLOCK] = LimitType.MemoryLocked,
        [Linux.RLIMIT_AS] = LimitType.AS,
        [Linux.RLIMIT_LOCKS] = LimitType.Locks,
        [Linux.RLIMIT_SIGPENDING] = LimitType.SignalsPending,
        [Linux.RLIMIT_MSGQUEUE] = LimitType.MessageQueueBytes,
        [Linux.RLIMIT_NICE] = LimitType.Nice,
        [Linux.RLIMIT_RTPRIO] = LimitType.RealTimePriority,
        [Linux.RLIMIT_RTTIME] = LimitType.Rttime,
    }.ToFrozenDictionary();

    /// <summary>Maps Linux RLIMIT_* names to limit types.</summary>
    public static readonly FrozenDictionary<string, LimitType> FromLinuxResourceName = new Dictionary<string, LimitType>
    {
        ["RLIMIT_AS"] = LimitType.AS,
        ["RLIMIT_CORE"] = LimitType.Core,
        ["RLIMIT_CPU"] = LimitType.CPU,
        ["RLIMIT_DATA"] = LimitType.Data,
        ["RLIMIT_FSIZE"] = LimitType.FileSize,
        ["RLIMIT_LOCKS"] = LimitType.Locks,
        ["RLIMIT_MEMLOCK"] = LimitType.MemoryLocked,
        ["RLIMIT_MSGQUEUE"] = LimitType.MessageQueueBytes,
        ["RLIMIT_NICE"] = LimitType.Nice,
        ["RLIMIT_NOFILE"] = LimitType.NumberOfFiles,
        ["RLIMIT_NPROC"] = LimitType.ProcessCount,
        ["RLIMIT_RSS"] = LimitType.Rss,
        ["RLIMIT_RTPRIO"] = LimitType.RealTimePriority,
        ["RLIMIT_RTTIME"] = LimitType.Rttime,
        ["RLIMIT_SIGPENDING"] = LimitType.SignalsPending,
        ["RLIMIT_STACK"] = LimitType.Stack,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>Converts a Linux rlimit value to a limit value.</summary>
    public static ulong FromLinux(ulong rl) => rl == Linux.RLimInfinity ? Infinity : rl;

    /// <summary>Converts a limit value to a Linux rlimit value.</summary>
    public static ulong ToLinux(ulong l) => l == Infinity ? Linux.RLimInfinity : l;

    /// <summary>Returns a set holding the Linux initial limits (Go <c>NewLinuxLimitSet</c>).</summary>
    public static LimitSet NewLinuxLimitSet()
    {
        var ls = new LimitSet();
        foreach (var (rlt, rl) in Linux.InitRLimits)
        {
            if (!FromLinuxResource.TryGetValue(rlt, out LimitType lt))
            {
                throw new InvalidOperationException($"unknown rlimit type {rlt}");
            }
            ls.SetUnchecked(lt, new Limit(FromLinux(rl.Cur), FromLinux(rl.Max)));
        }
        return ls;
    }

    /// <summary>
    /// Returns the Linux initial limits adjusted to what a Linux distribution
    /// sets (Go <c>NewLinuxDistroLimitSet</c>).
    /// </summary>
    public static LimitSet NewLinuxDistroLimitSet()
    {
        LimitSet ls = NewLinuxLimitSet();
        // GNU bash allocates 16 bytes per process and OOMs if this is too
        // high. 1,048,576 ought to be enough for anyone.
        Limit l = ls.Get(LimitType.ProcessCount);
        l.Cur = 1 << 20;
        ls.Set(LimitType.ProcessCount, l, privileged: true, out _);
        return ls;
    }

    /// <summary>Returns the LimitSet of ctx, or null.</summary>
    public static LimitSet? FromContext(IContext ctx) => ctx.Value(CtxLimits) is { } v ? (LimitSet)v : null;

    /// <summary>Returns the LimitSet of ctx and throws if there is none.</summary>
    public static LimitSet FromContextOrDie(IContext ctx) =>
        ctx.Value(CtxLimits) is { } v ? (LimitSet)v : throw new InvalidOperationException("failed to create limit set from context");
}
