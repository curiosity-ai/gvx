// Port of pkg/sentry/seccheck/seccheck.go and seqatomic_sinkslice_unsafe.go:
// points, field masks, the Sink interface, and the registration State.

using System.Runtime.CompilerServices;
using Google.Protobuf;
using Gvx.Errors;
using Gvx.Sentry.Seccheck.Points.Proto;
using PbSyscall = Gvx.Sentry.Seccheck.Points.Proto.Syscall;

namespace Gvx.Sentry.Seccheck;

/// <summary>A checkpoint, a point at which a security check occurs (Go: Point).</summary>
public enum Point : ulong
{
    /// <summary>sentry/clone.</summary>
    Clone = 0,
    /// <summary>container/start.</summary>
    ContainerStart,
    /// <summary>sentry/execve.</summary>
    Execve,
    /// <summary>sentry/exit_notify_parent.</summary>
    ExitNotifyParent,
    /// <summary>sentry/task_exit.</summary>
    TaskExit,
    /// <summary>sentry/mmap.</summary>
    Mmap,
}

/// <summary>The index of a single optional field of a Point (Go: Field).</summary>
public enum Field : ulong
{
    // Fields that come from the Context (FieldCtxtX).
    CtxtContainerID = 0,
    CtxtCredentials = 1,
    CtxtCwd = 2,
    CtxtProcessName = 3,
    CtxtThreadGroupID = 4,
    CtxtThreadGroupStartTime = 5,
    CtxtThreadID = 6,
    CtxtThreadStartTime = 7,
    CtxtTime = 8,
    CtxtParentThreadGroupID = 9,
    CtxtIsExecSession = 10,

    // container/start.
    ContainerStartEnv = 0,

    // sentry/execve.
    SentryExecveBinaryInfo = 0,
    SentryExecveBinarySHA256 = 1,
    SentryExecveBinarySHA1 = 2,
    SentryExecveFdInfo = 3,
    SentryExecvePipeProcInfo = 4,

    // Syscalls (syscall.go).
    SyscallPath = 0,
    SyscallExecveEnvv = 1,
}

/// <summary>A bitmask of optional fields; limited to 64 fields.</summary>
public struct FieldMask : IEquatable<FieldMask>
{
    private ulong _mask;

    /// <summary>The raw bits (Go keeps them unexported).</summary>
    internal readonly ulong Bits => _mask;

    /// <summary>MakeFieldMask: a mask with the given fields set.</summary>
    public static FieldMask Make(params ReadOnlySpan<Field> fields)
    {
        FieldMask m = default;
        foreach (Field f in fields)
        {
            m.Add(f);
        }
        return m;
    }

    // Go shifts a uint64 by the field number: 1<<64 and beyond are zero.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong Bit(Field f) => (ulong)f < 64 ? 1UL << (int)f : 0;

    /// <summary>Reports whether the mask contains the field.</summary>
    public readonly bool Contains(Field field) => (_mask & Bit(field)) != 0;

    /// <summary>Adds a field to the mask.</summary>
    public void Add(Field field) => _mask |= Bit(field);

    /// <summary>Removes a field from the mask.</summary>
    public void Remove(Field field) => _mask &= ~Bit(field);

    /// <summary>Reports whether no bits are set.</summary>
    public readonly bool Empty() => _mask == 0;

    public readonly bool Equals(FieldMask other) => _mask == other._mask;

    public override readonly bool Equals(object? obj) => obj is FieldMask m && Equals(m);

    public override readonly int GetHashCode() => _mask.GetHashCode();

    public static bool operator ==(FieldMask a, FieldMask b) => a._mask == b._mask;

    public static bool operator !=(FieldMask a, FieldMask b) => a._mask != b._mask;
}

/// <summary>The optional fields a Point collects.</summary>
public struct FieldSet : IEquatable<FieldSet>
{
    /// <summary>Optional fields of the Point itself.</summary>
    public FieldMask Local;

    /// <summary>Optional fields from the Context.</summary>
    public FieldMask Context;

    public readonly bool Equals(FieldSet other) => Local == other.Local && Context == other.Context;

    public override readonly bool Equals(object? obj) => obj is FieldSet s && Equals(s);

    public override readonly int GetHashCode() => HashCode.Combine(Local, Context);

    public static bool operator ==(FieldSet a, FieldSet b) => a.Equals(b);

    public static bool operator !=(FieldSet a, FieldSet b) => !a.Equals(b);
}

/// <summary>Stats about a Sink instance.</summary>
public struct SinkStatus
{
    /// <summary>The number of trace points dropped.</summary>
    public ulong DroppedCount;
}

/// <summary>
/// Performs security checks at checkpoints (Go: Sink). Each method X runs at
/// checkpoint X. A non-null error fails the checked operation and skips later
/// sinks.
/// </summary>
public interface ISink
{
    /// <summary>The sink name.</summary>
    string Name();

    /// <summary>The sink runtime status.</summary>
    SinkStatus Status();

    /// <summary>Requests the sink to stop.</summary>
    void Stop();

    GoError? Clone(IContext? ctx, FieldSet fields, CloneInfo info);

    GoError? Execve(IContext? ctx, FieldSet fields, ExecveInfo info);

    GoError? ExitNotifyParent(IContext? ctx, FieldSet fields, ExitNotifyParentInfo info);

    GoError? TaskExit(IContext? ctx, FieldSet fields, TaskExit info);

    GoError? Mmap(IContext? ctx, FieldSet fields, MmapInfo info);

    GoError? ContainerStart(IContext? ctx, FieldSet fields, Start info);

    GoError? Syscall(IContext? ctx, FieldSet fields, ContextData? ctxData, MessageType msgType, IMessage msg);

    GoError? RawSyscall(IContext? ctx, FieldSet fields, PbSyscall info);
}

/// <summary>
/// No-op Sink methods for implementations to inherit and override (Go:
/// SinkDefaults, embedded by sinks).
/// </summary>
public abstract class SinkDefaults : ISink
{
    public abstract string Name();

    public virtual SinkStatus Status() => default;

    public virtual void Stop()
    {
    }

    public virtual GoError? Clone(IContext? ctx, FieldSet fields, CloneInfo info) => null;

    public virtual GoError? Execve(IContext? ctx, FieldSet fields, ExecveInfo info) => null;

    public virtual GoError? ExitNotifyParent(IContext? ctx, FieldSet fields, ExitNotifyParentInfo info) => null;

    public virtual GoError? TaskExit(IContext? ctx, FieldSet fields, TaskExit info) => null;

    public virtual GoError? Mmap(IContext? ctx, FieldSet fields, MmapInfo info) => null;

    public virtual GoError? ContainerStart(IContext? ctx, FieldSet fields, Start info) => null;

    public virtual GoError? Syscall(IContext? ctx, FieldSet fields, ContextData? ctxData, MessageType msgType, IMessage msg) => null;

    public virtual GoError? RawSyscall(IContext? ctx, FieldSet fields, PbSyscall info) => null;
}

/// <summary>The Point a Sink runs at, and the fields it needs there.</summary>
public struct PointReq
{
    public Point Pt;
    public FieldSet Fields;

    public PointReq(Point pt, FieldSet fields)
    {
        Pt = pt;
        Fields = fields;
    }
}

/// <summary>A visitor for <see cref="State.SentToSinks{TVisitor}(ref TVisitor)"/>.</summary>
public interface ISinkVisitor
{
    /// <summary>Runs for one sink; a non-null error stops the iteration.</summary>
    GoError? Visit(ISink sink);
}

/// <summary>The registration state of sinks and enabled points (Go: State).</summary>
public sealed class State
{
    internal const int NumPointsPerUint32 = 32;
    internal const int TotalPoints = Seccheck.PointLengthBeforeSyscalls + Seccheck.SyscallPoints;
    internal const int NumPointBitmaskUint32s = (TotalPoints - 1) / NumPointsPerUint32 + 1;

    // Serializes all changes to the registered sinks and points. Go uses an
    // RWMutex; GetFieldSet is the only reader and is not hot.
    private readonly Lock _registrationMu = new();

    // Bitmask of points with at least one sink. Written under the lock,
    // read with Volatile. Stored inline, as Go's fixed-size array is.
    private EnabledPointBits _enabledPoints;

    [InlineArray(NumPointBitmaskUint32s)]
    private struct EnabledPointBits
    {
        private uint _element0;
    }

    // All registered sinks in execution order. The array is replaced, never
    // mutated, so readers see a consistent snapshot (Go: SeqAtomic slice).
    private ISink[] _sinks = [];

    private readonly List<ISyscallFlagListener> _syscallFlagListeners = [];

    private Dictionary<Point, FieldSet>? _pointFields;

    private ExecveHashCache? _execveHashCache;

    /// <summary>The active ExecveHashCache, or null if unconfigured.</summary>
    public ExecveHashCache? ExecveHashCache() => Volatile.Read(ref _execveHashCache);

    /// <summary>Sets the active ExecveHashCache.</summary>
    public void SetExecveHashCache(ExecveHashCache? cache) => Volatile.Write(ref _execveHashCache, cache);

    /// <summary>Creates an ExecveHashCache if any execve request asks for a binary hash.</summary>
    public void SetupExecveHashCache(long capacity, IReadOnlyList<PointReq> reqs)
    {
        lock (_registrationMu)
        {
            var opts = new ExecveHashOptions();
            foreach (PointReq req in reqs)
            {
                if (req.Pt == Point.Execve)
                {
                    if (req.Fields.Local.Contains(Field.SentryExecveBinarySHA256))
                    {
                        opts.SHA256 = true;
                    }
                    if (req.Fields.Local.Contains(Field.SentryExecveBinarySHA1))
                    {
                        opts.SHA1 = true;
                    }
                }
            }
            if (!opts.SHA256 && !opts.SHA1)
            {
                return;
            }
            SetExecveHashCache(new ExecveHashCache(capacity, opts));
        }
    }

    /// <summary>
    /// Registers a sink to run at checkpoints, after every earlier sink and
    /// only if those return no error.
    /// </summary>
    public void AppendSink(ISink c, IReadOnlyList<PointReq> reqs)
    {
        lock (_registrationMu)
        {
            AppendSinkLocked(c);
            _pointFields ??= [];
            bool updateSyscalls = false;
            foreach (PointReq req in reqs)
            {
                // Go indexes the array: a point past the end panics.
                ulong word = (ulong)req.Pt / NumPointsPerUint32;
                int bit = (int)((ulong)req.Pt % NumPointsPerUint32);
                if (word >= NumPointBitmaskUint32s)
                {
                    throw new IndexOutOfRangeException();
                }
                Volatile.Write(ref _enabledPoints[(int)word], _enabledPoints[(int)word] | (1u << bit));
                if ((ulong)req.Pt >= Seccheck.PointLengthBeforeSyscalls)
                {
                    updateSyscalls = true;
                }
                _pointFields[req.Pt] = req.Fields;
            }
            if (updateSyscalls)
            {
                foreach (ISyscallFlagListener l in _syscallFlagListeners)
                {
                    l.UpdateSecCheck(this);
                }
            }
        }
    }

    /// <summary>Removes every sink, point, and the hash cache, then stops the old sinks.</summary>
    internal void ClearSink()
    {
        ISink[] oldSinks;
        lock (_registrationMu)
        {
            bool updateSyscalls = false;
            for (int i = 0; i < NumPointBitmaskUint32s; i++)
            {
                Volatile.Write(ref _enabledPoints[i], 0);
                if ((ulong)((i + 1) * NumPointsPerUint32) >= Seccheck.PointLengthBeforeSyscalls)
                {
                    updateSyscalls = true;
                }
            }
            if (updateSyscalls)
            {
                foreach (ISyscallFlagListener l in _syscallFlagListeners)
                {
                    l.UpdateSecCheck(this);
                }
            }
            _pointFields = null;
            SetExecveHashCache(null);
            oldSinks = GetSinks();
            Volatile.Write(ref _sinks, []);
            // Go stops the sinks while still holding the lock (deferred unlock).
            foreach (ISink sink in oldSinks)
            {
                sink.Stop();
            }
        }
    }

    /// <summary>Adds a listener notified whenever syscall point enablement changes.</summary>
    public void AddSyscallFlagListener(ISyscallFlagListener listener)
    {
        lock (_registrationMu)
        {
            _syscallFlagListeners.Add(listener);
        }
    }

    /// <summary>Reports whether any Sink is registered for the checkpoint.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Enabled(Point p)
    {
        ulong word = (ulong)p / NumPointsPerUint32;
        if (word >= NumPointBitmaskUint32s)
        {
            return false;
        }
        // word < NumPointBitmaskUint32s was just checked, so the element is
        // inside the inline array; Unsafe.Add skips the second bounds check.
        uint bits = Volatile.Read(ref Unsafe.Add(ref Unsafe.As<EnabledPointBits, uint>(ref _enabledPoints), (nint)word));
        return ((bits >> (int)((uint)p % NumPointsPerUint32)) & 1) != 0;
    }

    /// <summary>The registered sinks, in execution order.</summary>
    public ISink[] GetSinks() => Volatile.Read(ref _sinks);

    private void AppendSinkLocked(ISink c)
    {
        ISink[] old = _sinks;
        var next = new ISink[old.Length + 1];
        old.CopyTo(next, 0);
        next[^1] = c;
        Volatile.Write(ref _sinks, next);
    }

    /// <summary>Calls fn for each sink, stopping at the first error.</summary>
    public GoError? SentToSinks(Func<ISink, GoError?> fn)
    {
        foreach (ISink c in GetSinks())
        {
            GoError? err = fn(c);
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }

    /// <summary>Allocation-free SentToSinks: visits each sink, stopping at the first error.</summary>
    public GoError? SentToSinks<TVisitor>(ref TVisitor visitor)
        where TVisitor : ISinkVisitor, allows ref struct
    {
        foreach (ISink c in GetSinks())
        {
            GoError? err = visitor.Visit(c);
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }

    /// <summary>The FieldSet configured for a Point (zero if none).</summary>
    public FieldSet GetFieldSet(Point p)
    {
        lock (_registrationMu)
        {
            return _pointFields is not null && _pointFields.TryGetValue(p, out FieldSet fs) ? fs : default;
        }
    }

    /// <summary>Reports whether the point for the syscall is enabled.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool SyscallEnabled(SyscallType typ, ulong sysno)
    {
        // Prevent overflow.
        if (sysno >= Gvx.Abi.Sentry.Sentry.MaxSyscallNum)
        {
            return false;
        }
        return Enabled(Seccheck.GetPointForSyscall(typ, sysno));
    }
}
