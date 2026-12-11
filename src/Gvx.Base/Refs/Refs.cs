// Port of pkg/refs/refcounter.go and refs_map.go, plus the reference count of
// the refs_template.go instantiations (*_refs.go) as AtomicRefCount.
//
// Leak checking works as in Go: Register and Unregister track live objects
// while a leak mode is set, and DoLeakCheck reports what is left. Go finds
// leaks of unreachable objects through finalizers at exit (OnExit runs a GC);
// the port tracks objects strongly, so a leaked object stays reported until
// Unregister. Stacks come from System.Diagnostics.StackTrace.

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.AtomicBitops;
using AtomicInt64 = Gvx.AtomicBitops.Int64;

namespace Gvx.Refs;

/// <summary>A reference-counted object (refs.RefCounter).</summary>
public interface IRefCounter
{
    void IncRef();

    void DecRef(IContext ctx);
}

/// <summary>A reference counter that can take a reference only if one is held (refs.TryRefCounter).</summary>
public interface ITryRefCounter : IRefCounter
{
    bool TryIncRef();
}

/// <summary>The leak checking mode (refs.LeakMode).</summary>
public enum LeakMode : uint
{
    /// <summary>No leak checking.</summary>
    NoLeakChecking,

    /// <summary>Logs a warning with the names of leaked objects.</summary>
    LeaksLogWarning,

    /// <summary>Panics on leaks.</summary>
    LeaksPanic,
}

/// <summary>An object tracked by the leak checker (refs.CheckedObject).</summary>
public interface ICheckedObject
{
    /// <summary>The type name of the object.</summary>
    string RefType();

    /// <summary>The message printed when the object leaks.</summary>
    string LeakMessage();

    /// <summary>Reports whether reference changes should be logged.</summary>
    bool LogRefs();
}

/// <summary>An object that can opt out of leak reports (Go leakCheckDisabled).</summary>
public interface ILeakCheckDisabled
{
    bool LeakCheckDisabled();
}

/// <summary>Package-level functions of pkg/refs.</summary>
public static class Refs
{
    private static Uint32 s_leakMode;
    private static readonly Lock s_liveObjectsMu = new();
    private static readonly HashSet<ICheckedObject> s_liveObjects = new(ReferenceEqualityComparer.Instance);
    private static int s_checkedOnce;

    /// <summary>Counts cleanups that must finish before a leak check (refs.CleanupSync, a WaitGroup).</summary>
    public static readonly CountdownEvent CleanupSync = new(1);

    /// <summary>Parses a flag value: "disabled", "log-names", or "panic" (LeakMode.Set).</summary>
    public static bool TrySetLeakMode(string v, out LeakMode mode)
    {
        mode = v switch
        {
            "disabled" => LeakMode.NoLeakChecking,
            "log-names" => LeakMode.LeaksLogWarning,
            "panic" => LeakMode.LeaksPanic,
            _ => (LeakMode)uint.MaxValue,
        };
        return mode != (LeakMode)uint.MaxValue;
    }

    /// <summary>Parses a flag value. Throws with the Go error text on an unknown value.</summary>
    public static LeakMode ParseLeakMode(string v) =>
        TrySetLeakMode(v, out LeakMode m) ? m : throw new FormatException($"invalid ref leak mode \"{v}\"");

    /// <summary>The flag name of a mode. Throws (Go panics) for unknown values.</summary>
    public static string String(this LeakMode l) => l switch
    {
        LeakMode.NoLeakChecking => "disabled",
        LeakMode.LeaksLogWarning => "log-names",
        LeakMode.LeaksPanic => "panic",
        _ => throw new InvalidOperationException($"invalid ref leak mode {(uint)l}"),
    };

    /// <summary>Sets the leak checking mode.</summary>
    public static void SetLeakMode(LeakMode mode) => s_leakMode.Store((uint)mode);

    /// <summary>The current leak checking mode.</summary>
    public static LeakMode GetLeakMode() => (LeakMode)s_leakMode.Load();

    /// <summary>Reports whether leak checking is on.</summary>
    public static bool LeakCheckEnabled() => GetLeakMode() != LeakMode.NoLeakChecking;

    /// <summary>Tracks obj while leak checking is on. Throws if it is already tracked.</summary>
    public static void Register(ICheckedObject obj)
    {
        if (!LeakCheckEnabled())
        {
            return;
        }
        lock (s_liveObjectsMu)
        {
            if (!s_liveObjects.Add(obj))
            {
                throw new InvalidOperationException($"Unexpected entry in leak checking map: reference {Ptr(obj)} already added");
            }
        }
        if (obj.LogRefs())
        {
            LogEvent(obj, "registered");
        }
    }

    /// <summary>Stops tracking obj. Throws if it is not tracked.</summary>
    public static void Unregister(ICheckedObject obj)
    {
        if (!LeakCheckEnabled())
        {
            return;
        }
        lock (s_liveObjectsMu)
        {
            if (!s_liveObjects.Remove(obj))
            {
                throw new InvalidOperationException($"Expected to find entry in leak checking map for reference {Ptr(obj)}");
            }
        }
        if (obj.LogRefs())
        {
            LogEvent(obj, "unregistered");
        }
    }

    public static void LogIncRef(ICheckedObject obj, long refs)
    {
        if (LeakCheckEnabled() && obj.LogRefs())
        {
            LogEvent(obj, $"IncRef to {refs}");
        }
    }

    public static void LogTryIncRef(ICheckedObject obj, long refs)
    {
        if (LeakCheckEnabled() && obj.LogRefs())
        {
            LogEvent(obj, $"TryIncRef to {refs}");
        }
    }

    public static void LogDecRef(ICheckedObject obj, long refs)
    {
        if (LeakCheckEnabled() && obj.LogRefs())
        {
            LogEvent(obj, $"DecRef to {refs}");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LogEvent(ICheckedObject obj, string msg) =>
        Log.Emit(LogLevel.Info, $"[{obj.RefType()} {Ptr(obj)}] {msg}:\n{FormatStack(RecordStack())}");

    /// <summary>A stand-in for Go's %p: a stable per-object identity.</summary>
    public static string Ptr(object obj) => $"0x{RuntimeHelpers.GetHashCode(obj):x}";

    /// <summary>Captures the caller's stack (refs.RecordStack).</summary>
    public static StackTrace RecordStack() => new(1, true);

    /// <summary>Formats a stack as "file:line: function" lines (refs.FormatStack).</summary>
    public static string FormatStack(StackTrace st)
    {
        var sb = new StringBuilder();
        foreach (StackFrame f in st.GetFrames())
        {
            sb.Append(f.GetFileName() ?? "?").Append(':').Append(f.GetFileLineNumber()).Append(": ")
              .Append(DiagnosticMethodInfo.Create(f)?.Name ?? "?").Append('\n');
        }
        return sb.ToString();
    }

    /// <summary>Runs a GC when leak checking is on (refs.OnExit).</summary>
    public static void OnExit()
    {
        if (LeakCheckEnabled())
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
    }

    /// <summary>Checks for leaks once per process.</summary>
    public static void DoLeakCheck()
    {
        if (LeakCheckEnabled() && Interlocked.Exchange(ref s_checkedOnce, 1) == 0)
        {
            DoLeakCheckCore();
        }
    }

    /// <summary>Checks for leaks every time it is called.</summary>
    public static void DoRepeatedLeakCheck()
    {
        if (LeakCheckEnabled())
        {
            DoLeakCheckCore();
        }
    }

    /// <summary>The number of tracked objects.</summary>
    public static int LiveObjects()
    {
        lock (s_liveObjectsMu)
        {
            return s_liveObjects.Count;
        }
    }

    private static void DoLeakCheckCore()
    {
        // CleanupSync starts at one so that a waiter returns once every Add has been matched.
        if (CleanupSync.CurrentCount > 1)
        {
            CleanupSync.Signal();
            CleanupSync.Wait();
            CleanupSync.Reset(1);
        }
        string msg;
        lock (s_liveObjectsMu)
        {
            int leaked = s_liveObjects.Count;
            if (leaked == 0)
            {
                return;
            }
            int n = 0;
            var sb = new StringBuilder($"Leak checking detected {leaked} leaked objects:\n");
            foreach (ICheckedObject obj in s_liveObjects)
            {
                if (obj is ILeakCheckDisabled d && d.LeakCheckDisabled())
                {
                    Log.Emit(LogLevel.Debug, obj.LeakMessage());
                    continue;
                }
                sb.Append(obj.LeakMessage()).Append('\n');
                n++;
            }
            if (n == 0)
            {
                return;
            }
            msg = sb.ToString();
        }
        if (GetLeakMode() == LeakMode.LeaksPanic)
        {
            throw new InvalidOperationException(msg);
        }
        Log.Emit(LogLevel.Warning, msg);
    }
}

/// <summary>
/// The reference count of a refs_template.go instantiation. Embed it as a
/// mutable field (never readonly) and pass the owner for leak tracking.
/// The upper 32 bits hold speculative references, as in Go.
/// </summary>
public struct AtomicRefCount
{
    private AtomicInt64 _refCount;

    /// <summary>Sets the count to one and registers owner (InitRefs).</summary>
    public void InitRefs(ICheckedObject owner)
    {
        _refCount.RacyStore(1);
        Refs.Register(owner);
    }

    /// <summary>The current count (ReadRefs).</summary>
    public long ReadRefs() => _refCount.Load();

    /// <summary>Adds a reference. Throws (Go panics) if the count was not positive.</summary>
    public void IncRef(ICheckedObject owner, bool logging = false)
    {
        long v = _refCount.Add(1);
        if (logging)
        {
            Refs.LogIncRef(owner, v);
        }
        if (v <= 1)
        {
            ThrowIncNonPositive(owner);
        }
    }

    /// <summary>Adds a reference only if one is held.</summary>
    public bool TryIncRef(ICheckedObject owner, bool logging = false)
    {
        const long speculativeRef = 1L << 32;
        if ((int)_refCount.Add(speculativeRef) == 0)
        {
            _refCount.Add(-speculativeRef);
            return false;
        }
        long v = _refCount.Add(-speculativeRef + 1);
        if (logging)
        {
            Refs.LogTryIncRef(owner, v);
        }
        return true;
    }

    /// <summary>Drops a reference. At zero it unregisters owner and returns true; throws below zero.</summary>
    public bool DecRef(ICheckedObject owner, bool logging = false)
    {
        long v = _refCount.Add(-1);
        if (logging)
        {
            Refs.LogDecRef(owner, v);
        }
        if (v < 0)
        {
            ThrowDecNonPositive(owner);
        }
        if (v == 0)
        {
            Refs.Unregister(owner);
            return true;
        }
        return false;
    }

    /// <summary>
    /// Sets the count that a checkpoint saved and registers owner if
    /// references remain (the load of refCount, then afterLoad).
    /// </summary>
    public void LoadRefs(ICheckedObject owner, long refs)
    {
        _refCount.RacyStore(refs);
        AfterLoad(owner);
    }

    /// <summary>Re-registers owner after a restore if references remain (afterLoad).</summary>
    public void AfterLoad(ICheckedObject owner)
    {
        if (ReadRefs() > 0)
        {
            Refs.Register(owner);
        }
    }

    /// <summary>The leak message of a template instantiation.</summary>
    public static string LeakMessage(ICheckedObject owner, long refs) =>
        $"[{owner.RefType()} {Refs.Ptr(owner)}] reference count of {refs} instead of 0";

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowIncNonPositive(ICheckedObject owner) =>
        throw new InvalidOperationException($"Incrementing non-positive count {Refs.Ptr(owner)} on {owner.RefType()}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowDecNonPositive(ICheckedObject owner) =>
        throw new InvalidOperationException($"Decrementing non-positive ref count {Refs.Ptr(owner)}, owned by {owner.RefType()}");
}
