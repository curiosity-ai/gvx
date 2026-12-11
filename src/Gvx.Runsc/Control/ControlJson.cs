// Go encoding/json for the control message types, on the spec codec
// (Gvx.Specs.SpecJson), plus the Go synchronization helpers the multiplexer
// needs (sync.WaitGroup and condition waits that a context can interrupt).

using System.Buffers;
using Gvx.Runsc;
using Gvx.Specs;

namespace Gvx.GvxControl;

/// <summary>json.Marshal and json.Unmarshal for control messages.</summary>
public static class ControlJson
{
    static ControlJson()
    {
        GoTypes.RegisterCollection(typeof(List<PortRuleInfo>), static () => new List<PortRuleInfo>());
        GoTypes.RegisterCollection(typeof(List<MountInfo>), static () => new List<MountInfo>());
        GoTypes.RegisterCollection(typeof(List<ProcessInfo>), static () => new List<ProcessInfo>());
        GoTypes.RegisterCollection(typeof(List<KernelLogRecord>), static () => new List<KernelLogRecord>());
        GoTypes.RegisterCollection(typeof(List<NetStatsSample>), static () => new List<NetStatsSample>());
        GoTypes.RegisterCollection(typeof(List<BlockStatsSample>), static () => new List<BlockStatsSample>());
        GoTypes.RegisterCollection(typeof(List<RPCFSEntry>), static () => new List<RPCFSEntry>());
        GoTypes.RegisterCollection(typeof(Dictionary<string, byte[]?>), static () => new Dictionary<string, byte[]?>(StringComparer.Ordinal));
    }

    /// <summary>json.Marshal of a struct.</summary>
    public static byte[] Marshal(GoStruct v) => SpecJson.Marshal(v);

    /// <summary>
    /// json.Marshal of an `any` value: a struct, raw JSON bytes (a
    /// json.RawMessage), or a value of the spec codec's interface model
    /// (string, bool, double, List, Dictionary). Null gives "null".
    /// </summary>
    public static byte[] MarshalAny(object? v)
    {
        switch (v)
        {
            case GoStruct s:
                return SpecJson.Marshal(s);
            case byte[] raw:
            {
                var w = new ArrayBufferWriter<byte>();
                if (!SpecJson.CompactRaw(w, raw))
                {
                    throw new RunscException("json: error calling MarshalJSON for type json.RawMessage: invalid JSON");
                }
                return w.WrittenSpan.ToArray();
            }
            default:
            {
                var w = new ArrayBufferWriter<byte>();
                SpecJson.WriteValue(w, v, GoAnyType.Instance);
                return w.WrittenSpan.ToArray();
            }
        }
    }

    /// <summary>json.Unmarshal into target. Returns Go's error text, or null.</summary>
    public static string? Unmarshal(ReadOnlySpan<byte> data, GoStruct target) => SpecJson.Unmarshal(data, target);

    /// <summary>
    /// json.Unmarshal into an `any`: strings, bools, doubles, List, and
    /// Dictionary. Throws with Go's error text.
    /// </summary>
    public static object? UnmarshalAny(ReadOnlySpan<byte> data)
    {
        object? v = SpecJson.UnmarshalAny(data, out string? err);
        if (err is not null)
        {
            throw new RunscException(err);
        }
        return v;
    }
}

/// <summary>sync.WaitGroup.</summary>
internal sealed class WaitGroup
{
    private readonly object _mu = new();
    private int _n;

    public void Add(int delta)
    {
        lock (_mu)
        {
            _n += delta;
            if (_n == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    public void Done() => Add(-1);

    public void Wait()
    {
        lock (_mu)
        {
            while (_n > 0)
            {
                Monitor.Wait(_mu);
            }
        }
    }

    /// <summary>Waits until the count is zero or ct ends; returns false on cancellation.</summary>
    public bool Wait(CancellationToken ct)
    {
        lock (_mu)
        {
            while (_n > 0)
            {
                if (!Cond.Wait(_mu, ct))
                {
                    return false;
                }
            }
            return true;
        }
    }
}

/// <summary>Condition waits on a monitor that a token can interrupt.</summary>
internal static class Cond
{
    /// <summary>
    /// Waits on m, which the caller holds, until a pulse or until ct ends.
    /// Returns false without waiting when ct has already ended.
    /// </summary>
    public static bool Wait(object m, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            return false;
        }
        if (!ct.CanBeCanceled)
        {
            Monitor.Wait(m);
            return true;
        }
        CancellationTokenRegistration reg = ct.UnsafeRegister(static o =>
        {
            lock (o!)
            {
                Monitor.PulseAll(o);
            }
        }, m);
        try
        {
            Monitor.Wait(m);
        }
        finally
        {
            // Unregister does not wait for a running callback, which needs m.
            reg.Unregister();
        }
        return true;
    }
}
