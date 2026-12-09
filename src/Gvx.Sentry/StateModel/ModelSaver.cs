// Converts live Sentry objects to the state model, the C# form of the
// objects Go's stateify saves (see oracle/stateifycs.go). Each live class
// converts itself in its package's *StateSave.cs file; this class keeps the
// identity map that makes shared Go pointers shared model references.

using Gvx.State;
using MA = Gvx.Sentry.StateModel.Atomicbitops;

namespace Gvx.Sentry.StateModel;

/// <summary>The save side of the state model: one per checkpoint.</summary>
public sealed class ModelSaver(IContext ctx)
{
    // The identity maps of the last finished save on this thread, kept with
    // their capacity so repeated checkpoints do not regrow them.
    [ThreadStatic]
    private static Dictionary<object, object>? t_models;
    [ThreadStatic]
    private static Dictionary<object, object>? t_bases;

    private readonly Dictionary<object, object> _models = Take(ref t_models);

    /// <summary>The model of the kernel being saved, which Go's MemoryManagers hold as their platform.</summary>
    internal object? Kernel { get; set; }

    /// <summary>The context of the save.</summary>
    public IContext Ctx { get; } = ctx;

    /// <summary>Returns the model already made for live.</summary>
    public bool TryGet<T>(object live, out T model)
        where T : class
    {
        if (_models.TryGetValue(live, out object? m))
        {
            model = (T)m;
            return true;
        }
        model = null!;
        return false;
    }

    /// <summary>Records model as the model of live and returns it.</summary>
    public T Add<T>(object live, T model)
        where T : class
    {
        _models.Add(live, model);
        return model;
    }

    private readonly Dictionary<object, object> _bases = Take(ref t_bases);

    private static Dictionary<object, object> Take(ref Dictionary<object, object>? cached)
    {
        Dictionary<object, object>? m = cached;
        cached = null;
        return m ?? new(ReferenceEqualityComparer.Instance);
    }

    /// <summary>
    /// Ends the save: drops the identity maps' references and keeps the maps
    /// for this thread's next save unless they grew large.
    /// </summary>
    internal void Release()
    {
        const int maxPooled = 1 << 16;
        if (_models.Count > maxPooled || _bases.Count > maxPooled)
        {
            return;
        }
        _models.Clear();
        _bases.Clear();
        t_models = _models;
        t_bases = _bases;
    }

    /// <summary>
    /// Returns the model of live's base class, where Go embeds a struct that
    /// the port inherits (tmpfs.inode in tmpfs.regularFile).
    /// </summary>
    public bool TryGetBase<T>(object live, out T model)
        where T : class
    {
        if (_bases.TryGetValue(live, out object? m))
        {
            model = (T)m;
            return true;
        }
        model = null!;
        return false;
    }

    /// <summary>Records model as the model of live's base class.</summary>
    public void AddBase(object live, object model) => _bases.Add(live, model);

    /// <summary>The atomicbitops.Int32 holding v.</summary>
    public static MA.Int32 I32(int v) => new() { value = v };

    /// <summary>The atomicbitops.Int64 holding v.</summary>
    public static MA.Int64 I64(long v) => new() { value = v };

    /// <summary>The atomicbitops.Uint32 holding v.</summary>
    public static MA.Uint32 U32(uint v) => new() { value = v };

    /// <summary>The atomicbitops.Uint64 holding v.</summary>
    public static MA.Uint64 U64(ulong v) => new() { value = v };

    /// <summary>The atomicbitops.Bool holding v.</summary>
    public static MA.Bool B(bool v) => new() { Uint32 = U32(v ? 1u : 0u) };

    /// <summary>A Go string.</summary>
    public static ByteString S(string? s) => string.IsNullOrEmpty(s) ? default : ByteString.FromString(s);

    /// <summary>A Go set (map[K]struct{}) of the models of live, or null when live is null.</summary>
    public static Dictionary<TM, GoEmpty>? Set<TL, TM>(IEnumerable<TL>? live, Func<TL, TM> model)
        where TM : notnull
    {
        if (live is null)
        {
            return null;
        }
        var d = new Dictionary<TM, GoEmpty>();
        foreach (TL l in live)
        {
            d[model(l)] = default;
        }
        return d;
    }
}
