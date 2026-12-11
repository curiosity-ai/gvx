// Converts the state model back to live Sentry objects: the load side of
// ModelSaver. Go's stateify fills each object in place and then runs its
// afterLoad hook once the objects it depends on are loaded. The port
// creates each live object as a shell when the model graph first reaches
// it, fills shells from a work queue (so deep lists do not recurse), and
// then runs the afterLoad hooks in the order they were registered.

using Gvx.State;
using MA = Gvx.Sentry.StateModel.Atomicbitops;

namespace Gvx.Sentry.StateModel;

/// <summary>The load side of the state model: one per restore.</summary>
public sealed class ModelLoader(IContext ctx)
{
    private readonly Dictionary<object, object> _lives = new(ReferenceEqualityComparer.Instance);
    private readonly Queue<Action> _fills = new();
    private readonly List<Action> _late = [];
    private readonly List<Action> _afterLoad = [];

    /// <summary>The context of the restore.</summary>
    public IContext Ctx { get; } = ctx;

    /// <summary>The kernel being restored, which Go's MemoryManagers hold as their platform.</summary>
    internal Kernel.Kernel? Kernel { get; set; }

    /// <summary>The live object made for model, if any.</summary>
    public bool TryGet<T>(object model, out T live)
        where T : class
    {
        if (_lives.TryGetValue(model, out object? l))
        {
            live = (T)l;
            return true;
        }
        live = null!;
        return false;
    }

    /// <summary>Records live as the live object of model and returns it.</summary>
    public T Add<T>(object model, T live)
        where T : class
    {
        _lives.Add(model, live);
        return live;
    }

    /// <summary>
    /// Returns the live object of model, creating it with create and
    /// queueing fill when the graph first reaches model.
    /// </summary>
    public TL? Obj<TM, TL>(TM? model, Func<TM, TL> create, Action<TL, TM> fill)
        where TM : class
        where TL : class
    {
        if (model is null)
        {
            return null;
        }
        if (_lives.TryGetValue(model, out object? l))
        {
            return (TL)l;
        }
        TL live = create(model);
        _lives.Add(model, live);
        _fills.Enqueue(() => fill(live, model));
        return live;
    }

    /// <summary>Queues fill to run after the shells reached so far are filled.</summary>
    public void Fill(Action fill) => _fills.Enqueue(fill);

    /// <summary>
    /// Runs a after every object is filled: for references to objects that
    /// Go holds inline in another object, which exist once their owner does.
    /// </summary>
    public void Late(Action a) => _late.Add(a);

    /// <summary>Registers an afterLoad hook.</summary>
    public void AfterLoad(Action a) => _afterLoad.Add(a);

    /// <summary>Fills every queued object, then resolves late references and runs the afterLoad hooks.</summary>
    public void Complete()
    {
        while (_fills.TryDequeue(out Action? f))
        {
            f();
        }
        foreach (Action a in _late)
        {
            a();
        }
        _late.Clear();
        // Late references can reach new objects.
        while (_fills.TryDequeue(out Action? f))
        {
            f();
        }
        foreach (Action a in _afterLoad)
        {
            a();
        }
        _afterLoad.Clear();
    }

    /// <summary>The live object of an inline model, which must exist.</summary>
    public T Inline<T>(object model)
        where T : class =>
        TryGet(model, out T live) ? live : throw new StateException($"{model.GetType().FullName} is reached before the object that holds it");

    /// <summary>A Go string.</summary>
    public static string Str(ByteString s) => s.IsEmpty ? "" : s.ToString();

    /// <summary>The value of an atomicbitops.Bool.</summary>
    public static bool B(MA.Bool b) => b.Uint32.value != 0;

    /// <summary>The live set of a Go set (map[K]struct{}), or null when m is null.</summary>
    public static Dictionary<TL, byte>? Set<TM, TL>(Dictionary<TM, GoEmpty>? m, Func<TM, TL> live)
        where TM : notnull
        where TL : notnull
    {
        if (m is null)
        {
            return null;
        }
        var d = new Dictionary<TL, byte>(m.Count, ReferenceEqualityComparer.Instance as IEqualityComparer<TL>);
        foreach (TM k in m.Keys)
        {
            d[live(k)] = 0;
        }
        return d;
    }
}
