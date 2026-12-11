// Port of the legacy wire engine's decoder (pkg/state/decode.go).
//
// Objects are created when the first reference to them is decoded and
// filled when their encoding arrives, which may be earlier (deferred) or
// later in the stream. Completion callbacks (afterLoad, wait, and value
// loaders) run in Go's order once all of an object's dependencies finish.

using Gvx.State.Wire;
using WType = Gvx.State.Wire.Type;

namespace Gvx.State;

/// <summary>A completion callback (internalCallback).</summary>
internal abstract class Callback
{
    /// <summary>The waiting object, or null for user callbacks.</summary>
    public virtual ObjectDecodeState? SourceObject => null;

    public abstract void Run(Decoder d);
}

/// <summary>An object being decoded (objectDecodeState).</summary>
internal sealed class ObjectDecodeState : Callback
{
    internal uint Id;
    internal uint Typ;
    internal object Obj = null!;
    internal ObjectCodec Codec = null!;
    internal int BlockedBy;

    // Callbacks: two inline, like Go's callbacksInline, then a list.
    private Callback? _cb0;
    private Callback? _cb1;
    private List<Callback>? _more;
    private int _count;

    // Links of the pending and leaves lists (odsList).
    internal ObjectDecodeState? PendPrev;
    internal ObjectDecodeState? PendNext;
    internal bool InPending;
    internal ObjectDecodeState? LeafPrev;
    internal ObjectDecodeState? LeafNext;
    internal bool InLeaves;

    internal void AddCallback(Callback c)
    {
        switch (_count)
        {
            case 0:
                _cb0 = c;
                break;
            case 1:
                _cb1 = c;
                break;
            default:
                (_more ??= []).Add(c);
                break;
        }
        _count++;
    }

    internal int CallbackCount => _count;

    internal Callback CallbackAt(int i) => i switch
    {
        0 => _cb0!,
        1 => _cb1!,
        _ => _more![i - 2],
    };

    internal void ClearCallbacks()
    {
        _cb0 = _cb1 = null;
        _more = null;
        _count = 0;
    }

    public override ObjectDecodeState? SourceObject => this;

    public override void Run(Decoder d)
    {
        BlockedBy--;
        if (BlockedBy == 0)
        {
            d.PushLeaf(this);
        }
        else if (BlockedBy < 0)
        {
            State.Failf($"object {Id} has negative blockedBy: {BlockedBy}");
        }
    }
}

internal sealed class AfterLoadCallback(IAfterLoader l, object? context) : Callback
{
    public override void Run(Decoder d) => l.StateAfterLoad(context);
}

/// <summary>A value-converted field: holds the loaded value until its dependencies finish.</summary>
internal sealed class ValueCallback<T>(IValueLoader l, object? context, int slot) : Callback
{
    public T Value = default!;

    public override void Run(Decoder d) => l.StateLoadValue(context, slot, Value!);
}

/// <summary>Reconciled type information (reconciledTypeEntry).</summary>
internal sealed class ReconciledType(StateType local, int[] fieldOrder)
{
    public StateType Local { get; } = local;

    public int[] FieldOrder { get; } = fieldOrder;
}

/// <summary>Passed to generated StateLoad code (state.Source).</summary>
public readonly struct Source
{
    private readonly Decoder? _d;
    private readonly ObjectDecodeState? _ods;
    private readonly ReconciledType? _rte;
    private readonly Struct? _encoded;
    private readonly GraphDecoder? _g;
    private readonly bool _raw;

    internal Source(Decoder d, ObjectDecodeState ods, ReconciledType rte, Struct encoded)
    {
        _d = d;
        _ods = ods;
        _rte = rte;
        _encoded = encoded;
    }

    /// <summary>A source of the graph engine; raw loads plain data from its memory representation.</summary>
    internal Source(GraphDecoder g, bool raw)
    {
        _g = g;
        _raw = raw;
    }

    /// <summary>The context given to <see cref="State.Load{T}"/>.</summary>
    public object? Context => _g is not null ? _g.Context : _d!.Context;

    private IObject Slot(int slot) => _encoded!.Field(_rte!.FieldOrder[slot])!;

    /// <summary>Loads a field (Source.Load).</summary>
    public void Load<T>(int slot, ref T field, Codec<T> codec)
    {
        if (_g is not null)
        {
            if (_raw)
            {
                codec.GraphDecodeRaw(_g, ref field);
            }
            else
            {
                codec.GraphDecode(_g, ref field);
            }
            return;
        }
        codec.Decode(_d!, _ods!, ref field, Slot(slot));
    }

    /// <summary>Loads a field and waits for its afterLoad dependencies (Source.LoadWait).</summary>
    public void LoadWait<T>(int slot, ref T field, Codec<T> codec)
    {
        if (_g is not null)
        {
            if (_raw)
            {
                codec.GraphDecodeRaw(_g, ref field);
                return;
            }
            _g.LastRef = -1;
            codec.GraphDecode(_g, ref field);
            if (_g.LastRef >= 0)
            {
                _g.Wait(_g.Cur, _g.LastRef);
            }
            return;
        }
        IObject v = Slot(slot);
        codec.Decode(_d!, _ods!, ref field, v);
        _d!.WaitObject(_ods!, v, null);
    }

    /// <summary>Loads a value-converted field; loader receives it once its dependencies finish (LoadValueTo).</summary>
    public void LoadValue<T>(int slot, Codec<T> codec, IValueLoader loader)
    {
        if (_g is not null)
        {
            _g.LoadValue(codec, slot, loader);
            return;
        }
        IObject v = Slot(slot);
        var cb = new ValueCallback<T>(loader, _d!.Context, slot);
        codec.Decode(_d, _ods!, ref cb.Value, v);
        _d.WaitObject(_ods!, v, cb);
    }

    /// <summary>Schedules loader's afterLoad (AfterLoadTo).</summary>
    public void AfterLoad(IAfterLoader loader)
    {
        if (_g is not null)
        {
            if (!_g.NoCallbacks)
            {
                _g.AddCallback(_g.Cur, new DecodeCallback { AfterLoader = loader, Waiter = -1 });
            }
            return;
        }
        _ods!.AddCallback(new AfterLoadCallback(loader, _d!.Context));
    }
}

/// <summary>The legacy engine's decoder (decodeState).</summary>
internal sealed class Decoder
{
    private readonly Reader _r;
    private readonly List<ObjectDecodeState?> _objectsByID = [];
    private readonly Dictionary<ulong, IObject> _deferred = [];
    private readonly List<WType> _pendingTypes = [];
    private readonly List<ReconciledType?> _typesByID = [];

    // The pending and leaves lists (odsList), linked through the objects.
    private ObjectDecodeState? _pendHead;
    private ObjectDecodeState? _pendTail;
    private ObjectDecodeState? _leafHead;
    private ObjectDecodeState? _leafTail;

    private void PushPending(ObjectDecodeState o)
    {
        o.InPending = true;
        o.PendPrev = _pendTail;
        o.PendNext = null;
        if (_pendTail is null)
        {
            _pendHead = o;
        }
        else
        {
            _pendTail.PendNext = o;
        }
        _pendTail = o;
    }

    private void RemovePending(ObjectDecodeState o)
    {
        if (!o.InPending)
        {
            return;
        }
        o.InPending = false;
        if (o.PendPrev is null)
        {
            _pendHead = o.PendNext;
        }
        else
        {
            o.PendPrev.PendNext = o.PendNext;
        }
        if (o.PendNext is null)
        {
            _pendTail = o.PendPrev;
        }
        else
        {
            o.PendNext.PendPrev = o.PendPrev;
        }
        o.PendPrev = o.PendNext = null;
    }

    internal void PushLeaf(ObjectDecodeState o)
    {
        o.InLeaves = true;
        o.LeafPrev = _leafTail;
        o.LeafNext = null;
        if (_leafTail is null)
        {
            _leafHead = o;
        }
        else
        {
            _leafTail.LeafNext = o;
        }
        _leafTail = o;
    }

    private void RemoveLeaf(ObjectDecodeState o)
    {
        if (!o.InLeaves)
        {
            return;
        }
        o.InLeaves = false;
        if (o.LeafPrev is null)
        {
            _leafHead = o.LeafNext;
        }
        else
        {
            o.LeafPrev.LeafNext = o.LeafNext;
        }
        if (o.LeafNext is null)
        {
            _leafTail = o.LeafPrev;
        }
        else
        {
            o.LeafNext.LeafPrev = o.LeafPrev;
        }
        o.LeafPrev = o.LeafNext = null;
    }

    internal Decoder(Reader r, object? context)
    {
        _r = r;
        Context = context;
    }

    internal object? Context { get; }

    private ObjectDecodeState? Lookup(ulong id) => id <= (ulong)_objectsByID.Count ? _objectsByID[(int)id - 1] : null;

    private void Grow(ulong id)
    {
        if (id > int.MaxValue)
        {
            State.Failf($"object ID {id} is too large");
        }
        while ((ulong)_objectsByID.Count < id)
        {
            _objectsByID.Add(null);
        }
    }

    private ObjectDecodeState AddObject(uint id, object obj, ObjectCodec codec)
    {
        var ods = new ObjectDecodeState { Id = id, Obj = obj, Codec = codec };
        Grow(id);
        _objectsByID[(int)id - 1] = ods;
        PushPending(ods);
        PushLeaf(ods);
        return ods;
    }

    /// <summary>Returns the object a reference names, creating it on first use (register).</summary>
    internal object Register(Ref r, ObjectCodec codec, ulong length)
    {
        ulong id = r.Root;
        Grow(id);
        ObjectDecodeState? ods = _objectsByID[(int)id - 1];
        if (ods is not null)
        {
            return WalkChild(r.Dots, ods.Obj, ods.Codec);
        }
        if (r.Dots.Length != 0)
        {
            (codec, length) = FindRootCodec(r.Type);
        }
        ods = AddObject((uint)id, codec.Create(length), codec);
        if (_deferred.Remove(id, out IObject? encoded))
        {
            ods.Codec.Decode(this, ods, ods.Obj, encoded);
        }
        return WalkChild(r.Dots, ods.Obj, ods.Codec);
    }

    /// <summary>The object codec of the root of a reference with dots.</summary>
    private (ObjectCodec Codec, ulong Length) FindRootCodec(ITypeSpec? t)
    {
        switch (t)
        {
            case TypeID id when LookupType(id.Value) is StateType st && st.RootCodec is ObjectCodec c:
                Lookup((uint)id.Value, st);
                return (c, 0);
            case TypeSpecArray a when a.Type is TypeID id && LookupType(id.Value) is StateType st && st.InlineArrayCodec is ObjectCodec c:
                Lookup((uint)id.Value, st);
                return (c, a.Count);
        }
        State.Failf($"unsupported containing object type {WireText.Of(t)} in a reference");
        return default;
    }

    /// <summary>Follows reference dots (walkChild); the dots are in reverse order.</summary>
    private static object WalkChild(IDot[] path, object obj, ObjectCodec codec)
    {
        for (int i = path.Length - 1; i >= 0; i--)
        {
            object? child = codec.Child(obj, path[i]);
            if (child is null)
            {
                State.Failf($"next component in child path {WireText.Of(path[i])} does not exist in {codec.GoTypeString(obj)}");
            }
            obj = child!;
            if (i > 0)
            {
                StateType? st = StateRegistry.ByClrType(obj.GetType());
                ObjectCodec? next = st?.RootCodec as ObjectCodec;
                if (next is null && obj is System.Array && path[i - 1] is Gvx.State.Wire.Index
                    && obj.GetType().GetElementType() is { } et && StateRegistry.ByClrType(et)?.InlineArrayCodec is ObjectCodec ac)
                {
                    // An array field of inline objects ([N]T in a struct), indexed next.
                    next = ac;
                }
                if (next is null)
                {
                    State.Failf($"next component in child path is inside {obj.GetType().Name}, which has no fields");
                    return obj;
                }
                codec = next;
            }
        }
        return obj;
    }

    /// <summary>Notes that waiter depends on object id (wait).</summary>
    private void Wait(ObjectDecodeState waiter, ulong id, Callback? callback)
    {
        if (id == waiter.Id || id == 1)
        {
            // Self references and the root are usable at once.
            callback?.Run(this);
            return;
        }
        waiter.BlockedBy++;
        if (waiter.BlockedBy == 1)
        {
            RemoveLeaf(waiter);
        }
        ObjectDecodeState other = Lookup(id)!;
        if (callback is not null)
        {
            other.AddCallback(callback);
        }
        other.AddCallback(waiter);
    }

    /// <summary>Notes the dependencies of an encoded value (waitObject).</summary>
    internal void WaitObject(ObjectDecodeState ods, IObject encoded, Callback? callback)
    {
        switch (encoded)
        {
            case Ref r when r.Root != 0:
                Wait(ods, r.Root, callback);
                break;
            case Slice s when s.Ref.Root != 0:
                Wait(ods, s.Ref.Root, callback);
                break;
            case Interface i:
                WaitObject(ods, i.Value!, callback);
                break;
            default:
                callback?.Run(this);
                break;
        }
    }

    // ---------------------------------------------------------------- Types

    private string LookupName(ulong id)
    {
        if ((ulong)_pendingTypes.Count < id || id == 0)
        {
            State.Failf($"type ID {id} not available");
        }
        return _pendingTypes[(int)id - 1].Name.ToString();
    }

    /// <summary>The local type of a type ID (typeDecodeDatabase.LookupType).</summary>
    private StateType LookupType(ulong id)
    {
        string name = LookupName(id);
        StateType? t = StateRegistry.ByName(name);
        if (t is null)
        {
            State.Failf($"type name {GoText.Quote(name)} is not available");
        }
        return t!;
    }

    /// <summary>Reconciles a type ID with a local type (typeDecodeDatabase.Lookup).</summary>
    private ReconciledType Lookup(uint id, StateType local)
    {
        if ((uint)_typesByID.Count >= id && id > 0 && _typesByID[(int)id - 1] is ReconciledType done)
        {
            return done;
        }
        if ((uint)_pendingTypes.Count < id || id == 0)
        {
            State.Failf($"typeDatabase does not contain id {id}");
        }
        WType pending = _pendingTypes[(int)id - 1];
        while ((uint)_typesByID.Count < id)
        {
            _typesByID.Add(null);
        }
        string pendingName = pending.Name.ToString();
        string[] pendingFields = [.. pending.Fields.Select(f => f.ToString())];
        string[] fields = local.Fields;
        if (local.Name != pendingName)
        {
            State.Failf($"typeDatabase contains conflicting definitions for id {id}: {local.Name}->{GoText.List(fields)} (current) and {pendingName}->{GoText.List(pendingFields)} (existing)");
        }
        if (fields.Length != pendingFields.Length)
        {
            State.Failf($"type {GoText.Quote(local.Name)} contains different fields: {GoText.List(fields)} (decode) and {GoText.List(pendingFields)} (encode)");
        }
        int[] order = new int[fields.Length];
        for (int i = 0; i < fields.Length; i++)
        {
            order[i] = -1;
            if (pendingFields[i] == fields[i])
            {
                order[i] = i;
                continue;
            }
            for (int j = 0; j < pendingFields.Length; j++)
            {
                if (fields[i] == pendingFields[j])
                {
                    order[i] = j;
                    break;
                }
            }
            if (order[i] == -1)
            {
                // Go's loop variable shadows the type name, so the text names the field.
                State.Failf($"type {GoText.Quote(fields[i])} has mismatched fields: {GoText.List(fields)} (decode) and {GoText.List(pendingFields)} (encode)");
            }
        }
        var rte = new ReconciledType(local, order);
        _typesByID[(int)id - 1] = rte;
        return rte;
    }

    /// <summary>The type of a value held in an interface (findType).</summary>
    internal StateType FindInterfaceType(ITypeSpec spec)
    {
        switch (spec)
        {
            case TypeID id:
            {
                StateType t = LookupType(id.Value);
                Lookup((uint)id.Value, t);
                return t;
            }
            case TypeSpecPointer p when p.Type is TypeID id:
            {
                StateType t = LookupType(id.Value);
                Lookup((uint)id.Value, t);
                if (t.RootCodec is null)
                {
                    State.Failf($"pointers to {t.Name} held in interfaces are not supported");
                }
                return t;
            }
        }
        State.Failf($"interface values of type {WireText.Of(spec)} are not supported");
        return null!;
    }

    // -------------------------------------------------------------- Structs

    private ReconciledType CheckStruct(ObjectDecodeState ods, StateType type, Struct encoded, out bool skip)
    {
        skip = false;
        if (encoded.TypeID == 0)
        {
            // Anonymous empty structs only.
            if (encoded.Fields() == 0 && type.Fields.Length == 0)
            {
                skip = true;
                return null!;
            }
            State.Failf($"empty struct on wire {WireText.Of(encoded)} has field mismatch with type {GoText.Quote(type.GoTypeString)}");
        }
        if (encoded.TypeID > uint.MaxValue)
        {
            State.Failf($"typeDatabase does not contain id {encoded.TypeID}");
        }
        ReconciledType rte = Lookup((uint)encoded.TypeID, type);
        ods.Typ = (uint)encoded.TypeID;
        return rte;
    }

    /// <summary>Decodes a class instance's fields (decodeStruct).</summary>
    internal void DecodeStruct<T>(ObjectDecodeState ods, ClassStateType<T> type, T obj, Struct encoded) where T : class, IStateClass<T>
    {
        ReconciledType rte = CheckStruct(ods, type, encoded, out bool skip);
        if (!skip)
        {
            obj.StateLoad(new Source(this, ods, rte, encoded));
        }
    }

    /// <summary>Decodes a struct value's fields (decodeStruct).</summary>
    internal void DecodeValueStruct<T>(ObjectDecodeState ods, ref T value, Struct encoded) where T : struct, IStateStruct<T>
    {
        ReconciledType rte = CheckStruct(ods, T.StateType, encoded, out bool skip);
        if (!skip)
        {
            T.StateLoad(ref value, new Source(this, ods, rte, encoded));
        }
    }

    // ----------------------------------------------------------------- Load

    /// <summary>Deserializes the graph rooted at root (decodeState.Load).</summary>
    internal void Load(object root, ObjectCodec rootCodec, ulong numObjects)
    {
        AddObject(1, root, rootCodec);

        ObjectDecodeState? ods = null;
        IObject? encoded = null;
        ulong id = 0;
        try
        {
            for (ulong i = 0; i < numObjects;)
            {
                encoded = Wire.Wire.Load(_r);
                switch (encoded)
                {
                    case WType t:
                        _pendingTypes.Add(t);
                        encoded = null;
                        continue;
                    case Uint u:
                        id = u.Value;
                        i++;
                        encoded = Wire.Wire.Load(_r);
                        if (id == 0)
                        {
                            State.Failf("object ID 0 is invalid");
                        }
                        ods = Lookup(id);
                        if (ods is not null)
                        {
                            ods.Codec.Decode(this, ods, ods.Obj, encoded);
                        }
                        else
                        {
                            _deferred[id] = encoded;
                        }
                        ods = null;
                        encoded = null;
                        break;
                    default:
                        State.Failf($"wanted type or object ID, got {WireText.GoType(encoded)}");
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is not InsufficientExecutionStackException)
        {
            if (ods is not null)
            {
                throw State.Wrap($"error decoding object ID {id} ({ods.Codec.GoTypeString(ods.Obj)}) from {WireText.Of(encoded)}", ex);
            }
            if (encoded is not null)
            {
                throw State.Wrap($"error decoding from {WireText.Of(encoded)}", ex);
            }
            throw State.Wrap("general decoding error", ex);
        }

        foreach ((ulong did, IObject denc) in _deferred)
        {
            if (denc is Struct s && s.TypeID != 0)
            {
                State.Failf($"unused deferred object: ID {did}, type {LookupType(s.TypeID).GoTypeString}");
            }
            State.Failf($"unused deferred object: ID {did}, {WireText.Of(denc)}");
        }

        try
        {
            // Callbacks only append other objects, so this one stays listed.
            for (ObjectDecodeState? elem = _leafHead; elem is not null;)
            {
                ods = elem;
                CheckComplete(ods);
                elem = ods.LeafNext;
            }
        }
        catch (Exception ex) when (ex is not InsufficientExecutionStackException)
        {
            throw State.Wrap($"error executing callbacks: {ex.Message}\nfor object {ods!.Codec.GoTypeString(ods.Obj)}", ex, replace: true);
        }

        if (_pendHead is not null)
        {
            List<ObjectDecodeState> cycle = FindCycle();
            var sb = new System.Text.StringBuilder("dependency cycle: {");
            for (int i = 0; i < cycle.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(" => ");
                }
                sb.Append(GoText.Quote(cycle[i].Codec.GoTypeString(cycle[i].Obj)));
            }
            sb.Append('}');
            State.Failf($"incomplete graph: {sb}");
        }
    }

    private void CheckComplete(ObjectDecodeState ods)
    {
        if (ods.BlockedBy > 0)
        {
            return;
        }
        for (int i = 0; i < ods.CallbackCount; i++)
        {
            ods.CallbackAt(i).Run(this);
        }
        ods.ClearCallbacks();
        RemovePending(ods);
    }

    /// <summary>Finds a dependency cycle among the incomplete objects (findCycle).</summary>
    private List<ObjectDecodeState> FindCycle()
    {
        var blockers = new Dictionary<ObjectDecodeState, ObjectDecodeState>();
        for (ObjectDecodeState? elem = _pendHead; elem is not null; elem = elem.PendNext)
        {
            for (int i = 0; i < elem.CallbackCount; i++)
            {
                if (elem.CallbackAt(i).SourceObject is ObjectDecodeState waiter)
                {
                    blockers[waiter] = elem;
                }
            }
        }
        var visited = new Dictionary<ObjectDecodeState, int>();
        var path = new List<ObjectDecodeState>();
        for (ObjectDecodeState? obj = _pendHead; obj is not null; obj = blockers.GetValueOrDefault(obj))
        {
            if (visited.TryGetValue(obj, out int start))
            {
                List<ObjectDecodeState> cycle = path[start..];
                cycle.Add(obj);
                return cycle;
            }
            visited[obj] = path.Count;
            path.Add(obj);
        }
        State.Failf("incomplete object has no blocking dependency");
        return [];
    }
}
