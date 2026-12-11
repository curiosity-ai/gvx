// Port of the legacy wire engine's encoder (pkg/state/encode.go).
//
// Go records the address range of every object it reaches and merges
// pointers into the interior of a larger object, so that each allocation
// is saved once. C# has no interior pointers, but [Inline] fields and
// inline array elements play their role. A walk over the graph before
// encoding records which objects live inside which (Walker), and
// Encoder.Resolve replays Go's address-range rules over those locations:
// a location is a top-level object plus a path of field and index steps,
// ordered the way Go lays fields out in memory.

using System.Runtime.CompilerServices;
using Gvx.State.Wire;
using WType = Gvx.State.Wire.Type;

namespace Gvx.State;

/// <summary>One step inside an object: a field (by slot and Go name) or an array index.</summary>
internal readonly record struct Step(bool IsIndex, uint Order, string? Name)
{
    public IDot ToDot() => IsIndex ? Boxes.Index(Order) : new FieldName(ByteString.FromString(Name!));
}

/// <summary>An object with an ID (objectEncodeState).</summary>
internal sealed class ObjectEncodeState
{
    public uint Id;
    public object Obj = null!;
    public ObjectCodec Codec = null!;
    public bool MapAsValue;
    public IObject? Encoded;

    // References to this object. Only objects inside another object can be
    // merged into a container later, so only they track references.
    public List<Ref>? Refs;

    // The location: the top-level object and the path inside it.
    public object Alloc = null!;
    public Step[] Path = [];

    // The deferred list (intrusive, like Go's deferredList).
    public ObjectEncodeState? Prev;
    public ObjectEncodeState? Next;
    public bool Deferred;

    public void AddRef(Ref r)
    {
        if (Path.Length != 0)
        {
            (Refs ??= []).Add(r);
        }
    }
}

/// <summary>
/// Visits every object reachable from the root before encoding and records
/// the inline objects inside each one.
/// </summary>
public sealed class Walker
{
    private readonly Dictionary<object, (object Parent, Step[] Path)> _owners;
    private readonly HashSet<object> _seen = new(ReferenceEqualityComparer.Instance);
    private readonly Stack<(object Obj, ObjectCodec Codec)> _queue = new();
    private readonly List<Step> _path = [];

    // The object being walked and where its path starts in _path.
    private object _current = null!;
    private int _base;

    internal Walker(Dictionary<object, (object, Step[])> owners) => _owners = owners;

    /// <summary>Clears the walk for reuse; the owners dictionary is cleared by its owner.</summary>
    internal void Reset()
    {
        _seen.Clear();
        _queue.Clear();
        _path.Clear();
        _current = null!;
        _base = 0;
    }

    internal void Run(object root, ObjectCodec codec)
    {
        Reach(root, codec);
        while (_queue.TryPop(out (object Obj, ObjectCodec Codec) next))
        {
            _current = next.Obj;
            _base = 0;
            _path.Clear();
            next.Codec.Walk(next.Obj, this);
        }
    }

    /// <summary>Visits the references of a field (called by generated code).</summary>
    public void Walk<T>(int slot, string name, T value, Codec<T> codec)
    {
        _path.Add(new Step(false, (uint)slot, name));
        codec.Walk(value, this);
        _path.RemoveAt(_path.Count - 1);
    }

    /// <summary>Enters array element i.</summary>
    internal void EnterIndex(uint i) => _path.Add(new Step(true, i, null));

    /// <summary>Leaves the last field or element.</summary>
    internal void Exit() => _path.RemoveAt(_path.Count - 1);

    /// <summary>Notes an object that a reference reaches.</summary>
    internal void Reach(object obj, ObjectCodec codec)
    {
        if (_seen.Add(obj))
        {
            _queue.Push((obj, codec));
        }
    }

    // Single-step paths, shared: most inline objects are a field or an element.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Step, Step[]> s_paths = new();

    private Step[] CurrentPath()
    {
        ReadOnlySpan<Step> path = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_path)[_base..];
        if (path.Length == 1 && (!path[0].IsIndex || path[0].Order < 1024))
        {
            return s_paths.GetOrAdd(path[0], static s => [s]);
        }
        return path.ToArray();
    }

    /// <summary>Notes an array held by value at the current path ([GoArray]), which slices may refer into.</summary>
    internal void InlineArray(object array) => _owners[array] = (_current, CurrentPath());

    /// <summary>Notes an object stored inline at the current path, and walks it now.</summary>
    internal void Inline(object obj, ObjectCodec codec)
    {
        _owners[obj] = (_current, CurrentPath());
        if (_seen.Add(obj))
        {
            RuntimeHelpers.EnsureSufficientExecutionStack();
            object savedCurrent = _current;
            int savedBase = _base;
            _current = obj;
            _base = _path.Count;
            codec.Walk(obj, this);
            _current = savedCurrent;
            _base = savedBase;
        }
    }
}

/// <summary>Passed to generated StateSave code (state.Sink).</summary>
public readonly struct Sink
{
    private readonly Encoder? _e;
    private readonly Struct? _s;
    private readonly GraphEncoder? _g;
    private readonly bool _raw;

    internal Sink(Encoder e, Struct s)
    {
        _e = e;
        _s = s;
    }

    /// <summary>A sink of the graph engine; raw saves plain data as its memory representation.</summary>
    internal Sink(GraphEncoder g, bool raw)
    {
        _g = g;
        _raw = raw;
    }

    /// <summary>The context given to <see cref="State.Save{T}"/>.</summary>
    public object? Context => _g is not null ? _g.Context : _e!.Context;

    /// <summary>Saves a field value into slot (Sink.Save and SaveValue).</summary>
    public void Save<T>(int slot, T value, Codec<T> codec)
    {
        if (_g is not null)
        {
            if (_raw)
            {
                codec.GraphEncodeRaw(_g, value);
            }
            else
            {
                codec.GraphEncode(_g, value);
            }
            return;
        }
        _s!.Field(slot) = codec.Encode(_e!, value, false);
    }
}

/// <summary>The legacy engine's encoder (encodeState).</summary>
internal sealed class Encoder
{
    private readonly Writer _w;
    private uint _lastID;

    // Type IDs by StateType, and the types to write.
    private readonly Dictionary<StateType, uint> _types = new(ReferenceEqualityComparer.Instance);
    private readonly List<WType> _pendingTypes = [];

    // Registered objects by top-level object: one ObjectEncodeState, or a
    // List of them sorted by path when the top-level object has several.
    private readonly Dictionary<object, object> _allocs = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, ObjectEncodeState> _maps = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, ObjectEncodeState> _zeroValues = new(ReferenceEqualityComparer.Instance);
    private ObjectEncodeState? _deferredHead;
    private ObjectEncodeState? _deferredTail;

    // Objects to write, by ID - 1 (pending); null for merged objects.
    private readonly List<ObjectEncodeState?> _pending = [];
    private int _pendingCount;

    // Encodings of inline objects, which Go may encode twice (encodedStructs).
    private readonly Dictionary<object, Struct> _encodedStructs = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, (object Parent, Step[] Path)> _owners = new(ReferenceEqualityComparer.Instance);

    internal Encoder(Writer w, object? context)
    {
        _w = w;
        Context = context;
    }

    internal object? Context { get; }

    private uint NextID() => ++_lastID;

    /// <summary>Looks a type up, queueing its record the first time (typeEncodeDatabase.Lookup).</summary>
    internal TypeID FindType(StateType t)
    {
        if (!_types.TryGetValue(t, out uint id))
        {
            id = (uint)_types.Count + 1;
            _types[t] = id;
            _pendingTypes.Add(t.WireType);
        }
        return new TypeID(id);
    }

    internal ITypeSpec FindPrimitive(string name) => FindType(StateRegistry.ByName(name)!);

    /// <summary>Returns the top-level object and the path of obj.</summary>
    private (object Alloc, Step[] Path) Locate(object obj)
    {
        if (_owners.Count == 0 || !_owners.TryGetValue(obj, out (object Parent, Step[] Path) owner))
        {
            return (obj, []);
        }
        (object alloc, Step[] parentPath) = Locate(owner.Parent);
        return (alloc, parentPath.Length == 0 ? owner.Path : [.. parentPath, .. owner.Path]);
    }

    private static int ComparePaths(Step[] a, Step[] b)
    {
        for (int i = 0; i < a.Length && i < b.Length; i++)
        {
            int c = a[i].Order.CompareTo(b[i].Order);
            if (c != 0)
            {
                return c;
            }
        }
        return a.Length.CompareTo(b.Length);
    }

    private static bool IsPrefix(Step[] prefix, Step[] path)
    {
        if (prefix.Length > path.Length)
        {
            return false;
        }
        for (int i = 0; i < prefix.Length; i++)
        {
            if (prefix[i] != path[i])
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>The dots from a container path to a path inside it, last step first.</summary>
    private static IDot[] Dots(Step[] container, Step[] path)
    {
        var dots = new IDot[path.Length - container.Length];
        for (int i = path.Length - 1, j = 0; i >= container.Length; i--, j++)
        {
            dots[j] = path[i].ToDot();
        }
        return dots;
    }

    private void PushDeferred(ObjectEncodeState oes)
    {
        oes.Deferred = true;
        oes.Prev = _deferredTail;
        oes.Next = null;
        if (_deferredTail is null)
        {
            _deferredHead = oes;
        }
        else
        {
            _deferredTail.Next = oes;
        }
        _deferredTail = oes;
    }

    private void RemoveDeferred(ObjectEncodeState oes)
    {
        if (!oes.Deferred)
        {
            return;
        }
        oes.Deferred = false;
        if (oes.Prev is null)
        {
            _deferredHead = oes.Next;
        }
        else
        {
            oes.Prev.Next = oes.Next;
        }
        if (oes.Next is null)
        {
            _deferredTail = oes.Prev;
        }
        else
        {
            oes.Next.Prev = oes.Prev;
        }
        oes.Prev = oes.Next = null;
    }

    private void SetPending(ObjectEncodeState oes)
    {
        int i = (int)oes.Id - 1;
        while (_pending.Count <= i)
        {
            _pending.Add(null);
        }
        if (_pending[i] is null)
        {
            _pendingCount++;
        }
        _pending[i] = oes;
    }

    private void RemovePending(ObjectEncodeState oes)
    {
        if (_pending[(int)oes.Id - 1] == oes)
        {
            _pending[(int)oes.Id - 1] = null;
            _pendingCount--;
        }
    }

    private ObjectEncodeState Register(uint id, object obj, ObjectCodec codec, object alloc, Step[] path, bool mapAsValue = false)
    {
        var oes = new ObjectEncodeState { Id = id, Obj = obj, Codec = codec, Alloc = alloc, Path = path, MapAsValue = mapAsValue };
        SetPending(oes);
        PushDeferred(oes);
        return oes;
    }

    /// <summary>Records a map (resolve of a map).</summary>
    internal void ResolveMap(object map, ObjectCodec codec, Ref r)
    {
        if (_maps.TryGetValue(map, out ObjectEncodeState? existing))
        {
            r.Root = existing.Id;
            return;
        }
        ObjectEncodeState oes = Register(NextID(), map, codec, map, [], mapAsValue: true);
        _maps[map] = oes;
        r.Root = oes.Id;
    }

    // Slices that start inside their backing array: the array and its
    // copy from the slice offset, which stands for Go's arrayFromSlice.
    private Dictionary<object, (int Offset, System.Array View)>? _views;

    /// <summary>
    /// Records the array of a slice that starts at element offset of arr
    /// (resolve of arrayFromSlice). Go saves the elements from the offset as
    /// an array of their own. It cannot save two slices of one backing array
    /// that start at different elements: traverse finds no path from the
    /// larger array to the smaller.
    /// </summary>
    internal void ResolveSliceView<T>(T[] arr, int offset, GoType elem, ObjectCodec codec, Ref r)
    {
        _views ??= new(ReferenceEqualityComparer.Instance);
        if (_views.TryGetValue(arr, out (int Offset, System.Array View) v))
        {
            if (v.Offset != offset)
            {
                FailOverlap(arr.Length, Math.Min(v.Offset, offset), Math.Max(v.Offset, offset), elem);
            }
            Resolve(v.View, codec, r);
            return;
        }
        if (_allocs.ContainsKey(arr))
        {
            FailOverlap(arr.Length, 0, offset, elem);
        }
        T[] view = arr.AsSpan(offset).ToArray();
        _views[arr] = (offset, view);
        Resolve(view, codec, r);
    }

    /// <summary>
    /// Clears the elements of arr after a slice of length elements from
    /// offset, and the same elements of its saved copy (arrayFromSlice).
    /// </summary>
    internal void ClearSpare<T>(T[] arr, int offset, int length)
    {
        arr.AsSpan(offset + length).Clear();
        if (_views is not null && _views.TryGetValue(arr, out (int Offset, System.Array View) v) && v.Offset <= offset + length)
        {
            ((T[])v.View).AsSpan(offset + length - v.Offset).Clear();
        }
    }

    private static void FailOverlap(int length, int outer, int inner, GoType elem)
    {
        // The addresses are those of the elements in a notional heap; tests
        // normalize them, as Go's differ in every run.
        const ulong Base = 0xc000100000;
        ulong esz = Math.Max(elem.Size, 1);
        GoType root = GoType.ArrayOf((ulong)(length - outer), elem);
        GoType target = GoType.ArrayOf((ulong)(length - inner), elem);
        State.Failf($"traverse failed for root type {root} @{Base + ((ulong)outer * esz):x} and target type {target} @{Base + ((ulong)inner * esz):x}");
    }

    /// <summary>Records the object a pointer or slice refers to (resolve).</summary>
    internal void Resolve(object obj, ObjectCodec codec, Ref r)
    {
        if (_views is not null && _views.TryGetValue(obj, out (int Offset, System.Array View) whole) && whole.Offset != 0)
        {
            // The whole backing array of a slice saved from an offset.
            FailOverlap(whole.View.Length + whole.Offset, 0, whole.Offset, codec.ElemGoType!);
        }
        (object alloc, Step[] path) = Locate(obj);
        if (path.Length == 0 && codec.IsZeroSized(obj))
        {
            // Zero-sized heap objects share the runtime's dummy address.
            object key = codec.ZeroKey;
            if (!_zeroValues.TryGetValue(key, out ObjectEncodeState? z))
            {
                z = Register(NextID(), obj, codec, obj, []);
                _zeroValues[key] = z;
            }
            r.Root = z.Id;
            return;
        }

        if (!_allocs.TryGetValue(alloc, out object? entry))
        {
            // The first object registered in this allocation.
            ObjectEncodeState first = Register(NextID(), obj, codec, alloc, path);
            _allocs[alloc] = first;
            r.Root = first.Id;
            first.AddRef(r);
            return;
        }

        List<ObjectEncodeState> segs;
        if (entry is ObjectEncodeState single)
        {
            if (ResolveExisting(single, path, r))
            {
                return;
            }
            segs = [single];
            _allocs[alloc] = segs;
        }
        else
        {
            segs = (List<ObjectEncodeState>)entry;
            // Segments never overlap, so at most one contains the new object.
            foreach (ObjectEncodeState seg in segs)
            {
                if (ResolveExisting(seg, path, r))
                {
                    return;
                }
            }
        }

        List<ObjectEncodeState>? inside = null;
        foreach (ObjectEncodeState seg in segs)
        {
            if (IsPrefix(path, seg.Path))
            {
                (inside ??= []).Add(seg);
            }
        }
        if (inside is not null)
        {
            // The object contains registered objects: they become part of
            // it, and the first one in memory order gives its ID.
            inside.Sort((a, b) => ComparePaths(a.Path, b.Path));
            var oes = new ObjectEncodeState { Id = inside[0].Id, Obj = obj, Codec = codec, Alloc = alloc, Path = path };
            foreach (ObjectEncodeState seg in inside)
            {
                RemovePending(seg);
                RemoveDeferred(seg);
                segs.Remove(seg);
            }
            ITypeSpec wt = codec.FindType(this, obj);
            foreach (ObjectEncodeState seg in inside)
            {
                if (seg.Refs is null)
                {
                    continue;
                }
                IDot[] dots = Dots(path, seg.Path);
                foreach (Ref sr in seg.Refs)
                {
                    sr.Root = oes.Id;
                    sr.Dots = [.. sr.Dots, .. dots];
                    sr.Type = wt;
                    oes.AddRef(sr);
                }
            }
            Insert(segs, oes);
            SetPending(oes);
            PushDeferred(oes);
            r.Root = oes.Id;
            oes.AddRef(r);
            return;
        }

        ObjectEncodeState n = Register(NextID(), obj, codec, alloc, path);
        Insert(segs, n);
        r.Root = n.Id;
        n.AddRef(r);
    }

    /// <summary>Handles a registered object that is or contains the new one.</summary>
    private bool ResolveExisting(ObjectEncodeState seg, Step[] path, Ref r)
    {
        if (seg.Path.AsSpan().SequenceEqual(path))
        {
            // This exact object is already registered.
            r.Root = seg.Id;
            seg.AddRef(r);
            return true;
        }
        if (IsPrefix(seg.Path, path))
        {
            // The object lies inside a registered object.
            r.Root = seg.Id;
            r.Dots = Dots(seg.Path, path);
            r.Type = seg.Codec.FindType(this, seg.Obj);
            seg.AddRef(r);
            return true;
        }
        return false;
    }

    private static void Insert(List<ObjectEncodeState> segs, ObjectEncodeState oes)
    {
        int i = segs.Count;
        while (i > 0 && ComparePaths(segs[i - 1].Path, oes.Path) > 0)
        {
            i--;
        }
        segs.Insert(i, oes);
    }

    /// <summary>Encodes a savable class instance (encodeStruct; inline objects once).</summary>
    internal Struct EncodeStruct<T>(T obj, ClassStateType<T> type) where T : class, IStateClass<T>
    {
        // Only inline objects can be encoded twice: alone, then in their container.
        bool owned = _owners.Count != 0 && _owners.ContainsKey(obj);
        if (owned && _encodedStructs.TryGetValue(obj, out Struct? cached))
        {
            return cached;
        }
        var s = new Struct();
        if (owned)
        {
            _encodedStructs[obj] = s;
        }
        s.TypeID = FindType(type).Value;
        s.Alloc(type.Fields.Length);
        obj.StateSave(new Sink(this, s));
        return s;
    }

    /// <summary>Encodes a savable struct value.</summary>
    internal Struct EncodeValueStruct<T>(ref T value) where T : struct, IStateStruct<T>
    {
        var s = new Struct();
        StateType type = T.StateType;
        s.TypeID = FindType(type).Value;
        s.Alloc(type.Fields.Length);
        T.StateSave(ref value, new Sink(this, s));
        return s;
    }

    /// <summary>Serializes the graph rooted at root (encodeState.Save).</summary>
    internal void Save(object root, ObjectCodec rootCodec)
    {
        new Walker(_owners).Run(root, rootCodec);
        Resolve(root, rootCodec, new Ref());

        ObjectEncodeState? oes = null;
        try
        {
            while (_deferredHead is { } next)
            {
                oes = next;
                RemoveDeferred(oes);
                oes.Encoded = oes.Codec.Encode(this, oes.Obj, oes.MapAsValue);
            }
        }
        catch (Exception ex) when (ex is not InsufficientExecutionStackException)
        {
            throw State.Wrap(oes is null ? "encoding error" : $"encoding error: {ex.Message}\nfor object {oes.Codec.GoTypeString(oes.Obj)}", ex, oes is not null);
        }

        if (_pendingCount == 0)
        {
            State.Failf("pending is empty?");
        }
        State.WriteHeader(_w, (ulong)_pendingCount, true);
        foreach (WType wt in _pendingTypes)
        {
            Wire.Wire.Save(_w, wt);
        }
        foreach (ObjectEncodeState? p in _pending)
        {
            if (p is not null)
            {
                Wire.Wire.Save(_w, Boxes.Uint(p.Id));
                Wire.Wire.Save(_w, p.Encoded);
            }
        }
    }
}
