// Port of the graph engine's decoder: pkg/state/graph_decode_unsafe.go,
// graph_decode_values_unsafe.go, and graph_decode_callbacks_unsafe.go.
//
// Go allocates every object from the object table, then fills them in
// stream order. The port allocates class instances and arrays the same
// way; targets stay (object, offset) pairs, and a pointer resolves to the
// C# object at that offset: the object itself, an [Inline] field, or an
// [InlineElements] array element.

using System.Runtime.CompilerServices;
using Gvx.State.Wire;

namespace Gvx.State;

/// <summary>An object being loaded (decObject).</summary>
internal struct DecObject
{
    public object? Base;
    public ObjectCodec? Codec;
    public GoType? Ti;
    public ulong Size;
    public byte Kind;
    public GoType? MapType;
    public bool Inexact;
    public GoType? Exact;
}

/// <summary>A post-decode callback (decodeCallback).</summary>
internal struct DecodeCallback
{
    public Action? Fn;
    public IAfterLoader? AfterLoader;
    public IValueLoader? ValueLoader;
    public object? Value;
    public int Slot;
    public int Waiter;
    public int Next;

    public readonly bool User => Fn is not null || AfterLoader is not null || ValueLoader is not null;
}

/// <summary>The completion state of an object (graphObjectDecodeState).</summary>
internal struct GraphOds
{
    public int BlockedBy;
    public int CbHead;
    public int CbTail;
    public int WaitHead;
    public int WaitTail;
    public bool Complete;
}

/// <summary>The graph engine's decoder (graphDecodeState).</summary>
public sealed class GraphDecoder
{
    private const ulong MaxDecodeObjectBytes = 1UL << 30;
    private const ulong MaxDecodeTotalBytes = 4UL << 30;
    private const uint StreamMagic = 0x32534776;

    internal DecBuf In;
    private int _nTypes;
    internal int NObjs;
    private int _nTargets;
    private GoType?[] _types = [];
    private string?[] _typeNames = [];
    internal DecObject[] Objs = [];
    private GraphOds[] _ods = [];
    private DecodeCallback[] _cbs = new DecodeCallback[16];
    private int _nCbs;
    private int[] _targetObjs = [];
    private ulong[] _targetOffs = [];

    internal int Cur;
    internal int LastRef;
    internal bool KeepZero;
    internal bool NoCallbacks;
    internal ulong Hooks;
    internal ulong Deferred;
    internal ulong RefCount;

    // Shared instances of zero-sized types (runtime.zerobase).
    private Dictionary<GoType, object>? _zeroInstances;

    internal GraphDecoder(DecBuf input, object? context)
    {
        In = input;
        Context = context;
    }

    internal object? Context { get; private set; }

    [ThreadStatic]
    private static GraphDecoder? t_cached;

    /// <summary>Takes this thread's cached decoder, or a new one (graphDecodeStatePool).</summary>
    internal static GraphDecoder Rent(DecBuf input, object? context)
    {
        GraphDecoder? d = t_cached;
        t_cached = null;
        if (d is null)
        {
            return new GraphDecoder(input, context);
        }
        d.In = input;
        d.Context = context;
        return d;
    }

    /// <summary>Clears the decoder, so it keeps no loaded objects alive, and caches it.</summary>
    internal void Return()
    {
        if (NObjs > 1 << 16 || _nTargets > 1 << 17 || _nCbs > 1 << 17)
        {
            return;
        }
        System.Array.Clear(_types, 0, _nTypes);
        System.Array.Clear(_typeNames, 0, _nTypes);
        System.Array.Clear(Objs, 0, NObjs);
        System.Array.Clear(_cbs, 0, _nCbs);
        _nTypes = NObjs = _nTargets = _nCbs = 0;
        In = null!;
        Context = null;
        Cur = LastRef = 0;
        KeepZero = NoCallbacks = false;
        Hooks = Deferred = RefCount = 0;
        _zeroInstances?.Clear();
        _leaves.Clear();
        t_cached = this;
    }

    private readonly List<int> _leaves = [];

    private static void Grow<T>(ref T[] a, int n)
    {
        if (a.Length < n)
        {
            a = new T[Math.Max(n, a.Length * 2)];
        }
    }

    /// <summary>load: decodes the stream into root, an instance of type ti.</summary>
    internal void Load(object root, GoType ti)
    {
        ReadPreamble(root.GetType().Assembly);
        ReadTypes();
        ReadObjects(root, ti);
        ReadTargets();
        DecodeObjects();
        if (In.Pos != In.End)
        {
            State.Failf($"{In.End - In.Pos} bytes of trailing data");
        }
        RunCallbacks();
    }

    internal void ReadPreamble(System.Reflection.Assembly? binary, bool quiet = false)
    {
        uint magic = In.Uint32();
        if (magic != StreamMagic)
        {
            State.Failf($"invalid stream: bad magic {Hex(magic)}");
        }
        ulong f = In.Uint64();
        // Without a root type, any registered binary's fingerprint will do.
        ulong want = binary is null ? (StateRegistry.IsKnownFingerprint(f) ? f : 0) : StateRegistry.FingerprintOf(binary);
        if (f != want)
        {
            State.Failf(quiet
                ? "the state was saved by a binary with different types"
                : $"the state was saved by a binary with different types (fingerprint {Hex(f)}, want {Hex(want)})");
        }
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>readTypes.</summary>
    internal void ReadTypes()
    {
        DecBuf d = In;
        int n = d.Count(1);
        Grow(ref _types, n);
        Grow(ref _typeNames, n);
        _nTypes = n;
        for (int i = 0; i < n; i++)
        {
            GoType? t;
            byte tag = d.Byte();
            switch (tag)
            {
                case TypeTable.TypeNamed:
                {
                    int len = d.ByteLength();
                    string name = System.Text.Encoding.UTF8.GetString(d.Next(len));
                    _typeNames[i] = name;
                    t = StateRegistry.ByName(name) is { } st && st.Name != StateRegistry.InterfaceType ? st.GoType : null;
                    if (t is null)
                    {
                        // The type may be the root's, which need not be registered.
                        continue;
                    }
                    break;
                }
                case TypeTable.TypeBuiltin:
                {
                    byte k = d.Byte();
                    t = k <= (byte)GoKind.UnsafePointer ? GoType.Builtin((GoKind)k) : null;
                    if (t is null)
                    {
                        State.Failf($"invalid builtin kind {k}");
                    }
                    break;
                }
                case TypeTable.TypePointer:
                    t = GoType.PointerTo(ElemRef());
                    break;
                case TypeTable.TypeSlice:
                    t = GoType.SliceOf(ElemRef());
                    break;
                case TypeTable.TypeArray:
                {
                    ulong len = d.Uvarint();
                    GoType el = ElemRef();
                    if (len > MaxDecodeObjectBytes || (el.Size > 0 && len > MaxDecodeObjectBytes / el.Size))
                    {
                        State.Failf($"invalid array length {len} of {el}");
                    }
                    t = GoType.ArrayOf(len, el);
                    break;
                }
                case TypeTable.TypeMap:
                {
                    GoType k = ElemRef();
                    t = GoType.MapOf(k, ElemRef());
                    break;
                }
                case TypeTable.TypeAny:
                    t = GoType.Any;
                    break;
                case TypeTable.TypeEmptyStruct:
                    t = GoType.EmptyStruct;
                    break;
                default:
                    State.Failf($"invalid type tag {tag}");
                    return;
            }
            _types[i] = t;
        }
    }

    private GoType ElemRef()
    {
        ulong i = In.Uvarint();
        if (i >= (ulong)_nTypes || _types[i] is null)
        {
            State.Failf($"invalid type reference {i}");
        }
        return _types[i]!;
    }

    internal GoType TypeAt(ulong i)
    {
        if (i >= (ulong)_nTypes)
        {
            State.Failf($"invalid type index {i}");
        }
        if (_types[i] is null)
        {
            State.Failf($"type name {GoText.Quote(_typeNames[i] ?? "")} is not available");
        }
        return _types[i]!;
    }

    /// <summary>compatibleShape.</summary>
    private static bool CompatibleShape(GoType? a, GoType? b)
    {
        if (ReferenceEquals(a, b))
        {
            return true;
        }
        if (a is null || b is null || a.Registered || b.Registered || a.Kind != b.Kind || a.Size != b.Size)
        {
            return false;
        }
        switch (a.Kind)
        {
            case GoKind.Bool or GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64
                or GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr
                or GoKind.Float32 or GoKind.Float64 or GoKind.Complex64 or GoKind.Complex128 or GoKind.String or GoKind.Interface:
                return true;
            case GoKind.Pointer or GoKind.Slice:
                return CompatibleShape(a.Elem, b.Elem);
            case GoKind.Array:
                return a.Length == b.Length && CompatibleShape(a.Elem, b.Elem);
            case GoKind.Map:
                return CompatibleShape(a.Key, b.Key) && CompatibleShape(a.Elem, b.Elem);
            case GoKind.Struct:
                return a.StructKind == StructKind.Empty && b.StructKind == StructKind.Empty && a.Size == 0;
            default:
                return false;
        }
    }

    /// <summary>readObjects: reads the object table and allocates objects.</summary>
    internal void ReadObjects(object root, GoType rootType)
    {
        DecBuf d = In;
        int n = d.Count(1);
        if (n == 0)
        {
            State.Failf("no objects");
        }
        Grow(ref Objs, n);
        Grow(ref _ods, n);
        NObjs = n;
        ulong totalBytes = 0;
        for (int i = 0; i < n; i++)
        {
            ref DecObject o = ref Objs[i];
            o = default;
            _ods[i] = new GraphOds { CbHead = -1, CbTail = -1, WaitHead = -1, WaitTail = -1 };
            byte kind = d.Byte();
            o.Inexact = (kind & ObjKind.Inexact) != 0;
            o.Kind = (byte)(kind & ~ObjKind.Inexact);
            if (i == 0 && o.Kind != ObjKind.Value)
            {
                State.Failf($"invalid root object kind {o.Kind}");
            }
            switch (o.Kind)
            {
                case ObjKind.Value:
                {
                    if (i == 0)
                    {
                        ulong idx = d.Uvarint();
                        if (idx >= (ulong)_nTypes)
                        {
                            State.Failf($"invalid type index {idx}");
                        }
                        GoType? t = _types[idx];
                        if (_typeNames[idx] is { Length: > 0 } name)
                        {
                            if (name != rootType.StateName)
                            {
                                State.Failf($"root has type {GoText.Quote(name)}, want {rootType}");
                            }
                        }
                        else if (!CompatibleShape(t, rootType))
                        {
                            State.Failf($"root has type {(t is null ? "<unknown>" : t.ToString())}, want {rootType}");
                        }
                        o.Ti = rootType;
                        o.Size = rootType.Size;
                        o.Base = root;
                        o.Codec = rootType.State!.RootCodec;
                        continue;
                    }
                    o.Ti = TypeAt(d.Uvarint());
                    o.Size = o.Ti.Size;
                    if (o.Size > MaxDecodeObjectBytes || totalBytes + o.Size > MaxDecodeTotalBytes)
                    {
                        State.Failf($"object allocation {o.Ti} ({o.Size} bytes) exceeds limit");
                    }
                    if ((o.Ti.Kind == GoKind.Struct || o.Ti.Kind == GoKind.Array) && o.Ti.Pod && !o.Inexact && o.Size > (ulong)d.Remaining)
                    {
                        State.Failf($"truncated pod object {o.Ti}");
                    }
                    totalBytes += o.Size;
                    if (!o.Inexact)
                    {
                        Allocate(ref o);
                    }
                    break;
                }
                case ObjKind.Array:
                {
                    o.Ti = TypeAt(d.Uvarint());
                    ulong count = d.Uvarint();
                    if (o.Ti.Size == 0 || count > MaxDecodeObjectBytes / o.Ti.Size)
                    {
                        State.Failf($"invalid array of {count} {o.Ti}");
                    }
                    o.Size = count * o.Ti.Size;
                    if (totalBytes + o.Size > MaxDecodeTotalBytes)
                    {
                        State.Failf($"array allocation {count}*{o.Ti} exceeds limit");
                    }
                    totalBytes += o.Size;
                    if (!o.Inexact && ArrayCodecs.For(o.Ti) is { } ac)
                    {
                        o.Codec = ac;
                        o.Base = ac.Create(count);
                    }
                    break;
                }
                case ObjKind.Map:
                {
                    ulong count = d.Uvarint();
                    if (count > MaxDecodeObjectBytes)
                    {
                        State.Failf($"invalid map of {count} entries");
                    }
                    o.Size = count;
                    break;
                }
                default:
                    State.Failf($"invalid object kind {o.Kind}");
                    break;
            }
        }
    }

    /// <summary>Allocates a value object: an instance of a savable class.</summary>
    private static void Allocate(ref DecObject o)
    {
        if (o.Ti!.State is { RootCodec: { } codec })
        {
            o.Codec = codec;
            o.Base = codec.Create(0);
        }
    }

    /// <summary>readTargets.</summary>
    internal void ReadTargets()
    {
        DecBuf d = In;
        int n = d.Count(1);
        Grow(ref _targetObjs, n);
        Grow(ref _targetOffs, n);
        _nTargets = n;
        for (int i = 0; i < n; i++)
        {
            ulong v = d.Uvarint();
            if (v == 0)
            {
                _targetObjs[i] = -1;
                continue;
            }
            ulong obj = (v >> 1) - 1;
            if (obj >= (ulong)NObjs)
            {
                State.Failf($"invalid target object {obj}");
            }
            ulong off = 0;
            if ((v & 1) != 0)
            {
                off = d.Uvarint();
            }
            ref DecObject o = ref Objs[obj];
            if (o.Kind == ObjKind.Map)
            {
                if (off != 0)
                {
                    State.Failf("invalid map target");
                }
            }
            else if ((o.Size == 0 && off != 0) || (o.Size > 0 && off >= o.Size))
            {
                State.Failf($"invalid target offset {off} in {o.Ti}");
            }
            _targetObjs[i] = (int)obj;
            _targetOffs[i] = off;
        }
    }

    private (int Obj, ulong Off) Target(ulong v)
    {
        if (v == 0 || v > (ulong)_nTargets)
        {
            State.Failf($"invalid target {v}");
        }
        return (_targetObjs[v - 1], _targetOffs[v - 1]);
    }

    /// <summary>noteRef: a reference tells the exact type of an inexact object.</summary>
    private void NoteRef(int obj, ulong off, GoType ti)
    {
        ref DecObject o = ref Objs[obj];
        if (!o.Inexact || o.Exact is not null)
        {
            return;
        }
        while (o.Kind == ObjKind.Array && ti.Kind == GoKind.Array && ti.Size > o.Ti!.Size)
        {
            ti = ti.Elem!;
        }
        if (ti.Size != o.Ti!.Size || ti.Kind != o.Ti.Kind)
        {
            return;
        }
        if (off == 0 || (o.Kind == ObjKind.Array && ti.Size > 0 && off % ti.Size == 0))
        {
            o.Exact = ti;
        }
    }

    // Callbacks.

    private void AppendCallback(ref int head, ref int tail, DecodeCallback cb)
    {
        if (cb.Waiter < 0 || cb.User)
        {
            Hooks++;
            Deferred++;
        }
        cb.Next = -1;
        if (_nCbs == _cbs.Length)
        {
            System.Array.Resize(ref _cbs, _cbs.Length * 2);
        }
        _cbs[_nCbs] = cb;
        int i = _nCbs++;
        if (tail < 0)
        {
            head = i;
        }
        else
        {
            _cbs[tail].Next = i;
        }
        tail = i;
    }

    internal void AddCallback(int obj, DecodeCallback cb)
    {
        ref GraphOds o = ref _ods[obj];
        AppendCallback(ref o.CbHead, ref o.CbTail, cb);
    }

    private void RunCallback(in DecodeCallback cb)
    {
        if (NoCallbacks)
        {
            return;
        }
        if (cb.Fn is not null)
        {
            Hooks++;
            cb.Fn();
        }
        else if (cb.AfterLoader is not null)
        {
            Hooks++;
            cb.AfterLoader.StateAfterLoad(Context);
        }
        else if (cb.ValueLoader is not null)
        {
            Hooks++;
            cb.ValueLoader.StateLoadValue(Context, cb.Slot, cb.Value!);
        }
    }

    /// <summary>wait: waiter waits for obj; cb runs once obj is complete.</summary>
    internal void Wait(int waiter, int obj, DecodeCallback cb)
    {
        if (obj == waiter || obj == 0)
        {
            RunCallback(cb);
            return;
        }
        _ods[waiter].BlockedBy++;
        cb.Waiter = waiter;
        ref GraphOds o = ref _ods[obj];
        AppendCallback(ref o.WaitHead, ref o.WaitTail, cb);
    }

    internal void Wait(int waiter, int obj) => Wait(waiter, obj, new DecodeCallback { Waiter = -1 });

    // Objects.

    /// <summary>decodeObjects: decodes the data of all objects.</summary>
    internal void DecodeObjects()
    {
        DecBuf d = In;
        List<(int Obj, int Pos, int End)>? deferred = null;
        for (int i = 0; i < NObjs; i++)
        {
            Cur = i;
            ref DecObject o = ref Objs[i];
            if (o.Kind == ObjKind.Map || (o.Inexact && o.Kind == ObjKind.Value))
            {
                int n = d.ByteLength();
                if (!Decodable(ref o))
                {
                    (deferred ??= []).Add((i, d.Pos, d.Pos + n));
                    d.Pos += n;
                    continue;
                }
            }
            else if (o.Inexact && !Decodable(ref o))
            {
                int n = d.ByteLength();
                (deferred ??= []).Add((i, d.Pos, d.Pos + n));
                d.Pos += n;
                continue;
            }
            else if (o.Inexact)
            {
                d.ByteLength();
            }
            DecodeObject(i);
        }
        while (deferred is { Count: > 0 })
        {
            var remaining = new List<(int Obj, int Pos, int End)>();
            foreach ((int obj, int pos, int end) in deferred)
            {
                if (!Decodable(ref Objs[obj]))
                {
                    remaining.Add((obj, pos, end));
                    continue;
                }
                int saved = d.Pos;
                d.Pos = pos;
                Cur = obj;
                DecodeObject(obj);
                if (d.Pos != end)
                {
                    State.Failf($"object {obj} has {end - d.Pos} bytes of trailing data");
                }
                d.Pos = saved;
            }
            if (remaining.Count == deferred.Count)
            {
                State.Failf($"the type of object {remaining[0].Obj} ({ObjTypeName(remaining[0].Obj)}) is not known from references to it");
            }
            deferred = remaining;
        }
    }

    private static bool Decodable(ref DecObject o)
    {
        if (o.Kind == ObjKind.Map)
        {
            return o.MapType is not null;
        }
        return !o.Inexact || (o.Exact is not null && o.Base is not null);
    }

    private void DecodeObject(int obj)
    {
        DecBuf d = In;
        ref DecObject o = ref Objs[obj];
        GoType ti = o.Exact ?? o.Ti!;
        switch (o.Kind)
        {
            case ObjKind.Value:
                if (o.Codec is null)
                {
                    State.Failf($"cannot load a {ti} object: it has no C# type");
                }
                KeepZero = obj == 0;
                o.Codec!.DecodeValue(this, o.Base!);
                KeepZero = false;
                break;
            case ObjKind.Array:
            {
                if (o.Codec is null)
                {
                    State.Failf($"cannot load an array of {ti}: no C# slice field has that element type");
                }
                int n = d.Count(1);
                ulong esz = ti.Size;
                ulong pos = 0;
                ulong count = o.Size / esz;
                for (int j = 0; j < n; j++)
                {
                    pos += d.Uvarint();
                    ulong c = d.Uvarint();
                    if (pos + c > count || pos + c < pos)
                    {
                        State.Failf($"invalid chunk {pos}+{c} of {count} {ti}");
                    }
                    Objs[obj].Codec!.DecodeElems(this, Objs[obj].Base!, pos, c);
                    pos += c;
                }
                break;
            }
            case ObjKind.Map:
                o.Codec!.DecodeMap(this, o.Base!, (int)o.Size);
                break;
            default:
                State.Failf($"unexpected object kind {o.Kind}");
                break;
        }
    }

    // Values.

    /// <summary>The C# object of the zero-sized type ti that all pointers share.</summary>
    private object ZeroInstance(GoType ti, GoType ptr)
    {
        _zeroInstances ??= new(ReferenceEqualityComparer.Instance);
        if (!_zeroInstances.TryGetValue(ti, out object? inst))
        {
            if (ti.State?.RootCodec is not { } codec)
            {
                State.Failf($"cannot load {ptr}: it has no C# type");
                return null!;
            }
            inst = codec.Create(0);
            _zeroInstances[ti] = inst;
        }
        return inst;
    }

    /// <summary>ptrRef: the C# object a pointer of type ptr (to elem) refers to.</summary>
    internal object PtrRef(GoType elem, GoType ptr, ulong v) => PtrRef(elem, ptr, v, null, 0);

    /// <summary>
    /// PtrRef for a pointer to an object the decoder cannot create by type,
    /// such as an array (*[N]T): create makes it, with length elements.
    /// </summary>
    internal object PtrRef(GoType elem, GoType ptr, ulong v, ObjectCodec? create, ulong length)
    {
        (int obj, ulong off) = Target(v);
        if (obj < 0)
        {
            if (elem.Size != 0)
            {
                State.Failf($"zero-sized target for {ptr}");
            }
            return ZeroInstance(elem, ptr);
        }
        ref DecObject o = ref Objs[obj];
        if (o.Kind == ObjKind.Map)
        {
            State.Failf($"pointer {ptr} to map");
        }
        object? inst;
        if (off != 0 || o.Kind != ObjKind.Value || !ReferenceEquals(o.Ti, elem))
        {
            if (elem.Size > o.Size - off || (off & (elem.Align - 1)) != 0)
            {
                State.Failf($"invalid pointer {ptr} at offset {off} in {o.Ti}");
            }
            CheckTarget(ref o, off, elem, 1);
            inst = Interior(obj, off, elem);
        }
        else
        {
            if (o.Base is null && create is not null)
            {
                o.Codec = create;
                o.Base = create.Create(length);
            }
            inst = o.Base;
        }
        if (inst is null)
        {
            State.Failf($"cannot load {ptr} at offset {off} in {o.Ti}: the C# object model has no such pointer");
        }
        LastRef = obj;
        RefCount++;
        if (Objs[obj].Inexact)
        {
            NoteRef(obj, off, elem);
        }
        return inst!;
    }

    /// <summary>
    /// The inline C# object of type target at offset off of object obj:
    /// an [Inline] field or an [InlineElements] element, or null.
    /// </summary>
    private object? Interior(int obj, ulong off, GoType target)
    {
        ref DecObject o = ref Objs[obj];
        object? inst = o.Base;
        ObjectCodec? codec = o.Codec;
        GoType t;
        if (inst is null || codec is null)
        {
            return null;
        }
        if (o.Kind == ObjKind.Array)
        {
            GoType elem = o.Exact ?? o.Ti!;
            ulong i = off / elem.Size;
            inst = codec.Child(inst, Boxes.Index((uint)i));
            off %= elem.Size;
            t = elem;
            if (inst is null)
            {
                return null;
            }
            codec = StateRegistry.ByClrType(inst.GetType())?.RootCodec;
        }
        else
        {
            t = o.Ti!;
        }
        while (true)
        {
            if (off == 0 && ReferenceEquals(t, target))
            {
                return inst;
            }
            if (t.Kind != GoKind.Struct || codec is null)
            {
                return null;
            }
            GoField? field = null;
            foreach (GoField f in t.Fields)
            {
                if (f.StateTag is "nosave" or "ignore" or "zerovalue")
                {
                    continue;
                }
                if (f.Offset <= off && off < f.Offset + Math.Max(f.Type.Size, 1)
                    && GraphEncoder.ContainsType(f.Type, target, off - f.Offset, 1, static (a, b) => ReferenceEquals(a, b)))
                {
                    field = f;
                    break;
                }
            }
            if (field is null)
            {
                return null;
            }
            if (field.Type.Kind == GoKind.Array && field.Type.Elem is { Kind: GoKind.Struct, Size: > 0 } et)
            {
                // An array field of inline objects ([N]T in a struct, such as
                // veth.endpoints): the element that holds the offset.
                if (codec.Child(inst, new FieldName(ByteString.FromString(field.Name))) is not System.Array arr)
                {
                    return null;
                }
                ulong rel = off - field.Offset;
                ulong i = rel / et.Size;
                if (i >= (ulong)arr.Length || arr.GetValue((int)i) is not { } elem)
                {
                    return null;
                }
                inst = elem;
                codec = StateRegistry.ByClrType(inst.GetType())?.RootCodec;
                off = rel % et.Size;
                t = et;
                continue;
            }
            if (field.Type.Kind != GoKind.Struct)
            {
                return null;
            }
            inst = codec.Child(inst, new FieldName(ByteString.FromString(field.Name)));
            if (inst is null)
            {
                return null;
            }
            codec = StateRegistry.ByClrType(inst.GetType())?.RootCodec;
            off -= field.Offset;
            t = field.Type;
        }
    }

    private void CheckTarget(ref DecObject o, ulong off, GoType elem, ulong count)
    {
        if (o.Kind == ObjKind.Value)
        {
            if (!GraphEncoder.ContainsType(o.Ti!, elem, off, count, CompatibleShape))
            {
                State.Failf($"target {elem} at offset {off} is incompatible with {o.Ti}");
            }
            return;
        }
        ulong esz = o.Ti!.Size;
        if (ReferenceEquals(o.Ti, elem) && off % esz == 0)
        {
            return;
        }
        (GoType rElem, ulong rLen) = GraphEncoder.LeafArray(o.Ti, o.Size / esz);
        (GoType tElem, ulong tCount) = GraphEncoder.LeafArray(elem, count);
        if (off % rElem.Size == 0 && CompatibleShape(rElem, tElem) && off / rElem.Size + tCount <= rLen)
        {
            return;
        }
        if (off / esz >= o.Size / esz || !GraphEncoder.ContainsType(o.Ti, elem, off % esz, count, CompatibleShape))
        {
            State.Failf($"target {elem} at offset {off} is incompatible with array of {o.Ti}");
        }
    }

    /// <summary>mapRef: the map with the given target, allocated on first reference.</summary>
    internal object MapRef(GoType ti, ulong v, ObjectCodec codec)
    {
        (int obj, _) = Target(v);
        if (obj < 0 || Objs[obj].Kind != ObjKind.Map)
        {
            State.Failf($"map {ti} is not a map object");
        }
        ref DecObject o = ref Objs[obj];
        if (o.MapType is null)
        {
            o.MapType = ti;
            o.Codec = codec;
            o.Base = codec.Create(Math.Min(o.Size, (ulong)In.End));
        }
        else if (!ReferenceEquals(o.MapType, ti) && (!ReferenceEquals(o.MapType.Key, ti.Key) || !ReferenceEquals(o.MapType.Elem, ti.Elem)))
        {
            State.Failf($"map is both {o.MapType} and {ti}");
        }
        LastRef = obj;
        RefCount++;
        return o.Base!;
    }

    /// <summary>decodeSlice into a C# array, which must be the whole backing array.</summary>
    internal void DecodeSlice<T>(GoType elem, ref T[]? target, ArrayObjectCodec<T> codec) => DecodeSlice(elem, ref target, codec, false, out _, out _);

    /// <summary>
    /// decodeSlice into a C# array, which must be the whole backing array. With
    /// partial, the slice may be shorter than its capacity and may start
    /// inside its array: target is the array, and the first element and the
    /// length return in offset and length. The capacity must run to the end
    /// of the array.
    /// </summary>
    internal void DecodeSlice<T>(GoType elem, ref T[]? target, ArrayObjectCodec<T> codec, bool partial, out ulong offset, out ulong length)
    {
        offset = 0;
        length = 0;
        DecBuf d = In;
        ulong v = d.Uvarint();
        if (v == 0)
        {
            if (!KeepZero)
            {
                target = null;
            }
            return;
        }
        length = v - 1;
        ulong capacity = length + d.Uvarint();
        if (capacity < length || capacity > long.MaxValue)
        {
            State.Failf($"invalid slice capacity {capacity}");
        }
        if (capacity != length && !partial)
        {
            State.Failf($"slice length {length} differs from capacity {capacity}; a C# array holds only full slices");
        }
        ulong esz = elem.Size;
        if (esz == 0)
        {
            var z = (T[])codec.Create(capacity);
            target = z;
            if (!elem.Pod && length > 0)
            {
                bool keepZero = KeepZero;
                KeepZero = false;
                codec.DecodeElems(this, z, 0, length);
                KeepZero = keepZero;
            }
            return;
        }
        if (capacity == 0)
        {
            // Go points every empty slice at runtime.zerobase.
            target = System.Array.Empty<T>();
            return;
        }
        if (capacity > 1UL << 40)
        {
            State.Failf($"invalid slice capacity {capacity}");
        }
        (int obj, ulong off) = Target(d.Uvarint() + 1);
        if (obj < 0 || Objs[obj].Kind == ObjKind.Map)
        {
            State.Failf("invalid slice target");
        }
        ref DecObject o = ref Objs[obj];
        if (off != 0 || o.Kind != ObjKind.Array || !ReferenceEquals(o.Ti, elem) || esz >= 1UL << 20 || capacity * esz > o.Size)
        {
            if (capacity > (o.Size - off) / esz || (off & (elem.Align - 1)) != 0)
            {
                State.Failf($"slice of {capacity} {elem} exceeds object");
            }
            CheckTarget(ref o, off, elem, capacity);
        }
        if (o.Kind != ObjKind.Array || off + (capacity * esz) != o.Size || (off != 0 && (!partial || !ReferenceEquals(o.Ti, elem) || off % esz != 0)))
        {
            State.Failf($"slice of {capacity} {elem} at offset {off} covers part of its array; a C# array holds only whole arrays");
        }
        if (o.Base is null)
        {
            o.Codec = codec;
            o.Base = codec.Create(o.Size / esz);
        }
        offset = off / esz;
        if (o.Base is not T[] arr)
        {
            State.Failf($"slice of {elem} refers to an array of another C# type");
            return;
        }
        target = arr;
        LastRef = obj;
        RefCount++;
        if (o.Inexact)
        {
            NoteRef(obj, off, elem);
        }
    }

    /// <summary>decodeInterface: returns false when a nil value keeps the existing value (keepZero).</summary>
    internal bool DecodeInterface(out object? value)
    {
        ulong v = In.Uvarint();
        if (v == 0)
        {
            value = null;
            return !KeepZero;
        }
        GoType dyn = TypeAt(v - 1);
        if (dyn.Kind == GoKind.Interface)
        {
            State.Failf($"interface dynamic type {dyn} is an interface");
        }
        StateType? st = StateRegistry.ByGoType(dyn);
        if (st is null)
        {
            State.Failf($"interface value of type {dyn} has no C# type");
        }
        bool keepZero = KeepZero;
        KeepZero = false;
        value = st!.GraphDecodeBoxed(this, dyn);
        KeepZero = keepZero;
        if (value is null && dyn.Kind == GoKind.Pointer)
        {
            value = GoNilPointer.Of(st);
        }
        else if (value is not null && dyn.Kind != GoKind.Pointer && st.RootCodec is not null)
        {
            // Go held a struct by value; keep that apart from pointers.
            value = new GoValue(value);
        }
        return true;
    }

    /// <summary>decodeStruct for a savable class instance.</summary>
    internal void DecodeClass<T>(GoType ti, T inst) where T : class, IStateClass<T>
    {
        if (ti.Hooks)
        {
            Hooks++;
        }
        inst.StateLoad(new Source(this, ti.Pod));
    }

    /// <summary>decodeStruct for a savable struct value.</summary>
    internal void DecodeStruct<T>(GoType ti, ref T value) where T : struct, IStateStruct<T>
    {
        if (ti.Hooks)
        {
            Hooks++;
        }
        T.StateLoad(ref value, new Source(this, ti.Pod));
    }

    /// <summary>loadValue for Source.LoadValue.</summary>
    internal void LoadValue<T>(Codec<T> codec, int slot, IValueLoader l)
    {
        T value = default!;
        ulong deferred = Deferred, refs = RefCount;
        LastRef = -1;
        bool keepZero = KeepZero;
        KeepZero = false;
        codec.GraphDecode(this, ref value);
        KeepZero = keepZero;
        if (Deferred != deferred)
        {
            if (LastRef >= 0 && LastRef != Cur && LastRef != 0)
            {
                Wait(Cur, LastRef);
            }
            if (!NoCallbacks)
            {
                object? ctx = Context;
                AddCallback(Cur, new DecodeCallback { Fn = () => l.StateLoadValue(ctx, slot, value!), Waiter = -1 });
            }
            return;
        }
        var cb = new DecodeCallback { ValueLoader = l, Slot = slot, Value = value, Waiter = -1 };
        if (LastRef >= 0)
        {
            if (LastRef != Cur && LastRef != 0)
            {
                Wait(Cur, LastRef, cb);
                return;
            }
        }
        else if (RefCount != refs)
        {
            if (!NoCallbacks)
            {
                AddCallback(Cur, cb);
            }
            return;
        }
        RunCallback(cb);
    }

    /// <summary>runCallbacks: runs callbacks of objects as they complete.</summary>
    internal void RunCallbacks()
    {
        List<int> leaves = _leaves;
        leaves.Clear();
        for (int i = 0; i < NObjs; i++)
        {
            ref GraphOds o = ref _ods[i];
            if (o.WaitHead >= 0)
            {
                if (o.CbTail < 0)
                {
                    o.CbHead = o.WaitHead;
                }
                else
                {
                    _cbs[o.CbTail].Next = o.WaitHead;
                }
                o.CbTail = o.WaitTail;
            }
            if (o.BlockedBy == 0)
            {
                leaves.Add(i);
            }
        }
        int pending = NObjs;
        int cur = 0;
        try
        {
            for (int i = 0; i < leaves.Count; i++)
            {
                cur = leaves[i];
                if (_ods[cur].BlockedBy != 0 || _ods[cur].Complete)
                {
                    continue;
                }
                for (int c = _ods[cur].CbHead; c >= 0; c = _cbs[c].Next)
                {
                    DecodeCallback cb = _cbs[c];
                    RunCallback(cb);
                    if (cb.Waiter >= 0)
                    {
                        ref GraphOds w = ref _ods[cb.Waiter];
                        w.BlockedBy--;
                        if (w.BlockedBy == 0)
                        {
                            leaves.Add(cb.Waiter);
                        }
                        else if (w.BlockedBy < 0)
                        {
                            State.Failf($"object {cb.Waiter} has negative blockedBy: {w.BlockedBy}");
                        }
                    }
                }
                _ods[cur].Complete = true;
                pending--;
            }
        }
        catch (Exception ex) when (ex is not (InsufficientExecutionStackException or OutOfMemoryException))
        {
            throw State.Wrap($"error executing callbacks: {ex.Message}\nfor object of type {ObjTypeName(cur)}", ex, replace: true);
        }
        if (pending > 0)
        {
            int[] cycle = FindCycle();
            var b = new System.Text.StringBuilder("dependency cycle: {");
            for (int i = 0; i < cycle.Length; i++)
            {
                if (i > 0)
                {
                    b.Append(" => ");
                }
                b.Append(GoText.Quote(ObjTypeName(cycle[i])));
            }
            b.Append('}');
            State.Failf($"incomplete graph: {b}");
        }
    }

    internal string ObjTypeName(int obj)
    {
        ref DecObject o = ref Objs[obj];
        GoType? ti = o.Exact ?? o.Ti;
        switch (o.Kind)
        {
            case ObjKind.Value:
                if (ti is null)
                {
                    return "unknown value";
                }
                if (o.Inexact && o.Exact is null)
                {
                    return $"{ti} (inexact layout)";
                }
                return ti.ToString();
            case ObjKind.Array:
                if (ti is null || ti.Size == 0)
                {
                    return "array";
                }
                if (o.Inexact && o.Exact is null)
                {
                    return $"[{o.Size / ti.Size}]{ti} (inexact layout)";
                }
                return $"[{o.Size / ti.Size}]{ti}";
            case ObjKind.Map:
                return o.MapType is not null ? o.MapType.ToString() : $"map ({o.Size} entries)";
            default:
                return $"unknown object kind {o.Kind}";
        }
    }

    private int[] FindCycle()
    {
        var blockers = new Dictionary<int, int>();
        int first = -1;
        for (int i = 0; i < NObjs; i++)
        {
            if (_ods[i].Complete)
            {
                continue;
            }
            if (first < 0)
            {
                first = i;
            }
            for (int c = _ods[i].CbHead; c >= 0; c = _cbs[c].Next)
            {
                int w = _cbs[c].Waiter;
                if (w >= 0)
                {
                    blockers[w] = i;
                }
            }
        }
        var visited = new Dictionary<int, int>();
        var path = new List<int>();
        int obj = first;
        bool ok = true;
        while (ok)
        {
            if (visited.TryGetValue(obj, out int start))
            {
                path.Add(obj);
                return [.. path.GetRange(start, path.Count - start)];
            }
            visited[obj] = path.Count;
            path.Add(obj);
            ok = blockers.TryGetValue(obj, out obj);
        }
        State.Failf("incomplete object has no blocking dependency");
        return [];
    }

}

/// <summary>The backing-array codecs of slice fields, by Go element type.</summary>
internal static class ArrayCodecs
{
    private static readonly System.Collections.Concurrent.ConcurrentQueue<ObjectCodec> s_pending = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<GoType, ObjectCodec> s_byElem = new();

    /// <summary>Records an array codec; its element type is resolved on first lookup.</summary>
    public static void Add(ObjectCodec codec) => s_pending.Enqueue(codec);

    public static ObjectCodec? For(GoType elem)
    {
        while (s_pending.TryDequeue(out ObjectCodec? c))
        {
            s_byElem.TryAdd(c.ElemGoType!, c);
        }
        return s_byElem.TryGetValue(elem, out ObjectCodec? r) ? r : null;
    }
}
