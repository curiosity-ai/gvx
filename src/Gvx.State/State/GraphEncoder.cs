// Port of the graph engine's encoder: pkg/state/graph_encode_unsafe.go,
// graph_encode_objects_unsafe.go, graph_encode_values_unsafe.go, and
// graph_encode_stream_unsafe.go.
//
// Go saves objects by address: pointers become (object, byte offset)
// targets, and objects found inside earlier objects are absorbed. The port
// gives every C# allocation a virtual address range with the Go layout of
// its type. Inline objects ([Inline] fields and [InlineElements] array
// elements) sit at their Go offsets inside their owner, so Go's
// address-range rules run unchanged and produce the same stream.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.State;

internal struct Segment
{
    public int Off;
    public int Len;

    public Segment(int off, int len)
    {
        Off = off;
        Len = len;
    }
}

internal struct ElemRange
{
    public ulong Start;
    public ulong End;

    public ElemRange(ulong start, ulong end)
    {
        Start = start;
        End = end;
    }
}

internal struct Chunk
{
    public ElemRange R;
    public Segment Seg;
}

/// <summary>Extra state of arrays and of objects that absorbed others (objExtra).</summary>
internal sealed class ObjExtra
{
    public List<int>? Children;
    public List<ElemRange>? Covered;
    public List<Chunk>? Chunks;
}

/// <summary>An object being saved (encObject).</summary>
internal struct EncObject
{
    public object? Base;
    public ObjectCodec Codec;
    public ulong Addr;
    public ulong End;
    public GoType Ti;
    public ulong N;
    public bool IsArray;
    public bool IsMap;
    public byte State;
    public bool Dead;
    public int Parent;
    public ulong ParentOff;
    public Segment Seg;
    public ElemRange Cov;
    public Chunk Ch;
    public bool HasCov;
    public bool HasCh;
    public ObjExtra? X;
    public uint Stamp;
    public int Final;
}

/// <summary>A pointer target (encTarget).</summary>
internal struct EncTarget
{
    public int Obj;
    public ulong Off;
    public GoType Ti;
    public int Next;
    public object? Ptr;
    public ulong Addr;
}

internal struct Work
{
    public int Obj;
    public ElemRange R;
}

internal struct BlockEntry
{
    public ulong Addr;
    public ulong End;
    public int Obj;
    public int Next;
}

internal struct Splice
{
    public object Inst;
    public GoType Ti;
    public Segment Seg;
}

/// <summary>The graph engine's encoder (graphEncodeState).</summary>
public sealed class GraphEncoder
{
    private const byte ObjQueued = 0;
    private const byte ObjEncoding = 1;
    private const byte ObjDone = 2;
    private const int BlockShift = 9;

    /// <summary>The virtual address of zero-sized allocations (runtime.zerobase).</summary>
    private const ulong DummyAddr = 0x1000;

    internal readonly EncBuf Out = new();

    private EncObject[] _objs = new EncObject[64];
    private int _nObjs;
    private EncTarget[] _targets = new EncTarget[64];
    private int _nTargets;

    private readonly Dictionary<ulong, int> _byAddr = [];
    private readonly Dictionary<object, int> _maps = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<ulong, int> _blocks = [];
    private readonly List<BlockEntry> _blockEntries = [];
    private uint _stamp;
    private readonly List<int> _queryResult = [];

    private readonly List<Work> _queue = [];
    private int _queueHead;
    private readonly List<int> _zeroTargets = [];
    private readonly Dictionary<(GoType, GoType, ulong, ulong), bool> _traversals = [];

    // Splices of the current work, by instance.
    private readonly Dictionary<object, Splice> _splices = new(ReferenceEqualityComparer.Instance);

    // Targets referenced in Out, in order, indexed by segment.
    internal readonly List<int> Refs = [];
    private readonly List<(int Off, int Ref)> _segRefs = [];
    private uint[] _refMarks = [];
    private uint _refStamp;

    private readonly TypeTable _types = new();
    private readonly List<ElemRange> _coverBuf = [];
    private readonly List<int> _absorbBuf = [];

    // The location of C# objects: inline owners, and virtual addresses.
    private readonly Dictionary<object, (object Parent, Step[] Path)> _owners = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, ulong> _addrs = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<object, int> _ptrTids = new(ReferenceEqualityComparer.Instance);
    private ulong _nextAddr = 1UL << 20;
    private readonly Walker _walker;

    // Scratch of Save.
    private readonly EncBuf _tables = new();
    private readonly EncBuf _sub = new();
    private readonly List<Chunk> _chunks = [];
    private readonly List<int> _standaloneZero = [];

    /// <summary>The finished stream of the last Save.</summary>
    internal readonly EncBuf Final = new();

    internal GraphEncoder() => _walker = new Walker(_owners);

    internal object? Context { get; private set; }

    [ThreadStatic]
    private static GraphEncoder? t_cached;

    /// <summary>Takes this thread's cached encoder, or a new one (graphEncodeStatePool).</summary>
    internal static GraphEncoder Rent(object? context)
    {
        GraphEncoder g = t_cached ?? new GraphEncoder();
        t_cached = null;
        g.Context = context;
        return g;
    }

    /// <summary>Clears the encoder and caches it for reuse unless it grew too large.</summary>
    internal void Return()
    {
        const int maxPooled = 1 << 16;
        if (_nObjs > maxPooled || _nTargets > maxPooled || Out.B.Length > 16 << 20 || Final.B.Length > 16 << 20)
        {
            return;
        }
        Context = null;
        Out.Reset();
        Final.Reset();
        for (int i = 0; i < _nObjs; i++)
        {
            if (_objs[i].X is { } x)
            {
                x.Children?.Clear();
                x.Covered = null;
                x.Chunks = null;
                _freeExtras.Push(x);
            }
        }
        System.Array.Clear(_objs, 0, _nObjs);
        _nObjs = 0;
        System.Array.Clear(_targets, 0, _nTargets);
        _nTargets = 0;
        _byAddr.Clear();
        _maps.Clear();
        _blocks.Clear();
        _blockEntries.Clear();
        _stamp = 0;
        _queryResult.Clear();
        _queue.Clear();
        _queueHead = 0;
        _zeroTargets.Clear();
        if (_traversals.Count > 1024)
        {
            _traversals.Clear();
        }
        _splices.Clear();
        Refs.Clear();
        _segRefs.Clear();
        System.Array.Clear(_refMarks);
        _refStamp = 0;
        _types.Reset();
        _owners.Clear();
        _addrs.Clear();
        _ptrTids.Clear();
        _nextAddr = 1UL << 20;
        _walker.Reset();
        _tables.Reset();
        _sub.Reset();
        _chunks.Clear();
        _standaloneZero.Clear();
        t_cached = this;
    }

    private ref EncObject Obj(int i) => ref _objs[i];

    private ref EncTarget Target(int i) => ref _targets[i];

    // Virtual addresses.

    /// <summary>The virtual address of a C# object of Go type ti.</summary>
    private ulong AddrOf(object inst, GoType ti)
    {
        if (_addrs.TryGetValue(inst, out ulong a))
        {
            return a;
        }
        if (_owners.TryGetValue(inst, out (object Parent, Step[] Path) owner))
        {
            a = AddrOfOwned(owner.Parent, owner.Path, ti);
        }
        else if (ti.Size == 0)
        {
            a = DummyAddr;
        }
        else
        {
            a = Allocate(ti.Size);
        }
        _addrs[inst] = a;
        return a;
    }

    private ulong Allocate(ulong size)
    {
        ulong a = _nextAddr;
        _nextAddr += ((size + 511) & ~511UL) + 512;
        return a;
    }

    /// <summary>The address of an inline object of type ti at path inside parent.</summary>
    private ulong AddrOfOwned(object parent, Step[] path, GoType ti)
    {
        if (parent is System.Array arr)
        {
            // An [InlineElements] backing array of ti: the path is the index.
            return AddrOfArray(arr, ti) + path[0].Order * ti.Size;
        }
        GoType t = StateRegistry.ByClrType(parent.GetType())!.GoType;
        return AddrOf(parent, t) + OffsetOf(t, path);
    }

    /// <summary>The byte offset of path inside a value of type t.</summary>
    internal static ulong OffsetOf(GoType t, Step[] path)
    {
        ulong off = 0;
        foreach (Step s in path)
        {
            if (s.IsIndex)
            {
                t = t.Elem!;
                off += s.Order * t.Size;
                continue;
            }
            GoField? f = null;
            foreach (GoField x in t.Fields)
            {
                if (x.Name == s.Name)
                {
                    f = x;
                    break;
                }
            }
            if (f is null)
            {
                State.Failf($"no field {s.Name} in {t}");
            }
            off += f!.Offset;
            t = f.Type;
        }
        return off;
    }

    private ulong AddrOfArray(object arr, GoType elem)
    {
        if (_addrs.TryGetValue(arr, out ulong a))
        {
            return a;
        }
        ulong n = (ulong)((System.Array)arr).Length;
        a = n == 0 || elem.Size == 0 ? DummyAddr : Allocate(n * elem.Size);
        _addrs[arr] = a;
        return a;
    }

    // Objects and targets (graph_encode_objects_unsafe.go).

    private int NewObject(object? baseObj, ObjectCodec codec, ulong addr, ulong end, GoType ti, ulong n, bool isArray)
    {
        if (_nObjs == _objs.Length)
        {
            Array.Resize(ref _objs, _objs.Length * 2);
        }
        _objs[_nObjs] = new EncObject
        {
            Base = baseObj,
            Codec = codec,
            Addr = addr,
            End = end,
            Ti = ti,
            N = n,
            IsArray = isArray,
            Parent = -1,
        };
        return _nObjs++;
    }

    private void Index(int obj)
    {
        ref EncObject o = ref Obj(obj);
        for (ulong b = o.Addr >> BlockShift; b <= (o.End - 1) >> BlockShift; b++)
        {
            if (!_blocks.TryGetValue(b, out int head))
            {
                head = -1;
            }
            _blockEntries.Add(new BlockEntry { Addr = o.Addr, End = o.End, Obj = obj, Next = head });
            _blocks[b] = _blockEntries.Count - 1;
        }
    }

    private List<int> Query(ulong addr, ulong end)
    {
        _stamp++;
        if (_stamp == 0)
        {
            for (int i = 0; i < _nObjs; i++)
            {
                _objs[i].Stamp = 0;
            }
            _stamp = 1;
        }
        _queryResult.Clear();
        for (ulong b = addr >> BlockShift; b <= (end - 1) >> BlockShift; b++)
        {
            if (!_blocks.TryGetValue(b, out int e))
            {
                continue;
            }
            for (; e >= 0; e = _blockEntries[e].Next)
            {
                BlockEntry be = _blockEntries[e];
                if (be.Addr >= end || addr >= be.End)
                {
                    continue;
                }
                ref EncObject o = ref Obj(be.Obj);
                if (o.Parent >= 0 || o.Dead || o.Stamp == _stamp)
                {
                    continue;
                }
                o.Stamp = _stamp;
                _queryResult.Add(be.Obj);
            }
        }
        return _queryResult;
    }

    private (int Obj, ulong Off) Root(int obj)
    {
        ulong off = 0;
        while (Obj(obj).Parent >= 0)
        {
            off += Obj(obj).ParentOff;
            obj = Obj(obj).Parent;
        }
        return (obj, off);
    }

    private int NewTarget(int obj, ulong off, GoType ti)
    {
        if (_nTargets == _targets.Length)
        {
            Array.Resize(ref _targets, _targets.Length * 2);
        }
        _targets[_nTargets] = new EncTarget { Obj = obj, Off = off, Ti = ti, Next = -1 };
        return _nTargets++;
    }

    private int Lookup(ulong addr, GoType ti)
    {
        if (!_byAddr.TryGetValue(addr, out int t))
        {
            return -1;
        }
        for (; t >= 0; t = Target(t).Next)
        {
            if (ReferenceEquals(Target(t).Ti, ti))
            {
                return t;
            }
        }
        return -1;
    }

    private void AddLookup(ulong addr, int tid)
    {
        if (_byAddr.TryGetValue(addr, out int head))
        {
            Target(tid).Next = Target(head).Next;
            Target(head).Next = tid;
            return;
        }
        _byAddr[addr] = tid;
    }

    private void Enqueue(int obj, ulong start, ulong end) => _queue.Add(new Work { Obj = obj, R = new ElemRange(start, end) });

    private void CoveredList(ref EncObject o, List<ElemRange> into)
    {
        into.Clear();
        if (o.HasCov)
        {
            into.Add(o.Cov);
        }
        else if (o.X?.Covered is { } c)
        {
            into.AddRange(c);
        }
    }

    private readonly Stack<ObjExtra> _freeExtras = new();

    private ObjExtra NewExtra() => _freeExtras.TryPop(out ObjExtra? x) ? x : new ObjExtra();

    private void SetCovered(ref EncObject o, List<ElemRange> rs)
    {
        if (rs.Count == 1 && (o.X is null || o.X.Covered is null))
        {
            o.Cov = rs[0];
            o.HasCov = true;
            return;
        }
        o.HasCov = false;
        o.X ??= NewExtra();
        o.X.Covered ??= [];
        o.X.Covered.Clear();
        o.X.Covered.AddRange(rs);
    }

    private static void ChunkList(ref EncObject o, List<Chunk> into)
    {
        if (o.HasCh)
        {
            into.Add(o.Ch);
        }
        else if (o.X?.Chunks is { } c)
        {
            into.AddRange(c);
        }
    }

    private void AddChunk(ref EncObject o, Chunk ch)
    {
        if (!o.HasCh && (o.X is null || o.X.Chunks is null))
        {
            o.Ch = ch;
            o.HasCh = true;
            return;
        }
        o.X ??= NewExtra();
        o.X.Chunks ??= [];
        if (o.HasCh)
        {
            o.X.Chunks.Add(o.Ch);
            o.HasCh = false;
        }
        o.X.Chunks.Add(ch);
    }

    private readonly List<ElemRange> _covTmp = [];

    /// <summary>Ensures that elements [start, end) of the live object obj are encoded (cover).</summary>
    private void Cover(int obj, ulong start, ulong end)
    {
        ref EncObject o = ref Obj(obj);
        if (!o.IsArray)
        {
            return;
        }
        end = Math.Min(end, o.N);
        if (start >= end)
        {
            return;
        }
        List<ElemRange> covered = _covTmp;
        CoveredList(ref o, covered);
        foreach (ElemRange r in covered)
        {
            if (r.Start <= start && end <= r.End)
            {
                return;
            }
        }
        ulong pos = start;
        List<ElemRange> merged = _coverBuf;
        merged.Clear();
        bool inserted = false;
        foreach (ElemRange r in covered)
        {
            if (r.End < start)
            {
                merged.Add(r);
                continue;
            }
            if (r.Start > end)
            {
                if (!inserted)
                {
                    merged.Add(new ElemRange(start, end));
                    inserted = true;
                }
                merged.Add(r);
                continue;
            }
            if (r.Start > pos)
            {
                Enqueue(obj, pos, r.Start);
            }
            pos = Math.Max(pos, r.End);
            start = Math.Min(start, r.Start);
            end = Math.Max(end, r.End);
        }
        if (pos < end)
        {
            Enqueue(obj, pos, end);
        }
        if (!inserted)
        {
            merged.Add(new ElemRange(start, end));
        }
        SetCovered(ref Obj(obj), merged);
    }

    /// <summary>contains: whether count values of target at off are a field or elements of root.</summary>
    private bool Contains(GoType root, GoType target, ulong off, ulong count)
    {
        var k = (root, target, off, count);
        if (_traversals.TryGetValue(k, out bool v))
        {
            return v;
        }
        v = ContainsType(root, target, off, count, static (a, b) => ReferenceEquals(a, b));
        _traversals[k] = v;
        return v;
    }

    internal static (GoType Elem, ulong Count) LeafArray(GoType ti, ulong count)
    {
        while (ti.Kind == GoKind.Array)
        {
            count *= ti.Length;
            ti = ti.Elem!;
        }
        return (ti, count);
    }

    internal static bool ContainsType(GoType root, GoType target, ulong off, ulong count, Func<GoType, GoType, bool> match)
    {
        if (count <= 1 && match(root, target) && off == 0)
        {
            return true;
        }
        if (off > root.Size || (target.Size > 0 && count > (root.Size - off) / target.Size))
        {
            return false;
        }
        switch (root.Kind)
        {
            case GoKind.Struct:
            {
                if (root.StructKind == StructKind.Binary || (root.StructKind == StructKind.Empty && root.Size > 0))
                {
                    return false;
                }
                GoField[] fields = root.Fields;
                int lo = 0, hi = fields.Length;
                while (lo < hi)
                {
                    int mid = (int)((uint)(lo + hi) >> 1);
                    if (fields[mid].Offset <= off)
                    {
                        lo = mid + 1;
                    }
                    else
                    {
                        hi = mid;
                    }
                }
                for (int i = hi - 1; i >= 0; i--)
                {
                    GoField f = fields[i];
                    ulong fend = f.Offset + f.Type.Size;
                    if (fend < off || (target.Size > 0 && fend == off))
                    {
                        break;
                    }
                    if (f.Name == "_")
                    {
                        continue;
                    }
                    if (f.StateTag is "nosave" or "ignore" or "zerovalue")
                    {
                        continue;
                    }
                    if (ContainsType(f.Type, target, off - f.Offset, count, match))
                    {
                        return true;
                    }
                }
                break;
            }
            case GoKind.Array:
            {
                if (root.Length == 0)
                {
                    return false;
                }
                (GoType rElem, ulong rLen) = LeafArray(root, 1);
                (GoType tElem, ulong tCount) = LeafArray(target, count);
                if (rElem.Size > 0 && match(rElem, tElem) && off % rElem.Size == 0 && off / rElem.Size + tCount <= rLen)
                {
                    return true;
                }
                ulong esz = root.Elem!.Size;
                if (esz == 0)
                {
                    return ContainsType(root.Elem, target, off, count, match);
                }
                return off / esz < root.Length && ContainsType(root.Elem, target, off % esz, count, match);
            }
        }
        return false;
    }

    private void CheckInterior(int obj, ulong off, GoType ti, ulong count)
    {
        ref EncObject o = ref Obj(obj);
        if (o.IsMap)
        {
            State.Failf($"pointer into map {o.Ti}");
        }
        if (!o.IsArray)
        {
            if (!Contains(o.Ti, ti, off, count))
            {
                State.Failf($"{ti} at offset {off} is not a field of {o.Ti}");
            }
            return;
        }
        ulong esz = o.Ti.Size;
        ulong k = off / esz, sub = off % esz;
        (GoType rElem, ulong rLen) = LeafArray(o.Ti, o.N);
        (GoType tElem, ulong tCount) = LeafArray(ti, count);
        ulong size = tElem.Size * tCount;
        if (size == 0)
        {
            size = 1;
        }
        if (ReferenceEquals(tElem, rElem) && off % rElem.Size == 0 && off / rElem.Size + tCount <= rLen)
        {
            // Elements.
        }
        else if (k >= o.N || !Contains(o.Ti, ti, sub, count))
        {
            State.Failf($"{ti} at offset {off} is not within an array of {o.Ti}");
        }
        Cover(obj, k, (off + size - 1) / esz + 1);
    }

    private void Absorb(int parent, int obj)
    {
        ref EncObject p = ref Obj(parent);
        ref EncObject o = ref Obj(obj);
        ulong off = o.Addr - p.Addr;
        o.Parent = parent;
        o.ParentOff = off;
        p.X ??= NewExtra();
        (p.X.Children ??= []).Add(obj);
        ulong count = o.IsArray ? o.N : 1;
        if (!p.IsArray)
        {
            if (!Contains(p.Ti, o.Ti, off, count))
            {
                State.Failf($"{o.Ti} at offset {off} is not a field of {p.Ti}");
            }
            return;
        }
        ulong esz = p.Ti.Size;
        if (o.IsArray && ReferenceEquals(o.Ti, p.Ti) && off % esz == 0)
        {
            // The absorbed array's queued and encoded elements are elements
            // of parent; its queued elements are still encoded as its own.
            var rs = new List<ElemRange>();
            CoveredList(ref o, rs);
            MarkCovered(parent, rs, off / esz);
            return;
        }
        CheckInterior(parent, off, o.Ti, count);
    }

    /// <summary>Marks elements of the live array obj as covered, without queueing them (markCovered).</summary>
    private void MarkCovered(int obj, List<ElemRange> rs, ulong shift)
    {
        var all = new List<ElemRange>();
        CoveredList(ref Obj(obj), all);
        foreach (ElemRange r in rs)
        {
            all.Add(new ElemRange(r.Start + shift, r.End + shift));
        }
        all.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        var merged = new List<ElemRange>();
        foreach (ElemRange r in all)
        {
            if (merged.Count > 0 && r.Start <= merged[^1].End)
            {
                merged[^1] = new ElemRange(merged[^1].Start, Math.Max(merged[^1].End, r.End));
                continue;
            }
            merged.Add(r);
        }
        SetCovered(ref Obj(obj), merged);
    }

    private bool ContainsRange(int obj, ulong addr, ulong end, GoType ti, ulong count)
    {
        ref EncObject o = ref Obj(obj);
        if (o.Addr > addr || end > o.End)
        {
            return false;
        }
        if (o.Addr < addr || end < o.End || o.IsMap)
        {
            return true;
        }
        if (o.IsArray)
        {
            (GoType rElem, ulong rLen) = LeafArray(o.Ti, o.N);
            (GoType tElem, ulong tCount) = LeafArray(ti, count);
            if (ReferenceEquals(tElem, rElem) && tCount <= rLen)
            {
                return true;
            }
            return o.N == 1 && Contains(o.Ti, ti, 0, count);
        }
        if (Contains(o.Ti, ti, 0, count))
        {
            return true;
        }
        return !Contains(ti, o.Ti, 0, 1) && !(count > 1 && ReferenceEquals(ti, o.Ti));
    }

    private int NewContainer(object baseObj, ObjectCodec codec, ulong addr, ulong end, GoType ti, ulong n, bool isArray, List<int> ov)
    {
        _absorbBuf.Clear();
        _absorbBuf.AddRange(ov);
        int obj = NewObject(baseObj, codec, addr, end, ti, n, isArray);
        foreach (int c in _absorbBuf)
        {
            Absorb(obj, c);
        }
        Index(obj);
        return obj;
    }

    /// <summary>ptrTarget: the target of a pointer to inst, a value of type ti.</summary>
    internal int PtrTarget(object inst, GoType ti, ObjectCodec codec)
    {
        // A C# object has one Go type, so it has at most one target.
        if (_ptrTids.TryGetValue(inst, out int tid))
        {
            return tid;
        }
        tid = PtrTargetSlow(inst, ti, codec);
        _ptrTids[inst] = tid;
        return tid;
    }

    private int PtrTargetSlow(object inst, GoType ti, ObjectCodec codec)
    {
        ulong addr = AddrOf(inst, ti);
        int tid = Lookup(addr, ti);
        if (tid >= 0)
        {
            return tid;
        }
        if (ti.Size == 0)
        {
            tid = NewTarget(-1, 0, ti);
            ref EncTarget t = ref Target(tid);
            t.Ptr = inst;
            t.Addr = addr;
            _zeroTargets.Add(tid);
        }
        else
        {
            ulong end = addr + ti.Size;
            List<int> ov = Query(addr, end);
            if (ov.Count == 1 && ContainsRange(ov[0], addr, end, ti, 1))
            {
                int obj = ov[0];
                ulong off = addr - Obj(obj).Addr;
                CheckInterior(obj, off, ti, 1);
                tid = NewTarget(obj, off, ti);
            }
            else
            {
                foreach (int c in ov)
                {
                    ref EncObject co = ref Obj(c);
                    if (co.Addr < addr || co.End > end)
                    {
                        State.Failf($"{ti} at {Hex(addr)} overlaps {co.Ti} at {Hex(co.Addr)}");
                    }
                }
                int obj = NewContainer(inst, codec, addr, end, ti, 1, false, ov);
                Enqueue(obj, 0, 1);
                tid = NewTarget(obj, 0, ti);
            }
        }
        AddLookup(addr, tid);
        return tid;
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>
    /// sliceTarget: the target of a slice of elem over a C# array, from
    /// element offset to the end of the array, of which the first length
    /// elements are in the slice.
    /// </summary>
    internal int SliceTarget(object arr, GoType elem, ulong offset, ulong length, ObjectCodec codec)
    {
        ulong esz = elem.Size;
        ulong capacity = (ulong)((System.Array)arr).Length - offset;
        ulong data = AddrOfArray(arr, elem) + offset * esz;
        ulong end = data + capacity * esz;
        int tid = Lookup(data, elem);
        if (tid >= 0 && Target(tid).Obj >= 0)
        {
            (int r, ulong off) = Root(Target(tid).Obj);
            off += Target(tid).Off;
            ref EncObject o = ref Obj(r);
            if (o.Addr + off + capacity * esz <= o.End)
            {
                CoverSliceInArray(r, off, elem, length, capacity);
                return tid;
            }
        }
        List<int> ov = Query(data, end);
        if (ov.Count == 1 && ContainsRange(ov[0], data, end, elem, capacity))
        {
            int obj = ov[0];
            ulong off = data - Obj(obj).Addr;
            CoverSliceInArray(obj, off, elem, length, capacity);
            if (tid < 0)
            {
                tid = NewTarget(obj, off, elem);
                AddLookup(data, tid);
            }
            return tid;
        }
        // mergeArray: slices of C# arrays end at the end of their array and
        // never partially overlap, so the new array object contains every
        // object in its range.
        foreach (int c in ov)
        {
            ref EncObject co = ref Obj(c);
            if (co.Addr < data || co.End > end)
            {
                State.Failf($"slice of {elem} at {Hex(data)} overlaps {co.Ti} at {Hex(co.Addr)}");
            }
        }
        int nobj = NewContainer(arr, codec, data, end, elem, capacity, true, Query(data, end));
        Cover(nobj, 0, length);
        if (tid < 0 || Target(tid).Obj < 0)
        {
            tid = NewTarget(nobj, 0, elem);
            AddLookup(data, tid);
        }
        return tid;
    }

    private void CoverSliceInArray(int obj, ulong off, GoType elem, ulong length, ulong capacity)
    {
        ref EncObject o = ref Obj(obj);
        if (o.IsArray)
        {
            ulong esz = o.Ti.Size;
            if (ReferenceEquals(o.Ti, elem) && off % esz == 0)
            {
                Cover(obj, off / esz, off / esz + length);
                return;
            }
        }
        CheckInterior(obj, off, elem, capacity);
    }

    internal int MapTarget(object m, GoType ti, ObjectCodec codec)
    {
        if (_maps.TryGetValue(m, out int tid))
        {
            return tid;
        }
        int obj = NewObject(m, codec, 0, 1, ti, 1, false);
        Obj(obj).IsMap = true;
        Enqueue(obj, 0, 1);
        tid = NewTarget(obj, 0, ti);
        _maps[m] = tid;
        return tid;
    }

    // Values (graph_encode_values_unsafe.go).

    /// <summary>Encodes a pointer to inst (encodePointer).</summary>
    internal void EncodePointer(object? inst, GoType elem, ObjectCodec codec)
    {
        if (inst is null)
        {
            Out.Byte(0);
            return;
        }
        int tid = PtrTarget(inst, elem, codec);
        Refs.Add(tid);
        Out.Uvarint((ulong)tid + 1);
    }

    /// <summary>Encodes a map reference (encodeMapRef).</summary>
    internal void EncodeMapRef(object? m, GoType ti, ObjectCodec codec)
    {
        if (m is null)
        {
            Out.Byte(0);
            return;
        }
        int tid = MapTarget(m, ti, codec);
        Refs.Add(tid);
        Out.Uvarint((ulong)tid + 1);
    }

    /// <summary>Encodes a slice over a whole C# array (encodeSlice).</summary>
    internal void EncodeSlice<T>(T[]? arr, GoType elem, ArrayObjectCodec<T> codec) => EncodeSlice(arr, 0, arr is null ? 0 : (ulong)arr.Length, elem, codec);

    /// <summary>
    /// Encodes a slice of len elements of a C# array from element offset;
    /// the capacity runs to the end of the array.
    /// </summary>
    internal void EncodeSlice<T>(T[]? arr, ulong offset, ulong len, GoType elem, ArrayObjectCodec<T> codec)
    {
        if (arr is null)
        {
            Out.Byte(0);
            return;
        }
        ulong cap = (ulong)arr.Length - offset;
        Out.Uvarint(len + 1);
        Out.Uvarint(cap - len);
        if (elem.Size == 0)
        {
            if (!elem.Pod && len > 0)
            {
                codec.EncodeElems(this, arr, offset, len);
            }
            return;
        }
        if (cap == 0)
        {
            return;
        }
        int tid = SliceTarget(arr, elem, offset, len, codec);
        Refs.Add(tid);
        Out.Uvarint((ulong)tid);
    }

    /// <summary>Encodes an interface value (encodeInterface).</summary>
    internal void EncodeInterface(object? value)
    {
        if (value is null)
        {
            Out.Byte(0);
            return;
        }
        if (value is GoValue gv)
        {
            StateType vt = StateRegistry.ByClrType(gv.Value.GetType())!;
            Out.Uvarint((ulong)_types.ExactIndex(vt.GoType) + 1);
            vt.GraphEncodeByValue(this, gv.Value);
            return;
        }
        if (value is GoNilPointer n)
        {
            // A typed nil pointer: the pointer type, then a nil pointer.
            Out.Uvarint((ulong)_types.ExactIndex(n.Type.BoxedGoType) + 1);
            Out.Byte(0);
            return;
        }
        StateType? st = StateRegistry.ByClrType(value.GetType());
        if (st is null)
        {
            State.Failf($"type {GoText.Quote(value.GetType().FullName ?? value.GetType().Name)} is not known");
        }
        Out.Uvarint((ulong)_types.ExactIndex(st!.BoxedGoType) + 1);
        st.GraphEncodeBoxed(this, value);
    }

    /// <summary>Reuses the encoding of an absorbed inline object, if any (trySplice).</summary>
    internal bool TrySplice(object inst, GoType ti)
    {
        if (_splices.Count == 0 || !_splices.Remove(inst, out Splice s) || !ReferenceEquals(s.Ti, ti))
        {
            return false;
        }
        (int start, int end) = SegmentRefs(s.Seg);
        for (int i = start; i < end; i++)
        {
            Refs.Add(Refs[i]);
        }
        Out.CopyWithin(s.Seg.Off, s.Seg.Len);
        return true;
    }

    private void GatherSplices(int obj, ulong lo, ulong hi)
    {
        if (Obj(obj).X?.Children is not { } children)
        {
            return;
        }
        foreach (int c in children)
        {
            ref EncObject co = ref Obj(c);
            if (co.End <= lo || co.Addr >= hi)
            {
                continue;
            }
            if (co.State == ObjDone)
            {
                if (co.Ti.InlineStruct && co.Addr >= lo && co.End <= hi && co.Base is not null)
                {
                    _splices[co.Base] = new Splice { Inst = co.Base, Ti = co.Ti, Seg = co.Seg };
                }
                continue;
            }
            GatherSplices(c, lo, hi);
        }
    }

    // The stream (graph_encode_stream_unsafe.go).

    private void Process()
    {
        while (_queueHead < _queue.Count)
        {
            Work w = _queue[_queueHead++];
            ref EncObject o = ref Obj(w.Obj);
            if (o.Parent >= 0 && !o.IsArray)
            {
                // The object that absorbed this object encodes it.
                continue;
            }
            int start = Out.N;
            int refStart = Refs.Count;
            if (o.IsArray)
            {
                object arr = o.Base!;
                ObjectCodec codec = o.Codec;
                ulong esz = o.Ti.Size;
                GatherSplices(w.Obj, o.Addr + w.R.Start * esz, o.Addr + w.R.End * esz);
                // An array object may start inside its C# array (a slice
                // from an offset).
                ulong first = (o.Addr - AddrOfArray(arr, o.Ti)) / esz;
                codec.EncodeElems(this, arr, first + w.R.Start, w.R.End - w.R.Start);
                _splices.Clear();
                AddChunk(ref Obj(w.Obj), new Chunk { R = w.R, Seg = NewSegment(start, refStart) });
                continue;
            }
            o.State = ObjEncoding;
            if (o.IsMap)
            {
                ulong n = (ulong)o.Codec.EncodeMap(this, o.Base!);
                Obj(w.Obj).N = n;
            }
            else
            {
                GatherSplices(w.Obj, o.Addr, o.End);
                o.Codec.EncodeValue(this, o.Base!);
                _splices.Clear();
            }
            ref EncObject done = ref Obj(w.Obj);
            done.Seg = NewSegment(start, refStart);
            done.State = ObjDone;
        }
    }

    private void ArrayChunks(int obj, List<Chunk> into) => ArrayChunks(obj, 0, into);

    /// <summary>The chunks of array obj and of the arrays it absorbed, shifted by shift elements (arrayChunks).</summary>
    private void ArrayChunks(int obj, ulong shift, List<Chunk> into)
    {
        int start = into.Count;
        ChunkList(ref Obj(obj), into);
        for (int i = start; i < into.Count; i++)
        {
            Chunk ch = into[i];
            ch.R = new ElemRange(ch.R.Start + shift, ch.R.End + shift);
            into[i] = ch;
        }
        if (Obj(obj).X?.Children is not { } children)
        {
            return;
        }
        foreach (int c in children)
        {
            ref EncObject co = ref Obj(c);
            ref EncObject o = ref Obj(obj);
            if (co.IsArray && ReferenceEquals(co.Ti, o.Ti) && co.ParentOff % o.Ti.Size == 0)
            {
                ArrayChunks(c, shift + (co.ParentOff / o.Ti.Size), into);
            }
        }
    }

    private Segment NewSegment(int start, int refStart)
    {
        var seg = new Segment(start, Out.N - start);
        if (seg.Len > 0)
        {
            _segRefs.Add((start, refStart));
        }
        return seg;
    }

    /// <summary>The range of Refs referenced in seg (segmentRefs).</summary>
    private (int Start, int End) SegmentRefs(Segment seg)
    {
        if (seg.Len == 0)
        {
            return (0, 0);
        }
        int lo = 0, hi = _segRefs.Count;
        while (lo < hi)
        {
            int mid = (lo + hi) >> 1;
            if (_segRefs[mid].Off < seg.Off)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid;
            }
        }
        if (lo >= _segRefs.Count || _segRefs[lo].Off != seg.Off)
        {
            State.Failf($"internal error: no segment at {seg.Off}");
        }
        int end = lo + 1 < _segRefs.Count ? _segRefs[lo + 1].Ref : Refs.Count;
        return (_segRefs[lo].Ref, end);
    }

    private void MarkRefs((int Start, int End) refs)
    {
        if (++_refStamp == 0 || _refMarks.Length < _nTargets)
        {
            _refMarks = new uint[_nTargets];
            _refStamp = 1;
        }
        for (int i = refs.Start; i < refs.End; i++)
        {
            _refMarks[Refs[i]] = _refStamp;
        }
    }

    private void MarkSegmentRefs(Segment seg, bool[] live, List<int> liveQueue)
    {
        (int start, int end) = SegmentRefs(seg);
        for (int i = start; i < end; i++)
        {
            int tid = Refs[i];
            ref EncTarget t = ref Target(tid);
            if (t.Obj < 0)
            {
                continue;
            }
            (int r, _) = Root(t.Obj);
            if (!live[r])
            {
                live[r] = true;
                liveQueue.Add(r);
            }
        }
    }

    /// <summary>Marks root objects unreachable through superseded encodings as dead (pruneUnreachable).</summary>
    private void PruneUnreachable()
    {
        bool hasSuperseded = false;
        int markedRoot = -1;
        for (int i = 0; i < _nObjs && !hasSuperseded; i++)
        {
            ref EncObject o = ref Obj(i);
            if (o.Parent < 0 || o.IsArray)
            {
                continue;
            }
            if (o.State != ObjDone)
            {
                continue;
            }
            (int refStart, int refEnd) = SegmentRefs(o.Seg);
            if (refStart == refEnd)
            {
                continue;
            }
            (int r, _) = Root(i);
            ref EncObject ro = ref Obj(r);
            if (ro.IsArray || ro.IsMap)
            {
                hasSuperseded = true;
                continue;
            }
            if (r != markedRoot)
            {
                MarkRefs(SegmentRefs(ro.Seg));
                markedRoot = r;
            }
            for (int k = refStart; k < refEnd; k++)
            {
                if (_refMarks[Refs[k]] != _refStamp)
                {
                    hasSuperseded = true;
                    break;
                }
            }
        }
        if (!hasSuperseded)
        {
            return;
        }
        bool[] live = new bool[_nObjs];
        live[0] = true;
        var liveQueue = new List<int> { 0 };
        var chunks = new List<Chunk>();
        for (int head = 0; head < liveQueue.Count; head++)
        {
            int obj = liveQueue[head];
            ref EncObject o = ref Obj(obj);
            if (!o.IsArray)
            {
                MarkSegmentRefs(o.Seg, live, liveQueue);
                continue;
            }
            chunks.Clear();
            ArrayChunks(obj, chunks);
            foreach (Chunk ch in chunks)
            {
                MarkSegmentRefs(ch.Seg, live, liveQueue);
            }
        }
        for (int i = 0; i < _nObjs; i++)
        {
            ref EncObject o = ref Obj(i);
            if (o.Parent < 0 && !live[i])
            {
                o.Dead = true;
            }
        }
    }

    /// <summary>Resolves a zero-sized target to an enclosing object, or (-1, 0) (resolveZeroTarget).</summary>
    private (int Obj, ulong Off) ResolveZeroTarget(ulong addr, GoType ti)
    {
        ref EncObject r0 = ref Obj(0);
        if (r0.Ti.Size == 0 && addr == r0.Addr && Contains(r0.Ti, ti, 0, 1))
        {
            return (0, 0);
        }
        if (addr == DummyAddr)
        {
            return (-1, 0);
        }
        List<int> ov = Query(addr, addr + 1);
        if (ov.Count == 1)
        {
            int oi = ov[0];
            ref EncObject o = ref Obj(oi);
            ulong off = addr - o.Addr;
            if (o.IsMap)
            {
                return (-1, 0);
            }
            if (o.IsArray)
            {
                ulong esz = o.Ti.Size;
                (GoType rElem, _) = LeafArray(o.Ti, o.N);
                (GoType tElem, _) = LeafArray(ti, 1);
                if (off < o.End - o.Addr && ((off % rElem.Size == 0 && ReferenceEquals(tElem, rElem)) || Contains(o.Ti, ti, off % esz, 1)))
                {
                    CheckInterior(oi, off, ti, 1);
                    return (oi, off);
                }
            }
            else if (off < o.Ti.Size && Contains(o.Ti, ti, off, 1))
            {
                return (oi, off);
            }
        }
        return (-1, 0);
    }

    private const uint StreamMagic = 0x32534776;

    /// <summary>Saves the graph rooted at root, a class instance with codec, into w (save).</summary>
    internal void Save(object root, ObjectCodec codec, GoType ti, EncBuf w)
    {
        // Find the inline objects and their owners.
        _walker.Run(root, codec);
        ulong size = Math.Max(ti.Size, 1);
        ulong rootAddr = AddrOf(root, ti);
        int obj = NewObject(root, codec, rootAddr, rootAddr + size, ti, 1, false);
        if (ti.Size != 0)
        {
            Index(obj);
        }
        Enqueue(obj, 0, 1);
        Process();
        if (Obj(0).Parent >= 0)
        {
            State.Failf($"root object {ti} is within another object");
        }

        // Resolve zero-sized targets, and encode standalone zero-sized objects
        // that are not plain old data.
        List<int> standaloneZero = _standaloneZero;
        for (int resolved = 0; ;)
        {
            for (; resolved < _zeroTargets.Count; resolved++)
            {
                int tid = _zeroTargets[resolved];
                (int zo, ulong zoff) = ResolveZeroTarget(Target(tid).Addr, Target(tid).Ti);
                if (zo >= 0)
                {
                    Target(tid).Obj = zo;
                    Target(tid).Off = zoff;
                }
            }
            if (_queueHead < _queue.Count)
            {
                Process();
                continue;
            }
            bool queued = false;
            foreach (int tid in _zeroTargets)
            {
                ref EncTarget t = ref Target(tid);
                if (t.Obj < 0 && !t.Ti.Pod)
                {
                    StateType st = t.Ti.State!;
                    int zobj = NewObject(t.Ptr, st.RootCodec!, t.Addr, t.Addr + 1, t.Ti, 1, false);
                    ref EncTarget t2 = ref Target(tid);
                    t2.Obj = zobj;
                    t2.Off = 0;
                    standaloneZero.Add(zobj);
                    Enqueue(zobj, 0, 1);
                    queued = true;
                }
            }
            if (!queued)
            {
                break;
            }
            Process();
            foreach (int zobj in standaloneZero)
            {
                ref EncObject o = ref Obj(zobj);
                if (o.Parent >= 0)
                {
                    continue;
                }
                (int parent, ulong off) = ResolveZeroTarget(o.Addr, o.Ti);
                if (parent >= 0 && parent != zobj)
                {
                    ref EncObject o2 = ref Obj(zobj);
                    o2.Parent = parent;
                    o2.ParentOff = off;
                }
            }
            if (_queueHead < _queue.Count)
            {
                Process();
            }
        }

        PruneUnreachable();

        // Number the live objects.
        int n = 0;
        for (int i = 0; i < _nObjs; i++)
        {
            ref EncObject o = ref Obj(i);
            if (o.Parent < 0 && !o.Dead)
            {
                o.Final = n++;
            }
        }

        // Object table.
        EncBuf tables = _tables;
        tables.Uvarint((ulong)n);
        for (int i = 0; i < _nObjs; i++)
        {
            ref EncObject o = ref Obj(i);
            if (o.Parent >= 0 || o.Dead)
            {
                continue;
            }
            if (o.IsMap)
            {
                tables.Byte(ObjKind.Map);
                tables.Uvarint(o.N);
            }
            else if (o.IsArray)
            {
                (int idx, byte flag) = _types.ObjectIndex(o.Ti);
                tables.Byte((byte)(ObjKind.Array | flag));
                tables.Uvarint((ulong)idx);
                tables.Uvarint(o.N);
            }
            else
            {
                int idx;
                byte flag = 0;
                if (i == 0)
                {
                    idx = _types.RootIndex(o.Ti);
                }
                else
                {
                    (idx, flag) = _types.ObjectIndex(o.Ti);
                }
                tables.Byte((byte)(ObjKind.Value | flag));
                tables.Uvarint((ulong)idx);
            }
        }

        // Target table.
        tables.Uvarint((ulong)_nTargets);
        for (int i = 0; i < _nTargets; i++)
        {
            ref EncTarget t = ref Target(i);
            if (t.Obj < 0)
            {
                tables.Byte(0);
                continue;
            }
            (int r, ulong off) = Root(t.Obj);
            if (Obj(r).Dead)
            {
                tables.Byte(0);
                continue;
            }
            off += t.Off;
            ulong final = (ulong)Obj(r).Final + 1;
            if (off == 0)
            {
                tables.Uvarint(final << 1);
            }
            else
            {
                tables.Uvarint(final << 1 | 1);
                tables.Uvarint(off);
            }
        }

        w.Uint32(StreamMagic);
        w.Uint64(StateRegistry.FingerprintOf(root.GetType().Assembly));
        w.Uvarint((ulong)_types.Count);
        w.Bytes(_types.Buf.Written);
        w.Bytes(tables.Written);
        List<Chunk> chunks = _chunks;
        for (int i = 0; i < _nObjs; i++)
        {
            ref EncObject o = ref Obj(i);
            if (o.Parent >= 0 || o.Dead)
            {
                continue;
            }
            bool inexact = !o.IsMap && i != 0 && _types.IsInexact(o.Ti);
            if (o.IsMap || (inexact && !o.IsArray))
            {
                w.Uvarint((ulong)o.Seg.Len);
            }
            if (!o.IsArray)
            {
                w.Bytes(Out.Span(o.Seg.Off, o.Seg.Len));
                continue;
            }
            chunks.Clear();
            ArrayChunks(i, chunks);
            if (inexact)
            {
                EncBuf sub = _sub;
                sub.Reset();
                WriteChunks(sub, ref o, chunks);
                w.Uvarint((ulong)sub.N);
                w.Bytes(sub.Written);
                continue;
            }
            WriteChunks(w, ref o, chunks);
        }
    }

    private void WriteChunks(EncBuf w, ref EncObject o, List<Chunk> chunks)
    {
        if (chunks.Count > 1)
        {
            chunks.Sort(static (a, b) => a.R.Start.CompareTo(b.R.Start));
        }
        w.Uvarint((ulong)chunks.Count);
        ulong last = 0;
        for (int j = 0; j < chunks.Count; j++)
        {
            Chunk ch = chunks[j];
            if (j > 0 && ch.R.Start < chunks[j - 1].R.End)
            {
                State.Failf($"internal error: overlapping chunks of {o.Ti}");
            }
            w.Uvarint(ch.R.Start - last);
            w.Uvarint(ch.R.End - ch.R.Start);
            last = ch.R.End;
            w.Bytes(Out.Span(ch.Seg.Off, ch.Seg.Len));
        }
    }

    /// <summary>The type table of the stream, for interface values.</summary>
    internal TypeTable Types => _types;
}

/// <summary>Object kinds in the object table.</summary>
internal static class ObjKind
{
    public const byte Value = 0;
    public const byte Array = 1;
    public const byte Map = 2;

    /// <summary>The object's type is described only by its layout.</summary>
    public const byte Inexact = 0x80;
}

/// <summary>Assigns stream indices to types (typeTable).</summary>
internal sealed class TypeTable
{
    // Type descriptor tags.
    public const byte TypeNamed = 0;
    public const byte TypeBuiltin = 1;
    public const byte TypePointer = 2;
    public const byte TypeSlice = 3;
    public const byte TypeArray = 4;
    public const byte TypeMap = 5;
    public const byte TypeAny = 6;
    public const byte TypeEmptyStruct = 7;

    // Indices plus one, or -1 while adding a composite type.
    private readonly Dictionary<GoType, int> _exact = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoType, int> _shape = new(ReferenceEqualityComparer.Instance);
    private readonly List<GoType> _types = [];
    public readonly EncBuf Buf = new();

    public int Count => _types.Count;

    public void Reset()
    {
        _exact.Clear();
        _shape.Clear();
        _types.Clear();
        Buf.Reset();
    }

    private static bool LookupIndex(Dictionary<GoType, int> m, GoType ti, out int idx)
    {
        if (m.TryGetValue(ti, out int v) && v != 0)
        {
            if (v < 0)
            {
                State.Failf($"type {GoText.Quote(ti.TypeString)} is not registered");
            }
            idx = v - 1;
            return true;
        }
        idx = 0;
        return false;
    }

    public int ExactIndex(GoType ti) => LookupIndex(_exact, ti, out int idx) ? idx : Add(ti, true);

    public int ShapeIndex(GoType ti) => LookupIndex(_shape, ti, out int idx) ? idx : Add(ti, false);

    private int Index(GoType ti, bool exact) => exact ? ExactIndex(ti) : ShapeIndex(ti);

    private int Add(GoType ti, bool exact)
    {
        bool registered = ti.Registered;
        int key = 0, elem = 0;
        if (!registered)
        {
            switch (ti.Kind)
            {
                case GoKind.Pointer or GoKind.Slice or GoKind.Array:
                    (exact ? _exact : _shape)[ti] = -1;
                    elem = Index(ti.Elem!, exact);
                    break;
                case GoKind.Map:
                    (exact ? _exact : _shape)[ti] = -1;
                    key = Index(ti.Key!, exact);
                    elem = Index(ti.Elem!, exact);
                    break;
            }
        }
        EncBuf b = Buf;
        if (registered)
        {
            b.Byte(TypeNamed);
            b.String(System.Text.Encoding.UTF8.GetBytes(ti.StateName));
        }
        else if (GoType.Builtin(ti.Kind) is not null)
        {
            if (exact && !ti.IsBuiltin)
            {
                State.Failf($"type {GoText.Quote(ti.TypeString)} is not known");
            }
            b.Byte(TypeBuiltin);
            b.Byte((byte)ti.Kind);
        }
        else if (exact && ti.Name.Length > 0)
        {
            State.Failf($"type {GoText.Quote(ti.TypeString)} is not registered");
        }
        else if (ti.Kind == GoKind.Pointer)
        {
            b.Byte(TypePointer);
            b.Uvarint((ulong)elem);
        }
        else if (ti.Kind == GoKind.Slice)
        {
            b.Byte(TypeSlice);
            b.Uvarint((ulong)elem);
        }
        else if (ti.Kind == GoKind.Array)
        {
            b.Byte(TypeArray);
            b.Uvarint(ti.Length);
            b.Uvarint((ulong)elem);
        }
        else if (ti.Kind == GoKind.Map)
        {
            b.Byte(TypeMap);
            b.Uvarint((ulong)key);
            b.Uvarint((ulong)elem);
        }
        else if (ti.Kind == GoKind.Interface && (!exact || ReferenceEquals(ti, GoType.Any)))
        {
            b.Byte(TypeAny);
        }
        else if (ti.Kind == GoKind.Struct && ti.StructKind == StructKind.Empty && ti.Size == 0 && (!exact || ReferenceEquals(ti, GoType.EmptyStruct)))
        {
            b.Byte(TypeEmptyStruct);
        }
        else
        {
            State.Failf($"type {GoText.Quote(ti.TypeString)} is not known");
        }
        int idx = _types.Count;
        _types.Add(ti);
        if (exact || registered)
        {
            _exact[ti] = idx + 1;
        }
        _shape[ti] = idx + 1;
        return idx;
    }

    private static bool CanExact(GoType ti, int depth)
    {
        if (depth > 32)
        {
            return false;
        }
        if (ti.StateName.Length > 0)
        {
            return ti.Registered;
        }
        if (GoType.Builtin(ti.Kind) is not null)
        {
            return ti.IsBuiltin;
        }
        if (ti.Name.Length > 0)
        {
            return false;
        }
        return ti.Kind switch
        {
            GoKind.Pointer or GoKind.Slice or GoKind.Array => CanExact(ti.Elem!, depth + 1),
            GoKind.Map => CanExact(ti.Key!, depth + 1) && CanExact(ti.Elem!, depth + 1),
            GoKind.Interface => ReferenceEquals(ti, GoType.Any),
            GoKind.Struct => ReferenceEquals(ti, GoType.EmptyStruct),
            _ => false,
        };
    }

    public bool IsInexact(GoType ti) => ti.NeedsExact && !CanExact(ti, 0);

    public (int Idx, byte Flag) ObjectIndex(GoType ti)
    {
        if (IsInexact(ti))
        {
            return (ShapeIndex(ti), ObjKind.Inexact);
        }
        if (ti.NeedsExact)
        {
            return (ExactIndex(ti), 0);
        }
        return (ShapeIndex(ti), 0);
    }

    public int RootIndex(GoType ti)
    {
        if (!ti.Registered && ti.StructKind == StructKind.SaverLoader)
        {
            Buf.Byte(TypeNamed);
            Buf.String(System.Text.Encoding.UTF8.GetBytes(ti.StateName));
            int idx = _types.Count;
            _types.Add(ti);
            return idx;
        }
        return ObjectIndex(ti).Idx;
    }
}
