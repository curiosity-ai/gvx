// Port of pkg/state/wire/wire.go (Reader, Writer, Save) and load.go (Load).
//
// Go panics on every error; callers recover. The port throws:
// EndOfStreamException("EOF") where Go panics with io.EOF, WireException
// with Go's text for format errors, and the stream's own exceptions for
// I/O errors.

using System.Runtime.CompilerServices;

namespace Gvx.State.Wire;

/// <summary>A panic of the wire package, with Go's panic text.</summary>
public sealed class WireException(string message) : Exception(message)
{
    /// <summary>Go's runtime panic for a make() size that cannot exist.</summary>
    internal const string MakeSliceLen = "runtime error: makeslice: len out of range";

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static WireException MismatchedMap(int keys, int values) =>
        new($"mismatched keys ({keys}) and values ({values})");

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static WireException UnknownHeader(ulong tag) => new($"unknown header: {tag}");
}

/// <summary>
/// Writes wire objects to a stream (wire.Writer). A top-level
/// <see cref="Wire.Save(Writer, IObject?)"/> or <see cref="WriteUint"/> call
/// reaches the stream before it returns, so raw writes to the same stream may
/// interleave with wire writes, as in Go. Within one Save the writer gathers
/// small pieces into one stream write; Go writes each piece separately.
/// </summary>
public sealed class Writer(Stream stream)
{
    private const int BufSize = 512;

    // Small pieces are gathered here while _depth > 0.
    private readonly byte[] _buf = new byte[BufSize];
    private int _n;
    private int _depth;

    /// <summary>The destination stream.</summary>
    public Stream Stream { get; } = stream;

    /// <summary>Writes a varint (Uint.save).</summary>
    public void WriteUint(ulong u)
    {
        if (_n > BufSize - 10)
        {
            Drain();
        }
        byte[] buf = _buf;
        int i = _n;
        while (u >= 0x80)
        {
            buf[i++] = (byte)(u | 0x80);
            u >>= 7;
        }
        buf[i++] = (byte)u;
        _n = i;
        if (_depth == 0)
        {
            Drain();
        }
    }

    /// <summary>Writes a zigzag varint (Int.save).</summary>
    public void WriteInt(long i)
    {
        ulong u = (ulong)i << 1;
        if (i < 0)
        {
            u = ~u;
        }
        WriteUint(u);
    }

    internal void WriteBytes(ReadOnlySpan<byte> p)
    {
        if (p.Length > BufSize - _n)
        {
            Drain();
            if (p.Length > BufSize / 2)
            {
                Stream.Write(p);
                return;
            }
        }
        p.CopyTo(_buf.AsSpan(_n));
        _n += p.Length;
        if (_depth == 0)
        {
            Drain();
        }
    }

    /// <summary>Starts a Save; pieces are gathered until the matching <see cref="Exit"/>.</summary>
    internal void Enter() => _depth++;

    /// <summary>Ends a Save; the outermost one writes the gathered pieces.</summary>
    internal void Exit()
    {
        if (--_depth == 0)
        {
            Drain();
        }
    }

    private void Drain()
    {
        if (_n > 0)
        {
            int n = _n;
            _n = 0;
            Stream.Write(_buf.AsSpan(0, n));
        }
    }
}

/// <summary>
/// Reads wire objects from a stream (wire.Reader). It reads one byte at a
/// time and never reads past the object, so raw reads from the same stream
/// may interleave with wire reads.
/// </summary>
public sealed class Reader(Stream stream)
{
    /// <summary>The source stream.</summary>
    public Stream Stream { get; } = stream;

    /// <summary>Reads one byte (readByte); throws "EOF" at end of stream.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal byte ReadByte()
    {
        int b = Stream.ReadByte();
        if (b < 0)
        {
            ThrowEOF();
        }
        return (byte)b;
    }

    /// <summary>Reads a varint (loadUint).</summary>
    public ulong ReadUint()
    {
        ulong u = 0;
        int s = 0;
        for (int i = 0; i <= 9; i++)
        {
            byte b = ReadByte();
            if (b < 0x80)
            {
                if (i == 9 && b > 1)
                {
                    throw new WireException("overflow");
                }
                return u | (ulong)b << s;
            }
            u |= (ulong)(b & 0x7f) << s;
            s += 7;
        }
        throw new WireException("unreachable");
    }

    /// <summary>Reads a zigzag varint (loadInt).</summary>
    public long ReadInt()
    {
        ulong u = ReadUint();
        long x = (long)(u >> 1);
        if ((u & 1) != 0)
        {
            x = ~x;
        }
        return x;
    }

    /// <summary>Fills p (readFull); throws "EOF" if the stream ends first.</summary>
    internal void ReadFull(Span<byte> p)
    {
        while (!p.IsEmpty)
        {
            int n = Stream.Read(p);
            if (n == 0)
            {
                ThrowEOF();
            }
            p = p[n..];
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    internal static void ThrowEOF() => throw new EndOfStreamException("EOF");
}

/// <summary>Package functions of pkg/state/wire.</summary>
public static class Wire
{
    /// <summary>Go's maxAlloc on 64-bit hosts: make() panics for larger sizes.</summary>
    private const ulong MaxAlloc = 1UL << 48;

    /// <summary>Saves obj with its tag (wire.Save).</summary>
    public static void Save(Writer w, IObject? obj)
    {
        if (obj is null)
        {
            ThrowUnknownType();
        }
        RuntimeHelpers.EnsureSufficientExecutionStack();
        w.Enter();
        try
        {
            w.WriteUint(obj.Tag);
            obj.SavePayload(w);
        }
        finally
        {
            // Like Go, a failed Save leaves the bytes written before the failure.
            w.Exit();
        }
    }

    /// <summary>Saves a value-type object without boxing it.</summary>
    public static void Save<T>(Writer w, T obj) where T : struct, IObject
    {
        w.Enter();
        try
        {
            w.WriteUint(obj.Tag);
            obj.SavePayload(w);
        }
        finally
        {
            w.Exit();
        }
    }

    /// <summary>Saves a single unsigned integer without a tag (wire.SaveUint).</summary>
    public static void SaveUint(Writer w, ulong v) => w.WriteUint(v);

    /// <summary>Loads a single unsigned integer without a tag (wire.LoadUint).</summary>
    public static ulong LoadUint(Reader r) => r.ReadUint();

    /// <summary>Loads a new object (wire.Load). The object does not alias the stream's buffers.</summary>
    public static IObject Load(Reader r) => LoadPayload(r, r.ReadUint());

    [MethodImpl(MethodImplOptions.NoInlining)]
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void ThrowUnknownType() => throw new WireException("unknown type: <nil>");

    internal static void SaveTypeSpec(Writer w, ITypeSpec? t)
    {
        RuntimeHelpers.EnsureSufficientExecutionStack();
        switch (t)
        {
            case TypeID x:
                w.WriteUint(Tags.TypeSpecTypeID);
                w.WriteUint(x.Value);
                break;
            case TypeSpecPointer x:
                w.WriteUint(Tags.TypeSpecPointer);
                SaveTypeSpec(w, x.Type);
                break;
            case TypeSpecArray x:
                w.WriteUint(Tags.TypeSpecArray);
                w.WriteUint(x.Count);
                SaveTypeSpec(w, x.Type);
                break;
            case TypeSpecSlice x:
                w.WriteUint(Tags.TypeSpecSlice);
                SaveTypeSpec(w, x.Type);
                break;
            case TypeSpecMap x:
                w.WriteUint(Tags.TypeSpecMap);
                SaveTypeSpec(w, x.Key);
                SaveTypeSpec(w, x.Value);
                break;
            case TypeSpecNil:
                w.WriteUint(Tags.TypeSpecNil);
                break;
            default:
                throw new WireException("unknown type <nil>");
        }
    }

    /// <summary>
    /// Applies Go's make() size check: a slice of len elements of elemSize
    /// bytes panics when its size exceeds maxAlloc or len is negative as int.
    /// </summary>
    private static void CheckMake(ulong len, ulong elemSize)
    {
        if (len > MaxAlloc / elemSize)
        {
            throw new WireException(WireException.MakeSliceLen);
        }
    }

    /// <summary>
    /// Holds decoded elements. Small counts allocate exactly; large counts
    /// grow as elements arrive, so a corrupt count fails at end of stream
    /// rather than allocating up front.
    /// </summary>
    private const int MaxEagerCount = 4096;

    private static T[] NewElements<T>(ulong count) => new T[count <= MaxEagerCount ? (int)count : MaxEagerCount];

    private static void Put<T>(ref T[] items, ulong i, T value)
    {
        if (i >= (ulong)items.Length)
        {
            if (i >= (ulong)System.Array.MaxLength)
            {
                throw new NotSupportedException($"wire: more than {System.Array.MaxLength} elements");
            }
            System.Array.Resize(ref items, (int)Math.Min((ulong)System.Array.MaxLength, (ulong)items.Length * 2));
        }
        items[i] = value;
    }

    /// <summary>Trims a grown element array to its final count.</summary>
    private static T[] Finish<T>(T[] items, ulong count)
    {
        if ((ulong)items.Length != count)
        {
            System.Array.Resize(ref items, (int)count);
        }
        return items;
    }

    private static ByteString LoadBytes(Reader r, ulong l)
    {
        CheckMake(l, 1);
        if (l == 0)
        {
            return ByteString.Empty;
        }
        if (l <= 1 << 16)
        {
            byte[] p = new byte[l];
            r.ReadFull(p);
            return ByteString.FromOwned(p);
        }
        if (l > (ulong)System.Array.MaxLength)
        {
            throw new NotSupportedException($"wire: string longer than {System.Array.MaxLength} bytes");
        }
        // Grow in steps so a corrupt length fails at end of stream.
        byte[] buf = new byte[1 << 16];
        ulong done = 0;
        while (done < l)
        {
            if (done == (ulong)buf.Length)
            {
                System.Array.Resize(ref buf, (int)Math.Min(l, done * 2));
            }
            int n = (int)Math.Min(l - done, (ulong)buf.Length - done);
            r.ReadFull(buf.AsSpan((int)done, n));
            done += (ulong)n;
        }
        return ByteString.FromOwned(buf);
    }

    private static IObject LoadPayload(Reader r, ulong tag)
    {
        RuntimeHelpers.EnsureSufficientExecutionStack();
        switch (tag)
        {
            case Tags.Bool:
                return Boxes.Bool(r.ReadUint() == 1);
            case Tags.Int:
                return Boxes.Int(r.ReadInt());
            case Tags.Uint:
                return Boxes.Uint(r.ReadUint());
            case Tags.Float32:
                return new Float32(BitConverter.UInt32BitsToSingle((uint)r.ReadUint()));
            case Tags.Float64:
                return new Float64(BitConverter.UInt64BitsToDouble(r.ReadUint()));
            case Tags.Complex64:
            {
                float re = BitConverter.UInt32BitsToSingle((uint)r.ReadUint());
                float im = BitConverter.UInt32BitsToSingle((uint)r.ReadUint());
                return new Complex64(re, im);
            }
            case Tags.Complex128:
            {
                double re = BitConverter.UInt64BitsToDouble(r.ReadUint());
                double im = BitConverter.UInt64BitsToDouble(r.ReadUint());
                return new Complex128(re, im);
            }
            case Tags.Nil:
                return Boxes.Nil;
            case Tags.NoObjects:
                return NoObjects.Boxed;
            case Tags.Ref:
                return LoadReference(r);
            case Tags.String:
                return new String(LoadBytes(r, r.ReadUint()));
            case Tags.Slice:
            {
                ulong length = r.ReadUint();
                ulong capacity = r.ReadUint();
                return new Slice { Length = length, Capacity = capacity, Ref = LoadReference(r) };
            }
            case Tags.Array:
            {
                ulong count = r.ReadUint();
                // Reject a nonrepresentable length before reading the tag.
                if (count > long.MaxValue)
                {
                    throw new WireException($"array length {count} overflows int");
                }
                if (count == 0)
                {
                    return new Array();
                }
                CheckMake(count, 16);
                IObject[] values = NewElements<IObject>(count);
                ulong elemTag = r.ReadUint();
                for (ulong i = 0; i < count; i++)
                {
                    Put(ref values, i, LoadPayload(r, elemTag));
                }
                return new Array { Contents = Finish(values, count) };
            }
            case Tags.MultipleObjects:
            {
                ulong count = r.ReadUint();
                CheckMake(count, 16);
                IObject?[] values = NewElements<IObject?>(count);
                for (ulong i = 0; i < count; i++)
                {
                    Put(ref values, i, Load(r));
                }
                return new MultipleObjects(Finish(values, count));
            }
            case Tags.Map:
            {
                ulong count = r.ReadUint();
                var m = new Map();
                if (count != 0)
                {
                    CheckMake(count, 16);
                    IObject[] keys = NewElements<IObject>(count);
                    IObject[] values = NewElements<IObject>(count);
                    ulong keyTag = r.ReadUint();
                    keys[0] = LoadPayload(r, keyTag);
                    ulong valueTag = r.ReadUint();
                    values[0] = LoadPayload(r, valueTag);
                    for (ulong i = 1; i < count; i++)
                    {
                        Put(ref keys, i, LoadPayload(r, keyTag));
                        Put(ref values, i, LoadPayload(r, valueTag));
                    }
                    m.Keys = Finish(keys, count);
                    m.Values = Finish(values, count);
                }
                return m;
            }
            case Tags.Struct:
            {
                ulong id = r.ReadUint();
                ulong fieldsTag = r.ReadUint();
                if (fieldsTag != Tags.MultipleObjects)
                {
                    return new Struct(id, LoadPayload(r, fieldsTag));
                }
                // Read the fields straight into the struct's array.
                ulong count = r.ReadUint();
                CheckMake(count, 16);
                IObject?[] values = NewElements<IObject?>(count);
                for (ulong i = 0; i < count; i++)
                {
                    Put(ref values, i, Load(r));
                }
                return new Struct(id, Finish(values, count));
            }
            case Tags.Interface:
            {
                ITypeSpec typ = LoadType(r);
                return new Interface { Type = typ, Value = Load(r) };
            }
            case Tags.Type:
            {
                var typ = new Type { Name = LoadBytes(r, r.ReadUint()) };
                ulong count = r.ReadUint();
                CheckMake(count, 16);
                ByteString[] fields = NewElements<ByteString>(count);
                for (ulong i = 0; i < count; i++)
                {
                    Put(ref fields, i, LoadBytes(r, r.ReadUint()));
                }
                typ.Fields = Finish(fields, count);
                return typ;
            }
            default:
                throw WireException.UnknownHeader(tag);
        }
    }

    private static Ref LoadReference(Reader r)
    {
        var reference = new Ref { Root = r.ReadUint() };
        ulong count = r.ReadUint();
        if (count == 0)
        {
            return reference;
        }
        CheckMake(count, 16);
        IDot[] dots = NewElements<IDot>(count);
        for (ulong i = 0; i < count; i++)
        {
            long dot = r.ReadInt();
            if (dot >= 0)
            {
                // Go narrows to Index (uint32).
                Put(ref dots, i, Boxes.Index((uint)dot));
            }
            else
            {
                // -long.MinValue stays negative, which make() rejects.
                long len = -dot;
                if (len < 0)
                {
                    throw new WireException(WireException.MakeSliceLen);
                }
                Put(ref dots, i, new FieldName(LoadBytes(r, (ulong)len)));
            }
        }
        reference.Dots = Finish(dots, count);
        reference.Type = LoadType(r);
        return reference;
    }

    private static ITypeSpec LoadType(Reader r)
    {
        RuntimeHelpers.EnsureSufficientExecutionStack();
        ulong header = r.ReadUint();
        switch (header)
        {
            case Tags.TypeSpecTypeID:
                return Boxes.TypeID(r.ReadUint());
            case Tags.TypeSpecPointer:
                return new TypeSpecPointer { Type = LoadType(r) };
            case Tags.TypeSpecSlice:
                return new TypeSpecSlice { Type = LoadType(r) };
            case Tags.TypeSpecArray:
            {
                ulong count = r.ReadUint();
                return new TypeSpecArray { Count = count, Type = LoadType(r) };
            }
            case Tags.TypeSpecMap:
            {
                ITypeSpec key = LoadType(r);
                ITypeSpec value = LoadType(r);
                return new TypeSpecMap { Key = key, Value = value };
            }
            case Tags.TypeSpecNil:
                return Boxes.TypeSpecNil;
            default:
                throw WireException.UnknownHeader(header);
        }
    }
}

/// <summary>
/// Shared boxes for small scalar values. Go's runtime boxes values below 256
/// without allocating; the port shares these immutable boxes the same way.
/// </summary>
internal static class Boxes
{
    private static readonly IObject[] s_uints = [.. Enumerable.Range(0, 256).Select(i => (IObject)new Uint((ulong)i))];
    private static readonly IObject[] s_ints = [.. Enumerable.Range(0, 256).Select(i => (IObject)new Int(i))];
    private static readonly IDot[] s_indexes = [.. Enumerable.Range(0, 256).Select(i => (IDot)new Index((uint)i))];
    private static readonly ITypeSpec[] s_typeIDs = [.. Enumerable.Range(0, 256).Select(i => (ITypeSpec)new TypeID((ulong)i))];
    private static readonly IObject s_true = new Bool(true);
    private static readonly IObject s_false = new Bool(false);

    public static readonly IObject Nil = new Nil();
    public static readonly ITypeSpec TypeSpecNil = new TypeSpecNil();

    public static IObject Bool(bool v) => v ? s_true : s_false;

    public static IObject Uint(ulong v) => v < 256 ? s_uints[v] : new Uint(v);

    public static IObject Int(long v) => (ulong)v < 256 ? s_ints[v] : new Int(v);

    public static IDot Index(uint v) => v < 256 ? s_indexes[v] : new Index(v);

    public static ITypeSpec TypeID(ulong v) => v < 256 ? s_typeIDs[v] : new TypeID(v);
}
