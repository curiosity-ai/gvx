// Port of pkg/binary/binary.go.
//
// Go walks values with reflection on every call. The port computes a field
// plan once per type: the offset and width of every integer leaf in
// declaration order, and whether Unmarshal may set it. Marshal and Unmarshal
// then copy bytes through the plan without reflection or allocation.
//
// Type mapping: Go structs are C# unmanaged structs with sequential layout;
// Go arrays are [InlineArray] structs; Go slices are spans. Go's unexported
// fields are C# non-public fields: Marshal writes them and Unmarshal skips
// them. Elements of an InlineArray inherit the settability of the array field.

using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx;

/// <summary>Byte order of a binary encoding (Go <c>encoding/binary.ByteOrder</c>).</summary>
public enum ByteOrder
{
    LittleEndian,
    BigEndian,
}

/// <summary>Translates fixed-size integer types to and from bytes (Go <c>pkg/binary</c>).</summary>
public static class Binary
{
    /// <summary>Same as encoding/binary.LittleEndian.</summary>
    public const ByteOrder LittleEndian = ByteOrder.LittleEndian;

    /// <summary>Same as encoding/binary.BigEndian.</summary>
    public const ByteOrder BigEndian = ByteOrder.BigEndian;

    /// <summary>Appends the binary representation of num to buf.</summary>
    public static void AppendUint16(IBufferWriter<byte> buf, ByteOrder order, ushort num)
    {
        PutUint16(buf.GetSpan(2), order, num);
        buf.Advance(2);
    }

    /// <summary>Appends the binary representation of num to buf.</summary>
    public static void AppendUint32(IBufferWriter<byte> buf, ByteOrder order, uint num)
    {
        PutUint32(buf.GetSpan(4), order, num);
        buf.Advance(4);
    }

    /// <summary>Appends the binary representation of num to buf.</summary>
    public static void AppendUint64(IBufferWriter<byte> buf, ByteOrder order, ulong num)
    {
        PutUint64(buf.GetSpan(8), order, num);
        buf.Advance(8);
    }

    /// <summary>Writes num to the first two bytes of b.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void PutUint16(Span<byte> b, ByteOrder order, ushort num)
    {
        if (order == ByteOrder.BigEndian)
        {
            BinaryPrimitives.WriteUInt16BigEndian(b, num);
        }
        else
        {
            BinaryPrimitives.WriteUInt16LittleEndian(b, num);
        }
    }

    /// <summary>Writes num to the first four bytes of b.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void PutUint32(Span<byte> b, ByteOrder order, uint num)
    {
        if (order == ByteOrder.BigEndian)
        {
            BinaryPrimitives.WriteUInt32BigEndian(b, num);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b, num);
        }
    }

    /// <summary>Writes num to the first eight bytes of b.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void PutUint64(Span<byte> b, ByteOrder order, ulong num)
    {
        if (order == ByteOrder.BigEndian)
        {
            BinaryPrimitives.WriteUInt64BigEndian(b, num);
        }
        else
        {
            BinaryPrimitives.WriteUInt64LittleEndian(b, num);
        }
    }

    /// <summary>Reads a value from the first two bytes of b.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort Uint16(ReadOnlySpan<byte> b, ByteOrder order) =>
        order == ByteOrder.BigEndian ? BinaryPrimitives.ReadUInt16BigEndian(b) : BinaryPrimitives.ReadUInt16LittleEndian(b);

    /// <summary>Reads a value from the first four bytes of b.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint Uint32(ReadOnlySpan<byte> b, ByteOrder order) =>
        order == ByteOrder.BigEndian ? BinaryPrimitives.ReadUInt32BigEndian(b) : BinaryPrimitives.ReadUInt32LittleEndian(b);

    /// <summary>Reads a value from the first eight bytes of b.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong Uint64(ReadOnlySpan<byte> b, ByteOrder order) =>
        order == ByteOrder.BigEndian ? BinaryPrimitives.ReadUInt64BigEndian(b) : BinaryPrimitives.ReadUInt64LittleEndian(b);

    /// <summary>
    /// Appends the binary representation of data to buf. data may contain
    /// only integers (or integer enums), inline arrays, and structs of them.
    /// </summary>
    public static void Marshal<[DynamicallyAccessedMembers(Plan.Fields)] T>(IBufferWriter<byte> buf, ByteOrder order, in T data)
        where T : unmanaged =>
        Marshal(buf, order, new ReadOnlySpan<T>(in data));

    /// <summary>Appends the binary representation of every element of data to buf (Go slice case).</summary>
    public static void Marshal<[DynamicallyAccessedMembers(Plan.Fields)] T>(IBufferWriter<byte> buf, ByteOrder order, ReadOnlySpan<T> data)
        where T : unmanaged
    {
        int n = Marshal(buf.GetSpan(checked(Plan<T>.Size * data.Length)), order, data);
        buf.Advance(n);
    }

    /// <summary>Writes the binary representation of data to dst and returns the byte count.</summary>
    public static int Marshal<[DynamicallyAccessedMembers(Plan.Fields)] T>(Span<byte> dst, ByteOrder order, ReadOnlySpan<T> data)
        where T : unmanaged
    {
        Plan.Leaf[] leaves = Plan<T>.Leaves;
        int size = Plan<T>.Size;
        int need = checked(size * data.Length);
        if (dst.Length < need)
        {
            ThrowShort(need, dst.Length);
        }
        ReadOnlySpan<byte> src = MemoryMarshal.AsBytes(data);
        int stride = src.Length / Math.Max(data.Length, 1);
        bool swap = (order == ByteOrder.BigEndian) == BitConverter.IsLittleEndian;
        int o = 0;
        for (int i = 0; i < data.Length; i++)
        {
            ReadOnlySpan<byte> elem = src.Slice(i * stride, stride);
            foreach (Plan.Leaf l in leaves)
            {
                CopyLeaf(elem.Slice(l.Offset, l.Width), dst.Slice(o, l.Width), swap);
                o += l.Width;
            }
        }
        return o;
    }

    /// <summary>
    /// Unpacks buf into data. buf must be exactly Size bytes long. Public
    /// fields are set; non-public fields keep their values.
    /// </summary>
    public static void Unmarshal<[DynamicallyAccessedMembers(Plan.Fields)] T>(ReadOnlySpan<byte> buf, ByteOrder order, ref T data)
        where T : unmanaged =>
        Unmarshal(buf, order, new Span<T>(ref data));

    /// <summary>Unpacks buf into every element of data (Go slice case).</summary>
    public static void Unmarshal<[DynamicallyAccessedMembers(Plan.Fields)] T>(ReadOnlySpan<byte> buf, ByteOrder order, Span<T> data)
        where T : unmanaged
    {
        Plan.Leaf[] leaves = Plan<T>.Leaves;
        int need = checked(Plan<T>.Size * data.Length);
        if (buf.Length < need)
        {
            // Go indexes past the end of buf and panics.
            ThrowShort(need, buf.Length);
        }
        if (buf.Length > need)
        {
            ThrowTooLong(buf.Length - need);
        }
        Span<byte> dst = MemoryMarshal.AsBytes(data);
        int stride = dst.Length / Math.Max(data.Length, 1);
        bool swap = (order == ByteOrder.BigEndian) == BitConverter.IsLittleEndian;
        int o = 0;
        for (int i = 0; i < data.Length; i++)
        {
            Span<byte> elem = dst.Slice(i * stride, stride);
            foreach (Plan.Leaf l in leaves)
            {
                if (l.Settable)
                {
                    CopyLeaf(buf.Slice(o, l.Width), elem.Slice(l.Offset, l.Width), swap);
                }
                o += l.Width;
            }
        }
    }

    /// <summary>Returns the number of bytes Marshal writes for one T (Go <c>Size</c>).</summary>
    public static ulong Size<[DynamicallyAccessedMembers(Plan.Fields)] T>()
        where T : unmanaged => (ulong)Plan<T>.Size;

    /// <summary>Returns the number of bytes Marshal writes for data.</summary>
    public static ulong Size<[DynamicallyAccessedMembers(Plan.Fields)] T>(ReadOnlySpan<T> data)
        where T : unmanaged => (ulong)Plan<T>.Size * (ulong)data.Length;

    /// <summary>Reads a ushort from r. Throws EndOfStreamException on a short stream.</summary>
    public static ushort ReadUint16(Stream r, ByteOrder order)
    {
        Span<byte> buf = stackalloc byte[2];
        r.ReadExactly(buf);
        return Uint16(buf, order);
    }

    /// <summary>Reads a uint from r. Throws EndOfStreamException on a short stream.</summary>
    public static uint ReadUint32(Stream r, ByteOrder order)
    {
        Span<byte> buf = stackalloc byte[4];
        r.ReadExactly(buf);
        return Uint32(buf, order);
    }

    /// <summary>Reads a ulong from r. Throws EndOfStreamException on a short stream.</summary>
    public static ulong ReadUint64(Stream r, ByteOrder order)
    {
        Span<byte> buf = stackalloc byte[8];
        r.ReadExactly(buf);
        return Uint64(buf, order);
    }

    /// <summary>Writes num to w.</summary>
    public static void WriteUint16(Stream w, ByteOrder order, ushort num)
    {
        Span<byte> buf = stackalloc byte[2];
        PutUint16(buf, order, num);
        w.Write(buf);
    }

    /// <summary>Writes num to w.</summary>
    public static void WriteUint32(Stream w, ByteOrder order, uint num)
    {
        Span<byte> buf = stackalloc byte[4];
        PutUint32(buf, order, num);
        w.Write(buf);
    }

    /// <summary>Writes num to w.</summary>
    public static void WriteUint64(Stream w, ByteOrder order, ulong num)
    {
        Span<byte> buf = stackalloc byte[8];
        PutUint64(buf, order, num);
        w.Write(buf);
    }

    /// <summary>Rounds length up to align, which must be a power of 2.</summary>
    public static long AlignUp(long length, ulong align) => (length + (long)align - 1) & ~((long)align - 1);

    /// <summary>Rounds length down to align, which must be a power of 2.</summary>
    public static long AlignDown(long length, ulong align) => length & ~((long)align - 1);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CopyLeaf(ReadOnlySpan<byte> src, Span<byte> dst, bool swap)
    {
        src.CopyTo(dst);
        if (swap)
        {
            dst.Reverse();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowShort(int need, int have) =>
        throw new IndexOutOfRangeException($"buffer too short: need {need} bytes, have {have}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowTooLong(int extra) => throw new ArgumentException($"buffer too long by {extra} bytes");

    /// <summary>The flattened integer layout of a marshalable type.</summary>
    internal static class Plan
    {
        public const DynamicallyAccessedMemberTypes Fields =
            DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.NonPublicFields;

        /// <summary>One integer field: its offset in the C# value, its width, and whether Unmarshal sets it.</summary>
        public readonly record struct Leaf(int Offset, int Width, bool Settable);

        public static Leaf[] Build([DynamicallyAccessedMembers(Fields)] Type t)
        {
            var leaves = new List<Leaf>();
            Add(t, 0, true, leaves);
            return [.. leaves];
        }

        [UnconditionalSuppressMessage("Trimming", "IL2072", Justification = "The trimmer keeps every instance field of a value type, and nested field types are value types.")]
        private static void Add([DynamicallyAccessedMembers(Fields)] Type t, int baseOffset, bool settable, List<Leaf> leaves)
        {
            Type k = t.IsEnum ? Enum.GetUnderlyingType(t) : t;
            int width = Type.GetTypeCode(k) switch
            {
                TypeCode.SByte or TypeCode.Byte => 1,
                TypeCode.Int16 or TypeCode.UInt16 => 2,
                TypeCode.Int32 or TypeCode.UInt32 => 4,
                TypeCode.Int64 or TypeCode.UInt64 => 8,
                _ => 0,
            };
            if (width != 0)
            {
                leaves.Add(new Leaf(baseOffset, width, settable));
                return;
            }
            if (!t.IsValueType || t.IsPrimitive || t.IsPointer)
            {
                throw new ArgumentException("invalid type: " + t);
            }
            FieldInfo[] fields = t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
            if (t.GetCustomAttribute<InlineArrayAttribute>() is { } ia)
            {
                // An inline array repeats its single field Length times.
                Type elem = fields[0].FieldType;
                int stride = RuntimeHelpers.SizeOf(elem.TypeHandle);
                for (int i = 0; i < ia.Length; i++)
                {
                    Add(elem, baseOffset + (i * stride), settable, leaves);
                }
                return;
            }
            Array.Sort(fields, (a, b) => FieldOffset(t, a).CompareTo(FieldOffset(t, b)));
            foreach (FieldInfo f in fields)
            {
                Add(f.FieldType, baseOffset + FieldOffset(t, f), settable && f.IsPublic, leaves);
            }
        }

        private static int FieldOffset(Type t, FieldInfo f) =>
            (int)System.Runtime.InteropServices.Marshal.OffsetOf(t, f.Name);
    }

    private static class Plan<[DynamicallyAccessedMembers(Plan.Fields)] T>
        where T : unmanaged
    {
        public static readonly Plan.Leaf[] Leaves = Plan.Build(typeof(T));

        public static readonly int Size = Leaves.Sum(l => l.Width);
    }
}
