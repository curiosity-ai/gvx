// Deterministic protobuf serialization, matching Go's
// proto.MarshalOptions{Deterministic: true} (google.golang.org/protobuf
// internal/order.GenericKeyOrder for map keys).
//
// Google.Protobuf for C# writes map entries in MapField insertion order and
// all fields in field number order. Go's deterministic mode sorts map entries
// by key, and Go always writes the members of real oneofs after the other
// fields (internal/order.LegacyFieldOrder). Packed encoding and unknown fields
// at the end already match.

using System.Buffers;
using System.Collections;
using System.Collections.Concurrent;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.Reflection;

namespace Gvx.Proto;

/// <summary>Serializes messages with Go's deterministic map ordering.</summary>
public static class ProtoDeterministic
{
    /// <summary>
    /// Reorders every map field of m, recursively, into Go's deterministic key
    /// order. Map contents do not change; only their insertion order does.
    /// </summary>
    public static void SortMaps(IMessage m)
    {
        foreach (var fd in m.Descriptor.Fields.InFieldNumberOrder())
        {
            if (fd.IsMap)
            {
                var map = (IDictionary)fd.Accessor.GetValue(m);
                if (map.Count == 0)
                {
                    continue;
                }
                var entries = new DictionaryEntry[map.Count];
                map.CopyTo(entries, 0);
                Array.Sort(entries, (a, b) => CompareKeys(a.Key, b.Key));
                map.Clear();
                foreach (var e in entries)
                {
                    map.Add(e.Key, e.Value);
                    if (e.Value is IMessage vm)
                    {
                        SortMaps(vm);
                    }
                }
            }
            else if (fd.FieldType is FieldType.Message or FieldType.Group)
            {
                if (fd.IsRepeated)
                {
                    foreach (var o in (IList)fd.Accessor.GetValue(m))
                    {
                        SortMaps((IMessage)o);
                    }
                }
                else if (fd.Accessor.GetValue(m) is IMessage sub)
                {
                    SortMaps(sub);
                }
            }
        }
    }

    /// <summary>
    /// Sorts the maps of m in place (see <see cref="SortMaps"/>) and returns
    /// its wire encoding, byte for byte what Go's deterministic Marshal emits.
    /// </summary>
    public static byte[] ToDeterministicByteArray(this IMessage m)
    {
        SortMaps(m);
        return m.ToGoOrderByteArray();
    }

    /// <summary>
    /// Returns the wire encoding of m with fields in Go's order: fields
    /// outside real oneofs by number, then oneof members by oneof declaration
    /// index. Map entries keep their current order, and each entry carries
    /// both key and value even when they are zero, as Go writes them.
    /// </summary>
    public static byte[] ToGoOrderByteArray(this IMessage m)
    {
        byte[] src = m.ToByteArray();
        var dst = new ArrayBufferWriter<byte>(src.Length + 16);
        Rewrite(src, dst, m.Descriptor);
        return dst.WrittenSpan.ToArray();
    }

    private static readonly ConcurrentDictionary<MessageDescriptor, FieldDescriptor[]> s_order = new();

    /// <summary>Go: internal/order.LegacyFieldOrder over the message's fields.</summary>
    private static FieldDescriptor[] GoOrder(MessageDescriptor md) => s_order.GetOrAdd(md, static md =>
    {
        var fields = md.Fields.InFieldNumberOrder().ToArray();
        static int Oneof(FieldDescriptor f) => f.RealContainingOneof is { } o ? o.Index : -1;
        // OrderBy is stable, so number order holds within each group.
        return [.. fields.OrderBy(Oneof)];
    });

    private readonly record struct Record(int Number, int Start, int PayloadStart, int End, int WireType);

    /// <summary>Writes the message encoding src to dst with records in Go order.</summary>
    private static void Rewrite(ReadOnlySpan<byte> src, ArrayBufferWriter<byte> dst, MessageDescriptor md)
    {
        var records = new List<Record>();
        int pos = 0;
        while (pos < src.Length)
        {
            records.Add(ReadRecord(src, ref pos));
        }
        bool mapEntry = md.GetOptions()?.MapEntry == true;
        foreach (var fd in GoOrder(md))
        {
            bool found = false;
            foreach (var r in records)
            {
                if (r.Number != fd.FieldNumber)
                {
                    continue;
                }
                found = true;
                if (r.WireType == 2 && fd.FieldType == FieldType.Message)
                {
                    var inner = new ArrayBufferWriter<byte>(r.End - r.PayloadStart + 8);
                    Rewrite(src[r.PayloadStart..r.End], inner, fd.MessageType);
                    WriteVarint(dst, ((ulong)fd.FieldNumber << 3) | 2);
                    WriteVarint(dst, (ulong)inner.WrittenCount);
                    dst.Write(inner.WrittenSpan);
                }
                else
                {
                    dst.Write(src[r.Start..r.End]);
                }
            }
            if (mapEntry && !found)
            {
                WriteZero(dst, fd);
            }
        }
        foreach (var r in records)
        {
            if (md.FindFieldByNumber(r.Number) is null)
            {
                dst.Write(src[r.Start..r.End]);
            }
        }
    }

    /// <summary>Writes the zero value of fd, as Go does for map entry keys and values.</summary>
    private static void WriteZero(ArrayBufferWriter<byte> dst, FieldDescriptor fd)
    {
        ulong num = (ulong)fd.FieldNumber << 3;
        switch (fd.FieldType)
        {
            case FieldType.Fixed32 or FieldType.SFixed32 or FieldType.Float:
                WriteVarint(dst, num | 5);
                dst.Write(stackalloc byte[4]);
                break;
            case FieldType.Fixed64 or FieldType.SFixed64 or FieldType.Double:
                WriteVarint(dst, num | 1);
                dst.Write(stackalloc byte[8]);
                break;
            case FieldType.String or FieldType.Bytes or FieldType.Message:
                WriteVarint(dst, num | 2);
                WriteVarint(dst, 0);
                break;
            default:
                WriteVarint(dst, num);
                WriteVarint(dst, 0);
                break;
        }
    }

    private static void WriteVarint(ArrayBufferWriter<byte> dst, ulong v)
    {
        Span<byte> b = stackalloc byte[10];
        int n = 0;
        while (v >= 0x80)
        {
            b[n++] = (byte)(v | 0x80);
            v >>= 7;
        }
        b[n++] = (byte)v;
        dst.Write(b[..n]);
    }

    private static ulong ReadVarint(ReadOnlySpan<byte> b, ref int pos)
    {
        ulong v = 0;
        for (int shift = 0; ; shift += 7)
        {
            byte c = b[pos++];
            v |= (ulong)(c & 0x7f) << shift;
            if (c < 0x80)
            {
                return v;
            }
        }
    }

    private static Record ReadRecord(ReadOnlySpan<byte> b, ref int pos)
    {
        int start = pos;
        ulong tag = ReadVarint(b, ref pos);
        int num = (int)(tag >> 3), wt = (int)(tag & 7);
        int payload = pos;
        switch (wt)
        {
            case 0:
                ReadVarint(b, ref pos);
                break;
            case 1:
                pos += 8;
                break;
            case 2:
                int len = (int)ReadVarint(b, ref pos);
                payload = pos;
                pos += len;
                break;
            case 3:
                // A group runs to its matching end-group record.
                while (true)
                {
                    var inner = ReadRecord(b, ref pos);
                    if (inner.WireType == 4 && inner.Number == num)
                    {
                        break;
                    }
                }
                break;
            case 4:
                break;
            case 5:
                pos += 4;
                break;
            default:
                throw new InvalidDataException($"invalid wire type {wt}");
        }
        return new Record(num, start, payload, pos, wt);
    }

    /// <summary>
    /// Orders map keys as Go does: false before true, integers numerically,
    /// strings by their UTF-8 bytes (not UTF-16 code units).
    /// </summary>
    internal static int CompareKeys(object? a, object? b) => (a, b) switch
    {
        (bool x, bool y) => x.CompareTo(y),
        (int x, int y) => x.CompareTo(y),
        (long x, long y) => x.CompareTo(y),
        (uint x, uint y) => x.CompareTo(y),
        (ulong x, ulong y) => x.CompareTo(y),
        (string x, string y) => CompareUtf8(x, y),
        _ => throw new ArgumentException($"unsupported map key type {a?.GetType()}"),
    };

    private static int CompareUtf8(string x, string y)
    {
        // Ordinal UTF-16 order differs from UTF-8 byte order only when a
        // surrogate pair meets a code unit at or above U+E000.
        byte[] bx = Encoding.UTF8.GetBytes(x), by = Encoding.UTF8.GetBytes(y);
        return bx.AsSpan().SequenceCompareTo(by);
    }
}
