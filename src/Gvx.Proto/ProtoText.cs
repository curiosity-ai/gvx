// Port of google.golang.org/protobuf's encoding/prototext encoder (single
// and multi-line) and the single-line encoding/protojson encoder (encode.go
// in each, and internal/encoding/text and internal/encoding/json).
//
// Go inserts a random extra space into the output, fixed per binary
// (internal/detrand). These encoders emit the canonical form, which is what
// Go produces when detrand is disabled.

using System.Buffers;
using System.Collections;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.Reflection;

namespace Gvx.Proto;

// Gvx.Base also declares Gvx.ByteString; this file means the protobuf one.
using ByteString = Google.Protobuf.ByteString;

/// <summary>Go prototext.Marshal (no unknown fields).</summary>
public static class ProtoText
{
    /// <summary>
    /// Go: prototext.MarshalOptions{}.Marshal. Fields appear in declaration
    /// order, map entries in key order. google.protobuf.Any is printed as its
    /// two fields, since no global type registry exists in C#.
    /// </summary>
    public static string Marshal(IMessage m) => Marshal(m, "", emitAscii: false);

    /// <summary>
    /// Go: prototext.MarshalOptions{Indent: indent, EmitASCII: emitAscii}.Marshal.
    /// A non-empty indent gives the multi-line form, which ends with a newline.
    /// prototext.MarshalOptions{Multiline: true} uses an indent of two spaces.
    /// </summary>
    public static string Marshal(IMessage m, string indent, bool emitAscii)
    {
        var w = new TextWriter(indent, emitAscii);
        w.Message(m);
        if (indent.Length > 0 && w.Out.WrittenCount > 0)
        {
            w.Out.Write("\n"u8);
        }
        return Encoding.UTF8.GetString(w.Out.WrittenSpan);
    }

    /// <summary>Port of internal/encoding/text.Encoder, without detrand.</summary>
    private sealed class TextWriter(string indent, bool outputAscii)
    {
        // Go: encType.
        private const int TypeName = 1;
        private const int TypeScalar = 2;
        private const int TypeMessageOpen = 4;
        private const int TypeMessageClose = 8;

        public readonly ArrayBufferWriter<byte> Out = new(64);
        private int _lastType;
        private int _depth;

        private void Raw(string s) => Encoding.UTF8.GetBytes(s, Out);

        /// <summary>Go: Encoder.prepareNext.</summary>
        private void PrepareNext(int next)
        {
            int last = _lastType;
            _lastType = next;
            if (indent.Length == 0)
            {
                if ((last & (TypeScalar | TypeMessageClose)) != 0 && next == TypeName)
                {
                    Out.Write(" "u8);
                }
                return;
            }
            if (last == TypeName)
            {
                Out.Write(" "u8);
            }
            else if (last == TypeMessageOpen && next != TypeMessageClose)
            {
                _depth++;
                NewLine();
            }
            else if ((last & (TypeScalar | TypeMessageClose)) != 0)
            {
                if (next == TypeMessageClose)
                {
                    _depth--;
                }
                NewLine();
            }
        }

        private void NewLine()
        {
            Out.Write("\n"u8);
            for (int i = 0; i < _depth; i++)
            {
                Raw(indent);
            }
        }

        private void Name(string name)
        {
            PrepareNext(TypeName);
            Raw(name);
            Out.Write(":"u8);
        }

        private void Scalar(string s)
        {
            PrepareNext(TypeScalar);
            Raw(s);
        }

        private void StartMessage()
        {
            PrepareNext(TypeMessageOpen);
            Out.Write("{"u8);
        }

        private void EndMessage()
        {
            PrepareNext(TypeMessageClose);
            Out.Write("}"u8);
        }

        public void Message(IMessage m)
        {
            foreach (var fd in m.Descriptor.Fields.InDeclarationOrder())
            {
                if (!ProtoFields.IsPopulated(m, fd, out object? v))
                {
                    continue;
                }
                string name = ProtoFields.TextName(fd);
                if (fd.IsMap)
                {
                    var entries = ProtoFields.SortedEntries((IDictionary)v!);
                    var kf = fd.MessageType.FindFieldByNumber(1);
                    var vf = fd.MessageType.FindFieldByNumber(2);
                    foreach (var e in entries)
                    {
                        Name(name);
                        StartMessage();
                        Name("key");
                        Singular(e.Key, kf);
                        Name("value");
                        Singular(e.Value, vf);
                        EndMessage();
                    }
                }
                else if (fd.IsRepeated)
                {
                    foreach (var o in (IList)v!)
                    {
                        Name(name);
                        Singular(o, fd);
                    }
                }
                else
                {
                    Name(name);
                    Singular(v, fd);
                }
            }
        }

        private void Singular(object? v, FieldDescriptor fd)
        {
            switch (fd.FieldType)
            {
                case FieldType.Bool:
                    Scalar((bool)v! ? "true" : "false");
                    break;
                case FieldType.String:
                    AppendString(Encoding.UTF8.GetBytes((string)v!));
                    break;
                case FieldType.Bytes:
                    AppendString(((ByteString)v!).Span);
                    break;
                case FieldType.Int32 or FieldType.SInt32 or FieldType.SFixed32:
                case FieldType.Int64 or FieldType.SInt64 or FieldType.SFixed64:
                case FieldType.UInt32 or FieldType.Fixed32:
                case FieldType.UInt64 or FieldType.Fixed64:
                    Scalar(ProtoFields.Integer(v!));
                    break;
                case FieldType.Float:
                    Scalar(TextFloat((float)v!, 32));
                    break;
                case FieldType.Double:
                    Scalar(TextFloat((double)v!, 64));
                    break;
                case FieldType.Enum:
                    int n = Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture);
                    Scalar(fd.EnumType.FindValueByNumber(n)?.Name ?? n.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    break;
                case FieldType.Message or FieldType.Group:
                    StartMessage();
                    if (v is IMessage sub)
                    {
                        Message(sub);
                    }
                    EndMessage();
                    break;
                default:
                    throw new NotSupportedException($"{fd.FullName} has unknown kind {fd.FieldType}");
            }
        }

        private static string TextFloat(double v, int bits) =>
            double.IsNaN(v) ? "nan" : double.IsPositiveInfinity(v) ? "inf" : double.IsNegativeInfinity(v) ? "-inf" : GoText.FormatFloat(v, 'g', bits);

        /// <summary>Go: internal/encoding/text appendString.</summary>
        private void AppendString(ReadOnlySpan<byte> s)
        {
            PrepareNext(TypeScalar);
            Out.Write("\""u8);
            while (!s.IsEmpty)
            {
                var status = Rune.DecodeFromUtf8(s, out Rune rune, out int n);
                int r = rune.Value;
                if (status != OperationStatus.Done)
                {
                    // Go decodes one invalid byte at a time and escapes it.
                    r = s[0];
                    n = 1;
                    Escape(r, 'x');
                }
                else if (r < ' ' || r == '"' || r == '\\' || r == 0x7f)
                {
                    switch (r)
                    {
                        case '"':
                            Out.Write("\\\""u8);
                            break;
                        case '\\':
                            Out.Write("\\\\"u8);
                            break;
                        case '\n':
                            Out.Write("\\n"u8);
                            break;
                        case '\r':
                            Out.Write("\\r"u8);
                            break;
                        case '\t':
                            Out.Write("\\t"u8);
                            break;
                        default:
                            Escape(r, 'x');
                            break;
                    }
                }
                else if (r >= 0x80 && (outputAscii || r <= 0x9f))
                {
                    Escape(r, r <= 0xFFFF ? 'u' : 'U');
                }
                else
                {
                    Out.Write(s[..n]);
                }
                s = s[n..];
            }
            Out.Write("\""u8);
        }

        /// <summary>Writes \x with at least two hex digits, \u with at least four, or \U with at least eight.</summary>
        private void Escape(int r, char kind)
        {
            string hex = r.ToString("x", System.Globalization.CultureInfo.InvariantCulture);
            int width = kind switch { 'x' => 2, 'u' => 4, _ => 8 };
            Raw("\\" + kind + hex.PadLeft(width, '0'));
        }
    }
}

/// <summary>Go protojson.Marshal (single line, default options).</summary>
public static class ProtoJson
{
    /// <summary>
    /// Go: protojson.MarshalOptions{}.Marshal for messages without
    /// well-known types (those throw <see cref="NotSupportedException"/>).
    /// </summary>
    public static string Marshal(IMessage m)
    {
        var sb = new StringBuilder(64);
        Message(sb, m);
        return sb.ToString();
    }

    private static void Message(StringBuilder sb, IMessage m)
    {
        if (m.Descriptor.File.Package == "google.protobuf")
        {
            throw new NotSupportedException($"protojson for well-known type {m.Descriptor.FullName}");
        }
        sb.Append('{');
        bool first = true;
        foreach (var fd in m.Descriptor.Fields.InDeclarationOrder())
        {
            if (!ProtoFields.IsPopulated(m, fd, out object? v))
            {
                continue;
            }
            if (!first)
            {
                sb.Append(',');
            }
            first = false;
            String(sb, fd.JsonName);
            sb.Append(':');
            if (fd.IsMap)
            {
                var vf = fd.MessageType.FindFieldByNumber(2);
                sb.Append('{');
                bool firstEntry = true;
                foreach (var e in ProtoFields.SortedEntries((IDictionary)v!))
                {
                    if (!firstEntry)
                    {
                        sb.Append(',');
                    }
                    firstEntry = false;
                    String(sb, e.Key is bool b ? (b ? "true" : "false") : e.Key is string s ? s : ProtoFields.Integer(e.Key!));
                    sb.Append(':');
                    Singular(sb, e.Value, vf);
                }
                sb.Append('}');
            }
            else if (fd.IsRepeated)
            {
                sb.Append('[');
                bool firstElem = true;
                foreach (var o in (IList)v!)
                {
                    if (!firstElem)
                    {
                        sb.Append(',');
                    }
                    firstElem = false;
                    Singular(sb, o, fd);
                }
                sb.Append(']');
            }
            else
            {
                Singular(sb, v, fd);
            }
        }
        sb.Append('}');
    }

    private static void Singular(StringBuilder sb, object? v, FieldDescriptor fd)
    {
        switch (fd.FieldType)
        {
            case FieldType.Bool:
                sb.Append((bool)v! ? "true" : "false");
                break;
            case FieldType.String:
                String(sb, (string)v!);
                break;
            case FieldType.Bytes:
                sb.Append('"').Append(Convert.ToBase64String(((ByteString)v!).Span)).Append('"');
                break;
            case FieldType.Int32 or FieldType.SInt32 or FieldType.SFixed32 or FieldType.UInt32 or FieldType.Fixed32:
                sb.Append(ProtoFields.Integer(v!));
                break;
            case FieldType.Int64 or FieldType.SInt64 or FieldType.SFixed64 or FieldType.UInt64 or FieldType.Fixed64:
                sb.Append('"').Append(ProtoFields.Integer(v!)).Append('"');
                break;
            case FieldType.Float:
                sb.Append(JsonFloat((float)v!, 32));
                break;
            case FieldType.Double:
                sb.Append(JsonFloat((double)v!, 64));
                break;
            case FieldType.Enum:
                int n = Convert.ToInt32(v, System.Globalization.CultureInfo.InvariantCulture);
                if (fd.EnumType.FullName == "google.protobuf.NullValue")
                {
                    sb.Append("null");
                }
                else if (fd.EnumType.FindValueByNumber(n) is { } ev)
                {
                    String(sb, ev.Name);
                }
                else
                {
                    sb.Append(n.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                break;
            case FieldType.Message or FieldType.Group:
                Message(sb, (IMessage)v!);
                break;
            default:
                throw new NotSupportedException($"{fd.FullName} has unknown kind {fd.FieldType}");
        }
    }

    /// <summary>Go: internal/encoding/json appendFloat.</summary>
    private static string JsonFloat(double v, int bits)
    {
        if (double.IsNaN(v))
        {
            return "\"NaN\"";
        }
        if (double.IsInfinity(v))
        {
            return v > 0 ? "\"Infinity\"" : "\"-Infinity\"";
        }
        char fmt = 'f';
        double abs = Math.Abs(v);
        if (abs != 0 && (bits == 64 ? abs < 1e-6 || abs >= 1e21 : (float)abs < 1e-6f || (float)abs >= 1e21f))
        {
            fmt = 'e';
        }
        string s = GoText.FormatFloat(v, fmt, bits);
        int n = s.Length;
        if (fmt == 'e' && n >= 4 && s[n - 4] == 'e' && s[n - 3] == '-' && s[n - 2] == '0')
        {
            s = s[..(n - 2)] + s[n - 1];
        }
        return s;
    }

    /// <summary>Go: internal/encoding/json appendString.</summary>
    private static void String(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (char c in s)
        {
            switch (c)
            {
                case '"':
                    sb.Append("\\\"");
                    break;
                case '\\':
                    sb.Append("\\\\");
                    break;
                case '\b':
                    sb.Append("\\b");
                    break;
                case '\f':
                    sb.Append("\\f");
                    break;
                case '\n':
                    sb.Append("\\n");
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                default:
                    if (c < ' ')
                    {
                        sb.Append("\\u").Append(((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        sb.Append('"');
    }
}

/// <summary>Field access shared by the text encoders.</summary>
internal static class ProtoFields
{
    /// <summary>
    /// Go: protoreflect.Message.Range membership. Implicit-presence scalars
    /// count when non-zero, with floats compared by bits so -0 counts.
    /// </summary>
    public static bool IsPopulated(IMessage m, FieldDescriptor fd, out object? v)
    {
        v = fd.Accessor.GetValue(m);
        if (fd.IsMap)
        {
            return ((IDictionary)v).Count > 0;
        }
        if (fd.IsRepeated)
        {
            return ((IList)v).Count > 0;
        }
        if (fd.HasPresence)
        {
            return fd.Accessor.HasValue(m);
        }
        return v switch
        {
            null => false,
            bool b => b,
            string s => s.Length > 0,
            ByteString bs => bs.Length > 0,
            float f => BitConverter.SingleToInt32Bits(f) != 0,
            double d => BitConverter.DoubleToInt64Bits(d) != 0,
            IMessage => true,
            _ => Convert.ToInt64(v is ulong u ? (long)u : v, System.Globalization.CultureInfo.InvariantCulture) != 0,
        };
    }

    /// <summary>Go: FieldDescriptor.TextName (group fields use the type name).</summary>
    public static string TextName(FieldDescriptor fd) => fd.FieldType == FieldType.Group ? fd.MessageType.Name : fd.Name;

    public static string Integer(object v) => v switch
    {
        int i => i.ToString(System.Globalization.CultureInfo.InvariantCulture),
        long l => l.ToString(System.Globalization.CultureInfo.InvariantCulture),
        uint u => u.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ulong ul => ul.ToString(System.Globalization.CultureInfo.InvariantCulture),
        _ => throw new ArgumentException($"not an integer: {v.GetType()}"),
    };

    public static DictionaryEntry[] SortedEntries(IDictionary map)
    {
        var entries = new DictionaryEntry[map.Count];
        map.CopyTo(entries, 0);
        Array.Sort(entries, (a, b) => ProtoDeterministic.CompareKeys(a.Key, b.Key));
        return entries;
    }
}
