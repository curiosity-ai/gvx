// Replays tests/golden/statewire (pkg/state/wire).
//
// objects.txt holds Go encodings and two dumps per object: the object Go
// saved and the object Go loaded back. The dump grammar (see wireDump in
// oracle/golden_wire.go):
//
//   <nil> | b:true | i:-5 | u:5 | f:<8 hex> | d:<16 hex> | c:<8 hex>,<8 hex>
//   | C:<16 hex>,<16 hex> | nil | none | multi[o,...] | s:<hex>
//   | ref(<root>;<dot>,...;<type>) with dots #<index> or .<hex name>
//   | slice(<len>,<cap>,<ref>) | arr[o,...] | map[k=v,...]
//   | struct(<id>,<fields>) | iface(<type>;<o>) | type(<hex name>;<hex field>...)
//
// with types - | tnil | t<id> | *T | []T | [<n>]T | map(K;V).

using System.Globalization;
using System.Text;
using Gvx.State.Wire;
using Index = Gvx.State.Wire.Index;
using WArray = Gvx.State.Wire.Array;
using WString = Gvx.State.Wire.String;
using WType = Gvx.State.Wire.Type;

namespace Gvx.Tests;

public sealed class StateWireGoldenTests
{
    private static string[] Fields(string line) => line.Split('\t');

    private static byte[] Encode(IObject? o)
    {
        var ms = new MemoryStream();
        Wire.Save(new Writer(ms), o);
        return ms.ToArray();
    }

    [Fact]
    public void LoadMatchesGoAndSaveRoundTrips()
    {
        int n = 0, rt = 0;
        foreach (string line in Golden.Lines("statewire", "objects.txt"))
        {
            string[] f = Fields(line);
            byte[] enc = Convert.FromHexString(f[0]);
            var ms = new MemoryStream(enc);
            IObject loaded = Wire.Load(new Reader(ms));
            string got = WireDump.Dump(loaded);
            Assert.True(got == f[2], $"{f[0]}:\nwant {f[2]}\n got {got}");
            if (f[3] == "1")
            {
                Assert.True(ms.Position == enc.Length, $"{f[0]}: Load left {enc.Length - ms.Position} bytes");
                Assert.Equal(f[0], Convert.ToHexStringLower(Encode(loaded)));
                rt++;
            }
            n++;
        }
        Assert.True(n > 1500 && rt > n - 5, $"{n} vectors, {rt} round trips");
    }

    [Fact]
    public void SaveMatchesGoBytes()
    {
        foreach (string line in Golden.Lines("statewire", "objects.txt"))
        {
            string[] f = Fields(line);
            IObject? built = WireDump.Parse(f[1]);
            Assert.True(WireDump.Dump(built) == f[1], $"dump parser disagrees on {f[1]}");
            string got = Convert.ToHexStringLower(Encode(built));
            Assert.True(got == f[0], $"{f[1]}:\nwant {f[0]}\n got {got}");
        }
    }

    [Fact]
    public void LoadErrorsMatchGoPanics()
    {
        int n = 0;
        foreach (string line in Golden.Lines("statewire", "load_errors.txt"))
        {
            string[] f = Fields(line);
            byte[] input = Convert.FromHexString(f[0]);
            Exception e = Assert.ThrowsAny<Exception>(() => Wire.Load(new Reader(new MemoryStream(input))));
            if (f[1] == "EOF")
            {
                Assert.IsType<EndOfStreamException>(e);
            }
            else
            {
                Assert.IsType<WireException>(e);
            }
            Assert.True(e.Message == f[1], $"{f[0]}: want {f[1]}, got {e.Message}");
            n++;
        }
        Assert.True(n > 80);
    }

    [Fact]
    public void SaveErrorsMatchGoPanics()
    {
        var cases = new Dictionary<string, Action>
        {
            ["nil"] = () => Encode(null),
            ["struct-unset"] = () => Encode(new Struct { TypeID = 1 }),
            ["struct-one-unset"] = () =>
            {
                var s = new Struct();
                s.Alloc(1);
                Encode(s);
            },
            ["struct-many-unset"] = () =>
            {
                var s = new Struct();
                s.Alloc(2);
                s.Field(0) = new Uint(1);
                Encode(s);
            },
            ["alloc-negative"] = () => new Struct().Alloc(-1),
            ["field-after-alloc-zero"] = () =>
            {
                var s = new Struct();
                s.Alloc(0);
                s.Field(0);
            },
            ["field-out-of-range"] = () =>
            {
                var s = new Struct();
                s.Alloc(2);
                s.Field(2);
            },
            ["map-mismatch"] = () => Encode(new Map { Keys = [new Uint(1), new Uint(2)], Values = [new Uint(1)] }),
            ["ref-nil-type"] = () => Encode(new Ref { Dots = [new Index(1)] }),
            ["interface-nil-type"] = () => Encode(new Interface { Value = new Nil() }),
            ["interface-nil-value"] = () => Encode(new Interface { Type = new TypeSpecNil() }),
            ["array-nil-element"] = () => Encode(new WArray { Contents = [null!] }),
        };
        foreach (string line in Golden.Lines("statewire", "save_errors.txt"))
        {
            string[] f = Fields(line);
            Exception e = Assert.ThrowsAny<Exception>(cases[f[0]]);
            if (f[1].StartsWith("runtime error: index out of range", StringComparison.Ordinal))
            {
                // Index panics map to the natural .NET exception.
                Assert.IsType<IndexOutOfRangeException>(e);
                continue;
            }
            Assert.IsType<WireException>(e);
            Assert.Equal(f[1], e.Message);
        }
    }

    [Fact]
    public void StructFieldSlotsFollowGo()
    {
        var s = new Struct();
        Assert.Equal(1, s.Fields());
        s.Alloc(1);
        s.Field(0) = new Uint(3);
        Assert.Equal(new Uint(3), s.Field(7)); // One slot answers every index.
        s.Alloc(3);
        Assert.Equal(3, s.Fields());
        s.Alloc(1); // Leaves the slots alone.
        Assert.Equal(3, s.Fields());
        s.Alloc(0);
        Assert.Equal(0, s.Fields());
    }

    [Fact]
    public void ReaderDoesNotReadPastTheObject()
    {
        var ms = new MemoryStream();
        var w = new Writer(ms);
        Wire.Save(w, new WString(ByteString.FromString("abc")));
        Wire.SaveUint(w, 300);
        ms.WriteByte(0xEE);
        ms.Position = 0;
        var r = new Reader(ms);
        Assert.Equal(new WString(ByteString.FromString("abc")), Wire.Load(r));
        Assert.Equal(300UL, Wire.LoadUint(r));
        Assert.Equal(0xEE, ms.ReadByte());
    }

    [Fact]
    public void HugeCountsFailAtEndOfStream()
    {
        // A count Go would try to allocate (2^44 elements) fails on the
        // missing data instead of allocating.
        var ms = new MemoryStream();
        var w = new Writer(ms);
        Wire.SaveUint(w, 9);
        Wire.SaveUint(w, 1UL << 44);
        Wire.SaveUint(w, 2);
        Wire.SaveUint(w, 1);
        ms.Position = 0;
        Assert.Throws<EndOfStreamException>(() => Wire.Load(new Reader(ms)));
    }

    [Fact]
    public void DeepNestingThrowsInsteadOfOverflowing()
    {
        // 14 = Interface, then TypeSpecNil (5), then the value.
        byte[] deep = new byte[2_000_000];
        for (int i = 0; i < deep.Length; i += 2)
        {
            deep[i] = 14;
            deep[i + 1] = 5;
        }
        Assert.Throws<InsufficientExecutionStackException>(() => Wire.Load(new Reader(new MemoryStream(deep))));
    }

    /// <summary>A struct with scalar, string, array, and nested fields.</summary>
    internal static Struct SampleObject()
    {
        var inner = new Struct { TypeID = 7 };
        inner.Alloc(2);
        inner.Field(0) = new Int(-12345);
        inner.Field(1) = new Float64(3.5);
        var s = new Struct { TypeID = 42 };
        s.Alloc(5);
        s.Field(0) = new Uint(1UL << 40);
        s.Field(1) = new WString(ByteString.FromString("hello, wire"));
        s.Field(2) = new WArray { Contents = [new Uint(1), new Uint(200), new Uint(30000), new Uint(4)] };
        s.Field(3) = inner;
        s.Field(4) = new Ref { Root = 9, Dots = [new Index(2), new FieldName(ByteString.FromString("f"))], Type = new TypeID(3) };
        return s;
    }

    [Fact]
    public void SaveDoesNotAllocate()
    {
        Struct s = SampleObject();
        var ms = new MemoryStream(4096);
        var w = new Writer(ms);
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                ms.Position = 0;
                Wire.Save(w, s);
                Wire.Save(w, new Uint((ulong)i));
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void ReadUintDoesNotAllocate()
    {
        var ms = new MemoryStream();
        var w = new Writer(ms);
        for (int i = 0; i < 64; i++)
        {
            Wire.SaveUint(w, 1UL << i);
        }
        var r = new Reader(ms);
        ulong sum = 0;
        long bytes = Alloc.Min(() =>
        {
            ms.Position = 0;
            for (int i = 0; i < 64; i++)
            {
                sum += Wire.LoadUint(r);
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0UL, sum);
    }
}

/// <summary>The dump grammar of the file comment: print and parse.</summary>
internal static class WireDump
{
    public static string Dump(IObject? o)
    {
        var sb = new StringBuilder();
        DumpTo(sb, o);
        return sb.ToString();
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static void DumpTo(StringBuilder b, IObject? o)
    {
        CultureInfo ci = CultureInfo.InvariantCulture;
        switch (o)
        {
            case null:
                b.Append("<nil>");
                break;
            case Bool x:
                b.Append(x.Value ? "b:true" : "b:false");
                break;
            case Int x:
                b.Append("i:").Append(x.Value.ToString(ci));
                break;
            case Uint x:
                b.Append("u:").Append(x.Value.ToString(ci));
                break;
            case Float32 x:
                b.Append("f:").Append(BitConverter.SingleToUInt32Bits(x.Value).ToString("x8", ci));
                break;
            case Float64 x:
                b.Append("d:").Append(BitConverter.DoubleToUInt64Bits(x.Value).ToString("x16", ci));
                break;
            case Complex64 x:
                b.Append("c:").Append(BitConverter.SingleToUInt32Bits(x.Real).ToString("x8", ci)).Append(',')
                    .Append(BitConverter.SingleToUInt32Bits(x.Imag).ToString("x8", ci));
                break;
            case Complex128 x:
                b.Append("C:").Append(BitConverter.DoubleToUInt64Bits(x.Real).ToString("x16", ci)).Append(',')
                    .Append(BitConverter.DoubleToUInt64Bits(x.Imag).ToString("x16", ci));
                break;
            case Nil:
                b.Append("nil");
                break;
            case NoObjects:
                b.Append("none");
                break;
            case MultipleObjects m:
                b.Append("multi[");
                for (int i = 0; i < m.Items.Length; i++)
                {
                    if (i > 0)
                    {
                        b.Append(',');
                    }
                    DumpTo(b, m.Items[i]);
                }
                b.Append(']');
                break;
            case WString x:
                b.Append("s:").Append(Hex(x.Value.Span));
                break;
            case Ref x:
                DumpRef(b, x);
                break;
            case Slice x:
                b.Append("slice(").Append(x.Length.ToString(ci)).Append(',').Append(x.Capacity.ToString(ci)).Append(',');
                DumpRef(b, x.Ref);
                b.Append(')');
                break;
            case WArray x:
                b.Append("arr[");
                for (int i = 0; i < x.Contents.Length; i++)
                {
                    if (i > 0)
                    {
                        b.Append(',');
                    }
                    DumpTo(b, x.Contents[i]);
                }
                b.Append(']');
                break;
            case Map x:
                b.Append("map[");
                for (int i = 0; i < x.Keys.Length; i++)
                {
                    if (i > 0)
                    {
                        b.Append(',');
                    }
                    DumpTo(b, x.Keys[i]);
                    b.Append('=');
                    DumpTo(b, x.Values[i]);
                }
                b.Append(']');
                break;
            case Struct x:
                b.Append("struct(").Append(x.TypeID.ToString(ci)).Append(',');
                DumpTo(b, x.FieldsObject);
                b.Append(')');
                break;
            case Interface x:
                b.Append("iface(");
                DumpType(b, x.Type);
                b.Append(';');
                DumpTo(b, x.Value);
                b.Append(')');
                break;
            case WType x:
                b.Append("type(").Append(Hex(x.Name.Span));
                foreach (ByteString field in x.Fields)
                {
                    b.Append(';').Append(Hex(field.Span));
                }
                b.Append(')');
                break;
            default:
                throw new InvalidOperationException($"unknown object {o.GetType()}");
        }
    }

    private static void DumpRef(StringBuilder b, Ref r)
    {
        b.Append("ref(").Append(r.Root.ToString(CultureInfo.InvariantCulture)).Append(';');
        for (int i = 0; i < r.Dots.Length; i++)
        {
            if (i > 0)
            {
                b.Append(',');
            }
            switch (r.Dots[i])
            {
                case Index x:
                    b.Append('#').Append(x.Value.ToString(CultureInfo.InvariantCulture));
                    break;
                case FieldName x:
                    b.Append('.').Append(Hex(x.Value.Span));
                    break;
            }
        }
        b.Append(';');
        DumpType(b, r.Type);
        b.Append(')');
    }

    private static void DumpType(StringBuilder b, ITypeSpec? t)
    {
        switch (t)
        {
            case null:
                b.Append('-');
                break;
            case TypeID x:
                b.Append('t').Append(x.Value.ToString(CultureInfo.InvariantCulture));
                break;
            case TypeSpecPointer x:
                b.Append('*');
                DumpType(b, x.Type);
                break;
            case TypeSpecArray x:
                b.Append('[').Append(x.Count.ToString(CultureInfo.InvariantCulture)).Append(']');
                DumpType(b, x.Type);
                break;
            case TypeSpecSlice x:
                b.Append("[]");
                DumpType(b, x.Type);
                break;
            case TypeSpecMap x:
                b.Append("map(");
                DumpType(b, x.Key);
                b.Append(';');
                DumpType(b, x.Value);
                b.Append(')');
                break;
            case TypeSpecNil:
                b.Append("tnil");
                break;
        }
    }

    public static IObject? Parse(string s)
    {
        var p = new Parser(s);
        IObject? o = p.Obj();
        if (p.Pos != s.Length)
        {
            throw new FormatException($"trailing text at {p.Pos} in {s}");
        }
        return o;
    }

    private sealed class Parser(string s)
    {
        public int Pos;

        private bool Eat(string t)
        {
            if (string.CompareOrdinal(s, Pos, t, 0, t.Length) == 0)
            {
                Pos += t.Length;
                return true;
            }
            return false;
        }

        private void Expect(string t)
        {
            if (!Eat(t))
            {
                throw new FormatException($"want {t} at {Pos} in {s}");
            }
        }

        private string Take(Func<char, bool> ok)
        {
            int start = Pos;
            while (Pos < s.Length && ok(s[Pos]))
            {
                Pos++;
            }
            return s[start..Pos];
        }

        private static bool IsHex(char c) => char.IsAsciiHexDigitLower(c) || char.IsAsciiDigit(c);

        private ulong U64() => ulong.Parse(Take(char.IsAsciiDigit), CultureInfo.InvariantCulture);

        private ulong HexU64() => ulong.Parse(Take(IsHex), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

        private ByteString Bytes() => ByteString.FromOwned(Convert.FromHexString(Take(IsHex)));

        private IObject[] List(char close)
        {
            var items = new List<IObject>();
            while (!Eat(close.ToString()))
            {
                if (items.Count > 0)
                {
                    Expect(",");
                }
                items.Add(Obj()!);
            }
            return [.. items];
        }

        public IObject? Obj()
        {
            if (Eat("<nil>"))
            {
                return null;
            }
            if (Eat("b:"))
            {
                return new Bool(Eat("true") || !Eat("false"));
            }
            if (Eat("i:"))
            {
                return new Int(long.Parse(Take(c => c == '-' || char.IsAsciiDigit(c)), CultureInfo.InvariantCulture));
            }
            if (Eat("u:"))
            {
                return new Uint(U64());
            }
            if (Eat("f:"))
            {
                return new Float32(BitConverter.UInt32BitsToSingle((uint)HexU64()));
            }
            if (Eat("d:"))
            {
                return new Float64(BitConverter.UInt64BitsToDouble(HexU64()));
            }
            if (Eat("c:"))
            {
                float re = BitConverter.UInt32BitsToSingle((uint)HexU64());
                Expect(",");
                return new Complex64(re, BitConverter.UInt32BitsToSingle((uint)HexU64()));
            }
            if (Eat("C:"))
            {
                double re = BitConverter.UInt64BitsToDouble(HexU64());
                Expect(",");
                return new Complex128(re, BitConverter.UInt64BitsToDouble(HexU64()));
            }
            if (Eat("none"))
            {
                return NoObjects.Boxed;
            }
            if (Eat("nil"))
            {
                return new Nil();
            }
            if (Eat("multi["))
            {
                return new MultipleObjects(List(']'));
            }
            if (Eat("s:"))
            {
                return new WString(Bytes());
            }
            if (Eat("ref("))
            {
                return RefBody();
            }
            if (Eat("slice("))
            {
                var sl = new Slice { Length = U64() };
                Expect(",");
                sl.Capacity = U64();
                Expect(",ref(");
                sl.Ref = RefBody();
                Expect(")");
                return sl;
            }
            if (Eat("arr["))
            {
                return new WArray { Contents = List(']') };
            }
            if (Eat("map["))
            {
                var keys = new List<IObject>();
                var values = new List<IObject>();
                while (!Eat("]"))
                {
                    if (keys.Count > 0)
                    {
                        Expect(",");
                    }
                    keys.Add(Obj()!);
                    Expect("=");
                    values.Add(Obj()!);
                }
                return new Map { Keys = [.. keys], Values = [.. values] };
            }
            if (Eat("struct("))
            {
                ulong id = U64();
                Expect(",");
                IObject? fields = Obj();
                Expect(")");
                return new Struct(id, fields);
            }
            if (Eat("iface("))
            {
                ITypeSpec? t = Type();
                Expect(";");
                IObject? v = Obj();
                Expect(")");
                return new Interface { Type = t, Value = v };
            }
            if (Eat("type("))
            {
                var t = new WType { Name = Bytes() };
                var fields = new List<ByteString>();
                while (Eat(";"))
                {
                    fields.Add(Bytes());
                }
                Expect(")");
                t.Fields = [.. fields];
                return t;
            }
            throw new FormatException($"bad object at {Pos} in {s}");
        }

        private Ref RefBody()
        {
            var r = new Ref { Root = U64() };
            Expect(";");
            var dots = new List<IDot>();
            while (!Eat(";"))
            {
                if (dots.Count > 0)
                {
                    Expect(",");
                }
                if (Eat("#"))
                {
                    dots.Add(new Index((uint)U64()));
                }
                else
                {
                    Expect(".");
                    dots.Add(new FieldName(Bytes()));
                }
            }
            r.Dots = [.. dots];
            r.Type = Type();
            Expect(")");
            return r;
        }

        private ITypeSpec? Type()
        {
            if (Eat("-"))
            {
                return null;
            }
            if (Eat("tnil"))
            {
                return new TypeSpecNil();
            }
            if (Eat("t"))
            {
                return new TypeID(U64());
            }
            if (Eat("*"))
            {
                return new TypeSpecPointer { Type = Type() };
            }
            if (Eat("[]"))
            {
                return new TypeSpecSlice { Type = Type() };
            }
            if (Eat("["))
            {
                ulong n = U64();
                Expect("]");
                return new TypeSpecArray { Count = n, Type = Type() };
            }
            if (Eat("map("))
            {
                ITypeSpec? k = Type();
                Expect(";");
                ITypeSpec? v = Type();
                Expect(")");
                return new TypeSpecMap { Key = k, Value = v };
            }
            throw new FormatException($"bad type at {Pos} in {s}");
        }
    }
}
