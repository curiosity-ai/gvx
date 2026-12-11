using System.Buffers;
using System.Text;

namespace Gvx.Tests;

/// <summary>Spot checks of Gvx.GoText against outputs of Go's fmt, strconv, and encoding/json.</summary>
public sealed class GoTextTests
{
    [Fact]
    public void QuoteMatchesStrconv()
    {
        Assert.Equal("\"a\\\"b\\\\c\\n\\x01\\x7f é \\u00a0\\u200b😀\"", GoText.Quote("a\"b\\c\n\u0001\u007f é \u00a0\u200b😀"));
        Assert.Equal("\"\\xff\\xfeok\"", GoText.Quote([0xff, 0xfe, (byte)'o', (byte)'k']));
        Assert.Equal("\"ab\"", GoText.Quote("abc"u8, 2));
        Assert.Equal("'\\''", GoText.QuoteRune('\''));
        Assert.Equal("'\\xff'", GoText.QuoteRuneBytes([0xff]));
    }

    [Fact]
    public void JsonEscapingMatchesEncodingJson()
    {
        var w = new ArrayBufferWriter<byte>();
        GoText.AppendJsonString(w, [(byte)'<', (byte)'&', 0xff, 0xe2, 0x80, 0xa8, (byte)'\t', 0x01]);
        // Go 1.27 writes a raw U+FFFD for an invalid byte.
        Assert.Equal("\"\\u003c\\u0026" + (char)0xFFFD + "\\u2028\\t\\u0001\"", Encoding.UTF8.GetString(w.WrittenSpan));
        // json.Marshal(string([]byte{'a', 0xff, '<', 0xe2, 0x80, 0xa8, 0x7f})) in Go 1.27.
        var sb2 = new StringBuilder();
        GoText.AppendJsonString(sb2, [(byte)'a', 0xff, (byte)'<', 0xe2, 0x80, 0xa8, 0x7f]);
        Assert.Equal("\"a" + (char)0xFFFD + "\\u003c\\u2028\u007f\"", sb2.ToString());
        var sb = new StringBuilder();
        GoText.AppendJsonString(sb, "é\"\ud800");
        Assert.Equal("\"é\\\"\\ufffd\"", sb.ToString());
    }

    [Fact]
    public void NumbersMatchFmtAndStrconv()
    {
        // fmt.Println(1e6, 1e20, 1e21, 123456789.0) prints 1e+06 1e+20 1e+21 1.23456789e+08.
        Assert.Equal("1e+06", GoText.FormatFloatV(1e6));
        Assert.Equal("1e+20", GoText.FormatFloatV(1e20));
        Assert.Equal("1e+21", GoText.FormatFloatV(1e21));
        Assert.Equal("1.23456789e+08", GoText.FormatFloatV(123456789.0));
        Assert.Equal("123456", GoText.FormatFloatV(123456));
        Assert.Equal("1.5e-05", GoText.FormatFloatV(1.5e-5));
        Assert.Equal("0.1", GoText.FormatFloatV(0.1f, 32));
        Assert.Equal("-0", GoText.FormatFloatV(-0.0));
        Assert.Equal("1000000", GoText.FormatFloat(1e6, 'f', 64));
        Assert.Equal("1e+06", GoText.FormatFloat(1e6, 'e', 64));
        Assert.Equal("(1-2i)", GoText.FormatComplex(new System.Numerics.Complex(1, -2)));
        Assert.Equal("0x1f", GoText.Hx(31));
        Assert.Equal("[a b]", GoText.List(["a", "b"]));
        Assert.True(GoText.TryParseUint("0x_1f", out ulong v, out _));
        Assert.Equal(31ul, v);
        Assert.False(GoText.TryParseUint("1_", out _, out string? err));
        Assert.Equal("strconv.ParseUint: parsing \"1_\": invalid syntax", err);
        Assert.Equal(-42, GoText.ParseInt("-0x2a", 0));
        var e = Assert.Throws<GoNumError>(() => GoText.ParseInt("99999999999999999999", 10));
        Assert.True(e.IsRange);
        Assert.Equal("strconv.ParseInt: parsing \"99999999999999999999\": value out of range", e.Message);
        Assert.False(GoText.TryParseUint("18446744073709551616"u8, 10, out ulong max));
        Assert.Equal(ulong.MaxValue, max);
        Assert.True(GoText.TryParseInt("+17"u8, 8, out long oct));
        Assert.Equal(15, oct);
        Span<Range> fields = stackalloc Range[4];
        Assert.Equal(3, GoText.Fields(" a\tbc  d\n"u8, fields));
        Assert.Equal(1..2, fields[0]);
        Assert.True(GoText.TryParseFloat("0x1p-2", out double f, out _));
        Assert.Equal(0.25, f);
        Assert.Equal(4, GoText.RuneCount("aé😀b"));
        Assert.Equal(3, GoText.RuneCount([0xff, (byte)'a', 0xc3]));
    }
}
