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
        Assert.Equal("\"\\u003c\\u0026\\ufffd\\u2028\\t\\u0001\"", Encoding.UTF8.GetString(w.WrittenSpan));
        var sb = new StringBuilder();
        GoText.AppendJsonString(sb, "é\"\ud800");
        Assert.Equal("\"é\\\"\\ufffd\"", sb.ToString());
    }

    [Fact]
    public void NumbersMatchFmtAndStrconv()
    {
        Assert.Equal("1e+21", GoText.FormatFloat(1e21));
        Assert.Equal("1.5e-05", GoText.FormatFloat(1.5e-5));
        Assert.Equal("0.1", GoText.FormatFloat(0.1f, 32));
        Assert.Equal("(1-2i)", GoText.FormatComplex(new System.Numerics.Complex(1, -2)));
        Assert.Equal("0x1f", GoText.Hx(31));
        Assert.Equal("[a b]", GoText.List(["a", "b"]));
        Assert.True(GoText.TryParseUint("0x_1f", out ulong v, out _));
        Assert.Equal(31ul, v);
        Assert.False(GoText.TryParseUint("1_", out _, out string? err));
        Assert.Equal("strconv.ParseUint: parsing \"1_\": invalid syntax", err);
        Assert.True(GoText.TryParseFloat("0x1p-2", out double f, out _));
        Assert.Equal(0.25, f);
        Assert.Equal(4, GoText.RuneCount("aé😀b"));
        Assert.Equal(3, GoText.RuneCount([0xff, (byte)'a', 0xc3]));
    }
}
