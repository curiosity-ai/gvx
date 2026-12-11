// Tests for Gvx.Sentry.HostCpu. maxValueInLinuxBitmap is unexported in Go, so
// the expected values follow strconv.ParseUint and unicode.IsDigit by hand.

using System.Text;
using Gvx.Sentry;

namespace Gvx.Tests;

public sealed class HostCpuTests
{
    [Theory]
    [InlineData("0-3\n", 3UL)]
    [InlineData("0\n", 0UL)]
    [InlineData("  0-1,4-127 \t\n", 127UL)]
    [InlineData("0,2,5", 5UL)]
    [InlineData("18446744073709551615", ulong.MaxValue)]
    public void ParsesPossibleCpuLists(string s, ulong want) =>
        Assert.Equal(want, HostCpu.MaxValueInLinuxBitmap(Encoding.UTF8.GetBytes(s)));

    [Theory]
    [InlineData("", "strconv.ParseUint: parsing \"\": invalid syntax")]
    [InlineData("0-", "strconv.ParseUint: parsing \"\": invalid syntax")]
    [InlineData("18446744073709551616", "strconv.ParseUint: parsing \"18446744073709551616\": value out of range")]
    // Arabic-Indic digits pass unicode.IsDigit but not ParseUint.
    [InlineData("0-\u0663", "strconv.ParseUint: parsing \"\u0663\": invalid syntax")]
    // Go slices one byte past the start of a multibyte non-digit rune.
    [InlineData("1\u00e97", "strconv.ParseUint: parsing \"\\xa97\": invalid syntax")]
    public void ReportsGoErrors(string s, string message) =>
        Assert.Equal(message, Assert.ThrowsAny<FormatException>(() => HostCpu.MaxValueInLinuxBitmap(Encoding.UTF8.GetBytes(s))).Message);

    [Fact]
    public void HostValuesAreConsistent()
    {
        uint max = HostCpu.MaxPossibleCPU();
        Assert.True(max + 1 >= 1);
        Assert.True(HostCpu.GetCPU() <= Math.Max(max, (uint)Environment.ProcessorCount * 64));
    }
}
