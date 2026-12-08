// Replays tests/golden/syscalls (oracle/syscallsgolden/syscalls_golden_test.go):
// the syscall tables of pkg/sentry/syscalls/linux, and scenario scripts that
// issue real syscalls through the ported table against the C# kernel.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Kernel;
using SyscallsLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Tests;

public sealed class SyscallsGoldenTests
{
    private static string Quote(string s) => GoText.Quote(s);

    private static string QuoteList(string[]? urls) =>
        "[" + string.Join(' ', (urls ?? []).Select(Quote)) + "]";

    [Fact]
    public void TableMatchesGo()
    {
        SyscallsLinux.Bind();
        var outp = new List<string>();
        foreach (var (st, name) in new[] { (SyscallsLinux.AMD64, "amd64"), (SyscallsLinux.ARM64, "arm64") })
        {
            outp.Add($"table {name} audit=0x{st.AuditNumber.ToString("x", CultureInfo.InvariantCulture)}");
            foreach (var (n, sc) in st.Table.OrderBy(kv => kv.Key))
            {
                outp.Add(string.Create(CultureInfo.InvariantCulture,
                    $"{n} {sc.Name} {(int)sc.SupportLevel} {Quote(sc.Note)} {QuoteList(sc.URLs)}"));
                Assert.NotNull(sc.Fn);
            }
            foreach (var (a, n) in st.Emulate.OrderBy(kv => kv.Key))
            {
                outp.Add(string.Create(CultureInfo.InvariantCulture, $"emulate 0x{a:x} {n}"));
            }
        }
        Assert.Equal(Golden.Lines("syscalls", "table.txt"), outp);
    }
}
