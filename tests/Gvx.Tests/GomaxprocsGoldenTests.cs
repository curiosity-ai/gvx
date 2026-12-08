// Replays tests/golden/gomaxprocs, produced by oracle/golden_gomaxprocs.go.

using System.Globalization;
using GomaxprocsPkg = Gvx.Gomaxprocs.Gomaxprocs;

namespace Gvx.Tests;

[Collection(CpuidLogCollection.Name)]
public sealed class GomaxprocsGoldenTests
{
    [Fact]
    public void MatchesGo()
    {
        long runtime = 4;
        Func<long, long> saved = GomaxprocsPkg.Runtime;
        GomaxprocsPkg.Runtime = n =>
        {
            long old = runtime;
            if (n >= 1)
            {
                runtime = n;
            }
            return old;
        };
        GomaxprocsPkg.Reset();
        using var capture = new CpuidGolden.LogCapture();
        try
        {
            foreach (string line in Golden.Lines("gomaxprocs", "ops.txt"))
            {
                List<string> f = GoTokens.Split(line);
                long n = long.Parse(f[1], CultureInfo.InvariantCulture);
                switch (f[0])
                {
                    case "add":
                        GomaxprocsPkg.Add(n);
                        break;
                    case "setbase":
                        GomaxprocsPkg.SetBase(n);
                        break;
                    case "external":
                        runtime = n;
                        break;
                }
                var warnings = new List<string>();
                while (capture.Next() is { } m)
                {
                    if (m.StartsWith("Warning ", StringComparison.Ordinal))
                    {
                        string w = m["Warning ".Length..];
                        int i = w.IndexOf(":\n", StringComparison.Ordinal);
                        warnings.Add(Cpuid.GoText.Quote(i >= 0 ? w[..i] : w));
                    }
                }
                string want = line[(line.IndexOf('[', StringComparison.Ordinal))..];
                Assert.Equal($"{f[0]} {f[1]} {f[2]} {f[3]} {want}",
                    $"{f[0]} {f[1]} {GomaxprocsPkg.Base()} {runtime} [{string.Join(' ', warnings)}]");
            }
        }
        finally
        {
            GomaxprocsPkg.Runtime = saved;
            GomaxprocsPkg.Reset();
        }
    }
}
