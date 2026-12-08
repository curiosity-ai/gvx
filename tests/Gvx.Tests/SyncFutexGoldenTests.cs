// Replays tests/golden/syncfutex/windows.txt: the waiter bookkeeping of
// pkg/sync/futex_windows.go, which oracle/golden_syncfutex.go builds on Linux
// with runOSShadow. The bookkeeping is portable, so it runs on every host.

using System.Globalization;
using Gvx.Sync;

namespace Gvx.Tests;

public sealed class SyncFutexGoldenTests
{
    [Fact]
    public void WindowsBookkeepingMatchesGo()
    {
        // Distinct fake addresses: the bookkeeping never dereferences them. The
        // high bits keep them apart from the addresses other tests wait on.
        nint[] words = [unchecked((nint)0x7f0000001000L), unchecked((nint)0x7f0000001004L), unchecked((nint)0x7f0000001100L), unchecked((nint)0x7f0000002000L)];
        string State(int i)
        {
            (long waiters, long wakes) = FutexWaiters.State(words[i]);
            return waiters == 0 && wakes == 0 ? "-" : $"{waiters}/{wakes}";
        }
        var got = new List<string>();
        string[] lines = Golden.Lines("syncfutex", "windows.txt");
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            int i = int.Parse(f[1], CultureInfo.InvariantCulture);
            switch (f[0])
            {
                case "reg":
                    FutexWaiters.Register(words[i]);
                    got.Add($"reg {i} {State(i)}");
                    break;
                case "unreg":
                    FutexWaiters.Unregister(words[i]);
                    got.Add($"unreg {i} {State(i)}");
                    break;
                case "claim":
                    got.Add($"claim {i} {(FutexWaiters.ClaimWake(words[i]) ? "true" : "false")} {State(i)}");
                    break;
                case "issue":
                    long c = long.Parse(f[2], CultureInfo.InvariantCulture);
                    got.Add($"issue {i} {c} {FutexWaiters.IssueWake(words[i], c)} {State(i)}");
                    break;
                default:
                    Assert.Fail("unknown op " + f[0]);
                    break;
            }
        }
        Assert.Equal(lines, got);
        Assert.Equal(600, got.Count);
    }
}
