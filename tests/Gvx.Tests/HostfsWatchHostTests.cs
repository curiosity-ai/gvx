// Replays the host golden step hostfswatch (oracle/hostgolden/hostfswatch.go,
// which runs oracle/hostfswatchshadow/driver.go over the real Go hostfs on
// this machine): the inotify script of oracle/golden_hostfs.go over a tree
// that every host can build, so the host watcher runs on the host's own
// backend. On macOS it pins the kqueue backend (WatcherDarwin.cs), on Windows
// the ReadDirectoryChangesW backend (WatcherWindows.cs), and on Linux the
// poll backend. HostfsTestState runs the commands.

namespace Gvx.Tests;

public class HostfsWatchHostTests
{
    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void WatchScriptMatchesGo()
    {
        string[] want = HostGolden.Lines("hostfswatch");
        var st = new HostfsTestState();
        var mismatches = new List<string>();
        try
        {
            for (int i = 0; i < want.Length; i++)
            {
                string cmd = want[i][..want[i].IndexOf(" => ", StringComparison.Ordinal)];
                string got = $"{cmd} => {st.Run(cmd)}";
                if (got != want[i])
                {
                    mismatches.Add($"line {i + 1}\n  want: {want[i]}\n  got:  {got}");
                }
            }
        }
        finally
        {
            st.Close();
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches) + $"\n({mismatches.Count} mismatches)");
    }
}
