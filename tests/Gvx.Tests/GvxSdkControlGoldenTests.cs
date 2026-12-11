// Replays tests/golden/gvxsdk/control.txt, which oracle/gvxsdkgolden
// (control_golden_test.go) writes from the real pkg/gvx: the pure helpers of
// the control handlers and the seccomp rules that control listeners add to
// the embedding process. The handlers themselves run in the whole-system
// control cases of GvxBootE2ETests.

using System.Net.Sockets;
using System.Text;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Sdk;
using Xunit;

namespace Gvx.Tests;

public sealed class GvxSdkControlGoldenTests
{
    private static string Q(IReadOnlyList<string>? l) => "[" + string.Join(' ', (l ?? []).Select(GoText.Quote)) + "]";

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void ControlGolden()
    {
        Assert.SkipUnless(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64, "the golden holds linux/amd64 system call numbers");
        var b = new StringBuilder();
        using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        var ln = new NetListener(sock);
        foreach ((string name, Config cfg) in new[]
        {
            ("control", new Config { NetworkMode = NetworkMode.None, ControlListener = ln }),
            ("control-attach", new Config { NetworkMode = NetworkMode.None, ControlListener = ln, AllowVolumeAttach = true }),
            ("checkpoint-bind-attach", new Config { NetworkMode = NetworkMode.None, CheckpointListener = ln, AllowBindAttach = true }),
        })
        {
            b.Append($"embedder {name}\n{GvxSdk.EmbedderRules(cfg, false, false)}\n");
        }
        foreach (string goos in (string[])["linux", "android", "darwin", "windows"])
        {
            foreach (bool locked in (bool[])[false, true])
            {
                foreach (bool allow in (bool[])[false, true])
                {
                    b.Append($"attach {goos} locked={B(locked)} allow={B(allow)} bind={B(GvxSdk.SupportsBindAttach(goos, locked, allow))} volume={B(GvxSdk.SupportsVolumeAttach(goos, locked, allow))}\n");
                }
            }
        }
        foreach ((string[]? bs, string[]? ov) in new (string[]?, string[]?)[]
        {
            (null, null),
            (["A=1", "B=2", "noeq"], ["B=3", "C=4", "=x", "bad", "A="]),
            (["A=1", "A=2"], ["A=3"]),
        })
        {
            b.Append($"mergeenv {Q(bs)} {Q(ov)} -> {Q(GvxSdk.MergeExecEnv(bs, ov))}\n");
        }
        foreach (string n in (string[])["a/b", "/a/b/", "./a", ".", "", "/", "a/../b", "..", "a\\..\\b", "a\\b", "a//b/./c", "...", "a/..b"])
        {
            bool ok = Sandbox.CleanRelativeTarName(n, out string got);
            b.Append($"tarname {GoText.Quote(n)} -> {GoText.Quote(got)} {B(ok)}\n");
        }
        List<string>?[] addrSets = [null, [], ["127.0.0.1"], ["10.0.0.1", "::1"], ["localhost"], ["", "fe80::1%eth0"], ["0.0.0.0"], ["::ffff:127.0.0.1"], ["bogus"]];
        foreach (List<string>? set in addrSets)
        {
            b.Append($"bindaddrs {Q(set)} loopback={B(GvxSdk.HasLoopbackBindAddr(set))} nonloopback={B(GvxSdk.HasNonLoopbackBindAddr(set))}");
            foreach (string ip in (string[])["", "127.0.0.1", "::1", "10.0.0.1", "::ffff:10.0.0.1", "fe80::1%eth0", "x"])
            {
                b.Append($" {GoText.Quote(ip)}={B(GvxSdk.DynamicBindAddrAllowed(set, ip))}");
            }
            b.Append('\n');
        }
        foreach (string spec in (string[])["", "  ", "8080", "8080/tcp", "8080/udp", "8080/sctp", "0", "99999", "x", "127.0.0.1:8080:80", "127.0.0.1:8080:80/tcp", "8080:80/udp",
            "unix:/tmp/h.sock", "unix:/tmp/h.sock:2375", "unix:/tmp/h.sock:unix:/run/g.sock", "unix:", "unix:  ", "unix:rel.sock", "unix:~/h.sock", "2375:unix:/run/d.sock", "a:b:c:d:e"])
        {
            try
            {
                PortForwardRule r = GvxSdk.ParsePortRemoveQueryWith(spec, "/work", "/home/u", false);
                b.Append($"portremove {GoText.Quote(spec)} -> {{Proto:{r.Proto} HostIP:{r.HostIP} HostPort:{r.HostPort} GuestIP:{r.GuestIP} GuestPort:{r.GuestPort} HostSocket:{r.HostSocket} GuestSocket:{r.GuestSocket}}}\n");
            }
            catch (GvxException e)
            {
                b.Append($"portremove {GoText.Quote(spec)} -> error {e.Message}\n");
            }
        }
        foreach (string s in (string[])["", " ", "9", "SIGTERM", "term", "sigkill", " HUP ", "0", "65", "-1", "64", "SIGBOGUS", "+5", "WINCH", "SIGRTMIN"])
        {
            b.Append(GvxSdk.TryParseLinuxSignal(s, out long sig, out string? err) ? $"signal {GoText.Quote(s)} -> {sig}\n" : $"signal {GoText.Quote(s)} -> error {err}\n");
        }
        var ev = new SandboxEvent { Type = "exec", Action = "start", Attributes = new Dictionary<string, string> { ["pid"] = "7", ["argv"] = "a b" } };
        List<string>?[] filters = [null, [], ["exec"], ["mount"], ["type=exec"], ["TYPE = exec"], ["type=mount", "type=exec"], ["type=exec", "action=exit"], ["action=start", "pid=7"],
            ["pid=8"], ["missing=1"], ["=x"], [" ", "exec"], ["Pid=7"], ["action = start ", "type=exec"]];
        foreach (List<string>? f in filters)
        {
            b.Append($"filter {Q(f)} -> {B(GvxSdk.MatchesEventFilters(ev, f))}\n");
        }

        string[] want = Golden.Lines("gvxsdk", "control.txt");
        string[] got2 = b.ToString().TrimEnd('\n').Split('\n');
        for (int i = 0; i < Math.Min(want.Length, got2.Length); i++)
        {
            if (OperatingSystem.IsWindows() && want[i].StartsWith("portremove ", StringComparison.Ordinal) && want[i].Contains("unix:", StringComparison.Ordinal))
            {
                // The oracle ran on Linux; Windows filepath rules make host socket paths differ, as in Go on Windows.
                continue;
            }
            Assert.Equal(want[i], got2[i]);
        }
        Assert.Equal(want.Length, got2.Length);
    }
}
