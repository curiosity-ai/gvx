// Replays tests/golden/natblob (oracle/natgolden/nat_golden_test.go): the NAT
// table blobs of runsc --reproduce-nat and --reproduce-nftables and the RDMA
// netdev scan of runsc/sandbox, each in a fresh network namespace.

using System.Diagnostics;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using SandboxT = Gvx.Runsc.Sandbox.Sandbox;

namespace Gvx.Tests;

public sealed class SandboxNatGoldenTests
{
    // Keep identical to natScenarios in oracle/natgolden/nat_golden_test.go.
    private static readonly (string Name, string[] Setup, string Fn)[] Scenarios =
    [
        ("empty-legacy", [], "legacy"),
        ("rules-legacy", [
            "iptables-legacy -t nat -A POSTROUTING -o lo -j MASQUERADE",
            "iptables-legacy -t nat -A PREROUTING -p tcp --dport 80 -j DNAT --to-destination 10.0.0.2:8080",
            "iptables-legacy -t nat -N CUSTOM",
            "iptables-legacy -t nat -A OUTPUT -d 192.0.2.0/24 -j CUSTOM",
            "iptables-legacy -t nat -A CUSTOM -p udp -j REDIRECT --to-ports 5353",
        ], "legacy"),
        ("empty-nftables", [], "nftables"),
        ("rules-nftables", [
            "iptables-nft -t nat -A POSTROUTING -s 10.1.0.0/16 -j MASQUERADE",
            "iptables-nft -t nat -A PREROUTING -p tcp --dport 443 -j DNAT --to-destination 10.0.0.3:8443",
        ], "nftables"),
        ("legacy-wins", [
            "iptables-legacy -t nat -A POSTROUTING -o lo -j MASQUERADE",
            "iptables-nft -t nat -A POSTROUTING -s 10.1.0.0/16 -j MASQUERADE",
        ], "nftables"),
    ];

    [Fact]
    public void Scenarios_MatchGo()
    {
        if (!OperatingSystem.IsLinux() || Posix.Geteuid() != 0 || !File.Exists("/usr/sbin/iptables-legacy") || !File.Exists("/usr/sbin/iptables-nft"))
        {
            Assert.Skip("needs root on Linux and the iptables tools");
        }
        var b = new StringBuilder();
        foreach ((string name, string[] setup, string fn) in Scenarios)
        {
            b.Append($"scenario {name}\n");
            string res = "";
            // The thread leaves the test's network namespace and exits after.
            var t = new Thread(() => res = RunScenario(setup, fn));
            t.Start();
            t.Join();
            b.Append(res);
        }
        string[] want = Golden.Lines("natblob", "scenarios.txt").ToArray();
        string[] got = b.ToString().TrimEnd('\n').Split('\n');
        for (int i = 0; i < Math.Max(want.Length, got.Length); i++)
        {
            Assert.True(i < want.Length && i < got.Length && want[i] == got[i], $"line {i}: want {(i < want.Length ? want[i] : "<none>")}, got {(i < got.Length ? got[i] : "<none>")}");
        }
    }

    private static string RunScenario(string[] setup, string fn)
    {
        var b = new StringBuilder();
        long r = Posix.RawSyscall6(Sysno.Unshare, 0x40000000 /* CLONE_NEWNET */, 0, 0, 0, 0, 0);
        if (r < 0)
        {
            return $"unshare: {HostErrno.FromResult(r).HostMessage()}\n";
        }
        foreach (string c in setup)
        {
            string[] f = c.Split(' ');
            (int code, byte[] output) = Run(f[0], f[1..]);
            if (code != 0)
            {
                b.Append($"setup {GoText.Quote(c)}: exit status {code} {Encoding.UTF8.GetString(output)}\n");
            }
        }
        try
        {
            using FileStream? file = fn == "legacy" ? SandboxT.WriteNATBlob() : SandboxT.CheckNftables();
            if (file is null)
            {
                b.Append("blob nil\n");
            }
            else
            {
                var ms = new MemoryStream();
                file.CopyTo(ms);
                byte[] data = ms.ToArray();
                b.Append($"blob {data.Length} {Convert.ToHexStringLower(data)}\n");
            }
        }
        catch (Gvx.Runsc.RunscException e)
        {
            b.Append($"err {e.Message}\n");
        }
        (int lcode, byte[] lout) = Run("iptables-legacy", ["-t", "nat", "-S"]);
        b.Append($"after {(lcode == 0 ? "<nil>" : $"exit status {lcode}")} {GoText.Quote(lout)}\n");
        HashSet<string>? devs = SandboxT.RdmaNetdevs();
        string names = devs is null ? "" : string.Join(' ', devs.Order(StringComparer.Ordinal));
        b.Append($"rdma nil={(devs is null ? "true" : "false")} [{names}] err=<nil>\n");
        return b.ToString();
    }

    private static (int Code, byte[] Output) Run(string name, string[] args)
    {
        var psi = new ProcessStartInfo(name) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        using Process p = Process.Start(psi)!;
        var ms = new MemoryStream();
        Task err = p.StandardError.ReadToEndAsync();
        p.StandardOutput.BaseStream.CopyTo(ms);
        err.Wait();
        p.WaitForExit();
        return (p.ExitCode, ms.ToArray());
    }
}
