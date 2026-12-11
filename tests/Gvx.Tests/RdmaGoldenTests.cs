// Differential tests for pkg/rdma. They replay tests/golden/rdma from
// oracle/golden_rdma.go: each scenario rebuilds the printed fake sysfs tree
// in a temporary directory, runs Collect, and compares the snapshot JSON or
// the error text; load.txt checks Load.

using System.Text;
using Gvx.Rdma;
using RdmaPkg = Gvx.Rdma.Rdma;

namespace Gvx.Tests;

public sealed class RdmaGoldenTests : IDisposable
{
    private string? _tmpDir;

    // SysfsIO uses Linux system calls, so only the Linux tests make the
    // directory.
    private string Tmp
    {
        get
        {
            if (_tmpDir is null)
            {
                string t = Path.Combine(Path.GetTempPath(), "rdma_test_" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(t);
                _tmpDir = SysfsIO.EvalSymlinks(t);
            }
            return _tmpDir;
        }
    }

    public void Dispose()
    {
        if (_tmpDir is not null)
        {
            Directory.Delete(_tmpDir, recursive: true);
        }
    }

    private static byte[] Hex(string h) => h == "-" ? [] : Convert.FromHexString(h);

    [Fact]
    public void CollectGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "pkg/rdma reads Linux sysfs, and the port's SysfsIO uses Linux system calls");
        string[] lines = Golden.Lines("rdma", "collect.txt");
        int i = 0;
        int scenarios = 0;
        while (i < lines.Length)
        {
            string[] head = lines[i++].Split(' ');
            Assert.Equal("scenario", head[0]);
            string root = Path.Combine(Tmp, "s" + head[1]);
            Directory.CreateDirectory(root);
            string uvLine = lines[i++];
            var specs = new List<UverbsSpec>();
            if (uvLine != "uverbs -")
            {
                foreach (string u in uvLine["uverbs ".Length..].Split(' '))
                {
                    string[] p = u.Split(':');
                    specs.Add(new UverbsSpec(p[0], long.Parse(p[1]), long.Parse(p[2])));
                }
            }
            while (!lines[i].StartsWith("result ", StringComparison.Ordinal))
            {
                List<string> t = GoTokens.Split(lines[i++]);
                string p = Path.Combine(root, t[1]);
                switch (t[0])
                {
                    case "d":
                        Directory.CreateDirectory(p);
                        break;
                    case "f":
                        File.WriteAllBytes(p, Hex(t[2]));
                        break;
                    case "l":
                        File.CreateSymbolicLink(p, t[2]);
                        break;
                    default:
                        throw new InvalidDataException(lines[i - 1]);
                }
            }
            string got;
            try
            {
                Snapshot? s = RdmaPkg.Collect(root, specs);
                got = s is null ? "result ok null" : "result ok " + Encoding.UTF8.GetString(s.Marshal());
                if (s is not null)
                {
                    string dst = Path.Combine(root, "out", "snap.json");
                    s.Save(dst);
                    Assert.Equal(s.Marshal(), File.ReadAllBytes(dst));
                    Assert.Equal(s.Marshal(), Snapshot.Load(dst)!.Marshal());
                }
            }
            catch (IOException e)
            {
                got = "result err " + e.Message.Replace(root, "$ROOT", StringComparison.Ordinal);
            }
            Assert.Equal(lines[i++], got);
            Assert.Equal("end", lines[i++]);
            scenarios++;
        }
        Assert.Equal(70, scenarios);
    }

    [Fact]
    public void LoadGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "pkg/rdma reads Linux sysfs, and the port's SysfsIO uses Linux system calls");
        string[] lines = Golden.Lines("rdma", "load.txt");
        for (int k = 0; k < lines.Length - 1; k++)
        {
            string line = lines[k];
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string input = GoTokens.Unquote(line["load ".Length..arrow]);
            string p = Path.Combine(Tmp, $"load{k}.json");
            File.WriteAllBytes(p, Encoding.UTF8.GetBytes(input));
            string got;
            try
            {
                Snapshot? s = Snapshot.Load(p);
                got = s is null ? "nil" : "ok " + Encoding.UTF8.GetString(s.Marshal());
            }
            catch (IOException e)
            {
                got = "err " + e.Message.Replace(Tmp, "$ROOT", StringComparison.Ordinal);
            }
            Assert.Equal(line, $"{line[..arrow]} => {got}");
        }
        Assert.Equal(lines[^1], $"missing => {(Snapshot.Load(Path.Combine(Tmp, "missing.json")) is null ? "true" : "false")} <nil>");
    }

    [Fact]
    public void NamePredicates()
    {
        Assert.True(Snapshot.SafeName("mlx5_0"));
        Assert.False(Snapshot.SafeName("a\n"));
        Assert.False(Snapshot.SafeName(".x"));
        Assert.True(Snapshot.IsBDF("0000:0c:00.0"));
        Assert.True(Snapshot.IsBDF("10000:0c:00.7"));
        Assert.False(Snapshot.IsBDF("0000:0c:00.8"));
        Assert.False(Snapshot.IsBDF("0000:0c:00.0\n"));
    }
}
