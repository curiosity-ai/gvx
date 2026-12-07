using System.Text;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/{cleanup,pool,linewriter} (pkg/cleanup, pkg/pool, pkg/linewriter).</summary>
public sealed class SmallUtilGoldenTests
{
    [Fact]
    public void CleanupReplaysGoScenarios()
    {
        int n = 0;
        foreach (string line in Golden.Lines("cleanup", "trace.txt"))
        {
            string[] parts = line.Split(" => ");
            var ran = new List<string>();
            Action Mk(string id) => () => ran.Add(id);
            var cu = new Cleanup();
            var released = new Queue<Action>();
            foreach (string op in parts[0].Split(' '))
            {
                switch (op[0])
                {
                    case 'm': cu = Cleanup.Make(Mk(op[1..])); break;
                    case 'a': cu.Add(Mk(op[1..])); break;
                    case 'c': cu.Clean(); break;
                    case 'r': released.Enqueue(cu.Release()); break;
                    case 'x': released.Dequeue()(); break;
                    default: Assert.Fail($"unknown op {op}"); break;
                }
            }
            string got = ran.Count == 0 ? "-" : string.Join(',', ran);
            Assert.True(parts[1] == got, $"{line}\n got {got}");
            n++;
        }
        Assert.Equal(300, n);
    }

    [Fact]
    public void CleanupDisposeCleans()
    {
        int calls = 0;
        using (var cu = new Cleanup(() => calls++))
        {
            cu.Add(() => calls += 10);
        }
        Assert.Equal(11, calls);
    }

    [Fact]
    public void PoolReplaysGoTrace()
    {
        Pool? p = null;
        int n = 0;
        foreach (string line in Golden.Lines("pool", "trace.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "new": p = new Pool { Start = ulong.Parse(f[1]), Limit = ulong.Parse(f[2]) }; break;
                case "put": p!.Put(ulong.Parse(f[1])); break;
                case "get":
                {
                    bool ok = p!.TryGet(out ulong v);
                    string got = $"get {v} {(ok ? "true" : "false")}";
                    Assert.True(line == got, $"want {line}\n got {got}");
                    break;
                }
                default: Assert.Fail($"unknown line {line}"); break;
            }
            n++;
        }
        Assert.Equal(4020, n);
    }

    [Fact]
    public void LinewriterReplaysGoTrace()
    {
        var emitted = new StringBuilder();
        var w = Linewriter.Writer.NewWriter(p => emitted.Append(p.IsEmpty ? "e -" : "e " + Convert.ToHexStringLower(p)).Append('\n'));
        var got = new StringBuilder();
        string[] lines = Golden.Lines("linewriter", "trace.txt");
        foreach (string line in lines)
        {
            if (!line.StartsWith("w ", StringComparison.Ordinal))
            {
                continue;
            }
            string h = line[2..];
            byte[] b = h == "-" ? [] : Convert.FromHexString(h);
            got.Append(line).Append('\n');
            emitted.Clear();
            int n = w.Write(b);
            got.Append(emitted).Append("n ").Append(n).Append('\n');
        }
        Assert.Equal(string.Join('\n', lines) + "\n", got.ToString());
    }
}
