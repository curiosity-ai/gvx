// Replays tests/golden/runscflag, produced by oracle/golden_runscflag.go.

using Gvx.Runsc;

namespace Gvx.Tests;

public sealed class RunscFlagGoldenTests
{
    /// <summary>The same custom value as the oracle's flagList.</summary>
    private sealed class FlagList(params string[] items) : Flag.IValue
    {
        private readonly List<string> _items = [.. items];

        public string String() => string.Join(',', _items);

        public Exception? Set(string s)
        {
            if (s == "bad")
            {
                return new InvalidOperationException("bad list item");
            }
            _items.Add(s);
            return null;
        }
    }

    private static FlagSet NewSet(StringWriter output, string name)
    {
        var fs = Flag.NewFlagSet(name, Flag.ContinueOnError);
        fs.SetOutput(output);
        fs.Bool("b", false, "a bool");
        fs.Bool("verbose", true, "be `loud`\nsecond line");
        fs.Int("n", 7, "a count");
        fs.Int64("big", 0, "a big `N` number");
        fs.Uint("u", 3, "unsigned");
        fs.Uint64("u64", 0, "unsigned 64");
        fs.String("s", "def", "a string");
        fs.String("empty", "", "an empty string with ` one quote");
        fs.Float64("f", 1.5, "a float");
        fs.Float64("tiny", 0.00001, "small");
        fs.Duration("d", 2_000_000_000, "a duration");
        fs.Duration("z", 0, "a zero duration");
        fs.Var(new FlagList("x"), "list", "a list");
        return fs;
    }

    [Fact]
    public void MatchesGo()
    {
        string[] lines = Golden.Lines("runscflag", "parse.txt");
        int cases = 0;
        for (int li = 0; li < lines.Length; li++)
        {
            List<string> f = GoTokens.Split(lines[li]);
            switch (f[0])
            {
                case "case":
                {
                    cases++;
                    var output = new StringWriter { NewLine = "\n" };
                    FlagSet fs = NewSet(output, f[1]);
                    string[] args = f[2].Length == 0 ? [] : f[2].Split('\0');
                    Exception? err = fs.Parse(args);
                    var vals = new List<string>();
                    var set = new List<string>();
                    fs.VisitAll(x => vals.Add(x.Name + "=" + x.Value.String()));
                    fs.Visit(x => set.Add(x.Name));
                    Assert.Equal(string.Join('|', f[3..]),
                        string.Join('|', err?.Message ?? "nil", string.Join('\0', fs.Args()), string.Join(' ', vals), string.Join(' ', set), fs.NFlag()));
                    List<string> o = GoTokens.Split(lines[++li]);
                    Assert.Equal("out", o[0]);
                    Assert.Equal(o[1], output.ToString());
                    break;
                }
                default:
                    li = Tail(lines, li);
                    break;
            }
        }
        Assert.Equal(30, cases);
    }

    private static int Tail(string[] lines, int li)
    {
        var output = new StringWriter { NewLine = "\n" };
        FlagSet fs = NewSet(output, "x");
        for (; li < lines.Length; li++)
        {
            List<string> f = GoTokens.Split(lines[li]);
            switch (f[0])
            {
                case "set":
                    Exception? err = fs.Set(f[1], f[2]);
                    Assert.Equal($"{f[3]} {f[4]}", $"{err?.Message ?? "<nil>"} {fs.NFlag()}");
                    break;
                case "lookup":
                    Assert.Equal($"{f[1]} {f[2]} {f[3]}", $"{(fs.Lookup("n") is not null ? "true" : "false")} {(fs.Lookup("missing") is null ? "true" : "false")} {fs.Lookup("n")!.DefValue}");
                    break;
                case "get":
                    Assert.Equal($"{f[1]} {f[2]} {f[3]}",
                        $"{Flag.Get(fs.Lookup("n")!.Value)} {Flag.Get(fs.Lookup("s")!.Value)} {new Time.Duration((long)Flag.Get(fs.Lookup("d")!.Value)!)}");
                    break;
                case "defaults":
                    output.GetStringBuilder().Clear();
                    fs.PrintDefaults();
                    Assert.Equal(f[1], output.ToString());
                    break;
                case "define":
                {
                    output.GetStringBuilder().Clear();
                    string name = f[1];
                    var e = Assert.Throws<InvalidOperationException>(() => fs.Int(name, 0, ""));
                    Assert.Equal(f[2], e.Message);
                    Assert.Equal(f[3], output.ToString());
                    break;
                }
                default:
                    throw new InvalidOperationException(lines[li]);
            }
        }
        return li;
    }

    [Fact]
    public void SetBeforeDefineThrows()
    {
        var fs = Flag.NewFlagSet("x", Flag.ContinueOnError);
        Assert.Equal("no such flag -late", fs.Set("late", "1")!.Message);
        Assert.Throws<InvalidOperationException>(() => fs.Int("late", 0, ""));
    }
}
