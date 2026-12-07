using System.Reflection;
using System.Text;
using Gvx.Errors;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/syserr (pkg/syserr on a Linux host).</summary>
public sealed class SyserrGoldenTests
{
    private static string Hex(string s) => Convert.ToHexStringLower(Encoding.UTF8.GetBytes(s));

    /// <summary>The C# form of syserrLine in oracle/golden_syserr.go.</summary>
    private static string Line(Syserr.Error? e)
    {
        if (e is null)
        {
            return "nil";
        }
        string toErr;
        try
        {
            Errno x = e.ToError();
            toErr = x == Errno.NOERRNO ? "nil" : ((uint)x).ToString();
        }
        catch (InvalidOperationException ex)
        {
            toErr = "panic:" + Hex(ex.Message);
        }
        return $"{Hex(e.String())} {(uint)e.ToLinux()} {toErr}";
    }

    [Fact]
    public void DeclarationsMatchGo()
    {
        var fields = typeof(Syserr).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.FieldType == typeof(Syserr.Error))
            .ToDictionary(f => f.Name, f => (Syserr.Error)f.GetValue(null)!);
        string[] lines = Golden.Lines("syserr", "decls.txt");
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            Assert.True(fields.TryGetValue(f[0], out Syserr.Error? e), $"missing {f[0]}");
            Assert.Equal(Encoding.UTF8.GetString(Convert.FromHexString(f[4])), e.Message);
            Assert.Equal(Enum.Parse<Errno>(f[2]), e.ToLinux());
            if (f[3] != "-")
            {
                // On Linux the host errno is the Linux errno.
                Assert.Same(e, Syserr.FromHost((int)Enum.Parse<Errno>(f[3])));
            }
        }
        Assert.Equal(lines.Length, fields.Count);
    }

    [Fact]
    public void FromHostMatchesGo()
    {
        foreach (string line in Golden.Lines("syserr", "fromhost.txt"))
        {
            int i = int.Parse(line.Split(' ')[0]);
            string body;
            try
            {
                body = Line(Syserr.FromHost(i));
            }
            catch (InvalidOperationException ex)
            {
                body = "panic:" + Hex(ex.Message);
            }
            string got = $"{i} {(Syserr.IsValid(i) ? "true" : "false")} {body}";
            Assert.True(line == got, $"want {line}\n got {got}");
        }
        Assert.False(Syserr.IsValid(-1));
    }

    [Fact]
    public void FromErrorMatchesGo()
    {
        string[] lines = Golden.Lines("syserr", "fromerror.txt");
        foreach (string line in lines)
        {
            var code = (Errno)uint.Parse(line.Split(' ')[0]);
            string got = $"{(uint)code} {Line(Syserr.FromError(code))}";
            Assert.True(line == got, $"want {line}\n got {got}");
        }
        Assert.Equal(138, lines.Length);
    }

    [Fact]
    public void MiscMatchesGo()
    {
        var want = Golden.Lines("syserr", "misc.txt").ToDictionary(l => l.Split(' ')[0], l => l[(l.IndexOf(' ') + 1)..]);
        Assert.Equal(want["dynamic"], Line(Syserr.NewDynamic("dynamic �", Errno.ENOKEY)).Replace("efbfbd", "ff"));
        Assert.Equal(want["dynamicrestart"], Line(Syserr.NewDynamic("restart", Errno.ERESTARTSYS)));
        Assert.Equal(want["dynamicnone"], Line(Syserr.NewDynamic("none", Errno.NOERRNO)));
        Assert.Equal(want["new"], Line(Syserr.New("custom", Errno.EBADFD)));
        Assert.Equal(want["newbad"], Hex(Assert.Throws<InvalidOperationException>(() => Syserr.New("bad", (Errno)134)).Message));
        Syserr.Error? nil = null;
        Assert.Equal(want["nilstring"], Hex(nil.String()));
        Assert.Equal(want["niltoerror"], nil.ToError() == Errno.NOERRNO ? "nil" : "?");
        var a = Syserr.NewAnnotatedError(Syserr.ErrBadFD, "fd 7");
        Assert.Equal(want["annotated"], $"{Hex(a.ToString())} {Hex(a.GetError().String())}");
    }
}
