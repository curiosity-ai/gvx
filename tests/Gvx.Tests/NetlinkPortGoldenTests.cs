// Replays tests/golden/netlinkport, produced by oracle/golden_netlinkport.go.

using System.Globalization;
using Gvx.Sentry.Socket.Netlink.Port;

namespace Gvx.Tests;

[Collection(ArchGlobalsCollection.Name)]
public sealed class NetlinkPortGoldenTests
{
    [Fact]
    public void ManagerMatchesGo()
    {
        string[] lines = Golden.Lines("netlinkport", "ports.txt");
        Stream saved = Rand.Reader;
        Rand.Reader = new MemoryStream(Convert.FromHexString(lines[0]["stream ".Length..]));
        try
        {
            var m = new Manager();
            foreach (string line in lines[1..])
            {
                string[] f = line.Split(' ');
                long L(int i) => long.Parse(f[i], CultureInfo.InvariantCulture);
                switch (f[0])
                {
                    case "alloc":
                    {
                        bool ok = m.Allocate(L(1), (int)L(2), out int p);
                        Assert.Equal(line, $"alloc {f[1]} {f[2]} {p} {(ok ? "true" : "false")}");
                        break;
                    }
                    case "release":
                        m.Release(L(1), (int)L(2));
                        break;
                    case "fill":
                    {
                        bool ok = true;
                        int last = 0, n = 0;
                        while (ok)
                        {
                            ok = m.Allocate(9, 7, out last);
                            n++;
                        }
                        Assert.Equal(line, $"fill {n} {last} {(ok ? "true" : "false")}");
                        break;
                    }
                    case "panic":
                    {
                        var e = Assert.Throws<InvalidOperationException>(() => m.Release(L(1), (int)L(2)));
                        Assert.Equal(line, $"panic {f[1]} {f[2]} {Cpuid.GoText.Quote(e.Message)}");
                        break;
                    }
                    default:
                        throw new InvalidOperationException(line);
                }
            }
        }
        finally
        {
            Rand.Reader = saved;
        }
    }
}
