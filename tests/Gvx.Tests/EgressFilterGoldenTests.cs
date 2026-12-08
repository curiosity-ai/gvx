// Replays tests/golden/egressfilter, produced by oracle/golden_egressfilter.go.

using System.Net;
using Gvx.Runsc.Gofer.Net.EgressFilter;
using Gvx.Tcpip;

namespace Gvx.Tests;

public sealed class EgressFilterGoldenTests
{
    private static readonly string[] s_local = ["192.168.1.10", "10.0.0.5", "fe80::1", "2001:db8::7", "::ffff:172.16.0.9", "127.0.0.1", "::1"];

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void MatchesGo()
    {
        Filter? f = null;
        int n = 0;
        foreach (string line in Golden.Lines("egressfilter", "filter.txt"))
        {
            string[] p = line.Split(' ');
            switch (p[0])
            {
                case "filter":
                    f = Filter.New(new Options { AllowLoopback = p[1] == "true", LocalAddrs = Array.ConvertAll(s_local, IPAddress.Parse) });
                    Assert.Equal(p[2], B(f.AllowsLoopback()));
                    break;
                case "dest":
                {
                    byte[] raw = Convert.FromHexString(p[1]);
                    Address a = raw.Length switch
                    {
                        4 => Address.AddrFrom4(raw),
                        16 => Address.AddrFrom16(raw),
                        _ => Address.AddrFromSlice(raw),
                    };
                    Assert.True(line == $"dest {p[1]} {B(f.AllowsAddr(a))} {B(f.Allows(a, 0))} {B(f.Allows(a, 443))}", line);
                    n++;
                    break;
                }
                case "nil":
                    Filter? nf = null;
                    Assert.Equal(line, $"nil {B(nf.AllowsAddr(Address.AddrFrom4([8, 8, 8, 8])))} {B(nf.AllowsLoopback())}");
                    break;
                default:
                    throw new InvalidOperationException(line);
            }
        }
        Assert.True(n > 100);
    }

    [Fact]
    public void HostInterfacesAreRejected()
    {
        Filter f = Filter.New(new Options());
        Assert.False(f.AllowsAddr(Address.AddrFrom4([127, 0, 0, 1])));
        Assert.True(f.AllowsAddr(Address.AddrFrom4([203, 0, 113, 1])) || f.LocalAddrs.Contains(Address.AddrFrom4([203, 0, 113, 1])));
        foreach (Address local in f.LocalAddrs)
        {
            Assert.False(f.AllowsAddr(local));
        }
    }
}
