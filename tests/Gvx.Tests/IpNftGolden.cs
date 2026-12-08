// Replays the nftables lines of the ipv4 and ipv6 golden scenarios, written
// by oracle/golden_ipnft.go: "nftinit af" makes the stack's nftables with one
// table, and "nft af hook priority policy rules" adds a base chain with rules
// in the text form of the rule interpreter.

using System.Globalization;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Nftables;
using Gvx.Tcpip.Stack;
using static Gvx.Tests.TcpipGolden;
using Chain = Gvx.Tcpip.Nftables.Chain;
using NetStack = Gvx.Tcpip.Stack.Stack;
using Rule = Gvx.Tcpip.Nftables.Rule;
using Table = Gvx.Tcpip.Nftables.Table;

namespace Gvx.Tests;

internal sealed class IpNftGolden
{
    private NFTables? _nf;
    private Table? _tab;

    private static long N(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    /// <summary>Handles "nftinit af": a new nftables state on the stack.</summary>
    public string Init(NetStack s, ManualClock clock, string[] f)
    {
        Nft.EnableNFTables();
        _nf = NFTables.NewNFTables(s, clock, new Gvx.Rand.RNG(new NftRandStream(1)));
        Syserr.AnnotatedError? err = _nf.AddTable((AddressFamily)N(f[1]), "t", false, out _tab);
        Assert.Null(err);
        s.SetNFTables(_nf);
        s.SetNFTablesConfigured(true);
        return "ok";
    }

    /// <summary>Handles "nft af hook priority policy rules".</summary>
    public string Chain(string[] f)
    {
        // Go names chains by hook index and skips some hooks.
        var hook = (NFHook)N(f[2]);
        int idx = Array.IndexOf([NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFForward, NFHook.NFOutput, NFHook.NFPostrouting], hook);
        BaseChainInfo info = BaseChainInfo.NewBaseChainInfo(BaseChainType.BaseChainTypeFilter, hook, Priority.NewIntPriority((int)N(f[3])), "", false);
        Syserr.AnnotatedError? err = _nf!.AddChainToTable(_tab!, $"c{idx}", info, "", true, 0, null, (byte)N(f[4]), out Chain? c);
        if (err is not null)
        {
            return err.ToString();
        }
        if (f[5] == "-")
        {
            return "ok";
        }
        foreach (string hex in f[5].Split(','))
        {
            err = NftInterp.InterpretRule(System.Text.Encoding.UTF8.GetString(Unhex(hex)), out Rule? r);
            err ??= c!.RegisterRule(r!, -1);
            if (err is not null)
            {
                return err.ToString();
            }
        }
        return "ok";
    }
}
