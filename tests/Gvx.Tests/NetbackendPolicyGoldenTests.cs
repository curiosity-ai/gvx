// Replays tests/golden/netbe_policy/policy.txt (oracle/golden_netbe_policy.go):
// pkg/netbackend's NAT policy parser, compiler, decisions, and controller,
// and netip.ParsePrefix.

using System.Globalization;
using System.Text;
using System.Text.Json;
using Gvx.Errors;
using Gvx.Netbackend;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Tests;

public sealed class NetbackendPolicyGoldenTests
{
    private static string Err(GoError? e) => e is null ? "ok" : "err " + GoText.Quote(e.Message);

    private static IpAddr ParseAddrText(string s) => s == "-" ? default : GoNetip.ParseAddr(s);

    private static string AddrText(IpAddr a) => a.IsValid ? a.ToString() : "-";

    private static string FlowText(NATPolicyFlow f) =>
        $"{(int)f.Direction} {f.Protocol} {AddrText(f.Guest)} {AddrText(f.Remote)} {AddrText(f.RemoteAlias)} {f.Port} {(f.PortKnown ? "true" : "false")}";

    private static NATPolicyFlow ParseFlow(string[] f, int i) => new(
        (NATPolicyDirection)byte.Parse(f[i], CultureInfo.InvariantCulture),
        byte.Parse(f[i + 1], CultureInfo.InvariantCulture),
        ParseAddrText(f[i + 2]),
        ParseAddrText(f[i + 3]),
        ParseAddrText(f[i + 4]),
        ushort.Parse(f[i + 5], CultureInfo.InvariantCulture),
        f[i + 6] == "true");

    private static NATPolicyConfig ConfigFromJson(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        static NATPolicyDirectionConfig Dir(JsonElement e)
        {
            var d = new NATPolicyDirectionConfig { Default = e.GetProperty("default").GetString()! };
            if (e.TryGetProperty("rules", out JsonElement rules))
            {
                foreach (JsonElement r in rules.EnumerateArray())
                {
                    string S(string n) => r.TryGetProperty(n, out JsonElement v) ? v.GetString()! : "";
                    d.Rules.Add(new NATPolicyRule(S("action"), S("cidr"), S("protocol"), S("ports"), S("guest_cidr")));
                }
            }
            return d;
        }
        return new NATPolicyConfig { Egress = Dir(doc.RootElement.GetProperty("egress")), Ingress = Dir(doc.RootElement.GetProperty("ingress")) };
    }

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void Policy()
    {
        string[] lines = Golden.Lines("netbe_policy", "policy.txt");
        var compiled = new List<CompiledNATPolicy>();
        NATPolicy? controller = null;
        var rels = new List<(GoContext Ctx, Action Release, bool Done)>();
        int failures = 0;
        var sbFail = new StringBuilder();

        string State()
        {
            var b = new StringBuilder();
            for (int i = 0; i < rels.Count; i++)
            {
                GoError? cause = rels[i].Ctx.Cause();
                string text = cause is null ? "-" : cause.Is(NatPolicy.ErrNATPolicyRevoked) ? "revoked" : GoText.Quote(cause.Message);
                b.Append($" {i}:{text}");
            }
            return b.ToString();
        }

        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "parse":
                {
                    byte[] data = Convert.FromHexString(f[1]);
                    GoError? err = NatPolicy.ParseNATPolicy(data, out NATPolicyConfig cfg);
                    got = $"parse {f[1]} -> {(err is null ? "ok " + cfg.ToJson() : Err(err))}";
                    break;
                }
                case "compile" when f[1] is "toomany" or "longdefault" or "encoded" or "nil":
                {
                    NATPolicyConfig? cfg = null;
                    switch (f[1])
                    {
                        case "toomany":
                            cfg = new NATPolicyConfig { Egress = { Default = "allow" } };
                            for (int i = 0; i < 1025; i++)
                            {
                                cfg.Egress.Rules.Add(new NATPolicyRule("deny"));
                            }
                            break;
                        case "longdefault":
                            cfg = new NATPolicyConfig { Egress = { Default = new string('a', (64 << 10) + 1) } };
                            break;
                        case "encoded":
                            cfg = new NATPolicyConfig { Egress = { Default = "allow" }, Ingress = { Default = "deny" } };
                            for (int i = 0; i < 900; i++)
                            {
                                cfg.Egress.Rules.Add(new NATPolicyRule("allow", "10.0.0.0/8", "tcp", "1-65535", "10.0.2.15"));
                            }
                            break;
                    }
                    GoError? err = NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? c);
                    got = f[1] == "nil" ? $"compile nil -> {Err(err)} {B(c is null)}" : $"compile {f[1]} -> {Err(err)}";
                    break;
                }
                case "compile":
                {
                    string json = line["compile ".Length..line.LastIndexOf(" -> ", StringComparison.Ordinal)];
                    NATPolicyConfig cfg = ConfigFromJson(json);
                    Assert.Equal(json, cfg.ToJson());
                    GoError? err = NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? c);
                    if (c is not null)
                    {
                        compiled.Add(c);
                    }
                    got = $"compile {json} -> {Err(err)}";
                    break;
                }
                case "policy":
                    got = $"policy {compiled.Count - 1}";
                    break;
                case "allows":
                {
                    int idx = int.Parse(f[1], CultureInfo.InvariantCulture);
                    NATPolicyFlow flow = ParseFlow(f, 2);
                    bool ok = new NATPolicy(compiled[idx], default).Allows(flow);
                    got = $"allows {idx} {FlowText(flow)} -> {B(ok)}";
                    break;
                }
                case "hostdial":
                {
                    GoNetip.AddrPort l = f[1].Length == 0 ? default : GoNetip.ParseAddrPort(f[1]);
                    GoNetip.AddrPort t = GoNetip.ParseAddrPort(f[2]);
                    var p = new NATPolicy(null, l);
                    got = $"hostdial {f[1]} {f[2]} -> {B(p.AllowsHostDial(6, t))} {B(p.AllowsHostDial(17, t))}";
                    break;
                }
                case "controller":
                {
                    int start = int.Parse(f[2]["start=".Length..], CultureInfo.InvariantCulture);
                    controller = new NATPolicy(start < 0 ? null : compiled[start], default);
                    rels.Clear();
                    got = $"controller {f[1]} start={start} active={B(controller.Active())} restore={B(controller.RequiredOnRestore())}";
                    break;
                }
                case "track":
                {
                    bool canceled = f[1] == "canceled=true";
                    int open = line.IndexOf('['), close = line.IndexOf(']');
                    string inner = line[(open + 1)..close];
                    NATPolicyFlow[] flows = inner.Length == 0 ? [] : inner.Split(';').Select(s => ParseFlow(s.Split(' '), 0)).ToArray();
                    GoContext parent = GoContext.Background;
                    if (canceled)
                    {
                        parent = GoContext.WithCancel(parent, out Action cancel);
                        cancel();
                    }
                    bool ok = controller.Track(parent, flows, out GoContext ctx, out Action? release);
                    var b = new StringBuilder($"track canceled={B(canceled)} [{string.Join(";", flows.Select(FlowText))}] -> {B(ok)}");
                    if (ok)
                    {
                        rels.Add((ctx, release!, false));
                        b.Append($" id={rels.Count - 1}");
                    }
                    b.Append($" |{State()}");
                    got = b.ToString();
                    break;
                }
                case "replace":
                {
                    int idx = int.Parse(f[1], CultureInfo.InvariantCulture);
                    GoError? err = controller.Replace(idx < compiled.Count ? compiled[idx] : null);
                    got = $"replace {idx} -> {Err(err)} active={B(controller.Active())} restore={B(controller.RequiredOnRestore())} |{State()}";
                    break;
                }
                case "release" when f[1] == "none":
                    got = "release none";
                    break;
                case "release":
                {
                    int i = int.Parse(f[1], CultureInfo.InvariantCulture);
                    if (!rels[i].Done)
                    {
                        rels[i].Release();
                        rels[i] = (rels[i].Ctx, rels[i].Release, true);
                    }
                    got = $"release {i} |{State()}";
                    break;
                }
                case "close":
                    controller.Close();
                    got = $"close active={B(controller.Active())} restore={B(controller.RequiredOnRestore())} config={B(controller.Config() is not null)} |{State()}";
                    break;
                case "config":
                    got = "config " + controller.Config()!.ToJson();
                    break;
                case "nil":
                {
                    NATPolicy? nilp = null;
                    bool ok = nilp.Track(GoContext.Background, [], out _, out _);
                    got = $"nil active={B(nilp.Active())} allows={B(nilp.Allows(default))} track={B(ok)} replace={Err(nilp.Replace(compiled[0]))} replacenil={Err(nilp.Replace(null))}";
                    break;
                }
                case "empty":
                {
                    bool ok = new NATPolicy(null, default).Track(GoContext.Background, [], out _, out _);
                    got = $"empty track={B(ok)}";
                    break;
                }
                case "prefix":
                {
                    string q = line["prefix ".Length..line.IndexOf(" -> ", StringComparison.Ordinal)];
                    string s = q[1..^1];
                    try
                    {
                        GoNetip.Prefix p = GoNetip.ParsePrefix(s);
                        got = $"prefix {q} -> {p} masked={p.Masked()} c1={B(p.Contains(GoNetip.ParseAddr("10.0.0.1")))} c2={B(p.Contains(GoNetip.ParseAddr("2001:db8::5")))}";
                    }
                    catch (GoNetipException e)
                    {
                        got = $"prefix {q} -> err {GoText.Quote(e.Message)}";
                    }
                    break;
                }
                default:
                    throw new InvalidOperationException("unknown line " + line);
            }
            if (got != line)
            {
                failures++;
                if (failures <= 15)
                {
                    sbFail.Append("want ").Append(line.Length > 400 ? line[^300..] : line).Append('\n');
                    sbFail.Append("got  ").Append(got.Length > 400 ? got[^300..] : got).Append("\n\n");
                }
            }
        }
        Assert.True(failures == 0, $"{failures} mismatches\n{sbFail}");
    }

    [Fact]
    public void AllowsDoesNotAllocate()
    {
        Assert.Null(NatPolicy.ParseNATPolicy("""{"egress":{"default":"deny","rules":[{"action":"allow","cidr":"10.0.0.0/8","protocol":"tcp","ports":"1-1024"}]},"ingress":{"default":"deny"}}"""u8, out NATPolicyConfig cfg));
        Assert.Null(NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? c));
        var p = new NATPolicy(c, default);
        var flow = new NATPolicyFlow(NATPolicyDirection.Egress, 6, GoNetip.ParseAddr("10.0.2.15"), GoNetip.ParseAddr("10.1.2.3"), default, 80, true);
        bool ok = p.Allows(flow);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            ok &= p.Allows(flow);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        Assert.True(ok);
    }
}
