// Replays tests/golden/wgconfig (oracle/golden_wgconfig.go and
// oracle/wgconfigshadow/emit.go): the attribute policies and the UAPI text
// and attribute codecs of the WireGuard netlink family.

using System.Text;
using Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using WG = Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.Wireguard;

namespace Gvx.Tests;

public sealed class WireguardConfigGoldenTests
{
    private static int Errno(Gvx.Syserr.Error? e) => e is null ? 0 : (int)e.ToLinux();

    private static string Ips(List<GoNetip.Prefix> p) => string.Join(',', p.Select(x => x.ToString()));

    [Fact]
    public void Vectors_MatchGo()
    {
        var policies = new Dictionary<string, WG.AttrPolicy[]>
        {
            ["get"] = WG.GetDevicePolicy,
            ["set"] = WG.SetDevicePolicy,
            ["peer"] = WG.PeerPolicy,
            ["allowedip"] = WG.AllowedIPPolicy,
        };
        int n = 0;
        foreach (string line in Golden.Lines("wgconfig", "vectors.txt"))
        {
            n++;
            string got;
            if (line.StartsWith("policy ", StringComparison.Ordinal))
            {
                string[] f = line.Split(' ');
                byte[] input = Convert.FromHexString(f[2]);
                Gvx.Syserr.Error? err = WG.ParseWithPolicy(new AttrsView(input), policies[f[1]], out Dictionary<ushort, BytesView>? attrs);
                string parts = attrs is null ? "" : string.Join(',', attrs.Select(kv => $"{kv.Key}:{Convert.ToHexStringLower(kv.Value.Memory.Span)}").Order(StringComparer.Ordinal));
                got = $"policy {f[1]} {f[2]} => err={Errno(err)} attrs={parts}";
            }
            else if (line.StartsWith("ipcget ", StringComparison.Ordinal))
            {
                got = IpcGet(line, out _);
            }
            else if (line.StartsWith("peer ", StringComparison.Ordinal))
            {
                continue;
            }
            else if (line.StartsWith("formatnil", StringComparison.Ordinal))
            {
                got = $"formatnil => {GoText.Quote(WG.FormatIpcSet(null))}";
            }
            else if (line.StartsWith("endpoint ", StringComparison.Ordinal))
            {
                string hex = line.Split(' ')[1];
                bool ok = WG.EndpointText(Convert.FromHexString(hex), out string s);
                got = $"endpoint {hex} => {s} {(ok ? "true" : "false")}";
            }
            else if (line.StartsWith("allowedip ", StringComparison.Ordinal))
            {
                string hex = line.Split(' ')[1];
                Gvx.Syserr.Error? perr = WG.ParseWithPolicy(new AttrsView(Convert.FromHexString(hex)), WG.AllowedIPPolicy, out Dictionary<ushort, BytesView>? attrs);
                if (perr is not null)
                {
                    got = $"allowedip {hex} => policy err={Errno(perr)}";
                }
                else
                {
                    Gvx.Syserr.Error? derr = WG.DecodeAllowedIP(attrs!, out GoNetip.Prefix pfx, out bool remove);
                    got = $"allowedip {hex} => {pfx} remove={(remove ? "true" : "false")} err={Errno(derr)}";
                }
            }
            else if (line.StartsWith("encallowed ", StringComparison.Ordinal))
            {
                string s = line.Split(' ')[1];
                got = $"encallowed {s} => {Convert.ToHexStringLower(WG.EncodeAllowedIP(GoNetip.ParsePrefix(s)))}";
            }
            else
            {
                throw new InvalidOperationException($"unknown golden line {line}");
            }
            Assert.Equal(line, got);
        }
        Assert.True(n > 900);
    }

    [Fact]
    public void Peers_MatchGo()
    {
        string[] lines = [.. Golden.Lines("wgconfig", "vectors.txt")];
        for (int i = 0; i < lines.Length; i++)
        {
            if (!lines[i].StartsWith("ipcget ", StringComparison.Ordinal))
            {
                continue;
            }
            IpcGet(lines[i], out DeviceInfo? d);
            for (int j = 0; d is not null && j < d.Peers.Count; j++)
            {
                PeerInfo p = d.Peers[j];
                string se = p.SaveEndpoint();
                string[]? sa = p.SaveAllowedIPs();
                var l = new PeerInfo();
                l.LoadEndpoint(se);
                l.LoadAllowedIPs(sa);
                string got = $"peer {j} pub={Convert.ToHexStringLower(p.PublicKey)} psk={Convert.ToHexStringLower(p.PresharedKey)} ep={p.Endpoint} keep={p.Keepalive} hs={p.HandshakeSec}.{p.HandshakeNsec} rx={p.RxBytes} tx={p.TxBytes} ips={Ips(p.AllowedIPs)} save={GoText.Quote(se)}/{GoText.Quote(string.Join(',', sa ?? []))} enc={Convert.ToHexStringLower(WG.EncodePeer(p).Span)} keyonly={Convert.ToHexStringLower(WG.EncodeKeyOnlyPeer(p).Span)} load={l.Endpoint}/{Ips(l.AllowedIPs)}";
                Assert.Equal(lines[i + 1 + j], got);
            }
        }
    }

    private static string IpcGet(string line, out DeviceInfo? d)
    {
        int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
        Assert.True(GoText.TryUnquote(line["ipcget ".Length..arrow], out string text));
        d = WG.ParseIpcGet(text, out string? err);
        string q = GoText.Quote(text);
        if (err is not null)
        {
            return $"ipcget {q} => err={GoText.Quote(err)}";
        }
        return $"ipcget {q} => priv={Convert.ToHexStringLower(d!.PrivateKey)} port={d.ListenPort} fwmark={d.Fwmark} peers={d.Peers.Count} set={GoText.Quote(WG.FormatIpcSet(d))}";
    }
}
