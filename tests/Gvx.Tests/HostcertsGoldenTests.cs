// Replays tests/golden/hostcerts, produced by oracle/golden_hostcerts.go
// (emitter oracle/hostcertsshadow/emit.go). The test rebuilds every line the
// emitter writes and compares them in order.

using System.Text;
using Gvx.Hostcerts;
using HC = Gvx.Hostcerts.Hostcerts;
using Strconv = Gvx.GoText;

namespace Gvx.Tests;

public sealed class HostcertsGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static string Q(string s) => Strconv.Quote(s);

    private static string Q(byte[] s) => Strconv.Quote(s);

    private static string Str(byte[] b) => Encoding.Latin1.GetString(b);

    private sealed class Emitter
    {
        public readonly List<string> Lines = [];
        public byte[][] Certs = [];

        public void Emit(string s) => Lines.Add(s);

        public string Ids(IEnumerable<byte[]> ders)
        {
            var o = new List<string>();
            foreach (byte[] d in ders)
            {
                int i = Array.FindIndex(Certs, c => c.AsSpan().SequenceEqual(d));
                o.Add(i >= 0 ? i.ToString() : "?" + Convert.ToHexStringLower(d));
            }
            return "[" + string.Join(' ', o) + "]";
        }
    }

    private sealed class FakeGuest(Dictionary<string, byte[]> files, Dictionary<string, string>? links, HashSet<string> dirs, string? failRead) : IGuestFS
    {
        public readonly Dictionary<string, byte[]> Files = files;
        public readonly List<string> Writes = [];

        private string Resolve(string p) => links is not null && links.TryGetValue(p, out string? t) ? t : p;

        public Exception? ReadFile(string path, out byte[]? data, out bool found)
        {
            data = null;
            found = false;
            if (path == failRead)
            {
                return new IOException("input/output error");
            }
            found = Files.TryGetValue(Resolve(path), out data);
            return null;
        }

        public Exception? DirExists(string path, out bool exists)
        {
            exists = false;
            if (path == "/fail")
            {
                return new IOException("bad dir");
            }
            exists = dirs.Contains(path);
            return null;
        }

        public Exception? WriteFile(string path, byte[] data)
        {
            if (path.StartsWith("/ro/", StringComparison.Ordinal))
            {
                return new IOException("read-only file system");
            }
            Writes.Add(path);
            Files[Resolve(path)] = data;
            return null;
        }

        public string Dump(Emitter e)
        {
            return string.Join(';', Files.Keys.Order(StringComparer.Ordinal).Select(n => $"{n}={e.Ids(HC.ParsePEM(Files[n]))}{Files[n].Length}"));
        }
    }

    private sealed class DirFail(FakeGuest g) : IGuestFS
    {
        public Exception? ReadFile(string path, out byte[]? data, out bool found) => g.ReadFile(path, out data, out found);

        public Exception? DirExists(string path, out bool exists)
        {
            exists = false;
            return new IOException("bad dir");
        }

        public Exception? WriteFile(string path, byte[] data) => g.WriteFile(path, data);
    }

    private static string Replace1(string s, string old, string @new)
    {
        int i = s.IndexOf(old, StringComparison.Ordinal);
        return i < 0 ? s : string.Concat(s.AsSpan(0, i), @new, s.AsSpan(i + old.Length));
    }

    private static byte[] L1(string s) => Encoding.Latin1.GetBytes(s);

    [Fact]
    public void MatchesGo()
    {
        if (OperatingSystem.IsWindows())
        {
            // The tree section reads real files with the host's path rules, so
            // the Linux golden does not describe Windows. HostGoldenTests
            // compares this output with Go run on the same Windows host.
            Assert.Skip("the tree section records Unix paths; HostGoldenTests.HostcertsMatchesHostGo covers Windows");
        }
        string[] golden = [.. Golden.Lines("hostcerts", "hostcerts.txt")];
        List<string> lines = Emit(golden);
        Assert.Equal(golden.Length, lines.Count);
        for (int i = 0; i < golden.Length; i++)
        {
            Assert.Equal(golden[i], lines[i]);
        }
    }

    /// <summary>
    /// Rebuilds every line of oracle/hostcertsshadow/emit.go. The certificates
    /// come from the first four lines of golden.
    /// </summary>
    internal static List<string> Emit(string[] golden)
    {
        var e = new Emitter();
        e.Certs = [.. golden.Take(4).Select(l => Convert.FromHexString(l.Split(' ')[2]))];
        byte[] rootA = e.Certs[0], rootB = e.Certs[1], inter = e.Certs[2];
        byte[] bad = [.. rootA];
        bad[bad.Length / 2] ^= 0xff;
        for (int i = 0; i < e.Certs.Length; i++)
        {
            e.Emit($"cert {i} {Convert.ToHexStringLower(e.Certs[i])} {B(HC.ValidDER(e.Certs[i]))}");
        }
        e.Emit($"validflip {B(HC.ValidDER(bad))}");
        string pA = Str(HC.EncodePEM(rootA)), pB = Str(HC.EncodePEM(rootB)), pC = Str(HC.EncodePEM(inter));
        e.Emit($"pem {Q(pA)}");

        foreach (string t in new[]
        {
            "", pA, pA + pB, "junk\n" + pA + "more junk\n" + pB + pA, (pA + pC).Replace("\n", "\r\n"),
            Replace1(pA, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n") + pB,
            pA.Replace("CERTIFICATE", "PRIVATE KEY") + pC,
            pA[..(pA.Length / 2)], pA[..^2] + pB, Replace1(pA, "M", "!") + pB,
            pB.Replace("\n", " \t\n"), "  -----BEGIN CERTIFICATE-----\n" + pA,
            Replace1(pA, "-----END CERTIFICATE-----", "-----END CERTIFICATE----- x") + pC,
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n" + pB,
            Str(HC.EncodePEM(e.Certs[3])) + pA, Str(HC.EncodePEM(bad)),
        })
        {
            e.Emit($"parse {Q(L1(t))} {e.Ids(HC.ParsePEM(L1(t)))}");
        }
        e.Emit($"dedupe {e.Ids(HC.Dedupe([rootB, rootA, rootB, inter, rootA]))}");
        e.Emit($"missing {e.Ids(HC.MissingFrom(HC.NewDERSet([rootA]), [rootA, inter, inter, rootB]))}");
        e.Emit($"anchor {HC.AnchorName(rootA)} {HC.AnchorName(inter)}");

        EmitTree(e, pA, pB, pC);
        EmitInstall(e, rootA, rootB, inter, pA, pB);
        EmitTrust(e, rootA, rootB, inter);
        return e.Lines;
    }

    [Fact]
    public void CollectReadsHostRoots()
    {
        var warnings = new StringWriter();
        List<byte[]> roots;
        try
        {
            roots = HC.Collect(warnings);
        }
        catch (InvalidOperationException e)
        {
            Assert.StartsWith("hostcerts: the host has no root certificate to copy", e.Message, StringComparison.Ordinal);
            return;
        }
        Assert.NotEmpty(roots);
        Assert.All(roots, der => Assert.True(HC.ValidDER(der)));
        Assert.Equal(roots.Count, HC.Dedupe(roots).Count);
    }

    private static void EmitTree(Emitter e, string pA, string pB, string pC)
    {
        string dir = Directory.CreateTempSubdirectory("hostcerts").FullName;
        try
        {
            void Write(string rel, string data)
            {
                string p = Path.Join(dir, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.WriteAllBytes(p, L1(data));
            }
            Write("bundle1.pem", pA + pB);
            Write("bundle2.pem", pC);
            Write("d1/b.crt", pB);
            Write("d1/a.crt", pA + "junk");
            Write("d1/sub/c.crt", pC);
            Write("d2/z.pem", pC + pA);
            File.CreateSymbolicLink(Path.Join(dir, "d1", "broken.crt"), Path.Join(dir, "missing"));
            File.CreateSymbolicLink(Path.Join(dir, "d2", "link.pem"), Path.Join(dir, "bundle2.pem"));
            Directory.CreateDirectory(Path.Join(dir, "empty"));
            string Clean(Exception? err) => err is null ? "<nil>" : err.Message.Replace(dir, "<tmp>");
            string P(string rel) => Path.Join(dir, rel);
            string Rel(string[]? ss) => Q(string.Join('|', (ss ?? []).Select(s => s.Replace(dir, "<tmp>"))));
            e.Emit("tree");
            (string File, string Dirs, string[]? Files, string[]? SysDirs)[] cases =
            [
                ("", "", [P("nope.pem"), P("bundle1.pem"), P("bundle2.pem")], [P("d1"), P("nodir"), "", P("d2")]),
                ("", "", [P("nope.pem"), P("empty")], null),
                (P("bundle2.pem"), "", [P("bundle1.pem")], [P("d1")]),
                (P("nope.pem"), P("d2") + "::" + P("nodir"), [P("bundle1.pem")], [P("d1")]),
                ("", P("bundle1.pem"), null, null),
                (P("d1"), "", null, null),
            ];
            foreach (var tc in cases)
            {
                var env = new Dictionary<string, string> { ["SSL_CERT_FILE"] = tc.File, ["SSL_CERT_DIR"] = tc.Dirs };
                string? Getenv(string k) => env.GetValueOrDefault(k);
                (List<byte[]> ders, Exception? err) = HC.CollectUnix(Getenv, tc.Files ?? [], tc.SysDirs ?? []);
                e.Emit($"unix {Q(tc.File.Replace(dir, "<tmp>"))} {Q(tc.Dirs.Replace(dir, "<tmp>"))} {Rel(tc.Files)} {Rel(tc.SysDirs)} {e.Ids(ders)} {Q(Clean(err))}");
                (ders, err) = HC.EnvRoots(Getenv, ":");
                e.Emit($"env {e.Ids(ders)} {Q(Clean(err))}");
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void EmitInstall(Emitter e, byte[] rootA, byte[] rootB, byte[] inter, string pA, string pB)
    {
        (Dictionary<string, string>? Files, Dictionary<string, string>? Links, string[]? Dirs, byte[][]? Roots, string[]? Covered, string? Fail)[] cases =
        [
            (null, null, null, null, null, null),
            (null, null, null, [rootA], null, null),
            (new() { ["/etc/ssl/certs/ca-certificates.crt"] = pA }, null, [HC.DebianAnchorDir], [rootA, rootB, rootB], null, null),
            (new() { ["/etc/pki/tls/certs/ca-bundle.crt"] = "x" }, new() { ["/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"] = "/etc/pki/tls/certs/ca-bundle.crt" },
                [HC.RedHatAnchorDir], [inter, rootB], null, null),
            (new() { ["/etc/ssl/cert.pem"] = pA + pB, ["/etc/ssl/ca-bundle.pem"] = pB }, null, [HC.RedHatAnchorDir, HC.DebianAnchorDir], [rootA, rootB], null, null),
            (null, null, null, [rootA], [HC.DefaultBundlePath], null),
            (new() { ["/etc/ssl/cert.pem"] = pB }, null, null, [rootA], ["/etc/ssl/cert.pem", HC.DebianAnchorDir], null),
            (new() { ["/etc/ssl/cert.pem"] = pB }, null, null, [rootA], null, "/etc/ssl/cert.pem"),
            (null, null, null, [rootA], null, "/etc/ssl/certs/ca-certificates.crt"),
        ];
        for (int i = 0; i < cases.Length; i++)
        {
            var c = cases[i];
            var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach ((string k, string v) in c.Files ?? [])
            {
                files[k] = L1(v);
            }
            var g = new FakeGuest(files, c.Links, [.. c.Dirs ?? []], c.Fail);
            Func<string, bool>? covered = null;
            if (c.Covered is not null)
            {
                covered = p => c.Covered.Any(cv => p == cv || p.StartsWith(cv + "/", StringComparison.Ordinal));
            }
            Exception? err = HC.Install(g, c.Roots, covered);
            e.Emit($"install {i} {Q(err?.Message ?? "<nil>")} {Q(string.Join(' ', g.Writes))} {Q(g.Dump(e))}");
        }
        var fg = new FakeGuest(new(StringComparer.Ordinal), null, [], null);
        Exception? derr = HC.AnchorDirs(new DirFail(fg), out _);
        e.Emit($"anchordirs {Q(derr?.Message ?? "<nil>")}");
    }

    private static void EmitTrust(Emitter e, byte[] rootA, byte[] rootB, byte[] inter)
    {
        static string Fp(byte[] der) => Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(der));
        static string Plist(string body) => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>trustList</key>\n\t<dict>"
            + body + "\n\t</dict>\n\t<key>trustVersion</key>\n\t<integer>1</integer>\n</dict>\n</plist>\n";
        static string Entry(string fingerprint, string settings) => "\n\t\t<key>" + fingerprint + "</key>\n\t\t<dict>\n\t\t\t<key>issuerName</key>\n\t\t\t<data>\n\t\t\tMBExDzANBgNVBAMMBlJvb3QgQQ==\n\t\t\t</data>\n" + settings + "\t\t</dict>";
        static string Settings(params string[] items) => "\t\t\t<key>trustSettings</key>\n\t\t\t<array>\n" + string.Concat(items) + "\t\t\t</array>\n";
        static string Ssl(int r) => "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicy</key>\n\t\t\t\t\t<data>KoZIhvdjZAED</data>\n\t\t\t\t\t<key>kSecTrustSettingsPolicyName</key>\n\t\t\t\t\t<string>sslServer</string>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer>" + r + "</integer>\n\t\t\t\t</dict>\n";
        const string other = "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicyName</key>\n\t\t\t\t\t<string>basicX509</string>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer>3</integer>\n\t\t\t\t</dict>\n";
        const string oidOnly = "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicy</key>\n\t\t\t\t\t<data>KoZI hvdj\n ZAED</data>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer> 2 </integer>\n\t\t\t\t</dict>\n";
        const string app = "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsApplication</key>\n\t\t\t\t\t<data>AA==</data>\n\t\t\t\t\t<key>kSecTrustSettingsResult</key>\n\t\t\t\t\t<integer>3</integer>\n\t\t\t\t</dict>\n";
        const string noResult = "\t\t\t\t<dict>\n\t\t\t\t\t<key>kSecTrustSettingsPolicyString</key>\n\t\t\t\t\t<string>a.example</string>\n\t\t\t\t</dict>\n\t\t\t\t<dict/>\n";

        string[] docs =
        [
            Plist(Entry(Fp(rootA), "") + Entry(Fp(inter).ToLowerInvariant(), "")),
            Plist(Entry(Fp(rootA), Settings(Ssl(3))) + Entry(Fp(rootB), Settings(other, Ssl(1))) + Entry(Fp(inter), Settings(Ssl(1)))),
            Plist(Entry(Fp(rootB), Settings(app, oidOnly)) + Entry(Fp(inter), Settings(oidOnly)) + Entry(Fp(rootA), Settings(noResult))),
            Plist(Entry(Fp(rootA), Settings())),
            "<plist><array><string>x</string></array></plist>",
            "<plist><dict><key>trustList</key><string>x</string></dict></plist>",
            "<plist><dict><key>trustList</key><dict><key>AB</key><string>x</string></dict></dict></plist>",
            "<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>trustSettings</key><array><string>y</string></array></dict></dict></dict></plist>",
            "<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>trustSettings</key><array><dict><key>kSecTrustSettingsResult</key><integer>x</integer></dict></array></dict></dict></dict></plist>",
            "<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>d</key><data>QQ!=</data></dict></dict></dict></plist>",
            "<plist><dict><key>trustList</key><dict><key>AB</key><dict><key>t</key><true/><key>f</key><false/><key>r</key><real>1.5</real><key>s</key><date>2024-01-01T00:00:00Z</date></dict></dict></dict></plist>",
            "<plist></plist>",
            "no plist here",
            "",
        ];
        var lists = new List<TrustList?>();
        for (int i = 0; i < docs.Length; i++)
        {
            TrustList? list = MacTrust.ParseTrustList(Encoding.UTF8.GetBytes(docs[i]), out string? err);
            var keys = new List<string>();
            foreach ((string k, TrustEntry entry) in list ?? [])
            {
                keys.Add(k + "=" + string.Join(',', entry.Settings.Select(s =>
                    $"{Q(s.PolicyName)}/{Convert.ToHexStringLower(s.PolicyOID)}/{B(s.Restricted)}/{(int)s.Result}/{B(s.AppliesToSSL())}")));
            }
            keys.Sort(StringComparer.Ordinal);
            e.Emit($"trustdoc {i} {Q(docs[i])} {Q(err ?? "<nil>")} {Q(string.Join(' ', keys))}");
            if (i < 4)
            {
                lists.Add(list);
            }
        }
        foreach (int[] order in new int[][] { [0], [1], [2], [3], [1, 0], [0, 1], [2, 1, 0], [] })
        {
            var ls = order.Select(i => lists[i]).ToList();
            string res = string.Join(',', e.Certs.Select(der => B(MacTrust.TrustedForSSL(ls, der))));
            e.Emit($"trusted {Q("[" + string.Join(' ', order) + "]")} {res}");
        }
    }
}
