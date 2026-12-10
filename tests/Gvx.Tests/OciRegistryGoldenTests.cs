using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Gvx.Oci;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/ociregistry/scenarios.jsonl (oracle/ocishadow/emit.go):
/// pulls through the fixture registry (OciRegistryFixture), with the exact
/// HTTP exchange, results, and cache layout, plus the image store, prune, disk
/// usage, import, login, and logout. Each scenario starts at a "reset" line.
/// </summary>
[Collection(OciEnvCollection.Name)]
public sealed class OciRegistryGoldenTests
{
    private static List<JsonObject> AllOps() =>
        Golden.Lines("ociregistry", "scenarios.jsonl").Select(l => (JsonObject)JsonNode.Parse(l)!).ToList();

    public static TheoryData<string> Scenarios()
    {
        var t = new TheoryData<string>();
        foreach (JsonObject o in AllOps())
        {
            if (o["op"]!.GetValue<string>() == "reset")
            {
                t.Add(o["name"]!.GetValue<string>());
            }
        }
        return t;
    }

    [Theory]
    [MemberData(nameof(Scenarios))]
    public void Scenario(string name)
    {
        var ops = new List<JsonObject>();
        bool on = false;
        foreach (JsonObject o in AllOps())
        {
            if (o["op"]!.GetValue<string>() == "reset")
            {
                on = o["name"]!.GetValue<string>() == name;
            }
            if (on)
            {
                ops.Add(o);
            }
        }
        using var r = new Runner();
        for (int i = 0; i < ops.Count; i++)
        {
            JsonObject op = ops[i];
            List<string> got = r.Run(op);
            var want = (op["out"] as JsonArray)?.Select(x => x!.GetValue<string>()).ToList() ?? [];
            Compare(name, i, op, want, got);
        }
    }

    private static void Compare(string name, int i, JsonObject op, List<string> want, List<string> got)
    {
        string ctx = $"{name} op {i} {op["op"]} {op.ToJsonString()[..Math.Min(200, op.ToJsonString().Length)]}";
        for (int j = 0; j < Math.Max(want.Count, got.Count); j++)
        {
            string w = j < want.Count ? want[j] : "<missing>";
            string g = j < got.Count ? got[j] : "<missing>";
            if (w == g)
            {
                continue;
            }
            if (w.StartsWith('{') && g.StartsWith('{') && JsonNode.DeepEquals(JsonNode.Parse(w), JsonNode.Parse(g)))
            {
                continue;
            }
            Assert.Fail($"{ctx}\nline {j}:\nwant {w}\ngot  {g}\n--- want all:\n{string.Join("\n", want)}\n--- got all:\n{string.Join("\n", got)}");
        }
    }

    internal static string QuoteList(IEnumerable<string> l) => "[" + string.Join(" ", l.Select(GoText.Quote)) + "]";

    /// <summary>The C# twin of the Go runner.</summary>
    private sealed class Runner : IDisposable
    {
        private readonly OciRegistryFixture _fx = new();
        private string _root = "";
        private string _docker = "";
        private LayerCache _cache = null!;
        private LayerCache? _cache2;
        private int _blockSize;
        private readonly List<(string from, string to)> _norm = [];

        private string CacheDir => Path.Join(_root, "cache");

        private string Cache2Dir => Path.Join(_root, "cache2");

        public void Dispose()
        {
            if (_root != "")
            {
                Directory.Delete(_root, recursive: true);
            }
        }

        private string Norm(string s)
        {
            foreach ((string from, string to) in _norm)
            {
                s = s.Replace(from, to, StringComparison.Ordinal);
            }
            return s;
        }

        private static string Str(JsonObject op, string k) => op[k]?.GetValue<string>() ?? "";

        private static bool Bool(JsonObject op, string k) => op[k]?.GetValue<bool>() ?? false;

        private static byte[] Obj(string d) => Golden.Bytes("ociregistry", "objects", d["sha256:".Length..]);

        private List<string> TakeLog()
        {
            var l = new List<string>(_fx.Log);
            _fx.Log.Clear();
            return l;
        }

        private string ErrLine(Exception e) =>
            "err " + Norm(e.Message) + $" [notcached={B(OciErrors.Is(e, OciErrors.ErrNotCached))} digest={B(OciErrors.Is(e, OciErrors.ErrDigestMismatch))} limit={B(OciErrors.Is(e, OciErrors.ErrLimitExceeded))} auth={B(OciErrors.Is(e, OciErrors.ErrAuthRequired))} schema1={B(OciErrors.Is(e, OciErrors.ErrSchema1Unsupported))}]";

        private static string B(bool b) => b ? "true" : "false";

        private List<string> Resolved(Func<ResolvedImage> f)
        {
            ResolvedImage img;
            try
            {
                img = f();
            }
            catch (Exception e) when (e is OciException or IOException)
            {
                return [ErrLine(e)];
            }
            using (img)
            {
                return
                [
                    $"ok arch={img.Architecture} manifest={img.ManifestDigest} config={img.ConfigDigest}",
                    "cfg " + img.Config.ToGoJson(),
                    "layers " + string.Join(",", img.LayerDigests),
                    "paths " + string.Join(",", img.LayerPaths.Select(Norm)),
                    $"files {img.LayerFiles?.Count ?? 0}",
                ];
            }
        }

        private List<string> Layout()
        {
            var out1 = new List<string>();
            foreach (string root in (string[])[CacheDir, Cache2Dir, _docker])
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }
                foreach (string p in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
                {
                    string rel = Norm(p);
                    byte[] b = File.ReadAllBytes(p);
                    string sum = Convert.ToHexStringLower(SHA256.HashData(b))[..16];
                    string line = $"file {rel} {b.Length} {sum}";
                    if (p.EndsWith(".id", StringComparison.Ordinal))
                    {
                        string[] f = Encoding.UTF8.GetString(b).Split([' ', '\n', '\t', '\r'], StringSplitOptions.RemoveEmptyEntries);
                        if (f.Length == 4)
                        {
                            f[3] = "TOKEN";
                        }
                        line = $"file {rel} id {string.Join(" ", f)}";
                    }
                    else if (p.EndsWith(".json", StringComparison.Ordinal) || p.EndsWith(".sum", StringComparison.Ordinal))
                    {
                        line += " " + GoText.Quote(Encoding.UTF8.GetString(b));
                    }
                    out1.Add(line);
                }
            }
            out1.Sort(StringComparer.Ordinal);
            return out1;
        }

        private List<string> ImageLines(IEnumerable<Image> imgs)
        {
            var res = new List<string>();
            foreach (Image i in imgs)
            {
                JsonNode? Strs(IEnumerable<string>? s) => s is null ? null : new JsonArray(s.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
                var o = new JsonObject
                {
                    ["name"] = i.Name, ["registry"] = i.Registry, ["repo"] = i.Repository, ["arch"] = i.Architecture, ["digest"] = i.Digest,
                    ["id"] = i.ID, ["tags"] = i.Tags.Count == 0 ? null : Strs(i.Tags), ["pinned"] = i.Pinned, ["os"] = i.OS,
                    ["created"] = i.Created.IsZero() ? "" : i.Created.UTC().FormatRfc3339Nano(), ["size"] = i.Size,
                    ["layers"] = i.LayerDigests.Count == 0 ? null : Strs(i.LayerDigests), ["diffids"] = Strs(i.DiffIDs), ["config"] = i.Config.ToGoJson(),
                    ["source"] = i.Source, ["repotags"] = Strs(i.RepoTags()), ["repodigests"] = Strs(i.RepoDigests()),
                    ["referenced"] = i.Referenced, ["archive"] = i.FromArchive, ["named"] = i.Named,
                };
                res.Add(o.ToJsonString());
            }
            return res;
        }

        private void Open(CacheOptions opts)
        {
            _blockSize = opts.BlockSize;
            _cache = LayerCache.Create(CacheDir, opts);
        }

        private void DropIds()
        {
            foreach (string p in Directory.EnumerateFiles(CacheDir, "*.id", SearchOption.AllDirectories))
            {
                File.Delete(p);
            }
        }

        private Image SelectOne(JsonObject op) => _cache.Select(Str(op, "query"), Str(op, "arch")).Images[0];

        public List<string> Run(JsonObject op)
        {
            string name = Str(op, "op");
            var o = new List<string>();
            switch (name)
            {
                case "reset":
                    if (_root != "")
                    {
                        Directory.Delete(_root, recursive: true);
                    }
                    _root = Directory.CreateTempSubdirectory("oci-golden-").FullName;
                    _docker = Path.Join(_root, "docker");
                    Directory.CreateDirectory(_docker);
                    Environment.SetEnvironmentVariable("DOCKER_CONFIG", _docker);
                    _norm.Clear();
                    _norm.AddRange([(Cache2Dir, "$CACHE2"), (CacheDir, "$CACHE"), (_docker, "$DOCKER"), (_root, "$ROOT")]);
                    Open(new CacheOptions
                    {
                        BlockSize = op["blockSize"]!.GetValue<int>(),
                        KeepBlobs = Bool(op, "keepBlobs"),
                        AlwaysVerify = Bool(op, "alwaysVerify"),
                    });
                    _cache2 = null;
                    break;
                case "putImage":
                    _fx.Manifests[Str(op, "manifest")] = Obj(Str(op, "manifest"));
                    _fx.Blobs[Str(op, "config")] = Obj(Str(op, "config"));
                    foreach (JsonNode? b in op["blobs"]!.AsArray())
                    {
                        _fx.Blobs[b!.GetValue<string>()] = Obj(b.GetValue<string>());
                    }
                    break;
                case "putManifest":
                    _fx.Manifests[Str(op, "digest")] = Obj(Str(op, "digest"));
                    break;
                case "putBlob":
                    _fx.Blobs[Str(op, "digest")] = Obj(Str(op, "digest"));
                    break;
                case "tag":
                    _fx.Tags[Str(op, "tag")] = Str(op, "digest");
                    break;
                case "set":
                    if (Str(op, "value") == "")
                    {
                        _fx.Flags.Remove(Str(op, "key"));
                    }
                    else
                    {
                        _fx.Flags[Str(op, "key")] = Str(op, "value");
                    }
                    break;
                case "dockerConfig":
                    File.WriteAllText(Path.Join(_docker, "config.json"), Str(op, "raw"));
                    break;
                case "pull":
                    {
                        List<string> res = Resolved(() => Pull.PullRegistryImage(_fx, "http://" + OciRegistryFixture.RegistryHost, OciRegistryFixture.Repo, Str(op, "ref"), Str(op, "arch"), _cache));
                        o.AddRange(TakeLog());
                        o.AddRange(res);
                        if (Bool(op, "layout"))
                        {
                            o.AddRange(Layout());
                        }
                        break;
                    }
                case "list":
                    o.AddRange(ImageLines(_cache.ListImages(Str(op, "arch"))));
                    break;
                case "select":
                    try
                    {
                        Selection sel = _cache.Select(Str(op, "query"), Str(op, "arch"));
                        o.Add("ref " + (sel.Ref?.ToString() ?? ""));
                        o.AddRange(ImageLines(sel.Images));
                    }
                    catch (OciException e)
                    {
                        o.Add("err " + Norm(e.Message) + $" [notcached={B(OciErrors.Is(e, OciErrors.ErrNotCached))} ambiguous={B(OciErrors.Is(e, OciErrors.ErrAmbiguousImage))}]");
                    }
                    break;
                case "tagImage" or "untag" or "remove":
                    {
                        Image img = SelectOne(op);
                        try
                        {
                            RemoveReport rep = new();
                            switch (name)
                            {
                                case "tagImage":
                                    _cache.Tag(img, Reference.Parse(Str(op, "target")));
                                    break;
                                case "untag":
                                    rep = _cache.Untag(img, Str(op, "tag"));
                                    break;
                                default:
                                    rep = _cache.Remove(img);
                                    break;
                            }
                            o.Add($"untagged {QuoteList(rep.Untagged)} deleted {QuoteList(rep.Deleted)}");
                        }
                        catch (OciException e)
                        {
                            o.Add("err " + Norm(e.Message));
                        }
                        o.AddRange(Layout());
                        break;
                    }
                case "prune":
                    {
                        DropIds();
                        PruneReport rep;
                        string err = "";
                        try
                        {
                            rep = _cache.PruneImages(new PruneOptions(Str(op, "arch"), Bool(op, "all")));
                        }
                        catch (PruneException e)
                        {
                            rep = e.Report;
                            err = Norm(e.Message);
                        }
                        o.Add("err " + err);
                        o.Add($"untagged {QuoteList(rep.Untagged)} deleted {QuoteList(rep.Deleted)} reclaimed {rep.SpaceReclaimed}");
                        o.AddRange(Layout());
                        break;
                    }
                case "du":
                    {
                        DropIds();
                        CacheDiskUsage du = _cache.DiskUsage();
                        o.Add("err ");
                        o.Add($"total={du.TotalImages} active={du.ActiveImages} bytes={du.TotalBytes} reclaimable={du.ReclaimableBytes}");
                        break;
                    }
                case "loadCached":
                    o.AddRange(Resolved(() => _cache.LoadCachedImage("http://" + OciRegistryFixture.RegistryHost, OciRegistryFixture.Repo, Str(op, "ref"), Str(op, "arch"))));
                    break;
                case "cachedDigest":
                    {
                        bool ok = _cache.CachedDigest("http://" + OciRegistryFixture.RegistryHost, OciRegistryFixture.Repo, Str(op, "ref"), Str(op, "arch"), out string d);
                        o.Add($"{d} {B(ok)}");
                        break;
                    }
                case "reopen":
                    Open(new CacheOptions { BlockSize = _blockSize, KeepBlobs = Bool(op, "keepBlobs"), AlwaysVerify = Bool(op, "alwaysVerify") });
                    break;
                case "import":
                    _cache2 ??= LayerCache.Create(Cache2Dir, new CacheOptions { BlockSize = _blockSize, KeepBlobs = Bool(op, "keepBlobs") });
                    o.AddRange(Resolved(() => _cache2.ImportCachedImage(_cache, "http://" + OciRegistryFixture.RegistryHost, OciRegistryFixture.Repo, Str(op, "ref"), Str(op, "arch"))));
                    o.AddRange(Layout());
                    break;
                case "damage":
                    {
                        string p = Path.Join(CacheDir, Str(op, "file"));
                        byte[] b = File.ReadAllBytes(p);
                        b[b.Length / 2] ^= 0xff;
                        File.WriteAllBytes(p, b);
                        break;
                    }
                case "truncate":
                    {
                        using var f = new FileStream(Path.Join(CacheDir, Str(op, "file")), FileMode.Open);
                        f.SetLength(10);
                        break;
                    }
                case "removeFile":
                    File.Delete(Path.Join(CacheDir, Str(op, "file")));
                    break;
                case "compile":
                    try
                    {
                        (string p, CompileStats st) = _cache.CompileAndStore(Str(op, "name"), new MemoryStream(Obj(Str(op, "digest"))));
                        o.Add($"ok {Norm(p)} {st.SHA256Hex} {st.TotalBytes}");
                    }
                    catch (OciException e)
                    {
                        o.Add("err " + Norm(e.Message));
                    }
                    o.AddRange(Layout());
                    break;
                case "hasLayer":
                    {
                        bool ok = _cache.HasLayer(Str(op, "digest"), out string p);
                        bool bok = _cache.HasBlob(Str(op, "digest"), out string bp);
                        o.Add($"layer {Norm(p)} {B(ok)} blob {Norm(bp)} {B(bok)}");
                        break;
                    }
                case "login":
                    {
                        string err = "";
                        bool rejected = false;
                        try
                        {
                            CredentialStore.Login(new CredentialStore(), _fx, Str(op, "server"), new Credentials(Str(op, "user"), Str(op, "pass"), Str(op, "identity")));
                        }
                        catch (OciException e)
                        {
                            err = Norm(e.Message);
                            rejected = OciErrors.Is(e, OciErrors.ErrLoginRejected);
                        }
                        o.AddRange(TakeLog());
                        o.Add($"err {err} [rejected={B(rejected)}]");
                        o.AddRange(Layout());
                        break;
                    }
                case "logout":
                    {
                        string err = "";
                        bool found = false;
                        try
                        {
                            found = CredentialStore.Logout(new CredentialStore(), Str(op, "server"));
                        }
                        catch (OciException e)
                        {
                            err = Norm(e.Message);
                        }
                        o.Add($"found={B(found)} err={err}");
                        o.AddRange(Layout());
                        break;
                    }
                case "push":
                    {
                        Image img = SelectOne(op);
                        try
                        {
                            Reference target = Reference.Parse(Str(op, "target"));
                            PushResult res;
                            try
                            {
                                res = _cache.PushImage(img, target, new PushOptions
                                {
                                    Client = _fx,
                                    BaseURL = Str(op, "baseURL"),
                                    Progress = ev => _fx.Log.Add($"event {ev.Kind} {ev.Digest} {ev.Size} {ev.Status}"),
                                });
                            }
                            finally
                            {
                                o.AddRange(TakeLog());
                            }
                            o.Add($"ok digest={res.Digest} config={res.ConfigDigest} pushed={res.PushedBlobs} mounted={res.MountedBlobs} skipped={res.SkippedBlobs} bytes={res.UploadedBytes}");
                        }
                        catch (OciException e)
                        {
                            o.Add("err " + Norm(e.Message) + $" [digest={B(OciErrors.Is(e, OciErrors.ErrDigestMismatch))} ref={B(OciErrors.Is(e, OciErrors.ErrInvalidReference))} nosource={B(OciErrors.Is(e, OciErrors.ErrNoRegistrySource))}]");
                        }
                        o.AddRange(_fx.PushedLines());
                        o.AddRange(Layout());
                        break;
                    }
                case "lookup":
                    {
                        (Credentials c, bool found) = new CredentialStore().Lookup(Str(op, "server"));
                        o.Add($"{GoText.Quote(c.Username)} {GoText.Quote(c.Password)} {GoText.Quote(c.IdentityToken)} {B(found)} ");
                        break;
                    }
                default:
                    throw new InvalidOperationException("unknown op " + name);
            }
            return o;
        }
    }
}

/// <summary>Tests that set DOCKER_CONFIG, a process-wide variable, run one at a time.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class OciEnvCollection
{
    public const string Name = "OciEnv";
}
