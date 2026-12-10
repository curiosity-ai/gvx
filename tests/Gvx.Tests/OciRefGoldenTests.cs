using System.Text;
using System.Text.Json.Nodes;
using Gvx.Oci;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/ociregistry/ref.jsonl (oracle/ocishadow/emit.go): pure
/// functions of pkg/oci (reference parsing, WWW-Authenticate challenges,
/// docker config keys, image config parsing, manifest chains, digests).
/// </summary>
public sealed class OciRefGoldenTests
{
    public static TheoryData<int> Lines()
    {
        var t = new TheoryData<int>();
        int n = Golden.Lines("ociregistry", "ref.jsonl").Length;
        for (int i = 0; i < n; i++)
        {
            t.Add(i);
        }
        return t;
    }

    private static string ErrText(Exception? e) => e?.Message ?? "";

    private static JsonNode? RefOut(Func<Reference> f)
    {
        try
        {
            Reference r = f();
            return RefNode(r);
        }
        catch (OciException e)
        {
            return new JsonObject
            {
                ["Registry"] = "", ["Repository"] = "", ["Tag"] = "", ["Digest"] = "", ["String"] = "", ["Familiar"] = "",
                ["FamiliarName"] = "", ["BaseURL"] = "", ["ManifestReference"] = "",
                ["Err"] = e.Message + $" [invalid={(OciErrors.Is(e, OciErrors.ErrInvalidReference) ? "true" : "false")}]",
            };
        }
    }

    private static JsonObject RefNode(Reference r) => new()
    {
        ["Registry"] = r.Registry, ["Repository"] = r.Repository, ["Tag"] = r.Tag, ["Digest"] = r.Digest,
        ["String"] = r.ToString(), ["Familiar"] = r.Familiar(), ["FamiliarName"] = r.FamiliarName(), ["BaseURL"] = r.BaseURL(),
        ["ManifestReference"] = r.ManifestReference(), ["Err"] = "",
    };

    private static JsonArray Strs(IEnumerable<string> s) => new(s.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());

    private static JsonNode? NullIfEmpty<T>(List<T>? l, Func<List<T>, JsonNode> f) => l is null || l.Count == 0 ? null : f(l);

    private static JsonNode? Compute(string fn, JsonNode input)
    {
        string S(int i) => input[i]!.GetValue<string>();
        string Str() => input.GetValue<string>();
        switch (fn)
        {
            case "ParseReference":
                return RefOut(() => Reference.Parse(Str()));
            case "ParseReferenceAt":
                return RefOut(() => Reference.ParseAt(S(0), S(1)));
            case "referenceOf":
                return RefNode(Reference.Of(S(0), S(1)));
            case "parseChallenges":
                {
                    var headers = input.AsArray().Select(x => x!.GetValue<string>()).ToList();
                    List<Challenge> all = RegistryClient.ParseChallenges(headers);
                    Challenge? sel = RegistryClient.SelectChallenge(all);
                    JsonNode? allNode = all.Count == 0 ? null : new JsonArray(all.Select(c => (JsonNode?)new JsonObject
                    {
                        ["Scheme"] = c.Scheme,
                        ["Token68"] = c.Token68,
                        ["Params"] = new JsonObject(c.Params.Select(kv => KeyValuePair.Create(kv.Key, (JsonNode?)JsonValue.Create(kv.Value)))),
                    }).ToArray());
                    return new JsonObject { ["all"] = allNode, ["ok"] = sel is not null, ["select"] = sel?.Scheme ?? "" };
                }
            case "normalizeArch":
                return Pull.NormalizeArch(Str());
            case "NormalizeRegistryRepo":
                return Pull.NormalizeRegistryRepo(S(0), S(1));
            case "normalizePullArgs":
                {
                    var r = Pull.NormalizePullArgs(S(0), S(1), S(2), S(3));
                    return Strs([r.baseURL, r.repository, r.reference, S(3) == "" ? "$HOSTARCH" : r.arch]);
                }
            case "configKeyHost":
                return CredentialStore.ConfigKeyHost(Str());
            case "configKeyMatches":
                return CredentialStore.ConfigKeyMatches(S(0), GoUrl.Parse(S(1)));
            case "configKeyFor":
                return CredentialStore.ConfigKeyFor(GoUrl.Parse(Str()));
            case "matchingKeys":
                {
                    string[] keys = ["https://index.docker.io/v1/", "docker.io", "registry-1.docker.io:443", "ghcr.io", "https://ghcr.io", "GHCR.IO/path", "http://localhost:5000", "localhost:5000", "localhost", "https://ghcr.io:443/v2/", " ghcr.io:443 ", "%zz://bad"];
                    List<string> m = CredentialStore.MatchingKeys(keys, GoUrl.Parse(Str()));
                    return m.Count == 0 ? null : Strs(m);
                }
            case "realmMayReceiveCredentials":
                return RegistryClient.RealmMayReceiveCredentials(GoUrl.Parse(S(0)), GoUrl.Parse(S(1)));
            case "canonicalHost":
                return RegistryClient.CanonicalHost(GoUrl.Parse(Str()));
            case "RegistryBaseURL":
                {
                    string b = "", be = "", k = "", ke = "";
                    try
                    {
                        b = CredentialStore.RegistryBaseURL(Str());
                    }
                    catch (OciException e)
                    {
                        be = e.Message;
                    }
                    try
                    {
                        k = CredentialStore.RegistryConfigKey(Str());
                    }
                    catch (OciException e)
                    {
                        ke = e.Message;
                    }
                    return Strs([b, be, k, ke]);
                }
            case "ParseRuntimeConfig":
                {
                    RuntimeConfig cfg;
                    try
                    {
                        cfg = Pull.ParseRuntimeConfig(Encoding.UTF8.GetBytes(Str()));
                    }
                    catch (OciException e)
                    {
                        return new JsonObject { ["err"] = e.Message };
                    }
                    return new JsonObject
                    {
                        ["argv"] = NullIfEmpty(cfg.CommandVector(null), Strs),
                        ["argv2"] = NullIfEmpty(cfg.CommandVector(["u"]), Strs),
                        ["cfg"] = cfg.ToGoJson(),
                        ["ports"] = NullIfEmpty(cfg.ExposedPortList(), l => new JsonArray(l.Select(p => (JsonNode?)new JsonObject { ["Port"] = p.Port, ["Protocol"] = p.Protocol }).ToArray())),
                        ["volumes"] = NullIfEmpty(cfg.VolumeList(), Strs),
                    };
                }
            case "parseImageConfig":
                try
                {
                    Pull.ParseImageConfig(Encoding.UTF8.GetBytes(S(0)), S(1), input[2]!.GetValue<int>());
                    return "";
                }
                catch (OciException e)
                {
                    return e.Message;
                }
            case "rejectSchema1":
                try
                {
                    Pull.RejectSchema1(Encoding.UTF8.GetBytes(Str()));
                    return "";
                }
                catch (OciException e)
                {
                    return e.Message;
                }
            case "resolveManifestChain":
                {
                    byte[] cfgBody = """{"architecture":"amd64","os":"linux"}"""u8.ToArray();
                    string cfgDesc = $$"""{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{{Digest.FromBytes(cfgBody)}}","size":{{cfgBody.Length}}}""";
                    byte[] man = Encoding.UTF8.GetBytes("""{"schemaVersion":2,"config":""" + cfgDesc + ""","layers":[]}""");
                    var bodies = new Dictionary<string, byte[]> { [Digest.FromBytes(man)] = man };
                    try
                    {
                        Pull.ResolvedManifest res = Pull.ResolveManifestChain(Encoding.UTF8.GetBytes(Str()), "amd64",
                            d => bodies.TryGetValue(d.Digest, out byte[]? b) ? b : throw new OciException("missing " + d.Digest));
                        return new JsonObject { ["chain"] = res.Chain.Count, ["config"] = res.Manifest.Config.Digest, ["layers"] = res.Manifest.Layers?.Count ?? 0 };
                    }
                    catch (OciException e)
                    {
                        return new JsonObject { ["err"] = e.Message };
                    }
                }
            case "validateSHA256":
                return ErrText(Digest.ValidateSHA256(Str()));
            case "digestValidate":
                return ErrText(Digest.Validate(Str()));
            case "normalizeDigestHex":
                return LayerCache.NormalizeDigestHex(Str());
            case "cacheKey":
                return LayerCache.CacheKey(S(0), S(1), S(2), S(3), S(4));
            case "defaultCacheDirFor":
                {
                    string env = S(1);
                    try
                    {
                        // The oracle ran on Linux, so its filepath.Join is the Unix one.
                        string d = LayerCache.DefaultCacheDirFor(S(0), _ => env, () => env == "" ? throw new OciException("no home") : "/home/u/.cache", parts => GoPath.Join(parts));
                        return Strs([d, ""]);
                    }
                    catch (OciException e)
                    {
                        return Strs(["", e.Message]);
                    }
                }
            case "ReadLine":
                return Strs([Terminal.ReadLine(new MemoryStream(Encoding.UTF8.GetBytes(Str()))), ""]);
            default:
                throw new InvalidOperationException("unknown fn " + fn);
        }
    }

    [Theory]
    [MemberData(nameof(Lines))]
    public void Vector(int line)
    {
        JsonNode rec = JsonNode.Parse(Golden.Lines("ociregistry", "ref.jsonl")[line])!;
        string fn = rec["fn"]!.GetValue<string>();
        JsonNode? want = rec["out"];
        JsonNode? got = Compute(fn, rec["in"]!);
        Assert.True(JsonNode.DeepEquals(want, got), $"{fn}({rec["in"]!.ToJsonString()}):\nwant {want?.ToJsonString()}\ngot  {got?.ToJsonString()}");
    }
}
