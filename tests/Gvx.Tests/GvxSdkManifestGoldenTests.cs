// Replays tests/golden/gvxsdk/manifest.txt, which oracle/gvxsdkgolden
// writes from the real pkg/gvx: the checkpoint manifest JSON, its reader,
// and the restore checks of the manifest against a Config and the prepared
// mounts of a sandbox.

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Gvx.Sdk;
using Gvx.Specs;
using Xunit;
using Mount = Gvx.Sdk.Mount;

namespace Gvx.Tests;

public sealed partial class GvxSdkManifestGoldenTests
{
    [GeneratedRegex("0x[0-9a-f]+")]
    private static partial Regex AddrRegex();

    private static string Str(JsonNode? n) => n!.GetValue<string>();

    private static JsonNode? Ok(object? v) => new JsonObject { ["ok"] = v as JsonNode ?? JsonSerializer.SerializeToNode(v) };

    private static JsonNode ErrNode(Exception e)
    {
        var o = new JsonObject { ["err"] = e.Message };
        var isList = new JsonArray();
        if (GvxErrors.Is(e, GvxErrors.ErrInvalidConfig))
        {
            isList.Add("invalid");
        }
        if (IsNotExist(e))
        {
            isList.Add("notexist");
        }
        if (isList.Count > 0)
        {
            o["is"] = isList;
        }
        return o;
    }

    private static bool IsNotExist(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is GoPathException { NotExist: true })
            {
                return true;
            }
            if (e is GvxException g)
            {
                return g.Wrapped.Any(IsNotExist);
            }
        }
        return false;
    }

    private static JsonNode? Res(Func<object?> f)
    {
        try
        {
            return Ok(f());
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            return ErrNode(e);
        }
    }

    private static List<ManifestMount>? MMounts(JsonNode? n)
    {
        if (n is null)
        {
            return null;
        }
        Assert.Null(SpecJson.UnmarshalList(System.Text.Encoding.UTF8.GetBytes(n.ToJsonString()), out List<ManifestMount>? l));
        return l;
    }

    private static string Json(byte[] b) => System.Text.Encoding.UTF8.GetString(b);

    private static PreparedMountInfo Prepared(JsonNode p) => new()
    {
        Mount = p["Mount"].Deserialize<Mount>()!,
        HostPath = Str(p["HostPath"]),
        BackingReadOnly = p["BackingReadOnly"]!.GetValue<bool>(),
        Dynamic = p["Dynamic"]!.GetValue<bool>(),
        HasWorkspace = p["Workspace"]!.GetValue<bool>(),
        HasVolume = p["Volume"]!.GetValue<bool>(),
        HasUpperVolume = p["Upper"]!.GetValue<bool>(),
    };

    [Fact]
    public void ManifestGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "linux vectors");
        string tmp = Directory.CreateTempSubdirectory("gvx2-golden-").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(tmp, "vols"));
            Replay(tmp);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    private static void Replay(string tmp)
    {
        var host = new HostEnv { Goos = "linux", Goarch = "amd64" };
        int failures = 0;
        var report = new System.Text.StringBuilder();
        foreach (string raw in Golden.Lines("gvxsdk", "manifest.txt"))
        {
            string[] f = raw.Split('\t');
            JsonNode? input = JsonNode.Parse(f[1].Replace("$T", tmp, StringComparison.Ordinal));
            JsonNode? want = JsonNode.Parse(f[2]);
            JsonNode? got = Run(f[0], input, tmp, host);
            string gotText = AddrRegex().Replace(got?.ToJsonString().Replace(tmp, "$T", StringComparison.Ordinal) ?? "null", "0xADDR");
            if (!JsonNode.DeepEquals(want, JsonNode.Parse(gotText)))
            {
                failures++;
                if (failures <= 20)
                {
                    report.Append(f[0]).Append(' ').Append(f[1]).Append("\n  want ").Append(f[2]).Append("\n  got  ").Append(gotText).Append('\n');
                }
            }
        }
        Assert.True(failures == 0, $"{failures} mismatches\n{report}");
    }

    private static JsonNode? Run(string op, JsonNode? input, string tmp, HostEnv host)
    {
        switch (op)
        {
            case "marshal":
            {
                var m = new CheckpointManifest();
                Assert.Null(SpecJson.Unmarshal(System.Text.Encoding.UTF8.GetBytes(input!.ToJsonString()), m));
                return Ok(Json(m.MarshalJSON()));
            }
            case "parse":
            {
                string text = Str(input![0]), dir = Str(input[1]);
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), text);
                return Res(() => Json(GvxSdk.ReadAndParseManifest(dir).MarshalJSON()));
            }
            case "parse-big":
            {
                string dir = Str(input);
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), "{\"version\":1,\"layer_digests\":[\"" + new string('a', 1 << 20) + "\"]}");
                return Res(() => GvxSdk.ReadAndParseManifest(dir));
            }
            case "parse-missing":
                return Res(() => GvxSdk.ReadAndParseManifest(Str(input)));
            case "parse-odd":
            {
                string odd = Path.Combine(tmp, "m", "odd");
                if (!Directory.Exists(odd))
                {
                    Directory.CreateDirectory(Path.Combine(odd, "dir", "manifest.json"));
                    if (!OperatingSystem.IsWindows())
                    {
                        File.SetUnixFileMode(Path.Combine(odd, "dir", "manifest.json"), (UnixFileMode)0x1E8 /* 0750 */);
                    }
                    Directory.CreateDirectory(Path.Combine(odd, "nofile"));
                    Directory.CreateDirectory(Path.Combine(odd, "link"));
                    File.WriteAllText(Path.Combine(odd, "target.json"), "{\"version\":1}");
                    File.CreateSymbolicLink(Path.Combine(odd, "link", "manifest.json"), "../target.json");
                    File.WriteAllBytes(Path.Combine(odd, "file"), []);
                }
                return Res(() => GvxSdk.ReadAndParseManifest(Str(input)));
            }
            case "natpolicy":
                return Res(() =>
                {
                    var m = new CheckpointManifest { Version = input!["Version"]!.GetValue<long>(), NetMode = Str(input["NetMode"]), NATPolicyRequired = input["Required"]!.GetValue<bool>() };
                    GvxSdk.ValidateManifestNATPolicy(m, input["Supplied"]!.GetValue<bool>());
                    return true;
                });
            case "preflight":
                return Res(() =>
                {
                    GvxSdk.ValidateManifestMountsPreflight(new CheckpointManifest { Version = input!["Version"]!.GetValue<long>(), Mounts = MMounts(input["Mounts"]) });
                    return true;
                });
            case "inheritlimits":
            case "prepare":
            {
                var cfg = new Config
                {
                    VolumeDir = Path.Combine(tmp, "vols"),
                    Mounts = input!["Mounts"].Deserialize<List<Mount>>(),
                    RootVolume = Str(input["RootVolume"]),
                };
                var m = new CheckpointManifest { Version = 3, Mounts = MMounts(input["Bundle"]) };
                return Res(() =>
                {
                    if (op == "inheritlimits")
                    {
                        GvxSdk.InheritRestoreMountLimits(cfg, m);
                        return cfg.Mounts;
                    }
                    Dictionary<string, bool> ro = GvxSdk.PrepareRestoreConfigMounts(cfg, m, host);
                    object?[]? pairs = ro.Count == 0 ? null : ro.OrderBy(static kv => kv.Key, StringComparer.Ordinal).Select(static kv => new object[] { kv.Key, kv.Value }).ToArray();
                    return new object?[] { cfg.Mounts, pairs };
                });
            }
            case "manifestmounts":
            {
                var prepared = (input!["Mounts"] as JsonArray)?.Select(p => Prepared(p!)).ToList() ?? [];
                List<ManifestMount>? mm = GvxSdk.SandboxManifestMounts(prepared);
                return Ok(JsonNode.Parse(Json(SpecJson.MarshalList(mm))));
            }
            case "validatemounts":
            {
                var prepared = (input!["Prepared"] as JsonArray)?.Select(p => Prepared(p!)).ToList() ?? [];
                List<ServeMount> serve = input["Serve"].Deserialize<List<ServeMount>>() ?? [];
                try
                {
                    GvxSdk.ValidateManifestMounts(MMounts(input["Bundle"]), prepared, serve);
                }
                catch (GvxException e)
                {
                    return ErrNode(e);
                }
                object?[]? got = prepared.Count == 0 ? null : prepared.Select(static p => new object[] { p.Mount.Kind, p.Mount.GuestPath, p.Mount.ReadOnly, p.Dynamic }).ToArray();
                return Ok(got);
            }
            default:
                throw new InvalidOperationException("unknown op " + op);
        }
    }
}
