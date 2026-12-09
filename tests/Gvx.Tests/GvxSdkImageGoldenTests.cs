// Replays tests/golden/gvxsdk/image.txt, which oracle/gvxsdkgolden writes
// from the real pkg/gvx: the single-file ELF layer tar, initOCILayers over
// layer tars and executables (compiled into a real layer cache), and the
// pull-policy decisions of resolveRegistryImage with scripted pullers.

using System.Text.Json;
using System.Text.Json.Nodes;
using Gvx.Oci;
using Gvx.Sdk;
using Xunit;

namespace Gvx.Tests;

public sealed class GvxSdkImageGoldenTests
{
    private static string Str(JsonNode? n) => n!.GetValue<string>();

    private static List<string>? Strs(JsonNode? n) => n is JsonArray a ? a.Select(x => x!.GetValue<string>()).ToList() : null;

    private static JsonNode? Ok(object? v) => new JsonObject { ["ok"] = JsonSerializer.SerializeToNode(v) };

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

    private static Exception PullError(string name) => name switch
    {
        "net" => new GoNetException("dial tcp: connection refused"),
        "401" => new StatusException("https://r.example/v2/", 401),
        "404" => OciErrors.Wrap("fetch: oci: request https://r.example/v2/x returned HTTP 404", new StatusException("https://r.example/v2/x", 404)),
        "500" => new StatusException("https://r.example/v2/", 500),
        "auth" => OciErrors.Wrap("pull: " + OciErrors.ErrAuthRequired.Message, OciErrors.ErrAuthRequired),
        "other" => new GvxException("bad manifest"),
        "cancel" => new GvxException("canceled pull"),
        _ => throw new InvalidOperationException(name),
    };

    [Fact]
    public void ImageGolden()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "linux vectors");
        string tmp = Directory.CreateTempSubdirectory("gvx2-golden-").FullName;
        try
        {
            Replay(tmp);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    private static void Replay(string tmp)
    {
        string[] lines = Golden.Lines("gvxsdk", "image.txt");
        LayerCache rcache = GvxSdk.NewLayerCache(Path.Combine(tmp, "rcache"));
        int failures = 0;
        var report = new System.Text.StringBuilder();
        foreach (string raw in lines)
        {
            string[] f = raw.Split('\t');
            JsonNode? input = JsonNode.Parse(f[1].Replace("$T", tmp, StringComparison.Ordinal));
            JsonNode? want = JsonNode.Parse(f[2]);
            JsonNode? got = f[0] switch
            {
                "elftar" => Ok(Convert.ToHexStringLower(GvxSdk.ElfLayerTar(new byte[input!.GetValue<int>()].Select(static _ => (byte)0xab).ToArray()))),
                "layers" => Layers(input!, tmp),
                "resolve" => Resolve(input!, tmp, rcache),
                _ => throw new InvalidOperationException(f[0]),
            };
            string gotText = got!.ToJsonString().Replace(tmp, "$T", StringComparison.Ordinal);
            if (!JsonNode.DeepEquals(want, JsonNode.Parse(gotText)))
            {
                failures++;
                if (failures <= 20)
                {
                    report.Append(f[0]).Append(' ').Append(f[1].Length > 300 ? f[1][..300] : f[1]).Append("\n  want ").Append(f[2]).Append("\n  got  ").Append(gotText).Append('\n');
                }
            }
        }
        Assert.True(failures == 0, $"{failures} mismatches\n{report}");
    }

    private static byte[] Elf(ushort machine)
    {
        // elfFile(2, 1, 2, machine, one PT_LOAD at 0x400000) of the oracle.
        byte[] b = new byte[64 + 56];
        b[0] = 0x7f;
        b[1] = (byte)'E';
        b[2] = (byte)'L';
        b[3] = (byte)'F';
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[16] = 2;
        BitConverter.TryWriteBytes(b.AsSpan(18), machine);
        b[20] = 1;
        b[32] = 64;
        b[54] = 56;
        b[56] = 1;
        Span<byte> ph = b.AsSpan(64);
        ph[0] = 1;
        ph[4] = 5;
        BitConverter.TryWriteBytes(ph[16..], 0x400000UL);
        BitConverter.TryWriteBytes(ph[32..], 0x100UL);
        BitConverter.TryWriteBytes(ph[40..], 0x100UL);
        return b;
    }

    private static JsonNode? Layers(JsonNode c, string tmp)
    {
        string binPath = Path.Combine(tmp, "app.bin");
        if (!File.Exists(binPath))
        {
            File.WriteAllBytes(binPath, Elf(62));
        }
        var cfg = new Config
        {
            OCICacheDir = Path.Combine(tmp, "cache"),
            Architecture = Str(c["Arch"]).Length == 0 ? "amd64" : Str(c["Arch"]),
            Argv = Strs(c["Argv"]),
            Cmd = Strs(c["Cmd"]),
            EntrypointSet = c["EntrySet"]!.GetValue<bool>(),
            Entrypoint = Strs(c["Entrypoint"]),
            Envv = Strs(c["Envv"]),
            OCILayerTars = (c["Layers"] as JsonArray)?.Select(x => Convert.FromBase64String(x!.GetValue<string>())).ToList(),
            BinaryPath = Str(c["Binary"]),
        };
        cfg.ELFBytes = Str(c["ELF"]) switch
        {
            "amd64" => Elf(62),
            "arm64" => Elf(183),
            _ => null,
        };
        try
        {
            using PreparedLayers prep = GvxSdk.InitOCILayers(cfg, CancellationToken.None);
            return Ok(new Dictionary<string, object?>
            {
                ["digests"] = prep.Digests.Count == 0 ? null : prep.Digests,
                ["bytes"] = prep.Bytes,
                ["handles"] = prep.Handles.Count,
                ["argv"] = cfg.Argv,
                ["envv"] = cfg.Envv,
            });
        }
        catch (Exception e) when (e is GvxException or GoPathException or OciException)
        {
            return ErrNode(e);
        }
    }

    private static JsonNode? Resolve(JsonNode key, string tmp, LayerCache cache)
    {
        string policy = Str(key[0]), p = Str(key[3]);
        bool deny = key[1]!.GetValue<bool>(), expl = key[2]!.GetValue<bool>();
        using var cts = new CancellationTokenSource();
        var warn = new MemoryStream();
        bool called = false;
        ResolvedImage Puller(CancellationToken ct, string baseURL, string repo, string tag, string arch, LayerCache c)
        {
            called = true;
            if (p == "ok")
            {
                return new ResolvedImage { Architecture = "pulled" };
            }
            if (p == "cancel")
            {
                cts.Cancel();
            }
            throw PullError(p);
        }
        var req = new RegistryRequest("https://r.example", expl, "library/alpine", "3.20", "amd64", "alpine:3.20");
        try
        {
            ResolvedImage img = GvxSdk.ResolveRegistryImage(cts.Token, cache, req, new PullOrder(policy, deny, warn), Puller, () => Path.Combine(tmp, "nocache", "gvx"));
            return new JsonObject { ["ok"] = img.Architecture, ["called"] = called, ["warn"] = System.Text.Encoding.UTF8.GetString(warn.ToArray()) };
        }
        catch (Exception e)
        {
            return new JsonObject { ["err"] = e.Message, ["called"] = called, ["warn"] = System.Text.Encoding.UTF8.GetString(warn.ToArray()) };
        }
    }
}
