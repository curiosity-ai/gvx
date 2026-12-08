// Differential tests for runsc/boot/sentryapi against tests/golden/sentryapi
// (oracle/golden_sentryapi.go).

using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Gvx.Runsc;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Specs;
using Gvx.Urpc;

namespace Gvx.Tests;

public sealed class SentryapiGoldenTests
{
    private static readonly SentryapiJson J = SentryapiJson.Default;

    private static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string Text(string hex) => Encoding.UTF8.GetString(Hex(hex));

    private static string HexOf(string s) => s.Length == 0 ? "-" : Convert.ToHexStringLower(Encoding.UTF8.GetBytes(s));

    private static IEnumerable<string[]> Lines(string file, string kind) =>
        Golden.Lines("sentryapi", file).Select(l => l.Split(' ')).Where(f => f[0] == kind);

    private static Spec SpecOf(string hexAnnotations)
    {
        var spec = new Spec { Annotations = [] };
        using var doc = JsonDocument.Parse(Hex(hexAnnotations));
        foreach (JsonProperty p in doc.RootElement.EnumerateObject())
        {
            spec.Annotations[p.Name] = p.Value.GetString()!;
        }
        return spec;
    }

    [Fact]
    public void ConstantsMatchGo()
    {
        var fields = typeof(Sentryapi).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral).ToDictionary(f => f.Name, f => (string)f.GetRawConstantValue()!);
        int n = 0;
        foreach (string[] f in Lines("consts.txt", "const"))
        {
            Assert.True(fields.TryGetValue(f[1], out string? v), f[1]);
            Assert.Equal(Text(f[2]), v);
            n++;
        }
        Assert.Equal(n, fields.Count);
    }

    private static void RoundTrip<T>(string json, JsonTypeInfo<T> info)
    {
        T v = JsonSerializer.Deserialize(Encoding.UTF8.GetBytes(json), info)!;
        var buf = new GoJsonBuffer();
        Urpc.Urpc.WriteValue(buf, v, info);
        Assert.Equal(json, Encoding.UTF8.GetString(buf.WrittenSpan));
    }

    [Fact]
    public void JsonRoundTripsGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("sentryapi", "json.txt"))
        {
            string[] f = line.Split(' ');
            string json = Text(f[1]);
            switch (f[0])
            {
                case "CreateArgs": RoundTrip(json, J.CreateArgs); break;
                case "StartArgs": RoundTrip(json, J.StartArgs); break;
                case "PortForwardOpts": RoundTrip(json, J.PortForwardOpts); break;
                case "RestoreOpts": RoundTrip(json, J.RestoreOpts); break;
                case "RestoreReply": RoundTrip(json, J.RestoreReply); break;
                case "WaitPIDArgs": RoundTrip(json, J.WaitPIDArgs); break;
                case "WaitFSRestoreArgs": RoundTrip(json, J.WaitFSRestoreArgs); break;
                case "SignalArgs": RoundTrip(json, J.SignalArgs); break;
                case "CreateTraceSessionArgs": RoundTrip(json, J.CreateTraceSessionArgs); break;
                case "DrainDentryCacheArgs": RoundTrip(json, J.DrainDentryCacheArgs); break;
                case "MountArgs": RoundTrip(json, J.MountArgs); break;
                case "FSSaveArgs": RoundTrip(json, J.FSSaveArgs); break;
                case "Savings": RoundTrip(json, J.Savings); break;
                case "EventOut": RoundTrip(json, J.EventOut); break;
                case "CreateLinksAndRoutesArgs": RoundTrip(json, J.CreateLinksAndRoutesArgs); break;
                case "InitPluginStackArgs": RoundTrip(json, J.InitPluginStackArgs); break;
                case "FDMapping": RoundTrip(json, J.FDMapping); break;
                default: Assert.Fail(f[0]); break;
            }
            n++;
        }
        Assert.Equal(22, n);
    }

    [Fact]
    public void DefaultLoopbackLinkMatchesGo()
    {
        string line = Golden.Lines("sentryapi", "json.txt").Where(l => l.StartsWith("CreateLinksAndRoutesArgs ", StringComparison.Ordinal)).Last();
        using var doc = JsonDocument.Parse(Hex(line.Split(' ')[1]));
        string want = doc.RootElement.GetProperty("LoopbackLinks")[0].GetRawText();
        var args = new CreateLinksAndRoutesArgs { LoopbackLinks = [Sentryapi.DefaultLoopbackLink] };
        var buf = new GoJsonBuffer();
        Urpc.Urpc.WriteValue(buf, args, J.CreateLinksAndRoutesArgs);
        using var got = JsonDocument.Parse(buf.WrittenMemory);
        Assert.Equal(want, got.RootElement.GetProperty("LoopbackLinks")[0].GetRawText());
    }

    [Fact]
    public void SignalModeStrings()
    {
        foreach (string[] f in Lines("funcs.txt", "mode"))
        {
            Assert.Equal(Text(f[2]), ((SignalDeliveryMode)long.Parse(f[1])).String());
        }
    }

    [Fact]
    public void PodMountHintsMatchGo()
    {
        int n = 0;
        foreach (string[] f in Lines("funcs.txt", "podhints"))
        {
            Spec spec = SpecOf(f[1]);
            string got;
            try
            {
                PodMountHints h = PodMountHints.NewPodMountHints(spec);
                var buf = new GoJsonBuffer();
                Urpc.Urpc.WriteValue(buf, h, J.PodMountHints);
                got = "J" + Encoding.UTF8.GetString(buf.WrittenSpan);
            }
            catch (InvalidOperationException e)
            {
                got = "E" + e.Message;
            }
            Assert.Contains(HexOf(got), f[2].Split('|'));
            n++;
        }
        Assert.Equal(7, n);
    }

    [Fact]
    public void RootfsHintMatchesGo()
    {
        int n = 0;
        foreach (string[] f in Lines("funcs.txt", "rootfs"))
        {
            string got;
            try
            {
                RootfsHint? h = RootfsHint.NewRootfsHint(SpecOf(f[1]));
                got = h is null ? "N" : "V" + GoSyntax.PlusVPtr(h);
            }
            catch (InvalidOperationException e)
            {
                got = "E" + e.Message;
            }
            Assert.Contains(HexOf(got), f[2].Split('|'));
            n++;
        }
        Assert.Equal(11, n);
    }

    [Fact]
    public void MountHintMethods()
    {
        foreach (string[] f in Lines("funcs.txt", "hint"))
        {
            MountHint h = JsonSerializer.Deserialize(Hex(f[1]), J.MountHint)!;
            var buf = new GoJsonBuffer();
            Urpc.Urpc.WriteValue(buf, h, J.MountHint);
            Assert.Equal(Text(f[1]), Encoding.UTF8.GetString(buf.WrittenSpan));
            Assert.Equal(bool.Parse(f[2]), h.ShouldShareMount());
            Assert.Equal(bool.Parse(f[3]), h.IsSandboxLocal());
            Assert.Equal(long.Parse(f[4]), (long)h.FileAccessType());
        }
    }

    [Fact]
    public void AnnotationsMatchGo()
    {
        int n = 0;
        foreach (string[] f in Lines("funcs.txt", "annot"))
        {
            Spec spec = SpecOf(f[1]);
            var conf = new Config { TestOnlyAutosaveImagePath = f[2] == "-" ? "" : Text(f[2]) };
            Assert.Equal(f[3] == "-" ? "" : Text(f[3]), Sentryapi.GetAnnotationFSCheckpointPath(spec));
            Assert.Equal(bool.Parse(f[4]), Sentryapi.GetAnnotationFSCheckpointDirect(spec));
            string[]? paths = Sentryapi.GetAnnotationFSCheckpointPaths(spec);
            Assert.Equal(Text(f[5]), paths is null ? "null" : "[" + string.Join(",", paths.Select(p => "\"" + p + "\"")) + "]");
            string ck;
            try
            {
                ck = Sentryapi.GetAnnotationCheckpointPath(conf, spec);
            }
            catch (InvalidOperationException e)
            {
                ck = "E" + e.Message;
            }
            Assert.Equal(f[6] == "-" ? "" : Text(f[6]), ck);
            string cs;
            try
            {
                cs = Sentryapi.GetAnnotationCheckpointCompression(spec).Value;
            }
            catch (Exception e)
            {
                cs = "E" + e.Message;
            }
            Assert.Equal(Text(f[7]), cs);
            Assert.Equal(bool.Parse(f[8]), Sentryapi.GetAnnotationCheckpointDirect(spec));
            n++;
        }
        Assert.Equal(8, n);
    }

    [Fact]
    public void ReadInitConfigMatchesGo()
    {
        var conv = new SessionConfigJsonConverter();
        foreach (string[] f in Lines("funcs.txt", "initconfig"))
        {
            string got;
            try
            {
                InitConfig c = Sentryapi.ReadInitConfig(Hex(f[1]));
                var buf = new System.Buffers.ArrayBufferWriter<byte>();
                using (var w = new Utf8JsonWriter(buf))
                {
                    conv.Write(w, c.TraceSession, JsonSerializerOptions.Default);
                }
                got = Encoding.UTF8.GetString(buf.WrittenSpan);
            }
            catch (InvalidOperationException e)
            {
                got = "E" + e.Message;
            }
            Assert.Equal(Text(f[2]), got);
        }
    }

    [Fact]
    public void IPWithPrefixAndRoutes()
    {
        foreach (string[] f in Lines("funcs.txt", "ipprefix"))
        {
            IPWithPrefix p = JsonSerializer.Deserialize(Hex(f[1]), JsonTypeInfoOf<IPWithPrefix>())!;
            Assert.Equal(Text(f[2]), p.ToString());
        }
        foreach (string[] f in Lines("funcs.txt", "route"))
        {
            Route r = JsonSerializer.Deserialize(Hex(f[1]), JsonTypeInfoOf<Route>())!;
            Assert.Equal(bool.Parse(f[2]), r.Empty());
        }
    }

    private static JsonTypeInfo<T> JsonTypeInfoOf<T>() => (JsonTypeInfo<T>)J.GetTypeInfo(typeof(T))!;

    [Fact]
    public void SelfFilestore()
    {
        foreach (string[] f in Lines("funcs.txt", "filestore"))
        {
            string src = f[1] == "-" ? "" : Text(f[1]), id = f[2] == "-" ? "" : Text(f[2]);
            Assert.Equal(Text(f[3]), Sentryapi.SelfFilestorePath(src, id));
            Assert.Equal(Text(f[4]), Sentryapi.SelfFilestoreName(id));
        }
    }
}
