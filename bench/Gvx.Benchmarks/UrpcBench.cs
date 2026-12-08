// C# twin of oracle/bench_urpc_test.go: urpc call encoding, decoding, and a
// full round trip over a unet socket pair.

using System.Text.Json;
using System.Text.Json.Serialization;
using BenchmarkDotNet.Attributes;
using Gvx.Urpc;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Benchmarks;

/// <summary>Mirror of UrpcInner in oracle/golden_urpc.go.</summary>
public sealed class BenchUrpcInner
{
    public long A;
    public string B = "";
}

/// <summary>Mirror of UrpcArg in oracle/golden_urpc.go.</summary>
public sealed class BenchUrpcArg : FilePayload
{
    public string Name = "";
    public long Count;
    public byte[]? Data;
    public string[]? Tags;
    public double Ratio;
    public float Small;
    public BenchUrpcInner? Inner;
    public ulong Big;
    public long Neg;
    public bool Flag;

    [JsonPropertyName("tagged_name")]
    public string Tagged = "";
}

[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(BenchUrpcArg))]
public sealed partial class BenchUrpcJson : JsonSerializerContext;

[Config(typeof(PortConfig))]
public class UrpcBench
{
    private static readonly BenchUrpcArg s_arg = new()
    {
        Name = "container-1234", Count = 42, Tags = ["a", "b", "c"], Ratio = 0.5,
        Inner = new BenchUrpcInner { A = 7, B = "inner" }, Big = 1UL << 40, Flag = true, Tagged = "tag",
    };

    private readonly GoJsonBuffer _buf = new(1024);
    private byte[] _req = [];
    private Server? _srv;
    private Client? _client;

    [GlobalSetup]
    public void Setup()
    {
        _buf.Clear();
        Urpc.Urpc.EncodeCall(_buf, "UrpcSvc.Echo", s_arg, BenchUrpcJson.Default.BenchUrpcArg);
        _req = _buf.WrittenSpan.ToArray();
        _srv = new Server();
        _srv.Register<BenchUrpcArg, BenchUrpcArg>("UrpcSvc.Echo", (a, r) =>
        {
            r.Name = a.Name;
            r.Count = a.Count;
            r.Data = a.Data;
            r.Tags = a.Tags;
            r.Ratio = a.Ratio;
            r.Small = a.Small;
            r.Inner = a.Inner;
            r.Big = a.Big;
            r.Neg = a.Neg;
            r.Flag = a.Flag;
            r.Tagged = a.Tagged;
        }, BenchUrpcJson.Default.BenchUrpcArg, BenchUrpcJson.Default.BenchUrpcArg);
        UnetSocket.SocketPair(false, out UnetSocket? c, out UnetSocket? s);
        _srv.StartHandling(s!);
        _client = new Client(c!);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client?.Close();
        _srv?.Stop(0);
    }

    [Benchmark]
    public int UrpcEncode()
    {
        _buf.Clear();
        Urpc.Urpc.EncodeCall(_buf, "UrpcSvc.Echo", s_arg, BenchUrpcJson.Default.BenchUrpcArg);
        return _buf.WrittenCount;
    }

    [Benchmark]
    public long UrpcDecode()
    {
        GoJson.TryFrame(_req, final: false, out int end);
        Urpc.Urpc.DecodeCall(_req.AsSpan(0, end), out _, out ReadOnlySpan<byte> arg, out _);
        BenchUrpcArg a = JsonSerializer.Deserialize(arg, BenchUrpcJson.Default.BenchUrpcArg)!;
        return a.Count;
    }

    [Benchmark]
    public long UrpcCall()
    {
        var res = new BenchUrpcArg();
        _client!.Call("UrpcSvc.Echo", s_arg, ref res, BenchUrpcJson.Default.BenchUrpcArg, BenchUrpcJson.Default.BenchUrpcArg);
        return res.Count;
    }
}
