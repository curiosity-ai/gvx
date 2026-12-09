// C# twin of oracle/bench_ociregistry_test.go: layer cache blob verification
// and store lookups over the same fixed image, pulled from an in-memory registry.
using System.Net;
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Gvx.Oci;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class OciStoreBench
{
    private const string Config = """{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/true"]},"rootfs":{"type":"layers","diff_ids":["sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"]}}""";

    private string _dir = "";
    private LayerCache _cache = null!;
    private string _blob = "";

    private static string Sha(byte[] b) => "sha256:" + Convert.ToHexStringLower(SHA256.HashData(b));

    private sealed class Registry(Dictionary<string, byte[]> objects) : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            if (!objects.TryGetValue(path, out byte[]? body))
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new ByteArrayContent([]), RequestMessage = request };
            }
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(request.Method == HttpMethod.Head ? [] : body),
                RequestMessage = request,
            };
            if (path.Contains("/manifests/", StringComparison.Ordinal))
            {
                resp.Headers.TryAddWithoutValidation("Docker-Content-Digest", Sha(body));
            }
            return resp;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    /// <summary>The benchFill generator of oracle/bench_oci_test.go.</summary>
    private static void Fill(Span<byte> p, ulong seed)
    {
        const string line = "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do\n";
        ulong x = seed * 0x9E3779B97F4A7C15 + 1;
        for (int i = 0; i < p.Length; i++)
        {
            if ((i >> 6) % 4 == 0)
            {
                x = x * 6364136223846793005 + 1442695040888963407;
                p[i] = (byte)(x >> 56);
            }
            else
            {
                p[i] = (byte)line[i & 63];
            }
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        _dir = Directory.CreateTempSubdirectory("oci-bench-").FullName;
        _cache = LayerCache.Create(_dir, new CacheOptions { BlockSize = 4096 });
        byte[] layer = new byte[1024];
        byte[] config = System.Text.Encoding.UTF8.GetBytes(Config);
        byte[] manifest = System.Text.Encoding.UTF8.GetBytes(
            $$"""{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{{Sha(config)}}","size":{{config.Length}}},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{{Sha(layer)}}","size":{{layer.Length}}}]}""");
        var reg = new Registry(new Dictionary<string, byte[]>
        {
            ["/v2/app/manifests/v1"] = manifest,
            ["/v2/app/manifests/" + Sha(manifest)] = manifest,
            ["/v2/app/blobs/" + Sha(config)] = config,
            ["/v2/app/blobs/" + Sha(layer)] = layer,
        });
        Pull.PullRegistryImage(reg, "http://localhost:5000", "app", "v1", "amd64", _cache).Dispose();
        byte[] blob = new byte[1 << 20];
        Fill(blob, 7);
        _blob = Sha(blob);
        string p = _cache.BlobPath(_blob);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllBytes(p, blob);
        if (!_cache.HasBlob(_blob, out _))
        {
            throw new InvalidOperationException("blob missing");
        }
    }

    [GlobalCleanup]
    public void Cleanup() => Directory.Delete(_dir, recursive: true);

    [Benchmark(Description = "OciStore/HasBlobVerified")]
    public bool HasBlobVerified() => _cache.HasBlob(_blob, out _);

    [Benchmark(Description = "OciStore/BlobVerify1M")]
    public bool BlobVerify1M() => LayerCache.Create(_dir, new CacheOptions { BlockSize = 4096 }).HasBlob(_blob, out _);

    [Benchmark(Description = "OciStore/CachedDigest")]
    public bool CachedDigest() => _cache.CachedDigest("http://localhost:5000", "app", "v1", "amd64", out _);

    [Benchmark(Description = "OciStore/ParseReference")]
    public Reference ParseReference() => Reference.Parse("ghcr.io/org/team/image:v1.2.3");
}
