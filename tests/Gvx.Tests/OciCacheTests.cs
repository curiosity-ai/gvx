using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Gvx.Oci;

namespace Gvx.Tests;

/// <summary>
/// Behavior of pkg/oci that the goldens cannot pin: allocation-free blob
/// hashing, the identity token formats of fileid_unix.go and
/// fileid_windows.go, and the idle timeout of the default HTTP client over a
/// real socket (registry_test.go TestRegistryClientFailsWhenTheBodyStalls).
/// </summary>
public sealed class OciCacheTests
{
    [Fact]
    public void HashFileAllocatesNothing()
    {
        string dir = Directory.CreateTempSubdirectory("oci-hash-").FullName;
        try
        {
            string p = Path.Join(dir, "blob");
            byte[] data = new byte[300_000];
            new Random(5).NextBytes(data);
            File.WriteAllBytes(p, data);
            using FileStream f = File.OpenRead(p);
            string want = Convert.ToHexStringLower(SHA256.HashData(data));
            Assert.Equal(want, LayerCache.HashFile(f, data.Length));
            long bytes = Alloc.Min(f, s =>
            {
                Span<byte> sum = stackalloc byte[32];
                LayerCache.HashFile(s, 300_000, sum);
            });
            Assert.Equal(0, bytes);
            Span<byte> got = stackalloc byte[32];
            LayerCache.HashFile(f, data.Length, got);
            Assert.True(LayerCache.SumEqualsHex(got, want));
            Assert.False(LayerCache.SumEqualsHex(got, want[..^1] + "x"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void FileIdentityTokens()
    {
        FileId u = FileId.Unix(0x803, 0x1a2b, 1700000000, 5, 1700000001, 0);
        Assert.Equal("u1:803:1a2b:1700000000:5:1700000001:0", u.Token);
        Assert.Equal("u1:803:1a2b", u.HandleKey);
        Assert.Equal("1700000000:5", u.WriteStamp);
        Assert.False(u.Coarse);
        Assert.True(FileId.Unix(1, 2, 3, 0, 4, 0).Coarse);
        FileId w = FileId.Windows(0xabc, 0x11, 0x22, 133000000000000000, 133000000000000001);
        Assert.Equal("w1:abc:11:22:133000000000000000:133000000000000001", w.Token);
        Assert.Equal("133000000000000000", w.WriteStamp);
        Assert.False(w.Coarse);
        Assert.Equal(1700000001, u.ChangeTime.Unix());
    }

    [Fact]
    public void LayerIdentityIsStampedOnThisHost()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string dir = Directory.CreateTempSubdirectory("oci-id-").FullName;
        try
        {
            string p = Path.Join(dir, "f");
            File.WriteAllText(p, "x");
            using FileStream f = File.OpenRead(p);
            Assert.True(FileOps.FileIdentity(f, out FileId id));
            Assert.StartsWith("u1:", id.Token, StringComparison.Ordinal);
            Assert.Equal(7, id.Token.Split(':').Length);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void DefaultClientFailsWhenTheBodyStalls()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var release = new ManualResetEventSlim();
        var server = new Thread(() =>
        {
            using TcpClient c = listener.AcceptTcpClient();
            NetworkStream s = c.GetStream();
            var req = new StringBuilder();
            var buf = new byte[1];
            while (!req.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && s.Read(buf) == 1)
            {
                req.Append((char)buf[0]);
            }
            s.Write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\nfirst bytes\r\n"u8);
            s.Flush();
            release.Wait(TimeSpan.FromSeconds(30));
        })
        { IsBackground = true };
        server.Start();
        Limits lim = Limits.Default();
        lim.RegistryIdleTimeout = TimeSpan.FromSeconds(3);
        using var rc = new RegistryClient(null, $"http://127.0.0.1:{port}", "app", lim, null);
        using Stream body = rc.OpenBlob(Digest.FromBytes("x"u8), CancellationToken.None);
        byte[] b = new byte[64];
        int n = body.Read(b);
        Assert.Equal("first bytes", Encoding.ASCII.GetString(b, 0, n));
        IOException e = Assert.Throws<IOException>(() => body.Read(b));
        Assert.Contains("stalled", e.Message, StringComparison.Ordinal);
        release.Set();
        server.Join(TimeSpan.FromSeconds(10));
    }
}
