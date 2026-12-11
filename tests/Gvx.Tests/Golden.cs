using System.IO.Compression;
using System.Runtime.CompilerServices;

namespace Gvx.Tests;

/// <summary>Locates golden files written by oracle/ (scripts/gen.sh).</summary>
internal static class Golden
{
    private static readonly string s_root = FindRoot();

    private static string FindRoot([CallerFilePath] string self = "")
    {
        // tests/Gvx.Tests/Golden.cs -> tests/golden
        string dir = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(self)!, "..", "golden"));
        if (!Directory.Exists(dir))
        {
            throw new DirectoryNotFoundException($"golden data not found at {dir}; run scripts/gen.sh");
        }
        return dir;
    }

    public static string PathOf(params string[] parts) => Path.Combine([s_root, .. parts]);

    public static string[] Lines(params string[] parts) => File.ReadAllLines(PathOf(parts));

    public static byte[] Bytes(params string[] parts) => File.ReadAllBytes(PathOf(parts));

    public static byte[] Gunzip(params string[] parts)
    {
        using var src = File.OpenRead(PathOf(parts));
        using var gz = new GZipStream(src, CompressionMode.Decompress);
        using var ms = new MemoryStream();
        gz.CopyTo(ms);
        return ms.ToArray();
    }
}
