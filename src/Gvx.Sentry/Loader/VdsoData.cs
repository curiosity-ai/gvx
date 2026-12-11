// Port of pkg/sentry/loader/vdsodata (vdsodata_amd64.go, vdsodata_arm64.go).

using System.Runtime.InteropServices;

namespace Gvx.Sentry.Loader;

/// <summary>The compiled vDSO images the loader maps into guests (Go: package vdsodata).</summary>
public static class VdsoData
{
    private static byte[] Load(string name)
    {
        using var s = typeof(VdsoData).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"missing embedded {name}");
        var b = new byte[s.Length];
        s.ReadExactly(b);
        return b;
    }

    private static readonly Lazy<byte[]> s_amd64 = new(() => Load("vdso_amd64.so"));
    private static readonly Lazy<byte[]> s_arm64 = new(() => Load("vdso_arm64.so"));

    /// <summary>The amd64 image.</summary>
    public static ReadOnlySpan<byte> Amd64 => s_amd64.Value;

    /// <summary>The arm64 image.</summary>
    public static ReadOnlySpan<byte> Arm64 => s_arm64.Value;

    /// <summary>
    /// The image for the host architecture (Go: Binary, chosen at build time).
    /// Throws on architectures Go does not build for.
    /// </summary>
    public static ReadOnlySpan<byte> Binary => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => Amd64,
        Architecture.Arm64 => Arm64,
        var a => throw new PlatformNotSupportedException($"no vDSO for {a}"),
    };
}
