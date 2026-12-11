// The embedded vDSO images must equal the files Go embeds.

using System.Runtime.InteropServices;
using Gvx.Sentry.Loader;

namespace Gvx.Tests;

public sealed class VdsoDataTests
{
    private static byte[] Reference(string name) =>
        File.ReadAllBytes(Golden.PathOf("..", "..", ".references", "pkg", "sentry", "loader", "vdsodata", name));

    [Fact]
    public void ImagesMatchGoEmbeds()
    {
        Assert.True(VdsoData.Amd64.SequenceEqual(Reference("vdso_amd64.so")));
        Assert.True(VdsoData.Arm64.SequenceEqual(Reference("vdso_arm64.so")));
        var host = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? VdsoData.Arm64 : VdsoData.Amd64;
        Assert.True(VdsoData.Binary.SequenceEqual(host));
        // ELF magic.
        Assert.True(VdsoData.Binary[..4].SequenceEqual((byte[])[0x7f, (byte)'E', (byte)'L', (byte)'F']));
    }
}
