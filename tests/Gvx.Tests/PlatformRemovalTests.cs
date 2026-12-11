// Pins how the port reports the kvm and slimvm backends, which it does not
// have (docs/port/divergences.md): they fail as unregistered platforms.

using Gvx.Sdk;
using Gvx.Sentry.Platform;

namespace Gvx.Tests;

public class PlatformRemovalTests
{
    [Fact]
    public void RunscRegistryRejectsKvmAndSlimvm()
    {
        Platforms.Register();
        Assert.Equal("unknown platform: kvm", Platform.Lookup("kvm", out IConstructor? kvm)!.Message);
        Assert.Null(kvm);
        Assert.Equal("unknown platform: slimvm", Platform.Lookup("slimvm", out IConstructor? slimvm)!.Message);
        Assert.Null(slimvm);
    }

    [Fact]
    public void SdkKvmBackendIsUnavailable()
    {
        GvxException e = Assert.Throws<GvxException>(() => Sandbox.OpenPlatform(PlatformType.KVM, lockdown: false, allowUnconfinedSystrap: false));
        Assert.True(GvxErrors.Is(e, GvxErrors.ErrPlatformUnavailable));
        string want = HostFiles.Goos == "linux"
            ? "gvx: kvm backend: gvx: execution platform unavailable: unknown platform: kvm"
            : $"gvx: execution platform unavailable: the \"kvm\" backend runs on linux, not {HostFiles.Goos}";
        Assert.Equal(want, e.Message);
        Assert.Equal((false, "unknown platform: kvm"), GvxSdk.ProbeKVMInfo());
    }
}
