// Tests of pkg/sentry/socket/plugin (plugin.go) and the InitPluginStack
// handler of runsc/boot/network.go. No plugin stack is ported, so a test
// stack stands in for one.

using Gvx.Runsc.Boot;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Socket.Plugin;
using Microsoft.Win32.SafeHandles;
using Xunit;
using BootNetwork = Gvx.Runsc.Boot.Network;

namespace Gvx.Tests;

public class PluginStackTests
{
    private sealed class FakePluginStack : TestStack, IPluginStack
    {
        public InitStackArgs? Args;

        public void Init(InitStackArgs args) => Args = args;
    }

    [Fact]
    public void InitWithoutAStackFailsAsGo()
    {
        var e = Assert.Throws<InvalidOperationException>(() => new BootNetwork().InitPluginStack(new InitPluginStackArgs()));
        Assert.Equal("plugin stack is not registered", e.Message);
    }

    [Fact]
    public void InitPassesDupsOfThePayloadFds()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var stack = new FakePluginStack();
        using var f = File.OpenHandle("/dev/null");
        var args = new InitPluginStackArgs { InitStr = "dpdk", Files = [f] };
        new BootNetwork { PluginStack = stack }.InitPluginStack(args);
        Assert.Equal("dpdk", stack.Args!.InitStr);
        long fd = Assert.Single(stack.Args.FDs);
        Assert.NotEqual((long)f.DangerousGetHandle(), fd);
        using var dup = new SafeFileHandle((nint)fd, ownsHandle: true);
        Assert.False(dup.IsInvalid);
    }

    [Fact]
    public void NoStackRegistersWithoutThePluginBuild() => Assert.Null(Plugin.GetPluginStack());
}
