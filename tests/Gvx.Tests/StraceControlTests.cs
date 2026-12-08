// Tests sentry/control's strace toggles (pkg/sentry/control/logging.go)
// against the strace enable bits of the syscall table.

using Gvx.Abi;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Strace;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Tests;

[Collection(StraceCollection.Name)]
public sealed class StraceControlTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    /// <summary>
    /// sentry/control's Logging.Change configures strace (pkg/sentry/control/logging.go):
    /// an unknown name fails with Go's text, and the log and event toggles
    /// set and clear the table bits.
    /// </summary>
    [Fact]
    public void ControlLoggingTogglesStrace()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            StracePkg.Initialize();
            var table = SyscallTable.Lookup(OS.Linux, Gvx.Sentry.Arch.Arch.AMD64)!;
            var logging = new Gvx.Sentry.Control.Logging();
            var code = new Gvx.Sentry.Control.Int64Result();
            var e = Assert.Throws<InvalidOperationException>(() => logging.Change(
                new Gvx.Sentry.Control.Controlapi.LoggingArgs { SetStrace = true, EnableStrace = true, StraceAllowlist = ["bogus"] }, code));
            Assert.Equal("error configuring strace: syscall \"bogus\" not found", e.Message);
            logging.Change(new Gvx.Sentry.Control.Controlapi.LoggingArgs { SetStrace = true, EnableStrace = true, StraceAllowlist = ["getpid"] }, code);
            Assert.Equal(SyscallFlags.StraceEnableLog, table.FeatureEnable.Word(39) & SyscallFlags.StraceEnableBits);
            Assert.Equal(0u, table.FeatureEnable.Word(3) & SyscallFlags.StraceEnableBits);
            logging.Change(new Gvx.Sentry.Control.Controlapi.LoggingArgs { SetEventStrace = true, StraceEventAllowlist = ["close"] }, code);
            Assert.Equal(SyscallFlags.StraceEnableEvent, table.FeatureEnable.Word(3) & SyscallFlags.StraceEnableBits);
            logging.Change(new Gvx.Sentry.Control.Controlapi.LoggingArgs { SetStrace = true, EnableStrace = true }, code);
            Assert.Equal(SyscallFlags.StraceEnableBits, table.FeatureEnable.Word(3) & SyscallFlags.StraceEnableBits);
            logging.Change(new Gvx.Sentry.Control.Controlapi.LoggingArgs { SetStrace = true, SetEventStrace = true }, code);
            Assert.Equal(0u, table.FeatureEnable.Word(3) & SyscallFlags.StraceEnableBits);
            Assert.Equal(0u, table.FeatureEnable.Word(39) & SyscallFlags.StraceEnableBits);
        }
        finally
        {
            StracePkg.Disable(SinkType.SinkTypeLog | SinkType.SinkTypeEvent);
            f.Close();
        }
    }
}
