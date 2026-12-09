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

    /// <summary>
    /// Replays tests/golden/sentrycontrol/strace.txt (controlStrace in
    /// oracle/controlgolden/control_golden_test.go): Logging.Change through
    /// urpc, and the strace bits it leaves on syscalls both tables have.
    /// </summary>
    [Fact]
    public void ControlLoggingStraceMatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        var server = new Gvx.Urpc.Server();
        try
        {
            StracePkg.Initialize();
            var table = SyscallTable.Lookup(OS.Linux, Gvx.Sentry.Arch.Arch.AMD64)!;
            server.Register(new Gvx.Sentry.Control.Logging());
            Assert.Equal(Gvx.Errors.Errno.NOERRNO, Gvx.Unet.Socket.SocketPair(false, out var cs, out var ss));
            server.StartHandling(ss!);
            var client = new Gvx.Urpc.Client(cs!);
            var o = new List<string>();
            void Change(Gvx.Sentry.Control.Controlapi.LoggingArgs args)
            {
                var code = new Gvx.Sentry.Control.Int64Result();
                string err = "-";
                try
                {
                    client.Call("Logging.Change", args, ref code);
                }
                catch (Gvx.Urpc.UrpcException e)
                {
                    err = e.Message;
                }
                o.Add($"call Logging.Change {code.Value} {GoText.Quote(err)}");
                var bits = new System.Text.StringBuilder("bits");
                foreach (ulong sysno in (ReadOnlySpan<ulong>)[3, 13, 56, 59, 60, 62, 231, 100000])
                {
                    bits.Append($" {sysno}=0x{table.FeatureEnable.Word(sysno) & SyscallFlags.StraceEnableBits:x}");
                }
                o.Add(bits.ToString());
            }
            Change(new() { SetStrace = true, EnableStrace = true, StraceAllowlist = ["close", "bogus"] });
            Change(new() { SetStrace = true, EnableStrace = true, StraceAllowlist = ["close", "kill"] });
            Change(new() { SetEventStrace = true, StraceEventAllowlist = ["clone", "close"] });
            Change(new() { SetEventStrace = true, StraceEventAllowlist = ["nope"] });
            Change(new() { SetStrace = true, EnableStrace = true });
            Change(new() { SetStrace = true });
            Change(new() { SetEventStrace = true });
            client.Close();
            Assert.Equal(Golden.Lines("sentrycontrol", "strace.txt"), o);
        }
        finally
        {
            server.Stop(0);
            StracePkg.Disable(SinkType.SinkTypeLog | SinkType.SinkTypeEvent);
            f.Close();
        }
    }
}
