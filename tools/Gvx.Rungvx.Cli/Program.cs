// Port of cmd/rungvx/main.go: the rungvx binary.
//
// Never run `rungvx run` (or anything else that boots a sandbox) outside a
// fresh mount namespace in development; scripts/rungvx-e2e.sh re-execs
// itself under unshare -m --propagation private.

// Go enters the Windows systrap stub host from an init function; .NET has no
// package init, so Main runs it first.
if (OperatingSystem.IsWindows())
{
    Gvx.Sentry.Platform.Systrap.Windows.StubHostLoop.MaybeRun();
}

return Gvx.Rungvx.Rungvx.Main(args);
