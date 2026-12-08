// Port of pkg/sentry/fsimpl/hostfs watchlimit.go and watchlimit_unix.go:
// the host watch budget. The watcher itself is not ported yet.

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

public sealed partial class Workspace
{
    internal int WatchLimit;

    private void InitWatchLimit() => WatchLimit = 0;

    private void WatchShutdown()
    {
    }
}
