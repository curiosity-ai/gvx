// Port of Kernel.SetHostMount and Kernel.HostMount in
// pkg/sentry/kernel/kernel.go: the mount of fds imported from the host.

using Gvx.Sentry.Vfs;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    // The mount for imported host fds (Go hostMount).
    private Mount? _hostMount;

    /// <summary>Sets the host fd mount. Throws if it is already set (Go SetHostMount).</summary>
    public void SetHostMount(Mount mnt)
    {
        if (Interlocked.CompareExchange(ref _hostMount, mnt, null) is not null)
        {
            throw new InvalidOperationException("Kernel.hostMount cannot be set more than once");
        }
    }

    /// <summary>The host fd mount (Go HostMount).</summary>
    public Mount? HostMount() => Volatile.Read(ref _hostMount);
}
