// Port of Kernel.SendContainerSignal (pkg/sentry/kernel/kernel.go), which
// the control server's Lifecycle.SignalContainer uses.

using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>
    /// Sends a forced group signal to every thread group whose leader runs
    /// in container cid, and returns the last error (Go:
    /// SendContainerSignal). Go walks a map, so the order of the thread
    /// groups, and which error is last, is one of Go's possible orders.
    /// </summary>
    public Errno SendContainerSignal(string cid, in SignalInfo info)
    {
        lock (_extMu)
        {
            Errno lastErr = Errno.NOERRNO;
            foreach (ThreadGroup tg in Tasks!.Root.ThreadGroups())
            {
                if (tg.Leader()?.ContainerID() == cid)
                {
                    Errno e = tg.SendForcedSignal(info);
                    if (e != Errno.NOERRNO)
                    {
                        lastErr = e;
                    }
                }
            }
            return lastErr;
        }
    }
}
