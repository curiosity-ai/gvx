// Port of DisableAllNonLoopbackNICs and EnableAllNonLoopbackNICs of
// pkg/tcpip/stack/stack.go: the external networking toggles.

namespace Gvx.Tcpip.Stack;

public sealed partial class Stack
{
    /// <summary>
    /// Disables every non-loopback NIC and keeps them disabled until
    /// <see cref="EnableAllNonLoopbackNICs"/> (Go: DisableAllNonLoopbackNICs).
    /// The NICs stay administratively up.
    /// </summary>
    public void DisableAllNonLoopbackNICs()
    {
        _mu.Lock();
        try
        {
            ExternalNetworkingDisabled = true;
            foreach (Nic nic in _nics.Values)
            {
                if (!nic.IsLoopback())
                {
                    nic.Disable();
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Enables every non-loopback NIC that is administratively up (Go:
    /// EnableAllNonLoopbackNICs).
    /// </summary>
    public void EnableAllNonLoopbackNICs()
    {
        _mu.Lock();
        try
        {
            ExternalNetworkingDisabled = false;
            foreach (Nic nic in _nics.Values)
            {
                if (!nic.IsLoopback() && !nic.AdminDown.Load())
                {
                    _ = nic.Enable();
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }
}
