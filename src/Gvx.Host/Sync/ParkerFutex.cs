// Host glue for Gvx.Sync.Parker: blocked threads wait on a private futex,
// the host counterpart of gopark and goready. No Go source; the Go runtime
// parks goroutines itself.

using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Gvx.Interop;

namespace Gvx.Sync;

/// <summary>Futex waits for Parkers on Linux.</summary>
[SupportedOSPlatform("linux")]
internal sealed class ParkerFutex : IParkWord
{
    public void Wait(nint addr, int expected, long timeoutNs) => FutexHost.WaitPrivate(addr, (uint)expected, timeoutNs);

    public void Wake(nint addr) => FutexHost.WakePrivate(addr, 1);

    // Installs the futex when Gvx.Host loads, before host code parks threads.
    // A module initializer is the one hook that runs whenever Gvx.Host loads,
    // in every program and test host, without a call from each entry point.
#pragma warning disable CA2255
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Init()
    {
        if (OperatingSystem.IsLinux())
        {
            ParkerHost.Install(new ParkerFutex());
        }
    }
}
