// Port of pkg/sentry/devices/rdmaproxy/genericproxy/genericproxy.go: the
// no-op plug-in for allow-listed drivers whose CQ and QP buffers are MRs.

using Gvx.Errors;
using KTask = Gvx.Sentry.Kernel.Task;
using RdmaproxyPkg = Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy;

namespace Gvx.Sentry.Devices.Rdmaproxy.Genericproxy;

// The generic plug-in (Go: genericDriver).
internal sealed class GenericDriver : IDriver
{
    public string Name() => RdmaproxyPkg.GenericDriverName;

    public Errno PrepareCreateDMA(KTask t, Span<byte> uhwIn, out PinnedDMABufs? bufs)
    {
        bufs = null;
        return Errno.NOERRNO;
    }

    public Dictionary<uint, MethodSchema>? Schemas() => null;
}

/// <summary>Package-level declarations of rdmaproxy/genericproxy.</summary>
public static class Genericproxy
{
    /// <summary>Registers the generic plug-in (Go: Init).</summary>
    public static void Init() => RdmaproxyPkg.RegisterDriver(new GenericDriver());
}
