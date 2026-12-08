// Port of runsc/boot/strace.go.

using Gvx.Sentry.Strace;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Runsc.Boot;

/// <summary>The strace setup of the boot loader (Go: enableStrace).</summary>
public static class StraceBoot
{
    /// <summary>
    /// Initializes strace and enables it as conf asks (Go: enableStrace).
    /// Returns Go's error text, or null.
    /// </summary>
    public static string? EnableStrace(Config conf)
    {
        // Initialize even if strace is not enabled.
        StracePkg.Initialize();

        if (!conf.Strace)
        {
            return null;
        }

        // For now runsc always allows logging application buffers in strace logs.
        StracePkg.LogAppDataAllowed = true;

        ulong max = conf.StraceLogSize;
        if (max == 0)
        {
            max = 1024;
        }
        StracePkg.LogMaximumSize = max;

        var sink = conf.StraceEvent ? SinkType.SinkTypeEvent : SinkType.SinkTypeLog;

        if (conf.StraceSyscalls.Length == 0)
        {
            StracePkg.EnableAll(sink);
            return null;
        }
        return StracePkg.Enable(conf.StraceSyscalls.Split(','), sink);
    }
}
