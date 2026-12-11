// Port of pkg/sentry/control/logging.go.

using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Strace;
using Sniffer = Gvx.Tcpip.Link.Sniffer.Sniffer;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Sentry.Control;

/// <summary>Logging-related control functions (Go: Logging).</summary>
public sealed class Logging
{
    /// <summary>Changes the log level, packet logging, and strace settings (Go: Change).</summary>
    public void Change(LoggingArgs args, Int64Result code)
    {
        if (args.SetLevel)
        {
            // Logging keeps the level in an atomic, so this is thread safe.
            Log.SetLevel(args.Level);
        }

        if (args.SetLogPackets)
        {
            Volatile.Write(ref Sniffer.LogPackets, args.LogPackets ? 1u : 0u);
            Log.Infof($"LogPackets set to: {Volatile.Read(ref Sniffer.LogPackets)}");
        }

        if (args.SetStrace && ConfigureStrace(args) is { } serr)
        {
            throw new InvalidOperationException($"error configuring strace: {serr}");
        }

        if (args.SetEventStrace && ConfigureEventStrace(args) is { } eerr)
        {
            throw new InvalidOperationException($"error configuring event strace: {eerr}");
        }
    }

    // Go: configureStrace.
    private static string? ConfigureStrace(LoggingArgs args)
    {
        if (args.EnableStrace)
        {
            // Install the allowlist specified.
            if ((args.StraceAllowlist?.Length ?? 0) > 0)
            {
                return StracePkg.Enable(args.StraceAllowlist, SinkType.SinkTypeLog);
            }
            // For convenience, an empty allowlist enables everything to log.
            StracePkg.EnableAll(SinkType.SinkTypeLog);
        }
        else
        {
            // Uninstall all strace functions.
            StracePkg.Disable(SinkType.SinkTypeLog);
        }
        return null;
    }

    // Go: configureEventStrace.
    private static string? ConfigureEventStrace(LoggingArgs args)
    {
        if ((args.StraceEventAllowlist?.Length ?? 0) > 0)
        {
            return StracePkg.Enable(args.StraceEventAllowlist, SinkType.SinkTypeEvent);
        }
        StracePkg.Disable(SinkType.SinkTypeEvent);
        return null;
    }
}
