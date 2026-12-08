// Port of pkg/sentry/control/logging.go. pkg/sentry/strace is not ported,
// so requests that configure strace fail after the level and packet
// logging changes apply, as a strace error would in Go.

using Gvx.Sentry.Control.Controlapi;
using Sniffer = Gvx.Tcpip.Link.Sniffer.Sniffer;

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

    // Go: configureStrace. Disabling is a no-op without strace.
    private static string? ConfigureStrace(LoggingArgs args) =>
        args.EnableStrace ? "strace is not ported" : null;

    // Go: configureEventStrace. Disabling is a no-op without strace.
    private static string? ConfigureEventStrace(LoggingArgs args) =>
        (args.StraceEventAllowlist?.Length ?? 0) > 0 ? "strace is not ported" : null;
}
