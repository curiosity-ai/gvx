// The logrus calls of pkg/shim/v1/runsc/container.go: logrus.ParseLevel and
// SetLevel, and the extra log file that NewContainer adds to the standard
// logger's output. Logrus levels map onto Gvx.Log's three levels.

using Gvx.Runsc;

namespace Gvx.Shim.V1.Runsc;

/// <summary>The shim's logrus settings over Gvx.Log.</summary>
internal static class ShimLogging
{
    /// <summary>Go: logrus.ParseLevel then SetLevel. Throws logrus's error for an unknown level.</summary>
    public static void SetLevel(string lvl)
    {
        LogLevel level = lvl.ToLowerInvariant() switch
        {
            "panic" or "fatal" or "error" or "warn" or "warning" => LogLevel.Warning,
            "info" => LogLevel.Info,
            "debug" or "trace" => LogLevel.Debug,
            _ => throw new RunscException($"not a valid logrus Level: {GoText.Quote(lvl)}"),
        };
        Log.SetLevel(level);
    }

    /// <summary>Creates path and writes the log there too (Go: os.Create plus io.MultiWriter). Throws Go's errors.</summary>
    public static void AddFile(string path)
    {
        GoFile f = GoOs.OpenFile(path, 0x1 | 0x40 | 0x200 /* O_WRONLY|O_CREAT|O_TRUNC */, 0x1B6 /* 0666 */);
        BasicLogger cur = Log.Current;
        Log.SetTarget(new MultiEmitter(cur.Emitter, new GoogleEmitter(new LogWriter(f))));
    }
}
