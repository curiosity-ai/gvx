// Port of the log helpers of pkg/sentry/kernel/task_log.go (Infof,
// Warningf, Debugf, and the TID prefix of updateInfoLocked).

using System.Globalization;
using System.Runtime.CompilerServices;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    /// <summary>
    /// The log prefix: "[ pid: tid] ", or "[rootpid(pid):roottid(tid)] " in a
    /// child PID namespace (Go: logPrefix). Go caches it when IDs change; the
    /// port computes it from the current IDs.
    /// </summary>
    public string LogPrefix()
    {
        var ns = Tg.Pidns;
        int rootPID, rootTID, pid, tid;
        ns.Owner.Mu.RLock();
        try
        {
            var root = ns.Owner.Root;
            root.Tgids.TryGetValue(Tg, out var rp);
            root.Tids.TryGetValue(this, out var rt);
            ns.Tgids.TryGetValue(Tg, out var p);
            ns.Tids.TryGetValue(this, out var t);
            (rootPID, rootTID, pid, tid) = (rp.Value, rt.Value, p.Value, t.Value);
        }
        finally
        {
            ns.Owner.Mu.RUnlock();
        }
        if (rootPID == pid && rootTID == tid)
        {
            return "[" + SpaceSigned(pid) + ":" + SpaceSigned(tid) + "] ";
        }
        return "[" + SpaceSigned(rootPID) + "(" + Width4(pid) + "):" + SpaceSigned(rootTID) + "(" + Width4(tid) + ")] ";
    }

    // Go's "% 4d": a space (or minus) sign, padded to width 4.
    private static string SpaceSigned(int v) =>
        ((v < 0 ? "-" : " ") + Math.Abs((long)v).ToString(CultureInfo.InvariantCulture)).PadLeft(4);

    // Go's "%4d".
    private static string Width4(int v) => v.ToString(CultureInfo.InvariantCulture).PadLeft(4);

    /// <summary>Logs msg at Info with the task prefix (Go: Infof).</summary>
    public void Infof(string msg, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (Log.IsLogging(LogLevel.Info))
        {
            Log.Emit(LogLevel.Info, LogPrefix() + msg, file, line);
        }
    }

    /// <summary>Logs msg at Warning with the task prefix (Go: Warningf).</summary>
    public void Warningf(string msg, [CallerFilePath] string file = "", [CallerLineNumber] int line = 0)
    {
        if (Log.IsLogging(LogLevel.Warning))
        {
            Log.Emit(LogLevel.Warning, LogPrefix() + msg, file, line);
        }
    }
}
