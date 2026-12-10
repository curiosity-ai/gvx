// Port of pkg/sentry/kernel/ext_state_xplat.go: the per-Kernel extension
// state that Go keeps in Kernel.additionalCheckpointState under
// "gvx.kernelExt", so checkpoints carry the reported memory, the kernel log
// ring, and the per-sandbox CPU budget.

using Gvx.Sentry.StateModel;
using Gvx.State;
using KernelLogT = Gvx.Sentry.Kernel.KernelLog;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    // The key of the extension state in additionalCheckpointState (Go:
    // kernelExtStateKey).
    private static readonly ByteString s_extStateKey = ByteString.FromString("gvx.kernelExt");

    // Whether Go's kernelExtState exists for this Kernel: the reported
    // memory, the kernel log entry, the sandbox CPU budget, or an extension
    // value was touched. Guarded by _checkpointMu.
    private bool _hasExtState;

    /// <summary>Creates the extension state on first use (Go: ensureExtState).</summary>
    internal void EnsureExtState()
    {
        lock (_checkpointMu)
        {
            _hasExtState = true;
        }
    }

    /// <summary>The additional checkpoint state of a save: the extension state, if it exists.</summary>
    internal Dictionary<object, object?>? AdditionalCheckpointStateModel(ModelSaver s, M.Kernel km)
    {
        lock (_checkpointMu)
        {
            if (!_hasExtState)
            {
                return null;
            }
        }
        var e = new M.KernelExtState { kernel = km };
        e.hasReportedMemory = ReportedMemory(out e.reportedMemory);
        if (s_kernelLogs.TryGetValue(this, out var entry))
        {
            lock (entry.Mu)
            {
                e.logEntry = new M.KernelLogEntry { bufLen = entry.BufLen, log = entry.Log?.ToModel(s) };
            }
        }
        lock (_sandboxCPUMu)
        {
            e.sandboxCPU = _sandboxCPU?.ToModel(s);
        }
        return new Dictionary<object, object?> { [s_extStateKey] = e };
    }

    /// <summary>
    /// Restores the additional checkpoint state of a load; only the extension
    /// state is restored by the port (Go: kernelExtState.afterLoad).
    /// </summary>
    internal void AdditionalCheckpointStateFromModel(ModelLoader l, Dictionary<object, object?>? m)
    {
        if (m is not { Count: > 0 })
        {
            return;
        }
        if (m.Count != 1 || !m.TryGetValue(s_extStateKey, out object? v) || v is not M.KernelExtState e)
        {
            throw new StateException("additional checkpoint state is not restored by the port");
        }
        if (e.values is { Count: > 0 })
        {
            throw new StateException("kernel extension values are not restored by the port");
        }
        lock (_checkpointMu)
        {
            _hasExtState = true;
        }
        KernelLogT? log = KernelLogT.Load(l, e.logEntry?.log);
        CPUBandwidth? sandboxCPU = CPUBandwidth.Load(l, e.sandboxCPU);
        l.AfterLoad(() =>
        {
            if (e.hasReportedMemory)
            {
                SetReportedMemory(e.reportedMemory);
            }
            if (e.logEntry is { } le)
            {
                var entry = s_kernelLogs.GetValue(this, _ => new KernelLogEntry());
                lock (entry.Mu)
                {
                    entry.BufLen = le.bufLen;
                    entry.Log = log;
                }
                log?.SetNow(UptimeFunc(new WeakReference<Kernel>(this)));
            }
            if (sandboxCPU is not null)
            {
                lock (_sandboxCPUMu)
                {
                    _sandboxCPU = sandboxCPU;
                }
                BandwidthCounters.SandboxRoot = sandboxCPU;
            }
        });
    }
}
