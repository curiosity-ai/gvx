// The checkpoint form of pkg/sentry/kernel.CPUBandwidth
// (kernel_xplat_state_autogen.go and the save hooks of
// cpu_bandwidth_xplat.go).

using Gvx.Sentry.StateModel;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;

namespace Gvx.Sentry.Kernel;

public sealed partial class CPUBandwidth
{
    internal M.CPUBandwidth ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CPUBandwidth m))
        {
            return m;
        }
        m = s.Add(this, new M.CPUBandwidth());
        m.parent = _parent?.ToModel(s);
        lock (_mu)
        {
            m.quotaNS = _quotaNS.Load();
            m.throttled = _throttled.Load();
            m.periodNS = _periodNS;
            m.periodEnd = SavePeriodEnd();
            m.remainingNS = _remainingNS;
            m.charged = _charged;
            m.throttleStart = SaveThrottleStart();
            m.nrPeriods = _nrPeriods;
            m.nrThrottled = _nrThrottled;
            m.throttledNS = _throttledNS;
        }
        return m;
    }

    // Go: StateLoad, then afterLoad: the node reads the host clock and waits
    // for ActivateRestored.
    internal static CPUBandwidth? Load(ModelLoader l, M.CPUBandwidth? m) =>
        l.Obj(m, m => new CPUBandwidth(Load(l, m.parent), BandwidthClock.Host), (b, m) =>
            b.LoadSaved(m.quotaNS, m.throttled, m.periodNS, m.periodEnd, m.remainingNS, m.charged, m.throttleStart, m.nrPeriods, m.nrThrottled, m.throttledNS, BandwidthClock.Host));
}
