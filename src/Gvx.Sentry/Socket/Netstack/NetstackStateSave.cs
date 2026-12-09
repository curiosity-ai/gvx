// Converts a netstack inet.Stack to the checkpoint state model (Go:
// netstack.Stack's stateify code and saveStack in
// pkg/sentry/socket/netstack/netstack_state.go). The tcpip stack itself is
// converted in TcpipStateSave.cs.

using Gvx.Sentry.StateModel;
using Gvx.Tcpip;
using M = Gvx.Sentry.StateModel.Sentry.Socket.Netstack;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Socket.Netstack;

public sealed partial class Stack
{
    internal M.Stack ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Stack m))
        {
            return m;
        }
        m = s.Add(this, new M.Stack());
        m.Stack_ = TcpipSave.Stack(s, TcpipStack);
        m.eventSubscriber = s.Iface(_eventSubscriber);
        m.id = _id;
        lock (_sysctlsMu)
        {
            if (_sysctls is not null)
            {
                m.sysctls.values = _sysctls.ToDictionary(kv => S.S(kv.Key), kv => S.S(kv.Value));
            }
        }
        lock (_offloadsMu)
        {
            if (_offloads is not null)
            {
                m.offloads.links = _offloads.ToDictionary(kv => (int)kv.Key,
                    kv => (M.LinkFeatures?)new M.LinkFeatures { hw = kv.Value.Hw, wanted = kv.Value.Wanted, active = kv.Value.Active });
            }
        }
        lock (_rpFilterMu)
        {
            m.rpFilter.all = _rpFilterAll;
            m.rpFilter.def = _rpFilterDef;
            m.rpFilter.links = _rpFilterLinks?.ToDictionary(kv => (int)kv.Key, kv => kv.Value);
        }
        lock (_linkConfMu)
        {
            m.linkConf.values = _linkConf?.ToDictionary(kv => (int)kv.Key,
                kv => (Dictionary<Gvx.ByteString, int>?)kv.Value.ToDictionary(v => S.S(v.Key), v => v.Value));
        }
        m.ipv6KeepAddrOnDown = S.B(Volatile.Read(ref _ipv6KeepAddrOnDown) != 0);
        return m;
    }
}
