// The stateify code of fsutil.MmapCachedFile (fsutil_state_autogen.go).
// The port saves files without host mappings only.

using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsutil;

namespace Gvx.Sentry.Fsutil;

public sealed partial class MmapCachedFile
{
    internal M.MmapCachedFile ToModel()
    {
        lock (_refsMu)
        {
            if (!_memAcct.IsEmpty())
            {
                throw new StateException("host file mappings are not saved by the port");
            }
            return new M.MmapCachedFile
            {
                fd = new StateModel.Atomicbitops.Int32 { value = _fd.Load() },
                mappableReleased = _mappableReleased,
                refs = _refs is null ? null : new Dictionary<ulong, long>(_refs),
            };
        }
    }

    internal void FromModel(in M.MmapCachedFile m)
    {
        if (m.memAcct.root.Length != 0)
        {
            throw new StateException("host file mappings are not restored by the port");
        }
        lock (_refsMu)
        {
            _fd.Store(m.fd.value);
            _mappableReleased = m.mappableReleased;
            _refs = m.refs is null ? null : new Dictionary<ulong, long>(m.refs);
        }
    }
}
