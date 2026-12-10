// The stateify code of Go devpts.ExternalReplica (devpts_state_autogen.go).

using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Devpts;

namespace Gvx.Sentry.Fsimpl.Devpts;

public sealed partial class ExternalReplica
{
    internal M.ExternalReplica ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ExternalReplica m))
        {
            return m;
        }
        m = s.Add(this, new M.ExternalReplica());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.root = _root.ToModel(s);
        m.n = _n;
        m.tty = _tty.ToModel(s);
        return m;
    }

    internal static ExternalReplica? Load(ModelLoader l, M.ExternalReplica? m) => l.Obj(m,
        m => new ExternalReplica(RootInode.Load(l, m.root)!, m.n, TTY.Load(l, m.tty)!),
        (i, m) =>
        {
            i.AttrsFromModel(m.InodeAttrs);
            i.WatchesFromModel(l, m.InodeWatches);
        });
}
