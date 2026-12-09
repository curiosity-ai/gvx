// The stateify code of tmpfs named pipes (named_pipe.go, tmpfs_state_autogen.go):
// live objects to the state model and back.

using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.StateModel;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Tmpfs;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

internal sealed partial class NamedPipe
{
    internal M.NamedPipe ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NamedPipe m))
        {
            return m;
        }
        m = s.Add(this, new M.NamedPipe());
        FillInodeModel(s, m.inode, m);
        m.pipe = Pipe.ToModel(s);
        return m;
    }

    internal static NamedPipe? Load(ModelLoader l, M.NamedPipe? m) => l.Obj(m, m =>
    {
        var f = new NamedPipe(VFSPipe.Load(l, m.pipe)!);
        f.AddInodeModel(l, m.inode);
        return f;
    }, (f, m) => f.FillInodeFromModel(l, m.inode));
}
