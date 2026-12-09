// The stateify code of pkg/sentry/fsimpl/devtmpfs (devtmpfs_state_autogen.go
// and save_restore.go): the filesystem type and the dev filesystem it holds.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Devtmpfs;

namespace Gvx.Sentry.Fsimpl.Devtmpfs;

public sealed partial class FilesystemType
{
    internal M.FilesystemType ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FilesystemType m))
        {
            return m;
        }
        m = s.Add(this, new M.FilesystemType());
        lock (_initMu)
        {
            if (_initErr != Errors.Errno.NOERRNO)
            {
                throw new StateException("devtmpfs initialization errors are not saved by the port");
            }
            m.fs = _fs?.ToModel(s);
            m.root = _root?.ToModel(s);
        }
        return m;
    }

    internal static FilesystemType? Load(ModelLoader l, M.FilesystemType? m) => l.Obj(m, _ => new FilesystemType(), (t, m) =>
    {
        if (m.initErr is not null)
        {
            throw new StateException("devtmpfs initialization errors are not restored by the port");
        }
        // Go: afterLoad.
        t.AfterLoad(Vfs.Filesystem.Load(l, m.fs), Vfs.Dentry.Load(l, m.root));
    });
}
