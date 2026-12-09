// The stateify code of pkg/sentry/fsimpl/eventfd (eventfd_state_autogen.go
// and save_restore.go): an event file description converts to the state
// model and back. beforeSave reads the counter of a Sentry-owned host
// eventfd; afterLoad creates a new host eventfd and writes it back.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Eventfd;

namespace Gvx.Sentry.Fsimpl.Eventfd;

public sealed partial class EventFileDescription
{
    internal M.EventFileDescription ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.EventFileDescription m))
        {
            return m;
        }
        m = s.Add(this, new M.EventFileDescription());
        // Go: beforeSave, with the Sentry paused.
        if (_hostfd >= 0)
        {
            if (!_sentryOwnedHostfd)
            {
                throw new InvalidOperationException("EventFileDescription.beforeSave: hostfd is not owned by the sentry");
            }
            byte[] buf = new byte[8];
            long r = Posix.Read(_hostfd, buf);
            if (r < 0)
            {
                Log.Warningf($"Failed to read host fd for eventfd: {Gvx.Host.HostErrno.FromResult(r).Message()}");
            }
            else
            {
                buf.CopyTo(m.hostfdState, 0);
            }
        }
        Vfsfd.FillModel(s, m.vfsfd);
        m.queue = Queue.ToModel(s);
        m.val = _val;
        m.semMode = _semMode;
        m.hostfd = _hostfd;
        m.sentryOwnedHostfd = _sentryOwnedHostfd;
        return m;
    }

    internal static EventFileDescription? Load(ModelLoader l, M.EventFileDescription? m) => l.Obj(m, m =>
    {
        var efd = new EventFileDescription(m.val, m.semMode);
        l.Add(m.vfsfd, efd.Vfsfd);
        return efd;
    }, (efd, m) =>
    {
        efd.Vfsfd.FromModel(l, m.vfsfd);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, efd.Queue);
        efd._sentryOwnedHostfd = m.sentryOwnedHostfd;
        if (m.hostfd < 0)
        {
            return;
        }
        // Go: afterLoad.
        byte[] state = m.hostfdState;
        l.AfterLoad(() =>
        {
            if (efd.HostFD(out int hostfd) is var err && err != Errors.Errno.NOERRNO)
            {
                Log.Warningf($"Failed to create host fd for eventfd: {err.Message()}");
                return;
            }
            long r = Posix.Write(hostfd, state);
            if (r < 0)
            {
                Log.Warningf($"Failed to write host fd for eventfd: {Gvx.Host.HostErrno.FromResult(r).Message()}");
            }
        });
    });
}
