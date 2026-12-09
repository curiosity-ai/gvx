// The stateify code of pkg/sentry/fsimpl/signalfd (signalfd_state_autogen.go).
// The entry of a signalfd sits in its target task's signal queue, which links
// it; the task's queue registers it again on load.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using KTask = Gvx.Sentry.Kernel.Task;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Signalfd;

namespace Gvx.Sentry.Fsimpl.Signalfd;

public sealed partial class SignalFileDescription : IWaiterEntryOwner
{
    void IWaiterEntryOwner.SaveEntryOwner(ModelSaver s) => ToModel(s);

    internal M.SignalFileDescription ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.SignalFileDescription m))
        {
            return m;
        }
        m = s.Add(this, new M.SignalFileDescription());
        // The queue that links the entry may be saved before the file.
        s.Add(_entry, m.entry);
        lock (_mu)
        {
            m.entry.eventListener = m;
            m.entry.mask = (ulong)_entry.Mask;
        }
        Vfsfd.FillModel(s, m.vfsfd);
        m.target = _target.ToModel(s);
        m.queue = KernelModelExtensions.ToModel(_queue, s);
        return m;
    }

    internal static SignalFileDescription? Load(ModelLoader l, M.SignalFileDescription? m) => l.Obj(m, m =>
    {
        // The target's signal queue registers the entry.
        var sfd = new SignalFileDescription(KTask.Load(l, m.target)!, new Abi.SignalSet(m.entry.mask));
        l.Add(m.entry, sfd._entry);
        l.Add(m.vfsfd, sfd.Vfsfd);
        return sfd;
    }, (sfd, m) =>
    {
        sfd.Vfsfd.FromModel(l, m.vfsfd);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, sfd._queue);
    });
}
