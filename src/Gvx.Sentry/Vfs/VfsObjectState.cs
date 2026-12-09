// The stateify code of vfs epoll and inotify instances (epoll.go, inotify.go,
// vfs_state_autogen.go, and epollInterest.afterLoad in save_restore.go), of
// file locks (lock.go and pkg/sentry/fsimpl/lock), and of the waiter queue
// entries they register: live objects to the state model and back.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Waiter;
using M = Gvx.Sentry.StateModel.Sentry.Vfs;
using MLock = Gvx.Sentry.StateModel.Sentry.Fsimpl.Lock;
using MWaiter = Gvx.Sentry.StateModel.Waiter;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Vfs
{
    public sealed partial class EpollInstance
    {
        internal M.EpollInstance ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.EpollInstance m))
            {
                return m;
            }
            m = s.Add(this, new M.EpollInstance());
            _vfsfd.FillModel(s, m.vfsfd);
            m.q = Q.ToModel(s);
            lock (InterestMu)
            {
                if (Interest is not null)
                {
                    m.interest = [];
                    foreach ((EpollInterestKey k, EpollInterest epi) in Interest)
                    {
                        m.interest[k.ToModel(s)] = epi.ToModel(s);
                    }
                }
            }
            lock (ReadyMu)
            {
                m.readySeq = ReadySeqValue;
            }
            return m;
        }

        private EpollInstance()
        {
        }

        private EpollInstance(ModelLoader l, M.EpollInstance m) => l.Add(m.vfsfd, _vfsfd);

        internal static EpollInstance? Load(ModelLoader l, M.EpollInstance? m) => l.Obj(m, m => new EpollInstance(l, m), (ep, m) =>
        {
            ep._vfsfd.FromModel(l, m.vfsfd);
            VfsObjectModels.LoadQueue(l, m.q, ep.Q);
            if (m.interest is null)
            {
                ep.Interest = null;
            }
            else
            {
                foreach ((M.EpollInterestKey k, M.EpollInterest? epi) in m.interest)
                {
                    EpollInterest live = EpollInterest.Load(l, epi)!;
                    ep.Interest![live.Key] = live;
                }
            }
            ep.ReadySeqValue = m.readySeq;
        });
    }

    internal readonly partial record struct EpollInterestKey
    {
        internal M.EpollInterestKey ToModel(ModelSaver s) => new() { file = File.ToModel(s), num = Num };
    }

    internal sealed partial class EpollInterest
    {
        internal M.EpollInterest ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.EpollInterest m))
            {
                return m;
            }
            m = s.Add(this, new M.EpollInterest());
            // The queue the entry is in links it (Go: waiter.Entry inside epollInterest).
            s.Add(WaiterEntry, m.waiter);
            m.waiter.eventListener = m;
            m.waiter.mask = (ulong)WaiterEntry.Mask;
            m.epoll = Epoll.ToModel(s);
            m.key = Key.ToModel(s);
            m.mask = Mask;
            m.userData[0] = UserData0;
            m.userData[1] = UserData1;
            return m;
        }

        internal static EpollInterest? Load(ModelLoader l, M.EpollInterest? m) => l.Obj(m, m =>
        {
            var key = new EpollInterestKey(FileDescription.Load(l, m.key.file)!, m.key.num);
            var epi = new EpollInterest(EpollInstance.Load(l, m.epoll)!, key)
            {
                Mask = m.mask,
                UserData0 = m.userData[0],
                UserData1 = m.userData[1],
            };
            epi.WaiterEntry.Init(epi, (EventMask)m.waiter.mask);
            l.Add(m.waiter, epi.WaiterEntry);
            // Go: epollInterest.afterLoad marks the interest ready, so the next
            // read rechecks its readiness.
            l.AfterLoad(() =>
            {
                if (epi.Mask != 0)
                {
                    epi.WaiterEntry.NotifyEvent(EventMasks.FromLinux(epi.Mask));
                }
            });
            return epi;
        }, static (_, _) => { });
    }

    public sealed partial class Inotify
    {
        internal M.Inotify ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Inotify m))
            {
                return m;
            }
            m = s.Add(this, new M.Inotify());
            _vfsfd.FillModel(s, m.vfsfd);
            m.id = _id;
            m.queue = _queue.ToModel(s);
            lock (_evMu)
            {
                M.Event? prev = null;
                for (InotifyEvent? ev = _events.Front(); ev is not null; ev = ev.Link.Next)
                {
                    M.Event em = ev.ToModel(s);
                    em.eventEntry.prev = prev;
                    if (prev is null)
                    {
                        m.events.head = em;
                    }
                    else
                    {
                        prev.eventEntry.next = em;
                    }
                    prev = em;
                }
                m.events.tail = prev;
            }
            m.scratch = _scratch;
            lock (_mu)
            {
                m.nextWatchMinusOne = _nextWatchMinusOne;
                m.watches = [];
                foreach ((int wd, Watch w) in _watches)
                {
                    m.watches[wd] = w.ToModel(s);
                }
            }
            return m;
        }

        internal static Inotify? Load(ModelLoader l, M.Inotify? m) => l.Obj(m, m =>
        {
            var i = new Inotify(m.id);
            l.Add(m.vfsfd, i._vfsfd);
            return i;
        }, (i, m) =>
        {
            i._vfsfd.FromModel(l, m.vfsfd);
            VfsObjectModels.LoadQueue(l, m.queue, i._queue);
            for (M.Event? e = m.events.head; e is not null; e = e.eventEntry.next)
            {
                i._events.PushBack(InotifyEvent.FromModel(e));
            }
            i._nextWatchMinusOne = m.nextWatchMinusOne;
            if (m.watches is not null)
            {
                foreach ((int wd, M.Watch? w) in m.watches)
                {
                    i._watches[wd] = Watch.Load(l, w)!;
                }
            }
        });
    }

    public sealed partial class Watch
    {
        internal M.Watch ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Watch m))
            {
                return m;
            }
            m = s.Add(this, new M.Watch());
            m.owner = Owner.ToModel(s);
            m.wd = Wd;
            m.target = Target.ToModel(s);
            m.mask = S.U32(Mask);
            m.expired = S.I32(Volatile.Read(ref _expired));
            return m;
        }

        internal static Watch? Load(ModelLoader l, M.Watch? m) => l.Obj(m, m =>
        {
            var w = new Watch(Inotify.Load(l, m.owner)!, m.wd, Dentry.Load(l, m.target)!, m.mask.value);
            w._expired = m.expired.value;
            return w;
        }, static (_, _) => { });
    }

    public sealed partial class Watches
    {
        internal M.Watches ToModel(ModelSaver s)
        {
            Mu.EnterReadLock();
            try
            {
                if (Ws is null)
                {
                    return default;
                }
                var ws = new Dictionary<ulong, M.Watch?>(Ws.Count);
                foreach ((ulong id, Watch w) in Ws)
                {
                    ws[id] = w.ToModel(s);
                }
                return new M.Watches { ws = ws };
            }
            finally
            {
                Mu.ExitReadLock();
            }
        }

        /// <summary>The live watches of a file's model; null when Go's map is nil.</summary>
        internal static Watches? Load(ModelLoader l, M.Watches m)
        {
            if (m.ws is null)
            {
                return null;
            }
            var ws = new Watches { Ws = [] };
            foreach ((ulong id, M.Watch? w) in m.ws)
            {
                ws.Ws[id] = Watch.Load(l, w)!;
            }
            return ws;
        }
    }

    internal sealed partial class InotifyEvent
    {
        internal M.Event ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Event m))
            {
                return m;
            }
            return s.Add(this, new M.Event { wd = _wd, mask = _mask, cookie = _cookie, len = _len, name = _name });
        }

        internal static InotifyEvent FromModel(M.Event m) =>
            new(m.wd, m.mask, m.cookie, m.len, m.name.Array is null ? null : m.name.Span.ToArray());
    }

    public sealed partial class FileLocks
    {
        internal M.FileLocks ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.FileLocks m))
            {
                return m;
            }
            m = s.Add(this, new M.FileLocks());
            if (Volatile.Read(ref _locks) is { } l)
            {
                m.locks = new M.FileLocks_ { bsd = l.Bsd.ToModel(s), posix = l.Posix.ToModel(s) };
            }
            return m;
        }

        internal static FileLocks? Load(ModelLoader l, M.FileLocks? m) => l.Obj(m, _ => new FileLocks(), (fl, m) => fl.FromModel(l, m));

        /// <summary>
        /// Registers live as the FileLocks of m, which its holder's model holds
        /// inline, and queues its fill. Returns live.
        /// </summary>
        internal static FileLocks AddInline(ModelLoader l, M.FileLocks m, FileLocks live)
        {
            l.Add(m, live);
            l.Fill(() => live.FromModel(l, m));
            return live;
        }

        private void FromModel(ModelLoader l, M.FileLocks m)
        {
            if (m.locks is not null)
            {
                var sets = new Sets();
                sets.Bsd.FromModel(l, m.locks.bsd);
                sets.Posix.FromModel(l, m.locks.posix);
                _locks = sets;
            }
        }
    }

    internal sealed partial class OPathFD
    {
        internal M.OpathFD ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.OpathFD m))
            {
                return m;
            }
            m = s.Add(this, new M.OpathFD());
            Vfsfd.FillModel(s, m.vfsfd);
            return m;
        }

        internal static OPathFD? Load(ModelLoader l, M.OpathFD? m) => l.Obj(m, m =>
        {
            var fd = new OPathFD();
            l.Add(m.vfsfd, fd.Vfsfd);
            return fd;
        }, (fd, m) => fd.Vfsfd.FromModel(l, m.vfsfd));
    }

    /// <summary>Save and load helpers shared by the vfs objects.</summary>
    internal static class VfsObjectModels
    {
        /// <summary>
        /// Registers the entries of a saved waiter queue with q, in queue
        /// order. The entries are the waiters of epoll interests, which Go
        /// holds inside the interests.
        /// </summary>
        internal static void LoadQueue(ModelLoader l, MWaiter.Queue m, Queue q)
        {
            for (MWaiter.Entry? e = m.list.head; e is not null; e = e.waiterEntry.next)
            {
                // An entry whose owner loaded it first (hostinet's
                // persistent entries), or whose listener owns it and adds it
                // when it loads (signalfds).
                if (l.TryGet(e, out Gvx.Waiter.Entry live))
                {
                    q.EventRegister(live);
                    continue;
                }
                object? listener = ModelLoad.Iface(l, e.eventListener);
                if (l.TryGet(e, out live))
                {
                    q.EventRegister(live);
                    continue;
                }
                if (listener is not EpollInterest epi)
                {
                    throw new StateException("waiter queue entries other than epoll interests are not restored by the port");
                }
                q.EventRegister(epi.WaiterEntry);
            }
        }
    }
}

namespace Gvx.Sentry.Fsimpl
{
    public sealed partial class Locks
    {
        internal MLock.Locks ToModel(ModelSaver s)
        {
            var m = new MLock.Locks();
            lock (_mu)
            {
                if (_locks is not null)
                {
                    LockSet.FlatSegment[] fs = _locks.ExportSlice();
                    var root = new MLock.LockFlatSegment[fs.Length];
                    for (int i = 0; i < fs.Length; i++)
                    {
                        Lock v = fs[i].Value;
                        var readers = new Dictionary<object, MLock.OwnerInfo>();
                        if (v.Readers is not null)
                        {
                            foreach ((object uid, OwnerInfo o) in v.Readers)
                            {
                                readers[s.Iface(uid)!] = new MLock.OwnerInfo { PID = o.PID };
                            }
                        }
                        root[i] = new MLock.LockFlatSegment
                        {
                            Start = fs[i].Start,
                            End = fs[i].End,
                            Value = new MLock.Lock { Readers = readers, Writer = s.Iface(v.Writer), WriterInfo = new MLock.OwnerInfo { PID = v.WriterInfo.PID } },
                        };
                    }
                    m.locks = new MLock.LockSet { root = root.Length == 0 ? default : root };
                }
                m.blockedQueue = _blockedQueue.ToModel(s);
            }
            return m;
        }

        internal void FromModel(ModelLoader l, MLock.Locks m)
        {
            lock (_mu)
            {
                if (m.locks is null)
                {
                    return;
                }
                var fs = new LockSet.FlatSegment[m.locks.root.Length];
                for (int i = 0; i < fs.Length; i++)
                {
                    MLock.LockFlatSegment f = m.locks.root.Span[i];
                    var readers = new Dictionary<object, OwnerInfo>();
                    if (f.Value.Readers is not null)
                    {
                        foreach ((object uid, MLock.OwnerInfo o) in f.Value.Readers)
                        {
                            readers[ModelLoad.Iface(l, uid)!] = new OwnerInfo(o.PID);
                        }
                    }
                    var v = new Lock { Readers = readers, Writer = ModelLoad.Iface(l, f.Value.Writer), WriterInfo = new OwnerInfo(f.Value.WriterInfo.PID) };
                    fs[i] = new LockSet.FlatSegment(f.Start, f.End, v);
                }
                _locks = new LockSet();
                _locks.ImportSlice(fs);
                Vfs.VfsObjectModels.LoadQueue(l, m.blockedQueue, _blockedQueue);
            }
        }
    }
}
