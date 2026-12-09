// The save and load sides of the stateify code of pkg/sentry/fsimpl/devpts
// (devpts_state_autogen.go): devpts filesystems, their pseudoterminals, and
// their file descriptions, to the state model and back.

using Gvx.Abi;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Devpts;
using MK = Gvx.Sentry.StateModel.Sentry.Kernel;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Devpts;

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
                throw new StateException("a devpts initialization error is not saved by the port");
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
            throw new StateException("a devpts initialization error is not restored by the port");
        }
        t._fs = Vfs.Filesystem.Load(l, m.fs);
        t._root = Vfs.Dentry.Load(l, m.root);
        // Go's initOnce is not saved: a restored type initializes again.
    });
}

internal sealed partial class DevptsFilesystem
{
    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        FillKernfsModel(s, m.Filesystem_);
        m.devMinor = DevMinor;
        return m;
    }

    internal static DevptsFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var fs = new DevptsFilesystem(m.devMinor);
        fs.AddKernfsModel(l, m.Filesystem_);
        return fs;
    }, (fs, m) => fs.FillKernfsFromModel(l, m.Filesystem_));
}

internal sealed partial class RootInode
{
    internal M.RootInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RootInode m))
        {
            return m;
        }
        m = s.Add(this, new M.RootInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.rootInodeRefs = new M.RootInodeRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.locks = Locks.ToModel(s);
        m.master = Master?.ToModel(s);
        m.opts = new M.FileSystemOpts
        {
            mode = Opts.Mode,
            ptmxMode = Opts.PtmxMode,
            uid = Opts.Uid.Value,
            gid = Opts.Gid.Value,
            setuid = Opts.SetUid,
            setgid = Opts.SetGid,
        };
        lock (Mu)
        {
            m.replicas = [];
            foreach ((uint idx, ReplicaInode ri) in Replicas)
            {
                m.replicas[idx] = ri.ToModel(s);
            }
            if (Externals.Count != 0)
            {
                throw new StateException("devpts external replicas are not saved by the port");
            }
            m.externals = [];
            m.nextIdx = _nextIdx;
        }
        return m;
    }

    internal static RootInode? Load(ModelLoader l, M.RootInode? m) => l.Obj(m, m =>
    {
        var i = new RootInode(new FileSystemOpts
        {
            Mode = m.opts.mode,
            PtmxMode = m.opts.ptmxMode,
            Uid = new Kernel.Auth.KUID(m.opts.uid),
            Gid = new Kernel.Auth.KGID(m.opts.gid),
            SetUid = m.opts.setuid,
            SetGid = m.opts.setgid,
        });
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i._refs.LoadRefs(i, m.rootInodeRefs.refCount.value);
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
        i.ChildrenFromModel(l, m.OrderedChildren);
        i.Master = MasterInode.Load(l, m.master);
        if (m.externals is { Count: > 0 })
        {
            throw new StateException("devpts external replicas are not restored by the port");
        }
        foreach ((uint idx, M.ReplicaInode? ri) in m.replicas ?? [])
        {
            i.Replicas[idx] = ReplicaInode.Load(l, ri)!;
        }
        i._nextIdx = m.nextIdx;
    });
}

internal sealed partial class MasterInode
{
    internal M.MasterInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MasterInode m))
        {
            return m;
        }
        m = s.Add(this, new M.MasterInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.locks = Locks.ToModel(s);
        m.root = Root.ToModel(s);
        return m;
    }

    internal static MasterInode? Load(ModelLoader l, M.MasterInode? m) => l.Obj(m, m =>
    {
        var i = new MasterInode(RootInode.Load(l, m.root)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class ReplicaInode
{
    internal M.ReplicaInode ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ReplicaInode m))
        {
            return m;
        }
        m = s.Add(this, new M.ReplicaInode());
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.locks = Locks.ToModel(s);
        m.root = Root.ToModel(s);
        m.t = T.ToModel(s);
        return m;
    }

    internal static ReplicaInode? Load(ModelLoader l, M.ReplicaInode? m) => l.Obj(m, m =>
    {
        var i = new ReplicaInode(RootInode.Load(l, m.root)!, Terminal.Load(l, m.t)!);
        global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, i.Locks);
        return i;
    }, (i, m) =>
    {
        i.AttrsFromModel(m.InodeAttrs);
        i.WatchesFromModel(l, m.InodeWatches);
    });
}

internal sealed partial class MasterFileDescription
{
    internal M.MasterFileDescription ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MasterFileDescription m))
        {
            return m;
        }
        m = s.Add(this, new M.MasterFileDescription());
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new StateModel.Sentry.Vfs.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = Inode.ToModel(s);
        m.t = T.ToModel(s);
        return m;
    }

    internal static MasterFileDescription? Load(ModelLoader l, M.MasterFileDescription? m) => l.Obj(m, m =>
    {
        var fd = new MasterFileDescription(MasterInode.Load(l, m.inode)!, Terminal.Load(l, m.t)!);
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.vfsfd));
}

internal sealed partial class ReplicaFileDescription
{
    internal M.ReplicaFileDescription ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ReplicaFileDescription m))
        {
            return m;
        }
        m = s.Add(this, new M.ReplicaFileDescription());
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new StateModel.Sentry.Vfs.LockFD { locks = Locks()?.ToModel(s) };
        m.inode = Inode.ToModel(s);
        return m;
    }

    internal static ReplicaFileDescription? Load(ModelLoader l, M.ReplicaFileDescription? m) => l.Obj(m, m =>
    {
        var fd = new ReplicaFileDescription(ReplicaInode.Load(l, m.inode)!);
        fd.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.vfsfd));
}

public sealed partial class Terminal
{
    internal M.Terminal ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Terminal m))
        {
            return m;
        }
        m = s.Add(this, new M.Terminal());
        m.n = N;
        m.ld = Ld.ToModel(s);
        m.root = Root.ToModel(s);
        m.masterKTTY = MasterKTTY.ToModel(s);
        m.replicaKTTY = ReplicaKTTY.ToModel(s);
        return m;
    }

    internal static Terminal? Load(ModelLoader l, M.Terminal? m) => l.Obj(m, m => new Terminal(m.n, RootInode.Load(l, m.root)!), (t, m) =>
    {
        t.Ld = LineDiscipline.Load(l, m.ld)!;
        t.MasterKTTY = TTY.Load(l, m.masterKTTY)!;
        t.ReplicaKTTY = TTY.Load(l, m.replicaKTTY)!;
    });
}

internal sealed partial class LineDiscipline
{
    // Go's queue transformers are pointers to empty structs: every queue's
    // transformer of a kind is the same object.
    private static readonly M.InputQueueTransformer s_input = new();
    private static readonly M.OutputQueueTransformer s_output = new();

    internal M.LineDiscipline ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.LineDiscipline m))
        {
            return m;
        }
        m = s.Add(this, new M.LineDiscipline());
        lock (_sizeMu)
        {
            m.size = new StateModel.Abi.Linux.Winsize { Row = _size.Row, Col = _size.Col, Xpixel = _size.Xpixel, Ypixel = _size.Ypixel };
        }
        m.inQueue = InQueue.ToModel(s_input);
        m.outQueue = OutQueue.ToModel(s_output);
        TermiosMu.RLock();
        try
        {
            m.termios = TermiosModel(Termios);
            m.numReplicas = _numReplicas;
            m.replicaOpened = _replicaOpened;
            m.packet = _packet;
            m.packetStatus = _packetStatus;
        }
        finally
        {
            TermiosMu.RUnlock();
        }
        lock (OutQueue.Mu)
        {
            m.column = _column;
        }
        m.masterWaiter = KernelModelExtensions.ToModel(MasterWaiter, s);
        m.replicaWaiter = KernelModelExtensions.ToModel(ReplicaWaiter, s);
        m.terminal = _terminal.ToModel(s);
        return m;
    }

    internal static LineDiscipline? Load(ModelLoader l, M.LineDiscipline? m) => l.Obj(m, m =>
    {
        var ld = new LineDiscipline(TermiosFromModel(m.termios), Terminal.Load(l, m.terminal)!);
        CheckWaiters(m.masterWaiter);
        CheckWaiters(m.replicaWaiter);
        return ld;
    }, (ld, m) =>
    {
        ld._size = new Winsize { Row = m.size.Row, Col = m.size.Col, Xpixel = m.size.Xpixel, Ypixel = m.size.Ypixel };
        ld.InQueue.FromModel(m.inQueue);
        ld.OutQueue.FromModel(m.outQueue);
        ld._column = (int)m.column;
        ld._numReplicas = (int)m.numReplicas;
        ld._replicaOpened = m.replicaOpened;
        ld._packet = m.packet;
        ld._packetStatus = m.packetStatus;
    });

    private static void CheckWaiters(StateModel.Waiter.Queue q)
    {
        if (q.list.head is not null)
        {
            throw new StateException("waiter queue entries are not restored by the port");
        }
    }

    private static StateModel.Abi.Linux.KernelTermios TermiosModel(in KernelTermios t) => new()
    {
        InputFlags = t.InputFlags,
        OutputFlags = t.OutputFlags,
        ControlFlags = t.ControlFlags,
        LocalFlags = t.LocalFlags,
        LineDiscipline = t.LineDiscipline,
        ControlCharacters = ((ReadOnlySpan<byte>)t.ControlCharacters).ToArray(),
        InputSpeed = t.InputSpeed,
        OutputSpeed = t.OutputSpeed,
    };

    private static KernelTermios TermiosFromModel(StateModel.Abi.Linux.KernelTermios m)
    {
        var t = new KernelTermios
        {
            InputFlags = m.InputFlags,
            OutputFlags = m.OutputFlags,
            ControlFlags = m.ControlFlags,
            LocalFlags = m.LocalFlags,
            LineDiscipline = m.LineDiscipline,
            InputSpeed = m.InputSpeed,
            OutputSpeed = m.OutputSpeed,
        };
        m.ControlCharacters.AsSpan().CopyTo(t.ControlCharacters);
        return t;
    }
}

internal sealed partial class Queue
{
    internal M.Queue ToModel(object transformer)
    {
        lock (Mu)
        {
            var m = new M.Queue
            {
                waitBufLen = WaitBufLen,
                readable = Readable,
                transformer = transformer,
            };
            if (_readBufSet)
            {
                // The bytes up to Go's capacity, past the length too. An
                // empty array stands for Go's zero-sized allocation only if
                // it is Array.Empty; the end of a Go array is an object of
                // its own.
                byte[] rb = _readCap != 0 ? _readBufArr!.AsSpan(_readStart, _readCap).ToArray()
                    : _readZeroBase ? Array.Empty<byte>() : new byte[0];
                m.readBuf = new GoSlice<byte>(rb, ReadLen);
            }
            if (_waitBufSet)
            {
                var chunks = _waitBufZeroBase ? Array.Empty<GoSlice<byte>>() : new GoSlice<byte>[_waitBufCap];
                int off = _waitStart;
                for (int i = 0; i < _chunkCount; i++)
                {
                    int len = _chunks[(_chunkHead + i) % _chunks.Length];
                    chunks[i] = _waitArr.AsSpan(off, len).ToArray();
                    off += len;
                }
                m.waitBuf = chunks;
            }
            return m;
        }
    }

    internal void FromModel(M.Queue m)
    {
        lock (Mu)
        {
            WaitBufLen = 0;
            Readable = m.readable;
            ReadLen = 0;
            _readStart = 0;
            _readBufArr = null;
            _readCap = 0;
            _readBufSet = m.readBuf.Array is not null;
            if (m.readBuf.Array is { } rb)
            {
                // Go loads an empty slice as its zero-sized allocation.
                _readZeroBase = rb.Length == 0;
                _readBufArr = new byte[Math.Max(rb.Length, ReadBufPhysical)];
                rb.CopyTo(_readBufArr, 0);
                _readCap = rb.Length;
                ReadLen = m.readBuf.Length;
            }
            _waitStart = _waitEnd = 0;
            _chunkHead = 0;
            _chunkCount = 0;
            _waitBufSet = m.waitBuf.Array is not null;
            _waitBufCap = 0;
            foreach (GoSlice<byte> chunk in m.waitBuf.Span)
            {
                chunk.Span.CopyTo(WaitBufReserve(chunk.Length));
                WaitBufCommit(chunk.Length);
            }
            _waitBufCap = m.waitBuf.Array?.Length ?? 0;
            _waitBufZeroBase = _waitBufSet && _waitBufCap == 0;
            if (WaitBufLen != m.waitBufLen)
            {
                throw new StateException($"devpts queue holds {WaitBufLen} waiting bytes, not {m.waitBufLen}");
            }
        }
    }
}
