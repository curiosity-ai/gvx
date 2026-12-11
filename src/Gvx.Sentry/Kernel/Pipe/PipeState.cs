// The save and load sides of pkg/sentry/kernel/pipe's stateify code
// (pipe_state_autogen.go) and of pipefs's inode: live pipes to the state
// model and back.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Pipe;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel.Pipe
{
    public sealed partial class Pipe
    {
        /// <summary>The VFSPipe that holds this pipe inline, as Go's VFSPipe embeds its Pipe.</summary>
        internal VFSPipe? Owner { get; init; }

        /// <summary>The model of this pipe: the pipe field of its VFSPipe's model.</summary>
        internal M.Pipe ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Pipe m))
            {
                return m;
            }
            if (Owner is null)
            {
                throw new StateException("a pipe outside a VFSPipe is not saved by the port");
            }
            return Owner.ToModel(s).pipe;
        }

        internal void FillModel(ModelSaver s, M.Pipe m)
        {
            s.Add(this, m);
            m.queue = Queue.ToModel(s);
            m.isNamed = IsNamed;
            m.readers = S.I32(_readers.Load());
            m.totalReaders = S.I32(_totalReaders.Load());
            m.writers = S.I32(_writers.Load());
            m.writerGeneration = S.I32(WriterGeneration.Load());
            m.buf = _buf.Length == 0 ? default : (byte[])_buf.Clone();
            m.off = _off;
            m.size = Size;
            m.max = Max;
        }

        internal void FromModel(ModelLoader l, M.Pipe m)
        {
            _readers.Store(m.readers.value);
            _totalReaders.Store(m.totalReaders.value);
            _writers.Store(m.writers.value);
            WriterGeneration.Store(m.writerGeneration.value);
            _buf = m.buf.Array is null ? [] : m.buf.Span.ToArray();
            _off = m.off;
            Size = m.size;
            Max = m.max;
            Vfs.VfsObjectModels.LoadQueue(l, m.queue, Queue);
            AfterLoad();
        }
    }

    public sealed partial class VFSPipe
    {
        internal M.VFSPipe ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.VFSPipe m))
            {
                return m;
            }
            m = s.Add(this, new M.VFSPipe());
            _pipe.FillModel(s, m.pipe);
            return m;
        }

        internal static VFSPipe? Load(ModelLoader l, M.VFSPipe? m) => l.Obj(m, m =>
        {
            var p = new VFSPipe(m.pipe.isNamed, m.pipe.max);
            l.Add(m.pipe, p._pipe);
            return p;
        }, (p, m) => p._pipe.FromModel(l, m.pipe));
    }

    public sealed partial class VFSPipeFD
    {
        internal M.VFSPipeFD ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.VFSPipeFD m))
            {
                return m;
            }
            m = s.Add(this, new M.VFSPipeFD());
            Vfsfd.FillModel(s, m.vfsfd);
            m.LockFD = new StateModel.Sentry.Vfs.LockFD { locks = Locks()?.ToModel(s) };
            m.pipe = _pipe.ToModel(s);
            m.initialWriters = InitialWriters;
            m.lastAddr = _lastAddr;
            return m;
        }

        internal static VFSPipeFD? Load(ModelLoader l, M.VFSPipeFD? m) => l.Obj(m, m =>
        {
            // The pipe is inline in its VFSPipe, which the pipefs inode of
            // the file's kernfs dentry holds, or the tmpfs named pipe of the
            // file's tmpfs dentry.
            if (!l.TryGet(m.pipe!, out Pipe pipe))
            {
                switch (m.vfsfd.vd.dentry?.impl)
                {
                    case StateModel.Sentry.Fsimpl.Kernfs.Dentry kd:
                        ModelLoad.Iface(l, kd.inode);
                        break;
                    case StateModel.Sentry.Fsimpl.Tmpfs.Dentry td when td.inode is { } ti:
                        ModelLoad.Iface(l, ti.impl);
                        break;
                }
                pipe = l.Inline<Pipe>(m.pipe!);
            }
            var fd = new VFSPipeFD(pipe, Vfs.FileLocks.Load(l, m.LockFD.locks)!);
            l.Add(m.vfsfd, fd.Vfsfd);
            return fd;
        }, (fd, m) =>
        {
            fd.Vfsfd.FromModel(l, m.vfsfd);
            fd.InitialWriters = m.initialWriters;
            fd._lastAddr = m.lastAddr;
        });
    }
}

namespace Gvx.Sentry.Fsimpl.Pipefs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Pipefs;

    internal sealed partial class PipefsInode
    {
        internal M.Inode ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Inode m))
            {
                return m;
            }
            m = s.Add(this, new M.Inode());
            m.InodeWatches = WatchesModel(s);
            s.Add(_locks, m.locks);
            m.pipe = Pipe.ToModel(s);
            m.ino = PipeIno;
            lock (_attrMu)
            {
                m.uid = _uid.Value;
                m.gid = _gid.Value;
            }
            m.ctime = new StateModel.Sentry.Ktime.Time { ns = _ctime };
            return m;
        }

        private PipefsInode(ModelLoader l, M.Inode m)
        {
            global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, _locks);
            Pipe = Kernel.Pipe.VFSPipe.Load(l, m.pipe)!;
            PipeIno = m.ino;
            _uid = new Kernel.Auth.KUID(m.uid);
            _gid = new Kernel.Auth.KGID(m.gid);
            _ctime = m.ctime.ns;
        }

        internal static PipefsInode? Load(ModelLoader l, M.Inode? m) =>
            l.Obj(m, m => new PipefsInode(l, m), (i, m) => i.WatchesFromModel(l, m.InodeWatches));
    }
}
