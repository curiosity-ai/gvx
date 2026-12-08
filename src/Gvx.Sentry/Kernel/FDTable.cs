// Port of pkg/sentry/kernel/fd_table.go, fd_table_unsafe.go,
// fd_table_refs.go, fs_context.go, and fs_context_refs.go.
//
// Go stores atomic pointers to buckets of atomic descriptor pointers so
// that Get runs without locks. The port keeps the same shape: Get reads a
// volatile bucket array and a volatile descriptor reference.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using Gvx.Refs;
using Gvx.Segment;
using FileLock = Gvx.Sentry.Fsimpl.Lock;
using Lock = System.Threading.Lock;

namespace Gvx.Sentry.Kernel;

/// <summary>A file descriptor table (Go: FDTable).</summary>
public sealed partial class FDTable : IRefCounter, ICheckedObject
{
    private const int FdsPerBucketShift = 9;
    private const int FdsPerBucket = 1 << FdsPerBucketShift;
    private const int FdsPerBucketMask = FdsPerBucket - 1;

    private sealed class Descriptor(FileDescription file, FDFlags flags)
    {
        public readonly FileDescription File = file;
        public readonly FDFlags Flags = flags;
    }

    private readonly Kernel _k;
    private AtomicRefCount _refs;
    private readonly Lock _mu = new();
    private Bitmap _fdBitmap;
    private Descriptor?[]?[] _slice = [];

    internal FDTable(Kernel k)
    {
        _k = k;
        _refs.InitRefs(this);
        _fdBitmap = new Bitmap(ushort.MaxValue);
    }

    public string RefType() => "kernel.FDTable";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    /// <summary>The reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    public void IncRef() => _refs.IncRef(this);

    /// <summary>Drops a reference; the last one closes every descriptor (Go: DecRef).</summary>
    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            RemoveIf(ctx, static (_, _) => true);
        }
    }

    private void FileUnlock(IContext ctx, FileDescription file)
    {
        if (file.SupportsLocks())
        {
            var err = file.UnlockPOSIX(ctx, this, new Range<ulong>(0, FileLock.LockEOF));
            if (err != Errno.NOERRNO && err != Errno.ENOLCK)
            {
                throw new InvalidOperationException($"UnlockPOSIX failed: {err}");
            }
        }
    }

    private bool TryGetRaw(int fd, out FileDescription? file, out FDFlags flags)
    {
        var slice = Volatile.Read(ref _slice);
        int bucketN = fd >> FdsPerBucketShift;
        if (bucketN >= slice.Length)
        {
            file = null;
            flags = default;
            return false;
        }
        var bucket = Volatile.Read(ref slice[bucketN]);
        if (bucket is null)
        {
            file = null;
            flags = default;
            return false;
        }
        var d = Volatile.Read(ref bucket[fd & FdsPerBucketMask]);
        if (d is null)
        {
            file = null;
            flags = default;
            return true;
        }
        file = d.File;
        flags = d.Flags;
        return true;
    }

    /// <summary>The number of descriptor slots (Go: CurrentMaxFDs).</summary>
    public int CurrentMaxFDs() => Volatile.Read(ref _slice).Length * FdsPerBucket;

    private FileDescription? Set(int fd, FileDescription? file, FDFlags flags)
    {
        file?.IncRef();
        return Swap(fd, file, flags);
    }

    private FileDescription? Swap(int fd, FileDescription? file, FDFlags flags)
    {
        var slice = _slice;
        int bucketN = fd >> FdsPerBucketShift;
        int length = slice.Length;
        if (bucketN >= length)
        {
            if (file is null)
            {
                return null;
            }
            int newLen = bucketN + 1;
            if (newLen < 2 * length)
            {
                newLen = 2 * length;
                if (newLen > KernelConsts.MaxFdLimit)
                {
                    newLen = KernelConsts.MaxFdLimit;
                }
            }
            var newSlice = new Descriptor?[newLen][];
            Array.Copy(slice, newSlice, length);
            slice = newSlice;
            Volatile.Write(ref _slice, slice);
        }
        var bucket = slice[bucketN];
        if (bucket is null)
        {
            if (file is null)
            {
                return null;
            }
            bucket = new Descriptor?[FdsPerBucket];
            Volatile.Write(ref slice[bucketN], bucket);
        }
        var desc = file is null ? null : new Descriptor(file, flags);
        var orig = Interlocked.Exchange(ref bucket[fd % FdsPerBucket], desc);
        return orig?.File;
    }

    private readonly struct ForEachVisitor<TVisitor>(FDTable f, IContext ctx, TVisitor fn) : IBitVisitor
        where TVisitor : IFdVisitor
    {
        public bool Visit(uint ufd)
        {
            int fd = (int)ufd;
            if (!f.TryGetRaw(fd, out var file, out var flags) || file is null)
            {
                return true;
            }
            if (!file.TryIncRef())
            {
                return true;
            }
            try
            {
                return fn.Visit(fd, file, flags);
            }
            finally
            {
                file.DecRef(ctx);
            }
        }
    }

    private void ForEachUpTo<TVisitor>(IContext ctx, int maxFd, TVisitor fn)
        where TVisitor : IFdVisitor
    {
        var v = new ForEachVisitor<TVisitor>(this, ctx, fn);
        _fdBitmap.ForEach(0, (uint)maxFd, ref v);
    }

    /// <summary>Calls fn for each descriptor in ascending order (Go: ForEach).</summary>
    public void ForEach(IContext ctx, Func<int, FileDescription, FDFlags, bool> fn)
    {
        lock (_mu)
        {
            ForEachUpTo(ctx, KernelConsts.MaxFdLimit, new DelegateFdVisitor(fn));
        }
    }

    /// <summary>Installs files at the lowest free descriptors at or above minFD (Go: NewFDs).</summary>
    public Errno NewFDs(IContext ctx, int minFD, FileDescription[] files, FDFlags flags, out int[]? fds)
    {
        fds = null;
        if (minFD < 0)
        {
            return Errno.EINVAL;
        }
        int end = _k.MaxFDLimit.Load();
        var limitSet = LimitsPkg.FromContext(ctx);
        if (limitSet is not null)
        {
            var lim = limitSet.Get(Limits.LimitType.NumberOfFiles);
            if (lim.Cur != LimitsPkg.Infinity && lim.Cur < (ulong)end)
            {
                end = (int)lim.Cur;
            }
        }
        if (minFD + files.Length > end)
        {
            return Errno.EMFILE;
        }
        var got = new List<int>(files.Length);
        lock (_mu)
        {
            int max = 0;
            if (!_fdBitmap.IsEmpty())
            {
                max = (int)_fdBitmap.Maximum();
                max++;
            }
            if (max < minFD)
            {
                max = minFD;
            }
            while (got.Count < files.Length)
            {
                uint fd;
                if (!_fdBitmap.TryFirstZero((uint)minFD, out fd))
                {
                    fd = (uint)max;
                    max++;
                }
                if (fd >= (uint)end)
                {
                    break;
                }
                _fdBitmap.Add(fd);
                if (fd == (uint)max)
                {
                    max = (int)(fd + 1);
                }
                if (Set((int)fd, files[got.Count], flags) is not null)
                {
                    throw new InvalidOperationException("file set");
                }
                got.Add((int)fd);
                minFD = (int)fd;
            }
            if (got.Count < files.Length)
            {
                foreach (int i in got)
                {
                    Set(i, null, default);
                    _fdBitmap.Remove((uint)i);
                }
            }
        }
        if (got.Count < files.Length)
        {
            for (int i = 0; i < got.Count; i++)
            {
                files[i].DecRef(ctx);
            }
            return Errno.EMFILE;
        }
        fds = [.. got];
        return Errno.NOERRNO;
    }

    /// <summary>Installs file at the lowest free descriptor at or above minFD (Go: NewFD).</summary>
    public Errno NewFD(IContext ctx, int minFD, FileDescription file, FDFlags flags, out int fd)
    {
        var err = NewFDs(ctx, minFD, [file], flags, out var fds);
        fd = err == Errno.NOERRNO ? fds![0] : -1;
        return err;
    }

    /// <summary>Installs file at fd and returns the replaced file with its reference (Go: NewFDAt).</summary>
    public Errno NewFDAt(IContext ctx, int fd, FileDescription file, FDFlags flags, out FileDescription? old)
    {
        old = null;
        if (fd < 0)
        {
            return Errno.EBADF;
        }
        if (fd >= _k.MaxFDLimit.Load())
        {
            return Errno.EMFILE;
        }
        var limitSet = LimitsPkg.FromContext(ctx);
        if (limitSet is not null)
        {
            var lim = limitSet.Get(Limits.LimitType.NumberOfFiles);
            if (lim.Cur != LimitsPkg.Infinity && (ulong)fd >= lim.Cur)
            {
                return Errno.EMFILE;
            }
        }
        FileDescription? df;
        lock (_mu)
        {
            df = Set(fd, file, flags);
            if (df is null)
            {
                _fdBitmap.Add((uint)fd);
            }
        }
        if (df is not null)
        {
            FileUnlock(ctx, df);
        }
        old = df;
        return Errno.NOERRNO;
    }

    /// <summary>Sets the flags of fd (Go: SetFlags).</summary>
    public Errno SetFlags(IContext ctx, int fd, FDFlags flags)
    {
        if (fd < 0)
        {
            return Errno.EBADF;
        }
        lock (_mu)
        {
            TryGetRaw(fd, out var file, out _);
            if (file is null)
            {
                return Errno.EBADF;
            }
            if (Swap(fd, file, flags) != file)
            {
                throw new InvalidOperationException("file changed");
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Sets the flags of every descriptor in [startFd, endFd] (Go: SetFlagsForRange).</summary>
    public Errno SetFlagsForRange(IContext ctx, int startFd, int endFd, FDFlags flags)
    {
        if (startFd < 0 || startFd > endFd)
        {
            return Errno.EBADF;
        }
        lock (_mu)
        {
            for (bool ok = _fdBitmap.TryFirstOne((uint)startFd, out uint fd); ok && fd <= (uint)endFd; ok = _fdBitmap.TryFirstOne(fd + 1, out fd))
            {
                TryGetRaw((int)fd, out var file, out _);
                if (Swap((int)fd, file, flags) != file)
                {
                    throw new InvalidOperationException("file changed");
                }
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the file of fd with a reference, or null (Go: Get).</summary>
    public FileDescription? Get(int fd, out FDFlags flags)
    {
        if (fd < 0)
        {
            flags = default;
            return null;
        }
        while (true)
        {
            TryGetRaw(fd, out var file, out flags);
            if (file is not null)
            {
                if (!file.TryIncRef())
                {
                    continue;
                }
                return file;
            }
            flags = default;
            return null;
        }
    }

    /// <summary>The open descriptors in ascending order (Go: GetFDs).</summary>
    public int[] GetFDs(IContext ctx)
    {
        lock (_mu)
        {
            var v = new CollectFdVisitor(new List<int>((int)_fdBitmap.GetNumOnes()));
            ForEachUpTo(ctx, KernelConsts.MaxFdLimit, v);
            return [.. v.Fds];
        }
    }

    /// <summary>Whether fd is open (Go: Exists).</summary>
    public bool Exists(int fd)
    {
        if (fd < 0)
        {
            return false;
        }
        TryGetRaw(fd, out var file, out _);
        return file is not null;
    }

    /// <summary>Returns a copy holding the descriptors below maxFd (Go: Fork).</summary>
    public FDTable Fork(IContext ctx, int maxFd)
    {
        var clone = _k.NewFDTable();
        lock (_mu)
        {
            ForEachUpTo(ctx, maxFd, new ForkFdVisitor(clone));
        }
        return clone;
    }

    /// <summary>Removes fd and returns its file with the table's reference (Go: Remove).</summary>
    public FileDescription? Remove(IContext ctx, int fd)
    {
        if (fd < 0)
        {
            return null;
        }
        FileDescription? df;
        lock (_mu)
        {
            df = Set(fd, null, default);
            if (df is not null)
            {
                _fdBitmap.Remove((uint)fd);
            }
        }
        if (df is not null)
        {
            FileUnlock(ctx, df);
        }
        return df;
    }

    /// <summary>Removes every descriptor for which cond holds (Go: RemoveIf).</summary>
    public void RemoveIf(IContext ctx, Func<FileDescription, FDFlags, bool> cond)
    {
        var v = new RemoveIfVisitor(this, cond, []);
        lock (_mu)
        {
            ForEachUpTo(ctx, KernelConsts.MaxFdLimit, v);
        }
        foreach (var file in v.Files)
        {
            FileUnlock(ctx, file);
            file.DecRef(ctx);
        }
    }

    /// <summary>Removes the first descriptor in [startFd, endFd] (Go: RemoveNextInRange).</summary>
    public int RemoveNextInRange(IContext ctx, int startFd, int endFd, out FileDescription? file)
    {
        file = null;
        if (startFd < 0 || startFd > endFd)
        {
            return KernelConsts.MaxFdLimit;
        }
        int fd;
        lock (_mu)
        {
            if (!_fdBitmap.TryFirstOne((uint)startFd, out uint ufd) || (int)ufd > endFd)
            {
                return KernelConsts.MaxFdLimit;
            }
            fd = (int)ufd;
            file = Set(fd, null, default);
            if (file is not null)
            {
                _fdBitmap.Remove((uint)fd);
            }
        }
        if (file is not null)
        {
            FileUnlock(ctx, file);
        }
        return fd;
    }

    /// <summary>The highest open descriptor (Go: GetLastFd).</summary>
    public int GetLastFd()
    {
        lock (_mu)
        {
            uint last = _fdBitmap.Maximum();
            return last > Bitmap.MaxBitEntryLimit ? KernelConsts.MaxFdLimit : (int)last;
        }
    }

    /// <summary>Visits descriptors.</summary>
    public interface IFdVisitor
    {
        bool Visit(int fd, FileDescription file, FDFlags flags);
    }

    private readonly struct DelegateFdVisitor(Func<int, FileDescription, FDFlags, bool> fn) : IFdVisitor
    {
        public bool Visit(int fd, FileDescription file, FDFlags flags) => fn(fd, file, flags);
    }

    private readonly struct CollectFdVisitor(List<int> fds) : IFdVisitor
    {
        public readonly List<int> Fds = fds;

        public bool Visit(int fd, FileDescription file, FDFlags flags)
        {
            Fds.Add(fd);
            return true;
        }
    }

    private readonly struct ForkFdVisitor(FDTable clone) : IFdVisitor
    {
        public bool Visit(int fd, FileDescription file, FDFlags flags)
        {
            if (clone.Set(fd, file, flags) is not null)
            {
                throw new InvalidOperationException("file set");
            }
            clone._fdBitmap.Add((uint)fd);
            return true;
        }
    }

    private readonly struct RemoveIfVisitor(FDTable f, Func<FileDescription, FDFlags, bool> cond, List<FileDescription> files) : IFdVisitor
    {
        public readonly List<FileDescription> Files = files;

        public bool Visit(int fd, FileDescription file, FDFlags flags)
        {
            if (cond(file, flags))
            {
                var df = f.Set(fd, null, default);
                if (df is not null)
                {
                    f._fdBitmap.Remove((uint)fd);
                    Files.Add(df);
                }
            }
            return true;
        }
    }
}

/// <summary>The filesystem state of a task: root, cwd, umask (Go: FSContext).</summary>
public sealed partial class FSContext : IRefCounter, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly Lock _mu = new();
    internal VirtualDentry RootField;
    internal VirtualDentry CwdField;
    private uint _umask;
    private bool _preventSharing;

    private FSContext(VirtualDentry root, VirtualDentry cwd, uint umask)
    {
        RootField = root;
        CwdField = cwd;
        _umask = umask;
        _refs.InitRefs(this);
    }

    /// <summary>Returns a context with references on root and cwd (Go: NewFSContext).</summary>
    public static FSContext New(VirtualDentry root, VirtualDentry cwd, uint umask)
    {
        root.IncRef();
        cwd.IncRef();
        return new FSContext(root, cwd, umask);
    }

    public string RefType() => "kernel.FSContext";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    public long ReadRefs() => _refs.ReadRefs();

    public void IncRef() => _refs.IncRef(this);

    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Destroy(ctx);
        }
    }

    internal void Destroy(IContext ctx)
    {
        VirtualDentry root, cwd;
        lock (_mu)
        {
            root = RootField;
            cwd = CwdField;
            RootField = default;
            CwdField = default;
        }
        root.DecRef(ctx);
        cwd.DecRef(ctx);
    }

    // Replaces f with newF as t's context and drops t's reference on f; true
    // if f must be destroyed (Go: unshareFromTask). Holding f's mutex keeps
    // CheckAndPreventSharingOutsideTG consistent. t.Mu is held.
    internal bool UnshareFromTask(Task t, FSContext newF)
    {
        lock (_mu)
        {
            t.SetFSContext(newF);
            return _refs.DecRef(this);
        }
    }

    /// <summary>Returns a copy (Go: Fork).</summary>
    public FSContext Fork()
    {
        lock (_mu)
        {
            if (!CwdField.Ok())
            {
                throw new InvalidOperationException("FSContext.Fork() called after destroy");
            }
            CwdField.IncRef();
            RootField.IncRef();
            return new FSContext(RootField, CwdField, _umask);
        }
    }

    /// <summary>The working directory with a reference (Go: WorkingDirectory).</summary>
    public VirtualDentry WorkingDirectory()
    {
        lock (_mu)
        {
            if (CwdField.Ok())
            {
                CwdField.IncRef();
            }
            return CwdField;
        }
    }

    /// <summary>Sets the working directory (Go: SetWorkingDirectory).</summary>
    public void SetWorkingDirectory(IContext ctx, VirtualDentry d)
    {
        VirtualDentry old;
        lock (_mu)
        {
            if (!CwdField.Ok())
            {
                throw new InvalidOperationException("FSContext.SetWorkingDirectory called after destroy");
            }
            old = CwdField;
            CwdField = d;
            d.IncRef();
        }
        old.DecRef(ctx);
    }

    /// <summary>The root with a reference (Go: RootDirectory).</summary>
    public VirtualDentry RootDirectory()
    {
        lock (_mu)
        {
            if (RootField.Ok())
            {
                RootField.IncRef();
            }
            return RootField;
        }
    }

    /// <summary>Sets the root (Go: SetRootDirectory).</summary>
    public void SetRootDirectory(IContext ctx, VirtualDentry vd)
    {
        if (!vd.Ok())
        {
            throw new InvalidOperationException("FSContext.SetRootDirectory called with zero-value VirtualDentry");
        }
        VirtualDentry old;
        lock (_mu)
        {
            if (!RootField.Ok())
            {
                throw new InvalidOperationException("FSContext.SetRootDirectory called after destroy");
            }
            old = RootField;
            vd.IncRef();
            RootField = vd;
        }
        old.DecRef(ctx);
    }

    /// <summary>The umask.</summary>
    public uint Umask()
    {
        lock (_mu)
        {
            return _umask;
        }
    }

    /// <summary>Sets the umask and returns the old one.</summary>
    public uint SwapUmask(uint mask)
    {
        lock (_mu)
        {
            uint old = _umask;
            _umask = mask;
            return old;
        }
    }

    internal bool CheckAndPreventSharingOutsideTG(ThreadGroup tg)
    {
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            lock (_mu)
            {
                long tgCount = 0;
                foreach (var t in tg.Tasks)
                {
                    if (t.FSContext() == this)
                    {
                        tgCount++;
                    }
                }
                bool shared = ReadRefs() > tgCount;
                if (!shared)
                {
                    _preventSharing = true;
                }
                return shared;
            }
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    internal void AllowSharing()
    {
        lock (_mu)
        {
            _preventSharing = false;
        }
    }

    internal bool Share()
    {
        lock (_mu)
        {
            if (_preventSharing)
            {
                return false;
            }
            IncRef();
            return true;
        }
    }
}
