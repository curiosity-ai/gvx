// Port of pkg/sentry/fsimpl/kernfs/dynamic_bytes_file.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>Supplies the data source of a DynamicBytesFile on open (Go DataSourceProvider).</summary>
public interface IDataSourceProvider
{
    Errno DataSource(IContext ctx, out IDynamicBytesSource? source);
}

/// <summary>
/// A read-only file whose contents come from a vfs.DynamicBytesSource (Go
/// DynamicBytesFile). If the source also implements
/// IWritableDynamicBytesSource, writes go to it. Must be initialized with
/// Init before first use.
/// </summary>
public partial class DynamicBytesFile : Inode
{
    private readonly FileLocks _locks = new();

    // _data may also implement IWritableDynamicBytesSource. Fixed after Init.
    private IDynamicBytesSource? _data;

    // _dataSourceProvider, if set, gives the data source on each open.
    private IDataSourceProvider? _dataSourceProvider;

    /// <summary>Initializes the file. perm must hold only permission bits.</summary>
    public void Init(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, IDynamicBytesSource? data, FileMode perm)
    {
        CheckPerm(perm);
        InitAttrs(ctx, creds, devMajor, devMinor, ino, new FileMode((ushort)(Linux.ModeRegular | perm.Value)));
        _data = data;
    }

    /// <summary>Initializes the file with the given owner.</summary>
    public void InitWithIDs(IContext ctx, KUID uid, KGID gid, uint devMajor, uint devMinor, ulong ino, IDynamicBytesSource? data, FileMode perm)
    {
        CheckPerm(perm);
        InitAttrsWithIDs(ctx, uid, gid, devMajor, devMinor, ino, new FileMode((ushort)(Linux.ModeRegular | perm.Value)));
        _data = data;
    }

    private static void CheckPerm(FileMode perm)
    {
        if ((perm.Value & ~Linux.PermissionsMask) != 0)
        {
            throw new InvalidOperationException($"Only permission mask must be set: {perm.Value & Linux.PermissionsMask:x}");
        }
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = Data(ctx, out IDynamicBytesSource? data);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        if (data is IPollableDynamicBytesSource src && src.GetDynamicBytesPoller(ctx) is { } poller)
        {
            var pfd = new PollableDynamicBytesFD();
            err = pfd.Init(rp.Mount(), d, data, _locks, opts.Flags, rp.Credentials(), poller);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = pfd.VFSFileDescription();
            return Errno.NOERRNO;
        }

        var dfd = new DynamicBytesFD();
        err = dfd.Init(rp.Mount(), d, data!, _locks, opts.Flags, rp.Credentials());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = dfd.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Fails with EPERM: attributes are immutable by default. Override and
    /// call SetStatAttrs to allow changes.
    /// </summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

    /// <summary>The file locks of this file.</summary>
    public FileLocks Locks() => _locks;

    /// <summary>Sets a provider for the data source.</summary>
    public void SetDataSourceProvider(IDataSourceProvider p) => _dataSourceProvider = p;

    /// <summary>The data source.</summary>
    public Errno Data(IContext ctx, out IDynamicBytesSource? source)
    {
        if (_dataSourceProvider is not null)
        {
            return _dataSourceProvider.DataSource(ctx, out source);
        }
        source = _data;
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A file description for a DynamicBytesFile (Go DynamicBytesFD). Go's
/// InitWithImpl lets an embedder register itself as the implementation; in
/// the port a derived class is the implementation, so Init suffices.
/// </summary>
public partial class DynamicBytesFD : DynamicBytesFileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();
    private Inode _inode = null!;

    /// <summary>Initializes the FD.</summary>
    public Errno Init(Mount m, Dentry d, IDynamicBytesSource data, FileLocks locks, uint flags, Credentials creds)
    {
        InitLocks(locks);
        Errno err = _vfsfd.Init(this, flags, creds, m, d.VFSDentry(), new FileDescriptionOptions { DenySpliceIn = true });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _inode = d.Inode();
        Init(_vfsfd, data);
        return Errno.NOERRNO;
    }

    /// <summary>The vfs file description of this FD.</summary>
    public FileDescription VFSFileDescription() => _vfsfd;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        _inode.Stat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <summary>DynamicBytesFiles are immutable.</summary>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EPERM;
}

/// <summary>A DynamicBytesFD that select, poll, and epoll can monitor for changes (Go PollableDynamicBytesFD).</summary>
public partial class PollableDynamicBytesFD : DynamicBytesFD
{
    private DynamicBytesPoller _poller = null!;
    private ulong _pollSnapshot;

    /// <summary>Initializes the FD.</summary>
    public Errno Init(Mount m, Dentry d, IDynamicBytesSource data, FileLocks locks, uint flags, Credentials creds, DynamicBytesPoller poller)
    {
        Errno err = Init(m, d, data, locks, flags, creds);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _poller = poller;
        Volatile.Write(ref _pollSnapshot, poller.Seq());
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override bool Epollable() => true;

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask)
    {
        ulong cur = _poller.Seq();
        EventMask events = EventMask.ReadableEvents | EventMask.WritableEvents;
        if (cur != Volatile.Read(ref _pollSnapshot))
        {
            Volatile.Write(ref _pollSnapshot, cur);
            events = EventMask.ReadableEvents | DynamicBytesPoller.DynamicBytesPollEvents;
        }
        return events & mask;
    }

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        _poller.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e) => _poller.EventUnregister(e);
}
