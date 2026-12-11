// Port of pkg/sentry/fsimpl/devtmpfs/devtmpfs.go and save_restore.go: a
// singleton dev filesystem that every devtmpfs mount shares.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using SyncLock = System.Threading.Lock;
using DevFilesystemType = Gvx.Sentry.Fsimpl.Dev.FilesystemType;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Devtmpfs;

/// <summary>Package constants of devtmpfs.</summary>
public static class Devtmpfs
{
    /// <summary>The filesystem type name.</summary>
    public const string Name = "devtmpfs";
}

/// <summary>
/// The devtmpfs filesystem type: the first GetFilesystem builds a dev
/// filesystem, and later calls return it again (Go: FilesystemType).
/// </summary>
public sealed partial class FilesystemType : IFilesystemType
{
    private readonly SyncLock _initMu = new();
    private bool _initDone;
    private Errno _initErr;
    private VfsFilesystem? _fs;
    private VfsDentry? _root;

    public string Name() => Devtmpfs.Name;

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        lock (_initMu)
        {
            if (!_initDone)
            {
                _initDone = true;
                _initErr = new DevFilesystemType().GetFilesystem(ctx, vfsObj, creds, source, opts, out _fs, out _root);
            }
        }
        if (_initErr != Errno.NOERRNO)
        {
            return _initErr;
        }
        _fs!.IncRef();
        _root!.IncRef();
        fs = _fs;
        root = _root;
        return Errno.NOERRNO;
    }

    public void Release(IContext ctx)
    {
        if (_fs is not null)
        {
            _root!.DecRef(ctx);
            _fs.DecRef(ctx);
        }
    }

    /// <summary>
    /// Marks initialization done after a restore that loaded a filesystem,
    /// so the loaded one is reused (Go: afterLoad).
    /// </summary>
    public void AfterLoad(VfsFilesystem? fs, VfsDentry? root)
    {
        lock (_initMu)
        {
            _fs = fs;
            _root = root;
            if (fs is not null)
            {
                _initDone = true;
            }
        }
    }
}
