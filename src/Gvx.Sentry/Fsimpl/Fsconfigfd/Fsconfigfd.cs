// Port of pkg/sentry/fsimpl/fsconfigfd/fsconfigfd.go: the filesystem
// context file description of fsopen(2) and fsconfig(2).
//
// Go joins the mount options from a map, so their order varies between
// runs; the port joins them in the order the parameters were set, which is
// one of Go's orders.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using SyncLock = System.Threading.Lock;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Fsconfigfd;

/// <summary>The value of a filesystem parameter (Go: FSValue).</summary>
public interface IFSValue;

/// <summary>A flag parameter (Go: FSValueFlag).</summary>
public sealed record FSValueFlag : IFSValue;

/// <summary>A string parameter (Go: FSValueString).</summary>
public sealed record FSValueString(string Value) : IFSValue;

/// <summary>A binary parameter (Go: FSValueBlob).</summary>
public sealed record FSValueBlob(byte[] Value) : IFSValue;

/// <summary>A path parameter (Go: FSValuePath).</summary>
public sealed record FSValuePath(string Value) : IFSValue;

/// <summary>A file descriptor parameter (Go: FSValueFd).</summary>
public sealed record FSValueFd(FileDescription? FileDescription) : IFSValue;

/// <summary>A filesystem parameter with its directory fd (Go: FSParameter).</summary>
public readonly record struct FSParameter(IFSValue Value, int DirFd);

/// <summary>An fsconfig file description (Go: fsconfigfd.Fd).</summary>
public sealed class Fd : FileDescriptionImpl
{
    // Keys whose setting removes another key.
    private static readonly Dictionary<string, string> s_clearFlags = new() { ["rw"] = "ro" };

    private readonly FileDescription _vfsfd = new();
    private readonly SyncLock _contextMu = new();
    private IFSContext _context;

    private Fd(IFSContext context) => _context = context;

    private interface IFSContext;

    // The parameters of a filesystem not yet created (Go: createParamsContext).
    private sealed class CreateParamsContext(string fsName, Credentials creds) : IFSContext
    {
        public readonly string FsName = fsName;
        public string? Source;
        public readonly Dictionary<string, FSParameter> Params = [];
        public readonly Credentials Creds = creds;

        public Errno ParseMountOptions(out MountOptions opts)
        {
            opts = default;
            if (Params.ContainsKey("ro"))
            {
                opts.ReadOnly = true;
            }
            var data = new List<string>();
            foreach ((string key, FSParameter param) in Params)
            {
                if (key == "ro")
                {
                    continue;
                }
                switch (param.Value)
                {
                    case FSValueFlag:
                        data.Add(key);
                        break;
                    case FSValueString s:
                        data.Add($"{key}={s.Value}");
                        break;
                    default:
                        return Errno.EINVAL;
                }
            }
            opts.GetFilesystemOptions.Data = string.Join(",", data);
            return Errno.NOERRNO;
        }
    }

    // A created filesystem waiting for fsmount (Go: awaitingMountContext).
    private sealed class AwaitingMountContext(VfsFilesystem filesystem, VfsDentry root, bool readOnly, Credentials creds) : IFSContext
    {
        public readonly VfsFilesystem Filesystem = filesystem;
        public readonly VfsDentry Root = root;
        public readonly bool ReadOnly = readOnly;
        public readonly Credentials Creds = creds;
    }

    // A mounted filesystem taking reconfiguration (Go: reconfParamsContext).
    private sealed class ReconfParamsContext(Credentials creds) : IFSContext
    {
        public readonly Credentials Creds = creds;
    }

    // A failed creation (Go: failedContext).
    private sealed class FailedContext : IFSContext;

    /// <summary>Returns an fsconfig file for filesystem type fsname (Go: New).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, string fsname, uint fileFlags, out FileDescription? file)
    {
        file = null;
        Credentials creds = Auth.CredentialsFromContext(ctx);
        var fd = new Fd(new CreateParamsContext(fsname, creds));
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[fscontext]");
        try
        {
            Errno err = fd._vfsfd.Init(fd, fileFlags, creds, vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            file = fd._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    /// <summary>Sets a parameter of the filesystem context (Go: SetParam).</summary>
    public Errno SetParam(string key, FSParameter param)
    {
        lock (_contextMu)
        {
            switch (_context)
            {
                case CreateParamsContext c:
                    if (key == "source")
                    {
                        if (param.Value is not FSValueString source || c.Source is not null)
                        {
                            return Errno.EINVAL;
                        }
                        c.Source = source.Value;
                    }
                    else if (s_clearFlags.TryGetValue(key, out string? clearFlag))
                    {
                        c.Params.Remove(clearFlag);
                    }
                    else
                    {
                        c.Params[key] = param;
                    }
                    return Errno.NOERRNO;
                case ReconfParamsContext:
                    return key == "source" ? Errno.EINVAL : Errno.NOERRNO;
                default:
                    return Errno.EBUSY;
            }
        }
    }

    /// <summary>Creates the filesystem (Go: DoCmdCreate, FSCONFIG_CMD_CREATE).</summary>
    public Errno DoCmdCreate(IContext ctx, VirtualFilesystem vfsObj)
    {
        lock (_contextMu)
        {
            if (_context is not CreateParamsContext c)
            {
                return Errno.EBUSY;
            }
            string source = c.Source ?? "";
            Credentials creds = c.Creds;
            if (!creds.HasSelfCapability(Linux.CAP_SYS_ADMIN))
            {
                return Errno.EPERM;
            }
            Errno err = c.ParseMountOptions(out MountOptions opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = vfsObj.NewFilesystem(ctx, creds, source, c.FsName, opts, out VfsFilesystem? fs, out VfsDentry? root);
            if (err != Errno.NOERRNO)
            {
                _context = new FailedContext();
                return err;
            }
            _context = new AwaitingMountContext(fs!, root!, opts.ReadOnly, creds);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Reconfigures the mounted filesystem (Go: DoCmdReconfigure, FSCONFIG_CMD_RECONFIGURE).</summary>
    public Errno DoCmdReconfigure(IContext ctx, VirtualFilesystem vfsObj)
    {
        lock (_contextMu)
        {
            if (_context is not ReconfParamsContext c)
            {
                return Errno.EBUSY;
            }
            if (!c.Creds.HasSelfCapability(Linux.CAP_SYS_ADMIN))
            {
                return Errno.EPERM;
            }
            // The caller's Landlock domain decides, not the domain of the
            // context's creator.
            var err = LandlockDomain.Of(Auth.CredentialsFromContext(ctx)).CheckMountChange();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Reconfiguring a superblock is not supported; parameters are
            // accepted and ignored, as in Go.
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// Returns the type name and read-only flag of the created filesystem
    /// without taking it (Go: PeekFilesystem).
    /// </summary>
    public Errno PeekFilesystem(out string name, out MountOptions opts)
    {
        lock (_contextMu)
        {
            name = "";
            opts = default;
            switch (_context)
            {
                case AwaitingMountContext c:
                    name = c.Filesystem.FilesystemType().Name();
                    opts.ReadOnly = c.ReadOnly;
                    return Errno.NOERRNO;
                case CreateParamsContext:
                    return Errno.EINVAL;
                default:
                    return Errno.EBUSY;
            }
        }
    }

    /// <summary>
    /// Takes the created filesystem and its root, moving the context to
    /// reconfiguration (Go: GetFilesystem).
    /// </summary>
    public Errno GetFilesystem(out VfsFilesystem? fs, out VfsDentry? root)
    {
        lock (_contextMu)
        {
            fs = null;
            root = null;
            switch (_context)
            {
                case AwaitingMountContext c:
                    fs = c.Filesystem;
                    root = c.Root;
                    _context = new ReconfParamsContext(c.Creds);
                    return Errno.NOERRNO;
                case CreateParamsContext:
                    return Errno.EINVAL;
                default:
                    return Errno.EBUSY;
            }
        }
    }

    public override void Release(IContext ctx)
    {
        if (_context is AwaitingMountContext c)
        {
            c.Root.DecRef(ctx);
            c.Filesystem.DecRef(ctx);
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}
