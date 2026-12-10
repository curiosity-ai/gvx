// File system operations of the kernelsave scenarios: the "fs <op>" lines
// of oracle/kernelgolden/kernel_savefs_test.go, run on task 1.

using System.Globalization;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

/// <summary>Runs the "fs" lines of the kernelsave scenarios (Go kernelFsOp).</summary>
internal static class KernelSaveFs
{
    // The disconnected mounts and registered file system types of each
    // fixture (Go kernelMounts and kernelFSTypes).
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelTestFixture, State> s_state = new();

    private sealed class State
    {
        public readonly List<Mount> Mounts = [];
        public readonly HashSet<string> Types = [];
    }

    // Registers a file system type on first use, as runsc's boot code does.
    private static void Register(KernelTestFixture f, State st, string name)
    {
        if (!st.Types.Add(name))
        {
            return;
        }
        var opts = new RegisterFilesystemTypeOptions { AllowUserMount = true };
        switch (name)
        {
            case Gvx.Sentry.Fsimpl.Devtmpfs.Devtmpfs.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Devtmpfs.FilesystemType(), opts);
                break;
            case Gvx.Sentry.Fsimpl.Proc.Proc.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Proc.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Sys.Sys.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Sys.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.Name:
                // By value, as pkg/gvx's boot code registers it.
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Ext4lite.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Hostfs.Workspace.Name:
                // By value, as pkg/gvx's boot code registers it.
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Hostfs.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Cgroupfs.Cgroupfs.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Cgroupfs.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Sys.BPFFilesystemType.BPFName:
                // By value, as pkg/gvx's boot code registers it.
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Sys.BPFFilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Cgroup2fs.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case "tmpfs":
                // The fixture registers tmpfs.
                break;
            case Gvx.Sentry.Fsimpl.Overlay.Overlay.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Overlay.FilesystemType(),
                    new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                break;
            case Gvx.Sentry.Fsimpl.Gofer.Gofer.Name:
                f.K.VFS().MustRegisterFilesystemType(name, new Gvx.Sentry.Fsimpl.Gofer.FilesystemType(), new RegisterFilesystemTypeOptions());
                break;
            default:
                throw new InvalidOperationException($"unknown file system type {name}");
        }
    }

    /// <summary>Registers the type name on first use (Go kernelRegisterFS).</summary>
    internal static void RegisterType(KernelTestFixture f, string name) => Register(f, s_state.GetOrCreateValue(f), name);

    /// <summary>Appends a disconnected mount and returns its index (Go: append to kernelMounts).</summary>
    internal static int AddMount(KernelTestFixture f, Mount mnt)
    {
        State st = s_state.GetOrCreateValue(f);
        st.Mounts.Add(mnt);
        return st.Mounts.Count - 1;
    }

    /// <summary>The files of the bundle that "fs ckptmount" restores (Go kernelFSCkptBundle).</summary>
    internal static (byte[] Manifest, byte[] MultiTar, byte[] PagesMeta, byte[] Pages) FSCkptBundle;

    /// <summary>Makes PrivateRestoreContext load the MemoryFiles FSCkptBundle holds (Go kernelFSCkptSplit).</summary>
    internal static bool FSCkptSplit;

    // Go: kernelFSCkptLoadMF. Loads mf with the MemoryFile of c1:path from
    // FSCkptBundle, if the bundle holds one.
    private static bool FSCkptLoadMF(IContext ctx, Gvx.Sentry.Pgalloc.MemoryFile mf, string path)
    {
        Gvx.Sentry.Fscheckpoint.Proto.Manifest pb = Gvx.Sentry.Fscheckpoint.Proto.Manifest.Parser.ParseFrom(FSCkptBundle.Manifest);
        Gvx.Sentry.Fscheckpoint.Proto.MemoryFile? mmf = pb.MemoryFiles.LastOrDefault(m => m.ResourceId.Path == path);
        if (mmf is null)
        {
            return false;
        }
        var apfl = Gvx.Sentry.Pgalloc.AsyncPagesFileLoad.Start(new Gvx.Sentry.State.Stateio.IOReader(new Gvx.Secio.BytesReaderAt(FSCkptBundle.Pages), 1 << 20, 16, 4), null);
        byte[] meta = FSCkptBundle.PagesMeta[(int)mmf.PagesMetadataStart..(int)mmf.PagesMetadataEnd];
        mf.LoadFrom(ctx, new MemoryStream(meta), new Gvx.Sentry.Pgalloc.LoadOpts { PagesFile = apfl, PagesFileOffset = mmf.PagesStart });
        apfl.MemoryFilesDone();
        return true;
    }

    // Go: kernelFSCkptMount. As runsc's configureOverlay for a filestore
    // overlay restored from a filesystem checkpoint.
    private static Mount FSCkptMount(IContext ctx, Gvx.Sentry.Kernel.Auth.Credentials creds, VirtualFilesystem vfsObj, string path)
    {
        Gvx.Sentry.Fscheckpoint.Proto.Manifest pb = Gvx.Sentry.Fscheckpoint.Proto.Manifest.Parser.ParseFrom(FSCkptBundle.Manifest);
        Gvx.Sentry.Fscheckpoint.Proto.Tmpfs mt = pb.Tmpfs.Single(x => x.ResourceId.Path == path);
        Gvx.Sentry.Pgalloc.MemoryFile mf = NewPrivateMF(path);
        FSCkptLoadMF(ctx, mf, path);
        byte[] tar = FSCkptBundle.MultiTar[(int)mt.TarStart..(int)mt.TarEnd];
        var opts = new MountOptions
        {
            GetFilesystemOptions = new GetFilesystemOptions
            {
                InternalMount = true,
                InternalData = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts
                {
                    RootFileType = (ushort)Gvx.Abi.Linux.S_IFDIR,
                    DisableDefaultSizeLimit = true,
                    MemoryFile = mf,
                    SourceTar = new MemoryStream(tar),
                    SourceTarFSCheckpoint = true,
                },
            },
        };
        Errors.Errno err = vfsObj.MountDisconnected(ctx, creds, "", "tmpfs", opts, out Mount? mnt);
        if (err != Errors.Errno.NOERRNO)
        {
            throw new InvalidOperationException($"ckptmount: {err}");
        }
        return mnt!;
    }

    /// <summary>
    /// A private MemoryFile on a new memfd, with the options of runsc's
    /// createPrivateMemoryFile and the resource ID of a filestore of
    /// container "c1" mounted at path (Go kernelNewPrivateMF).
    /// </summary>
    internal static Gvx.Sentry.Pgalloc.MemoryFile NewPrivateMF(string path)
    {
        Gvx.Memutil.Memutil.CreateMemFD("kernel-golden-private", 0, out long memfd);
        var opts = new Gvx.Sentry.Pgalloc.MemoryFileOpts
        {
            DiskBackedFile = true,
            DecommitOnDestroy = true,
            DisableMemoryAccounting = true,
            DisableIMAWorkAround = true,
            ResourceID = new Gvx.Sentry.Checkpoint.ResourceID("c1", path),
        };
        if (Gvx.Sentry.Pgalloc.MemoryFile.NewMemoryFile(memfd, opts, out var mf) != Errors.Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile failed");
        }
        return mf!;
    }

    /// <summary>
    /// Returns ctx with the CtxMemoryFileMap of the script's "fs pmount"
    /// lines: new empty private MemoryFiles that the restore loads (Go
    /// kernelPrivateRestoreContext).
    /// </summary>
    public static IContext PrivateRestoreContext(string[]? script, IContext ctx)
    {
        var mfmap = new Dictionary<Gvx.Sentry.Checkpoint.ResourceID, Gvx.Sentry.Pgalloc.MemoryFile>();
        HashSet<Gvx.Sentry.Checkpoint.ResourceID>? fsr = null;
        foreach (string line in script ?? [])
        {
            if (line.StartsWith("fs pmount ", StringComparison.Ordinal))
            {
                string path = line["fs pmount ".Length..];
                Gvx.Sentry.Pgalloc.MemoryFile mf = NewPrivateMF(path);
                mfmap[mf.ResourceID()] = mf;
                if (FSCkptSplit)
                {
                    // A split restore loads the MemoryFiles of the filesystem
                    // checkpoint first, as runsc's createPrivateMemoryFile does.
                    fsr ??= [];
                    if (FSCkptLoadMF(ctx, mf, path))
                    {
                        fsr.Add(mf.ResourceID());
                    }
                }
            }
        }
        if (mfmap.Count == 0)
        {
            return ctx;
        }
        ctx = Gvx.Sentry.Pgalloc.MemoryFile.WithMemoryFileMap(ctx, mfmap);
        return fsr is null ? ctx : Gvx.Sentry.Kernel.Kernel.WithFSRestore(ctx, fsr);
    }

    private static long N(string s) => s.StartsWith("0o", StringComparison.Ordinal)
        ? Convert.ToInt64(s[2..], 8)
        : s.StartsWith("0x", StringComparison.Ordinal) ? Convert.ToInt64(s[2..], 16) : long.Parse(s, CultureInfo.InvariantCulture);

    private static string Errno(Errors.Errno err) => err == Errors.Errno.NOERRNO
        ? "0"
        : (-(long)KTask.ExtractErrno(err)).ToString(CultureInfo.InvariantCulture);

    private static Fspath.Path P(string s) => Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(s));

    // Go's %#o.
    private static string Octal(ulong v) => v == 0 ? "0" : "0" + Convert.ToString((long)v, 8);

    /// <summary>Runs one fs operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> fs " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        State st = s_state.GetOrCreateValue(f);
        VirtualFilesystem vfsObj = f.K.VFS();
        VirtualDentry MountRoot(int i)
        {
            Mount mnt = st.Mounts[(int)N(fs[i])];
            return new VirtualDentry(mnt, mnt.Root());
        }
        string output = "";
        f.Run(1, t =>
        {
            Gvx.Sentry.Kernel.Auth.Credentials creds = t.Credentials();
            // The path operation of fs[i+1] relative to the fd fs[i].
            PathOperation At(int i, out FileDescription file, out VirtualDentry root)
            {
                file = t.GetFile((int)N(fs[i])) ?? throw new InvalidOperationException($"no fd {fs[i]} in {line}");
                root = t.FSContext().RootDirectory();
                return new PathOperation { Root = root, Start = file.VirtualDentry(), Path = P(fs[i + 1]) };
            }
            switch (fs[0])
            {
                case "memdev":
                    // Register the memory devices (/dev/null and friends).
                    Gvx.Sentry.Devices.Memdev.Memdev.Register(vfsObj);
                    output = "0";
                    break;
                case "ckptmount":
                {
                    // A tmpfs restored from a filesystem checkpoint
                    // (KernelFSCheckpointGoldenTests).
                    st.Mounts.Add(FSCkptMount(t, creds, vfsObj, fs[1]));
                    output = (st.Mounts.Count - 1).ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "mount":
                {
                    Register(f, st, fs[1]);
                    var opts = new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = fs.Length > 2 ? fs[2] : "" } };
                    Errors.Errno err = vfsObj.MountDisconnected(t, creds, "", fs[1], opts, out Mount? mnt);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        output = Errno(err);
                        return;
                    }
                    st.Mounts.Add(mnt!);
                    output = (st.Mounts.Count - 1).ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "mountprocckpt":
                {
                    // A procfs mount whose /proc/gvisor holds both checkpoint
                    // files, as runsc mounts it with the checkpoint annotations.
                    Register(f, st, Gvx.Sentry.Fsimpl.Proc.Proc.Name);
                    var opts = new MountOptions
                    {
                        GetFilesystemOptions = new GetFilesystemOptions
                        {
                            InternalData = new Gvx.Sentry.Fsimpl.Proc.InternalData { SaveTriggerEnabled = true, FSCheckpointEnabled = true },
                        },
                    };
                    Errors.Errno err = vfsObj.MountDisconnected(t, creds, "", Gvx.Sentry.Fsimpl.Proc.Proc.Name, opts, out Mount? mnt);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        output = Errno(err);
                        return;
                    }
                    st.Mounts.Add(mnt!);
                    output = (st.Mounts.Count - 1).ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "pmount":
                {
                    // As runsc's configureOverlay with a filestore: a tmpfs on
                    // a private MemoryFile named by the mount's path.
                    var opts = new MountOptions
                    {
                        GetFilesystemOptions = new GetFilesystemOptions
                        {
                            InternalMount = true,
                            InternalData = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts
                            {
                                RootFileType = (ushort)Gvx.Abi.Linux.S_IFDIR,
                                DisableDefaultSizeLimit = true,
                                MemoryFile = NewPrivateMF(fs[1]),
                            },
                        },
                    };
                    Errors.Errno err = vfsObj.MountDisconnected(t, creds, "", "tmpfs", opts, out Mount? mnt);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        output = Errno(err);
                        return;
                    }
                    st.Mounts.Add(mnt!);
                    output = (st.Mounts.Count - 1).ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "overlay":
                {
                    // As runsc's configureOverlay: an internal mount whose
                    // layers are disconnected mounts.
                    Register(f, st, Gvx.Sentry.Fsimpl.Overlay.Overlay.Name);
                    var lowers = new VirtualDentry[fs.Length - 2];
                    for (int i = 2; i < fs.Length; i++)
                    {
                        lowers[i - 2] = MountRoot(i);
                    }
                    var opts = new MountOptions
                    {
                        GetFilesystemOptions = new GetFilesystemOptions
                        {
                            InternalMount = true,
                            InternalData = new Gvx.Sentry.Fsimpl.Overlay.FilesystemOptions { UpperRoot = MountRoot(1), LowerRoots = lowers },
                        },
                    };
                    Errors.Errno err = vfsObj.MountDisconnected(t, creds, "", Gvx.Sentry.Fsimpl.Overlay.Overlay.Name, opts, out Mount? mnt);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        output = Errno(err);
                        return;
                    }
                    st.Mounts.Add(mnt!);
                    output = (st.Mounts.Count - 1).ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "open":
                {
                    VirtualDentry root = MountRoot(1);
                    var pop = new PathOperation { Root = root, Start = root, Path = P(fs[2]) };
                    var opts = new OpenOptions { Flags = (uint)N(fs[3]) };
                    Errors.Errno err = vfsObj.OpenAt(t, creds, ref pop, ref opts, out FileDescription? file);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        output = Errno(err);
                        return;
                    }
                    try
                    {
                        err = t.NewFDFrom(0, file!, default, out int fd);
                        if (err != Errors.Errno.NOERRNO)
                        {
                            throw new InvalidOperationException($"NewFDFrom: {err}");
                        }
                        output = fd.ToString(CultureInfo.InvariantCulture);
                    }
                    finally
                    {
                        file!.DecRef(t);
                    }
                    break;
                }
                case "openat":
                {
                    PathOperation pop = At(1, out FileDescription dir, out VirtualDentry root);
                    try
                    {
                        var opts = new OpenOptions { Flags = (uint)N(fs[3]) };
                        Errors.Errno err = vfsObj.OpenAt(t, creds, ref pop, ref opts, out FileDescription? file);
                        if (err != Errors.Errno.NOERRNO)
                        {
                            output = Errno(err);
                            return;
                        }
                        try
                        {
                            err = t.NewFDFrom(0, file!, default, out int fd);
                            if (err != Errors.Errno.NOERRNO)
                            {
                                throw new InvalidOperationException($"NewFDFrom: {err}");
                            }
                            output = fd.ToString(CultureInfo.InvariantCulture);
                        }
                        finally
                        {
                            file!.DecRef(t);
                        }
                    }
                    finally
                    {
                        root.DecRef(t);
                        dir.DecRef(t);
                    }
                    break;
                }
                case "mkdir":
                {
                    // Go renumbers the control files of a new cgroup to the
                    // port's creation order (kernelRenumberCgroup).
                    VirtualDentry root = MountRoot(1);
                    var pop = new PathOperation { Root = root, Start = root, Path = P(fs[2]) };
                    var mopts = new MkdirOptions { Mode = new Abi.FileMode((ushort)N(fs[3])) };
                    output = Errno(vfsObj.MkdirAt(t, creds, ref pop, ref mopts));
                    break;
                }
                case "mkdirat":
                {
                    PathOperation pop = At(1, out FileDescription dir, out VirtualDentry root);
                    try
                    {
                        var mopts = new MkdirOptions { Mode = new Abi.FileMode((ushort)N(fs[3])) };
                        output = Errno(vfsObj.MkdirAt(t, creds, ref pop, ref mopts));
                    }
                    finally
                    {
                        root.DecRef(t);
                        dir.DecRef(t);
                    }
                    break;
                }
                case "mknod":
                {
                    VirtualDentry root = MountRoot(1);
                    var pop = new PathOperation { Root = root, Start = root, Path = P(fs[2]) };
                    var opts = new MknodOptions { Mode = new Abi.FileMode((ushort)N(fs[3])), DevMajor = (uint)N(fs[4]), DevMinor = (uint)N(fs[5]) };
                    output = Errno(vfsObj.MknodAt(t, creds, ref pop, opts));
                    break;
                }
                case "unlink":
                {
                    VirtualDentry root = MountRoot(1);
                    var pop = new PathOperation { Root = root, Start = root, Path = P(fs[2]) };
                    output = Errno(vfsObj.UnlinkAt(t, creds, ref pop));
                    break;
                }
                case "mknodat":
                {
                    PathOperation pop = At(1, out FileDescription dir, out VirtualDentry root);
                    try
                    {
                        var opts = new MknodOptions { Mode = new Abi.FileMode((ushort)N(fs[3])), DevMajor = (uint)N(fs[4]), DevMinor = (uint)N(fs[5]) };
                        output = Errno(vfsObj.MknodAt(t, creds, ref pop, opts));
                    }
                    finally
                    {
                        root.DecRef(t);
                        dir.DecRef(t);
                    }
                    break;
                }
                case "symlink":
                {
                    VirtualDentry root = MountRoot(1);
                    var pop = new PathOperation { Root = root, Start = root, Path = P(fs[2]) };
                    output = Errno(vfsObj.SymlinkAt(t, creds, ref pop, new ByteString(System.Text.Encoding.UTF8.GetBytes(fs[3]))));
                    break;
                }
                case "stat":
                {
                    PathOperation pop = At(1, out FileDescription file, out VirtualDentry root);
                    try
                    {
                        Errors.Errno err = vfsObj.StatAt(t, creds, ref pop, new StatOptions { Mask = Abi.Linux.STATX_BASIC_STATS }, out Abi.Statx s);
                        output = err != Errors.Errno.NOERRNO
                            ? Errno(err)
                            : $"mode={Octal(s.Mode)} nlink={s.Nlink} uid={s.UID} gid={s.GID} ino={s.Ino} size={s.Size} rdev={s.RdevMajor}:{s.RdevMinor} dev={s.DevMajor}:{s.DevMinor}";
                    }
                    finally
                    {
                        root.DecRef(t);
                        file.DecRef(t);
                    }
                    break;
                }
                case "setxattr":
                {
                    PathOperation pop = At(1, out FileDescription file, out VirtualDentry root);
                    try
                    {
                        Errors.Errno err = vfsObj.SetXattrAt(t, creds, ref pop, new SetXattrOptions { Name = fs[3], Value = Convert.FromHexString(fs[4]) });
                        output = err != Errors.Errno.NOERRNO ? Errno(err) : "0";
                    }
                    finally
                    {
                        root.DecRef(t);
                        file.DecRef(t);
                    }
                    break;
                }
                case "getxattr":
                {
                    PathOperation pop = At(1, out FileDescription file, out VirtualDentry root);
                    try
                    {
                        Errors.Errno err = vfsObj.GetXattrAt(t, creds, ref pop, new GetXattrOptions { Name = fs[3], Size = 4096 }, out ByteString v);
                        output = err != Errors.Errno.NOERRNO ? Errno(err) : Convert.ToHexStringLower(v.Span);
                    }
                    finally
                    {
                        root.DecRef(t);
                        file.DecRef(t);
                    }
                    break;
                }
                case "readlink":
                {
                    PathOperation pop = At(1, out FileDescription file, out VirtualDentry root);
                    try
                    {
                        Errors.Errno err = vfsObj.ReadlinkAt(t, creds, ref pop, out ByteString target);
                        output = err != Errors.Errno.NOERRNO ? Errno(err) : GoText.Quote(target.Span);
                    }
                    finally
                    {
                        root.DecRef(t);
                        file.DecRef(t);
                    }
                    break;
                }
                case "disk":
                {
                    // Adds a disk to the kernel's block device registry (Go "fs disk").
                    if (!Gvx.Sentry.Blockdev.Blockdev.Of(vfsObj).TryAdd(new Gvx.Sentry.Blockdev.Options { SectorsCount = (ulong)N(fs[1]), ReadOnly = N(fs[2]) != 0 }, out Gvx.Sentry.Blockdev.Device? d))
                    {
                        throw new InvalidOperationException("blockdev Add failed");
                    }
                    output = d!.Name;
                    break;
                }
                case "renumber":
                    // Go renumbers children it creates in map order; the port
                    // already creates them in the listed order.
                    output = "0";
                    break;
                case "getdents":
                {
                    FileDescription file = t.GetFile((int)N(fs[1])) ?? throw new InvalidOperationException($"no fd {fs[1]} in {line}");
                    try
                    {
                        var names = new List<string>();
                        Errors.Errno err = file.IterDirents(t, new IterDirentsCallbackFunc(d =>
                        {
                            names.Add($"{System.Text.Encoding.UTF8.GetString(d.Name.Span)}:{d.Type}:{d.NextOff}");
                            return Errors.Errno.NOERRNO;
                        }));
                        output = string.Join(' ', names);
                        if (err != Errors.Errno.NOERRNO)
                        {
                            output += " " + Errno(err);
                        }
                    }
                    finally
                    {
                        file.DecRef(t);
                    }
                    break;
                }
                default:
                    throw new InvalidOperationException($"unknown fs op {line}");
            }
        });
        f.Out.Add("= " + output);
    }
}
