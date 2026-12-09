// Port of pkg/sentry/fsimpl/gofer/gofer.go (package constants, mount
// options, FilesystemType, GetFilesystem, filesystem.Release, and the inode
// and device number maps) and the dentry cache types of gofer.go.
//
// Lock order (Go):
//
//	regularFileFD/directoryFD.mu
//	  filesystem.renameMu
//	    dentry.cachingMu
//	      dentryCache.mu
//	      dentry.opMu
//	        dentry.childrenMu
//	        filesystem.syncMu
//	        dentry.metadataMu
//	          dentry.mapsMu
//	            dentry.handleMu
//	              dentry.dataMu
//	          filesystem.ancestryMu
//	          filesystem.devMu
//	          filesystem.inoMu
//	          filesystem.inodeMu
//	specialFileFD.mu
//	  specialFileFD.bufMu

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Lisafs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Unet;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using LInode = Gvx.Lisafs.Inode;
using LStatx = Gvx.Lisafs.Statx;
using FsutilPkg = Gvx.Sentry.Fsutil.Fsutil;
using SyncLock = System.Threading.Lock;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>Package-level constants and functions of pkg/sentry/fsimpl/gofer.</summary>
public static partial class Gofer
{
    /// <summary>The default filesystem name (Go gofer.Name).</summary>
    public const string Name = "9p";

    // Mount option names for goferfs.
    internal const string MoptTransport = "trans";
    internal const string MoptReadFD = "rfdno";
    internal const string MoptWriteFD = "wfdno";
    internal const string MoptAname = "aname";
    internal const string MoptDfltUID = "dfltuid";
    internal const string MoptDfltGID = "dfltgid";
    internal const string MoptCache = "cache";
    internal const string MoptDcache = "dcache";
    internal const string MoptForcePageCache = "force_page_cache";
    internal const string MoptLimitHostFDTranslation = "limit_host_fd_translation";
    internal const string MoptOverlayfsStaleRead = "overlayfs_stale_read";
    internal const string MoptDisableFileHandleSharing = "disable_file_handle_sharing";
    internal const string MoptDisableFifoOpen = "disable_fifo_open";
    internal const string MoptCharDevicePolicy = "char_device_policy";
    internal const string MoptVirtualInodeNumbers = "virtual_inode_numbers";
    internal const string MoptDirectfs = "directfs";

    // Valid values for the "char_device_policy" mount option.
    internal const string CharDevPolicyEmulatedOnly = "emulated-only";
    internal const string CharDevPolicyPreferEmulated = "prefer-emulated";
    internal const string CharDevPolicyPassthrough = "passthrough";

    // Valid values for the "cache" mount option.
    internal const string CacheFSCache = "fscache";
    internal const string CacheFSCacheWritethrough = "fscache_writethrough";
    internal const string CacheRemoteRevalidating = "remote_revalidating";

    /// <summary>The mount options that can be set externally (Go SupportedMountOptions).</summary>
    public static readonly string[] SupportedMountOptions = [MoptOverlayfsStaleRead, MoptDisableFileHandleSharing, MoptDcache];

    internal const ulong DefaultMaxCachedDentries = 1000;
    internal const int MaxCachedNegativeChildren = 1000;

    // The only valid value of the "trans" mount option.
    internal const string TransportModeFD = "fd";

    // _V9FS_DEFUID and _V9FS_DEFGID from Linux's fs/9p/v9fs.h.
    internal static readonly KUID V9fsDefUID = new(4294967294);
    internal static readonly KGID V9fsDefGID = new(4294967294);

    /// <summary>The maximum length of a filename, from 9P's 2-byte string lengths (Go MaxFilenameLen).</summary>
    public const int MaxFilenameLen = (1 << 16) - 1;

    // The global dentry cache shared by all gofer filesystems, or null.
    internal static DentryCache? GlobalDentryCache;

    /// <summary>Sets the size of the global gofer dentry cache (Go SetDentryCacheSize).</summary>
    public static void SetDentryCacheSize(long size)
    {
        if (size < 0)
        {
            return;
        }
        if (GlobalDentryCache is not null)
        {
            Log.Warningf($"Global dentry cache has already been initialized. Ignoring subsequent attempt.");
            return;
        }
        GlobalDentryCache = new DentryCache { IsGlobal = true, MaxCachedDentries = (ulong)size };
    }

    /// <summary>Resets the global dentry cache; tests only.</summary>
    internal static void ResetGlobalDentryCacheForTest() => GlobalDentryCache = null;

    /// <summary>The context key for a list of dentries to check for caching (Go CtxCheckCachingList).</summary>
    public static readonly object CtxCheckCachingList = new();
}

/// <summary>How the client interacts with other remote filesystem users (Go InteropMode).</summary>
public enum InteropMode : uint
{
    /// <summary>The client is the only user of the remote filesystem.</summary>
    InteropModeExclusive,

    /// <summary>Read-only users must observe client changes; writes go through synchronously.</summary>
    InteropModeWritethrough,

    /// <summary>Other users may mutate the remote filesystem; cached state is revalidated.</summary>
    InteropModeShared,
}

/// <summary>How opens of character devices are handled (Go charDevicePolicy).</summary>
internal enum CharDevicePolicy
{
    EmulatedOnly,
    PreferEmulated,
    Passthrough,
}

/// <summary>Options passed as GetFilesystemOptions.InternalData (Go InternalFilesystemOptions).</summary>
public struct InternalFilesystemOptions
{
    /// <summary>Reassociates the filesystem with a new server FD on restore.</summary>
    public Gvx.Sentry.Checkpoint.ResourceID UniqueID;

    /// <summary>Do not close the server connection when the filesystem is released.</summary>
    public bool LeakConnection;

    /// <summary>Translate opens of sockets to connect RPCs.</summary>
    public bool OpenSocketsByConnecting;
}

/// <summary>Immutable filesystem options (Go filesystemOptions).</summary>
internal struct FilesystemOptions
{
    public int Fd;
    public string Aname;
    public InteropMode Interop;
    public KUID Dfltuid;
    public KGID Dfltgid;
    public ulong Dcache;
    public bool ForcePageCache;
    public bool LimitHostFDTranslation;
    public bool OverlayfsStaleRead;
    public bool RegularFilesUseSpecialFileFD;
    public bool DisableFifoOpen;
    public CharDevicePolicy CharDevicePolicy;
    public bool VirtualInodeNumbers;
    public bool DirectfsEnabled;
}

/// <summary>Identifies the host file backing an inode (Go inoKey).</summary>
internal readonly record struct InoKey(ulong Ino, uint DevMinor, uint DevMajor)
{
    public static InoKey FromStatx(in LStatx stat) => new(stat.Ino, stat.DevMinor, stat.DevMajor);
}

/// <summary>A fixed size FIFO of names (Go stringFixedCache).</summary>
internal sealed class StringFixedCache
{
    // Names in FIFO order, most recent first. A name stored here only means
    // it was negative when it was pushed.
    private readonly LinkedList<ByteString> _namesList = new();
    private ulong _size;

    public bool IsInited() => _size != 0;

    public void Init(ulong size)
    {
        for (ulong i = 0; i < size; i++)
        {
            _namesList.AddFirst(ByteString.Empty);
        }
        _size = size;
    }

    /// <summary>Pushes name to the front and returns the evicted tail name.</summary>
    public ByteString Add(ByteString name)
    {
        LinkedListNode<ByteString> tail = _namesList.Last!;
        ByteString victim = tail.Value;
        tail.Value = name;
        _namesList.Remove(tail);
        _namesList.AddFirst(tail);
        return victim;
    }
}

/// <summary>An LRU cache of unreferenced dentries (Go dentryCache).</summary>
internal sealed partial class DentryCache
{
    // IsGlobal indicates that the cache is shared across filesystems.
    public bool IsGlobal;

    // MaxCachedDentries is the maximum number of cached dentries.
    public ulong MaxCachedDentries;

    public readonly SyncLock Mu = new();

    // Dentries holds dentries with zero references, most recent first. It
    // may also hold dentries with references.
    public readonly LinkedList<Dentry> Dentries = new();

    public ulong DentriesLen;
}

/// <summary>The gofer filesystem type (Go gofer.FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Gofer.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        MemoryFile? mf = MemoryFile.MemoryFileFromContext(ctx);
        if (mf is null)
        {
            Log.Warningf($"gofer.FilesystemType.GetFilesystem: CtxMemoryFile is nil");
            return Errno.EINVAL;
        }

        Dictionary<string, string> mopts = VfsFns.GenericParseMountOptions(opts.Data ?? "");
        var fsopts = new FilesystemOptions();

        Errno err = GetFDFromMountOptionsMap(mopts, out int fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fsopts.Fd = fd;

        // Get the attach name.
        fsopts.Aname = "/";
        if (mopts.Remove(Gofer.MoptAname, out string? aname))
        {
            if (!aname.StartsWith('/'))
            {
                Log.Warningf($"gofer.FilesystemType.GetFilesystem: aname is not absolute: {Gofer.MoptAname}={aname}");
                return Errno.EINVAL;
            }
            fsopts.Aname = GoPath.Clean(aname);
        }

        // Parse the cache policy. For historical reasons, this defaults to the
        // least generally-applicable option, InteropModeExclusive.
        fsopts.Interop = InteropMode.InteropModeExclusive;
        if (mopts.Remove(Gofer.MoptCache, out string? cache))
        {
            switch (cache)
            {
                case Gofer.CacheFSCache:
                    fsopts.Interop = InteropMode.InteropModeExclusive;
                    break;
                case Gofer.CacheFSCacheWritethrough:
                    fsopts.Interop = InteropMode.InteropModeWritethrough;
                    break;
                case Gofer.CacheRemoteRevalidating:
                    fsopts.Interop = InteropMode.InteropModeShared;
                    break;
                default:
                    Log.Warningf($"gofer.FilesystemType.GetFilesystem: invalid cache policy: {Gofer.MoptCache}={cache}");
                    return Errno.EINVAL;
            }
        }

        // Parse the dentry cache size.
        fsopts.Dcache = Gofer.DefaultMaxCachedDentries;
        if (mopts.Remove(Gofer.MoptDcache, out string? dcacheStr))
        {
            if (!TryParseInt64(dcacheStr, out long dcache))
            {
                Log.Warningf($"gofer.FilesystemType.GetFilesystem: invalid dcache: {Gofer.MoptDcache}={dcacheStr}");
                return Errno.EINVAL;
            }
            if (dcache >= 0)
            {
                fsopts.Dcache = (ulong)dcache;
            }
        }

        // Parse the default UID and GID.
        fsopts.Dfltuid = Gofer.V9fsDefUID;
        if (mopts.Remove(Gofer.MoptDfltUID, out string? dfltuidstr))
        {
            if (!TryParseUint32(dfltuidstr, out uint dfltuid))
            {
                Log.Warningf($"gofer.FilesystemType.GetFilesystem: invalid default UID: {Gofer.MoptDfltUID}={dfltuidstr}");
                return Errno.EINVAL;
            }
            // In Linux, dfltuid is interpreted as a UID and is converted to a
            // KUID in the caller's user namespace, but goferfs isn't
            // application-mountable.
            fsopts.Dfltuid = new KUID(dfltuid);
        }
        fsopts.Dfltgid = Gofer.V9fsDefGID;
        if (mopts.Remove(Gofer.MoptDfltGID, out string? dfltgidstr))
        {
            if (!TryParseUint32(dfltgidstr, out uint dfltgid))
            {
                Log.Warningf($"gofer.FilesystemType.GetFilesystem: invalid default UID: {Gofer.MoptDfltGID}={dfltgidstr}");
                return Errno.EINVAL;
            }
            fsopts.Dfltgid = new KGID(dfltgid);
        }

        // Handle simple flags.
        if (mopts.Remove(Gofer.MoptDisableFileHandleSharing))
        {
            fsopts.RegularFilesUseSpecialFileFD = true;
        }
        if (mopts.Remove(Gofer.MoptDisableFifoOpen))
        {
            fsopts.DisableFifoOpen = true;
        }
        if (mopts.Remove(Gofer.MoptCharDevicePolicy, out string? policy))
        {
            switch (policy)
            {
                case Gofer.CharDevPolicyEmulatedOnly:
                    fsopts.CharDevicePolicy = CharDevicePolicy.EmulatedOnly;
                    break;
                case Gofer.CharDevPolicyPreferEmulated:
                    fsopts.CharDevicePolicy = CharDevicePolicy.PreferEmulated;
                    break;
                case Gofer.CharDevPolicyPassthrough:
                    fsopts.CharDevicePolicy = CharDevicePolicy.Passthrough;
                    break;
                default:
                    Log.Warningf($"gofer.FilesystemType.GetFilesystem: invalid character device policy: {Gofer.MoptCharDevicePolicy}={policy}");
                    return Errno.EINVAL;
            }
        }
        if (mopts.Remove(Gofer.MoptForcePageCache))
        {
            fsopts.ForcePageCache = true;
        }
        if (mopts.Remove(Gofer.MoptLimitHostFDTranslation))
        {
            fsopts.LimitHostFDTranslation = true;
        }
        if (mopts.Remove(Gofer.MoptOverlayfsStaleRead))
        {
            fsopts.OverlayfsStaleRead = true;
        }
        if (mopts.Remove(Gofer.MoptDirectfs))
        {
            if (Gofer.ProcSelfFD < 0)
            {
                Log.Warningf($"gofer.FilesystemType.GetFilesystem: directfs requires SetProcSelfFD()");
                return Errno.EINVAL;
            }
            fsopts.DirectfsEnabled = true;
        }
        if (mopts.Remove(Gofer.MoptVirtualInodeNumbers))
        {
            fsopts.VirtualInodeNumbers = true;
        }

        // Check for unparsed options.
        if (mopts.Count != 0)
        {
            Log.Warningf($"gofer.FilesystemType.GetFilesystem: unknown options: {string.Join(" ", mopts.Keys)}");
            return Errno.EINVAL;
        }

        // Validation.
        if (fsopts.RegularFilesUseSpecialFileFD && fsopts.OverlayfsStaleRead)
        {
            Log.Warningf($"gofer.FilesystemType.GetFilesystem: regularFilesUseSpecialFileFD and overlayfsStaleRead options are not supported together.");
            return Errno.EINVAL;
        }

        // Handle internal options.
        InternalFilesystemOptions iopts = default;
        if (opts.InternalData is not null)
        {
            if (opts.InternalData is not InternalFilesystemOptions io)
            {
                Log.Warningf($"gofer.FilesystemType.GetFilesystem: GetFilesystemOptions.InternalData has type {opts.InternalData.GetType()}, wanted gofer.InternalFilesystemOptions");
                return Errno.EINVAL;
            }
            iopts = io;
        }

        // Construct the filesystem object.
        err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var gfs = new Filesystem(mf, fsopts, iopts, KtimeFns.RealtimeClockFromContext(ctx)!, devMinor);

        // Did the user configure a global dentry cache?
        gfs.DentryCache = Gofer.GlobalDentryCache ?? new DentryCache { MaxCachedDentries = fsopts.Dcache };

        gfs.Vfsfs.Init(vfsObj, this, gfs);

        err = gfs.InitClientAndGetRoot(ctx, out LInode rootInode, out int rootHostFD);
        if (err != Errno.NOERRNO)
        {
            gfs.Vfsfs.DecRef(ctx);
            return err;
        }
        // Create the root dentry.
        Dentry? rootD;
        if (gfs.Opts.DirectfsEnabled)
        {
            err = gfs.GetDirectfsRootDentry(ctx, rootHostFD, gfs.Client!.NewFD(rootInode.ControlFD), out rootD);
        }
        else
        {
            err = gfs.NewLisafsDentry(ctx, ref rootInode, out rootD);
        }
        if (err != Errno.NOERRNO)
        {
            gfs.Vfsfs.DecRef(ctx);
            return err;
        }
        gfs.Root = rootD!;
        // Set the root's reference count to 2. One reference is returned to
        // the caller, and the other is held by fs to prevent the root from
        // being "cached" and subsequently evicted.
        Volatile.Write(ref gfs.Root.Refs, 2);
        fs = gfs.Vfsfs;
        root = gfs.Root.Vfsd;
        return Errno.NOERRNO;
    }

    // Go strconv.ParseInt(s, 10, 64).
    private static bool TryParseInt64(string s, out long v) =>
        long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out v) && s.Length > 0 && !char.IsWhiteSpace(s[0]);

    // Go strconv.ParseUint(s, 10, 32).
    private static bool TryParseUint32(string s, out uint v) => uint.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out v);

    // Go strconv.Atoi.
    private static bool TryParseInt(string s, out int v) =>
        int.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out v) && s.Length > 0 && !char.IsWhiteSpace(s[0]);

    private static Errno GetFDFromMountOptionsMap(Dictionary<string, string> mopts, out int fd)
    {
        fd = -1;
        // Check that the transport is "fd".
        if (!mopts.TryGetValue(Gofer.MoptTransport, out string? trans) || trans != Gofer.TransportModeFD)
        {
            Log.Warningf($"gofer.getFDFromMountOptionsMap: transport must be specified as '{Gofer.MoptTransport}={Gofer.TransportModeFD}'");
            return Errno.EINVAL;
        }
        mopts.Remove(Gofer.MoptTransport);

        // Check that read and write FDs are provided and identical.
        if (!mopts.Remove(Gofer.MoptReadFD, out string? rfdstr))
        {
            Log.Warningf($"gofer.getFDFromMountOptionsMap: read FD must be specified as '{Gofer.MoptReadFD}=<file descriptor>'");
            return Errno.EINVAL;
        }
        if (!TryParseInt(rfdstr, out int rfd))
        {
            Log.Warningf($"gofer.getFDFromMountOptionsMap: invalid read FD: {Gofer.MoptReadFD}={rfdstr}");
            return Errno.EINVAL;
        }
        if (!mopts.Remove(Gofer.MoptWriteFD, out string? wfdstr))
        {
            Log.Warningf($"gofer.getFDFromMountOptionsMap: write FD must be specified as '{Gofer.MoptWriteFD}=<file descriptor>'");
            return Errno.EINVAL;
        }
        if (!TryParseInt(wfdstr, out int wfd))
        {
            Log.Warningf($"gofer.getFDFromMountOptionsMap: invalid write FD: {Gofer.MoptWriteFD}={wfdstr}");
            return Errno.EINVAL;
        }
        if (rfd != wfd)
        {
            Log.Warningf($"gofer.getFDFromMountOptionsMap: read FD ({rfd}) and write FD ({wfd}) must be equal");
            return Errno.EINVAL;
        }
        fd = rfd;
        return Errno.NOERRNO;
    }
}

/// <summary>The gofer filesystem (Go gofer.filesystem).</summary>
internal sealed partial class Filesystem : IFilesystemImpl
{
    public readonly VfsFilesystem Vfsfs = new();

    // Mf caches regular file contents. Immutable.
    public MemoryFile Mf;

    // Immutable options.
    public FilesystemOptions Opts;
    public readonly InternalFilesystemOptions Iopts;

    // Client is the lisafs client. Immutable once set.
    public Client? Client;

    // Clock sets timestamps in file operations.
    public readonly IClock Clock;

    // DevMinor is the minor device number of synthetic files, and of all
    // files with virtual inode numbers. Immutable.
    public readonly uint DevMinor;

    // Root is the root dentry. Immutable once set.
    public Dentry Root = null!;

    // RenameMu synchronizes path resolution with renames by this client and
    // keeps dentries reachable by path resolution valid.
    public RWMutex RenameMu;

    // AncestryMu additionally protects Dentry.Parent and Dentry.Name.
    public RWMutex AncestryMu;

    public DentryCache DentryCache = null!;

    // SyncableDentries holds all non-synthetic dentries; SpecialFileFDs all
    // open specialFileFDs. Both are protected by SyncMu.
    public readonly SyncLock SyncMu = new();
    public readonly LinkedList<Dentry> SyncableDentries = new();
    public readonly LinkedList<SpecialFileFD> SpecialFileFDs = new();

    // DevMinorByHostDev maps host device numbers to minor device numbers. It
    // is only used without virtual inode numbers. Protected by DevMu.
    public RWMutex DevMu;
    public readonly Dictionary<ulong, uint> DevMinorByHostDev = [];

    // InoByKey maps host identities to virtual inode numbers. Protected by InoMu.
    public readonly SyncLock InoMu = new();
    public readonly Dictionary<InoKey, ulong> InoByKey = [];

    // InodeByKey maps host identities to non-directory inodes. Protected by InodeMu.
    public readonly SyncLock InodeMu = new();
    public readonly Dictionary<InoKey, Inode> InodeByKey = [];

    // LastIno is the last inode number assigned to a file.
    private ulong _lastIno;

    // Released is nonzero once Release has been called.
    public int Released;

    public Filesystem(MemoryFile mf, FilesystemOptions opts, InternalFilesystemOptions iopts, IClock clock, uint devMinor)
    {
        Mf = mf;
        Opts = opts;
        Iopts = iopts;
        Clock = clock;
        DevMinor = devMinor;
    }

    public long NowNanos() => Clock.Now().Nanoseconds();

    public ulong NextIno() => Interlocked.Increment(ref _lastIno);

    /// <summary>
    /// Returns the cached inode for key and fileType, or one from
    /// createInode (Go getOrCreateInode). The caller owns a reference.
    /// </summary>
    public Inode GetOrCreateInode(InoKey key, uint fileType, bool dontCache, Action onCacheHit, Func<Inode> createInode)
    {
        if (dontCache)
        {
            // Bypass the cache for inodes that are not shared across dentries.
            return createInode();
        }
        lock (InodeMu)
        {
            if (InodeByKey.TryGetValue(key, out Inode? cached) && cached.FileType() == fileType)
            {
                onCacheHit();
                cached.IncRef();
                return cached;
            }
            Inode inode = createInode();
            InodeByKey[key] = inode;
            return inode;
        }
    }

    // Initializes Client and returns the root inode of the mount point,
    // after resolving the attach point (Go initClientAndGetRoot).
    internal Errno InitClientAndGetRoot(IContext ctx, out LInode rootInode, out int rootHostFD)
    {
        rootInode = default;
        rootHostFD = -1;
        Errno err = Gvx.Unet.Socket.NewSocket(Opts.Fd, out Gvx.Unet.Socket? sock);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        ctx.UninterruptibleSleepStart();
        try
        {
            err = Client.NewClient(sock!, out Client? client, out rootInode, out rootHostFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Client = client;

            bool ok = false;
            try
            {
                if (Opts.DirectfsEnabled)
                {
                    if (Opts.Aname != "/")
                    {
                        Log.Warningf($"directfs does not support aname filesystem option: aname={GoText.Quote(Opts.Aname)}");
                        return Errno.EINVAL;
                    }
                    if (rootHostFD < 0)
                    {
                        Log.Warningf($"Mount RPC did not return host FD to mount point with directfs enabled");
                        return Errno.EINVAL;
                    }
                }
                else
                {
                    if (rootHostFD >= 0)
                    {
                        Log.Warningf($"Mount RPC returned a host FD to mount point without directfs, we didn't ask for it");
                        Gvx.Interop.Posix.Close(rootHostFD);
                        rootHostFD = -1;
                    }
                    // Use flipcall channels with lisafs because it makes a lot of RPCs.
                    err = Client!.StartChannels();
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = HandleAnameLisafs(rootInode, out rootInode);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                ok = true;
                return Errno.NOERRNO;
            }
            finally
            {
                if (!ok)
                {
                    if (rootHostFD >= 0)
                    {
                        Gvx.Interop.Posix.Close(rootHostFD);
                    }
                    ClientFD rootControlFD = Client!.NewFD(rootInode.ControlFD);
                    rootControlFD.Close(false);
                }
            }
        }
        finally
        {
            ctx.UninterruptibleSleepFinish();
        }
    }

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
        Volatile.Write(ref Released, 1);

        MemoryFile mf = Mf;
        lock (SyncMu)
        {
            for (LinkedListNode<Dentry>? elem = SyncableDentries.First; elem is not null; elem = elem.Next)
            {
                Dentry d = elem.Value;
                Inode i = d.Inode;
                i.HandleMu.Lock();
                i.DataMu.Lock();
                if (i.IsWriteHandleOk())
                {
                    // Write dirty cached data to the remote file.
                    Handle h = i.WriteHandle();
                    Errno err = FsutilPkg.SyncDirtyAll(ctx, i.Cache, i.Dirty, i.Size, mf, h.WriteFromBlocksAt);
                    if (err != Errno.NOERRNO)
                    {
                        Log.Warningf($"gofer.filesystem.Release: failed to flush dentry: {err.Message()}");
                    }
                }
                // Discard cached pages.
                i.Cache.DropAll(mf);
                i.Dirty.RemoveAllAndAccount();
                i.DataMu.Unlock();
                // Close host FDs if they exist.
                i.CloseHostFDs();
                i.HandleMu.Unlock();
            }
        }

        // Go releases all outstanding references here only when leak
        // checking is enabled; the port has no leak checker.

        if (!Iopts.LeakConnection)
        {
            // Close the connection to the server. This implicitly closes all FDs.
            Client?.Close();
        }

        VirtualFilesystem vfsObj = Vfsfs.VirtualFilesystem();
        vfsObj.PutAnonBlockDevMinor(DevMinor);
        foreach (uint devMinor in DevMinorByHostDev.Values)
        {
            vfsObj.PutAnonBlockDevMinor(devMinor);
        }
    }

    /// <summary>The inode number of the file identified by key (Go inoFromKey).</summary>
    public ulong InoFromKey(InoKey key)
    {
        if (!Opts.VirtualInodeNumbers)
        {
            return key.Ino;
        }
        lock (InoMu)
        {
            if (InoByKey.TryGetValue(key, out ulong ino))
            {
                return ino;
            }
            ino = NextIno();
            InoByKey[key] = ino;
            return ino;
        }
    }

    /// <summary>The minor device number of the file identified by key (Go devMinorFromKey).</summary>
    public Errno DevMinorFromKey(InoKey key, out uint devMinor)
    {
        if (Opts.VirtualInodeNumbers)
        {
            devMinor = DevMinor;
            return Errno.NOERRNO;
        }
        ulong dev = Mkdev(key.DevMajor, key.DevMinor);
        DevMu.RLock();
        bool ok = DevMinorByHostDev.TryGetValue(dev, out devMinor);
        DevMu.RUnlock();
        if (ok)
        {
            return Errno.NOERRNO;
        }
        DevMu.Lock();
        try
        {
            if (DevMinorByHostDev.TryGetValue(dev, out devMinor))
            {
                return Errno.NOERRNO;
            }
            return NewDevMinorLocked(dev, out devMinor);
        }
        finally
        {
            DevMu.Unlock();
        }
    }

    // Preconditions: DevMu is locked.
    private Errno NewDevMinorLocked(ulong dev, out uint devMinor)
    {
        Errno err = Vfsfs.VirtualFilesystem().GetAnonBlockDevMinor(out devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        DevMinorByHostDev[dev] = devMinor;
        return Errno.NOERRNO;
    }

    /// <summary>Go unix.Mkdev.</summary>
    public static ulong Mkdev(uint major, uint minor)
    {
        ulong dev = ((ulong)major & 0x00000fff) << 8;
        dev |= ((ulong)major & 0xfffff000) << 32;
        dev |= ((ulong)minor & 0x000000ff) << 0;
        dev |= ((ulong)minor & 0xffffff00) << 12;
        return dev;
    }

    /// <inheritdoc/>
    public string MountOptions()
    {
        var opts = new List<string>
        {
            $"{Gofer.MoptTransport}={Gofer.TransportModeFD}",
            $"{Gofer.MoptReadFD}={Opts.Fd.ToString(CultureInfo.InvariantCulture)}",
            $"{Gofer.MoptWriteFD}={Opts.Fd.ToString(CultureInfo.InvariantCulture)}",
            $"{Gofer.MoptAname}={Opts.Aname}",
            $"{Gofer.MoptDfltUID}={Opts.Dfltuid.Value.ToString(CultureInfo.InvariantCulture)}",
            $"{Gofer.MoptDfltGID}={Opts.Dfltgid.Value.ToString(CultureInfo.InvariantCulture)}",
        };
        if (Gofer.GlobalDentryCache is { } g)
        {
            opts.Add($"{Gofer.MoptDcache}={g.MaxCachedDentries.ToString(CultureInfo.InvariantCulture)}-global");
        }
        else
        {
            opts.Add($"{Gofer.MoptDcache}={Opts.Dcache.ToString(CultureInfo.InvariantCulture)}");
        }
        switch (Opts.Interop)
        {
            case InteropMode.InteropModeExclusive:
                opts.Add($"{Gofer.MoptCache}={Gofer.CacheFSCache}");
                break;
            case InteropMode.InteropModeWritethrough:
                opts.Add($"{Gofer.MoptCache}={Gofer.CacheFSCacheWritethrough}");
                break;
            case InteropMode.InteropModeShared:
                opts.Add($"{Gofer.MoptCache}={Gofer.CacheRemoteRevalidating}");
                break;
        }
        if (Opts.RegularFilesUseSpecialFileFD)
        {
            opts.Add(Gofer.MoptDisableFileHandleSharing);
        }
        if (Opts.DisableFifoOpen)
        {
            opts.Add(Gofer.MoptDisableFifoOpen);
        }
        if (Opts.ForcePageCache)
        {
            opts.Add(Gofer.MoptForcePageCache);
        }
        if (Opts.LimitHostFDTranslation)
        {
            opts.Add(Gofer.MoptLimitHostFDTranslation);
        }
        if (Opts.OverlayfsStaleRead)
        {
            opts.Add(Gofer.MoptOverlayfsStaleRead);
        }
        if (Opts.DirectfsEnabled)
        {
            opts.Add(Gofer.MoptDirectfs);
        }
        return string.Join(",", opts);
    }
}
