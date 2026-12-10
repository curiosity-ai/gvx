// Port of pkg/sentry/fsimpl/tmpfs/tmpfs.go: the filesystem type, mount
// options, size and inode accounting, and the dentry and inode types.
//
// Lock order (as in Go):
//
//	Filesystem.Mu
//		Inode.Mu
//		  RegularFileFD.OffMu
//		    RegularFile.MapsMu
//		      RegularFile.DataMu
//		    Filesystem.AncestryMu
//		  Directory.IterMu
//
// Go embeds the inode in each file type and switches on inode.impl; the
// port makes the file types subclasses of Inode. Watches are created on
// first use. tar.go, fscheckpoint.go, and save_restore.go are not ported.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Sentry.Vfs.Memxattr;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

/// <summary>Package-level functions and constants of tmpfs.</summary>
public static partial class Tmpfs
{
    /// <summary>The default filesystem name (Go tmpfs.Name).</summary>
    public const string Name = "tmpfs";

    internal const string OptSize = "size";
    internal const string OptNrBlocks = "nr_blocks";
    internal const string OptNrInodes = "nr_inodes";
    internal const string OptMode = "mode";
    internal const string OptUID = "uid";
    internal const string OptGID = "gid";
    internal const string OptNoSwap = "noswap";
    internal const string OptHuge = "huge";

    // The size of each directory entry that Linux uses for computing
    // directory size (mm/shmem.c:BOGO_DIRENT_SIZE).
    internal const ulong DirentSize = 20;

    // Linux accounts a page only for symlinks of at least SHORT_SYMLINK_LEN.
    internal const int ShortSymlinkLen = 128;

    internal const uint MaxLinks = uint.MaxValue;

    private static ulong s_totalHostMem;

    /// <summary>Total physical RAM in bytes, which sets default and percentage size limits (Go SetTotalHostMem).</summary>
    public static void SetTotalHostMem(ulong hostMem) => Volatile.Write(ref s_totalHostMem, hostMem);

    internal static ulong TotalHostMem => Volatile.Read(ref s_totalHostMem);

    internal static ulong GetDefaultSizeLimit(bool disable)
    {
        // As per tmpfs(5), the default size limit is 50% of total physical
        // RAM. See mm/shmem.c:shmem_default_max_blocks().
        ulong defaultSizeLimit = TotalHostMem / 2;
        if (disable || defaultSizeLimit == 0)
        {
            // statfs(2) on Linux tmpfs without a size reports zero blocks,
            // which applications read as a zero limit. Report a very large
            // limit that does not overflow int64 instead.
            return long.MaxValue;
        }
        return defaultSizeLimit;
    }

    internal static ulong GetDefaultInodeLimit(bool disable) => disable ? 0 : (TotalHostMem >> HostArch.PageShift) / 2;

    /// <summary>
    /// Parses a size with an optional K, M, G, T, P, E, or % suffix (Go
    /// parseSize). Returns null on success, or the text of Go's error.
    /// </summary>
    internal static string? ParseSize(string s, out ulong bytes, out bool percentageUsed)
    {
        bytes = 0;
        percentageUsed = false;
        if (s.Length == 0)
        {
            return "size parameter empty";
        }
        char suffix = s[^1];
        ulong count = 1;
        int shifts = suffix switch
        {
            'e' or 'E' => 6,
            'p' or 'P' => 5,
            't' or 'T' => 4,
            'g' or 'G' => 3,
            'm' or 'M' => 2,
            'k' or 'K' => 1,
            _ => 0,
        };
        if (shifts != 0)
        {
            count <<= 10 * shifts;
            s = s[..^1];
        }
        else if (suffix == '%')
        {
            ulong total = TotalHostMem;
            if (total == 0)
            {
                return "could not determine size limit as total system memory is unknown";
            }
            count *= total / 100;
            s = s[..^1];
            percentageUsed = true;
        }
        if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(s), 10, out ulong byteTmp))
        {
            return Errno.EINVAL.Message();
        }
        // Check for overflow.
        ulong b = byteTmp * count;
        if (byteTmp != 0 && b / byteTmp != count)
        {
            return "size overflow";
        }
        bytes = b;
        return null;
    }

    /// <summary>The number of 512-byte blocks for size bytes (Go allocatedBlocksForSize).</summary>
    internal static ulong AllocatedBlocksForSize(ulong size) => (size + 511) / 512;

    /// <summary>The file offset rounded up to a page boundary (Go offsetPageEnd).</summary>
    internal static ulong OffsetPageEnd(long offset)
    {
        ulong end = HostArch.PageRoundUp((ulong)offset, out bool ok);
        if (!ok)
        {
            ThrowImpossibleOverflow();
        }
        return end;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowImpossibleOverflow() => throw new InvalidOperationException("impossible overflow");

    /// <summary>The MemoryFile of a tmpfs filesystem, or null (Go MemoryFileOf).</summary>
    public static MemoryFile? MemoryFileOf(VfsFilesystem vfsfs) => vfsfs.Impl() is Filesystem fs ? fs.Mf : null;
}

/// <summary>The tmpfs filesystem type (Go tmpfs.FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Tmpfs.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? vfsfs, out VfsDentry? root)
    {
        vfsfs = null;
        root = null;
        MemoryFile mf = MemoryFile.MemoryFileFromContext(ctx) ?? throw new InvalidOperationException("CtxMemoryFile returned nil");
        ushort rootFileType = (ushort)Linux.S_IFDIR;
        bool disableDefaultSizeLimit = false;
        IFilesystemType newFSType = this;

        // By default only the "trusted", "user", "security" (only
        // security.capability), and "system" (only the POSIX ACL xattrs)
        // namespaces are supported.
        var allowXattrPrefix = new List<string>
        {
            Linux.XATTR_TRUSTED_PREFIX,
            Linux.XATTR_USER_PREFIX,
            Linux.XATTR_SECURITY_PREFIX,
            Linux.XATTR_SYSTEM_PREFIX,
        };

        FilesystemOpts? tmpfsOpts = opts.InternalData as FilesystemOpts;
        if (tmpfsOpts is not null)
        {
            if (tmpfsOpts.RootFileType != 0)
            {
                rootFileType = tmpfsOpts.RootFileType;
            }
            if (tmpfsOpts.FilesystemType is not null)
            {
                newFSType = tmpfsOpts.FilesystemType;
            }
            disableDefaultSizeLimit = tmpfsOpts.DisableDefaultSizeLimit;
            if (tmpfsOpts.MemoryFile is not null)
            {
                mf = tmpfsOpts.MemoryFile;
            }
            foreach (string x in tmpfsOpts.AllowXattrPrefix)
            {
                if (!allowXattrPrefix.Contains(x))
                {
                    allowXattrPrefix.Add(x);
                }
            }
        }

        FileMode rootMode = new(0x1FF);
        if (rootFileType == Linux.S_IFDIR)
        {
            rootMode = new FileMode(0x3FF);
        }

        ulong maxSizeInPages = Tmpfs.GetDefaultSizeLimit(disableDefaultSizeLimit) >> HostArch.PageShift;
        ulong maxInodes = Tmpfs.GetDefaultInodeLimit(disableDefaultSizeLimit);
        KUID rootKUID = creds.FilesystemKUID;
        KGID rootKGID = creds.FilesystemKGID;
        bool huge = false;

        var printedOptsMap = new Dictionary<string, string>();
        foreach (Vfs.KeyValuePair opt in VfsFns.GenericParseMountOptionsOrdered(opts.Data ?? ""))
        {
            string key = opt.Key;
            string value = opt.Value;
            switch (key)
            {
                case Tmpfs.OptSize:
                    {
                        string? perr = Tmpfs.ParseSize(value, out ulong maxSizeInBytes, out _);
                        if (perr is not null)
                        {
                            Log.Debugf($"tmpfs.FilesystemType.GetFilesystem: parseSize() failed for size: {perr}");
                            return Errno.EINVAL;
                        }
                        ulong printedSize;
                        if (maxSizeInBytes > 0)
                        {
                            maxSizeInPages = HostArch.ToPagesRoundUp(maxSizeInBytes, out bool ok);
                            if (!ok)
                            {
                                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: Pages RoundUp Overflow error");
                                return Errno.EINVAL;
                            }
                            printedSize = (maxSizeInPages * HostArch.PageSize + 1023) / 1024;
                        }
                        else
                        {
                            maxSizeInPages = long.MaxValue;
                            printedSize = 0;
                        }
                        printedOptsMap[Tmpfs.OptSize] = $"size={printedSize}k";
                        break;
                    }
                case Tmpfs.OptNrBlocks:
                    {
                        string? perr = Tmpfs.ParseSize(value, out ulong maxBlocks, out bool pct);
                        if (pct)
                        {
                            Log.Debugf($"tmpfs.FilesystemType.GetFilesystem: percentage not allowed for nr_blocks");
                            return Errno.EINVAL;
                        }
                        if (perr is not null)
                        {
                            Log.Debugf($"tmpfs.FilesystemType.GetFilesystem: parseSize() failed for nr_blocks: {perr}");
                            return Errno.EINVAL;
                        }
                        maxSizeInPages = maxBlocks;
                        ulong printedSize = (maxSizeInPages * HostArch.PageSize + 1023) / 1024;
                        printedOptsMap[Tmpfs.OptSize] = $"size={printedSize}k";
                        break;
                    }
                case Tmpfs.OptNrInodes:
                    {
                        string? perr = Tmpfs.ParseSize(value, out maxInodes, out bool pct);
                        if (pct)
                        {
                            Log.Debugf($"tmpfs.FilesystemType.GetFilesystem: percentage not allowed for nr_inodes");
                            return Errno.EINVAL;
                        }
                        if (perr is not null)
                        {
                            Log.Debugf($"tmpfs.FilesystemType.GetFilesystem: parseSize() failed for nr_inodes: {perr}");
                            return Errno.EINVAL;
                        }
                        printedOptsMap[Tmpfs.OptNrInodes] = $"nr_inodes={maxInodes}";
                        break;
                    }
                case Tmpfs.OptMode:
                    {
                        if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(value), 8, out ulong mode, 32))
                        {
                            Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid mode: {GoText.Quote(value)}");
                            return Errno.EINVAL;
                        }
                        rootMode = new FileMode((ushort)(mode & 0xFFF));
                        printedOptsMap[Tmpfs.OptMode] = "mode=" + value;
                        break;
                    }
                case Tmpfs.OptUID:
                    {
                        if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(value), 10, out ulong uid, 32))
                        {
                            Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid uid: {GoText.Quote(value)}");
                            return Errno.EINVAL;
                        }
                        KUID kuid = creds.UserNamespace.MapToKUID(new UID((uint)uid));
                        if (!kuid.Ok())
                        {
                            Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: unmapped uid: {uid}");
                            return Errno.EINVAL;
                        }
                        rootKUID = kuid;
                        printedOptsMap[Tmpfs.OptUID] = "uid=" + value;
                        break;
                    }
                case Tmpfs.OptGID:
                    {
                        if (!GoText.TryParseUint(System.Text.Encoding.UTF8.GetBytes(value), 10, out ulong gid, 32))
                        {
                            Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid gid: {GoText.Quote(value)}");
                            return Errno.EINVAL;
                        }
                        KGID kgid = creds.UserNamespace.MapToKGID(new GID((uint)gid));
                        if (!kgid.Ok())
                        {
                            Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: unmapped gid: {gid}");
                            return Errno.EINVAL;
                        }
                        rootKGID = kgid;
                        printedOptsMap[Tmpfs.OptGID] = "gid=" + value;
                        break;
                    }
                case Tmpfs.OptNoSwap:
                    // Accept, but ignore, noswap.
                    break;
                case Tmpfs.OptHuge:
                    switch (value)
                    {
                        case "always":
                        case "within_size":
                            // Fills allocate huge pages only for hugepage-aligned
                            // ranges within a file's size, so these behave the same.
                            huge = true;
                            break;
                        case "never":
                        case "advise":
                            // Hugepage advice on mappings isn't tracked.
                            huge = false;
                            break;
                        default:
                            Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid huge: {GoText.Quote(value)}");
                            return Errno.EINVAL;
                    }
                    if (value != "never")
                    {
                        printedOptsMap[Tmpfs.OptHuge] = "huge=" + value;
                    }
                    break;
                default:
                    Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: unknown option: {key}");
                    return Errno.EINVAL;
            }
        }

        var printedOpts = new List<string>();
        foreach (string key in (ReadOnlySpan<string>)[Tmpfs.OptSize, Tmpfs.OptNrInodes, Tmpfs.OptMode, Tmpfs.OptUID, Tmpfs.OptGID, Tmpfs.OptHuge])
        {
            if (printedOptsMap.TryGetValue(key, out string? val))
            {
                printedOpts.Add(val);
            }
        }

        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        IClock clock = KtimeFns.RealtimeClockFromContext(ctx)!;
        MemoryKind memUsage = MemoryKind.Tmpfs;
        if (tmpfsOpts?.Usage is { } u)
        {
            memUsage = u;
        }
        var fs = new Filesystem(mf, clock, devMinor, string.Join(',', printedOpts), memUsage, huge, maxSizeInPages, maxInodes, [.. allowXattrPrefix])
        {
            TarNanosecondTimestamps = tmpfsOpts?.TarNanosecondTimestamps ?? false,
        };
        fs.Vfsfs.Init(vfsObj, newFSType, fs);
        if (tmpfsOpts is not null && tmpfsOpts.MaxFilenameLen > 0)
        {
            fs.MaxFilenameLen = tmpfsOpts.MaxFilenameLen;
        }

        Dentry rootD;
        switch (rootFileType)
        {
            case Linux.S_IFREG:
                {
                    err = fs.NewRegularFile(rootKUID, rootKGID, rootMode, null, out Inode? inode);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rootD = fs.NewDentry(inode!);
                    break;
                }
            case Linux.S_IFLNK:
                {
                    err = fs.NewSymlink(rootKUID, rootKGID, rootMode, ByteString.FromString(tmpfsOpts!.RootSymlinkTarget ?? ""), null, out Inode? inode);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rootD = fs.NewDentry(inode!);
                    break;
                }
            case Linux.S_IFDIR:
                {
                    err = fs.NewDirectory(rootKUID, rootKGID, rootMode, null, out Directory? dirInode);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rootD = dirInode!.Dentry;
                    break;
                }
            default:
                fs.Vfsfs.DecRef(ctx);
                throw new VfsException($"invalid tmpfs root file type: 0{Convert.ToString(rootFileType, 8)}", Errno.EINVAL);
        }
        fs.Root = rootD;
        if (tmpfsOpts?.SourceTar is { } sourceTar)
        {
            ITarReaderCallbacks cb = tmpfsOpts.SourceTarFSCheckpoint ? new FsckptTarReaderCallbacks(fs) : TarDefaultReaderCallbacks.Instance;
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            try
            {
                fs.TarRead(ctx, sourceTar, cb);
            }
            catch (IOException e)
            {
                fs.Vfsfs.DecRef(ctx);
                throw new VfsException(e.Message, Errno.EIO);
            }
            finally
            {
                sourceTar.Dispose();
            }
            Log.Infof($"tmpfs.filesystem: loaded SourceTar in {System.Diagnostics.Stopwatch.GetElapsedTime(start)}");
        }
        vfsfs = fs.Vfsfs;
        root = rootD.Vfsd;
        return Errno.NOERRNO;
    }
}

/// <summary>
/// Configuration passed to tmpfs through GetFilesystemOptions.InternalData
/// (Go tmpfs.FilesystemOpts).
/// </summary>
public sealed class FilesystemOpts
{
    /// <summary>The file type of the root: S_IFDIR (default), S_IFREG, or S_IFLNK.</summary>
    public ushort RootFileType;

    /// <summary>The target of the root symlink when RootFileType is S_IFLNK.</summary>
    public string? RootSymlinkTarget;

    /// <summary>The filesystem type reported in place of tmpfs, if not null.</summary>
    public IFilesystemType? FilesystemType;

    /// <summary>The memory accounting category of file pages; null means Tmpfs.</summary>
    public MemoryKind? Usage;

    /// <summary>The maximum filename length; 0 means NAME_MAX.</summary>
    public int MaxFilenameLen;

    /// <summary>The memory file for file data; null means MemoryFileFromContext.</summary>
    public MemoryFile? MemoryFile;

    /// <summary>Disables the default size limit, as SB_KERNMOUNT does in Linux.</summary>
    public bool DisableDefaultSizeLimit;

    /// <summary>Extra xattr namespace prefixes to allow.</summary>
    public string[] AllowXattrPrefix = [];

    /// <summary>Keeps nanosecond modification times in tar archives.</summary>
    public bool TarNanosecondTimestamps;

    /// <summary>
    /// A tar archive to untar into the new filesystem, which closes it. A
    /// bad archive fails the mount.
    /// </summary>
    public Stream? SourceTar;

    /// <summary>
    /// Whether SourceTar comes from FSCheckpoint.Write rather than
    /// TarUpperLayer; then MemoryFile already holds the file contents.
    /// </summary>
    public bool SourceTarFSCheckpoint;
}

/// <summary>The tmpfs FilesystemImpl (Go tmpfs.filesystem).</summary>
internal sealed partial class Filesystem : IFilesystemImpl
{
    public readonly VfsFilesystem Vfsfs = new();

    // Mf allocates the memory that stores regular file contents.
    public readonly MemoryFile Mf;

    // Clock is the realtime clock for timestamps.
    public readonly IClock Clock;

    public readonly uint DevMinor;

    // Mopts holds the printed tmpfs-specific mount options. Immutable.
    private readonly string _mopts;

    public readonly MemoryKind Usage;

    // Huge is true if regular files may be hugepage-backed. Immutable.
    public readonly bool Huge;

    // Mu serializes changes to the dentry tree.
    public RWMutex Mu;

    // AncestryMu additionally protects Dentry.Parent and Dentry.Name.
    public RWMutex AncestryMu;

    private ulong _nextInoMinusOne;

    public Dentry Root = null!;

    public int MaxFilenameLen = Linux.NAME_MAX;

    // The maximum size in pages. Immutable.
    public readonly ulong MaxSizeInPages;

    // The maximum number of inodes; 0 means no limit. Immutable.
    public readonly ulong MaxInodes;

    private ulong _pagesUsed;
    private ulong _inodesUsed;

    // The allowed xattr namespace prefixes. Immutable.
    private readonly string[] _allowXattrPrefix;

    public bool TarNanosecondTimestamps;

    // The shared overlay whiteout device. Protected by Mu.
    public DeviceFile? OvlWhiteout;

    public Filesystem(MemoryFile mf, IClock clock, uint devMinor, string mopts, MemoryKind usage, bool huge, ulong maxSizeInPages, ulong maxInodes, string[] allowXattrPrefix)
    {
        Mf = mf;
        Clock = clock;
        DevMinor = devMinor;
        _mopts = mopts;
        Usage = usage;
        Huge = huge;
        MaxSizeInPages = maxSizeInPages;
        MaxInodes = maxInodes;
        _allowXattrPrefix = allowXattrPrefix;
    }

    public ulong NextIno() => Interlocked.Increment(ref _nextInoMinusOne);

    public ulong PagesUsed => Volatile.Read(ref _pagesUsed);

    public ulong InodesUsed => Volatile.Read(ref _inodesUsed);

    public long NowNanos() => Clock.Now().Nanoseconds();

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
        Vfsfs.VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        Mu.Lock();
        try
        {
            if (Root.Inode!.IsDir())
            {
                Root.ReleaseChildrenLocked(ctx);
            }
            OvlWhiteout?.DecLinksLocked(ctx);
        }
        finally
        {
            Mu.Unlock();
        }
        if (Mf.ResourceID().Ok())
        {
            // A private MemoryFile is destroyed with its only user.
            Mf.Destroy();
        }
    }

    public Statfs StatFS()
    {
        var st = new Statfs
        {
            Type = Linux.TMPFS_MAGIC,
            BlockSize = (long)HostArch.PageSize,
            FragmentSize = (long)HostArch.PageSize,
            NameLength = Linux.NAME_MAX,
        };
        st.Blocks = MaxSizeInPages;
        ulong pagesUsed = PagesUsed;
        st.BlocksFree = MaxSizeInPages - pagesUsed;
        st.BlocksAvailable = MaxSizeInPages - pagesUsed;
        st.Files = MaxInodes;
        ulong inodesUsed = InodesUsed;
        st.FilesFree = MaxInodes == 0 ? 0 : MaxInodes - inodesUsed;
        return st;
    }

    public Errno CheckXattrPrefix(string name)
    {
        foreach (string prefix in _allowXattrPrefix)
        {
            if (name.StartsWith(prefix, StringComparison.Ordinal))
            {
                return Errno.NOERRNO;
            }
        }
        return Errno.EOPNOTSUPP;
    }

    public Dentry NewDentry(Inode inode)
    {
        var d = new Dentry(inode);
        return d;
    }

    /// <summary>Unaccounts pages reserved beyond those allocated (Go adjustPageAcct).</summary>
    public void AdjustPageAcct(ulong reserved, ulong alloced)
    {
        if (reserved < alloced)
        {
            throw new InvalidOperationException($"More pages were allocated than the pages reserved: reserved={reserved}, alloced={alloced}");
        }
        ulong pagesDiff = reserved - alloced;
        if (pagesDiff > 0)
        {
            UnaccountPages(pagesDiff);
        }
    }

    /// <summary>Accounts as many of pagesInc pages as the size limit allows and returns that count.</summary>
    public ulong AccountPagesPartial(ulong pagesInc)
    {
        if (pagesInc == 0)
        {
            return pagesInc;
        }
        while (true)
        {
            ulong pagesUsed = Volatile.Read(ref _pagesUsed);
            if (MaxSizeInPages <= pagesUsed)
            {
                return 0;
            }
            ulong pagesFree = MaxSizeInPages - pagesUsed;
            ulong toInc = pagesInc;
            if (pagesFree < pagesInc)
            {
                toInc = pagesFree;
            }
            if (Interlocked.CompareExchange(ref _pagesUsed, pagesUsed + toInc, pagesUsed) == pagesUsed)
            {
                return toInc;
            }
        }
    }

    /// <summary>Accounts pagesInc pages, or none if the size limit does not allow all of them.</summary>
    public bool AccountPages(ulong pagesInc)
    {
        if (pagesInc == 0)
        {
            return true;
        }
        while (true)
        {
            ulong pagesUsed = Volatile.Read(ref _pagesUsed);
            if (MaxSizeInPages <= pagesUsed)
            {
                return false;
            }
            ulong pagesFree = MaxSizeInPages - pagesUsed;
            if (pagesFree < pagesInc)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _pagesUsed, pagesUsed + pagesInc, pagesUsed) == pagesUsed)
            {
                return true;
            }
        }
    }

    public void UnaccountPages(ulong pagesDec)
    {
        if (pagesDec == 0)
        {
            return;
        }
        while (true)
        {
            ulong pagesUsed = Volatile.Read(ref _pagesUsed);
            if (pagesUsed < pagesDec)
            {
                ThrowUnaccount(pagesUsed, pagesDec);
            }
            if (Interlocked.CompareExchange(ref _pagesUsed, pagesUsed - pagesDec, pagesUsed) == pagesUsed)
            {
                break;
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowUnaccount(ulong pagesUsed, ulong pagesDec) =>
        throw new InvalidOperationException($"Deallocating more pages than allocated: fs.pagesUsed = {pagesUsed}, pagesDec = {pagesDec}");

    public bool AccountInode()
    {
        while (true)
        {
            ulong inodesUsed = Volatile.Read(ref _inodesUsed);
            if (MaxInodes != 0 && MaxInodes <= inodesUsed)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _inodesUsed, inodesUsed + 1, inodesUsed) == inodesUsed)
            {
                return true;
            }
        }
    }

    public void UnaccountInode()
    {
        while (true)
        {
            ulong inodesUsed = Volatile.Read(ref _inodesUsed);
            if (inodesUsed < 1)
            {
                throw new InvalidOperationException("Freeing inode, but no inodes are allocated");
            }
            if (Interlocked.CompareExchange(ref _inodesUsed, inodesUsed - 1, inodesUsed) == inodesUsed)
            {
                break;
            }
        }
    }

    /// <inheritdoc/>
    public string MountOptions() => _mopts;
}

/// <summary>
/// A tmpfs dentry (Go tmpfs.dentry). Dentries do not count references;
/// they forward reference counting to their inode. A dentry with a null
/// Inode is the position of a directory iterator in its directory's list.
/// </summary>
internal sealed partial class Dentry : IDentryImpl, IWriteCounter
{
    public readonly VfsDentry Vfsd = new();

    // Parent is this dentry's parent directory, or null for a root. Written
    // under Filesystem.Mu and AncestryMu.
    private Dentry? _parent;

    // Name is the name in the parent; empty for a root. Written under
    // Filesystem.Mu and AncestryMu.
    public ByteString Name;

    // Links in the parent directory's child list (Go dentryEntry).
    public Dentry? ListNext;
    public Dentry? ListPrev;

    public readonly Inode? Inode;

    public Dentry(Inode? inode)
    {
        Inode = inode;
        if (inode is not null)
        {
            Vfsd.Init(this);
        }
    }

    public Dentry? Parent
    {
        get => Volatile.Read(ref _parent);
        set => Volatile.Write(ref _parent, value);
    }

    /// <inheritdoc/>
    public WriteCount WriteCount() => Inode!.WriteCountObj;

    /// <inheritdoc/>
    public void IncRef() => Inode!.IncRef();

    /// <inheritdoc/>
    public bool TryIncRef() => Inode!.TryIncRef();

    /// <inheritdoc/>
    public void DecRef(IContext ctx) => Inode!.DecRef(ctx);

    /// <inheritdoc/>
    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et)
    {
        Inode inode = Inode!;
        if (inode.IsDir())
        {
            events |= Linux.IN_ISDIR;
        }
        // tmpfs never calls VFS.InvalidateDentry(), so a dead dentry was deleted.
        bool deleted = Vfsd.IsDead();
        Filesystem fs = inode.Fs;
        fs.AncestryMu.RLock();
        try
        {
            // Linux always notifies the parent first.
            Dentry? parent = Parent;
            parent?.Inode!.WatchesOrNull?.Notify(ctx, Name.Span, events, cookie, et, deleted);
            inode.WatchesOrNull?.Notify(ctx, default, events, cookie, et, deleted);
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public Watches? Watches() => Inode!.Watches();

    /// <inheritdoc/>
    public ILandlockSlot? LandlockSlot() => Inode;

    /// <inheritdoc/>
    public void OnZeroWatches(IContext ctx)
    {
    }

    /// <summary>
    /// Unlinks everything under this directory when the filesystem is
    /// released (Go releaseChildrenLocked). Go walks childMap in map order;
    /// the port walks it in dictionary order. Filesystem.Mu must be held.
    /// </summary>
    public void ReleaseChildrenLocked(IContext ctx)
    {
        var dir = (Directory)Inode!;
        if (dir.ChildMap is null)
        {
            return;
        }
        foreach (Dentry child in dir.ChildMap.Values)
        {
            if (child.Inode!.IsDir())
            {
                child.ReleaseChildrenLocked(ctx);
                child.Inode.DecLinksLocked(ctx); // link for child/.
                dir.DecLinksLocked(ctx); // link for child/..
            }
            child.Inode.DecLinksLocked(ctx); // link for child
        }
    }
}

/// <summary>A tmpfs filesystem object (Go tmpfs.inode). Subclasses are the file types.</summary>
internal abstract partial class Inode : ICheckedObject, ILandlockSlot
{
    // The Landlock object of the file (Go: landlock).
    private LandlockFileSlot _landlock;

    public LandlockObject? LandlockLookup() => _landlock.Lookup();

    public void LandlockStoreLocked(LandlockObject obj) => _landlock.Store(obj);

    public void LandlockRemoveLocked(LandlockObject obj) => _landlock.Remove(obj);

    // Fs is the owning filesystem. Immutable after Init.
    public Filesystem Fs = null!;

    // A reference is held while nlink is nonzero. A directory also holds a
    // reference on its parent directory.
    private AtomicRefCount _refs;

    public readonly SimpleExtendedAttributes Xattrs = new();

    // Mu serializes writes of several metadata fields.
    public readonly System.Threading.Lock Mu = new();

    private uint _mode;
    private PosixACL? _accessACL;
    private PosixACL? _defaultACL;
    private uint _nlink; // protected by Filesystem.Mu instead of Mu
    private uint _uid;
    private uint _gid;
    public ulong Ino;

    private long _atime;
    private long _btime;
    private long _ctime;
    private long _mtime;

    public readonly FileLocks Locks = new();

    public readonly WriteCount WriteCountObj = new();

    private Watches? _watches;

    public uint Mode => Volatile.Read(ref _mode);

    public uint Nlink => Volatile.Read(ref _nlink);

    public uint Uid => Volatile.Read(ref _uid);

    public uint Gid => Volatile.Read(ref _gid);

    public PosixACL? AccessACL
    {
        get => Volatile.Read(ref _accessACL);
        set => Volatile.Write(ref _accessACL, value);
    }

    public PosixACL? DefaultACL
    {
        get => Volatile.Read(ref _defaultACL);
        set => Volatile.Write(ref _defaultACL, value);
    }

    public long Atime => Volatile.Read(ref _atime);

    public long Mtime => Volatile.Read(ref _mtime);

    public long Ctime => Volatile.Read(ref _ctime);

    public long Btime => Volatile.Read(ref _btime);

    public void SetNlink(uint n) => Volatile.Write(ref _nlink, n);

    /// <summary>The watches, or null if none were ever requested.</summary>
    public Watches? WatchesOrNull => Volatile.Read(ref _watches);

    /// <summary>The watches, created on first use.</summary>
    public Watches Watches()
    {
        Watches? w = Volatile.Read(ref _watches);
        if (w is not null)
        {
            return w;
        }
        var n = new Watches();
        return Interlocked.CompareExchange(ref _watches, n, null) ?? n;
    }

    /// <summary>
    /// Initializes the inode and accounts it (Go inode.init). Returns ENOSPC
    /// if the inode limit is reached. With parentDir, the setgid bit and the
    /// default ACL are inherited.
    /// </summary>
    public Errno Init(Filesystem fs, KUID kuid, KGID kgid, FileMode mode, Directory? parentDir)
    {
        if (mode.FileType().Value == 0)
        {
            throw new InvalidOperationException("file type is required in FileMode");
        }
        if (!fs.AccountInode())
        {
            return Errno.ENOSPC;
        }

        // Inherit the group and setgid bit as in fs/inode.c:inode_init_owner().
        if (parentDir is not null && (parentDir.Mode & Linux.S_ISGID) == Linux.S_ISGID)
        {
            kgid = new KGID(parentDir.Gid);
            if ((mode.Value & Linux.S_IFMT) == Linux.S_IFDIR)
            {
                mode = new FileMode((ushort)(mode.Value | Linux.S_ISGID));
            }
        }

        // Inherit the parent's default mode and ACL as appropriate.
        _mode = mode.Value;
        if (parentDir is not null && mode.FileType().Value != Linux.ModeSymlink)
        {
            PosixACL? parentDefaultACL = parentDir.DefaultACL;
            if (parentDefaultACL is not null)
            {
                // Linux only masks in the umask without a default ACL; the
                // syscall layer applies it here, which can only be stricter.
                PosixACL newACL = parentDefaultACL.MaskNewFileMode(mode.Value);
                ushort equivMode = newACL.Mode(out bool equiv);
                if (!equiv)
                {
                    _accessACL = newACL;
                }
                ushort newMode = (ushort)((equivMode & Linux.PermissionsMask) | (mode.Value & ~Linux.PermissionsMask));
                _mode = newMode;
                if (mode.IsDir())
                {
                    _defaultACL = parentDefaultACL;
                }
            }
        }

        Fs = fs;
        _uid = kuid.Value;
        _gid = kgid.Value;
        Ino = fs.NextIno();
        // Creation sets atime, btime, ctime, and mtime to the current time.
        long now = fs.NowNanos();
        _atime = now;
        _btime = now;
        _ctime = now;
        _mtime = now;
        _refs.InitRefs(this);
        Thread.MemoryBarrier();
        return Errno.NOERRNO;
    }

    /// <summary>Increments the link count. Filesystem.Mu must be locked for writing.</summary>
    public void IncLinksLocked()
    {
        if (_nlink == 0)
        {
            throw new InvalidOperationException("tmpfs.inode.incLinksLocked() called with no existing links");
        }
        if (_nlink == Tmpfs.MaxLinks)
        {
            throw new InvalidOperationException("tmpfs.inode.incLinksLocked() called with maximum link count");
        }
        Interlocked.Increment(ref _nlink);
    }

    /// <summary>Decrements the link count, dropping a reference at zero. Filesystem.Mu must be locked for writing.</summary>
    public void DecLinksLocked(IContext ctx)
    {
        if (_nlink == 0)
        {
            throw new InvalidOperationException("tmpfs.inode.decLinksLocked() called with no existing links");
        }
        if (Interlocked.Decrement(ref _nlink) == 0)
        {
            DecRef(ctx);
        }
    }

    public void IncRef() => _refs.IncRef(this);

    public bool TryIncRef() => _refs.TryIncRef(this);

    public long ReadRefs() => _refs.ReadRefs();

    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Destroy(ctx);
        }
    }

    private void Destroy(IContext ctx)
    {
        WatchesOrNull?.HandleDeletion(ctx);
        OnLastRef(ctx);
        // Account for deletion of the inode itself.
        Fs.UnaccountInode();
    }

    /// <summary>Releases type-specific resources when the last reference is dropped.</summary>
    protected virtual void OnLastRef(IContext ctx)
    {
    }

    public string RefType() => "*tmpfs.inode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    public Errno CheckPermissions(Credentials creds, AccessTypes ats) =>
        VfsFns.GenericCheckPermissions(creds, ats, new FileMode((ushort)Mode), AccessACL, new KUID(Uid), new KGID(Gid));

    /// <summary>Fills stat (Go inode.statTo). Data may be inconsistent under concurrent changes, as in Linux.</summary>
    public void StatTo(ref Statx stat)
    {
        stat.Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_NLINK |
            Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO | Linux.STATX_SIZE |
            Linux.STATX_BLOCKS | Linux.STATX_ATIME | Linux.STATX_BTIME |
            Linux.STATX_CTIME | Linux.STATX_MTIME;
        stat.Blksize = (uint)HostArch.PageSize;
        stat.Nlink = Nlink;
        stat.UID = Uid;
        stat.GID = Gid;
        stat.Mode = (ushort)Mode;
        stat.Ino = Ino;
        stat.Atime = Linux.NsecToStatxTimestamp(Atime);
        stat.Btime = Linux.NsecToStatxTimestamp(Btime);
        stat.Ctime = Linux.NsecToStatxTimestamp(Ctime);
        stat.Mtime = Linux.NsecToStatxTimestamp(Mtime);
        stat.DevMajor = Linux.UNNAMED_MAJOR;
        stat.DevMinor = Fs.DevMinor;
        StatTypeTo(ref stat);
    }

    /// <summary>Fills the type-specific size, blocks, and device fields.</summary>
    protected abstract void StatTypeTo(ref Statx stat);

    /// <summary>The dirent type of the file.</summary>
    public abstract byte DirentType();

    public bool IsDir() => (Mode & Linux.FileTypeMask) == Linux.S_IFDIR;

    public Errno SetStat(IContext ctx, Credentials creds, ref SetStatOptions opts)
    {
        if (opts.Stat.Mask == 0)
        {
            return Errno.NOERRNO;
        }
        if ((opts.Stat.Mask & ~(uint)(Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME | Linux.STATX_SIZE)) != 0)
        {
            return Errno.EPERM;
        }
        var mode = new FileMode((ushort)Mode);
        Errno err = VfsFns.CheckSetStat(ctx, creds, ref opts, mode, AccessACL, new KUID(Uid), new KGID(Gid));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.NeedWritePerm)
        {
            // truncate(2), unlike ftruncate(2), fails with ETXTBSY if the
            // file is being executed. See fs/open.c:do_sys_truncate().
            err = WriteCountObj.CheckWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }

        lock (Mu)
        {
            bool needsMtimeBump = false;
            bool needsCtimeBump = false;
            ref Statx stat = ref opts.Stat;
            uint mask = stat.Mask;
            if ((mask & Linux.STATX_SIZE) != 0)
            {
                switch (this)
                {
                    case RegularFile rf:
                        err = rf.TruncateNoTimeUpdateLocked(stat.Size);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        needsMtimeBump = true;
                        needsCtimeBump = true;
                        break;
                    case Directory:
                        return Errno.EISDIR;
                    default:
                        return Errno.EINVAL;
                }
            }
            if ((mask & Linux.STATX_UID) != 0)
            {
                Volatile.Write(ref _uid, stat.UID);
                needsCtimeBump = true;
            }
            if ((mask & Linux.STATX_GID) != 0)
            {
                Volatile.Write(ref _gid, stat.GID);
                needsCtimeBump = true;
            }

            bool clearSID = opts.ClearPrivs;
            if ((mask & Linux.STATX_MODE) != 0)
            {
                // Compute a new ACL (and equivalent mode) from stat.Mode.
                PosixACL? acl = AccessACL;
                ushort newPerm = (ushort)(stat.Mode & Linux.PermissionsMask);
                if (acl is not null)
                {
                    PosixACL newACL = acl.Chmod((ushort)(stat.Mode & Linux.PermissionsMask));
                    newPerm = newACL.Mode(out bool equiv);
                    AccessACL = equiv ? null : newACL;
                }

                // Swap in the new (or equivalent, if updating an ACL) mode.
                while (true)
                {
                    uint oldMode = Mode;
                    uint newMode = (oldMode & Linux.FileTypeMask) | (uint)(stat.Mode & ~(Linux.FileTypeMask | Linux.PermissionsMask) & 0xffff) | (uint)(newPerm & Linux.PermissionsMask);
                    if (clearSID)
                    {
                        newMode = VfsFns.ClearSUIDAndSGID(newMode);
                    }
                    if (Interlocked.CompareExchange(ref _mode, newMode, oldMode) == oldMode)
                    {
                        clearSID = false;
                        break;
                    }
                }
                needsCtimeBump = true;
            }
            long now = Fs.NowNanos();
            if ((mask & Linux.STATX_ATIME) != 0)
            {
                Volatile.Write(ref _atime, stat.Atime.Nsec == Linux.UTIME_NOW ? now : stat.Atime.ToNsecCapped());
                needsCtimeBump = true;
            }
            if ((mask & Linux.STATX_MTIME) != 0)
            {
                Volatile.Write(ref _mtime, stat.Mtime.Nsec == Linux.UTIME_NOW ? now : stat.Mtime.ToNsecCapped());
                needsCtimeBump = true;
                // Ignore the mtime bump, since we just set it ourselves.
                needsMtimeBump = false;
            }
            if ((mask & Linux.STATX_CTIME) != 0)
            {
                Volatile.Write(ref _ctime, stat.Ctime.Nsec == Linux.UTIME_NOW ? now : stat.Ctime.ToNsecCapped());
                // Ignore the ctime bump, since we just set it ourselves.
                needsCtimeBump = false;
            }

            // We may have to clear the SUID/SGID bits, but didn't do so as
            // part of STATX_MODE.
            if (clearSID)
            {
                while (true)
                {
                    uint old = Mode;
                    uint newMode = VfsFns.ClearSUIDAndSGID(old);
                    if (Interlocked.CompareExchange(ref _mode, newMode, old) == old)
                    {
                        break;
                    }
                }
                needsCtimeBump = true;
            }
            if (opts.ClearPrivs)
            {
                Xattrs.KillPriv();
            }
            if (needsMtimeBump)
            {
                Volatile.Write(ref _mtime, now);
            }
            if (needsCtimeBump)
            {
                Volatile.Write(ref _ctime, now);
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Clears the setuid and setgid bits after a write.</summary>
    public void ClearSUIDAndSGIDAfterWrite()
    {
        while (true)
        {
            uint old = Mode;
            uint n = VfsFns.ClearSUIDAndSGID(old);
            if (Interlocked.CompareExchange(ref _mode, n, old) == old)
            {
                break;
            }
        }
    }

    public void TouchAtime(Mount mnt)
    {
        // Go reads the flag through Mount.Options under the mounts lock. A
        // single-byte read is atomic and remount changes it at most once,
        // so the hot path reads it without the lock.
        if (Volatile.Read(ref mnt.Flags.NoATime))
        {
            return;
        }
        if (mnt.CheckBeginWrite() != Errno.NOERRNO)
        {
            return;
        }
        long now = Fs.NowNanos();
        lock (Mu)
        {
            Volatile.Write(ref _atime, now);
        }
        mnt.EndWrite();
    }

    /// <summary>Sets ctime to now. The caller has called Mount.CheckBeginWrite.</summary>
    public void TouchCtime()
    {
        long now = Fs.NowNanos();
        lock (Mu)
        {
            Volatile.Write(ref _ctime, now);
        }
    }

    /// <summary>Sets mtime and ctime to now. The caller has called Mount.CheckBeginWrite.</summary>
    public void TouchCMtime()
    {
        long now = Fs.NowNanos();
        lock (Mu)
        {
            Volatile.Write(ref _mtime, now);
            Volatile.Write(ref _ctime, now);
        }
    }

    /// <summary>TouchCMtime with Mu already locked.</summary>
    public void TouchCMtimeLocked()
    {
        long now = Fs.NowNanos();
        Volatile.Write(ref _mtime, now);
        Volatile.Write(ref _ctime, now);
    }

    public void SetCtime(long now) => Volatile.Write(ref _ctime, now);

    public Errno ListXattr(Credentials creds, ulong size, out List<string>? names)
    {
        Errno err = Xattrs.ListXattr(creds, size, out names);
        if (err != Errno.NOERRNO)
        {
            names = null;
            return err;
        }
        names ??= [];
        if (AccessACL is not null)
        {
            names.Add(Linux.XATTR_NAME_POSIX_ACL_ACCESS);
        }
        if (DefaultACL is not null)
        {
            names.Add(Linux.XATTR_NAME_POSIX_ACL_DEFAULT);
        }
        return Errno.NOERRNO;
    }

    public Errno GetXattr(Credentials creds, in GetXattrOptions opts, out ByteString value)
    {
        value = default;
        var mode = new FileMode((ushort)Mode);
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);

        // Linux requires read permission for xattr reads outside the
        // security.*, system.*, and trusted.* namespaces, before any
        // handler-specific rejection; see fs/xattr.c:xattr_permission().
        if (VfsFns.XattrReadNeedsFilePermission(opts.Name))
        {
            Errno perr = VfsFns.GenericCheckPermissions(creds, AccessTypes.MayRead, mode, AccessACL, kuid, kgid);
            if (perr != Errno.NOERRNO)
            {
                return perr;
            }
        }
        Errno err = Fs.CheckXattrPrefix(opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.Name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            // Handle POSIX ACL xattrs.
            err = VfsFns.ACLGetXattr(creds, opts, mode, AccessACL, DefaultACL, out byte[] v);
            value = v is null ? default : ByteString.FromOwned(v);
            return err;
        }
        return Xattrs.GetXattr(creds, mode, kuid, opts, out value);
    }

    public Errno SetXattr(Credentials creds, ref SetXattrOptions opts)
    {
        Errno err = Fs.CheckXattrPrefix(opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var mode = new FileMode((ushort)Mode);
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);
        if (opts.Name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            // Handle POSIX ACLs.
            err = VfsFns.ACLSetXattr(creds, opts, mode, kuid, out PosixACL? acl, out ACLType aclType);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return SetPosixACL(creds, aclType, acl, true, out _, out _);
        }
        err = VfsFns.GenericCheckPermissions(creds, AccessTypes.MayWrite, mode, AccessACL, kuid, kgid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Xattrs.SetXattr(creds, mode, kuid, kgid, ref opts);
    }

    public Errno RemoveXattr(Credentials creds, string name)
    {
        Errno err = Fs.CheckXattrPrefix(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var mode = new FileMode((ushort)Mode);
        PosixACL? acl = AccessACL;
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);
        if (name.StartsWith(Linux.XATTR_SYSTEM_PREFIX, StringComparison.Ordinal))
        {
            err = VfsFns.ACLRemoveXattr(creds, name, mode, kuid, out ACLType aclType);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return SetPosixACL(creds, aclType, null, true, out _, out _);
        }
        err = VfsFns.GenericCheckPermissions(creds, AccessTypes.MayWrite, mode, acl, kuid, kgid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Xattrs.RemoveXattr(creds, mode, kuid, name);
    }

    public Errno SetPosixACL(Credentials creds, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode resultMode)
    {
        var kuid = new KUID(Uid);
        var kgid = new KGID(Gid);
        var mode = new FileMode((ushort)Mode);

        // Clearing a default ACL on a non-directory changes nothing, so it
        // does not update ctime.
        if (t != ACLType.DefaultACL || mode.IsDir())
        {
            Volatile.Write(ref _ctime, Fs.NowNanos());
        }

        switch (t)
        {
            case ACLType.AccessACL:
                lock (Mu)
                {
                    // With no ACL, keep the current mode; the loop may still
                    // clear the SGID bit.
                    ushort newPerm = (ushort)Mode;
                    bool equiv = true;
                    if (acl is not null)
                    {
                        newPerm = acl.Mode(out equiv);
                    }
                    uint newMode;
                    while (true)
                    {
                        uint old = Mode;
                        newMode = (old & ~(uint)Linux.PermissionsMask) | newPerm;
                        if (clearSGID && VfsFns.ShouldClearSGID(creds, new FileMode((ushort)newMode), kuid, kgid))
                        {
                            newMode &= ~(uint)Linux.S_ISGID;
                        }
                        if (Interlocked.CompareExchange(ref _mode, newMode, old) == old)
                        {
                            break;
                        }
                    }
                    if (equiv)
                    {
                        // An ACL equivalent to a mode is not stored.
                        AccessACL = null;
                        result = null;
                        resultMode = new FileMode((ushort)newMode);
                        return Errno.NOERRNO;
                    }
                    AccessACL = acl;
                    result = acl;
                    resultMode = new FileMode((ushort)newMode);
                    return Errno.NOERRNO;
                }
            case ACLType.DefaultACL:
                DefaultACL = acl;
                result = acl;
                resultMode = new FileMode((ushort)Mode);
                return Errno.NOERRNO;
        }
        result = null;
        resultMode = default;
        return Errno.EOPNOTSUPP;
    }
}
