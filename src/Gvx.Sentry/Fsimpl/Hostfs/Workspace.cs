// Port of pkg/sentry/fsimpl/hostfs hostfs.go (Workspace), dirpin.go,
// caps_linux.go and caps_ids*.go (volume probes),
// meta_keys.go, and workspace_lookup.go (names.go is in Names.cs), for directory workspaces with
// virtual permissions on Linux.

using System.Diagnostics;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using RWMutex = Gvx.Sync.RWMutex;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The capabilities of the host volume (Go: WorkspaceCaps).</summary>
public struct WorkspaceCaps
{
    public bool CaseSensitive;
    public bool UnicodeNormalized;
    public bool RestrictsWinNames;
    public bool LocksOpenDirMove;
    public bool NativeXattr;
    public bool NativeRenameSwap;
    public bool NativeFallocate;
    public bool StableIDs;
    public bool ExistsByID;
}

/// <summary>One pinned directory handle of a Workspace (Go: dirPin).</summary>
internal sealed class DirPin
{
    public int H;
    public HostID Id;
    public FileKey Key;
    public bool Root;
    public int Refs;
    public long LastUse;
    public long CheckedAt;
    public bool Retired;
    public bool Closed;
    public string Rel = "";
    public DirPin? LruPrev;
    public DirPin? LruNext;
}

/// <summary>Where the host holds an entry (Go: hostProbe).</summary>
internal struct HostProbe
{
    public bool Found;
    public string Leaf;
    public HostInfo Info;
    public bool Hidden;
    public bool Clutter;
    public bool Collided;
    public string Occupant;
    public string Create;
    public Errno Err;

    /// <summary>missingError.</summary>
    public readonly Errno MissingError() => Collided ? ErrNameMismatch : Err != Errno.NOERRNO && !Found ? Err : ErrNotExist;
}

/// <summary>One directory entry with its type (Go: dirListing).</summary>
internal struct DirListing
{
    public string Name;
    public HostKind Kind;
    public ulong Ino;
    public bool Virtual;
    public string Leaf;
    public uint Special;
}

/// <summary>
/// A host directory pinned before lockdown, with its .gvx_meta table (Go:
/// Workspace).
/// </summary>
public sealed partial class Workspace
{
    /// <summary>The VFS filesystem type name.</summary>
    public const string Name = "hostfs";

    // Go: chunkMem.
    private readonly Gvx.Sentry.Fsimpl.Chunkcache.ChunkMemoryHolder _chunkMem = new();

    /// <summary>
    /// Makes mem back the chunks that files create from now on. Call it once
    /// before the first mapping, with memory that outlives every mapping (Go: SetChunkMemory).
    /// </summary>
    public void SetChunkMemory(Gvx.Sentry.Fsimpl.Chunkcache.IChunkMemory? mem) => _chunkMem.Set(mem);

    /// <summary>The shared chunk memory, or null (Go: chunkMemory).</summary>
    internal Gvx.Sentry.Fsimpl.Chunkcache.IChunkMemory? ChunkMemory() => _chunkMem.Get();

    /// <summary>The hidden metadata file in the workspace root.</summary>
    public const string MetaFileName = ".gvx_meta";

    /// <summary>The hidden lock file in the workspace root.</summary>
    public const string MetaLockFileName = ".gvx_meta.lock";

    private const string MetaTempName = ".gvx_meta.tmp";
    private const string MetaTempPrefix = ".gvx_meta.tmp.";

    /// <summary>maxFilenameLen: NAME_MAX.</summary>
    internal const int MaxFilenameLen = 255;

    internal const string CodecPrefix = "~gvx~";
    internal const string EphemeralTmpPrefix = CodecPrefix + "tmp.";
    internal const string EphemeralSwapPrefix = CodecPrefix + "swap.";
    internal const string UnlinkedTmpPrefix = ".gvx_tmp_";

    private const int MaxDirPins = 512;

    /// <summary>cacheTTL: one second.</summary>
    internal const long CacheTTL = 1_000_000_000L;

    // metaLimit: the default memory cap of the table (meta_limit.go).
    private const long DefaultMaxMetaBytes = 512L << 20;

    // Lock order: filesystem.mu, then mu, then flushMu, then .gvx_meta.lock,
    // then pinMu. The metaTable lock is a leaf.
    internal RWMutex Mu;
    private readonly string _rootPath;
    internal readonly HostRoot Host;

    /// <summary>The open regular-file handles, when the host locks an open directory against a move (Go: handles).</summary>
    internal HandleRegistry? Handles;

    /// <summary>The backend of the directory that holds .gvx_meta (Go: metaHost); Host unless MetaDir is external.</summary>
    internal HostRoot MetaHost;
    private string _metaDirPath = "";
    private ulong _metaDev;
    private bool _metaStableIDs;
    private bool _externalMeta;
    private readonly bool _ignoreMeta;

    /// <summary>The host name of the bound file in single-file mode, or empty (Go: single).</summary>
    private readonly string _single = "";
    private readonly Func<long>? _clock;

    /// <summary>The effective SymlinkMode (Go: symlinkMode).</summary>
    internal string SymlinkModeValue = SymlinkVirtual;

    /// <summary>The effective PermMode (Go: permMode).</summary>
    internal string PermModeValue = PermVirtual;

    /// <summary>The small-file cache of a read-only directory workspace (Go: roCache).</summary>
    internal ROContentCache? RoCache;
    private readonly bool _readOnly;
    internal bool Closed;
    private bool _closing;
    internal readonly MetaTable Meta = new();
    internal readonly bool PathKeys;

    /// <summary>countsDirLinks: hostfs counts the subdirectories of a directory for its link count (dirlinks.go).</summary>
    internal readonly bool CountsDirLinks;
    private readonly ulong _rootDev;
    internal readonly RecKey RootKey;
    private readonly HostLock _pinMu = new();
    private readonly Dictionary<string, DirPin> _pins = new(StringComparer.Ordinal);
    private DirPin? _pinHead;
    private DirPin? _pinTail;
    internal readonly DirPin RootPin;
    private bool _pinsClosed;
    private readonly long _clockStart = Stopwatch.GetTimestamp();
    internal readonly WorkspaceCaps Caps;
    private readonly long _maxMetaBytes = DefaultMaxMetaBytes;

    /// <summary>Times of virtual symlink changes in directories without a record (Go: dirTimes).</summary>
    internal readonly Dictionary<RecKey, long> DirTimes = [];

    private Workspace(string absPath, HostRoot host, bool readOnly, HostInfo rootInfo, WorkspaceCaps caps, WorkspaceOptions opts, string single)
    {
        _rootPath = absPath;
        Host = host;
        MetaHost = host;
        _readOnly = readOnly;
        Caps = caps;
        _rootDev = rootInfo.Fid.Dev;
        _metaDev = rootInfo.Fid.Dev;
        _metaStableIDs = caps.StableIDs;
        _ignoreMeta = opts.IgnoreMeta;
        _single = single;
        _coalesce = opts.Coalesce;
        _clock = opts.Clock;
        _journal.Slack = opts.JournalSlack;
        _journal.TempName = NewMetaTempName();
        if (opts.MaxMetaBytes > 0)
        {
            _maxMetaBytes = opts.MaxMetaBytes;
        }
        Orphans.DirsPerStep = opts.OrphanDirsPerStep;
        Codec = new NameCodec(caps);
        Stateful = !caps.CaseSensitive || caps.UnicodeNormalized;
        Clutter = ClutterRules.For(opts.HostOS.Length != 0 ? opts.HostOS : CurrentHostOS());
        PathKeys = opts.PathKeys || !caps.StableIDs || single.Length != 0;
        // NTFS reports one link for every directory (hostCountsDirLinks is false on Windows).
        CountsDirLinks = OperatingSystem.IsWindows() || opts.CountDirLinks;
        RootPin = new DirPin { H = host.RootFD, Root = true };
        if (PathKeys)
        {
            RootKey = RecKey.OfPath(".");
        }
        else
        {
            RootKey = RecKey.OfInode(StoredID(rootInfo.Fid));
            RootPin.Key = RootKey.Id;
        }
    }

    /// <summary>
    /// Opens hostPath before lockdown and loads its .gvx_meta table (Go:
    /// OpenWorkspace). The errno is EIO when the open fails for a reason
    /// that only a message describes; TryOpenWorkspace returns the message.
    /// </summary>
    public static Errno OpenWorkspace(string hostPath, bool readOnly, out Workspace? ws) =>
        TryOpenWorkspace(hostPath, new WorkspaceOpenOptions { ReadOnly = readOnly }, out ws) is null ? Errno.NOERRNO : Errno.EIO;

    /// <summary>
    /// Opens hostPath with explicit options (Go: OpenWorkspaceWithOptions). It
    /// returns null on success and Go's error message otherwise.
    /// </summary>
    public static string? TryOpenWorkspace(string hostPath, WorkspaceOpenOptions opts, out Workspace? ws) =>
        OpenWorkspaceInternal(hostPath, opts.ReadOnly, new WorkspaceOptions
        {
            RestoreMode = opts.RestoreMode,
            MetaDir = opts.MetaDir,
            SymlinkMode = opts.SymlinkMode,
            PermMode = opts.PermMode,
            IgnoreMeta = opts.IgnoreMeta,
        }, out ws);

    /// <summary>openWorkspace: the open with the internal options that tests use.</summary>
    internal static string? OpenWorkspaceInternal(string hostPath, bool readOnly, WorkspaceOptions opts, out Workspace? ws)
    {
        ws = null;
        string? err = ParsePermMode(opts.PermMode, out string permMode) ?? ParseSymlinkMode(opts.SymlinkMode, out _);
        if (err is not null)
        {
            return err;
        }
        string hostOS = opts.HostOS.Length != 0 ? opts.HostOS : CurrentHostOS();
        if (opts.SymlinkMode == SymlinkHost && hostOS != "linux")
        {
            return $"hostfs: SymlinkMode \"{SymlinkHost}\" is supported on Linux hosts only";
        }
        if (permMode == PermHost)
        {
            if (hostOS == "windows")
            {
                return "hostfs: PermHost is unsupported on Windows";
            }
            if (opts.MetaDir.Length != 0)
            {
                return "hostfs: PermHost cannot be combined with MetaDir";
            }
            if (opts.SymlinkMode == SymlinkVirtual)
            {
                return "hostfs: PermHost cannot be combined with SymlinkVirtual";
            }
            if (opts.SymlinkMode.Length == 0)
            {
                opts.SymlinkMode = SymlinkContained;
            }
            opts.IgnoreMeta = true;
        }
        else if (opts.IgnoreMeta)
        {
            if (!readOnly)
            {
                return "hostfs: IgnoreMeta requires ReadOnly";
            }
            if (opts.MetaDir.Length != 0)
            {
                return "hostfs: IgnoreMeta cannot be combined with MetaDir";
            }
        }
        string absPath = Path.GetFullPath(hostPath);
        string pinDir = absPath, single = "";
        if (HostPaths.StatFollow(absPath, out uint mode) && (mode & Linux.S_IFMT) == Linux.S_IFREG)
        {
            if (opts.MetaDir.Length != 0)
            {
                return $"hostfs: MetaDir is unsupported for single-file mount {GoQuote(hostPath)}";
            }
            if (opts.PermMode.Length != 0)
            {
                return $"hostfs: PermMode is unsupported for single-file mount {GoQuote(hostPath)}";
            }
            if (opts.SymlinkMode.Length != 0)
            {
                return $"hostfs: SymlinkMode is unsupported for single-file mount {GoQuote(hostPath)}";
            }
            err = SplitSingleFile(absPath, out pinDir, out single);
            if (err is not null)
            {
                return err;
            }
        }
        if (opts.MetaDir.Length != 0)
        {
            err = ResolveExternalMetaDir(absPath, opts.MetaDir, out string realMeta);
            if (err is not null)
            {
                return err;
            }
            opts.MetaDir = realMeta;
            opts.MetaDirResolved = true;
        }
        HostRoot root;
        if (OperatingSystem.IsWindows())
        {
            Errno werr = WinHostRoot.OpenRoot(pinDir, single, out WinHostRoot? wroot);
            if (werr != Errno.NOERRNO)
            {
                return $"hostfs: os.OpenRoot({GoQuote(pinDir)}): open {pinDir}: {GoErrText(werr)}";
            }
            root = wroot!;
        }
        else
        {
            int fd = Posix.Openat(HostRoot.AT_FDCWD, HostPaths.CPath(pinDir), HostRoot.O_RDONLY | HostRoot.O_DIRECTORY | HostRoot.O_CLOEXEC, 0);
            if (fd < 0)
            {
                return $"hostfs: os.OpenRoot({GoQuote(pinDir)}): open {pinDir}: {GoErrText(HostSys.Err(fd))}";
            }
            root = new HostRoot(fd, single);
        }
        if (root.ProbeVolume() is { } perr)
        {
            root.Close();
            return perr;
        }
        return InitWorkspace(absPath, root, single, readOnly, opts, out ws);
    }

    private static string GoQuote(string s) => GoText.Quote(System.Text.Encoding.UTF8.GetBytes(s));

    internal static string CurrentHostOS() =>
        OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : OperatingSystem.IsAndroid() ? "android" : "linux";

    // initWorkspace.
    private static string? InitWorkspace(string absPath, HostRoot host, string single, bool readOnly, WorkspaceOptions opts, out Workspace? ws)
    {
        ws = null;
        if (opts.WrapHost is { } wrap)
        {
            host = wrap(host);
        }
        bool committed = false;
        Workspace? w = null;
        HostRoot? metaBackend = null;
        try
        {
            Errno serr = host.Lstat(".", out HostInfo rootInfo);
            if (serr != Errno.NOERRNO)
            {
                return $"hostfs: stat workspace root {GoQuote(absPath)}: {GoErrText(serr)}";
            }
            string? err = ParsePermMode(opts.PermMode, out string permMode);
            if (err is not null)
            {
                return err;
            }
            if (permMode == PermHost)
            {
                if (single.Length != 0)
                {
                    return $"hostfs: PermMode is unsupported for single-file mount {GoQuote(absPath)}";
                }
                if (opts.SymlinkMode.Length == 0)
                {
                    opts.SymlinkMode = SymlinkContained;
                }
                opts.IgnoreMeta = true;
            }
            WorkspaceCaps caps;
            if (opts.Caps is { } c)
            {
                caps = c;
            }
            else
            {
                bool noWriteProbe = readOnly || single.Length != 0 || permMode == PermHost;
                caps = PlatformCaps(host, noWriteProbe);
                ProbeFileIDs(host, rootInfo, noWriteProbe, ref caps);
            }
            if (single.Length != 0)
            {
                caps.NativeXattr = false;
            }
            err = ParseSymlinkMode(opts.SymlinkMode, out string symlinkMode);
            if (err is not null)
            {
                return err;
            }
            w = new Workspace(absPath, host, readOnly, rootInfo, caps, opts, single)
            {
                SymlinkModeValue = symlinkMode,
                PermModeValue = permMode,
            };
            if (caps.LocksOpenDirMove)
            {
                w.Handles = new HandleRegistry(new WorkspaceHandleOps(w));
            }
            if (readOnly && single.Length == 0)
            {
                w.RoCache = new ROContentCache(ROContentCache.MaxTotalBytes);
            }
            if (opts.MetaDir.Length != 0)
            {
                string realMeta = opts.MetaDir;
                if (!opts.MetaDirResolved)
                {
                    err = ResolveExternalMetaDir(absPath, opts.MetaDir, out realMeta);
                    if (err is not null)
                    {
                        return err;
                    }
                }
                if (realMeta.Length != 0)
                {
                    if (OperatingSystem.IsWindows())
                    {
                        Errno werr = WinHostRoot.OpenRoot(realMeta, "", out WinHostRoot? wmeta);
                        if (werr != Errno.NOERRNO)
                        {
                            return $"hostfs: os.OpenRoot(MetaDir {GoQuote(realMeta)}): open {realMeta}: {GoErrText(werr)}";
                        }
                        metaBackend = wmeta!;
                    }
                    else
                    {
                        int mfd = Posix.Openat(HostRoot.AT_FDCWD, HostPaths.CPath(realMeta), HostRoot.O_RDONLY | HostRoot.O_DIRECTORY | HostRoot.O_CLOEXEC, 0);
                        if (mfd < 0)
                        {
                            return $"hostfs: os.OpenRoot(MetaDir {GoQuote(realMeta)}): open {realMeta}: {GoErrText(HostSys.Err(mfd))}";
                        }
                        metaBackend = new HostRoot(mfd, "");
                    }
                    if (metaBackend.ProbeVolume() is { } mperr)
                    {
                        return mperr;
                    }
                    Errno merr = metaBackend.Lstat(".", out HostInfo metaInfo);
                    if (merr != Errno.NOERRNO)
                    {
                        return $"hostfs: stat MetaDir {GoQuote(realMeta)}: {GoErrText(merr)}";
                    }
                    bool sameDir = (metaInfo.FidOK && rootInfo.FidOK && metaInfo.Fid == rootInfo.Fid) ||
                        (metaInfo.Id != default && metaInfo.Id == rootInfo.Id);
                    if (sameDir)
                    {
                        metaBackend.Close();
                        metaBackend = null;
                    }
                    else
                    {
                        var metaCaps = default(WorkspaceCaps);
                        ProbeFileIDs(metaBackend, metaInfo, readOnly, ref metaCaps);
                        w._externalMeta = true;
                        w._metaDirPath = realMeta;
                        w.MetaHost = metaBackend;
                        w._metaDev = metaInfo.Fid.Dev;
                        w._metaStableIDs = metaCaps.StableIDs;
                    }
                }
            }
            w.InitWatchLimit();
            if (single.Length != 0 || w._ignoreMeta)
            {
                committed = true;
                ws = w;
                return null;
            }
            err = w.OpenMetaLock() ?? w.LoadMeta();
            if (err is not null)
            {
                return err;
            }
            if (!readOnly && !opts.RestoreMode)
            {
                w.SweepEphemeral();
            }
            if (!readOnly && w._coalesce > 0)
            {
                w.StartFlusher();
            }
            if (!readOnly && !opts.NoOrphanGC)
            {
                w.StartOrphanGC();
            }
            committed = true;
            ws = w;
            return null;
        }
        finally
        {
            if (!committed)
            {
                w?.CloseMetaLock();
                metaBackend?.Close();
                host.Close();
            }
        }
    }

    /// <summary>The absolute host path of the workspace.</summary>
    public string HostPath() => _rootPath;

    /// <summary>The resolved external metadata directory, or empty (Go: MetaDir).</summary>
    public string MetaDir() => _metaDirPath;

    /// <summary>Reports whether the workspace refuses mutations.</summary>
    public bool ReadOnly() => _readOnly;

    /// <summary>Reports whether the workspace ignores .gvx_meta files (Go: IgnoreMeta).</summary>
    public bool IgnoreMeta() => _ignoreMeta;

    /// <summary>Reports that the workspace binds one file (Go: SingleFile).</summary>
    public bool SingleFile() => _single.Length != 0;

    /// <summary>The probed volume capabilities.</summary>
    public WorkspaceCaps GetCaps() => Caps;

    /// <summary>
    /// Flushes pending metadata, closes every pinned handle and the root (Go:
    /// Close). The errno is the first failure.
    /// </summary>
    public Errno Close()
    {
        Mu.Lock();
        if (_closing)
        {
            Mu.Unlock();
            return Errno.NOERRNO;
        }
        _closing = true;
        Mu.Unlock();
        WatchShutdown();
        StopOrphanGC();
        StopFlusher();
        string? flushErr = FlushMeta();
        _closingAtomic = true;
        Errno journalErr, lockErr;
        lock (_flushMu)
        {
            journalErr = CloseJournal();
            lockErr = CloseMetaLock();
        }
        Mu.Lock();
        Closed = true;
        Mu.Unlock();
        Errno pinErr = ClosePins();
        Errno hostErr = Host.Close();
        Errno metaErr = _externalMeta ? MetaHost.Close() : Errno.NOERRNO;
        foreach (Errno e in (ReadOnlySpan<Errno>)[flushErr is null ? Errno.NOERRNO : Errno.EIO, journalErr, lockErr, pinErr, hostErr, metaErr])
        {
            if (e != Errno.NOERRNO)
            {
                return e;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Writes every pending metadata change to stable storage (Go: Sync). It
    /// returns null or Go's error message.
    /// </summary>
    public string? SyncMessage() => FlushMeta();

    /// <summary>Writes every pending metadata change to stable storage (Go: Sync).</summary>
    public Errno Sync() => FlushMeta() is null ? Errno.NOERRNO : Errno.EIO;

    /// <summary>nowNano: monotonic nanoseconds for cache expiry.</summary>
    internal long NowNano() => _clock is { } c ? c() : (long)Stopwatch.GetElapsedTime(_clockStart).TotalNanoseconds;

    // platformCaps (caps_linux.go and caps_darwin.go).
    internal static WorkspaceCaps PlatformCaps(HostRoot host, bool readOnly)
    {
        if (OperatingSystem.IsWindows())
        {
            // caps_windows.go: the case rule comes from a probe.
            var wcaps = new WorkspaceCaps { RestrictsWinNames = true, LocksOpenDirMove = true, NativeFallocate = true };
            if (ProbeFoldsCase(host, readOnly, out bool folds))
            {
                wcaps.CaseSensitive = !folds;
            }
            return wcaps;
        }
        if (HostSys.Darwin)
        {
            return PlatformCapsDarwin(host, readOnly);
        }
        var caps = new WorkspaceCaps { CaseSensitive = true, NativeXattr = true, NativeRenameSwap = true, NativeFallocate = true };
        if (readOnly)
        {
            long r = Posix.Fgetxattr(host.RootFD, "user.gvx.probe\0"u8, default);
            if (r == -(long)Errno.EOPNOTSUPP)
            {
                caps.NativeXattr = false;
            }
            return caps;
        }
        string b = ProbeBase();
        if (CreateProbeFile(host, b + "a", out int fa) != Errno.NOERRNO)
        {
            return caps;
        }
        try
        {
            if (CreateProbeFile(host, b + "b", out int fb) != Errno.NOERRNO)
            {
                return caps;
            }
            try
            {
                if (Posix.Fsetxattr(fa, "user.gvx.probe\0"u8, [1], 0) < 0)
                {
                    caps.NativeXattr = false;
                }
                if (Posix.Fallocate(fa, 0, 0, 4096) < 0)
                {
                    caps.NativeFallocate = false;
                }
                const uint RENAME_EXCHANGE = 2;
                if (host.Rename2At(host.RootFD, b + "a", host.RootFD, b + "b", RENAME_EXCHANGE) != Errno.NOERRNO)
                {
                    caps.NativeRenameSwap = false;
                }
            }
            finally
            {
                RemoveProbe(host, fb, b + "b");
            }
        }
        finally
        {
            RemoveProbe(host, fa, b + "a");
        }
        return caps;
    }

    // platformCaps (caps_darwin.go): the case rule from fpathconf, a probe of
    // Unicode normalization, and a probe of renameatx_np(RENAME_SWAP); the
    // meta store keeps extended attributes.
    private static WorkspaceCaps PlatformCapsDarwin(HostRoot host, bool readOnly)
    {
        var caps = new WorkspaceCaps
        {
            CaseSensitive = !host.CaseInsensitive(),
            UnicodeNormalized = true,
            NativeRenameSwap = true,
            NativeFallocate = true,
        };
        if (ProbeNormalizes(host, readOnly, out bool normalizes))
        {
            caps.UnicodeNormalized = normalizes;
        }
        if (!readOnly)
        {
            caps.NativeRenameSwap = ProbeRenameSwap(host);
        }
        return caps;
    }

    // probeResolves (caps_probe.go): an entry under another case counts as found.
    private static bool ProbeResolves(HostRoot host, string name, out bool found)
    {
        Errno err = host.Lstat(name, out _);
        found = err == Errno.NOERRNO || err == ErrNameMismatch;
        return found || IsNotExist(err);
    }

    // probeFoldsCase (caps_probe.go): looks up another case of an existing
    // name (read-only) or of a probe file.
    private static bool ProbeFoldsCase(HostRoot host, bool readOnly, out bool folds)
    {
        folds = false;
        if (readOnly)
        {
            if (host.ReadDirAt(host.RootFD, out List<HostDirEntry> entries) != Errno.NOERRNO)
            {
                return false;
            }
            foreach (HostDirEntry e in entries)
            {
                string variant = CaseVariant(e.Name, true);
                if (variant == e.Name)
                {
                    variant = CaseVariant(e.Name, false);
                }
                if (variant == e.Name)
                {
                    continue;
                }
                return ProbeResolves(host, variant, out folds);
            }
            return false;
        }
        string name = ProbeBase() + "q";
        if (CreateProbeFile(host, name, out int fd) != Errno.NOERRNO)
        {
            return false;
        }
        try
        {
            return ProbeResolves(host, CaseVariant(name, true), out folds);
        }
        finally
        {
            RemoveProbe(host, fd, name);
        }
    }

    // strings.ToUpper and strings.ToLower of a workspace name (UTF-8 bytes one char per byte).
    private static string CaseVariant(string name, bool upper)
    {
        byte[] b = System.Text.Encoding.Latin1.GetBytes(name);
        if (!System.Text.Unicode.Utf8.IsValid(b))
        {
            return name;
        }
        string wide = System.Text.Encoding.UTF8.GetString(b);
        wide = upper ? wide.ToUpperInvariant() : wide.ToLowerInvariant();
        return System.Text.Encoding.Latin1.GetString(System.Text.Encoding.UTF8.GetBytes(wide));
    }

    // probeNormalizes (caps_probe.go): creates the NFC form and looks up the NFD form.
    private static bool ProbeNormalizes(HostRoot host, bool readOnly, out bool normalizes)
    {
        normalizes = false;
        if (readOnly)
        {
            return false;
        }
        string b = ProbeBase();
        if (CreateProbeFile(host, b + "\u00c3\u00a9", out int fd) != Errno.NOERRNO)
        {
            return false;
        }
        try
        {
            return ProbeResolves(host, b + "e\u00cc\u0081", out normalizes);
        }
        finally
        {
            RemoveProbe(host, fd, b + "\u00c3\u00a9");
        }
    }

    // probeRenameSwap (caps_darwin.go).
    private static bool ProbeRenameSwap(HostRoot host)
    {
        string b = ProbeBase();
        if (CreateProbeFile(host, b + "a", out int fa) != Errno.NOERRNO)
        {
            return false;
        }
        try
        {
            if (CreateProbeFile(host, b + "b", out int fb) != Errno.NOERRNO)
            {
                return false;
            }
            try
            {
                const uint RENAME_EXCHANGE = 2;
                return host.Rename2At(host.RootFD, b + "a", host.RootFD, b + "b", RENAME_EXCHANGE) == Errno.NOERRNO;
            }
            finally
            {
                RemoveProbe(host, fb, b + "b");
            }
        }
        finally
        {
            RemoveProbe(host, fa, b + "a");
        }
    }

    private static long s_probeSeq;

    private static string ProbeBase() =>
        $".gvx-probe-{Environment.ProcessId:x}-{DateTime.UtcNow.Ticks:x}-{Interlocked.Increment(ref s_probeSeq):x}-";

    private static Errno CreateProbeFile(HostRoot host, string name, out int fd) =>
        host.Open(name, HostRoot.O_RDWR | HostRoot.O_CREAT | HostRoot.O_EXCL, 0x180, out fd, out _);

    private static void RemoveProbe(HostRoot host, int fd, string name)
    {
        HostRoot.Ignore(HostRoot.CloseFd(fd));
        host.Unlink(name);
    }

    // probeFileIDs (caps_ids.go) with volumeIDsTrusted (caps_ids_linux.go).
    private static void ProbeFileIDs(HostRoot host, HostInfo root, bool readOnly, ref WorkspaceCaps caps)
    {
        caps.StableIDs = false;
        caps.ExistsByID = false;
        if (!root.FidOK || root.Fid.IsZero || !VolumeIDsTrusted(host, readOnly))
        {
            return;
        }
        if (readOnly)
        {
            caps.StableIDs = true;
            return;
        }
        string name = ProbeBase() + "i";
        if (CreateProbeFile(host, name, out int fd) != Errno.NOERRNO)
        {
            return;
        }
        try
        {
            if (host.Fstat(fd, out HostInfo before) != Errno.NOERRNO || !before.FidOK || before.Fid.IsZero)
            {
                return;
            }
            if (HostRoot.WriteAt(fd, [0], 0, out _) != Errno.NOERRNO)
            {
                return;
            }
            if (host.Fstat(fd, out HostInfo after) != Errno.NOERRNO || after.Fid != before.Fid)
            {
                return;
            }
            caps.StableIDs = true;
            if (host.ExistsByID(before.Fid, out bool found) != Errno.NOERRNO || !found)
            {
                return;
            }
            RemoveProbe(host, fd, name);
            fd = -1;
            Errno gerr = host.ExistsByID(before.Fid, out found);
            caps.ExistsByID = gerr == Errno.NOERRNO && !found;
        }
        finally
        {
            if (fd >= 0)
            {
                RemoveProbe(host, fd, name);
            }
        }
    }

    private static bool VolumeIDsTrusted(HostRoot host, bool readOnly)
    {
        if (OperatingSystem.IsWindows())
        {
            // caps_ids_windows.go: NTFS and ReFS keep 128-bit ids.
            return true;
        }
        if (HostSys.Darwin)
        {
            // caps_ids_darwin.go: APFS only.
            return HostSys.DarwinFsTypeName(host.RootFD, out string typ) == Errno.NOERRNO && typ == "apfs";
        }
        switch ((ulong)host.FsType() & 0xffffffff)
        {
            case 0x4d44 or 0x2011bab0 or 0x5346544e or 0x7366746e or 0x6969 or 0x517b or 0xfe534d42 or 0xff534d42 or 0x65735546 or 0x01021997:
                return false;
        }
        return readOnly || NoRepeatedKeys(host);
    }

    private static bool NoRepeatedKeys(HostRoot host)
    {
        string name = $"{EphemeralTmpPrefix}probe.{Environment.ProcessId:x}.{DateTime.UtcNow.Ticks:x}";
        var seen = new HashSet<FileKey>();
        for (int i = 0; i < 64; i++)
        {
            if (CreateProbeFile(host, name, out int fd) != Errno.NOERRNO)
            {
                return true;
            }
            Errno err = host.Fstat(fd, out HostInfo info);
            RemoveProbe(host, fd, name);
            if (err != Errno.NOERRNO)
            {
                return true;
            }
            if (!seen.Add(info.Fid))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Validates and cleans a workspace-relative path (Go: CleanRelativePath).</summary>
    public static Errno CleanRelativePath(string rel, out string cleaned)
    {
        cleaned = ".";
        if (HostRoot.SeparatorIsBackslash)
        {
            rel = rel.Replace('\\', '/');
        }
        if (rel.StartsWith('/'))
        {
            rel = rel[1..];
        }
        if (rel.Length == 0 || rel == ".")
        {
            return Errno.NOERRNO;
        }
        foreach (string part in rel.Split('/'))
        {
            if (part == "..")
            {
                return ErrPathTraversal;
            }
        }
        string c = GoPath.Clean(rel);
        if (c == ".." || c.StartsWith("../", StringComparison.Ordinal) || c.StartsWith('/'))
        {
            return ErrPathTraversal;
        }
        cleaned = c;
        return Errno.NOERRNO;
    }

    internal static (string Parent, string Name) SplitParent(string rel)
    {
        int i = rel.LastIndexOf('/');
        return i < 0 ? (".", rel) : (rel[..i], rel[(i + 1)..]);
    }

    internal static string JoinRelPath(string parentRel, string comp) =>
        parentRel.Length == 0 || parentRel == "." ? comp : parentRel + "/" + comp;

    internal static bool IsMetaTempName(string rel)
    {
        if (rel.Contains('/'))
        {
            return false;
        }
        if (string.Equals(rel, MetaTempName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        return rel.Length >= MetaTempPrefix.Length && string.Equals(rel[..MetaTempPrefix.Length], MetaTempPrefix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// isReservedPath (the method): the metadata names are hidden only when
    /// the metadata lives in the workspace root.
    /// </summary>
    internal bool IsReservedPath(string rel) => !_externalMeta && !_ignoreMeta && IsReservedName(rel);

    /// <summary>isReservedPath (the function): the hidden metadata files, ignoring case.</summary>
    internal static bool IsReservedName(string rel) =>
        string.Equals(rel, MetaFileName, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(rel, MetaLockFileName, StringComparison.OrdinalIgnoreCase) ||
        IsMetaTempName(rel);

    /// <summary>isEphemeralName: internal host files that listings hide.</summary>
    internal static bool IsEphemeralName(string name) =>
        name.StartsWith(EphemeralTmpPrefix, StringComparison.Ordinal) ||
        name.StartsWith(EphemeralSwapPrefix, StringComparison.Ordinal) ||
        name.StartsWith(UnlinkedTmpPrefix, StringComparison.Ordinal);

    /// <summary>specialFileType (special_node.go).</summary>
    internal static uint SpecialFileType(uint mode)
    {
        uint t = mode & Linux.S_IFMT;
        return t is Linux.S_IFSOCK or Linux.S_IFIFO or Linux.S_IFCHR or Linux.S_IFBLK ? t : 0;
    }

    /// <summary>placeholderType: a socket, FIFO, or device record over an empty regular file.</summary>
    internal static uint PlaceholderType(in HostInfo info, in POSIXAttr m) =>
        info.Kind != HostKind.Regular || info.Size != 0 ? 0 : SpecialFileType(m.Mode);

    internal static ulong PackRdev(uint major, uint minor) => ((ulong)major << 32) | minor;

    internal static (uint Major, uint Minor) UnpackRdev(ulong rdev) => ((uint)(rdev >> 32), (uint)rdev);

    // --- Pins (dirpin.go) ---

    internal Errno AcquirePin(string rel, out DirPin? pin)
    {
        lock (_pinMu)
        {
            return AcquirePinLocked(rel, false, out pin);
        }
    }

    internal Errno AcquireFreshPin(string rel, out DirPin? pin)
    {
        lock (_pinMu)
        {
            return AcquirePinLocked(rel, true, out pin);
        }
    }

    private Errno AcquirePinLocked(string rel, bool fresh, out DirPin? pin)
    {
        pin = null;
        if (_pinsClosed)
        {
            return ErrClosed;
        }
        if (rel == ".")
        {
            pin = RootPin;
            return Errno.NOERRNO;
        }
        long now = NowNano();
        DirPin? p = _pins.GetValueOrDefault(rel);
        if (!fresh && p is not null && now - p.CheckedAt < CacheTTL)
        {
            p.Refs++;
            p.LastUse = now;
            TouchPinLocked(p);
            pin = p;
            return Errno.NOERRNO;
        }
        (string parentRel, string name) = SplitParent(rel);
        Errno err = AcquirePinLocked(parentRel, fresh, out DirPin? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        p = _pins.GetValueOrDefault(rel);
        if (p is not null && !p.Retired)
        {
            if (PinStillNamedLocked(parentRel, parent!, name, p))
            {
                ReleasePinLocked(parent!);
                p.CheckedAt = now;
                p.Refs++;
                p.LastUse = now;
                TouchPinLocked(p);
                pin = p;
                return Errno.NOERRNO;
            }
            RetireSubtreeLocked(rel);
        }
        err = OpenDirNamed(parentRel, parent!, name, out int h, out HostInfo info);
        ReleasePinLocked(parent!);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (info.Kind != HostKind.Dir)
        {
            Host.CloseDir(h);
            return ErrNotDir;
        }
        EvictPinsLocked();
        p = new DirPin { H = h, Id = info.Id, Key = PinKey(info), Refs = 1, LastUse = now, CheckedAt = now, Rel = rel };
        _pins[rel] = p;
        PushPinFrontLocked(p);
        ArmSweepLocked();
        pin = p;
        return Errno.NOERRNO;
    }

    private bool PinStillNamedLocked(string parentRel, DirPin parent, string name, DirPin p)
    {
        Errno err = LocateIn(parentRel, name, parent, out HostProbe probe);
        return err == Errno.NOERRNO && probe.Found && !probe.Hidden && probe.Info.Kind == HostKind.Dir && probe.Info.Id == p.Id;
    }

    /// <summary>A statLeaf that opens the directory, keeping the last handle it opened (Go: openDirNamed's closure).</summary>
    private struct OpenDirLeaf(HostRoot host, int dir) : IStatLeaf
    {
        public int H = -1;

        public Errno Stat(string leaf, out HostInfo info)
        {
            Close();
            Errno err = host.OpenDirAt(dir, leaf, out int oh, out info);
            if (err == Errno.NOERRNO)
            {
                H = oh;
            }
            return err;
        }

        public void Close()
        {
            if (H >= 0)
            {
                HostRoot.Ignore(host.CloseDir(H));
                H = -1;
            }
        }
    }

    /// <summary>
    /// openDirNamed: opens the directory name of parentRel through parent. It
    /// resolves the stored host name and fails when the host stores the
    /// directory under another case or form.
    /// </summary>
    private Errno OpenDirNamed(string parentRel, DirPin parent, string name, out int h, out HostInfo info)
    {
        h = -1;
        info = default;
        var open = new OpenDirLeaf(Host, parent.H);
        Errno err = LocateIn(parentRel, name, parent, ref open, out HostProbe probe);
        if (err != Errno.NOERRNO)
        {
            open.Close();
            return err;
        }
        if (!probe.Found || probe.Hidden)
        {
            open.Close();
            return probe.MissingError();
        }
        h = open.H;
        info = probe.Info;
        return Errno.NOERRNO;
    }

    /// <summary>holdPin: takes a reference on a cached pin without a host call, or returns null.</summary>
    internal DirPin? HoldPin(string rel)
    {
        lock (_pinMu)
        {
            if (_pinsClosed)
            {
                return null;
            }
            if (rel == ".")
            {
                return RootPin;
            }
            DirPin? p = _pins.GetValueOrDefault(rel);
            if (p is not null)
            {
                p.Refs++;
            }
            return p;
        }
    }

    internal void ReleasePin(DirPin p)
    {
        lock (_pinMu)
        {
            ReleasePinLocked(p);
        }
    }

    private void ReleasePinLocked(DirPin p)
    {
        if (p.Root)
        {
            return;
        }
        p.Refs--;
        if (p.Refs == 0 && p.Retired && !p.Closed)
        {
            p.Closed = true;
            Host.CloseDir(p.H);
        }
    }

    private Errno RetirePinLocked(string rel, DirPin p)
    {
        if (_pins.TryGetValue(rel, out DirPin? cur) && ReferenceEquals(cur, p))
        {
            _pins.Remove(rel);
        }
        UnlinkPinLocked(p);
        p.Retired = true;
        if (p.Refs == 0 && !p.Closed)
        {
            p.Closed = true;
            return Host.CloseDir(p.H);
        }
        return Errno.NOERRNO;
    }

    private void PushPinFrontLocked(DirPin p)
    {
        p.LruPrev = null;
        p.LruNext = _pinHead;
        if (_pinHead is not null)
        {
            _pinHead.LruPrev = p;
        }
        else
        {
            _pinTail = p;
        }
        _pinHead = p;
    }

    private void TouchPinLocked(DirPin p)
    {
        if (ReferenceEquals(_pinHead, p))
        {
            return;
        }
        UnlinkPinLocked(p);
        PushPinFrontLocked(p);
    }

    private void UnlinkPinLocked(DirPin p)
    {
        if (p.LruPrev is not null)
        {
            p.LruPrev.LruNext = p.LruNext;
        }
        else if (ReferenceEquals(_pinHead, p))
        {
            _pinHead = p.LruNext;
        }
        if (p.LruNext is not null)
        {
            p.LruNext.LruPrev = p.LruPrev;
        }
        else if (ReferenceEquals(_pinTail, p))
        {
            _pinTail = p.LruPrev;
        }
        p.LruPrev = null;
        p.LruNext = null;
    }

    /// <summary>closeSubtreeHandlesLocked: retires the pins of rel and below.</summary>
    internal void CloseSubtreeHandlesLocked(string rel)
    {
        WatchQuiesce(rel);
        lock (_pinMu)
        {
            RetireSubtreeLocked(rel);
        }
    }

    private void RetireSubtreeLocked(string rel)
    {
        string prefix = rel + "/";
        foreach ((string k, DirPin p) in _pins.ToArray())
        {
            if (rel == "." || k == rel || k.StartsWith(prefix, StringComparison.Ordinal))
            {
                RetirePinLocked(k, p);
            }
        }
    }

    /// <summary>checkPin: retires a stale pin after a lookup.</summary>
    internal void CheckPin(string rel, HostID id, bool isDir)
    {
        lock (_pinMu)
        {
            DirPin? p = _pins.GetValueOrDefault(rel);
            if (p is null)
            {
                return;
            }
            if (!isDir || p.Id != id)
            {
                RetireSubtreeLocked(rel);
            }
            else
            {
                p.CheckedAt = NowNano();
            }
        }
    }

    private void EvictPinsLocked()
    {
        while (_pins.Count >= MaxDirPins)
        {
            DirPin? victim = null;
            for (DirPin? p = _pinTail; p is not null; p = p.LruPrev)
            {
                if (p.Refs == 0)
                {
                    victim = p;
                    break;
                }
            }
            if (victim is null)
            {
                return;
            }
            RetirePinLocked(victim.Rel, victim);
        }
    }

    // pinIdleTime: an idle pin closes after five seconds, so a host process
    // without POSIX delete semantics can remove its directory.
    private const long PinIdleTime = 5_000_000_000;
    private bool _sweepArmed;
    private Timer? _sweepTimer;

    // armSweepLocked: schedules one SweepPins call when none is pending. Callers hold pinMu.
    private void ArmSweepLocked()
    {
        if (_sweepArmed || _pinsClosed)
        {
            return;
        }
        _sweepArmed = true;
        _sweepTimer ??= new Timer(static s => ((Workspace)s!).SweepPins(), this, Timeout.Infinite, Timeout.Infinite);
        _sweepTimer.Change(PinIdleTime / 1_000_000, Timeout.Infinite);
    }

    /// <summary>sweepPins: closes the pins that nobody used for pinIdleTime, and re-arms while pins remain.</summary>
    internal void SweepPins()
    {
        lock (_pinMu)
        {
            _sweepArmed = false;
            if (_pinsClosed)
            {
                return;
            }
            long now = NowNano();
            foreach ((string k, DirPin p) in _pins.ToArray())
            {
                if (p.Refs == 0 && now - p.LastUse >= PinIdleTime)
                {
                    RetirePinLocked(k, p);
                }
            }
            if (_pins.Count > 0)
            {
                ArmSweepLocked();
            }
        }
    }

    /// <summary>The number of pinned directories, for tests.</summary>
    internal int PinCount()
    {
        lock (_pinMu)
        {
            return _pins.Count;
        }
    }

    private Errno ClosePins()
    {
        lock (_pinMu)
        {
            _pinsClosed = true;
            _sweepTimer?.Dispose();
            Errno first = Errno.NOERRNO;
            foreach ((string k, DirPin p) in _pins.ToArray())
            {
                Errno err = RetirePinLocked(k, p);
                if (first == Errno.NOERRNO)
                {
                    first = err;
                }
            }
            return first;
        }
    }

    internal Errno ParentPinLocked(string rel, out DirPin? pin) => AcquirePin(SplitParent(rel).Parent, out pin);

    internal Errno ParentFreshPinLocked(string rel, out DirPin? pin) => AcquireFreshPin(SplitParent(rel).Parent, out pin);

    // --- Names (names.go; see Names.cs) ---

    /// <summary>
    /// locateLocked: finds the host entry of rel through the pinned handle of
    /// its directory. A missing directory fails like a missing entry. Callers hold Mu.
    /// </summary>
    internal Errno LocateLocked(string rel, out HostProbe probe)
    {
        (string parent, string name) = SplitParent(rel);
        Errno err = AcquirePin(parent, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            probe = default;
            if (!IsNotExist(err))
            {
                return err;
            }
            // A missing directory holds no entry.
            Errno lerr = HostLeaf(parent, name, out string leaf);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            probe = new HostProbe { Collided = err == ErrNameMismatch, Create = leaf, Err = err, Leaf = "", Occupant = "" };
            return Errno.NOERRNO;
        }
        try
        {
            return LocateIn(parent, name, pin!, out probe);
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    // --- Keys (meta_keys.go) ---

    internal FileKey StoredID(FileKey k) => k.Dev == _rootDev ? k with { Dev = 0 } : k;

    internal FileKey RawID(FileKey k) => k.Dev == 0 ? k with { Dev = _rootDev } : k;

    internal static bool HasIdentity(in HostInfo info) => info.FidOK && !info.Fid.IsZero;

    internal RecKey KeyOf(string rel, in HostInfo info) =>
        PathKeys || !HasIdentity(info) ? RecKey.OfPath(rel) : RecKey.OfInode(StoredID(info.Fid));

    internal RecKey DirKeyOf(DirPin pin, string rel) =>
        PathKeys || pin.Key.IsZero ? RecKey.OfPath(rel) : RecKey.OfInode(pin.Key);

    internal Errno NameKeyLocked(string rel, out RecKey key)
    {
        (string parent, string name) = SplitParent(rel);
        if (PathKeys)
        {
            key = new RecKey(RecKind.PathName, default, parent, name);
            return Errno.NOERRNO;
        }
        Errno err = ParentPinLocked(rel, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            key = default;
            return err;
        }
        try
        {
            key = DirKeyOf(pin!, parent).WithName(name);
            return Errno.NOERRNO;
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    internal (RecKey Key, Rec? Rec) VirtualAtLocked(string rel)
    {
        if (!Meta.HasNames())
        {
            return (default, null);
        }
        if (NameKeyLocked(rel, out RecKey k) != Errno.NOERRNO)
        {
            return (default, null);
        }
        return (k, Meta.Get(k));
    }

    internal (RecKey Key, Rec? Rec) VirtualIn(DirPin pin, string parentRel, string name)
    {
        if (!Meta.HasNames())
        {
            return (default, null);
        }
        RecKey k = DirKeyOf(pin, parentRel).WithName(name);
        return (k, Meta.Get(k));
    }

    internal Rec? RecOf(string rel, in HostInfo info) => RecOfGone(rel, info, default);

    internal Rec? RecOfGone(string rel, in HostInfo info, RecKey gone)
    {
        RecKey k = KeyOf(rel, info);
        Rec? r = Meta.Get(k);
        if (r is not null)
        {
            if (!k.IsPath && (r.Hint != rel || r.Parent.IsZero) && info.Nlink <= 1)
            {
                (FileKey parent, string leaf) = LocOf(rel);
                if (!parent.IsZero)
                {
                    Meta.SetLoc(k, r, rel, parent, leaf);
                }
            }
            return r;
        }
        return k.IsPath ? null : Adopt(rel, k, info, gone);
    }

    internal (FileKey Parent, string Leaf) LocOf(string rel)
    {
        (string dir, string leaf) = SplitParent(rel);
        if (AcquirePin(dir, out DirPin? pin) != Errno.NOERRNO)
        {
            return (default, leaf);
        }
        try
        {
            return (pin!.Key, leaf);
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    // adopt: a host process replaced the file under a recorded name.
    private Rec? Adopt(string rel, RecKey k, in HostInfo info, RecKey gone)
    {
        if (_readOnly || k.Kind != RecKind.Inode || (info.Kind != HostKind.Regular && info.Kind != HostKind.Dir))
        {
            return null;
        }
        (FileKey parent, string leaf) = LocOf(rel);
        if (parent.IsZero)
        {
            return null;
        }
        (RecKey oldKey, Rec? old) = Meta.ByLeaf(parent, leaf);
        if (old is null || oldKey == k || oldKey.Id.Dev != k.Id.Dev)
        {
            return null;
        }
        if (((old.Attr.Mode & Linux.S_IFMT) == Linux.S_IFDIR) != (info.Kind == HostKind.Dir))
        {
            return null;
        }
        if (info.Nlink > 1)
        {
            return null;
        }
        if (oldKey.Id.Btime != 0 && k.Id.Btime != 0 && k.Id.Btime < oldKey.Id.Btime)
        {
            return null;
        }
        if (oldKey != gone)
        {
            (bool alive, string where) = RecordFileExists(oldKey, rel);
            if (alive)
            {
                if (where.Length != 0)
                {
                    Meta.SetLoc(oldKey, old, where, old.Parent, old.Leaf);
                }
                return null;
            }
        }
        Rec adopted = old.WithLoc(rel, parent, leaf);
        adopted.Attr.Mode &= ~(uint)(Linux.S_ISUID | Linux.S_ISGID);
        RekeyLocked(oldKey, k, adopted, rel);
        return adopted;
    }

    private void RekeyLocked(RecKey oldKey, RecKey newKey, Rec r, string rel)
    {
        Meta.Del(oldKey);
        Meta.Put(newKey, r);
        if ((r.Attr.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
        {
            return;
        }
        foreach (string name in Meta.KidsOf(oldKey))
        {
            RecKey from = oldKey.WithName(name);
            Rec? kid = Meta.Get(from);
            if (kid is not null)
            {
                Meta.Del(from);
                Meta.Put(newKey.WithName(name), kid);
            }
        }
        lock (_pinMu)
        {
            RetireSubtreeLocked(rel);
        }
    }

    // recordFileExists, with dirInoNames (dirinos.go) as a plain listing.
    private (bool Alive, string Where) RecordFileExists(RecKey key, string rel)
    {
        if (Caps.ExistsByID)
        {
            Errno ferr = Host.ExistsByID(RawID(key.Id), out bool found);
            return (found || ferr != Errno.NOERRNO, "");
        }
        string parent = SplitParent(rel).Parent;
        if (AcquirePin(parent, out DirPin? pin) != Errno.NOERRNO)
        {
            return (true, "");
        }
        try
        {
            if (Host.ReadDirAt(pin!.H, out List<HostDirEntry> entries) != Errno.NOERRNO)
            {
                return (true, "");
            }
            string? name = null;
            foreach (HostDirEntry e in entries)
            {
                if (e.Ino == key.Id.Ino)
                {
                    name = e.Name;
                }
            }
            if (name is null)
            {
                return (false, "");
            }
            string guest = Codec.ToGuest(name);
            Errno err = Host.LstatAt(pin.H, name, out HostInfo info);
            if (IsGone(err))
            {
                return (false, "");
            }
            if (err != Errno.NOERRNO || !HasIdentity(info))
            {
                return (true, JoinRelPath(parent, guest));
            }
            if (StoredID(info.Fid) != key.Id)
            {
                return (false, "");
            }
            return (true, JoinRelPath(parent, guest));
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    internal void PutRec(RecKey k, POSIXAttr attr, string hint)
    {
        if (_ignoreMeta)
        {
            return;
        }
        var r = new Rec { Attr = attr, Hint = hint };
        if (k.Kind == RecKind.Inode)
        {
            (r.Parent, r.Leaf) = LocOf(hint);
        }
        Meta.Put(k, r);
    }

    internal Errno CheckMetaRoom(RecKey k) =>
        _ignoreMeta || Meta.MemBytes() < _maxMetaBytes || (k != default && Meta.Has(k)) ? Errno.NOERRNO : ErrMetaFull;

    internal Errno CheckMetaRoomBytes(long extra) =>
        _ignoreMeta || extra <= 0 || Meta.MemBytes() + extra <= _maxMetaBytes ? Errno.NOERRNO : ErrMetaFull;

    private FileKey PinKey(in HostInfo info) => PathKeys || !HasIdentity(info) ? default : StoredID(info.Fid);

    // --- Lookup (workspace_lookup.go) ---

    internal static uint DefaultPerm(in HostInfo info) => info.Perm & 0xFFF;

    /// <summary>effectiveAttr: the record over the host metadata; the type always comes from the host.</summary>
    private POSIXAttr EffectiveAttr(string rel, in HostInfo info)
    {
        uint typ = info.Kind == HostKind.Dir ? (uint)Linux.S_IFDIR : Linux.S_IFREG;
        if (PermModeValue == PermHost)
        {
            return new POSIXAttr { Mode = typ | DefaultPerm(info), UID = info.Uid, GID = info.Gid };
        }
        RecKey key = KeyOf(rel, info);
        Rec? r = RecOf(rel, info);
        if (r is not null)
        {
            POSIXAttr m = r.Attr;
            var a = new POSIXAttr { Mode = typ | (m.Mode & 0xFFF), UID = m.UID, GID = m.GID, Mtime = m.Mtime, Ctime = m.Ctime, Xattrs = m.Xattrs };
            uint st = PlaceholderType(info, m);
            if (st != 0)
            {
                a.Mode = st | (m.Mode & 0xFFF);
                a.Rdev = m.Rdev;
            }
            if (DirTimes.TryGetValue(key, out long t) && t > 0)
            {
                a.Mtime = Math.Max(a.Mtime, t);
                a.Ctime = Math.Max(a.Ctime, t);
            }
            return a;
        }
        var d = new POSIXAttr { Mode = typ | DefaultPerm(info) };
        if (DirTimes.TryGetValue(key, out long dt) && dt > 0)
        {
            d.Mtime = dt;
            d.Ctime = dt;
        }
        return d;
    }

    /// <summary>touchDirLocked: a virtual symlink changed in dir without a host mutation.</summary>
    internal void TouchDirLocked(string dir, long now)
    {
        if (AcquirePin(dir, out DirPin? pin) != Errno.NOERRNO)
        {
            return;
        }
        try
        {
            RecKey key = DirKeyOf(pin!, dir);
            Rec? r = Meta.Get(key);
            if (r is not null)
            {
                var next = new Rec { Attr = r.Attr, Hint = r.Hint, Parent = r.Parent, Leaf = r.Leaf };
                next.Attr.Mtime = now;
                next.Attr.Ctime = now;
                Meta.Put(key, next);
                return;
            }
            DirTimes[key] = now;
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    internal Errno LookupLocked(string rel, out Entry e) => LookupProbeLocked(rel, out e, out _);

    internal Errno LookupProbeLocked(string rel, out Entry e, out HostProbe probe)
    {
        e = default;
        probe = default;
        if (Closed)
        {
            return ErrClosed;
        }
        if (IsReservedPath(rel) || (_single.Length != 0 && rel != "."))
        {
            return ErrNotExist;
        }
        (RecKey k, Rec? r) = VirtualAtLocked(rel);
        if (r is not null)
        {
            e = VirtualEntry(k, r);
            return Errno.NOERRNO;
        }
        Errno err;
        if (rel == ".")
        {
            err = Host.Lstat(rel, out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            probe = new HostProbe { Found = true, Info = info, Leaf = "", Occupant = "", Create = "" };
            return EntryFromInfo(rel, info, out e);
        }
        err = LocateLocked(rel, out probe);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!probe.Found || probe.Hidden)
        {
            return probe.MissingError();
        }
        return EntryFromInfo(rel, probe.Info, out e);
    }

    internal POSIXAttr EffectiveSymlinkAttr(string rel, in HostInfo info, string target)
    {
        var a = new POSIXAttr { Mode = Linux.S_IFLNK | 0x1FF, Symlink = target };
        if (PermModeValue == PermHost)
        {
            a.UID = info.Uid;
            a.GID = info.Gid;
            return a;
        }
        Rec? r = RecOf(rel, info);
        if (r is not null)
        {
            a.UID = r.Attr.UID;
            a.GID = r.Attr.GID;
            a.Ctime = r.Attr.Ctime;
            a.Xattrs = r.Attr.Xattrs;
        }
        return a;
    }

    internal Errno EntryFromInfo(string rel, in HostInfo info, out Entry e) => EntryFromInfoAt(rel, "", null, info, out e);

    internal Errno EntryFromInfoAt(string rel, string leaf, DirPin? pin, HostInfo info, out Entry e)
    {
        e = default;
        switch (info.Kind)
        {
            case HostKind.Dir:
            case HostKind.Regular:
            {
                POSIXAttr attr = EffectiveAttr(rel, info);
                if (SpecialFileType(attr.Mode) != 0)
                {
                    info.Kind = HostKind.Special;
                    info.Size = 0;
                    info.Blocks = 0;
                }
                e = new Entry { Attr = attr, Info = info, Key = KeyOf(rel, info) };
                return Errno.NOERRNO;
            }
            case HostKind.Symlink:
            {
                string target;
                Errno err;
                if (pin is not null && leaf.Length != 0)
                {
                    err = Host.ReadlinkAt(pin.H, leaf, out target);
                }
                else
                {
                    target = "";
                    err = HostPath(rel, out string hostRel);
                    if (err == Errno.NOERRNO)
                    {
                        err = Host.Readlink(hostRel, out target);
                    }
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!HostSymlinkVisible(rel, target))
                {
                    return ErrPathTraversal;
                }
                e = new Entry { Attr = EffectiveSymlinkAttr(rel, info, target), Info = info, Key = KeyOf(rel, info) };
                return Errno.NOERRNO;
            }
            default:
                return ErrPathTraversal;
        }
    }

    internal static Entry VirtualEntry(RecKey k, Rec r)
    {
        POSIXAttr m = r.Attr;
        return new Entry
        {
            Attr = m,
            Virtual = true,
            Key = k,
            Info = new HostInfo
            {
                Kind = HostKind.Symlink,
                Size = m.Symlink.Length,
                Nlink = 1,
                Perm = 0x1FF,
                Atime = m.Atime,
                Mtime = m.Mtime,
                Ctime = m.Ctime,
                Btime = m.Ctime,
            },
        };
    }

    internal Errno Lookup(string rel, out Entry e)
    {
        MaybeRefreshMeta(true);
        Mu.RLock();
        try
        {
            return LookupLocked(rel, out e);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>lookupInStat: one name in a pinned directory. cached uses AT_STATX_DONT_SYNC in Go; the port stats normally.</summary>
    internal Errno LookupIn(string parentRel, string name, out Entry e)
    {
        MaybeRefreshMeta(false);
        e = default;
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return ErrClosed;
            }
            string rel = JoinRelPath(parentRel, name);
            if (IsReservedPath(rel))
            {
                return ErrNotExist;
            }
            Errno err = AcquirePin(parentRel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                (RecKey k, Rec? r) = VirtualIn(pin!, parentRel, name);
                if (r is not null)
                {
                    e = VirtualEntry(k, r);
                    return Errno.NOERRNO;
                }
                err = LocateIn(parentRel, name, pin!, out HostProbe p);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!p.Found || p.Hidden)
                {
                    CheckPin(rel, default, false);
                    return p.MissingError();
                }
                CheckPin(rel, p.Info.Id, p.Info.Kind == HostKind.Dir);
                return EntryFromInfoAt(rel, p.Leaf, pin, p.Info, out e);
            }
            finally
            {
                ReleasePin(pin!);
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal Errno LookupPath(string rel, out Entry e)
    {
        if (rel == ".")
        {
            return Lookup(rel, out e);
        }
        (string parent, string name) = SplitParent(rel);
        return LookupIn(parent, name, out e);
    }

    /// <summary>listDir: the visible children of rel, host entries and virtual symlinks, sorted by name.</summary>
    internal Errno ListDir(string rel, out List<DirListing> listing)
    {
        MaybeRefreshMeta(false);
        Mu.RLock();
        try
        {
            return ListDirLocked(rel, out listing, out _);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal Errno ListDirLocked(string rel, out List<DirListing> listing, out List<string> clutter)
    {
        listing = [];
        clutter = [];
        if (Closed)
        {
            return ErrClosed;
        }
        Errno err = HostPath(rel, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = AcquirePin(rel, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            RecKey dirKey = DirKeyOf(pin!, rel);
            err = Host.ReadDirAt(pin!.H, out List<HostDirEntry> entries);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var byName = new Dictionary<string, DirListing>(StringComparer.Ordinal);
            foreach (HostDirEntry e in entries)
            {
                if (!ClassifyDirEntryLocked(pin, rel, dirKey, e, out DirListing l, out bool isClutter))
                {
                    if (isClutter)
                    {
                        clutter.Add(e.Name);
                    }
                    continue;
                }
                if (byName.TryGetValue(l.Name, out DirListing old) && old.Leaf == l.Name)
                {
                    // Two host names show as one guest name. The plain name wins.
                    continue;
                }
                if (l.Name != e.Name)
                {
                    SetAlt(rel, l.Name, e.Name);
                }
                byName[l.Name] = l;
            }
            foreach (string name in Meta.KidsOf(dirKey))
            {
                byName[name] = new DirListing { Name = name, Kind = HostKind.Symlink, Virtual = true, Leaf = "" };
            }
            listing = [.. byName.Values];
            listing.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
            return Errno.NOERRNO;
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    private bool ClassifyDirEntryLocked(DirPin pin, string rel, RecKey dirKey, HostDirEntry e, out DirListing listing, out bool isClutter)
    {
        listing = default;
        isClutter = false;
        if (rel == "." && IsReservedPath(e.Name))
        {
            return false;
        }
        if (e.Kind == HostKind.Other || HiddenByName(e.Name))
        {
            // An internal file has no owner while the guest sees an empty
            // directory, so the removal of the directory unlinks it.
            isClutter = e.Kind == HostKind.Regular && IsEphemeralName(e.Name);
            return false;
        }
        if (Clutter.Candidate(e.Name))
        {
            var info = new HostInfo { Kind = e.Kind };
            if (e.Kind == HostKind.Regular && (Clutter.NeedsContent(e.Name) || !PathKeys))
            {
                if (Host.LstatAt(pin.H, e.Name, out info) != Errno.NOERRNO)
                {
                    return false;
                }
            }
            if (IsClutterLocked(rel, e.Name, info))
            {
                isClutter = true;
                return false;
            }
        }
        string guest = ListName(rel, e.Name);
        if (e.Kind == HostKind.Symlink)
        {
            if (Meta.Has(dirKey.WithName(guest)))
            {
                return false;
            }
            // SymlinkHost shows every host link, so the listing needs no target.
            if (SymlinkModeValue != SymlinkHost)
            {
                string full = JoinRelPath(rel, guest);
                if (Host.ReadlinkAt(pin.H, e.Name, out string target) != Errno.NOERRNO || !HostSymlinkVisible(full, target))
                {
                    return false;
                }
            }
        }
        listing = new DirListing { Name = guest, Kind = e.Kind, Ino = e.Ino, Leaf = e.Name };
        if (e.Kind == HostKind.Regular)
        {
            listing.Special = PlaceholderOfLocked(pin, rel, guest, e);
        }
        return true;
    }

    private uint PlaceholderOfLocked(DirPin pin, string rel, string guest, HostDirEntry e)
    {
        Rec? r = Meta.Get(RecKey.OfPath(JoinRelPath(rel, guest)));
        if (r is not null)
        {
            return SpecialFileType(r.Attr.Mode);
        }
        if (PathKeys || e.Ino == 0 || !Meta.HasSpecialIno(e.Ino))
        {
            return 0;
        }
        if (Host.LstatAt(pin.H, e.Name, out HostInfo info) != Errno.NOERRNO || !HasIdentity(info))
        {
            return 0;
        }
        r = Meta.Get(KeyOf("", info));
        return r is not null ? PlaceholderType(info, r.Attr) : 0;
    }

    /// <summary>purgeEmptyDirLocked: fails with errNotEmpty when rel has visible entries, and removes hidden clutter.</summary>
    internal Errno PurgeEmptyDirLocked(string rel, string hostDir)
    {
        Errno err = ListDirLocked(rel, out List<DirListing> visible, out List<string> clutter);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (visible.Count > 0)
        {
            return ErrNotEmpty;
        }
        foreach (string leaf in clutter)
        {
            err = Host.Unlink(HostChild(hostDir, leaf));
            if (err != Errno.NOERRNO && !IsGone(err))
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>statfs: the capacity of the host volume.</summary>
    internal Errno StatFS(out Statfs st)
    {
        st = default;
        Errno err = Host.Statfs(out HostVolume v);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        st = new Statfs
        {
            Type = 0x686f7374,
            BlockSize = (long)v.BlockSize,
            FragmentSize = (long)v.BlockSize,
            Blocks = v.Blocks,
            BlocksFree = v.Free,
            BlocksAvailable = v.Avail,
            Files = v.Files,
            FilesFree = v.FilesFree,
            NameLength = (ulong)MaxFilenameLen,
        };
        if (_readOnly)
        {
            st.Flags |= Linux.ST_RDONLY;
        }
        return Errno.NOERRNO;
    }

    internal static bool IsX64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;
}
