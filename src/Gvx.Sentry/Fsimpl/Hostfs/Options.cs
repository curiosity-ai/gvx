// Port of pkg/sentry/fsimpl/hostfs hostfs.go (OpenOptions, workspaceOptions,
// the MetaDir checks), perm_mode.go, the mode parser of symlink_rules.go,
// single_file.go (splitSingleFile), and ro_cache.go.

using Gvx.Abi;
using Gvx.Interop;
using HostLock = System.Threading.Lock;

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The options of Workspace.TryOpenWorkspace (Go: OpenOptions; renamed because vfs has an OpenOptions).</summary>
public sealed class WorkspaceOpenOptions
{
    /// <summary>Mounts the workspace read-only without writing metadata.</summary>
    public bool ReadOnly;

    /// <summary>Skips loading, hiding, locking, and polling .gvx_meta. Requires ReadOnly.</summary>
    public bool IgnoreMeta;

    /// <summary>The host directory that holds .gvx_meta and its lock, or empty for the workspace root.</summary>
    public string MetaDir = "";

    /// <summary>"virtual" (the default), "contained", or "host".</summary>
    public string SymlinkMode = "";

    /// <summary>"virtual" (the default) or "host".</summary>
    public string PermMode = "";

    /// <summary>Keeps unlinked ephemeral backing files for a restore.</summary>
    public bool RestoreMode;
}

/// <summary>The internal open options that tests use (Go: workspaceOptions).</summary>
internal sealed class WorkspaceOptions
{
    public long Coalesce = Workspace.DefaultCoalesceWindow;
    public Func<long>? Clock;
    public WorkspaceCaps? Caps;
    public string HostOS = "";
    public long MaxMetaBytes;
    public bool NoOrphanGC;
    public int OrphanDirsPerStep;
    public bool PathKeys;

    /// <summary>Counts directory links on every host, as hostfs does on NTFS.</summary>
    public bool CountDirLinks;
    public int JournalSlack;
    public bool RestoreMode;
    public string MetaDir = "";
    public bool MetaDirResolved;
    public string SymlinkMode = "";
    public string PermMode = "";
    public bool IgnoreMeta;

    /// <summary>Replaces the host backend with a wrapper (Go: wrapHost). Tests use it to model another volume.</summary>
    public Func<HostRoot, HostRoot>? WrapHost;
}

/// <summary>Host path helpers for the checks that run before the root is pinned.</summary>
internal static class HostPaths
{
    /// <summary>The NUL-terminated bytes of a host path (one char per byte above U+00FF is UTF-8).</summary>
    public static byte[] CPath(string p) => System.Text.Encoding.UTF8.GetBytes(p + "\0");

    /// <summary>os.Stat: the mode of p after links.</summary>
    public static bool StatFollow(string p, out uint mode) => Stat(p, 0, out mode, out _, out _);

    private static bool Stat(string p, int flags, out uint mode, out ulong dev, out ulong ino)
    {
        mode = 0;
        dev = ino = 0;
        if (HostSys.StatPath(CPath(p), (flags & 0x100) == 0, out HostInfo info) != Errno.NOERRNO)
        {
            return false;
        }
        mode = info.Perm | info.Kind switch
        {
            HostKind.Regular => (uint)Linux.S_IFREG,
            HostKind.Dir => (uint)Linux.S_IFDIR,
            HostKind.Symlink => (uint)Linux.S_IFLNK,
            _ => 0u,
        };
        dev = info.Id.Dev;
        ino = info.Id.Ino;
        return true;
    }

    /// <summary>os.SameFile of two os.Stat results.</summary>
    private static bool StatID(string p, out (ulong Dev, ulong Ino) id)
    {
        bool ok = Stat(p, 0, out _, out ulong dev, out ulong ino);
        id = (dev, ino);
        return ok;
    }

    /// <summary>filepath.EvalSymlinks: resolves every link of p; false when a component is missing.</summary>
    public static bool EvalSymlinks(string p, out string resolved)
    {
        if (OperatingSystem.IsWindows())
        {
            return EvalSymlinksWindows(p, out resolved);
        }
        resolved = "";
        string abs = p;
        bool rooted = abs.StartsWith('/');
        var stack = new List<string>();
        var todo = new Queue<string>(abs.Split('/', StringSplitOptions.RemoveEmptyEntries));
        int links = 0;
        while (todo.Count > 0)
        {
            string comp = todo.Dequeue();
            if (comp == ".")
            {
                continue;
            }
            if (comp == "..")
            {
                if (stack.Count > 0 && stack[^1] != "..")
                {
                    stack.RemoveAt(stack.Count - 1);
                }
                else if (!rooted)
                {
                    stack.Add("..");
                }
                continue;
            }
            stack.Add(comp);
            string cur = (rooted ? "/" : "") + string.Join('/', stack);
            if (!Stat(cur, 0x100, out uint mode, out _, out _))
            {
                return false;
            }
            if ((mode & Linux.S_IFMT) != Linux.S_IFLNK)
            {
                continue;
            }
            if (++links > 255)
            {
                return false;
            }
            byte[] buf = new byte[4096];
            long n = Posix.Readlink(CPath(cur), buf);
            if (n < 0)
            {
                return false;
            }
            string target = System.Text.Encoding.UTF8.GetString(buf, 0, (int)n);
            stack.RemoveAt(stack.Count - 1);
            var rest = new List<string>(target.Split('/', StringSplitOptions.RemoveEmptyEntries));
            rest.AddRange(todo);
            todo = new Queue<string>(rest);
            if (target.StartsWith('/'))
            {
                stack.Clear();
                rooted = true;
            }
        }
        resolved = (rooted ? "/" : "") + string.Join('/', stack);
        if (resolved.Length == 0)
        {
            resolved = ".";
        }
        return true;
    }

    // filepath.EvalSymlinks on Windows through the .NET link APIs: the final
    // component's link chain resolves; intermediate links stay as written.
    private static bool EvalSymlinksWindows(string p, out string resolved)
    {
        resolved = "";
        try
        {
            string full = Path.GetFullPath(p);
            FileSystemInfo fi = Directory.Exists(full) ? new DirectoryInfo(full) : new FileInfo(full);
            if (!fi.Exists && fi.LinkTarget is null)
            {
                return false;
            }
            resolved = fi.LinkTarget is null ? full : fi.ResolveLinkTarget(true)?.FullName ?? full;
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>evalSymlinksOrClean: resolves the longest existing prefix of p.</summary>
    public static string EvalSymlinksOrClean(string p)
    {
        string cur = GoPath.Clean(p);
        var tail = new List<string>();
        while (true)
        {
            if (EvalSymlinks(cur, out string resolved))
            {
                for (int i = tail.Count - 1; i >= 0; i--)
                {
                    resolved = GoPath.Join(resolved, tail[i]);
                }
                return GoPath.Clean(resolved);
            }
            string parent = Dir(cur);
            if (parent == cur)
            {
                return GoPath.Clean(p);
            }
            tail.Add(Base(cur));
            cur = parent;
        }
    }

    public static string Dir(string p)
    {
        int i = p.LastIndexOf('/');
        return i < 0 ? "." : GoPath.Clean(p[..(i + 1)]);
    }

    public static string Base(string p)
    {
        p = p.TrimEnd('/');
        int i = p.LastIndexOf('/');
        return i < 0 ? p : p[(i + 1)..];
    }

    /// <summary>sameHostPath.</summary>
    public static bool SameHostPath(string a, string b)
    {
        if (StatID(a, out var ai) && StatID(b, out var bi))
        {
            return ai == bi;
        }
        return GoPath.Clean(EvalSymlinksOrClean(a)) == GoPath.Clean(EvalSymlinksOrClean(b));
    }

    /// <summary>pathContainsStrict: child lies strictly below parent.</summary>
    public static bool PathContainsStrict(string parent, string child)
    {
        if (SameHostPath(parent, child))
        {
            return false;
        }
        string rp = EvalSymlinksOrClean(parent);
        string rc = EvalSymlinksOrClean(child);
        if (StatID(rp, out var parentID))
        {
            string cur = rc;
            while (true)
            {
                string next = Dir(cur);
                if (next == cur)
                {
                    break;
                }
                cur = next;
                if (StatID(cur, out var curID) && curID == parentID)
                {
                    return true;
                }
            }
        }
        string pc = GoPath.Clean(rp), cc = GoPath.Clean(rc);
        if (pc == cc)
        {
            return false;
        }
        string prefix = pc == "/" ? "/" : pc + "/";
        return cc.StartsWith(prefix, StringComparison.Ordinal);
    }
}

public sealed partial class Workspace
{
    /// <summary>PermVirtual: permissions and ownership live in .gvx_meta.</summary>
    public const string PermVirtual = "virtual";

    /// <summary>PermHost: permissions and ownership live on the host file.</summary>
    public const string PermHost = "host";

    /// <summary>SymlinkVirtual: guest symlinks live in .gvx_meta.</summary>
    public const string SymlinkVirtual = "virtual";

    /// <summary>SymlinkContained: contained relative guest symlinks become host symlinks.</summary>
    public const string SymlinkContained = "contained";

    /// <summary>SymlinkHost: every host symlink is visible with its raw target (Linux only).</summary>
    public const string SymlinkHost = "host";

    /// <summary>The effective SymlinkMode (Go: SymlinkMode).</summary>
    public string SymlinkMode() => SymlinkModeValue;

    /// <summary>The effective PermMode (Go: PermMode).</summary>
    public string PermMode() => PermModeValue;

    /// <summary>parsePermMode.</summary>
    internal static string? ParsePermMode(string mode, out string parsed)
    {
        parsed = mode switch
        {
            "" or PermVirtual => PermVirtual,
            PermHost => PermHost,
            _ => "",
        };
        return parsed.Length != 0 ? null : $"hostfs: unsupported PermMode {GoQuote(mode)} (want \"virtual\" or \"host\")";
    }

    /// <summary>parseSymlinkMode.</summary>
    internal static string? ParseSymlinkMode(string mode, out string parsed)
    {
        parsed = mode switch
        {
            "" or SymlinkVirtual => SymlinkVirtual,
            SymlinkContained => SymlinkContained,
            SymlinkHost => SymlinkHost,
            _ => "",
        };
        return parsed.Length != 0 ? null : $"hostfs: unsupported SymlinkMode {GoQuote(mode)} (want \"virtual\", \"contained\" or \"host\")";
    }

    /// <summary>sanitizeHostMode: S_ISUID never reaches the host; S_ISGID and sticky only on directories.</summary>
    internal static uint SanitizeHostMode(uint mode, bool isDir) => isDir ? mode & 0xFFF & ~0x800u : mode & 0x1FF;

    // resolveExternalMetaDir: the resolved MetaDir, or empty when it is the workspace itself.
    private static string? ResolveExternalMetaDir(string hostAbs, string metaDir, out string realMeta)
    {
        realMeta = "";
        string absMeta = Path.GetFullPath(metaDir);
        if (!HostPaths.StatFollow(absMeta, out uint mode))
        {
            return $"hostfs: stat MetaDir {GoQuote(metaDir)}: stat {absMeta}: no such file or directory";
        }
        if ((mode & Linux.S_IFMT) != Linux.S_IFDIR)
        {
            return $"hostfs: MetaDir {GoQuote(metaDir)} must be a directory";
        }
        if (!HostPaths.EvalSymlinks(absMeta, out string resolved))
        {
            return $"hostfs: resolve symlinks for MetaDir {GoQuote(metaDir)}: lstat {absMeta}: no such file or directory";
        }
        resolved = GoPath.Clean(resolved);
        if (HostPaths.Dir(resolved) == resolved)
        {
            return $"hostfs: MetaDir {GoQuote(metaDir)} must not be a filesystem root";
        }
        string realHost = HostPaths.EvalSymlinksOrClean(hostAbs);
        if (HostPaths.SameHostPath(realHost, resolved))
        {
            return null;
        }
        if (HostPaths.PathContainsStrict(realHost, resolved))
        {
            return $"hostfs: MetaDir {GoQuote(metaDir)} must not lie inside workspace {GoQuote(hostAbs)}";
        }
        if (HostPaths.PathContainsStrict(resolved, realHost))
        {
            return $"hostfs: MetaDir {GoQuote(metaDir)} must not be an ancestor of workspace {GoQuote(hostAbs)}";
        }
        realMeta = resolved;
        return null;
    }

    // splitSingleFile: the directory of a bound file and the stored name of the file.
    private static string? SplitSingleFile(string hostPath, out string dir, out string name)
    {
        dir = name = "";
        if (!HostPaths.EvalSymlinks(hostPath, out string resolved))
        {
            return $"hostfs: resolve {GoQuote(hostPath)}: lstat {hostPath}: no such file or directory";
        }
        int i = OperatingSystem.IsWindows() ? resolved.LastIndexOfAny(['/', '\\']) : resolved.LastIndexOf('/');
        string d = OperatingSystem.IsWindows() ? Path.GetDirectoryName(resolved) ?? resolved : GoPath.Clean(resolved[..(i + 1)]);
        string n = resolved[(i + 1)..];
        IEnumerable<string> names;
        try
        {
            names = Directory.EnumerateFileSystemEntries(d).Select(Path.GetFileName)!;
        }
        catch (IOException)
        {
            return $"hostfs: list the directory of {GoQuote(resolved)}: permission denied";
        }
        catch (UnauthorizedAccessException)
        {
            return $"hostfs: list the directory of {GoQuote(resolved)}: permission denied";
        }
        string fold = "";
        var sorted = names.ToList();
        sorted.Sort(string.CompareOrdinal);
        foreach (string e in sorted)
        {
            if (e == n)
            {
                dir = d;
                name = HostRoot.FromBytes(System.Text.Encoding.UTF8.GetBytes(n));
                return null;
            }
            if (fold.Length == 0 && string.Equals(e, n, StringComparison.OrdinalIgnoreCase))
            {
                fold = e;
            }
        }
        if (fold.Length != 0)
        {
            dir = d;
            name = HostRoot.FromBytes(System.Text.Encoding.UTF8.GetBytes(fold));
            return null;
        }
        return $"hostfs: {GoQuote(resolved)} is not in its directory: file does not exist";
    }
}

/// <summary>
/// A bounded LRU cache of small regular-file contents for read-only
/// directory workspaces (Go: roContentCache). Entries are checked against
/// fresh host metadata on every lookup.
/// </summary>
internal sealed class ROContentCache(long maxBytes)
{
    public const long MaxFileBytes = 64 << 10;
    public const long MaxTotalBytes = 32 << 20;
    private const long EntryOverhead = 256;

    private sealed class CacheEntry
    {
        public HostID Id;
        public long Size;
        public long Mtime;
        public long Ctime;
        public HostInfo Info;
        public byte[] Data = [];
        public CacheEntry? Prev;
        public CacheEntry? Next;
    }

    private readonly HostLock _mu = new();
    private readonly long _maxBytes = maxBytes;
    private long _totalBytes;
    private readonly Dictionary<HostID, CacheEntry> _entries = [];
    private CacheEntry? _head;
    private CacheEntry? _tail;

    public bool Get(in HostInfo info, out byte[] data, out HostInfo cached)
    {
        data = [];
        cached = default;
        if (info.Id == default)
        {
            return false;
        }
        lock (_mu)
        {
            if (!_entries.TryGetValue(info.Id, out CacheEntry? e))
            {
                return false;
            }
            if (e.Size != info.Size || e.Mtime != info.Mtime || e.Ctime != info.Ctime)
            {
                RemoveLocked(e);
                return false;
            }
            MoveFrontLocked(e);
            data = e.Data;
            cached = e.Info;
            return true;
        }
    }

    private static long EntrySize(byte[] data) => data.Length + EntryOverhead;

    public void Put(in HostInfo info, byte[] data)
    {
        long size = EntrySize(data);
        if (info.Id == default || size > _maxBytes)
        {
            return;
        }
        lock (_mu)
        {
            if (_entries.TryGetValue(info.Id, out CacheEntry? old))
            {
                RemoveLocked(old);
            }
            var e = new CacheEntry { Id = info.Id, Size = info.Size, Mtime = info.Mtime, Ctime = info.Ctime, Info = info, Data = data };
            PushFrontLocked(e);
            _entries[info.Id] = e;
            _totalBytes += size;
            while (_totalBytes > _maxBytes && _tail is not null)
            {
                RemoveLocked(_tail);
            }
        }
    }

    private void PushFrontLocked(CacheEntry e)
    {
        e.Prev = null;
        e.Next = _head;
        if (_head is not null)
        {
            _head.Prev = e;
        }
        else
        {
            _tail = e;
        }
        _head = e;
    }

    private void MoveFrontLocked(CacheEntry e)
    {
        if (_head == e)
        {
            return;
        }
        UnlinkLocked(e);
        PushFrontLocked(e);
    }

    private void UnlinkLocked(CacheEntry e)
    {
        if (e.Prev is not null)
        {
            e.Prev.Next = e.Next;
        }
        else
        {
            _head = e.Next;
        }
        if (e.Next is not null)
        {
            e.Next.Prev = e.Prev;
        }
        else
        {
            _tail = e.Prev;
        }
        e.Prev = e.Next = null;
    }

    private void RemoveLocked(CacheEntry e)
    {
        UnlinkLocked(e);
        _entries.Remove(e.Id);
        _totalBytes -= EntrySize(e.Data);
    }
}
