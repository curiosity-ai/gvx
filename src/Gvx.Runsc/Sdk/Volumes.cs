// Port of pkg/gvx/volumes.go, volumes_unix.go, and volumes_other.go: the
// local store of named volumes (VolumeStore and the package-level wrappers),
// and the allocated-size probe of a host file.
//
// The store opens images through Gvx.Sentry.Fsimpl.Ext4lite, whose storage
// backend is Linux only; on other hosts every ext4lite call fails with the
// backend's "not ported" error.

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Gvx.Time;
using Ext4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
using HostErrno = Gvx.Host.HostErrno;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Sdk;

/// <summary>An ext4lite error value carried as an exception (errors.Is follows its chain).</summary>
public sealed class Ext4ErrorException(Ext4Error error) : Exception(error.Message)
{
    /// <summary>The ext4lite error.</summary>
    public Ext4Error Error { get; } = error;
}

/// <summary>One named volume in the local volume store (Go: VolumeInfo).</summary>
public sealed record VolumeInfo
{
    [JsonPropertyName("Name")]
    public string Name { get; init; } = "";

    [JsonPropertyName("Driver")]
    public string Driver { get; init; } = "";

    [JsonPropertyName("Mountpoint")]
    public string Mountpoint { get; init; } = "";

    [JsonIgnore]
    public GoTime CreatedAt { get; init; }

    [JsonPropertyName("SizeBytes")]
    public long SizeBytes { get; init; }

    [JsonPropertyName("AllocatedBytes")]
    public long AllocatedBytes { get; init; }

    [JsonPropertyName("InUse")]
    public bool InUse { get; init; }

    [JsonPropertyName("LockMode")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public string LockMode { get; init; } = "";
}

/// <summary>The volumes that Prune deleted (Go: VolumePruneReport).</summary>
public sealed record VolumePruneReport
{
    public List<string>? Deleted { get; set; }

    public long SpaceReclaimed { get; set; }
}

/// <summary>Volume counts and byte use (Go: VolumeDiskUsage).</summary>
public readonly record struct VolumeDiskUsage(long Total, long Active, long TotalBytes, long ReclaimableBytes);

/// <summary>
/// Selects the host directory of named volumes (Go: VolumeStore). The
/// precedence matches Config: VolumeDir, then OCICacheDir/volumes, then
/// GVX_VOLUME_DIR, then the platform user data directory.
/// </summary>
public readonly record struct VolumeStore(string OCICacheDir = "", string VolumeDir = "")
{
    private const string Ext4VolumeSuffix = ".ext4";

    /// <summary>The host directory of the named volumes (Go: Dir).</summary>
    public string Dir() => new Config
    {
        OCICacheDir = GoText.TrimSpace(OCICacheDir ?? ""),
        VolumeDir = GoText.TrimSpace(VolumeDir ?? ""),
    }.VolumeRoot();

    /// <summary>Creates or opens an idempotent named volume (Go: Create).</summary>
    public VolumeInfo Create(string name, string driver)
    {
        name = GoText.TrimSpace(name);
        if (name.Length == 0)
        {
            name = GvxSdk.RandomVolumeName();
        }
        if (!GvxSdk.VolumeNamePattern.IsMatch(name))
        {
            throw GvxSdk.InvalidConfig($"invalid volume name {GoText.Quote(name)}");
        }
        if (driver.Length == 0)
        {
            driver = MountDriver.Ext4lite;
        }
        if (driver != MountDriver.Ext4lite && driver != MountDriver.Hostfs)
        {
            throw GvxSdk.InvalidConfig($"unsupported volume driver {GoText.Quote(driver)} (want ext4lite or hostfs)");
        }

        string root = Dir();
        try
        {
            GoOs.MkdirAll(root, 0x1C0 /* 0o700 */);
        }
        catch (GoPathError e)
        {
            throw GvxErrors.Errorf($"gvx: create volume directory: {e.Message}", e);
        }

        string imgPath = HostFiles.Join(root, name + Ext4VolumeSuffix);
        string dirPath = HostFiles.Join(root, name);
        if (driver == MountDriver.Ext4lite)
        {
            if (GoOs.TryStat(dirPath, out GoFileInfo di) == Errno.NOERRNO && di.IsDir)
            {
                throw GvxSdk.InvalidConfig($"volume {GoText.Quote(name)} already exists with driver {GoText.Quote(MountDriver.Hostfs)}");
            }
            if (VolumeFileStat.Try(imgPath, true, out VolumeFileStat st) == Errno.NOERRNO)
            {
                if (!st.IsRegular)
                {
                    throw new GvxException($"gvx: volume {GoText.Quote(name)} path {GoText.Quote(imgPath)} is not a regular file");
                }
                return Inspect(name);
            }
            int fd;
            try
            {
                fd = GoOs.Open(imgPath, LinuxAbi.O_RDWR | LinuxAbi.O_CREAT | LinuxAbi.O_EXCL, 0x180 /* 0o600 */);
            }
            catch (GoPathError e)
            {
                if (e.Err == Errno.EEXIST)
                {
                    return Inspect(name);
                }
                throw GvxErrors.Errorf($"gvx: create volume {GoText.Quote(name)}: {e.Message}", e);
            }
            Ext4Error? err = Ext4Volume.Open(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true), default, out Ext4Volume? vol);
            if (err is not null)
            {
                // Go: os.Remove(imgPath), on every host.
                try
                {
                    File.Delete(imgPath);
                }
                catch (Exception de) when (de is IOException or UnauthorizedAccessException)
                {
                }
                throw GvxErrors.Errorf($"gvx: format volume {GoText.Quote(name)}: {err.Message}", new Ext4ErrorException(err));
            }
            Ext4Error? closeErr = vol!.Close();
            if (closeErr is not null)
            {
                throw GvxErrors.Errorf($"gvx: close formatted volume {GoText.Quote(name)}: {closeErr.Message}", new Ext4ErrorException(closeErr));
            }
            return Inspect(name);
        }

        if (VolumeFileStat.Try(imgPath, true, out _) == Errno.NOERRNO)
        {
            throw GvxSdk.InvalidConfig($"volume {GoText.Quote(name)} already exists with driver {GoText.Quote(MountDriver.Ext4lite)}");
        }
        try
        {
            GoOs.MkdirAll(dirPath, 0x1C0 /* 0o700 */);
        }
        catch (GoPathError e)
        {
            throw GvxErrors.Errorf($"gvx: create hostfs volume {GoText.Quote(name)}: {e.Message}", e);
        }
        return Inspect(name);
    }

    /// <summary>Metadata and lock state of one named volume (Go: Inspect).</summary>
    public VolumeInfo Inspect(string name)
    {
        name = GoText.TrimSpace(name);
        if (!GvxSdk.VolumeNamePattern.IsMatch(name))
        {
            throw GvxErrors.Errorf($"{GvxErrors.ErrVolumeNotFound.Message}: {name}", GvxErrors.ErrVolumeNotFound);
        }
        string root = Dir();
        string imgPath = HostFiles.Join(root, name + Ext4VolumeSuffix);
        if (VolumeFileStat.Try(imgPath, true, out VolumeFileStat st) == Errno.NOERRNO && st.IsRegular)
        {
            return GvxSdk.BuildExt4VolumeInfo(name, imgPath, st);
        }
        string dirPath = HostFiles.Join(root, name);
        if (VolumeFileStat.Try(dirPath, true, out st) == Errno.NOERRNO && st.IsDir)
        {
            return GvxSdk.BuildHostfsVolumeInfo(name, dirPath, st);
        }
        throw GvxErrors.Errorf($"{GvxErrors.ErrVolumeNotFound.Message}: {name}", GvxErrors.ErrVolumeNotFound);
    }

    /// <summary>Every named volume sorted by name; null when the directory is missing (Go: List).</summary>
    public List<VolumeInfo>? List()
    {
        string root = Dir();
        List<(string Name, bool IsDir)> entries;
        try
        {
            entries = GvxSdk.ReadDirSorted(root);
        }
        catch (GoPathError e)
        {
            if (e.Err == Errno.ENOENT)
            {
                return null;
            }
            throw GvxErrors.Errorf($"gvx: read volume directory: {e.Message}", e);
        }

        var seenExt4 = new HashSet<string>(StringComparer.Ordinal);
        List<VolumeInfo>? vols = null;
        foreach ((string ename, bool isDir) in entries)
        {
            if (isDir || !ename.EndsWith(Ext4VolumeSuffix, StringComparison.Ordinal))
            {
                continue;
            }
            string name = ename[..^Ext4VolumeSuffix.Length];
            if (!GvxSdk.VolumeNamePattern.IsMatch(name))
            {
                continue;
            }
            string p = HostFiles.Join(root, ename);
            if (VolumeFileStat.Try(p, false, out VolumeFileStat st) != Errno.NOERRNO || !st.IsRegular)
            {
                continue;
            }
            VolumeInfo vi;
            try
            {
                vi = GvxSdk.BuildExt4VolumeInfo(name, p, st);
            }
            catch (GvxException)
            {
                continue;
            }
            seenExt4.Add(name);
            (vols ??= []).Add(vi);
        }
        foreach ((string name, bool isDir) in entries)
        {
            if (!isDir || seenExt4.Contains(name) || !GvxSdk.VolumeNamePattern.IsMatch(name))
            {
                continue;
            }
            string p = HostFiles.Join(root, name);
            if (VolumeFileStat.Try(p, false, out VolumeFileStat st) != Errno.NOERRNO)
            {
                continue;
            }
            (vols ??= []).Add(GvxSdk.BuildHostfsVolumeInfo(name, p, st));
        }
        vols?.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
        return vols;
    }

    /// <summary>Deletes one named volume that no sandbox has locked (Go: Remove).</summary>
    public void Remove(string name)
    {
        VolumeInfo vi = Inspect(name);
        if (vi.InUse)
        {
            throw InUse(vi.Name);
        }
        if (vi.Driver == MountDriver.Ext4lite)
        {
            Ext4Error? err = Ext4Volume.RemoveVolumeFile(vi.Mountpoint);
            if (err is not null)
            {
                if (err.Is(Ext4.ErrVolumeInUse))
                {
                    throw InUse(vi.Name);
                }
                if (err.FindHost() == Errno.ENOENT)
                {
                    throw GvxErrors.Errorf($"{GvxErrors.ErrVolumeNotFound.Message}: {vi.Name}", GvxErrors.ErrVolumeNotFound);
                }
                throw GvxErrors.Errorf($"gvx: remove volume {GoText.Quote(vi.Name)}: {err.Message}", new Ext4ErrorException(err));
            }
        }
        else if (vi.Driver == MountDriver.Hostfs)
        {
            try
            {
                Directory.Delete(vi.Mountpoint, recursive: true);
            }
            catch (DirectoryNotFoundException)
            {
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw GvxErrors.Errorf($"gvx: remove volume {GoText.Quote(vi.Name)}: {e.Message}", e);
            }
        }
    }

    /// <summary>
    /// Replays pending journals, punches free blocks, and shrinks trailing
    /// groups of an unlocked ext4lite volume (Go: Compact).
    /// </summary>
    public VolumeInfo Compact(string name)
    {
        VolumeInfo vi = Inspect(name);
        if (vi.Driver != MountDriver.Ext4lite)
        {
            throw GvxSdk.InvalidConfig($"volume {GoText.Quote(vi.Name)} uses driver {GoText.Quote(vi.Driver)} (compact requires {GoText.Quote(MountDriver.Ext4lite)})");
        }
        if (vi.InUse)
        {
            throw InUse(vi.Name);
        }
        int fd;
        try
        {
            fd = GoOs.Open(vi.Mountpoint, LinuxAbi.O_RDWR, 0);
        }
        catch (GoPathError e)
        {
            if (e.Err == Errno.ENOENT)
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrVolumeNotFound.Message}: {vi.Name}", GvxErrors.ErrVolumeNotFound);
            }
            throw GvxErrors.Errorf($"gvx: open volume {GoText.Quote(vi.Name)} for compact: {e.Message}", e);
        }
        Ext4Error? err = Ext4Volume.Open(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true), default, out Ext4Volume? vol);
        if (err is not null)
        {
            if (err.Is(Ext4.ErrVolumeInUse))
            {
                throw InUse(vi.Name);
            }
            throw GvxErrors.Errorf($"gvx: mount volume {GoText.Quote(vi.Name)} for compact: {err.Message}", new Ext4ErrorException(err));
        }
        Ext4Error? syncErr = vol!.Sync();
        Ext4Error? trimErr = null;
        if (syncErr is null)
        {
            trimErr = vol.Trim(0, ulong.MaxValue, 0, out _);
        }
        Ext4Error? closeErr = vol.Close();
        Ext4Error? all = Ext4Error.Join(syncErr, trimErr, closeErr);
        if (all is not null)
        {
            throw GvxErrors.Errorf($"gvx: compact volume {GoText.Quote(vi.Name)}: {all.Message}", new Ext4ErrorException(all));
        }
        return Inspect(vi.Name);
    }

    /// <summary>Removes every unlocked volume (Go: Prune).</summary>
    public VolumePruneReport Prune()
    {
        List<VolumeInfo>? vols = List();
        var report = new VolumePruneReport();
        var errs = new List<Exception>();
        foreach (VolumeInfo v in vols ?? [])
        {
            if (v.InUse)
            {
                continue;
            }
            try
            {
                Remove(v.Name);
            }
            catch (GvxException e)
            {
                if (GvxErrors.Is(e, GvxErrors.ErrVolumeInUse) || GvxErrors.Is(e, GvxErrors.ErrVolumeNotFound))
                {
                    continue;
                }
                errs.Add(e);
                continue;
            }
            (report.Deleted ??= []).Add(v.Name);
            report.SpaceReclaimed += v.AllocatedBytes;
        }
        if (GvxErrors.Join([.. errs]) is { } joined)
        {
            throw new VolumePruneException(report, joined);
        }
        return report;
    }

    /// <summary>Volume counts and allocated bytes (Go: DiskUsage).</summary>
    public VolumeDiskUsage DiskUsage()
    {
        List<VolumeInfo>? vols = List();
        long total = 0, active = 0, totalBytes = 0, reclaimable = 0;
        foreach (VolumeInfo v in vols ?? [])
        {
            total++;
            totalBytes += v.AllocatedBytes;
            if (v.InUse)
            {
                active++;
            }
            else
            {
                reclaimable += v.AllocatedBytes;
            }
        }
        return new VolumeDiskUsage(total, active, totalBytes, reclaimable);
    }

    private static GvxException InUse(string name) =>
        GvxErrors.Errorf($"gvx: volume {GoText.Quote(name)} is in use: {GvxErrors.ErrVolumeInUse.Message}", GvxErrors.ErrVolumeInUse);
}

/// <summary>
/// The error of Prune, which Go returns together with the partial report
/// (errors.Join of the failed removals).
/// </summary>
public sealed class VolumePruneException(VolumePruneReport report, Exception joined)
    : GvxException(joined.Message, joined)
{
    /// <summary>The volumes that Prune deleted before and after the failures.</summary>
    public VolumePruneReport Report { get; } = report;
}

/// <summary>The stat fields the volume store reads (Go: os.FileInfo with syscall.Stat_t).</summary>
internal readonly record struct VolumeFileStat(uint Mode, long Size, long Blocks, long MtimeSec, long MtimeNsec)
{
    public bool IsRegular => (Mode & 0xF000) == 0x8000;

    public bool IsDir => (Mode & 0xF000) == 0x4000;

    /// <summary>
    /// os.Stat (follow) or os.Lstat: the struct stat of a Unix host
    /// (UnixHostAbi), or the file attributes of Windows, whose os.FileInfo
    /// reports the type, the size, and the last write time.
    /// </summary>
    public static Errno Try(string path, bool follow, out VolumeFileStat st)
    {
        st = default;
        if (path.Length == 0)
        {
            return Errno.ENOENT;
        }
        if (OperatingSystem.IsWindows())
        {
            return TryWindows(path, follow, out st);
        }
        UnixHostAbi abi = UnixHostAbi.Host;
        Span<byte> buf = stackalloc byte[UnixHostAbi.StatBufferSize];
        int r = abi.Fstatat(abi.AtFdcwd, GoOs.CString(path), buf, follow ? 0 : abi.AtSymlinkNofollow);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        st = FromUnix(abi, buf);
        return Errno.NOERRNO;
    }

    /// <summary>The fields of a struct stat in the layout of abi.</summary>
    internal static VolumeFileStat FromUnix(UnixHostAbi abi, ReadOnlySpan<byte> buf) => new(
        abi.Mode(buf),
        MemoryMarshal.Read<long>(buf[abi.SizeOffset..]),
        MemoryMarshal.Read<long>(buf[abi.BlocksOffset..]),
        MemoryMarshal.Read<long>(buf[abi.MtimOffset..]),
        MemoryMarshal.Read<long>(buf[(abi.MtimOffset + 8)..]));

    // os.Stat on Windows: a directory, a reparse point that Lstat does not
    // follow (reported as a symbolic link), or a regular file. Go converts
    // the FILETIME of the last write, which has 100 ns ticks.
    private static Errno TryWindows(string path, bool follow, out VolumeFileStat st)
    {
        st = default;
        FileSystemInfo fi = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
        if (!fi.Exists)
        {
            return Errno.ENOENT;
        }
        if (follow && fi.LinkTarget is not null)
        {
            FileSystemInfo? t = fi.ResolveLinkTarget(true);
            if (t is null || !t.Exists)
            {
                return Errno.ENOENT;
            }
            fi = t;
        }
        uint mode;
        if (!follow && (fi.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            mode = 0xA000;
        }
        else if ((fi.Attributes & FileAttributes.Directory) != 0)
        {
            mode = 0x4000;
        }
        else
        {
            mode = 0x8000;
        }
        long size = fi is FileInfo f && mode == 0x8000 ? f.Length : 0;
        long ticks = fi.LastWriteTimeUtc.Ticks - DateTime.UnixEpoch.Ticks;
        long sec = Math.DivRem(ticks, TimeSpan.TicksPerSecond, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += TimeSpan.TicksPerSecond;
        }
        st = new VolumeFileStat(mode, size, 0, sec, rem * 100);
        return Errno.NOERRNO;
    }
}

public static partial class GvxSdk
{
    /// <summary>VolumeDir: the directory of named volumes; a non-empty cacheDir selects cacheDir/volumes.</summary>
    public static string VolumeDir(string cacheDir) => new VolumeStore(OCICacheDir: cacheDir).Dir();

    /// <summary>CreateVolume.</summary>
    public static VolumeInfo CreateVolume(string cacheDir, string name, string driver) => new VolumeStore(OCICacheDir: cacheDir).Create(name, driver);

    /// <summary>InspectVolume.</summary>
    public static VolumeInfo InspectVolume(string cacheDir, string name) => new VolumeStore(OCICacheDir: cacheDir).Inspect(name);

    /// <summary>ListVolumes.</summary>
    public static List<VolumeInfo>? ListVolumes(string cacheDir) => new VolumeStore(OCICacheDir: cacheDir).List();

    /// <summary>RemoveVolume.</summary>
    public static void RemoveVolume(string cacheDir, string name) => new VolumeStore(OCICacheDir: cacheDir).Remove(name);

    /// <summary>CompactVolume.</summary>
    public static VolumeInfo CompactVolume(string cacheDir, string name) => new VolumeStore(OCICacheDir: cacheDir).Compact(name);

    /// <summary>PruneVolumes.</summary>
    public static VolumePruneReport PruneVolumes(string cacheDir) => new VolumeStore(OCICacheDir: cacheDir).Prune();

    /// <summary>ComputeVolumeDiskUsage.</summary>
    public static VolumeDiskUsage ComputeVolumeDiskUsage(string cacheDir) => new VolumeStore(OCICacheDir: cacheDir).DiskUsage();

    /// <summary>fmt.Errorf("%w: msg", ErrInvalidConfig).</summary>
    internal static GvxException InvalidConfig(string msg) =>
        GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: {msg}", GvxErrors.ErrInvalidConfig);

    // Go: randomVolumeName.
    internal static string RandomVolumeName()
    {
        Span<byte> buf = stackalloc byte[32];
        RandomNumberGenerator.Fill(buf);
        return Convert.ToHexStringLower(buf);
    }

    /// <summary>os.ReadDir: the entries of dir sorted by name, with whether each is a directory (no symlink follow).</summary>
    internal static List<(string Name, bool IsDir)> ReadDirSorted(string dir)
    {
        if (HostFiles.TryStat(dir, out HostStat di) is var e && e != Errno.NOERRNO)
        {
            throw new GoPathError("open", dir, e);
        }
        if (!di.IsDir)
        {
            throw new GoPathError("readdirent", dir, Errno.ENOTDIR);
        }
        var list = new List<(string, bool)>();
        try
        {
            foreach (FileSystemInfo fi in new DirectoryInfo(dir).EnumerateFileSystemInfos())
            {
                bool isDir = (fi.Attributes & FileAttributes.Directory) != 0 && (fi.Attributes & FileAttributes.ReparsePoint) == 0;
                list.Add((fi.Name, isDir));
            }
        }
        catch (UnauthorizedAccessException)
        {
            throw new GoPathError("open", dir, Errno.EACCES);
        }
        list.Sort(static (a, b) => string.CompareOrdinal(a.Item1, b.Item1));
        return list;
    }

    // Go: buildExt4VolumeInfo.
    internal static VolumeInfo BuildExt4VolumeInfo(string name, string imgPath, VolumeFileStat st)
    {
        imgPath = HostFiles.Abs(imgPath);
        Ext4Error? err = Ext4Volume.ProbeVolumeLock(imgPath, out VolumeLockMode mode);
        if (err is not null)
        {
            throw GvxErrors.Errorf($"gvx: probe volume {GoText.Quote(name)} lock: {err.Message}", new Ext4ErrorException(err));
        }
        string lockMode = Ext4.LockModeString(mode);
        return new VolumeInfo
        {
            Name = name,
            Driver = MountDriver.Ext4lite,
            Mountpoint = imgPath,
            CreatedAt = GoTime.FromUnixUtc(st.MtimeSec, st.MtimeNsec),
            SizeBytes = st.Size,
            AllocatedBytes = FileAllocatedBytes(imgPath, st),
            InUse = lockMode != "none",
            LockMode = lockMode,
        };
    }

    // Go: buildHostfsVolumeInfo.
    internal static VolumeInfo BuildHostfsVolumeInfo(string name, string dirPath, VolumeFileStat st)
    {
        dirPath = HostFiles.Abs(dirPath);
        (long logical, long allocated) = DirectoryUsageBytes(dirPath);
        return new VolumeInfo
        {
            Name = name,
            Driver = MountDriver.Hostfs,
            Mountpoint = dirPath,
            CreatedAt = GoTime.FromUnixUtc(st.MtimeSec, st.MtimeNsec),
            SizeBytes = logical,
            AllocatedBytes = allocated,
            InUse = false,
            LockMode = "none",
        };
    }

    // Go: directoryUsageBytes. filepath.WalkDir never follows symbolic links.
    internal static (long Logical, long Allocated) DirectoryUsageBytes(string root)
    {
        long logical = 0, allocated = 0;
        void Walk(string dir)
        {
            List<(string Name, bool IsDir)> entries;
            try
            {
                entries = ReadDirSorted(dir);
            }
            catch (GoPathError)
            {
                return;
            }
            foreach ((string name, bool isDir) in entries)
            {
                string p = HostFiles.Join(dir, name);
                if (isDir)
                {
                    Walk(p);
                    continue;
                }
                if (VolumeFileStat.Try(p, false, out VolumeFileStat st) == Errno.NOERRNO && st.IsRegular)
                {
                    logical += st.Size;
                    allocated += FileAllocatedBytes(p, st);
                }
            }
        }
        if (VolumeFileStat.Try(root, false, out VolumeFileStat rst) == Errno.NOERRNO && rst.IsDir)
        {
            Walk(root);
        }
        return (logical, allocated);
    }

    /// <summary>The bytes the host file system allocates for a file (Go: fileAllocatedBytes).</summary>
    internal static long FileAllocatedBytes(string path, VolumeFileStat st)
    {
        if (OperatingSystem.IsWindows())
        {
            // Go: volumes_windows.go. A failed call falls back to the logical size.
            int err = Gvx.Interop.Win32Gvx.CompressedFileSize(path, out uint low, out uint high);
            if (err != 0)
            {
                return st.Size;
            }
            return (long)(((ulong)high << 32) | low);
        }
        return st.Blocks * 512;
    }
}
