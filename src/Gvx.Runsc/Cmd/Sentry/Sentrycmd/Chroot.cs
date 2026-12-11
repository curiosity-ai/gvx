// Port of runsc/cmd/sentry/sentrycmd/chroot.go: the empty root the sandbox
// runs in, with a minimal /proc, the TPU and RDMA sysfs pieces, and (C# only)
// read-only binds of the .NET runtime that the process and its re-exec need.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Runsc.Specutils;
using Gvx.Specs;
using Gvx.Timing;
using LinuxAbi = Gvx.Abi.Linux;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using TimingTimer = Gvx.Timing.Timer;
using TpuConsts = Gvx.Abi.Tpu.Tpu;

namespace Gvx.Runsc.Cmd.Sentry.Sentrycmd;

/// <summary>A directory to bind into the chroot, or a symlink to create there.</summary>
/// <param name="Path">The absolute host path.</param>
/// <param name="LinkTarget">The symlink target, or null for a directory bind.</param>
internal readonly record struct RuntimeEntry(string Path, string? LinkTarget);

/// <summary>Go: chroot.go.</summary>
internal static class Chroot
{
    /// <summary>
    /// The path in the chroot where procfs' self/fd directory is bound with
    /// directfs (Go: procSelfFDBindMount).
    /// </summary>
    public const string ProcSelfFDBindMount = "/proc/fd";

    // Thrown by the host operations: exceptions that carry Go error text.
    private static bool IsGoError(Exception e) => e is RunscException or IOException or UnauthorizedAccessException or InvalidOperationException;

    /// <summary>Creates dst in the chroot and mounts src on it (Go: mountInChroot).</summary>
    private static void MountInChroot(IBootHost host, string chroot, string src, string dst, string typ, uint flags)
    {
        string chrootDst = GoPath.Join(chroot, dst);
        Log.Infof($"Mounting {GoText.Quote(src)} at {GoText.Quote(chrootDst)}");
        try
        {
            host.SafeSetupAndMount(src, chrootDst, typ, flags, "/proc");
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error mounting {GoText.Quote(src)} at {GoText.Quote(chrootDst)}: {e.Message}", e);
        }
    }

    /// <summary>
    /// Binds the host sysfs directory src at dst in the chroot, then remounts
    /// it read-only (Go: bindMountSysfsInChrootReadonly).
    /// </summary>
    private static void BindMountSysfsInChrootReadonly(IBootHost host, string chroot, string src, string dst)
    {
        MountInChroot(host, chroot, src, dst, "bind", LinuxAbi.MS_BIND);
        host.SafeMount("", GoPath.Join(chroot, dst), "",
            LinuxAbi.MS_REMOUNT | LinuxAbi.MS_BIND | LinuxAbi.MS_RDONLY | LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC,
            "", "/proc");
    }

    /// <summary>Creates a minimal procfs-like tree at chroot/proc (Go: setupMinimalProcfs).</summary>
    internal static void SetupMinimalProcfs(IBootHost host, string chroot, bool directfs, TimingTimer? timer)
    {
        // procfs itself may be obstructed by submounts, so /proc is a tmpfs
        // with copies of a few files and a symlink for /proc/self into a new
        // procfs instance or, failing that, a recursive bind of the host's.
        string procRoot = GoPath.Join(chroot, "/proc");
        try
        {
            host.Mkdir(procRoot, 0x1ed /* 0755 */);
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error creating /proc in chroot: {e.Message}", e);
        }
        try
        {
            host.SafeMount("runsc-proc", procRoot, "tmpfs", LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC, "", "/proc");
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error mounting tmpfs in /proc: {e.Message}", e);
        }
        uint flags = LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC | LinuxAbi.MS_RDONLY;
        string procSubmountDir = "sandbox-proc";
        try
        {
            MountInChroot(host, chroot, "proc", "/proc/" + procSubmountDir, "proc", flags);
        }
        catch (Exception newProcfsErr) when (IsGoError(newProcfsErr))
        {
            Log.Debugf($"Unable to mount a new instance of the procfs file system at {GoText.Quote(GoPath.Join(procRoot, procSubmountDir))} ({newProcfsErr.Message}); trying a recursive bind mount instead.");
            procSubmountDir = "host-proc";
            try
            {
                MountInChroot(host, chroot, "/proc", "/proc/" + procSubmountDir, "bind", LinuxAbi.MS_BIND | LinuxAbi.MS_REC | flags);
            }
            catch (Exception bindErr) when (IsGoError(bindErr))
            {
                throw new RunscException($"error recursively bind-mounting proc at {GoText.Quote(GoPath.Join(procRoot, procSubmountDir))} ({bindErr.Message}) after also failing to mount a new procfs instance there ({newProcfsErr.Message})", bindErr);
            }
            Log.Debugf($"Successfully mounted a recursive bind mount of procfs at {GoText.Quote(GoPath.Join(procRoot, procSubmountDir))}; continuing.");
        }
        timer.Reached("chroot proc mounted");
        foreach (string d in (ReadOnlySpan<string>)["/proc/sys", "/proc/sys/kernel", "/proc/sys/vm"])
        {
            try
            {
                host.Mkdir(GoPath.Join(chroot, d), 0x1ed /* 0755 */);
            }
            catch (Exception e) when (IsGoError(e))
            {
                throw new RunscException($"error creating directory {GoText.Quote(GoPath.Join(chroot, d))}: {e.Message}", e);
            }
        }
        foreach (string f in (ReadOnlySpan<string>)["/proc/sys/vm/mmap_min_addr", "/proc/sys/kernel/cap_last_cap"])
        {
            try
            {
                host.CopyFile(GoPath.Join(chroot, f), f);
            }
            catch (Exception e) when (IsGoError(e))
            {
                throw new RunscException($"failed to copy {GoText.Quote(f)} -> {GoText.Quote(GoPath.Join(chroot, f))}: {e.Message}", e);
            }
        }
        foreach (string name in (ReadOnlySpan<string>)["self", "cpuinfo"])
        {
            try
            {
                host.Symlink(procSubmountDir + "/" + name, GoPath.Join(procRoot, name));
            }
            catch (Exception e) when (IsGoError(e))
            {
                throw new RunscException($"error creating symlink {GoText.Quote(GoPath.Join(procRoot, name))} -> {GoText.Quote(procSubmountDir + "/" + name)}: {e.Message}", e);
            }
        }
        if (directfs)
        {
            // Directfs needs procfs' self/fd directory. Binding only that
            // directory keeps the rest of procfs unreachable from it.
            MountInChroot(host, chroot, GoPath.Join(procRoot, procSubmountDir, "self/fd"), ProcSelfFDBindMount, "bind", LinuxAbi.MS_BIND);
        }
        try
        {
            host.Chmod(procRoot, 0x49 /* 0o111 */);
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error chmodding {GoText.Quote(procRoot)}: {e.Message}", e);
        }
    }

    /// <summary>
    /// Creates an empty root with a minimal /proc and pivots into it (Go:
    /// setUpChroot).
    /// </summary>
    public static void SetUpChroot(IBootHost host, Spec spec, Config conf, TimingTimer? timer)
    {
        // This is a new mount namespace, so the temporary directory can hold
        // the new root.
        string chroot = host.TempDir();
        Log.Infof($"Setting up sandbox chroot in {GoText.Quote(chroot)}");

        // Make every shared mount a slave so nothing propagates out.
        try
        {
            host.SafeMount("", "/", "", LinuxAbi.MS_SLAVE | LinuxAbi.MS_REC, "", "/proc");
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error converting mounts: {e.Message}", e);
        }
        try
        {
            host.SafeMount("runsc-root", chroot, "tmpfs", LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC, "", "/proc");
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error mounting tmpfs in chroot: {e.Message}", e);
        }
        try
        {
            host.Mkdir(GoPath.Join(chroot, "etc"), 0x1ed /* 0755 */);
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error creating /etc in chroot: {e.Message}", e);
        }
        try
        {
            host.CopyFile(GoPath.Join(chroot, "etc/localtime"), "/etc/localtime");
        }
        catch (Exception e) when (IsGoError(e))
        {
            Log.Warningf($"Failed to copy /etc/localtime: {e.Message}. UTC timezone will be used.");
        }
        timer.Reached("chroot base mounted");

        try
        {
            SetupMinimalProcfs(host, chroot, conf.DirectFS, timer);
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error setting up minimal procfs in chroot {GoText.Quote(chroot)}: {e.Message}", e);
        }
        timer.Reached("chroot procfs set up");

        try
        {
            TpuProxyUpdateChroot(host, host.TPUHostRoot, chroot, spec, conf);
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error configuring chroot for TPU devices: {e.Message}", e);
        }
        try
        {
            RdmaSysfsUpdateChroot(host, chroot, spec, conf);
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error configuring chroot for RDMA sysfs: {e.Message}", e);
        }
        BindRuntime(host, chroot, host.RuntimeDirs());

        try
        {
            host.SafeMount("", chroot, "",
                LinuxAbi.MS_REMOUNT | LinuxAbi.MS_BIND | LinuxAbi.MS_RDONLY | LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV | LinuxAbi.MS_NOEXEC,
                "", "/proc");
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"error remounting chroot in read-only: {e.Message}", e);
        }
        timer.Reached("chroot sealed read-only");
        host.PivotRoot(chroot);
    }

    /// <summary>
    /// Binds the TPU sysfs directories into the chroot read-only (Go:
    /// tpuProxyUpdateChroot).
    /// </summary>
    internal static void TpuProxyUpdateChroot(IBootHost host, string hostRoot, string chroot, Spec spec, Config conf)
    {
        if (!SpecUtil.TPUProxyEnabled(spec, conf))
        {
            return;
        }
        var allowedDeviceIDs = new HashSet<ulong>();
        List<string> paths = GoGlob.Glob(GoPath.Join(hostRoot, "dev/vfio/*"));
        string vfioDevicePath = GoPath.Join(hostRoot, "dev/vfio/vfio");
        foreach (string devPath in paths)
        {
            if (devPath == vfioDevicePath)
            {
                continue;
            }
            if (GoOs.TryStat(devPath, out GoFileInfo st) != Gvx.Errors.Errno.NOERRNO || st.IsDir)
            {
                continue;
            }
            string devNum = GoPath.Base(devPath);
            string iommuGroupPath = GoPath.Join("/sys/kernel/iommu_groups", devNum);
            try
            {
                BindMountSysfsInChrootReadonly(host, chroot, GoPath.Join(hostRoot, iommuGroupPath), iommuGroupPath);
            }
            catch (Exception e) when (IsGoError(e))
            {
                throw new RunscException($"error mounting {GoText.Quote(iommuGroupPath)} in chroot: {e.Message}", e);
            }
            allowedDeviceIDs.Add(TpuConsts.TPUV5pDeviceID);
            allowedDeviceIDs.Add(TpuConsts.TPUV5eDeviceID);
            allowedDeviceIDs.Add(TpuConsts.TPUV6eDeviceID);
            allowedDeviceIDs.Add(TpuConsts.TPUV7xDeviceID);
        }
        if (allowedDeviceIDs.Count == 0)
        {
            paths = GoGlob.Glob(GoPath.Join(hostRoot, "dev/accel*"));
            if (paths.Count == 0)
            {
                throw new RunscException("could not find any TPU devices on the host");
            }
            allowedDeviceIDs.Add(TpuConsts.TPUV4DeviceID);
            allowedDeviceIDs.Add(TpuConsts.TPUV4liteDeviceID);
        }
        foreach (string sysDevicesPath in GoGlob.Glob(GoPath.Join(hostRoot, "/sys/devices/pci*")))
        {
            try
            {
                WalkDirs(sysDevicesPath, path =>
                {
                    if (RunscUtil.IsPCIDeviceDirTPU(path, allowedDeviceIDs))
                    {
                        string chrootPath = ReplaceFirst(path, hostRoot, "/");
                        try
                        {
                            BindMountSysfsInChrootReadonly(host, chroot, path, chrootPath);
                        }
                        catch (Exception e) when (IsGoError(e))
                        {
                            throw new RunscException($"error mounting {GoText.Quote(path)} in chroot: {e.Message}", e);
                        }
                    }
                });
            }
            catch (Exception e) when (IsGoError(e))
            {
                throw new RunscException($"walking {GoText.Quote(sysDevicesPath)}: {e.Message}", e);
            }
        }
    }

    // Go: strings.Replace(s, old, new, 1).
    private static string ReplaceFirst(string s, string old, string @new)
    {
        int i = s.IndexOf(old, StringComparison.Ordinal);
        return i < 0 ? s : string.Concat(s.AsSpan(0, i), @new, s.AsSpan(i + old.Length));
    }

    /// <summary>
    /// Calls fn for root and every directory below it, in lexical order, as
    /// filepath.WalkDir visits the directories. Symlinks are not followed.
    /// </summary>
    private static void WalkDirs(string root, Action<string> fn)
    {
        if (!IsRealDir(root))
        {
            return;
        }
        fn(root);
        string[] names;
        try
        {
            names = [.. Directory.EnumerateFileSystemEntries(root).Select(Path.GetFileName).OfType<string>()];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return;
        }
        Array.Sort(names, StringComparer.Ordinal);
        foreach (string name in names)
        {
            string path = GoPath.Join(root, name);
            if (IsRealDir(path))
            {
                WalkDirs(path, fn);
            }
        }
    }

    private static bool IsRealDir(string path)
    {
        try
        {
            var a = File.GetAttributes(path);
            return (a & FileAttributes.Directory) != 0 && (a & FileAttributes.ReparsePoint) == 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// Saves the host's RDMA sysfs state in the chroot and binds each RDMA
    /// device's ports directory read-only (Go: rdmaSysfsUpdateChroot). Must
    /// run before the pivot, while the RDMA netdevs are in the host netns.
    /// </summary>
    internal static void RdmaSysfsUpdateChroot(IBootHost host, string chroot, Spec spec, Config conf)
    {
        if (!Specutils.Specutils.RDMAEnabled(spec, conf))
        {
            return;
        }
        Gvx.Rdma.Snapshot? snap;
        try
        {
            snap = Gvx.Rdma.Rdma.Collect("/sys", Specutils.Specutils.UverbsDevicesInSpec(spec));
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"collecting RDMA sysfs snapshot: {e.Message}", e);
        }
        if (snap is null)
        {
            return;
        }
        try
        {
            snap.Save(GoPath.Join(chroot, Gvx.Rdma.Snapshot.SnapshotPath));
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw new RunscException($"saving RDMA sysfs snapshot: {e.Message}", e);
        }
        foreach (var dev in snap.Devices ?? [])
        {
            string portsPath = GoPath.Join("/sys/class/infiniband", dev.IBDev, "ports");
            try
            {
                BindMountSysfsInChrootReadonly(host, chroot, portsPath, portsPath);
            }
            catch (Exception e) when (IsGoError(e))
            {
                throw new RunscException($"bind-mounting {GoText.Quote(portsPath)} read-only in chroot: {e.Message}", e);
            }
        }
    }

    /// <summary>
    /// Binds the directories the .NET process needs into the chroot,
    /// read-only, and recreates the symlinks on the way to them. A Go binary
    /// needs nothing after the pivot; this process loads assemblies and
    /// native libraries lazily, and its re-exec starts the runtime again.
    /// </summary>
    internal static void BindRuntime(IBootHost host, string chroot, IReadOnlyList<RuntimeEntry> entries)
    {
        Log.Debugf($"Binding runtime entries in {GoText.Quote(chroot)}:\n{Describe(entries)}");
        foreach (RuntimeEntry e in entries)
        {
            if (e.LinkTarget is not null)
            {
                continue;
            }
            try
            {
                MountInChroot(host, chroot, e.Path, e.Path, "bind", LinuxAbi.MS_BIND | LinuxAbi.MS_REC);
                host.SafeMount("", GoPath.Join(chroot, e.Path), "",
                    LinuxAbi.MS_REMOUNT | LinuxAbi.MS_BIND | LinuxAbi.MS_RDONLY | LinuxAbi.MS_NOSUID | LinuxAbi.MS_NODEV, "", "/proc");
            }
            catch (Exception ex) when (IsGoError(ex))
            {
                throw new RunscException($"error binding the runtime directory {GoText.Quote(e.Path)} in chroot: {ex.Message}", ex);
            }
        }
        foreach (RuntimeEntry e in entries)
        {
            if (e.LinkTarget is not { } target)
            {
                continue;
            }
            try
            {
                // Create the parents; those that exist are fine.
                string dir = GoPath.Dir(e.Path);
                var missing = new Stack<string>();
                for (string d = dir; d != "/"; d = GoPath.Dir(d))
                {
                    missing.Push(d);
                }
                foreach (string d in missing)
                {
                    try
                    {
                        host.Mkdir(GoPath.Join(chroot, d), 0x1ed /* 0755 */);
                    }
                    catch (Exception ex) when (IsGoError(ex) && GoOs.IsExist(ex))
                    {
                    }
                }
                host.Symlink(target, GoPath.Join(chroot, e.Path));
            }
            catch (Exception ex) when (IsGoError(ex))
            {
                throw new RunscException($"error linking {GoText.Quote(e.Path)} in chroot: {ex.Message}", ex);
            }
        }
    }

    /// <summary>
    /// The runtime entries of this process: the directories of every file it
    /// maps, of its executable, of the application, and of the runtime, minus
    /// those below another; then the symlinks on the way to the executable,
    /// its ELF interpreter, and the application.
    /// </summary>
    internal static List<RuntimeEntry> HostRuntimeDirs()
    {
        var dirs = new SortedSet<string>(StringComparer.Ordinal);
        var links = new List<RuntimeEntry>();
        void AddDir(string d)
        {
            if (d.StartsWith('/') && !IsVirtual(d) && Directory.Exists(d))
            {
                dirs.Add(GoPath.Clean(d));
            }
        }
        try
        {
            foreach (string line in File.ReadLines("/proc/self/maps"))
            {
                int slash = line.IndexOf(" /", StringComparison.Ordinal);
                if (slash < 0 || line.EndsWith(" (deleted)", StringComparison.Ordinal))
                {
                    continue;
                }
                AddDir(GoPath.Dir(line[(slash + 1)..].Trim()));
            }
        }
        catch (IOException)
        {
        }
        string exe = Environment.ProcessPath ?? "";
        // Read the executable through /proc: the chroot tmpfs may already
        // hide its path (the Sentry stages its chroot in /tmp).
        string[] roots = [exe, ElfInterpreter("/proc/self/exe") ?? "", AppContext.BaseDirectory, System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory()];
        foreach (string p in roots)
        {
            if (p.Length == 0)
            {
                continue;
            }
            string real = ResolveChain(GoPath.Clean(p), links);
            AddDir(File.Exists(real) ? GoPath.Dir(real) : real);
        }
        var result = new List<RuntimeEntry>();
        string? last = null;
        foreach (string d in dirs)
        {
            if (last is not null && (d == last || d.StartsWith(last + "/", StringComparison.Ordinal)))
            {
                continue;
            }
            result.Add(new RuntimeEntry(d, null));
            last = d;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (RuntimeEntry l in links)
        {
            bool covered = result.Any(r => r.LinkTarget is null && l.Path.StartsWith(r.Path + "/", StringComparison.Ordinal));
            if (!covered && seen.Add(l.Path))
            {
                result.Add(l);
            }
        }
        return result;
    }

    private static bool IsVirtual(string d) =>
        d == "/" || d.StartsWith("/proc", StringComparison.Ordinal) || d.StartsWith("/sys", StringComparison.Ordinal) ||
        d.StartsWith("/dev", StringComparison.Ordinal) || d.StartsWith("/memfd:", StringComparison.Ordinal) ||
        d == "/tmp" || d.StartsWith("/tmp/", StringComparison.Ordinal);

    /// <summary>
    /// Resolves path one component at a time, recording each symlink on the
    /// way, and returns the final path.
    /// </summary>
    private static string ResolveChain(string path, List<RuntimeEntry> links)
    {
        for (int hops = 0; hops < 40; hops++)
        {
            string done = "/";
            string[] parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            bool changed = false;
            for (int i = 0; i < parts.Length; i++)
            {
                string cur = GoPath.Join(done, parts[i]);
                var fi = new FileInfo(cur);
                if (fi.Exists || Directory.Exists(cur))
                {
                    string? target = (fi.Attributes & FileAttributes.ReparsePoint) != 0 ? fi.LinkTarget : null;
                    if (target is not null)
                    {
                        links.Add(new RuntimeEntry(cur, target));
                        string resolved = target.StartsWith('/') ? target : GoPath.Join(done, target);
                        path = GoPath.Join([resolved, .. parts[(i + 1)..]]);
                        changed = true;
                        break;
                    }
                }
                done = cur;
            }
            if (!changed)
            {
                return path;
            }
        }
        return path;
    }

    /// <summary>Returns the PT_INTERP path of an ELF64 little-endian file, or null.</summary>
    /// <remarks>
    /// Reads only the header, the program headers, and the interpreter path:
    /// the executable is tens of megabytes, and reading all of it cost about
    /// 13 ms on every gofer and Sentry start.
    /// </remarks>
    internal static string? ElfInterpreter(string path)
    {
        try
        {
            using Microsoft.Win32.SafeHandles.SafeFileHandle h = File.OpenHandle(path);
            long size = RandomAccess.GetLength(h);
            Span<byte> hdr = stackalloc byte[64];
            if (size < 64 || RandomAccess.Read(h, hdr, 0) != 64 || hdr[0] != 0x7f || hdr[1] != (byte)'E' || hdr[4] != 2 || hdr[5] != 1)
            {
                return null;
            }
            ulong phoff = BinaryPrimitives.ReadUInt64LittleEndian(hdr[32..]);
            int phentsize = BinaryPrimitives.ReadUInt16LittleEndian(hdr[54..]);
            int phnum = BinaryPrimitives.ReadUInt16LittleEndian(hdr[56..]);
            Span<byte> ph = stackalloc byte[56];
            for (int i = 0; i < phnum; i++)
            {
                long off = (long)phoff + (long)i * phentsize;
                if (off + 56 > size)
                {
                    return null;
                }
                if (RandomAccess.Read(h, ph, off) != 56)
                {
                    return null;
                }
                if (BinaryPrimitives.ReadUInt32LittleEndian(ph) != 3 /* PT_INTERP */)
                {
                    continue;
                }
                long o = (long)BinaryPrimitives.ReadUInt64LittleEndian(ph[8..]);
                long n = (long)BinaryPrimitives.ReadUInt64LittleEndian(ph[32..]);
                if (o < 0 || n <= 0 || o + n > size)
                {
                    return null;
                }
                byte[] interp = new byte[n];
                if (RandomAccess.Read(h, interp, o) != n)
                {
                    return null;
                }
                return System.Text.Encoding.UTF8.GetString(interp).TrimEnd('\0');
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        return null;
    }

    internal static string Describe(IReadOnlyList<RuntimeEntry> entries) =>
        string.Join("\n", entries.Select(e => e.LinkTarget is null ? "dir " + e.Path : string.Create(CultureInfo.InvariantCulture, $"link {e.Path} -> {e.LinkTarget}")));
}
