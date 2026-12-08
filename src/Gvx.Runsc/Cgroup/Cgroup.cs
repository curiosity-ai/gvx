// Port of runsc/cgroup/cgroup.go: cgroup v1 management and the helpers that
// v1 and v2 share.
//
// Go iterates the controllers map in random order; the port walks it in
// sorted key order, which is one of Go's possible orders (see
// docs/port/divergences.md).

using System.Text;
using Gvx.Errors;
using Gvx.Specs;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Runsc.Cgroup;

/// <summary>A cgroup of the sandbox (Go: cgroup.Cgroup).</summary>
public interface ICgroup
{
    /// <summary>Creates the cgroup and applies the resource limits.</summary>
    void Install(LinuxResources? res);

    /// <summary>Applies new resource limits.</summary>
    void Update(LinuxResources? res);

    /// <summary>Removes the parts of the cgroup that Install created.</summary>
    void Uninstall();

    /// <summary>Moves the current process into the cgroup; the returned action moves it back.</summary>
    Action Join();

    /// <summary>Allows the device rules in the cgroup.</summary>
    void AllowDevices(List<DeviceRule> rules);

    /// <summary>Returns a descriptor for clone3(CLONE_INTO_CGROUP). Throws when that is unavailable.</summary>
    SafeFileHandle CloneIntoCgroup();

    /// <summary>The CFS CPU quota; -1 means none.</summary>
    long CPUQuota();

    /// <summary>The CFS CPU period; -1 means none.</summary>
    long CPUPeriod();

    /// <summary>The CPU time used, in nanoseconds.</summary>
    ulong CPUUsage();

    /// <summary>The number of CPUs the cgroup may use.</summary>
    long NumCPU();

    /// <summary>The memory limit in bytes.</summary>
    ulong MemoryLimit();

    /// <summary>The path of the cgroup for a controller.</summary>
    string MakePath(string controllerName);
}

/// <summary>Where the cgroup file systems are mounted (Go: cgroupRootInfo).</summary>
public readonly record struct CgroupRootInfo(string Path, bool NSDelegate);

/// <summary>Package-level functions of runsc/cgroup.</summary>
public static partial class Cgroup
{
    private const string Cgroupv1FsName = "cgroup";
    private const string Cgroupv2FsName = "cgroup2";

    private static readonly CgroupRootInfo s_defaultCgroupRoot = new("/sys/fs/cgroup", false);
    private static Lazy<CgroupRootInfo> s_cgroupRoot = new(FindCgroupRoot);

    /// <summary>Where procfs is mounted (Go: the procRoot constant). Tests point it at a fixture tree.</summary>
    public static string ProcRoot { get; set; } = "/proc";

    /// <summary>
    /// Replaces the cgroup root that /proc/self/mountinfo gives, and whether
    /// it is a cgroup2-only host. Tests point them at a fixture tree.
    /// </summary>
    public static void SetRootForTesting(CgroupRootInfo root, bool? onlyV2)
    {
        s_cgroupRoot = new Lazy<CgroupRootInfo>(root);
        s_onlyV2Override = onlyV2;
    }

    private static bool? s_onlyV2Override;

    internal static string CgroupRoot() => s_cgroupRoot.Value.Path;

    /// <summary>Reports whether the cgroup2 mount has the nsdelegate option.</summary>
    public static bool HasNSDelegate() => s_cgroupRoot.Value.NSDelegate;

    private static CgroupRootInfo FindCgroupRoot()
    {
        byte[] data;
        try
        {
            data = GoOs.ReadFile(GoPath.Join(ProcRoot, "self/mountinfo"));
        }
        catch (GoPathError)
        {
            return s_defaultCgroupRoot;
        }
        return ParseCgroupRoot(Encoding.UTF8.GetString(data));
    }

    /// <summary>Finds the cgroup root in mountinfo text: the first cgroup or cgroup2 mount decides it.</summary>
    public static CgroupRootInfo ParseCgroupRoot(string mountinfo)
    {
        foreach (string line in ScanLines(mountinfo))
        {
            string[] fields = Fields(line);
            if (fields.Length < 9)
            {
                continue;
            }
            string fstype = fields[^3];
            if (fstype is Cgroupv1FsName or Cgroupv2FsName)
            {
                bool nsdelegate = fstype == Cgroupv2FsName && fields[^1].Split(',').Contains("nsdelegate");
                string mountPoint = fields[4];
                string @base = GoPath.Base(mountPoint);
                string name = @base.StartsWith("name=", StringComparison.Ordinal) ? @base["name=".Length..] : @base;
                // A controller mount sits below the root; the unified
                // hierarchy in hybrid mode is named "unified".
                string path = s_controllers.ContainsKey(name) || @base == "unified" || @base.Contains(',', StringComparison.Ordinal)
                    ? GoPath.Dir(mountPoint)
                    : mountPoint;
                return new CgroupRootInfo(path, nsdelegate);
            }
        }
        return s_defaultCgroupRoot;
    }

    // controllers lists the v1 controllers runsc knows; the others are
    // no-ops so that cgroups get joined and created.
    internal static readonly SortedDictionary<string, IController> s_controllers = new(StringComparer.Ordinal)
    {
        ["blkio"] = new BlockIO(),
        ["cpu"] = new Cpu(),
        ["cpuset"] = new CpuSet(),
        ["hugetlb"] = new HugeTLB(),
        ["memory"] = new Memory(),
        ["net_cls"] = new NetworkClass(),
        ["net_prio"] = new NetworkPrio(),
        ["pids"] = new Pids(),

        // The controllers below have nothing to set, but runsc joins them.
        ["borglet"] = new Noop(),
        ["cpuacct"] = new Noop(),
        ["devices"] = new Noop(),
        ["freezer"] = new Noop(),
        ["io"] = new Noop(),
        ["job"] = new Noop(),
        ["misc"] = new Noop(),
        ["net"] = new Noop(),
        ["perf_event"] = new Noop(),
        ["rdma"] = new Noop(),
        ["rlimit"] = new Noop(),
        ["systemd"] = new Noop(),
    };

    /// <summary>Reports whether the host uses only cgroup v2.</summary>
    public static bool IsOnlyV2()
    {
        if (s_onlyV2Override is { } v)
        {
            return v;
        }
        Span<byte> stat = stackalloc byte[128];
        if (Interop.Posix.Statfs(GoOs.CString(CgroupRoot()), stat) < 0)
        {
            return false;
        }
        return System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(stat) == Abi.Linux.CGROUP2_SUPER_MAGIC;
    }

    internal static void SetOptionalValueInt(string path, string name, long? val)
    {
        if (val is null or 0)
        {
            return;
        }
        SetValue(path, name, val.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    internal static void SetOptionalValueUint(string path, string name, ulong? val)
    {
        if (val is null or 0)
        {
            return;
        }
        SetValue(path, name, val.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>Writes data to path/name, as a cgroup file wants it.</summary>
    public static void SetValue(string path, string name, string data)
    {
        string fullpath = GoPath.Join(path, name);
        Log.Debugf($"Setting {GoText.Quote(fullpath)} to {GoText.Quote(data)}");
        WriteFile(fullpath, Encoding.UTF8.GetBytes(data));
    }

    // writeFile is like os.WriteFile but does not create the file: cgroup
    // files must already exist.
    internal static void WriteFile(string path, ReadOnlySpan<byte> data)
    {
        int fd = GoOs.Open(path, Abi.Linux.O_WRONLY | Abi.Linux.O_TRUNC, 0x1c0);
        try
        {
            GoOs.WriteAll(fd, path, data);
        }
        finally
        {
            Interop.Posix.Close(fd);
        }
    }

    /// <summary>Reads path/name.</summary>
    public static string GetValue(string path, string name) => Encoding.UTF8.GetString(GoOs.ReadFile(GoPath.Join(path, name)));

    internal static long GetInt(string path, string name)
    {
        string s = GetValue(path, name);
        return GoText.TryAtoi(GoText.TrimSpace(s), out long v, out string? err) ? v : throw new RunscException(err!);
    }

    // fillFromAncestor sets an empty file from the same file of the nearest
    // ancestor that has a value.
    public static string FillFromAncestor(string path)
    {
        string val = GoText.TrimSpace(Encoding.UTF8.GetString(GoOs.ReadFile(path)));
        if (val.Length != 0)
        {
            return val;
        }
        string name = GoPath.Base(path);
        string parent = GoPath.Dir(GoPath.Dir(path));
        val = FillFromAncestor(GoPath.Join(parent, name));
        try
        {
            WriteFile(path, Encoding.UTF8.GetBytes(val));
        }
        catch (GoPathError)
        {
            return "";
        }
        return val;
    }

    /// <summary>Counts the CPUs of a cpuset list such as "0-3,7". Throws with Go's message.</summary>
    public static long CountCpuset(string cpuset)
    {
        long count = 0;
        foreach (string p in cpuset.Split(','))
        {
            string[] interval = p.Split('-');
            switch (interval.Length)
            {
                case 1:
                    Atoi(interval[0]);
                    count++;
                    break;
                case 2:
                    long start = Atoi(interval[0]);
                    long end = Atoi(interval[1]);
                    if (start < 0 || end < 0 || start > end)
                    {
                        throw new RunscException($"invalid cpuset: {GoText.Quote(p)}");
                    }
                    count += end - start + 1;
                    break;
                default:
                    throw new RunscException($"invalid cpuset: {GoText.Quote(p)}");
            }
        }
        return count;
    }

    private static long Atoi(string s) => GoText.TryAtoi(s, out long v, out string? err) ? v : throw new RunscException(err!);

    // loadPaths maps each controller of pid to its cgroup path, relative to
    // the mount root.
    internal static Dictionary<string, string> LoadPaths(string pid)
    {
        string cgroup = Encoding.UTF8.GetString(GoOs.ReadFile(GoPath.Join(ProcRoot, pid, "cgroup")));
        string mountinfo = Encoding.UTF8.GetString(GoOs.ReadFile(GoPath.Join(ProcRoot, "self/mountinfo")));
        return LoadPathsHelper(cgroup, mountinfo, IsOnlyV2());
    }

    /// <summary>
    /// Maps controllers to paths from /proc/[pid]/cgroup and mountinfo text.
    /// unified says whether the host uses only cgroup v2. Throws with Go's message.
    /// </summary>
    public static Dictionary<string, string> LoadPathsHelper(string cgroup, string mountinfo, bool unified)
    {
        var paths = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string line in ScanLines(cgroup))
        {
            // Format: ID:[name=]controller1,controller2:path
            // Example: 2:cpu,cpuacct:/user.slice
            string[] tokens = SplitN(line, ':', 3);
            if (tokens.Length != 3)
            {
                throw new RunscException($"invalid cgroups file, line: {GoText.Quote(line)}");
            }
            if (tokens[1].Length == 0 && unified)
            {
                paths[Cgroup2Key] = tokens[2];
                continue;
            }
            if (tokens[1].Length == 0)
            {
                continue;
            }
            foreach (string c in tokens[1].Split(','))
            {
                // Remove the name= prefix of named hierarchies.
                string ctrlr = c.StartsWith("name=", StringComparison.Ordinal) ? c["name=".Length..] : c;
                if (s_controllers.ContainsKey(ctrlr))
                {
                    paths[ctrlr] = tokens[2];
                }
            }
        }

        bool haveCg2Path = false;
        foreach (string line in ScanLines(mountinfo))
        {
            // Format: mountID parentID major:minor root mountPoint ... - fstype source superOptions
            string[] fields = Fields(line);
            if (fields.Length < 9)
            {
                continue;
            }
            switch (fields[^3])
            {
                case Cgroupv1FsName:
                    foreach (string o in fields[^1].Split(','))
                    {
                        string opt = o.StartsWith("name=", StringComparison.Ordinal) ? o["name=".Length..] : o;
                        // Make the path relative to the mount root, which is
                        // not "/" inside a cgroup namespace.
                        if (paths.TryGetValue(opt, out string? cgroupPath))
                        {
                            string rootDir = fields[3];
                            if (rootDir != "/")
                            {
                                paths[opt] = GoPath.Rel(rootDir, cgroupPath, out string? err) ?? throw new RunscException(err!);
                            }
                        }
                    }
                    break;
                case Cgroupv2FsName:
                    if (!haveCg2Path && paths.TryGetValue(Cgroup2Key, out string? cg2Path))
                    {
                        string root = fields[3];
                        string rel = GoPath.Rel(root, cg2Path, out string? err) ?? throw new RunscException(err!);
                        haveCg2Path = true;
                        paths[Cgroup2Key] = rel;
                    }
                    break;
            }
        }
        return paths;
    }

    /// <summary>bufio.Scanner lines: split on \n, drop a trailing \r, no empty last line.</summary>
    internal static List<string> ScanLines(string s)
    {
        var lines = new List<string>();
        int start = 0;
        while (start < s.Length)
        {
            int nl = s.IndexOf('\n', start);
            string line = nl < 0 ? s[start..] : s[start..nl];
            if (line.EndsWith('\r'))
            {
                line = line[..^1];
            }
            lines.Add(line);
            if (nl < 0)
            {
                break;
            }
            start = nl + 1;
        }
        return lines;
    }

    /// <summary>strings.Fields over ASCII and Unicode white space.</summary>
    internal static string[] Fields(string s) =>
        s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    /// <summary>strings.SplitN.</summary>
    internal static string[] SplitN(string s, char sep, int n) => s.Split(sep, n);

    /// <summary>Returns the cgroup of the current process for cgroupsPath (Go: NewFromPath).</summary>
    public static ICgroup NewFromPath(string cgroupsPath, bool useSystemd) => New("self", cgroupsPath, useSystemd);

    /// <summary>Returns the cgroup of the process pid (Go: NewFromPid).</summary>
    public static ICgroup NewFromPid(long pid, bool useSystemd) => New(pid.ToString(System.Globalization.CultureInfo.InvariantCulture), "", useSystemd);

    /// <summary>Returns the cgroup of the current process (Go: NewSelf).</summary>
    public static ICgroup NewSelf()
    {
        Dictionary<string, string> parents;
        try
        {
            parents = LoadPaths("self");
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"finding current cgroups: {e.Message}", e);
        }
        return NewSelf(parents, IsOnlyV2(), CgroupRoot());
    }

    /// <summary>Builds the cgroup of the current process from its controller paths.</summary>
    public static ICgroup NewSelf(Dictionary<string, string> parents, bool isV2, string root)
    {
        if (isV2)
        {
            if (!parents.TryGetValue(Cgroup2Key, out string? p))
            {
                throw new RunscException(ErrInvalidGroupPath.Message, ErrInvalidGroupPath);
            }
            return new CgroupV2 { Mountpoint = root, Path = p };
        }
        return new CgroupV1 { Parents = parents, Own = new Dictionary<string, bool>(StringComparer.Ordinal) };
    }

    /// <summary>Reports whether path looks like a systemd path ("slice:prefix:name").</summary>
    public static bool LikelySystemdPath(string path) => SplitN(path, ':', 4).Length == 3;

    /// <summary>Fills in the defaults of a systemd cgroup path. Throws for a malformed path.</summary>
    public static string TransformSystemdPath(string path, string cid, bool rootless)
    {
        if (path.Length == 0)
        {
            path = $":runsc:{cid}";
        }
        string[] parts = SplitN(path, ':', 4);
        if (parts.Length != 3)
        {
            throw new RunscException($"invalid systemd path: {GoText.Quote(path)}");
        }
        string slice = parts[0], prefix = parts[1], name = parts[2];
        if (slice.Length == 0)
        {
            slice = rootless ? "user.slice" : "system.slice";
        }
        return $"{slice}:{prefix}:{name}";
    }

    private static ICgroup New(string pid, string cgroupsPath, bool useSystemd)
    {
        Dictionary<string, string>? parents = null;

        // A relative path joins the current cgroups of the process.
        if (!GoPath.IsAbs(cgroupsPath))
        {
            try
            {
                parents = LoadPaths(pid);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"finding current cgroups: {e.Message}", e);
            }
        }
        ICgroup cg;
        if (IsOnlyV2())
        {
            // Under systemd the parent is a slice, not a path.
            if (parents is not null && parents.TryGetValue(Cgroup2Key, out string? p) && !useSystemd)
            {
                cgroupsPath = GoPath.Join(GoPath.Dir(p), cgroupsPath);
            }
            cg = NewCgroupV2(CgroupRoot(), cgroupsPath, useSystemd);
        }
        else
        {
            cg = new CgroupV1 { Name = cgroupsPath, Parents = parents, Own = new Dictionary<string, bool>(StringComparer.Ordinal) };
        }
        Log.Debugf($"New cgroup for pid: {pid}, {cg.GetType().Name}: {cg}");
        return cg;
    }

    /// <summary>Reports whether the sandbox owns its CPU limit.</summary>
    public static bool OwnsCPULimit(ICgroup cg) => cg switch
    {
        CgroupSystemd => true,
        CgroupV2 c => c.Own?.Contains(c.MakePath("")) ?? false,
        CgroupV1 c => c.Own is not null && c.Own.TryGetValue("cpu", out bool own) && own,
        _ => false,
    };

    /// <summary>Installs a subcontainer cgroup; under systemd it is a plain compat directory.</summary>
    public static void InstallSubcontainerCompatDir(ICgroup cg, LinuxResources? res)
    {
        if (cg is CgroupSystemd sd)
        {
            sd.InstallCompatDir(res);
            return;
        }
        cg.Install(res);
    }

    // createController creates the cgroup of a v1 controller. Returns
    // whether the caller may skip the controller.
    public static bool CreateController(ICgroup c, string name, out Exception? err)
    {
        err = null;
        string ctrlrPath = GoPath.Join(CgroupRoot(), name);
        if (GoOs.TryStat(ctrlrPath, out _) is var e and not Errno.NOERRNO)
        {
            err = new GoPathError("stat", ctrlrPath, e);
            return e == Errno.ENOENT;
        }
        string path = c.MakePath(name);
        Log.Debugf($"Creating cgroup {GoText.Quote(name)}: {GoText.Quote(path)}");
        try
        {
            GoOs.MkdirAll(path, 0x1ed);
        }
        catch (GoPathError pe)
        {
            err = pe;
            return pe.Err is Errno.EROFS or Errno.EACCES;
        }
        return false;
    }

    /// <summary>
    /// Runs fn with a descriptor for clone3(CLONE_INTO_CGROUP) when the cgroup
    /// offers one; otherwise joins the cgroup around fn.
    /// </summary>
    public static void RunInCgroup(ICgroup? cg, Action<SafeFileHandle?> fn)
    {
        if (cg is null)
        {
            fn(null);
            return;
        }
        SafeFileHandle cgroupFD;
        try
        {
            cgroupFD = cg.CloneIntoCgroup();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            Log.Warningf($"PERF: Cannot clone children directly into cgroup {GoText.Quote(cg.MakePath(""))}: {e.Message}. Joining it instead. This slows down gVisor startup and checkpoint/restore.");
            Action restore = cg.Join();
            try
            {
                fn(null);
            }
            finally
            {
                restore();
            }
            return;
        }
        using (cgroupFD)
        {
            fn(cgroupFD);
        }
    }

    /// <summary>
    /// Retries fn every 100ms for up to 5 seconds while it throws (Go:
    /// backoff.Retry with a constant policy and a timeout).
    /// </summary>
    internal static void RetryFor5s(Func<Errno> fn, Func<Errno, Exception> wrap)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (true)
        {
            Errno err = fn();
            if (err == Errno.NOERRNO)
            {
                return;
            }
            if (DateTime.UtcNow + TimeSpan.FromMilliseconds(100) > deadline)
            {
                throw wrap(err);
            }
            Thread.Sleep(100);
        }
    }
}

/// <summary>A cgroup v1 (Go: cgroupV1).</summary>
[GoName("cgroup.cgroupV1")]
public sealed class CgroupV1 : GoStruct, ICgroup
{
    /// <summary>The cgroup path, relative to each controller's parent.</summary>
    [Json("name")] public string Name = "";

    /// <summary>The parent path of each controller.</summary>
    [Json("parents")] public Dictionary<string, string>? Parents;

    /// <summary>The controllers whose cgroup Install created.</summary>
    [Json("own")] public Dictionary<string, bool>? Own;

    public override string ToString() => GoSyntax.VPtr(this, names: true);

    public void Install(LinuxResources? res)
    {
        Log.Debugf($"Installing cgroup path {GoText.Quote(Name)}");

        // Unified resources need cgroup v2.
        if (res?.Unified is { Count: > 0 })
        {
            throw new RunscException("unified resources are only supported with cgroupv2");
        }

        bool ok = false;
        try
        {
            // Use pre-created cgroups; create the rest.
            var missing = new List<string>();
            foreach (string key in Cgroup.s_controllers.Keys)
            {
                string path = MakePath(key);
                if (GoOs.TryStat(path, out _) != Errno.NOERRNO)
                {
                    missing.Add(key);
                }
                else
                {
                    Log.Debugf($"Using pre-created cgroup {GoText.Quote(key)}: {GoText.Quote(path)}");
                }
            }
            foreach (string key in missing)
            {
                IController ctrlr = Cgroup.s_controllers[key];
                bool skip = Cgroup.CreateController(this, key, out Exception? err);
                if (skip && ctrlr.Optional)
                {
                    ctrlr.Skip(res);
                    Log.Infof($"Skipping cgroup {GoText.Quote(key)}, err: {err?.Message}");
                    continue;
                }
                if (err is not null)
                {
                    throw err;
                }

                // Only set limits on the cgroups this call created.
                (Own ??= new Dictionary<string, bool>(StringComparer.Ordinal))[key] = true;
                ctrlr.Set(res, MakePath(key));
            }
            ok = true;
        }
        finally
        {
            if (!ok)
            {
                try
                {
                    Uninstall();
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    // Go ignores the error of the cleanup.
                }
            }
        }
    }

    public void Update(LinuxResources? res)
    {
        Log.Debugf($"Updating cgroup resources for {GoText.Quote(Name)}");
        if (res?.Unified is { Count: > 0 })
        {
            throw new RunscException("unified resources are only supported with cgroupv2");
        }
        foreach ((string key, IController ctrlr) in Cgroup.s_controllers)
        {
            if (Own is null || !Own.TryGetValue(key, out bool own) || !own)
            {
                continue;
            }
            string path = MakePath(key);
            Errno e = GoOs.TryStat(path, out _);
            if (e != Errno.NOERRNO)
            {
                if (e == Errno.ENOENT && ctrlr.Optional)
                {
                    ctrlr.Skip(res);
                    Log.Infof($"Skipping cgroup {GoText.Quote(key)}, path doesn't exist");
                    continue;
                }
                var pe = new GoPathError("stat", path, e);
                throw new RunscException($"failed to stat cgroup {GoText.Quote(key)}: {pe.Message}", pe);
            }
            try
            {
                ctrlr.Set(res, path);
            }
            catch (Exception ex) when (ex is RunscException or IOException)
            {
                throw new RunscException($"failed to set {GoText.Quote(key)} cgroup: {ex.Message}", ex);
            }
        }
    }

    public void Uninstall()
    {
        Log.Debugf($"Deleting cgroup {GoText.Quote(Name)}");
        // Go removes the controllers in parallel and reports the first failure.
        Exception? first = null;
        foreach (string key in Cgroup.s_controllers.Keys)
        {
            if (Own is null || !Own.TryGetValue(key, out bool own) || !own)
            {
                continue;
            }
            string path = MakePath(key);
            Log.Debugf($"Removing cgroup controller for key={GoText.Quote(key)} path={GoText.Quote(path)}");
            try
            {
                // The kernel may refuse while the last process leaves; retry.
                Cgroup.RetryFor5s(
                    () => GoOs.Rmdir(path) is var e && e == Errno.ENOENT ? Errno.NOERRNO : e,
                    e => new RunscException($"removing cgroup path {GoText.Quote(path)}: {e.SyscallMessage()}", new GoSyscallError(e)));
            }
            catch (RunscException e)
            {
                first ??= e;
            }
        }
        if (first is not null)
        {
            throw first;
        }
    }

    public Action Join()
    {
        // Remember the current cgroups to restore them.
        Dictionary<string, string> paths = Cgroup.LoadPaths("self");
        var undoPaths = new List<string>();
        foreach ((string ctrlr, string path) in paths)
        {
            // Skip the controllers runsc does not know.
            if (Cgroup.s_controllers.ContainsKey(ctrlr))
            {
                undoPaths.Add(GoPath.Join(Cgroup.CgroupRoot(), ctrlr, path));
            }
        }
        void Undo()
        {
            foreach (string path in undoPaths)
            {
                Log.Debugf($"Restoring cgroup {GoText.Quote(path)}");
                try
                {
                    Cgroup.SetValue(path, "cgroup.procs", "0");
                }
                catch (GoPathError e)
                {
                    Log.Warningf($"Error restoring cgroup {GoText.Quote(path)}: {e.Message}");
                }
            }
        }
        bool ok = false;
        try
        {
            foreach ((string key, IController ctrlr) in Cgroup.s_controllers)
            {
                string path = MakePath(key);
                Log.Debugf($"Joining cgroup {GoText.Quote(path)}");
                try
                {
                    // "0" means the current process.
                    Cgroup.SetValue(path, "cgroup.procs", "0");
                }
                catch (GoPathError e) when (ctrlr.Optional && e.Err == Errno.ENOENT)
                {
                }
            }
            ok = true;
        }
        finally
        {
            if (!ok)
            {
                Undo();
            }
        }
        return Undo;
    }

    public SafeFileHandle CloneIntoCgroup() => throw new RunscException("cgroup v2 required to use CLONE_INTO_CGROUP");

    public long CPUQuota()
    {
        try
        {
            return Cgroup.GetInt(MakePath("cpu"), "cpu.cfs_quota_us");
        }
        catch (GoPathError e) when (e.Err == Errno.ENOENT)
        {
            return -1;
        }
    }

    public long CPUPeriod()
    {
        try
        {
            return Cgroup.GetInt(MakePath("cpu"), "cpu.cfs_period_us");
        }
        catch (GoPathError e) when (e.Err == Errno.ENOENT)
        {
            return -1;
        }
    }

    public ulong CPUUsage()
    {
        string usage = Cgroup.GetValue(MakePath("cpuacct"), "cpuacct.usage");
        return GoText.TryParseUint(GoText.TrimSpace(usage), 10, 64, out ulong v, out string? err) ? v : throw new RunscException(err!);
    }

    public long NumCPU() => Cgroup.CountCpuset(GoText.TrimSpace(Cgroup.GetValue(MakePath("cpuset"), "cpuset.cpus")));

    public ulong MemoryLimit()
    {
        string limStr = Cgroup.GetValue(MakePath("memory"), "memory.limit_in_bytes");
        return GoText.TryParseUint(GoText.TrimSpace(limStr), 10, 64, out ulong v, out string? err) ? v : throw new RunscException(err!);
    }

    public string MakePath(string controllerName)
    {
        string path = Name;
        if (Parents is not null && Parents.TryGetValue(controllerName, out string? parent))
        {
            path = GoPath.Join(parent, Name);
        }
        return GoPath.Join(Cgroup.CgroupRoot(), controllerName, path);
    }

    public void AllowDevices(List<DeviceRule> rules) => Devices.AllowDevicesV1(this, rules);
}

/// <summary>A v1 controller (Go: controller).</summary>
internal interface IController
{
    /// <summary>Whether the controller may be missing.</summary>
    bool Optional { get; }

    /// <summary>Applies the resources to the cgroup at path.</summary>
    void Set(LinuxResources? spec, string path);

    /// <summary>Called when the controller is missing; throws if the spec needs it.</summary>
    void Skip(LinuxResources? spec);
}

internal sealed class Noop : IController
{
    public bool Optional => true;

    public void Set(LinuxResources? spec, string path)
    {
    }

    public void Skip(LinuxResources? spec)
    {
    }
}

internal sealed class Memory : IController
{
    public bool Optional => false;

    public void Skip(LinuxResources? spec) => throw new InvalidOperationException("cgroup controller is not optional");

    public void Set(LinuxResources? spec, string path)
    {
        if (spec?.Memory is not { } m)
        {
            return;
        }
        Cgroup.SetOptionalValueInt(path, "memory.limit_in_bytes", m.Limit);
        Cgroup.SetOptionalValueInt(path, "memory.soft_limit_in_bytes", m.Reservation);
        Cgroup.SetOptionalValueInt(path, "memory.memsw.limit_in_bytes", m.Swap);
        Cgroup.SetOptionalValueInt(path, "memory.kmem.limit_in_bytes", m.Kernel);
        Cgroup.SetOptionalValueInt(path, "memory.kmem.tcp.limit_in_bytes", m.KernelTCP);
        Cgroup.SetOptionalValueUint(path, "memory.swappiness", m.Swappiness);
        if (m.DisableOOMKiller == true)
        {
            Cgroup.SetValue(path, "memory.oom_control", "1");
        }
    }
}

internal sealed class Cpu : IController
{
    public bool Optional => true;

    public void Skip(LinuxResources? spec)
    {
        if (spec?.CPU is { } c &&
            ((c.Shares is { } s && s != 0) ||
             (c.Quota is { } q && q > 0) ||
             (c.Period is { } p && p != 0) ||
             (c.RealtimePeriod is { } rp && rp != 0) ||
             (c.RealtimeRuntime is { } rr && rr > 0)))
        {
            throw new RunscException("cpu controller is missing but limits are set in OCI spec");
        }
    }

    public void Set(LinuxResources? spec, string path)
    {
        if (spec?.CPU is not { } c)
        {
            return;
        }
        Cgroup.SetOptionalValueUint(path, "cpu.shares", c.Shares);
        Cgroup.SetOptionalValueInt(path, "cpu.cfs_quota_us", c.Quota);
        Cgroup.SetOptionalValueUint(path, "cpu.cfs_period_us", c.Period);
        Cgroup.SetOptionalValueUint(path, "cpu.rt_period_us", c.RealtimePeriod);
        Cgroup.SetOptionalValueInt(path, "cpu.rt_runtime_us", c.RealtimeRuntime);
    }
}

internal sealed class CpuSet : IController
{
    public bool Optional => true;

    public void Skip(LinuxResources? spec)
    {
        if (spec?.CPU is { } c && (c.Cpus.Length != 0 || c.Mems.Length != 0))
        {
            throw new RunscException("cpuset controller is missing but limits are set in OCI spec");
        }
    }

    public void Set(LinuxResources? spec, string path)
    {
        // cpuset.cpus and cpuset.mems must be set before processes join;
        // copy them from the parent when the spec leaves them empty.
        if (spec?.CPU is not { Cpus.Length: > 0 } c1)
        {
            Cgroup.FillFromAncestor(GoPath.Join(path, "cpuset.cpus"));
        }
        else
        {
            Cgroup.SetValue(path, "cpuset.cpus", c1.Cpus);
        }
        if (spec?.CPU is not { Mems.Length: > 0 } c2)
        {
            Cgroup.FillFromAncestor(GoPath.Join(path, "cpuset.mems"));
            return;
        }
        Cgroup.SetValue(path, "cpuset.mems", c2.Mems);
    }
}

internal sealed class BlockIO : IController
{
    public bool Optional => true;

    public void Skip(LinuxResources? spec)
    {
        if (spec?.BlockIO is not { } b)
        {
            return;
        }
        if ((b.Weight is { } w && w != 0) ||
            (b.LeafWeight is { } lw && lw != 0) ||
            b.WeightDevice is { Count: > 0 } ||
            b.ThrottleReadBpsDevice is { Count: > 0 } ||
            b.ThrottleWriteBpsDevice is { Count: > 0 } ||
            b.ThrottleReadIOPSDevice is { Count: > 0 } ||
            b.ThrottleWriteIOPSDevice is { Count: > 0 })
        {
            throw new RunscException("blkio controller is missing but limits are set in OCI spec");
        }
    }

    public void Set(LinuxResources? spec, string path)
    {
        if (spec?.BlockIO is not { } b)
        {
            return;
        }
        Cgroup.SetOptionalValueUint(path, "blkio.weight", b.Weight);
        Cgroup.SetOptionalValueUint(path, "blkio.leaf_weight", b.LeafWeight);
        foreach (LinuxWeightDevice dev in b.WeightDevice ?? [])
        {
            if (dev.Weight is { } wt)
            {
                Cgroup.SetValue(path, "blkio.weight_device", $"{dev.Major}:{dev.Minor} {wt}");
            }
            if (dev.LeafWeight is { } lwt)
            {
                Cgroup.SetValue(path, "blkio.leaf_weight_device", $"{dev.Major}:{dev.Minor} {lwt}");
            }
        }
        SetThrottle(path, "blkio.throttle.read_bps_device", b.ThrottleReadBpsDevice);
        SetThrottle(path, "blkio.throttle.write_bps_device", b.ThrottleWriteBpsDevice);
        SetThrottle(path, "blkio.throttle.read_iops_device", b.ThrottleReadIOPSDevice);
        SetThrottle(path, "blkio.throttle.write_iops_device", b.ThrottleWriteIOPSDevice);
    }

    private static void SetThrottle(string path, string name, List<LinuxThrottleDevice>? devs)
    {
        foreach (LinuxThrottleDevice dev in devs ?? [])
        {
            Cgroup.SetValue(path, name, $"{dev.Major}:{dev.Minor} {dev.Rate}");
        }
    }
}

internal sealed class NetworkClass : IController
{
    public bool Optional => true;

    public void Set(LinuxResources? spec, string path)
    {
        if (spec?.Network is not { } n)
        {
            return;
        }
        Cgroup.SetOptionalValueUint(path, "net_cls.classid", n.ClassID);
    }

    public void Skip(LinuxResources? spec)
    {
        if (spec?.Network?.ClassID is not null)
        {
            throw new RunscException("Network.ClassID set but net_cls cgroup controller not found");
        }
    }
}

internal sealed class NetworkPrio : IController
{
    public bool Optional => true;

    public void Set(LinuxResources? spec, string path)
    {
        if (spec?.Network is not { } n)
        {
            return;
        }
        foreach (LinuxInterfacePriority prio in n.Priorities ?? [])
        {
            Cgroup.SetValue(path, "net_prio.ifpriomap", $"{prio.Name} {prio.Priority}");
        }
    }

    public void Skip(LinuxResources? spec)
    {
        if (spec?.Network?.Priorities is { Count: > 0 })
        {
            throw new RunscException("Network.Priorities set but net_prio cgroup controller not found");
        }
    }
}

internal sealed class Pids : IController
{
    public bool Optional => true;

    public void Skip(LinuxResources? spec)
    {
        if (spec?.Pids is { Limit: > 0 })
        {
            throw new RunscException("Pids.Limit set but pids cgroup controller not found");
        }
    }

    public void Set(LinuxResources? spec, string path)
    {
        if (spec?.Pids is not { Limit: > 0 } p)
        {
            return;
        }
        Cgroup.SetValue(path, "pids.max", p.Limit.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }
}

internal sealed class HugeTLB : IController
{
    public bool Optional => true;

    public void Skip(LinuxResources? spec)
    {
        if (spec?.HugepageLimits is { Count: > 0 })
        {
            throw new RunscException("HugepageLimits set but hugetlb cgroup controller not found");
        }
    }

    public void Set(LinuxResources? spec, string path)
    {
        foreach (LinuxHugepageLimit limit in spec?.HugepageLimits ?? [])
        {
            Cgroup.SetValue(path, $"hugetlb.{limit.Pagesize}.limit_in_bytes", limit.Limit.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }
}
