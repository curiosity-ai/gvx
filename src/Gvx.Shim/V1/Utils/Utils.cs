// Port of pkg/shim/v1/utils: utils.go (spec files and log paths),
// annotations.go, volumes.go (pod volume annotations and /dev/shm),
// fuse.go (FUSE connection aborts and gofer PIDs), and cleanup.go (rootfs
// cleanup leases).
//
// Errors are RunscException values with Go's text. The kubelet, mountinfo,
// and fusectl paths and statfs are settable for tests, as Go's package
// variables are.

using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Specs;
using SpecutilsPkg = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Shim.V1.Utils;

/// <summary>The fields of statfs(2) that the volume code reads.</summary>
public readonly record struct StatfsResult(Errno Err, long Type, ulong Bsize, ulong Frsize, ulong Blocks);

/// <summary>Package-level functions of pkg/shim/v1/utils.</summary>
public static class Utils
{
    private const string ConfigFilename = "config.json";

    // Annotations (annotations.go).
    internal const string SandboxLogDirAnnotation = "io.kubernetes.cri.sandbox-log-directory";
    internal const string SandboxUIDAnnotation = "io.kubernetes.cri.sandbox-uid";

    /// <summary>The CRI container type annotation (Go: ContainerTypeAnnotation).</summary>
    public const string ContainerTypeAnnotation = "io.kubernetes.cri.container-type";
    internal const string ContainerTypeSandbox = "sandbox";

    /// <summary>The CRI type of an application container (Go: ContainerTypeContainer).</summary>
    public const string ContainerTypeContainer = "container";

    /// <summary>Asks the shim to abort the container's FUSE connections at teardown.</summary>
    public const string FuseAbortOnTeardownAnnotation = "dev.gvisor.fuse.abort-on-teardown";

    // Volumes (volumes.go).
    internal const string VolumeKeyPrefix = "dev.gvisor.spec.mount.";
    private const string UdsFlagAnnotation = "dev.gvisor.flag.host-uds";
    private const string EmptyDirAnnotationPrefix = "dev.gvisor.empty-dir.";
    private const string EmptyDirForceSharedField = "force-shared";
    private const string DevshmName = "gvisorinternaldevshm";
    private const string EmptyDirVolumesDir = "kubernetes.io~empty-dir";
    private const string SelfFilestorePrefix = ".gvisor.filestore.";
    private const string GcsFuseSidecarTmpVolumeName = "gke-gcsfuse-tmp";
    private const long TmpfsMagic = 0x01021994;

    /// <summary>The kubelet's pod directory (Go: kubeletPodsDir).</summary>
    internal static string KubeletPodsDir { get; set; } = "/var/lib/kubelet/pods";

    /// <summary>statfs(2) (Go: the statfs variable).</summary>
    internal static Func<string, StatfsResult> Statfs { get; set; } = HostStatfs;

    /// <summary>The sysfs fusectl directory (Go: fuseConnectionsDir).</summary>
    internal static string FuseConnectionsDir { get; set; } = "/sys/fs/fuse/connections";

    /// <summary>The shim's mount table (Go: mountinfoPath).</summary>
    internal static string MountinfoPath { get; set; } = "/proc/self/mountinfo";

    /// <summary>Returned by WaitForProcessExit when the caller stops the wait (Go: ErrProcessWaitStopped).</summary>
    public static readonly RunscException ErrProcessWaitStopped = new("process wait stopped by caller");

    static Utils() => SpecJson.RegisterCollection(static () => new List<Mount>());

    // ------------------------------------------------------------ utils.go

    /// <summary>Reads the bundle's config.json (Go: ReadSpec).</summary>
    public static Spec ReadSpec(string bundle)
    {
        byte[] b = GoOs.ReadFile(GoPath.Join(bundle, ConfigFilename));
        var spec = new Spec();
        if (SpecJson.Unmarshal(b, spec) is { } err)
        {
            throw new RunscException(err);
        }
        return spec;
    }

    /// <summary>Writes the bundle's config.json (Go: WriteSpec).</summary>
    public static void WriteSpec(string bundle, Spec spec) =>
        GoOs.WriteFile(GoPath.Join(bundle, ConfigFilename), SpecJson.Marshal(spec), 0x1B6 /* 0666 */);

    /// <summary>Whether the spec is a pod sandbox; a spec without a container type is one (Go: IsSandbox).</summary>
    public static bool IsSandbox(Spec spec) =>
        spec.Annotations is null || !spec.Annotations.TryGetValue(ContainerTypeAnnotation, out string? t) || t == ContainerTypeSandbox;

    /// <summary>The user log path in the sandbox log directory, or "" (Go: UserLogPath).</summary>
    public static string UserLogPath(Spec spec) => LogPath(spec, "gvisor.log");

    /// <summary>The panic log path in the sandbox log directory, or "" (Go: PanicLogPath).</summary>
    public static string PanicLogPath(Spec? spec) => spec is null ? "" : LogPath(spec, "gvisor_panic.log");

    private static string LogPath(Spec spec, string name)
    {
        string dir = Annotation(spec, SandboxLogDirAnnotation);
        return dir.Length == 0 ? "" : GoPath.Join(dir, name);
    }

    private static string Annotation(Spec? s, string key) =>
        s?.Annotations is { } a && a.TryGetValue(key, out string? v) ? v : "";

    // ------------------------------------------------------ annotations.go

    /// <summary>
    /// Whether the container's FUSE connections are aborted at teardown: the
    /// spec's annotation, or else its sandbox's (Go: FuseAbortOnTeardown).
    /// </summary>
    public static bool FuseAbortOnTeardown(Spec? s, string bundle)
    {
        if (s?.Annotations is null)
        {
            return false;
        }
        if (Annotation(s, FuseAbortOnTeardownAnnotation) == "true")
        {
            return true;
        }
        if (bundle.Length != 0 && Annotation(s, SpecutilsPkg.ContainerdSandboxIDAnnotation) is { Length: > 0 } sandboxID)
        {
            if (TryReadSpec(GoPath.Join(GoPath.Dir(bundle), sandboxID)) is { Annotations: not null } sandboxSpec)
            {
                return Annotation(sandboxSpec, FuseAbortOnTeardownAnnotation) == "true";
            }
        }
        return false;
    }

    private static Spec? TryReadSpec(string bundle)
    {
        try
        {
            return ReadSpec(bundle);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return null;
        }
    }

    // ---------------------------------------------------------- volumes.go

    internal static string VolumeName(string k)
    {
        string t = TrimPrefix(k, VolumeKeyPrefix);
        int dot = t.IndexOf('.', StringComparison.Ordinal);
        return dot < 0 ? t : t[..dot];
    }

    internal static string VolumeFieldName(string k) => VolumeField(k).ToString();

    private static ReadOnlySpan<char> VolumeField(string k)
    {
        ReadOnlySpan<char> t = TrimPrefix(k, VolumeKeyPrefix);
        return t[(t.LastIndexOf('.') + 1)..];
    }

    private static string TrimPrefix(string s, string p) => s.StartsWith(p, StringComparison.Ordinal) ? s[p.Length..] : s;

    internal static bool IsVolumeKey(string k) => k.StartsWith(VolumeKeyPrefix, StringComparison.Ordinal);

    private static string VolumeSourceKey(string volume) => VolumeKeyPrefix + volume + ".source";

    private static string VolumeShareKey(string volume) => VolumeKeyPrefix + volume + ".share";

    private static string VolumeOptionsKey(string volume) => VolumeKeyPrefix + volume + ".options";

    /// <summary>
    /// The pod UID: the sandbox UID annotation, the sandbox log directory's
    /// name, or the sandbox bundle's spec (Go: PodUID).
    /// </summary>
    public static string PodUID(Spec? s, string bundle)
    {
        if (s?.Annotations is not null)
        {
            if (Annotation(s, SandboxUIDAnnotation) is { Length: > 0 } uid)
            {
                return uid;
            }
            if (Annotation(s, SandboxLogDirAnnotation) is { Length: > 0 } logDir)
            {
                ReadOnlySpan<char> name = BaseOf(logDir);
                int first = name.IndexOf('_');
                if (first < 0)
                {
                    // The old CRI log path: the directory is the UID.
                    return name.ToString();
                }
                int second = name[(first + 1)..].IndexOf('_');
                if (second >= 0)
                {
                    second += first + 1;
                    if (name[(second + 1)..].IndexOf('_') < 0)
                    {
                        // The new CRI log path: <namespace>_<name>_<uid>.
                        return name[(second + 1)..].ToString();
                    }
                }
            }
            if (bundle.Length != 0 && Annotation(s, SpecutilsPkg.ContainerdSandboxIDAnnotation) is { Length: > 0 } sandboxID)
            {
                if (TryReadSpec(GoPath.Join(GoPath.Dir(bundle), sandboxID)) is { } sandboxSpec)
                {
                    return PodUID(sandboxSpec, "");
                }
            }
        }
        throw new RunscException("could not determine pod UID from spec");
    }

    // Go: filepath.Base on Unix, as a view of p.
    private static ReadOnlySpan<char> BaseOf(string p)
    {
        ReadOnlySpan<char> t = p.AsSpan().TrimEnd('/');
        if (t.IsEmpty)
        {
            return p.Length == 0 ? "." : "/";
        }
        return t[(t.LastIndexOf('/') + 1)..];
    }

    private static string VolumePath(string volume, string uid)
    {
        List<string> dirs = GoGlob.Glob($"{KubeletPodsDir}/{uid}/volumes/*/{volume}");
        if (dirs.Count != 1)
        {
            throw new RunscException($"unexpected matched volume list [{string.Join(' ', dirs)}]");
        }
        return dirs[0];
    }

    private static bool IsVolumePath(string volume, string path)
    {
        // The pattern starts with KubeletPodsDir and a slash; when that
        // prefix has no glob meta characters, a path without it cannot match.
        string pods = KubeletPodsDir;
        if (pods.AsSpan().IndexOfAny("*?[\\") < 0 &&
            !(path.Length > pods.Length && path.StartsWith(pods, StringComparison.Ordinal) && path[pods.Length] == '/'))
        {
            return false;
        }
        try
        {
            return GoGlob.Match($"{KubeletPodsDir}/*/volumes/*/{volume}", path);
        }
        catch (GoBadPatternException)
        {
            return false;
        }
    }

    /// <summary>
    /// Adds the annotations runsc needs for pod volumes and turns /dev/shm
    /// into a pod volume. Returns whether the spec changed (Go:
    /// UpdateVolumeAnnotations). See volumes.go for the EmptyDir rules.
    /// </summary>
    public static bool UpdateVolumeAnnotations(Spec s)
    {
        bool updated = false;
        // Go ranges over the map while adding keys; the added keys are never
        // "type" keys, so a snapshot of the type keys visits the same ones.
        List<KeyValuePair<string, string>>? types = null;
        foreach (KeyValuePair<string, string> kv in s.Annotations ?? [])
        {
            if (IsVolumeKey(kv.Key) && VolumeField(kv.Key) is "type")
            {
                (types ??= []).Add(kv);
            }
        }
        if (types is not null)
        {
            foreach ((string k, string v) in types)
            {
                string volume = VolumeName(k);
                if (IsSandbox(s))
                {
                    string uid;
                    try
                    {
                        uid = PodUID(s, "");
                    }
                    catch (RunscException)
                    {
                        return false;
                    }
                    string path;
                    try
                    {
                        path = VolumePath(volume, uid);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"get volume path for {GoText.Quote(volume)}: {e.Message}", e);
                    }
                    s.Annotations![VolumeSourceKey(volume)] = path;
                    if (path.Contains(EmptyDirVolumesDir, StringComparison.Ordinal))
                    {
                        bool forceShared = EmptyDirForceShared(s.Annotations!, volume);
                        bool empty = IsEmptyDirEmpty(path);
                        if (!forceShared && empty)
                        {
                            s.Annotations[k] = "tmpfs";
                            if (v == "tmpfs")
                            {
                                SetSizeFromHostTmpfs(s.Annotations, volume, path);
                            }
                        }
                        else
                        {
                            Log.Infof($"EmptyDir volume {GoText.Quote(volume)} is shared or not empty, configuring bind mount annotations");
                            s.Annotations[k] = "bind";
                            s.Annotations[VolumeShareKey(volume)] = "shared";
                            if (volume == GcsFuseSidecarTmpVolumeName && Annotation(s, UdsFlagAnnotation).Length == 0)
                            {
                                s.Annotations[UdsFlagAnnotation] = "open";
                            }
                        }
                    }
                    updated = true;
                }
                else
                {
                    foreach (Mount m in s.Mounts ?? [])
                    {
                        if (!IsVolumePath(volume, m.Source))
                        {
                            continue;
                        }
                        if (m.Source.Contains(EmptyDirVolumesDir, StringComparison.Ordinal))
                        {
                            bool forceShared = EmptyDirForceShared(s.Annotations!, volume);
                            bool empty = IsEmptyDirEmpty(m.Source);
                            if (forceShared || !empty)
                            {
                                if (volume == GcsFuseSidecarTmpVolumeName && Annotation(s, UdsFlagAnnotation).Length == 0)
                                {
                                    s.Annotations![UdsFlagAnnotation] = "open";
                                }
                                continue;
                            }
                        }
                        if (SpecutilsPkg.ChangeMountType(m, v))
                        {
                            updated = true;
                        }
                    }
                }
            }
        }
        if (ConfigureShm(s))
        {
            updated = true;
        }
        return updated;
    }

    internal static bool EmptyDirForceShared(Dictionary<string, string> annotations, string volume)
    {
        string key = EmptyDirAnnotationPrefix + volume + "." + EmptyDirForceSharedField;
        if (!annotations.TryGetValue(key, out string? v))
        {
            return false;
        }
        if (!GoText.TryParseBool(v, out bool forceShared, out _))
        {
            Log.Warningf($"Ignoring invalid value {GoText.Quote(v)} for annotation {GoText.Quote(key)}");
            return false;
        }
        return forceShared;
    }

    // Go: isEmptyDirEmpty. Errors count as empty.
    private static bool IsEmptyDirEmpty(string path)
    {
        var names = new List<string>(2);
        try
        {
            foreach (string e in Directory.EnumerateFileSystemEntries(path))
            {
                names.Add(Path.GetFileName(e));
                if (names.Count == 2)
                {
                    break;
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Warningf($"failed to read {GoText.Quote(path)} to check if it is empty: {e.Message}");
            return true;
        }
        return names.Count == 0 || (names.Count == 1 && names[0].StartsWith(SelfFilestorePrefix, StringComparison.Ordinal));
    }

    private static StatfsResult HostStatfs(string path)
    {
        Span<byte> st = stackalloc byte[120];
        int r = Posix.Statfs(GoOs.CString(path), st);
        if (r < 0)
        {
            return new StatfsResult(Gvx.Host.HostErrno.FromResult(r), 0, 0, 0, 0);
        }
        // struct statfs on 64-bit Linux: f_type, f_bsize, f_blocks at 0, 8,
        // 16; f_frsize at 72.
        return new StatfsResult(Errno.NOERRNO, BitConverter.ToInt64(st), BitConverter.ToUInt64(st[8..]), BitConverter.ToUInt64(st[72..]), BitConverter.ToUInt64(st[16..]));
    }

    private static bool HostTmpfsSize(string path, out ulong size)
    {
        size = 0;
        StatfsResult st = Statfs(path);
        if (st.Err != Errno.NOERRNO)
        {
            Log.Warningf($"Failed to statfs {GoText.Quote(path)} to get its tmpfs size: {st.Err.HostMessage()}");
            return false;
        }
        if (st.Type != TmpfsMagic)
        {
            return false;
        }
        ulong blockSize = st.Frsize != 0 ? st.Frsize : st.Bsize;
        if (st.Blocks == 0 || blockSize == 0)
        {
            return false;
        }
        size = st.Blocks * blockSize;
        return true;
    }

    internal static bool HasSizeOption(string opts)
    {
        foreach (string o in opts.Split(','))
        {
            if (o.StartsWith("size=", StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    private static void SetSizeFromHostTmpfs(Dictionary<string, string> annotations, string volume, string hostPath)
    {
        string key = VolumeOptionsKey(volume);
        string opts = annotations.TryGetValue(key, out string? o) ? o : "";
        if (HasSizeOption(opts) || !HostTmpfsSize(hostPath, out ulong size))
        {
            return;
        }
        Log.Infof($"Setting size of volume {GoText.Quote(volume)} to {size} bytes, matching host tmpfs {GoText.Quote(hostPath)}");
        annotations[key] = opts.Length == 0 ? $"size={size}" : $"{opts},size={size}";
    }

    // Go: configureShm.
    private static bool ConfigureShm(Spec s)
    {
        const string shmPath = "/dev/shm";
        const string devshmType = "tmpfs";
        List<Mount> mounts = s.Mounts ?? [];
        int duplicate = mounts.FindIndex(m => m.Destination == shmPath && m.Type == devshmType);
        bool updated = false;
        foreach (Mount m in mounts)
        {
            if (m.Destination != shmPath || m.Type != "bind")
            {
                continue;
            }
            if (IsSandbox(s))
            {
                s.Annotations ??= new Dictionary<string, string>(StringComparer.Ordinal);
                s.Annotations[VolumeKeyPrefix + DevshmName + ".source"] = m.Source;
                s.Annotations[VolumeKeyPrefix + DevshmName + ".type"] = devshmType;
                s.Annotations[VolumeKeyPrefix + DevshmName + ".share"] = "pod";
                s.Annotations[VolumeKeyPrefix + DevshmName + ".options"] = "rw";
                SetSizeFromHostTmpfs(s.Annotations, DevshmName, m.Source);
                updated = true;
            }
            if (SpecutilsPkg.ChangeMountType(m, devshmType))
            {
                updated = true;
            }
            if (duplicate >= 0)
            {
                mounts.RemoveAt(duplicate);
                updated = true;
            }
            break;
        }
        return updated;
    }

    // ------------------------------------------------------------- fuse.go

    // Go: parseFuseMinorsFromMountinfo.
    internal static List<uint> ParseFuseMinorsFromMountinfo(string content, Func<string, bool>? match)
    {
        var minors = new List<uint>();
        var seen = new HashSet<uint>();
        foreach (string line in content.Split('\n'))
        {
            string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 7)
            {
                continue;
            }
            int sep = Array.IndexOf(fields, "-");
            if (sep == -1 || sep + 1 >= fields.Length)
            {
                continue;
            }
            string fsType = fields[sep + 1];
            if (fsType != "fuse" && !fsType.StartsWith("fuse.", StringComparison.Ordinal))
            {
                continue;
            }
            string[] parts = fields[2].Split(':');
            if (parts.Length != 2 || !GoText.TryParseUint(Encoding.UTF8.GetBytes(parts[1]), 10, out ulong minor64, 32))
            {
                continue;
            }
            uint minor = (uint)minor64;
            if (match is not null && !match(fields[4]))
            {
                continue;
            }
            if (seen.Add(minor))
            {
                minors.Add(minor);
            }
        }
        return minors;
    }

    internal static bool IsMountOrSubpath(string source, string mountPoint)
    {
        string s = GoPath.Clean(source);
        string m = GoPath.Clean(mountPoint);
        if (s == m)
        {
            return true;
        }
        return m == "/" ? s.StartsWith(m, StringComparison.Ordinal) : s.StartsWith(m + "/", StringComparison.Ordinal);
    }

    /// <summary>The minors of FUSE mounts at or below the mounts' sources (Go: FindFuseMountMinors).</summary>
    public static List<uint> FindFuseMountMinors(IReadOnlyList<Mount>? mounts)
    {
        var sources = new List<string>();
        foreach (Mount m in mounts ?? [])
        {
            if (m.Source.Length != 0)
            {
                sources.Add(GoPath.Clean(m.Source));
            }
        }
        if (sources.Count == 0 || ReadMountinfo() is not { } content)
        {
            return [];
        }
        return ParseFuseMinorsFromMountinfo(content, mp => sources.Exists(src => IsMountOrSubpath(src, mp)));
    }

    /// <summary>The minors of the pod's CSI FUSE mounts (Go: FindPodCSIFuseMinors).</summary>
    public static List<uint> FindPodCSIFuseMinors(string podUID)
    {
        if (podUID.Length == 0 || ReadMountinfo() is not { } content)
        {
            return [];
        }
        string sub = "/" + GoPath.Join("pods", podUID) + "/";
        return ParseFuseMinorsFromMountinfo(content, mp => mp.Contains(sub, StringComparison.Ordinal) &&
            (mp.Contains("kubernetes.io~csi", StringComparison.Ordinal) || mp.Contains("volume-subpaths", StringComparison.Ordinal)));
    }

    private static string? ReadMountinfo()
    {
        try
        {
            return Encoding.UTF8.GetString(GoOs.ReadFile(MountinfoPath));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            Log.Warningf($"Failed to read {MountinfoPath}: {e.Message}");
            return null;
        }
    }

    /// <summary>Aborts each FUSE connection; failures are joined (Go: AbortFuseMinors).</summary>
    public static void AbortFuseMinors(IReadOnlyList<uint> minors)
    {
        var errs = new List<string>();
        foreach (uint minor in minors)
        {
            try
            {
                AbortFuseConnection(minor);
                Log.Infof($"Aborted FUSE connection {minor}");
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                Log.Warningf($"Failed to abort FUSE connection {minor}: {e.Message}");
                errs.Add($"failed to abort FUSE connection {minor}: {e.Message}");
            }
        }
        if (errs.Count > 0)
        {
            throw new RunscException(string.Join('\n', errs));
        }
    }

    /// <summary>Go: AbortMountFuseConnections.</summary>
    public static void AbortMountFuseConnections(IReadOnlyList<Mount>? mounts) => AbortFuseMinors(FindFuseMountMinors(mounts));

    /// <summary>Go: AbortPodFuseConnections.</summary>
    public static void AbortPodFuseConnections(string podUID) => AbortFuseMinors(FindPodCSIFuseMinors(podUID));

    private static void AbortFuseConnection(uint minor)
    {
        Errno se = GoOs.TryStat(FuseConnectionsDir, out _);
        if (se == Errno.ENOENT)
        {
            Log.Warningf($"sysfs fusectl directory {GoText.Quote(FuseConnectionsDir)} is not mounted on host");
            throw new RunscException($"sysfs fusectl directory {GoText.Quote(FuseConnectionsDir)} is not mounted on host");
        }
        if (se != Errno.NOERRNO)
        {
            throw new RunscException($"failed to stat sysfs fusectl directory {GoText.Quote(FuseConnectionsDir)}: stat {FuseConnectionsDir}: {se.HostMessage()}");
        }
        string abortPath = GoPath.Join(FuseConnectionsDir, minor.ToString(System.Globalization.CultureInfo.InvariantCulture), "abort");
        GoFile f;
        try
        {
            f = GoOs.OpenFile(abortPath, 0x1 /* O_WRONLY */, 0);
        }
        catch (Exception e) when (e is RunscException or IOException && GoOs.IsNotExist(e))
        {
            return;
        }
        using (f)
        {
            try
            {
                f.Write("1"u8);
            }
            catch (IOException e) when (e is not GoPathError)
            {
                throw new RunscException($"failed to write to fuse abort file {GoText.Quote(abortPath)}: write {abortPath}: {e.Message}");
            }
        }
    }

    /// <summary>
    /// Aborts the FUSE connections of a container: the pod's CSI mounts when
    /// podUID is set, else the bundle's mounts (Go: AbortContainerFuse).
    /// </summary>
    public static void AbortContainerFuse(string podUID, string bundleDir, string containerID)
    {
        if (podUID.Length != 0)
        {
            AbortPodFuseConnections(podUID);
            return;
        }
        if (bundleDir.Length != 0)
        {
            Spec s = ReadSpec(bundleDir);
            AbortMountFuseConnections(s.Mounts);
            return;
        }
        throw new RunscException($"neither podUID nor bundleDir provided for container {GoText.Quote(containerID)}");
    }

    private static long ReadGoferPIDFromStateFile(string path)
    {
        byte[] data;
        try
        {
            data = GoOs.ReadFile(path);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return 0;
        }
        var s = new ContainerStateJson();
        if (SpecJson.Unmarshal(data, s) is not null)
        {
            return 0;
        }
        return s.GoferPid > 0 ? s.GoferPid : 0;
    }

    /// <summary>
    /// The gofer PID from runsc's state file, trying the sandbox's file
    /// name first (Go: FindGoferPID). 0 when unknown.
    /// </summary>
    public static long FindGoferPID(string rootDir, string bundleDir, string containerID)
    {
        if (rootDir.Length == 0 || containerID.Length == 0)
        {
            return 0;
        }
        if (bundleDir.Length != 0 && TryReadSpec(bundleDir) is { } s &&
            Gvx.Runsc.Specutils.Specutils.SandboxID(s, out string sbID) && sbID.Length != 0 && sbID != containerID)
        {
            long pid = ReadGoferPIDFromStateFile(GoPath.Join(rootDir, $"{containerID}_sandbox:{sbID}.state"));
            if (pid > 0)
            {
                return pid;
            }
        }
        return ReadGoferPIDFromStateFile(GoPath.Join(rootDir, $"{containerID}_sandbox:{containerID}.state"));
    }

    /// <summary>Whether the process is gone or a zombie, from /proc (Go: IsProcessDeadOrZombie).</summary>
    public static bool IsProcessDeadOrZombie(long pid)
    {
        string data;
        try
        {
            data = File.ReadAllText($"/proc/{pid}/status");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
        foreach (string line in data.Split('\n'))
        {
            if (line.StartsWith("State:", StringComparison.Ordinal))
            {
                string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                return fields.Length >= 2 && fields[1] is "Z" or "X";
            }
        }
        return false;
    }

    /// <summary>
    /// Polls every 250 ms until the process is gone; throws
    /// ErrProcessWaitStopped when stop fires first (Go: WaitForProcessExit).
    /// </summary>
    public static void WaitForProcessExit(long pid, CancellationToken stop)
    {
        if (IsProcessDeadOrZombie(pid))
        {
            return;
        }
        while (true)
        {
            if (stop.WaitHandle.WaitOne(250))
            {
                throw ErrProcessWaitStopped;
            }
            if (IsProcessDeadOrZombie(pid) || Posix.Kill((int)pid, 0) == -(int)Errno.ESRCH)
            {
                return;
            }
        }
    }

    // ---------------------------------------------------------- cleanup.go

    /// <summary>The lock file of a container's rootfs cleanup (Go: CleanupLockPath).</summary>
    public static string CleanupLockPath(string root, string id) =>
        GoPath.Join(root, ".shim-rootfs-cleanup", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(id))));
}

// Go: containerStateJSON, the part of runsc's state file FindGoferPID reads.
[GoName("utils.containerStateJSON")]
internal sealed class ContainerStateJson : GoStruct
{
    [Json("goferPid"), GoType("int")] public long GoferPid;
}

/// <summary>
/// Runs one rootfs cleanup per key at a time in this process, and one per
/// lock file across processes (Go: Cleanup).
/// </summary>
public sealed class Cleanup
{
    private readonly Lock _mu = new();
    private readonly Dictionary<string, Call> _pending = new(StringComparer.Ordinal);

    private sealed class Call
    {
        public readonly TaskCompletionSource Done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Exception? Err;
        public bool Retry;
    }

    private static readonly RunscException s_canceled = new("context canceled");

    /// <summary>
    /// Runs fn under the lease for key, or waits for the run in flight and
    /// returns its result (Go: Cleanup.Run). A run whose owner was canceled
    /// before fn started is retried. Throws fn's exception, or "context
    /// canceled" when ct fires.
    /// </summary>
    public void Run(CancellationToken ct, string key, Action fn)
    {
        while (true)
        {
            if (ct.IsCancellationRequested)
            {
                throw s_canceled;
            }
            Call? call;
            lock (_mu)
            {
                if (!_pending.TryGetValue(key, out call))
                {
                    call = new Call();
                    _pending[key] = call;
                    Call c = call;
                    _ = Task.Run(() =>
                    {
                        bool started = false;
                        Exception? err = null;
                        try
                        {
                            RunLocked(ct, key, () =>
                            {
                                started = true;
                                fn();
                            });
                        }
                        catch (Exception e)
                        {
                            err = e;
                        }
                        lock (_mu)
                        {
                            c.Err = err;
                            c.Retry = !started && ct.IsCancellationRequested;
                            _pending.Remove(key);
                            c.Done.SetResult();
                        }
                    }, CancellationToken.None);
                }
            }
            try
            {
                call.Done.Task.Wait(ct);
            }
            catch (OperationCanceledException)
            {
                throw s_canceled;
            }
            if (call.Retry)
            {
                continue;
            }
            if (call.Err is not null)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(call.Err);
            }
            return;
        }
    }

    // Go: runLockedCleanup.
    private static void RunLocked(CancellationToken ct, string path, Action fn)
    {
        GoOs.MkdirAll(GoPath.Dir(path), 0x1C0 /* 0700 */);
        while (true)
        {
            if (ct.IsCancellationRequested)
            {
                throw s_canceled;
            }
            GoFile file = GoOs.OpenFile(path, 0x40 | 0x2 | Gvx.Abi.Linux.O_NOFOLLOW /* O_CREAT|O_RDWR|O_NOFOLLOW */, 0x180 /* 0600 */);
            try
            {
                while (true)
                {
                    int r = Posix.Flock(file.Fd, 2 | 4 /* LOCK_EX|LOCK_NB */);
                    if (r == 0)
                    {
                        break;
                    }
                    if (r != -(int)Errno.EWOULDBLOCK && r != -(int)Errno.EINTR)
                    {
                        Errno e = Gvx.Host.HostErrno.FromResult(r);
                        throw new RunscException(e.HostMessage());
                    }
                    if (ct.WaitHandle.WaitOne(10))
                    {
                        throw s_canceled;
                    }
                }
                GoFileInfo owned = GoOs.Stat("/proc/self/fd/" + file.Fd.ToString(System.Globalization.CultureInfo.InvariantCulture));
                if (GoOs.TryStat(path, out GoFileInfo current, follow: false) != Errno.NOERRNO || !SameFile(owned, current))
                {
                    continue;
                }
                try
                {
                    if (ct.IsCancellationRequested)
                    {
                        throw s_canceled;
                    }
                    fn();
                    return;
                }
                finally
                {
                    if (GoOs.TryStat(path, out GoFileInfo now, follow: false) == Errno.NOERRNO && SameFile(owned, now))
                    {
                        try
                        {
                            File.Delete(path);
                        }
                        catch (IOException)
                        {
                        }
                    }
                }
            }
            finally
            {
                file.Dispose();
            }
        }
    }

    // Go: os.SameFile. Both names are the same path, so they are on the same
    // device unless a mount covers it in between; the inode and type decide.
    private static bool SameFile(GoFileInfo a, GoFileInfo b) => a.Ino == b.Ino && a.Mode == b.Mode;
}
