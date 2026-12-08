// Port of runsc/specutils/specutils.go: utility functions for OCI runtime
// specs.
//
// Where Go iterates a map and the order shows in the result (the names of
// AllCapabilities, MergeCapabilities, ResolveEnvs, and the order FixConfig
// applies annotations), the port uses insertion order; see
// docs/port/divergences.md.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Specs;
using Microsoft.Win32.SafeHandles;
using LinuxAbi = Gvx.Abi.Linux;
using Capability = Gvx.Abi.Capability;

namespace Gvx.Runsc.Specutils;

/// <summary>How to read a spec (Go: SpecOpts).</summary>
public sealed class SpecOpts
{
    public Config? Conf { get; set; }

    /// <summary>Requires the spec to have no Process and no Root.</summary>
    public bool NoRootContainer { get; set; }
}

/// <summary>A mount of the spec after the gofer has set it up (Go: ResolvedMount).</summary>
[GoName("specutils.ResolvedMount")]
public sealed class ResolvedMount : GoStruct
{
    [Json("spec")] public Mount Spec = new();

    /// <summary>True if the gofer serves the mount and its target is not a directory.</summary>
    [Json("nonDir", true)] public bool NonDir;
}

/// <summary>Builds runsc log file paths (Go: LogFileOpts).</summary>
/// <remarks>
/// %TIMESTAMP% becomes Timestamp as yyyymmdd-hhmmss.uuuuuu, %COMMAND%
/// Command, %TEST% Test, %ID% SandboxID, and %CID% CID.
/// </remarks>
public sealed class LogFileOpts : ILogFileOpts
{
    public string SandboxID { get; set; } = "";

    public string CID { get; set; } = "";

    public string Command { get; set; } = "";

    public string Test { get; set; } = "";

    public DateTime Timestamp { get; set; }

    /// <summary>Replaces the variables of logPattern.</summary>
    public string Build(string logPattern)
    {
        logPattern = logPattern.Replace("%TIMESTAMP%", Timestamp.ToString("yyyyMMdd-HHmmss.ffffff", CultureInfo.InvariantCulture), StringComparison.Ordinal);
        logPattern = logPattern.Replace("%COMMAND%", Command, StringComparison.Ordinal);
        logPattern = logPattern.Replace("%TEST%", Test, StringComparison.Ordinal);
        logPattern = logPattern.Replace("%ID%", SandboxID, StringComparison.Ordinal);
        logPattern = logPattern.Replace("%CID%", CID, StringComparison.Ordinal);
        return logPattern;
    }
}

/// <summary>Returned by SafeMount when the mount destination is a symlink (Go: ErrSymlinkMount).</summary>
public sealed class ErrSymlinkMount(string message) : RunscException(message);

/// <summary>Utility functions for OCI runtime specs (Go: package specutils).</summary>
public static partial class Specutils
{
    // annotationFlagPrefix allows annotations to change the value of flags:
    // "dev.gvisor.flag.<flag-name>": "<value>".
    private const string AnnotationFlagPrefix = "dev.gvisor.flag.";

    // annotationContainerNameRemap renames a container during restore:
    // "dev.gvisor.container-name-remap.<id>": "<from>=<to>".
    private const string AnnotationContainerNameRemap = "dev.gvisor.container-name-remap.";

    /// <summary>The rootfs upper layer tar path; append ".&lt;container-name&gt;" in multi-container pods.</summary>
    public const string AnnotationRootfsUpperTar = "dev.gvisor.tar.rootfs.upper";

    /// <summary>The value shown in /sys/devices/virtual/dmi/id/product_name for the whole sandbox.</summary>
    public const string AnnotationProductName = "dev.gvisor.dmi.product-name";

    // annotationSeccomp says what seccomp rules a container was given:
    // "dev.gvisor.internal.seccomp.<container-name>": "RuntimeDefault".
    private const string AnnotationSeccomp = "dev.gvisor.internal.seccomp.";
    private const string AnnotationSeccompRuntimeDefault = "RuntimeDefault";

    /// <summary>Enables the TPU proxy on a pod.</summary>
    public const string AnnotationTPU = "dev.gvisor.internal.tpuproxy";

    /// <summary>Controls the CPU features exposed to applications.</summary>
    public const string AnnotationCPUFeatures = "dev.gvisor.internal.cpufeatures";

    /// <summary>The pidfs file system magic.</summary>
    public const long PIDFS_MAGIC = 0x50494446;

    /// <summary>The runsc binary; normally this binary.</summary>
    public static string ExePath { get; set; } = "/proc/self/exe";

    /// <summary>The supported spec version.</summary>
    public static string Version { get; set; } = SpecsGo.Version;

    private static readonly Lazy<Features> s_features = new(BuildFeatures);

    /// <summary>Writes the spec in a human-friendly format to the debug log.</summary>
    public static void LogSpecDebug(Spec orig, bool logSeccomp)
    {
        if (Log.IsLogging(LogLevel.Debug))
        {
            LogSpecCustomLogger(orig, logSeccomp, static m => Log.Debugf($"{m}"));
        }
    }

    /// <summary>Writes the spec in a human-friendly format to logf.</summary>
    public static void LogSpecCustomLogger(Spec orig, bool logSeccomp, Action<string> logf)
    {
        // Strip down parts of the spec that are not interesting.
        Spec spec = orig.DeepCopy<Spec>();
        if (spec.Linux is not null)
        {
            if (!logSeccomp)
            {
                spec.Linux.Seccomp = null;
            }
            spec.Linux.MaskedPaths = null;
            spec.Linux.ReadonlyPaths = null;
            if (spec.Linux.Resources is not null)
            {
                spec.Linux.Resources.Devices = null;
            }
        }
        if (spec.Process is not null)
        {
            spec.Process.Env = null;
        }
        logf("Spec:\n" + Encoding.UTF8.GetString(SpecJson.MarshalIndent(spec, "", "  ")));
    }

    /// <summary>
    /// Validates that the spec is compatible with runsc. noRootContainer
    /// requires the spec to have no Process and no Root. Throws with Go's message.
    /// </summary>
    public static void ValidateSpec(Spec spec, Config conf, bool noRootContainer)
    {
        // Mandatory fields.
        if (noRootContainer)
        {
            if (spec.Process is not null)
            {
                throw new RunscException($"Spec.Process must not be defined with --no-root-container: {GoSyntax.PlusVPtr(spec.Process)}");
            }
            if (spec.Root is not null)
            {
                throw new RunscException($"Spec.Root must not be defined with --no-root-container: {GoSyntax.PlusVPtr(spec.Root)}");
            }
        }
        else
        {
            if (spec.Process is null)
            {
                throw new RunscException($"Spec.Process must be defined: {GoSyntax.PlusVPtr(spec)}");
            }
            if (spec.Process.Args is not { Count: > 0 })
            {
                throw new RunscException($"Spec.Process.Arg must be defined: {GoSyntax.PlusVPtr(spec.Process)}");
            }
            if (spec.Root is null)
            {
                throw new RunscException($"Spec.Root must be defined: {GoSyntax.PlusVPtr(spec)}");
            }
            if (spec.Root.Path.Length == 0)
            {
                throw new RunscException($"Spec.Root.Path must be defined: {GoSyntax.PlusVPtr(spec.Root)}");
            }
        }

        // Unsupported fields.
        if (spec.Solaris is not null)
        {
            throw new RunscException($"Spec.Solaris is not supported: {GoSyntax.PlusVPtr(spec)}");
        }
        if (spec.Windows is not null)
        {
            throw new RunscException($"Spec.Windows is not supported: {GoSyntax.PlusVPtr(spec)}");
        }
        if (spec.Process is not null)
        {
            if (spec.Process.SelinuxLabel.Length != 0)
            {
                throw new RunscException($"SELinux is not supported: {spec.Process.SelinuxLabel}");
            }
            // Docker uses AppArmor by default, so just log that it's being ignored.
            if (spec.Process.ApparmorProfile.Length != 0)
            {
                Log.Warningf($"AppArmor profile {GoText.Quote(spec.Process.ApparmorProfile)} is being ignored");
            }
        }

        if (spec.Linux is not null && spec.Linux.RootfsPropagation.Length != 0 && ValidateRootfsPropagation(spec.Linux.RootfsPropagation) is { } perr)
        {
            throw new RunscException(perr);
        }
        if (IsRootContainer(spec) && GetNS(SpecsGo.UTSNamespace, spec, out LinuxNamespace utsns) && utsns.Path.Length != 0)
        {
            throw new RunscException($"joining UTS namespace {GoText.Quote(utsns.Path)} is not supported");
        }
        foreach (Mount m in spec.Mounts ?? [])
        {
            ValidateMount(m.Copy<Mount>());
        }

        // Validate rootfs upper tar annotation.
        if (RootfsTarUpperPath(spec).Length != 0)
        {
            if (!conf.AllowRootfsTarAnnotation)
            {
                throw new RunscException("rootfs tar annotation is disabled, use --allow-rootfs-tar-annotation to enable it");
            }
            if (spec.Root is null)
            {
                throw new RunscException("rootfs tar upper path is set but Spec.Root is not defined");
            }
            if (spec.Root.Readonly)
            {
                throw new RunscException("rootfs tar upper path is set but rootfs is readonly");
            }
        }

        ProductName(spec);

        // CRI specifies whether a container starts a new sandbox or joins one.
        switch (SpecContainerType(spec))
        {
            case ContainerType.Container:
                // A container joining a sandbox must name it.
                if (!SandboxID(spec, out _))
                {
                    throw new RunscException("spec has container-type of container, but no sandbox ID set");
                }
                break;
            case ContainerType.Unknown:
                throw new RunscException("unknown container-type");
        }
    }

    // absPath makes rel absolute by prepending base unless it already is.
    private static string AbsPath(string @base, string rel) => GoPath.IsAbs(rel) ? rel : GoPath.Join(@base, rel);

    /// <summary>
    /// Returns a sealed (read-only) memfd copy of the spec, encoded as JSON,
    /// so every process sees the same spec.
    /// </summary>
    public static FileStream CopySpec(Spec spec)
    {
        byte[] data = SpecJson.Marshal(spec);
        int fd = Posix.MemfdCreate(GoOs.CString("config.json"), (uint)(LinuxAbi.MFD_CLOEXEC | LinuxAbi.MFD_ALLOW_SEALING));
        if (fd < 0)
        {
            throw new RunscException($"cannot create memfd: {HostErrno.FromResult(fd).HostMessage()}");
        }
        var f = new FileStream(new SafeFileHandle(fd, ownsHandle: true), FileAccess.ReadWrite);
        try
        {
            ReadOnlySpan<byte> rest = data;
            long off = 0;
            while (!rest.IsEmpty)
            {
                long n = Posix.Pwrite(fd, rest, off);
                if (n < 0)
                {
                    throw new RunscException($"cannot write spec copy: write config.json: {HostErrno.FromResult(n).HostMessage()}");
                }
                rest = rest[(int)n..];
                off += n;
            }
            int r = Posix.Fcntl(fd, LinuxAbi.F_ADD_SEALS, LinuxAbi.F_SEAL_SEAL | LinuxAbi.F_SEAL_SHRINK | LinuxAbi.F_SEAL_GROW | LinuxAbi.F_SEAL_WRITE);
            if (r < 0)
            {
                throw new RunscException($"cannot seal spec copy: {HostErrno.FromResult(r).HostMessage()}");
            }
        }
        catch
        {
            f.Dispose();
            throw;
        }
        return f;
    }

    /// <summary>
    /// Reads the OCI spec in bundleDir/config.json and fixes it up (see
    /// ReadSpecFromFile). Throws with Go's message.
    /// </summary>
    public static Spec ReadSpec(string bundleDir, SpecOpts opts)
    {
        string path = GoPath.Join(bundleDir, "config.json");
        FileStream specFile;
        try
        {
            specFile = new FileStream(new SafeFileHandle(GoOs.Open(path, 0, 0), ownsHandle: true), FileAccess.Read);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"error opening spec file {GoText.Quote(path)}: {e.Message}", e);
        }
        using (specFile)
        {
            return ReadSpecFromFile(bundleDir, specFile, path, opts);
        }
    }

    /// <summary>
    /// Reads the spec from the start of specFile without moving its offset.
    /// Relative paths become absolute under bundleDir, and seccomp rules are
    /// dropped when the container uses RuntimeDefault. name is the file name
    /// that errors print. Throws with Go's message.
    /// </summary>
    public static Spec ReadSpecFromFile(string bundleDir, FileStream specFile, string name, SpecOpts opts)
    {
        byte[] specBytes;
        try
        {
            using var ms = new MemoryStream();
            byte[] buf = new byte[32 * 1024];
            long off = 0;
            int n;
            while ((n = RandomAccess.Read(specFile.SafeFileHandle, buf, off)) > 0)
            {
                ms.Write(buf, 0, n);
                off += n;
            }
            specBytes = ms.ToArray();
        }
        catch (IOException e)
        {
            throw new RunscException($"error reading spec from file {GoText.Quote(name)}: {e.Message}", e);
        }
        Spec spec = ParseSpec(specBytes, name);
        ValidateSpec(spec, opts.Conf!, opts.NoRootContainer);
        FixSpec(spec, bundleDir);
        return spec;
    }

    /// <summary>
    /// Decodes spec bytes as ReadSpecFromFile does: strictly first, then
    /// loosely with a warning about unknown fields. Throws with Go's message.
    /// </summary>
    public static Spec ParseSpec(byte[] specBytes, string name)
    {
        var spec = new Spec();
        if (SpecJson.DecodeStrict(specBytes, spec) is { } errStrict)
        {
            // Go decodes again into the same value.
            if (SpecJson.Unmarshal(specBytes, spec) is { } errLoose)
            {
                throw new RunscException($"error unmarshaling spec from file {GoText.Quote(name)}: {errLoose}\n {Encoding.UTF8.GetString(specBytes)}");
            }
            Log.Warningf($"OCI spec file {GoText.Quote(name)} contains fields unknown to `runsc`: {errStrict}. Ignoring these fields and continuing anyway.");
        }
        return spec;
    }

    private static void FixSpec(Spec spec, string bundleDir)
    {
        // Turn any relative paths in the spec to absolute by prepending the bundleDir.
        if (spec.Root is not null)
        {
            spec.Root.Path = AbsPath(bundleDir, spec.Root.Path);
        }
        foreach (Mount m in spec.Mounts ?? [])
        {
            if (m.Source.Length != 0)
            {
                m.Source = AbsPath(bundleDir, m.Source);
            }
        }

        string containerName = ContainerNameNoRemap(spec);
        if (containerName.Length > 0 && spec.Annotations is not null)
        {
            // Seccomp rules are redundant in gVisor; drop them for RuntimeDefault.
            foreach ((string annotation, string val) in spec.Annotations)
            {
                if (annotation == AnnotationSeccomp + containerName && val == AnnotationSeccompRuntimeDefault &&
                    spec.Linux?.Seccomp is not null)
                {
                    Log.Debugf($"Seccomp is being ignored because annotation {GoText.Quote(AnnotationSeccomp)} is set to default.");
                    spec.Linux.Seccomp = null;
                }
            }
        }
    }

    /// <summary>
    /// Applies config bundle and flag annotations of the spec to conf, then
    /// validates it. Throws with Go's message.
    /// </summary>
    public static void FixConfig(Config conf, Spec spec)
    {
        // Look for config bundle annotations and verify that they exist.
        const string ConfigBundlePrefix = "dev.gvisor.bundle.";
        var bundles = new List<string>();
        foreach ((string annotation, string val) in spec.Annotations ?? [])
        {
            if (!annotation.StartsWith(ConfigBundlePrefix, StringComparison.Ordinal))
            {
                continue;
            }
            if (val != "true")
            {
                throw new RunscException($"invalid value {GoText.Quote(val)} for annotation {GoText.Quote(annotation)} (must be set to 'true' or removed entirely)");
            }
            string bundleName = annotation[ConfigBundlePrefix.Length..];
            if (!Config.Bundles.ContainsKey(bundleName))
            {
                Log.Warningf($"Bundle name {GoText.Quote(bundleName)} (from annotation {GoText.Quote(annotation)}={GoText.Quote(val)}) does not exist; this bundle may have been deprecated. Skipping.");
                continue;
            }
            bundles.Add(bundleName);
        }

        if (bundles.Count > 0)
        {
            Log.Infof($"Applying config bundles: {GoText.List(bundles)}");
            Wrap(() => conf.ApplyBundles(Flag.CommandLine, [.. bundles]));
        }

        foreach ((string annotation, string val) in spec.Annotations ?? [])
        {
            if (annotation.StartsWith(AnnotationFlagPrefix, StringComparison.Ordinal))
            {
                // Override flags per sandbox instance.
                string name = annotation[AnnotationFlagPrefix.Length..];
                Log.Infof($"Overriding flag from flag annotation: --{name}={GoText.Quote(val)}");
                Wrap(() => conf.Override(Flag.CommandLine, name, val, force: false));
            }
        }
        // Validate once after all annotations apply: annotations may resolve
        // conflicts that bundles or earlier annotations introduce.
        Wrap(conf.Validate);
    }

    private static void Wrap(Action a)
    {
        try
        {
            a();
        }
        catch (ConfigException e)
        {
            throw new RunscException(e.Message, e);
        }
    }

    /// <summary>Reads the resolved mounts from a file. Throws with Go's message.</summary>
    public static List<ResolvedMount>? ReadMounts(Stream f)
    {
        byte[] bytes;
        try
        {
            using var ms = new MemoryStream();
            f.CopyTo(ms);
            bytes = ms.ToArray();
        }
        catch (IOException e)
        {
            throw new RunscException($"error reading mounts: {e.Message}", e);
        }
        if (SpecJson.UnmarshalList(bytes, out List<ResolvedMount>? mounts) is { } err)
        {
            throw new RunscException($"error unmarshaling mounts: {err}\nJSON bytes:\n{Encoding.UTF8.GetString(bytes)}");
        }
        return mounts;
    }

    /// <summary>
    /// Replaces the mounts of spec with the resolved mounts and copies NonDir
    /// to the gofer mount config of each mount that has one. mountConfs holds
    /// the root config, then those of the mounts in order. On error nothing changes.
    /// </summary>
    public static void ApplyResolvedMounts(Spec spec, IList<GoferMountConf> mountConfs, List<ResolvedMount>? resolved)
    {
        int numConfs = 1; // The first config is for the rootfs.
        foreach (ResolvedMount m in resolved ?? [])
        {
            if (HasMountConfig(m.Spec))
            {
                numConfs++;
            }
        }
        if (numConfs != mountConfs.Count)
        {
            throw new RunscException($"the root and the resolved mounts need {numConfs} gofer mount configs, but there are {mountConfs.Count}");
        }
        var mounts = new List<Mount>(resolved?.Count ?? 0);
        int mountIdx = 1;
        foreach (ResolvedMount m in resolved ?? [])
        {
            mounts.Add(m.Spec.Copy<Mount>());
            if (!HasMountConfig(m.Spec))
            {
                continue;
            }
            mountConfs[mountIdx].NonDir = m.NonDir;
            mountIdx++;
        }
        spec.Mounts = mounts;
    }

    /// <summary>
    /// Changes m.Type to newType, dropping bind options when newType is not
    /// "bind". Returns true if m changed.
    /// </summary>
    public static bool ChangeMountType(Mount m, string newType)
    {
        bool updated = false;
        if (m.Type != newType)
        {
            m.Type = newType;
            updated = true;
        }

        // The OCI spec allows bind mounts in options only, so drop bind and
        // rbind when the new type is not bind.
        if (newType != "bind")
        {
            var newOpts = new List<string>(m.Options?.Count ?? 0);
            foreach (string opt in m.Options ?? [])
            {
                if (opt is not "rbind" and not "bind")
                {
                    newOpts.Add(opt);
                }
                else
                {
                    updated = true;
                }
            }
            m.Options = newOpts;
        }
        return updated;
    }

    // capFromName maps capability names to values, in Go source order.
    private static readonly Dictionary<string, Capability> s_capFromName = new(StringComparer.Ordinal)
    {
        ["CAP_CHOWN"] = LinuxAbi.CAP_CHOWN,
        ["CAP_DAC_OVERRIDE"] = LinuxAbi.CAP_DAC_OVERRIDE,
        ["CAP_DAC_READ_SEARCH"] = LinuxAbi.CAP_DAC_READ_SEARCH,
        ["CAP_FOWNER"] = LinuxAbi.CAP_FOWNER,
        ["CAP_FSETID"] = LinuxAbi.CAP_FSETID,
        ["CAP_KILL"] = LinuxAbi.CAP_KILL,
        ["CAP_SETGID"] = LinuxAbi.CAP_SETGID,
        ["CAP_SETUID"] = LinuxAbi.CAP_SETUID,
        ["CAP_SETPCAP"] = LinuxAbi.CAP_SETPCAP,
        ["CAP_LINUX_IMMUTABLE"] = LinuxAbi.CAP_LINUX_IMMUTABLE,
        ["CAP_NET_BIND_SERVICE"] = LinuxAbi.CAP_NET_BIND_SERVICE,
        ["CAP_NET_BROADCAST"] = LinuxAbi.CAP_NET_BROADCAST,
        ["CAP_NET_ADMIN"] = LinuxAbi.CAP_NET_ADMIN,
        ["CAP_NET_RAW"] = LinuxAbi.CAP_NET_RAW,
        ["CAP_IPC_LOCK"] = LinuxAbi.CAP_IPC_LOCK,
        ["CAP_IPC_OWNER"] = LinuxAbi.CAP_IPC_OWNER,
        ["CAP_SYS_MODULE"] = LinuxAbi.CAP_SYS_MODULE,
        ["CAP_SYS_RAWIO"] = LinuxAbi.CAP_SYS_RAWIO,
        ["CAP_SYS_CHROOT"] = LinuxAbi.CAP_SYS_CHROOT,
        ["CAP_SYS_PTRACE"] = LinuxAbi.CAP_SYS_PTRACE,
        ["CAP_SYS_PACCT"] = LinuxAbi.CAP_SYS_PACCT,
        ["CAP_SYS_ADMIN"] = LinuxAbi.CAP_SYS_ADMIN,
        ["CAP_SYS_BOOT"] = LinuxAbi.CAP_SYS_BOOT,
        ["CAP_SYS_NICE"] = LinuxAbi.CAP_SYS_NICE,
        ["CAP_SYS_RESOURCE"] = LinuxAbi.CAP_SYS_RESOURCE,
        ["CAP_SYS_TIME"] = LinuxAbi.CAP_SYS_TIME,
        ["CAP_SYS_TTY_CONFIG"] = LinuxAbi.CAP_SYS_TTY_CONFIG,
        ["CAP_MKNOD"] = LinuxAbi.CAP_MKNOD,
        ["CAP_LEASE"] = LinuxAbi.CAP_LEASE,
        ["CAP_AUDIT_WRITE"] = LinuxAbi.CAP_AUDIT_WRITE,
        ["CAP_AUDIT_CONTROL"] = LinuxAbi.CAP_AUDIT_CONTROL,
        ["CAP_SETFCAP"] = LinuxAbi.CAP_SETFCAP,
        ["CAP_MAC_OVERRIDE"] = LinuxAbi.CAP_MAC_OVERRIDE,
        ["CAP_MAC_ADMIN"] = LinuxAbi.CAP_MAC_ADMIN,
        ["CAP_SYSLOG"] = LinuxAbi.CAP_SYSLOG,
        ["CAP_WAKE_ALARM"] = LinuxAbi.CAP_WAKE_ALARM,
        ["CAP_BLOCK_SUSPEND"] = LinuxAbi.CAP_BLOCK_SUSPEND,
        ["CAP_AUDIT_READ"] = LinuxAbi.CAP_AUDIT_READ,
        ["CAP_PERFMON"] = LinuxAbi.CAP_PERFMON,
        ["CAP_BPF"] = LinuxAbi.CAP_BPF,
        ["CAP_CHECKPOINT_RESTORE"] = LinuxAbi.CAP_CHECKPOINT_RESTORE,
    };

    /// <summary>
    /// Returns the TaskCapabilities of the spec capabilities, without
    /// CAP_NET_RAW unless enableRaw. Throws for an unknown name.
    /// </summary>
    public static TaskCapabilities Capabilities(bool enableRaw, LinuxCapabilities? specCaps)
    {
        Capability? skip = enableRaw ? null : LinuxAbi.CAP_NET_RAW;
        var caps = new TaskCapabilities();
        if (specCaps is not null)
        {
            caps.BoundingCaps = CapsFromNames(specCaps.Bounding, skip);
            caps.EffectiveCaps = CapsFromNames(specCaps.Effective, skip);
            caps.InheritableCaps = CapsFromNames(specCaps.Inheritable, skip);
            caps.PermittedCaps = CapsFromNames(specCaps.Permitted, skip);
            caps.AmbientCaps = CapsFromNames(specCaps.Ambient, skip);
        }
        return caps;
    }

    /// <summary>Returns LinuxCapabilities with every capability in each set (one shared list, as in Go).</summary>
    public static LinuxCapabilities AllCapabilities()
    {
        List<string> names = [.. s_capFromName.Keys];
        return new LinuxCapabilities { Bounding = names, Effective = names, Inheritable = names, Permitted = names, Ambient = names };
    }

    /// <summary>Returns a CapabilitySet with every capability.</summary>
    public static CapabilitySet AllCapabilitiesSet()
    {
        var rv = default(CapabilitySet);
        foreach (Capability cap in s_capFromName.Values)
        {
            rv = rv.Add(cap);
        }
        return rv;
    }

    /// <summary>Merges the capabilities of first and second, without repeats.</summary>
    public static LinuxCapabilities MergeCapabilities(LinuxCapabilities first, LinuxCapabilities second) => new()
    {
        Bounding = MergeUnique(first.Bounding, second.Bounding),
        Effective = MergeUnique(first.Effective, second.Effective),
        Inheritable = MergeUnique(first.Inheritable, second.Inheritable),
        Permitted = MergeUnique(first.Permitted, second.Permitted),
        Ambient = MergeUnique(first.Ambient, second.Ambient),
    };

    /// <summary>Removes drop from every capability set.</summary>
    public static void DropCapability(LinuxCapabilities caps, string drop)
    {
        caps.Bounding = Remove(caps.Bounding, drop);
        caps.Effective = Remove(caps.Effective, drop);
        caps.Inheritable = Remove(caps.Inheritable, drop);
        caps.Permitted = Remove(caps.Permitted, drop);
        caps.Ambient = Remove(caps.Ambient, drop);
    }

    private static List<string> MergeUnique(params List<string>?[] strSlices)
    {
        var common = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (List<string>? strSlice in strSlices)
        {
            foreach (string s in strSlice ?? [])
            {
                if (seen.Add(s))
                {
                    common.Add(s);
                }
            }
        }
        return common;
    }

    private static List<string>? Remove(List<string>? ss, string rem)
    {
        List<string>? o = null;
        foreach (string s in ss ?? [])
        {
            if (s != rem)
            {
                (o ??= []).Add(s);
            }
        }
        return o;
    }

    private static CapabilitySet CapsFromNames(List<string>? names, Capability? skip)
    {
        var caps = new List<Capability>();
        foreach (string n in names ?? [])
        {
            if (!s_capFromName.TryGetValue(n, out Capability c))
            {
                throw new RunscException($"unknown capability {GoText.Quote(n)}");
            }
            if (skip is { } sk && c == sk)
            {
                continue;
            }
            caps.Add(c);
        }
        return CapabilitySet.OfMany([.. caps]);
    }

    /// <summary>Reports whether the mount can be mounted as an external gofer.</summary>
    public static bool IsGoferMount(Mount m)
    {
        m = m.Copy<Mount>();
        MaybeConvertToBindMount(m);
        return m.Type == "bind" && m.Source.Length != 0;
    }

    /// <summary>Reports whether the mount can be mounted as EROFS.</summary>
    public static bool IsErofsMount(Mount m) => m.Type == "erofs";

    /// <summary>Reports whether the mount has a GoferMountConf.</summary>
    public static bool HasMountConfig(Mount m) => IsGoferMount(m) || IsErofsMount(m);

    /// <summary>Reports whether the mount maps both UIDs and GIDs.</summary>
    public static bool IsIDMappedMount(Mount m) => m.UIDMappings is { Count: > 0 } && m.GIDMappings is { Count: > 0 };

    /// <summary>Sets the mount type to "bind" if an option is "bind" or "rbind", as the OCI spec requires.</summary>
    public static void MaybeConvertToBindMount(Mount m)
    {
        if (m.Type == "bind")
        {
            return;
        }
        foreach (string opt in m.Options ?? [])
        {
            if (opt is "bind" or "rbind")
            {
                m.Type = "bind";
                return;
            }
        }
    }

    /// <summary>
    /// Waits until ready returns true, with exponential backoff up to
    /// timeout nanoseconds. Throws when ready fails, the process exits, or
    /// time runs out.
    /// </summary>
    public static void WaitForReady(int pid, long timeout, Func<bool> ready)
    {
        // cenkalti/backoff's exponential policy: 1ms initial, 1.5x, 1s cap,
        // +-50% jitter.
        var deadline = DateTime.UtcNow + TimeSpan.FromTicks(timeout / 100);
        double interval = 1;
        while (true)
        {
            if (ready())
            {
                return;
            }
            long child = Posix.Wait4(pid, out _, 1 /* WNOHANG */);
            if (child < 0)
            {
                throw new RunscException($"error waiting for process: {HostErrno.FromResult(child).HostMessage()}");
            }
            if (child == pid)
            {
                throw new RunscException($"process {pid} has terminated");
            }
            double next = interval * (0.5 + Random.Shared.NextDouble());
            if (DateTime.UtcNow + TimeSpan.FromMilliseconds(next) > deadline)
            {
                throw new RunscException($"process {pid} not running yet");
            }
            Thread.Sleep(TimeSpan.FromMilliseconds(next));
            interval = Math.Min(interval * 1.5, 1000);
        }
    }

    /// <summary>
    /// Reports whether the process with pid and identity runs and is not a
    /// zombie. Nonpositive and missing pids give false.
    /// </summary>
    public static bool IsProcessRunning(long pid, ulong identity)
    {
        if (pid <= 0)
        {
            return false;
        }
        Errno err = OpenProcess(pid, identity, out int pidfd);
        if (err == Errno.ESRCH)
        {
            return false;
        }
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"cannot open pidfd for process {pid}: {err.HostMessage()}");
        }
        try
        {
            Span<PollEvent> pfds = [new PollEvent { FD = pidfd, Events = 1 /* POLLIN */ }];
            while (true)
            {
                int n = Posix.Poll(pfds, 0);
                Errno e = HostErrno.FromResult(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                if (e != Errno.NOERRNO)
                {
                    throw new RunscException($"polling pidfd for process {pid}: {e.HostMessage()}");
                }
                // A pidfd turns readable when the process exits, zombies included.
                return n == 0;
            }
        }
        finally
        {
            Posix.Close(pidfd);
        }
    }

    /// <summary>Returns a stable, unique identifier of the process, or 0 on hosts without pidfs.</summary>
    public static ulong ProcessIdentity(long pid)
    {
        Errno err = OpenProcess(pid, 0, out int pidfd);
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"cannot open pidfd for process {pid}: {err.HostMessage()}");
        }
        try
        {
            err = PidfdIdentity(pidfd, out ulong id, out string? msg);
            return err == Errno.NOERRNO ? id : throw new RunscException(msg!);
        }
        finally
        {
            Posix.Close(pidfd);
        }
    }

    private static Errno PidfdIdentity(int pidfd, out ulong id, out string? msg)
    {
        id = 0;
        msg = null;
        Span<byte> fs = stackalloc byte[128];
        int r = Posix.Fstatfs(pidfd, fs);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            msg = $"cannot statfs pidfd: {e.HostMessage()}";
            return e;
        }
        if (BinaryPrimitives.ReadInt64LittleEndian(fs) != PIDFS_MAGIC)
        {
            return Errno.NOERRNO;
        }
        Span<byte> st = stackalloc byte[256];
        r = Posix.Fstatat(pidfd, "\0"u8, st, LinuxAbi.AT_EMPTY_PATH);
        if (r < 0)
        {
            Errno e = HostErrno.FromResult(r);
            msg = $"cannot stat pidfd: {e.HostMessage()}";
            return e;
        }
        id = BinaryPrimitives.ReadUInt64LittleEndian(st[8..]);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Opens a pidfd for the process with pid and identity; ESRCH when there
    /// is none. Identity 0 matches any process with pid.
    /// </summary>
    public static Errno OpenProcess(long pid, ulong identity, out int pidfd)
    {
        long r = Posix.Syscall6(Sysno.PidfdOpen, (ulong)pid, 0, 0, 0, 0, 0);
        Errno err = HostErrno.FromResult(r);
        pidfd = r < 0 ? -1 : (int)r;
        if (err == Errno.EINVAL)
        {
            return Errno.ESRCH; // pid is a thread, not a process.
        }
        if (err != Errno.NOERRNO || identity == 0)
        {
            return err;
        }
        err = PidfdIdentity(pidfd, out ulong got, out _);
        if (err == Errno.NOERRNO && got != identity)
        {
            err = Errno.ESRCH;
        }
        if (err != Errno.NOERRNO)
        {
            Posix.Close(pidfd);
            pidfd = -1;
        }
        return err;
    }

    /// <summary>Sends SIGKILL to the process with pid and identity, if it exists.</summary>
    public static void KillProcess(long pid, ulong identity)
    {
        Errno err = OpenProcess(pid, identity, out int pidfd);
        if (err == Errno.ESRCH)
        {
            return;
        }
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"cannot open pidfd for process {pid}: {err.HostMessage()}");
        }
        try
        {
            Errno e = HostErrno.FromResult(Posix.Syscall6(Sysno.PidfdSendSignal, (ulong)pidfd, 9 /* SIGKILL */, 0, 0, 0, 0));
            if (e != Errno.NOERRNO && e != Errno.ESRCH)
            {
                throw new RunscException($"cannot kill process {pid}: {e.HostMessage()}");
            }
        }
        finally
        {
            Posix.Close(pidfd);
        }
    }

    /// <summary>
    /// Waits up to timeout nanoseconds for the process with pid and identity,
    /// which is not a child, to exit. Returns at once if it does not exist.
    /// </summary>
    public static void WaitForNonChildExit(long pid, ulong identity, long timeout)
    {
        if (pid <= 0)
        {
            throw new RunscException($"invalid pid: {pid}");
        }
        Errno err = OpenProcess(pid, identity, out int pidfd);
        if (err == Errno.ESRCH)
        {
            return;
        }
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"cannot open pidfd for process {pid}: {err.HostMessage()}");
        }
        try
        {
            DateTime deadline = DateTime.UtcNow + TimeSpan.FromTicks(timeout / 100);
            while (true)
            {
                int timeoutMS = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
                if (timeoutMS <= 0)
                {
                    throw new RunscException($"process {pid} is still running after {GoDuration(timeout)}");
                }
                Span<PollEvent> pfds = [new PollEvent { FD = pidfd, Events = 1 /* POLLIN */ }];
                int n = Posix.Poll(pfds, timeoutMS);
                Errno e = HostErrno.FromResult(n);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                if (e != Errno.NOERRNO)
                {
                    throw new RunscException($"polling pidfd for process {pid}: {e.HostMessage()}");
                }
                if (n > 0)
                {
                    return; // The pidfd turns readable when the process exits.
                }
            }
        }
        finally
        {
            Posix.Close(pidfd);
        }
    }

    private static string GoDuration(long ns) => new Gvx.Time.Duration(ns).ToString();

    /// <summary>
    /// Opens a log file at logPattern. A pattern ending in "/" is a
    /// directory that gets the default file name
    /// runsc.log.%TIMESTAMP%.%COMMAND%.txt.
    /// </summary>
    public static FileStream? OpenDebugLogFile(string logPattern, ILogFileOpts opts)
    {
        if (logPattern.EndsWith('/'))
        {
            logPattern += "runsc.log.%TIMESTAMP%.%COMMAND%.txt";
        }
        // Go: os.O_CREATE | os.O_WRONLY | os.O_APPEND.
        return GoOs.OpenLogFile(logPattern, Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_APPEND, opts);
    }

    /// <summary>Returns the test name from the container env when --TESTONLY-test-name-env is set.</summary>
    public static string TestName(Config conf, Spec spec)
    {
        if (conf.TestOnlyTestNameEnv.Length == 0)
        {
            return "";
        }
        EnvVar(spec.Process?.Env, conf.TestOnlyTestNameEnv, out string t);
        return t;
    }

    /// <summary>Reports whether command should be debugged under --debug-command.</summary>
    public static bool IsDebugCommand(Config conf, string command)
    {
        if (conf.DebugCommand.Length == 0)
        {
            // Debug everything by default.
            return true;
        }
        string filter = conf.DebugCommand;
        bool rv = true;
        if (filter[0] == '!')
        {
            // Negate the match: !boot logs everything but boot.
            filter = filter[1..];
            rv = false;
        }
        foreach (string cmd in filter.Split(','))
        {
            if (cmd == command)
            {
                return rv;
            }
        }
        return !rv;
    }

    /// <summary>Reports whether the TPU proxy is enabled by the config, the annotation, or the devices.</summary>
    public static bool TPUProxyEnabled(Spec spec, Config conf) =>
        conf.TPUProxy || AnnotationToBool(spec, AnnotationTPU) || TPUFunctionalityRequested(spec, conf);

    /// <summary>Reports whether the device gives VFIO access.</summary>
    public static bool VFIOFunctionalityRequested(LinuxDevice dev) =>
        dev.Path.StartsWith("/dev/vfio", StringComparison.Ordinal) && dev.Path != "/dev/vfio/vfio";

    /// <summary>Reports whether the device is a compute accelerator.</summary>
    public static bool AcceleratorFunctionalityRequested(LinuxDevice dev) => dev.Path.StartsWith("/dev/accel", StringComparison.Ordinal);

    /// <summary>Reports whether the container asks for TPU devices.</summary>
    public static bool TPUFunctionalityRequested(Spec spec, Config conf)
    {
        foreach (LinuxDevice dev in spec.Linux?.Devices ?? [])
        {
            if (AcceleratorFunctionalityRequested(dev) || VFIOFunctionalityRequested(dev))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Creates the mount point and mounts src on dst. procPath is where procfs
    /// is mounted; "" means /proc.
    /// </summary>
    public static void SafeSetupAndMount(string src, string dst, string typ, uint flags, string procPath)
    {
        // The mount point must have the type of the source (file or directory).
        bool isDir;
        if (typ == "proc")
        {
            // Proc mounts have no source.
            isDir = true;
        }
        else
        {
            try
            {
                isDir = GoOs.Stat(src).IsDir;
            }
            catch (GoPathError e)
            {
                throw new RunscException($"stat({GoText.Quote(src)}) failed: {e.Message}", e);
            }
        }

        if (isDir)
        {
            try
            {
                GoOs.MkdirAll(dst, 0x1ff);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"mkdir({GoText.Quote(dst)}) failed: {e.Message}", e);
            }
        }
        else
        {
            string parent = GoPath.Dir(dst);
            try
            {
                GoOs.MkdirAll(parent, 0x1ff);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"mkdir({GoText.Quote(parent)}) failed: {e.Message}", e);
            }
            CreateMountPointFile(dst);
        }

        try
        {
            SafeMount(src, dst, typ, flags, "", procPath);
        }
        catch (RunscException e)
        {
            throw new RunscException($"mount({GoText.Quote(src)}, {GoText.Quote(dst)}, {flags}) failed: {e.Message}", e);
        }
    }

    /// <summary>
    /// Creates an empty regular file at dst for a file mount point. It does
    /// nothing if dst exists in any form, and never follows symlinks.
    /// </summary>
    public static void CreateMountPointFile(string dst)
    {
        // struct open_how {flags, mode, resolve}.
        Span<byte> how = stackalloc byte[24];
        ulong flags = (ulong)(LinuxAbi.O_CREAT | LinuxAbi.O_EXCL | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_NOCTTY | LinuxAbi.O_CLOEXEC);
        BinaryPrimitives.WriteUInt64LittleEndian(how, flags);
        BinaryPrimitives.WriteUInt64LittleEndian(how[8..], 0x1a4);
        BinaryPrimitives.WriteUInt64LittleEndian(how[16..], LinuxAbi.RESOLVE_NO_SYMLINKS);
        byte[] path = GoOs.CString(dst);
        int fd;
        Errno err;
        do
        {
            fd = Posix.Openat2(LinuxAbi.AT_FDCWD, path, how);
            err = HostErrno.FromResult(fd);
        }
        while (err == Errno.EINTR);
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.EEXIST)
            {
                return;
            }
            throw new RunscException($"creating mount point {GoText.Quote(dst)}: {err.HostMessage()}");
        }
        if (Posix.Close(fd) is int r and < 0)
        {
            throw new RunscException($"closing mount point {GoText.Quote(dst)}: {HostErrno.FromResult(r).HostMessage()}");
        }
    }

    /// <summary>
    /// Like mount(2), but fails if dst is a symlink. procPath is where procfs
    /// is mounted; "" means /proc.
    /// </summary>
    public static void SafeMount(string src, string dst, string fstype, ulong flags, string data, string procPath)
    {
        (int fd, string safePath) = OpenMountTarget(dst, procPath);
        try
        {
            int r = Posix.Mount(GoOs.CString(src), GoOs.CString(safePath), GoOs.CString(fstype), flags, data.Length == 0 ? default : GoOs.CString(data));
            if (r < 0)
            {
                throw new RunscException($"mount({GoText.Quote(src)}, {GoText.Quote(safePath)}, {GoText.Quote(fstype)}, {GoText.Hx(flags)}, {GoText.Quote(data)}) failed: {HostErrno.FromResult(r).HostMessage()}");
            }
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    /// <summary>
    /// Pins dst with an O_PATH descriptor and checks its path through procfs.
    /// The caller owns the descriptor and can mount through the returned path.
    /// </summary>
    public static (int Fd, string SafePath) OpenMountTarget(string dst, string procPath)
    {
        int fd;
        try
        {
            fd = GoOs.Open(dst, LinuxAbi.O_PATH, 0);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"failed to safely mount: Open({dst}, _, _): {e.Err.HostMessage()}", e);
        }

        // /proc/self/fd/N shows what was opened, so a symlink at dst cannot
        // redirect the mount.
        if (procPath.Length == 0)
        {
            procPath = "/proc";
        }
        string safePath = GoPath.Join(procPath, "self/fd", fd.ToString(CultureInfo.InvariantCulture));
        string target;
        try
        {
            target = GoOs.Readlink(safePath);
        }
        catch (GoPathError e)
        {
            Posix.Close(fd);
            throw new RunscException($"failed to safely mount: Readlink({safePath}): {e.Message}", e);
        }
        if (dst != target)
        {
            Posix.Close(fd);
            throw new ErrSymlinkMount($"failed to safely mount: expected to open {dst}, but found {target}");
        }
        return (fd, safePath);
    }

    /// <summary>Calls f until it returns an error other than EINTR.</summary>
    public static (ulong R1, ulong R2, Errno Err) RetryEintr(Func<(ulong, ulong, Errno)> f)
    {
        while (true)
        {
            (ulong r1, ulong r2, Errno err) = f();
            if (err != Errno.EINTR)
            {
                return (r1, r2, err);
            }
        }
    }

    /// <summary>Reads the oom_score_adj of the process.</summary>
    public static long GetOOMScoreAdj(long pid)
    {
        byte[] data = GoOs.ReadFile($"/proc/{pid}/oom_score_adj");
        string s = GoText.TrimSpace(Encoding.UTF8.GetString(data));
        return GoText.TryAtoi(s, out long v, out string? err) ? v : throw new RunscException(err!);
    }

    /// <summary>
    /// Looks up name in an env slice of "NAME=VALUE" entries. A variable
    /// defined more than once takes its last value.
    /// </summary>
    public static bool EnvVar(List<string>? env, string name, out string value)
    {
        value = "";
        List<string>? resolved;
        try
        {
            resolved = ResolveEnvs(env);
        }
        catch (RunscException)
        {
            return false;
        }
        string prefix = name + "=";
        foreach (string e in resolved)
        {
            if (e.StartsWith(prefix, StringComparison.Ordinal))
            {
                value = e[prefix.Length..];
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Merges env lists into one. A variable defined more than once takes its
    /// last value. Throws for an entry without "=".
    /// </summary>
    public static List<string> ResolveEnvs(params List<string>?[] envs)
    {
        var envMap = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (List<string>? env in envs)
        {
            foreach (string str in env ?? [])
            {
                int eq = str.IndexOf('=');
                if (eq < 0)
                {
                    throw new RunscException($"invalid variable: {str}");
                }
                envMap[str[..eq]] = str[(eq + 1)..];
            }
        }
        var res = new List<string>(envMap.Count);
        foreach ((string k, string v) in envMap)
        {
            res.Add($"{k}={v}");
        }
        return res;
    }

    /// <summary>Returns an error message pointing to the FAQ.</summary>
    public static string FaqErrorMsg(string anchor, string msg) => $"{msg}; see https://gvisor.dev/faq#{anchor} for more details";

    /// <summary>Returns the container name annotation, after any remap annotation, or "".</summary>
    public static string ContainerName(Spec spec)
    {
        string name = ContainerNameNoRemap(spec);
        if (name.Length > 0)
        {
            foreach ((string key, string mapping) in spec.Annotations ?? [])
            {
                if (!key.StartsWith(AnnotationContainerNameRemap, StringComparison.Ordinal))
                {
                    continue;
                }
                // The mapping has the form "current_name=new_name".
                int eq = mapping.IndexOf('=');
                if (eq < 0)
                {
                    Log.Warningf($"Invalid annotation {GoText.Quote(key)}");
                    continue;
                }
                if (mapping[..eq] == name)
                {
                    name = mapping[(eq + 1)..];
                    break;
                }
            }
        }
        return name;
    }

    private static string ContainerNameNoRemap(Spec spec) => Annotation(spec, ContainerdContainerNameAnnotation) ?? "";

    /// <summary>
    /// Returns the rootfs upper tar path, or "". Multi-container sandboxes use
    /// only container-specific annotations.
    /// </summary>
    public static string RootfsTarUpperPath(Spec? spec)
    {
        if (spec?.Annotations is null)
        {
            return "";
        }
        string name = ContainerName(spec);
        if (name.Length != 0)
        {
            return Annotation(spec, AnnotationRootfsUpperTar + "." + name) ?? "";
        }
        if (SpecContainerType(spec) is ContainerType.Container or ContainerType.Sandbox)
        {
            return "";
        }
        return Annotation(spec, AnnotationRootfsUpperTar) ?? "";
    }

    /// <summary>Returns the product name annotation, or "" if unset. Throws if it cannot be shown.</summary>
    public static string ProductName(Spec? spec)
    {
        if (spec is null || Annotation(spec, AnnotationProductName) is not { } name)
        {
            return "";
        }
        // Linux shows an SMBIOS string of only spaces as empty, and sysfs has
        // no DMI directory without a product name.
        if (name.Trim(' ').Length == 0)
        {
            throw new RunscException($"annotation {AnnotationProductName} must not be empty");
        }
        // SMBIOS strings are NUL-terminated.
        if (name.Contains('\0', StringComparison.Ordinal))
        {
            throw new RunscException($"annotation {AnnotationProductName} must not contain a NUL byte");
        }
        return name;
    }

    /// <summary>Reports whether path is a numeric procfs or devfd magic link, such as /proc/self/fd/3.</summary>
    public static bool IsProcFDPath(string path)
    {
        foreach (string prefix in (ReadOnlySpan<string>)["/proc/self/fd/", "/proc/thread-self/fd/", "/dev/fd/"])
        {
            if (path.StartsWith(prefix, StringComparison.Ordinal))
            {
                return GoText.TryParseUint(path[prefix.Length..], 10, 31, out _, out _);
            }
        }
        return false;
    }

    /// <summary>Parses the annotation as a bool; a parse failure logs a warning and gives false.</summary>
    public static bool AnnotationToBool(Spec spec, string annotation)
    {
        if (Annotation(spec, annotation) is not { } val)
        {
            return false;
        }
        if (!GoText.TryParseBool(val, out bool ret, out string? err))
        {
            Log.Warningf($"Failed to parse annotation {GoText.Quote(annotation)}={GoText.Quote(val)} as a bool: {err}");
            return false;
        }
        return ret;
    }

    /// <summary>Returns the features the runtime supports. The same value every call.</summary>
    public static Features Features() => s_features.Value;

    private static Features BuildFeatures()
    {
        var feat = new Features
        {
            OCIVersionMin = "1.0.0",
            OCIVersionMax = SpecsGo.Version,
            Hooks = ["prestart", "createRuntime", "createContainer", "startContainer", "poststart", "poststop"],
            MountOptions = KnownMountOptions(),
            Linux = new LinuxFeatures
            {
                Namespaces = KnownNamespaces(),
                Capabilities = AllCapabilities().Bounding,
                Cgroup = new CgroupFeatures { V1 = true, V2 = false, Systemd = false, SystemdUser = false, Rdma = false },
                Seccomp = new SeccompFeatures
                {
                    Enabled = true,
                    Actions = KnownSeccompActions(),
                    Operators = KnownSeccompOperators(),
                    Archs = KnownSeccompArchs(),
                    KnownFlags = KnownSeccompFlags(),
                    SupportedFlags = SupportedSeccompFlags(),
                },
                Apparmor = new EnabledFeature { Enabled = false },
                Selinux = new EnabledFeature { Enabled = false },
                IntelRdt = new EnabledFeature { Enabled = false },
                MountExtensions = new MountExtensionsFeatures { IDMap = new EnabledFeature { Enabled = true } },
            },
        };

        var tmpFs = new FlagSet("tmp", ErrorHandling.ContinueOnError);
        Config.RegisterFlags(tmpFs);
        var annotations = new Dictionary<string, string>(StringComparer.Ordinal);
        tmpFs.VisitAll(f => annotations["dev.gvisor.flag." + f.Name] = f.DefValue);
        annotations["dev.gvisor.container-name-remap."] = "";
        annotations[AnnotationRootfsUpperTar] = "";
        annotations[AnnotationProductName] = "";
        annotations["dev.gvisor.internal.seccomp."] = "";
        annotations["dev.gvisor.internal.seccomp.cont"] = "RuntimeDefault";
        annotations[AnnotationTPU] = "";
        annotations[AnnotationCPUFeatures] = "";
        feat.Annotations = annotations;

        var unsafeAnnotations = new List<string>();
        tmpFs.VisitAll(f =>
        {
            if (!Config.IsFlagSafeToOverride(f.Name))
            {
                unsafeAnnotations.Add("dev.gvisor.flag." + f.Name);
            }
        });
        unsafeAnnotations.AddRange(
        [
            "dev.gvisor.container-name-remap.",
            AnnotationRootfsUpperTar,
            "dev.gvisor.internal.seccomp.",
            AnnotationTPU,
            AnnotationCPUFeatures,
        ]);
        unsafeAnnotations.Sort(StringComparer.Ordinal);
        feat.PotentiallyUnsafeConfigAnnotations = unsafeAnnotations;
        return feat;
    }
}
