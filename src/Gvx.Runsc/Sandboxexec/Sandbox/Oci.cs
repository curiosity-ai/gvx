// Port of sandboxexec/sandbox/oci.go and debug.go: the OCI bundle a
// sandbox runs from.

using Gvx.Runsc;
using Gvx.Specs;
using SpecMount = Gvx.Specs.Mount;

namespace Gvx.Sandboxexec.Sandbox;

/// <summary>The type of a mount inside the sandbox (Go: sandbox.MountType).</summary>
public enum MountType
{
    /// <summary>A host bind mount.</summary>
    Bind,

    /// <summary>An in-memory tmpfs mount.</summary>
    Tmpfs,

    /// <summary>A procfs mount.</summary>
    Proc,

    /// <summary>A sysfs mount.</summary>
    Sysfs,

    /// <summary>A devtmpfs mount.</summary>
    Devtmpfs,

    /// <summary>A devpts mount.</summary>
    Devpts,

    /// <summary>A cgroupfs mount.</summary>
    Cgroup,
}

/// <summary>A host bind directory or an in-memory mount (Go: sandbox.Mount).</summary>
public sealed class Mount
{
    /// <summary>The host path of a bind mount.</summary>
    public string Source = "";

    /// <summary>The path inside the sandbox.</summary>
    public string Destination = "";

    /// <summary>The mount type.</summary>
    public MountType Type;

    /// <summary>Adds "ro".</summary>
    public bool ReadOnly;

    /// <summary>Adds "rbind", carrying over the source's submounts.</summary>
    public bool Recursive;

    /// <summary>Adds "rprivate".</summary>
    public bool Private;

    /// <summary>Adds "nosuid".</summary>
    public bool NoSuid;

    /// <summary>Adds "nodev".</summary>
    public bool NoDev;

    /// <summary>The permission bits of the mount point, or null for the type's default.</summary>
    public uint? Mode;

    /// <summary>The OCI filesystem type name (Go: MountType.ociType). Throws for unknown types.</summary>
    internal static string OciType(MountType t) => t switch
    {
        MountType.Bind => "bind",
        MountType.Tmpfs => "tmpfs",
        MountType.Proc => "proc",
        MountType.Sysfs => "sysfs",
        MountType.Devtmpfs => "devtmpfs",
        MountType.Devpts => "devpts",
        MountType.Cgroup => "cgroupfs",
        _ => throw new SandboxException($"unknown mount type {(int)t}"),
    };

    /// <summary>The OCI mount entry (Go: Mount.ociMount).</summary>
    internal SpecMount OciMount()
    {
        string fsType = OciType(Type);
        string source = Source.Length != 0 ? GoPath.Clean(Source) : "";
        List<string>? opts = null;
        foreach ((bool set, string name) in (ReadOnlySpan<(bool, string)>)[(Recursive, "rbind"), (Private, "rprivate"), (NoSuid, "nosuid"), (NoDev, "nodev"), (ReadOnly, "ro")])
        {
            if (set)
            {
                (opts ??= []).Add(name);
            }
        }
        if (Mode is { } mode)
        {
            (opts ??= []).Add("mode=" + Convert.ToString(mode, 8).PadLeft(4, '0'));
        }
        return new SpecMount { Destination = GoPath.Clean(Destination), Source = source, Type = fsType, Options = opts };
    }
}

/// <summary>The configuration of an OCI bundle (Go: bundleConfig). The zero value gives the default layout.</summary>
internal sealed class BundleConfig
{
    public string ID = "";
    public string RuntimeDir = "";
    public NetworkMode Network = NetworkMode.None;
    public List<Mount>? Mounts;
    public List<string>? Env;
    public Dictionary<string, string>? Annotations;
    public string WorkingDir = "";
    public string Hostname = "";
    public string RootPath = "";
    public bool RootReadonly;
    public User? User;
    public LinuxCapabilities? Capabilities;
    public List<LinuxNamespace>? Namespaces;
    public List<LinuxIDMapping>? UIDMappings;
    public List<LinuxIDMapping>? GIDMappings;
    public bool SkipDefaultNamespaces;
    public bool SkipLinuxSystemMounts;
    public bool SkipHostBinaryMounts;
    public bool SkipBaseEnv;
}

/// <summary>Bundle construction (Go: oci.go).</summary>
internal static class Oci
{
    /// <summary>The placeholder init that keeps the sandbox alive for Exec calls.</summary>
    internal static readonly string[] DefaultInitArgs = ["/bin/sleep", "infinity"];

    /// <summary>Prepended to the process environment unless SkipBaseEnv is set.</summary>
    internal static readonly string[] BaseEnv = ["PATH=/bin:/usr/bin:/usr/local/bin"];

    internal static readonly string[] HostBinaryDirs = ["/bin", "/usr", "/lib", "/lib64", "/etc/alternatives"];

    internal const string DefaultRootfsDir = "rootfs";

    /// <summary>Builds the runtime specification cfg describes (Go: newSpec). Throws <see cref="SandboxException"/>.</summary>
    internal static Spec NewSpec(BundleConfig cfg)
    {
        // Without an explicit root, the container gets an empty root.
        string rootPath = cfg.RootPath.Length != 0 ? cfg.RootPath : DefaultRootfsDir;
        bool root = Gvx.Interop.Posix.Geteuid() == 0;

        List<LinuxNamespace>? namespaces = null;
        if (!cfg.SkipDefaultNamespaces)
        {
            namespaces =
            [
                new LinuxNamespace { Type = "pid" },
                new LinuxNamespace { Type = "mount" },
                new LinuxNamespace { Type = "uts" },
                new LinuxNamespace { Type = "ipc" },
            ];
            if (!root)
            {
                namespaces.Add(new LinuxNamespace { Type = "user" });
            }
            if (cfg.Network == NetworkMode.Sandbox)
            {
                namespaces.Add(new LinuxNamespace { Type = "network" });
            }
        }
        if (cfg.Namespaces is { Count: > 0 })
        {
            (namespaces ??= []).AddRange(cfg.Namespaces);
        }

        User user = cfg.User is { } u ? new User { UID = u.UID, GID = u.GID } : new User();
        var spec = new Spec
        {
            Version = "1.0.0",
            Annotations = cfg.Annotations,
            Root = new Root { Path = rootPath, Readonly = cfg.RootReadonly },
            Process = new Process
            {
                User = user,
                Args = [.. DefaultInitArgs],
                Cwd = cfg.WorkingDir,
                Capabilities = cfg.Capabilities,
            },
            Linux = new Gvx.Specs.Linux { Namespaces = namespaces },
            Hostname = cfg.Hostname,
        };

        if (cfg.SkipBaseEnv)
        {
            spec.Process.Env = cfg.Env;
        }
        else
        {
            // Go: slices.Concat, which returns a new slice even for one part.
            spec.Process.Env = [.. BaseEnv, .. cfg.Env ?? []];
        }

        if (cfg.UIDMappings is not null || cfg.GIDMappings is not null)
        {
            spec.Linux.UIDMappings = cfg.UIDMappings;
            spec.Linux.GIDMappings = cfg.GIDMappings;
        }
        else if (!root && !cfg.SkipDefaultNamespaces)
        {
            spec.Linux.UIDMappings = [new LinuxIDMapping { ContainerID = 0, HostID = (uint)Gvx.Interop.Posix.Geteuid(), Size = 1 }];
            spec.Linux.GIDMappings = [new LinuxIDMapping { ContainerID = 0, HostID = (uint)Gvx.Interop.Posix.Getegid(), Size = 1 }];
        }

        if (!cfg.SkipLinuxSystemMounts)
        {
            (spec.Mounts ??= []).Add(new SpecMount { Destination = "/proc", Type = "proc", Source = "proc" });
            spec.Mounts.Add(new SpecMount { Destination = "/dev", Type = "tmpfs", Source = "tmpfs" });
        }

        // Map host binaries and libraries read-only. The binaries run in the
        // sandbox, not on the host.
        if (!cfg.SkipHostBinaryMounts)
        {
            foreach (string p in HostBinaryDirs)
            {
                if (GoOs.TryStat(p, out _) == Errors.Errno.NOERRNO)
                {
                    List<string> opts = p == "/etc/alternatives" ? ["rbind", "ro"] : ["rbind", "ro", "nosuid", "nodev"];
                    (spec.Mounts ??= []).Add(new SpecMount { Destination = p, Type = "bind", Source = p, Options = opts });
                }
            }
        }

        // Custom mounts that override default host mounts make duplicate
        // entries; the later one wins, as OCI specifies.
        foreach (Mount m in cfg.Mounts ?? [])
        {
            (spec.Mounts ??= []).Add(m.OciMount());
        }
        return spec;
    }

    /// <summary>Writes an OCI bundle for cfg and returns its directory (Go: newBundle).</summary>
    internal static string NewBundle(BundleConfig cfg)
    {
        Spec spec = NewSpec(cfg);
        string bundleDir = GoPath.Join(cfg.RuntimeDir, cfg.ID);
        string createDir = cfg.RootPath.Length == 0 ? GoPath.Join(bundleDir, DefaultRootfsDir) : bundleDir;
        try
        {
            GoOs.MkdirAll(createDir, 0x1ED /* 0755 */);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new SandboxException($"failed to create bundle directories: {e.Message}", e);
        }
        string configPath = GoPath.Join(bundleDir, "config.json");
        byte[] data = [.. SpecJson.MarshalIndent(spec, "", "  "), (byte)'\n'];
        try
        {
            GoOs.WriteFile(configPath, data, 0x1B6 /* 0666 */);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new SandboxException($"failed to create config.json: {e.Message}", e);
        }
        return bundleDir;
    }
}
