// Port of runsc/cmd/gofer.go: the internal "gofer" command. The flags, the
// argument checks, the spec read, and the connection planning are ported;
// the process body after the spec read is not, because the lisafs server
// side and the gofer-to-host mount RPC are not ported yet.

using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Gofer.Fs.Filter.Config;
using Gvx.Runsc.Specutils;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using ExtensionPkg = Gvx.Runsc.Gofer.Fs.Extension.Extension;
using OciSpec = Gvx.Specs.Spec;
using ProfileFDArgs = Gvx.Runsc.Profile.FDArgs;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cmd;

/// <summary>Implements the "gofer" command (Go: cmd.Gofer).</summary>
public sealed class Gofer : InternalSubCommand
{
    private static readonly string[] s_caps = ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_SYS_CHROOT"];
    private static readonly string[] s_udsOpenCaps = ["CAP_SETUID", "CAP_SETGID"];

    private readonly StringValue _bundleDir = new();
    private readonly IntFlags _ioFDs = new();
    private readonly IntValue _devIoFD = new();
    private readonly BoolValue _applyCaps = new();
    private readonly BoolValue _setUpRoot = new();
    private readonly GoferMountConfFlags _mountConfs = new();
    private readonly IntValue _uid = new();
    private readonly IntValue _gid = new();
    private readonly IntValue _specFD = new();
    private readonly IntValue _mountsFD = new();
    private readonly IntValue _goferToHostRPCFD = new();
    private readonly ProfileFDArgs _profileFDs = new();
    private readonly GoferSyncFDs _syncFDs = new();

    /// <summary>The capabilities the gofer keeps (Go: goferCaps).</summary>
    public static LinuxCapabilities GoferCaps => new() { Bounding = [.. s_caps], Effective = [.. s_caps], Permitted = [.. s_caps], Inheritable = [.. s_caps], Ambient = [.. s_caps] };

    /// <summary>The capabilities added when host UDS open is allowed (Go: goferUdsOpenCaps).</summary>
    public static LinuxCapabilities GoferUdsOpenCaps => new() { Bounding = [.. s_udsOpenCaps], Effective = [.. s_udsOpenCaps], Permitted = [.. s_udsOpenCaps] };

    public override string Name() => "gofer";

    public override string Synopsis() => "launch a gofer process that proxies access to container files";

    public override string Usage() => "gofer [flags] <container ID>\n";

    public override void SetFlags(FlagSet f)
    {
        f.StringVar(_bundleDir, "bundle", "", "path to the root of the bundle directory, defaults to the current directory");
        f.BoolVar(_applyCaps, "apply-caps", true, "if true, apply capabilities to restrict what the Gofer process can do");
        f.BoolVar(_setUpRoot, "setup-root", true, "if true, set up an empty root for the process");
        f.Var(_ioFDs, "io-fds", "list of FDs to connect gofer servers. Follows the same order as --gofer-mount-confs. FDs are only donated if the mount is backed by lisafs.");
        f.Var(_mountConfs, "gofer-mount-confs", "information about how the gofer mounts have been configured. They must follow this order: root first, then mounts as defined in the spec.");
        f.IntVar(_devIoFD, "dev-io-fd", -1, "optional FD to connect /dev gofer server");
        f.IntVar(_specFD, "spec-fd", -1, "required fd with the container spec");
        f.IntVar(_mountsFD, "mounts-fd", -1, "mountsFD is the file descriptor to write list of mounts after they have been resolved (direct paths, no symlinks).");
        f.IntVar(_goferToHostRPCFD, "rpc-fd", -1, "gofer-to-host RPC file descriptor.");
        f.IntVar(_uid, "uid", 0, "User ID");
        f.IntVar(_gid, "gid", 0, "Group ID");
        _syncFDs.SetFlags(f);
        _profileFDs.SetFromFlags(f);
        ExtensionPkg.SetFlags(f);
    }

    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (_bundleDir.Value.Length == 0 || _ioFDs.Count < 1 || _specFD.Value < 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        using GoFile specFile = GoFile.NewFile((int)_specFD.Value, "spec file");
        try
        {
            SU.ReadSpecFromFile(_bundleDir.Value, specFile, "spec file", new SpecOpts { Conf = conf });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"reading spec: {e.Message}");
        }
        throw CmdFuncs.Unported("gofer process body: the gofer-to-host mount RPC (container.OpenMountArgs), root setup and re-exec, and the lisafs server (pkg/lisafs server side)");
    }

    /// <summary>One gofer connection (Go: connectionConfig).</summary>
    internal sealed record ConnectionConfig(long IoFD, string MountPath, bool Readonly, bool NonDir = false, bool SuppressDirectFS = false, Mount? Mount = null, bool DevGofer = false);

    /// <summary>The host filesystem access the connections need (Go: hostFSAccess).</summary>
    internal static HostFSAccess HostFSAccessOf(IReadOnlyList<ConnectionConfig> cfgs, bool hasExtensions)
    {
        if (cfgs.Count == 0)
        {
            return HostFSAccess.None;
        }
        if (hasExtensions)
        {
            return HostFSAccess.ReadWrite;
        }
        HostFSAccess access = HostFSAccess.ReadOnly;
        foreach (ConnectionConfig cfg in cfgs)
        {
            if (cfg.Readonly)
            {
                continue;
            }
            if (cfg.DevGofer || !cfg.NonDir)
            {
                return HostFSAccess.ReadWrite;
            }
            access = HostFSAccess.ReadWriteExistingFiles;
        }
        return access;
    }

    /// <summary>The filter access level and whether UDS creation stays allowed (Go: goferFilterAccess).</summary>
    internal static (HostFSAccess HostFS, bool UdsCreate) GoferFilterAccess(bool directFS, bool allowUDSCreate, bool hasExtensions, IReadOnlyList<ConnectionConfig> cfgs)
    {
        IReadOnlyList<ConnectionConfig> lisafsCfgs = directFS ? cfgs.Where(c => c.SuppressDirectFS).ToList() : cfgs;
        HostFSAccess hostFS = HostFSAccessOf(lisafsCfgs, hasExtensions);
        bool udsCreate = allowUDSCreate;
        if (udsCreate)
        {
            HostFSAccess udsHostFS = directFS ? HostFSAccessOf(cfgs, hasExtensions) : hostFS;
            if (udsHostFS < HostFSAccess.ReadWrite)
            {
                udsCreate = false;
            }
        }
        return (hostFS, udsCreate);
    }

    /// <summary>Whether a connection must refuse a directory or symlink root (Go: rejectDirOrSymlinkRoot).</summary>
    internal static bool RejectDirOrSymlinkRoot(ConnectionConfig cfg, bool directFS, HostFSAccess hostFS, bool udsCreateNarrowed)
    {
        if (cfg.Readonly || cfg.DevGofer)
        {
            return false;
        }
        return ((!directFS || cfg.SuppressDirectFS) && hostFS < HostFSAccess.ReadWrite) || udsCreateNarrowed;
    }

    /// <summary>Plans one connection per lisafs-backed mount (Go: connectionConfigs).</summary>
    internal List<ConnectionConfig> ConnectionConfigs(OciSpec spec, string root)
    {
        var cfgs = new List<ConnectionConfig>();
        int next = 0;
        GoferMountConf rootfsConf = _mountConfs[0];
        if (rootfsConf.ShouldUseLisafs())
        {
            bool ro = (spec.Root is not null && spec.Root.Readonly) || rootfsConf.ShouldUseOverlayfs();
            cfgs.Add(new ConnectionConfig(_ioFDs[0], "/", ro, SuppressDirectFS: rootfsConf.SuppressDirectFS));
            Log.Infof($"Serving {GoText.Quote("/")} mapped to {GoText.Quote(root)} on FD {_ioFDs[0]} (ro: {(ro ? "true" : "false")})");
            next = 1;
        }
        int mountIdx = 1;
        foreach (Mount m in spec.Mounts ?? [])
        {
            if (!SU.HasMountConfig(m))
            {
                continue;
            }
            GoferMountConf mountConf = _mountConfs[mountIdx++];
            if (!mountConf.ShouldUseLisafs())
            {
                continue;
            }
            if (!GoPath.IsAbs(m.Destination))
            {
                RunscUtil.Fatalf($"mount destination must be absolute: {GoText.Quote(m.Destination)}");
            }
            if (next >= _ioFDs.Count)
            {
                RunscUtil.Fatalf($"no FD found for mount. Did you forget --io-fd? FDs: {_ioFDs.Count}, Mount: {m.Destination}");
            }
            long ioFD = _ioFDs[next++];
            bool ro = SU.IsReadonlyMount(m.Options) || mountConf.ShouldUseOverlayfs();
            cfgs.Add(new ConnectionConfig(ioFD, m.Destination, ro, mountConf.NonDir, mountConf.SuppressDirectFS, m));
            Log.Infof($"Serving {GoText.Quote(m.Destination)} mapped on FD {ioFD} (ro: {(ro ? "true" : "false")})");
        }
        if (next < _ioFDs.Count)
        {
            RunscUtil.Fatalf($"too many FDs passed for mounts. mounts: {cfgs.Count}, FDs: {_ioFDs.Count}");
        }
        if (_devIoFD.Value >= 0)
        {
            cfgs.Add(new ConnectionConfig(_devIoFD.Value, "/dev", false, DevGofer: true));
            Log.Infof($"Serving /dev mapped on FD {_devIoFD.Value} (ro: false)");
        }
        return cfgs;
    }

    /// <summary>The descriptors the gofer synchronizes on (Go: goferSyncFDs).</summary>
    private sealed class GoferSyncFDs
    {
        public IntValue ChrootFD { get; } = new();

        public IntValue UsernsFD { get; } = new();

        public IntValue ProcMountFD { get; } = new();

        public void SetFlags(FlagSet f)
        {
            f.IntVar(ChrootFD, "sync-chroot-fd", -1, "socket on which the gofer waits for filestore setup and signals rootfs readiness for the NVIDIA hook");
            f.IntVar(UsernsFD, "sync-userns-fd", -1, "file descriptor the gofer waits on until userns mappings are set up");
            f.IntVar(ProcMountFD, "proc-mount-sync-fd", -1, "file descriptor that the gofer writes to when /proc isn't needed anymore and can be unmounted");
        }
    }
}
