// Port of runsc/cmd/gofer.go: the internal "gofer" command. It sets up the
// root filesystem, re-executes with fewer capabilities, chroots, installs
// the seccomp filters, and serves the lisafs connections. Host calls go
// through IGoferHost (GoferHost.cs).

using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Gofer.Fs.Extension;
using Gvx.Runsc.Gofer.Fs.Filter.Config;
using Gvx.Runsc.Specutils;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using ExtensionPkg = Gvx.Runsc.Gofer.Fs.Extension.Extension;
using FsConfig = Gvx.Runsc.Gofer.Fs.Config;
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
        string containerID = (string)f.Arg(0);
        var conf = (Config)args[0]!;

        // Whether this process re-executes itself to apply credential and
        // capability changes. Go re-executes only with cgo or a userns sync
        // FD; .NET runs threads that capset(2) cannot reach, so the port
        // re-executes as Go does with cgo (see docs/port/divergences.md).
        bool willReexec = _applyCaps.Value && (HasUnreachableThreads || _syncFDs.UsernsFD.Value >= 0);

        GoFile specFile = GoFile.NewFile((int)_specFD.Value, "spec file");
        OciSpec spec = null!;
        try
        {
            spec = SU.ReadSpecFromFile(_bundleDir.Value, specFile, "spec file", new SpecOpts { Conf = conf });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"reading spec: {e.Message}");
        }

        _syncFDs.SyncUsernsForRootless(Host, (uint)_uid.Value, (uint)_gid.Value);

        // Only pass the FD if the gofer will actually need it.
        IDisposable? goferToHostRPC = null;
        MountOpener? mountOpener = null;
        if (_goferToHostRPCFD.Value >= 0)
        {
            goferToHostRPC = Host.NewRPCMountOpener((int)_goferToHostRPCFD.Value, out MountOpener opener);
            mountOpener = opener;
        }

        GoFile? umounter = null;
        bool spawnUnmounter = _setUpRoot.Value && willReexec && !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot;
        if (_setUpRoot.Value)
        {
            // The /proc unmounter binary must be opened before SetupRootFS
            // pivots away from the host filesystem.
            if (spawnUnmounter)
            {
                umounter = Host.OpenProcUmounter();
            }
            try
            {
                Host.SetupRootFS(spec, conf, _mountConfs, (int)_devIoFD.Value, mountOpener, _syncFDs.SyncChroot, containerID, _bundleDir.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"Error setting up root FS: {e.Message}");
            }
        }
        // No longer needed past rootfs setup.
        goferToHostRPC?.Dispose();
        Action? cleanupUnmounter = null;
        if (spawnUnmounter)
        {
            cleanupUnmounter = _syncFDs.SpawnProcUnmounter(Host, umounter!);
            umounter!.Dispose();
        }
        try
        {
            return ExecuteRest(f, conf, spec, specFile, containerID, willReexec);
        }
        finally
        {
            cleanupUnmounter?.Invoke();
        }
    }

    // Go: config.CgoEnabled in willReexec. True: .NET threads cannot be reached.
    private const bool HasUnreachableThreads = true;

    /// <summary>The host calls of the gofer; tests record them.</summary>
    internal IGoferHost Host { get; set; } = HostGoferHost.Instance;

    private Action? _stopProfiling;

    private ExitStatus ExecuteRest(FlagSet f, Config conf, OciSpec spec, GoFile specFile, string containerID, bool willReexec)
    {
        GoferPrepareResult extensionPrepare = null!;
        try
        {
            extensionPrepare = ExtensionPkg.PrepareGofer(new GoferPrepareContext { Spec = spec, ContainerID = containerID, BundleDir = _bundleDir.Value });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"preparing gofer extensions: {e.Message}");
        }
        LinuxCapabilities capsToApply = GoferCaps;
        if (conf.GetHostUDS().AllowOpen())
        {
            capsToApply = SU.MergeCapabilities(capsToApply, GoferUdsOpenCaps);
        }
        if (_applyCaps.Value && willReexec)
        {
            Log.Infof($"PERF: Re-execing to drop capabilities. .NET runs threads that the gofer cannot reach, so it re-executes as Go does with cgo.");
            Dictionary<string, string> overrides = _syncFDs.Flags();
            overrides["apply-caps"] = "false";
            overrides["setup-root"] = "false";
            overrides["rpc-fd"] = "-1"; // Skip the goferToHostRPCFD >= 0 branch on re-exec.
            foreach ((string key, string value) in extensionPrepare.FlagOverrides ?? [])
            {
                overrides[key] = value;
            }
            List<string> reexecArgs = Sandboxsetup.Sandboxsetup.PrepareArgs(Name(), f, overrides);
            try
            {
                Host.SetCapsAndCallSelf(reexecArgs, capsToApply);
            }
            catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
            {
                RunscUtil.Fatalf($"setCapsAndCallSelf([{string.Join(' ', reexecArgs)}], {GoSyntax.VPtr(capsToApply)}): {e.Message}");
            }
            // Keep the spec descriptor open until the re-exec.
            GC.KeepAlive(specFile);
            throw new InvalidOperationException("unreachable");
        }
        // No re-exec from here on out. Close specFile so the spec memfd is
        // not held open inside the chroot for the lifetime of the container.
        specFile.Dispose();

        // Start profiling. This must happen while procfs is still mounted.
        Gvx.Runsc.Profile.Opts profileOpts = Gvx.Runsc.Profile.Profile.MakeOpts(_profileFDs, conf.ProfileGCInterval);
        _stopProfiling = Gvx.Runsc.Profile.Profile.Start(profileOpts);

        // Find what path is going to be served by this gofer.
        string root = spec.Root!.Path;
        if (!conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            root = "/root";
        }

        // Resolve mount point paths, then replace mounts from the spec and
        // send the mount list to the sandbox, so they are both in sync.
        List<ResolvedMount> resolved = null!;
        try
        {
            resolved = Host.ResolveMounts(conf, spec.Mounts, root, _mountConfs);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"Failure to resolve mounts: {e.Message}");
        }
        try
        {
            SU.ApplyResolvedMounts(spec, _mountConfs, resolved);
        }
        catch (RunscException e)
        {
            RunscUtil.Fatalf($"Failure to apply resolved mounts: {e.Message}");
        }
        Host.StartWriteMounts((int)_mountsFD.Value, resolved);

        SU.LogSpecDebug(spec, conf.OCISeccomp);

        // fsgofer runs with a umask of 0 to preserve file modes exactly as
        // the sandbox sends them; the sandbox has applied its own umask.
        Host.Umask(0);

        // Open /proc/self/fd (needs procfs).
        string procFDPath = Sandboxsetup.Sandboxsetup.ProcFDBindMount;
        if (conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            procFDPath = "/proc/self/fd";
        }
        try
        {
            Host.OpenProcSelfFD(procFDPath);
        }
        catch (InvalidOperationException e)
        {
            RunscUtil.Fatalf($"failed to open /proc/self/fd: {e.Message}");
        }

        bool canSetGroups = Host.SetgroupsAllowed();

        // Look up our own caps (needs procfs).
        ResolvedThreadCaps? resolvedCaps = null;
        if (_applyCaps.Value)
        {
            try
            {
                resolvedCaps = Host.ResolveThreadCaps(capsToApply);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"resolving capabilities: {e.Message}");
            }
        }

        // Unmount procfs.
        if (_setUpRoot.Value && !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot && _syncFDs.ProcMountFD.Value < 0)
        {
            Host.UmountProcInProcess();
        }
        else
        {
            _syncFDs.UnmountProcfs(Host);
        }

        if (_applyCaps.Value)
        {
            try
            {
                Host.ApplyCaps(resolvedCaps!);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"applying caps to all threads: {e.Message}");
            }
        }

        // No re-exec follows, so rlimits may be lowered now. A limit below
        // the number of open files succeeds; the next open then fails.
        if (conf.FDLimit > -1)
        {
            int r = Host.SetrlimitNofile((ulong)conf.FDLimit, (ulong)conf.FDLimit);
            if (r == -(int)Errno.EPERM)
            {
                Log.Warningf($"FD limit {conf.FDLimit} is higher than the current hard limit or system-wide maximum");
            }
            else if (r < 0)
            {
                RunscUtil.Fatalf($"Failed to set RLIMIT_NOFILE: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }

        if (Host.Chroot(root) is var cr && cr < 0)
        {
            RunscUtil.Fatalf($"failed to chroot to {GoText.Quote(root)}: {Gvx.Host.HostErrno.FromResult(cr).HostMessage()}");
        }
        if (Host.Chdir("/") is var cd && cd < 0)
        {
            RunscUtil.Fatalf($"changing working dir: {Gvx.Host.HostErrno.FromResult(cd).HostMessage()}");
        }
        Log.Infof($"Process chroot'd to {GoText.Quote(root)}");

        // Drop all supplementary groups (on every thread) so that an
        // application with none matches ours and connects to host sockets
        // without a dedicated thread. If that is not permitted, keep them
        // and stop offering ConnectWithGroups.
        if (canSetGroups && conf.GetHostUDS().AllowOpen())
        {
            int r = Host.SetgroupsNone();
            if (r == -(int)Errno.EPERM)
            {
                Log.Warningf($"Not permitted to drop supplementary groups, keeping them and not offering ConnectWithGroups");
                canSetGroups = false;
            }
            else if (r < 0)
            {
                RunscUtil.Fatalf($"dropping supplementary groups: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }

        (long ruid, long euid, long rgid, long egid, long[] groups) = (0, 0, 0, 0, []);
        try
        {
            (ruid, euid, rgid, egid, groups) = Host.Ids();
        }
        catch (RunscException e)
        {
            RunscUtil.Fatalf($"reading supplementary groups: {e.Message}");
        }
        Log.Debugf($"Process running as uid={ruid} euid={euid} gid={rgid} egid={egid} groups=[{string.Join(' ', groups)}] canSetGroups={(canSetGroups ? "true" : "false")}");

        List<ConnectionConfig> cfgs = ConnectionConfigs(spec, root);

        // Initialize filters.
        int procSelfFD = Host.ProcSelfFD();
        if (procSelfFD < 0)
        {
            RunscUtil.Fatalf("procSelfFD is not open");
        }
        bool hasExtensions = ExtensionPkg.Registered().Count > 0;
        (HostFSAccess hostFS, bool udsCreateEnabled) = GoferFilterAccess(conf.DirectFS, conf.GetHostUDS().AllowCreate(), hasExtensions, cfgs);
        var opts = new Options
        {
            UDSOpenEnabled = conf.GetHostUDS().AllowOpen(),
            UDSCreateEnabled = udsCreateEnabled,
            ProfileEnabled = profileOpts.Enabled(),
            HostFS = hostFS,
            ProcSelfFD = (uint)procSelfFD,
            CgoEnabled = Config.CgoEnabled,
            VendorSyscalls = Gvx.Runsc.Gofer.Fs.Filter.Filter.HostVendorSyscalls(),
        };
        foreach (IExtension e in ExtensionPkg.Registered())
        {
            opts.ExtraRules = [.. opts.ExtraRules ?? [], e.SeccompRules()];
        }
        try
        {
            Host.InstallFilter(opts);
        }
        catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
        {
            RunscUtil.Fatalf($"installing seccomp filters: {e.Message}");
        }

        bool udsCreateNarrowed = conf.GetHostUDS().AllowCreate() && !udsCreateEnabled;
        return Serve(spec, conf, cfgs, hostFS, udsCreateNarrowed, ruid, euid, rgid, egid, groups, canSetGroups);
    }

    /// <summary>Serves the lisafs connections until all of them are closed (Go: serve).</summary>
    private ExitStatus Serve(OciSpec spec, Config conf, List<ConnectionConfig> cfgs, HostFSAccess hostFS, bool udsCreateNarrowed, long ruid, long euid, long rgid, long egid, long[] groups, bool canSetGroups)
    {
        // These are global fsgofer configurations.
        FsConfig NewFsConf() => new()
        {
            HostUDS = conf.GetHostUDS(),
            HostFifo = conf.HostFifo,
            CharDevicePolicy = conf.CharacterDevicePolicy,
            InodeNumbers = conf.InodeNumbers,
            DonateMountPointFD = conf.DirectFS,
            RUID = ruid,
            EUID = euid,
            RGID = rgid,
            EGID = egid,
            Groups = groups,
            CanSetGroups = canSetGroups,
        };
        FsConfig fsgoferConf = NewFsConf();
        FsConfig narrowFsgoferConf = NewFsConf();
        narrowFsgoferConf.RejectDirOrSymlinkRoot = true;
        // The dev gofer connection opens host device files for the sentry's
        // device proxies, which mediate all I/O on them, so character device
        // opens are always allowed there.
        FsConfig devGoferConf = NewFsConf();
        devGoferConf.CharDevicePolicy = CharacterDevicePolicy.Passthrough;

        // Create the server and start connections.
        var server = new Server();
        foreach (ConnectionConfig cfg in cfgs)
        {
            IConnectionImpl? connImpl = null;
            ConnectionOpts connOpts = default;
            // The dev gofer connection is always served by the stock fsgofer.
            if (!cfg.DevGofer)
            {
                foreach (IExtension e in ExtensionPkg.Registered())
                {
                    IConnectionImpl? impl = null;
                    ConnectionOpts o = default;
                    try
                    {
                        impl = e.TryHandleMount(spec, cfg.Mount, cfg.MountPath, cfg.Readonly, out o);
                    }
                    catch (Exception ex) when (ex is RunscException or IOException)
                    {
                        RunscUtil.Fatalf($"extension {e.Name()} for {GoText.Quote(cfg.MountPath)}: {ex.Message}");
                    }
                    if (impl is not null)
                    {
                        connImpl = impl;
                        connOpts = o;
                        Log.Infof($"Serving {GoText.Quote(cfg.MountPath)} via extension {e.Name()} on FD {cfg.IoFD}");
                        break;
                    }
                }
            }
            if (connImpl is null)
            {
                FsConfig connConf = fsgoferConf;
                if (cfg.DevGofer)
                {
                    connConf = devGoferConf;
                }
                else if (RejectDirOrSymlinkRoot(cfg, conf.DirectFS, hostFS, udsCreateNarrowed))
                {
                    connConf = narrowFsgoferConf;
                }
                connImpl = Host.NewConnectionImpl(connConf);
                connOpts = Gvx.Runsc.Gofer.Fs.Fs.ConnectionOpts(cfg.Readonly);
            }
            Gvx.Unet.Socket? sock = Host.NewSocket((int)cfg.IoFD);
            Connection? conn = null;
            try
            {
                conn = Host.CreateConnection(server, sock, cfg.MountPath, connOpts, connImpl);
            }
            catch (RunscException e)
            {
                RunscUtil.Fatalf($"starting connection on FD {cfg.IoFD} for gofer mount failed: {e.Message}");
            }
            Host.StartConnection(server, conn);
        }
        server.Wait();
        server.Destroy();
        Log.Infof($"All lisafs servers exited.");
        _stopProfiling?.Invoke();
        return ExitStatus.ExitSuccess;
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
                RunscUtil.Fatalf($"no FD found for mount. Did you forget --io-fd? FDs: {_ioFDs.Count}, Mount: {GoSyntax.PlusVPtr(m)}");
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

        /// <summary>The flags that pass the sync FDs to a re-executed process (Go: flags).</summary>
        public Dictionary<string, string> Flags() => new()
        {
            ["sync-chroot-fd"] = ChrootFD.Value.ToString(CultureInfo.InvariantCulture),
            ["sync-userns-fd"] = UsernsFD.Value.ToString(CultureInfo.InvariantCulture),
            ["proc-mount-sync-fd"] = ProcMountFD.Value.ToString(CultureInfo.InvariantCulture),
        };

        /// <summary>
        /// Starts the /proc unmounter from umounter, for a gofer that
        /// re-executes and loses the capability to unmount /proc itself.
        /// Returns the cleanup (Go: spawnProcUnmounter).
        /// </summary>
        public Action SpawnProcUnmounter(IGoferHost host, GoFile umounter)
        {
            if (ProcMountFD.Value != -1)
            {
                RunscUtil.Fatalf("procMountFD is set");
            }
            (ExecCmd? cmd, GoFile w) = host.ExecProcUmounter(umounter);
            // Clear FD_CLOEXEC so procMountFD survives re-exec.
            if (host.ClearCloexec(w.Fd) is var r && r < 0)
            {
                RunscUtil.Fatalf($"error clearing CLOEXEC: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            ProcMountFD.Value = w.Fd;
            return () =>
            {
                ProcMountFD.Value = -1;
                w.Dispose();
                try
                {
                    cmd?.Wait();
                }
                catch (ExecException)
                {
                }
            };
        }

        /// <summary>Signals the /proc unmounter that procfs is no longer needed (Go: unmountProcfs).</summary>
        public void UnmountProcfs(IGoferHost host)
        {
            if (ProcMountFD.Value < 0)
            {
                return;
            }
            host.UmountProc((int)ProcMountFD.Value);
            ProcMountFD.Value = -1;
        }

        /// <summary>Waits for the userns mappings, then sets the uid and gid (Go: syncUsernsForRootless).</summary>
        public void SyncUsernsForRootless(IGoferHost host, uint uid, uint gid)
        {
            if (UsernsFD.Value < 0)
            {
                return;
            }
            host.SyncUsernsForRootless((int)UsernsFD.Value, uid, gid);
            UsernsFD.Value = -1;
        }

        /// <summary>
        /// Signals that the rootfs is ready for the NVIDIA toolkit, if asked,
        /// and waits for runsc to finish opening the filestores (Go: syncChroot).
        /// </summary>
        public Exception? SyncChroot(bool gpuHook)
        {
            if (ChrootFD.Value < 0)
            {
                return null;
            }
            const string name = "chroot sync FD";
            using var f = new GoFile((int)ChrootFD.Value, name);
            ChrootFD.Value = -1;
            Span<byte> msg = stackalloc byte[1];
            if (gpuHook)
            {
                long w;
                do
                {
                    w = Posix.Write(f.Fd, msg);
                }
                while (w == -(long)Gvx.Errors.Errno.EINTR);
                if (w < 0)
                {
                    return new RunscException($"signaling gofer rootfs readiness: write {name}: {Gvx.Host.HostErrno.FromResult(w).HostMessage()}");
                }
            }
            long n;
            do
            {
                n = Posix.Read(f.Fd, msg);
            }
            while (n == -(long)Gvx.Errors.Errno.EINTR);
            if (n < 0)
            {
                return new RunscException($"waiting for runsc to finish filesystem setup: read {name}: {Gvx.Host.HostErrno.FromResult(n).HostMessage()}");
            }
            if (n == 0)
            {
                return new RunscException("waiting for runsc to finish filesystem setup: EOF");
            }
            return null;
        }
    }
}
