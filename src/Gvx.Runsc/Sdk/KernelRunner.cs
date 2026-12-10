// Port of pkg/gvx/kernel_runner.go (the log multiplexer and runtime globals,
// the kernel memory file, kernel and process creation, and the run loop with
// its memory guard), hostmem.go and hostmem_linux.go, and the memoryGuard of
// resources.go.
//
// Restore, exec sessions, extensions, rpcfs mounts, and Unix forwards are
// not ported; their hooks in the run loop are absent.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Vfs;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using StraceT = Gvx.Sentry.Strace.Strace;
using TuningKeys = Gvx.Tuning.Tuning;
using UsagePkg = Gvx.Sentry.Usage.Usage;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;
using WatchdogT = Gvx.Sentry.Watchdog;

namespace Gvx.Sdk;

/// <summary>Sends the Sentry log to a base emitter and to the debug sinks of every sandbox (Go: logMultiplexer).</summary>
internal sealed class LogMultiplexer : IEmitter
{
    private readonly Lock _mu = new();
    private IEmitter? _base;
    private ulong _nextID;
    private readonly Dictionary<ulong, LogWriter> _sinks = [];

    public void SetBase(IEmitter? e)
    {
        lock (_mu)
        {
            _base = e;
        }
    }

    /// <summary>Adds a sink and returns the function that removes it, or null for a null stream.</summary>
    public Action? Attach(Stream? w)
    {
        if (w is null)
        {
            return null;
        }
        ulong id;
        lock (_mu)
        {
            id = ++_nextID;
            _sinks[id] = new LogWriter(w);
        }
        int done = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref done, 1) != 0)
            {
                return;
            }
            lock (_mu)
            {
                _sinks.Remove(id);
            }
        };
    }

    public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
    {
        IEmitter? b;
        LogWriter[] sinks;
        lock (_mu)
        {
            b = _base;
            sinks = _sinks.Count == 0 ? [] : [.. _sinks.Values];
        }
        b?.Emit(level, timestamp, message, file, line);
        foreach (LogWriter s in sinks)
        {
            s.Emit(level, timestamp, message, file, line);
        }
    }
}

public static partial class GvxSdk
{
    private static readonly Lazy<bool> s_runtimeGlobals = new(InitRuntimeGlobalsOnce);
    private static readonly LogMultiplexer s_runtimeLogMux = new();

    /// <summary>
    /// Sets the process-wide state of the Sentry once: the log target, strace,
    /// CPUID, memory accounting, the syscall tables, and the platforms (Go:
    /// initRuntimeGlobals and the package init functions it stands for).
    /// </summary>
    internal static void InitRuntimeGlobals() => _ = s_runtimeGlobals.Value;

    private static bool InitRuntimeGlobalsOnce()
    {
        // Go installs the safecopy signal handlers in init. Installing them
        // here, before host lockdown and the Sentry filter, keeps the mprotect
        // of the code page out of the filtered process.
        Gvx.Interop.SafecopyHost.EnsureInstalled();
        if (Environment.GetEnvironmentVariable("GVX_DEBUG_LOG") is { Length: > 0 } || Environment.GetEnvironmentVariable("GVX_STRACE") is { Length: > 0 })
        {
            s_runtimeLogMux.SetBase(new LogWriter(Console.OpenStandardError()));
        }
        Log.SetTarget(s_runtimeLogMux);
        if (Environment.GetEnvironmentVariable("GVX_DEBUG_LOG") == "2")
        {
            Log.SetLevel(LogLevel.Debug);
        }
        // The package init functions of the imported Sentry packages.
        Gvx.Sentry.Syscalls.Linux.Linux.Register();
        StraceT.Register();
        Gvx.Sentry.Socket.Unix.Unix.Register();
        Gvx.Sentry.Socket.Netstack.Netstack.Register();
        Gvx.Sentry.Socket.Netlink.Netlink.Register();
        Gvx.Sentry.Socket.Netlink.Genetlink.Genetlink.Register();
        Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.Wireguard.Register();
        Gvx.Sentry.Platform.Platforms.Register();
        Gvx.Sentry.Fsmetric.Register();
        RegisterSyscallHooks();
        if (Environment.GetEnvironmentVariable("GVX_STRACE") is { Length: > 0 })
        {
            StraceT.Initialize();
            StraceT.EnableAll(Gvx.Sentry.Strace.SinkType.SinkTypeLog);
        }
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        try
        {
            UsagePkg.Init();
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
        }
        UsagePkg.MemoryAccounting ??= Gvx.Sentry.Usage.MemoryLocked.NewMemoryLocked();
        return true;
    }

    /// <summary>Adds w as a debug log sink and returns its removal (Go: attachDebugLogSink).</summary>
    internal static Action? AttachDebugLogSink(Stream? w)
    {
        InitRuntimeGlobals();
        return s_runtimeLogMux.Attach(w);
    }

    private static readonly Lazy<(ulong Bytes, Exception? Err)> s_hostMemory = new(HostMemoryBytes);

    /// <summary>The physical RAM of the host, read once before the lockdown (Go: hostMemory).</summary>
    internal static (ulong Bytes, Exception? Err) HostMemory() => s_hostMemory.Value;

    // Go hostMemoryBytes: sysinfo(2) totalram * unit on Linux (MemTotal of
    // /proc/meminfo is the same value in KiB), GlobalMemoryStatusEx on
    // Windows (hostmem_windows.go), and hw.memsize on macOS (hostmem_darwin.go).
    private static (ulong, Exception?) HostMemoryBytes()
    {
        if (OperatingSystem.IsWindows())
        {
            int werr = Gvx.Interop.Win32Gvx.TotalPhysicalMemory(out ulong total);
            return werr == 0 ? (total, null) : (0, new GvxException(Gvx.Interop.Win32.ErrorText((uint)werr)));
        }
        if (OperatingSystem.IsMacOS())
        {
            int derr = Gvx.Interop.Posix.SysctlUint64("hw.memsize", out ulong total);
            return derr == 0 ? (total, null) : (0, new GvxException($"sysctl hw.memsize: errno {-derr}"));
        }
        try
        {
            foreach (string line in File.ReadLines("/proc/meminfo"))
            {
                if (!line.StartsWith("MemTotal:", StringComparison.Ordinal))
                {
                    continue;
                }
                string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (f.Length >= 2 && ulong.TryParse(f[1], System.Globalization.CultureInfo.InvariantCulture, out ulong kb))
                {
                    return (kb * 1024, null);
                }
            }
            return (0, new GvxException("no MemTotal in /proc/meminfo"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return (0, e);
        }
    }

    private static readonly Lazy<bool> s_hostMemoryDefaults = new(ApplyHostMemoryDefaultsOnce);

    /// <summary>
    /// Sets the memory values of the Sentry from the host RAM, as runsc does
    /// (Go: applyHostMemoryDefaults).
    /// </summary>
    internal static void ApplyHostMemoryDefaults() => _ = s_hostMemoryDefaults.Value;

    private static bool ApplyHostMemoryDefaultsOnce()
    {
        (ulong total, Exception? err) = HostMemory();
        if (err is not null || total == 0)
        {
            Log.Warningf($"gvx: read the host RAM: {err?.Message ?? "<nil>"}; tmpfs mounts get no default size");
            return true;
        }
        Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs.SetTotalHostMem(total);
        UsagePkg.MinimumTotalMemoryBytes = total;
        UsagePkg.MaximumTotalMemoryBytes = total;
        return true;
    }

    /// <summary>
    /// Creates the Sentry MemoryFile on an anonymous host file, before the
    /// host lockdown (Go: createKernelMemoryFile). A sandbox counts its own
    /// memory.
    /// </summary>
    internal static MemoryFile CreateKernelMemoryFile(ulong maxLoadBytes, bool sharedSection)
    {
        const string memFileName = "gvx-kernel-memory";
        Errno err = Gvx.Memutil.Memutil.CreateMemFD(memFileName, 0, out long memFD);
        if (err != Errno.NOERRNO)
        {
            throw new GvxException($"gvx: create memory backing file: {err.Message()}");
        }
        try
        {
            Gvx.Memutil.Memutil.VerifyExecMapping(memFD);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Gvx.Interop.Posix.Close((int)memFD);
            throw GvxErrors.Errorf($"gvx: {e.Message}", e);
        }
        err = MemoryFile.NewMemoryFile(memFD, new MemoryFileOpts
        {
            Accounting = Gvx.Sentry.Usage.MemoryLocked.NewMemoryLocked(),
            MaxLoadBytes = maxLoadBytes,
            SharedSection = sharedSection,
        }, out MemoryFile? mf);
        if (err != Errno.NOERRNO)
        {
            Gvx.Interop.Posix.Close((int)memFD);
            throw new GvxException($"gvx: init pgalloc.MemoryFile: {err.Message()}");
        }
        return mf!;
    }

    // Go: createSandboxLimitSet.
    internal static LimitSet CreateSandboxLimitSet()
    {
        LimitSet ls = Gvx.Sentry.Limits.Limits.NewLinuxLimitSet();
        ls.SetUnchecked(LimitType.NumberOfFiles, new Limit(65536, 65536));
        ls.SetUnchecked(LimitType.AS, new Limit(Gvx.Sentry.Limits.Limits.Infinity, Gvx.Sentry.Limits.Limits.Infinity));
        ls.SetUnchecked(LimitType.Data, new Limit(Gvx.Sentry.Limits.Limits.Infinity, Gvx.Sentry.Limits.Limits.Infinity));
        ls.SetUnchecked(LimitType.Stack, new Limit(8 * 1024 * 1024, Gvx.Sentry.Limits.Limits.Infinity));
        ls.SetUnchecked(LimitType.ProcessCount, new Limit(4096, 4096));
        return ls;
    }
}

public sealed partial class Sandbox
{
    private void SetActiveKernel(KernelT k, WatchdogT dog)
    {
        lock (_mu)
        {
            _activeKernel = k;
            _runningKernel = k;
            _activeWatchdog = dog;
        }
        _kernelReady.TrySetResult();
    }

    private void ClearActiveKernel()
    {
        lock (_mu)
        {
            _activeKernel = null;
            _activeWatchdog = null;
            _kernelExited = true;
        }
    }

    private void ClearRunningKernel()
    {
        lock (_mu)
        {
            _runningKernel = null;
        }
    }

    private void CloseRunDone() => _runDone.TrySetResult();

    // Go: runWithKernel.
    private (int, Exception?) RunWithKernel(CancellationToken ct, List<string> argv)
    {
        try
        {
            GvxSdk.InitRuntimeGlobals();
            Action? detach = null;
            if (_detachDebugLog is null && _cfg.DebugLog is not null)
            {
                detach = GvxSdk.AttachDebugLogSink(_cfg.DebugLog);
            }
            try
            {
                if (argv.Count == 0)
                {
                    return (1, new GvxException("gvx: empty command vector"));
                }
                MemoryFile? mf;
                Gvx.Sentry.Time.IClocks? bootClocks;
                lock (_mu)
                {
                    mf = _memFile;
                    _memFile = null;
                    bootClocks = _bootClocks;
                    _bootClocks = null;
                    if (mf is not null)
                    {
                        _runMemFile = mf;
                    }
                }
                if (mf is null)
                {
                    return (1, GvxSdk.ErrRunConsumed);
                }
                ulong hostRAM = GvxSdk.HostMemory().Bytes;
                return RunFreshKernel(ct, argv, mf, bootClocks, hostRAM);
            }
            finally
            {
                detach?.Invoke();
            }
        }
        catch (Exception e) when (e is GvxException or IOException or InvalidOperationException or Gvx.Sentry.Vfs.VfsException)
        {
            // Go returns these failures as errors of Run.
            return (1, e);
        }
        finally
        {
            CloseRunDone();
        }
    }

    private (int, Exception?) RunFreshKernel(CancellationToken ct, List<string> argv, MemoryFile mf, Gvx.Sentry.Time.IClocks? bootClocks, ulong hostRAM)
    {
        (KernelT k, Timekeeper tk, Credentials creds, Action cleanupNetLog) = InitFreshKernel(mf, bootClocks, hostRAM);
        try
        {
            IContext sctx = k.SupervisorContext();
            MountNamespace mntns = BuildKernelRootMountNamespace(sctx, k, creds);
            bool mntnsOwned = true;
            VirtualDentry root = mntns.Root(sctx);
            bool rootOwned = true;
            Action? cleanupStdio = null;
            try
            {
                IContext sctxWithRoot = VfsPkg.WithRoot(sctx, root);
                SetupKernelSubmountsAndFiles(sctxWithRoot, k.VFS(), creds, root);
                StartBootUnixForwards(ct, k, creds, root, mntns);
                ThreadGroup tg;
                (tg, cleanupStdio) = CreateInitialGuestProcess(ct, sctx, sctxWithRoot, k, creds, mntns, root, argv);
                // Drop the setup references so only the guest tasks own the
                // mount namespace while the sandbox runs.
                root.DecRef(sctx);
                rootOwned = false;
                mntns.DecRef(sctx);
                mntnsOwned = false;
                return ExecuteActiveKernel(ct, k, tg, mf, hostRAM, "gvx: start Sentry kernel");
            }
            finally
            {
                cleanupStdio?.Invoke();
                CloseUnixForwards();
                if (rootOwned)
                {
                    root.DecRef(sctx);
                }
                if (mntnsOwned)
                {
                    mntns.DecRef(sctx);
                }
            }
        }
        finally
        {
            cleanupNetLog();
            tk.Destroy();
        }
    }

    // Go: newBootClocks. Linux systrap reads the host counter.
    private Gvx.Sentry.Time.IClocks NewBootClocks() =>
        Gvx.Sentry.Time.PrimedCalibratedClocks.ForDomain(false, _plat as Gvx.Sentry.Time.IGuestCounterDomain);

    /// <summary>
    /// Initializes a new Sentry kernel, timekeeper, VDSO, network namespace,
    /// and VFS registry on top of mf (Go: initFreshKernel).
    /// </summary>
    private (KernelT, Timekeeper, Credentials, Action) InitFreshKernel(MemoryFile mf, Gvx.Sentry.Time.IClocks? bootClocks, ulong hostRAM)
    {
        var k = new KernelT(_plat!)
        {
            AllowSUID = _cfg.AllowSUID,
        };
        k.SetMemoryFile(mf);
        if (_cfg.Resources.MemoryBytes > 0)
        {
            k.SetReportedMemory(GvxSdk.ReportedMemory(_cfg.Resources.MemoryBytes, hostRAM));
        }

        Errno verr = Gvx.Sentry.Loader.Vdso.PrepareVDSO(mf, out var vdso);
        if (verr != Errno.NOERRNO)
        {
            throw new GvxException($"gvx: prepare VDSO: {verr.Message()}");
        }
        // alignVDSOParamPage: only hosts whose platform maps guest memory in
        // blocks larger than a page need it, and the linux/amd64 systrap
        // engine does not.
        ulong blockSize = _plat is Gvx.Sentry.Platform.IHostBlockPlatform hbp ? hbp.HostBlockSize() : 0;
        if (blockSize > 4096)
        {
            vdso!.Release(Gvx.Context.Background());
            throw new GvxUnportedException($"aligning the VDSO parameter page to host blocks of {blockSize} bytes");
        }

        var tk = new Timekeeper();
        var vdsoParams = new VDSOParamPage(mf, vdso!.ParamsFileRange());
        Gvx.Sentry.Time.IClocks clocks = bootClocks ?? NewBootClocks();
        tk.SetClocks(clocks, vdsoParams);

        Credentials creds = Credentials.NewRootCredentials(UserNamespace.NewRootUserNamespace());
        (InetNamespace? rootNetNS, Action cleanupNetLog) = InitKernelRootNetworkNamespace(k, creds);
        try
        {
            InitKernelInstance(k, tk, creds, rootNetNS, vdso, vdsoParams);
            GvxSdk.RegisterKernelVFS(k.VFS(), rootNetNS);
        }
        catch
        {
            cleanupNetLog();
            tk.Destroy();
            throw;
        }
        return (k, tk, creds, cleanupNetLog);
    }

    // Go: initKernelInstance.
    private void InitKernelInstance(KernelT k, Timekeeper tk, Credentials creds, InetNamespace? rootNetNS, Gvx.Sentry.Loader.VDSO vdso, VDSOParamPage vdsoParams)
    {
        long maxCPUs = Math.Max(Environment.ProcessorCount, 1);
        string? err = k.Init(new InitKernelArgs
        {
            FeatureSetAmd64 = _featureSet,
            Timekeeper = tk,
            RootUserNamespace = creds.UserNamespace,
            RootNetworkNamespace = rootNetNS,
            ApplicationCores = (ulong)GvxSdk.GuestCPUs(_cfg.Resources.CPUMillis, maxCPUs),
            Vdso = vdso,
            VdsoParams = vdsoParams,
            RootUTSNamespace = new UTSNamespace(Hostname(), "localdomain", creds.UserNamespace),
            RootIPCNamespace = new IPCNamespace(creds.UserNamespace),
            RootPIDNamespace = PIDNamespace.NewRoot(creds.UserNamespace),
            MaxFDLimit = KernelConsts.MaxFdLimit,
            Cgroup2FSInit = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.NewFilesystemWithMemoryOptions(new Gvx.Sentry.Fsimpl.Cgroup2fs.MemoryEnforcerOptions
            {
                PollInterval = _cfg.Tuning.Duration(TuningKeys.MemoryCgroupPollInterval),
                IdlePollInterval = _cfg.Tuning.Duration(TuningKeys.MemoryCgroupIdlePollInterval),
                ScanRatio = _cfg.Tuning.Int(TuningKeys.MemoryCgroupScanRatio),
            }),
        });
        if (err is not null)
        {
            throw new GvxException($"gvx: init Sentry kernel: {err}");
        }
        if (!k.SetKernelLogBufLen(_cfg.Tuning.Size(TuningKeys.KernelLogBufLen)))
        {
            throw new GvxException("gvx: the kernel log exists before its size is set");
        }
        k.KernelLog().WriteBootMessages();
        ApplyInitialKernelLimits(k);
    }

    // Go: applyInitialKernelLimits.
    private void ApplyInitialKernelLimits(KernelT k)
    {
        if (_cfg.Resources.CPUMillis > 0)
        {
            const long period = 100_000_000;
            long quota = Math.Max(_cfg.Resources.CPUMillis * 100_000, 1_000_000);
            k.SetSandboxCPULimit(quota, period);
        }
        if (_cfg.Resources.PidsLimit > 0)
        {
            if (Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.SetRootPidsMax(k, _cfg.Resources.PidsLimit) is { } err)
            {
                throw GvxErrors.Errorf($"gvx: apply initial pids limit {_cfg.Resources.PidsLimit}: {err.Message}", err);
            }
        }
    }

    /// <summary>
    /// Resolves the executable, the user, the stdio descriptors, and the
    /// limits, then creates the initial thread group (Go: createInitialGuestProcess).
    /// </summary>
    private (ThreadGroup, Action) CreateInitialGuestProcess(CancellationToken ct, IContext sctx, IContext sctxWithRoot, KernelT k, Credentials creds, MountNamespace mntns, VirtualDentry root, List<string> argv)
    {
        VirtualFilesystem vfsObj = k.VFS();
        string execPath = GvxSdk.ResolveGuestExecutable(sctxWithRoot, vfsObj, creds, root, argv[0], InitialWorkingDir(), _cfg.Envv);
        byte[]? cachedHeader = null;
        bool cachedRead = false;
        byte[]? ReadGuest(string path, int maxBytes)
        {
            if (path == execPath && maxBytes == GvxSdk.ElfProbeBytes)
            {
                if (!cachedRead)
                {
                    cachedHeader = GvxSdk.ReadGuestFile(sctxWithRoot, vfsObj, creds, root, path, maxBytes);
                    cachedRead = true;
                }
                return cachedHeader;
            }
            return GvxSdk.ReadGuestFile(sctxWithRoot, vfsObj, creds, root, path, maxBytes);
        }

        (ExecUser user, Credentials procCreds) = GuestUser(sctxWithRoot, vfsObj, creds, root);
        WarnHostPermUser(user.UID);

        FDTable fdTable = k.NewFDTable();
        TtyState? tty;
        Action cleanupStdio;
        try
        {
            (tty, cleanupStdio) = SetupKernelStdio(ct, sctx, vfsObj, creds, fdTable);
        }
        catch
        {
            fdTable.DecRef(sctx);
            throw;
        }

        LimitSet ls = GvxSdk.CreateSandboxLimitSet();
        mntns.IncRef();
        var procArgs = new CreateProcessArgs
        {
            Filename = execPath,
            Argv = [.. argv],
            Envv = [.. GvxSdk.FinalizeEnv(ApplyProxyEnv(_cfg.Envv ?? []), user.Home, Hostname(), tty is not null)],
            WorkingDirectory = InitialWorkingDir(),
            Credentials = procCreds,
            FDTable = fdTable,
            MountNamespace = mntns,
            Umask = InitialUmask(),
            Limits = ls,
            MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
            UTSNamespace = k.RootUTSNamespace()!,
            IPCNamespace = k.RootIPCNamespace()!,
            Origin = TaskOrigin.OriginExec,
            ContainerID = _cfg.Name.Length == 0 ? "gvx-default" : _cfg.Name,
            PIDNamespace = k.RootPIDNamespace(),
            TTY = tty?.KTTY,
        };
        string? cerr = k.CreateProcess(procArgs, out ThreadGroup? tg, out _);
        // CreateProcess takes its own reference on fdTable. Drop this one
        // now, as runsc does.
        fdTable.DecRef(sctx);
        if (cerr is not null)
        {
            string msg = cerr;
            string hint = NonPIEHintForGuestFile(ReadGuest, execPath);
            if (hint.Length != 0)
            {
                msg = $"{msg}; {hint}";
            }
            cleanupStdio();
            throw new GvxException($"gvx: create guest process {GoText.Quote(execPath)}: {msg}");
        }
        tty?.StartPump();
        return (tg!, cleanupStdio);
    }

    // Go: initialUmask.
    private uint InitialUmask() => _cfg.Umask ?? 0x12 /* 0022 */;

    // Go: initialWorkingDir.
    private string InitialWorkingDir()
    {
        string workDir = GoText.TrimSpace(_cfg.WorkDir);
        if ((workDir.Length == 0 || workDir == "/") && _resolvedImg is not null)
        {
            string imgDir = GoText.TrimSpace(_resolvedImg.Config.WorkingDir);
            if (imgDir.Length != 0)
            {
                workDir = imgDir;
            }
        }
        if (workDir.Length == 0)
        {
            return "/";
        }
        return workDir.StartsWith('/') ? workDir : "/" + workDir;
    }

    /// <summary>
    /// Starts k, attaches the watchdog and the memory guard, waits for the
    /// guest to exit or for cancellation, and translates the exit status (Go:
    /// executeActiveKernel).
    /// </summary>
    private (int, Exception?) ExecuteActiveKernel(CancellationToken ct, KernelT k, ThreadGroup tg, MemoryFile mf, ulong hostRAM, string startErrPrefix)
    {
        WatchdogT dog = WatchdogT.New(k, WatchdogT.DefaultOpts);

        // Publish the active kernel before Start while holding _opMu, so guest
        // output never races ahead of the control state.
        string? startErr = null;
        _opMu.Lock();
        try
        {
            var startDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool started = false;
            try
            {
                lock (_mu)
                {
                    _startedAt = Gvx.Time.GoTime.Now();
                    _kernelStartDone = startDone.Task;
                }
                SetActiveKernel(k, dog);
                startErr = k.Start();
                if (startErr is null)
                {
                    dog.Start();
                    started = true;
                }
            }
            finally
            {
                if (!started)
                {
                    ClearActiveKernel();
                    ClearRunningKernel();
                }
                startDone.TrySetResult();
            }
        }
        finally
        {
            _opMu.Unlock();
        }
        if (startErr is not null)
        {
            return (1, new GvxException($"{startErrPrefix}: {startErr}"));
        }
        try
        {
            EmitEvent("sandbox", "started", null);

            using var done = new CancellationTokenSource();
            CancellationTokenRegistration reg = ct.Register(() =>
            {
                if (done.IsCancellationRequested)
                {
                    return;
                }
                UnpauseForShutdown(k, dog);
                CloseRPCMounts();
                _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL });
            });
            int memoryExceeded = 0;
            Action stopGuard = StartKernelMemoryGuard(ct, k, tg, dog, mf, hostRAM, () => Volatile.Write(ref memoryExceeded, 1));
            try
            {
                tg.WaitExited();
                CloseRPCMounts();
                lock (_ckptMu)
                {
                    ClearActiveKernel();
                }
                k.WaitExited();
                ClearRunningKernel();
                done.Cancel();
                reg.Dispose();
                k.Pause();
                EmitEvent("sandbox", "exited", null);
            }
            finally
            {
                stopGuard();
            }
            return CollectKernelExitStatus(ct, k, tg, Volatile.Read(ref memoryExceeded) != 0);
        }
        finally
        {
            dog.Stop();
            ClearRunningKernel();
            ClearActiveKernel();
        }
    }

    // Go: unpauseForShutdown.
    private void UnpauseForShutdown(KernelT k, WatchdogT? dog)
    {
        lock (_ckptMu)
        {
            bool wasPaused;
            bool wasQuiesced;
            ISaveQuiescer[] quiescers;
            lock (_mu)
            {
                wasPaused = _userPaused;
                wasQuiesced = _userPauseQuiesced;
                _userPaused = false;
                _userPauseQuiesced = false;
                quiescers = [.. _stdioQuiescers];
            }
            if (!wasPaused)
            {
                return;
            }
            if (wasQuiesced)
            {
                foreach (ISaveQuiescer q in quiescers)
                {
                    q.ResumeAfterSave();
                }
            }
            dog?.Start();
            k.Unpause();
        }
    }

    // Go: startKernelMemoryGuard. It returns the function that stops the guard.
    private Action StartKernelMemoryGuard(CancellationToken ct, KernelT k, ThreadGroup tg, WatchdogT dog, MemoryFile mf, ulong hostRAM, Action markExceeded)
    {
        long memBytes;
        Gvx.Tuning.Values curTune;
        lock (_mu)
        {
            memBytes = _cfg.Resources.MemoryBytes;
            curTune = _cfg.Tuning;
        }
        (ulong limit, long interval) = GvxSdk.EffectiveMemoryLimit(memBytes, hostRAM, curTune);
        Volatile.Write(ref _liveMemoryBytes, memBytes);
        Volatile.Write(ref _liveMemoryLimit, limit);
        Volatile.Write(ref _liveMemoryIntNS, interval);
        if (limit == 0)
        {
            return static () => { };
        }
        var guard = new MemoryGuard
        {
            Limit = limit,
            LimitFn = () => Volatile.Read(ref _liveMemoryLimit),
            // The accounting belongs to this memory file, so it does not hold
            // the pages of the other sandboxes of the process.
            Used = () =>
            {
                _ = mf.UpdateUsage(null);
                return mf.Accounting().Total();
            },
            FlushScan = mf.FlushCommitScan,
            FlushDelay = mf.CommitScanDelay,
            IdleActivity = k.IdleTaskActivityChan,
            Interval = interval,
            IntervalFn = () => Volatile.Read(ref _liveMemoryIntNS),
            Wake = _liveMemoryWake,
            Kill = () =>
            {
                markExceeded();
                EmitEvent("resource", "oom", null);
                UnpauseForShutdown(k, dog);
                _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL });
            },
        };
        var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var thread = new Thread(() => guard.Run(stop.Token))
        {
            IsBackground = true,
            Name = "gvx-memory-guard",
        };
        thread.Start();
        return () =>
        {
            stop.Cancel();
            thread.Join();
            stop.Dispose();
        };
    }

    // Go: collectKernelExitStatus.
    private (int, Exception?) CollectKernelExitStatus(CancellationToken ct, KernelT k, ThreadGroup tg, bool memoryExceeded)
    {
        if (Volatile.Read(ref _checkpointStopped) != 0)
        {
            return (0, null);
        }
        if (ct.IsCancellationRequested)
        {
            return (1, new OperationCanceledException(ct));
        }
        if (memoryExceeded)
        {
            return (137, GvxErrors.ErrMemoryLimit);
        }
        WaitStatus ws = tg.ExitStatus();
        if (ws.Signaled() && ws.TerminationSignal().Value == Linux.SIGKILL)
        {
            string cause = k.TakeEngineFault();
            if (cause.Length != 0)
            {
                return (128 + (int)Linux.SIGKILL, GvxSdk.EngineFaultError(cause));
            }
        }
        if (ws.Signaled())
        {
            return (128 + (int)ws.TerminationSignal().Value, null);
        }
        return ((int)ws.ExitStatus(), null);
    }
}

/// <summary>
/// Stops the guest when its memory use passes a limit, comparing the Sentry
/// accounting with the limit (Go: memoryGuard).
/// </summary>
internal sealed class MemoryGuard
{
    public ulong Limit;
    public Func<ulong>? LimitFn;
    public Func<ulong> Used = static () => 0;
    public Action? FlushScan;
    public Func<long>? FlushDelay;
    public Func<(System.Threading.Tasks.Task? Activity, bool Idle)>? IdleActivity;
    public long Interval;
    public Func<long>? IntervalFn;
    public Gvx.Sync.Notification? Wake;
    public Action Kill = static () => { };

    private ulong CurrentLimit() => LimitFn is not null ? LimitFn() : Limit;

    private long CurrentInterval()
    {
        if (IntervalFn is not null && IntervalFn() is var d && d > 0)
        {
            return d;
        }
        return Interval > 0 ? Interval : 250_000_000;
    }

    // Waits for the earliest of cancellation, a wake signal, the deadline,
    // or the activity task. Returns 0 for cancellation, 1 for wake, 2 for
    // the deadline, 3 for activity.
    private int WaitAny(CancellationToken ct, long timeoutNs, System.Threading.Tasks.Task? activity)
    {
        long deadline = timeoutNs < 0 ? long.MaxValue : Environment.TickCount64 + Math.Max(0, (timeoutNs + 999_999) / 1_000_000);
        while (true)
        {
            if (ct.IsCancellationRequested)
            {
                return 0;
            }
            if (Wake is not null && Wake.TryReceive())
            {
                return 1;
            }
            if (activity is { IsCompleted: true })
            {
                return 3;
            }
            long now = Environment.TickCount64;
            if (now >= deadline)
            {
                return 2;
            }
            int slice = (int)Math.Min(deadline - now, 10);
            if (activity is not null)
            {
                try
                {
                    activity.Wait(slice, ct);
                }
                catch (OperationCanceledException)
                {
                }
            }
            else
            {
                ct.WaitHandle.WaitOne(slice);
            }
        }
    }

    /// <summary>
    /// Reads the use every interval until ct ends or the use passes the
    /// limit; then it calls Kill and returns true (Go: run). When every task
    /// sleeps, it completes one unthrottled scan and parks until a task wakes.
    /// </summary>
    public bool Run(CancellationToken ct)
    {
        long timerAt = Environment.TickCount64 * 1_000_000 + CurrentInterval();
        while (true)
        {
            ulong lim = CurrentLimit();
            if (lim == 0)
            {
                if (Wake is null)
                {
                    return false;
                }
                if (WaitAny(ct, -1, null) == 0)
                {
                    return false;
                }
                timerAt = Environment.TickCount64 * 1_000_000;
                continue;
            }
            int r = WaitAny(ct, timerAt - Environment.TickCount64 * 1_000_000, null);
            if (r == 0)
            {
                return false;
            }
            if (r == 1)
            {
                if (CheckWake())
                {
                    return true;
                }
                timerAt = Environment.TickCount64 * 1_000_000 + CurrentInterval();
                continue;
            }
            // The timer fired.
            System.Threading.Tasks.Task? idleCh = null;
            bool wasIdle = false;
            long deferFlush = 0;
            if (IdleActivity is not null)
            {
                (idleCh, wasIdle) = IdleActivity();
                if (wasIdle && FlushScan is not null)
                {
                    if (FlushDelay is not null)
                    {
                        deferFlush = FlushDelay();
                    }
                    if (deferFlush <= 0)
                    {
                        FlushScan();
                    }
                }
            }
            if (CurrentLimit() is var curLim && curLim > 0 && Used() > curLim)
            {
                Kill();
                return true;
            }
            if (wasIdle)
            {
                if (deferFlush > 0)
                {
                    r = WaitAny(ct, deferFlush, idleCh);
                    if (r == 0)
                    {
                        return false;
                    }
                    if (r == 1)
                    {
                        if (CheckWake())
                        {
                            return true;
                        }
                        timerAt = Environment.TickCount64 * 1_000_000 + CurrentInterval();
                        continue;
                    }
                    if (r == 3)
                    {
                        timerAt = Environment.TickCount64 * 1_000_000 + CurrentInterval();
                        continue;
                    }
                    FlushScan!();
                    if (CurrentLimit() is var l2 && l2 > 0 && Used() > l2)
                    {
                        Kill();
                        return true;
                    }
                }
                r = WaitAny(ct, -1, idleCh);
                if (r == 0)
                {
                    return false;
                }
                if (r == 1 && CheckWake())
                {
                    return true;
                }
            }
            timerAt = Environment.TickCount64 * 1_000_000 + CurrentInterval();
        }
    }

    // The wakeCh case: a flushed scan against the live limit.
    private bool CheckWake()
    {
        if (CurrentLimit() is var curLim && curLim > 0)
        {
            FlushScan?.Invoke();
            if (Used() > curLim)
            {
                Kill();
                return true;
            }
        }
        return false;
    }
}

/// <summary>A stdio stream that blocks deliveries while a checkpoint saves (Go: saveQuiescer).</summary>
internal interface ISaveQuiescer
{
    void QuiesceForSave();

    void ResumeAfterSave();
}
