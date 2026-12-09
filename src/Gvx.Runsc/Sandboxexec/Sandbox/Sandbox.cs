// Port of sandboxexec/sandbox/sandbox.go: a simple API that creates a gVisor
// sandbox with the runsc binary and runs commands in it.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using HelperProcess = Gvx.Sdk.HelperProcess;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Sandboxexec.Sandbox;

/// <summary>An error of package sandbox, with Go's message.</summary>
public class SandboxException(string message, Exception? inner = null) : RunscException(message, inner);

/// <summary>The network isolation of a sandbox (Go: NetworkMode).</summary>
public enum NetworkMode
{
    /// <summary>"none": no networking.</summary>
    None,

    /// <summary>"host": the host network namespace.</summary>
    Host,

    /// <summary>"sandbox": a network namespace with gVisor's netstack; needs root.</summary>
    Sandbox,
}

/// <summary>The configuration of a sandbox (Go: Options).</summary>
public sealed class Options
{
    internal string RuntimeDir = "";
    internal string StateDir = "";
    internal string ID = "";
    internal NetworkMode Network = NetworkMode.None;
    internal List<Mount>? Mounts;
    internal Snapshot? Snapshot;
    internal List<string>? Env;
    internal string? Err;
    internal string WorkingDir = "/";
    internal string Hostname = "";
    internal string RootPath = "";
    internal bool RootReadonly;
    internal User? User;
    internal LinuxCapabilities? Capabilities;
    internal List<LinuxNamespace>? Namespaces;
    internal bool SkipDefaultNamespaces;
    internal List<LinuxIDMapping>? UIDMappings;
    internal List<LinuxIDMapping>? GIDMappings;
    internal bool SkipLinuxSystemMounts;
    internal bool SkipHostBinaryMounts;
    internal bool SkipBaseEnv;
    internal bool Debug;
    internal string DebugLog = "";

    // Go: toBundleConfig.
    internal BundleConfig ToBundleConfig(Dictionary<string, string>? annotations) => new()
    {
        ID = ID,
        RuntimeDir = RuntimeDir,
        Network = Network,
        Mounts = Mounts,
        Env = Env,
        Annotations = annotations,
        WorkingDir = WorkingDir,
        Hostname = Hostname,
        RootPath = RootPath,
        RootReadonly = RootReadonly,
        User = User,
        Capabilities = Capabilities,
        Namespaces = Namespaces,
        SkipDefaultNamespaces = SkipDefaultNamespaces,
        UIDMappings = UIDMappings,
        GIDMappings = GIDMappings,
        SkipLinuxSystemMounts = SkipLinuxSystemMounts,
        SkipHostBinaryMounts = SkipHostBinaryMounts,
        SkipBaseEnv = SkipBaseEnv,
    };

    // Go: runscGlobalArgs.
    internal List<string> RunscGlobalArgs()
    {
        var args = new List<string>();
        if (StateDir.Length != 0)
        {
            args.AddRange(["--root", StateDir]);
        }
        if (Posix.Geteuid() != 0)
        {
            args.Add("--ignore-cgroups");
        }
        args.Add(Network switch
        {
            NetworkMode.Host => "--network=host",
            NetworkMode.Sandbox => "--network=sandbox",
            _ => "--network=none",
        });
        if (Debug)
        {
            args.Add("--debug");
            if (DebugLog.Length != 0)
            {
                args.Add("--debug-log=" + DebugLog);
            }
        }
        return args;
    }
}

/// <summary>Configures <see cref="Options"/> (Go: Option).</summary>
public delegate void Option(Options o);

/// <summary>Configures one Exec call (Go: ExecOption).</summary>
public delegate void ExecOption(ExecOptions o);

/// <summary>The configuration of one Exec call (Go: execOptions).</summary>
public sealed class ExecOptions
{
    internal List<string> Args = [];
    internal string ExecPath = "";
    internal uint? Gid;
    internal uint? Uid;
    internal Stream? Stdin;
    internal Stream? Stdout;
    internal Stream? Stderr;
    internal bool RelaySignals;
    internal bool NewPIDNamespace;
}

/// <summary>The outcome of a command run by Exec (Go: ExecResult).</summary>
public sealed class ExecResult
{
    /// <summary>The exit status, or 128 plus the signal number for a killed command.</summary>
    public int ExitCode { get; set; }

    /// <summary>What the command wrote to stdout, unless redirected.</summary>
    public string Stdout { get; set; } = "";

    /// <summary>What the command wrote to stderr, unless redirected.</summary>
    public string Stderr { get; set; } = "";
}

/// <summary>A running gVisor sandbox (Go: Sandbox), with the package functions.</summary>
public sealed class Sandbox
{
    /// <summary>Names the runsc binary to invoke; unset looks it up in PATH (Go: RunscPathEnvVar).</summary>
    public const string RunscPathEnvVar = "RUNSC_PATH";

    private readonly string _id;
    private readonly string _bundleDir;
    private readonly string _runscPath;
    private readonly string _rootState;
    private readonly bool _ownStateDir;
    private readonly string _runtimeDir;
    private readonly bool _ownRuntimeDir;

    // Keeps a signal-relaying Exec from overlapping other Exec calls.
    private readonly ReaderWriterLockSlim _execMu = new();

    private Sandbox(string id, string bundleDir, string runscPath, string rootState, bool ownStateDir, string runtimeDir, bool ownRuntimeDir)
    {
        _id = id;
        _bundleDir = bundleDir;
        _runscPath = runscPath;
        _rootState = rootState;
        _ownStateDir = ownStateDir;
        _runtimeDir = runtimeDir;
        _ownRuntimeDir = ownRuntimeDir;
    }

    // ------------------------------------------------------------ options

    /// <summary>Sets the directory for bundle and state files (Go: WithRuntimeDir).</summary>
    public static Option WithRuntimeDir(string runtimeDir) => o => o.RuntimeDir = runtimeDir;

    /// <summary>Sets the sandbox ID (Go: WithID).</summary>
    public static Option WithID(string id) => o => o.ID = id;

    /// <summary>Sets the network mode (Go: WithNetwork).</summary>
    public static Option WithNetwork(NetworkMode mode) => o =>
    {
        if (mode is NetworkMode.None or NetworkMode.Host or NetworkMode.Sandbox)
        {
            o.Network = mode;
        }
        else
        {
            o.Err = $"invalid network mode {GoText.Quote(((int)mode).ToString(CultureInfo.InvariantCulture))}: must be one of none, host, sandbox";
        }
    };

    /// <summary>Sets the network mode by name: "none", "host", or "sandbox" (Go: WithNetwork with a NetworkMode string).</summary>
    public static Option WithNetwork(string mode) => mode switch
    {
        "none" => WithNetwork(NetworkMode.None),
        "host" => WithNetwork(NetworkMode.Host),
        "sandbox" => WithNetwork(NetworkMode.Sandbox),
        _ => o => o.Err = $"invalid network mode {GoText.Quote(mode)}: must be one of none, host, sandbox",
    };

    /// <summary>Returns the name of a network mode (Go: the NetworkMode string).</summary>
    public static string NetworkModeName(NetworkMode m) => m switch
    {
        NetworkMode.None => "none",
        NetworkMode.Host => "host",
        NetworkMode.Sandbox => "sandbox",
        _ => ((int)m).ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>Adds mounts, after the default ones (Go: WithMount).</summary>
    public static Option WithMount(params Mount[] mounts) => o => (o.Mounts ??= []).AddRange(mounts);

    /// <summary>Sets the hostname (Go: WithHostname).</summary>
    public static Option WithHostname(string hostname) => o => o.Hostname = hostname;

    /// <summary>Restores from a snapshot (Go: WithSnapshot).</summary>
    public static Option WithSnapshot(Snapshot snapshot) => o => o.Snapshot = snapshot;

    /// <summary>Adds KEY=VALUE environment variables (Go: WithEnv).</summary>
    public static Option WithEnv(params string[] envs) => o =>
    {
        foreach (string env in envs)
        {
            if (!env.Contains('='))
            {
                o.Err = $"invalid environment variable format, expected KEY=VALUE: {GoText.Quote(env)}";
                return;
            }
        }
        (o.Env ??= []).AddRange(envs);
    };

    /// <summary>Sets the working directory of the sandbox process (Go: WithWorkingDir).</summary>
    public static Option WithWorkingDir(string cwd) => o =>
    {
        if (cwd.Length == 0)
        {
            o.Err = "working directory cannot be empty";
            return;
        }
        if (!cwd.StartsWith('/'))
        {
            cwd = GoPath.Join("/", cwd);
        }
        o.WorkingDir = GoPath.Clean(cwd);
    };

    /// <summary>Uses a host directory as the root file system (Go: WithRootfs).</summary>
    public static Option WithRootfs(string path, bool readOnly) => o =>
    {
        if (path.Length == 0)
        {
            o.Err = "rootfs path cannot be empty";
            return;
        }
        o.RootPath = GoPath.Clean(path);
        o.RootReadonly = readOnly;
    };

    /// <summary>Sets the uid and gid of init (Go: WithUser).</summary>
    public static Option WithUser(uint uid, uint gid) => o => o.User = new User { UID = uid, GID = gid };

    /// <summary>Sets the capabilities of init (Go: WithCapabilities).</summary>
    public static Option WithCapabilities(LinuxCapabilities? caps) => o => o.Capabilities = caps;

    /// <summary>Replaces the default namespaces (Go: WithNamespaces).</summary>
    public static Option WithNamespaces(params LinuxNamespace[] namespaces) => o =>
    {
        o.SkipDefaultNamespaces = true;
        o.Namespaces = [.. namespaces];
    };

    /// <summary>Replaces the default ID mappings (Go: WithIDMappings).</summary>
    public static Option WithIDMappings(List<LinuxIDMapping>? uidMappings, List<LinuxIDMapping>? gidMappings) => o =>
    {
        o.UIDMappings = uidMappings;
        o.GIDMappings = gidMappings;
    };

    /// <summary>Omits the /proc and /dev mounts (Go: WithoutLinuxSystemMounts).</summary>
    public static Option WithoutLinuxSystemMounts() => o => o.SkipLinuxSystemMounts = true;

    /// <summary>Omits the host binary mounts (Go: WithoutHostBinaryMounts).</summary>
    public static Option WithoutHostBinaryMounts() => o => o.SkipHostBinaryMounts = true;

    /// <summary>Omits the default PATH (Go: WithoutBaseEnv).</summary>
    public static Option WithoutBaseEnv() => o => o.SkipBaseEnv = true;

    /// <summary>Sets the state directory; Close leaves it (Go: WithStateDir).</summary>
    public static Option WithStateDir(string dir) => o => o.StateDir = dir;

    /// <summary>Turns on debug logging to logPath, or stderr (Go: WithDebug).</summary>
    public static Option WithDebug(string logPath) => o =>
    {
        o.Debug = true;
        o.DebugLog = logPath;
    };

    /// <summary>Streams the command's standard streams (Go: WithExecStdio).</summary>
    public static ExecOption WithExecStdio(Stream? stdin, Stream? stdout, Stream? stderr) => o =>
    {
        o.Stdin = stdin;
        o.Stdout = stdout;
        o.Stderr = stderr;
    };

    /// <summary>Relays this process's signals to the command (Go: WithExecSignalRelay).</summary>
    public static ExecOption WithExecSignalRelay() => o => o.RelaySignals = true;

    /// <summary>Sets the user of the command (Go: WithExecUser).</summary>
    public static ExecOption WithExecUser(uint uid, uint gid) => o =>
    {
        o.Uid = uid;
        o.Gid = gid;
    };

    /// <summary>Sets the program path apart from argv[0] (Go: WithExecPath).</summary>
    public static ExecOption WithExecPath(string path) => o => o.ExecPath = path;

    /// <summary>Runs the command as PID 1 of a new PID namespace (Go: WithExecNewPIDNamespace).</summary>
    public static ExecOption WithExecNewPIDNamespace() => o => o.NewPIDNamespace = true;

    // ------------------------------------------------------------ package

    /// <summary>A unique sandbox ID (Go: newID).</summary>
    internal static string NewID() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    // Go: resolveRunscPath.
    private static string ResolveRunscPath()
    {
        if (Environment.GetEnvironmentVariable(RunscPathEnvVar) is { Length: > 0 } p)
        {
            return p;
        }
        return ExecCmd.LookPath("runsc") ?? throw new SandboxException("runsc binary is not found: exec: \"runsc\": executable file not found in $PATH");
    }

    // Go: newOptions.
    internal static Options NewOptions(params Option[] opts)
    {
        var options = new Options();
        foreach (Option o in opts)
        {
            o(options);
        }
        if (options.Err is { } err)
        {
            throw new SandboxException(err);
        }
        if (options.ID.Length == 0)
        {
            options.ID = NewID();
        }
        return options;
    }

    /// <summary>The runtime specification opts describe, without a sandbox (Go: DebugSpec).</summary>
    public static Spec DebugSpec(params Option[] opts) => Oci.NewSpec(NewOptions(opts).ToBundleConfig(null));

    // Go: os.RemoveAll, which ignores a missing path.
    internal static void RemoveAll(string path)
    {
        if (Directory.Exists(path) && !File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
        {
            Directory.Delete(path, recursive: true);
        }
        else if (File.Exists(path) || Directory.Exists(path))
        {
            File.Delete(path);
        }
    }

    // Go: os.MkdirTemp("", pattern) with one "*".
    private static string MkdirTemp(string pattern)
    {
        string dir = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        int star = pattern.LastIndexOf('*');
        for (int i = 0; ; i++)
        {
            string name = pattern[..star] + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture) + pattern[(star + 1)..];
            string p = GoPath.Join(dir, name);
            int r = Posix.MkdirPath(GoOs.CString(p), 0x1C0 /* 0700 */);
            if (r == 0)
            {
                return p;
            }
            if (r != -(int)Errno.EEXIST || i > 10000)
            {
                throw new SandboxException($"failed to create runtime directory: mkdir {p}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }
    }

    private static int RunCmd(string path, IEnumerable<string> args, FileStream? stderr = null)
    {
        ExecCmd cmd = ExecCmd.Command(path, args);
        cmd.Stderr = stderr;
        cmd.Start();
        return cmd.Wait();
    }

    /// <summary>Creates a sandbox (Go: New). Throws <see cref="SandboxException"/> with Go's message.</summary>
    public static Sandbox New(CancellationToken ctx, params Option[] opts)
    {
        Options options = NewOptions(opts);
        bool ownRuntimeDir = options.RuntimeDir.Length == 0;
        if (ownRuntimeDir)
        {
            options.RuntimeDir = MkdirTemp("gvisor-sandbox-*");
        }
        string stateDir = "", bundleDir = "";
        bool ownStateDir = false, created = false;
        var deferred = new List<Action>();
        try
        {
            if (Posix.Geteuid() != 0 && options.Network == NetworkMode.Sandbox)
            {
                throw new SandboxException("sandbox networking requires running as root");
            }
            stateDir = options.StateDir;
            ownStateDir = stateDir.Length == 0;
            if (ownStateDir)
            {
                stateDir = GoPath.Join(options.RuntimeDir, "state");
            }
            try
            {
                GoOs.MkdirAll(stateDir, 0x1C0 /* 0700 */);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new SandboxException($"failed to create sandbox state directory: {e.Message}", e);
            }
            if (ownStateDir)
            {
                GoFileInfo fi;
                try
                {
                    fi = GoOs.Stat(stateDir);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    throw new SandboxException($"failed to stat sandbox state directory: {e.Message}", e);
                }
                uint perm = fi.Mode & 0x1FF;
                if (perm != 0x1C0)
                {
                    throw new SandboxException($"sandbox state directory has incorrect permissions: got {GoFileMode(perm)}, want -rwx------");
                }
            }

            Dictionary<string, string>? annotations = null;
            var globalFlags = new List<string>();
            var runFlags = new List<string>();
            bool isCheckpointRestore = false;
            string checkpointRestoreDir = "";
            if (options.Snapshot is { } snapshot)
            {
                ISnapshotStorage store = snapshot.Storage ?? throw new SandboxException("no snapshot storage configured for restore");
                Stream metaReader;
                try
                {
                    metaReader = store.GetReader(ctx, snapshot.ID, Storage.MetadataAsset);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    throw new SandboxException($"failed to read snapshot metadata: {e.Message}", e);
                }
                SnapshotMetadata meta;
                using (metaReader)
                {
                    try
                    {
                        meta = SnapshotMetadata.Decode(metaReader);
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        throw new SandboxException($"failed to parse snapshot metadata: {e.Message}", e);
                    }
                }
                switch (meta.Type)
                {
                    case SnapshotType.RootfsTarSnapshot:
                    {
                        string tarPath = ReadRootfsTar(ctx, snapshot.ID, store);
                        deferred.Add(() => File.Delete(tarPath));
                        annotations = new Dictionary<string, string> { ["dev.gvisor.tar.rootfs.upper"] = tarPath };
                        globalFlags.Add("--allow-rootfs-tar-annotation");
                        break;
                    }
                    case SnapshotType.FilesystemSnapshot:
                    {
                        string fsRestoreDir = GoPath.Join(stateDir, "fs-restore");
                        GoOs.MkdirAll(fsRestoreDir, 0x1C0);
                        // Go leaves downloading the filesystem images to a TODO.
                        runFlags.Add("--fs-restore-image-path=" + fsRestoreDir);
                        break;
                    }
                    case SnapshotType.CheckpointRestore:
                        checkpointRestoreDir = GoPath.Join(stateDir, "checkpoint-restore");
                        GoOs.MkdirAll(checkpointRestoreDir, 0x1C0);
                        // Go leaves downloading the checkpoint images to a TODO.
                        isCheckpointRestore = true;
                        break;
                }
            }
            options.StateDir = stateDir;
            try
            {
                bundleDir = Oci.NewBundle(options.ToBundleConfig(annotations));
            }
            catch (SandboxException e)
            {
                throw new SandboxException($"failed to create OCI bundle: {e.Message}", e);
            }

            string runscBin = ResolveRunscPath();
            var sb = new Sandbox(options.ID, bundleDir, runscBin, stateDir, ownStateDir, options.RuntimeDir, ownRuntimeDir);

            // Launch the sandbox detached.
            List<string> args = [.. options.RunscGlobalArgs(), .. globalFlags];
            if (isCheckpointRestore)
            {
                args.AddRange(["restore", "--image-path", checkpointRestoreDir, "--detach", sb._id]);
            }
            else
            {
                args.Add("run");
                args.AddRange(runFlags);
                args.AddRange(["--bundle", sb._bundleDir, "--detach", sb._id]);
            }
            // Capture runsc's standard error for the error of a failed launch.
            string tmpDir = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
            string errPath = GoPath.Join(tmpDir, "runsc-stderr-" + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture));
            FileStream? errFile = null;
            try
            {
                errFile = new FileStream(errPath, FileMode.CreateNew, FileAccess.ReadWrite);
            }
            catch (IOException)
            {
            }
            try
            {
                int status;
                try
                {
                    status = RunCmd(sb._runscPath, args, errFile);
                }
                catch (ExecException e)
                {
                    throw new SandboxException($"failed to create sandbox via subprocess: {e.Message}", e);
                }
                if (HelperProcess.ExitErrorText(status) is { } err)
                {
                    string msg = errFile is null ? "" : File.ReadAllText(errPath).Trim();
                    throw new SandboxException(msg.Length != 0
                        ? $"failed to create sandbox via subprocess: {err}: {msg}"
                        : $"failed to create sandbox via subprocess: {err}");
                }
            }
            finally
            {
                if (errFile is not null)
                {
                    File.Delete(errPath);
                    errFile.Dispose();
                }
            }
            created = true;
            return sb;
        }
        finally
        {
            for (int i = deferred.Count - 1; i >= 0; i--)
            {
                try
                {
                    deferred[i]();
                }
                catch (IOException)
                {
                }
            }
            if (!created)
            {
                if (bundleDir.Length != 0)
                {
                    RemoveAll(bundleDir);
                }
                if (ownStateDir)
                {
                    SU.UnmountNullNetNS(stateDir);
                    RemoveAll(stateDir);
                }
                if (ownRuntimeDir)
                {
                    RemoveAll(options.RuntimeDir);
                }
            }
        }
    }

    // Go: os.FileMode.String for permission bits.
    private static string GoFileMode(uint perm)
    {
        var sb = new StringBuilder("-");
        const string rwx = "rwxrwxrwx";
        for (int i = 0; i < 9; i++)
        {
            sb.Append((perm & (1u << (8 - i))) != 0 ? rwx[i] : '-');
        }
        return sb.ToString();
    }

    // Go: relaySignals.
    private Action RelaySignalsTo(string pidFile) =>
        Gvx.Sighandling.Sighandling.StartSignalForwarding(sig =>
        {
            int pid;
            try
            {
                pid = ReadPidFile(pidFile);
            }
            catch (Exception e) when (e is IOException or RunscException or FormatException or OverflowException)
            {
                // The command is not running yet; drop the signal.
                return;
            }
            string[] killArgs = ["--root", _rootState, "kill", "--pid", pid.ToString(CultureInfo.InvariantCulture), _id, sig.ToString(CultureInfo.InvariantCulture)];
            try
            {
                int status = RunCmd(_runscPath, killArgs);
                if (HelperProcess.ExitErrorText(status) is { } err)
                {
                    Log.Warningf($"failed to forward signal {sig} to sandbox {_id}: {err}");
                }
            }
            catch (ExecException e)
            {
                Log.Warningf($"failed to forward signal {sig} to sandbox {_id}: {e.Message}");
            }
        });

    // Go: readPidFile.
    private static int ReadPidFile(string path) =>
        int.Parse(Encoding.UTF8.GetString(GoOs.ReadFile(path)).Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);

    /// <summary>
    /// Runs a command in the sandbox and waits for it (Go: Exec). A non-zero
    /// exit is in the result; an exception means the command did not run.
    /// </summary>
    public ExecResult Exec(CancellationToken ctx, IReadOnlyList<string> argv, params ExecOption[] opts)
    {
        var options = new ExecOptions { Args = [.. argv] };
        foreach (ExecOption o in opts)
        {
            o(options);
        }
        if (options.RelaySignals)
        {
            _execMu.EnterWriteLock();
        }
        else
        {
            _execMu.EnterReadLock();
        }
        string pidFile = "";
        try
        {
            var args = new List<string> { "--root", _rootState, "exec" };
            if (options.RelaySignals)
            {
                pidFile = GoPath.Join(_bundleDir, "exec-" + NewID() + ".pid");
                args.AddRange(["--internal-pid-file", pidFile]);
            }
            if (options.Uid is { } uid && options.Gid is { } gid)
            {
                args.AddRange(["--user", uid.ToString(CultureInfo.InvariantCulture) + ":" + gid.ToString(CultureInfo.InvariantCulture)]);
            }
            if (options.ExecPath.Length != 0)
            {
                args.AddRange(["--exec-path", options.ExecPath]);
            }
            if (options.NewPIDNamespace)
            {
                args.Add("--new-pidns");
            }
            args.Add(_id);
            args.AddRange(options.Args);
            return RunExec(args, options, pidFile);
        }
        finally
        {
            if (pidFile.Length != 0)
            {
                try
                {
                    File.Delete(pidFile);
                }
                catch (IOException)
                {
                }
            }
            if (options.RelaySignals)
            {
                _execMu.ExitWriteLock();
            }
            else
            {
                _execMu.ExitReadLock();
            }
        }
    }

    // A stream the child can use directly, or a pipe with a copy thread, as
    // os/exec gives a child a non-file reader or writer.
    private sealed class Stdio : IDisposable
    {
        public FileStream? Child;
        private int _parentFd = -1;
        private Thread? _copier;
        private MemoryStream? _collect;

        public static Stdio In(Stream? s)
        {
            var io = new Stdio();
            if (s is null)
            {
                return io;
            }
            if (s is FileStream f)
            {
                io.Child = f;
                return io;
            }
            Pipe(out int r, out int w);
            io.Child = new GoFile(r, "|0");
            io._parentFd = w;
            io._copier = new Thread(() =>
            {
                using var dst = new GoFile(w, "|0w");
                try
                {
                    s.CopyTo(dst);
                }
                catch (IOException)
                {
                }
            }) { IsBackground = true, Name = "sandbox-stdin" };
            return io;
        }

        public static Stdio Out(Stream? s, bool collect)
        {
            var io = new Stdio();
            if (s is FileStream f)
            {
                io.Child = f;
                return io;
            }
            Stream? dst = s;
            if (dst is null && collect)
            {
                io._collect = new MemoryStream();
                dst = io._collect;
            }
            Pipe(out int r, out int w);
            io.Child = new GoFile(w, "|1");
            io._parentFd = r;
            io._copier = new Thread(() =>
            {
                using var src = new GoFile(r, "|1r");
                try
                {
                    src.CopyTo(dst!);
                }
                catch (IOException)
                {
                }
            }) { IsBackground = true, Name = "sandbox-stdout" };
            return io;
        }

        private static void Pipe(out int r, out int w)
        {
            int e = Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out r, out w);
            if (e < 0)
            {
                throw new ExecException($"pipe: {Gvx.Host.HostErrno.FromResult(e).HostMessage()}");
            }
        }

        public void Start() => _copier?.Start();

        // Closes the child's end after Start, so a reader sees EOF when the
        // child exits.
        public void CloseChildEnd()
        {
            if (_parentFd >= 0)
            {
                Child?.Dispose();
            }
        }

        public void Wait() => _copier?.Join();

        public string Collected => _collect is null ? "" : Encoding.UTF8.GetString(_collect.ToArray());

        public void Dispose()
        {
            if (_parentFd >= 0)
            {
                Child?.Dispose();
            }
        }
    }

    private ExecResult RunExec(List<string> args, ExecOptions options, string pidFile)
    {
        using Stdio stdin = Stdio.In(options.Stdin);
        using Stdio stdout = Stdio.Out(options.Stdout, collect: true);
        using Stdio stderr = Stdio.Out(options.Stderr, collect: true);
        ExecCmd cmd = ExecCmd.Command(_runscPath, args);
        cmd.Stdin = stdin.Child;
        cmd.Stdout = stdout.Child;
        cmd.Stderr = stderr.Child;
        try
        {
            cmd.Start();
        }
        catch (ExecException e)
        {
            throw new SandboxException($"failed to start command in sandbox: {e.Message}", e);
        }
        stdin.CloseChildEnd();
        stdout.CloseChildEnd();
        stderr.CloseChildEnd();
        stdin.Start();
        stdout.Start();
        stderr.Start();
        Action? stopRelay = options.RelaySignals ? RelaySignalsTo(pidFile) : null;
        int status;
        try
        {
            status = cmd.Wait();
        }
        catch (ExecException e)
        {
            throw new SandboxException($"failed to run command in sandbox: {e.Message}", e);
        }
        finally
        {
            stopRelay?.Invoke();
        }
        stdout.Wait();
        stderr.Wait();
        var res = new ExecResult { Stdout = stdout.Collected, Stderr = stderr.Collected };
        int sig = status & 0x7f;
        res.ExitCode = sig != 0 ? 128 + sig : (status >> 8) & 0xff;
        return res;
    }

    /// <summary>Kills the sandbox and removes its files (Go: Close). Returns the joined errors, or null.</summary>
    public string? Close(CancellationToken ctx)
    {
        try
        {
            RunCmd(_runscPath, ["--root", _rootState, "kill", _id, "SIGKILL"]);
        }
        catch (ExecException)
        {
        }
        var errs = new List<string>();
        try
        {
            int status = RunCmd(_runscPath, ["--root", _rootState, "delete", "--force", _id]);
            if (HelperProcess.ExitErrorText(status) is { } err)
            {
                errs.Add($"failed to clean up sandbox state: {err}");
            }
        }
        catch (ExecException e)
        {
            errs.Add($"failed to clean up sandbox state: {e.Message}");
        }
        try
        {
            RemoveAll(_bundleDir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            errs.Add($"failed to clean up sandbox bundle directory: {e.Message}");
        }
        if (_ownStateDir)
        {
            SU.UnmountNullNetNS(_rootState);
            try
            {
                RemoveAll(_rootState);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                errs.Add($"failed to clean up sandbox state directory: {e.Message}");
            }
        }
        if (_ownRuntimeDir)
        {
            try
            {
                RemoveAll(_runtimeDir);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                errs.Add($"failed to clean up sandbox runtime directory: {e.Message}");
            }
        }
        return errs.Count == 0 ? null : string.Join('\n', errs);
    }

    /// <summary>The OCI bundle directory (Go: Bundle).</summary>
    public string Bundle() => _bundleDir;

    /// <summary>The sandbox ID.</summary>
    public string ID => _id;

    // Go: newSnapshotID.
    internal static string NewSnapshotID() => "snap-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    /// <summary>
    /// Saves the sandbox to storage and returns the snapshot (Go: Snapshot).
    /// Only rootfs tar snapshots save data, as in Go. leaveRunning is Go's
    /// WithLeaveRunning, which only the unported checkpoint kinds use.
    /// </summary>
    public Snapshot TakeSnapshot(CancellationToken ctx, SnapshotType snapshotType, ISnapshotStorage storage, bool leaveRunning = false)
    {
        _ = leaveRunning;
        string snapshotID = NewSnapshotID();
        if (snapshotType == SnapshotType.RootfsTarSnapshot)
        {
            SnapshotRootfsTar(ctx, snapshotID, storage);
        }
        var meta = new SnapshotMetadata { Type = snapshotType, CreatedAt = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture) };
        Stream metaWriter;
        try
        {
            metaWriter = storage.PutWriter(ctx, snapshotID, Storage.MetadataAsset);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new SandboxException($"failed to create metadata.json in storage: {e.Message}", e);
        }
        using (metaWriter)
        {
            byte[] b = Encoding.UTF8.GetBytes(meta.Encode());
            metaWriter.Write(b);
        }
        return new Snapshot(snapshotID, storage);
    }

    private void SnapshotRootfsTar(CancellationToken ctx, string snapshotID, ISnapshotStorage storage)
    {
        string tmpDir = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        string tarPath = GoPath.Join(tmpDir, "rootfs-" + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture) + ".tar");
        File.WriteAllBytes(tarPath, []);
        try
        {
            string errPath = tarPath + ".stderr";
            int status;
            string stderr;
            using (var errFile = new FileStream(errPath, FileMode.Create, FileAccess.ReadWrite))
            {
                try
                {
                    status = RunCmd(_runscPath, ["--root", _rootState, "tar", "rootfs-upper", "--file", tarPath, _id], errFile);
                }
                finally
                {
                    stderr = File.ReadAllText(errPath);
                    File.Delete(errPath);
                }
            }
            if (HelperProcess.ExitErrorText(status) is { } err)
            {
                throw new SandboxException($"runsc tar failed: {err} (stderr: {GoText.Quote(stderr)})");
            }
            Stream w;
            try
            {
                w = storage.PutWriter(ctx, snapshotID, Storage.RootfsAsset);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new SandboxException($"failed to create storage writer: {e.Message}", e);
            }
            using (w)
            using (FileStream local = File.OpenRead(tarPath))
            {
                local.CopyTo(w);
            }
        }
        finally
        {
            File.Delete(tarPath);
        }
    }

    // Go: readRootfsTar.
    private static string ReadRootfsTar(CancellationToken ctx, string snapshotID, ISnapshotStorage store)
    {
        string tmpDir = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        string tarPath = GoPath.Join(tmpDir, "rootfs-" + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture) + ".tar");
        bool cleanup = true;
        try
        {
            using var tarFile = new FileStream(tarPath, FileMode.CreateNew, FileAccess.Write);
            Stream r;
            try
            {
                r = store.GetReader(ctx, snapshotID, Storage.RootfsAsset);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new SandboxException($"failed to get rootfs reader from storage: {e.Message}", e);
            }
            using (r)
            {
                r.CopyTo(tarFile);
            }
            cleanup = false;
            return tarPath;
        }
        finally
        {
            if (cleanup)
            {
                File.Delete(tarPath);
            }
        }
    }
}
