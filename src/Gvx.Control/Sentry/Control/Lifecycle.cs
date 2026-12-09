// Port of pkg/sentry/control/lifecycle.go. The external networking toggles
// need stack.DisableAllNonLoopbackNICs; they throw.

using System.Text.Json.Serialization;
using Gvx.Abi;
using Gvx.Sentry.Fdimport;
using Gvx.Sentry.Fsimpl.User;
using Gvx.Sentry.Limits;
using Gvx.Time;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Urpc;
using ControlProto = Gvx.Sentry.Control.Proto;
using EC = Gvx.Eventchannel.Eventchannel;
using Timestamp = Google.Protobuf.WellKnownTypes.Timestamp;
using FdimportPkg = Gvx.Sentry.Fdimport.Fdimport;
using HostFD = Gvx.Fd.FD;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using UserPkg = Gvx.Sentry.Fsimpl.User.User;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using LimitT = Gvx.Sentry.Limits.Limit;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;

namespace Gvx.Sentry.Control;

/// <summary>Container namespaces built before StartContainer (Go: ContainerNamespaces).</summary>
public sealed class ContainerNamespaces
{
    public Vfs.MountNamespace? MountNamespace { get; set; }

    public PIDNamespace? PIDNamespace { get; set; }

    public CgroupNamespace? CgroupNamespace { get; set; }
}

/// <summary>The arguments to start a container (Go: StartContainerArgs).</summary>
public sealed class StartContainerArgs : FilePayload
{
    [JsonPropertyName("filename"), JsonPropertyOrder(1)]
    public string Filename { get; set; } = "";

    [JsonPropertyName("argv"), JsonPropertyOrder(2)]
    public string[]? Argv { get; set; }

    [JsonPropertyName("envv"), JsonPropertyOrder(3)]
    public string[]? Envv { get; set; }

    /// <summary>Secret environment variables; never log them.</summary>
    [JsonPropertyName("secret_envv"), JsonPropertyOrder(4)]
    public string[]? SecretEnvv { get; set; }

    [JsonPropertyName("wd"), JsonPropertyOrder(5)]
    public string WorkingDirectory { get; set; } = "";

    [JsonPropertyName("KUID"), JsonPropertyOrder(6), JsonConverter(typeof(Controlapi.KuidJsonConverter))]
    public KUID KUID { get; set; }

    [JsonPropertyName("KGID"), JsonPropertyOrder(7), JsonConverter(typeof(Controlapi.KgidJsonConverter))]
    public KGID KGID { get; set; }

    [JsonPropertyName("user"), JsonPropertyOrder(8)]
    public string User { get; set; } = "";

    [JsonPropertyName("container_id"), JsonPropertyOrder(9)]
    public string ContainerID { get; set; } = "";

    /// <summary>Cgroup controller name to path (Go: map[kernel.CgroupControllerType]string).</summary>
    [JsonPropertyName("initial_cgroups"), JsonPropertyOrder(10)]
    public Dictionary<string, string>? InitialCgroups { get; set; }

    [JsonPropertyName("limits"), JsonPropertyOrder(11)]
    public Dictionary<string, LimitT>? Limits { get; set; }

    [JsonPropertyName("resolve_home"), JsonPropertyOrder(12)]
    public bool ResolveHome { get; set; }

    [JsonPropertyName("resolve_binary_path"), JsonPropertyOrder(13)]
    public bool ResolveBinaryPath { get; set; }

    [JsonPropertyName("donated_fds"), JsonPropertyOrder(14)]
    public long[]? DonatedFDs { get; set; }
}

/// <summary>The arguments of container APIs after the container starts (Go: ContainerArgs).</summary>
public sealed class ContainerArgs
{
    [JsonPropertyName("container_id")]
    public string ContainerID { get; set; } = "";
}

/// <summary>The arguments to signal a container (Go: SignalContainerArgs).</summary>
public sealed class SignalContainerArgs
{
    [JsonPropertyName("container_id")]
    public string ContainerID { get; set; } = "";

    [JsonPropertyName("signo")]
    public int Signo { get; set; }

    [JsonPropertyName("signalAll")]
    public bool SignalAll { get; set; }
}

/// <summary>A container of the sandbox (Go: Container).</summary>
public sealed class Container
{
    internal Container(string containerID, ThreadGroupT tg)
    {
        ContainerID = containerID;
        Tg = tg;
    }

    internal string ContainerID { get; }

    /// <summary>The init (PID 1) thread group of the container.</summary>
    internal ThreadGroupT Tg { get; }

    /// <summary>The state; protected by the owning Lifecycle's lock.</summary>
    internal ContainerState State { get; set; }
}

/// <summary>The state of a container (Go: containerState).</summary>
internal enum ContainerState
{
    /// <summary>The container was created; the initial state.</summary>
    Created,

    /// <summary>The container's application is running.</summary>
    Running,

    /// <summary>The container has exited.</summary>
    Stopped,
}

/// <summary>Functions that start and stop tasks (Go: Lifecycle).</summary>
public sealed class Lifecycle
{
    private readonly Lock _mu = new();
    private Dictionary<string, Container>? _containerMap;

    /// <summary>The kernel the tasks belong to.</summary>
    public KernelT Kernel { get; set; } = null!;

    /// <summary>Cancelled to tell the sentry to shut down (Go: ShutdownCh, closed).</summary>
    public CancellationTokenSource? ShutdownCh { get; set; }

    /// <summary>Container IDs to namespaces (Go: ContainerNamespacesMap).</summary>
    public Dictionary<string, ContainerNamespaces> ContainerNamespacesMap { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Formats args as JSON with each secret replaced by "(hidden)" (Go:
    /// StartContainerArgs.String).
    /// </summary>
    public static string StartContainerArgsString(StartContainerArgs sca)
    {
        string[]? secret = sca.SecretEnvv;
        try
        {
            sca.SecretEnvv = secret is null ? null : [.. secret.Select(_ => "(hidden)")];
            var dst = new GoJsonBuffer(256);
            Urpc.Urpc.WriteValue(dst, sca, ControlJson.Default.StartContainerArgs);
            return System.Text.Encoding.UTF8.GetString(dst.WrittenSpan);
        }
        finally
        {
            sca.SecretEnvv = secret;
        }
    }

    /// <summary>Adds a started container for the state machine tests.</summary>
    internal bool AddContainer(string containerID, ThreadGroupT tg)
    {
        lock (_mu)
        {
            _containerMap ??= new Dictionary<string, Container>(StringComparer.Ordinal);
            return _containerMap.TryAdd(containerID, new Container(containerID, tg));
        }
    }

    // Go: updateContainerState. Throws Go's panic text for an impossible transition.
    internal void UpdateContainerState(string containerID, ContainerState newState)
    {
        lock (_mu)
        {
            if (_containerMap?.GetValueOrDefault(containerID) is not { } c)
            {
                throw new InvalidOperationException($"container {containerID} not started");
            }
            switch (newState)
            {
                case ContainerState.Created:
                    // Impossible.
                    throw new InvalidOperationException($"invalid state transition: {(int)c.State} => {(int)newState}");
                case ContainerState.Running:
                    if (c.State != ContainerState.Created)
                    {
                        // Impossible.
                        throw new InvalidOperationException($"invalid state transition: {(int)c.State} => {(int)newState}");
                    }
                    break;
                case ContainerState.Stopped:
                    // Valid state transition.
                    break;
                default:
                    throw new InvalidOperationException($"invalid new state: {(int)newState}");
            }
            c.State = newState;
        }
    }

    /// <summary>
    /// Starts a new container: creates its init process in the namespaces
    /// recorded for it, starts it, and reaps it on a thread (Go:
    /// StartContainer).
    /// </summary>
    public void StartContainer(StartContainerArgs args, UInt32Result _)
    {
        GoTime timeRequested = GoTime.Now();
        var timeRequestReceived = new Timestamp { Seconds = timeRequested.Unix(), Nanos = (int)timeRequested.Nanosecond() };
        Log.Infof($"StartContainer: {StartContainerArgsString(args)}");
        if ((args.Files?.Length ?? 0) != (args.DonatedFDs?.Length ?? 0))
        {
            throw new InvalidOperationException($"FilePayload.Files and DonatedFDs must have same number of elements ({args.Files?.Length ?? 0} != {args.DonatedFDs?.Length ?? 0})");
        }
        ContainerNamespaces? contNS;
        lock (_mu)
        {
            if (!ContainerNamespacesMap.TryGetValue(args.ContainerID, out contNS))
            {
                throw new InvalidOperationException($"mount namespace is nil for {args.ContainerID}");
            }
        }

        KUID uid = args.KUID;
        KGID gid = args.KGID;
        if (args.User.Length != 0)
        {
            if (uid.Value != 0 || gid.Value != 0)
            {
                throw new InvalidOperationException("container spec specified both an explicit UID/GID and a user name, only one or the other may be provided");
            }
            try
            {
                (uid, gid) = UserPkg.GetExecUIDGIDFromUser(Kernel.SupervisorContext(), contNS.MountNamespace!, args.User);
            }
            catch (UserException e)
            {
                throw new InvalidOperationException($"resolving user {GoText.Quote(args.User)}: {e.Message}", e);
            }
        }

        Credentials creds = Credentials.NewUserCredentials(uid, gid, [], null, Kernel.RootUserNamespace()!);

        LimitSet ls = LimitsPkg.NewLinuxDistroLimitSet();
        // Go ranges over a map here and stops at the first unknown name.
        foreach (var (name, limit) in args.Limits ?? [])
        {
            if (!LimitsPkg.FromLinuxResourceName.TryGetValue(name, out LimitType lt))
            {
                throw new InvalidOperationException($"unknown limit {GoText.Quote(name)}");
            }
            ls.SetUnchecked(lt, limit);
        }

        var initArgs = new CreateProcessArgs
        {
            Filename = args.Filename,
            Argv = args.Argv ?? [],
            // Order Envv before SecretEnvv.
            Envv = [.. args.Envv ?? [], .. args.SecretEnvv ?? []],
            WorkingDirectory = args.WorkingDirectory,
            Credentials = creds,
            Umask = 0x12 /* 0022 */,
            Limits = ls,
            MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
            UTSNamespace = Kernel.RootUTSNamespace()!,
            IPCNamespace = Kernel.RootIPCNamespace()!,
            PIDNamespace = contNS.PIDNamespace!,
            CgroupNamespace = contNS.CgroupNamespace,
            ContainerID = args.ContainerID,
        };

        IContext ctx = initArgs.NewContext(Kernel);

        // Import file descriptors.
        FDTable fdTable = Kernel.NewFDTable();
        HostFD[]? hostFDs = null;
        HostFD[]? fds = null;
        bool mntnsRef = false;
        try
        {
            Errno ferr = HostFD.NewFromFiles(args.Files ?? [], out hostFDs);
            if (ferr != Errno.NOERRNO)
            {
                throw new ControlException($"error donating host files: {ferr.Message()}", ferr);
            }
            var fdMap = new Dictionary<int, HostFD>(args.DonatedFDs?.Length ?? 0);
            for (int i = 0; i < (args.DonatedFDs?.Length ?? 0); i++)
            {
                fdMap[(int)args.DonatedFDs![i]] = hostFDs![i];
            }
            // Use ContainerID since containers don't have names here.
            var opts = new ImportOptions
            {
                Restorable = true,
                UID = args.KUID,
                GID = args.KGID,
                ContainerName = initArgs.ContainerID,
            };
            Errno ierr = FdimportPkg.Import(ctx, fdTable, fdMap, opts, out var _ttyUnused);
            if (ierr != Errno.NOERRNO)
            {
                throw new ControlException($"error importing host files: {ierr.Message()}", ierr);
            }
            initArgs.FDTable = fdTable;

            initArgs.MountNamespace = contNS.MountNamespace;
            initArgs.MountNamespace!.IncRef();
            mntnsRef = true;

            if (args.ResolveBinaryPath)
            {
                try
                {
                    initArgs.Filename = UserPkg.ResolveExecutablePath(ctx, initArgs);
                }
                catch (UserException e)
                {
                    throw new InvalidOperationException($"failed to resolve binary path: {e.Message}", e);
                }
            }

            if (args.ResolveHome)
            {
                try
                {
                    initArgs.Envv = UserPkg.MaybeAddExecUserHome(ctx, initArgs.MountNamespace, creds.RealKUID, initArgs.Envv);
                }
                catch (UserException e)
                {
                    throw new InvalidOperationException($"failed to get user home dir: {e.Message}", e);
                }
            }

            ferr = HostFD.NewFromFiles(args.Files ?? [], out fds);
            if (ferr != Errno.NOERRNO)
            {
                throw new ControlException($"duplicating payload files: {ferr.Message()}", ferr);
            }

            var initialCgroups = new Dictionary<Cgroup, byte>(args.InitialCgroups?.Count ?? 0);
            CgroupRegistry cgroupRegistry = Kernel.CgroupRegistry()!;
            // The path is relative to the container's cgroup controller of the given type.
            foreach (var (initialCgroupController, path) in args.InitialCgroups ?? [])
            {
                if (!cgroupRegistry.IsControllerBound(initialCgroupController) && Kernel.Cgroup2FS().EverMounted())
                {
                    // V2 mode with this controller not bound to v1: expected,
                    // as v1 mounts are suppressed.
                    continue;
                }
                if (cgroupRegistry.FindCgroup(ctx, initialCgroupController, path, out Cgroup cg) is { } cerr)
                {
                    throw new InvalidOperationException($"FindCgroup can't locate cgroup controller: {initialCgroupController} err: {cerr.Message}");
                }
                initialCgroups[cg] = 0;
            }
            initArgs.InitialCgroups = initialCgroups;

            // The mount namespace reference moves to Kernel.CreateProcess.
            mntnsRef = false;
            if (Kernel.CreateProcess(initArgs, out ThreadGroupT? tg, out ThreadID _tid) is { } perr)
            {
                throw new InvalidOperationException(perr);
            }

            lock (_mu)
            {
                _containerMap ??= new Dictionary<string, Container>(StringComparer.Ordinal);
                if (!_containerMap.TryAdd(initArgs.ContainerID, new Container(initArgs.ContainerID, tg!)))
                {
                    throw new InvalidOperationException($"container id: {initArgs.ContainerID} already exists");
                }
            }

            // Start the newly created process.
            GoTime timeContainerProcessStarting = GoTime.Now();
            Kernel.StartProcess(tg!);
            Log.Infof($"Started the new container {initArgs.ContainerID} ");

            // Shouldn't fail at this point; Go panics.
            UpdateContainerState(initArgs.ContainerID, ContainerState.Running);

            GoTime timeRequestCompleted = GoTime.Now();
            EC.LogEmit(new ControlProto.ContainerStartedEvent
            {
                Started = true,
                ContainerId = initArgs.ContainerID,
                RequestReceived = timeRequestReceived,
                ContainerProcessStarting = new Timestamp { Seconds = timeContainerProcessStarting.Unix(), Nanos = (int)timeContainerProcessStarting.Nanosecond() },
                RequestCompleted = new Timestamp { Seconds = timeRequestCompleted.Unix(), Nanos = (int)timeRequestCompleted.Nanosecond() },
            });

            string containerID = initArgs.ContainerID;
            new Thread(() => Reap(containerID, tg!)) { IsBackground = true, Name = "control-reap" }.Start();
        }
        finally
        {
            if (mntnsRef)
            {
                initArgs.MountNamespace!.DecRef(ctx);
            }
            CloseAll(fds);
            CloseAll(hostFDs);
            fdTable.DecRef(ctx);
        }
    }

    private static void CloseAll(HostFD[]? fds)
    {
        foreach (HostFD f in fds ?? [])
        {
            f.Close();
        }
    }

    /// <summary>Marks the container stopped once its init exits, and emits the exit event (Go: reap).</summary>
    internal void Reap(string containerID, ThreadGroupT tg)
    {
        tg.WaitExited();
        UpdateContainerState(containerID, ContainerState.Stopped);
        EC.LogEmit(new ControlProto.ContainerExitEvent { ContainerId = containerID, ExitStatus = tg.ExitStatus().Value });
    }

    /// <summary>Tells the sentry to shut down the sandbox (Go: Shutdown).</summary>
    public void Shutdown(Empty a, Empty b)
    {
        lock (_mu)
        {
            if (ShutdownCh is not null)
            {
                ShutdownCh.Cancel();
                ShutdownCh = null;
            }
        }
    }

    private ThreadGroupT GetInitContainerProcess(string containerID)
    {
        lock (_mu)
        {
            return _containerMap?.GetValueOrDefault(containerID) is { } c
                ? c.Tg
                : throw new InvalidOperationException($"container {containerID} not started");
        }
    }

    /// <summary>Returns the exit status of a stopped container and emits its exit event (Go: GetExitStatus).</summary>
    public void GetExitStatus(ContainerArgs args, UInt32Result status)
    {
        lock (_mu)
        {
            if (_containerMap?.GetValueOrDefault(args.ContainerID) is not { } c)
            {
                throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} doesn't exist, or has not been started");
            }
            if (c.State != ContainerState.Stopped)
            {
                throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} hasn't exited yet");
            }
            status.Value = c.Tg.ExitStatus().Value;
            EC.LogEmit(new ControlProto.ContainerExitEvent { ContainerId = args.ContainerID, ExitStatus = status.Value });
        }
    }

    /// <summary>
    /// Asks for the exit status through an exit event (Go: Reap). The
    /// caller handles the exit events; a stopped container emits one now.
    /// </summary>
    public void Reap(ContainerArgs args, Empty _)
    {
        // Without emitters the caller would never be notified.
        if (!EC.HaveEmitters())
        {
            throw new InvalidOperationException("no event emitters configured");
        }
        Container? c;
        bool isStopped;
        lock (_mu)
        {
            c = _containerMap?.GetValueOrDefault(args.ContainerID);
            if (c is null)
            {
                throw new InvalidOperationException($"no container with id {GoText.Quote(args.ContainerID)}");
            }
            // Once stopped, the state never changes.
            isStopped = c.State == ContainerState.Stopped;
        }
        if (isStopped)
        {
            // Emit again in case the caller started watching after the stop.
            EC.LogEmit(new ControlProto.ContainerExitEvent { ContainerId = args.ContainerID, ExitStatus = c.Tg.ExitStatus().Value });
        }
    }

    /// <summary>Reports whether the container runs and has live tasks (Go: IsContainerRunning).</summary>
    public void IsContainerRunning(ContainerArgs args, BoolResult isRunning)
    {
        lock (_mu)
        {
            // The reaper may be racing to update the state, so also check
            // for live tasks.
            if (_containerMap?.GetValueOrDefault(args.ContainerID) is not { } c || c.State != ContainerState.Running || c.Tg.Count() == 0)
            {
                return;
            }
            isRunning.Value = true;
        }
    }

    /// <summary>
    /// Signals the container's init, or every process of the container
    /// with SignalAll (Go: SignalContainer). Throws if the container has not
    /// started or has exited.
    /// </summary>
    public void SignalContainer(SignalContainerArgs args, Empty _)
    {
        ThreadGroupT tg = GetInitContainerProcess(args.ContainerID);
        lock (_mu)
        {
            if (_containerMap?.GetValueOrDefault(args.ContainerID) is not { State: ContainerState.Running })
            {
                throw new InvalidOperationException($"{args.ContainerID} container not running");
            }
        }
        var info = new SignalInfo { Signo = args.Signo };
        Errno e;
        if (!args.SignalAll)
        {
            // Signalling a single process is supported only for init.
            e = Kernel.SendExternalSignalThreadGroup(tg, info);
        }
        else
        {
            Kernel.Pause();
            try
            {
                e = Kernel.SendContainerSignal(args.ContainerID, info);
            }
            finally
            {
                Kernel.Unpause();
            }
        }
        if (e != Errno.NOERRNO)
        {
            throw new ControlException(e.Message(), e);
        }
    }

    /// <summary>Pauses external networking (Go: PauseExternalNetworking). Not ported.</summary>
    public void PauseExternalNetworking(ContainerArgs a, Empty b) =>
        throw new NotSupportedException("control: Lifecycle.PauseExternalNetworking is not ported (needs stack.DisableAllNonLoopbackNICs)");

    /// <summary>Resumes external networking (Go: ResumeExternalNetworking). Not ported.</summary>
    public void ResumeExternalNetworking(ContainerArgs a, Empty b) =>
        throw new NotSupportedException("control: Lifecycle.ResumeExternalNetworking is not ported (needs stack.EnableAllNonLoopbackNICs)");

    /// <summary>Pauses the container (Go: Pause).</summary>
    public void Pause(ContainerArgs a, Empty b) => Kernel.Pause();

    /// <summary>Resumes the container (Go: Resume).</summary>
    public void Resume(ContainerArgs a, Empty b) => Kernel.Unpause();
}

/// <summary>Source-generated contracts for the control types.</summary>
[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(StartContainerArgs))]
public sealed partial class ControlJson : JsonSerializerContext;
