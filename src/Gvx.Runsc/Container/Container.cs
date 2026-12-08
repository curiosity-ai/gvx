// Port of runsc/container/container.go (state, persistence, and lifecycle
// operations on existing containers) and runsc/container/null_netns.go.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cgroup;
using Gvx.Runsc.Specutils;
using Gvx.Specs;
using Gvx.Time;
using RunscSandbox = Gvx.Runsc.Sandbox.Sandbox;
using SandboxPid = Gvx.Runsc.Sandbox.Pid;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Container;

/// <summary>
/// A containerized application, associated with one sandbox while it runs
/// (Go: container.Container). Its state file holds the saved fields.
/// </summary>
public sealed partial class Container
{
    private const string CgroupParentAnnotation = "dev.gvisor.spec.cgroup-parent";

    /// <summary>The container id.</summary>
    public string ID { get; set; } = "";

    /// <summary>The OCI spec of the container.</summary>
    public Spec? Spec { get; set; }

    /// <summary>The bundle directory.</summary>
    public string BundleDir { get; set; } = "";

    /// <summary>When the container was created.</summary>
    public GoTime CreatedAt { get; set; }

    /// <summary>The container owner.</summary>
    public string Owner { get; set; } = "";

    /// <summary>The Unix socket that receives the console.</summary>
    public string ConsoleSocket { get; set; } = "";

    /// <summary>The container status (one of <see cref="Status"/>).</summary>
    public string Status { get; set; } = "";

    /// <summary>The gofer pid; 0 once the gofer is gone.</summary>
    public SandboxPid GoferPid { get; } = new();

    /// <summary>The ProcessIdentity of the gofer; 0 if unknown.</summary>
    public ulong GoferPidIdentity { get; set; }

    /// <summary>The sandbox the container runs in.</summary>
    public RunscSandbox? Sandbox { get; set; }

    /// <summary>The container's own cgroup, kept for tools that expect one in multi-container pods.</summary>
    public CgroupJSON CompatCgroup { get; set; } = new();

    /// <summary>Loads and saves the state file.</summary>
    public StateFile Saver { get; set; } = new();

    /// <summary>How the gofer mounts are configured: the rootfs first, then the spec's mounts.</summary>
    public GoferMountConfFlags? GoferMountConfs { get; set; }

    // Not saved.
    private bool _goferIsChild;
    private bool _allowWrite;

    /// <summary>Validates a container id.</summary>
    public static void ValidateID(string id)
    {
        // Go: ^[\w+\.-]+$ with ASCII \w (libcontainer/factory_linux.go).
        if (id.Length == 0 || id.AsSpan().IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+.-") >= 0)
        {
            throw new RunscException($"invalid container id: {id}");
        }
    }

    // ------------------------------------------------------------------ JSON

    private static readonly string[] s_fields =
    [
        "id", "spec", "bundleDir", "createdAt", "owner", "consoleSocket", "status", "goferPid", "goferPidIdentity",
        "sandbox", "compatCgroup", "saver", "goferMountConfs",
    ];

    /// <summary>json.Marshal of the container.</summary>
    public byte[] MarshalJSON()
    {
        var w = new GoJsonWriter();
        w.Begin();
        w.Key("id").Str(ID);
        w.Key("spec").Raw(SpecJson.Marshal(Spec));
        w.Key("bundleDir").Str(BundleDir);
        w.Key("createdAt").Raw(Encoding.UTF8.GetBytes(CreatedAt.MarshalJson()));
        w.Key("owner").Str(Owner);
        w.Key("consoleSocket").Str(ConsoleSocket);
        w.Key("status").Str(Status);
        w.Key("goferPid").Int(GoferPid.Load());
        if (GoferPidIdentity != 0)
        {
            w.Key("goferPidIdentity").Uint(GoferPidIdentity);
        }
        w.Key("sandbox");
        if (Sandbox is null)
        {
            w.Null();
        }
        else
        {
            Sandbox.WriteJSON(w);
        }
        w.Key("compatCgroup").Raw(CompatCgroup.MarshalJSON());
        w.Key("saver");
        Saver.WriteJSON(w);
        w.Key("goferMountConfs");
        WriteGoferMountConfs(w, GoferMountConfs);
        w.End();
        return w.ToArray();
    }

    private static void WriteGoferMountConfs(GoJsonWriter w, GoferMountConfFlags? confs)
    {
        if (confs is null)
        {
            w.Null();
            return;
        }
        w.Raw("["u8);
        for (int i = 0; i < confs.Count; i++)
        {
            if (i > 0)
            {
                w.Raw(","u8);
            }
            GoferMountConf c = confs[i];
            w.Begin();
            w.Key("lower").Uint((ulong)c.Lower);
            w.Key("upper").Uint((ulong)c.Upper);
            if (c.Size.Length != 0)
            {
                w.Key("size").Str(c.Size);
            }
            if (c.NonDir)
            {
                w.Key("nonDir").Bool(true);
            }
            if (c.SuppressDirectFS)
            {
                w.Key("suppressDirectFS").Bool(true);
            }
            w.End();
        }
        w.Raw("]"u8);
    }

    /// <summary>json.Unmarshal into the container.</summary>
    public void UnmarshalJSON(ReadOnlySpan<byte> data)
    {
        GoJsonReader.Object(data, s_fields, (field, v) =>
        {
            switch (field)
            {
                case "id": ID = GoJsonReader.String(v, ID); break;
                case "spec":
                    if (GoJsonReader.IsNull(v))
                    {
                        Spec = null;
                    }
                    else
                    {
                        Spec ??= new Spec();
                        if (SpecJson.Unmarshal(v, Spec) is { } e)
                        {
                            throw new GoJsonReader.JsonException(e);
                        }
                    }
                    break;
                case "bundleDir": BundleDir = GoJsonReader.String(v, BundleDir); break;
                case "createdAt":
                    if (!GoJsonReader.IsNull(v))
                    {
                        string s = GoJsonReader.String(v, "");
                        CreatedAt = GoTime.TryParseRfc3339(s, out GoTime t) ? t : throw new GoJsonReader.JsonException($"parsing time {GoText.Quote(s)} as \"2006-01-02T15:04:05Z07:00\": cannot parse");
                    }
                    break;
                case "owner": Owner = GoJsonReader.String(v, Owner); break;
                case "consoleSocket": ConsoleSocket = GoJsonReader.String(v, ConsoleSocket); break;
                case "status": Status = GoJsonReader.String(v, Status); break;
                case "goferPid": GoferPid.Store(GoJsonReader.Int(v, GoferPid.Load())); break;
                case "goferPidIdentity": GoferPidIdentity = GoJsonReader.Uint(v, GoferPidIdentity); break;
                case "sandbox":
                    if (GoJsonReader.IsNull(v))
                    {
                        Sandbox = null;
                    }
                    else
                    {
                        Sandbox ??= new RunscSandbox();
                        Sandbox.UnmarshalJSON(v);
                    }
                    break;
                case "compatCgroup":
                    if (CompatCgroup.UnmarshalJSON(v) is { } ce)
                    {
                        throw new GoJsonReader.JsonException(ce);
                    }
                    break;
                case "saver": Saver.ReadJSON(v); break;
                case "goferMountConfs": GoferMountConfs = ReadGoferMountConfs(v); break;
            }
        });
    }

    private static GoferMountConfFlags? ReadGoferMountConfs(ReadOnlySpan<byte> v)
    {
        if (GoJsonReader.IsNull(v))
        {
            return null;
        }
        var confs = new GoferMountConfFlags();
        byte[] arr = v.ToArray();
        foreach ((int s, int e) in GoJsonReader.Elements(arr))
        {
            var c = new GoferMountConf();
            GoJsonReader.Object(arr.AsSpan(s, e - s), ["lower", "upper", "size", "nonDir", "suppressDirectFS"], (f, x) =>
            {
                switch (f)
                {
                    case "lower": c.Lower = (GoferMountConfLowerType)GoJsonReader.Uint(x, (ulong)c.Lower); break;
                    case "upper": c.Upper = (GoferMountConfUpperType)GoJsonReader.Uint(x, (ulong)c.Upper); break;
                    case "size": c.Size = GoJsonReader.String(x, c.Size); break;
                    case "nonDir": c.NonDir = GoJsonReader.Bool(x, c.NonDir); break;
                    case "suppressDirectFS": c.SuppressDirectFS = GoJsonReader.Bool(x, c.SuppressDirectFS); break;
                }
            });
            confs.Add(c);
        }
        return confs;
    }

    // ----------------------------------------------------------- state files

    /// <summary>
    /// Loads a container from its state file. Without opts.Exact, id may be
    /// an unambiguous prefix of a container id. Throws GoNotExistException
    /// when there is no such container.
    /// </summary>
    public static Container Load(string rootDir, FullID id, LoadOpts opts)
    {
        Log.Debugf($"Load container, rootDir: {GoText.Quote(rootDir)}, id: {id.PlusV()}, opts: {{Exact:{B(opts.Exact)} SkipCheck:{B(opts.SkipCheck)} ReadOnly:{B(opts.ReadOnly)} RootContainer:{B(opts.RootContainer)}}}");
        if (!opts.Exact)
        {
            id = StateFile.FindContainerID(rootDir, id.ContainerID);
        }
        try
        {
            id.Validate();
        }
        catch (RunscException e)
        {
            throw new RunscException($"invalid container id: {e.Message}", e);
        }
        var state = new StateFile { RootDir = rootDir, ID = id };
        try
        {
            var c = new Container { _allowWrite = !opts.ReadOnly };
            byte[] data;
            try
            {
                data = state.Load(opts.ReadOnly);
            }
            catch (GoPathError e) when (GoOs.IsNotExist(e))
            {
                throw;
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"reading container metadata file {GoText.Quote(state.StatePath())}: {e.Message}", e);
            }
            try
            {
                c.UnmarshalJSON(data);
            }
            catch (RunscException e)
            {
                throw new RunscException($"reading container metadata file {GoText.Quote(state.StatePath())}: {e.Message}", e);
            }
            // Go: c.Sandbox.SetRootDir on a nil sandbox is a no-op on a nil
            // receiver only for methods that do not dereference it.
            c.Sandbox!.SetRootDir(rootDir);
            if (opts.RootContainer && c.ID != c.Sandbox.ID)
            {
                throw new RunscException($"ID {id.QuotedV()} doesn't belong to a sandbox");
            }
            if (!opts.SkipCheck && c.Status is Container.StatusCreated or Container.StatusRunning)
            {
                try
                {
                    c.CheckStopped();
                }
                catch (RunscException e)
                {
                    throw new RunscException($"checking if container is stopped: {e.Message}", e);
                }
            }
            if (!opts.ReadOnly)
            {
                c.Saver.TakeLoaded(state);
            }
            return c;
        }
        finally
        {
            state.Close();
        }
    }

    private const string StatusCreated = Gvx.Runsc.Container.Status.Created;
    private const string StatusRunning = Gvx.Runsc.Container.Status.Running;

    private static string B(bool b) => b ? "true" : "false";

    /// <summary>The ids of every container under rootDir.</summary>
    public static List<FullID> List(string rootDir)
    {
        Log.Debugf($"List containers {GoText.Quote(rootDir)}");
        return StateFile.ListMatch(rootDir, new FullID());
    }

    /// <summary>
    /// The ids of every sandbox under rootDir, each as {sandbox, sandbox}.
    /// Go returns them in map order; this returns them in first-seen order.
    /// </summary>
    public static List<FullID> ListSandboxes(string rootDir)
    {
        Log.Debugf($"List containers {GoText.Quote(rootDir)}");
        var seen = new HashSet<string>();
        var ids = new List<FullID>();
        foreach (FullID id in List(rootDir))
        {
            if (seen.Add(id.SandboxID))
            {
                ids.Add(new FullID { SandboxID = id.SandboxID, ContainerID = id.SandboxID });
            }
        }
        return ids;
    }

    /// <summary>Loads every container of sandbox id, whatever its status.</summary>
    public static List<Container> LoadSandbox(string rootDir, string id, LoadOpts opts)
    {
        List<FullID> cids = StateFile.ListMatch(rootDir, new FullID { SandboxID = id });
        opts.SkipCheck = true;
        opts.RootContainer = false;
        opts.Exact = true;
        var containers = new List<Container>();
        foreach (FullID cid in cids)
        {
            try
            {
                containers.Add(Load(rootDir, cid, opts));
            }
            catch (GoPathError e) when (GoOs.IsNotExist(e))
            {
            }
            catch (RunscException e) when (e is not GoNotExistException)
            {
                throw new RunscException($"loading sandbox {GoText.Quote(id)}, failed to load container {GoText.Quote(cid.V())}: {e.Message}", e);
            }
        }
        return containers;
    }

    private void SaveLocked()
    {
        RequireAllowWrite();
        Log.Debugf($"Save container, cid: {ID}");
        try
        {
            Saver.SaveLocked(MarshalJSON());
        }
        catch (RunscException e)
        {
            throw new RunscException($"saving container metadata: {e.Message}", e);
        }
    }

    /// <summary>Saves the state file under the lock.</summary>
    public void Save()
    {
        Saver.Lock();
        try
        {
            SaveLocked();
        }
        finally
        {
            Saver.UnlockOrDie();
        }
    }

    // modify reloads the state under the lock, applies fn, and saves.
    private void Modify(Action fn)
    {
        RequireAllowWrite();
        Saver.Lock();
        try
        {
            ReloadLocked();
            try
            {
                fn();
            }
            catch
            {
                Saver.SetLoaded(null);
                throw;
            }
            SaveLocked();
        }
        finally
        {
            Saver.UnlockOrDie();
        }
    }

    private void ReloadLocked()
    {
        if (Saver.UnchangedLocked())
        {
            return;
        }
        var saved = new Container();
        try
        {
            saved.UnmarshalJSON(Saver.LoadLocked());
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"loading container metadata: {e.Message}", e);
        }
        if (Status != Gvx.Runsc.Container.Status.Stopped)
        {
            Status = saved.Status;
        }
        Spec = saved.Spec;
        if (GoferMountConfs is null)
        {
            GoferPid.Store(saved.GoferPid.Load());
            GoferPidIdentity = saved.GoferPidIdentity;
            GoferMountConfs = saved.GoferMountConfs;
        }
        if (Sandbox is not null && saved.Sandbox is not null)
        {
            Sandbox.Creating = saved.Sandbox.Creating;
            Sandbox.CPULimits = saved.Sandbox.CPULimits;
            Sandbox.RegisteredMetrics = saved.Sandbox.RegisteredMetrics;
            Sandbox.Restored = saved.Sandbox.Restored;
        }
    }

    private void RequireAllowWrite()
    {
        if (!_allowWrite)
        {
            throw new InvalidOperationException($"container {GoText.Quote(ID)} was loaded read-only and cannot be written");
        }
    }

    // ------------------------------------------------------------- lifecycle

    /// <summary>The sandbox pid, or -1 when the container is not created, running, or paused.</summary>
    public long SandboxPid()
    {
        if (RequireStatus("get PID", Gvx.Runsc.Container.Status.Created, Gvx.Runsc.Container.Status.Running, Gvx.Runsc.Container.Status.Paused) is not null)
        {
            return -1;
        }
        return Sandbox!.Getpid();
    }

    /// <summary>The OCI state of the container.</summary>
    public SpecState State() => new()
    {
        Version = SpecsGo.Version,
        ID = ID,
        Status = Status,
        Pid = SandboxPid(),
        Bundle = BundleDir,
        Annotations = Spec?.Annotations,
    };

    /// <summary>Pauses a created or running container.</summary>
    public void Pause()
    {
        Log.Debugf($"Pausing container, cid: {ID}");
        Modify(() =>
        {
            if (Status != Gvx.Runsc.Container.Status.Created && Status != Gvx.Runsc.Container.Status.Running)
            {
                throw new RunscException($"cannot pause container {GoText.Quote(ID)} in state {Status}");
            }
            try
            {
                Sandbox!.Pause(ID);
            }
            catch (RunscException e)
            {
                throw new RunscException($"pausing container {GoText.Quote(ID)}: {e.Message}", e);
            }
            ChangeStatus(Gvx.Runsc.Container.Status.Paused);
        });
    }

    /// <summary>Resumes a paused container.</summary>
    public void Resume()
    {
        Log.Debugf($"Resuming container, cid: {ID}");
        Modify(() =>
        {
            if (Status != Gvx.Runsc.Container.Status.Paused)
            {
                throw new RunscException($"cannot resume container {GoText.Quote(ID)} in state {Status}");
            }
            try
            {
                Sandbox!.Resume(ID);
            }
            catch (RunscException e)
            {
                throw new RunscException($"resuming container: {e.Message}", e);
            }
            ChangeStatus(Gvx.Runsc.Container.Status.Running);
        });
    }

    /// <summary>Waits for the container's root process and returns its wait status.</summary>
    public uint Wait()
    {
        Log.Debugf($"Wait on container, cid: {ID}");
        if (_goferIsChild)
        {
            // Reap the gofer in the background so it does not linger.
            long goferPid = GoferPid.Load();
            if (goferPid != 0)
            {
                var t = new Thread(() =>
                {
                    long r;
                    int status;
                    do
                    {
                        r = Posix.Wait4((int)goferPid, out status, 0);
                    }
                    while (r == -(long)Errno.EINTR);
                    if (r >= 0)
                    {
                        Log.Infof($"Gofer process (PID={goferPid}) reaped: exit code = {(status >> 8) & 0xff}");
                    }
                    else if (Gvx.Host.HostErrno.FromResult(r) != Errno.ECHILD)
                    {
                        Log.Warningf($"error reaping the gofer process (PID={goferPid}) from background goroutine: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                    }
                    GoferPid.Store(0);
                }) { IsBackground = true };
                t.Start();
            }
        }
        uint ws = Sandbox!.Wait(ID);
        ChangeStatus(Gvx.Runsc.Container.Status.Stopped);
        return ws;
    }

    /// <summary>Waits for process pid of the sandbox's root container.</summary>
    public uint WaitRootPID(int pid)
    {
        Log.Debugf($"Wait on process {pid} in sandbox, cid: {Sandbox?.ID}");
        CheckSandboxRunning();
        return Sandbox!.WaitPID(Sandbox.ID, pid);
    }

    /// <summary>Waits for process pid of the container.</summary>
    public uint WaitPID(int pid)
    {
        Log.Debugf($"Wait on process {pid} in container, cid: {ID}");
        CheckSandboxRunning();
        return Sandbox!.WaitPID(ID, pid);
    }

    /// <summary>Signals the container's init process, or every process with all.</summary>
    public void SignalContainer(int sig, bool all)
    {
        Log.Debugf($"Signal container, cid: {ID}, signal: {sig}");
        if (Status == Gvx.Runsc.Container.Status.Created)
        {
            SignalCreated(sig, all);
            return;
        }
        SignalRunning(sig, all);
    }

    private void SignalRunning(int sig, bool all)
    {
        if (RequireStatus("signal", Gvx.Runsc.Container.Status.Running, Gvx.Runsc.Container.Status.Stopped) is { } e)
        {
            throw e;
        }
        CheckSandboxRunning();
        if (Sandbox!.NoRootContainer && Sandbox.IsRootContainer(ID))
        {
            throw new RunscException($"cannot signal sandbox {GoText.Quote(ID)}: it was booted without a root container process; use `runsc delete` to stop it");
        }
        Sandbox.SignalContainer(ID, sig, all);
    }

    private void SignalCreated(int sig, bool all)
    {
        Modify(() =>
        {
            if (Status != Gvx.Runsc.Container.Status.Created)
            {
                SignalRunning(sig, all);
                return;
            }
            // Only stopping signals act on a container that never started.
            if (sig != 9 && sig != 15)
            {
                return;
            }
            if (Sandbox is not null)
            {
                try
                {
                    Sandbox.DestroyContainer(ID);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"destroying created container {GoText.Quote(ID)}: {e.Message}", e);
                }
            }
            ChangeStatus(Gvx.Runsc.Container.Status.Stopped);
        });
    }

    /// <summary>Signals process pid of a running container.</summary>
    public void SignalProcess(int sig, int pid)
    {
        Log.Debugf($"Signal process {pid} in container, cid: {ID}, signal: {sig}");
        if (RequireStatus("signal a process inside", Gvx.Runsc.Container.Status.Running) is { } e)
        {
            throw e;
        }
        CheckSandboxRunning();
        Sandbox!.SignalProcess(ID, pid, sig, false);
    }

    /// <summary>Signals process group pgid of a running container.</summary>
    public void SignalProcessGroup(int sig, int pgid)
    {
        Log.Debugf($"Signal process group {pgid} in container, cid: {ID}, signal: {sig}");
        if (RequireStatus("signal a process group inside", Gvx.Runsc.Container.Status.Running) is { } e)
        {
            throw e;
        }
        CheckSandboxRunning();
        Sandbox!.SignalProcessGroup(ID, pgid, sig);
    }

    /// <summary>Destroys the container and frees its resources. Idempotent.</summary>
    public void Destroy()
    {
        RequireAllowWrite();
        Log.Debugf($"Destroy container, cid: {ID}");
        Saver.Lock();
        try
        {
            RunscSandbox? sb = Sandbox;
            var errs = new List<string>();
            try
            {
                Stop();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                string msg = $"stopping container: {e.Message}";
                Log.Warningf($"{msg}");
                errs.Add(msg);
            }
            try
            {
                Saver.Destroy();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                string msg = $"deleting container state files: {e.Message}";
                Log.Warningf($"{msg}");
                errs.Add(msg);
            }
            ForEachSelfMount(mountSrc =>
            {
                if (sb?.MountHints?.FindMount(mountSrc) is { } hint && hint.ShouldShareMount())
                {
                    return;
                }
                RemoveFilestore(SelfFilestorePath(mountSrc, SandboxID()), "failed to delete filestore file", errs);
            });
            if (sb is not null && sb.IsRootContainer(ID))
            {
                foreach (MountHint? hint in sb.MountHints?.Mounts?.Values ?? Enumerable.Empty<MountHint?>())
                {
                    if (hint is null || !hint.ShouldShareMount())
                    {
                        continue;
                    }
                    RemoveFilestore(SelfFilestorePath(hint.Mount.Source, SandboxID()), "failed to delete shared filestore file", errs);
                }
            }
            ChangeStatus(Gvx.Runsc.Container.Status.Stopped);
            if (sb is not null)
            {
                try
                {
                    AdjustSandboxOOMScoreAdj(sb, Spec!, Saver.RootDir, destroy: true);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    errs.Add(e.Message);
                }
            }
            if (Spec?.Hooks is not null)
            {
                SU.ExecuteHooksBestEffort(Spec.Hooks.Poststop, State());
            }
            if (errs.Count != 0)
            {
                throw new RunscException(string.Join('\n', errs));
            }
        }
        finally
        {
            Saver.UnlockOrDie();
            Saver.Close();
        }
    }

    private static void RemoveFilestore(string path, string what, List<string> errs)
    {
        int r = Posix.Unlinkat(Gvx.Abi.Linux.AT_FDCWD, GoOs.CString(path), 0);
        if (r < 0 && Gvx.Host.HostErrno.FromResult(r) is var e && e != Errno.ENOENT)
        {
            string msg = $"{what} {GoText.Quote(path)}: remove {path}: {e.HostMessage()}";
            Log.Warningf($"{msg}");
            errs.Add(msg);
        }
    }

    /// <summary>The path of the self-backed filestore of mountSrc for a sandbox (Go: sentryapi.SelfFilestorePath).</summary>
    public static string SelfFilestorePath(string mountSrc, string sandboxID) =>
        Gvx.GoPath.Join(mountSrc, Gvx.Fsutil.Fsutil.SelfFilestorePrefix + sandboxID);

    private string SandboxID() => Saver.ID.SandboxID;

    private void ForEachSelfMount(Action<string> fn)
    {
        if (GoferMountConfs is null)
        {
            return;
        }
        if (GoferMountConfs[0].IsSelfBacked())
        {
            fn(Spec!.Root!.Path);
        }
        int goferMntIdx = 1;
        foreach (Mount m in Spec!.Mounts ?? [])
        {
            if (!SU.HasMountConfig(m))
            {
                continue;
            }
            if (GoferMountConfs[goferMntIdx].IsSelfBacked())
            {
                fn(m.Source);
            }
            goferMntIdx++;
        }
    }

    private void Stop()
    {
        ICgroup? parentCgroup = null;
        if (Sandbox is not null)
        {
            Log.Debugf($"Destroying container, cid: {ID}");
            try
            {
                Sandbox.DestroyContainer(ID);
            }
            catch (RunscException e)
            {
                throw new RunscException($"destroying container {GoText.Quote(ID)}: {e.Message}", e);
            }
            if (Sandbox.IsRootContainer(ID))
            {
                parentCgroup = Sandbox.CgroupJSON.Cgroup;
            }
            Sandbox = null;
        }
        long goferPid = GoferPid.Load();
        if (goferPid != 0)
        {
            Log.Debugf($"Killing gofer for container, cid: {ID}, PID: {goferPid}");
            try
            {
                SU.KillProcess(goferPid, GoferPidIdentity);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                Log.Warningf($"Error killing gofer: {e.Message}");
            }
        }
        WaitForStopped();
        CompatCgroup.Cgroup?.Uninstall();
        parentCgroup?.Uninstall();
    }

    private void WaitForStopped()
    {
        long goferPid = GoferPid.Load();
        if (goferPid == 0)
        {
            return;
        }
        bool running = IsSandboxRunning();
        if (running)
        {
            bool alive;
            try
            {
                SignalContainer(0, false);
                alive = true;
            }
            catch (RunscException)
            {
                alive = false;
            }
            if (alive)
            {
                throw new RunscException("container is still running");
            }
        }
        if (_goferIsChild)
        {
            long r;
            do
            {
                r = Posix.Wait4((int)goferPid, out _, 0);
            }
            while (r == -(long)Errno.EINTR);
            if (r < 0 && Gvx.Host.HostErrno.FromResult(r) != Errno.ECHILD)
            {
                throw new RunscException($"error waiting the gofer process: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }
        else
        {
            try
            {
                SU.WaitForNonChildExit(goferPid, GoferPidIdentity, 5 * Duration.SecondNs);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"waiting for gofer (PID {goferPid}) to exit: {e.Message}", e);
            }
        }
        GoferPid.Store(0);
    }

    internal void ChangeStatus(string s)
    {
        switch (s)
        {
            case Gvx.Runsc.Container.Status.Creating:
                throw new InvalidOperationException($"invalid state transition: {Status} => {s}");
            case Gvx.Runsc.Container.Status.Created:
                if (Status != Gvx.Runsc.Container.Status.Creating)
                {
                    throw new InvalidOperationException($"invalid state transition: {Status} => {s}");
                }
                _ = Sandbox ?? throw new InvalidOperationException("sandbox cannot be nil");
                break;
            case Gvx.Runsc.Container.Status.Paused:
                if (Status != Gvx.Runsc.Container.Status.Running)
                {
                    throw new InvalidOperationException($"invalid state transition: {Status} => {s}");
                }
                _ = Sandbox ?? throw new InvalidOperationException("sandbox cannot be nil");
                break;
            case Gvx.Runsc.Container.Status.Running:
                if (Status != Gvx.Runsc.Container.Status.Created && Status != Gvx.Runsc.Container.Status.Paused)
                {
                    throw new InvalidOperationException($"invalid state transition: {Status} => {s}");
                }
                _ = Sandbox ?? throw new InvalidOperationException("sandbox cannot be nil");
                break;
            case Gvx.Runsc.Container.Status.Stopped:
                break;
            default:
                throw new InvalidOperationException($"invalid new state: {s}");
        }
        Status = s;
    }

    /// <summary>Reports whether the container's sandbox process runs.</summary>
    public bool IsSandboxRunning() => Sandbox is not null && Sandbox.IsRunning();

    /// <summary>Throws unless the sandbox runs.</summary>
    public void CheckSandboxRunning()
    {
        if (!IsSandboxRunning())
        {
            throw new RunscException("sandbox is not running");
        }
    }

    /// <summary>Reports whether any capability set of the process holds the named capability.</summary>
    public bool HasCapabilityInAnySet(string capability)
    {
        if (Spec?.Process is null)
        {
            return false;
        }
        LinuxCapabilities? caps = Spec.Process.Capabilities;
        foreach (List<string>? set in (ReadOnlySpan<List<string>?>)[caps?.Bounding, caps?.Effective, caps?.Inheritable, caps?.Permitted, caps?.Ambient])
        {
            if (set is not null && set.Contains(capability))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether the container process runs as uid 0.</summary>
    public bool RunsAsUID0() => Spec?.Process is not null && Spec.Process.User.UID == 0;

    internal RunscException? RequireStatus(string action, params ReadOnlySpan<string> statuses)
    {
        foreach (string s in statuses)
        {
            if (Status == s)
            {
                return null;
            }
        }
        return new RunscException($"cannot {action} container {GoText.Quote(ID)} in state {Status}");
    }

    /// <summary>Reports whether the container is the root of its sandbox.</summary>
    public bool IsSandboxRoot() => SU.IsRootContainer(Spec!);

    /// <summary>Marks the container stopped if its sandbox or process is gone.</summary>
    public void CheckStopped()
    {
        // A created root container's sandbox may still boot; it answers only
        // once booted, so check the process instead.
        if (Status != Gvx.Runsc.Container.Status.Created || !IsSandboxRoot())
        {
            try
            {
                ContainerRuntimeState state = Sandbox!.ContainerRuntimeState(ID);
                if (state == Boot.Sentryapi.ContainerRuntimeState.RuntimeStateStopped)
                {
                    Log.Warningf($"Container {ID} is stopped");
                    ChangeStatus(Gvx.Runsc.Container.Status.Stopped);
                }
                return;
            }
            catch (RunscException e)
            {
                Log.Warningf($"Cannot find if container {ID} exists, checking if sandbox {Sandbox!.ID} is running, err: {e.Message}");
            }
        }
        if (!IsSandboxRunning())
        {
            Log.Warningf($"Sandbox isn't running anymore, marking container {ID} as stopped:");
            ChangeStatus(Gvx.Runsc.Container.Status.Stopped);
        }
    }

    // ---------------------------------------------------------- oom_score_adj

    internal static void AdjustSandboxOOMScoreAdj(RunscSandbox s, Spec spec, string rootDir, bool destroy)
    {
        if (SU.IsRootContainer(spec) && destroy)
        {
            // The sandbox is going away with its root container.
            return;
        }
        List<Container> containers;
        try
        {
            containers = LoadSandbox(rootDir, s.ID, new LoadOpts { ReadOnly = true });
        }
        catch (RunscException e)
        {
            throw new RunscException($"loading sandbox containers: {e.Message}", e);
        }
        if (containers.Count == 0)
        {
            return;
        }
        long lowScore = 0;
        bool scoreFound = false;
        foreach (Container container in containers)
        {
            // The pause container's score does not count.
            if (SU.SpecContainerType(container.Spec!) == ContainerType.Sandbox || container.Spec!.Process is null)
            {
                continue;
            }
            if (container.Spec.Process.OOMScoreAdj is { } adj && (!scoreFound || adj < lowScore))
            {
                scoreFound = true;
                lowScore = adj;
            }
        }
        if (!scoreFound && destroy)
        {
            lowScore = containers[0].Sandbox!.OriginalOOMScoreAdj;
            scoreFound = true;
        }
        if (!scoreFound)
        {
            return;
        }
        SetOOMScoreAdj(s.Getpid(), lowScore);
    }

    internal static void SetOOMScoreAdj(long pid, long scoreAdj)
    {
        string path = $"/proc/{pid}/oom_score_adj";
        int fd = Posix.Open(GoOs.CString(path), Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CLOEXEC, 0);
        if (fd < 0)
        {
            Errno e = Gvx.Host.HostErrno.FromResult(fd);
            if (e == Errno.ENOENT)
            {
                Log.Warningf($"Process ({pid}) not found setting oom_score_adj");
                return;
            }
            if (e == Errno.EACCES && !SU.IsProcessRunning(pid, 0))
            {
                Log.Warningf($"Process ({pid}) exited while setting oom_score_adj");
                return;
            }
            throw new GoPathError("open", path, e);
        }
        try
        {
            long w = Posix.Write(fd, Encoding.ASCII.GetBytes(scoreAdj.ToString(CultureInfo.InvariantCulture)));
            if (w < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(w);
                if (e == Errno.ESRCH)
                {
                    Log.Warningf($"Process ({pid}) exited while setting oom_score_adj");
                    return;
                }
                throw new RunscException($"setting oom_score_adj to {scoreAdj}: write {path}: {e.HostMessage()}");
            }
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    // -------------------------------------------------------------- null_netns

    internal static string NullNetNSPath(Config conf) => GoPath.Join(conf.SharedRoot(), SU.NullNetNSFilename);

    /// <summary>Marks this process as the gofer's parent, so it reaps the gofer.</summary>
    internal void SetGoferChild(long pid)
    {
        GoferPid.Store(pid);
        _goferIsChild = true;
    }
}
