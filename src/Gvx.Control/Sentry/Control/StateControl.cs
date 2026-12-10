// Port of pkg/sentry/control/state.go: ConvertToStateSaveOpts, Save,
// PostResume, PostRestore, SaveRestoreExec, and ConfigureSaveRestoreExec,
// with the guard of state_cuda.go. The cuda-checkpoint hook needs nvproxy,
// which is not ported; a save that would run it throws
// NotSupportedException. The TPU hooks of tpu_control.go are not ported: a
// save or resume that would drive libtpu threads throws
// NotSupportedException, and other kernels find no TPU tasks, as in Go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Limits;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.State.Stateipc;
using Gvx.Sentry.Vfs;
using Gvx.Time;
using CheckpointFilesPkg = Gvx.Sentry.State.CheckpointFiles;
using FdcollectorAgent = Gvx.Sentry.Fdcollector.Agent;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;

namespace Gvx.Sentry.Control;

/// <summary>The modes of the save/restore binary (Go: SaveRestoreExecMode).</summary>
public static class SaveRestoreExecMode
{
    public const string Save = "save";
    public const string Restore = "restore";
    public const string Resume = "resume";

    /// <summary>Go: saveRestoreExecEnvVar.</summary>
    internal const string EnvVar = "GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE";
}

/// <summary>The save and restore control functions of state.go.</summary>
public static class StateControl
{
    /// <summary>Returned when an RPC's file payload does not hold exactly one file (Go: ErrInvalidFiles).</summary>
    public const string ErrInvalidFiles = "exactly one file must be provided";

    /// <summary>
    /// Converts control save options to state save options (Go:
    /// ConvertToStateSaveOpts). The caller closes the result with Close.
    /// Throws <see cref="InvalidOperationException"/> with Go's message.
    /// </summary>
    public static State.SaveOpts ConvertToStateSaveOpts(SaveOpts o)
    {
        var saveOpts = new State.SaveOpts
        {
            Key = o.Key,
            Metadata = o.Metadata,
            AppMFExcludeCommittedZeroPages = o.AppMFExcludeCommittedZeroPages,
            Resume = o.Resume,
            CudaCheckpointPath = o.CudaCheckpointPath,
            CudaCheckpointSequential = o.CudaCheckpointSequential,
            ValidateMetadata = o.ValidateMetadata,
            GraphEngine = o.GraphEngine,
        };
        try
        {
            SetSaveOpts(o, saveOpts);
        }
        catch
        {
            saveOpts.Close();
            throw;
        }
        return saveOpts;
    }

    // Go: setSaveOpts.
    private static void SetSaveOpts(SaveOpts o, State.SaveOpts saveOpts)
    {
        if ((o.SplitFSCheckpointPaths?.Length ?? 0) > 0 && o.UseCheckpointGofer)
        {
            throw new InvalidOperationException("split filesystem checkpoint is not supported with checkpoint gofer");
        }
        if (o.UseCheckpointGofer)
        {
            SetSaveOptsForCheckpointGofer(o, saveOpts);
            return;
        }
        SetSaveOptsForLocalCheckpointFiles(o, saveOpts);
    }

    // Go: setSaveOptsForLocalCheckpointFiles.
    private static void SetSaveOptsForLocalCheckpointFiles(SaveOpts o, State.SaveOpts saveOpts)
    {
        int bundles = o.SplitFSCheckpointPaths?.Length ?? 0;
        int wantFiles = 1;
        if (o.HavePagesFile)
        {
            wantFiles += 2;
        }
        int fsFilesStart = wantFiles;
        // Each filesystem checkpoint bundle comprises 4 files: manifest,
        // multi-tar archive, pages metadata, and pages file.
        wantFiles += 4 * bundles;
        int gotFiles = o.Files?.Length ?? 0;
        if (gotFiles != wantFiles)
        {
            throw new InvalidOperationException($"got {gotFiles} files, wanted {wantFiles}");
        }

        // Setting Destination, PagesMetadata, and PagesFile transfers
        // ownership to saveOpts, even when this throws.
        saveOpts.Destination = new FDStream(ReleaseFD(o, 0));
        if (o.HavePagesFile)
        {
            // The wire format writes one byte at a time; buffer the pages
            // metadata file. statefile.NewWriter buffers the state file.
            saveOpts.PagesMetadata = new BufioWriteCloser(new FDStream(ReleaseFD(o, 1)));
            saveOpts.PagesFile = PagesFile.NewFDWriterDefault((int)DupFD(o, 2));
        }
        if (bundles > 0)
        {
            var fsOpts = new Gvx.Sentry.Kernel.FSSaveOpts { RunscVersion = o.RunscVersion };
            saveOpts.FSSaveOpts = fsOpts;
            for (int i = 0; i < bundles; i++)
            {
                int offset = fsFilesStart + (4 * i);
                var bundle = new Gvx.Sentry.Kernel.FSSaveBundle { Paths = [.. o.SplitFSCheckpointPaths![i].Paths] };
                fsOpts.Bundles.Add(bundle);
                bundle.ManifestFile = new BufioWriteCloser(new FDStream(ReleaseFD(o, offset)));
                bundle.MultiTarFile = new BufioWriteCloser(new FDStream(ReleaseFD(o, offset + 1)));
                bundle.PagesMetadataFile = new BufioWriteCloser(new FDStream(ReleaseFD(o, offset + 2)));
                bundle.PagesFile = PagesFile.NewFDWriterDefault((int)DupFD(o, offset + 3));
            }
        }
    }

    // Go: setSaveOptsForCheckpointGofer.
    private static void SetSaveOptsForCheckpointGofer(SaveOpts o, State.SaveOpts saveOpts)
    {
        int gotFiles = o.Files?.Length ?? 0;
        if (gotFiles != 1)
        {
            throw new InvalidOperationException($"got {gotFiles} files, wanted 1");
        }
        long clientFD;
        try
        {
            clientFD = DupFD(o, 0);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to dup checkpoint gofer client FD: {e.Message}", e);
        }
        Errno serr = UnetSocket.NewSocket((int)clientFD, out UnetSocket? clientSock);
        if (serr != Errno.NOERRNO)
        {
            FD.New(clientFD).Close();
            throw new InvalidOperationException($"failed to create unet.Socket for checkpoint gofer client FD: {serr.Message()}");
        }
        AsyncFileClient afc;
        try
        {
            afc = AsyncFileClient.New(new UrpcClient(clientSock!));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to create stateipc client: {e.Message}", e);
        }
        try
        {
            saveOpts.Destination = OpenBufWriter(afc, CheckpointFilesPkg.StateFileName, "state file");
            if (o.HavePagesFile)
            {
                saveOpts.PagesMetadata = OpenBufWriter(afc, CheckpointFilesPkg.PagesMetadataFileName, "pages metadata file");
                try
                {
                    saveOpts.PagesFile = afc.OpenWrite(CheckpointFilesPkg.PagesFileName);
                }
                catch (StateioException e)
                {
                    throw new InvalidOperationException($"failed to open pages file: {e.Message}", e);
                }
            }
        }
        finally
        {
            afc.DecRef();
        }
    }

    private static Stream OpenBufWriter(AsyncFileClient afc, string name, string desc)
    {
        IAsyncWriter aw;
        try
        {
            aw = afc.OpenWrite(name);
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to open {desc}: {e.Message}", e);
        }
        try
        {
            // 8 MiB, as Go.
            return new BufWriterStream(BufWriter.New(aw, 8 << 20));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to buffer {desc}: {e.Message}", e);
        }
    }

    // Go: o.ReleaseFD(i). The payload no longer owns the file.
    private static FD ReleaseFD(SaveOpts o, int i)
    {
        Microsoft.Win32.SafeHandles.SafeFileHandle h = o.Files![i];
        long fd = h.DangerousGetHandle();
        h.SetHandleAsInvalid();
        return FD.New(fd);
    }

    // Go: unix.Dup(int(o.Files[i].Fd())).
    private static long DupFD(SaveOpts o, int i)
    {
        Errno err = FD.NewFromFile(o.Files![i], out FD dup);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(LinuxErr.HostMessage(err));
        }
        return dup.Release();
    }

    /// <summary>
    /// Saves the running system (Go: Save). With saveOpts.Resume, the caller
    /// calls <see cref="PostResume"/> afterwards. Throws the save error.
    /// </summary>
    public static void Save(KernelT k, Watchdog? w, State.SaveOpts saveOpts, SaveRestoreExecOpts? execOpts)
    {
        PreSave(k, saveOpts, execOpts ?? new SaveRestoreExecOpts());
        if (saveOpts.Save(k, w) is { } err)
        {
            throw err;
        }
    }

    // Go: preSave.
    private static void PreSave(KernelT k, State.SaveOpts o, SaveRestoreExecOpts execOpts)
    {
        // Go: preSaveTPU.
        if (HasTPUTasks(k))
        {
            throw Metrics.Unported("TPU checkpoint", "tpu_control");
        }
        if (execOpts.Argv != "")
        {
            string[] argv = execOpts.Argv.Split(' ');
            try
            {
                ConfigureSaveRestoreExec(k, argv, execOpts.Timeout, execOpts.ContainerID);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to configure save/restore binary: {e.Message}", e);
            }
            try
            {
                SaveRestoreExec(k, SaveRestoreExecMode.Save);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to exec save/restore binary: {e.Message}", e);
            }
        }
        PreSaveCuda(o);
    }

    // Go: preSaveCuda. cuda-checkpoint needs nvproxy.
    private static void PreSaveCuda(State.SaveOpts o)
    {
        if (o.CudaCheckpointPath != "")
        {
            throw Metrics.Unported("cuda-checkpoint", "nvproxy");
        }
    }

    /// <summary>
    /// Runs after the kernel resumes from a save (Go: PostResume): it runs
    /// the save/restore binary in resume mode. Precondition: the kernel runs.
    /// </summary>
    public static void PostResume(KernelT k) => PostResumeOrRestore(k, SaveRestoreExecMode.Resume);

    /// <summary>
    /// Runs after the kernel is restored (Go: PostRestore): it runs the
    /// save/restore binary in restore mode. Precondition: the kernel runs.
    /// </summary>
    public static void PostRestore(KernelT k) => PostResumeOrRestore(k, SaveRestoreExecMode.Restore);

    private static void PostResumeOrRestore(KernelT k, string mode)
    {
        if (k.IsPaused())
        {
            // The kernel is still paused (Docker pauses before it
            // checkpoints). The final resume runs the hooks.
            return;
        }
        if (k.TaskSet()!.IsExiting())
        {
            // The kernel was saved without resuming.
            return;
        }
        // The cuda-checkpoint hook pops no state: the port never stores it.
        try
        {
            SaveRestoreExec(k, mode);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to wait for save/restore binary: {e.Message}", e);
        }
        // Go: postResumeTPU. The port never stores TPU tasks in the
        // checkpoint state, so it looks for them as Go does without it.
        if (HasTPUTasks(k))
        {
            throw Metrics.Unported("TPU restore", "tpu_control");
        }
    }

    // Reports whether Go's findTPUTasks could find a task: a thread named
    // with the libtpu prefix in a thread group whose leader holds a VFIO
    // file. Go also parses the name; a name that does not parse counts here,
    // so the guard errs toward refusing.
    private static bool HasTPUTasks(KernelT k)
    {
        bool found = false;
        var sctx = k.SupervisorContext();
        k.TaskSet()!.ForEachThreadGroup((tg, leader) =>
        {
            if (found || leader is null)
            {
                return;
            }
            bool hasTPU = false;
            leader.WithMuLocked(t => t.FDTable()?.ForEach(sctx, (_, file, _) =>
            {
                if (Gvx.Sentry.Devices.Tpuproxy.Vfio.Vfio.IsVFIOFD(file.Impl()))
                {
                    hasTPU = true;
                    return false;
                }
                return true;
            }));
            if (!hasTPU)
            {
                return;
            }
            tg.ForEachTaskLocked(t =>
            {
                if (t.Name().StartsWith("libtpu", StringComparison.Ordinal))
                {
                    found = true;
                    return false;
                }
                return true;
            });
        });
        return found;
    }

    /// <summary>
    /// Runs the save/restore binary of k.SaveRestoreExecConfig and waits for
    /// it (Go: SaveRestoreExec); without a configuration it does nothing.
    /// Throws <see cref="InvalidOperationException"/> with Go's message.
    /// </summary>
    public static void SaveRestoreExec(KernelT k, string mode)
    {
        if (k.SaveRestoreExecConfig is not { } cfg)
        {
            return;
        }
        KTask leader = cfg.LeaderTask!;
        string[] argv = cfg.Argv;
        long timeout = cfg.Timeout;
        IContext sctx = k.SupervisorContext();
        string contID = leader.ContainerID();
        MountNamespace? mntns = leader.MountNamespace();
        if (mntns is null || !mntns.TryIncRef())
        {
            Log.Warningf($"PID {leader.ThreadGroup().ID().Value} in container {GoText.Quote(contID)} has exited, skipping save/restore exec for it");
            return;
        }
        VirtualDentry root = mntns.Root(sctx);
        IContext ctx = Vfs.Vfs.WithRoot(sctx, root);
        FDTable fdTable = k.NewFDTable();
        FdcollectorAgent? execOut = null;
        try
        {
            Errno perr = Pipefs.NewConnectedPipeFDs(ctx, k.PipeMount()!, 0, out FileDescription? rfd, out FileDescription? wfd);
            if (perr != Errno.NOERRNO)
            {
                Log.Warningf($"Failed to create stdout/stderr pipe for {argv[0]}: {perr.Message()}");
            }
            else
            {
                if (fdTable.NewFDAt(ctx, 1, wfd!, default, out FileDescription? old1) is var e1 && e1 != Errno.NOERRNO)
                {
                    Log.Warningf($"Failed to make pipe stdout for {argv[0]}: {e1.Message()}");
                }
                old1?.DecRef(ctx);
                if (fdTable.NewFDAt(ctx, 2, wfd!, default, out FileDescription? old2) is var e2 && e2 != Errno.NOERRNO)
                {
                    Log.Warningf($"Failed to make pipe stderr for {argv[0]}: {e2.Message()}");
                }
                old2?.DecRef(ctx);
                wfd!.DecRef(ctx);
                // The agent owns rfd.
                execOut = FdcollectorAgent.NewAgent(ctx, rfd!, argv[0]);
            }
            string[] envv = [.. k.SpecEnviron(contID) ?? [], $"{SaveRestoreExecMode.EnvVar}={mode}"];
            var proc = new Proc { Kernel = k };
            var execArgs = new ExecRequest
            {
                Args = new ExecArgs { Filename = argv[0], Argv = argv, Envv = envv, ContainerID = contID },
                MountNamespace = mntns,
                PIDNamespace = leader.PIDNamespace(),
                Limits = new LimitSet(),
                FDTable = fdTable,
            };
            ThreadGroupT tg;
            try
            {
                (tg, _, _) = Proc.ExecAsync(proc, execArgs);
            }
            catch (Exception e) when (e is InvalidOperationException or IOException or VfsException)
            {
                throw new InvalidOperationException($"failed to exec save/restore binary: {e.Message}", e);
            }
            var exited = System.Threading.Tasks.Task.Run(tg.WaitExited);
            if (exited.Wait(TimeSpan.FromTicks(timeout / 100)))
            {
                uint status = tg.ExitStatus().Value;
                if (status != 0)
                {
                    throw new InvalidOperationException($"{argv[0]} exited with non-zero status {status}");
                }
            }
            else
            {
                tg.SendForcedSignal(new SignalInfo { Signo = (int)Linux.SIGKILL });
                throw new InvalidOperationException($"{argv[0]} timed out after {new Duration(timeout)}");
            }
            Log.Debugf($"save/restore binary {argv[0]} output: {execOut}");
        }
        finally
        {
            execOut?.Stop();
            fdTable.DecRef(sctx);
            mntns.DecRef(ctx);
            root.DecRef(sctx);
        }
    }

    /// <summary>
    /// Sets the save/restore binary configuration (Go:
    /// ConfigureSaveRestoreExec), replacing an earlier one. An empty
    /// containerID selects the global init process as the leader.
    /// </summary>
    public static void ConfigureSaveRestoreExec(KernelT k, string[] argv, long timeout, string containerID)
    {
        KTask leader = FindContainerInitProcess(k, containerID);
        k.SaveRestoreExecConfig = new SaveRestoreExecConfig { Argv = argv, Timeout = timeout, LeaderTask = leader };
    }

    // Go: findContainerInitProcess.
    private static KTask FindContainerInitProcess(KernelT k, string containerID)
    {
        if (containerID == "")
        {
            ThreadGroupT? init = k.GlobalInit() ?? throw new InvalidOperationException("sandbox has no global init process");
            return init.Leader()!;
        }
        foreach (ThreadGroupT tg in k.RootPIDNamespace().ThreadGroups())
        {
            if (tg.Leader() is { } leader && tg.IsContainerInit() && leader.ContainerID() == containerID)
            {
                return leader;
            }
        }
        throw new InvalidOperationException($"failed to find process associated with container {containerID}");
    }

    /// <summary>A Stream over a stateio.BufWriter, which it closes.</summary>
    public sealed class BufWriterStream(BufWriter w) : Stream
    {
        private bool _closed;

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Errno err = w.Write(buffer, out _);
            if (err != Errno.NOERRNO)
            {
                throw new IOException(err.Message());
            }
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_closed)
            {
                _closed = true;
                Errno err = w.Close();
                if (err != Errno.NOERRNO)
                {
                    throw new IOException(err.Message());
                }
            }
            base.Dispose(disposing);
        }
    }
}
