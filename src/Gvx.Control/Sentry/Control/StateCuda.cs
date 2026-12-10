// Port of pkg/sentry/control/state_cuda.go: the cuda-checkpoint hooks that
// toggle the CUDA processes of the sandbox around a save.

using System.Globalization;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Devices.Nvproxy;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Time;
using Gvx.Timing;
using FdcollectorAgent = Gvx.Sentry.Fdcollector.Agent;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using MemdevPkg = Gvx.Sentry.Devices.Memdev.Memdev;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;

namespace Gvx.Sentry.Control;

public static partial class StateControl
{
    // Go: cudaProcsKey, cudaCheckpointPathKey, cudaCheckpointSequentialKey.
    internal const string CudaProcsKey = "cuda-procs";
    internal const string CudaCheckpointPathKey = "cuda-checkpoint-path";
    internal const string CudaCheckpointSequentialKey = "cuda-checkpoint-sequential";

    // Go: preSaveCuda.
    private static void PreSaveCuda(KernelT k, State.SaveOpts o)
    {
        if (o.CudaCheckpointPath == "")
        {
            return;
        }
        bool wasPaused = k.IsPaused();
        if (wasPaused)
        {
            // Docker pauses before it checkpoints; unpause so that
            // cuda-checkpoint can run.
            Log.Infof($"Unpausing kernel to execute cuda-checkpoint");
            k.Unpause();
            if (k.IsPaused())
            {
                k.Pause();
                throw new InvalidOperationException("kernel is double paused before checkpoint");
            }
        }
        IContext sctx = k.SupervisorContext();
        List<ThreadGroupT> procs = CudaProcs(sctx, k, o.CudaCheckpointPath, k.NvidiaDriverVersion.Major);
        foreach (ThreadGroupT tg in procs)
        {
            tg.SigsegvLock();
        }
        Exception? err = ToggleCudaProcs(sctx, k, o.CudaCheckpointPath, procs, null, o.CudaCheckpointSequential);
        if (wasPaused)
        {
            k.Pause();
        }
        if (err is not null)
        {
            foreach (ThreadGroupT tg in procs)
            {
                tg.SigsegvUnlock();
            }
            throw err;
        }
        k.AddStateToCheckpoint(CudaCheckpointPathKey, o.CudaCheckpointPath);
        k.AddStateToCheckpoint(CudaCheckpointSequentialKey, o.CudaCheckpointSequential);
        k.AddStateToCheckpoint(CudaProcsKey, procs);
    }

    // Go: cudaProcs. It selects the thread groups whose leader's FD table
    // holds an NVIDIA device file, then filters out NVML-only processes.
    // Callers must not hold a thread-group leader's Task.mu.
    private static List<ThreadGroupT> CudaProcs(IContext sctx, KernelT k, string cudaCheckpointPath, long nvidiaDriverVersionMajor)
    {
        var procs = new List<ThreadGroupT>();
        k.TaskSet()!.ForEachThreadGroup((tg, tgLeader) =>
        {
            bool found = false;
            // CUDA processes are not expected to have per-thread FD tables,
            // so only the leader's table is checked.
            tgLeader?.WithMuLocked(t => t.FDTable()?.ForEach(sctx, (_, file, _) =>
            {
                if (file.Impl() is INvidiaDeviceFD)
                {
                    found = true;
                    return false;
                }
                return true;
            }));
            if (found)
            {
                procs.Add(tg);
            }
        });

        // --get-state exists since R555; earlier drivers name a thread of
        // each CUDA process cudaXXXXXXXXXXX.
        if (nvidiaDriverVersionMajor < 550)
        {
            Log.Warningf($"cuda-checkpoint requires driver >=R550, driver major = {nvidiaDriverVersionMajor}, expect failures with message \"Insufficient driver\"");
        }
        else if (nvidiaDriverVersionMajor < 555)
        {
            procs = FilterCudaProcsUsingThreadName(procs);
        }
        else
        {
            procs = FilterCudaProcsUsingGetState(sctx, k, cudaCheckpointPath, procs);
        }
        return procs;
    }

    // Go: postRestoreCuda.
    private static void PostRestoreCuda(KernelT k, Timeline? timeline) => PostResumeCuda(k, timeline);

    // Go: postResumeCuda.
    private static void PostResumeCuda(KernelT k, Timeline? timeline)
    {
        if (k.PopCheckpointState(CudaCheckpointPathKey) is not string cudaCheckpointPath)
        {
            return;
        }
        bool sequential = (bool)k.PopCheckpointState(CudaCheckpointSequentialKey)!;
        var procs = (List<ThreadGroupT>)k.PopCheckpointState(CudaProcsKey)!;
        timeline.Reached("starting cuda-ckpt");
        Exception? err = ToggleCudaProcs(k.SupervisorContext(), k, cudaCheckpointPath, procs, timeline, sequential);
        foreach (ThreadGroupT tg in procs)
        {
            tg.SigsegvUnlock();
        }
        if (err is not null)
        {
            throw err;
        }
    }

    // Go: checkpointProc.
    private readonly record struct CheckpointProc(string Desc, ThreadGroupT? TG, FdcollectorAgent? Out);

    // Go: invokeCudaCheckpoint. On success it returns the running
    // cuda-checkpoint process and the cleanup the caller runs. If cudaProc
    // has exited, TG is null and so is the cleanup. Throws on exec failure.
    private static (CheckpointProc Proc, Action? Cleanup) InvokeCudaCheckpoint(IContext sctx, KernelT k, Proc proc, string cudaCheckpointPath, ThreadGroupT cudaProc, string opFlag, FileDescription? nullFD)
    {
        ThreadID pid = cudaProc.ID();
        KTask leader = cudaProc.Leader()!;
        string contID = leader.ContainerID();
        MountNamespace? mntns = leader.MountNamespace();
        if (mntns is null || !mntns.TryIncRef())
        {
            Log.Warningf($"PID {pid.Value} in container {GoText.Quote(contID)} has exited, skipping CUDA checkpoint for it");
            return (default, null);
        }
        var cleanups = new List<Action>();
        VirtualDentry root = mntns.Root(sctx);
        cleanups.Add(() => root.DecRef(sctx));
        IContext ctx = Vfs.Vfs.WithRoot(sctx, root);
        cleanups.Add(() => mntns.DecRef(ctx));
        bool released = false;
        try
        {
            string ckptDesc = $"cuda-checkpoint {opFlag} for PID {pid.Value} in container {GoText.Quote(contID)}";
            var args = new ExecRequest
            {
                Args = new ExecArgs
                {
                    Filename = cudaCheckpointPath,
                    Argv = ["cuda-checkpoint", opFlag, "--pid", pid.Value.ToString(CultureInfo.InvariantCulture)],
                    // Environment variables of the leader's container spec.
                    Envv = k.SpecEnviron(contID) ?? [],
                    ContainerID = contID,
                },
                MountNamespace = mntns,
                PIDNamespace = leader.PIDNamespace(),
                FDTable = k.NewFDTable(),
            };
            FDTable fdTable = args.FDTable;
            cleanups.Add(() => fdTable.DecRef(ctx));
            // /dev/null is stdin; stdout and stderr go to a pipe.
            if (nullFD is not null)
            {
                Errno e0 = fdTable.NewFDAt(ctx, 0, nullFD, default, out FileDescription? old0);
                old0?.DecRef(ctx);
                if (e0 != Errno.NOERRNO)
                {
                    Log.Warningf($"Failed to make /dev/null stdin for {ckptDesc}: {e0.Message()}");
                }
            }
            FdcollectorAgent? ckptOut = null;
            Errno perr = Pipefs.NewConnectedPipeFDs(ctx, k.PipeMount()!, 0, out FileDescription? rfd, out FileDescription? wfd);
            if (perr != Errno.NOERRNO)
            {
                Log.Warningf($"Failed to create stdout/stderr pipe for {ckptDesc}: {perr.Message()}");
            }
            else
            {
                Errno e1 = fdTable.NewFDAt(ctx, 1, wfd!, default, out FileDescription? old1);
                old1?.DecRef(ctx);
                if (e1 != Errno.NOERRNO)
                {
                    Log.Warningf($"Failed to make pipe stdout for {ckptDesc}: {e1.Message()}");
                }
                Errno e2 = fdTable.NewFDAt(ctx, 2, wfd!, default, out FileDescription? old2);
                old2?.DecRef(ctx);
                if (e2 != Errno.NOERRNO)
                {
                    Log.Warningf($"Failed to make pipe stderr for {ckptDesc}: {e2.Message()}");
                }
                wfd!.DecRef(ctx);
                // The agent owns rfd.
                ckptOut = FdcollectorAgent.NewAgent(ctx, rfd!, ckptDesc);
                cleanups.Add(ckptOut.Stop);
            }
            ThreadGroupT ckptTG;
            try
            {
                (ckptTG, _, _) = Proc.ExecAsync(proc, args);
            }
            catch (Exception e) when (e is InvalidOperationException or IOException or VfsException)
            {
                throw new InvalidOperationException($"failed to exec {ckptDesc}: {e.Message}", e);
            }
            released = true;
            return (new CheckpointProc(ckptDesc, ckptTG, ckptOut), () => RunCleanups(cleanups));
        }
        finally
        {
            if (!released)
            {
                RunCleanups(cleanups);
            }
        }
    }

    // Runs cleanups in reverse order, as Go's cleanup.Cleanup does.
    private static void RunCleanups(List<Action> cleanups)
    {
        for (int i = cleanups.Count - 1; i >= 0; i--)
        {
            cleanups[i]();
        }
    }

    // Go: errors.Join of non-empty errs: the messages, one per line.
    internal static InvalidOperationException JoinErrors(List<Exception> errs) =>
        new(string.Join("\n", errs.Select(e => e.Message)), errs[0]);

    // Go: cudaThreadRegex.
    [GeneratedRegex("^cuda[0-9a-f]{11}$", RegexOptions.CultureInvariant)]
    private static partial Regex CudaThreadRegex();

    // Go: filterCudaProcsUsingThreadName.
    private static List<ThreadGroupT> FilterCudaProcsUsingThreadName(List<ThreadGroupT> cudaProcs)
    {
        Log.Debugf($"Filtering CUDA processes using thread name");
        var res = new List<ThreadGroupT>();
        foreach (ThreadGroupT cudaProc in cudaProcs)
        {
            bool found = false;
            cudaProc.ForEachTask(t =>
            {
                if (CudaThreadRegex().IsMatch(t.Name()))
                {
                    found = true;
                    return false;
                }
                return true;
            });
            if (found)
            {
                res.Add(cudaProc);
            }
        }
        return res;
    }

    // Opens /dev/null for the stdin of cuda-checkpoint processes, or logs
    // why it cannot. The caller releases the result.
    private static (VirtualDentry NullVD, FileDescription? NullFD) OpenNull(IContext sctx, KernelT k)
    {
        VirtualDentry nullVD = k.VFS().NewAnonVirtualDentry("null");
        Errno err = MemdevPkg.NewNullFD(sctx, nullVD.Mount, nullVD.Dentry, new OpenOptions(), out FileDescription? nullFD);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"Failed to open /dev/null for cuda-checkpoint stdin: {err.Message()}");
            return (nullVD, null);
        }
        return (nullVD, nullFD);
    }

    // Go: filterCudaProcsUsingGetState. It runs cuda-checkpoint
    // --get-state on every candidate in parallel and keeps those that
    // succeed.
    private static List<ThreadGroupT> FilterCudaProcsUsingGetState(IContext sctx, KernelT k, string cudaCheckpointPath, List<ThreadGroupT> cudaProcs)
    {
        Log.Debugf($"Filtering CUDA processes using 'cuda-checkpoint --get-state'");
        (VirtualDentry nullVD, FileDescription? nullFD) = OpenNull(sctx, k);
        var deferred = new List<Action>();
        try
        {
            var proc = new Proc { Kernel = k };
            var ckptProcs = new List<(ThreadGroupT CudaProc, CheckpointProc Ckpt)>();
            foreach (ThreadGroupT cudaProc in cudaProcs)
            {
                CheckpointProc ckptProc;
                Action? cleanup;
                try
                {
                    (ckptProc, cleanup) = InvokeCudaCheckpoint(sctx, k, proc, cudaCheckpointPath, cudaProc, "--get-state", nullFD);
                }
                catch (InvalidOperationException e)
                {
                    Log.Warningf($"Failed to get state for PID {cudaProc.ID().Value}: {e.Message}");
                    continue;
                }
                if (ckptProc.TG is null)
                {
                    continue;
                }
                ckptProcs.Add((cudaProc, ckptProc));
                deferred.Add(cleanup!);
            }
            var res = new List<ThreadGroupT>();
            foreach ((ThreadGroupT cudaProc, CheckpointProc ckptProc) in ckptProcs)
            {
                ckptProc.TG!.WaitExited();
                uint status = ckptProc.TG.ExitStatus().Value;
                if (status == 0)
                {
                    res.Add(cudaProc);
                    if (ckptProc.Out is not null)
                    {
                        string output = ckptProc.Out.ToString().Trim();
                        if (output != "running")
                        {
                            Log.Warningf($"CUDA PID {cudaProc.ID().Value} in unexpected state {GoText.Quote(output)}");
                        }
                        Log.Debugf($"{ckptProc.Desc} succeeded; output: {GoText.Quote(output)}");
                    }
                }
                else if (ckptProc.Out is not null)
                {
                    Log.Warningf($"{GoText.Quote(ckptProc.Desc)} failed with exit status {status}, skipping CUDA checkpoint for PID {cudaProc.ID().Value}; output: {GoText.Quote(ckptProc.Out.ToString())}");
                }
                else
                {
                    Log.Warningf($"{GoText.Quote(ckptProc.Desc)} failed with exit status {status}, skipping CUDA checkpoint for PID {cudaProc.ID().Value}");
                }
            }
            return res;
        }
        finally
        {
            RunCleanups(deferred);
            nullFD?.DecRef(sctx);
            nullVD.DecRef(sctx);
        }
    }

    // Go: toggleCudaProcs. Returns the joined errors, or null.
    private static Exception? ToggleCudaProcs(IContext sctx, KernelT k, string cudaCheckpointPath, List<ThreadGroupT> cudaProcs, Timeline? timeline, bool sequential)
    {
        GoTime start = GoTime.Now();
        (VirtualDentry nullVD, FileDescription? nullFD) = OpenNull(sctx, k);
        var deferred = new List<Action>();
        Lease?[]? ckptTimings = null;
        try
        {
            string[] ckptTimerNames = new string[cudaProcs.Count];
            for (int i = 0; i < cudaProcs.Count; i++)
            {
                ckptTimerNames[i] = $"cuda-ckpt {cudaProcs[i].ID()}";
            }
            if (!sequential)
            {
                Timeline?[]? ckptTimelines = timeline.MultiFork(ckptTimerNames);
                ckptTimings = new Lease?[cudaProcs.Count];
                for (int i = 0; i < cudaProcs.Count; i++)
                {
                    ckptTimings[i] = ckptTimelines![i].Lease();
                }
            }
            var proc = new Proc { Kernel = k };
            var ckptProcs = new List<(ThreadGroupT CudaProc, CheckpointProc Ckpt)>();
            var errs = new List<Exception>();
            for (int i = 0; i < cudaProcs.Count; i++)
            {
                ThreadGroupT cudaProc = cudaProcs[i];
                Lease? ckptTiming = sequential ? timeline.Fork(ckptTimerNames[i]).Lease() : ckptTimings![i];
                CheckpointProc ckptProc;
                Action? cleanup;
                try
                {
                    (ckptProc, cleanup) = InvokeCudaCheckpoint(sctx, k, proc, cudaCheckpointPath, cudaProc, "--toggle", nullFD);
                }
                catch (InvalidOperationException e)
                {
                    ckptTiming.Reached("invoke error");
                    errs.Add(e);
                    break;
                }
                if (ckptProc.TG is null)
                {
                    ckptTiming.Reached("tg nil");
                    continue;
                }
                ckptProcs.Add((cudaProc, ckptProc));
                Timeline? ckptTimeline = ckptTiming.Transfer();
                ThreadGroupT tg = ckptProc.TG;
                if (sequential)
                {
                    tg.WaitExited();
                    if (tg.ExitStatus().Value != 0)
                    {
                        ckptTimeline.Reached("exec error");
                    }
                    ckptTimeline.End();
                }
                else
                {
                    var waiter = new Thread(() =>
                    {
                        try
                        {
                            tg.WaitExited();
                            if (tg.ExitStatus().Value != 0)
                            {
                                ckptTimeline.Reached("exec error");
                            }
                        }
                        finally
                        {
                            ckptTimeline.End();
                        }
                    })
                    {
                        IsBackground = true,
                        Name = "cuda-ckpt-wait",
                    };
                    waiter.Start();
                }
                deferred.Add(cleanup!);
            }
            timeline.Reached("cuda-ckpts invoked");
            // Wait for every cuda-checkpoint process; keep only the
            // successful ones.
            var succeeded = new List<(ThreadGroupT CudaProc, CheckpointProc Ckpt)>();
            foreach ((ThreadGroupT cudaProc, CheckpointProc ckptProc) in ckptProcs)
            {
                if (!sequential)
                {
                    ckptProc.TG!.WaitExited();
                }
                uint status = ckptProc.TG!.ExitStatus().Value;
                if (status != 0)
                {
                    errs.Add(new InvalidOperationException(ckptProc.Out is not null
                        ? $"{GoText.Quote(ckptProc.Desc)} failed with exit status {status}; output: {GoText.Quote(ckptProc.Out.ToString())}"
                        : $"{GoText.Quote(ckptProc.Desc)} failed with exit status {status}"));
                }
                else
                {
                    succeeded.Add((cudaProc, ckptProc));
                    if (Log.IsLogging(LogLevel.Debug) && ckptProc.Out is not null)
                    {
                        Log.Debugf($"{ckptProc.Desc} succeeded; output: {GoText.Quote(ckptProc.Out.ToString())}");
                    }
                }
            }
            timeline.Reached("cuda-ckpts waited");
            if (errs.Count > 0)
            {
                // Undo the toggle of the successful processes, best effort.
                var undoCkptProcs = new List<(string Desc, CheckpointProc Undo)>();
                foreach ((ThreadGroupT cudaProc, CheckpointProc ckptProc) in succeeded)
                {
                    CheckpointProc undo;
                    Action? cleanup;
                    try
                    {
                        (undo, cleanup) = InvokeCudaCheckpoint(sctx, k, proc, cudaCheckpointPath, cudaProc, "--toggle", nullFD);
                    }
                    catch (InvalidOperationException e)
                    {
                        Log.Warningf($"Failed to invoke cuda-checkpoint to undo {GoText.Quote(ckptProc.Desc)}: {e.Message}");
                        continue;
                    }
                    if (undo.TG is null)
                    {
                        continue;
                    }
                    if (sequential)
                    {
                        undo.TG.WaitExited();
                    }
                    undoCkptProcs.Add((ckptProc.Desc, undo));
                    deferred.Add(cleanup!);
                }
                foreach ((string desc, CheckpointProc undo) in undoCkptProcs)
                {
                    if (!sequential)
                    {
                        undo.TG!.WaitExited();
                    }
                    uint status = undo.TG!.ExitStatus().Value;
                    if (status != 0)
                    {
                        if (undo.Out is not null)
                        {
                            Log.Warningf($"Undoing {GoText.Quote(desc)} failed with exit status {status}; output: {GoText.Quote(undo.Out.ToString())}");
                        }
                        else
                        {
                            Log.Warningf($"Undoing {GoText.Quote(desc)} failed with exit status {status}");
                        }
                    }
                }
                return JoinErrors(errs);
            }
            Log.Infof($"cuda-checkpoint on {succeeded.Count} processes took [{new Duration(GoTime.Now().Sub(start))}]");
            timeline.Reached("cuda-ckpts done");
            return null;
        }
        finally
        {
            RunCleanups(deferred);
            if (ckptTimings is not null)
            {
                foreach (Lease? t in ckptTimings)
                {
                    t.End();
                }
            }
            nullFD?.DecRef(sctx);
            nullVD.DecRef(sctx);
        }
    }
}
