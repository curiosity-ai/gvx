// Port of Kernel.SaveTo, quiescePausedAnd, saveToLocked, saveMemoryFiles,
// and savePrivateMFs (pkg/sentry/kernel/kernel.go): the checkpoint of a
// paused kernel.

using Gvx.Errors;
using Gvx.Sentry.Pgalloc;
using Gvx.State;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.StateModel;
using MemoryFileT = Gvx.Sentry.Pgalloc.MemoryFile;
using StateT = Gvx.State.State;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>
    /// Saves the kernel to stateFile (Go: SaveTo without split pages files or
    /// filesystem bundles): the feature set, the kernel object graph, and the
    /// memory files. graphEngine chooses the graph engine; the wire engine's
    /// streams load into Go and into the port alike. resume tells the root
    /// network stack whether the sandbox resumes after the save (Go: the
    /// stack drops its NIC configuration when it does not). vfsOpts go to
    /// the filesystems' save preparation. The caller keeps stateFile.
    /// </summary>
    /// <remarks>Precondition: the kernel is paused (Pause).</remarks>
    public void SaveTo(IContext ctx, Stream stateFile, bool graphEngine = true, bool resume = true, Vfs.PrepareSaveOptions vfsOpts = default) =>
        SaveCore(ctx, stateFile, ownsStateFile: false, null, null, false, resume, graphEngine, vfsOpts: vfsOpts);

    /// <summary>
    /// Saves the kernel (Go: SaveTo). It owns stateFile, pagesMetadata, and
    /// pagesFile, and closes them even when it throws. With pagesMetadata
    /// (and pagesFile), the MemoryFile metadata goes to pagesMetadata and the
    /// page contents to pagesFile; otherwise both follow the kernel in
    /// stateFile. graphEngine, when set, overrides the process-wide engine.
    /// With fsOpts, the private MemoryFiles of the tmpfs filesystems that its
    /// bundles name go to filesystem checkpoints instead (a split checkpoint);
    /// it owns fsOpts too. vfsOpts go to the filesystems' save preparation
    /// (Go: vfsOpts).
    /// </summary>
    /// <remarks>Precondition: the kernel is paused (Pause).</remarks>
    public void SaveTo(IContext ctx, Stream stateFile, Stream? pagesMetadata, IAsyncWriter? pagesFile, bool appMFExcludeCommittedZeroPages, bool resume, bool? graphEngine, FSSaveOpts? fsOpts = null, Vfs.PrepareSaveOptions vfsOpts = default) =>
        SaveCore(ctx, stateFile, ownsStateFile: true, pagesMetadata, pagesFile, appMFExcludeCommittedZeroPages, resume, graphEngine ?? StateT.GraphEngineEnabled, fsOpts, vfsOpts);

    // The pages files a save owns until it closes or hands them on.
    private sealed class PagesFiles
    {
        public Stream? Metadata;
        public IAsyncWriter? File;

        public void Close()
        {
            if (Metadata is not null)
            {
                CloseQuietly(Metadata);
                Metadata = null;
            }
            File?.Close();
            File = null;
        }
    }

    private void SaveCore(IContext ctx, Stream stateFile, bool ownsStateFile, Stream? pagesMetadata, IAsyncWriter? pagesFile, bool appMFExcludeCommittedZeroPages, bool resume, bool graphEngine, FSSaveOpts? fsOpts = null, Vfs.PrepareSaveOptions vfsOpts = default)
    {
        var pages = new PagesFiles { Metadata = pagesMetadata, File = pagesFile };
        // The bypass is part of the saved task state, so it is armed before
        // the state is written and covers both resuming and restoring.
        ArmSeccompRestartSyscallBypasses();
        bool stateFileOpen = ownsStateFile;
        try
        {
            QuiescePausedAnd(ctx, () =>
            {
                SaveToLocked(ctx, stateFile, pages, appMFExcludeCommittedZeroPages, resume, graphEngine, fsOpts, vfsOpts);
                if (stateFileOpen)
                {
                    stateFileOpen = false;
                    try
                    {
                        stateFile.Dispose();
                    }
                    catch (IOException e)
                    {
                        throw new IOException($"closing state file failed: {e.Message}", e);
                    }
                }
            });
        }
        finally
        {
            if (stateFileOpen)
            {
                CloseQuietly(stateFile);
            }
            pages.Close();
            fsOpts?.Dispose();
        }
    }

    private static void CloseQuietly(Stream s)
    {
        try
        {
            s.Dispose();
        }
        catch (IOException)
        {
        }
    }

    // Go: quiescePausedAnd. Runs f with timers and CPU clock updates paused,
    // under extMu. Precondition: the kernel is paused.
    private void QuiescePausedAnd(IContext ctx, Action f)
    {
        lock (_extMu)
        {
            Gvx.Fdnotifier.Fdnotifier.Pause();
            try
            {
                PauseTimeLocked(ctx);
                try
                {
                    _mf!.StartEvictions();
                    _mf.WaitForEvictions();
                    f();
                }
                finally
                {
                    ResumeTimeLocked(ctx);
                }
            }
            finally
            {
                Gvx.Fdnotifier.Fdnotifier.Resume();
            }
        }
    }

    // Go: saveToLocked.
    private void SaveToLocked(IContext ctx, Stream stateFile, PagesFiles pages, bool appMFExcludeCommittedZeroPages, bool resume, bool graphEngine, FSSaveOpts? fsOpts, Vfs.PrepareSaveOptions vfsOpts)
    {
        // Discard unsavable mappings, such as those of host file descriptors.
        Errors.Errno ierr = InvalidateUnsavableMappings(ctx);
        if (ierr != Errors.Errno.NOERRNO)
        {
            throw new StateException($"failed to invalidate unsavable mappings: {ierr.Message()}");
        }
        // Capture all private memory files: filesystems on them register
        // them in the map as they prepare.
        var mfsToSave = new Dictionary<Checkpoint.ResourceID, MemoryFileT>();
        VFS().PrepareSave(Vfs.PrepareSaveOptions.WithContext(MemoryFileT.WithMemoryFileMap(ctx, mfsToSave), vfsOpts));
        Dictionary<Checkpoint.ResourceID, MemoryFileT> mfsToSaveActual = mfsToSave;
        List<FSCheckpointMatchContext>? matchCtxs = null;
        if (fsOpts is not null)
        {
            matchCtxs = [];
            foreach (FSSaveBundle b in fsOpts.Bundles)
            {
                matchCtxs.Add(NewFSCheckpointMatchContext(ctx, b.Paths));
            }
            mfsToSaveActual = FilterMFsToSave(mfsToSave, matchCtxs) ?? [];
        }
        var saver = new ModelSaver(ctx);
        Inet.IStack? netStack = _rootNetworkNamespace?.Stack();
        bool netPaused = false;
        try
        {
            // Go saves the feature set first, so a restore can check it
            // before it loads the rest.
            StateModel.Cpuid.FeatureSet fs = FeatureSetModel();
            Save(stateFile, fs, saver, graphEngine);
            if (netStack is not null)
            {
                // The stack drops its configuration when the sandbox does
                // not resume.
                netStack.SetRemoveConf(!resume);
                Log.Infof($"Pausing root network namespace");
                netStack.Pause();
                netPaused = true;
            }
            StateModel.Sentry.Kernel.Kernel km = ToModel(saver);
            Save(stateFile, km, saver, graphEngine);

            if (fsOpts is not null)
            {
                for (int i = 0; i < fsOpts.Bundles.Count; i++)
                {
                    try
                    {
                        FSSaveLocked(ctx, fsOpts.Bundles[i], fsOpts.RunscVersion, mfsToSave, matchCtxs![i]);
                    }
                    catch (Exception e) when (e is IOException or StateException)
                    {
                        throw new IOException($"failed to save split filesystem bundle {i}: {e.Message}", e);
                    }
                }
            }

            // Go saves the memory files in parallel with the kernel when it
            // has a pages metadata file; the port saves them after it.
            SaveMemoryFiles(ctx, pages.Metadata is null ? stateFile : null, pages, appMFExcludeCommittedZeroPages, resume, mfsToSaveActual, saver, graphEngine);
        }
        finally
        {
            saver.Release();
            if (netPaused)
            {
                netStack!.Resume();
            }
        }
    }

    private static void Save<T>(Stream w, T model, ModelSaver saver, bool graphEngine)
        where T : class, Gvx.State.IStateClass<T>
    {
        if (graphEngine)
        {
            StateT.SaveGraph(w, model, saver.Ctx);
        }
        else
        {
            StateT.SaveLegacy(w, model, saver.Ctx);
        }
    }

    // Go: saveMemoryFiles and savePrivateMFs. With pages.Metadata, the
    // state goes to the pages files rather than to w; it closes them.
    private void SaveMemoryFiles(IContext ctx, Stream? w, PagesFiles pages, bool appMFExcludeCommittedZeroPages, bool resume, Dictionary<Checkpoint.ResourceID, MemoryFileT> mfsToSave, ModelSaver saver, bool graphEngine)
    {
        Stream pmw = pages.Metadata ?? w!;
        AsyncPagesFileSave? apfs = null;
        Exception? asyncErr = null;
        try
        {
            var mfOpts = new Pgalloc.SaveOpts
            {
                ExcludeCommittedZeroPages = appMFExcludeCommittedZeroPages,
                ExitAfterSaving = !resume,
            };
            if (pages.File is { } pagesFile)
            {
                pages.File = null;
                try
                {
                    apfs = AsyncPagesFileSave.Start(pagesFile, e => asyncErr = e);
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to start async pages file saving: {e.Message}", e);
                }
                mfOpts.PagesFile = apfs;
            }
            _mf!.SaveTo(ctx, pmw, mfOpts);
            // appMFExcludeCommittedZeroPages reflects application memory
            // use, not that of private MemoryFiles.
            mfOpts.ExcludeCommittedZeroPages = false;
            SavePrivateMFs(ctx, pmw, mfsToSave, mfOpts, saver, graphEngine);
            if (pages.Metadata is { } pm)
            {
                pages.Metadata = null;
                try
                {
                    pm.Dispose();
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to close pages metadata file: {e.Message}", e);
                }
            }
            if (apfs is not null)
            {
                AsyncPagesFileSave a = apfs;
                apfs = null;
                a.MemoryFilesDone();
                if (asyncErr is not null)
                {
                    throw new IOException($"failed to save MemoryFile pages: {asyncErr.Message}", asyncErr);
                }
            }
        }
        finally
        {
            pages.Close();
            apfs?.MemoryFilesDone();
        }
    }

    // Go: savePrivateMFs. Go orders the owners by map iteration; the port
    // uses the order in which filesystems registered them, one of Go's.
    private static void SavePrivateMFs(IContext ctx, Stream w, Dictionary<Checkpoint.ResourceID, MemoryFileT> mfsToSave, Pgalloc.SaveOpts mfOpts, ModelSaver saver, bool graphEngine)
    {
        var owners = new StateModel.Sentry.Checkpoint.ResourceID[mfsToSave.Count];
        int i = 0;
        foreach (Checkpoint.ResourceID id in mfsToSave.Keys)
        {
            owners[i++] = new StateModel.Sentry.Checkpoint.ResourceID
            {
                ContainerName = ModelSaver.S(id.ContainerName),
                Path = ModelSaver.S(id.Path),
            };
        }
        Save(w, new StateModel.Sentry.Kernel.PrivateMemoryFileMetadata { owners = owners.Length == 0 ? default : owners }, saver, graphEngine);
        foreach (MemoryFileT mf in mfsToSave.Values)
        {
            mf.SaveTo(ctx, w, mfOpts);
        }
    }

    // Go: invalidateUnsavableMappings. The kernel is paused.
    private Errors.Errno InvalidateUnsavableMappings(IContext ctx)
    {
        var invalidated = new HashSet<Mm.MemoryManager>(ReferenceEqualityComparer.Instance);
        Tasks!.Mu.RLock();
        try
        {
            foreach (Task t in Tasks.Root.Tids.Keys)
            {
                if (t.Image.MemoryManager is { } memMgr && invalidated.Add(memMgr))
                {
                    Errors.Errno err = memMgr.InvalidateUnsavable(ctx);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                if (t.RunState is RunExecveAfterSiblingExitStop r && r.Image.MemoryManager is { } rmm)
                {
                    Errors.Errno err = rmm.InvalidateUnsavable(ctx);
                    if (err != Errors.Errno.NOERRNO)
                    {
                        return err;
                    }
                }
            }
        }
        finally
        {
            Tasks.Mu.RUnlock();
        }
        return Errors.Errno.NOERRNO;
    }
}
