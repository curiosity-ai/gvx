// Port of Kernel.LoadFrom, loadMemoryFiles, loadPrivateMemoryFiles, and
// AsyncMFLoader (pkg/sentry/kernel/kernel.go and kernel_restore.go): the
// restore of a checkpoint.

using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.StateModel;
using Gvx.State;
using StateT = Gvx.State.State;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>
    /// Loads a checkpoint that SaveTo (Go or C#) wrote into this kernel, which
    /// holds only its platform and main MemoryFile (Go: LoadFrom without an
    /// async MemoryFile loader or filesystem bundles). scheduler, if not
    /// null, schedules the restored Timekeeper's timers, as
    /// Timekeeper.TimerScheduler does for a booted kernel. networkArgs
    /// configures a restored root network stack after its NICs are reset.
    /// </summary>
    /// <remarks>Precondition: the kernel is not in use. Start runs the restored tasks.</remarks>
    public void LoadFrom(IContext ctx, Stream r, Time.IClocks clocks, Ktime.ITimerScheduler? scheduler = null, Inet.INetworkArgs? networkArgs = null) =>
        LoadFrom(ctx, r, null, clocks, scheduler, networkArgs);

    /// <summary>
    /// Loads a checkpoint (Go: LoadFrom). With asyncMFLoader, the memory
    /// files come from its pages files rather than from r, and the caller
    /// calls its KickoffPrivate after the load.
    /// </summary>
    /// <remarks>Precondition: the kernel is not in use.</remarks>
    public void LoadFrom(IContext ctx, Stream r, AsyncMFLoader? asyncMFLoader, Time.IClocks clocks, Ktime.ITimerScheduler? scheduler, Inet.INetworkArgs? networkArgs)
    {
        // Load the saved CPUID feature set, and check it before the kernel,
        // so that a CPUID mismatch error has priority over floating point
        // state restore errors.
        var fsModel = new StateModel.Cpuid.FeatureSet();
        StateT.Load(r, fsModel);
        var fs = Gvx.Cpuid.Amd64.FeatureSet.FromState(fsModel.Function.Span, fsModel.hwCap.hwCap1, fsModel.hwCap.hwCap2);
        if (fs.CheckHostCompatible() is { } incompatible)
        {
            throw incompatible;
        }
        FeatureSetAmd64 = fs;

        var km = new StateModel.Sentry.Kernel.Kernel();
        StateT.Load(r, km);
        var loader = new ModelLoader(ctx);
        FromModel(loader, km, scheduler);
        loader.Complete();

        if (asyncMFLoader is null)
        {
            try
            {
                LoadMemoryFiles(ctx, r);
            }
            catch (StateException e)
            {
                throw new StateException($"failed to load memory files: {e.Message}");
            }
        }
        else if (asyncMFLoader.WaitMainMFStart() is { } merr)
        {
            throw new StateException($"main MF start failed: {merr.Message}");
        }

        TimekeeperField!.SetClocks(clocks, _vdsoParams!);

        if (_rootNetworkNamespace?.Stack() is { } s)
        {
            if (networkArgs is null)
            {
                throw new StateException("network configuration cannot be nil during restore");
            }
            s.ResetConfig();
            Errors.Errno nerr = networkArgs.ConfigureNetwork(s);
            if (nerr != Errors.Errno.NOERRNO)
            {
                throw new StateException($"configuring network: {nerr}");
            }
            s.Restore();
        }

        Errors.Errno err = _vfs.CompleteRestore(ctx);
        if (err != Errors.Errno.NOERRNO)
        {
            throw new StateException($"vfs.CompleteRestore() failed: {err}");
        }
    }

    // Go: loadMemoryFiles, without split filesystem checkpoints.
    private void LoadMemoryFiles(IContext ctx, Stream r)
    {
        var opts = new Pgalloc.LoadOpts();
        try
        {
            _mf!.LoadFrom(ctx, r, opts);
        }
        catch (StateException e)
        {
            throw new StateException($"failed to load main MemoryFile: {e.Message}");
        }
        try
        {
            LoadPrivateMemoryFiles(ctx, r, Pgalloc.MemoryFile.MemoryFileMapFromContext(ctx), opts);
        }
        catch (StateException e)
        {
            throw new StateException($"failed to load private MemoryFiles: {e.Message}");
        }
    }

    // The key of the filesystem-checkpointed MemoryFile IDs in a context
    // (Go: CtxFSRestore).
    private static readonly object s_ctxFSRestore = new();

    /// <summary>
    /// Returns ctx with the IDs of the private MemoryFiles that a split
    /// filesystem checkpoint restores (Go: WithFSRestore).
    /// </summary>
    public static IContext WithFSRestore(IContext ctx, HashSet<Checkpoint.ResourceID> mfs) => Context.WithValue(ctx, s_ctxFSRestore, mfs);

    /// <summary>The IDs WithFSRestore stored, or null (Go: FSCheckpointedMemoryFilesFromContext).</summary>
    public static HashSet<Checkpoint.ResourceID>? FSCheckpointedMemoryFilesFromContext(IContext? ctx) =>
        ctx?.Value(s_ctxFSRestore) as HashSet<Checkpoint.ResourceID>;

    // Go: loadPrivateMemoryFiles: reads the owners, then loads each private
    // MemoryFile of mfmap in their order. The same opts carry the pages file
    // offset across loads. With a split filesystem restore, the MemoryFiles
    // of filesystem checkpoints are already loaded.
    internal static void LoadPrivateMemoryFiles(IContext ctx, Stream r, Dictionary<Checkpoint.ResourceID, Pgalloc.MemoryFile>? mfmap, Pgalloc.LoadOpts opts)
    {
        var meta = new StateModel.Sentry.Kernel.PrivateMemoryFileMetadata();
        StateT.Load(r, meta);
        if (FSCheckpointedMemoryFilesFromContext(ctx) is { } fsCheckpointed)
        {
            LoadSplitPrivateMemoryFiles(ctx, r, mfmap, fsCheckpointed, meta, opts);
            return;
        }
        int configured = mfmap?.Count ?? 0;
        if (configured != meta.owners.Length)
        {
            throw new StateException($"inconsistent private memory files on restore: {meta.owners.Length} saved, {configured} configured");
        }
        foreach (StateModel.Sentry.Checkpoint.ResourceID owner in meta.owners.Span)
        {
            var id = new Checkpoint.ResourceID(ModelLoader.Str(owner.ContainerName), ModelLoader.Str(owner.Path));
            if (!mfmap!.TryGetValue(id, out Pgalloc.MemoryFile? mf))
            {
                throw new StateException($"saved private memory file for {GoText.Quote(id.ToString())} was not configured on restore");
            }
            try
            {
                mf.LoadFrom(ctx, r, opts);
            }
            catch (StateException e)
            {
                throw new StateException($"failed to load MemoryFile fsID {GoText.Quote(id.ToString())}: {e.Message}");
            }
        }
    }
}

public sealed partial class Kernel
{
    // Go: the split branch of loadPrivateMemoryFiles.
    private static void LoadSplitPrivateMemoryFiles(IContext ctx, Stream r, Dictionary<Checkpoint.ResourceID, Pgalloc.MemoryFile>? mfmap, HashSet<Checkpoint.ResourceID> fsCheckpointed, StateModel.Sentry.Kernel.PrivateMemoryFileMetadata meta, Pgalloc.LoadOpts opts)
    {
        var owners = new List<Checkpoint.ResourceID>();
        foreach (StateModel.Sentry.Checkpoint.ResourceID owner in meta.owners.Span)
        {
            owners.Add(new Checkpoint.ResourceID(ModelLoader.Str(owner.ContainerName), ModelLoader.Str(owner.Path)));
        }
        if (mfmap is not null)
        {
            foreach (Checkpoint.ResourceID id in mfmap.Keys)
            {
                bool inFS = fsCheckpointed.Contains(id);
                bool inSentry = owners.Contains(id);
                if (!inFS && !inSentry)
                {
                    throw new StateException($"private memory file {GoText.Quote(id.ToString())} was neither in FS checkpoint nor in Sentry checkpoint");
                }
                if (inFS && inSentry)
                {
                    throw new StateException($"private memory file {GoText.Quote(id.ToString())} was present in both FS checkpoint and Sentry checkpoint");
                }
            }
        }
        foreach (Checkpoint.ResourceID id in owners)
        {
            if (mfmap is null || !mfmap.TryGetValue(id, out Pgalloc.MemoryFile? mf))
            {
                throw new StateException($"saved private memory file for {GoText.Quote(id.ToString())} was not configured on restore");
            }
            try
            {
                mf.LoadFrom(ctx, r, opts);
            }
            catch (StateException e)
            {
                throw new StateException($"failed to load MemoryFile fsID {GoText.Quote(id.ToString())} from Sentry state: {e.Message}");
            }
        }
    }
}

/// <summary>
/// Loads the MemoryFiles from separate pages metadata and pages files (Go:
/// AsyncMFLoader). Go loads them on a background goroutine; the port loads
/// the main MemoryFile when the loader is created and the private ones in
/// KickoffPrivate.
/// </summary>
public sealed class AsyncMFLoader
{
    private readonly Stream _pagesMetadata;
    private readonly Pgalloc.AsyncPagesFileLoad? _apfl;
    private readonly Pgalloc.LoadOpts _opts = new();
    private Exception? _mainMetadataErr;
    private Exception? _metadataErr;
    private Exception? _loadErr;
    private bool _kickedOff;

    /// <summary>
    /// Creates the loader, which owns pagesMetadata and pagesFile, and loads
    /// the main MemoryFile (Go: NewAsyncMFLoader).
    /// </summary>
    public AsyncMFLoader(IContext ctx, Stream pagesMetadata, IAsyncReader pagesFile, Pgalloc.MemoryFile mainMF)
    {
        _pagesMetadata = pagesMetadata;
        try
        {
            _apfl = Pgalloc.AsyncPagesFileLoad.Start(pagesFile, e => _loadErr = e);
        }
        catch (IOException e)
        {
            _mainMetadataErr = _metadataErr = e;
            Log.Warningf($"Failed to start async page loading: {e.Message}");
            Finish();
            return;
        }
        _opts.PagesFile = _apfl;
        Log.Infof($"Loading metadata for main MemoryFile");
        try
        {
            mainMF.LoadFrom(ctx, pagesMetadata, _opts);
        }
        catch (Exception e) when (e is StateException or IOException)
        {
            _mainMetadataErr = _metadataErr = e;
            Log.Warningf($"Failed to load main MemoryFile: {e.Message}");
            Finish();
        }
    }

    /// <summary>Loads the private MemoryFiles of mfmap (Go: KickoffPrivate).</summary>
    public void KickoffPrivate(IContext ctx, Dictionary<Checkpoint.ResourceID, Pgalloc.MemoryFile>? mfmap)
    {
        if (_kickedOff || _mainMetadataErr is not null)
        {
            return;
        }
        _kickedOff = true;
        Log.Infof($"Loading metadata for {mfmap?.Count ?? 0} private MemoryFiles");
        try
        {
            Kernel.LoadPrivateMemoryFiles(ctx, _pagesMetadata, mfmap, _opts);
            Log.Infof($"All MemoryFile metadata has been loaded");
        }
        catch (Exception e) when (e is StateException or IOException)
        {
            _metadataErr = e;
            Log.Warningf($"Failed to load private MemoryFiles: {e.Message}");
        }
        Finish();
    }

    private void Finish()
    {
        _apfl?.MemoryFilesDone();
        try
        {
            _pagesMetadata.Dispose();
        }
        catch (IOException)
        {
        }
    }

    /// <summary>Allows full I/O parallelism (Go: Unthrottle).</summary>
    public void Unthrottle() => _apfl?.Unthrottle();

    /// <summary>The main MemoryFile load error, or null (Go: WaitMainMFStart).</summary>
    public Exception? WaitMainMFStart() => _mainMetadataErr;

    /// <summary>The metadata load error, or null (Go: WaitMetadata).</summary>
    public Exception? WaitMetadata() => _metadataErr;

    /// <summary>The first load error, or null (Go: Wait).</summary>
    public Exception? Wait() => WaitMetadata() ?? _loadErr;
}
