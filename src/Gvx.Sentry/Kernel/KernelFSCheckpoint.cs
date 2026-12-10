// Port of pkg/sentry/kernel/fscheckpoint.go: Kernel.FSSave, fsSaveLocked,
// the filesystem checkpoint options, path matching, and the FSSave
// waiters.

using Gvx.Abi;
using Gvx.Proto;
using Gvx.State;
using Gvx.Sentry.Fscheckpoint;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.State.Stateio;
using CheckpointID = Gvx.Sentry.Checkpoint.ResourceID;
using Fspb = Gvx.Sentry.Fscheckpoint.Proto;
using MemoryFileT = Gvx.Sentry.Pgalloc.MemoryFile;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Kernel;

/// <summary>Options of Kernel.FSSave (Go FSSaveOpts).</summary>
public sealed class FSSaveOpts : IDisposable
{
    /// <summary>The runsc version recorded in each manifest.</summary>
    public string RunscVersion { get; set; } = "";

    /// <summary>Whether every process exits with status 0 before FSSave returns.</summary>
    public bool ExitAfterSaving { get; set; }

    /// <summary>The bundles to save, each to its own set of files.</summary>
    public List<FSSaveBundle> Bundles { get; } = [];

    /// <summary>Closes every file of every bundle (Go Close).</summary>
    public void Dispose()
    {
        foreach (FSSaveBundle b in Bundles)
        {
            b.Dispose();
        }
    }
}

/// <summary>The files and targets of one filesystem checkpoint bundle (Go FSSaveBundle).</summary>
public sealed class FSSaveBundle : IDisposable
{
    /// <summary>The manifest file.</summary>
    public Stream? ManifestFile { get; set; }

    /// <summary>The multi-tar file.</summary>
    public Stream? MultiTarFile { get; set; }

    /// <summary>The pages metadata file.</summary>
    public Stream? PagesMetadataFile { get; set; }

    /// <summary>The pages file.</summary>
    public IAsyncWriter? PagesFile { get; set; }

    /// <summary>The paths to save; empty means "/" in every container.</summary>
    public List<CheckpointID> Paths { get; set; } = [];

    /// <summary>Closes the bundle's files (Go Close).</summary>
    public void Dispose()
    {
        ManifestFile?.Dispose();
        ManifestFile = null;
        MultiTarFile?.Dispose();
        MultiTarFile = null;
        PagesMetadataFile?.Dispose();
        PagesMetadataFile = null;
        PagesFile?.Close();
        PagesFile = null;
    }
}

public sealed partial class Kernel
{
    private readonly System.Threading.Lock _fsSaveMu = new();
    private List<TaskCompletionSource<Exception?>> _fsSaveWaiters = [];

    // Go: fsCheckpointMatchContext.
    private sealed class FSCheckpointMatchContext
    {
        public required HashSet<CheckpointID> PathsMap;
        public required HashSet<CheckpointID> TmpfsResourceIDs;
    }

    /// <summary>
    /// Saves a filesystem checkpoint of each bundle (Go FSSave). It owns the
    /// files of opts and closes them. Throws with Go's error text.
    /// </summary>
    public void FSSave(IContext ctx, FSSaveOpts opts)
    {
        Exception? err = null;
        try
        {
            Pause();
            try
            {
                QuiescePausedAnd(ctx, () =>
                {
                    for (int i = 0; i < opts.Bundles.Count; i++)
                    {
                        try
                        {
                            FSSaveLocked(ctx, opts.Bundles[i], opts.RunscVersion, null, null);
                        }
                        catch (Exception e) when (e is IOException or StateException)
                        {
                            throw new IOException($"bundle {i}: {e.Message}", e);
                        }
                    }
                });
            }
            finally
            {
                if (opts.ExitAfterSaving)
                {
                    // Consistent with sentry/state.SaveOpts.Save.
                    Kill(Linux.WaitStatusExit(0));
                }
                Unpause();
            }
        }
        catch (Exception e)
        {
            err = e;
            opts.Dispose();
            throw;
        }
        finally
        {
            SignalAllFSSaveWaiters(err);
        }
    }

    private FSCheckpointMatchContext NewFSCheckpointMatchContext(IContext ctx, List<CheckpointID> paths)
    {
        if (paths.Count == 0)
        {
            paths = [new CheckpointID("", "/")];
        }
        var tmpfsIDs = new HashSet<CheckpointID>();
        List<VfsFilesystem> fss = VFS().GetFilesystems();
        try
        {
            foreach (VfsFilesystem fs in fss)
            {
                if (Fsimpl.Tmpfs.FSCheckpoint.MemoryFileOf(fs) is { } mf && mf.ResourceID() is { } rid && rid.Ok())
                {
                    tmpfsIDs.Add(rid);
                }
            }
        }
        finally
        {
            foreach (VfsFilesystem fs in fss)
            {
                fs.DecRef(ctx);
            }
        }
        return new FSCheckpointMatchContext { PathsMap = [.. paths], TmpfsResourceIDs = tmpfsIDs };
    }

    // Go: fsSaveLocked. Preconditions: the kernel is paused and quiesced.
    private void FSSaveLocked(IContext ctx, FSSaveBundle bundle, string runscVersion, Dictionary<CheckpointID, MemoryFileT>? mfsToSave, FSCheckpointMatchContext? matchCtx)
    {
        matchCtx ??= NewFSCheckpointMatchContext(ctx, bundle.Paths);
        HashSet<CheckpointID> pathsMap = matchCtx.PathsMap;
        HashSet<CheckpointID> tmpfsIDs = matchCtx.TmpfsResourceIDs;
        List<VfsFilesystem> fss = VFS().GetFilesystems();
        var matchedPaths = new HashSet<CheckpointID>();
        Exception? asyncErr = null;
        AsyncPagesFileSave apfs;
        IAsyncWriter pagesFile = bundle.PagesFile!;
        bundle.PagesFile = null;
        try
        {
            apfs = AsyncPagesFileSave.Start(pagesFile, e => asyncErr = e);
        }
        catch (IOException e)
        {
            foreach (VfsFilesystem fs in fss)
            {
                fs.DecRef(ctx);
            }
            throw new IOException($"failed to start async page saving: {e.Message}", e);
        }
        bool apfsDone = false;
        try
        {
            var mfOpts = new SaveOpts { PagesFile = apfs };
            var manifest = new Fspb.Manifest
            {
                Version = 1,
                RunscVersion = runscVersion,
                PageSize = HostArch.PageSize,
                Endian = HostArch.EndianString(),
            };
            var resourceIDs = new Dictionary<CheckpointID, (VfsFilesystem Fs, MemoryFileT Mf)>();
            var multiTar = new CountingStream(bundle.MultiTarFile!);
            var pagesMetadata = new CountingStream(bundle.PagesMetadataFile!);
            ulong prevTarOffset = 0, prevPagesMetadataOffset = 0, prevPagesOffset = 0;
            // Go walks the filesystems in map order; the port walks them in
            // registration order, one of Go's orders.
            foreach (VfsFilesystem fs in fss)
            {
                MemoryFileT? mf = Fsimpl.Tmpfs.FSCheckpoint.MemoryFileOf(fs);
                if (mf is null)
                {
                    continue;
                }
                CheckpointID resourceID = mf.ResourceID();
                // Tmpfs filesystems on the main MemoryFile have no ResourceID
                // and are not checkpointed.
                if (!resourceID.Ok())
                {
                    continue;
                }
                tmpfsIDs.Add(resourceID);
                if (!MatchesPaths(resourceID, pathsMap, isTmpfs: true))
                {
                    continue;
                }
                UpdateMatchedPath(resourceID, pathsMap, matchedPaths);
                if (resourceIDs.ContainsKey(resourceID))
                {
                    throw new IOException($"pgalloc.MemoryFile restore ID {GoText.Quote(resourceID.ToString())} is used by two tmpfs filesystems");
                }
                resourceIDs[resourceID] = (fs, mf);
                try
                {
                    mf.SaveTo(ctx, pagesMetadata, mfOpts);
                }
                catch (Exception e) when (e is IOException or StateException)
                {
                    throw new IOException($"failed to save MemoryFile with resourceID {resourceID}: {e.Message}", e);
                }
                manifest.MemoryFiles.Add(new Fspb.MemoryFile
                {
                    ResourceId = ToProtoResourceID(resourceID),
                    PagesMetadataStart = prevPagesMetadataOffset,
                    PagesMetadataEnd = pagesMetadata.Count,
                    PagesStart = prevPagesOffset,
                });
                prevPagesMetadataOffset = pagesMetadata.Count;
                prevPagesOffset = apfs.PagesFileOffset();
                try
                {
                    Fsimpl.Tmpfs.FSCheckpoint.Write(ctx, fs, multiTar);
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to write tmpfs with resourceID {resourceID} to multi-tar file: {e.Message}", e);
                }
                manifest.Tmpfs.Add(new Fspb.Tmpfs
                {
                    ResourceId = ToProtoResourceID(resourceID),
                    TarStart = prevTarOffset,
                    TarEnd = multiTar.Count,
                });
                prevTarOffset = multiTar.Count;
            }
            if (resourceIDs.Count == 0)
            {
                throw new IOException("no checkpointable filesystems");
            }
            foreach (CheckpointID p in pathsMap)
            {
                if (!matchedPaths.Contains(p) && p.Path != Fscheckpoint.Fscheckpoint.AllTmpfsPath)
                {
                    Log.Warningf($"Filesystem checkpoint target path {p} did not match any filesystem");
                }
            }
            apfsDone = true;
            apfs.MemoryFilesDone();

            // Every private MemoryFile left out of the Sentry checkpoint must
            // be in this filesystem checkpoint.
            if (mfsToSave is not null)
            {
                foreach (CheckpointID id in mfsToSave.Keys)
                {
                    if (MatchesPaths(id, pathsMap, tmpfsIDs.Contains(id)) && !resourceIDs.ContainsKey(id))
                    {
                        throw new IOException($"private MemoryFile {GoText.Quote(id.ToString())} was excluded from sentry checkpoint but not saved in filesystem checkpoint");
                    }
                }
            }

            byte[] manifestBytes = manifest.ToDeterministicByteArray();
            try
            {
                bundle.ManifestFile!.Write(manifestBytes);
            }
            catch (IOException e)
            {
                throw new IOException($"failed to write manifest: {e.Message}", e);
            }
            CloseOwned(bundle.ManifestFile!, "manifest file");
            bundle.ManifestFile = null;
            CloseOwned(bundle.MultiTarFile!, "multi-tar file");
            bundle.MultiTarFile = null;
            CloseOwned(bundle.PagesMetadataFile!, "pages metadata file");
            bundle.PagesMetadataFile = null;
            if (asyncErr is not null)
            {
                throw new IOException($"failed to save MemoryFile pages: {asyncErr.Message}", asyncErr);
            }
        }
        finally
        {
            if (!apfsDone)
            {
                apfs.MemoryFilesDone();
            }
            foreach (VfsFilesystem fs in fss)
            {
                fs.DecRef(ctx);
            }
        }
    }

    private static void CloseOwned(Stream s, string what)
    {
        try
        {
            s.Dispose();
        }
        catch (IOException e)
        {
            throw new IOException($"failed to close {what}: {e.Message}", e);
        }
    }

    /// <summary>Waits for the next FSSave to finish and returns its error (Go WaitForFSSave).</summary>
    public Exception? WaitForFSSave()
    {
        var c = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_fsSaveMu)
        {
            _fsSaveWaiters.Add(c);
        }
        return c.Task.GetAwaiter().GetResult();
    }

    /// <summary>Wakes every FSSave waiter with err (Go SignalAllFSSaveWaiters).</summary>
    public void SignalAllFSSaveWaiters(Exception? err)
    {
        List<TaskCompletionSource<Exception?>> ws;
        lock (_fsSaveMu)
        {
            ws = _fsSaveWaiters;
            _fsSaveWaiters = [];
        }
        foreach (TaskCompletionSource<Exception?> c in ws)
        {
            c.TrySetResult(err);
        }
    }

    private static Fspb.ResourceID ToProtoResourceID(CheckpointID id) => new() { ContainerName = id.ContainerName ?? "", Path = id.Path ?? "" };

    // Go: matchesPaths.
    private static bool MatchesPaths(CheckpointID id, HashSet<CheckpointID> paths, bool isTmpfs) =>
        isTmpfs && (paths.Contains(id)
            || paths.Contains(new CheckpointID("", id.Path))
            || paths.Contains(new CheckpointID(id.ContainerName, Fscheckpoint.Fscheckpoint.AllTmpfsPath))
            || paths.Contains(new CheckpointID("", Fscheckpoint.Fscheckpoint.AllTmpfsPath)));

    // Go: updateMatchedPath.
    private static void UpdateMatchedPath(CheckpointID id, HashSet<CheckpointID> paths, HashSet<CheckpointID> matched)
    {
        foreach (CheckpointID c in (ReadOnlySpan<CheckpointID>)[id, new CheckpointID("", id.Path), new CheckpointID(id.ContainerName, Fscheckpoint.Fscheckpoint.AllTmpfsPath), new CheckpointID("", Fscheckpoint.Fscheckpoint.AllTmpfsPath)])
        {
            if (paths.Contains(c))
            {
                matched.Add(c);
            }
        }
    }

    // Go: filterMFsToSave. Returns null when every private MemoryFile goes
    // to a filesystem checkpoint.
    private static Dictionary<CheckpointID, MemoryFileT>? FilterMFsToSave(Dictionary<CheckpointID, MemoryFileT> mfsToSave, List<FSCheckpointMatchContext> matchCtxs)
    {
        var actual = new Dictionary<CheckpointID, MemoryFileT>();
        foreach ((CheckpointID id, MemoryFileT mf) in mfsToSave)
        {
            bool matched = false;
            foreach (FSCheckpointMatchContext m in matchCtxs)
            {
                if (MatchesPaths(id, m.PathsMap, m.TmpfsResourceIDs.Contains(id)))
                {
                    matched = true;
                    break;
                }
            }
            if (!matched)
            {
                actual[id] = mf;
            }
        }
        return actual.Count == 0 ? null : actual;
    }

    // Go: countingWriter.
    private sealed class CountingStream(Stream w) : Stream
    {
        public ulong Count { get; private set; }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            w.Write(buffer);
            Count += (ulong)buffer.Length;
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Flush() => w.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
