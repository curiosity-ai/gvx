// Port of runsc/boot/fscheckpoint.go: Loader.FSSave, the conversion of
// FSSaveArgs to kernel.FSSaveOpts, and the restore of filesystems from
// filesystem checkpoints (fsRestore, memoryFileLoadArgs, tmpfsSourceTar,
// and wait).
//
// Go reads the pages metadata and multi-tar files on goroutines and loads
// pages asynchronously. The port reads both files on background threads
// and loads pages synchronously inside MemoryFile.LoadFrom, which then runs
// the load's DoneCallback.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.State.Stateio;
using Gvx.Unet;
using Gvx.Urpc;
using UrpcClient = Gvx.Urpc.Client;
using AsyncFileClient = Gvx.Sentry.State.Stateipc.AsyncFileClient;
using CheckpointFilesPkg = Gvx.Sentry.State.CheckpointFiles;
using FsBundle = Gvx.Sentry.Fscheckpoint.Bundle;
using FscheckpointPkg = Gvx.Sentry.Fscheckpoint.Fscheckpoint;
using FsManifest = Gvx.Sentry.Fscheckpoint.Manifest;
using FsMemoryFile = Gvx.Sentry.Fscheckpoint.MemoryFile;
using FsTmpfs = Gvx.Sentry.Fscheckpoint.Tmpfs;
using Fspb = Gvx.Sentry.Fscheckpoint.Proto;
using HostFD = Gvx.Fd.FD;
using KFSSaveOpts = Gvx.Sentry.Kernel.FSSaveOpts;
using PgMemoryFile = Gvx.Sentry.Pgalloc.MemoryFile;
using SentryapiPkg = Gvx.Runsc.Boot.Sentryapi.Sentryapi;
using UnetSocket = Gvx.Unet.Socket;
using BufWriterStream = Gvx.Sentry.Control.StateControl.BufWriterStream;

namespace Gvx.Runsc.Boot;

public sealed partial class Loader
{
    // Go: fsSaveFDs and fsSaveCheckpointGofer, guarded by Mu.
    internal List<HostFD>? FsSaveFDs;
    internal bool FsSaveCheckpointGofer;

    // Go: fsRestore.
    internal FsRestore? FsRestore;

    /// <summary>
    /// Saves a filesystem checkpoint that the workload triggered through
    /// /proc/gvisor/fscheckpoint (Go: FSSave). Returns the error, or null.
    /// </summary>
    public Exception? FSSave()
    {
        List<HostFD>? fsSaveFDs;
        bool useCheckpointGofer;
        lock (Mu)
        {
            fsSaveFDs = FsSaveFDs;
            FsSaveFDs = null;
            useCheckpointGofer = FsSaveCheckpointGofer;
        }
        if (fsSaveFDs is null || fsSaveFDs.Count == 0)
        {
            return new LinuxErrorException(Errno.ENXIO);
        }
        var args = new FSSaveArgs { UseCheckpointGofer = useCheckpointGofer };
        args.Files = new Microsoft.Win32.SafeHandles.SafeFileHandle[fsSaveFDs.Count];
        for (int i = 0; i < fsSaveFDs.Count; i++)
        {
            args.Files[i] = new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)fsSaveFDs[i].Release(), ownsHandle: true);
        }
        try
        {
            List<FsBundle>? bundles;
            try
            {
                bundles = FscheckpointPkg.ParseBundles(SentryapiPkg.GetAnnotationFSCheckpointPaths(Root.Spec));
            }
            catch (FormatException e)
            {
                var perr = new InvalidOperationException($"parsing {SentryapiPkg.AnnotationFSCheckpointPaths} annotation: {e.Message}", e);
                K.SignalAllFSSaveWaiters(perr);
                return perr;
            }
            args.Paths = bundles?.ToArray();
            KFSSaveOpts opts;
            try
            {
                opts = ConvertToKernelFSSaveOpts(args);
            }
            catch (InvalidOperationException e)
            {
                K.SignalAllFSSaveWaiters(e);
                return e;
            }
            try
            {
                K.FSSave(Gvx.Context.Background(), opts);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                return e;
            }
            return null;
        }
        finally
        {
            args.Close();
        }
    }

    /// <summary>
    /// Converts the arguments of a filesystem save to kernel options (Go:
    /// convertToKernelFSSaveOpts). The options hold duplicates of the
    /// payload's files. Throws with Go's error text.
    /// </summary>
    internal static KFSSaveOpts ConvertToKernelFSSaveOpts(FSSaveArgs args)
    {
        IReadOnlyList<FsBundle> bundles = args.Paths is { Length: > 0 } p ? p : [new FsBundle()];
        var opts = new KFSSaveOpts
        {
            RunscVersion = Gvx.Runsc.Version.Version.Get(),
            ExitAfterSaving = args.ExitAfterSaving,
        };
        foreach (FsBundle b in bundles)
        {
            opts.Bundles.Add(new FSSaveBundle { Paths = [.. b.Paths ?? []] });
        }
        try
        {
            SetKernelFSSaveOptsFiles(args, bundles, opts);
        }
        catch
        {
            opts.Dispose();
            throw;
        }
        return opts;
    }

    // Go: setKernelFSSaveOptsFiles.
    private static void SetKernelFSSaveOptsFiles(FSSaveArgs args, IReadOnlyList<FsBundle> bundles, KFSSaveOpts opts)
    {
        if (args.UseCheckpointGofer)
        {
            SetKernelFSSaveOptsFilesForCheckpointGofer(args, bundles, opts);
            return;
        }
        int got = args.Files?.Length ?? 0;
        if (got != 4 * bundles.Count)
        {
            throw new InvalidOperationException($"got {got} files, want {4 * bundles.Count}");
        }
        for (int i = 0; i < opts.Bundles.Count; i++)
        {
            FSSaveBundle bundle = opts.Bundles[i];
            int offset = 4 * i;
            bundle.ManifestFile = new BufioWriteCloser(new Gvx.Fd.FDStream(DupPayloadFD(args, offset)));
            bundle.MultiTarFile = new BufioWriteCloser(new Gvx.Fd.FDStream(DupPayloadFD(args, offset + 1)));
            bundle.PagesMetadataFile = new BufioWriteCloser(new Gvx.Fd.FDStream(DupPayloadFD(args, offset + 2)));
            bundle.PagesFile = PagesFile.NewFDWriterDefault((int)DupPayloadFD(args, offset + 3).Release());
        }
    }

    // Go: args.ReleaseFD(i), which duplicates the payload's file.
    private static HostFD DupPayloadFD(FilePayload args, int i)
    {
        Errno err = HostFD.NewFromFile(args.Files![i], out HostFD dup);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(LinuxErr.HostMessage(err));
        }
        return dup;
    }

    // Go: setKernelFSSaveOptsFilesForCheckpointGofer.
    private static void SetKernelFSSaveOptsFilesForCheckpointGofer(FSSaveArgs args, IReadOnlyList<FsBundle> bundles, KFSSaveOpts opts)
    {
        if (FscheckpointPkg.HasPrefixes(bundles))
        {
            throw new InvalidOperationException("multi-bundle or prefixed filesystem checkpoint is not supported with checkpoint gofer");
        }
        HostFD dup;
        try
        {
            dup = DupPayloadFD(args, 0);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to dup checkpoint gofer client FD: {e.Message}", e);
        }
        AsyncFileClient afc = NewAsyncFileClient((int)dup.Release());
        try
        {
            Stream manifestFile = OpenGoferWriter(afc, CheckpointFilesPkg.FSCheckpointManifestFileName, "manifest file", 2 << 20);
            var opened = new List<IDisposable> { manifestFile };
            try
            {
                Stream multiTarFile = OpenGoferWriter(afc, CheckpointFilesPkg.FSCheckpointMultiTarFileName, "multi-tar file", 8 << 20);
                opened.Add(multiTarFile);
                Stream pagesMetadataFile = OpenGoferWriter(afc, CheckpointFilesPkg.PagesMetadataFileName, "pages metadata file", 8 << 20);
                opened.Add(pagesMetadataFile);
                IAsyncWriter pagesFile;
                try
                {
                    pagesFile = afc.OpenWrite(CheckpointFilesPkg.PagesFileName);
                }
                catch (StateioException e)
                {
                    throw new InvalidOperationException($"failed to open pages file: {e.Message}", e);
                }
                opened.Clear();
                // opts.Bundles holds one unprefixed bundle.
                FSSaveBundle bundle = opts.Bundles[0];
                bundle.ManifestFile = manifestFile;
                bundle.MultiTarFile = multiTarFile;
                bundle.PagesMetadataFile = pagesMetadataFile;
                bundle.PagesFile = pagesFile;
            }
            finally
            {
                foreach (IDisposable d in opened)
                {
                    d.Dispose();
                }
            }
        }
        finally
        {
            afc.DecRef();
        }
    }

    // Creates a stateipc client over a checkpoint gofer socket that it owns.
    private static AsyncFileClient NewAsyncFileClient(int clientFD)
    {
        if (UnetSocket.NewSocket(clientFD, out UnetSocket? clientSock) is var serr && serr != Errno.NOERRNO)
        {
            Posix.Close(clientFD);
            throw new InvalidOperationException($"failed to create unet.Socket for checkpoint gofer client FD: {serr.Message()}");
        }
        try
        {
            return AsyncFileClient.New(new UrpcClient(clientSock!));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to create stateipc client: {e.Message}", e);
        }
    }

    private static Stream OpenGoferWriter(AsyncFileClient afc, string name, string desc, long size)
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
            return new BufWriterStream(BufWriter.New(aw, size));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to buffer {desc}: {e.Message}", e);
        }
    }

    private static Stream OpenGoferReader(AsyncFileClient afc, string name, string desc, long size)
    {
        IAsyncReader ar;
        try
        {
            ar = afc.OpenRead(name);
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to open {desc}: {e.Message}", e);
        }
        try
        {
            return new BufReaderStream(BufReader.New(ar, size));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to buffer {desc}: {e.Message}", e);
        }
    }

    /// <summary>
    /// Builds the restore options from the boot arguments (Go:
    /// makeFSRestoreOpts). It takes the descriptors of args.
    /// </summary>
    internal static List<FsRestoreOpts> MakeFSRestoreOpts(LoaderArgs args, long numCPU)
    {
        if (args.FSRestoreCheckpointGofer)
        {
            return [MakeFSRestoreOptsForCheckpointGofer(args)];
        }
        return MakeFSRestoreOptsForLocalCheckpoint(args.FSRestoreFDs, numCPU);
    }

    // Go: makeFSRestoreOptsForLocalCheckpoint.
    internal static List<FsRestoreOpts> MakeFSRestoreOptsForLocalCheckpoint(HostFD[] fds, long numCPU)
    {
        if (fds.Length == 0 || fds.Length % 4 != 0)
        {
            throw new InvalidOperationException($"got {fds.Length} files in -fs-restore-fds, want a positive multiple of 4");
        }
        var opts = new List<FsRestoreOpts>(fds.Length / 4);
        for (int i = 0; i < fds.Length / 4; i++)
        {
            int offset = 4 * i;
            opts.Add(new FsRestoreOpts
            {
                ManifestFile = new BufioReadCloser(new Gvx.Fd.FDStream(fds[offset])),
                MultiTarFile = new BufioReadCloser(new Gvx.Fd.FDStream(fds[offset + 1])),
                PagesMetadataFile = new BufioReadCloser(new Gvx.Fd.FDStream(fds[offset + 2])),
                PagesFile = PagesFile.NewFDReaderDefault((int)fds[offset + 3].Release(), (int)numCPU),
            });
        }
        return opts;
    }

    // Go: makeFSRestoreOptsForCheckpointGofer.
    private static FsRestoreOpts MakeFSRestoreOptsForCheckpointGofer(LoaderArgs args)
    {
        if (args.FSRestoreFDs.Length != 1)
        {
            throw new InvalidOperationException($"got {args.FSRestoreFDs.Length} files in -fs-restore-fds, want 1");
        }
        AsyncFileClient afc = NewAsyncFileClient((int)args.FSRestoreFDs[0].Release());
        try
        {
            Stream manifestFile = OpenGoferReader(afc, CheckpointFilesPkg.FSCheckpointManifestFileName, "manifest file", 2 << 20);
            var opened = new List<IDisposable> { manifestFile };
            try
            {
                Stream multiTarFile = OpenGoferReader(afc, CheckpointFilesPkg.FSCheckpointMultiTarFileName, "multi-tar file", 8 << 20);
                opened.Add(multiTarFile);
                Stream pagesMetadataFile = OpenGoferReader(afc, CheckpointFilesPkg.PagesMetadataFileName, "pages metadata file", 8 << 20);
                opened.Add(pagesMetadataFile);
                IAsyncReader pagesFile;
                try
                {
                    pagesFile = afc.OpenRead(CheckpointFilesPkg.PagesFileName);
                }
                catch (StateioException e)
                {
                    throw new InvalidOperationException($"failed to open pages file: {e.Message}", e);
                }
                opened.Clear();
                return new FsRestoreOpts
                {
                    ManifestFile = manifestFile,
                    MultiTarFile = multiTarFile,
                    PagesMetadataFile = pagesMetadataFile,
                    PagesFile = pagesFile,
                };
            }
            finally
            {
                foreach (IDisposable d in opened)
                {
                    d.Dispose();
                }
            }
        }
        finally
        {
            afc.DecRef();
        }
    }
}

/// <summary>The files of one filesystem checkpoint bundle to restore (Go: fsRestoreOpts).</summary>
internal sealed class FsRestoreOpts
{
    public Stream? ManifestFile;
    public Stream? MultiTarFile;
    public Stream? PagesMetadataFile;
    public IAsyncReader? PagesFile;
}

/// <summary>The state of one filesystem checkpoint bundle (Go: fsRestoreBundle).</summary>
internal sealed class FsRestoreBundle
{
    public required Func<byte[]> GetPagesMetadata;
    public required Func<byte[]> GetMultiTar;

    // Immutable after the manifests are loaded.
    public AsyncPagesFileLoad? Apfl;
}

/// <summary>The restore state of one container (Go: fsRestoreContainer). Guarded by FsRestore's wait lock.</summary>
internal sealed class FsRestoreContainer
{
    public Exception? Err;
    public int AsyncLoads;

    // Go: setError. Records the first error, wakes waiters, and returns err.
    public Exception SetError(FsRestore fsr, Exception err)
    {
        if (Err is null)
        {
            Err = err;
            Monitor.PulseAll(fsr.WaitMu);
        }
        return err;
    }
}

/// <summary>The state of a filesystem restore (Go: fsRestore).</summary>
internal sealed class FsRestore
{
    private readonly ManualResetEventSlim _wg = new(false);

    // Immutable after _wg is set.
    private Exception? _manifestErr;
    private readonly Dictionary<ResourceID, FsMemoryFile> _mfs = [];
    private readonly Dictionary<ResourceID, FsTmpfs> _tmpfs = [];
    private readonly Dictionary<ResourceID, FsRestoreBundle> _fsBundles = [];

    // Go: waitMu, the lock of every container's condition variable.
    internal readonly object WaitMu = new();
    private readonly Dictionary<string, FsRestoreContainer> _waitMap = new(StringComparer.Ordinal);

    /// <summary>
    /// Starts reading the bundles' files (Go: startFSRestore). It takes the
    /// files of optsList.
    /// </summary>
    public static FsRestore Start(List<FsRestoreOpts> optsList)
    {
        var fsr = new FsRestore();
        var bundles = new FsRestoreBundle[optsList.Count];
        for (int i = 0; i < optsList.Count; i++)
        {
            bundles[i] = new FsRestoreBundle
            {
                GetPagesMetadata = ReadOnce("pages metadata file", ref optsList[i].PagesMetadataFile),
                GetMultiTar = ReadOnce("multi-tar file", ref optsList[i].MultiTarFile),
            };
        }
        fsr._manifestErr = new InvalidOperationException("loading manifest panicked");
        var t = new Thread(() =>
        {
            try
            {
                for (int i = 0; i < optsList.Count; i++)
                {
                    try
                    {
                        fsr.LoadBundle(optsList[i], bundles[i]);
                    }
                    catch (Exception e) when (e is InvalidOperationException or IOException)
                    {
                        fsr._manifestErr = new InvalidOperationException($"bundle {i}: {e.Message}", e);
                        return;
                    }
                }
                fsr._manifestErr = null;
            }
            finally
            {
                foreach (FsRestoreOpts o in optsList)
                {
                    o.ManifestFile?.Dispose();
                    o.ManifestFile = null;
                    o.PagesFile?.Close();
                    o.PagesFile = null;
                }
                if (fsr._manifestErr is not null)
                {
                    foreach (FsRestoreBundle b in bundles)
                    {
                        b.Apfl?.MemoryFilesDone();
                    }
                }
                fsr._wg.Set();
            }
        })
        { IsBackground = true, Name = "fsrestore-manifest" };
        t.Start();
        return fsr;
    }

    // Go: readOnce. Starts reading the whole stream now; the returned
    // function waits for the bytes and throws the read error.
    private static Func<byte[]> ReadOnce(string desc, ref Stream? optsR)
    {
        Stream r = optsR!;
        optsR = null;
        var task = System.Threading.Tasks.Task.Factory.StartNew(() =>
        {
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            try
            {
                using var ms = new MemoryStream();
                r.CopyTo(ms);
                byte[] data = ms.ToArray();
                Log.Infof($"Read filesystem checkpoint {desc} ({data.Length} bytes) in {new Gvx.Time.Duration(System.Diagnostics.Stopwatch.GetElapsedTime(start).Ticks * 100)}");
                return data;
            }
            finally
            {
                // Close r right away to release its buffers.
                r.Dispose();
            }
        }, CancellationToken.None, System.Threading.Tasks.TaskCreationOptions.LongRunning, System.Threading.Tasks.TaskScheduler.Default);
        return () =>
        {
            try
            {
                return task.GetAwaiter().GetResult();
            }
            catch (IOException e)
            {
                throw new InvalidOperationException(e.Message, e);
            }
        };
    }

    // Go: the loadBundle closure of startFSRestore.
    private void LoadBundle(FsRestoreOpts opts, FsRestoreBundle bundle)
    {
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        byte[] manifestData;
        try
        {
            using var ms = new MemoryStream();
            opts.ManifestFile!.CopyTo(ms);
            manifestData = ms.ToArray();
        }
        catch (IOException e)
        {
            throw new InvalidOperationException($"failed to read manifest: {e.Message}", e);
        }
        Fspb.Manifest pb;
        try
        {
            pb = Fspb.Manifest.Parser.ParseFrom(manifestData);
        }
        catch (Google.Protobuf.InvalidProtocolBufferException e)
        {
            throw new InvalidOperationException($"failed to decode proto manifest: {e.Message}", e);
        }
        FsManifest manifest = FscheckpointPkg.FromProto(pb);
        Log.Infof($"Read filesystem checkpoint manifest in {new Gvx.Time.Duration(System.Diagnostics.Stopwatch.GetElapsedTime(start).Ticks * 100)}");
        if (manifest.Version > 1)
        {
            throw new InvalidOperationException($"unsupported filesystem checkpoint version: {manifest.Version}");
        }
        Log.Infof($"Restoring from proto manifest (version {manifest.Version}) created by runsc version {GoText.Quote(manifest.RunscVersion)}");
        if (manifest.PageSize != HostArch.PageSize)
        {
            throw new InvalidOperationException($"filesystem checkpoint page size {manifest.PageSize} does not match current page size {HostArch.PageSize}");
        }
        string endian = HostArch.EndianString();
        if (manifest.Endian != endian)
        {
            throw new InvalidOperationException($"filesystem checkpoint endianness {GoText.Quote(manifest.Endian)} does not match current endianness {GoText.Quote(endian)}");
        }
        foreach (FsMemoryFile mmf in manifest.MemoryFiles ?? [])
        {
            AddRestoreEntry(_mfs, _fsBundles, mmf.ResourceID, mmf, bundle, "MemoryFile");
        }
        foreach (FsTmpfs mt in manifest.Tmpfs ?? [])
        {
            AddRestoreEntry(_tmpfs, _fsBundles, mt.ResourceID, mt, bundle, "Tmpfs");
        }
        // Page loading is not throttled.
        IAsyncReader pf = opts.PagesFile!;
        opts.PagesFile = null;
        try
        {
            bundle.Apfl = AsyncPagesFileLoad.Start(pf, err =>
            {
                if (err is not null)
                {
                    Log.Warningf($"Failed to load filesystem checkpoint pages: {err.Message}");
                }
                else
                {
                    Log.Debugf($"Finished loading filesystem checkpoint pages");
                }
            });
        }
        catch (IOException e)
        {
            throw new InvalidOperationException($"failed to start async page loading: {e.Message}", e);
        }
        // MemoryFilesDone is never called on success, so restarted
        // containers can restore their filesystems too.
    }

    // Go: addRestoreEntry.
    internal static void AddRestoreEntry<T>(Dictionary<ResourceID, T> m, Dictionary<ResourceID, FsRestoreBundle>? fsBundles, ResourceID id, T val, FsRestoreBundle? bundle, string typeName)
    {
        if (m.ContainsKey(id))
        {
            throw new InvalidOperationException($"duplicate {typeName} ResourceID {GoText.Quote(id.ToString())} in filesystem checkpoint");
        }
        if (fsBundles is not null && fsBundles.TryGetValue(id, out FsRestoreBundle? existing) && existing != bundle)
        {
            throw new InvalidOperationException($"ResourceID {GoText.Quote(id.ToString())} appears in multiple filesystem checkpoint bundles");
        }
        m[id] = val;
        if (fsBundles is not null && bundle is not null)
        {
            fsBundles[id] = bundle;
        }
    }

    /// <summary>
    /// Looks up a resource by its exact ID, then by path alone when either
    /// side has no container name (Go: findByResourceID). Go walks the map
    /// in random order; an ambiguous match names the first and the second
    /// entry found in insertion order, one of Go's orders.
    /// </summary>
    internal static bool FindByResourceID<T>(Dictionary<ResourceID, T> m, ResourceID id, Func<T, ResourceID> getResourceID, string typeName, out T? val)
    {
        if (m.TryGetValue(id, out val))
        {
            return true;
        }
        T? match = default;
        bool found = false;
        foreach ((ResourceID valID, T v) in m)
        {
            bool matchingContainer = id.ContainerName == valID.ContainerName || string.IsNullOrEmpty(id.ContainerName) || string.IsNullOrEmpty(valID.ContainerName);
            if (valID.Path == id.Path && matchingContainer)
            {
                if (found)
                {
                    throw new InvalidOperationException($"ambiguous {typeName} match for ResourceID {id} (matches both {getResourceID(match!)} and {valID})");
                }
                match = v;
                found = true;
            }
        }
        if (found)
        {
            Log.Debugf($"fsRestore: mapped {typeName} ResourceID {id} to {getResourceID(match!)} by path matching");
            val = match;
            return true;
        }
        val = default;
        return false;
    }

    // Go: ensureContainer. Callers hold WaitMu.
    private FsRestoreContainer EnsureContainer(string cid)
    {
        if (!_waitMap.TryGetValue(cid, out FsRestoreContainer? c))
        {
            c = new FsRestoreContainer();
            _waitMap[cid] = c;
        }
        return c;
    }

    private Exception SetContainerError(string cid, Exception err)
    {
        lock (WaitMu)
        {
            return EnsureContainer(cid).SetError(this, err);
        }
    }

    /// <summary>
    /// Returns the pages metadata and load options of the private
    /// MemoryFile with the given ID, or nulls when the checkpoint does not
    /// hold it (Go: memoryFileLoadArgs).
    /// </summary>
    public (Stream? PagesMetadata, LoadOpts? Opts) MemoryFileLoadArgs(ResourceID id, string cid)
    {
        _wg.Wait();
        if (_manifestErr is not null)
        {
            throw _manifestErr;
        }
        FsMemoryFile mmf;
        try
        {
            if (!FindByResourceID(_mfs, id, static m => m.ResourceID, "MemoryFile", out mmf))
            {
                return (null, null);
            }
        }
        catch (InvalidOperationException e)
        {
            throw SetContainerError(cid, e);
        }
        FsRestoreBundle bundle = _fsBundles[mmf.ResourceID];
        byte[]? pagesMetadata = null;
        Exception? rerr = null;
        try
        {
            pagesMetadata = bundle.GetPagesMetadata();
        }
        catch (InvalidOperationException e)
        {
            rerr = e;
        }
        lock (WaitMu)
        {
            FsRestoreContainer c = EnsureContainer(cid);
            if (rerr is not null)
            {
                throw c.SetError(this, new InvalidOperationException($"failed to read pages metadata: {rerr.Message}", rerr));
            }
            if (mmf.PagesMetadataStart > mmf.PagesMetadataEnd || mmf.PagesMetadataEnd > (ulong)pagesMetadata!.Length)
            {
                throw c.SetError(this, new InvalidOperationException($"MemoryFile {GoText.Quote(mmf.ResourceID.ToString())} has invalid pages metadata range [{mmf.PagesMetadataStart}, {mmf.PagesMetadataEnd}) for file size {pagesMetadata!.Length}"));
            }
            if (!HostArch.IsPageAligned(mmf.PagesStart))
            {
                throw c.SetError(this, new InvalidOperationException($"MemoryFile {GoText.Quote(mmf.ResourceID.ToString())} pages offset {mmf.PagesStart} is not page-aligned (page size {HostArch.PageSize})"));
            }
            c.AsyncLoads++;
            var r = new MemoryStream(pagesMetadata, (int)mmf.PagesMetadataStart, (int)(mmf.PagesMetadataEnd - mmf.PagesMetadataStart), writable: false);
            return (r, new LoadOpts
            {
                PagesFile = bundle.Apfl,
                PagesFileOffset = mmf.PagesStart,
                DoneCallback = err =>
                {
                    lock (WaitMu)
                    {
                        c.AsyncLoads--;
                        if (err is not null && c.Err is null)
                        {
                            c.Err = err;
                        }
                        if (err is not null || c.AsyncLoads == 0)
                        {
                            Monitor.PulseAll(WaitMu);
                        }
                    }
                },
            });
        }
    }

    /// <summary>
    /// Returns the tar archive of the tmpfs with the given ID, or null when
    /// the checkpoint does not hold it (Go: tmpfsSourceTar).
    /// </summary>
    public Stream? TmpfsSourceTar(ResourceID id, string cid)
    {
        _wg.Wait();
        if (_manifestErr is not null)
        {
            throw _manifestErr;
        }
        FsTmpfs mt;
        try
        {
            if (!FindByResourceID(_tmpfs, id, static t => t.ResourceID, "Tmpfs", out mt))
            {
                return null;
            }
        }
        catch (InvalidOperationException e)
        {
            throw SetContainerError(cid, e);
        }
        byte[]? multiTar = null;
        Exception? rerr = null;
        try
        {
            multiTar = _fsBundles[mt.ResourceID].GetMultiTar();
        }
        catch (InvalidOperationException e)
        {
            rerr = e;
        }
        lock (WaitMu)
        {
            FsRestoreContainer c = EnsureContainer(cid);
            if (rerr is not null)
            {
                throw c.SetError(this, new InvalidOperationException($"failed to read tar archive: {rerr.Message}", rerr));
            }
            if (mt.TarStart > mt.TarEnd || mt.TarEnd > (ulong)multiTar!.Length)
            {
                throw c.SetError(this, new InvalidOperationException($"tmpfs {GoText.Quote(mt.ResourceID.ToString())} has invalid tar range [{mt.TarStart}, {mt.TarEnd}) for multi-tar file size {multiTar!.Length}"));
            }
            return new MemoryStream(multiTar, (int)mt.TarStart, (int)(mt.TarEnd - mt.TarStart), writable: false);
        }
    }

    /// <summary>
    /// Waits until every filesystem of the container is restored, or one
    /// fails (Go: wait). Throws the error.
    /// </summary>
    public void Wait(string cid)
    {
        _wg.Wait();
        if (_manifestErr is not null)
        {
            throw _manifestErr;
        }
        lock (WaitMu)
        {
            if (!_waitMap.TryGetValue(cid, out FsRestoreContainer? c))
            {
                throw new InvalidOperationException($"no filesystems restored for container {cid}");
            }
            while (true)
            {
                if (c.Err is not null)
                {
                    throw c.Err as InvalidOperationException ?? new InvalidOperationException(c.Err.Message, c.Err);
                }
                if (c.AsyncLoads == 0)
                {
                    return;
                }
                Monitor.Wait(WaitMu);
            }
        }
    }
}

/// <summary>The nil-receiver methods of fsRestore.</summary>
internal static class FsRestoreExtensions
{
    /// <summary>Go: memoryFileLoadArgs on a nil fsRestore returns nothing.</summary>
    public static (Stream? PagesMetadata, LoadOpts? Opts) MemoryFileLoadArgsOrNone(this FsRestore? fsr, ResourceID id, string cid) =>
        fsr is null ? (null, null) : fsr.MemoryFileLoadArgs(id, cid);

    /// <summary>Go: tmpfsSourceTar on a nil fsRestore returns nothing.</summary>
    public static Stream? TmpfsSourceTarOrNone(this FsRestore? fsr, ResourceID id, string cid) =>
        fsr?.TmpfsSourceTar(id, cid);

    /// <summary>Go: wait on a nil fsRestore fails.</summary>
    public static void WaitOrFail(this FsRestore? fsr, string cid)
    {
        if (fsr is null)
        {
            throw new InvalidOperationException("filesystem restore is not enabled");
        }
        fsr.Wait(cid);
    }
}
