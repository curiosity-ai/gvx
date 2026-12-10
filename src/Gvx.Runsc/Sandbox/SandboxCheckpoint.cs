// Port of the checkpoint and restore parts of runsc/sandbox/sandbox.go:
// Restore, Checkpoint, FSSave, the checkpoint file helpers, the checkpoint
// gofer, and the workload-triggered save setup of sandbox creation.

using System.Text.Json;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Donation;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using Gvx.State.Statefile;
using Gvx.Urpc;
using LinuxAbi = Gvx.Abi.Linux;
using MetricProto = Gvx.Metric.Proto;
using CheckpointFiles = Gvx.Sentry.State.CheckpointFiles;
using FscheckpointPkg = Gvx.Sentry.Fscheckpoint.Fscheckpoint;
using FsBundle = Gvx.Sentry.Fscheckpoint.Bundle;
using SU = Gvx.Runsc.Specutils.Specutils;
using UrpcClient = Gvx.Urpc.Client;

namespace Gvx.Runsc.Sandbox;

/// <summary>Options of Sandbox.Checkpoint (Go: CheckpointOpts).</summary>
public sealed class CheckpointOpts
{
    public CompressionLevel Compression { get; set; } = CompressionLevel.Default;

    public bool Resume { get; set; }

    public bool Direct { get; set; }

    public bool ExcludeCommittedZeroPages { get; set; }

    public string CudaCheckpointPath { get; set; } = "";

    public bool CudaCheckpointSequential { get; set; }

    public string SaveRestoreExecArgv { get; set; } = "";

    /// <summary>Nanoseconds.</summary>
    public long SaveRestoreExecTimeout { get; set; }

    public string SaveRestoreExecContainerID { get; set; } = "";

    public List<string> SplitFSCheckpointPaths { get; set; } = [];

    /// <summary>Overrides the sandbox's boot-time state engine when set.</summary>
    public StateEnginePolicy? StateEngine { get; set; }

    /// <summary>
    /// Return once the checkpoint is complete without waiting for the
    /// sandbox to exit; needed for a paused sandbox. Ignored with Resume.
    /// </summary>
    public bool SkipWaitForExit { get; set; }

    /// <summary>Go's %+v.</summary>
    public string PlusV() =>
        $"{{Compression:{Compression} Resume:{B(Resume)} Direct:{B(Direct)} ExcludeCommittedZeroPages:{B(ExcludeCommittedZeroPages)} CudaCheckpointPath:{CudaCheckpointPath} CudaCheckpointSequential:{B(CudaCheckpointSequential)} SaveRestoreExecArgv:{SaveRestoreExecArgv} SaveRestoreExecTimeout:{new Gvx.Time.Duration(SaveRestoreExecTimeout)} SaveRestoreExecContainerID:{SaveRestoreExecContainerID} SplitFSCheckpointPaths:[{string.Join(' ', SplitFSCheckpointPaths)}] StateEngine:{(StateEngine is null ? "<nil>" : "0x" + "PTR")} SkipWaitForExit:{B(SkipWaitForExit)}}}";

    private static string B(bool b) => b ? "true" : "false";
}

/// <summary>Options of Sandbox.FSSave (Go: FSSaveOpts).</summary>
public sealed class FSSaveOpts
{
    /// <summary>Open checkpoint files with O_DIRECT where possible.</summary>
    public bool Direct { get; set; }

    /// <summary>All sandboxed processes exit with status 0 after saving.</summary>
    public bool ExitAfterSaving { get; set; }

    /// <summary>The [prefix=][container:]path specifications to save.</summary>
    public List<string> Paths { get; set; } = [];
}

public sealed partial class Sandbox
{
    // A file in an image-path directory with options to store checkpoint
    // files in GCS.
    private const string CheckpointGCSOptsFileName = "gcs_opts.json";

    private const int RESOLVE_BENEATH = 0x08;
    private static readonly int O_DIRECT = LinuxAbi.O_DIRECT;

    /// <summary>Sends the restore call for a container in the sandbox.</summary>
    public void Restore(Config conf, Spec spec, string cid, string imagePath, DirectIO directIO, bool background, CreateLinksAndRoutesArgs? networkArgs)
    {
        Func<MetricProto.MetricRegistration?> waitRegisteredMetrics = FetchRegisteredMetrics();
        HandleHostSettings(conf);
        Log.Debugf($"Restore sandbox {GoText.Quote(ID)} from path {GoText.Quote(imagePath)}");
        Creating = false;
        try
        {
            SwitchCPULimit(CpuPhase.Creation, CpuPhase.Lifecycle);
        }
        catch (RunscException e)
        {
            Log.Warningf($"PERF: [Lifecycle CPU] Restore will run under the creation CPU limit: {e.Message}. This affects gVisor restore speed.");
        }
        if (!FSRestore && HasFSCheckpointManifest(imagePath))
        {
            throw new RunscException("cannot restore split filesystem checkpoint: sandbox was created without filesystem restore support");
        }
        var opt = new RestoreOpts { Background = background, SplitFSRestore = FSRestore };
        var files = new List<FileStream>();
        try
        {
            if (directIO == DirectIO.Auto && !SU.NVProxyEnabled(spec, conf))
            {
                directIO = DirectIO.Off;
            }
            SetRestoreOpts(conf, imagePath, directIO, opt, files);
            // A platform that needs a device FD gets it here.
            if (DeviceFileForPlatform(conf.Platform, conf.PlatformDeviceFor(conf.Platform)) is { } deviceFile)
            {
                opt.HaveDeviceFile = true;
                files.Add(new GoFile((int)deviceFile.Release(), "device file"));
            }
            opt.Files = Handles(files);

            UrpcClient conn = SandboxConnect();
            try
            {
                if (networkArgs is null)
                {
                    bool disableIPv6 = GetDisableIPv6(spec);
                    // The restored network stack takes the host's configuration.
                    try
                    {
                        SetupNetwork(conn, Pid.Load(), spec, conf, disableIPv6, true);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"setting up network: {e.Message}", e);
                    }
                }
                else
                {
                    if (conf.Netgofer.Enabled())
                    {
                        Log.Warningf($"Netgofer proxy is enabled (--netgofer={conf.Netgofer.String()}) but custom network args are provided for restore; netgofer will not be started");
                    }
                    Log.Debugf($"Setting up network args, config: {networkArgs}");
                    try
                    {
                        ConnCall<CreateLinksAndRoutesArgs, Empty?>(conn, Sentryapi.ContMgrSetNetworkArgs, networkArgs, null, SentryapiJson.Default.CreateLinksAndRoutesArgs, SentryapiJson.Default.Empty!);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"setting network args: {e.Message}", e);
                    }
                }
                MetricProto.MetricRegistration? registeredMetrics = waitRegisteredMetrics();
                RestoreReply reply = new();
                try
                {
                    ConnCall(conn, Sentryapi.ContMgrRestore, opt, ref reply, SentryapiJson.Default.RestoreOpts, SentryapiJson.Default.RestoreReply);
                }
                catch (RunscException e)
                {
                    StopNetgofer();
                    if (opt.UseCheckpointGofer && GetGCSURIFromImagePath(imagePath) is { Length: > 0 } target)
                    {
                        throw new RunscException($"restoring container {GoText.Quote(cid)} from {target}: {e.Message}", e);
                    }
                    throw new RunscException($"restoring container {GoText.Quote(cid)}: {e.Message}", e);
                }
                RegisteredMetrics = registeredMetrics;
                Restored = true;
                if (!reply.KernelStarted)
                {
                    return;
                }
                ApplyAppCPULimit(CpuPhase.Lifecycle);
            }
            finally
            {
                conn.Close();
            }
        }
        finally
        {
            foreach (FileStream f in files)
            {
                f.Dispose();
            }
        }
    }

    private void SetRestoreOpts(Config conf, string imagePath, DirectIO directIO, RestoreOpts opt, List<FileStream> files)
    {
        GoFile? clientSockFile = MaybeStartCheckpointGoferAndGetSocket(conf, imagePath, "-allow-checkpoint-reads");
        if (clientSockFile is null)
        {
            SetRestoreOptsForLocalCheckpointFiles(imagePath, directIO, opt, files);
            return;
        }
        Log.Infof($"Restoring from GCS via checkpoint gofer");
        files.Add(clientSockFile);
        opt.UseCheckpointGofer = true;
    }

    /// <summary>
    /// A descriptor of a detached, read-only copy of the mount of dir, rooted
    /// at dir: files opened through it cannot be opened for writing again
    /// through any path (Go: openReadOnlyTree).
    /// </summary>
    private static int OpenReadOnlyTree(string dir, out Errno err)
    {
        const long nrOpenTree = 428;
        const uint OPEN_TREE_CLONE = 1;
        const uint OPEN_TREE_CLOEXEC = 0x80000;
        byte[] p = GoOs.CString(dir);
        long r = Posix.SyscallPtr2(nrOpenTree, unchecked((ulong)(long)LinuxAbi.AT_FDCWD), p, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
        if (r < 0)
        {
            err = Gvx.Host.HostErrno.FromResult(r);
            return -1;
        }
        int treeFD = (int)r;
        int sr = Posix.MountSetattr(treeFD, "\0"u8, (uint)LinuxAbi.AT_EMPTY_PATH, 0x1 /* MOUNT_ATTR_RDONLY */, 0, 0, 0);
        if (sr < 0)
        {
            Posix.Close(treeFD);
            err = Gvx.Host.HostErrno.FromResult(sr);
            return -1;
        }
        err = Errno.NOERRNO;
        return treeFD;
    }

    /// <summary>
    /// The descriptor through which the files of a restore are opened: a
    /// read-only tree when possible, dir itself otherwise (Go: openRestoreDir).
    /// </summary>
    private static int OpenRestoreDir(string dir, out Errno err)
    {
        int fd = OpenReadOnlyTree(dir, out err);
        if (fd >= 0)
        {
            return fd;
        }
        Log.Warningf($"Checkpoint files in {GoText.Quote(dir)} are not protected from modification by the sandbox: {err.HostMessage()}");
        fd = Posix.Open(GoOs.CString(dir), LinuxAbi.O_PATH | LinuxAbi.O_DIRECTORY | LinuxAbi.O_CLOEXEC, 0);
        err = fd < 0 ? Gvx.Host.HostErrno.FromResult(fd) : Errno.NOERRNO;
        return fd;
    }

    /// <summary>
    /// Opens the checkpoint file name beneath dirFD, a descriptor of dir
    /// (Go: openCheckpointFile). Returns null and the errno on failure.
    /// </summary>
    private static GoFile? OpenCheckpointFile(int dirFD, string dir, string name, int flags, out Errno err)
    {
        Span<byte> how = stackalloc byte[24];
        how.Clear();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(how, (ulong)(flags | LinuxAbi.O_CLOEXEC));
        if ((flags & LinuxAbi.O_CREAT) != 0)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(how[8..], 0x1a4 /* 0644 */);
        }
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(how[16..], RESOLVE_BENEATH);
        int fd = Posix.Openat2(dirFD, GoOs.CString(name), how);
        if (fd < 0)
        {
            err = Gvx.Host.HostErrno.FromResult(fd);
            return null;
        }
        err = Errno.NOERRNO;
        return new GoFile(fd, GoPath.Join(dir, name));
    }

    /// <summary>Opens the pages file for reading, with O_DIRECT where asked and supported.</summary>
    private static GoFile? OpenPagesFile(int dirFD, string imagePath, DirectIO directIO, out Errno err)
    {
        if (directIO != DirectIO.Off)
        {
            GoFile? pf = OpenCheckpointFile(dirFD, imagePath, CheckpointFiles.PagesFileName, LinuxAbi.O_RDONLY | O_DIRECT, out err);
            if (pf is not null || directIO == DirectIO.On || err != Errno.EINVAL)
            {
                return pf;
            }
            // EINVAL: the filesystem does not support O_DIRECT.
            Log.Infof($"PERF: Reading pages file {GoText.Quote(GoPath.Join(imagePath, CheckpointFiles.PagesFileName))} through the page cache: O_DIRECT is not supported");
        }
        return OpenCheckpointFile(dirFD, imagePath, CheckpointFiles.PagesFileName, LinuxAbi.O_RDONLY, out err);
    }

    private void SetRestoreOptsForLocalCheckpointFiles(string imagePath, DirectIO directIO, RestoreOpts opt, List<FileStream> files)
    {
        int dirFD = OpenRestoreDir(imagePath, out Errno err);
        if (dirFD < 0)
        {
            throw new RunscException($"opening checkpoint directory {GoText.Quote(imagePath)} failed: {err.HostMessage()}");
        }
        try
        {
            GoFile sf = OpenCheckpointFile(dirFD, imagePath, CheckpointFiles.StateFileName, LinuxAbi.O_RDONLY, out err)
                ?? throw new RunscException($"opening state file {GoText.Quote(GoPath.Join(imagePath, CheckpointFiles.StateFileName))} failed: {err.HostMessage()}");
            files.Add(sf);
            // The pages metadata file and the pages file come together.
            if (OpenCheckpointFile(dirFD, imagePath, CheckpointFiles.PagesMetadataFileName, LinuxAbi.O_RDONLY, out err) is { } pmf)
            {
                files.Add(pmf);
                GoFile pf = OpenPagesFile(dirFD, imagePath, directIO, out err)
                    ?? throw new RunscException($"opening pages file {GoText.Quote(GoPath.Join(imagePath, CheckpointFiles.PagesFileName))} failed: {err.HostMessage()}");
                files.Add(pf);
                opt.HavePagesFile = true;
            }
            else if (err != Errno.ENOENT)
            {
                throw new RunscException($"opening pages metadata file {GoText.Quote(GoPath.Join(imagePath, CheckpointFiles.PagesMetadataFileName))} failed: {err.HostMessage()}");
            }
            else
            {
                Log.Infof($"Using single checkpoint file for sandbox {GoText.Quote(ID)}");
            }
        }
        finally
        {
            Posix.Close(dirFD);
        }
    }

    /// <summary>Sends the checkpoint call for a container in the sandbox.</summary>
    public void Checkpoint(Config? conf, string cid, string imagePath, CheckpointOpts opts)
    {
        Log.Debugf($"Checkpoint sandbox {GoText.Quote(ID)}, imagePath {GoText.Quote(imagePath)}, opts {opts.PlusV()}");
        List<FsBundle>? bundles;
        try
        {
            bundles = FscheckpointPkg.ParseBundlesWithDefaultPrefix(opts.SplitFSCheckpointPaths, CheckpointFiles.FSCheckpointDir);
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or FormatException)
        {
            throw new RunscException($"parsing filesystem checkpoint paths: {e.Message}", e);
        }
        if (bundles is { Count: > 0 } && GoOs.TryStat(GoPath.Join(imagePath, CheckpointGCSOptsFileName), out _) == Errno.NOERRNO)
        {
            throw new RunscException("split filesystem checkpoint is not supported with GCS/gofer");
        }
        var opt = new SaveOpts
        {
            Metadata = opts.Compression.ToMetadata(),
            AppMFExcludeCommittedZeroPages = opts.ExcludeCommittedZeroPages,
            Resume = opts.Resume,
            CudaCheckpointPath = opts.CudaCheckpointPath,
            CudaCheckpointSequential = opts.CudaCheckpointSequential,
            SplitFSCheckpointPaths = bundles?.ToArray(),
            ExecOpts = new SaveRestoreExecOpts
            {
                Argv = opts.SaveRestoreExecArgv,
                Timeout = opts.SaveRestoreExecTimeout,
                ContainerID = opts.SaveRestoreExecContainerID,
            },
        };
        if (opts.StateEngine is { } se)
        {
            opt.GraphEngine = se == StateEnginePolicy.Graph;
        }
        else if (conf is not null && conf.CLIStateEngine() is (var cliEngine, true))
        {
            opt.GraphEngine = cliEngine == StateEnginePolicy.Graph;
        }
        var files = new List<FileStream>();
        try
        {
            SetCheckpointOptsFiles(conf!, imagePath, opts, bundles, opt, files);
            opt.Files = Handles(files);
            try
            {
                SwitchCPULimit(CpuPhase.App, CpuPhase.Lifecycle);
            }
            catch (RunscException e)
            {
                Log.Warningf($"PERF: [Lifecycle CPU] Checkpoint will run under the application CPU limit: {e.Message}. This slows down gVisor checkpointing speed.");
            }
            try
            {
                CallNoResult(Sentryapi.ContMgrCheckpoint, opt, ControlapiJson.Default.SaveOpts);
            }
            catch (RunscException e)
            {
                // The application may still be running.
                try
                {
                    ApplyAppCPULimit(CpuPhase.Lifecycle);
                }
                catch (RunscException e2)
                {
                    Log.Warningf($"[Lifecycle CPU] Cannot restore the application CPU limit after failed checkpoint: {e2.Message}");
                }
                if (opt.UseCheckpointGofer && GetGCSURIFromImagePath(imagePath) is { Length: > 0 } target)
                {
                    throw new RunscException($"checkpointing container {GoText.Quote(cid)} to {target}: {e.Message}", e);
                }
                throw new RunscException($"checkpointing container {GoText.Quote(cid)}: {e.Message}", e);
            }
        }
        finally
        {
            foreach (FileStream f in files)
            {
                f.Dispose();
            }
        }
        Checkpointed = true;
        if (opts.Resume)
        {
            ApplyAppCPULimit(CpuPhase.Lifecycle);
            return;
        }
        if (opts.SkipWaitForExit)
        {
            return;
        }
        try
        {
            WaitForStopped();
        }
        catch (RunscException e)
        {
            throw new RunscException($"waiting for checkpointed sandbox {GoText.Quote(ID)} to exit: {e.Message}", e);
        }
    }

    private void SetCheckpointOptsFiles(Config conf, string imagePath, CheckpointOpts opts, List<FsBundle>? bundles, SaveOpts opt, List<FileStream> files)
    {
        GoFile? clientSockFile = MaybeStartCheckpointGoferAndGetSocket(conf, imagePath, "-allow-checkpoint-writes");
        if (clientSockFile is null)
        {
            List<GoFile> local = CreateSaveFiles(imagePath, opts.Direct, opts.Compression);
            files.AddRange(local);
            opt.HavePagesFile = local.Count > 1;
            if (bundles is { Count: > 0 })
            {
                try
                {
                    files.AddRange(CreateFSCheckpointBundlesLocalFiles(imagePath, bundles, opts.Direct));
                }
                catch (RunscException e)
                {
                    foreach (GoFile f in local)
                    {
                        f.Dispose();
                        RemoveQuiet(f.Name);
                    }
                    files.Clear();
                    throw new RunscException($"creating fs checkpoint files: {e.Message}", e);
                }
            }
            return;
        }
        Log.Infof($"Saving to GCS via checkpoint gofer");
        files.Add(clientSockFile);
        opt.UseCheckpointGofer = true;
        opt.HavePagesFile = opts.Compression == CompressionLevel.None;
    }

    /// <summary>
    /// Creates the checkpoint files in the order the sandbox expects: the
    /// state file, then the pages metadata and pages files when the
    /// checkpoint is not compressed (Go: createSaveFiles).
    /// </summary>
    internal static List<GoFile> CreateSaveFiles(string path, bool direct, CompressionLevel compression)
    {
        var files = new List<GoFile>();
        try
        {
            const int flags = LinuxAbi.O_CREAT | LinuxAbi.O_EXCL | LinuxAbi.O_RDWR;
            string stateFilePath = GoPath.Join(path, CheckpointFiles.StateFileName);
            files.Add(OpenOrThrow(stateFilePath, flags, "creating checkpoint state file"));
            // Uncompressed MemoryFile contents are page-aligned; keep them
            // apart so restore can optimize them.
            if (compression == CompressionLevel.None)
            {
                string pagesMetadataFilePath = GoPath.Join(path, CheckpointFiles.PagesMetadataFileName);
                files.Add(OpenOrThrow(pagesMetadataFilePath, flags, "creating checkpoint pages metadata file"));
                string pagesFilePath = GoPath.Join(path, CheckpointFiles.PagesFileName);
                files.Add(OpenOrThrow(pagesFilePath, direct ? flags | O_DIRECT : flags, "creating checkpoint pages file"));
            }
            return files;
        }
        catch
        {
            foreach (GoFile f in files)
            {
                f.Dispose();
                RemoveQuiet(f.Name);
            }
            throw;
        }

        static GoFile OpenOrThrow(string p, int flags, string what)
        {
            try
            {
                return GoOs.OpenFile(p, flags, 0x1a4);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"{what} {GoText.Quote(p)}: {e.Message}", e);
            }
        }
    }

    /// <summary>
    /// Whether dir holds a filesystem checkpoint manifest (fscheckpoint.pb,
    /// prefix_fscheckpoint.pb, or prefix/fscheckpoint.pb).
    /// </summary>
    public static bool HasFSCheckpointManifest(string dir)
    {
        try
        {
            return DiscoverFSCheckpointPrefixes(dir) is { Count: > 0 };
        }
        catch (Exception e) when (e is IOException or RunscException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>The prefixes of the filesystem checkpoints under dir, in walk order.</summary>
    internal static List<string>? DiscoverFSCheckpointPrefixes(string dir)
    {
        if (dir.Length == 0)
        {
            return null;
        }
        if (GoOs.TryStat(dir, out GoFileInfo root) is var e && e != Errno.NOERRNO)
        {
            throw new GoPathError("stat", ".", e);
        }
        List<string>? prefixes = null;
        string suffix = "_" + CheckpointFiles.FSCheckpointManifestFileName;
        if (!root.IsDir)
        {
            return null;
        }
        Walk(dir, "");
        return prefixes;

        void Walk(string abs, string rel)
        {
            string[] names;
            try
            {
                names = [.. Directory.EnumerateFileSystemEntries(abs).Select(p => Path.GetFileName(p)!)];
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (rel.Length == 0)
                {
                    throw new RunscException($"open .: {ex.Message}", ex);
                }
                Log.Warningf($"Skipping unreadable directory {GoText.Quote(GoPath.Join(dir, rel))} while looking for filesystem checkpoint bundles: {ex.Message}");
                return;
            }
            Array.Sort(names, StringComparer.Ordinal);
            foreach (string name in names)
            {
                string p = rel.Length == 0 ? name : rel + "/" + name;
                string full = GoPath.Join(abs, name);
                bool isDir = GoOs.TryStat(full, out GoFileInfo fi, follow: false) == Errno.NOERRNO && fi.IsDir;
                if (isDir)
                {
                    Walk(full, p);
                    continue;
                }
                if (name == CheckpointFiles.FSCheckpointManifestFileName)
                {
                    (prefixes ??= []).Add(p[..^name.Length]);
                }
                else if (name.EndsWith(suffix, StringComparison.Ordinal) && name.Length > suffix.Length)
                {
                    (prefixes ??= []).Add(p[..^suffix.Length]);
                }
            }
        }
    }

    private static bool HasGCSOpts(string imagePath) =>
        GoOs.TryStat(GoPath.Join(imagePath, CheckpointGCSOptsFileName), out _) == Errno.NOERRNO;

    /// <summary>
    /// Whether p is a GCS checkpoint directory (isPrefixed false) or a
    /// dir/prefix path inside one (isPrefixed true) (Go: isGCSRestorePath).
    /// </summary>
    internal static (bool IsGCS, bool IsPrefixed) IsGCSRestorePath(string p)
    {
        p = GoPath.Clean(p);
        Errno err = GoOs.TryStat(p, out GoFileInfo fi);
        if (err == Errno.NOERRNO && fi.IsDir)
        {
            return (HasGCSOpts(p), false);
        }
        if (err != Errno.ENOENT)
        {
            return (false, false);
        }
        // A prefix may span several components, so check the closest
        // existing ancestor.
        string dir = GoPath.Dir(p);
        while (true)
        {
            err = GoOs.TryStat(dir, out fi);
            if (err == Errno.NOERRNO)
            {
                return (fi.IsDir && HasGCSOpts(dir), true);
            }
            string parent = GoPath.Dir(dir);
            if (err != Errno.ENOENT || parent == dir)
            {
                return (false, true);
            }
            dir = parent;
        }
    }

    /// <summary>Opens the filesystem checkpoint files of a sandbox created to restore them.</summary>
    private List<GoFile> OpenFSRestoreFiles(Config conf, List<string> imagePaths, bool direct, ExecCmd cmd)
    {
        foreach (string p in imagePaths)
        {
            (bool isGCS, bool isPrefixed) = IsGCSRestorePath(p);
            if (isGCS && (isPrefixed || imagePaths.Count > 1))
            {
                throw new RunscException($"multi-bundle or prefixed filesystem checkpoint restore ({GoText.Quote(p)}) is not supported with GCS checkpoint gofer");
            }
        }
        if (imagePaths.Count == 1)
        {
            if (MaybeStartCheckpointGoferAndGetSocket(conf, imagePaths[0], "-allow-fscheckpoint-reads") is { } clientSockFile)
            {
                cmd.Args.Add("-fs-restore-checkpoint-gofer");
                Log.Infof($"Restoring filesystem checkpoint from GCS via checkpoint gofer");
                return [clientSockFile];
            }
        }
        return OpenFSRestoreFilesForLocalCheckpoint(imagePaths, direct);
    }

    internal static List<GoFile> OpenFSRestoreFilesForLocalCheckpoint(List<string> imagePaths, bool direct)
    {
        var allFiles = new List<GoFile>();
        try
        {
            var seenBundles = new HashSet<string>(StringComparer.Ordinal);
            void AddBundle(string dir, string pfx)
            {
                string manifestPath = GoPath.Clean(GoPath.Join(dir, CheckpointFiles.PrefixFileName(pfx, CheckpointFiles.FSCheckpointManifestFileName)));
                if (!seenBundles.Add(manifestPath))
                {
                    throw new RunscException($"duplicate filesystem checkpoint bundle (dir={GoText.Quote(GoPath.Clean(dir))}, prefix={GoText.Quote(pfx)}) in --fs-restore-image-path");
                }
                allFiles.AddRange(OpenFSRestoreBundleFiles(dir, pfx, direct));
            }
            foreach (string raw in imagePaths)
            {
                if (raw.Length == 0)
                {
                    continue;
                }
                bool hasTrailingSlash = raw.EndsWith('/');
                string part = GoPath.Clean(raw);
                Errno err = GoOs.TryStat(part, out GoFileInfo fi);
                if (err == Errno.NOERRNO)
                {
                    if (!fi.IsDir)
                    {
                        throw new RunscException($"fs restore image path {GoText.Quote(part)} is a file, expected a directory or <dir>/<prefix>");
                    }
                    List<string>? prefixes;
                    try
                    {
                        prefixes = DiscoverFSCheckpointPrefixes(part);
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        throw new RunscException($"reading fs restore directory {GoText.Quote(part)}: {e.Message}", e);
                    }
                    foreach (string pfx in prefixes is { Count: > 0 } ? prefixes : [""])
                    {
                        AddBundle(part, pfx);
                    }
                    continue;
                }
                if (err != Errno.ENOENT)
                {
                    throw new RunscException($"stat fs restore image path {GoText.Quote(part)}: stat {part}: {err.HostMessage()}");
                }
                if (hasTrailingSlash)
                {
                    throw new RunscException($"fs restore image directory {GoText.Quote(part)} does not exist: stat {part}: {err.HostMessage()}");
                }
                AddBundle(GoPath.Dir(part), GoPath.Base(part));
            }
            if (allFiles.Count == 0)
            {
                throw new RunscException("empty --fs-restore-image-path");
            }
            return allFiles;
        }
        catch
        {
            foreach (GoFile f in allFiles)
            {
                f.Dispose();
            }
            throw;
        }
    }

    private static List<GoFile> OpenFSRestoreBundleFiles(string imagePath, string prefix, bool direct)
    {
        int dirFD = OpenRestoreDir(imagePath, out Errno err);
        if (dirFD < 0)
        {
            throw new RunscException($"opening fs checkpoint directory {GoText.Quote(imagePath)} failed: {err.HostMessage()}");
        }
        try
        {
            return OpenFSCheckpointLocalFiles(dirFD, imagePath, prefix, LinuxAbi.O_RDONLY, direct);
        }
        finally
        {
            Posix.Close(dirFD);
        }
    }

    /// <summary>Sends the filesystem checkpoint call to the sandbox.</summary>
    public void FSSave(Config conf, string cid, string imagePath, FSSaveOpts opts)
    {
        Log.Debugf($"Checkpoint filesystem for sandbox {GoText.Quote(ID)}, imagePath {GoText.Quote(imagePath)}, opts {{Direct:{B(opts.Direct)} ExitAfterSaving:{B(opts.ExitAfterSaving)} Paths:[{string.Join(' ', opts.Paths)}]}}");
        List<FsBundle>? bundles;
        try
        {
            bundles = FscheckpointPkg.ParseBundles(opts.Paths);
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or FormatException)
        {
            throw new RunscException($"parsing filesystem checkpoint paths: {e.Message}", e);
        }
        if (bundles is not { Count: > 0 })
        {
            bundles = [new FsBundle { Paths = null! }]; // Go's zero Bundle has nil paths.
        }
        var args = new FSSaveArgs { ExitAfterSaving = opts.ExitAfterSaving, Paths = [.. bundles] };
        var files = new List<FileStream>();
        try
        {
            SetFSSaveArgs(conf, imagePath, opts.Direct, bundles, args, files);
            args.Files = Handles(files);
            try
            {
                CallNoResult(Sentryapi.ContMgrFSSave, args, SentryapiJson.Default.FSSaveArgs);
            }
            catch (RunscException e)
            {
                if (args.UseCheckpointGofer && GetGCSURIFromImagePath(imagePath) is { Length: > 0 } target)
                {
                    throw new RunscException($"checkpointing filesystem for container {GoText.Quote(cid)} to {target}: {e.Message}", e);
                }
                throw new RunscException($"checkpointing filesystem for container {GoText.Quote(cid)}: {e.Message}", e);
            }
        }
        finally
        {
            foreach (FileStream f in files)
            {
                f.Dispose();
            }
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    // os.Remove with the error ignored.
    private static void RemoveQuiet(string path) => Posix.Unlinkat(LinuxAbi.AT_FDCWD, GoOs.CString(path), 0);

    private void SetFSSaveArgs(Config conf, string imagePath, bool direct, List<FsBundle> bundles, FSSaveArgs args, List<FileStream> files)
    {
        if (FscheckpointPkg.HasPrefixes(bundles) && HasGCSOpts(imagePath))
        {
            throw new RunscException("multi-bundle or prefixed filesystem checkpoint is not supported with GCS/gofer");
        }
        if (MaybeStartCheckpointGoferAndGetSocket(conf, imagePath, "-allow-fscheckpoint-writes") is { } clientSockFile)
        {
            Log.Infof($"Saving filesystem checkpoint to GCS via checkpoint gofer");
            files.Add(clientSockFile);
            args.UseCheckpointGofer = true;
            return;
        }
        files.AddRange(CreateFSCheckpointBundlesLocalFiles(imagePath, bundles, direct));
    }

    /// <summary>Creates the files of the bundles in imagePath, four per bundle in bundle order.</summary>
    internal static List<GoFile> CreateFSCheckpointBundlesLocalFiles(string imagePath, IReadOnlyList<FsBundle> bundles, bool direct)
    {
        var allFiles = new List<GoFile>();
        try
        {
            foreach (FsBundle b in bundles)
            {
                allFiles.AddRange(CreateFSCheckpointLocalFiles(imagePath, b.Prefix, direct));
            }
            return allFiles;
        }
        catch
        {
            foreach (GoFile f in allFiles)
            {
                f.Dispose();
                RemoveQuiet(f.Name);
            }
            throw;
        }
    }

    private static List<GoFile> CreateFSCheckpointLocalFiles(string imagePath, string prefix, bool direct)
    {
        if (prefix.Contains('/', StringComparison.Ordinal))
        {
            string subDir = GoPath.Dir(GoPath.Join(imagePath, CheckpointFiles.PrefixFileName(prefix, CheckpointFiles.FSCheckpointManifestFileName)));
            try
            {
                GoOs.MkdirAll(subDir, 0x1ed);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"creating fs checkpoint directory {GoText.Quote(subDir)}: {e.Message}", e);
            }
        }
        int dirFD = Posix.Open(GoOs.CString(imagePath), LinuxAbi.O_PATH | LinuxAbi.O_DIRECTORY | LinuxAbi.O_CLOEXEC, 0);
        if (dirFD < 0)
        {
            throw new RunscException($"opening fs checkpoint directory {GoText.Quote(imagePath)} failed: {Gvx.Host.HostErrno.FromResult(dirFD).HostMessage()}");
        }
        try
        {
            return OpenFSCheckpointLocalFiles(dirFD, imagePath, prefix, LinuxAbi.O_CREAT | LinuxAbi.O_EXCL | LinuxAbi.O_RDWR, direct);
        }
        finally
        {
            Posix.Close(dirFD);
        }
    }

    /// <summary>
    /// Opens the manifest, multi-tar, pages metadata, and pages files of a
    /// filesystem checkpoint beneath dirFD. Only the pages file, which is
    /// written page-aligned, uses O_DIRECT.
    /// </summary>
    private static List<GoFile> OpenFSCheckpointLocalFiles(int dirFD, string imagePath, string prefix, int openFlags, bool direct)
    {
        var files = new List<GoFile>();
        try
        {
            int maybeODirect = direct ? O_DIRECT : 0;
            (string File, string What, int Extra)[] specs =
            [
                (CheckpointFiles.FSCheckpointManifestFileName, "manifest file", 0),
                (CheckpointFiles.FSCheckpointMultiTarFileName, "multi-tar file", 0),
                (CheckpointFiles.PagesMetadataFileName, "pages metadata file", 0),
                (CheckpointFiles.PagesFileName, "pages file", maybeODirect),
            ];
            foreach ((string file, string what, int extra) in specs)
            {
                string name = CheckpointFiles.PrefixFileName(prefix, file);
                GoFile f = OpenCheckpointFile(dirFD, imagePath, name, openFlags | extra, out Errno err)
                    ?? throw new RunscException($"opening {what} {GoText.Quote(GoPath.Join(imagePath, name))}: {err.HostMessage()}");
                files.Add(f);
            }
            return files;
        }
        catch
        {
            foreach (GoFile f in files)
            {
                f.Dispose();
                if ((openFlags & LinuxAbi.O_CREAT) != 0)
                {
                    RemoveQuiet(f.Name);
                }
            }
            throw;
        }
    }

    /// <summary>The GCS URI that gcs_opts.json in imagePath names, or "" (Go: getGCSURIFromImagePath).</summary>
    internal static string GetGCSURIFromImagePath(string imagePath)
    {
        byte[] data;
        try
        {
            data = GoOs.ReadFile(GoPath.Join(imagePath, CheckpointGCSOptsFileName));
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return "";
        }
        string bucket = "";
        string objectPrefix = "";
        try
        {
            using JsonDocument doc = JsonDocument.Parse(data);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return "";
            }
            foreach (JsonProperty p in doc.RootElement.EnumerateObject())
            {
                if (GoText.EqualFold(p.Name, "bucket"))
                {
                    bucket = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString()! : p.Value.ValueKind == JsonValueKind.Null ? bucket : throw new JsonException();
                }
                else if (GoText.EqualFold(p.Name, "object_prefix"))
                {
                    objectPrefix = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString()! : p.Value.ValueKind == JsonValueKind.Null ? objectPrefix : throw new JsonException();
                }
            }
        }
        catch (JsonException)
        {
            return "";
        }
        if (bucket.Length == 0)
        {
            return "";
        }
        return objectPrefix.Length != 0 ? $"gs://{bucket}/{objectPrefix.TrimStart('/')}" : $"gs://{bucket}";
    }

    /// <summary>
    /// Starts the checkpoint gofer if imagePath holds gcs_opts.json, and
    /// returns a socket connected to it; null otherwise
    /// (Go: maybeStartCheckpointGoferAndGetSocket).
    /// </summary>
    private GoFile? MaybeStartCheckpointGoferAndGetSocket(Config conf, string imagePath, params string[] extraFlags)
    {
        string gcsOptsPath = GoPath.Join(imagePath, CheckpointGCSOptsFileName);
        GoFile gcsOptsFile;
        try
        {
            gcsOptsFile = GoOs.OpenFile(gcsOptsPath, LinuxAbi.O_RDONLY, 0);
        }
        catch (GoPathError e)
        {
            if (e.Err != Errno.ENOENT)
            {
                Log.Warningf($"Failed to open {GoText.Quote(gcsOptsPath)}: {e.Message}");
            }
            return null;
        }
        using (gcsOptsFile)
        {
            // The checkpoint gofer's standard streams go to /dev/null; its
            // logs go through the flags of conf.ToFlags.
            GoFile devNullFile;
            try
            {
                devNullFile = GoOs.OpenFile("/dev/null", LinuxAbi.O_RDWR, 0);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"failed to open /dev/null: {e.Message}", e);
            }
            using (devNullFile)
            {
                int r = Posix.Socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */ | LinuxAbi.SOCK_CLOEXEC, 0, out int fd0, out int fd1);
                if (r < 0)
                {
                    throw new RunscException($"failed to create checkpoint gofer socketpair: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                }
                var clientSockFile = new GoFile(fd0, "checkpointgofer-socket");
                try
                {
                    Cgroup.Cgroup.RunInCgroup(CgroupJSON.Cgroup, cloneIntoCgroupFD =>
                    {
                        var argv = new List<string> { "runsc-checkpointgofer" };
                        argv.AddRange(conf.ToFlags());
                        var extraFiles = new List<int> { devNullFile.Fd, devNullFile.Fd, devNullFile.Fd, fd1, gcsOptsFile.Fd };
                        var toClose = new List<IDisposable>();
                        try
                        {
                            if (conf.LogFilename.Length != 0)
                            {
                                GoFile? f;
                                try
                                {
                                    f = GoOs.OpenLogFile(conf.LogFilename, LinuxAbi.O_WRONLY | LinuxAbi.O_CREAT | LinuxAbi.O_APPEND, new DefaultLogFileOpts());
                                }
                                catch (Exception e) when (e is IOException or RunscException)
                                {
                                    throw new RunscException($"opening log file: {e.Message}", e);
                                }
                                if (f is not null)
                                {
                                    toClose.Add(f);
                                    extraFiles.Add(f.Fd);
                                    argv.Add($"--log-fd={extraFiles.Count - 1}");
                                }
                            }
                            var lfOpts = new Specutils.LogFileOpts
                            {
                                SandboxID = ID,
                                CID = ID,
                                Command = "checkpointgofer",
                                Timestamp = DateTime.UnixEpoch.AddTicks(StartTime.UnixNano() / 100).ToLocalTime(),
                            };
                            if (conf.DebugLog.Length != 0 && SU.IsDebugCommand(conf, "checkpointgofer"))
                            {
                                FileStream? f;
                                try
                                {
                                    f = SU.OpenDebugLogFile(conf.DebugLog, lfOpts);
                                }
                                catch (Exception e) when (e is IOException or RunscException)
                                {
                                    throw new RunscException($"opening debug log file: {e.Message}", e);
                                }
                                if (f is not null)
                                {
                                    toClose.Add(f);
                                    extraFiles.Add(GoFile.FdOf(f));
                                    argv.Add($"--debug-log-fd={extraFiles.Count - 1}");
                                }
                            }
                            argv.AddRange(["checkpointgofer", "-sock-fd=3", "-gcs-opts-fd=4"]);
                            argv.AddRange(extraFlags);
                            // GOMAXPROCS defaults of this process do not apply.
                            List<string> env = [.. GoOs.Environ().Where(e => !e.StartsWith("GOMAXPROCS=", StringComparison.Ordinal))];
                            var sysProcAttr = new SysProcAttr { Setsid = true };
                            if (cloneIntoCgroupFD is not null)
                            {
                                sysProcAttr.UseCgroupFD = true;
                                sysProcAttr.CgroupFD = (int)cloneIntoCgroupFD.DangerousGetHandle();
                            }
                            var o = new Gvisorbinaries.Options { Argv = argv, Envv = env, Files = extraFiles, SysProcAttr = sysProcAttr };
                            if (TestForkExecCheckpointGofer is { } hook)
                            {
                                hook(o);
                            }
                            else
                            {
                                Gvisorbinaries.Gvisorbinaries.CheckpointGofer.ForkExec(o);
                            }
                        }
                        finally
                        {
                            foreach (IDisposable d in toClose)
                            {
                                d.Dispose();
                            }
                        }
                    });
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    clientSockFile.Dispose();
                    throw new RunscException($"failed to start checkpoint gofer: {e.Message}", e);
                }
                finally
                {
                    Posix.Close(fd1);
                }
                return clientSockFile;
            }
        }
    }

    /// <summary>Replaces the checkpoint gofer's fork and exec in tests.</summary>
    internal static Action<Gvisorbinaries.Options>? TestForkExecCheckpointGofer { get; set; }

    /// <summary>Sets up the checkpoint, filesystem restore, and workload-triggered save files of a new sandbox process.</summary>
    private void ConfigureSandboxProcessCheckpointFiles(Config conf, Args args, ExecCmd cmd, Agency donations)
    {
        if (conf.TestOnlyAutosaveImagePath.Length != 0)
        {
            List<GoFile> files;
            try
            {
                files = CreateSaveFiles(conf.TestOnlyAutosaveImagePath, false, CompressionLevel.FlateBestSpeed);
            }
            catch (RunscException e)
            {
                throw new RunscException($"failed to create auto save files: {e.Message}", e);
            }
            donations.DonateAndClose("save-fds", [.. files]);
        }
        List<string> fsRestorePaths = [.. args.FSRestoreImagePaths.Where(p => p.Length != 0)];
        if (fsRestorePaths.Count > 0)
        {
            FSRestore = true;
            List<GoFile> files;
            try
            {
                files = OpenFSRestoreFiles(conf, fsRestorePaths, args.FSRestoreDirect, cmd);
            }
            catch (RunscException e)
            {
                throw new RunscException($"failed to open filesystem checkpoint files: {e.Message}", e);
            }
            donations.DonateAndClose("fs-restore-fds", [.. files]);
        }
        MaybeConfigureSandboxProcessForWorkloadTriggerSave(conf, args, cmd, donations);
        MaybeConfigureSandboxProcessForWorkloadTriggerFSSave(conf, args, cmd, donations);
    }

    private void MaybeConfigureSandboxProcessForWorkloadTriggerSave(Config conf, Args args, ExecCmd cmd, Agency donations)
    {
        string path;
        CompressionLevel comp;
        try
        {
            path = Sentryapi.GetAnnotationCheckpointPath(conf, args.Spec!);
            if (path.Length == 0)
            {
                return;
            }
            comp = Sentryapi.GetAnnotationCheckpointCompression(args.Spec!);
        }
        catch (InvalidOperationException e)
        {
            throw new RunscException(e.Message, e);
        }
        bool direct = Sentryapi.GetAnnotationCheckpointDirect(args.Spec!);
        if (MaybeStartCheckpointGoferAndGetSocket(conf, path, "-allow-checkpoint-writes") is { } clientSockFile)
        {
            donations.DonateAndClose("save-fds", clientSockFile);
            cmd.Args.Add("-save-checkpoint-gofer");
            Log.Infof($"Enabling workload-trigger saving to GCS via checkpoint gofer");
            return;
        }
        List<GoFile> files;
        try
        {
            files = CreateSaveFiles(path, direct, comp);
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to create auto save files: {e.Message}", e);
        }
        donations.DonateAndClose("save-fds", [.. files]);
    }

    private void MaybeConfigureSandboxProcessForWorkloadTriggerFSSave(Config conf, Args args, ExecCmd cmd, Agency donations)
    {
        string path = Sentryapi.GetAnnotationFSCheckpointPath(args.Spec!);
        if (path.Length == 0)
        {
            return;
        }
        List<FsBundle>? bundles;
        try
        {
            bundles = FscheckpointPkg.ParseBundles(Sentryapi.GetAnnotationFSCheckpointPaths(args.Spec!));
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or FormatException)
        {
            throw new RunscException($"parsing dev.gvisor.internal.fscheckpoint.paths annotation: {e.Message}", e);
        }
        if (bundles is not { Count: > 0 })
        {
            bundles = [new FsBundle { Paths = null! }]; // Go's zero Bundle has nil paths.
        }
        if (FscheckpointPkg.HasPrefixes(bundles) && HasGCSOpts(path))
        {
            throw new RunscException("multi-bundle or prefixed filesystem checkpoint is not supported with GCS/gofer");
        }
        if (MaybeStartCheckpointGoferAndGetSocket(conf, path, "-allow-fscheckpoint-writes") is { } clientSockFile)
        {
            donations.DonateAndClose("fs-save-fds", clientSockFile);
            cmd.Args.Add("-fs-save-checkpoint-gofer");
            Log.Infof($"Enabling workload-trigger filesystem checkpoint saving to GCS via checkpoint gofer");
            return;
        }
        List<GoFile> files;
        try
        {
            files = CreateFSCheckpointBundlesLocalFiles(path, bundles, Sentryapi.GetAnnotationFSCheckpointDirect(args.Spec!));
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to create auto fs save files: {e.Message}", e);
        }
        donations.DonateAndClose("fs-save-fds", [.. files]);
    }
}
