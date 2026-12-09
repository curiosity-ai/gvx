// Port of the save half of runsc/boot/restore.go: Loader.SaveAsync,
// saveOptsFromSpec, Loader.save, saveWithOpts, and postResume, with the
// checkpoint metadata keys, and hostFSAccessForSave and savedHostFSAccess
// of loader.go.

using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel;
using Gvx.Specs;
using Gvx.Time;
using HostFD = Gvx.Fd.FD;
using HostFSAccess = Gvx.Runsc.Boot.Filter.Config.HostFSAccess;
using Linux = Gvx.Abi.Linux;
using SentryapiPkg = Gvx.Runsc.Boot.Sentryapi.Sentryapi;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using StateSaveOpts = Gvx.Sentry.State.SaveOpts;
using StatefilePkg = Gvx.State.Statefile.Statefile;
using Gvx.Runsc.Boot.Filter.Config;

namespace Gvx.Runsc.Boot;

public sealed partial class Loader : ISaver
{
    /// <summary>The metadata key of the runsc version (Go: VersionKey).</summary>
    internal const string VersionKey = "runsc_version";

    /// <summary>The metadata key of the container count (Go: ContainerCountKey).</summary>
    internal const string ContainerCountKey = "container_count";

    // Go: networkKey, noRootContainerKey, and hostFSKey.
    internal const string NetworkKey = "network";
    internal const string NoRootContainerKey = "no_root_container";
    internal const string HostFSKey = "host_fs";

    // Go: the TSC snapshot metadata keys of restore.go.
    internal const string MetadataTSCSnapshotCycleKey = "gvisor_tsc_snapshot_cycle";
    internal const string MetadataTSCSnapshotFrequencyKey = "gvisor_tsc_snapshot_frequency";
    internal const string MetadataTSCSnapshotRealtimeNsecKey = "gvisor_tsc_snapshot_realtime_nsec";

    // Go: the checkpoint annotations of restore.go.
    internal const string AnnotationCheckpointResume = SentryapiPkg.AnnotationCheckpointPrefix + "resume";
    internal const string AnnotationCheckpointExcludeCommittedZeroPages = SentryapiPkg.AnnotationCheckpointPrefix + "exclude-committed-zero-pages";
    internal const string AnnotationCheckpointCudaCheckpointPath = SentryapiPkg.AnnotationCheckpointPrefix + "cuda-checkpoint-path";
    internal const string AnnotationCheckpointCudaCheckpointSequential = SentryapiPkg.AnnotationCheckpointPrefix + "cuda-checkpoint-sequential";
    internal const string AnnotationSaveRestoreExecArgv = SentryapiPkg.AnnotationCheckpointPrefix + "save-restore-exec-argv";
    internal const string AnnotationSaveRestoreExecTimeout = SentryapiPkg.AnnotationCheckpointPrefix + "save-restore-exec-timeout";

    // Go: saveFDs and saveCheckpointGofer. Guarded by Mu.
    private HostFD[] _saveFDs = [];
    private bool _saveCheckpointGofer;

    /// <summary>
    /// Starts a save on another thread (Go: SaveAsync, kernel.Saver). Fails
    /// with ENXIO when no save files were given or a save already used them.
    /// </summary>
    public Exception? SaveAsync()
    {
        lock (Mu)
        {
            Exception? err = null;
            try
            {
                // Save either not configured or already done.
                if (_saveFDs.Length == 0)
                {
                    err = new Errors.LinuxErrorException(Errors.Errno.ENXIO);
                    return err;
                }
                SaveOpts o;
                try
                {
                    o = SaveOptsFromSpec(Root.Spec, _saveFDs, _saveCheckpointGofer);
                }
                catch (InvalidOperationException e)
                {
                    err = e;
                    return err;
                }
                // Close all FDs so that further saves cannot reuse and corrupt the files.
                foreach (HostFD fd in _saveFDs)
                {
                    fd.Close();
                }
                _saveFDs = [];
                var t = new Thread(() =>
                {
                    try
                    {
                        Save(o);
                    }
                    catch (Exception e) when (e is InvalidOperationException or IOException or NotSupportedException or Gvx.State.StateException)
                    {
                        // Save reported the error through OnCheckpointAttempt.
                    }
                })
                { IsBackground = true, Name = "loader-save" };
                t.Start();
                // Save now reports the attempt.
                return null;
            }
            finally
            {
                if (err is not null)
                {
                    // The workload resumes; unblock the waiters.
                    K.OnCheckpointAttempt(err);
                }
            }
        }
    }

    /// <summary>Filesystem checkpoints are not ported (Go: FSSave).</summary>
    public Exception? FSSave() => new NotSupportedException("filesystem checkpoint is not ported");

    /// <summary>
    /// Returns the save options that the spec's annotations ask for (Go:
    /// saveOptsFromSpec). The options hold duplicates of fds, which the
    /// caller may close.
    /// </summary>
    internal static SaveOpts SaveOptsFromSpec(Spec spec, IReadOnlyList<HostFD> fds, bool useCheckpointGofer)
    {
        var files = new Microsoft.Win32.SafeHandles.SafeFileHandle[fds.Count];
        for (int i = 0; i < fds.Count; i++)
        {
            Errors.Errno ferr = fds[i].File(out var file);
            if (ferr != Errors.Errno.NOERRNO)
            {
                CloseFiles(files);
                throw new InvalidOperationException(Errors.LinuxErr.HostMessage(ferr));
            }
            files[i] = file!;
        }
        try
        {
            return SaveOptsFromSpecFiles(spec, files, useCheckpointGofer);
        }
        catch
        {
            CloseFiles(files);
            throw;
        }
    }

    private static void CloseFiles(Microsoft.Win32.SafeHandles.SafeFileHandle?[] files)
    {
        foreach (var f in files)
        {
            f?.Dispose();
        }
    }

    // The body of SaveOptsFromSpec over the files it made.
    internal static SaveOpts SaveOptsFromSpecFiles(Spec spec, Microsoft.Win32.SafeHandles.SafeFileHandle[] files, bool useCheckpointGofer)
    {
        Gvx.State.Statefile.CompressionLevel comp;
        try
        {
            comp = StatefilePkg.CompressionLevelFromString(spec.Annotations?.GetValueOrDefault(SentryapiPkg.AnnotationCheckpointCompression) ?? "");
        }
        catch (Gvx.State.Statefile.StatefileException e)
        {
            throw new InvalidOperationException(e.Message, e);
        }
        var saveOpts = new SaveOpts
        {
            AppMFExcludeCommittedZeroPages = SpecUtil.AnnotationToBool(spec, AnnotationCheckpointExcludeCommittedZeroPages),
            Files = files,
            Metadata = comp.ToMetadata(),
            HavePagesFile = files.Length > 1,
            Resume = SpecUtil.AnnotationToBool(spec, AnnotationCheckpointResume),
            CudaCheckpointSequential = SpecUtil.AnnotationToBool(spec, AnnotationCheckpointCudaCheckpointSequential),
        };
        if (spec.Annotations is not null && spec.Annotations.TryGetValue(AnnotationCheckpointCudaCheckpointPath, out string? cudaPath))
        {
            saveOpts.CudaCheckpointPath = cudaPath;
        }
        if (useCheckpointGofer)
        {
            saveOpts.UseCheckpointGofer = true;
            if (comp == Gvx.State.Statefile.CompressionLevel.None)
            {
                saveOpts.HavePagesFile = true;
            }
        }
        string argv = spec.Annotations?.GetValueOrDefault(AnnotationSaveRestoreExecArgv) ?? "";
        if (argv != "")
        {
            long timeout = SaveOpts.DefaultSaveRestoreExecTimeout;
            string timeoutStr = spec.Annotations!.GetValueOrDefault(AnnotationSaveRestoreExecTimeout) ?? "";
            if (timeoutStr != "")
            {
                if (DurationParser.Parse(timeoutStr, out Duration d) is { } perr)
                {
                    throw new InvalidOperationException($"failed to parse save-restore-exec-timeout: {perr.Message}");
                }
                timeout = d.Nanoseconds();
            }
            saveOpts.ExecOpts = new SaveRestoreExecOpts { Argv = argv, Timeout = timeout };
        }
        return saveOpts;
    }

    /// <summary>Saves the sandbox with control options (Go: save). Throws the save error.</summary>
    internal void Save(SaveOpts o)
    {
        StateSaveOpts saveOpts;
        try
        {
            saveOpts = StateControl.ConvertToStateSaveOpts(o);
        }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException)
        {
            K.OnCheckpointAttempt(e);
            throw;
        }
        try
        {
            SaveWithOpts(saveOpts, o.ExecOpts);
        }
        finally
        {
            saveOpts.Close();
        }
    }

    // Go: saveWithOpts.
    private void SaveWithOpts(StateSaveOpts saveOpts, SaveRestoreExecOpts execOpts)
    {
        // Fully serialize saves, post-save cleanup included.
        lock (_saveMu)
        {
            Exception? err = null;
            try
            {
                SaveWithOptsLocked(saveOpts, execOpts);
            }
            catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException or Gvx.State.StateException)
            {
                err = e;
                throw;
            }
            finally
            {
                if (err is null && saveOpts.Resume)
                {
                    var t = new Thread(PostResume) { IsBackground = true, Name = "loader-post-resume" };
                    t.Start();
                }
                else
                {
                    K.OnCheckpointAttempt(err);
                }
            }
        }
    }

    private void SaveWithOptsLocked(StateSaveOpts saveOpts, SaveRestoreExecOpts execOpts)
    {
        HostFSAccess hostFS = HostFSAccessForSave();
        saveOpts.Metadata ??= new Dictionary<string, string>(StringComparer.Ordinal);
        saveOpts.Metadata[ContainerCountKey] = ContainerCount().ToString(System.Globalization.CultureInfo.InvariantCulture);
        saveOpts.Metadata[VersionKey] = Gvx.Runsc.Version.Version.Get();
        saveOpts.Metadata[NetworkKey] = Root.Conf.Network.String();
        if (_noRootContainer.Enabled)
        {
            saveOpts.Metadata[NoRootContainerKey] = "true";
        }
        saveOpts.Metadata[HostFSKey] = hostFS.String();
        saveOpts.Metadata[SentryapiPkg.CPUFeaturesKey] = string.Join(',', FeatureNames(K));
        var specs = new Dictionary<string, Spec?>(StringComparer.Ordinal);
        foreach ((string name, Spec spec) in GetContainerSpecs())
        {
            specs[name] = spec;
        }
        saveOpts.Metadata[ContainerSpecsKey] = Gvx.Runsc.Specutils.Specutils.ConvertSpecsToString(specs);
        saveOpts.StartTime = Gvx.Runsc.Starttime.Starttime.Get();
        // Go: setNvproxyDeviceRemapMetadata and setTPUDeviceRemapMetadata
        // (runsc/boot/nvproxy.go, tpuproxy.go) are not ported: the port
        // writes no device remap IDs, so a restore of open nvproxy or VFIO
        // files fails in their afterLoad, which needs a remapping.
        try
        {
            StateControl.Save(K, _watchdog, saveOpts, execOpts);
        }
        finally
        {
            StopIfKilled();
        }
    }

    // The CPU feature names of the kernel's architecture.
    private static string[] FeatureNames(Sentry.Kernel.Kernel k) =>
        System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64
            ? k.FeatureSetArm64.FeatureNames()
            : k.FeatureSetAmd64.FeatureNames();

    /// <summary>Runs post-resume work, then completes the checkpoint attempt (Go: postResume).</summary>
    private void PostResume()
    {
        Exception? err = null;
        try
        {
            StateControl.PostResume(K);
        }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException)
        {
            err = e;
        }
        K.OnCheckpointAttempt(err);
        if (err is not null)
        {
            Log.Warningf($"Killing the sandbox after post resume work failed: {err.Message}");
            K.Kill(Linux.WaitStatusTerminationSignal(Linux.SIGKILL));
        }
    }

    /// <summary>
    /// The host filesystem seccomp level to record in checkpoint metadata (Go:
    /// hostFSAccessForSave). Throws when the sandbox has not installed its
    /// seccomp filters yet.
    /// </summary>
    internal HostFSAccess HostFSAccessForSave()
    {
        LoaderState state;
        HostFSAccess hostFS;
        lock (Mu)
        {
            state = State;
            hostFS = HostFS;
        }
        if (state is not (LoaderState.Started or LoaderState.RestoringStarted or LoaderState.Restored))
        {
            throw new InvalidOperationException($"cannot checkpoint sandbox in state {state.String()}");
        }
        if (Root.Conf.DisableSeccomp && Root.Conf.DirectFS)
        {
            return HostFSAccess.ReadWrite;
        }
        return hostFS;
    }

    /// <summary>
    /// The host filesystem access that the seccomp filters of a checkpointed
    /// sandbox allowed (Go: savedHostFSAccess). Throws for missing or
    /// unrecognized metadata.
    /// </summary>
    internal static HostFSAccess SavedHostFSAccess(IReadOnlyDictionary<string, string> metadata)
    {
        if (!metadata.TryGetValue(HostFSKey, out string? saved))
        {
            throw new InvalidOperationException($"missing {Gvx.GoText.Quote(HostFSKey)} checkpoint metadata");
        }
        for (HostFSAccess access = HostFSAccess.None; access <= HostFSAccess.ReadWrite; access++)
        {
            if (access.String() == saved)
            {
                return access;
            }
        }
        throw new InvalidOperationException($"invalid {Gvx.GoText.Quote(HostFSKey)} checkpoint metadata value {Gvx.GoText.Quote(saved)}");
    }

    // Go: stopIfKilled. Stops a no-root-container sandbox once its kernel is killed.
    internal void StopIfKilled()
    {
        if (_noRootContainer.Enabled && K.TaskSet()!.IsExiting())
        {
            _noRootContainer.Stop();
        }
    }
}
