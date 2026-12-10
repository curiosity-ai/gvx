// Port of runsc/boot/autosave.go: getTargetForSaveResume,
// getTargetForSaveRestore, enableAutosave, and configureInitSyscall. A task
// that calls init_module triggers a save of the sandbox after the call, as
// the syscall tests of the Go tree expect.

using Gvx.Fd;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.State.Stateio;
using HostFD = Gvx.Fd.FD;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using StateSaveOpts = Gvx.Sentry.State.SaveOpts;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Runsc.Boot;

public sealed partial class Loader
{
    // Go: getTargetForSaveResume. Discards the state: the sandbox only needs
    // to keep running after the save.
    private Action<KernelT> TargetForSaveResume() => _ =>
    {
        var saveOpts = new StateSaveOpts { Autosave = true, Resume = true, Destination = Stream.Null };
        try
        {
            SaveWithOptsIgnoringError(saveOpts);
        }
        finally
        {
            saveOpts.Close();
        }
    };

    // Go: getTargetForSaveRestore. Saves once, to files.
    private Action<KernelT> TargetForSaveRestore(HostFD[] files)
    {
        if (files.Length != 1 && files.Length != 3)
        {
            throw new InvalidOperationException($"Unexpected number of files: {files.Length}");
        }
        int once = 0;
        return _ =>
        {
            if (Interlocked.Exchange(ref once, 1) != 0)
            {
                return;
            }
            var saveOpts = new StateSaveOpts { Autosave = true, Resume = false, Destination = new FDStream(files[0]) };
            if (files.Length == 3)
            {
                saveOpts.PagesMetadata = new BufioWriteCloser(new FDStream(files[1]));
                saveOpts.PagesFile = PagesFile.NewFDWriterDefault((int)files[2].Release());
            }
            try
            {
                SaveWithOptsIgnoringError(saveOpts);
            }
            finally
            {
                saveOpts.Close();
            }
        };
    }

    // Go ignores the error of saveWithOpts here; it is logged and recorded
    // as the checkpoint attempt's result.
    private void SaveWithOptsIgnoringError(StateSaveOpts saveOpts)
    {
        try
        {
            SaveWithOpts(saveOpts, new SaveRestoreExecOpts());
        }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException or Gvx.State.StateException)
        {
            Log.Warningf($"Autosave failed: {e.Message}");
        }
    }

    /// <summary>
    /// Enables automatic save and restore for syscall tests (Go:
    /// enableAutosave). Go's caller ignores the error of a missing
    /// init_module, so this stops at that table without one.
    /// </summary>
    internal void EnableAutosave(bool isResume, HostFD[] files)
    {
        Action<KernelT> target = isResume ? TargetForSaveResume() : TargetForSaveRestore(files);
        foreach (SyscallTable table in SyscallTable.SyscallTables())
        {
            if (!StracePkg.Lookup(table.OS, table.Arch, out var sys))
            {
                continue;
            }
            if (!ConfigureInitSyscall(table, sys!, "init_module", SyscallFlags.ExternalAfterEnable))
            {
                return;
            }
            // Set the external hook to the closure above.
            table.External = target;
        }
    }

    // Go: configureInitSyscall. Sets the trigger of the save and restore
    // syscall tests, and calls External after the syscall runs.
    private static bool ConfigureInitSyscall(SyscallTable table, Gvx.Sentry.Strace.SyscallMap sys, string initSyscall, uint syscallFlag)
    {
        if (!sys.ConvertToSysno(initSyscall, out ulong sysno))
        {
            return false;
        }
        Log.Infof($"sysno {sysno} name {initSyscall}");
        table.FeatureEnable.Enable(syscallFlag, new HashSet<ulong> { sysno }, false);
        table.ExternalFilterBefore = (_, _, _) => false;
        table.ExternalFilterAfter = (_, _, _) => true;
        return true;
    }
}
