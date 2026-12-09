// Port of Kernel.LoadFrom and loadMemoryFiles (pkg/sentry/kernel/kernel.go
// and kernel_restore.go): the restore of a checkpoint.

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
    public void LoadFrom(IContext ctx, Stream r, Time.IClocks clocks, Ktime.ITimerScheduler? scheduler = null, Inet.INetworkArgs? networkArgs = null)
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

        LoadMemoryFiles(ctx, r);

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

    // Go: loadMemoryFiles, with no private memory files.
    private void LoadMemoryFiles(IContext ctx, Stream r)
    {
        _mf!.LoadFrom(ctx, r);
        var meta = new StateModel.Sentry.Kernel.PrivateMemoryFileMetadata();
        StateT.Load(r, meta);
        if (meta.owners.Length != 0)
        {
            throw new StateException("private memory files are not restored by the port");
        }
    }
}
