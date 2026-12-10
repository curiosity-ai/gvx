// Port of Kernel.ExtractRootfsUpperLayer (pkg/sentry/kernel/kernel.go):
// a partial restore that loads a checkpoint and writes the upper layer of
// its root filesystem as a tar archive.

using Gvx.Sentry.StateModel;
using Gvx.Sentry.Vfs;
using Gvx.State;
using Microsoft.Win32.SafeHandles;
using StateT = Gvx.State.State;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>
    /// Partially restores the checkpoint in r and writes the upper layer of
    /// the root filesystem to outFD as a tar archive (Go:
    /// ExtractRootfsUpperLayer). Unlike LoadFrom, it neither checks the CPU
    /// features nor restores networking or the VFS. Throws StateException
    /// with Go's text.
    /// </summary>
    /// <remarks>Precondition: the kernel is not in use.</remarks>
    public void ExtractRootfsUpperLayer(IContext ctx, Stream r, AsyncMFLoader? asyncMFLoader, Time.IClocks clocks, SafeFileHandle outFD)
    {
        long loadStart = Environment.TickCount64;

        // Load the pre-saved CPUID feature set.
        StateModelArch.Check();
        var fsModel = new StateModel.Cpuid.FeatureSet();
        StateT.Load(r, fsModel);
#if GVX_ARM64
        FeatureSetArm64 = Gvx.Cpuid.Arm64.FeatureSet.FromState(fsModel.hwCap.hwCap1, fsModel.hwCap.hwCap2, fsModel.cpuFreqMHz,
            fsModel.cpuImplHex, fsModel.cpuArchDec, fsModel.cpuVarHex, fsModel.cpuPartHex, fsModel.cpuRevDec);
#else
        FeatureSetAmd64 = Gvx.Cpuid.Amd64.FeatureSet.FromState(fsModel.Function.Span, fsModel.hwCap.hwCap1, fsModel.hwCap.hwCap2);
#endif

        var km = new StateModel.Sentry.Kernel.Kernel();
        StateT.Load(r, km);
        var loader = new ModelLoader(ctx);
        FromModel(loader, km, null);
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
        else if (asyncMFLoader.WaitMetadata() is { } merr)
        {
            // The upper layer may keep its data in a private MemoryFile,
            // which must be loaded before TarUpperLayer reads it.
            throw new StateException($"failed to load MemoryFile metadata: {merr.Message}");
        }

        TimekeeperField!.SetClocks(clocks, _vdsoParams!);
        Log.Infof($"Overall load took [{new Gvx.Time.Duration((Environment.TickCount64 - loadStart) * 1_000_000)}] after async work");

        // Serialize the upper layer of the root filesystem.
        if (GlobalInitMountNamespace() is not { } mntns)
        {
            throw new StateException("cannot serialize rootfs upper layer: sandbox has no root mount namespace");
        }
        VirtualDentry root = mntns.Root(ctx);
        try
        {
            if (root.Mount.Filesystem().Impl() is not ITarSerializer ts)
            {
                throw new StateException("rootfs is not an overlayfs");
            }
            try
            {
                ts.TarUpperLayer(ctx, outFD);
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw new StateException($"failed to serialize rootfs upper layer to tar: {e.Message}");
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }
}
