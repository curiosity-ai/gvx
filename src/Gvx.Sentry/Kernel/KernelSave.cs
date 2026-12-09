// Port of Kernel.SaveTo and saveToLocked (pkg/sentry/kernel/kernel.go):
// the checkpoint of a paused kernel.

using Gvx.Sentry.StateModel;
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
    /// stack drops its NIC configuration when it does not).
    /// </summary>
    /// <remarks>Precondition: the kernel is paused (Pause).</remarks>
    public void SaveTo(IContext ctx, Stream stateFile, bool graphEngine = true, bool resume = true)
    {
        Inet.IStack? netStack = _rootNetworkNamespace?.Stack();
        if (netStack is not null)
        {
            // Go pauses the stack after it saves the feature set, which
            // touches no network state.
            netStack.SetRemoveConf(!resume);
            netStack.Pause();
        }
        try
        {
            SaveToLocked(ctx, stateFile, graphEngine);
        }
        finally
        {
            netStack?.Resume();
        }
    }

    private void SaveToLocked(IContext ctx, Stream stateFile, bool graphEngine)
    {
        lock (_extMu)
        {
            VFS().PrepareSave(ctx);
            PauseTimeLocked(ctx);
            var saver = new ModelSaver(ctx);
            try
            {
                // Go saves the feature set first, so a restore can check it
                // before it loads the rest.
                StateModel.Cpuid.FeatureSet fs = FeatureSetModel();
                StateModel.Sentry.Kernel.Kernel km = ToModel(saver);
                if (graphEngine)
                {
                    StateT.SaveGraph(stateFile, fs, saver.Ctx);
                    StateT.SaveGraph(stateFile, km, saver.Ctx);
                }
                else
                {
                    StateT.SaveLegacy(stateFile, fs, saver.Ctx);
                    StateT.SaveLegacy(stateFile, km, saver.Ctx);
                }
                _mf!.SaveTo(ctx, stateFile);
                var meta = new StateModel.Sentry.Kernel.PrivateMemoryFileMetadata();
                if (graphEngine)
                {
                    StateT.SaveGraph(stateFile, meta, saver.Ctx);
                }
                else
                {
                    StateT.SaveLegacy(stateFile, meta, saver.Ctx);
                }
            }
            finally
            {
                saver.Release();
                ResumeTimeLocked(ctx);
            }
        }
    }
}
