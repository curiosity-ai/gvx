// Port of Kernel.ReplaceFSContextRoots from pkg/sentry/kernel/kernel.go,
// used by pivot_root(2).

using Gvx.Sentry.Vfs;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>
    /// Points every task root and working directory at oldRoot to newRoot
    /// (Go: ReplaceFSContextRoots).
    /// </summary>
    public void ReplaceFSContextRoots(IContext ctx, VirtualDentry oldRoot, VirtualDentry newRoot)
    {
        int oldRootDecRefs = 0;
        foreach (var t in Tasks!.Root.TasksList())
        {
            lock (t.Mu)
            {
                if (t.FSContext() is { } fsc)
                {
                    oldRootDecRefs += fsc.ReplaceRoots(oldRoot, newRoot);
                }
            }
        }
        for (int i = 0; i < oldRootDecRefs; i++)
        {
            oldRoot.DecRef(ctx);
        }
    }
}

public sealed partial class FSContext
{
    // Replaces root and cwd equal to oldRoot. Returns the references on
    // oldRoot that the caller must drop.
    internal int ReplaceRoots(VirtualDentry oldRoot, VirtualDentry newRoot)
    {
        int n = 0;
        lock (_mu)
        {
            if (RootField == oldRoot)
            {
                newRoot.IncRef();
                n++;
                RootField = newRoot;
            }
            if (CwdField == oldRoot)
            {
                newRoot.IncRef();
                n++;
                CwdField = newRoot;
            }
        }
        return n;
    }
}
