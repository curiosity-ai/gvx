// Port of the nvproxy methods of pkg/sentry/devices/nvproxy/object.go.

using Gvx.Abi.Nvgpu;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

internal sealed partial class NvidiaProxy
{
    /// <summary>
    /// Records the allocation of a driver object with class c and handle h in
    /// client, represented by o. Each non-zero handle in parentH and deps is
    /// a dependency of the object (Go: objAdd). Precondition: client.ObjsMu
    /// is locked.
    /// </summary>
    public void ObjAdd(IContext ctx, RootClient client, Handle h, ClassID c, NvObject o, Handle parentH, params ReadOnlySpan<Handle> deps)
    {
        if (h.Val == NvgpuPkg.NV01_NULL_OBJECT)
        {
            Log.Traceback($"nvproxy: new object (class {c}) has invalid handle {h}");
            return;
        }
        o.Nvp = this;
        o.Client = client;
        o.Class = c;
        o.Handle = h;
        o.Parent = parentH;
        if (client.Resources.ContainsKey(h))
        {
            Log.Warningf($"nvproxy: handle {client.Handle}:{h} already in use");
        }
        client.Resources[h] = o;

        if (parentH.Val != NvgpuPkg.NV01_NULL_OBJECT)
        {
            if (!client.Resources.TryGetValue(parentH, out NvObject? parent))
            {
                Log.Traceback($"nvproxy: new object {client.Handle}:{h} (class {c}) has invalid parent handle {parentH}");
            }
            else
            {
                ObjDep(o, parent);
            }
        }
        foreach (Handle depH in deps)
        {
            if (depH.Val == NvgpuPkg.NV01_NULL_OBJECT)
            {
                continue;
            }
            if (!client.Resources.TryGetValue(depH, out NvObject? dep))
            {
                Log.Traceback($"nvproxy: new object {client.Handle}:{h} (class {c}) has invalid dependency handle {depH}");
                continue;
            }
            ObjDep(o, dep);
        }
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: added object {client.Handle}:{h} (class {c}) with parent {parentH}");
        }
    }

    /// <summary>Records that o1 depends on o2 (Go: objDep).</summary>
    public static void ObjDep(NvObject o1, NvObject o2)
    {
        (o1.Deps ??= []).Add(o2);
        (o2.Rdeps ??= []).Add(o1);
    }

    /// <summary>
    /// Records the duplication of object srcH of clientSrc to handle dstH of
    /// clientDst with parent parentDstH (Go: objDup). Precondition: both
    /// clients' ObjsMu are locked.
    /// </summary>
    public void ObjDup(IContext ctx, RootClient clientDst, RootClient clientSrc, Handle dstH, Handle parentDstH, Handle srcH)
    {
        NvObject? oSrc = clientSrc.GetObject(ctx, srcH);
        if (oSrc is null)
        {
            return;
        }
        ObjAdd(ctx, clientDst, dstH, oSrc.Class, new MiscObject(), parentDstH);
    }

    /// <summary>
    /// Returns the client with handle clientH with its ObjsMu locked, or null
    /// (Go: getClientWithLock). The caller unlocks client.ObjsMu.
    /// </summary>
    public RootClient? GetClientWithLock(IContext ctx, Handle clientH)
    {
        RootClient? client;
        lock (ClientsMu)
        {
            Clients.TryGetValue(clientH, out client);
        }
        if (client is null)
        {
            Log.Warningf($"nvproxy: failed to get client with unknown handle {clientH}");
            return null;
        }
        client.ObjsMu.Enter();
        if (client.Released)
        {
            Log.Warningf($"nvproxy: client {client.Handle} is already released");
            client.ObjsMu.Exit();
            return null;
        }
        return client;
    }

    /// <summary>
    /// Returns the clients with the given handles with their ObjsMu locked
    /// (Go: getClientsWithLock). The caller calls UnlockClients.
    /// </summary>
    public bool GetClientsWithLock(IContext ctx, Handle clientH1, Handle clientH2, out RootClient? client1, out RootClient? client2)
    {
        lock (ClientsMu)
        {
            Clients.TryGetValue(clientH1, out client1);
            Clients.TryGetValue(clientH2, out client2);
        }
        if (client1 is null || client2 is null)
        {
            Log.Warningf($"nvproxy: failed to get clients with unknown handles {clientH1} and {clientH2}");
            client1 = client2 = null;
            return false;
        }
        // Lock in handle order to avoid deadlock, as the driver does in
        // rs_server.c:_serverLockDualClientWithLockInfo().
        if (client1 == client2)
        {
            client1.ObjsMu.Enter();
        }
        else if (client1.Handle.Val < client2.Handle.Val)
        {
            client1.ObjsMu.Enter();
            client2.ObjsMu.Enter();
        }
        else
        {
            client2.ObjsMu.Enter();
            client1.ObjsMu.Enter();
        }
        if (client1.Released || client2.Released)
        {
            Log.Warningf($"nvproxy: client {client1.Handle} or {client2.Handle} is already released");
            UnlockClients(client1, client2);
            client1 = client2 = null;
            return false;
        }
        return true;
    }

    public static void UnlockClients(RootClient client1, RootClient client2)
    {
        if (client1 == client2)
        {
            client1.ObjsMu.Exit();
        }
        else
        {
            client1.ObjsMu.Exit();
            client2.ObjsMu.Exit();
        }
    }

    /// <summary>
    /// Frees an object and its transitive dependents, returning actions to
    /// run after nvproxy locks are released (Go: objFree). Precondition:
    /// client.ObjsMu is locked.
    /// </summary>
    public List<Action>? ObjFree(IContext ctx, RootClient client, Handle h)
    {
        // serverFreeResourceTree() permits recursive frees; nvproxy does not.
        if (!client.FreeListEmpty)
        {
            throw new InvalidOperationException("nvproxy.objFree called with non-empty free list (possible recursion?)");
        }
        if (!client.Resources.TryGetValue(h, out NvObject? o))
        {
            // The driver permits freeing nonexistent handles as a no-op
            // (RS_COMPATABILITY_MODE), and applications do this.
            Log.Infof($"nvproxy: freeing object with unknown handle {client.Handle}:{h}");
            return null;
        }
        client.ObjsFreeSet ??= [];
        client.PrependFreedLockedRecursive(o);
        List<Action>? deferReleases = null;
        while (!client.FreeListEmpty)
        {
            NvObject o2 = client.FreeHead!;
            Action? deferRelease = o2.Release(ctx);
            if (deferRelease is not null)
            {
                (deferReleases ??= []).Add(deferRelease);
            }
            if (o2.Deps is not null)
            {
                foreach (NvObject o3 in o2.Deps)
                {
                    o3.Rdeps?.Remove(o2);
                }
            }
            o2.Client.Resources.Remove(o2.Handle);
            client.FreeListRemove(o2);
            client.ObjsFreeSet.Remove(o2);
            if (Log.IsLogging(LogLevel.Debug))
            {
                Log.Debugf($"nvproxy: freed object {o2.Client.Handle}:{o2.Handle} (class {o2.Class})");
            }
        }
        return deferReleases;
    }
}
