// Port of pkg/sentry/devices/nvproxy/object.go and object_free_list.go:
// tracking of driver objects and their dependencies.

using System.Runtime.InteropServices;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Sentry.Mm;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>
/// A driver object (Go: object plus objectImpl). Subclasses are the Go types
/// that embed object.
/// </summary>
internal abstract class NvObject
{
    // Initialized by ObjAdd and immutable thereafter.
    public NvidiaProxy Nvp = null!;
    public RootClient Client = null!; // may be this
    public ClassID Class;
    public Handle Handle; // in Client.Resources, and also Nvp.Clients if this is a RootClient
    public Handle Parent;

    // Objects this object depends on, and objects that depend on it.
    // Parent/child relationships count as dependencies. Protected by
    // Client.ObjsMu.
    public HashSet<NvObject>? Deps;
    public HashSet<NvObject>? Rdeps;

    // Free list links (Go: objectFreeEntry).
    public NvObject? FreeNext;
    public NvObject? FreePrev;

    /// <summary>
    /// Called when the driver object is freed. May return an action to run
    /// after nvproxy locks are released. Precondition: Client.ObjsMu is locked.
    /// </summary>
    public abstract Action? Release(IContext ctx);

    public override string ToString() => $"*nvproxy.{GoTypeName}";

    protected abstract string GoTypeName { get; }
}

/// <summary>The parameters of an NV_ESC_RM_ALLOC, kept for restore (Go: capturedRmAllocParams).</summary>
internal sealed class CapturedRmAllocParams
{
    public FrontendFD Fd = null!;
    public NVOS64_PARAMETERS IoctlParams;
    public RS_ACCESS_MASK RightsRequested;
    public byte[]? AllocParams;

    public static CapturedRmAllocParams Capture<T>(FrontendFD fd, in NVOS64_PARAMETERS ioctlParams, in RS_ACCESS_MASK rightsRequested, ReadOnlySpan<T> allocParams) where T : unmanaged =>
        new()
        {
            Fd = fd,
            IoctlParams = ioctlParams,
            RightsRequested = rightsRequested,
            AllocParams = allocParams.IsEmpty ? null : MemoryMarshal.AsBytes(allocParams).ToArray(),
        };
}

/// <summary>A driver object allocated by NV_ESC_RM_ALLOC of no more specific type (Go: rmAllocObject).</summary>
internal sealed class RmAllocObject(CapturedRmAllocParams p) : NvObject
{
    public readonly CapturedRmAllocParams Params = p;

    public override Action? Release(IContext ctx) => null;

    protected override string GoTypeName => "rmAllocObject";
}

/// <summary>A driver object allocated by something other than NV_ESC_RM_ALLOC (Go: miscObject).</summary>
internal sealed class MiscObject : NvObject
{
    public override Action? Release(IContext ctx) => null;

    protected override string GoTypeName => "miscObject";
}

/// <summary>An NV01_ROOT_CLIENT (Go: rootClient).</summary>
internal sealed class RootClient(CapturedRmAllocParams p) : NvObject
{
    public readonly Lock ObjsMu = new();

    // Protected by ObjsMu.
    public NvObject? FreeHead;
    public NvObject? FreeTail;
    public HashSet<NvObject>? ObjsFreeSet;
    public readonly Dictionary<Handle, NvObject> Resources = [];
    public bool Released;

    public readonly CapturedRmAllocParams Params = p;

    public override Action? Release(IContext ctx)
    {
        Released = true;
        lock (Nvp.ClientsMu)
        {
            Params.Fd.Clients?.Remove(this);
            Nvp.Clients.Remove(Handle);
        }
        return null;
    }

    protected override string GoTypeName => "rootClient";

    /// <summary>Precondition: ObjsMu is locked.</summary>
    public NvObject? GetObject(IContext ctx, Handle h)
    {
        if (!Resources.TryGetValue(h, out NvObject? o))
        {
            Log.Warningf($"nvproxy: failed to get object with unknown handle {Handle}:{h}");
            return null;
        }
        return o;
    }

    /// <summary>
    /// Records that the object with handle h1 depends on the object with
    /// handle h2 (Go: objAddDep). Precondition: ObjsMu is locked.
    /// </summary>
    public void ObjAddDep(Handle h1, Handle h2)
    {
        if (h1.Val == 0 || h2.Val == 0)
        {
            return;
        }
        if (!Resources.TryGetValue(h1, out NvObject? o1))
        {
            Log.Traceback($"nvproxy: invalid handle {Handle}:{h1}");
            return;
        }
        if (!Resources.TryGetValue(h2, out NvObject? o2))
        {
            Log.Traceback($"nvproxy: invalid handle {Handle}:{h2}");
            return;
        }
        NvidiaProxy.ObjDep(o1, o2);
    }

    // Free list operations (Go: objectFreeList).
    public bool FreeListEmpty => FreeHead is null;

    public void FreeListPushFront(NvObject o)
    {
        o.FreeNext = FreeHead;
        o.FreePrev = null;
        if (FreeHead is not null)
        {
            FreeHead.FreePrev = o;
        }
        else
        {
            FreeTail = o;
        }
        FreeHead = o;
    }

    public void FreeListRemove(NvObject o)
    {
        if (o.FreePrev is not null)
        {
            o.FreePrev.FreeNext = o.FreeNext;
        }
        else if (FreeHead == o)
        {
            FreeHead = o.FreeNext;
        }
        if (o.FreeNext is not null)
        {
            o.FreeNext.FreePrev = o.FreePrev;
        }
        else if (FreeTail == o)
        {
            FreeTail = o.FreePrev;
        }
        o.FreeNext = o.FreePrev = null;
    }

    /// <summary>Precondition: ObjsMu is locked.</summary>
    public void PrependFreedLockedRecursive(NvObject o)
    {
        if (!ObjsFreeSet!.Add(o))
        {
            // o is already on the free list; move it to the front so that it
            // remains freed before our caller's o.
            FreeListRemove(o);
        }
        FreeListPushFront(o);
        // The driver frees an object's children and dependents first
        // (src/nvidia/src/libraries/resserv/src/rs_server.c:
        // serverFreeResourceTree()).
        if (o.Rdeps is not null)
        {
            foreach (NvObject o2 in o.Rdeps.ToArray())
            {
                PrependFreedLockedRecursive(o2);
            }
        }
    }
}

/// <summary>Application memory pinned and mirrored into the sentry (Go: appMirror).</summary>
internal struct AppMirror
{
    public PinnedRange[] PinnedRanges;

    // If M is non-zero, it is the start of a mapping of length Len that is
    // unmapped on release. Unmapping is deferred because it is expensive.
    public ulong M;
    public ulong Len;

    public readonly void Release(IContext ctx)
    {
        if (M != 0)
        {
            long r = DeviceProxyHost.Current.Munmap(M, Len);
            if (r < 0)
            {
                Log.Warningf($"nvproxy: failed to unmap {Nvproxy.GoHex(M)}-{Nvproxy.GoHex(M + Len)}: {DeviceProxyHost.Err(r).Message()}");
            }
        }
        if (PinnedRanges is not null)
        {
            Gvx.Sentry.Mm.Mm.Unpin(PinnedRanges);
        }
    }
}

/// <summary>An NV01_MEMORY_SYSTEM_OS_DESCRIPTOR (Go: osDescMem).</summary>
internal sealed class OsDescMem : NvObject
{
    public AppMirror AppMirror;

    // Whether the backing pages were pinned for writing.
    public bool PinnedWritable;

    public override Action? Release(IContext ctx)
    {
        // Unpin pages (which takes MM locks) without holding nvproxy locks.
        return () =>
        {
            AppMirror.Release(ctx);
            if (Log.IsLogging(LogLevel.Debug))
            {
                ulong total = 0;
                foreach (PinnedRange pr in AppMirror.PinnedRanges ?? [])
                {
                    total += pr.Source.Length();
                }
                Log.Debugf($"nvproxy: unpinned {total} bytes for released OS descriptor");
            }
        };
    }

    protected override string GoTypeName => "osDescMem";
}
