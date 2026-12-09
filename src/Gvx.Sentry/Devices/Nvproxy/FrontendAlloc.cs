// Port of the allocation, memory, and object handlers of
// pkg/sentry/devices/nvproxy/frontend.go and frontend_unsafe.go: NV_ESC_RM_ALLOC
// and its classes, NV_ESC_RM_ALLOC_MEMORY, NV_ESC_RM_ALLOC_CONTEXT_DMA2,
// NV_ESC_RM_DUP_OBJECT, NV_ESC_RM_FREE, NV_ESC_RM_IDLE_CHANNELS,
// NV_ESC_RM_VID_HEAP_CONTROL, and NV_ESC_RM_MAP_MEMORY.

using System.Runtime.InteropServices;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;
using LinuxAbi = Gvx.Abi.Linux;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>Records the object created by a successful NV_ESC_RM_ALLOC (Go: rmAllocInvoke's addObjLocked).</summary>
internal delegate void AddObjFn<T>(ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rightsRequested, ref T allocParams, bool hasAllocParams) where T : unmanaged;

public static partial class Nvproxy
{
    private static Handle H(uint v) => new() { Val = v };

    private static RmAllocObject NewRmAllocObject<T>(FrontendFD fd, in NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref T allocParams, bool hasAllocParams) where T : unmanaged =>
        new(CapturedRmAllocParams.Capture(fd, p, rights, hasAllocParams ? MemoryMarshal.CreateReadOnlySpan(ref allocParams, 1) : default));

    /// <summary>Go: rmAllocContextDMA2.</summary>
    internal static Errno RmAllocContextDMA2(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS39Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS39_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: NV_ESC_RM_ALLOC_CONTEXT_DMA2 class {new ClassID(p.HClass)}");
        }
        // HObjectParent acts as the client (rmapi_deprecated_misc.c:
        // RmDeprecatedAllocContextDma()) ...
        NvidiaProxy nvp = fi.Fd.Dev.Nvp;
        RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.HObjectParent);
        if (client is null)
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
        }
        try
        {
            err = FrontendIoctlInvoke(ref fi, ref p, out n);
            if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
            {
                // ... and HMemory's parent acts as the parent of the new object.
                NvObject? hMemory = client.GetObject(fi.Ctx, p.HMemory);
                if (hMemory is not null)
                {
                    nvp.ObjAdd(fi.Ctx, client, p.HObjectNew, p.HClass, new MiscObject(), hMemory.Parent);
                }
            }
        }
        finally
        {
            client.ObjsMu.Exit();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>NV_ESC_RM_ALLOC_MEMORY (Go: rmAllocMemory).</summary>
    internal static Errno RmAllocMemory(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofIoctlNVOS02ParametersWithFD)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out IoctlNVOS02ParametersWithFD p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: NV_ESC_RM_ALLOC_MEMORY class {new ClassID(p.Params.HClass)}");
        }
        switch (p.Params.HClass)
        {
            case NvgpuPkg.NV01_MEMORY_SYSTEM:
                return RmAllocMemorySystem(ref fi, ref p, out n);
            case NvgpuPkg.NV01_MEMORY_LOCAL_PRIVILEGED:
            case NvgpuPkg.NV01_MEMORY_LOCAL_USER:
                return RmAllocMemorySimple(ref fi, ref p, out n);
            case NvgpuPkg.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR:
                return RmAllocOSDescriptor(ref fi, ref p, out n);
            default:
                Log.Warningf($"nvproxy: {HandlerErrors.Undefined} for NV_ESC_RM_ALLOC_MEMORY class {new ClassID(p.Params.HClass)}");
                return Errno.EINVAL;
        }
    }

    private static Errno RmAllocMemorySystem(ref FrontendIoctlState fi, ref IoctlNVOS02ParametersWithFD p, out ulong n)
    {
        n = 0;
        FileDescription? mapFileGeneric = GetFile(fi.T, p.FD);
        if (mapFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (mapFileGeneric.Impl() is not FrontendFD mapFile)
            {
                return Errno.EINVAL;
            }
            // "If the system memory is going to be mapped immediately, create
            // the mmap context for it now."
            bool createMmapCtx =
                ((p.Params.Flags >> NvgpuPkg.NVOS02_FLAGS_ALLOC_SHIFT) & NvgpuPkg.NVOS02_FLAGS_ALLOC_MASK) != NvgpuPkg.NVOS02_FLAGS_ALLOC_NONE &&
                ((p.Params.Flags >> NvgpuPkg.NVOS02_FLAGS_MAPPING_SHIFT) & NvgpuPkg.NVOS02_FLAGS_MAPPING_MASK) != NvgpuPkg.NVOS02_FLAGS_MAPPING_NO_MAP;
            if (createMmapCtx)
            {
                mapFile.MemmapFile.MmapMu.Enter();
            }
            try
            {
                if (createMmapCtx && mapFile.MemmapFile.MmapLength != 0)
                {
                    Log.Warningf($"nvproxy: attempted to reuse FD {p.FD} for NV_ESC_RM_MAP_MEMORY");
                    return Errno.EINVAL;
                }
                int origFD = p.FD;
                p.FD = mapFile.HostFD;
                NvidiaProxy nvp = fi.Fd.Dev.Nvp;
                RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.Params.HRoot);
                if (client is null)
                {
                    p.FD = origFD;
                    return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
                }
                Errno err;
                try
                {
                    err = FrontendIoctlInvoke(ref fi, ref p, out n);
                    if (err == Errno.NOERRNO && p.Params.Status == NvgpuPkg.NV_OK)
                    {
                        nvp.ObjAdd(fi.Ctx, client, p.Params.HObjectNew, p.Params.HClass, new MiscObject(), p.Params.HObjectParent);
                        if (createMmapCtx)
                        {
                            mapFile.MemmapFile.MmapLength = p.Params.Limit + 1;
                            mapFile.MemmapFile.MemType = GetMemoryType(mapFile.Dev, NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_DEFAULT);
                        }
                    }
                }
                finally
                {
                    client.ObjsMu.Exit();
                }
                p.FD = origFD;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
            }
            finally
            {
                if (createMmapCtx)
                {
                    mapFile.MemmapFile.MmapMu.Exit();
                }
            }
        }
        finally
        {
            mapFileGeneric.DecRef(fi.Ctx);
        }
    }

    private static Errno RmAllocMemorySimple(ref FrontendIoctlState fi, ref IoctlNVOS02ParametersWithFD p, out ulong n)
    {
        n = 0;
        // These shouldn't use FD; clobber it to be sure.
        int origFD = p.FD;
        p.FD = -1;
        NvidiaProxy nvp = fi.Fd.Dev.Nvp;
        RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.Params.HRoot);
        if (client is null)
        {
            p.FD = origFD;
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
        }
        Errno err;
        try
        {
            err = FrontendIoctlInvoke(ref fi, ref p, out n);
            if (err == Errno.NOERRNO && p.Params.Status == NvgpuPkg.NV_OK)
            {
                nvp.ObjAdd(fi.Ctx, client, p.Params.HObjectNew, p.Params.HClass, new MiscObject(), p.Params.HObjectParent);
            }
        }
        finally
        {
            client.ObjsMu.Exit();
        }
        p.FD = origFD;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    private static int s_madvPopulateDisabled;

    /// <summary>
    /// Pins the page-aligned application range ar and maps it contiguously
    /// into the sentry, returning the mirror's address (Go: mirrorAppRange).
    /// </summary>
    internal static Errno MirrorAppRange(IContext ctx, KTask t, AddrRange ar, AccessType at, out AppMirror am, out ulong m)
    {
        m = 0;
        Errno err = t.MemoryManager()!.Pin(ctx, ar, at, false, out PinnedRange[] prs);
        am = new AppMirror { PinnedRanges = prs };
        bool ok = false;
        try
        {
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (prs.Length == 1)
            {
                PinnedRange pr = prs[0];
                err = pr.File.MapInternal(pr.FileRange(), at, out BlockSeq ims);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (ims.NumBlocks() == 1)
                {
                    // Use the single internal mapping directly.
                    m = (ulong)ims.Head().Addr;
                }
            }
            if (m == 0)
            {
                // Reserve a range in the sentry. If ar spans at least one whole
                // huge page, give the mirror the same huge page offset as ar to
                // preserve the alignment of mirrored huge pages.
                ulong resLen = ar.Length();
                bool align = false;
                Addr hugeStart = ar.Start.HugeRoundUp(out bool hugeOK);
                if (hugeOK && hugeStart < ar.End.HugeRoundDown())
                {
                    ulong paddedLen = resLen + HostArch.HugePageSize - HostArch.PageSize;
                    if (resLen < paddedLen)
                    {
                        resLen = paddedLen;
                        align = true;
                    }
                }
                long res = DeviceProxyHost.Current.Mmap(0, resLen, (int)LinuxAbi.PROT_NONE, (int)(LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_ANONYMOUS), -1, 0);
                if (res < 0)
                {
                    return DeviceProxyHost.Err(res);
                }
                am.M = (ulong)res;
                am.Len = resLen;
                m = (ulong)res;
                if (align)
                {
                    m += (ar.Start.Value - (ulong)res) & (HostArch.HugePageSize - 1);
                }
                // Mirror application mappings into the reserved range.
                ulong sentryAddr = m;
                foreach (PinnedRange pr in prs)
                {
                    err = pr.File.MapInternal(pr.FileRange(), at, out BlockSeq ims);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    while (!ims.IsEmpty)
                    {
                        Block im = ims.Head();
                        long r = DeviceProxyHost.Current.Mremap((ulong)im.Addr, 0, (ulong)im.Len, (int)(LinuxAbi.MREMAP_MAYMOVE | LinuxAbi.MREMAP_FIXED), sentryAddr);
                        if (r < 0)
                        {
                            return DeviceProxyHost.Err(r);
                        }
                        sentryAddr += (ulong)im.Len;
                        ims = ims.Tail();
                    }
                }
            }
            if (Volatile.Read(ref s_madvPopulateDisabled) == 0)
            {
                // The host driver pins mirrored pages with pin_user_pages(),
                // which does not unlock mmap_lock while faulting pages in.
                // Fault them in with MADV_POPULATE_READ/WRITE first, which
                // can unlock it.
                int advice = at.Write ? MadvPopulateWrite : MadvPopulateRead;
                long r = DeviceProxyHost.Current.Madvise(m, ar.Length(), advice);
                if (r < 0 && Interlocked.Exchange(ref s_madvPopulateDisabled, 1) == 0)
                {
                    Log.Infof($"PERF: nvproxy: disabling MADV_POPULATE_READ/WRITE before host driver pinning: {DeviceProxyHost.Err(r).Message()}");
                }
            }
            ok = true;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!ok)
            {
                am.Release(ctx);
                am = default;
                m = 0;
            }
        }
    }

    private const int MadvPopulateRead = 22;
    private const int MadvPopulateWrite = 23;

    private static Errno RmAllocOSDescriptor(ref FrontendIoctlState fi, ref IoctlNVOS02ParametersWithFD p, out ulong n)
    {
        n = 0;
        // Compare escape.c:RmAllocOsDescriptor() => RmCreateOsDescriptor().
        if (p.Params.HObjectNew.Val == NvgpuPkg.NV01_NULL_OBJECT)
        {
            // The driver would generate a handle without returning it, so the
            // pinned memory could not be tracked.
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_OBJECT_HANDLE);
        }
        AccessType at = AccessType.ReadOnly;
        if (((p.Params.Flags >> NvgpuPkg.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_SHIFT) & NvgpuPkg.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_MASK) != NvgpuPkg.NVOS02_FLAGS_ALLOC_USER_READ_ONLY_YES)
        {
            at = at with { Write = true };
        }
        Errno err = PinOSDescriptor(ref fi, p.Params.PMemory, p.Params.Limit, at, out OsDescMem? obj, out ulong m, out uint status);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (status != NvgpuPkg.NV_OK)
        {
            return FrontendFailWithStatus(ref fi, ref p, status);
        }
        bool keep = false;
        try
        {
            ulong origPMemory = p.Params.PMemory;
            p.Params.PMemory = m;
            // OS descriptors shouldn't use FD; clobber it to be sure.
            int origFD = p.FD;
            p.FD = -1;
            NvidiaProxy nvp = fi.Fd.Dev.Nvp;
            RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.Params.HRoot);
            if (client is null)
            {
                p.Params.PMemory = origPMemory;
                p.FD = origFD;
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
            }
            try
            {
                err = FrontendIoctlInvoke(ref fi, ref p, out n);
                if (err == Errno.NOERRNO && p.Params.Status == NvgpuPkg.NV_OK)
                {
                    nvp.ObjAdd(fi.Ctx, client, p.Params.HObjectNew, p.Params.HClass, obj!, p.Params.HObjectParent);
                    keep = true;
                    if (Log.IsLogging(LogLevel.Debug))
                    {
                        Log.Debugf($"nvproxy: pinned {p.Params.Limit + 1} bytes for OS descriptor with handle {p.Params.HObjectNew}");
                    }
                }
            }
            finally
            {
                client.ObjsMu.Exit();
            }
            p.Params.PMemory = origPMemory;
            p.FD = origFD;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
        }
        finally
        {
            if (!keep)
            {
                obj!.Release(fi.Ctx)?.Invoke();
            }
        }
    }

    /// <summary>
    /// Pins the application memory of an OS descriptor allocation and
    /// returns an OsDescMem owning the pin and the address of a contiguous
    /// sentry mapping. An invalid address or limit returns the status the
    /// host driver would (Go: pinOSDescriptor).
    /// </summary>
    private static Errno PinOSDescriptor(ref FrontendIoctlState fi, ulong pMemory, ulong limit, AccessType at, out OsDescMem? obj, out ulong m, out uint status)
    {
        obj = null;
        m = 0;
        status = NvgpuPkg.NV_OK;
        // Compare escape.c:RmCreateOsDescriptor().
        Addr appAddr = AddrFromP64(pMemory);
        if (!appAddr.IsPageAligned())
        {
            status = NvgpuPkg.NV_ERR_NOT_SUPPORTED;
            return Errno.NOERRNO;
        }
        ulong arLen = limit + 1;
        if (arLen == 0)
        {
            // integer overflow
            status = NvgpuPkg.NV_ERR_INVALID_LIMIT;
            return Errno.NOERRNO;
        }
        arLen = HostArch.PageRoundUp(arLen, out bool rok);
        AddrRange appAR = default;
        bool tok = rok;
        if (rok)
        {
            appAR = appAddr.ToRange(arLen, out tok);
        }
        if (!tok)
        {
            status = NvgpuPkg.NV_ERR_INVALID_ADDRESS;
            return Errno.NOERRNO;
        }
        Errno err = MirrorAppRange(fi.Ctx, fi.T, appAR, at, out AppMirror am, out m);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        obj = new OsDescMem { AppMirror = am, PinnedWritable = at.Write };
        return Errno.NOERRNO;
    }

    /// <summary>NV_ESC_RM_DUP_OBJECT (Go: rmDupObject).</summary>
    internal static Errno RmDupObject(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS55Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS55_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        NvidiaProxy nvp = fi.Fd.Dev.Nvp;
        if (!nvp.GetClientsWithLock(fi.Ctx, p.HClient, p.HClientSrc, out RootClient? clientDst, out RootClient? clientSrc))
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
        }
        try
        {
            err = FrontendIoctlInvoke(ref fi, ref p, out n);
            if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
            {
                nvp.ObjDup(fi.Ctx, clientDst!, clientSrc!, p.HObject, p.HParent, p.HObjectSrc);
            }
        }
        finally
        {
            NvidiaProxy.UnlockClients(clientDst!, clientSrc!);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>NV_ESC_RM_FREE (Go: rmFree).</summary>
    internal static Errno RmFree(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS00Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS00_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        NvidiaProxy nvp = fi.Fd.Dev.Nvp;
        RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.HRoot);
        if (client is null)
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
        }
        List<Action>? deferReleases = null;
        try
        {
            err = FrontendIoctlInvoke(ref fi, ref p, out n);
            if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
            {
                deferReleases = nvp.ObjFree(fi.Ctx, client, p.HObjectOld);
            }
        }
        finally
        {
            client.ObjsMu.Exit();
        }
        if (deferReleases is not null)
        {
            foreach (Action release in deferReleases)
            {
                release();
            }
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>NV_ESC_RM_ALLOC (Go: rmAlloc).</summary>
    internal static Errno RmAlloc(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        bool isNVOS64;
        if (fi.IoctlParamsSize == NvgpuPkg.SizeofNVOS21Parameters)
        {
            isNVOS64 = false;
        }
        else if (fi.IoctlParamsSize == NvgpuPkg.SizeofNVOS64Parameters)
        {
            isNVOS64 = true;
        }
        else
        {
            return Errno.EINVAL;
        }
        // Copy in parameters and convert to NVOS64Parameters, a superset of
        // all supported parameter types.
        NVOS64_PARAMETERS p;
        Errno err;
        if (isNVOS64)
        {
            err = CopyIn(fi.T, fi.IoctlParamsAddr, out p);
        }
        else
        {
            err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS21_PARAMETERS p21);
            p = p21.ToOS64();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // hClass determines the type of pAllocParms.
        err = FixupHClass(ref fi, ref p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: allocation class {new ClassID(p.HClass)}");
        }
        fi.Fd.Dev.Nvp.Abi.AllocationClass.TryGetValue(p.HClass, out AllocationClassHandler h);
        err = h.Handle(ref fi, ref p, isNVOS64, out n, out string? herr);
        if (err != Errno.NOERRNO && herr is not null)
        {
            Log.Warningf($"nvproxy: {herr} for allocation class {new ClassID(p.HClass)}");
            // Compare alloc_free.c:serverAllocResourceUnderLock() when
            // RsResInfoByExternalClassId() is null. Copy-out errors are
            // discarded, as in serverAllocApiCopyOut().
            p.Status = NvgpuPkg.NV_ERR_INVALID_CLASS;
            CopyOutAllocParams(fi.T, fi.IoctlParamsAddr, in p, isNVOS64);
            n = 0;
            return Errno.NOERRNO;
        }
        return err;
    }

    private static Errno CopyOutAllocParams(KTask t, Addr addr, in NVOS64_PARAMETERS p, bool isNVOS64)
    {
        if (isNVOS64)
        {
            return CopyOut(t, addr, in p);
        }
        NVOS21_PARAMETERS p21 = default;
        p21.FromOS64(p);
        return CopyOut(t, addr, in p21);
    }

    // See alloc_free.c:_fixupAllocParams() (Go: fixupHClass).
    private static Errno FixupHClass(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p)
    {
        // "NV01_EVENT isn't a valid class to allocate so overwrite it with
        // the subclass from the event params."
        if (p.HClass == NvgpuPkg.NV01_EVENT)
        {
            Errno err = CopyIn(fi.T, AddrFromP64(p.PAllocParms), out NV0005_ALLOC_PARAMETERS allocParams);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (p.HClass != allocParams.HClass)
            {
                if (Log.IsLogging(LogLevel.Debug))
                {
                    Log.Debugf($"nvproxy: overwriting allocation class {p.HClass:x8} with {allocParams.HClass:x8}");
                }
                p.HClass = allocParams.HClass;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// NV_ESC_RM_ALLOC for classes whose parameters need no translation and
    /// whose objects depend only on their parents (Go: rmAllocSimple).
    /// </summary>
    internal static Errno RmAllocSimple<T>(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) where T : unmanaged =>
        RmAllocSimpleParams<T>(ref fi, ref p, isNVOS64, AddSimpleObjDepParentLocked, out n);

    private static void AddSimpleObjDepParentLocked<T>(ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref T allocParams, bool hasAllocParams) where T : unmanaged =>
        fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref allocParams, hasAllocParams), p.HObjectParent);

    private static Errno RmAllocSimpleParams<T>(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, AddObjFn<T> addObj, out ulong n) where T : unmanaged
    {
        T allocParams = default;
        if (p.PAllocParms == 0)
        {
            return RmAllocInvoke(ref fi, ref p, ref allocParams, false, isNVOS64, addObj, out n);
        }
        n = 0;
        // The driver derives the parameter size from the class and ignores
        // ParamsSize (alloc_free.c:serverAllocApiCopyIn()).
        Errno err = Marshaller.CopyIn(fi.T, AddrFromP64(p.PAllocParms), ref allocParams, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = RmAllocInvoke(ref fi, ref p, ref allocParams, true, isNVOS64, addObj, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, AddrFromP64(p.PAllocParms), in allocParams);
    }

    /// <summary>Go: rmAllocNoParams.</summary>
    internal static Errno RmAllocNoParams(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n)
    {
        byte none = 0;
        return RmAllocInvoke(ref fi, ref p, ref none, false, isNVOS64, AddSimpleObjDepParentLocked, out n);
    }

    /// <summary>NV_EVENT_BUFFER (Go: rmAllocEventBuffer).</summary>
    internal static Errno RmAllocEventBuffer(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n)
    {
        n = 0;
        Errno err = CopyIn(fi.T, AddrFromP64(p.PAllocParms), out NV_EVENT_BUFFER_ALLOC_PARAMETERS allocParams);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (allocParams.HBufferHeader.Val == 0)
        {
            Log.Warningf($"nvproxy: rejecting NV_EVENT_BUFFER allocation with HBufferHeader == 0 (no translation available)");
            return Errno.EINVAL;
        }
        // notificationHandle is a frontend FD; 0 leaves the event buffer
        // without one (event_buffer.c:eventbufferConstruct_IMPL()).
        ulong origNotificationHandle = allocParams.NotificationHandle;
        FileDescription? eventFileGeneric = null;
        try
        {
            if (origNotificationHandle != 0)
            {
                eventFileGeneric = GetFile(fi.T, (int)origNotificationHandle);
                if (eventFileGeneric is null)
                {
                    return Errno.EINVAL;
                }
                if (eventFileGeneric.Impl() is not FrontendFD eventFile)
                {
                    return Errno.EINVAL;
                }
                allocParams.NotificationHandle = (ulong)eventFile.HostFD;
            }
            err = RmAllocInvoke(ref fi, ref p, ref allocParams, true, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_EVENT_BUFFER_ALLOC_PARAMETERS ap, bool _) =>
                fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, new MiscObject(), p.HObjectParent, ap.HBufferHeader, ap.HRecordBuffer, ap.HVardataBuffer), out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            allocParams.NotificationHandle = origNotificationHandle;
            return CopyOut(fi.T, AddrFromP64(p.PAllocParms), in allocParams);
        }
        finally
        {
            eventFileGeneric?.DecRef(fi.Ctx);
        }
    }

    /// <summary>NV01_ROOT, NV01_ROOT_NON_PRIV, and NV01_ROOT_CLIENT (Go: rmAllocRootClient).</summary>
    internal static Errno RmAllocRootClient(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n)
    {
        if (!new ClassID(p.HClass).IsRootClient())
        {
            throw new InvalidOperationException($"rmAllocRootClient() was invoked with HClass whose IsRootClient()==false: {GoHex(p.HClass)}");
        }
        return RmAllocSimpleParams<Handle>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? _, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref Handle ap, bool has) =>
        {
            var client = new RootClient(CapturedRmAllocParams.Capture(fi.Fd, p, rights, has ? MemoryMarshal.CreateReadOnlySpan(ref ap, 1) : default));
            NvidiaProxy nvp = fi.Fd.Dev.Nvp;
            lock (nvp.ClientsMu)
            {
                if (nvp.Clients.ContainsKey(p.HObjectNew))
                {
                    Log.Warningf($"nvproxy: client handle {p.HObjectNew} already in use");
                }
                nvp.Clients[p.HObjectNew] = client;
                (fi.Fd.Clients ??= []).Add(client);
            }
            lock (client.ObjsMu)
            {
                nvp.ObjAdd(fi.Ctx, client, p.HObjectNew, p.HClass, client, H(NvgpuPkg.NV01_NULL_OBJECT));
            }
        }, out n);
    }

    /// <summary>NV01_EVENT_OS_EVENT (Go: rmAllocEventOSEvent).</summary>
    internal static Errno RmAllocEventOSEvent(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n)
    {
        n = 0;
        Errno err = CopyIn(fi.T, AddrFromP64(p.PAllocParms), out NV0005_ALLOC_PARAMETERS allocParams);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? eventFileGeneric = GetFile(fi.T, (int)allocParams.Data);
        if (eventFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (eventFileGeneric.Impl() is not FrontendFD eventFile)
            {
                return Errno.EINVAL;
            }
            ulong origData = allocParams.Data;
            allocParams.Data = (ulong)eventFile.HostFD;
            err = RmAllocInvoke(ref fi, ref p, ref allocParams, true, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV0005_ALLOC_PARAMETERS ap, bool _) =>
                fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, new MiscObject(), p.HObjectParent), out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            allocParams.Data = origData;
            return CopyOut(fi.T, AddrFromP64(p.PAllocParms), in allocParams);
        }
        finally
        {
            eventFileGeneric.DecRef(fi.Ctx);
        }
    }

    /// <summary>Go: rmAllocMemoryVirtual.</summary>
    internal static Errno RmAllocMemoryVirtual(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_MEMORY_VIRTUAL_ALLOCATION_PARAMS>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_MEMORY_VIRTUAL_ALLOCATION_PARAMS ap, bool has) =>
        {
            // virt_mem_range.c:vmrangeConstruct_IMPL() => refAddDependant().
            // NV_MEMORY_VIRTUAL_SYSMEM_DYNAMIC_HVASPACE is not a dependency.
            Handle hvaSpace = ap.HVASpace;
            if (ap.HVASpace.Val == NvgpuPkg.NV_MEMORY_VIRTUAL_SYSMEM_DYNAMIC_HVASPACE)
            {
                hvaSpace.Val = NvgpuPkg.NV01_NULL_OBJECT;
            }
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, hvaSpace);
        }, out n);

    /// <summary>Go: rmAllocSMDebuggerSession.</summary>
    internal static Errno RmAllocSMDebuggerSession(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV83DE_ALLOC_PARAMETERS>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV83DE_ALLOC_PARAMETERS ap, bool has) =>
            // kernel_sm_debugger_session.c:ksmdbgssnConstruct_IMPL(); the
            // per-object RmDebuggerSession indirection is elided.
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.HClass3DObject), out n);

    /// <summary>Go: rmAllocContextDMA.</summary>
    internal static Errno RmAllocContextDMA(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CONTEXT_DMA_ALLOCATION_PARAMS>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CONTEXT_DMA_ALLOCATION_PARAMS ap, bool has) =>
            // context_dma.c:ctxdmaConstruct_IMPL() => refAddDependant().
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.HMemory), out n);

    /// <summary>
    /// Go: rmAllocChannelGroup. Channels, context shares, and graphics
    /// objects depend on the channel group's graphics context, which is
    /// represented as a dependency on the channel group (MIG is unsupported).
    /// </summary>
    internal static Errno RmAllocChannelGroup(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.HVASpace), out n);

    /// <summary>Go: rmAllocChannelGroupV615.</summary>
    internal static Errno RmAllocChannelGroupV615(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V615>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V615 ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS.HVASpace), out n);

    /// <summary>Go: rmAllocChannelGroupV620.</summary>
    internal static Errno RmAllocChannelGroupV620(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V620>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS_V620 ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.NV_CHANNEL_GROUP_ALLOCATION_PARAMETERS.HVASpace), out n);

    /// <summary>
    /// Go: rmAllocChannel. kernel_channel.c:kchannelConstruct_IMPL() =>
    /// refAddDependant(); the parent relationship covers the channel group.
    /// </summary>
    internal static Errno RmAllocChannel(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CHANNEL_ALLOC_PARAMS>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CHANNEL_ALLOC_PARAMS ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.HVASpace, ap.HContextShare), out n);

    /// <summary>Go: rmAllocChannelV570.</summary>
    internal static Errno RmAllocChannelV570(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CHANNEL_ALLOC_PARAMS_V570>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CHANNEL_ALLOC_PARAMS_V570 ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.NV_CHANNEL_ALLOC_PARAMS.HVASpace, ap.NV_CHANNEL_ALLOC_PARAMS.HContextShare), out n);

    /// <summary>Go: rmAllocChannelV610.</summary>
    internal static Errno RmAllocChannelV610(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CHANNEL_ALLOC_PARAMS_V610>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CHANNEL_ALLOC_PARAMS_V610 ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.HVASpace, ap.HContextShare), out n);

    /// <summary>Go: rmAllocContextShare. kernel_ctxshare.c:kctxshareapiConstruct_IMPL().</summary>
    internal static Errno RmAllocContextShare(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CTXSHARE_ALLOCATION_PARAMETERS>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CTXSHARE_ALLOCATION_PARAMETERS ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.HVASpace), out n);

    /// <summary>Go: rmAllocContextShareV620.</summary>
    internal static Errno RmAllocContextShareV620(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) =>
        RmAllocSimpleParams<NV_CTXSHARE_ALLOCATION_PARAMETERS_V620>(ref fi, ref p, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV_CTXSHARE_ALLOCATION_PARAMETERS_V620 ap, bool has) =>
            fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, NewRmAllocObject(fi.Fd, p, rights, ref ap, has), p.HObjectParent, ap.NV_CTXSHARE_ALLOCATION_PARAMETERS.HVASpace), out n);

    /// <summary>NV_IMEX_SESSION (Go: rmAllocIMEXSession).</summary>
    internal static Errno RmAllocIMEXSession(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n)
    {
        n = 0;
        // The driver derives the parameter size from the class.
        Errno err = CopyIn(fi.T, AddrFromP64(p.PAllocParms), out NV00F1_ALLOCATION_PARAMETERS allocParams);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong origCapDescriptor = allocParams.CapDescriptor;
        FileDescription? capsFileGeneric = GetFile(fi.T, (int)allocParams.CapDescriptor);
        if (capsFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (capsFileGeneric.Impl() is not OpenOnlyFD capsFile)
            {
                Log.Warningf($"nvproxy: rmAllocIMEXSession got capDescriptor file of incompatible type {capsFileGeneric.Impl().GetType()}");
                return Errno.EINVAL;
            }
            allocParams.CapDescriptor = (ulong)capsFile.HostFD;
            ulong origEventFD = allocParams.POsEvent;
            FileDescription? eventFileGeneric = GetFile(fi.T, (int)allocParams.POsEvent);
            if (eventFileGeneric is null)
            {
                return Errno.EINVAL;
            }
            try
            {
                if (eventFileGeneric.Impl() is not FrontendFD eventFile)
                {
                    return Errno.EINVAL;
                }
                allocParams.POsEvent = (ulong)eventFile.HostFD;
                err = RmAllocInvoke(ref fi, ref p, ref allocParams, true, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV00F1_ALLOCATION_PARAMETERS ap, bool _) =>
                    fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, new MiscObject(), p.HObjectParent), out n);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                allocParams.CapDescriptor = origCapDescriptor;
                allocParams.POsEvent = origEventFD;
                return CopyOut(fi.T, AddrFromP64(p.PAllocParms), in allocParams);
            }
            finally
            {
                eventFileGeneric.DecRef(fi.Ctx);
            }
        }
        finally
        {
            capsFileGeneric.DecRef(fi.Ctx);
        }
    }

    /// <summary>NV_MNCC_SESSION (Go: rmAllocMNCCSession).</summary>
    internal static Errno RmAllocMNCCSession(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n)
    {
        n = 0;
        Errno err = CopyIn(fi.T, AddrFromP64(p.PAllocParms), out NV77CC_ALLOC_PARAMETERS allocParams);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong origCapDescriptor = allocParams.CapDescriptor;
        FileDescription? capsFileGeneric = GetFile(fi.T, (int)allocParams.CapDescriptor);
        if (capsFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (capsFileGeneric.Impl() is not OpenOnlyFD capsFile)
            {
                Log.Warningf($"nvproxy: rmAllocMNCCSession got capDescriptor file of incompatible type {capsFileGeneric.Impl().GetType()}");
                return Errno.EINVAL;
            }
            allocParams.CapDescriptor = (ulong)capsFile.HostFD;
            err = RmAllocInvoke(ref fi, ref p, ref allocParams, true, isNVOS64, static (ref FrontendIoctlState fi, RootClient? client, ref NVOS64_PARAMETERS p, in RS_ACCESS_MASK rights, ref NV77CC_ALLOC_PARAMETERS ap, bool _) =>
                fi.Fd.Dev.Nvp.ObjAdd(fi.Ctx, client!, p.HObjectNew, p.HClass, new MiscObject(), p.HObjectParent), out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            allocParams.CapDescriptor = origCapDescriptor;
            return CopyOut(fi.T, AddrFromP64(p.PAllocParms), in allocParams);
        }
        finally
        {
            capsFileGeneric.DecRef(fi.Ctx);
        }
    }

    /// <summary>NV_MEMORY_MULTICAST_FABRIC (Go: rmAllocMulticastFabric).</summary>
    internal static Errno RmAllocMulticastFabric<T>(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, out ulong n) where T : unmanaged, IHasPOsEvent
    {
        n = 0;
        Errno err = CopyIn(fi.T, AddrFromP64(p.PAllocParms), out T allocParams);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // pOsEvent is optional (mem_multicast_fabric.c:
        // _memMulticastFabricDescriptorEnqueueWait()).
        P64 origEventFD = allocParams.GetPOsEvent();
        FileDescription? eventFileGeneric = null;
        try
        {
            if (origEventFD.Value != 0)
            {
                eventFileGeneric = GetFile(fi.T, (int)origEventFD.Value);
                if (eventFileGeneric is null)
                {
                    return Errno.EINVAL;
                }
                if (eventFileGeneric.Impl() is not FrontendFD eventFile)
                {
                    return Errno.EINVAL;
                }
                allocParams.SetPOsEvent((ulong)eventFile.HostFD);
            }
            err = RmAllocInvoke(ref fi, ref p, ref allocParams, true, isNVOS64, AddSimpleObjDepParentLocked, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            allocParams.SetPOsEvent(origEventFD);
            return CopyOut(fi.T, AddrFromP64(p.PAllocParms), in allocParams);
        }
        finally
        {
            eventFileGeneric?.DecRef(fi.Ctx);
        }
    }

    /// <summary>
    /// Invokes NV_ESC_RM_ALLOC with sentry copies of the application
    /// pointers, records the new object, and copies the parameters out (Go:
    /// rmAllocInvoke). NVOS64 parameters always go to the host, which
    /// handles them as the equivalent NVOS21 parameters.
    /// </summary>
    internal static Errno RmAllocInvoke<T>(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, ref T allocParams, bool hasAllocParams, bool isNVOS64, AddObjFn<T> addObj, out ulong n) where T : unmanaged
    {
        n = 0;
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            // Temporarily replace application pointers with sentry pointers.
            ulong origPAllocParms = p.PAllocParms;
            ulong origPRightsRequested = p.PRightsRequested;
            RS_ACCESS_MASK rightsRequested = default;
            Span<byte> rightsSpan = default;
            if (p.PRightsRequested != 0)
            {
                Errno cerr = Marshaller.CopyIn(fi.T, AddrFromP64(p.PRightsRequested), ref rightsRequested, out _);
                if (cerr != Errno.NOERRNO)
                {
                    return cerr;
                }
                rightsSpan = a.Put(in rightsRequested, out ulong rightsAddr);
                p.PRightsRequested = rightsAddr;
            }
            Span<byte> allocSpan = default;
            ulong allocAddr = 0;
            if (hasAllocParams)
            {
                allocSpan = a.Put(in allocParams, out allocAddr);
            }
            p.PAllocParms = allocAddr;

            NvidiaProxy nvp = fi.Fd.Dev.Nvp;
            RootClient? client = null;
            if (!new ClassID(p.HClass).IsRootClient())
            {
                client = nvp.GetClientWithLock(fi.Ctx, p.HRoot);
                if (client is null)
                {
                    p.PAllocParms = origPAllocParms;
                    p.PRightsRequested = origPRightsRequested;
                    return RmAllocFailWithStatus(ref fi, ref p, isNVOS64, NvgpuPkg.NV_ERR_INVALID_CLIENT);
                }
            }
            Errno err;
            try
            {
                uint origParamsSize = fi.IoctlParamsSize;
                fi.IoctlParamsSize = NvgpuPkg.SizeofNVOS64Parameters;
                err = FrontendIoctlInvoke(ref fi, ref p, out n);
                fi.IoctlParamsSize = origParamsSize;
                if (hasAllocParams)
                {
                    allocParams = MemoryMarshal.Read<T>(allocSpan);
                }
                if (!rightsSpan.IsEmpty)
                {
                    rightsRequested = MemoryMarshal.Read<RS_ACCESS_MASK>(rightsSpan);
                }
                if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
                {
                    addObj(ref fi, client, ref p, in rightsRequested, ref allocParams, hasAllocParams);
                }
            }
            finally
            {
                client?.ObjsMu.Exit();
            }
            p.PAllocParms = origPAllocParms;
            p.PRightsRequested = origPRightsRequested;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Copy updated params out to the application.
            if (p.PRightsRequested != 0)
            {
                err = CopyOut(fi.T, AddrFromP64(p.PRightsRequested), in rightsRequested);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOutAllocParams(fi.T, fi.IoctlParamsAddr, in p, isNVOS64);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    private static Errno RmAllocFailWithStatus(ref FrontendIoctlState fi, ref NVOS64_PARAMETERS p, bool isNVOS64, uint status)
    {
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: NV_ESC_RM_ALLOC internally failed: status={GoHex(status)}");
        }
        p.Status = status;
        return CopyOutAllocParams(fi.T, fi.IoctlParamsAddr, in p, isNVOS64);
    }

    /// <summary>See rmapi_deprecated_misc.c:RmDeprecatedIdleChannels() (Go: rmIdleChannels).</summary>
    internal static Errno RmIdleChannels(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS30Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS30_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (p.NumChannels == 0)
        {
            return RmIdleChannelsInvoke(ref fi, ref p, 0, 0, 0, out n);
        }
        if (!RmapiParamsSizeCheck(p.NumChannels, 4))
        {
            Log.Warningf($"nvproxy: NV_ESC_RM_IDLE_CHANNELS: NumChannels {p.NumChannels} is too large");
            return Errno.EINVAL;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            int size = (int)p.NumChannels * 4;
            Span<byte> clients = a.Alloc(size, out ulong clientsAddr);
            err = fi.T.CopyInBytes(AddrFromP64(p.Clients), clients, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Span<byte> devices = a.Alloc(size, out ulong devicesAddr);
            err = fi.T.CopyInBytes(AddrFromP64(p.Devices), devices, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Span<byte> channels = a.Alloc(size, out ulong channelsAddr);
            err = fi.T.CopyInBytes(AddrFromP64(p.Channels), channels, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = RmIdleChannelsInvoke(ref fi, ref p, clientsAddr, devicesAddr, channelsAddr, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(p.Clients), clients, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(p.Devices), devices, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return fi.T.CopyOutBytes(AddrFromP64(p.Channels), channels, out _);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    private static Errno RmIdleChannelsInvoke(ref FrontendIoctlState fi, ref NVOS30_PARAMETERS p, ulong clients, ulong devices, ulong channels, out ulong n)
    {
        ulong origClients = p.Clients, origDevices = p.Devices, origChannels = p.Channels;
        p.Clients = clients;
        p.Devices = devices;
        p.Channels = channels;
        Errno err = FrontendIoctlInvoke(ref fi, ref p, out n);
        p.Clients = origClients;
        p.Devices = origDevices;
        p.Channels = origChannels;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>Go: rmVidHeapControl.</summary>
    internal static Errno RmVidHeapControl(ref FrontendIoctlState fi, out ulong n) => RmVidHeapControlCommon(ref fi, false, out n);

    /// <summary>
    /// RmVidHeapControl for drivers that can pass
    /// NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR through (Go:
    /// rmVidHeapControlWithOSDescriptor).
    /// </summary>
    internal static Errno RmVidHeapControlWithOSDescriptor(ref FrontendIoctlState fi, out ulong n) => RmVidHeapControlCommon(ref fi, true, out n);

    private static Errno RmVidHeapControlCommon(ref FrontendIoctlState fi, bool allowAllocOSDescriptor, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS32Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS32_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Function determines the type of Data.
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: VID_HEAP_CONTROL function {p.Function}");
        }
        switch (p.Function)
        {
            case NvgpuPkg.NVOS32_FUNCTION_ALLOC_SIZE:
                return RmVidHeapControlAllocSize(ref fi, ref p, out n);
            case NvgpuPkg.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR:
                if (allowAllocOSDescriptor)
                {
                    return RmVidHeapControlAllocOSDescriptor(ref fi, ref p, out n);
                }
                break;
        }
        Log.Warningf($"nvproxy: {HandlerErrors.Undefined} for VID_HEAP_CONTROL function {p.Function}");
        return Errno.EINVAL;
    }

    private static Errno RmVidHeapControlAllocSize(ref FrontendIoctlState fi, ref NVOS32_PARAMETERS p, out ulong n)
    {
        n = 0;
        Span<byte> data = p.Data;
        ref NVOS32AllocSize s = ref MemoryMarshal.AsRef<NVOS32AllocSize>(data);
        ulong origAddress = s.Address;
        ulong addr = 0;
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> addrSpan = default;
            if (s.Address != 0)
            {
                Errno cerr = Marshaller.CopyIn(fi.T, AddrFromP64(s.Address), ref addr, out _);
                if (cerr != Errno.NOERRNO)
                {
                    return cerr;
                }
                addrSpan = a.Put(in addr, out ulong addrAddr);
                s.Address = addrAddr;
            }
            NvidiaProxy nvp = fi.Fd.Dev.Nvp;
            RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.HRoot);
            if (client is null)
            {
                s.Address = origAddress;
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
            }
            Errno err;
            try
            {
                err = FrontendIoctlInvoke(ref fi, ref p, out n);
                if (!addrSpan.IsEmpty)
                {
                    addr = MemoryMarshal.Read<ulong>(addrSpan);
                }
                // p was reread, so re-derive the view of Data.
                ref NVOS32AllocSize s2 = ref MemoryMarshal.AsRef<NVOS32AllocSize>((Span<byte>)p.Data);
                if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
                {
                    // rmapi_deprecated_vidheapctrl.c:_rmVidHeapControlAllocCommon()
                    if ((s2.Flags & NvgpuPkg.NVOS32_ALLOC_FLAGS_VIRTUAL) != 0)
                    {
                        // virtual_mem.c:virtmemConstruct_IMPL() => refAddDependant()
                        nvp.ObjAdd(fi.Ctx, client, s2.HMemory, NvgpuPkg.NV50_MEMORY_VIRTUAL, new MiscObject(), p.HObjectParent, p.HVASpace);
                    }
                    else
                    {
                        uint classID = NvgpuPkg.NV01_MEMORY_SYSTEM;
                        if (((s2.Attr2 >> NvgpuPkg.NVOS32_ATTR2_USE_EGM_SHIFT) & NvgpuPkg.NVOS32_ATTR2_USE_EGM_MASK) == NvgpuPkg.NVOS32_ATTR2_USE_EGM_TRUE)
                        {
                            classID = NvgpuPkg.NV_MEMORY_EXTENDED_USER;
                        }
                        else if (((s2.Attr >> NvgpuPkg.NVOS32_ATTR_LOCATION_SHIFT) & NvgpuPkg.NVOS32_ATTR_LOCATION_MASK) == NvgpuPkg.NVOS32_ATTR_LOCATION_VIDMEM)
                        {
                            classID = NvgpuPkg.NV01_MEMORY_LOCAL_USER;
                        }
                        nvp.ObjAdd(fi.Ctx, client, s2.HMemory, classID, new MiscObject(), p.HObjectParent);
                    }
                }
                s2.Address = origAddress;
            }
            finally
            {
                client.ObjsMu.Exit();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (origAddress != 0)
            {
                err = Marshaller.CopyOut(fi.T, AddrFromP64(origAddress), in addr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    private static Errno RmVidHeapControlAllocOSDescriptor(ref FrontendIoctlState fi, ref NVOS32_PARAMETERS p, out ulong n)
    {
        n = 0;
        ref NVOS32AllocOsDesc d = ref MemoryMarshal.AsRef<NVOS32AllocOsDesc>((Span<byte>)p.Data);
        // Compare escape.c:RmCreateOsDescriptor().
        AccessType at = AccessType.ReadOnly;
        if (((d.Attr2 >> NvgpuPkg.NVOS32_ATTR2_PROTECTION_USER_SHIFT) & NvgpuPkg.NVOS32_ATTR2_PROTECTION_USER_MASK) == NvgpuPkg.NVOS32_ATTR2_PROTECTION_USER_READ_WRITE)
        {
            at = at with { Write = true };
        }
        Errno err = PinOSDescriptor(ref fi, d.Descriptor, d.Limit, at, out OsDescMem? obj, out ulong m, out uint status);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (status != NvgpuPkg.NV_OK)
        {
            return FrontendFailWithStatus(ref fi, ref p, status);
        }
        bool keep = false;
        try
        {
            ulong origDescriptor = d.Descriptor;
            d.Descriptor = m;
            NvidiaProxy nvp = fi.Fd.Dev.Nvp;
            RootClient? client = nvp.GetClientWithLock(fi.Ctx, p.HRoot);
            if (client is null)
            {
                d.Descriptor = origDescriptor;
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
            }
            try
            {
                err = FrontendIoctlInvoke(ref fi, ref p, out n);
                ref NVOS32AllocOsDesc d2 = ref MemoryMarshal.AsRef<NVOS32AllocOsDesc>((Span<byte>)p.Data);
                if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
                {
                    // The driver returns the handle in HMemory, including when
                    // it generated the handle.
                    nvp.ObjAdd(fi.Ctx, client, d2.HMemory, NvgpuPkg.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR, obj!, p.HObjectParent);
                    keep = true;
                    if (Log.IsLogging(LogLevel.Debug))
                    {
                        Log.Debugf($"nvproxy: pinned {d2.Limit + 1} bytes for OS descriptor with handle {d2.HMemory}");
                    }
                }
                d2.Descriptor = origDescriptor;
            }
            finally
            {
                client.ObjsMu.Exit();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
        }
        finally
        {
            if (!keep)
            {
                obj!.Release(fi.Ctx)?.Invoke();
            }
        }
    }

    /// <summary>NV_ESC_RM_MAP_MEMORY (Go: rmMapMemory).</summary>
    internal static Errno RmMapMemory(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofIoctlNVOS33ParametersWithFD)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out IoctlNVOS33ParametersWithFD p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? mapFileGeneric = GetFile(fi.T, p.FD);
        if (mapFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (mapFileGeneric.Impl() is not FrontendFD mapFile)
            {
                return Errno.EINVAL;
            }
            lock (mapFile.MemmapFile.MmapMu)
            {
                if (mapFile.MemmapFile.MmapLength != 0)
                {
                    Log.Warningf($"nvproxy: attempted to reuse FD {p.FD} for NV_ESC_RM_MAP_MEMORY");
                    return Errno.EINVAL;
                }
                int origFD = p.FD;
                p.FD = mapFile.HostFD;
                err = FrontendIoctlInvoke(ref fi, ref p, out n);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (p.Params.Status == NvgpuPkg.NV_OK)
                {
                    mapFile.MemmapFile.MmapLength = p.Params.Length;
                    // resMap implementations may override the caching type;
                    // the driver copies the final flags back out.
                    mapFile.MemmapFile.MemType = GetMemoryType(mapFile.Dev, (p.Params.Flags >> NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_SHIFT) & NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_MASK);
                }
                p.FD = origFD;
                return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
            }
        }
        finally
        {
            mapFileGeneric.DecRef(fi.Ctx);
        }
    }
}
