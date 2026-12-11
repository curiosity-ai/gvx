// Port of pkg/sentry/devices/nvproxy/frontend.go (devices, file
// descriptions, and the generic ioctl handlers), frontend_unsafe.go (host
// invocation), frontend_mmap.go, and frontend_mmap_unsafe.go.

using System.Runtime.InteropServices;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Safemem;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using LinuxAbi = Gvx.Abi.Linux;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>/dev/nvidia# and /dev/nvidiactl (Go: frontendDevice).</summary>
internal sealed class FrontendDevice(NvidiaProxy nvp, uint minor) : IDevice
{
    public readonly NvidiaProxy Nvp = nvp;
    public readonly uint Minor = minor;

    public bool IsCtlDevice() => Minor == NvgpuPkg.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE;

    public string Basename() => IsCtlDevice() ? "nvidiactl" : $"nvidia{Minor}";

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var impl = new FrontendFD(this);
        Errno err = Nvproxy.OpenHostDevFile(ctx, Basename(), Nvp.UseDevGofer, opts.Flags, out impl.HostFD, out impl.ContainerName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        impl.InternalEntry.Init(impl, EventMask.AllEvents);
        impl.InternalQueue.EventRegister(impl.InternalEntry);
        err = FdnotifierPkg.AddFD(impl.HostFD, impl.InternalQueue);
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            FdnotifierPkg.RemoveFD(impl.HostFD);
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        impl.MemmapFile.SetFD(impl.HostFD);
        lock (Nvp.FdsMu)
        {
            Nvp.FrontendFDs.Add(impl);
        }
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>A file description of /dev/nvidia# or /dev/nvidiactl (Go: frontendFD).</summary>
internal sealed partial class FrontendFD : FileDescriptionImpl, IMappable, IEventListener, INvidiaDeviceFD
{
    public readonly FileDescription Vfsfd = new();
    public FrontendDevice Dev;
    public string ContainerName = "";
    public int HostFD;
    public readonly FrontendFDMemmapFile MemmapFile = new();

    // The driver's poll() consumes dataless notifications, so events from
    // fdnotifier are cached for the first following Readiness call, which
    // replicates the driver's edge-triggered behavior.
    public readonly Queue InternalQueue = new();
    public readonly Entry InternalEntry = new();
    private Gvx.AtomicBitops.Uint64 _cachedEvents;

    /// <summary>The cached events, for checkpoints.</summary>
    internal ulong SavedCachedEvents
    {
        get => _cachedEvents.Load();
        set => _cachedEvents.Store(value);
    }
    public readonly Queue AppQueue = new();

    // Clients owned by this FD, protected by Dev.Nvp.ClientsMu.
    public HashSet<RootClient>? Clients;

    public FrontendFD(FrontendDevice dev) => Dev = dev;

    public void IsNvidiaDeviceFD()
    {
    }

    public override void Release(IContext ctx)
    {
        FdnotifierPkg.RemoveFD(HostFD);
        AppQueue.Notify(EventMask.EventHUp);

        lock (Dev.Nvp.FdsMu)
        {
            Dev.Nvp.FrontendFDs.Remove(this);
        }

        HashSet<RootClient>? clients;
        lock (Dev.Nvp.ClientsMu)
        {
            clients = Clients;
            Clients = null;
        }
        MemmapFile.Closer = MemmapFile.Close;
        MemmapFile.Nvp = Dev.Nvp;
        MemmapFile.Clients = clients;
        MemmapFile.MappableRelease(); // eventually closes HostFD and releases clients
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Gvx.Abi.Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno EventRegister(Entry e)
    {
        AppQueue.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => AppQueue.EventUnregister(e);

    public override EventMask Readiness(EventMask mask)
    {
        while (true)
        {
            var cachedEvents = (EventMask)_cachedEvents.Load();
            EventMask maskedEvents = cachedEvents & mask;
            if (maskedEvents == 0)
            {
                // Poll for all events and cache any not consumed by this call.
                EventMask events = FdnotifierPkg.NonBlockingPoll(HostFD, EventMask.AllEvents);
                EventMask unmasked = events & ~mask;
                if (unmasked != 0)
                {
                    CacheEvents(unmasked);
                }
                return events & mask;
            }
            if (_cachedEvents.CompareAndSwap((ulong)cachedEvents, (ulong)(cachedEvents & ~maskedEvents)))
            {
                return maskedEvents;
            }
        }
    }

    private void CacheEvents(EventMask mask)
    {
        while (true)
        {
            ulong oldEvents = _cachedEvents.Load();
            ulong newEvents = oldEvents | (ulong)mask;
            if (oldEvents == newEvents || _cachedEvents.CompareAndSwap(oldEvents, newEvents))
            {
                return;
            }
        }
    }

    public void NotifyEvent(EventMask mask)
    {
        // Cache events before notifying, so the first notified waiter to call
        // Readiness sees them.
        CacheEvents(mask);
        AppQueue.Notify(mask);
    }

    public override bool Epollable() => true;

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        uint cmd = args[1].Uint();
        uint nr = LinuxAbi.IOC_NR(cmd);
        Addr argPtr = args[2].Pointer();
        uint argSize = LinuxAbi.IOC_SIZE(cmd);

        KTask t = KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("Ioctl should be called from a task context");

        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: frontend ioctl: nr = {nr} = {nr:x}, argSize = {argSize}");
        }

        var fi = new FrontendIoctlState
        {
            Fd = this,
            Ctx = ctx,
            T = t,
            Nr = nr,
            IoctlParamsAddr = argPtr,
            IoctlParamsSize = argSize,
        };
        Dev.Nvp.Abi.FrontendIoctl.TryGetValue(nr, out FrontendIoctlHandler h);
        Errno err = h.Handle(ref fi, out result);
        if (err != Errno.NOERRNO && fi.HandlerErr is not null)
        {
            Nvproxy.WarnHandlerErr(ref fi, nr, argSize, cmd);
            result = 0;
            return Errno.EINVAL;
        }
        return err;
    }

    // IMappable (Go embeds MappableNoTrackMappings and MappableNoHugepages).

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) =>
        // The driver's nvidia_mmap_helper() requires vm_pgoff == 0, so lazily
        // faulting any subset of the mapping that excludes its start fails.
        Gvx.Sentry.Vfs.Vfs.GenericProxyDeviceConfigureMMap(Vfsfd, this, opts);

    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) => Errno.NOERRNO;

    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
    }

    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        ts = [new Translation(optional, MemmapFile, optional.Start, AccessType.AnyAccess)];
        return Errno.NOERRNO;
    }

    public bool MayUseHugepages() => false;

    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
}

/// <summary>The memmap.File of a frontend FD (Go: frontendFDMemmapFile).</summary>
internal sealed class FrontendFDMemmapFile : MmapFileRefs, IMmapFile
{
    // Set before MappableRelease, used by Close.
    public NvidiaProxy? Nvp;
    public HashSet<RootClient>? Clients;

    private int _hostFD; // immutable after SetFD

    // MmapMu protects the following fields. NV_ESC_RM_MAP_MEMORY is not
    // reinvoked after restore, so these are not saved.
    public readonly Lock MmapMu = new();
    public ulong MmapLength;
    public ulong MmapInternal;
    public MemoryType MemType;

    public void SetFD(long fd) => _hostFD = (int)fd;

    /// <summary>The host fd, for checkpoints.</summary>
    internal int SavedHostFD => _hostFD;

    /// <summary>Implements io.Closer for MmapFileRefs.Closer (Go: Close).</summary>
    public Errno Close()
    {
        Errno munmapErr = Errno.NOERRNO, closeErr = Errno.NOERRNO;
        if (MmapInternal != 0)
        {
            long r = DeviceProxyHost.Current.Munmap(MmapInternal, MmapLength);
            if (r < 0)
            {
                munmapErr = DeviceProxyHost.Err(r);
            }
            MmapInternal = 0;
        }
        if (_hostFD >= 0)
        {
            int r = DeviceProxyHost.Current.Close(_hostFD);
            if (r < 0)
            {
                closeErr = DeviceProxyHost.Err(r);
            }
            _hostFD = -1;
        }
        // The driver frees unused clients when the file is closed
        // (src/nvidia/arch/nvalloc/unix/src/osapi.c:rm_cleanup_file_private()).
        IContext ctx = Gvx.Context.Background();
        if (Clients is not null)
        {
            foreach (RootClient client in Clients)
            {
                List<Action>? deferReleases;
                lock (client.ObjsMu)
                {
                    deferReleases = Nvp!.ObjFree(ctx, client, client.Handle);
                }
                if (deferReleases is not null)
                {
                    foreach (Action release in deferReleases)
                    {
                        release();
                    }
                }
            }
        }
        Clients = null;
        return munmapErr != Errno.NOERRNO ? munmapErr : closeErr;
    }

    public MemoryType MemoryType()
    {
        lock (MmapMu)
        {
            return MemType;
        }
    }

    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = _hostFD;
        return Errno.NOERRNO;
    }

    public long FD() => _hostFD;

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        bs = default;
        if (at.Execute)
        {
            return Errno.EACCES;
        }
        lock (MmapMu)
        {
            if (MmapInternal == 0)
            {
                if (MmapLength == 0)
                {
                    // This shouldn't be possible.
                    Log.Traceback("nvproxy: frontendFDMemmapFile.MapInternal() called before NV_ESC_RM_MAP_MEMORY or NV_ESC_RM_ALLOC_MEMORY+NV01_MEMORY_SYSTEM");
                    return Errno.EINVAL;
                }
                // nvidia_mmap_helper() requires vm_pgoff == 0, and may require
                // the mapping size to equal the mmap context's.
                long m = DeviceProxyHost.Current.Mmap(0, MmapLength, (int)(LinuxAbi.PROT_READ | LinuxAbi.PROT_WRITE), (int)LinuxAbi.MAP_SHARED, _hostFD, 0);
                if (m < 0)
                {
                    return DeviceProxyHost.Err(m);
                }
                MmapInternal = (ulong)m;
            }
            var mappedFR = new FileRange(0, HostArch.MustPageRoundUp(MmapLength));
            if (!mappedFR.IsSupersetOf(fr))
            {
                return Errno.EINVAL;
            }
            // The driver sets the page protection internally, so PROT_WRITE on
            // a read-only mapping faults at write time: use safecopy.
            bs = BlockSeq.Of(Block.FromUnsafePointer((nint)(MmapInternal + fr.Start), (int)fr.Length()));
            return Errno.NOERRNO;
        }
    }

    public override string ToString() => "frontendFDMemmapFile";
}

/// <summary>
/// A host dma-buf FD exported by the driver, wrapped as an application FD
/// (Go: dmaBufFDWrapper). rdmaproxy recovers the host FD through
/// IDMABufProvider.
/// </summary>
internal sealed class DmaBufFDWrapper(int hostFD) : FileDescriptionImpl, IDMABufProvider
{
    public readonly FileDescription Vfsfd = new();
    public readonly int HostFD = hostFD;

    public int DMABufHostFD() => HostFD;

    public override void Release(IContext ctx) => DeviceProxyHost.Current.Close(HostFD);

    public override Errno Stat(IContext ctx, StatOptions opts, out Gvx.Abi.Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}

/// <summary>The state of a call to FrontendFD.Ioctl (Go: frontendIoctlState).</summary>
internal struct FrontendIoctlState
{
    public FrontendFD Fd;
    public IContext Ctx;
    public KTask T;
    public uint Nr;
    public Addr IoctlParamsAddr;
    public uint IoctlParamsSize;

    // The handler error (Go's *errHandler) of the last failed dispatch.
    public string? HandlerErr;
}

public static partial class Nvproxy
{
    internal static void WarnHandlerErr(ref FrontendIoctlState fi, uint nr, uint argSize, uint cmd)
    {
        if (fi.Nr != nr)
        {
            Log.Warningf($"nvproxy: {fi.HandlerErr} for frontend ioctl {fi.Nr} == {GoHex(fi.Nr)} (argSize={fi.IoctlParamsSize}) in transfer (cmd={GoHex(cmd)})");
        }
        else
        {
            Log.Warningf($"nvproxy: {fi.HandlerErr} for frontend ioctl {nr} == {GoHex(nr)} (argSize={argSize}, cmd={GoHex(cmd)})");
        }
    }

    internal static string GoHex(ulong v) => "0x" + v.ToString("x", System.Globalization.CultureInfo.InvariantCulture);

    internal static ulong FrontendIoctlCmd(uint nr, uint argSize) => LinuxAbi.IOWR(NvgpuPkg.NV_IOCTL_MAGIC, nr, argSize);

    // Converts a raw host result as Go's unix.Syscall does: n is r1 (all ones
    // on failure).
    internal static Errno HostRet(long r, out ulong n)
    {
        if (r < 0)
        {
            n = ulong.MaxValue;
            return DeviceProxyHost.Err(r);
        }
        n = (ulong)r;
        return Errno.NOERRNO;
    }

    /// <summary>Invokes the host ioctl with parameters at host address addr (Go: frontendIoctlInvokeNoStatus).</summary>
    internal static Errno FrontendIoctlInvokeAt(ref FrontendIoctlState fi, ulong addr, out ulong n) =>
        HostRet(DeviceProxyHost.Current.Ioctl(fi.Fd.HostFD, FrontendIoctlCmd(fi.Nr, fi.IoctlParamsSize), addr), out n);

    /// <summary>Invokes the host ioctl with parameters p (Go: frontendIoctlInvokeNoStatus).</summary>
    internal static Errno FrontendIoctlInvokeNoStatus<T>(ref FrontendIoctlState fi, ref T p, out ulong n) where T : unmanaged
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Put(in p, out ulong addr);
        Errno err = FrontendIoctlInvokeAt(ref fi, addr, out n);
        p = MemoryMarshal.Read<T>(s);
        a.Reset(mark);
        return err;
    }

    /// <summary>Go: frontendIoctlInvoke, which also logs a failed status.</summary>
    internal static Errno FrontendIoctlInvoke<T>(ref FrontendIoctlState fi, ref T p, out ulong n) where T : unmanaged, IHasStatus
    {
        Errno err = FrontendIoctlInvokeNoStatus(ref fi, ref p, out n);
        if (err == Errno.NOERRNO && Log.IsLogging(LogLevel.Debug) && p.GetStatus() != NvgpuPkg.NV_OK)
        {
            Log.Debugf($"nvproxy: frontend ioctl failed: status={GoHex(p.GetStatus())}");
        }
        return err;
    }

    internal static Errno CopyIn<T>(KTask t, Addr addr, out T v) where T : unmanaged => Marshaller.CopyIn(t, addr, out v);

    internal static Errno CopyOut<T>(KTask t, Addr addr, in T v) where T : unmanaged => Marshaller.CopyOut(t, addr, in v);

    /// <summary>Sets the status and copies the parameters out (Go: failWithStatus).</summary>
    internal static Errno FailWithStatus<T>(KTask t, Addr ioctlParamsAddr, ref T p, uint status) where T : unmanaged, IHasStatus
    {
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: ioctl internally failed: status={GoHex(status)}");
        }
        p.SetStatus(status);
        return CopyOut(t, ioctlParamsAddr, in p);
    }

    internal static Errno FrontendFailWithStatus<T>(ref FrontendIoctlState fi, ref T p, uint status) where T : unmanaged, IHasStatus =>
        FailWithStatus(fi.T, fi.IoctlParamsAddr, ref p, status);

    // Returns the frontend FD that the application fd refers to, with a
    // reference, or null.
    internal static FileDescription? GetFile(KTask t, int fd) => t.FdTable!.Get(fd, out _);

    /// <summary>
    /// Implements NV_ESC_IOCTL_XFER_CMD by dispatching the enclosed ioctl to
    /// its own handler (Go: frontendIoctlXfer).
    /// </summary>
    internal static Errno FrontendIoctlXfer(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != (uint)Marshaller.SizeBytes<IoctlXfer>())
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out IoctlXfer p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Handlers forward the enclosed ioctl to the host as a direct ioctl,
        // so it cannot be another transfer, and its number and size must fit
        // in the IOC_NRBITS and IOC_SIZEBITS fields of an ioctl request.
        if (p.Cmd == NvgpuPkg.NV_ESC_IOCTL_XFER_CMD || p.Cmd >= 1u << LinuxAbi.IOC_NRBITS || p.Size >= 1u << LinuxAbi.IOC_SIZEBITS)
        {
            return Errno.EINVAL;
        }
        fi.Nr = p.Cmd;
        fi.IoctlParamsAddr = AddrFromP64(p.Ptr);
        fi.IoctlParamsSize = p.Size;
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: frontend ioctl in transfer: nr = {fi.Nr} = {GoHex(fi.Nr)}, argSize = {fi.IoctlParamsSize}");
        }
        fi.Fd.Dev.Nvp.Abi.FrontendIoctl.TryGetValue(fi.Nr, out FrontendIoctlHandler h);
        return h.Handle(ref fi, out n);
    }

    /// <summary>
    /// A frontend ioctl whose parameters need no translation (Go:
    /// frontendIoctlSimple).
    /// </summary>
    internal static Errno FrontendIoctlSimple<T>(ref FrontendIoctlState fi, out ulong n) where T : unmanaged, IHasStatus
    {
        n = 0;
        if (fi.IoctlParamsSize != (uint)Marshaller.SizeBytes<T>())
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out T p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FrontendIoctlInvoke(ref fi, ref p, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>FrontendIoctlSimple for parameters without a status (Go: frontendIoctlSimpleNoStatus).</summary>
    internal static Errno FrontendIoctlSimpleNoStatus<T>(ref FrontendIoctlState fi, out ulong n) where T : unmanaged
    {
        n = 0;
        if (fi.IoctlParamsSize != (uint)Marshaller.SizeBytes<T>())
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out T p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FrontendIoctlInvokeNoStatus(ref fi, ref p, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>NV_ESC_RM_GET_EVENT_DATA (Go: rmGetEventData).</summary>
    internal static Errno RmGetEventData(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS41Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS41_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // The driver dequeues events before accessing the event buffer, so a
        // failed copy-in must not prevent the host from processing the queue.
        NvUnixEvent ev = default;
        Marshaller.CopyIn(fi.T, AddrFromP64(p.PEvent), ref ev, out _);
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> es = a.Put(in ev, out ulong eaddr);
        P64 origEvent = p.PEvent;
        p.PEvent = eaddr;
        err = FrontendIoctlInvoke(ref fi, ref p, out n);
        p.PEvent = origEvent;
        ev = MemoryMarshal.Read<NvUnixEvent>(es);
        a.Reset(mark);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (p.Status == NvgpuPkg.NV_OK && CopyOut(fi.T, AddrFromP64(p.PEvent), in ev) != Errno.NOERRNO)
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ADDRESS);
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>
    /// A simple ioctl without a fixed-size parameter type, copied as bytes
    /// (Go: frontendIoctlBytes).
    /// </summary>
    internal static Errno FrontendIoctlBytes(ref FrontendIoctlState fi, out ulong n)
    {
        if (fi.IoctlParamsSize == 0)
        {
            return FrontendIoctlInvokeAt(ref fi, 0, out n);
        }
        n = 0;
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> b = a.Alloc((int)fi.IoctlParamsSize, out ulong addr);
            Errno err = fi.T.CopyInBytes(fi.IoctlParamsAddr, b, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = FrontendIoctlInvokeAt(ref fi, addr, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return fi.T.CopyOutBytes(fi.IoctlParamsAddr, b, out _);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>
    /// The host's CPU topology differs from the sandbox's, so reject
    /// NV_ESC_NUMA_INFO; doing so is non-fatal (Go: rmNumaInfo).
    /// </summary>
    internal static Errno RmNumaInfo(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        Log.Debugf($"nvproxy: ignoring NV_ESC_NUMA_INFO");
        return Errno.EINVAL;
    }

    /// <summary>NV_ESC_REGISTER_FD (Go: frontendRegisterFD).</summary>
    internal static Errno FrontendRegisterFD(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofIoctlRegisterFD)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out IoctlRegisterFD p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? ctlFileGeneric = GetFile(fi.T, p.CtlFD);
        if (ctlFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (ctlFileGeneric.Impl() is not FrontendFD ctlFile)
            {
                return Errno.EINVAL;
            }
            p.CtlFD = ctlFile.HostFD;
            // The returned ctl_fd can't change, so skip copying out.
            return FrontendIoctlInvokeNoStatus(ref fi, ref p, out n);
        }
        finally
        {
            ctlFileGeneric.DecRef(fi.Ctx);
        }
    }

    /// <summary>
    /// NV_ESC_EXPORT_TO_DMABUF_FD, which CUDA uses to export GPU memory as a
    /// dma-buf FD for GPUDirect RDMA (Go: frontendExportToDMABufFD).
    /// </summary>
    internal static Errno FrontendExportToDMABufFD<T>(ref FrontendIoctlState fi, out ulong n) where T : unmanaged, IHasFrontendFD, IHasStatus
    {
        n = 0;
        if (fi.IoctlParamsSize != (uint)Marshaller.SizeBytes<T>())
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out T p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // FD is both input and output (kernel-open/nvidia/nv-dmabuf.c:
        // nv_dma_buf_export()): -1 creates a dma-buf whose host FD we wrap in
        // a new application FD; an existing application FD appends handles to
        // the dma-buf it wraps.
        int appFD = p.GetFrontendFD();
        if (appFD >= 0)
        {
            FileDescription? fileGeneric = GetFile(fi.T, appFD);
            if (fileGeneric is null)
            {
                return Errno.EINVAL;
            }
            try
            {
                if (fileGeneric.Impl() is not DmaBufFDWrapper wrapper)
                {
                    return Errno.EINVAL;
                }
                p.SetFrontendFD(wrapper.HostFD);
                err = FrontendIoctlInvokeNoStatus(ref fi, ref p, out n);
                p.SetFrontendFD(appFD);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
            }
            finally
            {
                fileGeneric.DecRef(fi.Ctx);
            }
        }

        // Create path: FD == -1 (the driver rejects other negative values).
        err = FrontendIoctlInvokeNoStatus(ref fi, ref p, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // The driver only allocates a dma-buf FD when the export succeeded.
        if (p.GetStatus() == NvgpuPkg.NV_OK && p.GetFrontendFD() >= 0)
        {
            err = NewDMABufFDWrapper(fi.T, p.GetFrontendFD(), out int sandboxFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            p.SetFrontendFD(sandboxFD);
            err = CopyOut(fi.T, fi.IoctlParamsAddr, in p);
            if (err != Errno.NOERRNO)
            {
                // Roll back the installed fd so the guest doesn't retain a
                // dma-buf it never learned the number of.
                fi.T.FdTable!.Remove(fi.Ctx, sandboxFD)?.DecRef(fi.Ctx);
                return err;
            }
            return Errno.NOERRNO;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    // Takes ownership of hostFD, wraps it in an application FD and installs it
    // in t's FD table (Go: newDMABufFDWrapper).
    private static Errno NewDMABufFDWrapper(KTask t, int hostFD, out int fd)
    {
        fd = -1;
        VirtualFilesystem vfsObj = t.Kernel().VFS();
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[nvidia-dmabuf]");
        try
        {
            var w = new DmaBufFDWrapper(hostFD);
            Errno err = w.Vfsfd.Init(w, LinuxAbi.O_RDWR, t.Credentials(), vd.Mount, vd.Dentry, new FileDescriptionOptions { UseDentryMetadata = true });
            if (err != Errno.NOERRNO)
            {
                DeviceProxyHost.Current.Close(hostFD);
                return err;
            }
            try
            {
                return t.NewFDFrom(0, w.Vfsfd, new Gvx.Sentry.Kernel.FDFlags { CloseOnExec = true }, out fd);
            }
            finally
            {
                w.Vfsfd.DecRef(t);
            }
        }
        finally
        {
            vd.DecRef(t);
        }
    }

    /// <summary>
    /// A frontend ioctl whose parameters hold an application frontend FD
    /// (Go: frontendIoctlHasFD).
    /// </summary>
    internal static Errno FrontendIoctlHasFD<T>(ref FrontendIoctlState fi, out ulong n) where T : unmanaged, IHasFrontendFD, IHasStatus
    {
        n = 0;
        if (fi.IoctlParamsSize != (uint)Marshaller.SizeBytes<T>())
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out T p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int origFD = p.GetFrontendFD();
        FileDescription? eventFileGeneric = GetFile(fi.T, origFD);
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
            p.SetFrontendFD(eventFile.HostFD);
            err = FrontendIoctlInvoke(ref fi, ref p, out n);
            p.SetFrontendFD(origFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
        }
        finally
        {
            eventFileGeneric.DecRef(fi.Ctx);
        }
    }

    /// <summary>Returns the memory type of a mapping (Go: getMemoryType).</summary>
    internal static MemoryType GetMemoryType(FrontendDevice mapDev, uint cachingType)
    {
        // Compare kernel-open/nvidia/nv-mmap.c:nvidia_mmap_helper() =>
        // nv_encode_caching().
        if (!mapDev.IsCtlDevice())
        {
            // In the !NV_IS_CTL_DEVICE() branch, caching is only honored for
            // framebuffer offsets that are not USERD offsets, which cannot be
            // replicated, so conservatively use uncacheable memory.
            if (Log.IsLogging(LogLevel.Debug))
            {
                Log.Debugf($"nvproxy: inferred memory type {Gvx.MemoryType.Uncached} for mapping of {mapDev.Basename()}");
            }
            return Gvx.MemoryType.Uncached;
        }
        MemoryType memType;
        switch (cachingType)
        {
            case NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_CACHED:
            case NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_WRITEBACK:
                memType = Gvx.MemoryType.WriteBack;
                break;
            case NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_WRITECOMBINED:
            case NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_DEFAULT:
                memType = Gvx.MemoryType.WriteCombine;
                break;
            case NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_UNCACHED:
            case NvgpuPkg.NVOS33_FLAGS_CACHING_TYPE_UNCACHED_WEAK:
                memType = Gvx.MemoryType.Uncached;
                break;
            default:
                Log.Warningf($"nvproxy: unknown caching type {cachingType}");
                memType = Gvx.MemoryType.Uncached;
                break;
        }
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: inferred memory type {memType} for caching type {cachingType}");
        }
        return memType;
    }
}
