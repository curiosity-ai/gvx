// Port of pkg/sentry/devices/tpuproxy/accel (accel.go, accel_fd.go,
// accel_fd_mmap.go, gasket_ioctl.go, devaddr_range.go, and the devaddr_set.go
// instantiation): the TPUv4 /dev/accel# proxy.

using Gvx.Abi;
using Gvx.Abi.Gasket;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using GasketPkg = Gvx.Abi.Gasket.Gasket;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using SentryEventfd = Gvx.Sentry.Fsimpl.Eventfd.EventFileDescription;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using ThreadGroup = Gvx.Sentry.Kernel.ThreadGroup;
using TpuAbi = Gvx.Abi.Tpu.Tpu;
using Util = Gvx.Sentry.Devices.Tpuproxy.Util;

namespace Gvx.Sentry.Devices.Tpuproxy.Accel;

/// <summary>Pinned application memory mapped for a TPU (Go: pinnedAccelMem).</summary>
internal record struct PinnedAccelMem(PinnedRange PinnedRange, ulong PageTableIndex);

/// <summary>The functions of the device address set (Go: devAddrSetFuncs).</summary>
internal readonly struct DevAddrSetFuncs : ISetFunctions<ulong, PinnedAccelMem>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref PinnedAccelMem value) => value = default;

    public static bool Merge(Range<ulong> r1, PinnedAccelMem v1, Range<ulong> r2, PinnedAccelMem v2, out PinnedAccelMem merged)
    {
        merged = default;
        PinnedRange p1 = v1.PinnedRange, p2 = v2.PinnedRange;
        if (p1.File != p2.File || p1.Offset + p1.Source.Length() != p2.Offset || p1.Source.End != p2.Source.Start)
        {
            return false;
        }
        merged = v1 with { PinnedRange = p1 with { Source = new AddrRange(p1.Source.Start, p2.Source.End) } };
        return true;
    }

    public static void Split(Range<ulong> r, PinnedAccelMem v, ulong split, out PinnedAccelMem v1, out PinnedAccelMem v2)
    {
        ulong n = split - r.Start;
        PinnedRange p = v.PinnedRange;
        v1 = v with { PinnedRange = p with { Source = new AddrRange(p.Source.Start, p.Source.Start + n) } };
        v2 = v with { PinnedRange = p with { Source = new AddrRange(p.Source.Start + n, p.Source.End), Offset = p.Offset + n } };
    }
}

/// <summary>Package functions of accel.</summary>
public static class Accel
{
    /// <summary>Registers a TPUv4 device with the given minor (Go: RegisterTPUDevice).</summary>
    public static void RegisterTPUDevice(VirtualFilesystem vfsObj, uint minor, bool lite)
    {
        if (vfsObj.IsDeviceRegistered(DeviceKind.CharDevice, Linux.ACCEL_MAJOR, minor))
        {
            return;
        }
        vfsObj.RegisterDevice(DeviceKind.CharDevice, Linux.ACCEL_MAJOR, minor, new AccelDevice(minor, lite), new RegisterDeviceOptions { GroupName = "accel" });
    }

    internal static ulong PageRoundDown(ulong v) => v & ~(HostArch.PageSize - 1);
}

/// <summary>/dev/accel# (Go: accelDevice).</summary>
internal sealed class AccelDevice(uint minor, bool lite) : IDevice
{
    public readonly Lock Mu = new();
    public readonly uint Minor = minor;
    public readonly bool Lite = lite;

    // Protected by Mu.
    public uint OpenWriteFDs;
    public readonly SegmentSet<ulong, PinnedAccelMem, DevAddrSetFuncs> DevAddrSet = new();

    // The thread group that opened the device first; only it may use it.
    public ThreadGroup? Owner;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        lock (Mu)
        {
            ThreadGroup? owner = Owner;
            if (owner is null)
            {
                KTask? t = KernelT.TaskFromContext(ctx);
                if (t is null)
                {
                    return Errno.ESRCH;
                }
                owner = t.ThreadGroup();
            }
            string name = $"accel{Minor}";
            Errno err = DeviceProxyHost.Current.GoferOpenAt(ctx, name, opts.Flags, out int hostFD, out _);
            if (err != Errno.NOERRNO)
            {
                if (err != Errno.ENOENT || hostFD >= 0)
                {
                    Log.Warningf($"accelDevice: failed to open device {name}: {err.Message()}");
                }
                return err;
            }
            bool writable = Gvx.Sentry.Vfs.Vfs.MayWriteFileWithOpenFlags(opts.Flags);
            var impl = new AccelFD(this, hostFD, writable);
            err = FdnotifierPkg.AddFD(hostFD, impl.Queue);
            if (err != Errno.NOERRNO)
            {
                DeviceProxyHost.Current.Close(hostFD);
                return err;
            }
            err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                SpecialFile = true,
            });
            if (err != Errno.NOERRNO)
            {
                FdnotifierPkg.RemoveFD(hostFD);
                DeviceProxyHost.Current.Close(hostFD);
                return err;
            }
            impl.MemmapFile.SetFD(hostFD);
            if (writable)
            {
                OpenWriteFDs++;
            }
            Owner = owner;
            fd = impl.Vfsfd;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>A /dev/accel# file description (Go: accelFD).</summary>
internal sealed class AccelFD(AccelDevice device, int hostFD, bool writable) : FileDescriptionImpl, IMappable
{
    public readonly FileDescription Vfsfd = new();
    public readonly int HostFD = hostFD;
    public readonly AccelDevice Device = device;
    public readonly Queue Queue = new();
    public readonly ProxyMmapNoInternalFile MemmapFile = new();

    // Whether the FD may write the device.
    public readonly bool Writable = writable;

    public override void Release(IContext ctx)
    {
        lock (Device.Mu)
        {
            if (Writable)
            {
                Device.OpenWriteFDs--;
            }
            if (Writable && Device.OpenWriteFDs == 0)
            {
                Log.Infof($"openWriteFDs is zero, unpinning all sentry memory mappings");
                var s = Device.DevAddrSet;
                var seg = s.FirstSegment();
                while (seg.Ok)
                {
                    Range<ulong> r = seg.Range;
                    PinnedAccelMem v = seg.Value;
                    var gpti = new GasketPageTableIoctl
                    {
                        PageTableIndex = v.PageTableIndex,
                        DeviceAddress = r.Start,
                        Size = r.End - r.Start,
                        HostAddress = 0,
                    };
                    Errno err = Util.IOCTLInvokePtrArg(HostFD, GasketPkg.GASKET_IOCTL_UNMAP_BUFFER.Value, ref gpti, out _);
                    if (err != Errno.NOERRNO)
                    {
                        Log.Warningf($"could not unmap range [{r.Start:x}, {r.End:x}) (index {v.PageTableIndex}) on device: {err.Message()}");
                    }
                    Gvx.Sentry.Mm.Mm.Unpin([v.PinnedRange]);
                    var gap = s.Remove(seg);
                    seg = gap.NextSegment();
                }
                Device.Owner = null;
            }
            FdnotifierPkg.RemoveFD(HostFD);
            MemmapFile.Closer = MemmapFile.Close;
            MemmapFile.MappableRelease(); // eventually closes HostFD
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            Queue.EventUnregister(e);
        }
        return err;
    }

    public override void EventUnregister(Entry e)
    {
        Queue.EventUnregister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException("UpdateFD:" + err.Message());
        }
    }

    public override EventMask Readiness(EventMask mask) => FdnotifierPkg.NonBlockingPoll(HostFD, mask);

    public override bool Epollable() => true;

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        uint cmd = args[1].Uint();
        Addr argPtr = args[2].Pointer();
        uint argSize = Linux.IOC_SIZE(cmd);
        KTask t = KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("Ioctl should be called from a task context");
        Errno err = CheckPermission(t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var ioctl = new Ioctl(cmd);
        Log.Infof($"Accel ioctl {ioctl} called on fd {HostFD} with arg {argPtr} of size {argSize}.");
        if (ioctl == GasketPkg.GASKET_IOCTL_SET_EVENTFD || ioctl == GasketPkg.GASKET_IOCTL_CLEAR_EVENTFD ||
            ioctl == GasketPkg.GASKET_IOCTL_NUMBER_PAGE_TABLES || ioctl == GasketPkg.GASKET_IOCTL_PAGE_TABLE_SIZE ||
            ioctl == GasketPkg.GASKET_IOCTL_SIMPLE_PAGE_TABLE_SIZE || ioctl == GasketPkg.GASKET_IOCTL_PARTITION_PAGE_TABLE ||
            ioctl == GasketPkg.GASKET_IOCTL_MAP_DMA_BUF)
        {
            // Not yet supported, consistent with Go.
            return Errno.ENOSYS;
        }
        if (ioctl == GasketPkg.GASKET_IOCTL_RESET)
        {
            return Util.IOCTLInvoke(HostFD, cmd, args[2].Uint64(), out result);
        }
        if (ioctl == GasketPkg.GASKET_IOCTL_MAP_BUFFER)
        {
            return GasketMapBufferIoctl(ctx, t, argPtr, out result);
        }
        if (ioctl == GasketPkg.GASKET_IOCTL_UNMAP_BUFFER)
        {
            return GasketUnmapBufferIoctl(t, argPtr, out result);
        }
        if (ioctl == GasketPkg.GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS)
        {
            return Util.IOCTLInvoke(HostFD, cmd, 0, out result);
        }
        if (ioctl == GasketPkg.GASKET_IOCTL_REGISTER_INTERRUPT)
        {
            return GasketInterruptMappingIoctl(ctx, t, argPtr, out result);
        }
        if (ioctl == GasketPkg.GASKET_IOCTL_UNREGISTER_INTERRUPT)
        {
            return Util.IOCTLInvoke(HostFD, cmd, args[2].Uint64(), out result);
        }
        return Errno.EINVAL;
    }

    // Only the owning thread group may use the device (Go: checkPermission).
    private Errno CheckPermission(KTask t)
    {
        lock (Device.Mu)
        {
            return t.ThreadGroup() != Device.Owner ? Errno.EPERM : Errno.NOERRNO;
        }
    }

    private Errno GasketMapBufferIoctl(IContext ctx, KTask t, Addr paramsAddr, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, paramsAddr, out GasketPageTableIoctl p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong numberOfPageTables = Device.Lite ? TpuAbi.NumberOfTPUV4litePageTables : TpuAbi.NumberOfTPUV4PageTables;
        if (p.PageTableIndex >= numberOfPageTables)
        {
            return Errno.EFAULT;
        }
        if (!t.MemoryManager()!.CheckIORange(new Addr(p.HostAddress), (long)p.Size, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        if (!ar.IsPageAligned() || (p.Size >> HostArch.PageShift) == 0)
        {
            return Errno.EINVAL;
        }
        ulong devAddr = Accel.PageRoundDown(p.DeviceAddress);
        if (devAddr + p.Size < devAddr)
        {
            return Errno.EINVAL;
        }
        err = MirrorPinned(ctx, t, ar, out ulong m, out PinnedRange[] prs);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        GasketPageTableIoctl sentryParams = p;
        sentryParams.HostAddress = m;
        err = Util.IOCTLInvokePtrArg(HostFD, GasketPkg.GASKET_IOCTL_MAP_BUFFER.Value, ref sentryParams, out n);
        DeviceProxyHost.Current.Munmap(m, ar.Length());
        if (err != Errno.NOERRNO)
        {
            Gvx.Sentry.Mm.Mm.Unpin(prs);
            return err;
        }
        lock (Device.Mu)
        {
            foreach (PinnedRange pr in prs)
            {
                ulong rlen = pr.Source.Length();
                Device.DevAddrSet.InsertRange(new Range<ulong>(devAddr, devAddr + rlen), new PinnedAccelMem(pr, p.PageTableIndex));
                devAddr += rlen;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Reserves a sentry range, pins ar, and mirrors its pages into the range
    /// (the common part of Go's gasketMapBufferIoctl and iommuMapDma). On
    /// failure nothing stays mapped or pinned.
    /// </summary>
    internal static Errno MirrorPinned(IContext ctx, KTask t, AddrRange ar, out ulong m, out PinnedRange[] prs)
    {
        prs = [];
        long res = DeviceProxyHost.Current.Mmap(0, ar.Length(), (int)Linux.PROT_NONE, (int)(Linux.MAP_PRIVATE | Linux.MAP_ANONYMOUS), -1, 0);
        m = 0;
        if (res < 0)
        {
            return DeviceProxyHost.Err(res);
        }
        m = (ulong)res;
        bool ok = false;
        try
        {
            Errno err = t.MemoryManager()!.Pin(ctx, ar, AccessType.ReadWrite, false, out prs);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong sentryAddr = m;
            foreach (PinnedRange pr in prs)
            {
                err = pr.File.MapInternal(pr.FileRange(), AccessType.ReadWrite, out BlockSeq ims);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                while (!ims.IsEmpty)
                {
                    Block im = ims.Head();
                    long r = DeviceProxyHost.Current.Mremap((ulong)im.Addr, 0, (ulong)im.Len, (int)(Linux.MREMAP_MAYMOVE | Linux.MREMAP_FIXED), sentryAddr);
                    if (r < 0)
                    {
                        return DeviceProxyHost.Err(r);
                    }
                    sentryAddr += (ulong)im.Len;
                    ims = ims.Tail();
                }
            }
            ok = true;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!ok)
            {
                DeviceProxyHost.Current.Munmap(m, ar.Length());
                Gvx.Sentry.Mm.Mm.Unpin(prs);
            }
        }
    }

    private Errno GasketUnmapBufferIoctl(KTask t, Addr paramsAddr, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, paramsAddr, out GasketPageTableIoctl p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong numberOfPageTables = Device.Lite ? TpuAbi.NumberOfTPUV4litePageTables : TpuAbi.NumberOfTPUV4PageTables;
        if (p.PageTableIndex >= numberOfPageTables)
        {
            return Errno.EFAULT;
        }
        ulong devAddr = Accel.PageRoundDown(p.DeviceAddress);
        if (devAddr + p.Size < devAddr)
        {
            return Errno.EINVAL;
        }
        GasketPageTableIoctl sentryParams = p;
        sentryParams.HostAddress = 0; // unused
        err = Util.IOCTLInvokePtrArg(HostFD, GasketPkg.GASKET_IOCTL_UNMAP_BUFFER.Value, ref sentryParams, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        lock (Device.Mu)
        {
            Device.DevAddrSet.RemoveRangeWith(new Range<ulong>(p.DeviceAddress, p.DeviceAddress + p.Size), seg => Gvx.Sentry.Mm.Mm.Unpin([seg.Value.PinnedRange]));
        }
        return Errno.NOERRNO;
    }

    private Errno GasketInterruptMappingIoctl(IContext ctx, KTask t, Addr paramsAddr, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, paramsAddr, out GasketInterruptMapping p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong sizeOfInterruptList = Device.Lite ? TpuAbi.SizeOfTPUV4liteInterruptList : TpuAbi.SizeOfTPUV4InterruptList;
        var interruptMap = Device.Lite ? TpuAbi.TPUV4liteInterruptsMap : TpuAbi.TPUV4InterruptsMap;
        if (p.Interrupt >= sizeOfInterruptList)
        {
            return Errno.EINVAL;
        }
        if (!interruptMap.TryGetValue(p.BarIndex, out var barRegMap) || !barRegMap.Contains(p.RegOffset))
        {
            return Errno.EINVAL;
        }
        FileDescription? eventFileGeneric = t.FdTable!.Get((int)p.EventFD, out _);
        if (eventFileGeneric is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (eventFileGeneric.Impl() is not SentryEventfd eventFile)
            {
                return Errno.EINVAL;
            }
            err = eventFile.HostFD(out int hostEventfd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            GasketInterruptMapping sentryParams = p;
            sentryParams.EventFD = (ulong)hostEventfd;
            err = Util.IOCTLInvokePtrArg(HostFD, GasketPkg.GASKET_IOCTL_REGISTER_INTERRUPT.Value, ref sentryParams, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            GasketInterruptMapping outParams = sentryParams;
            outParams.EventFD = p.EventFD;
            return Marshaller.CopyOut(t, paramsAddr, in outParams);
        }
        finally
        {
            eventFileGeneric.DecRef(ctx);
        }
    }

    // IMappable (Go embeds MappableNoTrackMappings and MappableNoHugepages).

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) => Gvx.Sentry.Vfs.Vfs.GenericProxyDeviceConfigureMMap(Vfsfd, this, opts);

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

/// <summary>
/// fsutil.MmapNoInternalFile over a device proxy's host fd. Close calls the
/// host directly, as fsutil does, not through DeviceProxyHost.
/// </summary>
internal sealed class ProxyMmapNoInternalFile : MmapFileRefs, IMmapFile
{
    private long _fd;

    public void SetFD(long fd) => _fd = fd;

    public Errno Close()
    {
        Errno err = Errno.NOERRNO;
        if (_fd >= 0)
        {
            err = Gvx.Host.HostErrno.FromResult(Gvx.Interop.Posix.Close((int)_fd));
            _fd = -1;
        }
        return err;
    }

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => Gvx.Sentry.Memmap.Memmap.NoMapInternal(out bs);

    public MemoryType MemoryType() => Gvx.Sentry.Memmap.Memmap.NoMapInternalMemoryType();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => Gvx.Sentry.Memmap.Memmap.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => Gvx.Sentry.Memmap.Memmap.NoBufferedIOFallback(out n);

    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = _fd;
        return Errno.NOERRNO;
    }

    public long FD() => _fd;
}
