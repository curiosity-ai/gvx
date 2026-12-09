// Port of pkg/sentry/devices/tpuproxy/vfio (vfio.go, vfio_fd.go, tpu_fd.go,
// pci_device_fd.go, the *_mmap.go files, devaddr_range.go, the devaddr_set.go
// instantiation, and the remapping types of save_restore.go): the TPUv5
// VFIO proxy. VfioState.cs holds checkpoint and restore.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Segment;
using Gvx.Sentry.Devices.Tpuproxy.Accel;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using SentryEventfd = Gvx.Sentry.Fsimpl.Eventfd.EventFileDescription;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using Util = Gvx.Sentry.Devices.Tpuproxy.Util;

namespace Gvx.Sentry.Devices.Tpuproxy.Vfio;

/// <summary>The functions of the device address set (Go: devAddrSetFuncs).</summary>
internal readonly struct DevAddrSetFuncs : ISetFunctions<ulong, PinnedRange>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref PinnedRange value) => value = default;

    public static bool Merge(Range<ulong> r1, PinnedRange v1, Range<ulong> r2, PinnedRange v2, out PinnedRange merged)
    {
        merged = default;
        if (v1.File != v2.File || v1.Offset + v1.Source.Length() != v2.Offset || v1.Source.End != v2.Source.Start)
        {
            return false;
        }
        merged = v1 with { Source = new AddrRange(v1.Source.Start, v2.Source.End) };
        return true;
    }

    public static void Split(Range<ulong> r, PinnedRange v, ulong split, out PinnedRange v1, out PinnedRange v2)
    {
        ulong n = split - r.Start;
        v1 = v with { Source = new AddrRange(v.Source.Start, v.Source.Start + n) };
        v2 = v with { Source = new AddrRange(v.Source.Start + n, v.Source.End), Offset = v.Offset + n };
    }
}

/// <summary>Identifies a TPU for remapping across restore (Go: TPUDeviceRemapID).</summary>
public sealed record TPUDeviceRemapID(string BDF, uint GroupNum);

/// <summary>A mapping from saved TPUs to restored ones (Go: TPUDeviceRemapping).</summary>
public sealed class TPUDeviceRemapping
{
    public Dictionary<string, string> NewBDFByOldBDF = [];
    public Dictionary<uint, uint> NewGroupByOldGroup = [];
    public Dictionary<string, uint> NewGroupByNewBDF = [];
}

/// <summary>Tracks open VFIO files (Go: tpuproxy).</summary>
internal sealed class TpuProxyState
{
    private readonly Lock _mu = new();
    private readonly HashSet<FileDescriptionImpl> _openFDs = new(ReferenceEqualityComparer.Instance);

    public void TrackFD(FileDescriptionImpl fd)
    {
        lock (_mu)
        {
            _openFDs.Add(fd);
        }
    }

    public void UntrackFD(FileDescriptionImpl fd)
    {
        lock (_mu)
        {
            _openFDs.Remove(fd);
        }
    }

    public bool Any()
    {
        lock (_mu)
        {
            return _openFDs.Count != 0;
        }
    }
}

/// <summary>Package functions of vfio.</summary>
public static class Vfio
{
    /// <summary>The minor number of /dev/vfio/vfio (Go: VFIO_MINOR).</summary>
    public const uint VFIO_MINOR = 196;

    /// <summary>The context key of a TPUDeviceRemapping (Go: CtxTPUDeviceRemapping).</summary>
    public static readonly object CtxTPUDeviceRemapping = new();

    private static readonly Lock s_majorMu = new();
    private static bool s_majorInit;
    private static uint s_tpuDeviceMajor;
    private static Errno s_tpuDeviceMajorErr;

    /// <summary>Returns the TPUDeviceRemapping in ctx, or null.</summary>
    public static TPUDeviceRemapping? TPUDeviceRemappingFromContext(IContext ctx) => ctx.Value(CtxTPUDeviceRemapping) as TPUDeviceRemapping;

    /// <summary>Reports whether any VFIO file is open (Go: AnyDevicesOpen).</summary>
    public static bool AnyDevicesOpen(VirtualFilesystem vfsObj) => TpuproxyFromVFS(vfsObj)?.Any() ?? false;

    /// <summary>Registers /dev/vfio/vfio (Go: Register).</summary>
    public static void Register(VirtualFilesystem vfsObj, bool useDevGofer)
    {
        if (vfsObj.IsDeviceRegistered(DeviceKind.CharDevice, Linux.MISC_MAJOR, VFIO_MINOR))
        {
            return;
        }
        vfsObj.RegisterDevice(DeviceKind.CharDevice, Linux.MISC_MAJOR, VFIO_MINOR, new VfioDevice(useDevGofer, new TpuProxyState()), new RegisterDeviceOptions
        {
            GroupName = "vfio",
            Pathname = "vfio/vfio",
            FilePerms = 0x1B6, // 0666
        });
    }

    /// <summary>
    /// Registers the TPU device /dev/vfio/deviceNum (Go: RegisterTPUDevice).
    /// Throws with Go's error text.
    /// </summary>
    public static void RegisterTPUDevice(VirtualFilesystem vfsObj, uint minor, uint deviceNum, bool useDevGofer)
    {
        TpuProxyState tpuproxy = TpuproxyFromVFS(vfsObj) ?? throw new InvalidOperationException("vfio.Register must be called before RegisterTPUDevice");
        uint major = GetTPUDeviceMajor(vfsObj);
        if (vfsObj.IsDeviceRegistered(DeviceKind.CharDevice, major, minor))
        {
            return;
        }
        vfsObj.RegisterDevice(DeviceKind.CharDevice, major, minor, new TpuDevice(minor, deviceNum, useDevGofer, tpuproxy), new RegisterDeviceOptions
        {
            GroupName = "vfio",
            Pathname = $"vfio/{deviceNum}",
            FilePerms = 0x1B6, // 0666
        });
    }

    internal static TpuProxyState? TpuproxyFromVFS(VirtualFilesystem vfsObj) =>
        vfsObj.GetRegisteredDevice(DeviceKind.CharDevice, Linux.MISC_MAJOR, VFIO_MINOR) is VfioDevice dev ? dev.Tpuproxy : null;

    internal static Errno OpenHostFD(IContext ctx, string devName, uint flags, bool useDevGofer, out int fd, out string containerName)
    {
        if (useDevGofer)
        {
            return DeviceProxyHost.Current.GoferOpenAt(ctx, devName, flags, out fd, out containerName);
        }
        containerName = "";
        fd = DeviceProxyHost.Current.Openat("/dev/" + devName, (int)(flags & Linux.O_ACCMODE) | Nvproxy.Nvproxy.HostONofollow);
        return fd < 0 ? DeviceProxyHost.Err(fd) : Errno.NOERRNO;
    }

    /// <summary>
    /// Returns the TPU device major number, allocated once per process (Go:
    /// GetTPUDeviceMajor). Throws on allocation failure.
    /// </summary>
    public static uint GetTPUDeviceMajor(VirtualFilesystem vfsObj)
    {
        lock (s_majorMu)
        {
            if (!s_majorInit)
            {
                s_tpuDeviceMajorErr = vfsObj.GetDynamicCharDevMajor(out s_tpuDeviceMajor);
                s_majorInit = true;
            }
        }
        if (s_tpuDeviceMajorErr != Errno.NOERRNO)
        {
            throw new InvalidOperationException(s_tpuDeviceMajorErr.Message());
        }
        return s_tpuDeviceMajor;
    }

    /// <summary>Forgets the TPU device major, for tests that build fresh kernels.</summary>
    internal static void ResetTPUDeviceMajorForTest()
    {
        lock (s_majorMu)
        {
            s_majorInit = false;
        }
    }

    /// <summary>Reports whether fd is a VFIO file description (Go: IsVFIOFD).</summary>
    public static bool IsVFIOFD(FileDescriptionImpl fd) => fd is TpuFD or VfioFD or PciDeviceFD;

    internal static string ExtensionString(int e) => e switch
    {
        (int)Linux.VFIO_TYPE1_IOMMU => "VFIO_TYPE1_IOMMU",
        (int)Linux.VFIO_SPAPR_TCE_IOMMU => "VFIO_SPAPR_TCE_IOMMU",
        (int)Linux.VFIO_TYPE1v2_IOMMU => "VFIO_TYPE1v2_IOMMU",
        _ => "",
    };
}

/// <summary>A VFIO file description with a host fd and a wait queue.</summary>
internal abstract class VfioHostFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    public int HostFD;
    public string ContainerName = "";
    public readonly Queue Queue = new();

    public bool IsRestored() => HostFD == -1;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno EventRegister(Entry e)
    {
        if (IsRestored())
        {
            return Errno.NOERRNO;
        }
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
        if (IsRestored())
        {
            return;
        }
        Queue.EventUnregister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException("UpdateFD:" + err.Message());
        }
    }

    public override EventMask Readiness(EventMask mask) => IsRestored() ? 0 : FdnotifierPkg.NonBlockingPoll(HostFD, mask);

    public override bool Epollable() => true;

    protected static KTask TaskOf(IContext ctx) => KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("Ioctl should be called from a task context");

    // Opens a device and initializes the file description (the common part
    // of Go's tpuDevice.Open and vfioDevice.Open).
    protected Errno Init(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, TpuProxyState tpuproxy, ProxyMmapNoInternalFile memmapFile)
    {
        Errno err = FdnotifierPkg.AddFD(HostFD, Queue);
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(HostFD);
            return err;
        }
        err = Vfsfd.Init(this, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            FdnotifierPkg.RemoveFD(HostFD);
            DeviceProxyHost.Current.Close(HostFD);
            return err;
        }
        memmapFile.SetFD(HostFD);
        tpuproxy.TrackFD(this);
        return Errno.NOERRNO;
    }
}

/// <summary>A TPU VFIO group device /dev/vfio/# (Go: tpuDevice).</summary>
internal sealed class TpuDevice(uint minor, uint num, bool useDevGofer, TpuProxyState tpuproxy) : IDevice
{
    public readonly Lock Mu = new();
    public readonly uint Minor = minor;
    public uint Num = num;
    public readonly bool UseDevGofer = useDevGofer;
    public readonly TpuProxyState Tpuproxy = tpuproxy;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        lock (Mu)
        {
            Errno err = Vfio.OpenHostFD(ctx, $"vfio/{Num}", opts.Flags, UseDevGofer, out int hostFD, out string containerName);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var impl = new TpuFD(this) { HostFD = hostFD, ContainerName = containerName };
            err = impl.Open(ctx, mnt, d, opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = impl.Vfsfd;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>The VFIO container /dev/vfio/vfio (Go: vfioDevice).</summary>
internal sealed class VfioDevice(bool useDevGofer, TpuProxyState tpuproxy) : IDevice
{
    public readonly bool UseDevGofer = useDevGofer;
    public readonly TpuProxyState Tpuproxy = tpuproxy;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = Vfio.OpenHostFD(ctx, "vfio/vfio", opts.Flags, UseDevGofer, out int hostFD, out string containerName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var impl = new VfioFD(this) { HostFD = hostFD, ContainerName = containerName };
        err = impl.Open(ctx, mnt, d, opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>A VFIO container file description (Go: vfioFD).</summary>
internal sealed class VfioFD(VfioDevice device) : VfioHostFD, IMappable
{
    public readonly VfioDevice Device = device;
    public readonly ProxyMmapNoInternalFile MemmapFile = new();
    private readonly Lock _mu = new();
    private readonly SegmentSet<ulong, PinnedRange, DevAddrSetFuncs> _devAddrSet = new();

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts) => Init(ctx, mnt, d, opts, Device.Tpuproxy, MemmapFile);

    public override void Release(IContext ctx)
    {
        try
        {
            if (IsRestored())
            {
                return;
            }
            UnpinRange(new Range<ulong>(0, ulong.MaxValue));
            FdnotifierPkg.RemoveFD(HostFD);
            Queue.Notify(EventMask.EventHUp);
            MemmapFile.Closer = MemmapFile.Close;
            MemmapFile.MappableRelease(); // eventually closes HostFD
        }
        finally
        {
            Device.Tpuproxy.UntrackFD(this);
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (IsRestored())
        {
            return Errno.NOERRNO;
        }
        uint cmd = args[1].Uint();
        KTask t = TaskOf(ctx);
        if (cmd == Linux.VFIO_CHECK_EXTENSION)
        {
            return CheckExtension(args[2].Int(), out result);
        }
        if (cmd == Linux.VFIO_SET_IOMMU)
        {
            return SetIOMMU(args[2].Int(), out result);
        }
        if (cmd == Linux.VFIO_IOMMU_MAP_DMA)
        {
            return IommuMapDma(ctx, t, args[2].Pointer(), out result);
        }
        if (cmd == Linux.VFIO_IOMMU_UNMAP_DMA)
        {
            return IommuUnmapDma(t, args[2].Pointer(), out result);
        }
        return Errno.ENOSYS;
    }

    private static bool KnownExtension(int ext) =>
        ext == Linux.VFIO_TYPE1_IOMMU || ext == Linux.VFIO_SPAPR_TCE_IOMMU || ext == Linux.VFIO_TYPE1v2_IOMMU;

    private Errno CheckExtension(int ext, out ulong n)
    {
        n = 0;
        if (!KnownExtension(ext))
        {
            return Errno.EINVAL;
        }
        Errno err = Util.IOCTLInvoke(HostFD, Linux.VFIO_CHECK_EXTENSION, (ulong)(long)ext, out n);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"check VFIO extension {Vfio.ExtensionString(ext)}: {err.Message()}");
            n = 0;
        }
        return err;
    }

    private Errno SetIOMMU(int ext, out ulong n)
    {
        n = 0;
        if (!KnownExtension(ext))
        {
            return Errno.EINVAL;
        }
        Errno err = Util.IOCTLInvoke(HostFD, Linux.VFIO_SET_IOMMU, (ulong)(long)ext, out n);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"set the IOMMU group to {Vfio.ExtensionString(ext)}: {err.Message()}");
            n = 0;
        }
        return err;
    }

    private Errno IommuMapDma(IContext ctx, KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, arg, out VFIOIommuType1DmaMap dmaMap);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!t.MemoryManager()!.CheckIORange(new Addr(dmaMap.Vaddr), (long)dmaMap.Size, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        if (!ar.IsPageAligned() || (dmaMap.Size >> HostArch.PageShift) == 0)
        {
            return Errno.EINVAL;
        }
        ulong devAddr = Accel.Accel.PageRoundDown(dmaMap.IOVa);
        if (devAddr + dmaMap.Size < devAddr)
        {
            return Errno.EINVAL;
        }
        err = AccelFD.MirrorPinned(ctx, t, ar, out ulong m, out PinnedRange[] prs);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        dmaMap.Vaddr = m;
        err = Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_IOMMU_MAP_DMA, ref dmaMap, out n);
        DeviceProxyHost.Current.Munmap(m, ar.Length());
        if (err != Errno.NOERRNO)
        {
            Gvx.Sentry.Mm.Mm.Unpin(prs);
            return err;
        }
        lock (_mu)
        {
            ulong dar = devAddr;
            foreach (PinnedRange pr in prs)
            {
                ulong r = pr.Source.Length();
                _devAddrSet.InsertRange(new Range<ulong>(dar, dar + r), pr);
                dar += r;
            }
        }
        return Errno.NOERRNO;
    }

    private Errno IommuUnmapDma(KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, arg, out VFIOIommuType1DmaUnmap dmaUnmap);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((dmaUnmap.Flags & Linux.VFIO_DMA_UNMAP_FLAG_GET_DIRTY_BITMAP) != 0)
        {
            // Not supported, consistent with Go.
            return Errno.ENOSYS;
        }
        err = Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_IOMMU_UNMAP_DMA, ref dmaUnmap, out n);
        if (err != Errno.NOERRNO)
        {
            // Go returns success when the host call fails.
            n = 0;
            return Errno.NOERRNO;
        }
        err = Marshaller.CopyOut(t, arg, in dmaUnmap);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        UnpinRange(new Range<ulong>(dmaUnmap.IOVa, dmaUnmap.IOVa + dmaUnmap.Size));
        return Errno.NOERRNO;
    }

    private void UnpinRange(Range<ulong> r)
    {
        lock (_mu)
        {
            _devAddrSet.RemoveRangeWith(r, seg => Gvx.Sentry.Mm.Mm.Unpin([seg.Value]));
        }
    }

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

/// <summary>A TPU VFIO group file description (Go: tpuFD).</summary>
internal sealed class TpuFD(TpuDevice device) : VfioHostFD, IMappable
{
    public readonly TpuDevice Device = device;
    public readonly ProxyMmapNoInternalFile MemmapFile = new();

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts) => Init(ctx, mnt, d, opts, Device.Tpuproxy, MemmapFile);

    public override void Release(IContext ctx)
    {
        try
        {
            if (IsRestored())
            {
                return;
            }
            FdnotifierPkg.RemoveFD(HostFD);
            Queue.Notify(EventMask.EventHUp);
            MemmapFile.Closer = MemmapFile.Close;
            MemmapFile.MappableRelease(); // eventually closes HostFD
        }
        finally
        {
            Device.Tpuproxy.UntrackFD(this);
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (IsRestored())
        {
            return Errno.NOERRNO;
        }
        uint cmd = args[1].Uint();
        KTask t = TaskOf(ctx);
        if (cmd == Linux.VFIO_GROUP_SET_CONTAINER)
        {
            return SetContainer(ctx, t, args[2].Pointer(), out result);
        }
        if (cmd == Linux.VFIO_GROUP_UNSET_CONTAINER)
        {
            return Util.IOCTLInvoke(HostFD, Linux.VFIO_GROUP_UNSET_CONTAINER, 0, out result);
        }
        if (cmd == Linux.VFIO_GROUP_GET_DEVICE_FD)
        {
            return GetPciDeviceFd(t, args[2].Pointer(), out result);
        }
        return Errno.ENOSYS;
    }

    private Errno SetContainer(IContext ctx, KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, arg, out int vfioContainerFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? file = t.FdTable!.Get(vfioContainerFD, out _);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not VfioFD container)
            {
                return Errno.EINVAL;
            }
            int hostFD = container.HostFD;
            return Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_GROUP_SET_CONTAINER, ref hostFD, out n);
        }
        finally
        {
            file.DecRef(ctx);
        }
    }

    private Errno GetPciDeviceFd(KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = t.CopyInString(arg, (int)HostArch.PageSize, out ByteString pciAddress);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> addr = pciAddress.Span;
        if (addr.IndexOf((byte)0) >= 0)
        {
            // unix.ByteSliceFromString rejects strings with NUL bytes.
            return Errno.EINVAL;
        }
        byte[] buf = new byte[addr.Length + 1];
        addr.CopyTo(buf);
        err = Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_GROUP_GET_DEVICE_FD, buf, out ulong hostFDRet);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int hostFD = (int)hostFDRet;
        var pciDevFD = new PciDeviceFD(Device.Tpuproxy)
        {
            HostFD = hostFD,
            DeviceAddress = System.Text.Encoding.UTF8.GetString(addr),
            ContainerName = ContainerName,
        };
        pciDevFD.MemmapFile.SetFD(hostFD);
        // Go registers the device fd with this FD's queue.
        err = FdnotifierPkg.AddFD(hostFD, Queue);
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(hostFD);
            return err;
        }
        VirtualDentry vd = t.Kernel().VFS().NewAnonVirtualDentry("[vfio-device]");
        try
        {
            err = pciDevFD.Vfsfd.Init(pciDevFD, Linux.O_RDWR, t.Credentials(), vd.Mount, vd.Dentry, new FileDescriptionOptions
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
            try
            {
                err = t.NewFDFrom(0, pciDevFD.Vfsfd, default, out int newFD);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                pciDevFD.Tpuproxy.TrackFD(pciDevFD);
                n = (ulong)(long)newFD;
                return Errno.NOERRNO;
            }
            finally
            {
                pciDevFD.Vfsfd.DecRef(t);
            }
        }
        finally
        {
            vd.DecRef(t);
        }
    }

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

/// <summary>A VFIO PCI device file description (Go: pciDeviceFD).</summary>
internal sealed class PciDeviceFD(TpuProxyState tpuproxy) : VfioHostFD, IMappable
{
    // Valid VFIO_DEVICE_GET_INFO flags (Go: vfioDeviceInfoFlags).
    private const uint DeviceInfoFlags = Linux.VFIO_DEVICE_FLAGS_RESET | Linux.VFIO_DEVICE_FLAGS_PCI |
        Linux.VFIO_DEVICE_FLAGS_PLATFORM | Linux.VFIO_DEVICE_FLAGS_AMBA |
        Linux.VFIO_DEVICE_FLAGS_CCW | Linux.VFIO_DEVICE_FLAGS_AP | Linux.VFIO_DEVICE_FLAGS_FSL_MC |
        Linux.VFIO_DEVICE_FLAGS_CAPS | Linux.VFIO_DEVICE_FLAGS_CDX;

    // Valid VFIO_DEVICE_SET_IRQS flags (Go: vfioIrqSetFlags).
    private const uint IrqSetFlags = Linux.VFIO_IRQ_SET_DATA_TYPE_MASK | Linux.VFIO_IRQ_SET_ACTION_TYPE_MASK;

    private const int DisableInterrupt = -1;

    public readonly TpuProxyState Tpuproxy = tpuproxy;
    public string DeviceAddress = "";
    private readonly Lock _mapsMu = new();
    private readonly MappingSet _mappings = new();

    /// <summary>Reports whether no address space maps the device, for checkpoints.</summary>
    internal bool MappingsEmpty()
    {
        lock (_mapsMu)
        {
            return _mappings.IsEmpty();
        }
    }
    public readonly MmapPreciseFile MemmapFile = new();

    public override void Release(IContext ctx)
    {
        try
        {
            if (IsRestored())
            {
                return;
            }
            FdnotifierPkg.RemoveFD(HostFD);
            Queue.Notify(EventMask.EventHUp);
            MemmapFile.MappableRelease(); // eventually closes HostFD
        }
        finally
        {
            Tpuproxy.UntrackFD(this);
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (IsRestored())
        {
            return Errno.NOERRNO;
        }
        uint cmd = args[1].Uint();
        KTask t = TaskOf(ctx);
        if (cmd == Linux.VFIO_DEVICE_GET_INFO)
        {
            return DeviceInfo(t, args[2].Pointer(), out result);
        }
        if (cmd == Linux.VFIO_DEVICE_GET_REGION_INFO)
        {
            return RegionInfo(t, args[2].Pointer(), out result);
        }
        if (cmd == Linux.VFIO_DEVICE_GET_IRQ_INFO)
        {
            return IrqInfo(t, args[2].Pointer(), out result);
        }
        if (cmd == Linux.VFIO_DEVICE_SET_IRQS)
        {
            return SetIrqs(ctx, t, args[2].Pointer(), out result);
        }
        if (cmd == Linux.VFIO_DEVICE_RESET)
        {
            return Util.IOCTLInvoke(HostFD, Linux.VFIO_DEVICE_RESET, 0, out result);
        }
        return Errno.ENOSYS;
    }

    private Errno RegionInfo(KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, arg, out VFIORegionInfo regionInfo);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int appArgsz = (int)regionInfo.Argsz;
        if (appArgsz < Marshaller.SizeBytes<VFIORegionInfo>())
        {
            return Errno.EINVAL;
        }
        byte[] buf = new byte[Math.Min(appArgsz, 1024)];
        while (true)
        {
            regionInfo.Argsz = (uint)buf.Length;
            Marshaller.MarshalBytes(in regionInfo, buf);
            err = Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_DEVICE_GET_REGION_INFO, buf, out n);
            if (err != Errno.NOERRNO)
            {
                n = 0;
                return err;
            }
            if (buf.Length < appArgsz)
            {
                Marshaller.UnmarshalBytes(out regionInfo, buf);
                if ((regionInfo.Flags & Linux.VFIO_REGION_INFO_FLAG_CAPS) != 0 && regionInfo.CapOffset == 0 && (int)regionInfo.Argsz <= appArgsz)
                {
                    buf = new byte[regionInfo.Argsz];
                    continue;
                }
            }
            break;
        }
        err = t.CopyOutBytes(arg, buf, out _);
        if (err != Errno.NOERRNO)
        {
            n = 0;
        }
        return err;
    }

    private Errno DeviceInfo(KTask t, Addr arg, out ulong n)
    {
        n = 0;
        VFIODeviceInfo deviceInfo = default;
        Errno err = Marshaller.CopyIn(t, arg, ref deviceInfo.VFIODeviceInfoMin, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int appArgsz = (int)deviceInfo.VFIODeviceInfoMin.Argsz;
        if (appArgsz < Marshaller.SizeBytes<VFIODeviceInfoMin>())
        {
            return Errno.EINVAL;
        }
        if ((deviceInfo.VFIODeviceInfoMin.Flags & ~DeviceInfoFlags) != 0)
        {
            return Errno.EINVAL;
        }
        byte[] buf = new byte[Math.Max(Math.Min(appArgsz, 1024), Marshaller.SizeBytes<VFIODeviceInfo>())];
        while (true)
        {
            deviceInfo.VFIODeviceInfoMin.Argsz = (uint)buf.Length;
            Marshaller.MarshalBytes(in deviceInfo, buf);
            err = Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_DEVICE_GET_INFO, buf, out n);
            if (err != Errno.NOERRNO)
            {
                n = 0;
                return err;
            }
            if (buf.Length < appArgsz)
            {
                Marshaller.UnmarshalBytes(out deviceInfo, buf);
                if ((deviceInfo.VFIODeviceInfoMin.Flags & Linux.VFIO_DEVICE_FLAGS_CAPS) != 0 && deviceInfo.CapOffset == 0 && (int)deviceInfo.VFIODeviceInfoMin.Argsz <= appArgsz)
                {
                    buf = new byte[deviceInfo.VFIODeviceInfoMin.Argsz];
                    continue;
                }
            }
            break;
        }
        err = t.CopyOutBytes(arg, buf.AsSpan(0, Math.Min(buf.Length, appArgsz)), out _);
        if (err != Errno.NOERRNO)
        {
            n = 0;
        }
        return err;
    }

    private Errno IrqInfo(KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, arg, out VFIOIrqInfo irqInfo);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (irqInfo.Argsz == 0)
        {
            return Errno.EINVAL;
        }
        err = Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_DEVICE_GET_IRQ_INFO, ref irqInfo, out n);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        err = Marshaller.CopyOut(t, arg, in irqInfo);
        if (err != Errno.NOERRNO)
        {
            n = 0;
        }
        return err;
    }

    private Errno SetIrqs(IContext ctx, KTask t, Addr arg, out ulong n)
    {
        n = 0;
        Errno err = Marshaller.CopyIn(t, arg, out VFIOIrqSet irqSet);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint headerSize = (uint)Marshaller.SizeBytes<VFIOIrqSet>();
        if (irqSet.Argsz < headerSize)
        {
            return Errno.EINVAL;
        }
        if ((irqSet.Flags & ~IrqSetFlags) != 0)
        {
            return Errno.EINVAL;
        }
        switch (irqSet.Flags & Linux.VFIO_IRQ_SET_DATA_TYPE_MASK)
        {
            case Linux.VFIO_IRQ_SET_DATA_NONE:
                return Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_DEVICE_SET_IRQS, ref irqSet, out n);
            case Linux.VFIO_IRQ_SET_DATA_BOOL:
                {
                    if ((ulong)irqSet.Argsz - headerSize < irqSet.Count)
                    {
                        return Errno.EINVAL;
                    }
                    byte[] payload = new byte[headerSize + irqSet.Count];
                    Marshaller.MarshalBytes(in irqSet, payload);
                    if (irqSet.Count > 0)
                    {
                        Addr dataAddr = arg.AddLength(headerSize, out bool ok);
                        if (!ok)
                        {
                            return Errno.EFAULT;
                        }
                        err = t.CopyInBytes(dataAddr, payload.AsSpan((int)headerSize), out _);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    return Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_DEVICE_SET_IRQS, payload, out n);
                }
            case Linux.VFIO_IRQ_SET_DATA_EVENTFD:
                return SetIrqsEventfd(ctx, t, arg, irqSet, headerSize, out n);
        }
        return Errno.EINVAL;
    }

    private Errno SetIrqsEventfd(IContext ctx, KTask t, Addr arg, VFIOIrqSet irqSet, uint headerSize, out ulong n)
    {
        n = 0;
        if ((ulong)irqSet.Argsz - headerSize < (ulong)irqSet.Count * 4)
        {
            return Errno.EINVAL;
        }
        uint headerWords = headerSize / 4;
        int[] payload = new int[headerWords + irqSet.Count];
        payload[0] = (int)irqSet.Argsz;
        payload[1] = (int)irqSet.Flags;
        payload[2] = (int)irqSet.Index;
        payload[3] = (int)irqSet.Start;
        payload[4] = (int)irqSet.Count;
        if (irqSet.Count > 0)
        {
            Addr dataAddr = arg.AddLength(headerSize, out bool ok);
            if (!ok)
            {
                return Errno.EFAULT;
            }
            Errno cerr = Marshaller.CopyInSpan(t, dataAddr, payload.AsSpan((int)headerWords), out _);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        var files = new List<FileDescription>();
        try
        {
            // Translate the eventfds from the end, as Go does.
            for (int i = 0; i < (int)irqSet.Count; i++)
            {
                int index = payload.Length - 1 - i;
                int fd = payload[index];
                if (fd == DisableInterrupt)
                {
                    continue;
                }
                FileDescription? file = t.FdTable!.Get(fd, out _);
                if (file is null)
                {
                    return Errno.EBADF;
                }
                files.Add(file);
                if (file.Impl() is not SentryEventfd eventFile)
                {
                    return Errno.EINVAL;
                }
                Errno herr = eventFile.HostFD(out int hostEventfd);
                if (herr != Errno.NOERRNO)
                {
                    return herr;
                }
                payload[index] = hostEventfd;
            }
            return Util.IOCTLInvokePtrArg(HostFD, Linux.VFIO_DEVICE_SET_IRQS, MemoryMarshal.AsBytes(payload.AsSpan()), out n);
        }
        finally
        {
            for (int i = files.Count - 1; i >= 0; i--)
            {
                files[i].DecRef(ctx);
            }
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        if (IsRestored())
        {
            n = dst.NumBytes;
            return Errno.NOERRNO;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> buf = a.Alloc((int)dst.NumBytes, out ulong addr);
            long r = DeviceProxyHost.Current.Pread(HostFD, addr, (ulong)buf.Length, offset);
            if (r < 0)
            {
                return DeviceProxyHost.Err(r);
            }
            Errno err = dst.CopyOut(ctx, buf, out int c);
            n = c;
            return err;
        }
        finally
        {
            a.Reset(mark);
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        if (IsRestored())
        {
            n = src.NumBytes;
            return Errno.NOERRNO;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> buf = a.Alloc((int)src.NumBytes, out ulong addr);
            Errno err = src.CopyIn(ctx, buf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            long r = DeviceProxyHost.Current.Pwrite(HostFD, addr, (ulong)buf.Length, offset);
            if (r < 0)
            {
                // Go returns n == -1 with the error.
                n = -1;
                return DeviceProxyHost.Err(r);
            }
            n = r;
            return Errno.NOERRNO;
        }
        finally
        {
            a.Reset(mark);
        }
    }

    // IMappable.

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) => Gvx.Sentry.Vfs.Vfs.GenericProxyDeviceConfigureMMap(Vfsfd, this, opts);

    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (_mapsMu)
        {
            _mappings.AddMapping(ms, ar, offset, writable);
        }
        return Errno.NOERRNO;
    }

    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (_mapsMu)
        {
            _mappings.RemoveMapping(ms, ar, offset, writable);
        }
    }

    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        ts = [new Translation(optional, MemmapFile, optional.Start, AccessType.AnyAccess)];
        return Errno.NOERRNO;
    }

    public bool MayUseHugepages() => false;

    public Errno InvalidateUnsavable(IContext ctx)
    {
        lock (_mapsMu)
        {
            _mappings.InvalidateAll(new InvalidateOpts(InvalidatePrivate: true));
        }
        return Errno.NOERRNO;
    }
}
