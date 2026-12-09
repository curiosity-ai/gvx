// Port of pkg/sentry/devices/rdmaproxy/rdmaproxy.go and driver.go: the
// proxied /dev/infiniband/uverbs* devices, their event files, the per-vendor
// driver registry, and Register. Host calls go through DeviceProxyHost.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using IbAbi = Gvx.Abi.Ib.Ib;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Sentry.Devices.Rdmaproxy;

/// <summary>
/// The per-vendor plug-in that mirrors the DMA buffers a CQ, QP, or SRQ
/// CREATE references through its driver-private payload (Go: Driver).
/// </summary>
public interface IDriver
{
    /// <summary>The host PCI driver name, for example "mlx5_core".</summary>
    string Name();

    /// <summary>
    /// Mirrors the DMA buffers referenced by the driver-private payload uhwIn
    /// and rewrites their addresses in place to the sentry mappings. bufs is
    /// null when the payload references none.
    /// </summary>
    Errno PrepareCreateDMA(KTask t, Span<byte> uhwIn, out PinnedDMABufs? bufs);

    /// <summary>The driver-namespace (object, method) schemas, keyed by SchemaKey, or null.</summary>
    Dictionary<uint, MethodSchema>? Schemas();
}

/// <summary>
/// Application pages pinned and mapped into the sentry so the host kernel can
/// pin them for DMA (Go: MirroredPages).
/// </summary>
public sealed class MirroredPages
{
    internal PinnedRange[] Prs = [];

    // A sentry mapping this object owns and unmaps on release, if not 0.
    internal ulong M;
    internal ulong Len;

    /// <summary>Unmaps the sentry mapping and unpins the application pages.</summary>
    public void Release(IContext ctx)
    {
        if (M != 0)
        {
            long r = DeviceProxyHost.Current.Munmap(M, Len);
            if (r < 0)
            {
                Log.Warningf($"rdmaproxy: munmap {M:x}-{M + Len:x}: {DeviceProxyHost.Err(r).Message()}");
            }
        }
        Gvx.Sentry.Mm.Mm.Unpin(Prs);
    }
}

/// <summary>The buffer and doorbell mirrors of one CQ, QP, or SRQ (Go: PinnedDMABufs).</summary>
public sealed class PinnedDMABufs
{
    /// <summary>The work-queue buffer mirror, or null.</summary>
    public MirroredPages? Buf;

    /// <summary>The doorbell page mirror, or null.</summary>
    public MirroredPages? DB;

    /// <summary>Releases both mirrors.</summary>
    public void Release(IContext ctx)
    {
        Buf?.Release(ctx);
        DB?.Release(ctx);
    }
}

// The application memory mirrored for the MRs, CQs, QPs, and SRQs of one
// uverbs FD (Go: pinnedResources).
internal sealed class PinnedResources
{
    private readonly Lock _mu = new();
    private Dictionary<uint, MirroredPages>? _mrs;
    private Dictionary<uint, PinnedDMABufs>? _dmaBufs;

    public void AddMR(uint handle, MirroredPages mp)
    {
        lock (_mu)
        {
            (_mrs ??= [])[handle] = mp;
        }
    }

    public void AddDMABufs(uint handle, PinnedDMABufs bufs)
    {
        lock (_mu)
        {
            (_dmaBufs ??= [])[handle] = bufs;
        }
    }

    public MirroredPages? RemoveMR(uint handle)
    {
        lock (_mu)
        {
            return _mrs is not null && _mrs.Remove(handle, out var mp) ? mp : null;
        }
    }

    public PinnedDMABufs? RemoveDMABufs(uint handle)
    {
        lock (_mu)
        {
            return _dmaBufs is not null && _dmaBufs.Remove(handle, out var bufs) ? bufs : null;
        }
    }

    // Releases every tracked mirror. Go walks maps here; the C# order is
    // insertion order, one of Go's possible orders.
    public void ReleaseAll(IContext ctx)
    {
        Dictionary<uint, MirroredPages>? mrs;
        Dictionary<uint, PinnedDMABufs>? dmaBufs;
        lock (_mu)
        {
            (mrs, dmaBufs) = (_mrs, _dmaBufs);
            (_mrs, _dmaBufs) = (null, null);
        }
        foreach (var mp in mrs?.Values ?? Enumerable.Empty<MirroredPages>())
        {
            mp.Release(ctx);
        }
        foreach (var bufs in dmaBufs?.Values ?? Enumerable.Empty<PinnedDMABufs>())
        {
            bufs.Release(ctx);
        }
    }
}

/// <summary>A /dev/infiniband/uverbs* device (Go: uverbsDevice).</summary>
internal sealed class UverbsDevice(string devName, IDriver driver) : IDevice
{
    public readonly string DevName = devName;
    public readonly IDriver Driver = driver;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        string devRelPath = Gvx.GoPath.Join("infiniband", DevName);
        Errno err = DeviceProxyHost.Current.GoferOpenAt(ctx, devRelPath, opts.Flags, out int hostFD, out _);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"rdmaproxy: open host device {devRelPath}: {err.Message()}");
            return err;
        }
        var impl = new UverbsFD(hostFD, Driver);
        err = FdnotifierPkg.AddFD(hostFD, impl.Queue);
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(hostFD);
            return err;
        }
        impl.MemmapFile.SetFD(hostFD);
        err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
        });
        if (err != Errno.NOERRNO)
        {
            FdnotifierPkg.RemoveFD(hostFD);
            DeviceProxyHost.Current.Close(hostFD);
            return err;
        }
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>An open uverbs device (Go: uverbsFD). It is not savable.</summary>
internal sealed partial class UverbsFD(int hostFD, IDriver driver) : FileDescriptionImpl, IMappable
{
    public readonly FileDescription Vfsfd = new();
    public readonly int HostFD = hostFD;
    public readonly Queue Queue = new();
    public readonly MmapNoInternalFile MemmapFile = new();
    public readonly IDriver Driver = driver;
    public readonly PinnedResources Pinned = new();

    public override void Release(IContext ctx)
    {
        FdnotifierPkg.RemoveFD(HostFD);
        // Closing the host FD destroys the context's objects, after which
        // the device no longer accesses the mirrored pages.
        DeviceProxyHost.Current.Close(HostFD);
        Pinned.ReleaseAll(ctx);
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

    // uverbsFD is deliberately not Epollable: the host uverbs device has no
    // poll operation, so EPOLL_CTL_ADD fails with EPERM, as the default does.

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) => Rdmaproxy.ReadProxiedEventFD(ctx, HostFD, dst, out n);

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        Log.Warningf($"rdmaproxy: unsupported legacy write(2) verbs interface");
        n = 0;
        return Errno.EINVAL;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        Errno err = Gvx.Sentry.Vfs.Vfs.GenericProxyDeviceConfigureMMap(Vfsfd, this, opts);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"rdmaproxy: mmap hostFD={HostFD}: {err.Message()}");
        }
        return err;
    }

    // IMappable (Go embeds MappableNoTrackMappings and MappableNoHugepages).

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

    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;

    public bool MayUseHugepages() => false;
}

/// <summary>
/// A host RDMA event FD: an async-event FD or a completion channel (Go:
/// eventFD).
/// </summary>
internal sealed class EventFD(int hostFD) : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    public readonly int HostFD = hostFD;
    public readonly Queue Queue = new();

    public override void Release(IContext ctx)
    {
        FdnotifierPkg.RemoveFD(HostFD);
        DeviceProxyHost.Current.Close(HostFD);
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

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) => Rdmaproxy.ReadProxiedEventFD(ctx, HostFD, dst, out n);
}

/// <summary>Package-level declarations of pkg/sentry/devices/rdmaproxy.</summary>
public static partial class Rdmaproxy
{
    // Go's error texts separate clauses with an em dash.
    private const string EmDash = "\u2014";

    // The IB_USER_VERBS_ABI_VERSION the proxy is built against.
    private const int ExpectedUverbsABIVersion = 6;

    // The sysfs class directory of the uverbs subsystem.
    private const string UverbsClassDir = "/sys/class/infiniband_verbs";

    /// <summary>The registry name of the generic no-op plug-in (Go: GenericDriverName).</summary>
    public const string GenericDriverName = "generic";

    // The host PCI drivers the generic plug-in may serve.
    private static readonly string[] s_genericDriverAllowList = ["ice", "i40e", "idpf", "irdma"];

    private static readonly Lock s_regMu = new();
    private static readonly Dictionary<string, IDriver> s_drivers = [];

    /// <summary>
    /// Makes drv available by drv.Name(); a later registration under the same
    /// name replaces the earlier one (Go: RegisterDriver).
    /// </summary>
    public static void RegisterDriver(IDriver drv)
    {
        string name = drv.Name();
        lock (s_regMu)
        {
            s_drivers[name] = drv;
        }
        Log.Infof($"rdmaproxy: registered driver name={name}");
    }

    /// <summary>
    /// Returns the driver registered under name, else the generic plug-in for
    /// allow-listed names, else null (Go: LookupDriver).
    /// </summary>
    public static IDriver? LookupDriver(string name)
    {
        lock (s_regMu)
        {
            if (s_drivers.TryGetValue(name, out IDriver? drv))
            {
                return drv;
            }
            if (s_genericDriverAllowList.Contains(name))
            {
                return s_drivers.GetValueOrDefault(GenericDriverName);
            }
            return null;
        }
    }

    // Calls f for each registered driver (Go: rangeDrivers), in name order,
    // one of the orders Go's map walk can produce.
    private static void RangeDrivers(Action<IDriver> f)
    {
        lock (s_regMu)
        {
            foreach (string name in s_drivers.Keys.Order(StringComparer.Ordinal))
            {
                f(s_drivers[name]);
            }
        }
    }

    /// <summary>
    /// The names of the registered drivers (Go: RegisteredDrivers). Go lists
    /// them in map order; the port sorts them, one of Go's orders.
    /// </summary>
    public static List<string> RegisteredDrivers()
    {
        lock (s_regMu)
        {
            return [.. s_drivers.Keys.Order(StringComparer.Ordinal)];
        }
    }

    /// <summary>
    /// Registers the proxied uverbs device devName at major IB_UVERBS_MAJOR
    /// and the given minor (Go: Register). Throws InvalidOperationException
    /// with Go's error text.
    /// </summary>
    public static void Register(VirtualFilesystem vfsObj, string devName, uint minor, string driverName, string verbsABIVersion)
    {
        if (!GoText.TryAtoi(verbsABIVersion.Trim(), out long v, out _))
        {
            throw new InvalidOperationException($"rdmaproxy: no usable uverbs ABI version (collected {GoText.Quote(verbsABIVersion)} from {UverbsClassDir}/abi_version); refusing to register {EmDash} expected version {ExpectedUverbsABIVersion}");
        }
        if (v != ExpectedUverbsABIVersion)
        {
            throw new InvalidOperationException($"rdmaproxy: kernel uverbs ABI version {v} does not match expected {ExpectedUverbsABIVersion} (collected from {UverbsClassDir}/abi_version) {EmDash} refusing to register {devName}");
        }
        IDriver? driver = LookupDriver(driverName);
        if (driver is null)
        {
            throw new InvalidOperationException($"rdmaproxy: no vendor plug-in for driver {GoText.Quote(driverName)} {EmDash} refusing to register {devName} (supported: [{string.Join(' ', RegisteredDrivers())}])");
        }
        Log.Infof($"rdmaproxy: registering {devName} with major={IbAbi.IB_UVERBS_MAJOR} minor={minor} driver={driver.Name()} (requested={GoText.Quote(driverName)})");
        vfsObj.RegisterDevice(DeviceKind.CharDevice, IbAbi.IB_UVERBS_MAJOR, minor, new UverbsDevice(devName, driver), new RegisterDeviceOptions
        {
            GroupName = "infiniband",
            Pathname = Gvx.GoPath.Join("infiniband", devName),
            FilePerms = 0x1B6, // 0666
        });
    }

    /// <summary>
    /// Wraps the host event FD hostFD in a sentry file named name and installs
    /// it in t's FD table, taking ownership of hostFD (Go: newEventFD).
    /// </summary>
    internal static Errno NewEventFD(KTask t, int hostFD, string name, out int appFD, out string? errText)
    {
        appFD = -1;
        errText = null;
        VirtualFilesystem vfsObj = t.Kernel().VFS();
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry(name);
        try
        {
            int r = Gvx.Interop.UnixSocket.SetNonblock(hostFD);
            if (r < 0)
            {
                DeviceProxyHost.Current.Close(hostFD);
                Errno e = DeviceProxyHost.Err(r);
                errText = "SetNonblock: " + e.Message();
                return e;
            }
            var afd = new EventFD(hostFD);
            Errno err = FdnotifierPkg.AddFD(hostFD, afd.Queue);
            if (err != Errno.NOERRNO)
            {
                DeviceProxyHost.Current.Close(hostFD);
                return err;
            }
            err = afd.Vfsfd.Init(afd, Linux.O_RDONLY, t.Credentials(), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                FdnotifierPkg.RemoveFD(hostFD);
                DeviceProxyHost.Current.Close(hostFD);
                return err;
            }
            // From here hostFD belongs to afd.
            try
            {
                return t.NewFDFrom(0, afd.Vfsfd, new Gvx.Sentry.Kernel.FDFlags { CloseOnExec = true }, out appFD);
            }
            finally
            {
                afd.Vfsfd.DecRef(t);
            }
        }
        finally
        {
            vd.DecRef(t);
        }
    }

    // The largest event a host event FD returns.
    private const int EventReadBufLen = 128;

    /// <summary>Reads one event from a host event FD without blocking (Go: readProxiedEventFD).</summary>
    internal static Errno ReadProxiedEventFD(IContext ctx, int hostFD, IOSequence dst, out long n)
    {
        n = 0;
        long want = dst.NumBytes;
        if (want == 0)
        {
            return Errno.NOERRNO;
        }
        if (FdnotifierPkg.NonBlockingPoll(hostFD, EventMask.ReadableEvents) == 0)
        {
            return Errno.EWOULDBLOCK;
        }
        int len = (int)Math.Min(want, EventReadBufLen);
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> buf = a.Alloc(len, out ulong addr);
            long got = DeviceProxyHost.Current.Read(hostFD, addr, (ulong)len);
            if (got < 0)
            {
                Errno e = DeviceProxyHost.Err(got);
                return e == Errno.EAGAIN ? Errno.EWOULDBLOCK : e;
            }
            if (got == 0)
            {
                return Errno.NOERRNO;
            }
            Errno err = dst.CopyOut(ctx, buf[..(int)got], out int w);
            n = w;
            return err;
        }
        finally
        {
            a.Reset(mark);
        }
    }
}
