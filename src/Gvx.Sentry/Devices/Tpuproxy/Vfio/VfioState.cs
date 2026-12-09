// The stateify code of pkg/sentry/devices/tpuproxy/vfio
// (vfio_state_autogen.go and save_restore.go): the VFIO container, TPU
// group, and PCI device files convert to the state model and back. A save
// releases each file's host fd (beforeSave). A restore reopens the
// container and group files, with TPU groups remapped through the
// context's TPUDeviceRemapping (afterLoad); a PCI device file has no
// afterLoad and stays without a host fd.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Devices.Tpuproxy.Accel;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using M = Gvx.Sentry.StateModel.Sentry.Devices.Tpuproxy.Vfio;
using MFsutil = Gvx.Sentry.StateModel.Sentry.Fsutil;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Devices.Tpuproxy.Vfio;

/// <summary>Converts VFIO devices and file descriptions to their models and back.</summary>
internal static class VfioModels
{
    /// <summary>The vfsfd model of a VFIO file description, or null if impl is not one.</summary>
    internal static MV.FileDescription? VfsfdModel(ModelSaver s, Vfs.FileDescriptionImpl impl) => impl switch
    {
        TpuFD f => TpuFDModel(s, f).vfsfd,
        VfioFD f => VfioFDModel(s, f).vfsfd,
        PciDeviceFD f => PciFDModel(s, f).vfsfd,
        _ => null,
    };

    /// <summary>The model of a VFIO object, or null if live is not one.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        TpuFD f => TpuFDModel(s, f),
        VfioFD f => VfioFDModel(s, f),
        PciDeviceFD f => PciFDModel(s, f),
        TpuDevice d => TpuDeviceModel(s, d),
        VfioDevice d => VfioDeviceModel(s, d),
        TpuProxyState t => ProxyModel(s, t),
        // Go's accelDevice saves a sync.Mutex, which its state package
        // cannot encode, so no kernel with an accel device saves. Go's error
        // continues with a stack trace.
        AccelDevice => throw new StateException("encoding error: struct sync.Mutex does not implement SaverLoader:"),
        _ => null,
    };

    /// <summary>The live object of a VFIO model, or null if m is not one.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.TpuFD f => LoadTpuFD(l, f),
        M.VfioFD f => LoadVfioFD(l, f),
        M.PciDeviceFD f => LoadPciFD(l, f),
        M.TpuDevice d => LoadTpuDevice(l, d),
        M.VfioDevice d => LoadVfioDevice(l, d),
        M.Tpuproxy t => LoadProxy(l, t),
        _ => null,
    };

    private static M.Tpuproxy ProxyModel(ModelSaver s, TpuProxyState t) =>
        s.TryGet(t, out M.Tpuproxy m) ? m : s.Add(t, new M.Tpuproxy());

    private static TpuProxyState? LoadProxy(ModelLoader l, M.Tpuproxy? m) => l.Obj(m, _ => new TpuProxyState(), (_, _) => { });

    private static M.TpuDevice TpuDeviceModel(ModelSaver s, TpuDevice d)
    {
        if (s.TryGet(d, out M.TpuDevice m))
        {
            return m;
        }
        m = s.Add(d, new M.TpuDevice());
        m.minor = d.Minor;
        m.num = d.Num;
        m.useDevGofer = d.UseDevGofer;
        m.tpuproxy = ProxyModel(s, d.Tpuproxy);
        return m;
    }

    private static TpuDevice? LoadTpuDevice(ModelLoader l, M.TpuDevice? m) =>
        l.Obj(m, m => new TpuDevice(m.minor, m.num, m.useDevGofer, LoadProxy(l, m.tpuproxy)!), (_, _) => { });

    private static M.VfioDevice VfioDeviceModel(ModelSaver s, VfioDevice d)
    {
        if (s.TryGet(d, out M.VfioDevice m))
        {
            return m;
        }
        m = s.Add(d, new M.VfioDevice());
        m.useDevGofer = d.UseDevGofer;
        m.tpuproxy = ProxyModel(s, d.Tpuproxy);
        return m;
    }

    private static VfioDevice? LoadVfioDevice(ModelLoader l, M.VfioDevice? m) =>
        l.Obj(m, m => new VfioDevice(m.useDevGofer, LoadProxy(l, m.tpuproxy)!), (_, _) => { });

    // The model of an fsutil.MmapNoInternalFile that m holds inline. After
    // Release, Go's Closer points to the file itself.
    private static void FillMmap(ProxyMmapNoInternalFile f, MFsutil.MmapNoInternalFile m)
    {
        m.MmapFileRefs.Closer = f.Closer is null ? null : m;
        m.MmapFileRefs.refs = S.I64(f.SavedRefs);
        m.fd = f.FD();
    }

    private static void LoadMmap(MFsutil.MmapNoInternalFile m, ProxyMmapNoInternalFile f)
    {
        if (m.MmapFileRefs.Closer is not null)
        {
            if (!ReferenceEquals(m.MmapFileRefs.Closer, m))
            {
                throw new StateException("an MmapNoInternalFile closer other than the file itself is not restored by the port");
            }
            f.Closer = f.Close;
        }
        f.SavedRefs = m.MmapFileRefs.refs.value;
        f.SetFD(m.fd);
    }

    private static M.TpuFD TpuFDModel(ModelSaver s, TpuFD f)
    {
        if (s.TryGet(f, out M.TpuFD m))
        {
            return m;
        }
        m = s.Add(f, new M.TpuFD());
        // Go: beforeSave.
        f.Release(s.Ctx);
        f.HostFD = -1;
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.hostFD = f.HostFD;
        m.containerName = S.S(f.ContainerName);
        m.device = TpuDeviceModel(s, f.Device);
        m.queue = f.Queue.ToModel(s);
        FillMmap(f.MemmapFile, m.memmapFile);
        return m;
    }

    private static TpuFD? LoadTpuFD(ModelLoader l, M.TpuFD? m) => l.Obj(m, m =>
    {
        var fd = new TpuFD(LoadTpuDevice(l, m.device)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd.HostFD = m.hostFD;
        fd.ContainerName = ModelLoader.Str(m.containerName);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, fd.Queue);
        LoadMmap(m.memmapFile, fd.MemmapFile);
        l.AfterLoad(() =>
        {
            // Go: tpuFD.afterLoad.
            uint oldGroup = fd.Device.Num;
            uint newGroup = oldGroup;
            TPUDeviceRemapping dr = Vfio.TPUDeviceRemappingFromContext(l.Ctx) ?? throw new InvalidOperationException("TPUDeviceRemapping is required for TPU restore");
            if (dr.NewGroupByOldGroup.TryGetValue(oldGroup, out uint g))
            {
                newGroup = g;
            }
            fd.HostFD = OpenHostFileForRestore(l.Ctx, $"vfio/{newGroup}", fd.Device.UseDevGofer, fd.ContainerName, fd.Vfsfd.StatusFlags());
            Errno err = FdnotifierPkg.AddFD(fd.HostFD, fd.Queue);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"fdnotifier.AddFD({fd.HostFD}) failed for vfio group {newGroup}: {err.Message()}");
            }
            fd.MemmapFile.SetFD(fd.HostFD);
            fd.Device.Num = newGroup;
            fd.Device.Tpuproxy.TrackFD(fd);
        });
    });

    private static M.VfioFD VfioFDModel(ModelSaver s, VfioFD f)
    {
        if (s.TryGet(f, out M.VfioFD m))
        {
            return m;
        }
        m = s.Add(f, new M.VfioFD());
        // Go: beforeSave.
        f.Release(s.Ctx);
        f.HostFD = -1;
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.hostFD = f.HostFD;
        m.containerName = S.S(f.ContainerName);
        m.device = VfioDeviceModel(s, f.Device);
        m.queue = f.Queue.ToModel(s);
        FillMmap(f.MemmapFile, m.memmapFile);
        return m;
    }

    private static VfioFD? LoadVfioFD(ModelLoader l, M.VfioFD? m) => l.Obj(m, m =>
    {
        var fd = new VfioFD(LoadVfioDevice(l, m.device)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd.HostFD = m.hostFD;
        fd.ContainerName = ModelLoader.Str(m.containerName);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, fd.Queue);
        LoadMmap(m.memmapFile, fd.MemmapFile);
        l.AfterLoad(() =>
        {
            // Go: vfioFD.afterLoad.
            fd.HostFD = OpenHostFileForRestore(l.Ctx, "vfio/vfio", fd.Device.UseDevGofer, fd.ContainerName, fd.Vfsfd.StatusFlags());
            Errno err = FdnotifierPkg.AddFD(fd.HostFD, fd.Queue);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"fdnotifier.AddFD({fd.HostFD}) failed for vfio container: {err.Message()}");
            }
            fd.MemmapFile.SetFD(fd.HostFD);
            fd.Device.Tpuproxy.TrackFD(fd);
        });
    });

    private static M.PciDeviceFD PciFDModel(ModelSaver s, PciDeviceFD f)
    {
        if (s.TryGet(f, out M.PciDeviceFD m))
        {
            return m;
        }
        m = s.Add(f, new M.PciDeviceFD());
        // Go: beforeSave.
        f.Release(s.Ctx);
        f.HostFD = -1;
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.hostFD = f.HostFD;
        m.deviceAddress = S.S(f.DeviceAddress);
        m.containerName = S.S(f.ContainerName);
        m.queue = f.Queue.ToModel(s);
        if (!f.MappingsEmpty())
        {
            throw new StateException("mappings of a VFIO PCI device are not saved by the port");
        }
        if (!f.MemmapFile.RefsForTest().IsEmpty())
        {
            throw new StateException("referenced pages of a VFIO PCI device are not saved by the port");
        }
        (long fdNum, Gvx.MemoryType memType, bool addrEq, bool released) = f.MemmapFile.SavedState;
        m.memmapFile = new MFsutil.MmapPreciseFile { fd = fdNum, memType = (byte)memType, addrMustEqualFileOffset = addrEq, mappableReleased = released };
        m.tpuproxy = ProxyModel(s, f.Tpuproxy);
        return m;
    }

    private static PciDeviceFD? LoadPciFD(ModelLoader l, M.PciDeviceFD? m) => l.Obj(m, m =>
    {
        var fd = new PciDeviceFD(LoadProxy(l, m.tpuproxy)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd.HostFD = m.hostFD;
        fd.DeviceAddress = ModelLoader.Str(m.deviceAddress);
        fd.ContainerName = ModelLoader.Str(m.containerName);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, fd.Queue);
        if (m.mappings.root.Length != 0 || m.memmapFile.refs.root.Length != 0)
        {
            throw new StateException("mappings of a VFIO PCI device are not restored by the port");
        }
        fd.MemmapFile.SavedState = (m.memmapFile.fd, (Gvx.MemoryType)m.memmapFile.memType, m.memmapFile.addrMustEqualFileOffset, m.memmapFile.mappableReleased);
    });

    // Go: openHostFileForRestore, which panics on failure.
    private static int OpenHostFileForRestore(IContext ctx, string relpath, bool useDevGofer, string containerName, uint openFlags)
    {
        if (useDevGofer)
        {
            var provider = Gvx.Devutil.Devutil.GoferClientProviderFromContext(ctx) ?? throw new InvalidOperationException("devutil.CtxDevGoferClientProvider is not set");
            var client = provider.GetDevGoferClient(containerName) ?? throw new InvalidOperationException($"failed to open device gofer {relpath}: no client for container {containerName}");
            Errno gerr = client.OpenAt(ctx, relpath, openFlags, out int gfd);
            if (gerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed to open device gofer {relpath}: {gerr.Message()}");
            }
            return gfd;
        }
        string abspath = "/dev/" + relpath;
        int hostFD = DeviceProxyHost.Current.Openat(abspath, (int)(openFlags & Linux.O_ACCMODE) | Nvproxy.Nvproxy.HostONofollow);
        if (hostFD < 0)
        {
            throw new InvalidOperationException($"failed to open host {abspath}: {DeviceProxyHost.Err(hostFD).Message()}");
        }
        return hostFD;
    }
}
