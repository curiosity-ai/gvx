// The stateify code of pkg/sentry/devices/nvproxy (nvproxy_state_autogen.go
// and the hooks of save_restore.go and save_restore_unsafe.go): the proxy,
// its devices, file descriptions, and driver objects convert to the state
// model and back. A save fails for driver objects that cannot be restored
// (nvproxy.beforeSave). A restore remaps devices through the context's
// DeviceRemapping, reopens the host files, and replays NV_ESC_RM_ALLOC for
// every object, each after the objects it depends on (nvproxy.afterLoad).

using System.Runtime.InteropServices;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using M = Gvx.Sentry.StateModel.Sentry.Devices.Nvproxy;
using MFsutil = Gvx.Sentry.StateModel.Sentry.Fsutil;
using MNv = Gvx.Sentry.StateModel.Abi.Nvgpu;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Devices.Nvproxy;

internal sealed partial class FrontendFD : IWaiterEntryOwner
{
    void IWaiterEntryOwner.SaveEntryOwner(ModelSaver s) => NvproxyModels.FrontendFDModel(s, this);
}

/// <summary>Converts nvproxy objects to their models and back.</summary>
internal static class NvproxyModels
{
    /// <summary>The vfsfd model of an nvproxy file description, or null if impl is not one.</summary>
    internal static MV.FileDescription? VfsfdModel(ModelSaver s, Vfs.FileDescriptionImpl impl) => impl switch
    {
        FrontendFD f => FrontendFDModel(s, f).vfsfd,
        UvmFD f => UvmFDModel(s, f).vfsfd,
        UvmToolsFD f => UvmToolsFDModel(s, f).vfsfd,
        DmaBufFDWrapper f => DmaBufModel(s, f).vfsfd,
        _ => null,
    };

    /// <summary>The model of an nvproxy object, or null if live is not one.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        NvidiaProxy n => NvpModel(s, n),
        FrontendDevice d => FrontendDeviceModel(s, d),
        UvmDevice d => s.TryGet(d, out M.UvmDevice m) ? m : FillDev(s.Add(d, new M.UvmDevice()), x => x.nvp = NvpModel(s, d.Nvp)),
        UvmToolsDevice d => s.TryGet(d, out M.UvmToolsDevice m) ? m : FillDev(s.Add(d, new M.UvmToolsDevice()), x => x.nvp = NvpModel(s, d.Nvp)),
        OpenOnlyDevice d => s.TryGet(d, out M.OpenOnlyDevice m) ? m : FillDev(s.Add(d, new M.OpenOnlyDevice()), x =>
        {
            x.nvp = NvpModel(s, d.Nvp);
            x.relpath = S.S(d.Relpath);
        }),
        FrontendFD f => FrontendFDModel(s, f),
        UvmFD f => UvmFDModel(s, f),
        UvmToolsFD f => UvmToolsFDModel(s, f),
        DmaBufFDWrapper f => DmaBufModel(s, f),
        RmAllocObject o => RmAllocModel(s, o),
        RootClient c => RootClientModel(s, c),
        _ => null,
    };

    /// <summary>The live object of an nvproxy model, or null if m is not one.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Nvproxy n => LoadNvp(l, n),
        M.FrontendDevice d => LoadFrontendDevice(l, d),
        M.UvmDevice d => l.Obj(d, d => new UvmDevice(LoadNvp(l, d.nvp)!), (_, _) => { }),
        M.UvmToolsDevice d => l.Obj(d, d => new UvmToolsDevice(LoadNvp(l, d.nvp)!), (_, _) => { }),
        M.OpenOnlyDevice d => l.Obj(d, d => new OpenOnlyDevice(LoadNvp(l, d.nvp)!, ModelLoader.Str(d.relpath)), (_, _) => { }),
        M.FrontendFD f => LoadFrontendFD(l, f),
        M.UvmFD f => LoadUvmFD(l, f),
        M.UvmToolsFD f => LoadUvmToolsFD(l, f),
        M.DmaBufFDWrapper f => LoadDmaBuf(l, f),
        M.RmAllocObject o => LoadRmAlloc(l, o),
        M.RootClient c => LoadRootClient(l, c),
        _ => null,
    };

    private static T FillDev<T>(T m, Action<T> fill)
    {
        fill(m);
        return m;
    }

    // Go: nvproxy.beforeSave.
    private static void CheckRestorable(NvidiaProxy nvp)
    {
        foreach (RootClient client in nvp.Clients.Values)
        {
            foreach (NvObject obj in client.Resources.Values)
            {
                if (obj is not (RmAllocObject or RootClient))
                {
                    throw new StateException($"nvproxy: object handle {client.Handle}:{obj.Handle} (class {obj.Class}, type {obj}) is not restorable");
                }
            }
        }
    }

    internal static M.Nvproxy NvpModel(ModelSaver s, NvidiaProxy nvp)
    {
        if (s.TryGet(nvp, out M.Nvproxy m))
        {
            return m;
        }
        CheckRestorable(nvp);
        m = s.Add(nvp, new M.Nvproxy());
        m.version = new StateModel.Sentry.Devices.Nvproxy.Nvconf.DriverVersion { major = nvp.Version.Major, minor = nvp.Version.Minor, patch = nvp.Version.Patch };
        m.capsEnabled = nvp.CapsEnabled.Value;
        m.useDevGofer = nvp.UseDevGofer;
        m.procDriverNvidiaParams = S.S(nvp.ProcDriverNvidiaParams);
        DeviceInfo di = nvp.DevInfo;
        m.devInfo = new M.DeviceInfo
        {
            CapsDevMajor = di.CapsDevMajor,
            HaveFabricIMEXManagement = di.HaveFabricIMEXManagement,
            FabricIMEXManagementDevMinor = di.FabricIMEXManagementDevMinor,
            HaveMNCCManagement = di.HaveMNCCManagement,
            MNCCManagementDevMinor = di.MNCCManagementDevMinor,
            CapsIMEXChannelsDevMajor = di.CapsIMEXChannelsDevMajor,
            UVMDevMajor = di.UVMDevMajor,
            HaveUVMTools = di.HaveUVMTools,
        };
        for (int i = 0; i < nvp.RegularDevs.Length; i++)
        {
            m.regularDevs[i] = nvp.RegularDevs[i] is { } d ? FrontendDeviceModel(s, d) : null;
        }
        m.frontendFDs = S.Set(nvp.FrontendFDs, f => FrontendFDModel(s, f));
        m.clients = [];
        foreach ((Handle h, RootClient c) in nvp.Clients)
        {
            m.clients[new MNv.Handle { Val = h.Val }] = RootClientModel(s, c);
        }
        return m;
    }

    private static NvidiaProxy? LoadNvp(ModelLoader l, M.Nvproxy? m) => l.Obj(m, m => new NvidiaProxy
    {
        Version = new Nvconf.DriverVersion(m.version.major, m.version.minor, m.version.patch),
        CapsEnabled = new Nvconf.DriverCaps(m.capsEnabled),
        UseDevGofer = m.useDevGofer,
        ProcDriverNvidiaParams = ModelLoader.Str(m.procDriverNvidiaParams),
    }, (nvp, m) =>
    {
        DeviceInfo di = nvp.DevInfo;
        di.CapsDevMajor = m.devInfo.CapsDevMajor;
        di.HaveFabricIMEXManagement = m.devInfo.HaveFabricIMEXManagement;
        di.FabricIMEXManagementDevMinor = m.devInfo.FabricIMEXManagementDevMinor;
        di.HaveMNCCManagement = m.devInfo.HaveMNCCManagement;
        di.MNCCManagementDevMinor = m.devInfo.MNCCManagementDevMinor;
        di.CapsIMEXChannelsDevMajor = m.devInfo.CapsIMEXChannelsDevMajor;
        di.UVMDevMajor = m.devInfo.UVMDevMajor;
        di.HaveUVMTools = m.devInfo.HaveUVMTools;
        for (int i = 0; i < nvp.RegularDevs.Length; i++)
        {
            nvp.RegularDevs[i] = LoadFrontendDevice(l, m.regularDevs[i])!;
        }
        if (m.frontendFDs is not null)
        {
            foreach (M.FrontendFD f in m.frontendFDs.Keys)
            {
                nvp.FrontendFDs.Add(LoadFrontendFD(l, f)!);
            }
        }
        if (m.clients is not null)
        {
            foreach ((MNv.Handle h, M.RootClient? c) in m.clients)
            {
                nvp.Clients[new Handle { Val = h.Val }] = LoadRootClient(l, c)!;
            }
        }
        l.AfterLoad(() => AfterLoad(l.Ctx, nvp));
    });

    private static M.FrontendDevice FrontendDeviceModel(ModelSaver s, FrontendDevice d)
    {
        if (s.TryGet(d, out M.FrontendDevice m))
        {
            return m;
        }
        m = s.Add(d, new M.FrontendDevice());
        m.nvp = NvpModel(s, d.Nvp);
        m.minor = d.Minor;
        return m;
    }

    private static FrontendDevice? LoadFrontendDevice(ModelLoader l, M.FrontendDevice? m) =>
        l.Obj(m, m => new FrontendDevice(LoadNvp(l, m.nvp)!, m.minor), (_, _) => { });

    internal static M.FrontendFD FrontendFDModel(ModelSaver s, FrontendFD f)
    {
        if (s.TryGet(f, out M.FrontendFD m))
        {
            return m;
        }
        m = s.Add(f, new M.FrontendFD());
        // The internal entry, which the internal queue links, is the FD's.
        s.Add(f.InternalEntry, m.internalEntry);
        m.internalEntry.eventListener = m;
        m.internalEntry.mask = (ulong)f.InternalEntry.Mask;
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.dev = FrontendDeviceModel(s, f.Dev);
        m.containerName = S.S(f.ContainerName);
        m.hostFD = f.HostFD;
        FrontendFDMemmapFile mf = f.MemmapFile;
        m.memmapFile.MmapFileRefs.Closer = mf.Closer is null ? null : m.memmapFile;
        m.memmapFile.MmapFileRefs.refs = S.I64(mf.SavedRefs);
        m.memmapFile.nvp = mf.Nvp is null ? null : NvpModel(s, mf.Nvp);
        m.memmapFile.clients = S.Set(mf.Clients, c => RootClientModel(s, c));
        m.memmapFile.hostFD = mf.SavedHostFD;
        m.internalQueue = f.InternalQueue.ToModel(s);
        m.cachedEvents = S.U64(f.SavedCachedEvents);
        m.appQueue = f.AppQueue.ToModel(s);
        m.clients = S.Set(f.Clients, c => RootClientModel(s, c));
        return m;
    }

    private static FrontendFD? LoadFrontendFD(ModelLoader l, M.FrontendFD? m) => l.Obj(m, m =>
    {
        var fd = new FrontendFD(LoadFrontendDevice(l, m.dev)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        fd.InternalEntry.Init(fd, (Waiter.EventMask)m.internalEntry.mask);
        l.Add(m.internalEntry, fd.InternalEntry);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd.ContainerName = ModelLoader.Str(m.containerName);
        fd.HostFD = m.hostFD;
        FrontendFDMemmapFile mf = fd.MemmapFile;
        if (m.memmapFile.MmapFileRefs.Closer is not null)
        {
            mf.Closer = mf.Close;
        }
        mf.SavedRefs = m.memmapFile.MmapFileRefs.refs.value;
        mf.Nvp = LoadNvp(l, m.memmapFile.nvp);
        mf.Clients = LoadClientSet(l, m.memmapFile.clients);
        mf.SetFD(m.memmapFile.hostFD);
        Vfs.VfsObjectModels.LoadQueue(l, m.internalQueue, fd.InternalQueue);
        fd.SavedCachedEvents = m.cachedEvents.value;
        Vfs.VfsObjectModels.LoadQueue(l, m.appQueue, fd.AppQueue);
        fd.Clients = LoadClientSet(l, m.clients);
        // Go: frontendFD.afterLoad does nothing; nvproxy.afterLoad reopens
        // the host file.
    });

    private static HashSet<RootClient>? LoadClientSet(ModelLoader l, Dictionary<M.RootClient, GoEmpty>? m)
    {
        if (m is null)
        {
            return null;
        }
        var set = new HashSet<RootClient>();
        foreach (M.RootClient c in m.Keys)
        {
            set.Add(LoadRootClient(l, c)!);
        }
        return set;
    }

    private static M.UvmFD UvmFDModel(ModelSaver s, UvmFD f)
    {
        if (s.TryGet(f, out M.UvmFD m))
        {
            return m;
        }
        m = s.Add(f, new M.UvmFD());
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.dev = (M.UvmDevice)Model(s, f.Dev)!;
        m.containerName = S.S(f.ContainerName);
        m.hostFD = f.HostFD;
        Fsutil.MmapPreciseFile inner = f.MemmapFile.Inner;
        if (!inner.RefsForTest().IsEmpty())
        {
            throw new StateException("referenced pages of a UVM file are not saved by the port");
        }
        (long fdNum, MemoryType memType, bool addrEq, bool released) = inner.SavedState;
        m.memmapFile = new M.UvmFDMemmapFile { MmapPreciseFile = new MFsutil.MmapPreciseFile { fd = fdNum, memType = (byte)memType, addrMustEqualFileOffset = addrEq, mappableReleased = released } };
        m.queue = f.Queue.ToModel(s);
        return m;
    }

    private static UvmFD? LoadUvmFD(ModelLoader l, M.UvmFD? m) => l.Obj(m, m =>
    {
        var fd = new UvmFD((UvmDevice)Live(l, m.dev!)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd.ContainerName = ModelLoader.Str(m.containerName);
        fd.HostFD = m.hostFD;
        MFsutil.MmapPreciseFile pm = m.memmapFile.MmapPreciseFile;
        if (pm.refs.root.Length != 0)
        {
            throw new StateException("referenced pages of a UVM file are not restored by the port");
        }
        fd.MemmapFile.Inner.SavedState = (pm.fd, (MemoryType)pm.memType, pm.addrMustEqualFileOffset, pm.mappableReleased);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, fd.Queue);
        l.AfterLoad(() =>
        {
            // Go: uvmFD.afterLoad.
            fd.HostFD = OpenHostDevFileForRestore(l.Ctx, "nvidia-uvm", fd.Dev.Nvp.UseDevGofer, fd.ContainerName, fd.Vfsfd.StatusFlags());
            Errno err = FdnotifierPkg.AddFD(fd.HostFD, fd.Queue);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"fdnotifier.AddFD({fd.HostFD}) failed for UVM device: {err.Message()}");
            }
            fd.MemmapFile.SetFD(fd.HostFD);
        });
    });

    private static M.UvmToolsFD UvmToolsFDModel(ModelSaver s, UvmToolsFD f)
    {
        if (s.TryGet(f, out M.UvmToolsFD m))
        {
            return m;
        }
        // Go: uvmToolsFD.beforeSave.
        lock (f.MirrorsMu)
        {
            if (f.Mirrors is { Count: > 0 })
            {
                throw new StateException("nvproxy: UVM tools event trackers are not restorable");
            }
        }
        m = s.Add(f, new M.UvmToolsFD());
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.dev = (M.UvmToolsDevice)Model(s, f.Dev)!;
        m.containerName = S.S(f.ContainerName);
        m.hostFD = f.HostFD;
        m.queue = f.Queue.ToModel(s);
        return m;
    }

    private static UvmToolsFD? LoadUvmToolsFD(ModelLoader l, M.UvmToolsFD? m) => l.Obj(m, m =>
    {
        var fd = new UvmToolsFD((UvmToolsDevice)Live(l, m.dev!)!);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.vfsfd);
        fd.ContainerName = ModelLoader.Str(m.containerName);
        fd.HostFD = m.hostFD;
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, fd.Queue);
        l.AfterLoad(() =>
        {
            // Go: uvmToolsFD.afterLoad.
            fd.HostFD = OpenHostDevFileForRestore(l.Ctx, "nvidia-uvm-tools", fd.Dev.Nvp.UseDevGofer, fd.ContainerName, fd.Vfsfd.StatusFlags());
            Errno err = FdnotifierPkg.AddFD(fd.HostFD, fd.Queue);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"fdnotifier.AddFD({fd.HostFD}) failed for UVM tools device: {err.Message()}");
            }
        });
    });

    private static M.DmaBufFDWrapper DmaBufModel(ModelSaver s, DmaBufFDWrapper f)
    {
        if (s.TryGet(f, out M.DmaBufFDWrapper m))
        {
            return m;
        }
        m = s.Add(f, new M.DmaBufFDWrapper());
        f.Vfsfd.FillModel(s, m.vfsfd);
        m.hostFD = f.HostFD;
        return m;
    }

    private static DmaBufFDWrapper? LoadDmaBuf(ModelLoader l, M.DmaBufFDWrapper? m) => l.Obj(m, m =>
    {
        var fd = new DmaBufFDWrapper(m.hostFD);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.vfsfd));

    // The inline object model of a driver object.
    private static M.Object ObjectModel(ModelSaver s, NvObject o) => o switch
    {
        RmAllocObject r => RmAllocModel(s, r).@object,
        RootClient c => RootClientModel(s, c).@object,
        _ => throw new StateException($"nvproxy: object handle {o.Client.Handle}:{o.Handle} (class {o.Class}, type {o}) is not restorable"),
    };

    private static void FillObject(ModelSaver s, NvObject o, M.Object m, object impl)
    {
        m.nvp = NvpModel(s, o.Nvp);
        m.client = RootClientModel(s, o.Client);
        m.@class = o.Class.Value;
        m.handle = new MNv.Handle { Val = o.Handle.Val };
        m.parent = new MNv.Handle { Val = o.Parent.Val };
        m.impl = impl;
        m.deps = S.Set(o.Deps, d => ObjectModel(s, d));
        m.rdeps = S.Set(o.Rdeps, d => ObjectModel(s, d));
        m.objectFreeEntry = new M.ObjectFreeEntry
        {
            next = o.FreeNext is null ? null : ObjectModel(s, o.FreeNext),
            prev = o.FreePrev is null ? null : ObjectModel(s, o.FreePrev),
        };
    }

    private static NvObject LoadObjectRef(ModelLoader l, M.Object m)
    {
        if (l.TryGet(m, out NvObject live))
        {
            return live;
        }
        return ModelLoad.Iface(l, m.impl) as NvObject ?? throw new StateException("an nvproxy object model has no implementation");
    }

    private static void LoadObject(ModelLoader l, NvObject o, M.Object m)
    {
        o.Nvp = LoadNvp(l, m.nvp)!;
        o.Client = LoadRootClient(l, m.client)!;
        o.Class = new ClassID(m.@class);
        o.Handle = new Handle { Val = m.handle.Val };
        o.Parent = new Handle { Val = m.parent.Val };
        if (m.deps is not null)
        {
            o.Deps = [];
            foreach (M.Object d in m.deps.Keys)
            {
                o.Deps.Add(LoadObjectRef(l, d));
            }
        }
        if (m.rdeps is not null)
        {
            o.Rdeps = [];
            foreach (M.Object d in m.rdeps.Keys)
            {
                o.Rdeps.Add(LoadObjectRef(l, d));
            }
        }
        o.FreeNext = m.objectFreeEntry.next is { } n ? LoadObjectRef(l, n) : null;
        o.FreePrev = m.objectFreeEntry.prev is { } p ? LoadObjectRef(l, p) : null;
    }

    private static M.CapturedRmAllocParams ParamsModel(ModelSaver s, CapturedRmAllocParams p)
    {
        NVOS64_PARAMETERS ip = p.IoctlParams;
        return new M.CapturedRmAllocParams
        {
            fd = FrontendFDModel(s, p.Fd),
            ioctlParams = new MNv.NVOS64_PARAMETERS
            {
                HRoot = new MNv.Handle { Val = ip.HRoot.Val },
                HObjectParent = new MNv.Handle { Val = ip.HObjectParent.Val },
                HObjectNew = new MNv.Handle { Val = ip.HObjectNew.Val },
                HClass = ip.HClass,
                PAllocParms = ip.PAllocParms,
                PRightsRequested = ip.PRightsRequested,
                ParamsSize = ip.ParamsSize,
                Flags = ip.Flags,
                Status = ip.Status,
            },
            rightsRequested = new MNv.RS_ACCESS_MASK { Limbs = [p.RightsRequested.Limbs[0]] },
            allocParams = p.AllocParams is null ? default : new GoSlice<byte>(p.AllocParams, p.AllocParams.Length),
        };
    }

    private static CapturedRmAllocParams LoadParams(ModelLoader l, M.CapturedRmAllocParams m)
    {
        MNv.NVOS64_PARAMETERS ip = m.ioctlParams;
        var p = new CapturedRmAllocParams
        {
            Fd = LoadFrontendFD(l, m.fd)!,
            IoctlParams = new NVOS64_PARAMETERS
            {
                HRoot = new Handle { Val = ip.HRoot.Val },
                HObjectParent = new Handle { Val = ip.HObjectParent.Val },
                HObjectNew = new Handle { Val = ip.HObjectNew.Val },
                HClass = ip.HClass,
                PAllocParms = ip.PAllocParms,
                PRightsRequested = ip.PRightsRequested,
                ParamsSize = ip.ParamsSize,
                Flags = ip.Flags,
                Status = ip.Status,
            },
            AllocParams = m.allocParams.Length == 0 ? null : m.allocParams.Span.ToArray(),
        };
        p.RightsRequested.Limbs[0] = m.rightsRequested.Limbs[0];
        return p;
    }

    private static M.RmAllocObject RmAllocModel(ModelSaver s, RmAllocObject o)
    {
        if (s.TryGet(o, out M.RmAllocObject m))
        {
            return m;
        }
        m = s.Add(o, new M.RmAllocObject());
        FillObject(s, o, m.@object, m);
        m.@params = ParamsModel(s, o.Params);
        return m;
    }

    private static RmAllocObject? LoadRmAlloc(ModelLoader l, M.RmAllocObject? m) => l.Obj(m, m =>
    {
        var o = new RmAllocObject(LoadParams(l, m.@params));
        l.Add(m.@object, o);
        return o;
    }, (o, m) => LoadObject(l, o, m.@object));

    private static M.RootClient RootClientModel(ModelSaver s, RootClient c)
    {
        if (s.TryGet(c, out M.RootClient m))
        {
            return m;
        }
        m = s.Add(c, new M.RootClient());
        FillObject(s, c, m.@object, m);
        m.resources = [];
        foreach ((Handle h, NvObject o) in c.Resources)
        {
            m.resources[new MNv.Handle { Val = h.Val }] = ObjectModel(s, o);
        }
        m.released = c.Released;
        m.@params = ParamsModel(s, c.Params);
        return m;
    }

    private static RootClient? LoadRootClient(ModelLoader l, M.RootClient? m) => l.Obj(m, m =>
    {
        var c = new RootClient(LoadParams(l, m.@params));
        l.Add(m.@object, c);
        return c;
    }, (c, m) =>
    {
        LoadObject(l, c, m.@object);
        if (m.resources is not null)
        {
            foreach ((MNv.Handle h, M.Object? o) in m.resources)
            {
                c.Resources[new Handle { Val = h.Val }] = LoadObjectRef(l, o!);
            }
        }
        c.Released = m.released;
    });

    // Go: nvproxy.afterLoad.
    private static void AfterLoad(IContext ctx, NvidiaProxy nvp)
    {
        if (!Nvproxy.Abis().TryGetValue(nvp.Version, out DriverABIEntry abiEntry))
        {
            throw new InvalidOperationException($"driver version \"{nvp.Version}\" not found in abis map");
        }
        nvp.Abi = abiEntry.Cons();
        if (Nvproxy.DeviceRemappingFromContext(ctx) is { } dr)
        {
            lock (nvp.FdsMu)
            {
                foreach (FrontendFD fd in nvp.FrontendFDs)
                {
                    uint oldMinor = fd.Dev.Minor;
                    if (oldMinor > NvgpuPkg.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX)
                    {
                        continue;
                    }
                    if (!dr.OldDeviceByMinor.TryGetValue(oldMinor, out DeviceRemapID? oldDev))
                    {
                        throw new InvalidOperationException($"nvproxy: remapping does not contain a saved device with minor number {oldMinor}");
                    }
                    fd.Dev = nvp.RegularDevs[dr.NewDeviceByOld[oldDev].Minor];
                }
            }
            foreach (RootClient client in nvp.Clients.Values)
            {
                foreach (NvObject obj in client.Resources.Values)
                {
                    if (obj.Class.Value != NvgpuPkg.NV01_DEVICE_0)
                    {
                        continue;
                    }
                    var o = (RmAllocObject)obj;
                    NV0080_ALLOC_PARAMETERS allocParams = default;
                    int size = Marshal.SizeOf<NV0080_ALLOC_PARAMETERS>();
                    byte[]? ap = o.Params.AllocParams;
                    if (ap is { Length: > 0 })
                    {
                        allocParams = MemoryMarshal.Read<NV0080_ALLOC_PARAMETERS>(ap.Length >= size ? ap : [.. ap, .. new byte[size - ap.Length]]);
                    }
                    if (!dr.OldDeviceByDeviceInstance.TryGetValue(allocParams.DeviceID, out DeviceRemapID? oldDev))
                    {
                        throw new InvalidOperationException($"nvproxy: remapping does not contain a saved device with device instance {allocParams.DeviceID}");
                    }
                    allocParams.DeviceID = dr.NewDeviceByOld[oldDev].DeviceInstance;
                    if (ap is null || ap.Length < size)
                    {
                        ap = new byte[size];
                        o.Params.AllocParams = ap;
                    }
                    MemoryMarshal.Write(ap, in allocParams);
                }
            }
        }

        lock (nvp.FdsMu)
        {
            foreach (FrontendFD fd in nvp.FrontendFDs)
            {
                // Go: frontendFD.load.
                string basename = fd.Dev.Basename();
                fd.HostFD = OpenHostDevFileForRestore(ctx, basename, nvp.UseDevGofer, fd.ContainerName, fd.Vfsfd.StatusFlags());
                Errno err = FdnotifierPkg.AddFD(fd.HostFD, fd.InternalQueue);
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"fdnotifier.AddFD({fd.HostFD}) failed for {basename} device: {err.Message()}");
                }
                fd.MemmapFile.SetFD(fd.HostFD);
            }
        }

        // Restore each object after the objects it depends on.
        var visited = new Dictionary<NvObject, bool>(ReferenceEqualityComparer.Instance);
        var sorted = new List<NvObject>();
        void Consider(NvObject obj)
        {
            if (visited.TryGetValue(obj, out bool finished))
            {
                if (!finished)
                {
                    throw new InvalidOperationException($"nvproxy: circular dependency through object handle {obj.Client.Handle}:{obj.Handle} (class {obj.Class})");
                }
                return;
            }
            visited[obj] = false;
            if (obj.Deps is not null)
            {
                foreach (NvObject dep in obj.Deps)
                {
                    Consider(dep);
                }
            }
            visited[obj] = true;
            sorted.Add(obj);
        }
        foreach (RootClient client in nvp.Clients.Values)
        {
            foreach (NvObject obj in client.Resources.Values)
            {
                Consider(obj);
            }
        }
        foreach (NvObject obj in sorted)
        {
            string? err = obj switch
            {
                RmAllocObject r => RestoreParams(r.Params, r.Params.IoctlParams),
                RootClient c => RestoreParams(c.Params, c.Params.IoctlParams with { HRoot = c.Handle }),
                _ => "not restorable",
            };
            if (err is not null)
            {
                throw new InvalidOperationException($"nvproxy: failed to restore object handle {obj.Client.Handle}:{obj.Handle} (class {obj.Class}, type {obj}): {err}");
            }
        }
    }

    // Go: capturedRmAllocParams.restore. Returns null or the error text.
    private static string? RestoreParams(CapturedRmAllocParams c, NVOS64_PARAMETERS ioctlParams)
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            if (ioctlParams.PRightsRequested != 0)
            {
                Span<byte> rights = a.Alloc(4, out ulong raddr);
                MemoryMarshal.Write(rights, c.RightsRequested.Limbs[0]);
                ioctlParams.PRightsRequested = raddr;
            }
            if (c.AllocParams is not { Length: > 0 } ap)
            {
                ioctlParams.PAllocParms = 0;
            }
            else
            {
                ap.CopyTo(a.Alloc(ap.Length, out ulong paddr));
                ioctlParams.PAllocParms = paddr;
            }
            Handle h = ioctlParams.HObjectNew;
            int size = Marshal.SizeOf<NVOS64_PARAMETERS>();
            Span<byte> ps = a.Alloc(size, out ulong addr);
            MemoryMarshal.Write(ps, in ioctlParams);
            long r = DeviceProxyHost.Current.Ioctl(c.Fd.HostFD, Nvproxy.FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_ALLOC, NvgpuPkg.SizeofNVOS64Parameters), addr);
            if (r < 0)
            {
                return DeviceProxyHost.Err(r).Message();
            }
            ioctlParams = MemoryMarshal.Read<NVOS64_PARAMETERS>(ps);
            if (ioctlParams.Status != 0)
            {
                return $"NvStatus {ioctlParams.Status}";
            }
            if (ioctlParams.HObjectNew.Val != h.Val)
            {
                return $"got unexpected handle {Nvproxy.GoHex(ioctlParams.HObjectNew.Val)}";
            }
            return null;
        }
        finally
        {
            a.Reset(mark);
        }
    }

    // Go: openHostDevFileForRestore, which panics on failure.
    private static int OpenHostDevFileForRestore(IContext ctx, string relpath, bool useDevGofer, string containerName, uint openFlags)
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
        int hostFD = DeviceProxyHost.Current.Openat(abspath, (int)(openFlags & Gvx.Abi.Linux.O_ACCMODE) | Nvproxy.HostONofollow);
        if (hostFD < 0)
        {
            throw new InvalidOperationException($"failed to open host {abspath}: {DeviceProxyHost.Err(hostFD).Message()}");
        }
        return hostFD;
    }
}
