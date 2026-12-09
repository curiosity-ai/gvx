// Port of the device remapping parts of pkg/sentry/devices/nvproxy/
// save_restore.go and save_restore_unsafe.go. Checkpointing nvproxy state
// (the stateify hooks) is not ported; see docs/port/divergences.md.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi.Nvgpu;
using Gvx.Devutil;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>Identifies a GPU for remapping across restore (Go: DeviceRemapID).</summary>
public sealed class DeviceRemapID
{
    /// <summary>The device minor number.</summary>
    public uint Minor;

    /// <summary>The PCI vendor ID.</summary>
    public ushort PCIVendorID;

    /// <summary>The PCI device ID.</summary>
    public ushort PCIDeviceID;

    /// <summary>The driver's GPU ID.</summary>
    public uint GPUID;

    /// <summary>The device instance.</summary>
    public uint DeviceInstance;

    /// <summary>The subdevice instance.</summary>
    public uint SubDeviceInstance;

    /// <summary>The GPU UUID.</summary>
    public string UUID = "";

    /// <summary>The device gofer client of the device's container; not serialized.</summary>
    public GoferClient? DevGoferClient;

    /// <summary>Formats as Go's DeviceRemapID.String.</summary>
    public override string ToString() =>
        $"{{Minor:{Minor} PCIVendorID:0x{PCIVendorID:x4} PCIDeviceID:0x{PCIDeviceID:x4} GPUID:{Nvproxy.GoHex(GPUID)} DeviceInstance:{DeviceInstance} SubDeviceInstance:{SubDeviceInstance} UUID:{UUID}}}";
}

/// <summary>A mapping from saved devices to restored devices (Go: DeviceRemapping).</summary>
public sealed class DeviceRemapping
{
    public readonly Dictionary<DeviceRemapID, DeviceRemapID> NewDeviceByOld = new(ReferenceEqualityComparer.Instance);
    public readonly Dictionary<uint, DeviceRemapID> OldDeviceByMinor = [];
    public readonly Dictionary<uint, DeviceRemapID> OldDeviceByDeviceInstance = [];
}

public static partial class Nvproxy
{
    /// <summary>The context key of a DeviceRemapping (Go: CtxDeviceRemapping).</summary>
    public static readonly object CtxDeviceRemapping = new();

    /// <summary>Returns the DeviceRemapping in ctx, or null (Go: DeviceRemappingFromContext).</summary>
    public static DeviceRemapping? DeviceRemappingFromContext(IContext ctx) => ctx.Value(CtxDeviceRemapping) as DeviceRemapping;

    /// <summary>Reports whether any frontend device file is open (Go: AnyFrontendDevicesOpen).</summary>
    public static bool AnyFrontendDevicesOpen(VirtualFilesystem vfsObj)
    {
        NvidiaProxy? nvp = NvproxyFromVFS(vfsObj);
        if (nvp is null)
        {
            return false;
        }
        lock (nvp.FdsMu)
        {
            return nvp.FrontendFDs.Count != 0;
        }
    }

    /// <summary>
    /// Checks that devices can be remapped: they must be homogeneous and have
    /// subdevice instance 0 (Go: CheckDevicesRemappable). Returns Go's error
    /// text, or null.
    /// </summary>
    public static string? CheckDevicesRemappable(IReadOnlyList<DeviceRemapID> ids)
    {
        if (ids.Count == 0)
        {
            return null;
        }
        for (int i = 1; i < ids.Count; i++)
        {
            DeviceRemapID id = ids[i];
            if (ids[0].PCIVendorID != id.PCIVendorID || ids[0].PCIDeviceID != id.PCIDeviceID)
            {
                return $"can't remap with heterogeneous GPUs: devices {ids[0]} and {id} have different PCI vendor/device IDs";
            }
        }
        foreach (DeviceRemapID id in ids)
        {
            if (id.SubDeviceInstance != 0)
            {
                return $"device {id} has non-zero subdevice instance; all devices: [{string.Join(' ', ids)}]";
            }
        }
        return null;
    }

    /// <summary>
    /// Maps saved devices to restored devices in order (Go:
    /// MakeDeviceRemapping). Returns null with no saved devices; throws with
    /// Go's error text on failure.
    /// </summary>
    public static DeviceRemapping? MakeDeviceRemapping(IReadOnlyList<DeviceRemapID> oldIDs, IReadOnlyList<DeviceRemapID> newIDs)
    {
        if (oldIDs.Count > newIDs.Count)
        {
            throw new InvalidOperationException($"can't remap {oldIDs.Count} saved devices to {newIDs.Count} restored devices");
        }
        if (oldIDs.Count == 0)
        {
            return null;
        }
        if (CheckDevicesRemappable(newIDs) is { } err)
        {
            throw new InvalidOperationException(err);
        }
        var dr = new DeviceRemapping();
        for (int i = 0; i < oldIDs.Count; i++)
        {
            DeviceRemapID oldID = oldIDs[i];
            dr.NewDeviceByOld[oldID] = newIDs[i];
            dr.OldDeviceByMinor[oldID.Minor] = oldID;
            dr.OldDeviceByDeviceInstance[oldID.DeviceInstance] = oldID;
        }
        return dr;
    }

    private static Errno CtlIoctl<T>(int ctlFD, uint nr, ref T p) where T : unmanaged
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Put(in p, out ulong addr);
        long r = DeviceProxyHost.Current.Ioctl(ctlFD, FrontendIoctlCmd(nr, (uint)s.Length), addr);
        p = MemoryMarshal.Read<T>(s);
        a.Reset(mark);
        return DeviceProxyHost.Err(r);
    }

    private static Errno CtlControl<T>(int ctlFD, Handle hClient, uint cmd, ref T ctrl, out uint status) where T : unmanaged
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Put(in ctrl, out ulong addr);
        var cp = new NVOS54_PARAMETERS
        {
            HClient = hClient,
            HObject = hClient,
            Cmd = cmd,
            Params = addr,
            ParamsSize = (uint)s.Length,
        };
        Errno err = CtlIoctl(ctlFD, NvgpuPkg.NV_ESC_RM_CONTROL, ref cp);
        ctrl = MemoryMarshal.Read<T>(s);
        a.Reset(mark);
        status = cp.Status;
        return err;
    }

    /// <summary>
    /// Fills every DeviceRemapID field from Minor, through the device gofer
    /// if ctlDevClient is not null (Go: FillDeviceRemapIDsFromMinor). Throws
    /// with Go's error text on failure.
    /// </summary>
    public static void FillDeviceRemapIDsFromMinor(IContext ctx, GoferClient? ctlDevClient, IReadOnlyList<DeviceRemapID> ids)
    {
        if (ids.Count == 0)
        {
            return;
        }
        int ctlFD;
        if (ctlDevClient is not null)
        {
            Errno oerr = ctlDevClient.OpenAt(ctx, "nvidiactl", 0 /* O_RDONLY */, out ctlFD);
            if (oerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed to open nvidiactl: {oerr.Message()}");
            }
        }
        else
        {
            ctlFD = DeviceProxyHost.Current.Openat("/dev/nvidiactl", HostONofollow);
            if (ctlFD < 0)
            {
                throw new InvalidOperationException($"failed to open nvidiactl: {DeviceProxyHost.Err(ctlFD).Message()}");
            }
        }
        try
        {
            FillDeviceRemapIDs(ctlFD, ids);
        }
        finally
        {
            DeviceProxyHost.Current.Close(ctlFD);
        }
    }

    private static void FillDeviceRemapIDs(int ctlFD, IReadOnlyList<DeviceRemapID> ids)
    {
        // Minor => PCIVendorID, PCIDeviceID, GPUID
        var cardInfos = new IoctlCardInfo[NvgpuPkg.NV_MAX_DEVICES];
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> cs = a.Alloc(cardInfos.Length * Gvx.Marshalling.Marshaller.SizeBytes<IoctlCardInfo>(), out ulong caddr);
        long r = DeviceProxyHost.Current.Ioctl(ctlFD, FrontendIoctlCmd(NvgpuPkg.NV_ESC_CARD_INFO, (uint)cs.Length), caddr);
        MemoryMarshal.Cast<byte, IoctlCardInfo>(cs).CopyTo(cardInfos);
        a.Reset(mark);
        if (r < 0)
        {
            throw new InvalidOperationException($"NV_ESC_CARD_INFO failed: {DeviceProxyHost.Err(r).Message()}");
        }
        var cardInfoFromMinor = new Dictionary<uint, IoctlCardInfo>();
        foreach (IoctlCardInfo ci in cardInfos)
        {
            if (ci.Valid != 0)
            {
                cardInfoFromMinor[ci.MinorNumber] = ci;
            }
        }
        foreach (DeviceRemapID id in ids)
        {
            if (!cardInfoFromMinor.TryGetValue(id.Minor, out IoctlCardInfo ci))
            {
                throw new InvalidOperationException($"NV_ESC_CARD_INFO returned no info for minor {id.Minor}: got minors [{string.Join(' ', cardInfoFromMinor.Keys)}]");
            }
            id.PCIVendorID = ci.PCIInfo.VendorID;
            id.PCIDeviceID = ci.PCIInfo.DeviceID;
            id.GPUID = ci.GPUID;
        }

        // GPUID => DeviceInstance, SubDeviceInstance
        NVOS64_PARAMETERS allocParams = default;
        Errno err = CtlIoctl(ctlFD, NvgpuPkg.NV_ESC_RM_ALLOC, ref allocParams);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to allocate root client: {err.Message()}");
        }
        if (allocParams.Status != NvgpuPkg.NV_OK)
        {
            throw new InvalidOperationException($"failed to allocate root client: status={GoHex(allocParams.Status)}");
        }
        Handle hClient = allocParams.HObjectNew;
        foreach (DeviceRemapID id in ids)
        {
            var idInfo = new NV0000_CTRL_GPU_GET_ID_INFO_PARAMS { GpuID = id.GPUID };
            err = CtlControl(ctlFD, hClient, NvgpuPkg.NV0000_CTRL_CMD_GPU_GET_ID_INFO, ref idInfo, out uint status);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"NV0000_CTRL_CMD_GPU_GET_ID_INFO for minor={id.Minor} gpuId={GoHex(id.GPUID)} failed: {err.Message()}");
            }
            if (status != NvgpuPkg.NV_OK)
            {
                throw new InvalidOperationException($"NV0000_CTRL_CMD_GPU_GET_ID_INFO for minor={id.Minor} gpuId={GoHex(id.GPUID)} failed: status={GoHex(status)}");
            }
            id.DeviceInstance = idInfo.DeviceInstance;
            id.SubDeviceInstance = idInfo.SubDeviceInstance;
        }

        // GPUID => UUID
        NV0000_CTRL_GPU_ATTACH_IDS_PARAMS attach = default;
        Span<uint> gpuIDs = attach.GPUIDs;
        for (int i = 0; i < ids.Count; i++)
        {
            gpuIDs[i] = ids[i].GPUID;
        }
        if (ids.Count < gpuIDs.Length)
        {
            gpuIDs[ids.Count] = NvgpuPkg.NV0000_CTRL_GPU_INVALID_ID;
        }
        err = CtlControl(ctlFD, hClient, NvgpuPkg.NV0000_CTRL_CMD_GPU_ATTACH_IDS, ref attach, out uint astatus);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"NV0000_CTRL_CMD_GPU_ATTACH_IDS failed: {err.Message()}");
        }
        if (astatus != NvgpuPkg.NV_OK)
        {
            throw new InvalidOperationException($"NV0000_CTRL_CMD_GPU_ATTACH_IDS failed: failedId={GoHex(attach.FailedID)} status={GoHex(astatus)}");
        }
        foreach (DeviceRemapID id in ids)
        {
            var uuid = new NV0000_CTRL_GPU_GET_UUID_FROM_GPU_ID_PARAMS { GPUID = id.GPUID };
            err = CtlControl(ctlFD, hClient, NvgpuPkg.NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID, ref uuid, out uint ustatus);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID for minor={id.Minor} gpuId={GoHex(id.GPUID)} failed: {err.Message()}");
            }
            if (ustatus != NvgpuPkg.NV_OK)
            {
                throw new InvalidOperationException($"NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID for minor={id.Minor} gpuId={GoHex(id.GPUID)} failed: status={GoHex(ustatus)}");
            }
            // UUIDStrLen includes the trailing zero byte.
            if (uuid.UUIDStrLen > 0)
            {
                ReadOnlySpan<byte> u = uuid.GPUUUID;
                id.UUID = Encoding.Latin1.GetString(u[..(int)(uuid.UUIDStrLen - 1)]);
            }
        }
    }
}
