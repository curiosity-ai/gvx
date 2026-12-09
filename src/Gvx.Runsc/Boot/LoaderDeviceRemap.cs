// Port of runsc/boot/nvproxy.go and runsc/boot/tpuproxy.go: the device remap
// IDs that a save records in the state file metadata, the remappings that a
// restore builds from them, and the nvidia device files a restore creates for
// GPUs that did not exist at save time.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Devutil;
using Gvx.Errors;
using Gvx.Sentry.Devices.Nvproxy;
using Gvx.Sentry.Devices.Tpuproxy.Vfio;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Specs;
using Linux = Gvx.Abi.Linux;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using NvproxyPkg = Gvx.Sentry.Devices.Nvproxy.Nvproxy;
using StateSaveOpts = Gvx.Sentry.State.SaveOpts;
using VfioPkg = Gvx.Sentry.Devices.Tpuproxy.Vfio.Vfio;

namespace Gvx.Runsc.Boot;

/// <summary>Gives the kernel's dev gofer clients to device restores (Go: the kernel as devutil.GoferClientProvider).</summary>
internal sealed class KernelDevGoferProvider(KernelT k) : IGoferClientProvider
{
    public GoferClient? GetDevGoferClient(string contName) => (k.DevGofer(contName) as DevGoferHandle)?.Client;
}

public sealed partial class Loader
{
    /// <summary>The metadata key of the marshaled nvproxy.DeviceRemapID slice (Go: nvproxyDeviceRemapIDsKey).</summary>
    internal const string NvproxyDeviceRemapIDsKey = "nvproxy-device-remap-ids";

    /// <summary>The metadata key of the marshaled vfio.TPUDeviceRemapID slice (Go: tpuDeviceRemapIDsKey).</summary>
    internal const string TPUDeviceRemapIDsKey = "tpu-device-remap-ids";

    private const string GoogleVendorID = "0x1ae0";

    /// <summary>
    /// Records the accessible GPUs for remapping after restore, if any GPU
    /// device file is open (Go: setNvproxyDeviceRemapMetadata).
    /// </summary>
    private void SetNvproxyDeviceRemapMetadata(StateSaveOpts saveOpts)
    {
        if (!NvproxyPkg.AnyFrontendDevicesOpen(K.VFS()))
        {
            return;
        }
        IContext ctx = K.SupervisorContext();
        List<DeviceRemapID> ids;
        try
        {
            ids = GetNvproxyDeviceRemapIDs(ctx, K, GetContainerSpecs(), Root.Conf);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to get nvproxy device IDs: {e.Message}", e);
        }
        if (NvproxyPkg.CheckDevicesRemappable(ids) is { } rerr)
        {
            throw new InvalidOperationException($"nvproxy device is not remappable: {rerr}");
        }
        saveOpts.Metadata![NvproxyDeviceRemapIDsKey] = MarshalNvproxyDeviceRemapIDs(ids);
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"Saving {ids.Count} nvproxy devices:");
            foreach (DeviceRemapID id in ids)
            {
                Log.Debugf($"{id}");
            }
        }
    }

    /// <summary>Records the accessible TPUs for remapping after restore (Go: setTPUDeviceRemapMetadata).</summary>
    private void SetTPUDeviceRemapMetadata(StateSaveOpts saveOpts)
    {
        if (!VfioPkg.AnyDevicesOpen(K.VFS()))
        {
            return;
        }
        List<TPUDeviceRemapID> ids;
        try
        {
            ids = GetTPUDeviceRemapIDs(GetContainerSpecs());
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to get TPU device IDs: {e.Message}", e);
        }
        saveOpts.Metadata![TPUDeviceRemapIDsKey] = MarshalTPUDeviceRemapIDs(ids);
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"Saving {ids.Count} TPU devices:");
            foreach (TPUDeviceRemapID id in ids)
            {
                Log.Debugf($"{{BDF:{id.BDF} GroupNum:{id.GroupNum}}}");
            }
        }
    }

    /// <summary>
    /// Adds the nvproxy device remapping of the checkpoint to ctx (Go:
    /// restorer.prepareNvproxyRestoreContextLocked). The caller holds Mu.
    /// </summary>
    internal IContext PrepareNvproxyRestoreContextLocked(IContext ctx, IReadOnlyDictionary<string, string> metadata)
    {
        if (!metadata.TryGetValue(NvproxyDeviceRemapIDsKey, out string? idsJSON))
        {
            return ctx;
        }
        List<DeviceRemapID> oldIDs;
        try
        {
            oldIDs = UnmarshalNvproxyDeviceRemapIDs(idsJSON) ?? [];
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to unmarshal checkpointed nvproxy device IDs: {e.Message}", e);
        }
        List<DeviceRemapID> newIDs;
        try
        {
            newIDs = GetNvproxyDeviceRemapIDs(ctx, K, ContainerSpecs, Root.Conf);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to get nvproxy device IDs: {e.Message}", e);
        }
        DeviceRemapping? dr;
        try
        {
            dr = NvproxyPkg.MakeDeviceRemapping(oldIDs, newIDs);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to remap nvproxy devices: {e.Message}", e);
        }
        ctx = Gvx.Context.WithValue(ctx, NvproxyPkg.CtxDeviceRemapping, dr);
        if (dr is not null && Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"Remapping {dr.NewDeviceByOld.Count} nvproxy devices:");
            foreach (uint oldMinor in dr.OldDeviceByMinor.Keys.Order())
            {
                DeviceRemapID oldID = dr.OldDeviceByMinor[oldMinor];
                Log.Debugf($"{oldID} => {dr.NewDeviceByOld[oldID]}");
            }
        }
        return ctx;
    }

    /// <summary>
    /// Adds the TPU device remapping of the checkpoint to ctx (Go:
    /// restorer.prepareTPURestoreContextLocked). The caller holds Mu.
    /// </summary>
    internal IContext PrepareTPURestoreContextLocked(IContext ctx, IReadOnlyDictionary<string, string> metadata)
    {
        if (!metadata.TryGetValue(TPUDeviceRemapIDsKey, out string? idsJSON))
        {
            return ctx;
        }
        List<TPUDeviceRemapID> oldIDs;
        try
        {
            oldIDs = UnmarshalTPUDeviceRemapIDs(idsJSON) ?? [];
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to unmarshal checkpointed TPU device IDs: {e.Message}", e);
        }
        List<TPUDeviceRemapID> newIDs;
        try
        {
            newIDs = GetTPUDeviceRemapIDs(ContainerSpecs);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to get TPU device IDs: {e.Message}", e);
        }
        TPUDeviceRemapping dr;
        try
        {
            dr = MakeTPUDeviceRemapping(oldIDs, newIDs);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to remap TPU devices: {e.Message}", e);
        }
        ctx = Gvx.Context.WithValue(ctx, VfioPkg.CtxTPUDeviceRemapping, dr);
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"Remapping {dr.NewBDFByOldBDF.Count} TPU devices:");
            foreach ((string oldBDF, string newBDF) in dr.NewBDFByOldBDF)
            {
                Log.Debugf($"{oldBDF} => {newBDF}");
            }
        }
        return ctx;
    }

    /// <summary>
    /// Returns the GPUs available to the containers, sorted by minor number
    /// (Go: getNvproxyDeviceRemapIDs). Go walks the spec map in random
    /// order; the port walks container names in order. Throws
    /// InvalidOperationException with Go's error text.
    /// </summary>
    internal static List<DeviceRemapID> GetNvproxyDeviceRemapIDs(IContext ctx, KernelT k, IReadOnlyDictionary<string, Spec> specs, Config conf)
    {
        var minorsMap = new Dictionary<uint, GoferClient?>();
        GoferClient? anyDevClient = null;
        foreach (string contName in specs.Keys.Order(StringComparer.Ordinal))
        {
            GoferClient? devClient = (k.DevGofer(contName) as DevGoferHandle)?.Client;
            if (CollectContainerNvidiaRegularDevices(ctx, specs[contName], conf, devClient, minorsMap))
            {
                anyDevClient = devClient;
            }
        }
        var ids = new List<DeviceRemapID>(minorsMap.Count);
        foreach ((uint minor, GoferClient? devClient) in minorsMap)
        {
            ids.Add(new DeviceRemapID { Minor = minor, DevGoferClient = devClient });
        }
        ids.Sort(static (a, b) => a.Minor.CompareTo(b.Minor));
        NvproxyPkg.FillDeviceRemapIDsFromMinor(ctx, anyDevClient, ids);
        return ids;
    }

    /// <summary>
    /// Adds the minor numbers of the nvidia regular devices of spec to minors
    /// and reports whether it found any (Go: collectContainerNvidiaRegularDevices).
    /// </summary>
    internal static bool CollectContainerNvidiaRegularDevices(IContext ctx, Spec spec, Config conf, GoferClient? devClient, Dictionary<uint, GoferClient?> minors)
    {
        bool gotAny = false;
        if (spec.Linux?.Devices is { } devices)
        {
            foreach (LinuxDevice dev in devices)
            {
                if (dev.Type == "c" && dev.Major == NvgpuPkg.NV_MAJOR_DEVICE_NUMBER && dev.Minor <= NvgpuPkg.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX)
                {
                    minors[(uint)dev.Minor] = devClient;
                    gotAny = true;
                }
            }
        }
        if (Gvx.Runsc.Specutils.Specutils.GPUFunctionalityRequestedViaHook(spec, conf))
        {
            foreach (uint minor in NvidiaRegularDeviceMinorsFromGofer(ctx, devClient))
            {
                minors[minor] = devClient;
                gotAny = true;
            }
        }
        return gotAny;
    }

    /// <summary>
    /// Returns the minor numbers of the nvidia regular device names among
    /// names (the pure half of Go's nvidiaRegularDeviceMinorsFromGofer).
    /// </summary>
    internal static List<uint> NvidiaRegularDeviceMinors(IEnumerable<string> names)
    {
        var minors = new List<uint>();
        foreach (string name in names)
        {
            Match m = NvidiaDeviceRegex().Match(name);
            if (!m.Success)
            {
                continue;
            }
            string digits = m.Groups[1].Value;
            if (!GoText.TryParseUint(Encoding.UTF8.GetBytes(digits), 10, 32, out ulong minor, out string? perr))
            {
                throw new InvalidOperationException($"invalid nvidia device name {GoText.Quote(name)}: {perr}");
            }
            if (minor > NvgpuPkg.NV_MINOR_DEVICE_NUMBER_REGULAR_MAX)
            {
                throw new InvalidOperationException($"invalid nvidia regular minor device number {minor}");
            }
            minors.Add((uint)minor);
        }
        return minors;
    }

    // Go's \d matches ASCII digits only.
    [GeneratedRegex(@"^nvidia([0-9]+)$", RegexOptions.CultureInvariant)]
    private static partial Regex NvidiaDeviceRegex();

    /// <summary>
    /// Creates device files for the GPUs available after restore (Go:
    /// createNvproxyDeviceFilesAfterRestore). The caller holds Mu.
    /// </summary>
    internal void CreateNvproxyDeviceFilesAfterRestore(IContext ctx)
    {
        foreach (string contName in ContainerSpecs.Keys.Order(StringComparer.Ordinal))
        {
            Spec spec = ContainerSpecs[contName];
            var minorsMap = new Dictionary<uint, GoferClient?>();
            GoferClient? devClient = (K.DevGofer(contName) as DevGoferHandle)?.Client;
            try
            {
                CollectContainerNvidiaRegularDevices(ctx, spec, Root.Conf, devClient, minorsMap);
            }
            catch (InvalidOperationException e)
            {
                Log.Warningf($"Failed to collect nvidia devices available to container {GoText.Quote(contName)} after restore: {e.Message}");
                continue;
            }
            if (minorsMap.Count == 0)
            {
                continue;
            }
            if (!ContainerIDs.TryGetValue(contName, out string? cid) ||
                !Processes.TryGetValue(new ExecID(cid, 0), out ExecProcess? ep) || ep.Tg?.Leader() is not { } leader)
            {
                Log.Warningf($"Failed to find root process of container {GoText.Quote(contName)}; not creating its nvidia device files");
                continue;
            }
            CreateNvproxyDeviceFilesAfterRestoreFor(ctx, contName, leader, minorsMap);
        }
    }

    private void CreateNvproxyDeviceFilesAfterRestoreFor(IContext ctx, string contName, KTask leader, Dictionary<uint, GoferClient?> minors)
    {
        MountNamespace? mntns = leader.MountNamespace();
        if (mntns is null || !mntns.TryIncRef())
        {
            // The container's root process has already exited.
            return;
        }
        try
        {
            VirtualDentry rootVD = mntns.Root(ctx);
            if (!rootVD.Ok())
            {
                return;
            }
            try
            {
                VirtualFilesystem vfsObj = K.VFS();
                Credentials creds = Auth.CredentialsFromContext(ctx);
                foreach (uint minor in minors.Keys)
                {
                    string pathname = $"/dev/nvidia{minor}";
                    try
                    {
                        Gvx.Sentry.Fsimpl.Dev.Dev.CreateDeviceFile(ctx, vfsObj, creds, rootVD, pathname, NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, minor, (Gvx.Abi.FileMode)(Linux.S_IFCHR | 0x1B6 /* 0666 */), null, null);
                    }
                    catch (VfsException e)
                    {
                        Log.Warningf($"Failed to create device file {pathname} in container {GoText.Quote(contName)}: {e.Message}");
                    }
                }
            }
            finally
            {
                rootVD.DecRef(ctx);
            }
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }

    /// <summary>
    /// Returns the TPUs of the VFIO groups the containers name, sorted by
    /// BDF (Go: getTPUDeviceRemapIDs). Go walks the group set in random
    /// order before the sort; the result is the same.
    /// </summary>
    internal static List<TPUDeviceRemapID> GetTPUDeviceRemapIDs(IReadOnlyDictionary<string, Spec> specs)
    {
        var groups = new SortedSet<uint>();
        foreach (Spec spec in specs.Values)
        {
            if (spec.Linux?.Devices is not { } devices)
            {
                continue;
            }
            foreach (LinuxDevice dev in devices)
            {
                if (dev.Path.StartsWith("/dev/vfio/", StringComparison.Ordinal) &&
                    GoText.TryParseUint(Encoding.UTF8.GetBytes(dev.Path["/dev/vfio/".Length..]), 10, out ulong groupNum, 32))
                {
                    groups.Add((uint)groupNum);
                }
            }
        }
        var ids = new List<TPUDeviceRemapID>();
        foreach (uint groupNum in groups)
        {
            foreach (string bdf in GetTPUBDFsInGroup(groupNum))
            {
                ids.Add(new TPUDeviceRemapID(bdf, groupNum));
            }
        }
        ids.Sort(static (a, b) => string.CompareOrdinal(a.BDF, b.BDF));
        return ids;
    }

    // Go: getTPUBDFsInGroup.
    private static List<string> GetTPUBDFsInGroup(uint groupNum)
    {
        string groupDir = $"/sys/kernel/iommu_groups/{groupNum}/devices";
        List<string> entries;
        try
        {
            entries = SafeReadDir(groupDir);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to read IOMMU group directory {groupDir}: {e.Message}", e);
        }
        var bdfs = new List<string>();
        foreach (string bdf in entries)
        {
            byte[]? vendorBytes = SafeReadFile($"/sys/bus/pci/devices/{bdf}/vendor");
            if (vendorBytes is null)
            {
                continue;
            }
            if (Encoding.UTF8.GetString(vendorBytes).Trim() == GoogleVendorID)
            {
                bdfs.Add(bdf);
            }
        }
        return bdfs;
    }

    // Go: safeReadDir. Lists path, which must not be a symbolic link.
    private static List<string> SafeReadDir(string path)
    {
        int fd = Gvx.Interop.Posix.Openat(-100 /* AT_FDCWD */, Encoding.UTF8.GetBytes(path + "\0"), Linux.O_RDONLY | Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_CLOEXEC, 0);
        if (fd < 0)
        {
            throw new InvalidOperationException($"failed to open directory {path}: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}");
        }
        var names = new List<string>();
        try
        {
            byte[] buf = new byte[4096];
            while (true)
            {
                long n = Gvx.Interop.Posix.Getdents64(fd, buf);
                if (n < 0)
                {
                    throw new InvalidOperationException($"failed to get dents for {path}: {Gvx.Host.HostErrno.FromResult(n).HostMessage()}");
                }
                if (n == 0)
                {
                    break;
                }
                int count = 0;
                for (int off = 0; off < n;)
                {
                    int reclen = BitConverter.ToUInt16(buf, off + 16);
                    if (reclen == 0)
                    {
                        break;
                    }
                    ReadOnlySpan<byte> name = buf.AsSpan(off + 19, reclen - 19);
                    int nul = name.IndexOf((byte)0);
                    if (nul >= 0)
                    {
                        name = name[..nul];
                    }
                    ulong ino = BitConverter.ToUInt64(buf, off);
                    if (ino != 0)
                    {
                        string s = Encoding.UTF8.GetString(name);
                        if (s is not "." and not "..")
                        {
                            names.Add(s);
                        }
                        count++;
                    }
                    off += reclen;
                }
                if (count == 0)
                {
                    break;
                }
            }
        }
        finally
        {
            Gvx.Interop.Posix.Close(fd);
        }
        return names;
    }

    // Go: safeReadFile. Returns null when Go's call fails, which its only
    // caller skips.
    private static byte[]? SafeReadFile(string path)
    {
        int fd = Gvx.Interop.Posix.Openat(-100 /* AT_FDCWD */, Encoding.UTF8.GetBytes(path + "\0"), Linux.O_RDONLY | Linux.O_NOFOLLOW | Linux.O_CLOEXEC, 0);
        if (fd < 0)
        {
            return null;
        }
        try
        {
            byte[] buf = new byte[256];
            long n = Gvx.Interop.Posix.Read(fd, buf);
            return n < 0 ? null : buf[..(int)n];
        }
        finally
        {
            Gvx.Interop.Posix.Close(fd);
        }
    }

    /// <summary>
    /// Maps saved TPUs onto restored ones in order (Go: makeTPUDeviceRemapping).
    /// Throws InvalidOperationException with Go's error text.
    /// </summary>
    internal static TPUDeviceRemapping MakeTPUDeviceRemapping(IReadOnlyList<TPUDeviceRemapID> oldIDs, IReadOnlyList<TPUDeviceRemapID> newIDs)
    {
        if (oldIDs.Count > newIDs.Count)
        {
            throw new InvalidOperationException($"can't remap {oldIDs.Count} saved TPU devices to {newIDs.Count} restored TPU devices");
        }
        var dr = new TPUDeviceRemapping();
        var oldGroupByNewGroup = new Dictionary<uint, uint>();
        for (int i = 0; i < oldIDs.Count; i++)
        {
            TPUDeviceRemapID oldID = oldIDs[i];
            TPUDeviceRemapID newID = newIDs[i];
            if (dr.NewGroupByOldGroup.TryGetValue(oldID.GroupNum, out uint existingNewGroup) && existingNewGroup != newID.GroupNum)
            {
                throw new InvalidOperationException($"old group {oldID.GroupNum} was split into multiple new groups ({existingNewGroup} and {newID.GroupNum})");
            }
            if (oldGroupByNewGroup.TryGetValue(newID.GroupNum, out uint existingOldGroup) && existingOldGroup != oldID.GroupNum)
            {
                throw new InvalidOperationException($"multiple old groups ({existingOldGroup} and {oldID.GroupNum}) were merged into new group {newID.GroupNum}");
            }
            dr.NewBDFByOldBDF[oldID.BDF] = newID.BDF;
            dr.NewGroupByOldGroup[oldID.GroupNum] = newID.GroupNum;
            dr.NewGroupByNewBDF[newID.BDF] = newID.GroupNum;
            oldGroupByNewGroup[newID.GroupNum] = oldID.GroupNum;
        }
        return dr;
    }

    /// <summary>Returns the encoding/json form of ids (Go: json.Marshal of []nvproxy.DeviceRemapID).</summary>
    internal static string MarshalNvproxyDeviceRemapIDs(IReadOnlyList<DeviceRemapID>? ids)
    {
        if (ids is null)
        {
            return "null";
        }
        var sb = new StringBuilder("[");
        for (int i = 0; i < ids.Count; i++)
        {
            DeviceRemapID id = ids[i];
            if (i > 0)
            {
                sb.Append(',');
            }
            sb.Append(CultureInfo.InvariantCulture, $"{{\"minor\":{id.Minor},\"pci_vendor_id\":{id.PCIVendorID},\"pci_device_id\":{id.PCIDeviceID},\"gpu_id\":{id.GPUID},\"device_instance\":{id.DeviceInstance},\"subdevice_instance\":{id.SubDeviceInstance},\"uuid\":");
            GoText.AppendJsonString(sb, id.UUID);
            sb.Append('}');
        }
        return sb.Append(']').ToString();
    }

    /// <summary>Returns the encoding/json form of ids (Go: json.Marshal of []vfio.TPUDeviceRemapID).</summary>
    internal static string MarshalTPUDeviceRemapIDs(IReadOnlyList<TPUDeviceRemapID>? ids)
    {
        if (ids is null)
        {
            return "null";
        }
        var sb = new StringBuilder("[");
        for (int i = 0; i < ids.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            sb.Append("{\"bdf\":");
            GoText.AppendJsonString(sb, ids[i].BDF);
            sb.Append(CultureInfo.InvariantCulture, $",\"group_num\":{ids[i].GroupNum}}}");
        }
        return sb.Append(']').ToString();
    }


    /// <summary>
    /// Decodes a []nvproxy.DeviceRemapID as encoding/json does: keys match
    /// field tags without regard to case, unknown keys and nulls are skipped,
    /// and type errors carry Go's text. Throws InvalidOperationException;
    /// syntax errors carry System.Text.Json text.
    /// </summary>
    internal static List<DeviceRemapID>? UnmarshalNvproxyDeviceRemapIDs(string json) =>
        UnmarshalArray(json, "nvproxy.DeviceRemapID", static (JsonElement e, int idx) =>
        {
            var id = new DeviceRemapID();
            foreach (JsonProperty p in e.EnumerateObject())
            {
                switch (p.Name.ToLowerInvariant())
                {
                    case "minor":
                        id.Minor = (uint)ReadUint(p, idx, "uint32", id.Minor, uint.MaxValue);
                        break;
                    case "pci_vendor_id":
                        id.PCIVendorID = (ushort)ReadUint(p, idx, "uint16", id.PCIVendorID, ushort.MaxValue);
                        break;
                    case "pci_device_id":
                        id.PCIDeviceID = (ushort)ReadUint(p, idx, "uint16", id.PCIDeviceID, ushort.MaxValue);
                        break;
                    case "gpu_id":
                        id.GPUID = (uint)ReadUint(p, idx, "uint32", id.GPUID, uint.MaxValue);
                        break;
                    case "device_instance":
                        id.DeviceInstance = (uint)ReadUint(p, idx, "uint32", id.DeviceInstance, uint.MaxValue);
                        break;
                    case "subdevice_instance":
                        id.SubDeviceInstance = (uint)ReadUint(p, idx, "uint32", id.SubDeviceInstance, uint.MaxValue);
                        break;
                    case "uuid":
                        id.UUID = ReadString(p, idx, id.UUID);
                        break;
                }
            }
            return id;
        }, static () => new DeviceRemapID());

    /// <summary>Decodes a []vfio.TPUDeviceRemapID as encoding/json does (see UnmarshalNvproxyDeviceRemapIDs).</summary>
    internal static List<TPUDeviceRemapID>? UnmarshalTPUDeviceRemapIDs(string json) =>
        UnmarshalArray(json, "vfio.TPUDeviceRemapID", static (JsonElement e, int idx) =>
        {
            string bdf = "";
            uint group = 0;
            foreach (JsonProperty p in e.EnumerateObject())
            {
                switch (p.Name.ToLowerInvariant())
                {
                    case "bdf":
                        bdf = ReadString(p, idx, bdf);
                        break;
                    case "group_num":
                        group = (uint)ReadUint(p, idx, "uint32", group, uint.MaxValue);
                        break;
                }
            }
            return new TPUDeviceRemapID(bdf, group);
        }, static () => new TPUDeviceRemapID("", 0));


    // Go 1.27's encoding/json (jsonv2 in legacy mode) names the failing
    // value by its JSON path: ".<index>" for an element and
    // ".<index>.<key as written>" for a field.
    private static List<T>? UnmarshalArray<T>(string json, string goType, Func<JsonElement, int, T> element, Func<T> zero)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json);
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException(e.Message, e);
        }
        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Null)
            {
                return null;
            }
            if (root.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidOperationException($"json: cannot unmarshal {GoJsonKind(root)} into Go value of type []{goType}");
            }
            var list = new List<T>();
            int idx = 0;
            foreach (JsonElement e in root.EnumerateArray())
            {
                if (e.ValueKind == JsonValueKind.Null)
                {
                    list.Add(zero());
                }
                else if (e.ValueKind != JsonValueKind.Object)
                {
                    throw new InvalidOperationException($"json: cannot unmarshal {GoJsonKind(e)} into .{idx} of type {goType}");
                }
                else
                {
                    list.Add(element(e, idx));
                }
                idx++;
            }
            return list;
        }
    }

    // The Value of Go's UnmarshalTypeError for a value of the wrong kind.
    private static string GoJsonKind(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Object => "object",
        JsonValueKind.Array => "array",
        JsonValueKind.String => "string",
        JsonValueKind.Number => "number",
        _ => "bool",
    };

    private static ulong ReadUint(JsonProperty p, int idx, string type, ulong old, ulong max)
    {
        JsonElement v = p.Value;
        if (v.ValueKind == JsonValueKind.Null)
        {
            return old;
        }
        if (v.ValueKind == JsonValueKind.Number)
        {
            string raw = v.GetRawText();
            if (ulong.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out ulong n) && n <= max)
            {
                return n;
            }
            throw new InvalidOperationException($"json: cannot unmarshal number {raw} into Go struct field .{idx}.{p.Name} of type {type}");
        }
        throw new InvalidOperationException($"json: cannot unmarshal {GoJsonKind(v)} into Go struct field .{idx}.{p.Name} of type {type}");
    }

    private static string ReadString(JsonProperty p, int idx, string old)
    {
        JsonElement v = p.Value;
        if (v.ValueKind == JsonValueKind.Null)
        {
            return old;
        }
        if (v.ValueKind != JsonValueKind.String)
        {
            throw new InvalidOperationException($"json: cannot unmarshal {GoJsonKind(v)} into Go struct field .{idx}.{p.Name} of type string");
        }
        return v.GetString()!;
    }
}
