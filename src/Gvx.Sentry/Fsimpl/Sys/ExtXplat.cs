// Port of pkg/sentry/fsimpl/sys/ext_xplat.go: declarative sysfs subtrees that
// sandbox extensions add under /sys/devices, /sys/class, /sys/bus,
// /sys/bus/pci/devices, /sys/bus/pci/drivers, and /sys/dev/char.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using Gvx.Sentry.Kernel.Auth;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;

namespace Gvx.Sentry.Fsimpl.Sys;

/// <summary>The inode kind of one declarative sysfs entry (Go NodeKind).</summary>
public enum NodeKind
{
    /// <summary>A static directory, or a merge into a shared one.</summary>
    NodeDir = 1,

    /// <summary>A static text file.</summary>
    NodeFile,

    /// <summary>A static binary file, such as PCI config space.</summary>
    NodeBinaryFile,

    /// <summary>A static relative symbolic link.</summary>
    NodeSymlink,
}

/// <summary>One entry of a declarative sysfs subtree (Go NodeSpec).</summary>
public sealed class NodeSpec
{
    public string Name = "";
    public NodeKind Kind;
    public ushort Mode;
    public string Content = "";
    public byte[]? Binary;
    public string Target = "";
    public List<NodeSpec>? Children;
}

/// <summary>Declarative entries for the standard sysfs subtrees (Go TopologyAddition).</summary>
public sealed class TopologyAddition
{
    public List<NodeSpec>? Devices;
    public List<NodeSpec>? Class;
    public List<NodeSpec>? Bus;
    public List<NodeSpec>? BusPCIDevices;
    public List<NodeSpec>? BusPCIDrivers;
    public List<NodeSpec>? DevChar;
}

/// <summary>
/// A sysfs topology error (Go: an error wrapping ErrTopologyConflict or
/// ErrInvalidTopology). The message is Go's text.
/// </summary>
public sealed class TopologyException(string message, bool conflict) : Exception(message)
{
    /// <summary>errors.Is(err, ErrTopologyConflict); otherwise ErrInvalidTopology.</summary>
    public bool Conflict { get; } = conflict;
}

/// <summary>Assigns PCI slots and virtio indices across extensions (Go SlotAllocator).</summary>
public sealed class SlotAllocator
{
    private byte _nextPCISlot = 1;
    private uint _nextVirtio;

    /// <summary>Reserves the next PCI slot on bus 0000:00 (slots 1 to 31).</summary>
    public string AllocatePCISlot()
    {
        if (_nextPCISlot == 0 || _nextPCISlot > 31)
        {
            throw new TopologyException(Topology.ConflictText + ": PCI bus 0000:00 slots exhausted", true);
        }
        string slot = $"0000:00:{_nextPCISlot:x2}.0";
        _nextPCISlot++;
        return slot;
    }

    /// <summary>Reserves the next virtio device name.</summary>
    public string AllocateVirtioIndex() => "virtio" + (_nextVirtio++).ToString(CultureInfo.InvariantCulture);
}

/// <summary>A synthetic virtio-pci character device (Go VirtioPCIDeviceSpec).</summary>
public sealed class VirtioPCIDeviceSpec
{
    public string PCISlot = "";
    public string VirtioName = "";
    public ushort VendorID;
    public ushort DeviceID;
    public ushort SubVendorID;
    public ushort SubDeviceID;
    public byte Revision;
    public uint ClassCode;
    public ushort VirtioDeviceID;
    public string VirtioDriver = "";
    public string ClassName = "";
    public string NodeName = "";
    public string DevName = "";
    public string DevType = "";
    public uint Major;
    public uint Minor;
    public List<NodeSpec>? ExtraFiles;
    public List<NodeSpec>? ClassFiles;
}

/// <summary>Package functions of ext_xplat.go.</summary>
public static class Topology
{
    /// <summary>ErrTopologyConflict.Error().</summary>
    public const string ConflictText = "sysfs: topology path conflict";

    /// <summary>ErrInvalidTopology.Error().</summary>
    public const string InvalidText = "sysfs: invalid topology specification";

    private static TopologyException Invalid(string msg) => new(InvalidText + ": " + msg, false);

    private static TopologyException Conflict(string msg) => new(ConflictText + ": " + msg, true);

    private static NodeSpec Dir(string name, List<NodeSpec> children) => new() { Name = name, Kind = NodeKind.NodeDir, Children = children };

    private static NodeSpec File(string name, string content) => new() { Name = name, Kind = NodeKind.NodeFile, Content = content };

    private static NodeSpec Link(string name, string target) => new() { Name = name, Kind = NodeKind.NodeSymlink, Target = target };

    /// <summary>
    /// Builds the PCI, virtio, class, and dev/char entries of one virtio-pci
    /// device (Go VirtioPCIDeviceTopology).
    /// </summary>
    public static TopologyAddition VirtioPCIDeviceTopology(VirtioPCIDeviceSpec spec)
    {
        foreach ((string what, string v) in new[] { ("PCI slot", spec.PCISlot), ("virtio name", spec.VirtioName), ("class name", spec.ClassName), ("node name", spec.NodeName) })
        {
            if (ValidateNodeName(v) is { } e)
            {
                throw Invalid($"{what} {GoText.Quote(v)}: {e}");
            }
        }
        byte[] cfgSpace = BuildPCIConfigHeader(spec.VendorID, spec.DeviceID, spec.SubVendorID, spec.SubDeviceID, spec.Revision, spec.ClassCode);
        string devNum = $"{spec.Major}:{spec.Minor}";
        string devName = spec.DevName.Length != 0 ? spec.DevName : spec.ClassName + "/" + spec.NodeName;
        string nodeUevent = $"MAJOR={spec.Major}\nMINOR={spec.Minor}\nDEVNAME={devName}\n";
        if (spec.DevType.Length != 0)
        {
            nodeUevent += $"DEVTYPE={spec.DevType}\n";
        }
        var devNodeChildren = new List<NodeSpec>
        {
            File("dev", devNum + "\n"),
            Link("device", "../.."),
            Link("subsystem", "../../../../../../class/" + spec.ClassName),
            File("uevent", nodeUevent),
        };
        devNodeChildren.AddRange(spec.ExtraFiles ?? []);
        string virtioUevent = $"MODALIAS=virtio:d{spec.VirtioDeviceID:X8}v{spec.VendorID:X8}\n";
        if (spec.VirtioDriver.Length != 0)
        {
            virtioUevent = $"DRIVER={spec.VirtioDriver}\n{virtioUevent}";
        }
        var virtioChildren = new List<NodeSpec>
        {
            File("device", $"0x{spec.VirtioDeviceID:x4}\n"),
            File("vendor", $"0x{spec.VendorID:x4}\n"),
            Link("subsystem", "../../../../bus/virtio"),
            File("uevent", virtioUevent),
            Dir(spec.ClassName, [Dir(spec.NodeName, devNodeChildren)]),
        };
        uint baseClass = (spec.ClassCode >> 16) & 0xff;
        uint subClass = (spec.ClassCode >> 8) & 0xff;
        uint progIF = spec.ClassCode & 0xff;
        string pciUevent = $"DRIVER=virtio-pci\nPCI_CLASS={spec.ClassCode & 0xffffff:X}\nPCI_ID={spec.VendorID:X4}:{spec.DeviceID:X4}\nPCI_SUBSYS_ID={spec.SubVendorID:X4}:{spec.SubDeviceID:X4}\nPCI_SLOT_NAME={spec.PCISlot}\nMODALIAS=pci:v{spec.VendorID:X8}d{spec.DeviceID:X8}sv{spec.SubVendorID:X8}sd{spec.SubDeviceID:X8}bc{baseClass:X2}sc{subClass:X2}i{progIF:X2}\n";
        var pciChildren = new List<NodeSpec>
        {
            File("vendor", $"0x{spec.VendorID:x4}\n"),
            File("device", $"0x{spec.DeviceID:x4}\n"),
            File("subsystem_vendor", $"0x{spec.SubVendorID:x4}\n"),
            File("subsystem_device", $"0x{spec.SubDeviceID:x4}\n"),
            File("revision", $"0x{spec.Revision:x2}\n"),
            File("class", $"0x{spec.ClassCode & 0xffffff:x6}\n"),
            new() { Name = "config", Kind = NodeKind.NodeBinaryFile, Binary = cfgSpace },
            Link("subsystem", "../../../bus/pci"),
            File("uevent", pciUevent),
            Dir(spec.VirtioName, virtioChildren),
        };
        var classChildren = new List<NodeSpec>
        {
            Link(spec.NodeName, $"../../devices/pci0000:00/{spec.PCISlot}/{spec.VirtioName}/{spec.ClassName}/{spec.NodeName}"),
        };
        classChildren.AddRange(spec.ClassFiles ?? []);
        return new TopologyAddition
        {
            Devices = [Dir("pci0000:00", [Dir(spec.PCISlot, pciChildren)])],
            Class = [Dir(spec.ClassName, classChildren)],
            Bus = [Dir("virtio", [Dir("devices", [Link(spec.VirtioName, $"../../../devices/pci0000:00/{spec.PCISlot}/{spec.VirtioName}")])])],
            BusPCIDevices = [Link(spec.PCISlot, $"../../../devices/pci0000:00/{spec.PCISlot}")],
            DevChar = [Link(devNum, $"../../devices/pci0000:00/{spec.PCISlot}/{spec.VirtioName}/{spec.ClassName}/{spec.NodeName}")],
        };
    }

    /// <summary>The 64-byte type 0 PCI configuration header (Go buildPCIConfigHeader).</summary>
    internal static byte[] BuildPCIConfigHeader(ushort vendorID, ushort deviceID, ushort subVendorID, ushort subDeviceID, byte revision, uint classCode)
    {
        byte[] hdr = new byte[64];
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.AsSpan(0x00), vendorID);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.AsSpan(0x02), deviceID);
        hdr[0x08] = revision;
        hdr[0x09] = (byte)(classCode & 0xff);
        hdr[0x0a] = (byte)((classCode >> 8) & 0xff);
        hdr[0x0b] = (byte)((classCode >> 16) & 0xff);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.AsSpan(0x2c), subVendorID);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.AsSpan(0x2e), subDeviceID);
        return hdr;
    }

    internal sealed class MergedNode
    {
        public NodeKind Kind;
        public ushort Mode;
        public string Content = "";
        public byte[] Binary = [];
        public string Target = "";
        public Dictionary<string, MergedNode> Children = new(StringComparer.Ordinal);
    }

    internal sealed class MergedTopology
    {
        public readonly Dictionary<string, MergedNode> Devices = new(StringComparer.Ordinal);
        public readonly Dictionary<string, MergedNode> Class = new(StringComparer.Ordinal);
        public readonly Dictionary<string, MergedNode> Bus = new(StringComparer.Ordinal);
        public readonly Dictionary<string, MergedNode> BusPCIDevices = new(StringComparer.Ordinal);
        public readonly Dictionary<string, MergedNode> BusPCIDrivers = new(StringComparer.Ordinal);
        public readonly Dictionary<string, MergedNode> DevChar = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Verifies that additions are well formed and do not collide (Go
    /// ValidateTopologyAdditions). Throws a TopologyException.
    /// </summary>
    public static void ValidateTopologyAdditions(IEnumerable<TopologyAddition> additions) => _ = Merge(additions);

    internal static MergedTopology Merge(IEnumerable<TopologyAddition> additions)
    {
        var mt = new MergedTopology();
        foreach (TopologyAddition add in additions)
        {
            MergeNodeSpecs(mt.Devices, "/sys/devices", add.Devices);
            MergeNodeSpecs(mt.Class, "/sys/class", add.Class);
            MergeNodeSpecs(mt.Bus, "/sys/bus", add.Bus);
            MergeNodeSpecs(mt.BusPCIDevices, "/sys/bus/pci/devices", add.BusPCIDevices);
            MergeNodeSpecs(mt.BusPCIDrivers, "/sys/bus/pci/drivers", add.BusPCIDrivers);
            MergeNodeSpecs(mt.DevChar, "/sys/dev/char", add.DevChar);
        }
        return mt;
    }

    // Go validateNodeName: null, or the text of its error.
    private static string? ValidateNodeName(string name)
    {
        if (name.Length == 0 || name == "." || name == ".." || name.AsSpan().IndexOfAny('/', '\0') >= 0)
        {
            return $"invalid name {GoText.Quote(name)}";
        }
        return null;
    }

    private static string? ValidateSymlinkTarget(string target)
    {
        if (target.Length == 0 || target.Contains('\0') || target.StartsWith('/'))
        {
            return $"symlink target {GoText.Quote(target)} must be a non-empty relative path without NUL";
        }
        return null;
    }

    private static void MergeNodeSpecs(Dictionary<string, MergedNode> dst, string prefix, List<NodeSpec>? specs)
    {
        foreach (NodeSpec spec in specs ?? [])
        {
            if (ValidateNodeName(spec.Name) is { } e)
            {
                throw Invalid($"{prefix}: {e}");
            }
            string fullPath = prefix + "/" + spec.Name;
            bool hasChildren = spec.Children is { Count: > 0 };
            switch (spec.Kind)
            {
                case NodeKind.NodeDir:
                    if (dst.TryGetValue(spec.Name, out MergedNode? existing))
                    {
                        if (existing.Kind != NodeKind.NodeDir)
                        {
                            throw Conflict($"{fullPath} cannot merge directory with non-directory");
                        }
                        MergeNodeSpecs(existing.Children, fullPath, spec.Children);
                        continue;
                    }
                    var node = new MergedNode { Kind = NodeKind.NodeDir, Mode = spec.Mode };
                    MergeNodeSpecs(node.Children, fullPath, spec.Children);
                    dst[spec.Name] = node;
                    break;
                case NodeKind.NodeFile:
                    if (hasChildren)
                    {
                        throw Invalid($"{fullPath} file cannot have children");
                    }
                    if (dst.ContainsKey(spec.Name))
                    {
                        throw Conflict($"duplicate entry {fullPath}");
                    }
                    dst[spec.Name] = new MergedNode { Kind = NodeKind.NodeFile, Mode = spec.Mode, Content = spec.Content };
                    break;
                case NodeKind.NodeBinaryFile:
                    if (hasChildren)
                    {
                        throw Invalid($"{fullPath} binary file cannot have children");
                    }
                    if (dst.ContainsKey(spec.Name))
                    {
                        throw Conflict($"duplicate entry {fullPath}");
                    }
                    dst[spec.Name] = new MergedNode { Kind = NodeKind.NodeBinaryFile, Mode = spec.Mode, Binary = [.. spec.Binary ?? []] };
                    break;
                case NodeKind.NodeSymlink:
                    if (hasChildren)
                    {
                        throw Invalid($"{fullPath} symlink cannot have children");
                    }
                    if (ValidateSymlinkTarget(spec.Target) is { } te)
                    {
                        throw Invalid($"{fullPath}: {te}");
                    }
                    if (dst.ContainsKey(spec.Name))
                    {
                        throw Conflict($"duplicate entry {fullPath}");
                    }
                    dst[spec.Name] = new MergedNode { Kind = NodeKind.NodeSymlink, Target = spec.Target };
                    break;
                default:
                    throw Invalid($"{fullPath} has unsupported node kind {(long)spec.Kind}");
            }
        }
    }
}

internal partial class SysFilesystem
{
    /// <summary>Adds the merged topologies to the sysfs subtrees (Go filesystem.applyTopologies).</summary>
    internal void ApplyTopologies(
        IContext ctx,
        Credentials creds,
        IEnumerable<TopologyAddition> additions,
        Dictionary<string, KInode> devicesSub,
        Dictionary<string, KInode> classSub,
        Dictionary<string, KInode> busSub,
        Dictionary<string, KInode> pciDevices,
        Dictionary<string, KInode> pciDrivers,
        Dictionary<string, KInode> charSub)
    {
        Topology.MergedTopology mt = Topology.Merge(additions);
        MountMergedTree(ctx, creds, "/sys/devices", devicesSub, mt.Devices);
        MountMergedTree(ctx, creds, "/sys/class", classSub, mt.Class);
        MountMergedTree(ctx, creds, "/sys/bus", busSub, mt.Bus);
        MountMergedTree(ctx, creds, "/sys/bus/pci/devices", pciDevices, mt.BusPCIDevices);
        MountMergedTree(ctx, creds, "/sys/bus/pci/drivers", pciDrivers, mt.BusPCIDrivers);
        MountMergedTree(ctx, creds, "/sys/dev/char", charSub, mt.DevChar);
    }

    private void MountMergedTree(IContext ctx, Credentials creds, string prefix, Dictionary<string, KInode> target, Dictionary<string, Topology.MergedNode> nodes)
    {
        foreach (string name in nodes.Keys.Order(StringComparer.Ordinal))
        {
            if (target.ContainsKey(name))
            {
                throw new TopologyException($"{Topology.ConflictText}: {prefix}/{name} collides with an existing sysfs entry", true);
            }
            target[name] = BuildMergedInode(ctx, creds, nodes[name]);
        }
    }

    private KInode BuildMergedInode(IContext ctx, Credentials creds, Topology.MergedNode node)
    {
        switch (node.Kind)
        {
            case NodeKind.NodeDir:
                {
                    var children = new Dictionary<string, KInode>(node.Children.Count);
                    foreach (string name in node.Children.Keys.Order(StringComparer.Ordinal))
                    {
                        children[name] = BuildMergedInode(ctx, creds, node.Children[name]);
                    }
                    return NewDir(ctx, creds, children);
                }
            case NodeKind.NodeFile:
                return NewStaticFile(ctx, creds, node.Mode != 0 ? node.Mode : Sys.DefaultSysMode, node.Content);
            case NodeKind.NodeBinaryFile:
                return NewStaticFile(ctx, creds, node.Mode != 0 ? node.Mode : Sys.DefaultSysMode, ByteString.FromOwned([.. node.Binary]));
            case NodeKind.NodeSymlink:
                return Kernfs.StaticSymlink.NewStaticSymlink(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ByteString.FromString(node.Target));
            default:
                return NewStaticFile(ctx, creds, Sys.DefaultSysMode, "");
        }
    }
}
