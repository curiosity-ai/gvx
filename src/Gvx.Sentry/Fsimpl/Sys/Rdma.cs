// Port of pkg/sentry/fsimpl/sys/rdma.go: the RDMA sysfs surface built from
// an rdma.Snapshot. One canonical subtree under /sys/devices/pci... holds
// every attribute, with the device-class directories (infiniband,
// infiniband_verbs, net) under their PCI leaf; /sys/class/* and
// /sys/bus/pci/devices hold symlinks into it with the kernel's relative
// targets. Per-port dynamic state is read from host sysfs at access time.
//
// Go builds the tree from maps, so inode numbers follow map order; the port
// builds it in snapshot order.

using System.Buffers;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Rdma;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Fsimpl.Sys;

/// <summary>An inode whose contents are read from a host file at each read (Go hostFile).</summary>
internal sealed partial class HostFile(string hostPath) : DynamicBytesFile, IDynamicBytesSource
{
    internal string HostPath => hostPath;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        int n = Encoding.UTF8.GetByteCount(hostPath);
        byte[] p = new byte[n + 1];
        Encoding.UTF8.GetBytes(hostPath, p);
        int fd = Posix.Openat(-1, p, (int)(Linux.O_RDONLY | Linux.O_NOFOLLOW), 0);
        if (fd < 0)
        {
            return Gvx.Host.HostErrno.FromResult(fd);
        }
        try
        {
            while (true)
            {
                Span<byte> dst = buf.GetSpan(512);
                long r = Posix.Read(fd, dst);
                if (r < 0)
                {
                    Errno err = Gvx.Host.HostErrno.FromResult(r);
                    if (err == Errno.EINTR)
                    {
                        continue;
                    }
                    return err;
                }
                if (r == 0)
                {
                    return Errno.NOERRNO;
                }
                buf.Advance((int)r);
            }
        }
        finally
        {
            Posix.Close(fd);
        }
    }
}

/// <summary>The output of NewRDMASysfs: subtrees to graft into /sys (Go rdmaSysfsDirs).</summary>
internal sealed class RdmaSysfsDirs
{
    /// <summary>The pciXXXX:YY root complexes, for /sys/devices.</summary>
    public readonly Dictionary<string, KInode> Devices = [];

    /// <summary>Class directories (infiniband, infiniband_verbs, net, pci_bus), for /sys/class.</summary>
    public readonly Dictionary<string, KInode> Class = [];

    /// <summary>The /sys/bus/pci/devices symlinks.</summary>
    public readonly Dictionary<string, KInode> BusPCIDevices = [];

    /// <summary>The /sys/bus/pci/drivers/&lt;driver&gt; directories.</summary>
    public readonly Dictionary<string, KInode> BusPCIDrivers = [];
}

/// <summary>The mutable tree NewRDMASysfs builds before making inodes (Go rdmaDirTree).</summary>
internal sealed class RdmaDirTree
{
    public readonly Dictionary<string, RdmaDirTree> Children = [];
    public readonly Dictionary<string, ByteString> Files = [];
    public readonly Dictionary<string, string> HostFiles = [];
    public readonly Dictionary<string, int> ErrFiles = [];
    public readonly Dictionary<string, string> Symlinks = [];

    /// <summary>Returns the subtree at relPath, creating directories on the way (Go get).</summary>
    public RdmaDirTree Get(string relPath)
    {
        RdmaDirTree cur = this;
        foreach (string part in relPath.Split('/'))
        {
            if (part.Length == 0)
            {
                continue;
            }
            if (!cur.Children.TryGetValue(part, out RdmaDirTree? next))
            {
                next = new RdmaDirTree();
                cur.Children[part] = next;
            }
            cur = next;
        }
        return cur;
    }
}

/// <summary>An invalid RDMA snapshot; GetFilesystem fails with its message.</summary>
public sealed class RdmaSysfsException(string message) : Exception(message);

internal partial class SysFilesystem
{
    /// <summary>Returns a file that reads hostPath at each read (Go filesystem.newHostFile).</summary>
    public KInode NewHostFile(IContext ctx, Credentials creds, uint mode, string hostPath)
    {
        var hf = new HostFile(hostPath);
        hf.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), hf, new Gvx.Abi.FileMode((ushort)mode));
        return hf;
    }

    private KInode NewSymlink(IContext ctx, Credentials creds, string target) =>
        StaticSymlink.NewStaticSymlink(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ByteString.FromString(target));

    /// <summary>Builds the RDMA sysfs subtrees from snap (Go filesystem.newRDMASysfs).</summary>
    public RdmaSysfsDirs NewRDMASysfs(IContext ctx, Credentials creds, Snapshot snap)
    {
        var root = new RdmaDirTree();
        var classIB = new Dictionary<string, string>();
        var classUverbs = new Dictionary<string, string>();
        var classNet = new Dictionary<string, string>();
        var classPCIBus = new Dictionary<string, string>();
        List<PCINode> pciNodes = snap.PCINodes ?? [];
        List<Device> devices = snap.Devices ?? [];

        var driverByLeaf = new Dictionary<string, string>();
        foreach (Device dev in devices)
        {
            foreach (PCINode n in pciNodes)
            {
                if (n.Path != dev.LeafPCI)
                {
                    continue;
                }
                string uevent = n.Attrs?.GetValueOrDefault("uevent") ?? "";
                foreach (string line in uevent.Split('\n'))
                {
                    if (line.StartsWith("DRIVER=", StringComparison.Ordinal) && Snapshot.SafeName(line[7..]))
                    {
                        driverByLeaf[dev.LeafPCI] = line[7..];
                    }
                }
            }
        }
        var classPCIDrivers = new Dictionary<string, List<string>>();

        // 1. The canonical PCI hierarchy and each function's subsystem link.
        uint cores = (uint)KernelT.KernelFromContext(ctx)!.ApplicationCores();
        uint[] hostNodes = HostCPUNodes(snap.NUMA);
        foreach (PCINode n in pciNodes)
        {
            CheckRelPath(n.Path);
            RdmaDirTree d = root.Get(n.Path);
            if (n.Attrs is not null)
            {
                foreach ((string name, string val) in n.Attrs)
                {
                    if (Snapshot.SafeName(name))
                    {
                        d.Files[name] = ByteString.FromString(val);
                    }
                }
            }
            uint first = 0, end = cores;
            if (d.Files.TryGetValue("numa_node", out ByteString v) && v.ToString().Trim() != "-1")
            {
                (first, end) = LocalCPUs(v.ToString(), hostNodes, cores);
                d.Files["numa_node"] = ByteString.FromString("0\n");
            }
            if (d.Files.ContainsKey("local_cpus"))
            {
                d.Files["local_cpus"] = ByteString.FromString(Sys.CpuMask(first, end, cores) + "\n");
            }
            if (d.Files.ContainsKey("local_cpulist"))
            {
                d.Files["local_cpulist"] = ByteString.FromString(Sys.CpuListString(first, end));
            }
            if (n.Config is not null)
            {
                d.Files["config"] = ByteString.FromOwned([.. n.Config]);
            }
            if (Snapshot.IsBDF(PathBase(n.Path)))
            {
                int depth = n.Path.Count(c => c == '/') + 1;
                string up = string.Concat(Enumerable.Repeat("../", depth));
                d.Symlinks["subsystem"] = up + "bus/pci";
                if (driverByLeaf.TryGetValue(n.Path, out string? drv))
                {
                    d.Symlinks["driver"] = up + "bus/pci/drivers/" + drv;
                    if (!classPCIDrivers.TryGetValue(drv, out List<string>? leaves))
                    {
                        leaves = [];
                        classPCIDrivers[drv] = leaves;
                    }
                    leaves.Add(n.Path);
                }
                AddPCIBus(root, n.Path, classPCIBus);
            }
        }

        // 2. Per-device class subtrees under their PCI leaves.
        foreach (Device dev in devices)
        {
            CheckRelPath(dev.LeafPCI);
            if (!Snapshot.SafeName(dev.IBDev) || !Snapshot.SafeName(dev.Uverbs))
            {
                throw new RdmaSysfsException($"unsafe RDMA device names {GoText.Quote(dev.IBDev)}/{GoText.Quote(dev.Uverbs)}");
            }
            string deviceLink = "../../../" + PathBase(dev.LeafPCI);

            string ibRel = dev.LeafPCI + "/infiniband/" + dev.IBDev;
            RdmaDirTree ib = root.Get(ibRel);
            if (dev.IBAttrs is not null)
            {
                foreach ((string name, string val) in dev.IBAttrs)
                {
                    if (Snapshot.SafeName(name))
                    {
                        ib.Files[name] = ByteString.FromString(val);
                    }
                }
            }
            ib.Symlinks["device"] = deviceLink;
            AddPorts(ib, dev);
            classIB[dev.IBDev] = "../../" + ibRel;

            string uvRel = dev.LeafPCI + "/infiniband_verbs/" + dev.Uverbs;
            RdmaDirTree uv = root.Get(uvRel);
            uv.Files["ibdev"] = ByteString.FromString(dev.IBDev + "\n");
            uv.Files["abi_version"] = ByteString.FromString(dev.ABIVersion);
            uv.Files["dev"] = ByteString.FromString(dev.Dev);
            uv.Symlinks["device"] = deviceLink;
            classUverbs[dev.Uverbs] = "../../" + uvRel;

            foreach (NetDev nd in dev.NetDevs ?? [])
            {
                if (!Snapshot.SafeName(nd.Name))
                {
                    continue;
                }
                string netRel = dev.LeafPCI + "/net/" + nd.Name;
                RdmaDirTree nt = root.Get(netRel);
                if (nd.Attrs is not null)
                {
                    foreach ((string name, string val) in nd.Attrs)
                    {
                        if (Snapshot.SafeName(name))
                        {
                            nt.Files[name] = ByteString.FromString(val);
                        }
                    }
                }
                if (nd.ErrAttrs is not null)
                {
                    foreach ((string name, int errno) in nd.ErrAttrs)
                    {
                        if (Snapshot.SafeName(name) && errno > 0)
                        {
                            nt.ErrFiles[name] = errno;
                        }
                    }
                }
                nt.Symlinks["device"] = deviceLink;
                classNet[nd.Name] = "../../" + netRel;
            }
        }

        // 3. Convert the tree and assemble the outputs.
        var output = new RdmaSysfsDirs();
        if (!root.Children.TryGetValue("devices", out RdmaDirTree? devicesTree))
        {
            throw new RdmaSysfsException("RDMA snapshot contains no devices/ paths");
        }
        foreach ((string name, RdmaDirTree sub) in devicesTree.Children)
        {
            output.Devices[name] = BuildRDMADir(ctx, creds, sub);
        }
        output.Class["infiniband"] = NewDir(ctx, creds, SymlinkFarm(ctx, creds, classIB));
        Dictionary<string, KInode> uverbsEntries = SymlinkFarm(ctx, creds, classUverbs);
        if (snap.VerbsABIVersion.Length != 0)
        {
            uverbsEntries["abi_version"] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, snap.VerbsABIVersion);
        }
        output.Class["infiniband_verbs"] = NewDir(ctx, creds, uverbsEntries);
        if (classNet.Count > 0)
        {
            output.Class["net"] = NewDir(ctx, creds, SymlinkFarm(ctx, creds, classNet));
        }
        if (classPCIBus.Count > 0)
        {
            output.Class["pci_bus"] = NewDir(ctx, creds, SymlinkFarm(ctx, creds, classPCIBus));
        }
        foreach (PCINode n in pciNodes)
        {
            string bas = PathBase(n.Path);
            if (Snapshot.IsBDF(bas))
            {
                output.BusPCIDevices[bas] = NewSymlink(ctx, creds, "../../../" + n.Path);
            }
        }
        foreach ((string drv, List<string> leaves) in classPCIDrivers)
        {
            var entries = new Dictionary<string, KInode>();
            foreach (string leaf in leaves)
            {
                entries[PathBase(leaf)] = NewSymlink(ctx, creds, "../../../../" + leaf);
            }
            output.BusPCIDrivers[drv] = NewDir(ctx, creds, entries);
        }
        return output;
    }

    // Go: filesystem.addPorts.
    private static void AddPorts(RdmaDirTree ib, Device dev)
    {
        if (dev.Ports is null)
        {
            return;
        }
        foreach ((string num, Port port) in dev.Ports)
        {
            if (!Snapshot.SafeName(num))
            {
                continue;
            }
            string hostBase = Gvx.GoPath.Join("/sys/class/infiniband", dev.IBDev, "ports", num);
            RdmaDirTree p = ib.Get("ports/" + num);
            if (port.StaticAttrs is not null)
            {
                foreach ((string name, string val) in port.StaticAttrs)
                {
                    if (Snapshot.SafeName(name))
                    {
                        p.Files[name] = ByteString.FromString(val);
                    }
                }
            }
            foreach (string name in port.LiveAttrs ?? [])
            {
                if (Snapshot.SafeName(name))
                {
                    p.HostFiles[name] = Gvx.GoPath.Join(hostBase, name);
                }
            }
            RdmaDirTree gids = p.Get("gids");
            RdmaDirTree types = p.Get("gid_attrs/types");
            RdmaDirTree ndevs = p.Get("gid_attrs/ndevs");
            foreach (string idx in port.GIDNames ?? [])
            {
                if (!Snapshot.SafeName(idx))
                {
                    continue;
                }
                gids.HostFiles[idx] = Gvx.GoPath.Join(hostBase, "gids", idx);
                types.HostFiles[idx] = Gvx.GoPath.Join(hostBase, "gid_attrs/types", idx);
                ndevs.HostFiles[idx] = Gvx.GoPath.Join(hostBase, "gid_attrs/ndevs", idx);
            }
            foreach (string idx in port.PKeyNames ?? [])
            {
                if (Snapshot.SafeName(idx))
                {
                    p.Get("pkeys").HostFiles[idx] = Gvx.GoPath.Join(hostBase, "pkeys", idx);
                }
            }
            foreach (string name in port.CounterNames ?? [])
            {
                if (Snapshot.SafeName(name))
                {
                    p.Get("counters").HostFiles[name] = Gvx.GoPath.Join(hostBase, "counters", name);
                }
            }
            foreach (string name in port.HWCounterNames ?? [])
            {
                if (Snapshot.SafeName(name))
                {
                    p.Get("hw_counters").HostFiles[name] = Gvx.GoPath.Join(hostBase, "hw_counters", name);
                }
            }
        }
    }

    // Go: filesystem.addPCIBus. leaf's base name is a BDF.
    private static void AddPCIBus(RdmaDirTree root, string leaf, Dictionary<string, string> classPCIBus)
    {
        string bas = PathBase(leaf);
        int i = bas.LastIndexOf(':');
        if (i < 0)
        {
            throw new InvalidOperationException($"RDMA leaf {GoText.Quote(leaf)} is not a PCI BDF");
        }
        string bus = bas[..i];
        string parent = Gvx.GoPath.Dir(leaf);
        root.Get(parent + "/pci_bus/" + bus);
        classPCIBus[bus] = "../../" + parent + "/pci_bus/" + bus;
    }

    // Go: hostCPUNodes.
    private static uint[] HostCPUNodes(NUMA? numa)
    {
        if (numa is null)
        {
            return [];
        }
        string list = numa.Aggregate?.GetValueOrDefault("has_cpu") ?? "";
        return BitmapFormat.ParseList(list, 1024, out Bitmap nodes) is null ? nodes.ToSlice() : [];
    }

    // Go: localCPUs.
    internal static (uint First, uint End) LocalCPUs(string numaNode, uint[] hostNodes, uint cores)
    {
        uint n = (uint)hostNodes.Length;
        bool ok = GoText.TryParseUint(numaNode.Trim(), 10, 32, out ulong node, out _);
        int i = Array.IndexOf(hostNodes, (uint)node);
        if (!ok || i < 0 || n < 2 || cores < n)
        {
            return (0, cores);
        }
        return ((uint)i * cores / n, ((uint)i + 1) * cores / n);
    }

    // Go: filesystem.buildRDMADir.
    private KInode BuildRDMADir(IContext ctx, Credentials creds, RdmaDirTree t)
    {
        var entries = new Dictionary<string, KInode>();
        foreach ((string name, ByteString val) in t.Files)
        {
            entries[name] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, val);
        }
        foreach ((string name, string hostPath) in t.HostFiles)
        {
            entries[name] = NewHostFile(ctx, creds, Sys.DefaultSysMode, hostPath);
        }
        foreach ((string name, int errno) in t.ErrFiles)
        {
            entries[name] = NewErrorFile(ctx, creds, Sys.DefaultSysMode, LinuxErr.FromUnix(errno));
        }
        foreach ((string name, string target) in t.Symlinks)
        {
            entries[name] = NewSymlink(ctx, creds, target);
        }
        foreach ((string name, RdmaDirTree child) in t.Children)
        {
            entries[name] = BuildRDMADir(ctx, creds, child);
        }
        return NewDir(ctx, creds, entries);
    }

    // Go: filesystem.symlinkFarm.
    private Dictionary<string, KInode> SymlinkFarm(IContext ctx, Credentials creds, Dictionary<string, string> targets)
    {
        var entries = new Dictionary<string, KInode>();
        foreach ((string name, string target) in targets)
        {
            if (Snapshot.SafeName(name))
            {
                entries[name] = NewSymlink(ctx, creds, target);
            }
        }
        return entries;
    }

    // Go: checkRelPath.
    private static void CheckRelPath(string relPath)
    {
        if (!relPath.StartsWith("devices/", StringComparison.Ordinal))
        {
            throw new RdmaSysfsException($"RDMA sysfs path {GoText.Quote(relPath)} is not under devices/");
        }
        foreach (string part in relPath.Split('/'))
        {
            if (!Snapshot.SafeName(part))
            {
                throw new RdmaSysfsException($"RDMA sysfs path {GoText.Quote(relPath)} contains unsafe component {GoText.Quote(part)}");
            }
        }
    }

    private static string PathBase(string p) => Gvx.GoPath.Base(p);
}
