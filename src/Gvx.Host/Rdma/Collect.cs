// Port of pkg/rdma/collect.go.
//
// Go visits the PCI closure in map order, so with several failing nodes the
// reported one is random; the port visits it in path order.

using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Rdma;

/// <summary>Functions of package rdma.</summary>
public static class Rdma
{
    // Static PCI attribute files captured at every level of the hierarchy.
    private static readonly string[] s_pciAttrNames =
    [
        "class", "vendor", "device", "subsystem_vendor", "subsystem_device",
        "revision", "numa_node", "local_cpus", "local_cpulist",
        "max_link_speed", "max_link_width", "current_link_speed",
        "current_link_width", "modalias", "uevent", "resource",
    ];

    // Static identity attributes of /sys/class/infiniband/<ibdev>/.
    private static readonly string[] s_ibAttrNames =
    [
        "node_type", "node_guid", "sys_image_guid", "fw_ver", "board_id",
        "hca_type", "hw_rev", "node_desc",
    ];

    // Per-port attributes served live.
    private static readonly string[] s_portLiveAttrNames =
    [
        "state", "phys_state", "rate", "lid", "lid_mask_count", "sm_lid", "sm_sl",
    ];

    // Per-port attributes fixed for the sandbox lifetime.
    private static readonly string[] s_portStaticAttrNames = ["link_layer", "cap_mask"];

    // The curated netdev attribute set.
    private static readonly string[] s_netAttrNames =
    [
        "address", "addr_len", "type", "dev_id", "dev_port", "mtu", "speed",
        "duplex", "operstate", "carrier", "ifindex",
    ];

    // NUMA aggregate range files.
    private static readonly string[] s_numaAggregateNames =
    [
        "online", "possible", "has_cpu", "has_memory", "has_normal_memory",
    ];

    // GPU and accelerator PCI classes: 3D controller, VGA controller, NVSwitch bridge.
    private static readonly string[] s_gpuClassPrefixes = ["0x0302", "0x0300", "0x0680"];

    // Host PCI driver module names to the kernel's enum rdma_driver_id.
    private static readonly Dictionary<string, uint> s_rdmaDriverIDFromName = new()
    {
        ["mlx5_core"] = Linux.RDMA_DRIVER_MLX5,
        ["irdma"] = Linux.RDMA_DRIVER_IRDMA,
        ["ice"] = Linux.RDMA_DRIVER_IRDMA,
        ["idpf"] = Linux.RDMA_DRIVER_IRDMA,
        ["i40e"] = Linux.RDMA_DRIVER_I40IW,
        ["efa"] = Linux.RDMA_DRIVER_EFA,
    };

    private static string Q(string s) => GoText.Quote(s);

    private static RdmaException Wrap(string prefix, Exception e) => new($"{prefix}: {e.Message}", e);

    /// <summary>
    /// Builds a snapshot of the RDMA topology for the spec devices from the
    /// host sysfs at sysRoot (Collect). Returns null for no devices. Errors
    /// throw IOException subclasses with Go's text.
    /// </summary>
    public static Snapshot? Collect(string sysRoot, IReadOnlyList<UverbsSpec>? uverbs)
    {
        if (uverbs is null || uverbs.Count == 0)
        {
            return null;
        }
        string abi;
        try
        {
            abi = MustReadAttr(GoPath.Join(sysRoot, "class/infiniband_verbs/abi_version"));
        }
        catch (IOException e)
        {
            throw Wrap("reading verbs abi_version", e);
        }
        var s = new Snapshot { VerbsABIVersion = abi };
        var pciPaths = new HashSet<string>();

        foreach (UverbsSpec u in uverbs)
        {
            if (!Snapshot.SafeName(u.Name))
            {
                throw new RdmaException($"unsafe uverbs device name {Q(u.Name)}");
            }
            string uvDir = GoPath.Join(sysRoot, "class/infiniband_verbs", u.Name);
            string dev = MustReadAttrWrapped(GoPath.Join(uvDir, "dev"), $"uverbs device {Q(u.Name)}: reading dev");
            string want = $"{u.Major}:{u.Minor}";
            if (dev.Trim(GoSpace) != want)
            {
                throw new RdmaException($"uverbs device {Q(u.Name)}: sysfs dev is {Q(dev.Trim(GoSpace))} but the " +
                    $"OCI spec says {Q(want)}; the host may have renumbered devices since " +
                    "the spec was built");
            }
            string ibdevRaw = MustReadAttrWrapped(GoPath.Join(uvDir, "ibdev"), $"uverbs device {Q(u.Name)}: reading ibdev");
            string ibdev = ibdevRaw.Trim(GoSpace);
            if (!Snapshot.SafeName(ibdev))
            {
                throw new RdmaException($"uverbs device {Q(u.Name)}: unusable ibdev name {Q(ibdev)}");
            }
            string ibDir = GoPath.Join(sysRoot, "class/infiniband", ibdev);

            string leaf;
            try
            {
                leaf = RelRealpath(sysRoot, GoPath.Join(ibDir, "device"));
            }
            catch (IOException e)
            {
                throw Wrap($"resolving PCI device of {ibdev}", e);
            }
            try
            {
                AddWithAncestors(pciPaths, leaf);
                AddNCCLMergePaths(sysRoot, pciPaths, leaf);
            }
            catch (IOException e)
            {
                throw Wrap($"ibdev {ibdev}", e);
            }
            string abiVersion = MustReadAttrWrapped(GoPath.Join(uvDir, "abi_version"), $"uverbs device {Q(u.Name)}: reading abi_version");
            var d = new Device
            {
                Uverbs = u.Name,
                IBDev = ibdev,
                LeafPCI = leaf,
                Dev = dev,
                ABIVersion = abiVersion,
                Ports = [],
            };
            try
            {
                d.IBAttrs = ReadAttrs(ibDir, s_ibAttrNames);
                CollectPorts(d, ibDir);
                CollectNetDevs(d, sysRoot, GoPath.Join(ibDir, "device/net"));
            }
            catch (IOException e)
            {
                throw Wrap($"ibdev {ibdev}", e);
            }
            (s.Devices ??= []).Add(d);
        }

        // Fold the GPU leaves into the closure so their ancestors are kept.
        foreach (string g in GpuLeaves(sysRoot))
        {
            AddWithAncestors(pciPaths, g);
        }

        var paths = new List<string>(pciPaths);
        paths.Sort(GoText.CompareUtf8);
        foreach (string p in paths)
        {
            Dictionary<string, string> attrs;
            try
            {
                attrs = ReadAttrs(GoPath.Join(sysRoot, p), s_pciAttrNames);
            }
            catch (IOException e)
            {
                throw Wrap($"PCI node {Q(p)}", e);
            }
            // config is best-effort: root complexes and some bridges lack it.
            byte[]? config = null;
            try
            {
                config = SysfsIO.ReadFile(GoPath.Join(sysRoot, p, "config"));
            }
            catch (IOException e) when (!RdmaException.Is(e, Errno.ENOENT))
            {
                throw Wrap($"reading PCI config of {Q(p)}", e);
            }
            catch (IOException)
            {
            }
            (s.PCINodes ??= []).Add(new PCINode { Path = p, Attrs = attrs, Config = config });
        }

        // Assign driver IDs from the DRIVER= line of each leaf's uevent.
        var uevents = new Dictionary<string, string>();
        foreach (PCINode n in s.PCINodes ?? [])
        {
            uevents[n.Path] = n.Attrs!.GetValueOrDefault("uevent", "");
        }
        foreach (Device d in s.Devices!)
        {
            string driverName = PciDriverName(uevents.GetValueOrDefault(d.LeafPCI, ""));
            d.DriverID = s_rdmaDriverIDFromName.GetValueOrDefault(driverName);
        }

        s.NUMA = CollectNUMA(sysRoot);
        return s;
    }

    // The characters of Go's unicode.IsSpace, which strings.TrimSpace trims.
    private static readonly char[] GoSpace =
    [
        ' ', '\t', '\n', '\v', '\f', '\r', '\u0085', '\u00a0', '\u1680', '\u2000', '\u2001', '\u2002', '\u2003',
        '\u2004', '\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200a', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000',
    ];

    private static string MustReadAttrWrapped(string p, string prefix)
    {
        try
        {
            return MustReadAttr(p);
        }
        catch (IOException e)
        {
            throw Wrap(prefix, e);
        }
    }

    /// <summary>Records leaf and every PCI ancestor directory (addWithAncestors).</summary>
    private static void AddWithAncestors(HashSet<string> set, string leaf)
    {
        if (!leaf.StartsWith("devices/pci", StringComparison.Ordinal))
        {
            throw new RdmaException($"PCI path {Q(leaf)} is not under devices/pci*");
        }
        string p = leaf;
        while (true)
        {
            string b = GoPath.Base(p);
            if (Snapshot.BdfRegex().IsMatch(b))
            {
                set.Add(p);
                p = GoPath.Dir(p);
                continue;
            }
            if (Snapshot.PciRootRegex().IsMatch(b))
            {
                set.Add(p);
                return;
            }
            throw new RdmaException($"unexpected component {Q(b)} in PCI path {Q(leaf)}");
        }
    }

    /// <summary>
    /// Records the PCI functions NCCL reads in place of a NIC leaf: function
    /// 0 of its slot and function 0 of slot 0 (addNCCLMergePaths).
    /// </summary>
    private static void AddNCCLMergePaths(string sysRoot, HashSet<string> set, string leaf)
    {
        int slash = leaf.LastIndexOf('/');
        string dir = leaf[..(slash + 1)];
        string bdf = leaf[(slash + 1)..];
        if (!Snapshot.BdfRegex().IsMatch(bdf))
        {
            throw new RdmaException($"PCI path {Q(leaf)} does not end in a PCI function");
        }
        foreach (string p in new[] { dir + bdf[..^1] + "0", dir + bdf[..^4] + "00.0" })
        {
            if (set.Contains(p))
            {
                continue;
            }
            try
            {
                SysfsIO.Stat(GoPath.Join(sysRoot, p), follow: false);
            }
            catch (RdmaPathException e) when (e.Errno == Errno.ENOENT)
            {
                continue;
            }
            set.Add(p);
        }
    }

    private static void CollectPorts(Device d, string ibDir)
    {
        string portsDir = GoPath.Join(ibDir, "ports");
        List<string> ents;
        try
        {
            ents = SysfsIO.ReadDir(portsDir);
        }
        catch (IOException e)
        {
            throw Wrap($"reading {Q(portsDir)}", e);
        }
        foreach (string num in ents)
        {
            if (!Snapshot.SafeName(num))
            {
                continue;
            }
            string pDir = GoPath.Join(portsDir, num);
            try
            {
                d.Ports![num] = new Port
                {
                    StaticAttrs = ReadAttrs(pDir, s_portStaticAttrNames),
                    LiveAttrs = [.. s_portLiveAttrNames],
                    // gids is mandatory; pkeys and the counters vary by device.
                    GIDNames = ListSafeNames(GoPath.Join(pDir, "gids")),
                    PKeyNames = ListOptionalNames(GoPath.Join(pDir, "pkeys")),
                    CounterNames = ListOptionalNames(GoPath.Join(pDir, "counters")),
                    HWCounterNames = ListOptionalNames(GoPath.Join(pDir, "hw_counters")),
                };
            }
            catch (IOException e)
            {
                throw Wrap($"port {num}", e);
            }
        }
        if (d.Ports!.Count == 0)
        {
            throw new RdmaException($"no ports under {Q(portsDir)}");
        }
    }

    private static void CollectNetDevs(Device d, string sysRoot, string netDir)
    {
        List<string> ents;
        try
        {
            ents = SysfsIO.ReadDir(netDir);
        }
        catch (IOException e) when (RdmaException.Is(e, Errno.ENOENT))
        {
            // InfiniBand-link-layer devices may have no netdev.
            return;
        }
        catch (IOException e)
        {
            throw Wrap($"reading {Q(netDir)}", e);
        }
        foreach (string name in ents)
        {
            if (!Snapshot.SafeName(name))
            {
                continue;
            }
            var nd = new NetDev { Name = name, Attrs = [], ErrAttrs = [] };
            foreach (string attr in s_netAttrNames)
            {
                string p = GoPath.Join(sysRoot, "class/net", name, attr);
                string? content;
                try
                {
                    content = ReadAttr(p);
                }
                catch (IOException e) when (RdmaException.Is(e, Errno.EINVAL))
                {
                    // Some attributes fail with EINVAL while the link is down.
                    nd.ErrAttrs[attr] = (int)Errno.EINVAL;
                    continue;
                }
                catch (IOException e)
                {
                    throw Wrap($"reading {Q(p)}", e);
                }
                if (content is not null)
                {
                    nd.Attrs[attr] = content;
                }
            }
            (d.NetDevs ??= []).Add(nd);
        }
        // Names are unique, so the unstable Go sort gives this order too.
        d.NetDevs?.Sort((a, b) => GoText.CompareUtf8(a.Name, b.Name));
    }

    /// <summary>The leaf paths of every host GPU, by PCI class (gpuLeaves).</summary>
    private static List<string> GpuLeaves(string sysRoot)
    {
        string busDir = GoPath.Join(sysRoot, "bus/pci/devices");
        List<string> ents;
        try
        {
            ents = SysfsIO.ReadDir(busDir);
        }
        catch (IOException e) when (RdmaException.Is(e, Errno.ENOENT))
        {
            return [];
        }
        catch (IOException e)
        {
            throw Wrap($"reading {Q(busDir)}", e);
        }
        var leaves = new List<string>();
        foreach (string name in ents)
        {
            // A device that vanishes mid-scan is skipped.
            string? cls;
            try
            {
                cls = ReadAttr(GoPath.Join(busDir, name, "class"));
            }
            catch (IOException e)
            {
                throw Wrap($"reading class of PCI device {Q(name)}", e);
            }
            if (cls is null)
            {
                continue;
            }
            string c = cls.Trim(GoSpace);
            if (!Array.Exists(s_gpuClassPrefixes, prefix => c.StartsWith(prefix, StringComparison.Ordinal)))
            {
                continue;
            }
            try
            {
                leaves.Add(RelRealpath(sysRoot, GoPath.Join(busDir, name)));
            }
            catch (IOException e)
            {
                throw Wrap($"resolving PCI path of GPU {Q(name)}", e);
            }
        }
        return leaves;
    }

    private static NUMA? CollectNUMA(string sysRoot)
    {
        string nodeDir = GoPath.Join(sysRoot, "devices/system/node");
        try
        {
            SysfsIO.Stat(nodeDir, follow: true);
        }
        catch (RdmaPathException e) when (e.Errno == Errno.ENOENT)
        {
            return null;
        }
        catch (IOException e)
        {
            throw Wrap($"statting {Q(nodeDir)}", e);
        }
        return new NUMA { Aggregate = ReadAttrs(nodeDir, s_numaAggregateNames) };
    }

    /// <summary>Returns the DRIVER= field of a PCI uevent (pciDriverName).</summary>
    private static string PciDriverName(string uevent)
    {
        foreach (string line in uevent.Split('\n'))
        {
            if (line.StartsWith("DRIVER=", StringComparison.Ordinal))
            {
                return line["DRIVER=".Length..];
            }
        }
        throw new RdmaException("DRIVER= field not found in uevent");
    }

    /// <summary>Resolves p and returns it relative to sysRoot (relRealpath).</summary>
    private static string RelRealpath(string sysRoot, string p)
    {
        string r = SysfsIO.EvalSymlinks(p);
        string? rel = GoPath.Rel(sysRoot, r, out string? err);
        if (err is not null || rel!.StartsWith("..", StringComparison.Ordinal))
        {
            throw new RdmaException($"{Q(p)} resolves outside {Q(sysRoot)}");
        }
        return rel;
    }

    /// <summary>Reads an attribute file; null only when it is absent (readAttr).</summary>
    private static string? ReadAttr(string p)
    {
        try
        {
            return System.Text.Encoding.UTF8.GetString(SysfsIO.ReadFile(p));
        }
        catch (RdmaPathException e) when (e.Errno == Errno.ENOENT)
        {
            return null;
        }
    }

    /// <summary>Reads an attribute file that must exist (mustReadAttr).</summary>
    private static string MustReadAttr(string p) =>
        ReadAttr(p) ?? throw new RdmaException($"required sysfs file {Q(p)} is missing");

    /// <summary>Reads the named attribute files under dir, omitting absent ones (readAttrs).</summary>
    private static Dictionary<string, string> ReadAttrs(string dir, string[] names)
    {
        var m = new Dictionary<string, string>();
        foreach (string name in names)
        {
            string p = GoPath.Join(dir, name);
            string? content;
            try
            {
                content = ReadAttr(p);
            }
            catch (IOException e)
            {
                throw Wrap($"reading {Q(p)}", e);
            }
            if (content is not null)
            {
                m[name] = content;
            }
        }
        return m;
    }

    /// <summary>Returns the safe entry names under dir, sorted (listSafeNames).</summary>
    private static List<string>? ListSafeNames(string dir)
    {
        List<string> ents;
        try
        {
            ents = SysfsIO.ReadDir(dir);
        }
        catch (IOException e)
        {
            throw Wrap($"reading {Q(dir)}", e);
        }
        List<string>? names = null;
        foreach (string n in ents)
        {
            if (Snapshot.SafeName(n))
            {
                (names ??= []).Add(n);
            }
        }
        names?.Sort(GoText.CompareUtf8);
        return names;
    }

    /// <summary>listSafeNames for a directory that may be absent (listOptionalNames).</summary>
    private static List<string>? ListOptionalNames(string dir)
    {
        try
        {
            return ListSafeNames(dir);
        }
        catch (IOException e) when (RdmaException.Is(e, Errno.ENOENT))
        {
            return null;
        }
    }
}
