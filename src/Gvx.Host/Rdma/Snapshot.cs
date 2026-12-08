// Port of pkg/rdma/snapshot.go.
//
// The snapshot types mirror Go's, with null standing for Go's nil slices and
// maps so the JSON matches encoding/json byte for byte. Save writes that
// JSON with Go's field order, sorted map keys, and string escaping.

using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Gvx.Rdma;

/// <summary>A uverbs device of the container's OCI spec (rdma.UverbsSpec).</summary>
/// <param name="Name">The device file name, such as "uverbs0".</param>
/// <param name="Major">The char device major number from the spec.</param>
/// <param name="Minor">The char device minor number from the spec.</param>
public readonly record struct UverbsSpec(string Name, long Major, long Minor);

/// <summary>A directory of the /sys/devices/pci... hierarchy (rdma.PCINode).</summary>
public sealed class PCINode
{
    /// <summary>The path relative to /sys.</summary>
    public string Path = "";

    /// <summary>Attribute file contents by name, verbatim.</summary>
    public Dictionary<string, string>? Attrs;

    /// <summary>The raw PCI config space, or null if absent.</summary>
    public byte[]? Config;
}

/// <summary>The state of one IB port (rdma.Port).</summary>
public sealed class Port
{
    /// <summary>Attributes fixed for the sandbox lifetime.</summary>
    public Dictionary<string, string>? StaticAttrs;

    /// <summary>Attribute names served live.</summary>
    public List<string>? LiveAttrs;

    /// <summary>Entry names of the GID table.</summary>
    public List<string>? GIDNames;

    /// <summary>Entry names of the P_Key table.</summary>
    public List<string>? PKeyNames;

    /// <summary>Counter names.</summary>
    public List<string>? CounterNames;

    /// <summary>Hardware counter names.</summary>
    public List<string>? HWCounterNames;
}

/// <summary>A network device of an RDMA device (rdma.NetDev).</summary>
public sealed class NetDev
{
    /// <summary>The netdev name.</summary>
    public string Name = "";

    /// <summary>Attribute contents by name.</summary>
    public Dictionary<string, string>? Attrs;

    /// <summary>Errnos of attributes whose reads fail.</summary>
    public Dictionary<string, int>? ErrAttrs;
}

/// <summary>One uverbs device and everything hanging off it (rdma.Device).</summary>
public sealed class Device
{
    /// <summary>The uverbs device name.</summary>
    public string Uverbs = "";

    /// <summary>The InfiniBand device name.</summary>
    public string IBDev = "";

    /// <summary>The PCI function directory, relative to /sys.</summary>
    public string LeafPCI = "";

    /// <summary>The host "major:minor" of the uverbs device, verbatim.</summary>
    public string Dev = "";

    /// <summary>The uverbs ABI version, verbatim.</summary>
    public string ABIVersion = "";

    /// <summary>The kernel's rdma_driver_id of the device.</summary>
    public uint DriverID;

    /// <summary>Static identity attributes of the ibdev.</summary>
    public Dictionary<string, string>? IBAttrs;

    /// <summary>Ports by number.</summary>
    public Dictionary<string, Port>? Ports;

    /// <summary>The netdevs bound to the ibdev.</summary>
    public List<NetDev>? NetDevs;
}

/// <summary>The /sys/devices/system/node subtree (rdma.NUMA).</summary>
public sealed class NUMA
{
    /// <summary>The top-level range files.</summary>
    public Dictionary<string, string>? Aggregate;
}

/// <summary>The host sysfs snapshot of the RDMA device topology (rdma.Snapshot).</summary>
public sealed partial class Snapshot
{
    /// <summary>Where the serialized snapshot lives inside the sandbox chroot (Path).</summary>
    public const string SnapshotPath = "/var/lib/gvisor/rdma_sysfs.json";

    /// <summary>The verbs ABI version, verbatim.</summary>
    public string VerbsABIVersion = "";

    /// <summary>Every PCI directory of the closure, sorted by path.</summary>
    public List<PCINode>? PCINodes;

    /// <summary>The uverbs devices.</summary>
    public List<Device>? Devices;

    /// <summary>The NUMA topology, or null.</summary>
    public NUMA? NUMA;

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9_.:+-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SafeNameRegex();

    [GeneratedRegex(@"^[0-9a-f]{4,}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]\z", RegexOptions.CultureInvariant)]
    internal static partial Regex BdfRegex();

    [GeneratedRegex(@"^pci[0-9a-f]{4,}:[0-9a-f]{2}\z", RegexOptions.CultureInvariant)]
    internal static partial Regex PciRootRegex();

    /// <summary>Reports whether name may be used as a sysfs entry name (SafeName).</summary>
    public static bool SafeName(string name) => SafeNameRegex().IsMatch(name);

    /// <summary>Reports whether name is a PCI function directory name (IsBDF).</summary>
    public static bool IsBDF(string name) => BdfRegex().IsMatch(name);

    /// <summary>Serializes the snapshot to dst, creating parent directories (Save).</summary>
    public void Save(string dst)
    {
        string dir = GoPath.Dir(dst);
        try
        {
            Directory.CreateDirectory(dir);
        }
        catch (IOException e)
        {
            throw new RdmaException($"creating {GoText.Quote(dir)}: {e.Message}", e);
        }
        File.WriteAllBytes(dst, Marshal());
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(dst, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }
    }

    /// <summary>Returns the JSON that Go's json.Marshal produces for the snapshot.</summary>
    public byte[] Marshal()
    {
        var sb = new StringBuilder();
        sb.Append("{\"verbs_abi_version\":");
        GoText.AppendJsonString(sb, VerbsABIVersion);
        sb.Append(",\"pci_nodes\":");
        AppendList(sb, PCINodes, static (sb, n) =>
        {
            sb.Append("{\"path\":");
            GoText.AppendJsonString(sb, n.Path);
            sb.Append(",\"attrs\":");
            AppendMap(sb, n.Attrs);
            if (n.Config is { Length: > 0 })
            {
                sb.Append(",\"config\":\"").Append(Convert.ToBase64String(n.Config)).Append('"');
            }
            sb.Append('}');
        });
        sb.Append(",\"devices\":");
        AppendList(sb, Devices, static (sb, d) =>
        {
            sb.Append("{\"uverbs\":");
            GoText.AppendJsonString(sb, d.Uverbs);
            sb.Append(",\"ibdev\":");
            GoText.AppendJsonString(sb, d.IBDev);
            sb.Append(",\"leaf_pci\":");
            GoText.AppendJsonString(sb, d.LeafPCI);
            sb.Append(",\"dev\":");
            GoText.AppendJsonString(sb, d.Dev);
            sb.Append(",\"abi_version\":");
            GoText.AppendJsonString(sb, d.ABIVersion);
            sb.Append(",\"driver_id\":").Append(d.DriverID);
            sb.Append(",\"ib_attrs\":");
            AppendMap(sb, d.IBAttrs);
            sb.Append(",\"ports\":");
            AppendMap(sb, d.Ports, static (sb, p) =>
            {
                sb.Append("{\"static_attrs\":");
                AppendMap(sb, p.StaticAttrs);
                sb.Append(",\"live_attrs\":");
                AppendStrings(sb, p.LiveAttrs);
                sb.Append(",\"gid_names\":");
                AppendStrings(sb, p.GIDNames);
                sb.Append(",\"pkey_names\":");
                AppendStrings(sb, p.PKeyNames);
                sb.Append(",\"counter_names\":");
                AppendStrings(sb, p.CounterNames);
                sb.Append(",\"hw_counter_names\":");
                AppendStrings(sb, p.HWCounterNames);
                sb.Append('}');
            });
            sb.Append(",\"netdevs\":");
            AppendList(sb, d.NetDevs, static (sb, n) =>
            {
                sb.Append("{\"name\":");
                GoText.AppendJsonString(sb, n.Name);
                sb.Append(",\"attrs\":");
                AppendMap(sb, n.Attrs);
                if (n.ErrAttrs is { Count: > 0 })
                {
                    sb.Append(",\"err_attrs\":");
                    AppendMap(sb, n.ErrAttrs, static (sb, v) => sb.Append(v));
                }
                sb.Append('}');
            });
            sb.Append('}');
        });
        if (NUMA is not null)
        {
            sb.Append(",\"numa\":{\"aggregate\":");
            AppendMap(sb, NUMA.Aggregate);
            sb.Append('}');
        }
        sb.Append('}');
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static void AppendList<T>(StringBuilder sb, List<T>? l, Action<StringBuilder, T> item)
    {
        if (l is null)
        {
            sb.Append("null");
            return;
        }
        sb.Append('[');
        for (int i = 0; i < l.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            item(sb, l[i]);
        }
        sb.Append(']');
    }

    private static void AppendStrings(StringBuilder sb, List<string>? l) =>
        AppendList(sb, l, static (sb, s) => GoText.AppendJsonString(sb, s));

    private static void AppendMap(StringBuilder sb, Dictionary<string, string>? m) =>
        AppendMap(sb, m, static (sb, s) => GoText.AppendJsonString(sb, s));

    private static void AppendMap<T>(StringBuilder sb, Dictionary<string, T>? m, Action<StringBuilder, T> value)
    {
        if (m is null)
        {
            sb.Append("null");
            return;
        }
        var keys = new List<string>(m.Keys);
        keys.Sort(GoText.CompareUtf8);
        sb.Append('{');
        for (int i = 0; i < keys.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            GoText.AppendJsonString(sb, keys[i]);
            sb.Append(':');
            value(sb, m[keys[i]]);
        }
        sb.Append('}');
    }

    /// <summary>Deserializes a snapshot from src, or returns null if it does not exist (Load).</summary>
    public static Snapshot? Load(string src)
    {
        byte[] b;
        try
        {
            b = SysfsIO.ReadFile(src);
        }
        catch (RdmaPathException e) when (e.Errno == Errors.Errno.ENOENT)
        {
            return null;
        }
        if (GoJsonSyntax.Validate(b) is { } syntaxErr)
        {
            throw new RdmaException($"unmarshaling RDMA sysfs snapshot {GoText.Quote(src)}: {syntaxErr}");
        }
        try
        {
            using JsonDocument doc = JsonDocument.Parse(b, new JsonDocumentOptions { AllowDuplicateProperties = true });
            return ReadSnapshot(doc.RootElement);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or JsonException)
        {
            throw new RdmaException($"unmarshaling RDMA sysfs snapshot {GoText.Quote(src)}: {e.Message}", e);
        }
    }

    // Go matches field names case-insensitively and ignores unknown ones.
    private static IEnumerable<(string Name, JsonElement Value)> Fields(JsonElement o)
    {
        if (o.ValueKind != JsonValueKind.Object)
        {
            yield break;
        }
        foreach (JsonProperty p in o.EnumerateObject())
        {
            yield return (p.Name.ToLowerInvariant(), p.Value);
        }
    }

    // Go turns invalid UTF-8 and unpaired surrogate escapes into U+FFFD.
    private static string Str(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Null => "",
        JsonValueKind.String => GoJsonSyntax.Unquote(JsonMarshal.GetRawUtf8Value(e)),
        _ => throw new FormatException($"json: cannot unmarshal {e.ValueKind.ToString().ToLowerInvariant()} into a Go string"),
    };

    private static Dictionary<string, T>? Map<T>(JsonElement e, Func<JsonElement, T> value)
    {
        if (e.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        var m = new Dictionary<string, T>();
        foreach (JsonProperty p in e.EnumerateObject())
        {
            m[p.Name] = value(p.Value);
        }
        return m;
    }

    private static List<T>? List<T>(JsonElement e, Func<JsonElement, T> item)
    {
        if (e.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        var l = new List<T>();
        foreach (JsonElement x in e.EnumerateArray())
        {
            l.Add(item(x));
        }
        return l;
    }

    private static Snapshot ReadSnapshot(JsonElement e)
    {
        var s = new Snapshot();
        foreach ((string name, JsonElement v) in Fields(e))
        {
            switch (name)
            {
                case "verbs_abi_version":
                    s.VerbsABIVersion = Str(v);
                    break;
                case "pci_nodes":
                    s.PCINodes = List(v, ReadPCINode);
                    break;
                case "devices":
                    s.Devices = List(v, ReadDevice);
                    break;
                case "numa":
                    s.NUMA = v.ValueKind == JsonValueKind.Null ? null : new NUMA { Aggregate = ReadAggregate(v) };
                    break;
            }
        }
        return s;
    }

    private static Dictionary<string, string>? ReadAggregate(JsonElement v)
    {
        Dictionary<string, string>? agg = null;
        foreach ((string n, JsonElement x) in Fields(v))
        {
            if (n == "aggregate")
            {
                agg = Map(x, Str);
            }
        }
        return agg;
    }

    private static PCINode ReadPCINode(JsonElement e)
    {
        var n = new PCINode();
        foreach ((string name, JsonElement v) in Fields(e))
        {
            switch (name)
            {
                case "path":
                    n.Path = Str(v);
                    break;
                case "attrs":
                    n.Attrs = Map(v, Str);
                    break;
                case "config":
                    n.Config = v.ValueKind == JsonValueKind.Null ? null : v.GetBytesFromBase64();
                    break;
            }
        }
        return n;
    }

    private static Device ReadDevice(JsonElement e)
    {
        var d = new Device();
        foreach ((string name, JsonElement v) in Fields(e))
        {
            switch (name)
            {
                case "uverbs":
                    d.Uverbs = Str(v);
                    break;
                case "ibdev":
                    d.IBDev = Str(v);
                    break;
                case "leaf_pci":
                    d.LeafPCI = Str(v);
                    break;
                case "dev":
                    d.Dev = Str(v);
                    break;
                case "abi_version":
                    d.ABIVersion = Str(v);
                    break;
                case "driver_id":
                    d.DriverID = v.ValueKind == JsonValueKind.Null ? 0 : v.GetUInt32();
                    break;
                case "ib_attrs":
                    d.IBAttrs = Map(v, Str);
                    break;
                case "ports":
                    d.Ports = Map(v, ReadPort);
                    break;
                case "netdevs":
                    d.NetDevs = List(v, ReadNetDev);
                    break;
            }
        }
        return d;
    }

    private static Port ReadPort(JsonElement e)
    {
        var p = new Port();
        foreach ((string name, JsonElement v) in Fields(e))
        {
            switch (name)
            {
                case "static_attrs":
                    p.StaticAttrs = Map(v, Str);
                    break;
                case "live_attrs":
                    p.LiveAttrs = List(v, Str);
                    break;
                case "gid_names":
                    p.GIDNames = List(v, Str);
                    break;
                case "pkey_names":
                    p.PKeyNames = List(v, Str);
                    break;
                case "counter_names":
                    p.CounterNames = List(v, Str);
                    break;
                case "hw_counter_names":
                    p.HWCounterNames = List(v, Str);
                    break;
            }
        }
        return p;
    }

    private static NetDev ReadNetDev(JsonElement e)
    {
        var n = new NetDev();
        foreach ((string name, JsonElement v) in Fields(e))
        {
            switch (name)
            {
                case "name":
                    n.Name = Str(v);
                    break;
                case "attrs":
                    n.Attrs = Map(v, Str);
                    break;
                case "err_attrs":
                    n.ErrAttrs = Map(v, x => x.GetInt32());
                    break;
            }
        }
        return n;
    }
}
