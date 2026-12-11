// Port of runsc/boot/sentryapi/network.go: link and route configuration
// sent to Network.CreateLinksAndRoutes.
//
// net.IP fields are byte arrays that encode as text; net.IPMask and
// net.HardwareAddr are plain byte slices, which encoding/json writes as
// base64, as System.Text.Json does.

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>An IP network (Go: net.IPNet).</summary>
public sealed class IPNet
{
    [JsonConverter(typeof(NetIPJsonConverter))]
    public byte[]? IP { get; set; }

    public byte[]? Mask { get; set; }
}

/// <summary>A route in the network stack (Go: Route).</summary>
public sealed class Route
{
    public IPNet Destination { get; set; } = new();

    [JsonConverter(typeof(NetIPJsonConverter))]
    public byte[]? Gateway { get; set; }

    public uint MTU { get; set; }

    /// <summary>Reports whether the route is unset (Go: Empty).</summary>
    public bool Empty() => Destination.IP is null && Destination.Mask is null && Gateway is null;
}

/// <summary>A catch-all route to the default gateway (Go: DefaultRoute).</summary>
public sealed class DefaultRoute
{
    public Route Route { get; set; } = new();

    public string Name { get; set; } = "";
}

/// <summary>An ARP or NDP neighbor entry (Go: Neighbor).</summary>
public sealed class Neighbor
{
    [JsonConverter(typeof(NetIPJsonConverter))]
    public byte[]? IP { get; set; }

    public byte[]? HardwareAddr { get; set; }
}

/// <summary>An address with its subnet prefix length (Go: IPWithPrefix).</summary>
public sealed class IPWithPrefix
{
    /// <summary>The network address.</summary>
    [JsonConverter(typeof(NetIPJsonConverter))]
    public byte[]? Address { get; set; }

    /// <summary>The subnet prefix length.</summary>
    public long PrefixLen { get; set; }

    /// <summary>"address/prefix" (Go: String).</summary>
    public override string ToString() => $"{Sentryapi.IPFormat(Address)}/{PrefixLen.ToString(CultureInfo.InvariantCulture)}";
}

/// <summary>An fd-based link (Go: FDBasedLink).</summary>
public sealed class FDBasedLink
{
    public string Name { get; set; } = "";

    public long InterfaceIndex { get; set; }

    public long MTU { get; set; }

    public bool Multicast { get; set; }

    public IPWithPrefix[]? Addresses { get; set; }

    public Route[]? Routes { get; set; }

    public uint GSOMaxSize { get; set; }

    public bool GVisorGSOEnabled { get; set; }

    public bool GVisorGRO { get; set; }

    public bool TXChecksumOffload { get; set; }

    public bool RXChecksumOffload { get; set; }

    public byte[]? LinkAddress { get; set; }

    public QueueingDiscipline QDisc { get; set; }

    public ulong TBFRate { get; set; }

    public uint TBFBurst { get; set; }

    public Neighbor[]? Neighbors { get; set; }

    /// <summary>How many underlying FDs make up the endpoint.</summary>
    public long NumChannels { get; set; }

    /// <summary>How many threads handle packets on each channel.</summary>
    public long ProcessorsPerChannel { get; set; }

    /// <summary>Whether each FD is a packet socket.</summary>
    public bool[]? IsPacket { get; set; }

    /// <summary>getsockname and setsockopt(PACKET_FANOUT) already ran on the host FDs.</summary>
    public bool PreConfigured { get; set; }

    /// <summary>
    /// The link is a SOCK_SEQPACKET socket to an external network proxy
    /// carrying bare IP packets, with no L2 neighbor table.
    /// </summary>
    public bool IsProxy { get; set; }
}

/// <summary>Which process binds the AF_XDP socket (Go: BindOpt).</summary>
public enum BindOpt : long
{
    /// <summary>The sentry calls bind.</summary>
    BindSentry,

    /// <summary>runsc calls bind.</summary>
    BindRunsc,
}

/// <summary>An XDP link (Go: XDPLink).</summary>
public sealed class XDPLink
{
    public string Name { get; set; } = "";

    public long InterfaceIndex { get; set; }

    public long MTU { get; set; }

    public bool Multicast { get; set; }

    public IPWithPrefix[]? Addresses { get; set; }

    public Route[]? Routes { get; set; }

    public bool TXChecksumOffload { get; set; }

    public bool RXChecksumOffload { get; set; }

    public byte[]? LinkAddress { get; set; }

    public QueueingDiscipline QDisc { get; set; }

    public ulong TBFRate { get; set; }

    public uint TBFBurst { get; set; }

    public Neighbor[]? Neighbors { get; set; }

    public bool GVisorGRO { get; set; }

    public BindOpt Bind { get; set; }

    /// <summary>How many underlying FDs make up the endpoint.</summary>
    public long NumChannels { get; set; }
}

/// <summary>A loopback link (Go: LoopbackLink).</summary>
public sealed class LoopbackLink
{
    public string Name { get; set; } = "";

    public bool Multicast { get; set; }

    public IPWithPrefix[]? Addresses { get; set; }

    public Route[]? Routes { get; set; }

    public bool GVisorGRO { get; set; }
}

/// <summary>Arguments to CreateLinksAndRoutes (Go: CreateLinksAndRoutesArgs).</summary>
public sealed class CreateLinksAndRoutesArgs : UrpcFilePayload
{
    public LoopbackLink[]? LoopbackLinks { get; set; }

    public FDBasedLink[]? FDBasedLinks { get; set; }

    public XDPLink[]? XDPLinks { get; set; }

    public DefaultRoute Defaultv4Gateway { get; set; } = new();

    public DefaultRoute Defaultv6Gateway { get; set; } = new();

    /// <summary>Files also hold a PCAP log file.</summary>
    public bool PCAP { get; set; }

    public bool LogPackets { get; set; }

    /// <summary>Files also hold an iptables NAT ruleset.</summary>
    public bool NATBlob { get; set; }

    public bool PauseExternalNetworking { get; set; }

    public bool AllowConnectedOnSave { get; set; }

    /// <summary>IPv4 loopback packets are accepted on the UDS proxy link.</summary>
    public bool AllowExternalLoopbackTraffic { get; set; }

    public bool IsRestore { get; set; }
}

/// <summary>Arguments to InitPluginStack (Go: InitPluginStackArgs).</summary>
public sealed class InitPluginStackArgs : UrpcFilePayload
{
    public string InitStr { get; set; } = "";
}

/// <summary>map[string]uint64 with Go's sorted keys; null for a nil map.</summary>
public sealed class SortedUlongMapJsonConverter : JsonConverter<Dictionary<string, ulong>>
{
    public override bool HandleNull => true;

    public override Dictionary<string, ulong>? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        var m = new Dictionary<string, ulong>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            string k = reader.GetString()!;
            reader.Read();
            m[k] = reader.TokenType == JsonTokenType.Null ? 0 : reader.GetUInt64();
        }
        return m;
    }

    public override void Write(Utf8JsonWriter writer, Dictionary<string, ulong>? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
            return;
        }
        string[] keys = [.. value.Keys];
        Array.Sort(keys, StringComparer.Ordinal);
        writer.WriteStartObject();
        foreach (string k in keys)
        {
            writer.WriteNumber(k, value[k]);
        }
        writer.WriteEndObject();
    }
}
