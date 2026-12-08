// Port of pkg/gvx/tuning/tuning.go and registry.go.

using System.Globalization;
using System.Text;
using System.Text.Json;
using Gvx.Runsc;

namespace Gvx.Tuning;

/// <summary>The type of a tunable (Go <c>tuning.Kind</c>).</summary>
public enum Kind : long
{
    /// <summary>A plain count.</summary>
    Int = 1,

    /// <summary>A time span; the text form is a Go duration such as "250ms".</summary>
    Duration,

    /// <summary>A byte count; the text form accepts a binary suffix such as "64MiB".</summary>
    Size,
}

/// <summary>Methods of <see cref="Kind"/>.</summary>
public static class KindExtensions
{
    /// <summary>The name of the kind in the documentation table.</summary>
    public static string String(this Kind k) => k switch
    {
        Kind.Int => "int",
        Kind.Duration => "duration",
        Kind.Size => "size",
        _ => "invalid",
    };
}

/// <summary>
/// One tunable (Go <c>tuning.Entry</c>). Default, Min, and Max use the unit of
/// the kind: the count, nanoseconds, or bytes.
/// </summary>
public sealed record Entry(string Name, Kind Kind, long Default, long Min, long Max, string Unit, string Doc, bool Mutable)
{
    /// <summary>The text form of a value of this entry; Set accepts it.</summary>
    public string Format(long n) => Kind switch
    {
        Kind.Duration => Tuning.FormatDuration(n),
        Kind.Size => Tuning.FormatSize(n),
        _ => n.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>The default in text form.</summary>
    public string DefaultText() => Format(Default);

    /// <summary>The range as "min to max".</summary>
    public string RangeText() => Format(Min) + " to " + Format(Max);
}

/// <summary>The typed handle of an Int tunable.</summary>
public readonly record struct IntKey(int Slot);

/// <summary>The typed handle of a Duration tunable.</summary>
public readonly record struct DurationKey(int Slot);

/// <summary>The typed handle of a Size tunable.</summary>
public readonly record struct SizeKey(int Slot);

/// <summary>An invalid tunable setting, with Go's message.</summary>
public sealed class TuningException(string message) : Exception(message);

/// <summary>
/// The settings of one sandbox (Go <c>tuning.Values</c>). The default value
/// holds the defaults. Values is immutable: Set and the With methods return
/// a copy, and throw on an error, leaving the original unchanged.
/// </summary>
public readonly struct Values
{
    private readonly Dictionary<string, long>? _set;

    private Values(Dictionary<string, long> set) => _set = set;

    private long Get(int slot)
    {
        Entry e = Tuning.Registry[slot];
        return _set is not null && _set.TryGetValue(e.Name, out long n) ? n : e.Default;
    }

    /// <summary>The value of an Int tunable.</summary>
    public long Int(IntKey k) => Get(k.Slot);

    /// <summary>The value of a Duration tunable in nanoseconds.</summary>
    public long Duration(DurationKey k) => Get(k.Slot);

    /// <summary>The value of a Size tunable in bytes.</summary>
    public long Size(SizeKey k) => Get(k.Slot);

    /// <summary>The value of a tunable in the unit of its entry; false for an unknown name.</summary>
    public bool TryGet(string name, out long value)
    {
        if (!Tuning.Index.TryGetValue(name, out int i))
        {
            value = 0;
            return false;
        }
        value = Get(i);
        return true;
    }

    /// <summary>Reports whether v sets any tunable whose key starts with prefix.</summary>
    public bool HasPrefix(string prefix) => _set is not null && _set.Keys.Any(k => k.StartsWith(prefix, StringComparison.Ordinal));

    /// <summary>
    /// Returns a copy with the named tunable set to the value of text. Throws
    /// for an unknown name, a text that does not parse, or a value out of range.
    /// </summary>
    public Values Set(string name, string text)
    {
        if (!Tuning.Index.TryGetValue(name, out int i))
        {
            throw new TuningException($"tuning: unknown key {GoStrconv.Quote(name)}");
        }
        Entry e = Tuning.Registry[i];
        long n;
        try
        {
            n = Tuning.ParseValue(e, text);
        }
        catch (TuningException err)
        {
            throw new TuningException($"tuning: {name}: {err.Message}");
        }
        return Store(e, n);
    }

    /// <summary>Returns a copy with an Int tunable set; throws when out of range.</summary>
    public Values WithInt(IntKey k, long n) => Store(Tuning.Registry[k.Slot], n);

    /// <summary>Returns a copy with a Duration tunable set, in nanoseconds.</summary>
    public Values WithDuration(DurationKey k, long d) => Store(Tuning.Registry[k.Slot], d);

    /// <summary>Returns a copy with a Size tunable set, in bytes.</summary>
    public Values WithSize(SizeKey k, long bytes) => Store(Tuning.Registry[k.Slot], bytes);

    private Values Store(Entry e, long n)
    {
        if (n < e.Min || n > e.Max)
        {
            throw new TuningException($"tuning: {e.Name}: {e.Format(n)} is outside the range {e.Format(e.Min)} to {e.Format(e.Max)}");
        }
        var set = _set is null ? new Dictionary<string, long>(StringComparer.Ordinal) : new Dictionary<string, long>(_set, StringComparer.Ordinal);
        set[e.Name] = n;
        return new Values(set);
    }
}

/// <summary>
/// The one registry of host-side tunables of gvx (Go package <c>tuning</c>).
/// Every entry has a dotted name, a kind, a default, a range, a unit, and a
/// description. Linux limits do not belong here.
/// </summary>
public static class Tuning
{
    private const long Kib = 1L << 10;
    private const long Mib = 1L << 20;
    private const long Gib = 1L << 30;
    private const long Tib = 1L << 40;
    private const long Us = 1_000;
    private const long Ms = 1_000_000;
    private const long Sec = 1_000_000_000;
    private const long Min = 60 * Sec;
    private const long Hour = 60 * Min;

    // The registry fields come first: the key fields below fill them while
    // the class initializes, in declaration order, as Go's package init does.
    internal static readonly List<Entry> Registry = [];
    internal static readonly Dictionary<string, int> Index = new(StringComparer.Ordinal);

    private static int Define(Entry e)
    {
        if (e.Name.Length == 0 || e.Doc.Length == 0 || e.Unit.Length == 0)
        {
            throw new InvalidOperationException("tuning: an entry needs a name, a unit, and a description: " + e.Name);
        }
        if (Index.ContainsKey(e.Name))
        {
            throw new InvalidOperationException("tuning: duplicate key " + e.Name);
        }
        if (e.Min > e.Max || e.Default < e.Min || e.Default > e.Max)
        {
            throw new InvalidOperationException("tuning: default or range of " + e.Name + " is inconsistent");
        }
        Registry.Add(e);
        Index[e.Name] = Registry.Count - 1;
        return Registry.Count - 1;
    }

    private static IntKey DefineInt(string name, long def, long lo, long hi, string unit, string doc) =>
        new(Define(new Entry(name, Kind.Int, def, lo, hi, unit, doc, false)));

    private static DurationKey DefineDuration(string name, long def, long lo, long hi, string doc) =>
        new(Define(new Entry(name, Kind.Duration, def, lo, hi, "time", doc, false)));

    private static DurationKey DefineMutableDuration(string name, long def, long lo, long hi, string doc) =>
        new(Define(new Entry(name, Kind.Duration, def, lo, hi, "time", doc, true)));

    private static SizeKey DefineSize(string name, long def, long lo, long hi, string doc) =>
        new(Define(new Entry(name, Kind.Size, def, lo, hi, "bytes", doc, false)));

    /// <summary>NATMTU is the MTU of eth0 in the network mode "nat". The guest can change it with "ip link set dev eth0 mtu N".</summary>
    public static readonly IntKey NATMTU = DefineInt("net.nat.mtu", 1500, 68, 65535, "bytes", "MTU of eth0 in the nat network mode at the start of the guest.");

    /// <summary>NATUDPSessions is the number of NAT UDP sessions that live at once.</summary>
    public static readonly IntKey NATUDPSessions = DefineInt("net.nat.udp_sessions", 512, 1, (1L << 20), "sessions", "Number of guest UDP flows that the NAT relays at once; a new flow ends the oldest one.");

    /// <summary>UDPIdleTimeout ends a UDP session without traffic.</summary>
    public static readonly DurationKey UDPIdleTimeout = DefineMutableDuration("net.udp.idle_timeout", 30*Sec, 10*Ms, 24*Hour, "Time without a datagram in either direction after which the NAT or a published UDP port ends a session.");

    /// <summary>NATDialTimeout bounds a host connection that the NAT opens.</summary>
    public static readonly DurationKey NATDialTimeout = DefineMutableDuration("net.nat.dial_timeout", 10*Sec, 100*Ms, 10*Min, "Time that the NAT waits for a host TCP connection before it refuses the guest connection.");

    /// <summary>NATSynBacklog is the number of guest TCP connections that wait for a host dial.</summary>
    public static readonly IntKey NATSynBacklog = DefineInt("net.nat.syn_backlog", 1024, 1, (1L << 20), "connections", "Number of guest TCP connection requests that the NAT holds while it dials the host.");

    /// <summary>DNSTimeout bounds a request of the guest to the DNS relay.</summary>
    public static readonly DurationKey DNSTimeout = DefineMutableDuration("net.dns.timeout", 4*Sec, 100*Ms, Min, "Time that the DNS relay at 10.0.2.3 waits for a guest query, a host lookup, and a reply.");

    /// <summary>DNSUpstreamTimeout bounds one exchange with one host DNS server.</summary>
    public static readonly DurationKey DNSUpstreamTimeout = DefineMutableDuration("net.dns.upstream_timeout", 2*Sec, 100*Ms, Min, "Time that one exchange of the DNS relay with one host DNS server may take.");

    /// <summary>ForwardUDPSessions is the number of client sessions of one published UDP port.</summary>
    public static readonly IntKey ForwardUDPSessions = DefineInt("net.forward.udp_sessions", 1024, 1, (1L << 20), "sessions", "Number of host client sessions that one published UDP port relays at once.");

    /// <summary>ForwardGuestDialWindow bounds the wait of a published TCP port for the guest listener.</summary>
    public static readonly DurationKey ForwardGuestDialWindow = DefineMutableDuration("net.forward.guest_dial_window", 3*Sec, 10*Ms, 10*Min, "Time that a published TCP port waits for the guest to listen before it closes the host client.");

    /// <summary>ForwardGuestDialInterval is the pause between two dials of the guest listener.</summary>
    public static readonly DurationKey ForwardGuestDialInterval = DefineDuration("net.forward.guest_dial_interval", 15*Ms, Ms, 10*Sec, "Pause between two attempts of a published TCP port to reach the guest listener.");

    /// <summary>ForwardMaxPortRange is the largest port range of one publish specification.</summary>
    public static readonly IntKey ForwardMaxPortRange = DefineInt("net.forward.max_port_range", 1024, 1, 65535, "ports", "Largest number of ports in one range of a publish specification, such as 30000-32767.");

    /// <summary>ForwardMaxDynamicPorts bounds how many loopback listeners --auto-publish opens at once.</summary>
    public static readonly IntKey ForwardMaxDynamicPorts = DefineInt("net.forward.max_dynamic_ports", 64, 1, 256, "ports", "Largest number of host loopback ports that auto-publish opens at once.");

    /// <summary>ForwardDynamicPollInterval sets how often --auto-publish inspects guest listeners and NAT rules.</summary>
    public static readonly DurationKey ForwardDynamicPollInterval = DefineMutableDuration("net.forward.dynamic_poll_interval", 200*Ms, 20*Ms, 10*Sec, "Pause between two scans of guest listeners and iptables NAT rules when auto-publish is on.");

    /// <summary>WGQueueLength is the length of the packet queue of eth0 in the network mode "wg".</summary>
    public static readonly IntKey WGQueueLength = DefineInt("net.wg.queue_length", 512, 1, (1L << 20), "packets", "Number of packets that the eth0 queue holds in the wg network mode.");

    /// <summary>WGResolveTimeout bounds the lookup of the peer endpoint.</summary>
    public static readonly DurationKey WGResolveTimeout = DefineDuration("net.wg.resolve_timeout", 10*Sec, 100*Ms, 10*Min, "Time that the sandbox waits to resolve the host name of the WireGuard peer endpoint.");

    /// <summary>LinkQueueLength is the length of the packet queue of eth0 in the network mode "link".</summary>
    public static readonly IntKey LinkQueueLength = DefineInt("net.link.queue_length", 512, 16, 65536, "packets", "Number of packets that the eth0 queue holds in the link network mode.");

    /// <summary>MemoryGuardPollInterval is the poll interval of the memory limit of the sandbox.</summary>
    public static readonly DurationKey MemoryGuardPollInterval = DefineMutableDuration("memory.guard.poll_interval", 5*Ms, Ms, 10*Sec, "Time between two readings of the guest memory use when the sandbox has a memory limit.");

    /// <summary>MemoryGuardHostPollInterval is the poll interval when the limit is the host RAM.</summary>
    public static readonly DurationKey MemoryGuardHostPollInterval = DefineMutableDuration("memory.guard.host_poll_interval", 500*Ms, Ms, 10*Sec, "Time between two readings of the guest memory use when the limit is the RAM of the host.");

    /// <summary>MemoryCgroupPollInterval is the poll interval of a cgroup near its memory.max.</summary>
    public static readonly DurationKey MemoryCgroupPollInterval = DefineDuration("memory.cgroup.poll_interval", 5*Ms, Ms, 10*Sec, "Shortest time between two checks of memory.max while a cgroup uses half of its limit.");

    /// <summary>MemoryCgroupIdlePollInterval is the poll interval of cgroups far from memory.max.</summary>
    public static readonly DurationKey MemoryCgroupIdlePollInterval = DefineDuration("memory.cgroup.idle_poll_interval", 25*Ms, Ms, 10*Sec, "Time between two checks of memory.max while every limited cgroup uses less than half of its limit.");

    /// <summary>MemoryCgroupScanRatio limits the CPU share of the memory.max checks.</summary>
    public static readonly IntKey MemoryCgroupScanRatio = DefineInt("memory.cgroup.scan_ratio", 4, 1, 1000, "ratio", "The checks of memory.max use at most one over this number of a CPU.");

    /// <summary>KernelLogBufLen is the size of the ring of the kernel log.</summary>
    public static readonly SizeKey KernelLogBufLen = DefineSize("kernel.log_buf_len", 128*Kib, 4*Kib, 2*Gib, "Size of the guest kernel log ring that /dev/kmsg and dmesg read, rounded up to a power of two.");

    /// <summary>OCIMaxJSONBytes bounds each index, manifest, and config body.</summary>
    public static readonly SizeKey OCIMaxJSONBytes = DefineSize("oci.max_json_bytes", 8*Mib, 64*Kib, Gib, "Largest index, manifest, or config body that a pull accepts.");

    /// <summary>OCIMaxBlobBytes bounds one compressed layer.</summary>
    public static readonly SizeKey OCIMaxBlobBytes = DefineSize("oci.max_blob_bytes", 32*Gib, Mib, Tib, "Largest compressed layer that a pull accepts.");

    /// <summary>OCIMaxLayerBytes bounds the decompressed tar stream of one layer.</summary>
    public static readonly SizeKey OCIMaxLayerBytes = DefineSize("oci.max_layer_bytes", 64*Gib, Mib, Tib, "Largest decompressed tar stream of one layer.");

    /// <summary>OCIMaxImageBytes bounds the decompressed layers of one image.</summary>
    public static readonly SizeKey OCIMaxImageBytes = DefineSize("oci.max_image_bytes", 128*Gib, Mib, Tib, "Largest sum of the decompressed layers of one image.");

    /// <summary>OCIMaxEntryBytes bounds one regular file in a layer.</summary>
    public static readonly SizeKey OCIMaxEntryBytes = DefineSize("oci.max_entry_bytes", 32*Gib, Kib, Tib, "Largest regular file in a layer.");

    /// <summary>OCIMaxEntries bounds the tar entries of one layer.</summary>
    public static readonly IntKey OCIMaxEntries = DefineInt("oci.max_entries", 2_000_000, 1, (1L << 40), "entries", "Largest number of tar entries in one layer.");

    /// <summary>OCIMaxArchiveEntries bounds the members of an image archive.</summary>
    public static readonly IntKey OCIMaxArchiveEntries = DefineInt("oci.max_archive_entries", 1_000_000, 1, (1L << 40), "entries", "Largest number of members in an image archive.");

    /// <summary>OCIMaxZstdWindowBytes bounds the zstd window, and so the decoder memory.</summary>
    public static readonly SizeKey OCIMaxZstdWindowBytes = DefineSize("oci.max_zstd_window_bytes", 128*Mib, Mib, 16*Gib, "Largest zstd window that a layer may ask for; the decoder allocates this much memory.");

    /// <summary>OCIRegistryIdleTimeout ends a registry request without data.</summary>
    public static readonly DurationKey OCIRegistryIdleTimeout = DefineDuration("oci.registry_idle_timeout", Min, Sec, 24*Hour, "Time that a registry request may go without data before the pull fails.");

    /// <summary>FSImageVolumeMaxCount bounds the number of image-declared volumes mounted at boot.</summary>
    public static readonly IntKey FSImageVolumeMaxCount = DefineInt("fs.image_volume.max_count", 64, 1, 1024, "volumes", "Largest number of Config.Volumes paths from an OCI image auto-mounted as tmpfs at boot.");

    /// <summary>FSImageVolumeMaxCopyBytes bounds initial bytes seeded into auto-mounted image volumes.</summary>
    public static readonly SizeKey FSImageVolumeMaxCopyBytes = DefineSize("fs.image_volume.max_copy_bytes", 512*Mib, Kib, 64*Gib, "Largest total byte size copied from image layers into auto-mounted OCI volumes at boot (capped at half of --memory when smaller).");

    /// <summary>FSImageVolumeMaxCopyEntries bounds initial entries seeded into auto-mounted image volumes.</summary>
    public static readonly IntKey FSImageVolumeMaxCopyEntries = DefineInt("fs.image_volume.max_copy_entries", 100_000, 1, 10_000_000, "entries", "Largest total entry count copied from image layers into auto-mounted OCI volumes at boot.");

    /// <summary>ControlMaxConnections bounds concurrent connections on the control socket.</summary>
    public static readonly IntKey ControlMaxConnections = DefineInt("control.max_connections", 64, 1, 1024, "connections", "Largest number of concurrent client connections accepted on the control socket.");

    /// <summary>ControlMaxExecSessions bounds concurrent exec sessions in one sandbox.</summary>
    public static readonly IntKey ControlMaxExecSessions = DefineInt("control.max_exec_sessions", 32, 1, 512, "sessions", "Largest number of concurrent exec sessions running in one sandbox.");

    /// <summary>ControlHandshakeTimeout bounds the control protocol handshake and auth exchange.</summary>
    public static readonly DurationKey ControlHandshakeTimeout = DefineDuration("control.handshake_timeout", 10*Sec, 100*Ms, 5*Min, "Time allowed for a control client to complete the initial handshake.");

    /// <summary>ControlMaxFrameBytes bounds one payload frame on the control socket.</summary>
    public static readonly SizeKey ControlMaxFrameBytes = DefineSize("control.max_frame_bytes", 256*Kib, 16*Kib, 4*Mib, "Largest payload frame accepted on the control socket.");

    /// <summary>Reports whether name is a known tunable that accepts live updates.</summary>
    public static bool IsMutable(string name) => Index.TryGetValue(name, out int i) && Registry[i].Mutable;

    /// <summary>A copy of the registry in table order.</summary>
    public static Entry[] Entries() => [.. Registry];

    /// <summary>Returns the entry of a name.</summary>
    public static bool TryLookup(string name, out Entry? entry)
    {
        if (!Index.TryGetValue(name, out int i))
        {
            entry = null;
            return false;
        }
        entry = Registry[i];
        return true;
    }

    /// <summary>
    /// Builds Values from name and text pairs. err names every bad pair, in
    /// name order, one per line as Go's errors.Join does; the result holds
    /// the pairs that were good.
    /// </summary>
    public static Values Parse(IReadOnlyDictionary<string, string> assignments, out TuningException? err)
    {
        Values v = default;
        var errs = new List<string>();
        foreach (string name in assignments.Keys.OrderBy(k => Encoding.UTF8.GetBytes(k), ByteOrder.Instance))
        {
            try
            {
                v = v.Set(name, assignments[name]);
            }
            catch (TuningException e)
            {
                errs.Add(e.Message);
            }
        }
        err = errs.Count > 0 ? new TuningException(string.Join("\n", errs)) : null;
        return v;
    }

    /// <summary>
    /// Builds Values from a JSON object of names and values. A value is a
    /// string in the text form of the entry, or a number.
    /// </summary>
    public static Values ParseJSON(ReadOnlySpan<byte> data, out TuningException? err)
    {
        Dictionary<string, (bool Ok, string Text)>? raw;
        err = null;
        try
        {
            int end = FirstValueEnd(data);
            var reader = new Utf8JsonReader(data[..end]);
            raw = ReadObject(ref reader);
            if (data[end..].IndexOfAnyExcept(" \t\r\n"u8) >= 0)
            {
                err = new TuningException("tuning: unexpected data after the JSON object");
                return default;
            }
        }
        catch (JsonException e)
        {
            err = new TuningException($"tuning: want a JSON object of key and value pairs: {e.Message}");
            return default;
        }
        var text = new Dictionary<string, string>(StringComparer.Ordinal);
        var errs = new List<string>();
        if (raw is not null)
        {
            foreach (string name in raw.Keys.OrderBy(k => Encoding.UTF8.GetBytes(k), ByteOrder.Instance))
            {
                (bool ok, string t) = raw[name];
                if (ok)
                {
                    text[name] = t;
                }
                else
                {
                    errs.Add($"tuning: {name}: want a string or a number");
                }
            }
        }
        if (errs.Count > 0)
        {
            err = new TuningException(string.Join("\n", errs));
            return default;
        }
        return Parse(text, out err);
    }

    /// <summary>
    /// Returns the end of the first JSON value. Throws with Go's "EOF" for no
    /// value and "unexpected EOF" for a value cut short; other syntax errors
    /// carry the .NET reader's text.
    /// </summary>
    private static int FirstValueEnd(ReadOnlySpan<byte> data)
    {
        if (data.IndexOfAnyExcept(" \t\r\n"u8) < 0)
        {
            throw new JsonException("EOF");
        }
        var r = new Utf8JsonReader(data, isFinalBlock: false, default);
        while (true)
        {
            if (!r.Read())
            {
                // The input ended inside a value, or after a bare number that
                // only the final block can complete.
                var f = new Utf8JsonReader(data, new JsonReaderOptions { AllowMultipleValues = true });
                try
                {
                    f.Read();
                    f.Skip();
                    return (int)f.BytesConsumed;
                }
                catch (JsonException)
                {
                    throw new JsonException("unexpected EOF");
                }
            }
            if (r.CurrentDepth == 0 && r.TokenType is not (JsonTokenType.StartObject or JsonTokenType.StartArray or JsonTokenType.PropertyName))
            {
                return (int)r.BytesConsumed;
            }
        }
    }

    /// <summary>Reads one JSON value that must be an object or null; later duplicate names win.</summary>
    private static Dictionary<string, (bool Ok, string Text)>? ReadObject(ref Utf8JsonReader r)
    {
        r.Read();
        switch (r.TokenType)
        {
            case JsonTokenType.Null:
                return null;
            case JsonTokenType.StartObject:
                break;
            default:
                string kind = r.TokenType switch
                {
                    JsonTokenType.StartArray => "array",
                    JsonTokenType.String => "string",
                    JsonTokenType.Number => "number",
                    _ => "bool",
                };
                throw new JsonException($"json: cannot unmarshal {kind} into Go value of type map[string]interface {{}}");
        }
        var m = new Dictionary<string, (bool, string)>(StringComparer.Ordinal);
        while (r.Read() && r.TokenType != JsonTokenType.EndObject)
        {
            string name = r.GetString()!;
            r.Read();
            switch (r.TokenType)
            {
                case JsonTokenType.String:
                    m[name] = (true, r.GetString()!);
                    break;
                case JsonTokenType.Number:
                    m[name] = (true, Encoding.UTF8.GetString(r.ValueSpan));
                    break;
                default:
                    r.Skip();
                    m[name] = (false, "");
                    break;
            }
        }
        return m;
    }

    internal static long ParseValue(Entry e, string text)
    {
        text = GoTrimSpace(text);
        switch (e.Kind)
        {
            case Kind.Int:
                try
                {
                    return GoStrconv.ParseInt(text, 10);
                }
                catch (GoNumError err) when (err.IsRange)
                {
                    throw new TuningException($"{GoStrconv.Quote(text)} is too large");
                }
                catch (GoNumError)
                {
                    throw new TuningException($"{GoStrconv.Quote(text)} is not an integer");
                }
            case Kind.Duration:
                if (!GoTime.TryParseDuration(text, out long d, out _))
                {
                    throw new TuningException($"{GoStrconv.Quote(text)} is not a duration such as 250ms or 30s");
                }
                return d;
            case Kind.Size:
                return ParseSize(text);
        }
        throw new TuningException("invalid kind");
    }

    private static readonly Dictionary<string, long> s_sizeUnits = new(StringComparer.Ordinal)
    {
        [""] = 1, ["b"] = 1,
        ["k"] = Kib, ["kb"] = Kib, ["kib"] = Kib,
        ["m"] = Mib, ["mb"] = Mib, ["mib"] = Mib,
        ["g"] = Gib, ["gb"] = Gib, ["gib"] = Gib,
        ["t"] = Tib, ["tb"] = Tib, ["tib"] = Tib,
    };

    private static long ParseSize(string text)
    {
        string lower = text.ToLowerInvariant();
        int split = lower.AsSpan().IndexOfAnyExceptInRange('0', '9');
        string num = lower, unit = "";
        if (split >= 0)
        {
            num = lower[..split];
            unit = lower[split..];
        }
        if (!s_sizeUnits.TryGetValue(unit, out long mult))
        {
            throw new TuningException($"{GoStrconv.Quote(text)} has an unknown unit {GoStrconv.Quote(unit)}: use b, k, m, g, or t");
        }
        long n;
        try
        {
            n = GoStrconv.ParseInt(num, 10);
        }
        catch (GoNumError err) when (err.IsRange)
        {
            throw new TuningException($"{GoStrconv.Quote(text)} is too large");
        }
        catch (GoNumError)
        {
            throw new TuningException($"{GoStrconv.Quote(text)} is not a size such as 4096 or 64MiB");
        }
        if (n < 0)
        {
            throw new TuningException($"{GoStrconv.Quote(text)} is not a size such as 4096 or 64MiB");
        }
        if (n > long.MaxValue / mult)
        {
            throw new TuningException($"{GoStrconv.Quote(text)} is too large");
        }
        return n * mult;
    }

    internal static string FormatDuration(long d)
    {
        string s = new Time.Duration(d).ToString();
        if (s.EndsWith("m0s", StringComparison.Ordinal))
        {
            s = s[..^2];
        }
        if (s.EndsWith("h0m", StringComparison.Ordinal))
        {
            s = s[..^2];
        }
        return s;
    }

    internal static string FormatSize(long n)
    {
        foreach ((string suffix, int shift) in (ReadOnlySpan<(string, int)>)[("TiB", 40), ("GiB", 30), ("MiB", 20), ("KiB", 10)])
        {
            if (n >= 1L << shift && n % (1L << shift) == 0)
            {
                return (n >> shift).ToString(CultureInfo.InvariantCulture) + suffix;
            }
        }
        return n.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>The registry table for docs/tunables.md.</summary>
    public static string MarkdownTable()
    {
        var b = new StringBuilder();
        b.Append("| Key | Type | Default | Range | Unit | Description |\n");
        b.Append("| :--- | :--- | ---: | :--- | :--- | :--- |\n");
        foreach (Entry e in Registry)
        {
            b.Append($"| `{e.Name}` | {e.Kind.String()} | {e.DefaultText()} | {e.RangeText()} | {e.Unit} | {e.Doc} |\n");
        }
        return b.ToString();
    }

    // unicode.IsSpace: ASCII spaces, NEL, NBSP, and the Zs, Zl, and Zp runes.
    private static readonly char[] s_spaces = Array.ConvertAll(
        new int[] { 0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
            0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000 },
        c => (char)c);

    private static string GoTrimSpace(string s) => s.Trim(s_spaces);

    private sealed class ByteOrder : IComparer<byte[]>
    {
        public static readonly ByteOrder Instance = new();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }
}
