// Port of the publish specification parsers of pkg/netbackend/port_forwarder.go:
// ValidateGuestUnixSocketPath, ParsePortForwardSpecs, ParsePortForwardSpec,
// ParsePortForwardRule, and the package constants they use.

using System.Text;
using Gvx.Errors;
using Gvx.Tuning;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Netbackend;

/// <summary>A host-to-guest port or Unix socket mapping (Go: PortForwardRule).</summary>
public record struct PortForwardRule(
    string Proto = "",
    string HostIP = "",
    ushort HostPort = 0,
    string GuestIP = "",
    ushort GuestPort = 0,
    string HostSocket = "",
    string GuestSocket = "");

/// <summary>An active rule and its origin: "static", "auto", or "dynamic" (Go: BoundPortRule).</summary>
public record struct BoundPortRule(PortForwardRule Rule, string Source);

/// <summary>Package-level values and parsers of pkg/netbackend.</summary>
public static partial class Netbackend
{
    /// <summary>The network mode of the Go net NAT and port forwarder (-net=nat).</summary>
    public const string ModeNAT = "nat";

    /// <summary>The network mode of the in-memory WireGuard endpoint (-net=wg).</summary>
    public const string ModeWireGuard = "wg";

    /// <summary>The NIC ID of the guest loopback interface.</summary>
    public const int LoopbackNICID = 1;

    /// <summary>The NIC ID of the guest eth0 interface.</summary>
    public const int Eth0NICID = 2;

    /// <summary>The guest's IPv4 address on eth0.</summary>
    public const string DefaultGuestIPv4 = "10.0.2.15";

    /// <summary>The address at which the guest reaches the host.</summary>
    public const string HostGatewayIPv4 = "10.0.2.2";

    /// <summary>The address of the virtual DNS relay.</summary>
    public const string HostDNSIPv4 = "10.0.2.3";

    /// <summary>The guest name of LoopbackNICID.</summary>
    public const string LoopbackNICName = "lo";

    /// <summary>The guest name of Eth0NICID.</summary>
    public const string Eth0NICName = "eth0";

    /// <summary>The largest MTU that the guest can set on eth0.</summary>
    public const int MaxLinkMTU = 65535;

    /// <summary>PortSource values.</summary>
    public const string PortSourceStatic = "static", PortSourceAuto = "auto", PortSourceDynamic = "dynamic";

    /// <summary>ErrStaticRuleRequiresForce.</summary>
    public static readonly GoError ErrStaticRuleRequiresForce = new("netbackend: removing a static port rule requires force");

    /// <summary>ErrPortRuleExists.</summary>
    public static readonly GoError ErrPortRuleExists = new("netbackend: port forward rule already exists");

    /// <summary>ErrPortRuleNotFound.</summary>
    public static readonly GoError ErrPortRuleNotFound = new("netbackend: port forward rule not found");

    /// <summary>ErrDynamicPortLimit.</summary>
    public static readonly GoError ErrDynamicPortLimit = new("netbackend: dynamic port limit reached");

    /// <summary>ErrGuestUnixUnavailable.</summary>
    public static readonly GoError ErrGuestUnixUnavailable = new("netbackend: guest Unix socket dialer unavailable");

    private const int MaxGuestUnixSocketPathLen = 107;
    private const string UnixSocketPrefix = "unix:";
    private const string GuestUnixSocketMarker = ":unix:";

    private static int Len(string s) => Encoding.UTF8.GetByteCount(s);

    private static string Q(string s) => GoText.Quote(s);

    // Go's strings.TrimSpace for the ASCII and Unicode spaces it trims.
    private static string TrimSpace(string s) => s.Trim();

    /// <summary>Validates a clean absolute Linux Unix socket path inside the guest VFS.</summary>
    public static GoError? ValidateGuestUnixSocketPath(string p)
    {
        if (p.Length == 0)
        {
            return new GoError("guest Unix socket path must not be empty");
        }
        if (!p.StartsWith('/'))
        {
            return new GoError("guest Unix socket path must be absolute");
        }
        if (p.Contains('\0'))
        {
            return new GoError("guest Unix socket path must not contain NUL bytes");
        }
        if (GoPath.Clean(p) != p)
        {
            return new GoError("guest Unix socket path must be clean (no trailing slash, empty element, or dot element)");
        }
        if (p == "/")
        {
            return new GoError("guest Unix socket path must not be /");
        }
        if (Len(p) > MaxGuestUnixSocketPathLen)
        {
            return new GoError($"guest Unix socket path length {Len(p)} exceeds Linux sun_path limit {MaxGuestUnixSocketPathLen}");
        }
        return null;
    }

    private static GoError? ParseUint16(string s, out ulong v)
    {
        try
        {
            v = GoText.ParseUint(s, 10, 16);
            return null;
        }
        catch (GoNumError e)
        {
            v = 0;
            return new GoError(e.Message);
        }
    }

    /// <summary>
    /// Parses a publish specification that can name more than one forward
    /// (ParsePortForwardSpecs): port ranges, host Unix sockets, and guest
    /// Unix sockets, besides every form of ParsePortForwardSpec.
    /// </summary>
    public static GoError? ParsePortForwardSpecs(string spec, bool allowSinglePort, bool strictBindIP, TuningValues t, out PortForwardRule[] rules)
    {
        rules = [];
        spec = TrimSpace(spec);
        PortForwardRule rule;
        GoError? err;
        if (spec.StartsWith(UnixSocketPrefix, StringComparison.Ordinal))
        {
            err = ParseUnixSocketSpec(spec, out rule);
            if (err is null)
            {
                rules = [rule];
            }
            return err;
        }
        int idx = spec.LastIndexOf(GuestUnixSocketMarker, StringComparison.Ordinal);
        if (idx >= 0)
        {
            err = ParseTCPToGuestUnixSpec(spec, idx, allowSinglePort, strictBindIP, out rule);
            if (err is null)
            {
                rules = [rule];
            }
            return err;
        }
        if (!spec.Contains('-'))
        {
            err = ParsePortForwardSpec(spec, allowSinglePort, strictBindIP, out rule);
            if (err is null)
            {
                rules = [rule];
            }
            return err;
        }

        string body = spec, proto = "";
        int slash = body.LastIndexOf('/');
        if (slash != -1)
        {
            proto = body[slash..];
            body = body[..slash];
        }
        string prefix = "", rest = body;
        if (rest.StartsWith('['))
        {
            int end = rest.IndexOf("]:", StringComparison.Ordinal);
            if (end < 0)
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)}: an IPv6 address needs brackets and a port");
            }
            prefix = rest[..(end + 1)];
            rest = rest[(end + 2)..];
        }
        string[] parts = rest.Split(':');
        if (prefix.Length == 0 && parts.Length == 3)
        {
            prefix = parts[0];
            parts = parts[1..];
        }
        string hostField = "", guestField;
        switch (parts.Length)
        {
            case 1:
                guestField = parts[0];
                break;
            case 2:
                hostField = parts[0];
                guestField = parts[1];
                break;
            default:
                return new GoError($"netbackend: invalid port forward format {Q(spec)}");
        }
        err = ParsePortRange(guestField, out ushort guestLo, out ushort guestHi);
        if (err is not null)
        {
            return new GoError($"netbackend: invalid guest port range {Q(guestField)} in {Q(spec)}: {err.Message}", err);
        }
        int count = guestHi - guestLo + 1;
        int hostLo = 0;
        if (hostField.Length != 0)
        {
            err = ParsePortRange(hostField, out ushort lo, out ushort hi);
            if (err is not null)
            {
                return new GoError($"netbackend: invalid host port range {Q(hostField)} in {Q(spec)}: {err.Message}", err);
            }
            if (hi - lo + 1 != count)
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)}: the host range and the guest range must have the same length");
            }
            hostLo = lo;
        }
        long maxRange = t.Int(Tuning.Tuning.ForwardMaxPortRange);
        if (count > maxRange)
        {
            return new GoError($"netbackend: invalid port forward {Q(spec)}: a range has at most {maxRange} ports (tunable net.forward.max_port_range)");
        }
        var list = new PortForwardRule[count];
        for (int i = 0; i < count; i++)
        {
            string guest = (guestLo + i).ToString(System.Globalization.CultureInfo.InvariantCulture);
            string host = (hostLo + i).ToString(System.Globalization.CultureInfo.InvariantCulture);
            string one;
            if (parts.Length == 1 && prefix.Length == 0)
            {
                one = guest;
            }
            else if (hostField.Length == 0)
            {
                one = prefix + "::" + guest;
            }
            else if (prefix.Length == 0)
            {
                one = host + ":" + guest;
            }
            else
            {
                one = prefix + ":" + host + ":" + guest;
            }
            err = ParsePortForwardSpec(one + proto, allowSinglePort, strictBindIP, out list[i]);
            if (err is not null)
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)}: {err.Message}", err);
            }
        }
        rules = list;
        return null;
    }

    // parsePortRange: "N" or "N-M" with 1 <= N <= M.
    private static GoError? ParsePortRange(string s, out ushort lo, out ushort hi)
    {
        lo = hi = 0;
        s = TrimSpace(s);
        int dash = s.IndexOf('-');
        string loText = dash < 0 ? s : s[..dash];
        string hiText = dash < 0 ? loText : s[(dash + 1)..];
        if (ParseUint16(TrimSpace(loText), out ulong l) is not null || l == 0)
        {
            return new GoError("want a port from 1 to 65535");
        }
        if (ParseUint16(TrimSpace(hiText), out ulong h) is not null || h < l)
        {
            return new GoError("want an ascending range of ports from 1 to 65535");
        }
        lo = (ushort)l;
        hi = (ushort)h;
        return null;
    }

    // parseUnixSocketSpec: "unix:PATH:GUESTPORT[/tcp]" and "unix:HOST_PATH:unix:GUEST_PATH".
    private static GoError? ParseUnixSocketSpec(string spec, out PortForwardRule rule)
    {
        rule = default;
        string body = spec[UnixSocketPrefix.Length..];
        int idx = body.LastIndexOf(GuestUnixSocketMarker, StringComparison.Ordinal);
        if (idx >= 0)
        {
            string hostPath = TrimSpace(body[..idx]);
            string guestPath = TrimSpace(body[(idx + GuestUnixSocketMarker.Length)..]);
            if (hostPath.Length == 0)
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)} (want unix:HOST_PATH:unix:GUEST_PATH)");
            }
            GoError? verr = ValidateGuestUnixSocketPath(guestPath);
            if (verr is not null)
            {
                return new GoError($"netbackend: invalid guest Unix socket {Q(guestPath)} in {Q(spec)}: {verr.Message}", verr);
            }
            rule = new PortForwardRule(Proto: "unix", HostSocket: hostPath, GuestSocket: guestPath);
            return null;
        }
        int slash = body.LastIndexOf('/');
        if (slash != -1 && body[slash..].IndexOfAny([':', '\\']) < 0)
        {
            if (body[(slash + 1)..].ToLowerInvariant() != "tcp")
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)}: a Unix socket forwards tcp only");
            }
            body = body[..slash];
        }
        int colon = body.LastIndexOf(':');
        if (colon <= 0)
        {
            return new GoError($"netbackend: invalid port forward {Q(spec)} (want unix:PATH:GUESTPORT or unix:HOST_PATH:unix:GUEST_PATH)");
        }
        string path = TrimSpace(body[..colon]), portText = body[(colon + 1)..];
        if (path.Length == 0)
        {
            return new GoError($"netbackend: invalid port forward {Q(spec)} (want unix:PATH:GUESTPORT or unix:HOST_PATH:unix:GUEST_PATH)");
        }
        if (ParseUint16(TrimSpace(portText), out ulong port) is not null || port == 0)
        {
            return new GoError($"netbackend: invalid guest port {Q(portText)} in {Q(spec)}");
        }
        rule = new PortForwardRule(Proto: "tcp", GuestIP: DefaultGuestIPv4, GuestPort: (ushort)port, HostSocket: path);
        return null;
    }

    private static bool IsAddr(string s, bool want6)
    {
        try
        {
            GoNetip.Addr a = GoNetip.ParseAddr(s);
            return want6 ? a.Is6 : a.Is4;
        }
        catch (GoNetipException)
        {
            return false;
        }
    }

    // parseTCPToGuestUnixSpec: "[IP:][HOST_PORT]:unix:GUEST_PATH".
    private static GoError? ParseTCPToGuestUnixSpec(string spec, int markerIdx, bool allowSinglePort, bool strictBindIP, out PortForwardRule rule)
    {
        rule = default;
        string hostSpec = TrimSpace(spec[..markerIdx]);
        string guestPath = TrimSpace(spec[(markerIdx + GuestUnixSocketMarker.Length)..]);
        GoError? verr = ValidateGuestUnixSocketPath(guestPath);
        if (verr is not null)
        {
            return new GoError($"netbackend: invalid guest Unix socket {Q(guestPath)} in {Q(spec)}: {verr.Message}", verr);
        }
        if (hostSpec.Length == 0)
        {
            return new GoError($"netbackend: invalid port forward {Q(spec)} (want [IP:]HOST_PORT:unix:GUEST_PATH)");
        }
        if (hostSpec.Contains('-'))
        {
            return new GoError($"netbackend: invalid port forward {Q(spec)}: port ranges are unsupported for guest Unix sockets");
        }
        string hostIP = "127.0.0.1";
        string rest = hostSpec;
        if (rest.StartsWith('['))
        {
            int end = rest.IndexOf(']');
            if (end < 0 || end + 1 >= rest.Length || rest[end + 1] != ':')
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)}: an IPv6 address needs brackets and a port");
            }
            hostIP = rest[1..end];
            rest = rest[(end + 2)..];
            if (!IsAddr(hostIP, want6: true))
            {
                return new GoError($"netbackend: invalid IPv6 address {Q(hostIP)} in {Q(spec)}");
            }
        }
        else
        {
            int c = rest.IndexOf(':');
            if (c >= 0)
            {
                string ipPart = rest[..c], portPart = rest[(c + 1)..];
                if (portPart.Contains(':'))
                {
                    return new GoError($"netbackend: invalid port forward format {Q(spec)}");
                }
                hostIP = ipPart;
                rest = portPart;
                if (hostIP.Length == 0 && !strictBindIP)
                {
                    hostIP = "127.0.0.1";
                }
                else if (strictBindIP && !IsAddr(hostIP, want6: false))
                {
                    return new GoError($"netbackend: invalid bind address {Q(hostIP)} in {Q(spec)} (want an IPv4 address, or an IPv6 address in brackets)");
                }
            }
        }
        ulong hostPort = 0;
        string hostPortStr = TrimSpace(rest);
        if (hostPortStr.Length != 0 || !allowSinglePort)
        {
            GoError? perr = ParseUint16(hostPortStr, out hostPort);
            if (perr is not null)
            {
                return new GoError($"netbackend: invalid host port {Q(hostPortStr)}: {perr.Message}", perr);
            }
        }
        rule = new PortForwardRule(Proto: "unix", HostIP: hostIP, HostPort: (ushort)hostPort, GuestSocket: guestPath);
        return null;
    }

    /// <summary>Parses a CLI port-forward specification such as "8080:80" (ParsePortForwardRule).</summary>
    public static GoError? ParsePortForwardRule(string spec, out PortForwardRule rule) => ParsePortForwardSpec(spec, false, false, out rule);

    /// <summary>
    /// Parses a port-forward specification (ParsePortForwardSpec). With
    /// allowSinglePort, Docker forms such as "80" and "ip::80" are accepted;
    /// with strictBindIP, an explicit bind address must be an IP address.
    /// </summary>
    public static GoError? ParsePortForwardSpec(string spec, bool allowSinglePort, bool strictBindIP, out PortForwardRule rule)
    {
        rule = default;
        spec = TrimSpace(spec);
        if (spec.Length == 0)
        {
            return new GoError("netbackend: empty port forward specification");
        }
        if (spec.StartsWith(UnixSocketPrefix, StringComparison.Ordinal))
        {
            return ParseUnixSocketSpec(spec, out rule);
        }
        int idx = spec.LastIndexOf(GuestUnixSocketMarker, StringComparison.Ordinal);
        if (idx >= 0)
        {
            return ParseTCPToGuestUnixSpec(spec, idx, allowSinglePort, strictBindIP, out rule);
        }

        string proto = "tcp";
        int slash = spec.LastIndexOf('/');
        if (slash != -1)
        {
            proto = TrimSpace(spec[(slash + 1)..]).ToLowerInvariant();
            spec = spec[..slash];
            if (proto != "tcp" && proto != "udp")
            {
                return new GoError($"netbackend: unsupported protocol {Q(proto)} in port forward spec");
            }
        }

        string hostIP = "127.0.0.1";
        string rest = spec;
        if (rest.StartsWith('['))
        {
            int end = rest.IndexOf(']');
            if (end < 0 || end + 1 >= rest.Length || rest[end + 1] != ':')
            {
                return new GoError($"netbackend: invalid port forward {Q(spec)}: an IPv6 address needs brackets and a port");
            }
            hostIP = rest[1..end];
            rest = rest[(end + 2)..];
            if (!IsAddr(hostIP, want6: true))
            {
                return new GoError($"netbackend: invalid IPv6 address {Q(hostIP)} in {Q(spec)}");
            }
        }

        string[] parts = rest.Split(':');
        if (hostIP == "127.0.0.1" && parts.Length == 3)
        {
            hostIP = parts[0];
            parts = parts[1..];
            if (hostIP.Length == 0 && !strictBindIP)
            {
                hostIP = "127.0.0.1";
            }
            else if (strictBindIP && !IsAddr(hostIP, want6: false))
            {
                return new GoError($"netbackend: invalid bind address {Q(hostIP)} in {Q(spec)} (want an IPv4 address, or an IPv6 address in brackets)");
            }
        }

        string hostPortStr = "", guestPortStr;
        if (parts.Length == 1 && allowSinglePort)
        {
            guestPortStr = parts[0];
        }
        else if (parts.Length == 2)
        {
            hostPortStr = parts[0];
            guestPortStr = parts[1];
        }
        else
        {
            return new GoError($"netbackend: invalid port forward format {Q(spec)}");
        }

        ulong hostPort = 0;
        hostPortStr = TrimSpace(hostPortStr);
        if (hostPortStr.Length != 0 || !allowSinglePort)
        {
            GoError? perr = ParseUint16(hostPortStr, out hostPort);
            if (perr is not null)
            {
                return new GoError($"netbackend: invalid host port {Q(hostPortStr)}: {perr.Message}", perr);
            }
        }
        if (ParseUint16(TrimSpace(guestPortStr), out ulong guestPort) is not null || guestPort == 0)
        {
            return new GoError($"netbackend: invalid guest port {Q(guestPortStr)}");
        }
        rule = new PortForwardRule(proto, hostIP, (ushort)hostPort, DefaultGuestIPv4, (ushort)guestPort);
        return null;
    }
}
