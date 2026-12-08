// Port of pkg/netbackend/nat_policy.go.
//
// Go returns error values; the port returns GoError (null for nil) with
// Go's text, so callers keep errors.Is. ParseNATPolicy reads with a port of
// encoding/json's Decoder.Token, so syntax errors carry Go's messages.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using static Gvx.GoNetip;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Netbackend;

/// <summary>Both directions of the host-owned firewall (Go: NATPolicyConfig).</summary>
public sealed class NATPolicyConfig
{
    public NATPolicyDirectionConfig Egress = new();
    public NATPolicyDirectionConfig Ingress = new();

    /// <summary>An independent copy (cloneNATPolicyConfig).</summary>
    public NATPolicyConfig Clone() => new() { Egress = Egress.Clone(), Ingress = Ingress.Clone() };

    /// <summary>The json.Marshal encoding of the config, with Go's escaping and omitempty.</summary>
    public string ToJson()
    {
        var sb = new StringBuilder();
        sb.Append("{\"egress\":");
        Egress.AppendJson(sb);
        sb.Append(",\"ingress\":");
        Ingress.AppendJson(sb);
        return sb.Append('}').ToString();
    }
}

/// <summary>One direction: the first matching rule applies, else the default (Go: NATPolicyDirectionConfig).</summary>
public sealed class NATPolicyDirectionConfig
{
    public string Default = "";
    public List<NATPolicyRule> Rules = [];

    internal NATPolicyDirectionConfig Clone() => new() { Default = Default, Rules = [.. Rules] };

    internal void AppendJson(StringBuilder sb)
    {
        sb.Append("{\"default\":");
        GoText.AppendJsonString(sb, Default);
        if (Rules.Count > 0)
        {
            sb.Append(",\"rules\":[");
            for (int i = 0; i < Rules.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }
                Rules[i].AppendJson(sb);
            }
            sb.Append(']');
        }
        sb.Append('}');
    }
}

/// <summary>A rule over remote address, guest address, protocol, and service port (Go: NATPolicyRule).</summary>
public record struct NATPolicyRule(string Action, string CIDR = "", string Protocol = "", string Ports = "", string GuestCIDR = "")
{
    internal readonly void AppendJson(StringBuilder sb)
    {
        sb.Append("{\"action\":");
        GoText.AppendJsonString(sb, Action ?? "");
        Field(sb, "cidr", CIDR);
        Field(sb, "protocol", Protocol);
        Field(sb, "ports", Ports);
        Field(sb, "guest_cidr", GuestCIDR);
        sb.Append('}');

        static void Field(StringBuilder sb, string name, string? v)
        {
            if (!string.IsNullOrEmpty(v))
            {
                sb.Append(",\"").Append(name).Append("\":");
                GoText.AppendJsonString(sb, v);
            }
        }
    }
}

/// <summary>The side that initiated a flow (Go: NATPolicyDirection).</summary>
public enum NATPolicyDirection : byte
{
    None = 0,
    Egress = 1,
    Ingress = 2,
}

/// <summary>
/// An admission (Go: NATPolicyFlow). An invalid address, a zero Protocol, or
/// a false PortKnown marks an unknown field.
/// </summary>
public record struct NATPolicyFlow(
    NATPolicyDirection Direction,
    byte Protocol,
    IpAddr Guest,
    IpAddr Remote,
    IpAddr RemoteAlias = default,
    ushort Port = 0,
    bool PortKnown = false);

/// <summary>An immutable validated policy snapshot (Go: CompiledNATPolicy).</summary>
public sealed class CompiledNATPolicy
{
    internal readonly NATPolicyConfig? Config;
    private readonly NatPolicyDirectionRules _egress;
    private readonly NatPolicyDirectionRules _ingress;

    internal CompiledNATPolicy(NATPolicyConfig? config, NatPolicyDirectionRules egress, NatPolicyDirectionRules ingress)
    {
        Config = config;
        _egress = egress;
        _ingress = ingress;
    }

    internal static readonly CompiledNATPolicy Closed = new(null, default, default);

    internal bool Allows(in NATPolicyFlow flow)
    {
        if (Config is null)
        {
            return false;
        }
        IpAddr guest = NatPolicy.PolicyAddr(flow.Guest), remote = NatPolicy.PolicyAddr(flow.Remote);
        switch (flow.Direction)
        {
            case NATPolicyDirection.Egress:
                if (!_egress.Allows(in flow, guest, remote))
                {
                    return false;
                }
                IpAddr alias = NatPolicy.PolicyAddr(flow.RemoteAlias);
                return !alias.IsValid || alias == remote || _egress.Allows(in flow, guest, alias);
            case NATPolicyDirection.Ingress:
                // A Unix or otherwise unidentified peer has no IP policy relation.
                return remote.IsValid && _ingress.Allows(in flow, guest, remote);
            default:
                return false;
        }
    }

    internal bool AllowsAll(ReadOnlySpan<NATPolicyFlow> flows)
    {
        foreach (ref readonly NATPolicyFlow f in flows)
        {
            if (!Allows(in f))
            {
                return false;
            }
        }
        return true;
    }
}

internal readonly record struct NatPolicyRuleC(Prefix Remote, Prefix Guest, ushort MinPort, ushort MaxPort, byte Protocol, bool Allow);

internal readonly struct NatPolicyDirectionRules(bool defaultAllow, NatPolicyRuleC[] rules)
{
    public bool Allows(in NATPolicyFlow flow, IpAddr guest, IpAddr remote)
    {
        bool remoteKnown = remote.IsValid, guestKnown = guest.IsValid;
        bool protocolKnown = flow.Protocol != 0;
        bool noServicePort = protocolKnown && !NatPolicy.PortProtocol(flow.Protocol);
        foreach (ref readonly NatPolicyRuleC r in rules.AsSpan())
        {
            bool remoteRequired = r.Remote.IsValid, guestRequired = r.Guest.IsValid;
            bool protocolRequired = r.Protocol != 0, portRequired = r.MinPort != 0;
            if ((remoteRequired && remoteKnown && !r.Remote.Contains(remote)) ||
                (guestRequired && guestKnown && !r.Guest.Contains(guest)) ||
                (protocolRequired && protocolKnown && r.Protocol != flow.Protocol) ||
                (portRequired && noServicePort) ||
                (portRequired && flow.PortKnown && (flow.Port < r.MinPort || flow.Port > r.MaxPort)))
            {
                continue;
            }
            // An unknown selector can change the decision only after all known selectors match.
            if ((remoteRequired && !remoteKnown) || (guestRequired && !guestKnown) ||
                (protocolRequired && !protocolKnown) || (portRequired && (!protocolKnown || !flow.PortKnown)))
            {
                return false;
            }
            return r.Allow;
        }
        return defaultAllow;
    }
}

/// <summary>Package-level NAT policy functions of pkg/netbackend.</summary>
public static class NatPolicy
{
    internal const int MaxNATPolicyBytes = 64 << 10;
    internal const int MaxNATPolicyRules = 1024;

    /// <summary>ErrNATPolicyRevoked: cancels an admitted flow when a replacement denies it.</summary>
    public static readonly GoError ErrNATPolicyRevoked = new("NAT policy revoked the flow");

    internal static readonly GoError ErrTooLarge = new("NAT policy exceeds 64 KiB");
    internal static readonly GoError ErrUTF8 = new("NAT policy is not valid UTF-8");
    internal static readonly GoError ErrTrailingData = new("unexpected data after NAT policy object");
    internal static readonly GoError ErrExpectedString = new("expected JSON string");
    internal static readonly GoError ErrEmptyField = new("field must not be an empty string");
    internal static readonly GoError ErrClosed = new("NAT policy controller is closed");
    internal static readonly GoError ErrUncompiled = new("replacement requires a compiled NAT policy");

    private static readonly UTF8Encoding s_strictUtf8 = new(false, true);

    /// <summary>
    /// Decodes one policy object of at most 64 KiB (ParseNATPolicy). data is
    /// what Go's io.ReadAll reads through its 64 KiB + 1 limit.
    /// </summary>
    public static GoError? ParseNATPolicy(ReadOnlySpan<byte> data, out NATPolicyConfig cfg)
    {
        cfg = new NATPolicyConfig();
        if (data.Length > MaxNATPolicyBytes)
        {
            return ErrTooLarge;
        }
        if (!System.Text.Unicode.Utf8.IsValid(data))
        {
            return ErrUTF8;
        }
        var d = new JsonTokens(data);
        NATPolicyConfig c = cfg;
        GoError? err = ParseObject(ref d, ["egress", "ingress"], (ref JsonTokens d, int field) =>
            ParseDirection(ref d, field == 0 ? c.Egress : c.Ingress));
        if (err is not null)
        {
            cfg = new NATPolicyConfig();
            return new GoError("parse NAT policy: " + err.Message, err);
        }
        if (d.Token(out _) != GoError.EOF)
        {
            cfg = new NATPolicyConfig();
            return ErrTrailingData;
        }
        return null;
    }

    private delegate GoError? FieldParser(ref JsonTokens d, int field);

    private static GoError? ParseObject(ref JsonTokens d, string[] names, FieldParser parse)
    {
        GoError? err = ExpectDelim(ref d, '{');
        if (err is not null)
        {
            return err;
        }
        int seen = 0;
        while (d.More())
        {
            err = ParseString(ref d, out string name);
            if (err is not null)
            {
                return err;
            }
            int field = Array.IndexOf(names, name);
            if (field < 0)
            {
                return new GoError($"unknown field {GoText.Quote(name)}");
            }
            int bit = 1 << field;
            if ((seen & bit) != 0)
            {
                return new GoError($"duplicate field {GoText.Quote(name)}");
            }
            seen |= bit;
            err = parse(ref d, field);
            if (err is not null)
            {
                return new GoError(name + ": " + err.Message, err);
            }
        }
        return ExpectDelim(ref d, '}');
    }

    private static readonly string[] s_ruleFields = ["action", "cidr", "protocol", "ports", "guest_cidr"];

    private static GoError? ParseDirection(ref JsonTokens d, NATPolicyDirectionConfig cfg) =>
        ParseObject(ref d, ["default", "rules"], (ref JsonTokens d, int field) =>
        {
            if (field == 0)
            {
                GoError? e = ParseString(ref d, out string v);
                cfg.Default = v;
                return e;
            }
            GoError? err = ExpectDelim(ref d, '[');
            if (err is not null)
            {
                return err;
            }
            while (d.More())
            {
                if (cfg.Rules.Count == MaxNATPolicyRules)
                {
                    return new GoError($"too many rules: maximum {MaxNATPolicyRules}");
                }
                string[] values = ["", "", "", "", ""];
                err = ParseObject(ref d, s_ruleFields, (ref JsonTokens d, int f) =>
                {
                    GoError? e = ParseString(ref d, out string value);
                    if (e is null && value.Length == 0)
                    {
                        return ErrEmptyField;
                    }
                    values[f] = value;
                    return e;
                });
                if (err is not null)
                {
                    return new GoError($"rule {cfg.Rules.Count + 1}: {err.Message}", err);
                }
                cfg.Rules.Add(new NATPolicyRule(values[0], values[1], values[2], values[3], values[4]));
            }
            return ExpectDelim(ref d, ']');
        });

    private static GoError? ExpectDelim(ref JsonTokens d, char expected)
    {
        GoError? err = d.Token(out object? token);
        if (err is not null)
        {
            return err;
        }
        if (token is not JsonDelim delim || delim.C != expected)
        {
            return new GoError($"expected {GoText.Quote(expected.ToString())}");
        }
        return null;
    }

    private static GoError? ParseString(ref JsonTokens d, out string value)
    {
        value = "";
        GoError? err = d.Token(out object? token);
        if (err is not null)
        {
            return err;
        }
        if (token is not string s)
        {
            return ErrExpectedString;
        }
        value = s;
        return null;
    }

    /// <summary>
    /// Validates both directions and takes a private copy (CompileNATPolicy).
    /// A null config gives a null policy: a firewall not yet enabled.
    /// </summary>
    public static GoError? CompileNATPolicy(NATPolicyConfig? config, out CompiledNATPolicy? compiled)
    {
        compiled = null;
        if (config is null)
        {
            return null;
        }
        GoError? err = BoundConfig(config);
        if (err is not null)
        {
            return err;
        }
        err = CompileDirection(config.Egress, out NatPolicyDirectionRules egress);
        if (err is not null)
        {
            return new GoError("egress: " + err.Message, err);
        }
        err = CompileDirection(config.Ingress, out NatPolicyDirectionRules ingress);
        if (err is not null)
        {
            return new GoError("ingress: " + err.Message, err);
        }
        if (Encoding.UTF8.GetByteCount(config.ToJson()) > MaxNATPolicyBytes)
        {
            return ErrTooLarge;
        }
        compiled = new CompiledNATPolicy(config.Clone(), egress, ingress);
        return null;
    }

    private static int Len(string? s) => s is null ? 0 : Encoding.UTF8.GetByteCount(s);

    private static GoError? BoundConfig(NATPolicyConfig config)
    {
        int remaining = MaxNATPolicyBytes;
        NATPolicyDirectionConfig[] dirs = [config.Egress, config.Ingress];
        for (int i = 0; i < 2; i++)
        {
            NATPolicyDirectionConfig dir = dirs[i];
            if (dir.Rules.Count > MaxNATPolicyRules)
            {
                return new GoError($"{(i == 0 ? "egress" : "ingress")}: too many rules: maximum {MaxNATPolicyRules}");
            }
            remaining -= Len(dir.Default);
            if (remaining < 0)
            {
                return ErrTooLarge;
            }
            foreach (NATPolicyRule r in dir.Rules)
            {
                foreach (string? v in (ReadOnlySpan<string?>)[r.Action, r.CIDR, r.Protocol, r.Ports, r.GuestCIDR])
                {
                    remaining -= Len(v);
                    if (remaining < 0)
                    {
                        return ErrTooLarge;
                    }
                }
            }
        }
        return null;
    }

    private static GoError? CompileDirection(NATPolicyDirectionConfig cfg, out NatPolicyDirectionRules dir)
    {
        dir = default;
        GoError? err = ParseAction(cfg.Default, out bool allow);
        if (err is not null)
        {
            return new GoError("default: " + err.Message, err);
        }
        var rules = new NatPolicyRuleC[cfg.Rules.Count];
        for (int i = 0; i < rules.Length; i++)
        {
            err = CompileRule(cfg.Rules[i], out rules[i]);
            if (err is not null)
            {
                return new GoError($"rule {i + 1}: {err.Message}", err);
            }
        }
        dir = new NatPolicyDirectionRules(allow, rules);
        return null;
    }

    private static GoError? CompileRule(NATPolicyRule rule, out NatPolicyRuleC compiled)
    {
        compiled = default;
        GoError? err = ParseAction(rule.Action ?? "", out bool allow);
        if (err is not null)
        {
            return new GoError("action: " + err.Message, err);
        }
        err = ParsePrefix(rule.CIDR ?? "", out Prefix remote);
        if (err is not null)
        {
            return new GoError("cidr: " + err.Message, err);
        }
        err = ParsePrefix(rule.GuestCIDR ?? "", out Prefix guest);
        if (err is not null)
        {
            return new GoError("guest_cidr: " + err.Message, err);
        }
        byte protocol = 0;
        string proto = rule.Protocol ?? "";
        switch (proto)
        {
            case "":
                break;
            case "tcp":
                protocol = 6;
                break;
            case "udp":
                protocol = 17;
                break;
            case "icmp":
                protocol = 1;
                break;
            case "icmpv6":
                protocol = 58;
                break;
            default:
                if (!TryParseUint(proto, 8, out ulong number) || number == 0)
                {
                    return new GoError($"unsupported protocol {GoText.Quote(proto)}");
                }
                protocol = (byte)number;
                break;
        }
        ushort lo = 0, hi = 0;
        if (!string.IsNullOrEmpty(rule.Ports))
        {
            if (protocol != 0 && !PortProtocol(protocol))
            {
                return new GoError($"protocol {GoText.Quote(proto)} does not have service ports");
            }
            err = ParsePorts(rule.Ports, out lo, out hi);
            if (err is not null)
            {
                return err;
            }
        }
        compiled = new NatPolicyRuleC(remote, guest, lo, hi, protocol, allow);
        return null;
    }

    private static GoError? ParseAction(string action, out bool allow)
    {
        switch (action)
        {
            case "allow":
                allow = true;
                return null;
            case "deny":
                allow = false;
                return null;
            default:
                allow = false;
                return new GoError($"expected allow or deny, got {GoText.Quote(action)}");
        }
    }

    private static GoError? ParsePrefix(string text, out Prefix prefix)
    {
        prefix = default;
        if (text.Length == 0)
        {
            return null;
        }
        if (!text.Contains('/'))
        {
            IpAddr addr;
            try
            {
                addr = ParseAddr(text);
            }
            catch (GoNetipException e)
            {
                return new GoError(e.Message);
            }
            if (addr.Zone.Length != 0)
            {
                return new GoError($"address {GoText.Quote(text)} must not contain a zone");
            }
            addr = addr.Unmap();
            prefix = PrefixFrom(addr, addr.BitLen);
            return null;
        }
        Prefix p;
        try
        {
            p = GoNetip.ParsePrefix(text);
        }
        catch (GoNetipException e)
        {
            return new GoError(e.Message);
        }
        IpAddr a = p.Addr;
        if (a.Is4In6)
        {
            if (p.Bits < 96)
            {
                return new GoError($"IPv4-mapped prefix {GoText.Quote(text)} is shorter than /96");
            }
            p = PrefixFrom(a.Unmap(), p.Bits - 96);
        }
        prefix = p.Masked();
        return null;
    }

    private static GoError? ParsePorts(string text, out ushort lo, out ushort hi)
    {
        lo = hi = 0;
        int dash = text.IndexOf('-');
        string first = dash < 0 ? text : text[..dash];
        bool loOk = TryParseUint(first, 16, out ulong l);
        ulong h = l;
        bool hiOk = loOk;
        if (dash >= 0)
        {
            hiOk = TryParseUint(text[(dash + 1)..], 16, out h);
        }
        if (!loOk || !hiOk || l == 0 || l > h)
        {
            return new GoError($"invalid ports {GoText.Quote(text)}: expected a port or ascending range from 1 to 65535");
        }
        lo = (ushort)l;
        hi = (ushort)h;
        return null;
    }

    // strconv.ParseUint(s, 10, bits) success.
    internal static bool TryParseUint(string s, int bits, out ulong v)
    {
        try
        {
            v = GoText.ParseUint(s, 10, bits);
            return true;
        }
        catch (GoNumError)
        {
            v = 0;
            return false;
        }
    }

    internal static bool PortProtocol(byte protocol) => protocol is 6 or 17;

    internal static IpAddr PolicyAddr(IpAddr addr) => addr.Unmap().WithZone("");

    internal static bool AllowsControlTCPDial(AddrPort listener, AddrPort target)
    {
        if (!listener.Addr.IsValid || target.Port != listener.Port)
        {
            return true;
        }
        IpAddr addr = PolicyAddr(target.Addr), control = PolicyAddr(listener.Addr);
        if (!addr.IsValid || addr.IsUnspecified)
        {
            return false;
        }
        if (control.IsUnspecified)
        {
            // An IPv6 wildcard can also accept IPv4 connections on a dual-stack socket.
            return control.Is4 && !addr.Is4;
        }
        return addr != control;
    }
}

/// <summary>
/// One live firewall (Go: NATPolicy). A null controller admits all flows;
/// the extension methods in NATPolicyExtensions give Go's nil-receiver behavior.
/// </summary>
public sealed class NATPolicy
{
    private CompiledNATPolicy? _current;
    private int _restoreRequired;
    private readonly AddrPort _controlAddr;
    private readonly Lock _mu = new();
    private Dictionary<Relation, bool>? _tracked;

    private sealed class Relation(NATPolicyFlow[] flows, Action<GoError?> cancel)
    {
        public readonly NATPolicyFlow[] Flows = flows;
        public readonly Action<GoError?> Cancel = cancel;
    }

    /// <summary>
    /// Starts with a compiled policy, or null for disabled (NewNATPolicy).
    /// The control address is the bound TCP endpoint; an invalid address means no listener.
    /// </summary>
    public NATPolicy(CompiledNATPolicy? compiled, AddrPort controlAddr)
    {
        _controlAddr = new AddrPort(NatPolicy.PolicyAddr(controlAddr.Addr), controlAddr.Port);
        _restoreRequired = compiled is not null && compiled.Config is not null ? 1 : 0;
        _current = compiled;
    }

    internal CompiledNATPolicy? Current => Volatile.Read(ref _current);

    internal bool ActiveCore()
    {
        CompiledNATPolicy? c = Current;
        return c is not null && c.Config is not null;
    }

    internal bool RequiredOnRestoreCore() => Volatile.Read(ref _restoreRequired) != 0;

    internal NATPolicyConfig? ConfigCore()
    {
        CompiledNATPolicy? c = Current;
        return c?.Config?.Clone();
    }

    internal bool AllowsCore(in NATPolicyFlow flow)
    {
        CompiledNATPolicy? c = Current;
        return c is null || c.Allows(in flow);
    }

    internal bool AllowsHostDialCore(byte proto, AddrPort target) =>
        proto != 6 || NatPolicy.AllowsControlTCPDial(_controlAddr, target);

    internal bool TrackCore(GoContext ctx, ReadOnlySpan<NATPolicyFlow> flows, out GoContext tracked, out Action? release)
    {
        tracked = ctx;
        release = null;
        if (flows.Length == 0)
        {
            return false;
        }
        lock (_mu)
        {
            CompiledNATPolicy? c = Current;
            if (ctx.Err() is not null || !(c is null || c.AllowsAll(flows)))
            {
                return false;
            }
            GoContext child = GoContext.WithCancelCause(ctx, out Action<GoError?> cancel);
            var relation = new Relation(flows.ToArray(), cancel);
            (_tracked ??= new Dictionary<Relation, bool>(ReferenceEqualityComparer.Instance))[relation] = true;
            tracked = child;
            release = () =>
            {
                lock (_mu)
                {
                    _tracked?.Remove(relation);
                }
                cancel(null);
            };
            return true;
        }
    }

    /// <summary>Publishes both directions and cancels relations the new policy denies (Replace).</summary>
    internal GoError? ReplaceCore(CompiledNATPolicy compiled)
    {
        lock (_mu)
        {
            if (ReferenceEquals(Current, CompiledNATPolicy.Closed))
            {
                return NatPolicy.ErrClosed;
            }
            if (_tracked is not null)
            {
                foreach (Relation r in _tracked.Keys.ToArray())
                {
                    if (!compiled.AllowsAll(r.Flows))
                    {
                        _tracked.Remove(r);
                        r.Cancel(NatPolicy.ErrNATPolicyRevoked);
                    }
                }
            }
            Volatile.Write(ref _restoreRequired, 1);
            Volatile.Write(ref _current, compiled);
            return null;
        }
    }

    internal void CloseCore()
    {
        lock (_mu)
        {
            if (_tracked is not null)
            {
                foreach (Relation r in _tracked.Keys)
                {
                    r.Cancel(null);
                }
            }
            _tracked = null;
            Volatile.Write(ref _current, CompiledNATPolicy.Closed);
        }
    }
}

/// <summary>Methods of NATPolicy that Go also defines on a nil receiver.</summary>
public static class NATPolicyExtensions
{
    /// <summary>Reports whether the controller has an enabled policy (Active).</summary>
    public static bool Active(this NATPolicy? p) => p is not null && p.ActiveCore();

    /// <summary>Reports whether a policy was ever active, even after Close (RequiredOnRestore).</summary>
    public static bool RequiredOnRestore(this NATPolicy? p) => p is not null && p.RequiredOnRestoreCore();

    /// <summary>An independent copy of the active policy, or null (Config).</summary>
    public static NATPolicyConfig? Config(this NATPolicy? p) => p?.ConfigCore();

    /// <summary>Evaluates the flow against one snapshot without locking or allocating (Allows).</summary>
    public static bool Allows(this NATPolicy? p, in NATPolicyFlow flow) => p is null || p.AllowsCore(in flow);

    /// <summary>Denies TCP self-dials even when the firewall is inactive (AllowsHostDial).</summary>
    public static bool AllowsHostDial(this NATPolicy? p, byte proto, AddrPort target) => p is null || p.AllowsHostDialCore(proto, target);

    /// <summary>
    /// Authorizes every relation under one snapshot and returns a revocable
    /// context (Track). Call release when the flow ends.
    /// </summary>
    public static bool Track(this NATPolicy? p, GoContext ctx, ReadOnlySpan<NATPolicyFlow> flows, out GoContext tracked, out Action? release)
    {
        if (p is null)
        {
            tracked = ctx;
            release = static () => { };
            return true;
        }
        return p.TrackCore(ctx, flows, out tracked, out release);
    }

    /// <summary>Publishes a compiled policy (Replace).</summary>
    public static GoError? Replace(this NATPolicy? p, CompiledNATPolicy? compiled)
    {
        if (compiled is null || compiled.Config is null)
        {
            return NatPolicy.ErrUncompiled;
        }
        return p is null ? NatPolicy.ErrClosed : p.ReplaceCore(compiled);
    }

    /// <summary>Cancels every relation and prevents further admissions or replacements (Close).</summary>
    public static void Close(this NATPolicy? p) => p?.CloseCore();
}
