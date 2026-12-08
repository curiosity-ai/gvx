// Port of pkg/tcpip/stack/iptables_types.go, hook_string.go, and the
// InterfaceTarget and RuleGoto parts of iptables_target_xplat.go.
//
// Go compares tables with reflect.DeepEqual before the first write. Here
// Table.DeepEqual does the same walk: rule slices and matcher slices compare
// by length and nil-ness, and matchers and targets compare with Equals. The
// targets of this package are records, so they compare by value as Go does.

using System.Runtime.CompilerServices;
using Gvx.Tcpip.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>One of the hooks built into the network stack (stack.Hook).</summary>
public enum Hook : ulong
{
    /// <summary>Before a packet is routed to applications or forwarded.</summary>
    Prerouting,

    /// <summary>Before a packet reaches an application.</summary>
    Input,

    /// <summary>Once a packet is to be forwarded to another host.</summary>
    Forward,

    /// <summary>After an application writes a packet.</summary>
    Output,

    /// <summary>Just before a packet goes out on the wire.</summary>
    Postrouting,

    /// <summary>The number of hooks.</summary>
    NumHooks,
}

/// <summary>Go's String methods for the iptables enums.</summary>
public static class HookExtensions
{
    /// <summary>The name of the hook (hook_string.go).</summary>
    public static string String(this Hook h) => h switch
    {
        Hook.Prerouting => "Prerouting",
        Hook.Input => "Input",
        Hook.Forward => "Forward",
        Hook.Output => "Output",
        Hook.Postrouting => "Postrouting",
        Hook.NumHooks => "NumHooks",
        _ => "Hook(" + ((long)h).ToString(System.Globalization.CultureInfo.InvariantCulture) + ")",
    };
}

/// <summary>What a rule decides to do with a packet (stack.RuleVerdict).</summary>
public enum RuleVerdict : long
{
    /// <summary>The packet continues through netstack.</summary>
    RuleAccept,

    /// <summary>The packet is dropped.</summary>
    RuleDrop,

    /// <summary>The packet jumps to another chain.</summary>
    RuleJump,

    /// <summary>The packet returns to the previous chain.</summary>
    RuleReturn,

    /// <summary>Traversal continues with the next rule, like Linux XT_CONTINUE.</summary>
    RuleContinue,

    /// <summary>
    /// The verdict of "-g chain": it enters the chain like RuleJump, but the
    /// chain returns to the caller of the current chain (RuleGoto).
    /// </summary>
    RuleGoto,
}

/// <summary>Identifies a table (stack.TableID).</summary>
public enum TableID : long
{
    NATID,
    MangleID,
    FilterID,
    RawID,
    NumTables,
}

/// <summary>One rule index per hook, as Go's [NumHooks]int.</summary>
[InlineArray((int)Hook.NumHooks)]
public struct HookIndexes
{
    private int _e0;

    /// <summary>The array with every entry set to v.</summary>
    public static HookIndexes Of(int prerouting, int input, int forward, int output, int postrouting)
    {
        HookIndexes h = default;
        h[0] = prerouting;
        h[1] = input;
        h[2] = forward;
        h[3] = output;
        h[4] = postrouting;
        return h;
    }

    /// <summary>Reports whether both arrays hold the same values.</summary>
    public readonly bool SequenceEqual(in HookIndexes o) =>
        ((ReadOnlySpan<int>)this).SequenceEqual((ReadOnlySpan<int>)o);
}

/// <summary>
/// A set of rules with entry points and underflows for the builtin chains
/// (stack.Table). Copies share the rule array, as Go copies share the slice.
/// </summary>
public struct Table
{
    /// <summary>The rules of the table. Go distinguishes a nil slice from an empty one; so does DeepEqual.</summary>
    public Rule[]? Rules;

    /// <summary>The entry rule of each builtin chain, or HookUnset.</summary>
    public HookIndexes BuiltinChains;

    /// <summary>The underflow rule of each builtin chain, or HookUnset.</summary>
    public HookIndexes Underflows;

    /// <summary>A bitmap of the builtin hooks of the table (ValidHooks).</summary>
    public readonly uint ValidHooks()
    {
        uint hooks = 0;
        for (int hook = 0; hook < (int)Hook.NumHooks; hook++)
        {
            if (BuiltinChains[hook] != IPTables.HookUnset)
            {
                hooks |= 1u << hook;
            }
        }
        return hooks;
    }

    /// <summary>Reports whether the tables are equal as Go's reflect.DeepEqual decides.</summary>
    public readonly bool DeepEqual(in Table o)
    {
        if (!BuiltinChains.SequenceEqual(o.BuiltinChains) || !Underflows.SequenceEqual(o.Underflows))
        {
            return false;
        }
        if (Rules is null || o.Rules is null)
        {
            return Rules is null && o.Rules is null;
        }
        if (Rules.Length != o.Rules.Length)
        {
            return false;
        }
        for (int i = 0; i < Rules.Length; i++)
        {
            if (!Rules[i].DeepEqual(o.Rules[i]))
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>A packet processing rule: a filter, matchers, and a target (stack.Rule).</summary>
public struct Rule
{
    /// <summary>The basic IP header filter of the rule.</summary>
    public IPHeaderFilter Filter;

    /// <summary>The matchers; all must match for the target to run.</summary>
    public IMatcher[]? Matchers;

    /// <summary>The action to run when the rule matches.</summary>
    public ITarget Target;

    /// <summary>Reports whether the rules are equal as Go's reflect.DeepEqual decides.</summary>
    public readonly bool DeepEqual(in Rule o)
    {
        if (!Filter.Equals(o.Filter) || !Equals(Target, o.Target))
        {
            return false;
        }
        if (Matchers is null || o.Matchers is null)
        {
            return Matchers is null && o.Matchers is null;
        }
        if (Matchers.Length != o.Matchers.Length)
        {
            return false;
        }
        for (int i = 0; i < Matchers.Length; i++)
        {
            if (!Equals(Matchers[i], o.Matchers[i]))
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>Basic IP header matching common to every rule (stack.IPHeaderFilter).</summary>
public record struct IPHeaderFilter
{
    /// <summary>The transport protocol to match.</summary>
    public TransportProtocolNumber Protocol;

    /// <summary>Whether Protocol is checked.</summary>
    public bool CheckProtocol;

    public Address Dst;
    public Address DstMask;
    public bool DstInvert;
    public Address Src;
    public Address SrcMask;
    public bool SrcInvert;

    /// <summary>The incoming interface name; a trailing '+' matches any suffix.</summary>
    public string InputInterface;
    public string InputInterfaceMask;
    public bool InputInterfaceInvert;

    /// <summary>The outgoing interface name; a trailing '+' matches any suffix.</summary>
    public string OutputInterface;
    public string OutputInterfaceMask;
    public bool OutputInterfaceInvert;

    /// <summary>An initialized IPv4 filter (EmptyFilter4).</summary>
    public static IPHeaderFilter EmptyFilter4()
    {
        Address zero = Address.AddrFrom4(0, 0, 0, 0);
        return new IPHeaderFilter
        {
            Dst = zero,
            DstMask = zero,
            Src = zero,
            SrcMask = zero,
            InputInterface = "",
            InputInterfaceMask = "",
            OutputInterface = "",
            OutputInterfaceMask = "",
        };
    }

    /// <summary>An initialized IPv6 filter (EmptyFilter6).</summary>
    public static IPHeaderFilter EmptyFilter6()
    {
        Address zero = Address.AddrFrom16(stackalloc byte[16]);
        return new IPHeaderFilter
        {
            Dst = zero,
            DstMask = zero,
            Src = zero,
            SrcMask = zero,
            InputInterface = "",
            InputInterfaceMask = "",
            OutputInterface = "",
            OutputInterfaceMask = "",
        };
    }

    /// <summary>
    /// Reports whether pkt matches the filter (match). The network header must
    /// be set and hold at least the minimal IPv4 or IPv6 header.
    /// </summary>
    internal readonly bool Match(PacketBuffer pkt, Hook hook, string inNicName, string outNicName)
    {
        TransportProtocolNumber transProto;
        ReadOnlySpan<byte> dstAddr;
        ReadOnlySpan<byte> srcAddr;
        Span<byte> nh = pkt.NetworkHeader().Slice();
        switch (pkt.NetworkProtocolNumber)
        {
            case Header.Header.IPv4ProtocolNumber:
                transProto = (TransportProtocolNumber)nh[9];
                srcAddr = nh.Slice(12, Header.Header.IPv4AddressSize);
                dstAddr = nh.Slice(16, Header.Header.IPv4AddressSize);
                break;
            case Header.Header.IPv6ProtocolNumber:
                // Extension headers may precede the transport header, so
                // use the protocol from parsing (see IPv6.TransportProtocol).
                transProto = pkt.TransportProtocolNumber;
                srcAddr = nh.Slice(8, Header.Header.IPv6AddressSize);
                dstAddr = nh.Slice(24, Header.Header.IPv6AddressSize);
                break;
            default:
                throw new InvalidOperationException($"unknown network protocol with EtherType: {(ulong)pkt.NetworkProtocolNumber}");
        }

        if (CheckProtocol && Protocol != transProto)
        {
            return false;
        }

        if (!FilterAddress(dstAddr, DstMask, Dst, DstInvert) || !FilterAddress(srcAddr, SrcMask, Src, SrcInvert))
        {
            return false;
        }

        switch (hook)
        {
            case Hook.Prerouting:
            case Hook.Input:
                return MatchIfName(inNicName, InputInterface, InputInterfaceInvert);
            case Hook.Postrouting:
            case Hook.Output:
                return MatchIfName(outNicName, OutputInterface, OutputInterfaceInvert);
            case Hook.Forward:
                return MatchIfName(inNicName, InputInterface, InputInterfaceInvert) &&
                    MatchIfName(outNicName, OutputInterface, OutputInterfaceInvert);
            default:
                throw new InvalidOperationException($"unknown hook: {(ulong)hook}");
        }
    }

    private static bool MatchIfName(string nicName, string? ifName, bool invert)
    {
        int n = ifName?.Length ?? 0;
        if (n == 0)
        {
            // An omitted interface name matches any interface.
            return true;
        }
        // A name that ends with '+' matches every interface it prefixes.
        bool matches = ifName![n - 1] == '+'
            ? nicName.StartsWith(ifName.AsSpan(0, n - 1), StringComparison.Ordinal)
            : string.Equals(nicName, ifName, StringComparison.Ordinal);
        return matches != invert;
    }

    /// <summary>The network protocol of the filter's addresses (NetworkProtocol).</summary>
    public readonly NetworkProtocolNumber NetworkProtocol() => Src.BitLen() switch
    {
        Header.Header.IPv4AddressSizeBits => Header.Header.IPv4ProtocolNumber,
        Header.Header.IPv6AddressSizeBits => Header.Header.IPv6ProtocolNumber,
        _ => throw new InvalidOperationException($"invalid address in IPHeaderFilter: {Src}"),
    };

    private static bool FilterAddress(ReadOnlySpan<byte> addr, in Address mask, in Address filterAddr, bool invert)
    {
        bool matches = true;
        ReadOnlySpan<byte> maskBytes = mask.AsSlice();
        ReadOnlySpan<byte> filterBytes = filterAddr.AsSlice();
        for (int i = 0; i < filterBytes.Length; i++)
        {
            if ((addr[i] & maskBytes[i]) != filterBytes[i])
            {
                matches = false;
                break;
            }
        }
        return matches != invert;
    }
}

/// <summary>Matches packets (stack.Matcher).</summary>
public interface IMatcher
{
    /// <summary>
    /// Reports whether the packet matches, and in hotdrop whether to drop it at
    /// once. The network header is set.
    /// </summary>
    bool Match(Hook hook, PacketBuffer packet, string inputInterfaceName, string outputInterfaceName, out bool hotdrop);
}

/// <summary>Takes an action for a packet (stack.Target).</summary>
public interface ITarget
{
    /// <summary>
    /// Acts on the packet and returns how traversal continues. For RuleJump
    /// and RuleGoto it also returns the rule to jump to.
    /// </summary>
    (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP);
}

/// <summary>A target that also needs the interface names, such as LOG (stack.InterfaceTarget).</summary>
public interface IInterfaceTarget : ITarget
{
    /// <summary>Action with the names of the receiving and sending interfaces; each is empty when the hook does not know it.</summary>
    (RuleVerdict Verdict, int JumpTo) ActionOnInterfaces(PacketBuffer pkt, Hook hook, Route? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName);
}
