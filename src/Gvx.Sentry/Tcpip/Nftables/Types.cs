// Port of pkg/tcpip/nftables/nftables_types.go (types, validation, register
// helpers, and verdict parsing). The deep copy functions live in Copy.cs.
//
// Names are Go strings of netlink bytes; the port decodes them as UTF-8 (see
// docs/port/divergences.md).

using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Stack;
using static Gvx.Syserr;
using StackRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tcpip.Nftables;

/// <summary>Errors of syserr/netstack.go that nftables uses. That file is not ported yet.</summary>
public static class NftSyserr
{
    /// <summary>syserr.ErrNotSupported (tcpip.ErrNotSupported).</summary>
    public static readonly Syserr.Error ErrNotSupported = NewDynamic("operation not supported", Gvx.Errors.Errno.EOPNOTSUPP);

    /// <summary>syserr.ErrNoSuchFile (tcpip.ErrNoSuchFile).</summary>
    public static readonly Syserr.Error ErrNoSuchFile = NewDynamic("no such file", Gvx.Errors.Errno.ENOENT);
}

/// <summary>A verdict: a code and, for jump and goto, a target chain (nftables.Verdict).</summary>
public struct Verdict : IEquatable<Verdict>
{
    /// <summary>The verdict code (NF_* or NFT_* as uint32).</summary>
    public uint Code;

    /// <summary>The target of a jump or goto.</summary>
    public Chain? Chain;

    public Verdict(uint code, Chain? chain = null)
    {
        Code = code;
        Chain = chain;
    }

    public readonly bool Equals(Verdict other) => Code == other.Code && ReferenceEquals(Chain, other.Chain);

    public override readonly bool Equals(object? obj) => obj is Verdict v && Equals(v);

    public override readonly int GetHashCode() => HashCode.Combine(Code, Chain is null ? 0 : RuntimeHelpers.GetHashCode(Chain));

    public static bool operator ==(Verdict a, Verdict b) => a.Equals(b);

    public static bool operator !=(Verdict a, Verdict b) => !a.Equals(b);
}

/// <summary>The 64 data bytes of a register set.</summary>
[InlineArray(NftConsts.RegistersByteSize)]
public struct RegisterData
{
    private byte _e0;
}

/// <summary>The verdict register and four 16-byte (or sixteen 4-byte) data registers (nftables.registerSet).</summary>
public struct RegisterSet
{
    /// <summary>The verdict register.</summary>
    public Verdict Verdict;

    /// <summary>The data registers.</summary>
    public RegisterData Data;

    /// <summary>A register set holding NFT_CONTINUE and zero data (newRegisterSet).</summary>
    public static RegisterSet New() => new() { Verdict = new Verdict(NftConsts.VC(Linux.NFT_CONTINUE)) };

    /// <summary>The data bytes.</summary>
    [UnscopedRef]
    public Span<byte> Bytes => Data;
}

/// <summary>Constants of nftables_types.go.</summary>
public static class NftConsts
{
    /// <summary>The size of the data registers (registersByteSize).</summary>
    public const int RegistersByteSize = 64;

    /// <summary>The nested jump limit of Linux (nestedJumpLimit).</summary>
    public const int NestedJumpLimit = 16;

    /// <summary>The bitwise shift limit (bitshiftLimit).</summary>
    public const int BitshiftLimit = 32;

    /// <summary>Converts a verdict code to uint32 (VC).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint VC(int v) => (uint)v;
}

/// <summary>Information about a table (nftables.TableInfo).</summary>
public readonly record struct TableInfo(string Name, ulong Handle);

/// <summary>Hook information of a base chain (nftables.HookInfo).</summary>
public readonly record struct HookInfo(uint HookNum, int Priority, BaseChainType ChainType);

/// <summary>A flag of a table (nftables.TableFlag).</summary>
public enum TableFlag : long
{
    TableFlagDormant,
    TableFlagOwner,
}

/// <summary>The type of a base chain (nftables.BaseChainType).</summary>
public enum BaseChainType : long
{
    BaseChainTypeFilter,
    BaseChainTypeNat,
    BaseChainTypeRoute,
    NumBaseChainTypes,
}

/// <summary>Packet and byte counters of a chain (nftables.ChainCounter).</summary>
public sealed class ChainCounter
{
    private ulong _bytes;
    private ulong _packets;

    internal ChainCounter(ulong startBytes, ulong startPackets)
    {
        _bytes = startBytes;
        _packets = startPackets;
    }

    /// <summary>Returns the byte and packet counts (Value).</summary>
    public (ulong Bytes, ulong Packets) Value() => (Volatile.Read(ref _bytes), Volatile.Read(ref _packets));

    /// <summary>Adds to the counters (Add).</summary>
    public void Add(ulong pkts, ulong bytes)
    {
        Interlocked.Add(ref _packets, pkts);
        Interlocked.Add(ref _bytes, bytes);
    }
}

/// <summary>Base chain information (nftables.BaseChainInfo).</summary>
public sealed class BaseChainInfo
{
    public BaseChainType BcType;
    public NFHook Hook;
    public uint LinuxHookNum;
    public Priority Priority;
    public string Device = "";
    public bool PolicyDrop;

    /// <summary>Returns NF_DROP or NF_ACCEPT (PolicyBoolToValue).</summary>
    public byte PolicyBoolToValue() => PolicyDrop ? (byte)Linux.NF_DROP : (byte)Linux.NF_ACCEPT;

    /// <summary>Creates base chain information (NewBaseChainInfo).</summary>
    public static BaseChainInfo NewBaseChainInfo(BaseChainType bcType, NFHook hook, Priority priority, string device, bool policyDrop) =>
        new() { BcType = bcType, Hook = hook, Priority = priority, Device = device, PolicyDrop = policyDrop };

    internal BaseChainInfo Clone() => (BaseChainInfo)MemberwiseClone();
}

/// <summary>A chain priority: a value and, for standard priorities, a name (nftables.Priority).</summary>
public readonly struct Priority
{
    private readonly long _value;
    private readonly string? _standardPriorityName;

    private Priority(long value, string? name)
    {
        _value = value;
        _standardPriorityName = name;
    }

    /// <summary>Creates a numeric priority (NewIntPriority).</summary>
    public static Priority NewIntPriority(long value) => new(value, null);

    /// <summary>Creates a standard priority (NewStandardPriority).</summary>
    public static AnnotatedError? NewStandardPriority(string name, AddressFamily family, NFHook hook, out Priority p)
    {
        p = default;
        AnnotatedError? err = Nft.ValidateAddressFamily(family) ?? Nft.ValidateHook(hook, family);
        if (err is not null)
        {
            return err;
        }
        if (name.Length == 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, "standard priority name cannot be empty");
        }
        if (!Nft.StandardPriorityMatrix.TryGetValue(family, out Dictionary<string, Nft.StandardPriority>? familyMatrix))
        {
            return NewAnnotatedError(ErrNoFileOrDir, $"standard priority names are not available for address family {family.String()}");
        }
        if (!familyMatrix.TryGetValue(name, out Nft.StandardPriority sp))
        {
            return NewAnnotatedError(ErrNoFileOrDir, $"standard priority name {name} not compatible for address family {family.String()}");
        }
        if (Array.IndexOf(sp.Hooks, hook) < 0)
        {
            return NewAnnotatedError(NftSyserr.ErrNotSupported, $"hook {hook.String()} is not compatible with standard priority {name}");
        }
        p = new Priority(sp.Value, name);
        return null;
    }

    /// <summary>Reports whether the priority has a standard name (IsStandardPriority).</summary>
    public bool IsStandardPriority() => !string.IsNullOrEmpty(_standardPriorityName);

    /// <summary>The numeric value (GetValue).</summary>
    public long GetValue() => _value;

    /// <summary>The standard name; throws for numeric priorities (GetStandardPriorityName).</summary>
    public string GetStandardPriorityName() =>
        IsStandardPriority() ? _standardPriorityName! : throw new InvalidOperationException("priority is not a standard priority");

    public override string ToString() => IsStandardPriority() ? _standardPriorityName! : _value.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>An expression name and its attributes (nftables.ExprInfo).</summary>
public readonly struct ExprInfo(string exprName, AttrsView exprData)
{
    public readonly string ExprName = exprName;
    public readonly AttrsView ExprData = exprData;
}

/// <summary>An operation type (nftables.OpType).</summary>
public enum OpType : long
{
    OpTypeImmediate,
    OpTypeComparison,
    OpTypeRanged,
    OpTypePayload,
    OpTypeBitwise,
    OpTypeCounter,
    OpTypeLast,
    OpTypeRoute,
    OpTypeByteorder,
    OpTypeMeta,
    OpTypeNAT,
    OpTypeLookup,
    OpTypeFIB,
    OpTypeCT,
    OpTypeMasq,
    OpTypeMatch,
    OpTypeTarget,
    OpTypeUnknown,
}

/// <summary>The compatibility context of an operation (nftables.opCompatCtx).</summary>
internal readonly struct OpCompatCtx(Chain chain)
{
    public readonly Chain Chain = chain;
}

/// <summary>The evaluation context of an operation (nftables.opEvalCtx).</summary>
public struct OpEvalCtx
{
    public PacketBuffer Pkt;
    public NFHook Hook;
    public Rule? Rule;
    public StackRoute? Route;

    /// <summary>The output interface (nf_hook_state.out), or 0.</summary>
    public NICID OutNICID;
    public NFTables NftState;
}

/// <summary>An operation of a rule (nftables.operation).</summary>
public abstract class Operation
{
    /// <summary>The netlink expression name (GetExprName).</summary>
    public abstract string GetExprName();

    /// <summary>
    /// Returns the netlink attributes of the operation (Dump). data is null
    /// when Go returns a nil slice (unimplemented dumps, empty messages).
    /// </summary>
    public abstract AnnotatedError? Dump(out byte[]? data);

    /// <summary>Evaluates the operation (evaluate).</summary>
    public abstract void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx);

    internal virtual AnnotatedError? CheckCompatibility(in OpCompatCtx cCtx) => null;

    internal abstract Operation DeepCopy();

    internal virtual void UpdateReferences(Table table, Table sourceTable, Operation sourceOp)
    {
    }

    internal virtual void Destroy()
    {
    }
}

/// <summary>Package-level functions of nftables_types.go.</summary>
public static partial class Nft
{
    private static int s_enableNFTables;

    /// <summary>Enables nftables globally (EnableNFTables).</summary>
    public static void EnableNFTables() => Volatile.Write(ref s_enableNFTables, 1);

    /// <summary>Reports whether nftables is enabled (IsNFTablesEnabled).</summary>
    public static bool IsNFTablesEnabled() => Volatile.Read(ref s_enableNFTables) != 0;

    internal static void DisableNFTablesForTest() => Volatile.Write(ref s_enableNFTables, 0);

    /// <summary>Returns the NFPROTO of the family; throws for invalid families (AfProtocol).</summary>
    public static byte AfProtocol(AddressFamily f) => f switch
    {
        AddressFamily.Unspec => (byte)Linux.NFPROTO_UNSPEC,
        AddressFamily.IP => (byte)Linux.NFPROTO_IPV4,
        AddressFamily.IP6 => (byte)Linux.NFPROTO_IPV6,
        AddressFamily.Inet => (byte)Linux.NFPROTO_INET,
        AddressFamily.Arp => (byte)Linux.NFPROTO_ARP,
        AddressFamily.Bridge => (byte)Linux.NFPROTO_BRIDGE,
        AddressFamily.Netdev => (byte)Linux.NFPROTO_NETDEV,
        _ => throw new InvalidOperationException($"invalid address family: {(long)f}"),
    };

    internal static AnnotatedError? ValidateAddressFamily(AddressFamily family) =>
        family < 0 || family >= AddressFamily.NumAFs
            ? NewAnnotatedError(NftSyserr.ErrNotSupported, $"invalid address family: {(long)family}")
            : null;

    internal static readonly NFHook[][] SupportedHooksList =
    [
        [],
        [NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFForward, NFHook.NFOutput, NFHook.NFPostrouting, NFHook.NFIngress],
        [NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFForward, NFHook.NFOutput, NFHook.NFPostrouting, NFHook.NFIngress],
        [NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFForward, NFHook.NFOutput, NFHook.NFPostrouting, NFHook.NFIngress],
        [NFHook.NFInput, NFHook.NFOutput],
        [NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFForward, NFHook.NFOutput, NFHook.NFPostrouting, NFHook.NFIngress],
        [NFHook.NFIngress, NFHook.NFEgress],
    ];

    private static readonly bool[,] s_supportedHooks = BuildSupportedHooks();

    private static bool[,] BuildSupportedHooks()
    {
        var s = new bool[(int)AddressFamily.NumAFs, (int)NFHook.NFNumHooks];
        for (int f = 0; f < SupportedHooksList.Length; f++)
        {
            foreach (NFHook h in SupportedHooksList[f])
            {
                s[f, (int)h] = true;
            }
        }
        return s;
    }

    private static readonly Dictionary<AddressFamily, Dictionary<BaseChainType, int[]>> s_supportedLinuxHooks = BuildLinuxHooks();

    private static Dictionary<AddressFamily, Dictionary<BaseChainType, int[]>> BuildLinuxHooks()
    {
        Dictionary<BaseChainType, int[]> inet() => new()
        {
            [BaseChainType.BaseChainTypeFilter] = [Linux.NF_INET_LOCAL_IN, Linux.NF_INET_LOCAL_OUT, Linux.NF_INET_FORWARD, Linux.NF_INET_PRE_ROUTING, Linux.NF_INET_POST_ROUTING],
            [BaseChainType.BaseChainTypeNat] = [Linux.NF_INET_PRE_ROUTING, Linux.NF_INET_POST_ROUTING, Linux.NF_INET_LOCAL_OUT, Linux.NF_INET_LOCAL_IN],
            [BaseChainType.BaseChainTypeRoute] = [Linux.NF_INET_LOCAL_OUT],
        };
        return new()
        {
            [AddressFamily.IP] = inet(),
            [AddressFamily.IP6] = inet(),
            [AddressFamily.Inet] = inet(),
            [AddressFamily.Arp] = new() { [BaseChainType.BaseChainTypeFilter] = [Linux.NF_ARP_IN, Linux.NF_ARP_OUT] },
            [AddressFamily.Bridge] = new() { [BaseChainType.BaseChainTypeFilter] = [Linux.NF_BR_PRE_ROUTING, Linux.NF_BR_LOCAL_IN, Linux.NF_BR_FORWARD, Linux.NF_BR_LOCAL_OUT, Linux.NF_BR_POST_ROUTING] },
            [AddressFamily.Netdev] = new() { [BaseChainType.BaseChainTypeFilter] = [Linux.NF_NETDEV_INGRESS, Linux.NF_NETDEV_EGRESS] },
        };
    }

    internal static AnnotatedError? ValidateHook(NFHook hook, AddressFamily family)
    {
        if (hook >= NFHook.NFNumHooks)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid hook: {(int)hook}");
        }
        if (s_supportedHooks[(int)family, (int)hook])
        {
            return null;
        }
        return NewAnnotatedError(NftSyserr.ErrNotSupported, $"hook {(int)hook} is not supported for address family {(long)family}");
    }

    /// <summary>Reports whether the Linux hook is valid for the family and chain type (ValidLinuxHook).</summary>
    public static bool ValidLinuxHook(AddressFamily family, BaseChainType bcType, uint hook)
    {
        if (hook >= Linux.NFT_MAX_HOOKS)
        {
            return false;
        }
        if (!s_supportedLinuxHooks.TryGetValue(family, out Dictionary<BaseChainType, int[]>? byType) ||
            !byType.TryGetValue(bcType, out int[]? hooks))
        {
            return false;
        }
        // Go compares the hook as a stack.NFHook (uint16).
        return Array.IndexOf(hooks, (int)(ushort)hook) >= 0;
    }

    /// <summary>Converts a Linux hook number to a stack hook (StackHook).</summary>
    public static AnnotatedError? StackHook(AddressFamily family, uint hook, out NFHook result)
    {
        result = (family, hook) switch
        {
            (AddressFamily.IP or AddressFamily.IP6 or AddressFamily.Inet, (uint)Linux.NF_INET_LOCAL_IN) => NFHook.NFInput,
            (AddressFamily.IP or AddressFamily.IP6 or AddressFamily.Inet, (uint)Linux.NF_INET_LOCAL_OUT) => NFHook.NFOutput,
            (AddressFamily.IP or AddressFamily.IP6 or AddressFamily.Inet, (uint)Linux.NF_INET_FORWARD) => NFHook.NFForward,
            (AddressFamily.IP or AddressFamily.IP6 or AddressFamily.Inet, (uint)Linux.NF_INET_PRE_ROUTING) => NFHook.NFPrerouting,
            (AddressFamily.IP or AddressFamily.IP6 or AddressFamily.Inet, (uint)Linux.NF_INET_POST_ROUTING) => NFHook.NFPostrouting,
            (AddressFamily.Arp, (uint)Linux.NF_ARP_IN) => NFHook.NFInput,
            (AddressFamily.Arp, (uint)Linux.NF_ARP_OUT) => NFHook.NFOutput,
            (AddressFamily.Bridge, (uint)Linux.NF_BR_PRE_ROUTING) => NFHook.NFPrerouting,
            (AddressFamily.Bridge, (uint)Linux.NF_BR_LOCAL_IN) => NFHook.NFInput,
            (AddressFamily.Bridge, (uint)Linux.NF_BR_FORWARD) => NFHook.NFForward,
            (AddressFamily.Bridge, (uint)Linux.NF_BR_LOCAL_OUT) => NFHook.NFOutput,
            (AddressFamily.Bridge, (uint)Linux.NF_BR_POST_ROUTING) => NFHook.NFPostrouting,
            (AddressFamily.Netdev, (uint)Linux.NF_NETDEV_INGRESS) => NFHook.NFIngress,
            (AddressFamily.Netdev, (uint)Linux.NF_NETDEV_EGRESS) => NFHook.NFEgress,
            _ => NFHook.NFNumHooks,
        };
        if (result != NFHook.NFNumHooks)
        {
            return null;
        }
        result = 0;
        return NewAnnotatedError(ErrInvalidArgument, $"invalid linux hook: {(int)hook}");
    }

    /// <summary>Returns the name of the chain type; throws for invalid types (BaseChainType.String).</summary>
    public static string String(this BaseChainType t) => t switch
    {
        BaseChainType.BaseChainTypeFilter => "filter",
        BaseChainType.BaseChainTypeNat => "nat",
        BaseChainType.BaseChainTypeRoute => "route",
        _ => throw new InvalidOperationException($"invalid base chain type: {(long)t}"),
    };

    private static readonly AddressFamily[][] s_supportedAFsForBaseChainTypes =
    [
        [AddressFamily.IP, AddressFamily.IP6, AddressFamily.Inet, AddressFamily.Bridge, AddressFamily.Arp, AddressFamily.Netdev],
        [AddressFamily.IP, AddressFamily.IP6, AddressFamily.Inet],
        [AddressFamily.IP, AddressFamily.IP6],
    ];

    private static readonly NFHook[][] s_supportedHooksForBaseChainTypes =
    [
        [NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFForward, NFHook.NFOutput, NFHook.NFPostrouting, NFHook.NFIngress, NFHook.NFEgress],
        [NFHook.NFPrerouting, NFHook.NFInput, NFHook.NFOutput, NFHook.NFPostrouting],
        [NFHook.NFOutput],
    ];

    /// <summary>A standard priority name and its value (nftables.standardPriority).</summary>
    internal readonly record struct StandardPriority(string Name, long Value, NFHook[] Hooks);

    private static Dictionary<string, StandardPriority> SpmIP() => new()
    {
        ["raw"] = new("raw", Linux.NF_IP_PRI_RAW, SupportedHooksList[(int)AddressFamily.IP]),
        ["mangle"] = new("mangle", Linux.NF_IP_PRI_MANGLE, SupportedHooksList[(int)AddressFamily.IP]),
        ["dstnat"] = new("dstnat", Linux.NF_IP_PRI_NAT_DST, [NFHook.NFPrerouting]),
        ["filter"] = new("filter", Linux.NF_IP_PRI_FILTER, SupportedHooksList[(int)AddressFamily.IP]),
        ["security"] = new("security", Linux.NF_IP_PRI_SECURITY, SupportedHooksList[(int)AddressFamily.IP]),
        ["srcnat"] = new("srcnat", Linux.NF_IP_PRI_NAT_SRC, [NFHook.NFPostrouting]),
    };

    internal static readonly Dictionary<AddressFamily, Dictionary<string, StandardPriority>> StandardPriorityMatrix = new()
    {
        [AddressFamily.IP] = SpmIP(),
        [AddressFamily.IP6] = new()
        {
            ["raw"] = new("raw", Linux.NF_IP6_PRI_RAW, SupportedHooksList[(int)AddressFamily.IP6]),
            ["mangle"] = new("mangle", Linux.NF_IP6_PRI_MANGLE, SupportedHooksList[(int)AddressFamily.IP6]),
            ["dstnat"] = new("dstnat", Linux.NF_IP6_PRI_NAT_DST, [NFHook.NFPrerouting]),
            ["filter"] = new("filter", Linux.NF_IP6_PRI_FILTER, SupportedHooksList[(int)AddressFamily.IP6]),
            ["security"] = new("security", Linux.NF_IP6_PRI_SECURITY, SupportedHooksList[(int)AddressFamily.IP6]),
            ["srcnat"] = new("srcnat", Linux.NF_IP6_PRI_NAT_SRC, [NFHook.NFPostrouting]),
        },
        [AddressFamily.Inet] = SpmIP(),
        [AddressFamily.Arp] = new() { ["filter"] = new("filter", Linux.NF_IP_PRI_FILTER, SupportedHooksList[(int)AddressFamily.Arp]) },
        [AddressFamily.Bridge] = new()
        {
            ["dstnat"] = new("dstnat", Linux.NF_BR_PRI_NAT_DST_BRIDGED, [NFHook.NFPrerouting]),
            ["filter"] = new("filter", Linux.NF_BR_PRI_FILTER_BRIDGED, SupportedHooksList[(int)AddressFamily.Bridge]),
            ["out"] = new("out", Linux.NF_BR_PRI_NAT_DST_OTHER, [NFHook.NFOutput]),
            ["srcnat"] = new("srcnat", Linux.NF_BR_PRI_NAT_SRC, [NFHook.NFPostrouting]),
        },
        [AddressFamily.Netdev] = new() { ["filter"] = new("filter", Linux.NF_IP_PRI_FILTER, SupportedHooksList[(int)AddressFamily.Netdev]) },
    };

    internal static AnnotatedError? ValidateBaseChainInfo(BaseChainInfo? info, AddressFamily family)
    {
        if (info is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "base chain info is nil");
        }
        AnnotatedError? err = ValidateHook(info.Hook, family);
        if (err is not null)
        {
            return err;
        }
        if (info.BcType < 0 || info.BcType >= BaseChainType.NumBaseChainTypes)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"base chain type {(long)info.BcType} is invalid");
        }
        if (Array.IndexOf(s_supportedAFsForBaseChainTypes[(int)info.BcType], family) < 0)
        {
            return NewAnnotatedError(NftSyserr.ErrNotSupported, $"base chain type {(long)info.BcType} is not supported for address family {family.String()}");
        }
        if (Array.IndexOf(s_supportedHooksForBaseChainTypes[(int)info.BcType], info.Hook) < 0)
        {
            return NewAnnotatedError(NftSyserr.ErrNotSupported, $"base chain type {info.BcType.String()} is not valid for hook {info.Hook.String()}");
        }
        return null;
    }

    private static readonly string[] s_opTypeStrings =
    [
        "immediate", "cmp", "ranged", "payload", "bitwise", "counter", "last", "route", "byteorder",
        "meta", "nat", "lookup", "fib", "ct", "masq", "match", "target", "unknown",
    ];

    /// <summary>The expression name of the type (OpType.String).</summary>
    public static string String(this OpType o) => o >= 0 && o < OpType.OpTypeUnknown ? s_opTypeStrings[(int)o] : "unknown";

    /// <summary>Converts an expression name to a type (ToOpType).</summary>
    public static OpType ToOpType(string s)
    {
        int i = Array.IndexOf(s_opTypeStrings, s);
        return i < 0 ? OpType.OpTypeUnknown : (OpType)i;
    }

    internal static bool IsVerdictRegister(byte reg) => reg == Linux.NFT_REG_VERDICT;

    internal static bool Is16ByteRegister(byte reg) => reg >= Linux.NFT_REG_1 && reg <= Linux.NFT_REG_4;

    internal static bool Is4ByteRegister(byte reg) => reg >= Linux.NFT_REG32_00 && reg <= Linux.NFT_REG32_15;

    internal static bool IsRegister(byte reg) => IsVerdictRegister(reg) || Is16ByteRegister(reg) || Is4ByteRegister(reg);

    /// <summary>Formats a verdict with its chain (VerdictString).</summary>
    public static string VerdictString(Verdict v)
    {
        string o = VerdictCodeToString(v.Code);
        if (v.Chain is not null)
        {
            o += $" -> {v.Chain.GetName()}";
        }
        return o;
    }

    /// <summary>Names a verdict code (VerdictCodeToString).</summary>
    public static string VerdictCodeToString(uint v) => (int)v switch
    {
        Linux.NF_DROP => "Drop",
        Linux.NF_ACCEPT => "Accept",
        Linux.NF_STOLEN => "Stolen",
        Linux.NF_QUEUE => "Queue",
        Linux.NF_REPEAT => "Repeat",
        Linux.NF_STOP => "Stop",
        Linux.NFT_CONTINUE => "Continue",
        Linux.NFT_BREAK => "Break",
        Linux.NFT_JUMP => "Jump",
        Linux.NFT_GOTO => "Goto",
        Linux.NFT_RETURN => "Return",
        _ => $"invalid verdict: {v}",
    };

    /// <summary>Converts an NFPROTO value to an address family (AFtoNetlinkAF).</summary>
    public static Syserr.Error? AFtoNetlinkAF(byte af, out AddressFamily family)
    {
        family = af switch
        {
            (byte)Linux.NFPROTO_UNSPEC => AddressFamily.Unspec,
            (byte)Linux.NFPROTO_INET => AddressFamily.Inet,
            (byte)Linux.NFPROTO_IPV4 => AddressFamily.IP,
            (byte)Linux.NFPROTO_ARP => AddressFamily.Arp,
            (byte)Linux.NFPROTO_NETDEV => AddressFamily.Netdev,
            (byte)Linux.NFPROTO_BRIDGE => AddressFamily.Bridge,
            (byte)Linux.NFPROTO_IPV6 => AddressFamily.IP6,
            _ => AddressFamily.NumAFs,
        };
        return family == AddressFamily.NumAFs ? NftSyserr.ErrNotSupported : null;
    }

    internal static AnnotatedError? ParseVerdictAttrs(Table tab, Dictionary<ushort, BytesView> dataAttrs, out Verdict v)
    {
        v = default;
        if (!dataAttrs.TryGetValue(Linux.NFTA_DATA_VERDICT, out BytesView vBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_DATA_VERDICT attribute is not found");
        }
        return ParseAndValidateVerdictData(tab, new AttrsView(vBytes.Memory), out v);
    }

    internal static AnnotatedError? ParseDataAttrs(Dictionary<ushort, BytesView> dataAttrs, out byte[]? data)
    {
        data = null;
        if (!dataAttrs.TryGetValue(Linux.NFTA_DATA_VALUE, out BytesView vBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_DATA_VALUE attribute is not found");
        }
        data = vBytes.Memory.ToArray();
        return null;
    }

    internal static AnnotatedError? ValidateDataRegister(int regStartIdx, int dataSizeBytes)
    {
        if (dataSizeBytes == 0)
        {
            return NewAnnotatedError(ErrRange, "data size cannot be zero");
        }
        if (regStartIdx >= NftConsts.RegistersByteSize)
        {
            return NewAnnotatedError(ErrRange, "register start index is invalid");
        }
        int endIdx = regStartIdx + dataSizeBytes - 1;
        if (endIdx >= NftConsts.RegistersByteSize)
        {
            return NewAnnotatedError(ErrRange, "data is too large for register set");
        }
        return null;
    }

    /// <summary>Returns the bytes of an attribute buffer, or null when it is empty (a nil Go Message buffer).</summary>
    internal static byte[]? Buf(NestedAttr m) => m.Span.IsEmpty ? null : m.Span.ToArray();

    internal static byte[] DumpDataAttr(ReadOnlySpan<byte> data)
    {
        var m = new NestedAttr();
        m.PutAttrBytes(Linux.NFTA_DATA_VALUE, data);
        return m.Span.ToArray();
    }

    internal static byte[] DumpVerdictDataAttr(Verdict verdict)
    {
        var nested = new NestedAttr();
        nested.PutAttr(Linux.NFTA_VERDICT_CODE, Nlmsg.PutU32(verdict.Code));
        if ((int)verdict.Code == Linux.NFT_JUMP || (int)verdict.Code == Linux.NFT_GOTO)
        {
            nested.PutAttrString(Linux.NFTA_VERDICT_CHAIN, verdict.Chain?.GetName() ?? "");
        }
        var m = new NestedAttr();
        m.PutAttrBytes(Linux.NFTA_DATA_VERDICT, nested.Span);
        return m.Span.ToArray();
    }

    internal static AnnotatedError? RegNumToIdx(byte reg, int dataLenBytes, out int regIdx)
    {
        if (Is4ByteRegister(reg))
        {
            regIdx = (byte)((reg - Linux.NFT_REG32_00) * Linux.NFT_REG32_SIZE);
        }
        else if (Is16ByteRegister(reg))
        {
            regIdx = (byte)((reg - Linux.NFT_REG_1) * Linux.NFT_REG_SIZE);
        }
        else
        {
            regIdx = -1;
            return NewAnnotatedError(ErrRange, $"Nftables: Unsupported register number: {reg}");
        }
        AnnotatedError? err = ValidateDataRegister(regIdx, dataLenBytes);
        if (err is not null)
        {
            regIdx = -1;
            return err;
        }
        return null;
    }

    /// <summary>Maps a register byte index back to a register number in network order (formatRegIdxForDump).</summary>
    internal static uint FormatRegIdxForDump(int regIdx)
    {
        if (regIdx >= NftConsts.RegistersByteSize)
        {
            return Nlmsg.PutU32(0);
        }
        if (regIdx % Linux.NFT_REG_SIZE == 0)
        {
            return Nlmsg.PutU32((uint)(regIdx / Linux.NFT_REG_SIZE) + Linux.NFT_REG_1);
        }
        if (regIdx % Linux.NFT_REG32_SIZE != 0)
        {
            return Nlmsg.PutU32(0);
        }
        return Nlmsg.PutU32((uint)(regIdx / Linux.NFT_REG32_SIZE) + Linux.NFT_REG32_00);
    }

    internal static AnnotatedError? ParseAndValidateVerdictData(Table tab, AttrsView bytes, out Verdict v)
    {
        v = default;
        if (!NftAttrs.NfParse(bytes, out Dictionary<ushort, BytesView> verdictAttrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: Failed to parse verdict data");
        }
        if (!verdictAttrs.TryGetValue(Linux.NFTA_VERDICT_CODE, out BytesView codeBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_VERDICT_CODE attribute is not found");
        }
        if (!codeBytes.TryUint32(out uint verdictCode))
        {
            return NewAnnotatedError(ErrInvalidArgument, "Nftables: NFTA_VERDICT_CODE attribute cannot be parsed to a uint32");
        }
        verdictCode = Nlmsg.NetToHostU32(verdictCode);
        switch ((int)verdictCode)
        {
            case Linux.NF_ACCEPT:
            case Linux.NF_DROP:
            case Linux.NF_QUEUE:
            case Linux.NFT_CONTINUE:
            case Linux.NFT_BREAK:
            case Linux.NFT_RETURN:
                break;
            case Linux.NFT_JUMP:
            case Linux.NFT_GOTO:
            {
                Chain? chain;
                AnnotatedError? err;
                if (verdictAttrs.TryGetValue(Linux.NFTA_VERDICT_CHAIN, out BytesView chainName))
                {
                    err = tab.GetChain(chainName.ToString(), out chain);
                    if (err is not null)
                    {
                        return err;
                    }
                }
                else if (NftAttrs.AttrNetToHostU32(Linux.NFTA_VERDICT_CHAIN_ID, verdictAttrs, out uint chainID))
                {
                    err = tab.GetChainByID(chainID, out chain);
                    if (err is not null)
                    {
                        return err;
                    }
                }
                else
                {
                    return NewAnnotatedError(ErrInvalidArgument, "Nftables: Attributes for verdict data must contain a chain name or chain id");
                }
                if (chain!.IsBaseChain())
                {
                    return NewAnnotatedError(NftSyserr.ErrNotSupported, "Nftables: Base chains are not supported as jump targets");
                }
                if (chain.IsBound())
                {
                    return NewAnnotatedError(ErrInvalidArgument, "Nftables: Already Bound chains cannot be jump targets");
                }
                if (!chain.IncrementChainUse())
                {
                    return NewAnnotatedError(ErrTooManyOpenFiles, $"Nftables: Chain use exceeds the maximum number of chains that can jump to chain {chain.GetName()}");
                }
                v.Chain = chain;
                v.Code = verdictCode;
                return null;
            }
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"Nftables: Unsupported verdict code: {verdictCode}");
        }
        v.Code = verdictCode;
        return null;
    }
}
