// Port of pkg/sentry/socket/netfilter/ipv4.go and ipv6.go: conversion
// between netstack's tables and the binary layout of iptables and
// ip6tables. Linux stores each table as a blob that can only be walked by
// parsing a little, reading offsets, jumping to them, and parsing again.

using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

public static partial class Netfilter
{
    // Compared with rule filters to find unconditional rules; immutable.
    private static readonly IPHeaderFilter s_emptyIPv4Filter = IPHeaderFilter.EmptyFilter4();
    private static readonly IPHeaderFilter s_emptyIPv6Filter = IPHeaderFilter.EmptyFilter6();

    internal static bool ConvertNetstackToBinary4(TcpipStack stk, in Array32<byte> tablename, out KernelIPTGetEntries? entries, out IPTGetinfo info)
    {
        if (!NameToID(CString(tablename), out TableID id))
        {
            entries = null;
            info = default;
            return false;
        }
        (entries, info) = GetEntries4(stk.IPTables().GetTable(id, false), tablename);
        return true;
    }

    private static bool ConvertNetstackToBinary6(TcpipStack stk, in Array32<byte> tablename, out KernelIP6TGetEntries? entries, out IPTGetinfo info)
    {
        if (!NameToID(CString(tablename), out TableID id))
        {
            entries = null;
            info = default;
            return false;
        }
        (entries, info) = GetEntries6(stk.IPTables().GetTable(id, true), tablename);
        return true;
    }

    /// <summary>Copies a name into a fixed field, as copy(dst[:], name).</summary>
    private static void CopyIfName(Span<byte> dst, string? name) => CopyName(dst, name ?? "");

    /// <summary>Serializes the matchers and target of a rule (the loop body of getEntries4 and getEntries6).</summary>
    private static byte[] RuleElems(in Rule rule, out int matchersLen)
    {
        var elems = new List<byte>();
        foreach (IMatcher matcher in rule.Matchers ?? [])
        {
            byte[] serialized = MarshalMatcher(matcher);
            if (serialized.Length % 8 != 0)
            {
                throw new InvalidOperationException($"matcher {matcher.GetType().Name} is not 64-bit aligned");
            }
            elems.AddRange(serialized);
        }
        matchersLen = elems.Count;
        byte[] target = MarshalTargetForWire(rule.Target);
        if (target.Length % 8 != 0)
        {
            throw new InvalidOperationException($"target {rule.Target.GetType().Name} is not 64-bit aligned");
        }
        elems.AddRange(target);
        return [.. elems];
    }

    private static (KernelIPTGetEntries, IPTGetinfo) GetEntries4(in Table table, in Array32<byte> tablename)
    {
        var info = new IPTGetinfo { Name = tablename, ValidHooks = table.ValidHooks() };
        var entries = new KernelIPTGetEntries();
        entries.IPTGetEntries.Name = info.Name;
        Rule[] rules = table.Rules ?? [];
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            Rule rule = rules[ruleIdx];
            SetHooksAndUnderflow(ref info, table, entries.IPTGetEntries.Size, ruleIdx);
            var entry = new KernelIPTEntry();
            ref IPTIP ip = ref entry.Entry.IP;
            ip.Protocol = (ushort)rule.Filter.Protocol;
            CopyAddr(ip.Dst, rule.Filter.Dst);
            CopyAddr(ip.DstMask, rule.Filter.DstMask);
            CopyAddr(ip.Src, rule.Filter.Src);
            CopyAddr(ip.SrcMask, rule.Filter.SrcMask);
            CopyIfName(ip.OutputInterface, rule.Filter.OutputInterface);
            CopyIfName(ip.OutputInterfaceMask, rule.Filter.OutputInterfaceMask);
            CopyIfName(ip.InputInterface, rule.Filter.InputInterface);
            CopyIfName(ip.InputInterfaceMask, rule.Filter.InputInterfaceMask);
            if (rule.Filter.DstInvert)
            {
                ip.InverseFlags |= Linux.IPT_INV_DSTIP;
            }
            if (rule.Filter.SrcInvert)
            {
                ip.InverseFlags |= Linux.IPT_INV_SRCIP;
            }
            if (rule.Filter.InputInterfaceInvert)
            {
                ip.InverseFlags |= Linux.IPT_INV_VIA_IN;
            }
            if (rule.Filter.OutputInterfaceInvert)
            {
                ip.InverseFlags |= Linux.IPT_INV_VIA_OUT;
            }
            ip.Flags |= GotoFlags(rule.Target, IptFGoto);
            entry.Elems = RuleElems(rule, out int matchersLen);
            entry.Entry.TargetOffset = (ushort)(Linux.SizeOfIPTEntry + matchersLen);
            entry.Entry.NextOffset = (ushort)(Linux.SizeOfIPTEntry + entry.Elems.Length);
            entries.IPTGetEntries.Size += entry.Entry.NextOffset;
            entries.Entrytable.Add(entry);
            info.NumEntries++;
        }
        info.Size = entries.IPTGetEntries.Size;
        return (entries, info);
    }

    private static (KernelIP6TGetEntries, IPTGetinfo) GetEntries6(in Table table, in Array32<byte> tablename)
    {
        var info = new IPTGetinfo { Name = tablename, ValidHooks = table.ValidHooks() };
        var entries = new KernelIP6TGetEntries();
        entries.IPTGetEntries.Name = info.Name;
        Rule[] rules = table.Rules ?? [];
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            Rule rule = rules[ruleIdx];
            SetHooksAndUnderflow(ref info, table, entries.IPTGetEntries.Size, ruleIdx);
            var entry = new KernelIP6TEntry();
            ref IP6TIP ip = ref entry.Entry.IPv6;
            ip.Protocol = (ushort)rule.Filter.Protocol;
            CopyAddr(ip.Dst, rule.Filter.Dst);
            CopyAddr(ip.DstMask, rule.Filter.DstMask);
            CopyAddr(ip.Src, rule.Filter.Src);
            CopyAddr(ip.SrcMask, rule.Filter.SrcMask);
            CopyIfName(ip.OutputInterface, rule.Filter.OutputInterface);
            CopyIfName(ip.OutputInterfaceMask, rule.Filter.OutputInterfaceMask);
            CopyIfName(ip.InputInterface, rule.Filter.InputInterface);
            CopyIfName(ip.InputInterfaceMask, rule.Filter.InputInterfaceMask);
            if (rule.Filter.DstInvert)
            {
                ip.InverseFlags |= Linux.IP6T_INV_DSTIP;
            }
            if (rule.Filter.SrcInvert)
            {
                ip.InverseFlags |= Linux.IP6T_INV_SRCIP;
            }
            if (rule.Filter.InputInterfaceInvert)
            {
                ip.InverseFlags |= Linux.IP6T_INV_VIA_IN;
            }
            if (rule.Filter.OutputInterfaceInvert)
            {
                ip.InverseFlags |= Linux.IP6T_INV_VIA_OUT;
            }
            ip.Flags |= GotoFlags(rule.Target, Linux.IP6T_F_GOTO);
            if (rule.Filter.CheckProtocol)
            {
                ip.Flags |= Linux.IP6T_F_PROTO;
            }
            entry.Elems = RuleElems(rule, out int matchersLen);
            entry.Entry.TargetOffset = (ushort)(Linux.SizeOfIP6TEntry + matchersLen);
            entry.Entry.NextOffset = (ushort)(Linux.SizeOfIP6TEntry + entry.Elems.Length);
            entries.IPTGetEntries.Size += entry.Entry.NextOffset;
            entries.Entrytable.Add(entry);
            info.NumEntries++;
        }
        info.Size = entries.IPTGetEntries.Size;
        return (entries, info);
    }

    private static SysErr? ModifyEntries4(IIDMapper mapper, TcpipStack stk, ReadOnlySpan<byte> optVal, in IPTReplace replace, ref Table table,
        out Dictionary<uint, int>? offsets, out Dictionary<int, byte[]>? targets)
    {
        string tableName = CString(replace.Name);
        offsets = [];
        targets = [];
        var rules = new List<Rule>();
        uint offset = 0;
        for (uint entryIdx = 0; entryIdx < replace.NumEntries; entryIdx++)
        {
            if (optVal.Length < Linux.SizeOfIPTEntry)
            {
                Log.Debugf($"netfilter: optVal has insufficient size for entry {optVal.Length}");
                return Fail(out offsets, out targets);
            }
            int initialLen = optVal.Length;
            optVal = Marshaller.UnmarshalBytes(out IPTEntry entry, optVal);
            if (entry.TargetOffset < Linux.SizeOfIPTEntry)
            {
                Log.Debugf($"netfilter: entry has too-small target offset {entry.TargetOffset}");
                return Fail(out offsets, out targets);
            }
            if (!FilterFromIPTIP(entry.IP, out IPHeaderFilter filter))
            {
                Log.Debugf($"netfilter: bad iptip");
                return Fail(out offsets, out targets);
            }
            int matchersSize = entry.TargetOffset - Linux.SizeOfIPTEntry;
            if (optVal.Length < matchersSize)
            {
                Log.Debugf($"netfilter: entry doesn't have enough room for its matchers (only {optVal.Length} bytes remain)");
                return Fail(out offsets, out targets);
            }
            IMatcher[]? matchers = ParseMatchers(mapper, stk, filter, optVal[..matchersSize], out string? merr);
            if (merr is not null)
            {
                Log.Debugf($"netfilter: failed to parse matchers: {merr}");
                return Fail(out offsets, out targets);
            }
            optVal = optVal[matchersSize..];

            // NextOffset below TargetOffset wraps, as Go's uint16 subtraction does.
            int targetSize = (ushort)(entry.NextOffset - entry.TargetOffset);
            if (optVal.Length < targetSize)
            {
                Log.Debugf($"netfilter: entry doesn't have enough room for its target (only {optVal.Length} bytes remain)");
                return Fail(out offsets, out targets);
            }
            var rule = new Rule { Filter = filter, Matchers = matchers };
            ReadOnlySpan<byte> tv = optVal[..targetSize];
            string tname = TargetName(tv);
            if (tname is "" or ErrorTargetName)
            {
                INfTarget? target = ParseTarget(filter, tv, false, tableName, out SysErr? terr);
                if (target is null)
                {
                    Log.Debugf($"netfilter: failed to parse target");
                    offsets = null;
                    targets = null;
                    return terr;
                }
                rule.Target = ApplyGoto(target, entry.IP.Flags, IptFGoto);
            }
            else
            {
                targets[(int)entryIdx] = tv.ToArray();
            }
            optVal = optVal[targetSize..];
            rules.Add(rule);
            offsets[offset] = (int)entryIdx;
            offset += entry.NextOffset;
            if (initialLen - optVal.Length != entry.NextOffset)
            {
                Log.Debugf($"netfilter: entry NextOffset is {entry.NextOffset}, but entry took up {initialLen - optVal.Length} bytes");
                return Fail(out offsets, out targets);
            }
        }
        table.Rules = rules.Count == 0 ? table.Rules : [.. table.Rules ?? [], .. rules];
        return null;
    }

    private static SysErr? ModifyEntries6(IIDMapper mapper, TcpipStack stk, ReadOnlySpan<byte> optVal, in IPTReplace replace, ref Table table,
        out Dictionary<uint, int>? offsets, out Dictionary<int, byte[]>? targets)
    {
        string tableName = CString(replace.Name);
        offsets = [];
        targets = [];
        var rules = new List<Rule>();
        uint offset = 0;
        for (uint entryIdx = 0; entryIdx < replace.NumEntries; entryIdx++)
        {
            if (optVal.Length < Linux.SizeOfIP6TEntry)
            {
                Log.Debugf($"netfilter: optVal has insufficient size for entry {optVal.Length}");
                return Fail(out offsets, out targets);
            }
            int initialLen = optVal.Length;
            optVal = Marshaller.UnmarshalBytes(out IP6TEntry entry, optVal);
            if (entry.TargetOffset < Linux.SizeOfIP6TEntry)
            {
                Log.Debugf($"netfilter: entry has too-small target offset {entry.TargetOffset}");
                return Fail(out offsets, out targets);
            }
            if (!FilterFromIP6TIP(entry.IPv6, out IPHeaderFilter filter))
            {
                Log.Debugf($"netfilter: bad iptip");
                return Fail(out offsets, out targets);
            }
            int matchersSize = entry.TargetOffset - Linux.SizeOfIP6TEntry;
            if (optVal.Length < matchersSize)
            {
                Log.Debugf($"netfilter: entry doesn't have enough room for its matchers (only {optVal.Length} bytes remain)");
                return Fail(out offsets, out targets);
            }
            IMatcher[]? matchers = ParseMatchers(mapper, stk, filter, optVal[..matchersSize], out string? merr);
            if (merr is not null)
            {
                Log.Debugf($"netfilter: failed to parse matchers: {merr}");
                return Fail(out offsets, out targets);
            }
            optVal = optVal[matchersSize..];
            int targetSize = (ushort)(entry.NextOffset - entry.TargetOffset);
            if (optVal.Length < targetSize)
            {
                Log.Debugf($"netfilter: entry doesn't have enough room for its target (only {optVal.Length} bytes remain)");
                return Fail(out offsets, out targets);
            }
            var rule = new Rule { Filter = filter, Matchers = matchers };
            ReadOnlySpan<byte> tv = optVal[..targetSize];
            string tname = TargetName(tv);
            if (tname is "" or ErrorTargetName)
            {
                INfTarget? target = ParseTarget(filter, tv, true, tableName, out SysErr? terr);
                if (target is null)
                {
                    Log.Debugf($"netfilter: failed to parse target");
                    offsets = null;
                    targets = null;
                    return terr;
                }
                rule.Target = ApplyGoto(target, entry.IPv6.Flags, Linux.IP6T_F_GOTO);
            }
            else
            {
                targets[(int)entryIdx] = tv.ToArray();
            }
            optVal = optVal[targetSize..];
            rules.Add(rule);
            offsets[offset] = (int)entryIdx;
            offset += entry.NextOffset;
            if (initialLen - optVal.Length != entry.NextOffset)
            {
                Log.Debugf($"netfilter: entry NextOffset is {entry.NextOffset}, but entry took up {initialLen - optVal.Length} bytes");
                return Fail(out offsets, out targets);
            }
        }
        table.Rules = rules.Count == 0 ? table.Rules : [.. table.Rules ?? [], .. rules];
        return null;
    }

    private static SysErr Fail(out Dictionary<uint, int>? offsets, out Dictionary<int, byte[]>? targets)
    {
        offsets = null;
        targets = null;
        return Syserr.ErrInvalidArgument;
    }

    private static bool FilterFromIPTIP(in IPTIP iptip, out IPHeaderFilter filter)
    {
        filter = default;
        const byte flagMask = IptFGoto;
        const byte inverseMask = Linux.IPT_INV_DSTIP | Linux.IPT_INV_SRCIP | Linux.IPT_INV_VIA_IN | Linux.IPT_INV_VIA_OUT;
        if ((iptip.Flags & ~flagMask) != 0 || (iptip.InverseFlags & ~inverseMask) != 0)
        {
            return false;
        }
        filter = new IPHeaderFilter
        {
            Protocol = (TransportProtocolNumber)iptip.Protocol,
            // A protocol of 0 matches every protocol.
            CheckProtocol = iptip.Protocol != 0,
            Dst = Address.AddrFrom4(iptip.Dst),
            DstMask = Address.AddrFrom4(iptip.DstMask),
            DstInvert = (iptip.InverseFlags & Linux.IPT_INV_DSTIP) != 0,
            Src = Address.AddrFrom4(iptip.Src),
            SrcMask = Address.AddrFrom4(iptip.SrcMask),
            SrcInvert = (iptip.InverseFlags & Linux.IPT_INV_SRCIP) != 0,
            InputInterface = CString(iptip.InputInterface),
            InputInterfaceMask = CString(iptip.InputInterfaceMask),
            InputInterfaceInvert = (iptip.InverseFlags & Linux.IPT_INV_VIA_IN) != 0,
            OutputInterface = CString(iptip.OutputInterface),
            OutputInterfaceMask = CString(iptip.OutputInterfaceMask),
            OutputInterfaceInvert = (iptip.InverseFlags & Linux.IPT_INV_VIA_OUT) != 0,
        };
        return true;
    }

    private static bool FilterFromIP6TIP(in IP6TIP iptip, out IPHeaderFilter filter)
    {
        filter = default;
        const byte flagMask = Linux.IP6T_F_PROTO | Linux.IP6T_F_GOTO;
        const byte inverseMask = Linux.IP6T_INV_DSTIP | Linux.IP6T_INV_SRCIP | Linux.IP6T_INV_VIA_IN | Linux.IP6T_INV_VIA_OUT;
        if ((iptip.Flags & ~flagMask) != 0 || (iptip.InverseFlags & ~inverseMask) != 0 || iptip.TOS != 0)
        {
            return false;
        }
        filter = new IPHeaderFilter
        {
            Protocol = (TransportProtocolNumber)iptip.Protocol,
            // ip6tables has a flag that turns the protocol check on.
            CheckProtocol = (iptip.Flags & Linux.IP6T_F_PROTO) != 0,
            Dst = Address.AddrFrom16(iptip.Dst),
            DstMask = Address.AddrFrom16(iptip.DstMask),
            DstInvert = (iptip.InverseFlags & Linux.IP6T_INV_DSTIP) != 0,
            Src = Address.AddrFrom16(iptip.Src),
            SrcMask = Address.AddrFrom16(iptip.SrcMask),
            SrcInvert = (iptip.InverseFlags & Linux.IP6T_INV_SRCIP) != 0,
            InputInterface = CString(iptip.InputInterface),
            InputInterfaceMask = CString(iptip.InputInterfaceMask),
            InputInterfaceInvert = (iptip.InverseFlags & Linux.IP6T_INV_VIA_IN) != 0,
            OutputInterface = CString(iptip.OutputInterface),
            OutputInterfaceMask = CString(iptip.OutputInterfaceMask),
            OutputInterfaceInvert = (iptip.InverseFlags & Linux.IP6T_INV_VIA_OUT) != 0,
        };
        return true;
    }
}
