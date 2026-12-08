// Port of pkg/sentry/socket/netfilter/netfilter.go, ipv4.go, and ipv6.go:
// the iptables socket options and the conversion between the iptables
// wire format and netstack's stack.IPTables.
//
// Package netfilter helps the sentry interact with netstack's netfilter
// capabilities. The netstack socket layer calls it through
// INetfilterSockOpts (NetfilterSockOpts.Instance).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.MathRand;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Netstack;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>Package-level functions of pkg/sentry/socket/netfilter.</summary>
public static partial class Netfilter
{
    private const string NatTable = "nat";
    private const string MangleTable = "mangle";
    private const string FilterTable = "filter";
    private const string RawTable = "raw";

    static Netfilter()
    {
        // Go registers from init functions in file order; zz_ runs last.
        RegisterMatchers();
        RegisterXplatTargets();
        RegisterLogTargets();
        RegisterMarkTargets();
        RegisterNflogTargets();
        RegisterSetTargets();
        RegisterTargets();
        RegisterDnatR2Override();
    }

    private static bool NameToID(string name, out TableID id)
    {
        switch (name)
        {
            case NatTable:
                id = TableID.NATID;
                return true;
            case MangleTable:
                id = TableID.MangleID;
                return true;
            case FilterTable:
                id = TableID.FilterID;
                return true;
            case RawTable:
                id = TableID.RawID;
                return true;
            default:
                id = default;
                return false;
        }
    }

    /// <summary>The rules of IPTables.DefaultTables wrapped for the extension system (DefaultLinuxTables).</summary>
    public static IPTables DefaultLinuxTables(IClock clock, GoRand rand)
    {
        IPTables tables = IPTables.DefaultTables(clock, rand);
        tables.VisitTargets(old => old switch
        {
            AcceptTarget a => new NfAcceptTarget(a),
            DropTarget d => new NfDropTarget(d),
            ErrorTarget e => new NfErrorTarget(e),
            UserChainTarget u => new NfUserChainTarget(u),
            ReturnTarget r => new NfReturnTarget(r),
            RedirectTarget r => new NfRedirectTarget(r, default),
            CTTarget c => new NfCTTarget(c),
            _ => throw new InvalidOperationException($"Unknown rule in default iptables of type {old.GetType().Name}"),
        });
        return tables;
    }

    /// <summary>Answers IPT_SO_GET_INFO and IP6T_SO_GET_INFO (GetInfo).</summary>
    public static SysErr? GetInfo(KTask t, TcpipStack stk, Addr outPtr, bool ipv6, out IPTGetinfo info)
    {
        info = default;
        Errno cerr = t.CopyIn(outPtr, out IPTGetinfo req);
        if (cerr != Errno.NOERRNO)
        {
            return Syserr.FromError(cerr);
        }
        bool ok = ipv6
            ? ConvertNetstackToBinary6(stk, req.Name, out _, out info)
            : ConvertNetstackToBinary4(stk, req.Name, out _, out info);
        if (!ok)
        {
            Log.Debugf($"netfilter: couldn't convert iptables: couldn't find table {GoText.Quote(Linux.GoString(req.Name))}");
            info = default;
            return Syserr.ErrNoFileOrDir;
        }
        return null;
    }

    /// <summary>Answers IPT_SO_GET_ENTRIES (GetEntries4).</summary>
    public static SysErr? GetEntries4(KTask t, TcpipStack stk, Addr outPtr, long outLen, out KernelIPTGetEntries? entries)
    {
        entries = null;
        Errno cerr = t.CopyIn(outPtr, out IPTGetEntries user);
        if (cerr != Errno.NOERRNO)
        {
            return Syserr.FromError(cerr);
        }
        if (outLen != Linux.SizeOfIPTGetEntries + (long)user.Size)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!ConvertNetstackToBinary4(stk, user.Name, out KernelIPTGetEntries? e, out _))
        {
            return Syserr.ErrNoFileOrDir;
        }
        if (e!.SizeBytes() > outLen)
        {
            Log.Debugf($"netfilter: insufficient GetEntries output size: {outLen}");
            return Syserr.ErrInvalidArgument;
        }
        entries = e;
        return null;
    }

    /// <summary>Answers IP6T_SO_GET_ENTRIES (GetEntries6).</summary>
    public static SysErr? GetEntries6(KTask t, TcpipStack stk, Addr outPtr, long outLen, out KernelIP6TGetEntries? entries)
    {
        entries = null;
        Errno cerr = t.CopyIn(outPtr, out IPTGetEntries user);
        if (cerr != Errno.NOERRNO)
        {
            return Syserr.FromError(cerr);
        }
        if (outLen != Linux.SizeOfIPTGetEntries + (long)user.Size)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!ConvertNetstackToBinary6(stk, user.Name, out KernelIP6TGetEntries? e, out _))
        {
            return Syserr.ErrNoFileOrDir;
        }
        if (e!.SizeBytes() > outLen)
        {
            Log.Debugf($"netfilter: insufficient GetEntries output size: {outLen}");
            return Syserr.ErrInvalidArgument;
        }
        entries = e;
        return null;
    }

    /// <summary>Records the offset of a rule that is a hook entry or underflow (setHooksAndUnderflow).</summary>
    private static void SetHooksAndUnderflow(ref IPTGetinfo info, in Table table, uint offset, int ruleIdx)
    {
        for (int hook = 0; hook < (int)Hook.NumHooks; hook++)
        {
            if (table.BuiltinChains[hook] == ruleIdx)
            {
                info.HookEntry[hook] = offset;
            }
        }
        for (int hook = 0; hook < (int)Hook.NumHooks; hook++)
        {
            if (table.Underflows[hook] == ruleIdx)
            {
                info.Underflow[hook] = offset;
            }
        }
    }

    /// <summary>
    /// Sets the rules of one table from an IPT_SO_SET_REPLACE or
    /// IP6T_SO_SET_REPLACE value (SetEntries). See Linux's
    /// net/ipv4/netfilter/ip_tables.c:translate_table.
    /// </summary>
    public static SysErr? SetEntries(IIDMapper mapper, TcpipStack stk, ReadOnlySpan<byte> optVal, bool ipv6)
    {
        optVal = Marshaller.UnmarshalBytes(out IPTReplace replace, optVal);
        string tableName = CString(replace.Name);
        Table table;
        switch (tableName)
        {
            case FilterTable:
                table = IPTables.EmptyFilterTable();
                break;
            case NatTable:
                table = IPTables.EmptyNATTable();
                break;
            case MangleTable:
                table = IPTables.EmptyMangleTable();
                break;
            case RawTable:
                table = IPTables.EmptyRawTable();
                break;
            default:
                Log.Debugf($"netfilter: unknown iptables table {GoText.Quote(tableName)}");
                return Syserr.ErrInvalidArgument;
        }

        Dictionary<uint, int>? offsets;
        Dictionary<int, byte[]>? targets;
        SysErr? err = ipv6
            ? ModifyEntries6(mapper, stk, optVal, replace, ref table, out offsets, out targets)
            : ModifyEntries4(mapper, stk, optVal, replace, ref table, out offsets, out targets);
        if (err is not null)
        {
            return err;
        }
        Rule[] rules = table.Rules ?? [];

        // Set the rule of each hook the table supports.
        for (int hook = 0; hook < 5; hook++)
        {
            if ((table.ValidHooks() & (1u << hook)) == 0)
            {
                continue;
            }
            int hk = (int)HookFromLinux(hook);
            table.BuiltinChains[hk] = IPTables.HookUnset;
            table.Underflows[hk] = IPTables.HookUnset;
            foreach ((uint offset, int ruleIdx) in offsets!)
            {
                if (offset == replace.HookEntry[hook])
                {
                    if (IsUserChainTarget(rules[ruleIdx].Target) || IsErrorTarget(rules[ruleIdx].Target))
                    {
                        Log.Debugf($"netfilter: builtin hook {hook} cannot point to ErrorTarget or UserChainTarget");
                        return Syserr.ErrInvalidArgument;
                    }
                    table.BuiltinChains[hk] = ruleIdx;
                }
                if (offset == replace.Underflow[hook])
                {
                    if (!ValidUnderflow(rules[ruleIdx], ipv6))
                    {
                        Log.Debugf($"netfilter: underflow for hook {ruleIdx} isn't an unconditional ACCEPT or DROP");
                        return Syserr.ErrInvalidArgument;
                    }
                    table.Underflows[hk] = ruleIdx;
                }
            }
            if (table.BuiltinChains[hk] == IPTables.HookUnset)
            {
                Log.Debugf($"netfilter: hook {(Hook)hk} is unset.");
                return Syserr.ErrInvalidArgument;
            }
            if (table.Underflows[hk] == IPTables.HookUnset)
            {
                Log.Debugf($"netfilter: underflow {(Hook)hk} is unset.");
                return Syserr.ErrInvalidArgument;
            }
        }

        // Check the user chains: another rule must follow, and the head has no matchers.
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            if (!IsUserChainTarget(rules[ruleIdx].Target))
            {
                continue;
            }
            if (ruleIdx == rules.Length - 1)
            {
                Log.Debugf($"netfilter: user chain must have a rule or default policy");
                return Syserr.ErrInvalidArgument;
            }
            if ((rules[ruleIdx].Matchers?.Length ?? 0) != 0)
            {
                Log.Debugf($"netfilter: user chain's first node must have no matchers");
                return Syserr.ErrInvalidArgument;
            }
        }

        // Point each jump at its rule. Right now they hold byte offsets.
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            if (AsJumpTarget(rules[ruleIdx].Target) is not { } jump)
            {
                continue;
            }
            if (!offsets!.TryGetValue(jump.Offset, out int jumpTo))
            {
                Log.Debugf($"netfilter: failed to find a rule to jump to");
                return Syserr.ErrInvalidArgument;
            }
            // A jump to the next rule falls through, as a rule with only a comment.
            if (jumpTo == ruleIdx + 1)
            {
                jump.RuleNum = jumpTo;
                continue;
            }
            if (jumpTo == 0 || !IsUserChainTarget(rules[jumpTo - 1].Target))
            {
                Log.Debugf($"netfilter: jump target at rule {ruleIdx} jumps to rule {jumpTo} which is not preceded by a UserChainTarget");
                return Syserr.ErrInvalidArgument;
            }
            jump.RuleNum = jumpTo;
        }

        if (CheckLoopsAndChains(table, ipv6) is { } e1)
        {
            return e1;
        }
        if (ParseTargets(stk, rules, targets!, ipv6, tableName) is { } e2)
        {
            return e2;
        }
        if (CheckTargetHooks(table, ipv6) is { } e3)
        {
            return e3;
        }
        if (CheckMatcherHooks(table, ipv6) is { } e4)
        {
            return e4;
        }
        if (BindMatcherStacks(stk, rules) is { } e5)
        {
            return e5;
        }

        NameToID(tableName, out TableID id);
        Table old = stk.IPTables().GetTable(id, ipv6);
        stk.IPTables().ReplaceTable(id, table, ipv6);
        ReleaseMatcherStacks(old.Rules ?? []);
        return null;
    }

    /// <summary>Parses the matchers in optVal, which holds only matchers (parseMatchers).</summary>
    private static IMatcher[]? ParseMatchers(IIDMapper mapper, TcpipStack stk, in IPHeaderFilter filter, ReadOnlySpan<byte> optVal, out string? err)
    {
        List<IMatcher>? matchers = null;
        while (optVal.Length > 0)
        {
            if (optVal.Length < Linux.SizeOfXTEntryMatch)
            {
                err = $"optVal has insufficient size for entry match: {optVal.Length}";
                return null;
            }
            Marshaller.UnmarshalBytes(out XTEntryMatch match, optVal);
            if (match.MatchSize < Linux.SizeOfXTEntryMatch)
            {
                err = $"match size is too small, must be at least {Linux.SizeOfXTEntryMatch}";
                return null;
            }
            if (optVal.Length < match.MatchSize)
            {
                err = $"optVal has insufficient size for match: {optVal.Length}";
                return null;
            }
            IMatcher? matcher = UnmarshalMatcherRevs(mapper, stk, ref match, filter, optVal, out string? merr);
            if (matcher is null)
            {
                Log.Debugf($"netfilter: {merr}");
                err = "failed to create matcher";
                return null;
            }
            (matchers ??= []).Add(matcher);
            optVal = optVal[match.MatchSize..];
        }
        err = null;
        // Go's nil slice: a rule without matchers keeps a null array.
        return matchers?.ToArray();
    }

    /// <summary>
    /// Unmarshals a matcher, trying revisions from the highest supported down
    /// to 0 unless the rule's revision is registered (unmarshalMatcherRevs).
    /// </summary>
    private static IMatcher? UnmarshalMatcherRevs(IIDMapper mapper, TcpipStack stk, ref XTEntryMatch match, in IPHeaderFilter filter, ReadOnlySpan<byte> optVal, out string? err)
    {
        ReadOnlySpan<byte> data = optVal[Linux.SizeOfXTEntryMatch..match.MatchSize];
        string name = CString(match.Name);
        if (s_matchMakers.ContainsKey(new MatchKey(name, match.Revision)))
        {
            return UnmarshalMatcher(mapper, stk, match, filter, data, out err);
        }
        if (!MatchMakerRevision(name, 0, out byte maxRev))
        {
            err = $"unmarshalMatcherRevs: failed to find matcher with name: {name}";
            return null;
        }
        IMatcher? matcher;
        while (true)
        {
            match.Revision = maxRev;
            matcher = UnmarshalMatcher(mapper, stk, match, filter, data, out err);
            if (matcher is not null || maxRev == 0)
            {
                break;
            }
            maxRev--;
        }
        return matcher;
    }

    private static bool IsUserChainTarget(ITarget? t) => t is NfUserChainTarget or UserChainTarget;

    private static bool IsErrorTarget(ITarget? t) => t is NfErrorTarget or ErrorTarget;

    private static bool IsEmptyFilter(in IPHeaderFilter f, bool ipv6) => f.Equals(ipv6 ? s_emptyIPv6Filter : s_emptyIPv4Filter);

    private static bool ValidUnderflow(in Rule rule, bool ipv6) =>
        (rule.Matchers?.Length ?? 0) == 0 && IsEmptyFilter(rule.Filter, ipv6) && rule.Target is NfAcceptTarget or NfDropTarget;

    private static bool IsUnconditionalFinalRule(in Rule rule, bool ipv6) =>
        (rule.Matchers?.Length ?? 0) == 0 && IsEmptyFilter(rule.Filter, ipv6) &&
        rule.Target is NfAcceptTarget or NfDropTarget or NfReturnTarget or NfErrorTarget;

    private const byte Unvisited = 0, Visiting = 1, Visited = 2;

    private static SysErr? CheckChainDFS(in Table table, int ruleIdx, byte[] state, bool ipv6)
    {
        Rule[] rules = table.Rules!;
        if (state[ruleIdx] == Visiting)
        {
            Log.Debugf($"netfilter: jump loop detected at rule {ruleIdx}");
            return Syserr.ErrLinkLoop;
        }
        if (state[ruleIdx] == Visited)
        {
            return null;
        }
        state[ruleIdx] = Visiting;

        Rule rule = rules[ruleIdx];
        if (AsJumpTarget(rule.Target) is { } jump)
        {
            int jumpTo = jump.RuleNum;
            if (jumpTo <= 0 || jumpTo >= rules.Length)
            {
                Log.Debugf($"netfilter: jump to out-of-bounds rule {jumpTo}");
                return Syserr.ErrInvalidArgument;
            }
            // A jump to the next rule falls through, so it enters no chain.
            if (jumpTo != ruleIdx + 1)
            {
                if (!IsUserChainTarget(rules[jumpTo - 1].Target))
                {
                    Log.Debugf($"netfilter: jump target {jumpTo} is not a user chain");
                    return Syserr.ErrInvalidArgument;
                }
                if (CheckChainDFS(table, jumpTo, state, ipv6) is { } err)
                {
                    return err;
                }
            }
        }

        if (IsUnconditionalFinalRule(rule, ipv6))
        {
            state[ruleIdx] = Visited;
            return null;
        }

        int nextIdx = ruleIdx + 1;
        if (nextIdx >= rules.Length)
        {
            Log.Debugf($"netfilter: chain fell off the end of table without an unconditional final rule at rule {ruleIdx}");
            return Syserr.ErrInvalidArgument;
        }
        if (IsUserChainTarget(rules[nextIdx].Target))
        {
            Log.Debugf($"netfilter: chain fell through into a user chain without an unconditional final rule at rule {ruleIdx}");
            return Syserr.ErrInvalidArgument;
        }
        if (CheckChainDFS(table, nextIdx, state, ipv6) is { } nerr)
        {
            return nerr;
        }
        state[ruleIdx] = Visited;
        return null;
    }

    private static SysErr? CheckLoopsAndChains(in Table table, bool ipv6)
    {
        Rule[] rules = table.Rules ?? [];
        var state = new byte[rules.Length];
        for (int hook = 0; hook < (int)Hook.NumHooks; hook++)
        {
            if ((table.ValidHooks() & (1u << hook)) != 0 && CheckChainDFS(table, table.BuiltinChains[hook], state, ipv6) is { } err)
            {
                return err;
            }
        }
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            if (IsUserChainTarget(rules[ruleIdx].Target) && ruleIdx + 1 < rules.Length && CheckChainDFS(table, ruleIdx + 1, state, ipv6) is not null)
            {
                return Syserr.ErrInvalidArgument;
            }
        }
        return null;
    }

    private static SysErr? ParseTargets(TcpipStack stk, Rule[] rules, Dictionary<int, byte[]> targets, bool ipv6, string tableName)
    {
        for (int ruleIdx = 0; ruleIdx < rules.Length; ruleIdx++)
        {
            if (!targets.TryGetValue(ruleIdx, out byte[]? optVal))
            {
                continue;
            }
            INfTarget? target = ParseTarget(rules[ruleIdx].Filter, optVal, ipv6, tableName, out SysErr? err);
            if (target is null)
            {
                Log.Debugf($"netfilter: failed to parse target");
                return err;
            }
            // Set the handler of REJECT targets.
            switch (target)
            {
                case NfRejectIPv4Target r4:
                    if (stk.NetworkProtocolInstance(H.IPv4ProtocolNumber) is not IRejectIPv4WithHandler h4)
                    {
                        Log.Debugf($"netfilter: parseTargets: expected the IPv4 protocol to implement stack.RejectIPv4WithHandler");
                        return Syserr.ErrInvalidArgument;
                    }
                    target = new NfRejectIPv4Target(r4.Inner with { Handler = h4 });
                    break;
                case NfRejectIPv6Target r6:
                    if (stk.NetworkProtocolInstance(H.IPv6ProtocolNumber) is not IRejectIPv6WithHandler h6)
                    {
                        Log.Debugf($"netfilter: parseTargets: expected the IPv6 protocol to implement stack.RejectIPv6WithHandler");
                        return Syserr.ErrInvalidArgument;
                    }
                    target = new NfRejectIPv6Target(r6.Inner with { Handler = h6 });
                    break;
            }
            rules[ruleIdx].Target = target;
        }
        return null;
    }

    private static string TargetTable(string name) => name switch
    {
        RedirectTargetName or DNATTargetName or SNATTargetName or MasqueradeTargetName => NatTable,
        RejectTargetName => FilterTable,
        CTTargetName => RawTable,
        _ => "",
    };

    private static bool TargetSupportsHook(ITarget target, Hook hook) => target switch
    {
        NfRedirectTarget or NfDNATTarget => hook is Hook.Prerouting or Hook.Output,
        NfSNATTarget => hook is Hook.Input or Hook.Postrouting,
        NfMasqueradeTarget => hook == Hook.Postrouting,
        NfRejectIPv4Target or NfRejectIPv6Target => hook is Hook.Input or Hook.Forward or Hook.Output,
        _ => true,
    };

    private static SysErr? CheckChainTargets(in Table table, int ruleIdx, Hook hook, bool[] visited, bool ipv6)
    {
        Rule[] rules = table.Rules!;
        while (ruleIdx < rules.Length && !visited[ruleIdx])
        {
            visited[ruleIdx] = true;
            Rule rule = rules[ruleIdx];
            if (!TargetSupportsHook(rule.Target, hook))
            {
                Log.Debugf($"netfilter: target at rule {ruleIdx} does not support hook {hook}");
                return Syserr.ErrInvalidArgument;
            }
            if (AsJumpTarget(rule.Target) is { } jump && CheckChainTargets(table, jump.RuleNum, hook, visited, ipv6) is { } err)
            {
                return err;
            }
            if (IsUnconditionalFinalRule(rule, ipv6))
            {
                return null;
            }
            ruleIdx++;
        }
        return null;
    }

    private static SysErr? CheckTargetHooks(in Table table, bool ipv6)
    {
        for (int hook = 0; hook < (int)Hook.NumHooks; hook++)
        {
            if ((table.ValidHooks() & (1u << hook)) == 0)
            {
                continue;
            }
            var visited = new bool[table.Rules?.Length ?? 0];
            if (CheckChainTargets(table, table.BuiltinChains[hook], (Hook)hook, visited, ipv6) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    private static Hook HookFromLinux(int hook) => hook switch
    {
        Linux.NF_INET_PRE_ROUTING => Hook.Prerouting,
        Linux.NF_INET_LOCAL_IN => Hook.Input,
        Linux.NF_INET_FORWARD => Hook.Forward,
        Linux.NF_INET_LOCAL_OUT => Hook.Output,
        Linux.NF_INET_POST_ROUTING => Hook.Postrouting,
        _ => throw new InvalidOperationException($"Unknown hook {hook} does not correspond to a builtin chain"),
    };

    /// <summary>
    /// Answers IPT_SO_GET_REVISION_MATCH: the request back when the matcher
    /// supports the revision (MatchRevision).
    /// </summary>
    public static SysErr? MatchRevision(KTask t, Addr revPtr, out XTGetRevision rev)
    {
        Errno cerr = t.CopyIn(revPtr, out rev);
        if (cerr != Errno.NOERRNO)
        {
            rev = default;
            return Syserr.FromError(cerr);
        }
        if (!MatchMakerRevision(CString(rev.Name), rev.Revision, out byte maxSupported))
        {
            rev = default;
            return Syserr.ErrNoFileOrDir;
        }
        if (maxSupported < rev.Revision)
        {
            rev = default;
            return Syserr.ErrProtocolNotSupported;
        }
        return null;
    }

    /// <summary>Answers IPT_SO_GET_REVISION_TARGET (TargetRevision).</summary>
    public static SysErr? TargetRevision(KTask t, Addr revPtr, NetworkProtocolNumber netProto, out XTGetRevision rev)
    {
        Errno cerr = t.CopyIn(revPtr, out rev);
        if (cerr != Errno.NOERRNO)
        {
            rev = default;
            return Syserr.FromError(cerr);
        }
        if (!TargetRevisionOf(CString(rev.Name), netProto, rev.Revision, out byte maxSupported))
        {
            rev = default;
            return Syserr.ErrNoFileOrDir;
        }
        if (maxSupported < rev.Revision)
        {
            rev = default;
            return Syserr.ErrProtocolNotSupported;
        }
        return null;
    }

    /// <summary>Releases the stack state of the rules of a replaced table (releaseMatcherStacks).</summary>
    private static void ReleaseMatcherStacks(ReadOnlySpan<Rule> rules)
    {
        foreach (Rule rule in rules)
        {
            ReleaseMatchers(rule.Matchers);
            if (rule.Target is IStackReleaser r)
            {
                r.ReleaseStack();
            }
        }
    }

    private static void ReleaseMatchers(ReadOnlySpan<IMatcher> matchers)
    {
        foreach (IMatcher m in matchers)
        {
            if (m is IStackReleaser r)
            {
                r.ReleaseStack();
            }
        }
    }

    private static SysErr? BindMatcherStacks(TcpipStack stk, Rule[] rules)
    {
        for (int i = 0; i < rules.Length; i++)
        {
            if (BindRuleStack(stk, rules[i]) is { } err)
            {
                ReleaseMatcherStacks(rules.AsSpan(0, i));
                return err;
            }
        }
        return null;
    }

    private static SysErr? BindRuleStack(TcpipStack stk, in Rule rule)
    {
        IMatcher[] matchers = rule.Matchers ?? [];
        for (int i = 0; i < matchers.Length; i++)
        {
            if (matchers[i] is IStackBinder b && b.BindStack(stk) is { } err)
            {
                ReleaseMatchers(matchers.AsSpan(0, i));
                return err;
            }
        }
        if (rule.Target is IStackBinder tb && tb.BindStack(stk) is { } terr)
        {
            ReleaseMatchers(matchers);
            return terr;
        }
        return null;
    }
}

/// <summary>The iptables socket options that the netstack socket layer calls (INetfilterSockOpts).</summary>
public sealed class NetfilterSockOpts : INetfilterSockOpts
{
    /// <summary>The single instance.</summary>
    public static readonly NetfilterSockOpts Instance = new();

    private NetfilterSockOpts()
    {
    }

    public SysErr? GetInfo(KTask t, TcpipStack stk, Addr outPtr, bool ipv6, out IMarshallable? v)
    {
        SysErr? err = Netfilter.GetInfo(t, stk, outPtr, ipv6, out IPTGetinfo info);
        v = err is null ? OptBytes.Of(info) : null;
        return err;
    }

    public SysErr? GetEntries(KTask t, TcpipStack stk, Addr outPtr, long outLen, bool ipv6, out IMarshallable? v)
    {
        if (ipv6)
        {
            SysErr? e6 = Netfilter.GetEntries6(t, stk, outPtr, outLen, out KernelIP6TGetEntries? entries6);
            v = entries6;
            return e6;
        }
        SysErr? e4 = Netfilter.GetEntries4(t, stk, outPtr, outLen, out KernelIPTGetEntries? entries4);
        v = entries4;
        return e4;
    }

    public SysErr? MatchRevision(KTask t, Addr outPtr, out IMarshallable? v)
    {
        SysErr? err = Netfilter.MatchRevision(t, outPtr, out XTGetRevision rev);
        v = err is null ? OptBytes.Of(rev) : null;
        return err;
    }

    public SysErr? TargetRevision(KTask t, Addr outPtr, NetworkProtocolNumber netProto, out IMarshallable? v)
    {
        SysErr? err = Netfilter.TargetRevision(t, outPtr, netProto, out XTGetRevision rev);
        v = err is null ? OptBytes.Of(rev) : null;
        return err;
    }

    public SysErr? IPSetSockOpt(KTask t, TcpipStack stk, Addr outPtr, long outLen, out IMarshallable? v) =>
        Netfilter.IPSetSockOpt(t, stk, outPtr, outLen, out v);

    public SysErr? SetEntries(UserNamespace userNS, TcpipStack stk, ReadOnlySpan<byte> optVal, bool ipv6) =>
        Netfilter.SetEntries(new UserNamespaceMapper(userNS), stk, optVal, ipv6);
}
