// Port of pkg/tcpip/stack/iptables.go, iptables_mutex.go (as a plain
// RWMutex), the IPTables methods of iptables_types.go, and hasRules of
// bridge_netfilter_xplat.go.
//
// The hooks copy the tables they need under the read lock, as Go does, and
// run the rules without allocating. Go builds an array of table checkers per
// hook; here each hook calls the checkers in the same order directly.

using Gvx.MathRand;
using Gvx.Sync;
using Gvx.Time;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>All the iptables tables of a netstack (stack.IPTables).</summary>
public sealed class IPTables
{
    /// <summary>No hook is set for an entry point or underflow (HookUnset).</summary>
    public const int HookUnset = -1;

    /// <summary>The maximum depth of jumps between chains, as Linux XT_JUMP_STACK_MAX (maxJumps).</summary>
    private const int MaxJumps = 16;

    /// <summary>The delay before the first reaping (reaperDelay).</summary>
    private static readonly Duration ReaperDelay = 5 * Duration.Second;

    /// <summary>The connection table (connections).</summary>
    internal readonly ConnTrack Connections;

    private ITimer? _reaper;

    // _mu protects the table arrays and _modified, not the tables.
    private RWMutex _mu;
    private readonly Table[] _v4Tables = new Table[(int)TableID.NumTables];
    private readonly Table[] _v6Tables = new Table[(int)TableID.NumTables];
    private bool _modified;

    private IPTables(ConnTrack connections) => Connections = connections;

    /// <summary>Reports whether a write changed the tables; racy, for tests (Modified).</summary>
    public bool Modified()
    {
        _mu.Lock();
        try
        {
            return _modified;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Reports whether a write changed an iptables table (hasRules).</summary>
    internal bool HasRules()
    {
        _mu.RLock();
        try
        {
            return _modified;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Replaces every target of every table with transform(target) (VisitTargets).</summary>
    public void VisitTargets(Func<ITarget, ITarget> transform)
    {
        _mu.Lock();
        try
        {
            foreach (Table[] tables in (Table[][])[_v4Tables, _v6Tables])
            {
                for (int tid = 0; tid < tables.Length; tid++)
                {
                    Rule[]? rules = tables[tid].Rules;
                    if (rules is null)
                    {
                        continue;
                    }
                    for (int i = 0; i < rules.Length; i++)
                    {
                        rules[i].Target = transform(rules[i].Target);
                    }
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private static Rule R(IPHeaderFilter f, ITarget t) => new() { Filter = f, Target = t };

    /// <summary>An empty mangle table with ACCEPT on all five builtin chains (defaultMangleTable).</summary>
    private static Table DefaultMangleTable(IPHeaderFilter filter, NetworkProtocolNumber proto) => new()
    {
        Rules =
        [
            R(filter, new AcceptTarget(proto)), R(filter, new AcceptTarget(proto)), R(filter, new AcceptTarget(proto)),
            R(filter, new AcceptTarget(proto)), R(filter, new AcceptTarget(proto)), R(filter, new ErrorTarget(proto)),
        ],
        BuiltinChains = HookIndexes.Of(0, 1, 2, 3, 4),
        Underflows = HookIndexes.Of(0, 1, 2, 3, 4),
    };

    private static void FillDefaults(Table[] tables, IPHeaderFilter f, NetworkProtocolNumber p)
    {
        tables[(int)TableID.NATID] = new Table
        {
            Rules = [R(f, new AcceptTarget(p)), R(f, new AcceptTarget(p)), R(f, new AcceptTarget(p)), R(f, new AcceptTarget(p)), R(f, new ErrorTarget(p))],
            BuiltinChains = HookIndexes.Of(0, 1, HookUnset, 2, 3),
            Underflows = HookIndexes.Of(0, 1, HookUnset, 2, 3),
        };
        tables[(int)TableID.MangleID] = DefaultMangleTable(f, p);
        tables[(int)TableID.FilterID] = new Table
        {
            Rules = [R(f, new AcceptTarget(p)), R(f, new AcceptTarget(p)), R(f, new AcceptTarget(p)), R(f, new ErrorTarget(p))],
            BuiltinChains = HookIndexes.Of(HookUnset, 0, 1, 2, HookUnset),
            Underflows = HookIndexes.Of(HookUnset, 0, 1, 2, HookUnset),
        };
        tables[(int)TableID.RawID] = new Table
        {
            Rules = [R(f, new AcceptTarget(p)), R(f, new AcceptTarget(p)), R(f, new ErrorTarget(p))],
            BuiltinChains = HookIndexes.Of(0, HookUnset, HookUnset, 1, HookUnset),
            Underflows = HookIndexes.Of(0, HookUnset, HookUnset, 1, HookUnset),
        };
    }

    /// <summary>The default tables: every chain accepts every packet (DefaultTables).</summary>
    public static IPTables DefaultTables(IClock clock, GoRand rand)
    {
        var it = new IPTables(new ConnTrack(clock, new GoRandConnTrackRNG(rand), rand.Uint32()));
        FillDefaults(it._v4Tables, IPHeaderFilter.EmptyFilter4(), IPv4ProtocolNumber);
        FillDefaults(it._v6Tables, IPHeaderFilter.EmptyFilter6(), IPv6ProtocolNumber);
        return it;
    }

    /// <summary>A table with no rules and the filter hooks (EmptyFilterTable).</summary>
    public static Table EmptyFilterTable() => new()
    {
        Rules = [],
        BuiltinChains = HookIndexes.Of(HookUnset, 0, 0, 0, HookUnset),
        Underflows = HookIndexes.Of(HookUnset, 0, 0, 0, HookUnset),
    };

    /// <summary>A table with no rules and the NAT hooks (EmptyNATTable).</summary>
    public static Table EmptyNATTable() => new()
    {
        Rules = [],
        BuiltinChains = HookIndexes.Of(0, 0, HookUnset, 0, 0),
        Underflows = HookIndexes.Of(0, 0, HookUnset, 0, 0),
    };

    /// <summary>A table with no rules and all five hooks, as the Linux mangle table (EmptyMangleTable).</summary>
    public static Table EmptyMangleTable() => new()
    {
        Rules = [],
        BuiltinChains = default,
        Underflows = default,
    };

    /// <summary>A table with no rules and the Prerouting and Output hooks, as the Linux raw table (EmptyRawTable).</summary>
    public static Table EmptyRawTable() => new()
    {
        Rules = [],
        BuiltinChains = HookIndexes.Of(0, HookUnset, HookUnset, 0, HookUnset),
        Underflows = HookIndexes.Of(0, HookUnset, HookUnset, 0, HookUnset),
    };

    /// <summary>The table with the id and IP version (GetTable). Throws for an invalid id.</summary>
    public Table GetTable(TableID id, bool ipv6)
    {
        _mu.RLock();
        try
        {
            return GetTableRLocked(id, ipv6);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private Table GetTableRLocked(TableID id, bool ipv6) => ipv6 ? _v6Tables[(int)id] : _v4Tables[(int)id];

    /// <summary>Replaces the table (ReplaceTable). Throws for an invalid id.</summary>
    public void ReplaceTable(TableID id, Table table, bool ipv6) => ReplaceTableImpl(id, table, ipv6, force: false);

    /// <summary>Replaces the table and enables iptables even for an unconditional ACCEPT table (ForceReplaceTable).</summary>
    public void ForceReplaceTable(TableID id, Table table, bool ipv6) => ReplaceTableImpl(id, table, ipv6, force: true);

    private void ReplaceTableImpl(TableID id, Table table, bool ipv6, bool force)
    {
        _mu.Lock();
        try
        {
            // The first change starts the connection table and the reaper.
            if (!_modified)
            {
                // Nothing to do for an identical table.
                Table cur = ipv6 ? _v6Tables[(int)id] : _v4Tables[(int)id];
                if (table.DeepEqual(cur) && !force)
                {
                    return;
                }
                Connections.Init();
                StartReaper(ReaperDelay);
            }
            _modified = true;
            if (ipv6)
            {
                _v6Tables[(int)id] = table;
            }
            else
            {
                _v4Tables[(int)id] = table;
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Stops the reaper, as Go's beforeSave does.</summary>
    internal void StopReaper() => _reaper?.Stop();

    /// <summary>Reaps timed out connections periodically (startReaper).</summary>
    private void StartReaper(Duration interval)
    {
        var state = new ConnTrack.ReaperState(Connections, interval);
        _reaper = Connections.Clock.AfterFunc(interval, state.Run);
        state.Timer = _reaper;
    }

    /// <summary>
    /// Reports whether the hooks must skip the packet; otherwise copies the
    /// tables of the IP version (shouldSkipOrPopulateTables).
    /// </summary>
    private bool ShouldSkip(PacketBuffer pkt, out Table[] tables)
    {
        tables = _v4Tables;
        switch (pkt.NetworkProtocolNumber)
        {
            case IPv4ProtocolNumber:
                break;
            case IPv6ProtocolNumber:
                tables = _v6Tables;
                break;
            default:
                // IPTables only supports IPv4 and IPv6.
                return true;
        }
        // Many users never set rules; spare them the traversal.
        return !Volatile.Read(ref _modified);
    }

    private Table Load(Table[] tables, TableID id)
    {
        _mu.RLock();
        Table t = tables[(int)id];
        _mu.RUnlock();
        return t;
    }

    /// <summary>
    /// Runs the prerouting hook. Returns false if the packet must be dropped
    /// (CheckPrerouting). The network and transport headers must be set.
    /// </summary>
    public bool CheckPrerouting(PacketBuffer pkt, IAddressableEndpoint? addressEP, string inNicName)
    {
        if (ShouldSkip(pkt, out Table[] tables))
        {
            return true;
        }
        _mu.RLock();
        Table raw = tables[(int)TableID.RawID];
        Table mangle = tables[(int)TableID.MangleID];
        Table nat = tables[(int)TableID.NATID];
        bool modified = _modified;
        _mu.RUnlock();
        if (!modified)
        {
            return true;
        }

        pkt.Tuple = Connections.TrackPacket(pkt, skipChecksumValidation: false, out bool full);
        if (full)
        {
            return false;
        }

        if (!Check(raw, Hook.Prerouting, pkt, null, addressEP, inNicName, "") ||
            !Check(mangle, Hook.Prerouting, pkt, null, addressEP, inNicName, "") ||
            !CheckNAT(nat, Hook.Prerouting, pkt, null, addressEP, inNicName, ""))
        {
            return Connections.DropUnconfirmed(pkt);
        }
        return true;
    }

    /// <summary>Runs the input hook. Returns false if the packet must be dropped (CheckInput).</summary>
    public bool CheckInput(PacketBuffer pkt, string inNicName)
    {
        if (ShouldSkip(pkt, out Table[] tables))
        {
            return true;
        }
        _mu.RLock();
        Table mangle = tables[(int)TableID.MangleID];
        Table nat = tables[(int)TableID.NATID];
        Table filter = tables[(int)TableID.FilterID];
        bool modified = _modified;
        _mu.RUnlock();
        if (!modified)
        {
            return true;
        }

        if (!Check(mangle, Hook.Input, pkt, null, null, inNicName, "") ||
            !CheckNAT(nat, Hook.Input, pkt, null, null, inNicName, "") ||
            !Check(filter, Hook.Input, pkt, null, null, inNicName, ""))
        {
            return Connections.DropUnconfirmed(pkt);
        }

        if (pkt.Tuple is { } t)
        {
            pkt.Tuple = null;
            return t.Conn.Finalize();
        }
        return true;
    }

    /// <summary>Runs the forward hook. Returns false if the packet must be dropped (CheckForward).</summary>
    public bool CheckForward(PacketBuffer pkt, string inNicName, string outNicName)
    {
        if (ShouldSkip(pkt, out Table[] tables))
        {
            return true;
        }
        _mu.RLock();
        Table mangle = tables[(int)TableID.MangleID];
        Table filter = tables[(int)TableID.FilterID];
        bool modified = _modified;
        _mu.RUnlock();
        if (!modified)
        {
            return true;
        }

        if (!Check(mangle, Hook.Forward, pkt, null, null, inNicName, outNicName) ||
            !Check(filter, Hook.Forward, pkt, null, null, inNicName, outNicName))
        {
            return Connections.DropUnconfirmed(pkt);
        }
        return true;
    }

    /// <summary>Runs the output hook. Returns false if the packet must be dropped (CheckOutput).</summary>
    public bool CheckOutput(PacketBuffer pkt, Route? r, string outNicName)
    {
        if (ShouldSkip(pkt, out Table[] tables))
        {
            return true;
        }
        _mu.RLock();
        Table raw = tables[(int)TableID.RawID];
        Table mangle = tables[(int)TableID.MangleID];
        Table nat = tables[(int)TableID.NATID];
        Table filter = tables[(int)TableID.FilterID];
        bool modified = _modified;
        _mu.RUnlock();
        if (!modified)
        {
            return true;
        }

        // The Output path need not validate checksums: we compute them, and
        // GSO may defer them.
        pkt.Tuple = Connections.TrackPacket(pkt, skipChecksumValidation: true, out bool full);
        if (full)
        {
            return false;
        }

        if (!Check(raw, Hook.Output, pkt, r, null, "", outNicName) ||
            !Check(mangle, Hook.Output, pkt, r, null, "", outNicName) ||
            !CheckNAT(nat, Hook.Output, pkt, r, null, "", outNicName) ||
            !Check(filter, Hook.Output, pkt, r, null, "", outNicName))
        {
            return Connections.DropUnconfirmed(pkt);
        }
        return true;
    }

    /// <summary>Runs the postrouting hook. Returns false if the packet must be dropped (CheckPostrouting).</summary>
    public bool CheckPostrouting(PacketBuffer pkt, Route? r, IAddressableEndpoint? addressEP, string outNicName)
    {
        if (ShouldSkip(pkt, out Table[] tables))
        {
            return true;
        }
        _mu.RLock();
        Table mangle = tables[(int)TableID.MangleID];
        Table nat = tables[(int)TableID.NATID];
        bool modified = _modified;
        _mu.RUnlock();
        if (!modified)
        {
            return true;
        }

        if (!Check(mangle, Hook.Postrouting, pkt, r, addressEP, "", outNicName) ||
            !CheckNAT(nat, Hook.Postrouting, pkt, r, addressEP, "", outNicName))
        {
            return Connections.DropUnconfirmed(pkt);
        }

        if (pkt.Tuple is { } t)
        {
            pkt.Tuple = null;
            return t.Conn.Finalize();
        }
        return true;
    }

    private enum ChainVerdict
    {
        ChainAccept,
        ChainDrop,
        ChainReturn,
    }

    /// <summary>Runs the packet through the NAT table (checkNAT).</summary>
    private bool CheckNAT(in Table table, Hook hook, PacketBuffer pkt, Route? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName)
    {
        ConnTuple? t = pkt.Tuple;
        if (t is not null && IPTablesNat.IPTHandlePacket(pkt, hook, r))
        {
            return true;
        }

        if (!Check(table, hook, pkt, r, addressEP, inNicName, outNicName))
        {
            return false;
        }

        if (t is null)
        {
            return true;
        }

        bool dnat, natDone;
        switch (hook)
        {
            case Hook.Prerouting:
            case Hook.Output:
                dnat = true;
                natDone = pkt.DnatDone;
                break;
            case Hook.Input:
            case Hook.Postrouting:
                dnat = false;
                natDone = pkt.SnatDone;
                break;
            case Hook.Forward:
                throw new InvalidOperationException("should not attempt NAT in forwarding");
            default:
                throw new InvalidOperationException($"unhandled hook = {(ulong)hook}");
        }

        // A NATed packet implies a NATed connection; make sure of it.
        if (!natDone)
        {
            IPTablesNat.IPTMaybePerformNoopNAT(pkt, hook, r, dnat);
        }
        return true;
    }

    /// <summary>
    /// Runs the packet through the table's rules for the hook. Returns true
    /// if the packet continues (check).
    /// </summary>
    private bool Check(in Table table, Hook hook, PacketBuffer pkt, Route? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName)
    {
        int ruleIdx = table.BuiltinChains[(int)hook];
        switch (CheckChain(hook, pkt, table, ruleIdx, r, addressEP, inNicName, outNicName, 0))
        {
            case ChainVerdict.ChainAccept:
                return true;
            case ChainVerdict.ChainDrop:
                return false;
            default:
                // A return from a builtin chain runs the underflow.
                ref readonly Rule underflow = ref table.Rules![table.Underflows[(int)hook]];
                (RuleVerdict v, _) = underflow.Target.Action(pkt, hook, r, addressEP);
                return v switch
                {
                    RuleVerdict.RuleAccept => true,
                    RuleVerdict.RuleDrop => false,
                    RuleVerdict.RuleJump or RuleVerdict.RuleReturn or RuleVerdict.RuleGoto =>
                        throw new InvalidOperationException("Underflows should only return RuleAccept or RuleDrop."),
                    _ => throw new InvalidOperationException($"Unknown verdict: {(long)v}"),
                };
        }
    }

    /// <summary>Walks a chain from ruleIdx until a rule decides (checkChain).</summary>
    private ChainVerdict CheckChain(Hook hook, PacketBuffer pkt, in Table table, int ruleIdx, Route? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName, int depth)
    {
        if (depth >= MaxJumps)
        {
            IPTablesCold.JumpDepthExceeded(MaxJumps);
            return ChainVerdict.ChainDrop;
        }
        Rule[] rules = table.Rules!;
        while (ruleIdx < rules.Length)
        {
            (RuleVerdict verdict, int jumpTo) = CheckRule(hook, pkt, rules, ruleIdx, r, addressEP, inNicName, outNicName);
            switch (verdict)
            {
                case RuleVerdict.RuleAccept:
                    return ChainVerdict.ChainAccept;
                case RuleVerdict.RuleDrop:
                    return ChainVerdict.ChainDrop;
                case RuleVerdict.RuleReturn:
                    return ChainVerdict.ChainReturn;
                case RuleVerdict.RuleContinue:
                    ruleIdx++;
                    continue;
                case RuleVerdict.RuleGoto:
                    // The chain of a goto returns to the caller of this chain.
                    return CheckChain(hook, pkt, table, jumpTo, r, addressEP, inNicName, outNicName, depth + 1);
                case RuleVerdict.RuleJump:
                    // A jump to the next rule just continues down the list.
                    if (jumpTo == ruleIdx + 1)
                    {
                        ruleIdx++;
                        continue;
                    }
                    switch (CheckChain(hook, pkt, table, jumpTo, r, addressEP, inNicName, outNicName, depth + 1))
                    {
                        case ChainVerdict.ChainAccept:
                            return ChainVerdict.ChainAccept;
                        case ChainVerdict.ChainDrop:
                            return ChainVerdict.ChainDrop;
                        default:
                            ruleIdx++;
                            continue;
                    }
                default:
                    throw new InvalidOperationException($"Unknown verdict: {(long)verdict}");
            }
        }

        // No rule decided. Drop for safety.
        return ChainVerdict.ChainDrop;
    }

    /// <summary>Matches one rule and runs its target (checkRule).</summary>
    private static (RuleVerdict, int) CheckRule(Hook hook, PacketBuffer pkt, Rule[] rules, int ruleIdx, Route? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName)
    {
        ref readonly Rule rule = ref rules[ruleIdx];

        if (!rule.Filter.Match(pkt, hook, inNicName, outNicName))
        {
            return (RuleVerdict.RuleJump, ruleIdx + 1);
        }

        if (rule.Matchers is { } matchers)
        {
            foreach (IMatcher matcher in matchers)
            {
                bool matches = matcher.Match(hook, pkt, inNicName, outNicName, out bool hotdrop);
                if (hotdrop)
                {
                    return (RuleVerdict.RuleDrop, 0);
                }
                if (!matches)
                {
                    return (RuleVerdict.RuleJump, ruleIdx + 1);
                }
            }
        }

        // runTarget.
        if (rule.Target is IInterfaceTarget it)
        {
            return it.ActionOnInterfaces(pkt, hook, r, addressEP, inNicName, outNicName);
        }
        return rule.Target.Action(pkt, hook, r, addressEP);
    }

    /// <summary>The original destination of a redirected connection (OriginalDst).</summary>
    public Error? OriginalDst(TransportEndpointID epID, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, out Address addr, out ushort port)
    {
        _mu.RLock();
        try
        {
            if (!_modified)
            {
                addr = default;
                port = 0;
                return ErrNoSuchFile.Instance;
            }
            return Connections.OriginalDst(epID, netProto, transProto, out addr, out port);
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}
