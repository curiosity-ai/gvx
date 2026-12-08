// Port of pkg/tcpip/nftables/nftables.go and nftables_compat.go: the
// nftables state, tables, chains, rules, hook evaluation, and the netlink
// helpers for rules and compat revisions.
//
// Go keeps tables, chains, and sets in maps. The port uses Dictionary, whose
// order is insertion order while nothing is removed; Go's order is random.
// Only operations that stop at the first error can tell the difference.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Stack;
using static Gvx.Syserr;
using NetStack = Gvx.Tcpip.Stack.Stack;
using StackRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tcpip.Nftables;

/// <summary>The nftables state of a network namespace (nftables.NFTables).</summary>
public sealed partial class NFTables : INFTablesInterface
{
    internal readonly AddressFamilyFilter?[] Filters = new AddressFamilyFilter?[(int)AddressFamily.NumAFs];
    internal readonly HookFunctionStack[] Ip4InetBaseChains = NewHookStacks();
    internal readonly HookFunctionStack[] Ip6InetBaseChains = NewHookStacks();
    internal readonly IClock Clock;
    internal readonly DateTime StartTime;
    internal readonly Rand.RNG Rng;
    private ulong _tableHandleCounter;
    private uint _genid;
    internal ConnTrack? ConnTrack;
    internal ITimer? ConnTrackReaper;
    internal bool NatEnabled;
    internal readonly NetStack? Stack;

    private static HookFunctionStack[] NewHookStacks()
    {
        var a = new HookFunctionStack[(int)NFHook.NFNumHooks];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = new HookFunctionStack();
        }
        return a;
    }

    private NFTables(NetStack? stack, IClock clock, Rand.RNG rng, DateTime startTime, uint genid)
    {
        Stack = stack;
        Clock = clock;
        Rng = rng;
        StartTime = startTime;
        _genid = genid;
    }

    /// <summary>Creates the nftables state (NewNFTables). clock and rng must be set.</summary>
    public static NFTables NewNFTables(NetStack? stack, IClock clock, Rand.RNG rng)
    {
        ArgumentNullException.ThrowIfNull(clock, "nftables state must be initialized with a non-nil clock");
        if (rng.Reader is null)
        {
            throw new InvalidOperationException("nftables state must be initialized with a non-nil random number generator");
        }
        return new NFTables(stack, clock, rng, clock.Now(), 1);
    }

    public bool CheckPrerouting(PacketBuffer pkt, StackRoute? route, AddressFamily af) => CheckHook(pkt, route, 0, af, NFHook.NFPrerouting);

    public bool CheckInput(PacketBuffer pkt, StackRoute? route, AddressFamily af) => CheckHook(pkt, route, 0, af, NFHook.NFInput);

    public bool CheckForward(PacketBuffer pkt, StackRoute? route, NICID outNICID, AddressFamily af) => CheckHook(pkt, route, outNICID, af, NFHook.NFForward);

    public bool CheckOutput(PacketBuffer pkt, StackRoute? route, NICID outNICID, AddressFamily af) => CheckHook(pkt, route, outNICID, af, NFHook.NFOutput);

    public bool CheckPostrouting(PacketBuffer pkt, StackRoute? route, NICID outNICID, AddressFamily af) => CheckHook(pkt, route, outNICID, af, NFHook.NFPostrouting);

    public bool CheckIngress(PacketBuffer pkt, StackRoute? route, AddressFamily af) => CheckHook(pkt, route, 0, af, NFHook.NFIngress);

    public bool CheckEgress(PacketBuffer pkt, StackRoute? route, NICID outNICID, AddressFamily af) => CheckHook(pkt, route, outNICID, af, NFHook.NFEgress);

    private bool CheckHook(PacketBuffer pkt, StackRoute? route, NICID outNICID, AddressFamily af, NFHook hook)
    {
        if (!Nft.IsNFTablesEnabled())
        {
            return true;
        }
        if (EvaluateHook(af, hook, pkt, route, outNICID, out Verdict v) is not null)
        {
            return false;
        }
        return v.Code == NftConsts.VC(Linux.NF_ACCEPT);
    }

    internal static bool IsTerminalCode(uint code) =>
        code == NftConsts.VC(Linux.NF_DROP) || code == NftConsts.VC(Linux.NF_STOLEN) || code == NftConsts.VC(Linux.NF_QUEUE);

    private AnnotatedError? EvaluateNATBaseChains(PacketBuffer pkt, StackRoute? route, NICID outNICID, NFHook hook, AddressFamily family, ref RegisterSet regs, out bool natConfigured)
    {
        natConfigured = false;
        NATType natType = NFTablesTypes.NfHookToNATType(hook);
        if (natType == NATType.NATUnknown)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid hook: {hook.String()} for NATType: {natType.String()}");
        }
        if (pkt.IsNATConfigured(natType))
        {
            natConfigured = true;
            return null;
        }
        AnnotatedError? err = GetBaseChainsForEvaluation(family, hook, true, out List<Chain>? baseChains);
        if (err is not null)
        {
            return err;
        }
        var evalCtx = new OpEvalCtx { Pkt = pkt, Route = route, OutNICID = outNICID, Hook = hook, NftState = this };
        if (baseChains is not null)
        {
            foreach (Chain bc in baseChains)
            {
                if (bc.Table!.FlagSet!.Contains(TableFlag.TableFlagDormant))
                {
                    continue;
                }
                err = bc.Evaluate(ref regs, in evalCtx);
                if (err is not null)
                {
                    return err;
                }
                if (IsTerminalCode(regs.Verdict.Code))
                {
                    return null;
                }
                if (pkt.IsNATConfigured(natType))
                {
                    natConfigured = true;
                    return null;
                }
            }
        }
        if (!pkt.ConfigureNoopNAT(natType))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"failed to reserve no-op NAT for packet: {pkt}");
        }
        natConfigured = true;
        return null;
    }

    private AnnotatedError? EvaluateNAT(PacketBuffer pkt, StackRoute? route, NICID outNICID, NFHook hook, AddressFamily family, ref RegisterSet regs)
    {
        if (!pkt.IsConnTrackConfigured())
        {
            Log.Warningf($"ConnTrack should be configured before NAT");
            return null;
        }
        AnnotatedError? err = EvaluateNATBaseChains(pkt, route, outNICID, hook, family, ref regs, out bool natConfigured);
        if (err is not null)
        {
            return err;
        }
        if (!natConfigured)
        {
            return null;
        }
        _ = IPTablesNat.NFTApplyNAT(pkt, hook, route);
        regs.Verdict.Code = NftConsts.VC(Linux.NF_ACCEPT);
        return null;
    }

    private enum ExtraKind : byte
    {
        None,
        ConnTrack,
        Nat,
    }

    private AnnotatedError? RunExtra(ExtraKind kind, AddressFamily family, NFHook hook, PacketBuffer pkt, StackRoute? route, NICID outNICID, ref RegisterSet regs)
    {
        if (kind == ExtraKind.ConnTrack)
        {
            switch (hook)
            {
                case NFHook.NFPrerouting:
                case NFHook.NFOutput:
                    ConnTrack!.GetConnAndUpdatePkt(pkt, hook == NFHook.NFOutput);
                    break;
                case NFHook.NFInput:
                case NFHook.NFPostrouting:
                    if (!pkt.FinalizeConnTrack())
                    {
                        return NewAnnotatedError(ErrInvalidArgument, $"failed to finalize connTrack for packet: {pkt}");
                    }
                    break;
            }
            return null;
        }
        return EvaluateNAT(pkt, route, outNICID, hook, family, ref regs);
    }

    internal AnnotatedError? GetBaseChainsForEvaluation(AddressFamily family, NFHook hook, bool natChains, out List<Chain>? chains)
    {
        chains = null;
        switch (family)
        {
            case AddressFamily.IP:
                chains = Ip4InetBaseChains[(int)hook].Get(natChains);
                return null;
            case AddressFamily.IP6:
                chains = Ip6InetBaseChains[(int)hook].Get(natChains);
                return null;
            case AddressFamily.Inet:
                return NewAnnotatedError(ErrInvalidArgument, "inet address family is not supported for hook evaluation");
        }
        AddressFamilyFilter? filter = Filters[(int)family];
        if (filter is null || !filter.HfStacks.TryGetValue(hook, out HookFunctionStack? hf))
        {
            return null;
        }
        chains = hf.Get(natChains);
        return null;
    }

    /// <summary>Evaluates the base chains of the hook on the packet (EvaluateHook).</summary>
    public AnnotatedError? EvaluateHook(AddressFamily family, NFHook hook, PacketBuffer pkt, StackRoute? route, NICID outNICID, out Verdict verdict)
    {
        verdict = default;
        AnnotatedError? err = Nft.ValidateAddressFamily(family) ?? Nft.ValidateHook(hook, family);
        if (err is not null)
        {
            return err;
        }
        err = GetBaseChainsForEvaluation(family, hook, false, out List<Chain>? baseChains);
        if (err is not null)
        {
            return err;
        }
        RegisterSet regs = RegisterSet.New();

        // getExtraEvaluators: at most conntrack and NAT, sorted by priority.
        ExtraKind e0 = ExtraKind.None, e1 = ExtraKind.None;
        long p0 = 0, p1 = 0;
        int numExtraHooks = 0;
        (int ctPrio, bool ctOk) = Gvx.Tcpip.Stack.ConnTrack.NfConnTrackPriority(hook);
        if (ConnTrack is not null && ctOk)
        {
            e0 = ExtraKind.ConnTrack;
            p0 = ctPrio;
            numExtraHooks = 1;
        }
        (int natPrio, bool natOk) = NFTablesTypes.NfNATPriority(hook);
        if (NatEnabled && natOk)
        {
            if (numExtraHooks == 0)
            {
                e0 = ExtraKind.Nat;
                p0 = natPrio;
            }
            else
            {
                e1 = ExtraKind.Nat;
                p1 = natPrio;
                if (p1 < p0)
                {
                    (e0, e1, p0, p1) = (e1, e0, p1, p0);
                }
            }
            numExtraHooks++;
        }

        int ei = 0;
        int ci = 0;
        int numBaseChains = baseChains?.Count ?? 0;
        if (numBaseChains == 0 && numExtraHooks == 0)
        {
            verdict = new Verdict(NftConsts.VC(Linux.NF_ACCEPT));
            return null;
        }
        Chain? lastEvaluatedChain = null;
        var evalCtx = new OpEvalCtx { Pkt = pkt, Route = route, OutNICID = outNICID, Hook = hook, NftState = this };
        while (ei < numExtraHooks || ci < numBaseChains)
        {
            bool selectExtra = ci == numBaseChains ||
                (ei < numExtraHooks && (ei == 0 ? p0 : p1) < baseChains![ci].GetBaseChainInfo()!.Priority.GetValue());
            if (selectExtra)
            {
                err = RunExtra(ei == 0 ? e0 : e1, family, hook, pkt, route, outNICID, ref regs);
                if (err is not null)
                {
                    return err;
                }
                ei++;
            }
            else
            {
                Chain bc = baseChains![ci];
                ci++;
                if (bc.Table!.FlagSet!.Contains(TableFlag.TableFlagDormant))
                {
                    continue;
                }
                err = bc.Evaluate(ref regs, in evalCtx);
                if (err is not null)
                {
                    return err;
                }
                lastEvaluatedChain = bc;
            }
            if (IsTerminalCode(regs.Verdict.Code))
            {
                verdict = regs.Verdict;
                return null;
            }
        }
        uint code = regs.Verdict.Code;
        if (code == NftConsts.VC(Linux.NFT_CONTINUE) || code == NftConsts.VC(Linux.NFT_RETURN))
        {
            verdict = lastEvaluatedChain is not null && lastEvaluatedChain.GetBaseChainInfo()!.PolicyDrop
                ? new Verdict(NftConsts.VC(Linux.NF_DROP))
                : new Verdict(NftConsts.VC(Linux.NF_ACCEPT));
            return null;
        }
        if (code == NftConsts.VC(Linux.NF_ACCEPT))
        {
            verdict = new Verdict(NftConsts.VC(Linux.NF_ACCEPT));
            return null;
        }
        throw new InvalidOperationException($"unexpected verdict from hook evaluation: {Nft.VerdictCodeToString(code)}");
    }

    /// <summary>The generation id (GetGenID).</summary>
    public uint GetGenID() => _genid;

    /// <summary>Sets the generation id (SetGenID).</summary>
    public void SetGenID(uint genid) => _genid = genid;

    /// <summary>Deletes unbound anonymous chains of every table (PruneUnused).</summary>
    public void PruneUnused()
    {
        foreach (AddressFamilyFilter? filter in Filters)
        {
            if (filter is null)
            {
                continue;
            }
            foreach (Table tab in filter.Tables.Values)
            {
                tab.PruneUnused();
            }
        }
    }

    /// <summary>Checks that new anonymous chains are bound once (CanCommitChains).</summary>
    public AnnotatedError? CanCommitChains(IEnumerable<Chain> newChains)
    {
        foreach (Chain chain in newChains)
        {
            if (!chain.IsAnonymousChain())
            {
                continue;
            }
            if (!chain.IsBound())
            {
                return NewAnnotatedError(ErrInvalidArgument, "anonymous chains must have jump/goto reference");
            }
            if (chain.GetChainUse() > 1)
            {
                return NewAnnotatedError(ErrBusy, "anonymous chain already in use");
            }
        }
        return null;
    }

    /// <summary>Deletes the tables of the family filter, optionally by name, that owner may delete (Flush).</summary>
    public AnnotatedError? Flush(AddressFamily familyFilter, Dictionary<ushort, BytesView> attrs, uint owner)
    {
        for (int family = 0; family < (int)AddressFamily.NumAFs; family++)
        {
            if (familyFilter != AddressFamily.Unspec && (AddressFamily)family != familyFilter)
            {
                continue;
            }
            AddressFamilyFilter? afFilter = Filters[family];
            if (afFilter is null)
            {
                continue;
            }
            string? attrName = attrs.TryGetValue(Linux.NFTA_TABLE_NAME, out BytesView nameBytes) ? nameBytes.ToString() : null;
            var tablesToDelete = new List<TableInfo>();
            foreach ((string name, Table table) in afFilter.Tables)
            {
                if (table.HasOwner() && table.GetOwner() != owner)
                {
                    continue;
                }
                if (attrName is not null && attrName != table.GetName())
                {
                    continue;
                }
                foreach (Chain chain in table.Chains!.Values)
                {
                    AnnotatedError? err = RemoveChainFromCache(chain);
                    if (err is not null)
                    {
                        return err;
                    }
                }
                ulong handle = table.GetHandle();
                table.Destroy();
                tablesToDelete.Add(new TableInfo(name, handle));
            }
            foreach (TableInfo t in tablesToDelete)
            {
                afFilter.Tables.Remove(t.Name);
                afFilter.TableHandles.Remove(t.Handle);
            }
        }
        return null;
    }

    /// <summary>Drops every table of the family (FlushAddressFamily).</summary>
    public AnnotatedError? FlushAddressFamily(AddressFamily family)
    {
        AnnotatedError? err = Nft.ValidateAddressFamily(family);
        if (err is not null)
        {
            return err;
        }
        Filters[(int)family] = null;
        return null;
    }

    /// <summary>The tables of the family, or null (GetAddressFamilyTables).</summary>
    public Dictionary<string, Table>? GetAddressFamilyTables(AddressFamily family) => Filters[(int)family]?.Tables;

    /// <summary>Looks up a table by name (GetTable).</summary>
    public AnnotatedError? GetTable(AddressFamily family, string tableName, uint portID, out Table? t)
    {
        t = null;
        AnnotatedError? err = Nft.ValidateAddressFamily(family);
        if (err is not null)
        {
            return err;
        }
        AddressFamilyFilter? f = Filters[(int)family];
        if (f is null)
        {
            return NewAnnotatedError(ErrNoFileOrDir, $"table map for address family {family.String()} has no tables");
        }
        if (!f.Tables.TryGetValue(tableName, out t))
        {
            return NewAnnotatedError(ErrNoFileOrDir, $"table {tableName} not found for address family {family.String()}");
        }
        if (t.HasOwner() && portID != 0 && portID != t.GetOwner())
        {
            uint owner = t.GetOwner();
            t = null;
            return NewAnnotatedError(Syserr.ErrNotPermitted, $"table {tableName} has owner {owner}, which does not match the Netlink portID of the calling process {portID}");
        }
        return null;
    }

    /// <summary>Looks up a table by handle (GetTableByHandle).</summary>
    public AnnotatedError? GetTableByHandle(AddressFamily family, ulong handle, uint portID, out Table? t)
    {
        t = null;
        AnnotatedError? err = Nft.ValidateAddressFamily(family);
        if (err is not null)
        {
            return err;
        }
        AddressFamilyFilter? f = Filters[(int)family];
        if (f is null)
        {
            return NewAnnotatedError(ErrNoFileOrDir, $"table handle map for address family {family.String()} has no tables");
        }
        if (!f.TableHandles.TryGetValue(handle, out t))
        {
            return NewAnnotatedError(ErrNoFileOrDir, $"table with handle {handle} not found for address family {family.String()}");
        }
        if (t.HasOwner() && portID != 0 && portID != t.GetOwner())
        {
            uint owner = t.GetOwner();
            t = null;
            return NewAnnotatedError(Syserr.ErrNotPermitted, $"table with handle {handle} has owner {owner}, which does not match the Netlink portID of the calling process {portID}");
        }
        return null;
    }

    /// <summary>Adds a table, or returns the existing one unless errorOnDuplicate (AddTable).</summary>
    public AnnotatedError? AddTable(AddressFamily family, string name, bool errorOnDuplicate, out Table? t)
    {
        t = null;
        AnnotatedError? err = Nft.ValidateAddressFamily(family);
        if (err is not null)
        {
            return err;
        }
        AddressFamilyFilter f = Filters[(int)family] ??= new AddressFamilyFilter(family, this);
        if (f.Tables.TryGetValue(name, out Table? existing))
        {
            if (errorOnDuplicate)
            {
                return NewAnnotatedError(ErrExists, $"table {name} already exists in address family {family.String()}");
            }
            t = existing;
            return null;
        }
        t = new Table(name, f, GetNewTableHandle());
        f.Tables[name] = t;
        f.TableHandles[t.GetHandle()] = t;
        return null;
    }

    private ulong GetNewTableHandle() => Interlocked.Increment(ref _tableHandleCounter);

    internal ulong TableHandleCounter => Volatile.Read(ref _tableHandleCounter);

    /// <summary>Adds a table and fails if it exists (CreateTable).</summary>
    public AnnotatedError? CreateTable(AddressFamily family, string name, out Table? t) => AddTable(family, name, true, out t);

    /// <summary>Deletes a table (DeleteTable).</summary>
    public AnnotatedError? DeleteTable(AddressFamily family, string tableName, out bool deleted)
    {
        deleted = false;
        Table? t = null;
        AnnotatedError? err = Nft.ValidateAddressFamily(family) ?? GetTable(family, tableName, 0, out t);
        if (err is not null)
        {
            return err;
        }
        foreach (Chain c in t!.Chains!.Values)
        {
            err = RemoveChainFromCache(c);
            if (err is not null)
            {
                return err;
            }
        }
        ulong handle = t.GetHandle();
        t.Destroy();
        Filters[(int)family]!.Tables.Remove(tableName);
        Filters[(int)family]!.TableHandles.Remove(handle);
        deleted = true;
        return null;
    }

    /// <summary>Looks up a chain (GetChain).</summary>
    public AnnotatedError? GetChain(AddressFamily family, string tableName, string chainName, out Chain? c)
    {
        c = null;
        AnnotatedError? err = GetTable(family, tableName, 0, out Table? t);
        return err ?? t!.GetChain(chainName, out c);
    }

    /// <summary>Adds a chain to a table and attaches base chains to their hooks (AddChainToTable).</summary>
    public AnnotatedError? AddChainToTable(Table tab, string chainName, BaseChainInfo? bcInfo, string comment, bool errorOnDuplicate, uint chainFlags, byte[]? udata, byte policy, out Chain? chain)
    {
        AnnotatedError? err = tab.AddChain(chainName, bcInfo, comment, errorOnDuplicate, out chain);
        if (err is not null)
        {
            return err;
        }
        chain!.SetFlags((byte)chainFlags);
        if (udata is not null)
        {
            err = chain.SetUserData(udata);
            if (err is not null)
            {
                chain = null;
                return err;
            }
        }
        if (chain.IsBaseChain())
        {
            BaseChainInfo? info = chain.GetBaseChainInfo();
            if (info is null)
            {
                chain = null;
                return NewAnnotatedError(ErrInvalidArgument, $"base chain info is nil for chain {chainName}");
            }
            info.PolicyDrop = policy == Linux.NF_DROP;
            err = AddChainToCache(chain);
            if (err is not null)
            {
                chain = null;
                return err;
            }
            if (bcInfo!.BcType == BaseChainType.BaseChainTypeNat)
            {
                InitConnTrackOnce();
                SetNATState(true);
            }
        }
        return null;
    }

    /// <summary>Deletes a chain by name (DeleteChainFromTable).</summary>
    public AnnotatedError? DeleteChainFromTable(Table tab, string chainName, out bool deleted)
    {
        deleted = false;
        if (!tab.Chains!.TryGetValue(chainName, out Chain? c))
        {
            return null;
        }
        AnnotatedError? err = RemoveChainFromCache(c);
        if (err is not null)
        {
            return err;
        }
        deleted = tab.DeleteChain(c);
        return null;
    }

    /// <summary>The number of address family slots (TableCount; Go returns len of the array).</summary>
    public int TableCount() => Filters.Length;

    internal AnnotatedError? RemoveChainFromCache(Chain c)
    {
        if (!c.IsBaseChain())
        {
            return null;
        }
        int hook = (int)c.GetBaseChainInfo()!.Hook;
        switch (c.GetAddressFamily())
        {
            case AddressFamily.IP:
                return Ip4InetBaseChains[hook].DetachBaseChain(c);
            case AddressFamily.IP6:
                return Ip6InetBaseChains[hook].DetachBaseChain(c);
            case AddressFamily.Inet:
                return Ip4InetBaseChains[hook].DetachBaseChain(c) ?? Ip6InetBaseChains[hook].DetachBaseChain(c);
        }
        return null;
    }

    internal AnnotatedError? AddChainToCache(Chain c)
    {
        if (!c.IsBaseChain())
        {
            return null;
        }
        int hook = (int)c.GetBaseChainInfo()!.Hook;
        switch (c.GetAddressFamily())
        {
            case AddressFamily.IP:
                return Ip4InetBaseChains[hook].AttachBaseChain(c);
            case AddressFamily.IP6:
                return Ip6InetBaseChains[hook].AttachBaseChain(c);
            case AddressFamily.Inet:
                return Ip4InetBaseChains[hook].AttachBaseChain(c) ?? Ip6InetBaseChains[hook].AttachBaseChain(c);
        }
        return null;
    }

    /// <summary>Creates the conntrack table once (InitConnTrackOnce).</summary>
    public void InitConnTrackOnce()
    {
        if (ConnTrack is null)
        {
            (ConnTrack, ConnTrackReaper) = Gvx.Tcpip.Stack.ConnTrack.NewConnTrackWithReaper(Clock, new RngConnTrack(Rng), null);
        }
    }

    private sealed class RngConnTrack(Rand.RNG rng) : IConnTrackRNG
    {
        public uint Uint32() => rng.Uint32();
    }

    /// <summary>The conntrack table, or null (GetConnTrack).</summary>
    public ConnTrack? GetConnTrack() => ConnTrack;

    /// <summary>Enables or disables NAT evaluation (SetNATState).</summary>
    public void SetNATState(bool enabled) => NatEnabled = enabled;

    /// <summary>Deletes rules by table, chain, and handle (DeleteRule).</summary>
    public AnnotatedError? DeleteRule(Dictionary<ushort, BytesView> attrs, AddressFamily family, NfTableMsgType msgType, MessageSet ms)
    {
        if (!attrs.TryGetValue(Linux.NFTA_RULE_TABLE, out BytesView tabName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_RULE_TABLE attribute is malformed or not found");
        }
        bool destroy = msgType.Value == Linux.NFT_MSG_DESTROYRULE;
        AnnotatedError? err = GetTable(family, tabName.ToString(), (uint)ms.PortID, out Table? tab);
        if (err is not null)
        {
            return err.GetError() == ErrNoFileOrDir && destroy ? null : err;
        }
        Chain? chain = null;
        if (attrs.TryGetValue(Linux.NFTA_RULE_CHAIN, out BytesView chainName))
        {
            err = tab!.GetChain(chainName.ToString(), out chain);
            if (err is not null)
            {
                return err.GetError() == ErrNoFileOrDir && destroy ? null : err;
            }
        }
        if (chain is null)
        {
            foreach (Chain c in tab!.GetChains().Values)
            {
                if ((c.GetFlags() & Linux.NFT_CHAIN_BINDING) != 0)
                {
                    continue;
                }
                c.DeleteAllRules();
            }
            return null;
        }
        if ((chain.GetFlags() & Linux.NFT_CHAIN_BINDING) != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "operation not supported on binding chains");
        }
        if (attrs.TryGetValue(Linux.NFTA_RULE_HANDLE, out BytesView handleBytes))
        {
            if (!handleBytes.TryUint64(out ulong ruleHandle))
            {
                return NewAnnotatedError(ErrInvalidArgument, "rule handle attribute is malformed or not found");
            }
            err = chain.GetRuleByHandle(Nlmsg.NetToHostU64(ruleHandle), out Rule? rule);
            if (err is not null)
            {
                return err.GetError() == ErrNoFileOrDir && destroy ? null : err;
            }
            return chain.DeleteRule(rule!);
        }
        chain.DeleteAllRules();
        return null;
    }

    private static readonly NlaPolicy[] s_chainCountersPolicy = NftAttrs.Policy(
        (Linux.NFTA_COUNTER_PACKETS, new NlaPolicy((byte)Linux.NLA_U64)),
        (Linux.NFTA_COUNTER_BYTES, new NlaPolicy((byte)Linux.NLA_U64)));

    /// <summary>Parses NFTA_CHAIN_COUNTERS (ParseChainCounter).</summary>
    public static AnnotatedError? ParseChainCounter(BytesView data, out ChainCounter? counter)
    {
        counter = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(new AttrsView(data.Memory), new NfParseOpts { Policy = s_chainCountersPolicy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        bool okP = NftAttrs.AttrNetToHostU64(Linux.NFTA_COUNTER_PACKETS, attrs!, out ulong pkts);
        bool okB = NftAttrs.AttrNetToHostU64(Linux.NFTA_COUNTER_BYTES, attrs!, out ulong bytes);
        if (!okP || !okB)
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_COUNTER_PACKETS and NFTA_COUNTER_BYTES are required in NFTA_CHAIN_COUNTERS");
        }
        counter = new ChainCounter(bytes, pkts);
        return null;
    }

    /// <summary>Parses one expression attribute (ParseExpr).</summary>
    public static AnnotatedError? ParseExpr(AttrsView attrs, out ExprInfo info)
    {
        info = default;
        if (!NftAttrs.NfParse(attrs, out Dictionary<ushort, BytesView> exprAttrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse attributes for expression");
        }
        if (!exprAttrs.TryGetValue(Linux.NFTA_EXPR_NAME, out BytesView name))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_EXPR_NAME attribute is malformed or not found");
        }
        AttrsView exprData = exprAttrs.TryGetValue(Linux.NFTA_EXPR_DATA, out BytesView data) ? new AttrsView(data.Memory) : default;
        info = new ExprInfo(name.ToString(), exprData);
        return null;
    }

    /// <summary>Parses a list of NFTA_LIST_ELEM expressions (ParseNestedExprs).</summary>
    public static AnnotatedError? ParseNestedExprs(AttrsView nestedAttrBytes, int maxExprs, out List<ExprInfo>? exprInfos)
    {
        exprInfos = null;
        int numExprs = 0;
        while (!nestedAttrBytes.Empty())
        {
            if (!nestedAttrBytes.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                exprInfos = null;
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse list attribute for rules");
            }
            nestedAttrBytes = rest;
            if ((hdr.Type & Linux.NLA_TYPE_MASK) != Linux.NFTA_LIST_ELEM)
            {
                exprInfos = null;
                return NewAnnotatedError(ErrInvalidArgument, "parsed attribute is not of type NFTA_LIST_ELEM");
            }
            if (numExprs == maxExprs)
            {
                exprInfos = null;
                return NewAnnotatedError(ErrInvalidArgument, "too many expressions specified for rule");
            }
            numExprs++;
            AnnotatedError? err = ParseExpr(new AttrsView(value), out ExprInfo info);
            if (err is not null)
            {
                exprInfos = null;
                return err;
            }
            (exprInfos ??= []).Add(info);
        }
        return null;
    }

    /// <summary>Answers an NFNL_MSG_COMPAT_GET request with the best revision (ProcessCompatMessage).</summary>
    public AnnotatedError? ProcessCompatMessage(NetlinkMessageHeader hdr, MessageSet ms, Dictionary<ushort, BytesView> attrs, AddressFamily family)
    {
        if (family != AddressFamily.IP && family != AddressFamily.IP6)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"unsupported protocol {family.String()}");
        }
        NfTableMsgType msgType = hdr.NetFilterMsgType();
        if (msgType.Value != Linux.NFNL_MSG_COMPAT_GET)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"unsupported message type: {msgType.Value}");
        }
        if (!attrs.TryGetValue(Linux.NFTA_COMPAT_NAME, out BytesView nameAttr))
        {
            return NewAnnotatedError(ErrInvalidArgument, "missing NFTA_COMPAT_NAME attribute");
        }
        string name = nameAttr.ToString();
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_COMPAT_REV, attrs, out uint rev))
        {
            return NewAnnotatedError(ErrInvalidArgument, "missing or invalid NFTA_COMPAT_REV attribute");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_COMPAT_TYPE, attrs, out uint isTarget))
        {
            return NewAnnotatedError(ErrInvalidArgument, "invalid NFTA_COMPAT_TYPE attribute");
        }
        AnnotatedError? err = isTarget == 1
            ? Compat.LookupCompatTargetRevision(name, rev, family, out uint bestRev)
            : Compat.LookupCompatMatchRevision(name, rev, family, out bestRev);
        if (err is not null)
        {
            return err;
        }
        Message m = ms.AddMessage(new NetlinkMessageHeader
        {
            Type = (ushort)((Linux.NFNL_SUBSYS_NFT_COMPAT << 8) | Linux.NFNL_MSG_COMPAT_GET),
            Seq = hdr.Seq,
        });
        m.Put(new NetFilterGenMsg { Family = Nft.AfProtocol(family), Version = (byte)Linux.NFNETLINK_V0, ResourceID = 0 });
        m.PutAttrString(Linux.NFTA_COMPAT_NAME, name);
        m.PutAttr(Linux.NFTA_COMPAT_REV, Nlmsg.PutU32(bestRev));
        m.PutAttr(Linux.NFTA_COMPAT_TYPE, Nlmsg.PutU32(isTarget));
        return null;
    }
}

/// <summary>The tables of one address family (nftables.addressFamilyFilter).</summary>
internal sealed class AddressFamilyFilter(AddressFamily family, NFTables nftState)
{
    public readonly AddressFamily Family = family;
    public readonly NFTables NftState = nftState;
    public readonly Dictionary<string, Table> Tables = [];
    public readonly Dictionary<ulong, Table> TableHandles = [];
    public readonly Dictionary<NFHook, HookFunctionStack> HfStacks = [];
}

/// <summary>The base chains of one hook sorted by priority (nftables.hookFunctionStack).</summary>
internal sealed class HookFunctionStack
{
    public List<Chain>? BaseChains;
    public List<Chain>? NatBaseChains;

    public List<Chain>? Get(bool nat) => nat ? NatBaseChains : BaseChains;

    // appendBaseChain: slices.BinarySearchFunc finds the first chain whose
    // priority is not below the new one, so equal priorities go first.
    private static bool AppendBaseChain(ref List<Chain>? list, Chain c)
    {
        if (c.BaseChainInfoValue is null)
        {
            return false;
        }
        if (list is null || list.Count == 0)
        {
            list = [c];
            return true;
        }
        long p = c.BaseChainInfoValue.Priority.GetValue();
        int lo = 0, hi = list.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (list[mid].BaseChainInfoValue!.Priority.GetValue() - p < 0)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid;
            }
        }
        list.Insert(lo, c);
        return true;
    }

    private static bool RemoveBaseChain(List<Chain>? list, Chain c)
    {
        if (list is null)
        {
            return false;
        }
        int idx = list.FindIndex(x => ReferenceEquals(x, c));
        if (idx == -1)
        {
            return false;
        }
        list.RemoveAt(idx);
        return true;
    }

    public AnnotatedError? AttachBaseChain(Chain chain)
    {
        bool ok = chain.BaseChainInfoValue!.BcType == BaseChainType.BaseChainTypeNat
            ? AppendBaseChain(ref NatBaseChains, chain)
            : AppendBaseChain(ref BaseChains, chain);
        return ok ? null : NewAnnotatedError(ErrInvalidArgument, $"failed to append base chain: {chain.GetName()}");
    }

    public AnnotatedError? DetachBaseChain(Chain c)
    {
        if (RemoveBaseChain(BaseChains, c) || RemoveBaseChain(NatBaseChains, c))
        {
            return null;
        }
        return NewAnnotatedError(ErrNoFileOrDir, $"failed to detach base chain: {c.GetName()}, chain not found");
    }
}

/// <summary>An nftables table (nftables.Table).</summary>
public sealed class Table
{
    internal string Name;
    internal AddressFamilyFilter? AfFilter;
    internal Dictionary<string, Chain>? Chains = [];
    internal Dictionary<ulong, Chain>? ChainHandles = [];
    internal Dictionary<uint, Chain>? ChainIDs;
    internal HashSet<TableFlag>? FlagSet = [];
    internal Dictionary<string, NftSet>? Sets = [];
    internal Dictionary<ulong, NftSet>? SetHandles = [];
    private ulong _handleCounter;
    private ulong _handle;
    private uint _owner;
    private byte[]? _userData;

    internal Table(string name, AddressFamilyFilter afFilter, ulong handle)
    {
        Name = name;
        AfFilter = afFilter;
        _handle = handle;
    }

    internal static Table CopyOf(Table table, AddressFamilyFilter afFilter)
    {
        var t = new Table(table.Name, afFilter, table._handle)
        {
            ChainIDs = null,
            _owner = table._owner,
            _userData = table._userData?.ToArray(),
            _handleCounter = table._handleCounter,
        };
        return t;
    }

    public string GetName() => Name;

    public AddressFamily GetAddressFamily() => AfFilter!.Family;

    public ulong GetHandle() => _handle;

    public uint GetOwner() => _owner;

    public AnnotatedError? SetOwner(uint nlpid)
    {
        if (HasOwner())
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"table {Name} already has an owner");
        }
        FlagSet!.Add(TableFlag.TableFlagOwner);
        _owner = nlpid;
        return null;
    }

    public bool HasOwner() => FlagSet!.Contains(TableFlag.TableFlagOwner);

    public byte[]? GetUserData() => _userData;

    public bool HasUserData() => _userData is not null;

    public AnnotatedError? SetUserData(ReadOnlySpan<byte> data)
    {
        if (_userData is not null)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"table {Name} already has user data");
        }
        _userData = data.ToArray();
        return null;
    }

    public bool IsDormant() => FlagSet!.Contains(TableFlag.TableFlagDormant);

    public void SetDormant(bool dormant)
    {
        if (dormant)
        {
            FlagSet!.Add(TableFlag.TableFlagDormant);
        }
        else
        {
            FlagSet!.Remove(TableFlag.TableFlagDormant);
        }
    }

    /// <summary>The Linux table flags (GetLinuxFlagSet).</summary>
    public AnnotatedError? GetLinuxFlagSet(out uint flags)
    {
        flags = 0;
        foreach (TableFlag flag in FlagSet!)
        {
            switch (flag)
            {
                case TableFlag.TableFlagDormant:
                    flags |= Linux.NFT_TABLE_F_DORMANT;
                    break;
                case TableFlag.TableFlagOwner:
                    flags |= Linux.NFT_TABLE_F_OWNER;
                    break;
                default:
                    flags = 0;
                    return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"unsupported flag {(long)flag}");
            }
        }
        return null;
    }

    /// <summary>The Linux table flags a user may set (GetLinuxUserFlagSet).</summary>
    public AnnotatedError? GetLinuxUserFlagSet(out byte flags)
    {
        flags = 0;
        AnnotatedError? err = GetLinuxFlagSet(out uint f);
        if (err is not null)
        {
            return err;
        }
        flags = (byte)(f & Linux.NFT_TABLE_F_MASK);
        return null;
    }

    public AnnotatedError? GetChain(string chainName, out Chain? c)
    {
        if (Chains is null || !Chains.TryGetValue(chainName, out c))
        {
            c = null;
            return NewAnnotatedError(ErrNoFileOrDir, $"chain {chainName} not found for table {Name}");
        }
        return null;
    }

    public AnnotatedError? GetChainByHandle(ulong chainHandle, out Chain? c)
    {
        if (ChainHandles is null || !ChainHandles.TryGetValue(chainHandle, out c))
        {
            c = null;
            return NewAnnotatedError(ErrNoFileOrDir, $"chain {chainHandle} not found for table {Name}");
        }
        return null;
    }

    public AnnotatedError? GetChainByID(uint chainID, out Chain? c)
    {
        if (ChainIDs is null || !ChainIDs.TryGetValue(chainID, out c))
        {
            c = null;
            return NewAnnotatedError(ErrNoFileOrDir, $"chain ID {chainID} not found for table {Name}");
        }
        return null;
    }

    public void RegisterChainID(uint chainID, Chain c) => (ChainIDs ??= [])[chainID] = c;

    public void ClearChainIDs() => ChainIDs = null;

    internal void PruneUnused()
    {
        while (true)
        {
            var toDelete = new List<Chain>();
            foreach (Chain c in Chains!.Values)
            {
                if (c.IsAnonymousChain() && !c.IsBound())
                {
                    toDelete.Add(c);
                }
            }
            if (toDelete.Count == 0)
            {
                break;
            }
            foreach (Chain c in toDelete)
            {
                DeleteChain(c);
            }
        }
        ClearChainIDs();
    }

    public Dictionary<string, Chain> GetChains() => Chains!;

    internal ulong GetNewHandle() => Interlocked.Increment(ref _handleCounter);

    internal ulong HandleCounter => Volatile.Read(ref _handleCounter);

    internal AnnotatedError? AddChain(string name, BaseChainInfo? info, string comment, bool errorOnDuplicate, out Chain? chain)
    {
        if (Chains!.TryGetValue(name, out Chain? existing))
        {
            if (errorOnDuplicate)
            {
                chain = null;
                return NewAnnotatedError(ErrExists, $"chain {name} already exists for table {Name}");
            }
            chain = existing;
            return null;
        }
        var c = new Chain(name, this) { BaseChainInfoValue = info, Comment = comment };
        if (info is not null)
        {
            AnnotatedError? err = c.SetBaseChainInfo(info);
            if (err is not null)
            {
                chain = null;
                return err;
            }
        }
        c.Handle = GetNewHandle();
        Chains[name] = c;
        ChainHandles![c.Handle] = c;
        chain = c;
        return null;
    }

    internal bool DeleteChain(Chain c)
    {
        if (c.BaseChainInfoValue is not null)
        {
            NFHook hook = c.BaseChainInfoValue.Hook;
            HookFunctionStack hfStack = AfFilter!.HfStacks[hook];
            AnnotatedError? err = hfStack.DetachBaseChain(c);
            if (err is not null)
            {
                throw new InvalidOperationException($"failed to detach base chain {c.GetName()} from hook {hook.String()}: {err}");
            }
            if ((hfStack.BaseChains?.Count ?? 0) == 0 && (hfStack.NatBaseChains?.Count ?? 0) == 0)
            {
                AfFilter.HfStacks.Remove(hook);
            }
        }
        Chains!.Remove(c.Name);
        ChainHandles!.Remove(c.Handle);
        c.Destroy();
        return true;
    }

    internal bool DeleteSet(NftSet s)
    {
        if (!Sets!.ContainsKey(s.Name))
        {
            return false;
        }
        Sets.Remove(s.Name);
        SetHandles!.Remove(s.Handle);
        s.Destroy();
        return true;
    }

    internal void Destroy()
    {
        foreach (Chain c in Chains!.Values)
        {
            c.DeleteAllRules();
        }
        foreach (NftSet s in Sets!.Values.ToArray())
        {
            DeleteSet(s);
        }
        foreach (Chain c in Chains.Values.ToArray())
        {
            DeleteChain(c);
        }
        Name = "";
        Chains = null;
        ChainHandles = null;
        Sets = null;
        SetHandles = null;
        FlagSet = null;
        _userData = null;
        AfFilter = null;
        _handle = 0;
        _handleCounter = 0;
        _owner = 0;
    }

    public int ChainCount() => Chains!.Count;

    /// <summary>Renames a chain (RenameChain).</summary>
    public AnnotatedError? RenameChain(Chain c, string newName)
    {
        string currName = c.Name;
        if (currName == newName)
        {
            return null;
        }
        if (Chains!.TryGetValue(newName, out Chain? existing))
        {
            return ReferenceEquals(existing, c) ? null : NewAnnotatedError(ErrExists, $"chain {newName} already exists for table {Name}");
        }
        Chains.Remove(currName);
        c.Name = newName;
        Chains[newName] = c;
        return null;
    }
}

/// <summary>An nftables chain (nftables.Chain).</summary>
public sealed class Chain
{
    internal string Name;
    internal Table? Table;
    internal ulong Handle;
    private byte _flags;
    internal BaseChainInfo? BaseChainInfoValue;
    internal List<Rule> Rules = [];
    internal Dictionary<ulong, Rule>? HandleToRule = [];
    private byte[]? _userData;
    private uint _chainUse;
    internal string Comment = "";
    private ChainCounter? _counter;

    internal Chain(string name, Table? table)
    {
        Name = name;
        Table = table;
    }

    internal static Chain CopyOf(Chain chain, Table tableCopy) => new(chain.Name, tableCopy)
    {
        Handle = chain.Handle,
        _flags = chain._flags,
        _userData = chain._userData?.ToArray(),
        _chainUse = chain._chainUse,
        Comment = chain.Comment,
    };

    public string GetName() => Name;

    public AnnotatedError? SetName(string name)
    {
        if (Table is not null)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"Cannot change the name of chain {Name} that is already attached to table {Table.Name}");
        }
        Name = name;
        return null;
    }

    public AddressFamily GetAddressFamily() => Table!.GetAddressFamily();

    public Table? GetTable() => Table;

    public ulong GetHandle() => Handle;

    public byte GetFlags() => _flags;

    public void SetFlags(byte flags) => _flags = flags;

    public byte[]? GetUserData() => _userData;

    public AnnotatedError? SetUserData(ReadOnlySpan<byte> data)
    {
        if (_userData is not null)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"chain {Name} already has user data");
        }
        _userData = data.ToArray();
        return null;
    }

    public bool HasUserData() => _userData is not null;

    public bool IsBaseChain() => BaseChainInfoValue is not null;

    public bool IsAnonymousChain() => (_flags & Linux.NFT_CHAIN_BINDING) != 0;

    public bool IsBound() => IsAnonymousChain() && GetChainUse() > 0;

    public bool IncrementChainUse()
    {
        if (_chainUse == uint.MaxValue)
        {
            return false;
        }
        _chainUse++;
        return true;
    }

    public void DecrementChainUse()
    {
        if (_chainUse > 0)
        {
            _chainUse--;
        }
        else
        {
            Log.BugTraceback($"chain: {Name} has chainUse underflow");
        }
    }

    public BaseChainInfo? GetBaseChainInfo() => BaseChainInfoValue;

    public AnnotatedError? SetPolicy(byte policy)
    {
        if (!IsBaseChain())
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"chain {Name} is not a base chain");
        }
        if (policy != Linux.NF_DROP && policy != Linux.NF_ACCEPT)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid policy {policy}");
        }
        BaseChainInfoValue!.PolicyDrop = policy == Linux.NF_DROP;
        return null;
    }

    internal AnnotatedError? SetBaseChainInfo(BaseChainInfo info)
    {
        AnnotatedError? err = Nft.ValidateBaseChainInfo(info, GetAddressFamily());
        if (err is not null)
        {
            return err;
        }
        Dictionary<NFHook, HookFunctionStack> hfStacks = Table!.AfFilter!.HfStacks;
        if (BaseChainInfoValue is not null && BaseChainInfoValue.Hook != info.Hook)
        {
            // Go dereferences a nil stack here if the old hook has none.
            err = hfStacks[BaseChainInfoValue.Hook].DetachBaseChain(this);
            if (err is not null)
            {
                return err;
            }
        }
        if (!hfStacks.TryGetValue(info.Hook, out HookFunctionStack? hf))
        {
            hfStacks[info.Hook] = hf = new HookFunctionStack();
        }
        BaseChainInfoValue = info;
        hf.AttachBaseChain(this);
        return null;
    }

    public uint GetChainUse() => _chainUse;

    public string GetComment() => Comment;

    public void SetComment(string comment) => Comment = comment;

    public List<Rule> GetRules() => Rules;

    public ChainCounter? Counter() => _counter;

    public void SetCounter(ChainCounter? counter) => _counter = counter;

    /// <summary>Registers a rule at index, or at the end for -1 (RegisterRule).</summary>
    public AnnotatedError? RegisterRule(Rule rule, int index)
    {
        if (rule.Chain is not null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "rule chain is malformed");
        }
        if (index < -1 || index > RuleCount())
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid index {index} for rule registration with {RuleCount()} rule(s)");
        }
        foreach (Operation op in rule.Ops)
        {
            AnnotatedError? err = op.CheckCompatibility(new OpCompatCtx(this));
            if (err is not null)
            {
                return err;
            }
            if (!IsJumpOrGotoOperation(op, out Chain? nextChain))
            {
                continue;
            }
            if (nextChain is null)
            {
                return NewAnnotatedError(ErrNoFileOrDir, "jump or goto operation does not have a target chain");
            }
            err = nextChain.CheckLoops(this, 0);
            if (err is not null)
            {
                return err;
            }
        }
        rule.Chain = this;
        rule.Handle = Table!.GetNewHandle();
        HandleToRule![rule.Handle] = rule;
        if (index == -1 || index == RuleCount())
        {
            Rules.Add(rule);
        }
        else
        {
            Rules.Insert(index, rule);
        }
        return null;
    }

    public AnnotatedError? RegisterBeforeExistingRule(Rule newRule, Rule oldRule)
    {
        AnnotatedError? err = GetRuleIndex(oldRule, out int index);
        return err ?? RegisterRule(newRule, index);
    }

    public AnnotatedError? RegisterAfterExistingRule(Rule newRule, Rule oldRule)
    {
        AnnotatedError? err = GetRuleIndex(oldRule, out int index);
        return err ?? RegisterRule(newRule, index + 1);
    }

    public AnnotatedError? UnregisterRuleByIndex(int index, out Rule? rule)
    {
        AnnotatedError? err = GetRule(index, out rule);
        if (err is not null)
        {
            return err;
        }
        if (index == -1)
        {
            index = RuleCount() - 1;
        }
        Rules.RemoveAt(index);
        rule!.Chain = null;
        HandleToRule!.Remove(rule.Handle);
        return null;
    }

    public AnnotatedError? GetRule(int index, out Rule? rule)
    {
        rule = null;
        if (index < -1 || index > RuleCount() - 1 || (index == -1 && RuleCount() == 0))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid index {index} for rule retrieval with {RuleCount()} rule(s)");
        }
        rule = index == -1 ? Rules[RuleCount() - 1] : Rules[index];
        return null;
    }

    public AnnotatedError? GetRuleByHandle(ulong handle, out Rule? rule)
    {
        if (HandleToRule is null || !HandleToRule.TryGetValue(handle, out rule))
        {
            rule = null;
            return NewAnnotatedError(ErrNoFileOrDir, $"rule with handle {handle} not found for chain {Name}");
        }
        return null;
    }

    public AnnotatedError? GetRuleIndex(Rule r, out int index)
    {
        for (int i = 0; i < Rules.Count; i++)
        {
            if (ReferenceEquals(Rules[i], r))
            {
                index = i;
                return null;
            }
        }
        index = -1;
        return NewAnnotatedError(ErrInvalidArgument, $"index of rule with handle {r.Handle} not found for chain {Name}");
    }

    public int RuleCount() => Rules.Count;

    internal static bool IsJumpOrGotoOperation(Operation op, out Chain? chain)
    {
        chain = null;
        if (op is not Immediate imm || imm.DataType != Linux.NFT_DATA_VERDICT)
        {
            return false;
        }
        Verdict v = imm.VerdictValue;
        if (v.Code != NftConsts.VC(Linux.NFT_JUMP) && v.Code != NftConsts.VC(Linux.NFT_GOTO))
        {
            return false;
        }
        chain = v.Chain;
        return true;
    }

    internal AnnotatedError? CheckLoops(Chain source, int depth)
    {
        if (depth >= NftConsts.NestedJumpLimit)
        {
            return NewAnnotatedError(ErrTooManyLinks, $"chain {Name} has exceeded the nested jump limit of {NftConsts.NestedJumpLimit}");
        }
        if (ReferenceEquals(this, source))
        {
            return NewAnnotatedError(ErrTooManyLinks, $"chain {Name} cannot jump to itself");
        }
        foreach (Rule rule in Rules)
        {
            foreach (Operation op in rule.Ops)
            {
                if (!IsJumpOrGotoOperation(op, out Chain? next))
                {
                    continue;
                }
                if (next is null)
                {
                    return NewAnnotatedError(ErrNoFileOrDir, "jump or goto operation does not have a target chain");
                }
                depth++;
                AnnotatedError? err = next.CheckLoops(source, depth);
                if (err is not null)
                {
                    return err;
                }
                depth--;
            }
        }
        return null;
    }

    internal AnnotatedError? EvaluateFromRule(int rIdx, int jumpDepth, ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        if (jumpDepth >= NftConsts.NestedJumpLimit)
        {
            return NewAnnotatedError(ErrTooManyLinks, $"exceeded nested jump limit of {NftConsts.NestedJumpLimit}");
        }
        regs.Verdict.Code = NftConsts.VC(Linux.NFT_CONTINUE);
        OpEvalCtx ctx = evalCtx;
        List<Rule> rules = Rules;
        for (; rIdx < rules.Count; rIdx++)
        {
            Rule rule = rules[rIdx];
            ctx.Rule = rule;
            rule.Evaluate(ref regs, in ctx);
            uint code = regs.Verdict.Code;
            if (code == NftConsts.VC(Linux.NFT_JUMP) || code == NftConsts.VC(Linux.NFT_GOTO))
            {
                bool jumped = code == NftConsts.VC(Linux.NFT_JUMP);
                if (jumped)
                {
                    jumpDepth++;
                }
                Chain? next = regs.Verdict.Chain;
                if (next is null)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "chain not found for jump/goto verdict");
                }
                AnnotatedError? err = next.EvaluateFromRule(0, jumpDepth, ref regs, in ctx);
                if (err is not null)
                {
                    return err;
                }
                if (!jumped)
                {
                    break;
                }
                jumpDepth--;
            }
            code = regs.Verdict.Code;
            if (code == NftConsts.VC(Linux.NFT_RETURN))
            {
                regs.Verdict.Code = NftConsts.VC(Linux.NFT_CONTINUE);
                return null;
            }
            if (code == NftConsts.VC(Linux.NFT_BREAK))
            {
                regs.Verdict.Code = NftConsts.VC(Linux.NFT_CONTINUE);
                continue;
            }
            if (code == NftConsts.VC(Linux.NFT_CONTINUE))
            {
                continue;
            }
            break;
        }
        return null;
    }

    internal AnnotatedError? Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        _counter?.Add(1, (ulong)evalCtx.Pkt.Size());
        return EvaluateFromRule(0, 0, ref regs, in evalCtx);
    }

    internal AnnotatedError? DeleteRuleAtIndex(int index)
    {
        if (index < 0 || index >= Rules.Count)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"invalid rule index {index} for chain {Name}");
        }
        // Go destroys the rule first, which zeroes its handle; the handle map
        // keeps the old entry (docs/port/divergences.md, upstream defects).
        Rules[index].Destroy();
        return UnregisterRuleByIndex(index, out _);
    }

    public AnnotatedError? DeleteRule(Rule rule)
    {
        AnnotatedError? err = GetRuleIndex(rule, out int index);
        return err ?? DeleteRuleAtIndex(index);
    }

    public void DeleteAllRules()
    {
        foreach (Rule rule in Rules)
        {
            rule.Destroy();
        }
        Rules = [];
        HandleToRule = [];
    }

    internal void Destroy()
    {
        if (GetChainUse() != 0)
        {
            Log.BugTraceback($"chain: {Name} has chainUse {GetChainUse()} != 0");
        }
        DeleteAllRules();
        Name = "";
        _flags = 0;
        Table = null;
        BaseChainInfoValue = null;
        HandleToRule = null;
        Rules = [];
        _userData = null;
        Comment = "";
        Handle = 0;
    }
}

/// <summary>An nftables rule (nftables.Rule).</summary>
public sealed class Rule
{
    internal Chain? Chain;
    internal List<Operation> Ops = [];
    internal ulong Handle;
    private byte[]? _udata;

    public Rule()
    {
    }

    internal static Rule CopyOf(Rule rule, Chain chainCopy)
    {
        var r = new Rule { Chain = chainCopy, Handle = rule.Handle, _udata = rule._udata?.ToArray() };
        r.Ops = new List<Operation>(rule.Ops.Count);
        foreach (Operation op in rule.Ops)
        {
            r.Ops.Add(op.DeepCopy());
        }
        return r;
    }

    internal AnnotatedError? AddOperation(Operation? op)
    {
        if (op is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "operation is nil");
        }
        if (Chain is not null)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "cannot add operation to a rule that is already registered to a chain");
        }
        Ops.Add(op);
        return null;
    }

    /// <summary>Builds an operation from a netlink expression and appends it (AddOpFromExprInfo).</summary>
    public AnnotatedError? AddOpFromExprInfo(NFTables nf, Table tab, ExprInfo exprInfo)
    {
        Operation? op;
        AnnotatedError? err;
        OpType t = Nft.ToOpType(exprInfo.ExprName);
        switch (t)
        {
            case OpType.OpTypeImmediate:
                err = Immediate.Init(tab, exprInfo, out Immediate? imm);
                op = imm;
                break;
            case OpType.OpTypePayload:
                err = PayloadOps.InitPayload(tab, exprInfo, out op);
                break;
            case OpType.OpTypeBitwise:
                err = Bitwise.Init(tab, exprInfo, out Bitwise? bw);
                op = bw;
                break;
            case OpType.OpTypeMeta:
                err = MetaOps.InitMeta(tab, exprInfo, out op);
                break;
            case OpType.OpTypeComparison:
                err = Comparison.Init(tab, exprInfo, out Comparison? cmp);
                op = cmp;
                break;
            case OpType.OpTypeCounter:
                err = Counter.Init(exprInfo, out Counter? cnt);
                op = cnt;
                break;
            case OpType.OpTypeNAT:
                err = NatOp.Init(tab, exprInfo, out NatOp? nat);
                op = nat;
                break;
            case OpType.OpTypeLookup:
                err = LookupOp.Init(tab, exprInfo, out LookupOp? lk);
                op = lk;
                break;
            case OpType.OpTypeFIB:
                err = Fib.Init(tab, exprInfo, out op);
                break;
            case OpType.OpTypeCT:
                err = CtOps.InitCT(tab, exprInfo, out op);
                break;
            case OpType.OpTypeMasq:
                err = MasqOp.Init(tab, exprInfo, out MasqOp? masq);
                op = masq;
                break;
            case OpType.OpTypeMatch:
                err = Compat.InitMatch(tab, exprInfo, out op);
                break;
            case OpType.OpTypeTarget:
                err = Compat.InitTarget(tab, exprInfo, out op);
                break;
            default:
                return NewAnnotatedError(ErrNoFileOrDir, $"unknown expression type not found: {exprInfo.ExprName}");
        }
        if (err is not null)
        {
            return err;
        }
        if (t is OpType.OpTypeCT or OpType.OpTypeNAT or OpType.OpTypeMasq or OpType.OpTypeMatch or OpType.OpTypeTarget)
        {
            nf.InitConnTrackOnce();
        }
        return AddOperation(op);
    }

    public Chain? GetChain() => Chain;

    public ulong GetHandle() => Handle;

    public AnnotatedError? SetUserData(ReadOnlySpan<byte> data)
    {
        if (_udata is not null)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "rule already has user data");
        }
        _udata = data.ToArray();
        return null;
    }

    public bool HasUserData() => _udata is not null;

    public byte[]? GetUserData() => _udata;

    public AddressFamily GetAddressFamily() => Chain!.GetAddressFamily();

    public List<Operation> GetOperations() => Ops;

    internal void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        List<Operation> ops = Ops;
        for (int i = 0; i < ops.Count; i++)
        {
            ops[i].Evaluate(ref regs, in evalCtx);
            if (regs.Verdict.Code != NftConsts.VC(Linux.NFT_CONTINUE))
            {
                break;
            }
        }
    }

    internal void UpdateReferences(Table table, Table sourceTable, Rule sourceRule)
    {
        for (int i = 0; i < Ops.Count; i++)
        {
            Ops[i].UpdateReferences(table, sourceTable, sourceRule.Ops[i]);
        }
    }

    internal void Destroy()
    {
        foreach (Operation op in Ops)
        {
            op.Destroy();
        }
        Chain = null;
        Ops = [];
        Handle = 0;
        _udata = null;
    }
}
