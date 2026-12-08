// Port of pkg/sentry/socket/netlink/netfilter/protocol.go: NETLINK_NETFILTER,
// the nftables netlink interface (tables, chains, rules, generations, sets,
// compat revisions, and batches) over Gvx.Tcpip.Nftables.
//
// The subsystems of ctnetlink_xplat.go live in Conntrack.cs. A batch works
// on a deep copy of the nftables state and publishes it on success.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Nftables;
using AddressFamily = Gvx.Tcpip.Stack.AddressFamily;
using AnnotatedError = Gvx.Syserr.AnnotatedError;
using InetPkg = Gvx.Sentry.Inet.Inet;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using SyserrNetstack = Gvx.Tcpip.SyserrNetstack;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netlink.Netfilter;

/// <summary>The NETLINK_NETFILTER protocol (netfilter.Protocol).</summary>
public sealed partial class Protocol : IProtocol
{
    /// <summary>The largest number of expressions of a rule (maxExprs, NFT_RULE_MAXEXPRS).</summary>
    private const int MaxExprs = 128;

    private static ulong s_chainCounter;

    /// <summary>Creates a NETLINK_NETFILTER protocol (NewProtocol).</summary>
    public static SysErr? NewProtocol(KTask t, out IProtocol? protocol)
    {
        protocol = new Protocol();
        return null;
    }

    int IProtocol.Protocol() => Linux.NETLINK_NETFILTER;

    /// <summary>Netfilter sockets send replies, such as table dumps.</summary>
    public bool CanSend() => true;

    private static AnnotatedError E(SysErr err, string message) => Syserr.NewAnnotatedError(err, message);

    private static SysErr NotSupported => SyserrNetstack.ErrNotSupported;

    /// <summary>Receives a message or a batch (Receive, nfnetlink_rcv).</summary>
    public SysErr? Receive(IContext ctx, NetlinkSocket s, ReadOnlyMemory<byte> buf)
    {
        // Linux ignores messages shorter than a header.
        if (!Nlmsg.Nlmsg.PeekHeader(buf.Span, out NetlinkMessageHeader hdr) || hdr.Length < Linux.NetlinkMessageHeaderSize || (uint)buf.Length < hdr.Length)
        {
            return null;
        }
        // The kernel is the only destination, so the caller gets the error.
        if (!s.NetworkNamespace().HasCapability(ctx, Linux.CAP_NET_ADMIN))
        {
            return SyserrNetstack.ErrNotPermittedNet;
        }
        if (RejectBatch(ctx, s, hdr, buf, out SysErr? rerr))
        {
            return rerr;
        }
        if (hdr.Type == Linux.NFNL_MSG_BATCH_BEGIN)
        {
            var ms = MessageSet.NewMessageSet(s.GetPortID(), hdr.Seq);
            if (ReceiveBatchMessage(ctx, s, ms, buf) is { } err)
            {
                Log.Debugf($"Nftables: Failed to process batch message: {err}");
                s.DumpErrorRaw(buf.Span[..(int)hdr.Length], ms, (int)err.GetError().ToLinux());
            }
            // The set holds the errors and acks of the batch.
            return s.SendResponse(ctx, ms);
        }
        return s.ProcessMessages(ctx, buf);
    }

    // ---- tables ----

    private static AnnotatedError? NewTable(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort flags, MessageSet ms)
    {
        if (!attrs.TryGetValue(Linux.NFTA_TABLE_NAME, out BytesView tabNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Table name attribute is malformed or not found");
        }
        AnnotatedError? err = nft.GetTable(family, tabNameBytes.ToString(), (uint)ms.PortID, out Table? tab);
        if (err is not null && err.GetError() != Syserr.ErrNoFileOrDir)
        {
            return err;
        }
        // An existing table only updates its flags without NLM_F_EXCL and
        // NLM_F_REPLACE (nf_tables_updtable).
        if (tab is not null)
        {
            if ((flags & Linux.NLM_F_EXCL) != 0)
            {
                return E(Syserr.ErrExists, $"Nftables: Table with name: {tab.GetName()} already exists");
            }
            if ((flags & Linux.NLM_F_REPLACE) != 0)
            {
                return E(NotSupported, $"Nftables: Table with name: {tab.GetName()} already exists and NLM_F_REPLACE is not supported");
            }
            return UpdateTable(tab, attrs, ms);
        }

        uint attrFlags = 0;
        if (attrs.TryGetValue(Linux.NFTA_TABLE_FLAGS, out BytesView uflags))
        {
            uflags.TryUint32(out attrFlags);
            attrFlags = Nlmsg.Nlmsg.NetToHostU32(attrFlags);
            // Only user flags may come in NFTA_TABLE_FLAGS.
            if ((attrFlags & ~(uint)Linux.NFT_TABLE_F_MASK) != 0)
            {
                return E(NotSupported, "Nftables: Table flags set are not supported");
            }
        }
        if (nft.CreateTable(family, tabNameBytes.ToString(), out tab) is { } cerr)
        {
            return cerr;
        }
        if (attrs.TryGetValue(Linux.NFTA_TABLE_USERDATA, out BytesView udata) && tab!.SetUserData(udata.Memory.Span) is { } uerr)
        {
            return uerr;
        }
        // Flags apply only once the table exists.
        tab!.SetDormant((attrFlags & Linux.NFT_TABLE_F_DORMANT) != 0);
        if ((attrFlags & Linux.NFT_TABLE_F_OWNER) != 0 && tab.SetOwner((uint)ms.PortID) is { } oerr)
        {
            return oerr;
        }
        return null;
    }

    private static AnnotatedError? UpdateTable(Table tab, Dictionary<ushort, BytesView> attrs, MessageSet ms)
    {
        uint attrFlags = 0;
        if (attrs.TryGetValue(Linux.NFTA_TABLE_FLAGS, out BytesView uflagsBytes))
        {
            // Go declares a new attrFlags here, so the flags stay 0 below.
            if (!uflagsBytes.TryUint32(out uint f))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Table flags attribute is malformed or not found");
            }
            f = Nlmsg.Nlmsg.NetToHostU32(f);
            if ((f & ~(uint)Linux.NFT_TABLE_F_MASK) > 0)
            {
                return E(NotSupported, $"Nftables: Table flags {f} are not supported");
            }
        }
        // A table with an owner updates only with the owner flag (nf_tables_updtable).
        if (tab.HasOwner() && (attrFlags & Linux.NFT_TABLE_F_OWNER) == 0)
        {
            return E(NotSupported, $"Nftables: Table with name: {tab.GetName()} already has an owner but NFT_TABLE_F_OWNER was not set when updating the table");
        }
        if (!tab.HasOwner() && (attrFlags & Linux.NFT_TABLE_F_OWNER) != 0 && tab.SetOwner((uint)ms.PortID) is { } oerr)
        {
            return oerr;
        }
        tab.SetDormant((attrFlags & Linux.NFT_TABLE_F_DORMANT) != 0);
        return null;
    }

    private static AnnotatedError? GetTable(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort msgFlags, MessageSet ms)
    {
        if ((msgFlags & Linux.NLM_F_DUMP) != 0)
        {
            return DumpTables(nft, family, ms);
        }
        if (!attrs.TryGetValue(Linux.NFTA_TABLE_NAME, out BytesView tabNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Table name attribute is malformed or not found");
        }
        // Anybody may read a table, so the port ID is 0 (nf_tables_gettable).
        if (nft.GetTable(family, tabNameBytes.ToString(), 0, out Table? tab) is { } err)
        {
            return err;
        }
        return FillTableInfo(tab!, ms);
    }

    private static AnnotatedError? DumpTablesForFamily(NFTables nft, AddressFamily family, MessageSet ms)
    {
        foreach (Table tab in nft.GetAddressFamilyTables(family)?.Values ?? Enumerable.Empty<Table>())
        {
            if (FillTableInfo(tab, ms) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    private static AnnotatedError? DumpTables(NFTables nft, AddressFamily family, MessageSet ms)
    {
        ms.Multi = true;
        if (family != AddressFamily.Unspec)
        {
            return DumpTablesForFamily(nft, family, ms);
        }
        for (AddressFamily f = 0; f < AddressFamily.NumAFs; f++)
        {
            if (DumpTablesForFamily(nft, f, ms) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    private static NetFilterGenMsg GenMsg(AddressFamily family) => new()
    {
        Family = Nft.AfProtocol(family),
        Version = Linux.NFNETLINK_V0,
    };

    private static ushort NftType(ushort msgType) => (ushort)((Linux.NFNL_SUBSYS_NFTABLES << 8) | msgType);

    private static AnnotatedError? FillTableInfo(Table tab, MessageSet ms)
    {
        if (tab.GetLinuxUserFlagSet(out byte userFlags) is { } err)
        {
            return err;
        }
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = NftType(Linux.NFT_MSG_NEWTABLE) });
        m.Put(GenMsg(tab.GetAddressFamily()));
        m.PutAttrString(Linux.NFTA_TABLE_NAME, tab.GetName());
        m.PutAttr(Linux.NFTA_TABLE_USE, Nlmsg.Nlmsg.PutU32((uint)tab.ChainCount()));
        m.PutAttr(Linux.NFTA_TABLE_HANDLE, Nlmsg.Nlmsg.PutU64(tab.GetHandle()));
        m.PutAttr(Linux.NFTA_TABLE_FLAGS, Nlmsg.Nlmsg.PutU32(userFlags));
        if (tab.HasOwner())
        {
            m.PutAttr(Linux.NFTA_TABLE_OWNER, Nlmsg.Nlmsg.PutU32(tab.GetOwner()));
        }
        if (tab.HasUserData())
        {
            m.PutAttrBytes(Linux.NFTA_TABLE_USERDATA, tab.GetUserData());
        }
        return null;
    }

    private static AnnotatedError? DeleteTable(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, NetlinkMessageHeader hdr, NfTableMsgType msgType, MessageSet ms)
    {
        if (family == AddressFamily.Unspec || (!NftAttrs.HasAttr(Linux.NFTA_TABLE_NAME, attrs) && !NftAttrs.HasAttr(Linux.NFTA_TABLE_HANDLE, attrs)))
        {
            return nft.Flush(family, attrs, (uint)ms.PortID);
        }
        Table? tab;
        AnnotatedError? err;
        if (attrs.TryGetValue(Linux.NFTA_TABLE_HANDLE, out BytesView tabHandleBytes))
        {
            if (!tabHandleBytes.TryUint64(out ulong tabHandle))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Table handle attribute is malformed or not found");
            }
            err = nft.GetTableByHandle(family, Nlmsg.Nlmsg.HostToNetU64(tabHandle), (uint)ms.PortID, out tab);
        }
        else
        {
            if (!attrs.TryGetValue(Linux.NFTA_TABLE_NAME, out BytesView tabNameBytes))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Table name attribute is malformed or not found");
            }
            err = nft.GetTable(family, tabNameBytes.ToString(), (uint)ms.PortID, out tab);
        }
        if (err is not null)
        {
            // DESTROYTABLE ignores a missing table.
            if (err.GetError() == Syserr.ErrNoFileOrDir && msgType.Value == Linux.NFT_MSG_DESTROYTABLE)
            {
                return null;
            }
            return err;
        }
        // NLM_F_NONREC keeps a table that has chains.
        if ((hdr.Flags & Linux.NLM_F_NONREC) == Linux.NLM_F_NONREC && tab!.ChainCount() > 0)
        {
            return E(Syserr.ErrBusy, $"Nftables: Table with family: {(int)family} and name: {tab.GetName()} already exists");
        }
        return nft.DeleteTable(family, tab!.GetName(), out _);
    }

    // ---- chains ----

    // Ref: net/netfilter/nf_tables_api.c:nf_tables_updchain().
    private AnnotatedError? UpdateChain(Table tab, Chain chain, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort flags, byte policy, uint updateFlags)
    {
        uint cf = chain.GetFlags();
        if ((cf & Linux.NFT_CHAIN_BINDING) != 0)
        {
            return E(Syserr.ErrInvalidArgument, "cannot update binding chains");
        }
        if ((flags & Linux.NLM_F_EXCL) != 0)
        {
            return E(Syserr.ErrExists, $"chain with handle: {chain.GetHandle()} already exists and NLM_F_EXCL is set");
        }
        if ((flags & Linux.NLM_F_REPLACE) != 0)
        {
            return E(NotSupported, $"chain with handle: {chain.GetHandle()} already exists and NLM_F_REPLACE is not supported");
        }
        bool isBaseChain = chain.IsBaseChain();
        if (isBaseChain)
        {
            updateFlags |= Linux.NFT_CHAIN_BASE;
        }
        if ((cf ^ updateFlags) != 0)
        {
            return E(NotSupported, "updating chain flags is not supported");
        }
        // Only base chains have a hook.
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_HOOK, out BytesView hookDataBytes))
        {
            if (!isBaseChain)
            {
                return E(Syserr.ErrExists, "hook attribute specified for regular chain");
            }
            if (ChainParseHook(family, new AttrsView(hookDataBytes.Memory), attrs, out BaseChainInfo? update) is { } herr)
            {
                return herr;
            }
            BaseChainInfo bc = chain.GetBaseChainInfo()!;
            if (bc.LinuxHookNum != update!.LinuxHookNum || bc.Priority.GetValue() != update.Priority.GetValue() || bc.BcType != update.BcType)
            {
                return E(Syserr.ErrExists, "updating hook, priority, or type of existing base chain is not supported");
            }
        }
        // Ref: net/netfilter/nf_tables_api.c:nft_stats_alloc().
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_COUNTERS, out BytesView countersBytes))
        {
            if (!chain.IsBaseChain())
            {
                return E(NotSupported, "chain counters attribute specified for non-base chain");
            }
            if (NFTables.ParseChainCounter(countersBytes, out ChainCounter? counter) is { } cerr)
            {
                return cerr;
            }
            chain.SetCounter(counter);
        }
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_NAME, out BytesView newNameBytes) && NftAttrs.HasAttr(Linux.NFTA_CHAIN_HANDLE, attrs) &&
            tab.RenameChain(chain, newNameBytes.ToString()) is { } rerr)
        {
            return rerr;
        }
        if (NftAttrs.HasAttr(Linux.NFTA_CHAIN_POLICY, attrs) && chain.SetPolicy(policy) is { } perr)
        {
            return perr;
        }
        return null;
    }

    private AnnotatedError? NewChain(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort flags, MessageSet ms, out Chain? result)
    {
        result = null;
        if (!attrs.TryGetValue(Linux.NFTA_TABLE_NAME, out BytesView tabNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Table name attribute is malformed or not found");
        }
        if (nft.GetTable(family, tabNameBytes.ToString(), (uint)ms.PortID, out Table? tab) is { } terr)
        {
            return terr;
        }
        AnnotatedError? err = GetChain(tab!, attrs, out Chain? chain);
        // NFTA_CHAIN_ID must be set without a name or handle.
        if (chain is null && err is null && !NftAttrs.HasAttr(Linux.NFTA_CHAIN_ID, attrs))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Chain handle or name attribute is malformed or not found");
        }
        // A missing chain means a new chain.
        if (err is not null && err.GetError() != Syserr.ErrNoFileOrDir)
        {
            return err;
        }

        // The default policy is NF_ACCEPT.
        byte policy = Linux.NF_ACCEPT;
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_POLICY, out BytesView policyBytes))
        {
            if (chain is not null && !chain.IsBaseChain())
            {
                return E(NotSupported, "Nftables: Chain policy attribute is not supported for non-base chains");
            }
            if (chain is null && !NftAttrs.HasAttr(Linux.NFTA_CHAIN_HOOK, attrs))
            {
                return E(NotSupported, "Nftables: Chain policy attribute is not supported for new chains without a hook");
            }
            if (!policyBytes.TryUint32(out uint policyData))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Chain policy attribute is malformed or not found");
            }
            // Truncated to one byte on purpose, as nf_tables_newchain does.
            policy = (byte)Nlmsg.Nlmsg.NetToHostU32(policyData);
            if (policy != Linux.NF_DROP && policy != Linux.NF_ACCEPT)
            {
                return E(Syserr.ErrInvalidArgument, $"Nftables: Chain policy attribute {policy} is an invalid value");
            }
        }

        uint chainFlags = 0;
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_FLAGS, out BytesView chainFlagBytes))
        {
            if (!chainFlagBytes.TryUint32(out uint flagData))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Chain flags attribute is malformed or not found");
            }
            chainFlags = Nlmsg.Nlmsg.NetToHostU32(flagData);
        }
        else if (chain is not null)
        {
            // An update without NFTA_CHAIN_FLAGS keeps the chain's flags.
            chainFlags = chain.GetFlags();
        }
        if ((chainFlags & ~(uint)Linux.NFT_CHAIN_FLAGS) != 0)
        {
            return E(NotSupported, "Nftables: Chain flags set are not supported");
        }

        if (chain is not null)
        {
            // Linux returns different errors depending on when it parses hooks
            // (nft_chain_parse_hook).
            if (attrs.TryGetValue(Linux.NFTA_CHAIN_HOOK, out BytesView hookDataBytes))
            {
                if (!chain.IsBaseChain())
                {
                    return E(Syserr.ErrExists, "hook attribute specified for regular chain");
                }
                if (ChainParseHook(family, new AttrsView(hookDataBytes.Memory), attrs, out BaseChainInfo? update) is { } herr)
                {
                    return herr;
                }
                BaseChainInfo bc = chain.GetBaseChainInfo()!;
                if (bc.LinuxHookNum != update!.LinuxHookNum || bc.Priority.GetValue() != update.Priority.GetValue())
                {
                    return E(NotSupported, "updating hook or priority of existing base chain is not supported");
                }
            }
            result = chain;
            return UpdateChain(tab!, chain, attrs, family, flags, policy, chainFlags);
        }
        return AddChain(nft, attrs, tab!, family, policy, chainFlags, out result);
    }

    /// <summary>The chain the handle or name attributes name, if any (getChain).</summary>
    private static AnnotatedError? GetChain(Table tab, Dictionary<ushort, BytesView> attrs, out Chain? chain)
    {
        chain = null;
        // The chain ID only refers to chains from rules and verdict maps
        // (nft_chain_lookup_byid).
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_HANDLE, out BytesView chainHandleBytes))
        {
            if (!chainHandleBytes.TryUint64(out ulong chainHandle))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Chain handle attribute is malformed or not found");
            }
            return tab.GetChainByHandle(Nlmsg.Nlmsg.NetToHostU64(chainHandle), out chain);
        }
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_NAME, out BytesView chainNameBytes))
        {
            return tab.GetChain(chainNameBytes.ToString(), out chain);
        }
        return null;
    }

    private AnnotatedError? AddChain(NFTables nft, Dictionary<ushort, BytesView> attrs, Table tab, AddressFamily family, byte policy, uint chainFlags, out Chain? chain)
    {
        chain = null;
        BaseChainInfo? bcInfo = null;
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_HOOK, out BytesView hookDataBytes))
        {
            if ((chainFlags & Linux.NFT_CHAIN_BINDING) != 0)
            {
                return E(NotSupported, "Nftables: Chain binding attribute is not supported for chains with a hook");
            }
            if (ChainParseHook(family, new AttrsView(hookDataBytes.Memory), attrs, out bcInfo) is { } herr)
            {
                return herr;
            }
            chainFlags |= Linux.NFT_CHAIN_BASE;
        }
        else
        {
            if ((chainFlags & Linux.NFT_CHAIN_BASE) != 0)
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Chain base attribute is invalid for chains without a hook");
            }
            if ((chainFlags & Linux.NFT_CHAIN_HW_OFFLOAD) != 0)
            {
                return E(NotSupported, "Nftables: Chain hardware offload attribute is not supported for chains without a hook");
            }
        }

        ChainCounter? counter = null;
        // nft_addchain ignores NFTA_CHAIN_COUNTERS for regular chains.
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_COUNTERS, out BytesView countersBytes) && bcInfo is not null &&
            NFTables.ParseChainCounter(countersBytes, out counter) is { } cerr)
        {
            return cerr;
        }

        string name;
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_NAME, out BytesView nameBytes))
        {
            name = nameBytes.ToString();
        }
        else
        {
            if ((chainFlags & Linux.NFT_CHAIN_BINDING) == 0)
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Chain name attribute is not found and chain binding is not set");
            }
            name = $"__chain{Interlocked.Increment(ref s_chainCounter)}";
        }

        byte[]? udata = attrs.TryGetValue(Linux.NFTA_CHAIN_USERDATA, out BytesView udataAttr) ? udataAttr.Memory.ToArray() : null;
        if (nft.AddChainToTable(tab, name, bcInfo, "", true, chainFlags, udata, policy, out chain) is { } aerr)
        {
            chain = null;
            return aerr;
        }
        if (counter is not null)
        {
            chain!.SetCounter(counter);
        }
        // Later requests of the same batch may name the chain by its ID.
        if (NftAttrs.AttrNetToHostU32(Linux.NFTA_CHAIN_ID, attrs, out uint chainID))
        {
            tab.RegisterChainID(chainID, chain!);
        }
        return null;
    }

    /// <summary>Parses the hook attributes into a complete BaseChainInfo (chainParseHook).</summary>
    private static AnnotatedError? ChainParseHook(AddressFamily family, AttrsView hdata, Dictionary<ushort, BytesView> attrs, out BaseChainInfo? info)
    {
        info = null;
        if (!NftAttrs.NfParse(hdata, out Dictionary<ushort, BytesView> hookAttrs))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Failed to parse hook attributes");
        }
        if (!NftAttrs.HasAttr(Linux.NFTA_HOOK_HOOKNUM, hookAttrs) || !NftAttrs.HasAttr(Linux.NFTA_HOOK_PRIORITY, hookAttrs))
        {
            return E(Syserr.ErrNoFileOrDir, "Nftables: Hook attributes HOOK_HOOKNUM and/or HOOK_PRIORITY are not found");
        }
        if (!hookAttrs[Linux.NFTA_HOOK_HOOKNUM].TryUint32(out uint hookNum))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Hook attributes HOOK_HOOKNUM is malformed or not found");
        }
        hookNum = Nlmsg.Nlmsg.NetToHostU32(hookNum);
        if (!hookAttrs[Linux.NFTA_HOOK_PRIORITY].TryUint32(out uint prio))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Hook attributes HOOK_PRIORITY is malformed or not found");
        }
        int priority = (int)Nlmsg.Nlmsg.NetToHostU32(prio);

        // Every family defaults to the filter type.
        BaseChainType chainType = BaseChainType.BaseChainTypeFilter;
        if (attrs.TryGetValue(Linux.NFTA_CHAIN_TYPE, out BytesView chainTypeBytes))
        {
            string ct = chainTypeBytes.ToString();
            switch (ct)
            {
                case "filter":
                    chainType = BaseChainType.BaseChainTypeFilter;
                    break;
                case "route":
                    chainType = BaseChainType.BaseChainTypeRoute;
                    break;
                case "nat":
                    chainType = BaseChainType.BaseChainTypeNat;
                    break;
                default:
                    return E(Syserr.ErrNoFileOrDir, $"Nftables: Unknown chain type not found: {ct}");
            }
        }
        if (!Nft.ValidLinuxHook(family, chainType, hookNum))
        {
            return E(NotSupported, "Nftables: Hook attributes HOOK_HOOKNUM is invalid for the given family and chain type");
        }
        if (chainType == BaseChainType.BaseChainTypeNat && priority <= Linux.NF_IP_PRI_CONNTRACK)
        {
            return E(NotSupported, "Nftables: Hook attributes HOOK_PRIORITY is invalid for chain type NAT");
        }
        if (IsNetDevHook(family, hookNum))
        {
            return E(NotSupported, "Nftables: Netdev hooks are not currently supported");
        }
        if (NftAttrs.HasAttr(Linux.NFTA_HOOK_DEV, hookAttrs) || NftAttrs.HasAttr(Linux.NFTA_HOOK_DEVS, hookAttrs))
        {
            return E(NotSupported, "Nftables: Hook attributes DEV and DEVS are not supported for non-netdev hooks");
        }
        if (Nft.StackHook(family, hookNum, out Gvx.Tcpip.Stack.NFHook stackHook) is { } serr)
        {
            return serr;
        }
        info = new BaseChainInfo
        {
            Hook = stackHook,
            LinuxHookNum = hookNum,
            BcType = chainType,
            Priority = Priority.NewIntPriority(priority),
            Device = "",
        };
        return null;
    }

    private static AnnotatedError? GetChainMsg(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort msgFlags, MessageSet ms)
    {
        if ((msgFlags & Linux.NLM_F_DUMP) != 0)
        {
            return DumpChains(nft, family, ms);
        }
        if (!attrs.TryGetValue(Linux.NFTA_CHAIN_TABLE, out BytesView tabNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_CHAIN_TABLE attribute is malformed or not found");
        }
        // Anybody may read a table (nf_tables_getchain).
        if (nft.GetTable(family, tabNameBytes.ToString(), 0, out Table? tab) is { } terr)
        {
            return terr;
        }
        if (!attrs.TryGetValue(Linux.NFTA_CHAIN_NAME, out BytesView chainNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_CHAIN_NAME attribute is malformed or not found");
        }
        if (tab!.GetChain(chainNameBytes.ToString(), out Chain? chain) is { } cerr)
        {
            return cerr;
        }
        return FillChainInfo(chain!, ms);
    }

    private static AnnotatedError? GetBaseChainHookInfo(Chain chain, Message m)
    {
        BaseChainInfo bc = chain.GetBaseChainInfo()!;
        var nested = new NestedAttr();
        nested.PutAttr(Linux.NFTA_HOOK_HOOKNUM, Nlmsg.Nlmsg.PutU32(bc.LinuxHookNum));
        nested.PutAttr(Linux.NFTA_HOOK_PRIORITY, Nlmsg.Nlmsg.PutU32((uint)bc.Priority.GetValue()));
        if (IsNetDevHook(chain.GetAddressFamily(), bc.LinuxHookNum))
        {
            return E(NotSupported, "Nftables: Netdev basechains or basechains attached to Ingress or Egress are not currently supported for getting");
        }
        m.PutNestedAttr(Linux.NFTA_CHAIN_HOOK, nested);
        return null;
    }

    private static AnnotatedError? DumpChainsForFamily(NFTables nft, AddressFamily family, MessageSet ms)
    {
        foreach (Table tab in nft.GetAddressFamilyTables(family)?.Values ?? Enumerable.Empty<Table>())
        {
            foreach (Chain chain in tab.GetChains().Values)
            {
                if (FillChainInfo(chain, ms) is { } err)
                {
                    return err;
                }
            }
        }
        return null;
    }

    private static AnnotatedError? DumpChains(NFTables nft, AddressFamily family, MessageSet ms)
    {
        ms.Multi = true;
        if (family != AddressFamily.Unspec)
        {
            return DumpChainsForFamily(nft, family, ms);
        }
        for (AddressFamily f = 0; f < AddressFamily.NumAFs; f++)
        {
            if (DumpChainsForFamily(nft, f, ms) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    private static AnnotatedError? FillChainInfo(Chain chain, MessageSet ms)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = NftType(Linux.NFT_MSG_NEWCHAIN) });
        m.Put(GenMsg(chain.GetAddressFamily()));
        m.PutAttrString(Linux.NFTA_CHAIN_TABLE, chain.GetTable()!.GetName());
        m.PutAttrString(Linux.NFTA_CHAIN_NAME, chain.GetName());
        m.PutAttr(Linux.NFTA_CHAIN_HANDLE, Nlmsg.Nlmsg.PutU64(chain.GetHandle()));
        if (chain.IsBaseChain())
        {
            if (GetBaseChainHookInfo(chain, m) is { } err)
            {
                return err;
            }
            BaseChainInfo bc = chain.GetBaseChainInfo()!;
            m.PutAttr(Linux.NFTA_CHAIN_POLICY, Nlmsg.Nlmsg.PutU32(bc.PolicyBoolToValue()));
            m.PutAttrString(Linux.NFTA_CHAIN_TYPE, bc.BcType.String());
            // Ref: net/netfilter/nf_tables_api.c:nft_dump_stats().
            if (chain.Counter() is { } counter)
            {
                var nested = new NestedAttr();
                (ulong bytes, ulong packets) = counter.Value();
                nested.PutAttr(Linux.NFTA_COUNTER_PACKETS, Nlmsg.Nlmsg.PutU64(packets));
                nested.PutAttr(Linux.NFTA_COUNTER_BYTES, Nlmsg.Nlmsg.PutU64(bytes));
                m.PutNestedAttr(Linux.NFTA_CHAIN_COUNTERS, nested);
            }
        }
        byte chainFlags = chain.GetFlags();
        if (chainFlags != 0)
        {
            m.PutAttr(Linux.NFTA_CHAIN_FLAGS, Nlmsg.Nlmsg.PutU32(chainFlags));
        }
        m.PutAttr(Linux.NFTA_CHAIN_USE, Nlmsg.Nlmsg.PutU32(chain.GetChainUse()));
        if (chain.HasUserData())
        {
            m.PutAttrBytes(Linux.NFTA_CHAIN_USERDATA, chain.GetUserData());
        }
        return null;
    }

    private static AnnotatedError? DeleteChain(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort msgFlags, NfTableMsgType msgType, MessageSet ms)
    {
        if (!attrs.TryGetValue(Linux.NFTA_TABLE_NAME, out BytesView tabNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_TABLE_NAME attribute is malformed or not found");
        }
        if (nft.GetTable(family, tabNameBytes.ToString(), (uint)ms.PortID, out Table? tab) is { } terr)
        {
            return terr;
        }
        if (GetChain(tab!, attrs, out Chain? chain) is { } err)
        {
            if (err.GetError() == Syserr.ErrNoFileOrDir && msgType.Value == Linux.NFT_MSG_DESTROYCHAIN)
            {
                return null;
            }
            return err;
        }
        if (chain is null)
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Chain not found");
        }
        byte chainFlags = chain.GetFlags();
        if ((chainFlags & Linux.NFT_CHAIN_BINDING) != 0)
        {
            return E(NotSupported, "Nftables: Chains with binding cannot be deleted");
        }
        if (NftAttrs.HasAttr(Linux.NFTA_CHAIN_HOOK, attrs))
        {
            if (msgType.Value == Linux.NFT_MSG_DESTROYCHAIN && (chainFlags & Linux.NFT_CHAIN_HW_OFFLOAD) != 0)
            {
                return E(NotSupported, "Nftables: Hardware offload chains cannot be deleted");
            }
            if (chain.IsBaseChain() && IsNetDevHook(family, chain.GetBaseChainInfo()!.LinuxHookNum))
            {
                return E(NotSupported, "Nftables: Netdev basechains or basechains attached to Ingress or Egress are not currently supported for deleting");
            }
        }
        if ((msgFlags & Linux.NLM_F_NONREC) != 0 && chain.GetChainUse() != 0)
        {
            return E(Syserr.ErrBusy, $"Nftables: Non-recursive delete on a chain with use > 0 is not supported. Chain {chain.GetName()} has chain use {chain.GetChainUse()}");
        }
        // Jumps and gotos keep a chain in use.
        if (chain.GetChainUse() > 0)
        {
            return E(Syserr.ErrBusy, $"Nftables: Deleting a chain with chain use > 0 is not supported. Chain {chain.GetName()} has chain use {chain.GetChainUse()}");
        }
        // Only the absence of the chain matters.
        nft.DeleteChainFromTable(tab!, chain.GetName(), out bool deleted);
        if (!deleted)
        {
            Log.Debugf($"Failed to delete chain {chain.GetName()}");
        }
        return null;
    }

    // ---- rules ----

    private static AnnotatedError? NewRule(NFTables nft, TcpipStack st, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort msgFlags, MessageSet ms)
    {
        if (!attrs.TryGetValue(Linux.NFTA_RULE_TABLE, out BytesView tabNameBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_CHAIN_TABLE attribute is malformed or not found");
        }
        if (nft.GetTable(family, tabNameBytes.ToString(), (uint)ms.PortID, out Table? tab) is { } terr)
        {
            return terr;
        }
        Chain? chain;
        if (attrs.TryGetValue(Linux.NFTA_RULE_CHAIN, out BytesView chainNameBytes))
        {
            if (tab!.GetChain(chainNameBytes.ToString(), out chain) is { } err)
            {
                return err;
            }
        }
        else if (attrs.TryGetValue(Linux.NFTA_RULE_CHAIN_ID, out BytesView chainIDBytes))
        {
            if (!chainIDBytes.TryUint32(out uint chainID))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_RULE_CHAIN_ID attribute is malformed or not found");
            }
            if (tab!.GetChainByID(Nlmsg.Nlmsg.NetToHostU32(chainID), out chain) is { } err)
            {
                return err;
            }
        }
        else
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_RULE_CHAIN or NFTA_RULE_CHAIN_ID attribute is malformed or not found");
        }
        if (chain!.IsBound())
        {
            return E(NotSupported, "Nftables: New rules cannot be added to bound chains");
        }

        Rule? oldRule = null;
        // NFTA_RULE_HANDLE names a rule to replace; NFTA_RULE_POSITION one to
        // insert before or after.
        if (attrs.TryGetValue(Linux.NFTA_RULE_HANDLE, out BytesView handleBytes))
        {
            if (!handleBytes.TryUint64(out ulong ruleHandle))
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Rule handle attribute is malformed or not found");
            }
            if (chain.GetRuleByHandle(Nlmsg.Nlmsg.NetToHostU64(ruleHandle), out Rule? rule) is { } err)
            {
                return err;
            }
            if ((msgFlags & Linux.NLM_F_EXCL) != 0)
            {
                return E(Syserr.ErrExists, $"Nftables: Rule handle {ruleHandle} already exists and NLM_F_EXCL is set");
            }
            if ((msgFlags & Linux.NLM_F_REPLACE) == 0)
            {
                return E(NotSupported, $"Nftables: Rule handle {ruleHandle} exists but NLM_F_REPLACE is not set");
            }
            oldRule = rule;
        }
        else
        {
            if ((msgFlags & Linux.NLM_F_CREATE) == 0 || (msgFlags & Linux.NLM_F_REPLACE) != 0)
            {
                return E(Syserr.ErrInvalidArgument, "Nftables: Rule handle is not specified and NLM_F_CREATE is not set or NLM_F_REPLACE is set");
            }
            if (attrs.TryGetValue(Linux.NFTA_RULE_POSITION, out BytesView posHandleBytes))
            {
                if (!posHandleBytes.TryUint64(out ulong posHandle))
                {
                    return E(Syserr.ErrInvalidArgument, "Nftables: Rule position attribute is malformed or not found");
                }
                if (chain.GetRuleByHandle(Nlmsg.Nlmsg.NetToHostU64(posHandle), out oldRule) is { } err)
                {
                    return err;
                }
            }
            else if (attrs.ContainsKey(Linux.NFTA_RULE_POSITION_ID))
            {
                return E(NotSupported, "Nftables: Rule position id is not supported.");
            }
        }

        List<ExprInfo>? exprInfos = null;
        if (attrs.TryGetValue(Linux.NFTA_RULE_EXPRESSIONS, out BytesView exprBytes) &&
            NFTables.ParseNestedExprs(new AttrsView(exprBytes.Memory), MaxExprs, out exprInfos) is { } perr)
        {
            return perr;
        }
        var newRule = new Rule();
        if (attrs.TryGetValue(Linux.NFTA_RULE_USERDATA, out BytesView udataBytes) && newRule.SetUserData(udataBytes.Memory.Span) is { } uerr)
        {
            return uerr;
        }
        foreach (ExprInfo exprInfo in exprInfos ?? [])
        {
            // The batch works on a copy, so a failure needs no cleanup.
            if (newRule.AddOpFromExprInfo(nft, tab!, exprInfo) is { } oerr)
            {
                return oerr;
            }
        }
        if ((chain.GetFlags() & Linux.NFT_CHAIN_HW_OFFLOAD) != 0)
        {
            return E(NotSupported, "Nftables: Hardware offload chains are not supported.");
        }
        if ((msgFlags & Linux.NLM_F_REPLACE) != 0)
        {
            return E(NotSupported, "Nftables: Replace operations are not currently supported.");
        }
        AnnotatedError? rerr;
        if ((msgFlags & Linux.NLM_F_APPEND) != 0)
        {
            rerr = oldRule is not null ? chain.RegisterAfterExistingRule(newRule, oldRule) : chain.RegisterRule(newRule, -1);
        }
        else
        {
            rerr = oldRule is not null ? chain.RegisterBeforeExistingRule(newRule, oldRule) : chain.RegisterRule(newRule, 0);
        }
        if (rerr is not null)
        {
            return rerr;
        }
        // A rule on a base chain turns nftables evaluation on.
        if (!st.IsNFTablesConfigured() && chain.IsBaseChain())
        {
            st.SetNFTablesConfigured(true);
        }
        return null;
    }

    private static AnnotatedError? GetRule(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort msgFlags, MessageSet ms)
    {
        if ((msgFlags & Linux.NLM_F_DUMP) != 0)
        {
            return DumpRules(nft, attrs, family, ms);
        }
        if (!attrs.TryGetValue(Linux.NFTA_RULE_TABLE, out BytesView tabName))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_TABLE attribute is malformed or not found");
        }
        if (nft.GetTable(family, tabName.ToString(), 0, out Table? tab) is { } terr)
        {
            return terr;
        }
        if (!attrs.TryGetValue(Linux.NFTA_RULE_CHAIN, out BytesView chainName))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_CHAIN_NAME attribute is malformed or not found");
        }
        if (tab!.GetChain(chainName.ToString(), out Chain? chain) is { } cerr)
        {
            return cerr;
        }
        if (!attrs.TryGetValue(Linux.NFTA_RULE_HANDLE, out BytesView ruleHandleBytes))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: NFTA_RULE_HANDLE attribute is malformed or not found");
        }
        if (!ruleHandleBytes.TryUint64(out ulong ruleHandle))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Rule handle attribute is malformed or not found");
        }
        if (chain!.GetRuleByHandle(Nlmsg.Nlmsg.NetToHostU64(ruleHandle), out Rule? rule) is { } rerr)
        {
            return rerr;
        }
        return FillRuleInfo(rule!, ms);
    }

    private static AnnotatedError? DumpRulesForFamily(NFTables nft, AddressFamily family, string? tabName, string? chainName, MessageSet ms)
    {
        // Linux dumps the rules of one table or chain when the attributes name
        // them (nf_tables_dump_rules).
        foreach (Table tab in nft.GetAddressFamilyTables(family)?.Values ?? Enumerable.Empty<Table>())
        {
            if (tabName is not null && tab.GetName() != tabName)
            {
                continue;
            }
            foreach (Chain chain in tab.GetChains().Values)
            {
                if (chainName is not null && chain.GetName() != chainName)
                {
                    continue;
                }
                foreach (Rule rule in chain.GetRules())
                {
                    if (FillRuleInfo(rule, ms) is { } err)
                    {
                        return err;
                    }
                }
            }
        }
        return null;
    }

    private static AnnotatedError? DumpRules(NFTables nft, Dictionary<ushort, BytesView> attrs, AddressFamily family, MessageSet ms)
    {
        ms.Multi = true;
        string? tabName = attrs.TryGetValue(Linux.NFTA_RULE_TABLE, out BytesView t) ? t.ToString() : null;
        string? chainName = attrs.TryGetValue(Linux.NFTA_RULE_CHAIN, out BytesView c) ? c.ToString() : null;
        if (family != AddressFamily.Unspec)
        {
            return DumpRulesForFamily(nft, family, tabName, chainName, ms);
        }
        for (AddressFamily f = 0; f < AddressFamily.NumAFs; f++)
        {
            if (DumpRulesForFamily(nft, f, tabName, chainName, ms) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    private static AnnotatedError? FillRuleInfo(Rule rule, MessageSet ms)
    {
        Chain chain = rule.GetChain()!;
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = NftType(Linux.NFT_MSG_NEWRULE) });
        m.Put(GenMsg(rule.GetAddressFamily()));
        m.PutAttrString(Linux.NFTA_RULE_TABLE, chain.GetTable()!.GetName());
        m.PutAttrString(Linux.NFTA_RULE_CHAIN, chain.GetName());
        m.PutAttr(Linux.NFTA_RULE_HANDLE, Nlmsg.Nlmsg.PutU64(rule.GetHandle()));
        if ((chain.GetFlags() & Linux.NFT_CHAIN_HW_OFFLOAD) != 0)
        {
            return E(NotSupported, "Nftables: Hardware offload chains are not supported");
        }
        // NLA_F_NESTED stays clear for older kernels (nf_tables_fill_rule_info).
        var list = new NestedAttr();
        foreach (Operation op in rule.GetOperations())
        {
            var exprs = new NestedAttr();
            exprs.PutAttrString(Linux.NFTA_EXPR_NAME, op.GetExprName());
            if (op.Dump(out byte[]? exprDump) is { } err)
            {
                return err;
            }
            if (exprDump is { Length: > 0 })
            {
                exprs.PutAttrBytes(Linux.NFTA_EXPR_DATA, exprDump);
            }
            list.PutAttrBytes(Linux.NFTA_LIST_ELEM, exprs.Span);
        }
        m.PutNestedAttr(Linux.NFTA_RULE_EXPRESSIONS, list);
        if (rule.HasUserData())
        {
            m.PutAttrBytes(Linux.NFTA_RULE_USERDATA, rule.GetUserData());
        }
        return null;
    }

    private static AnnotatedError? GetGen(NFTables nft, KTask task, MessageSet ms)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = NftType(Linux.NFT_MSG_NEWGEN) });
        m.Put(GenMsg(AddressFamily.Unspec));
        m.PutAttr(Linux.NFTA_GEN_ID, Nlmsg.Nlmsg.PutU32(nft.GetGenID()));
        m.PutAttr(Linux.NFTA_GEN_PROC_PID, Nlmsg.Nlmsg.PutU32((uint)task.ThreadGroup().ID().Value));
        // The process name is not dumped yet.
        m.PutAttrString(Linux.NFTA_GEN_PROC_NAME, "placeholder");
        return null;
    }

    /// <summary>
    /// Reports whether the family and hook are a netdev hook, or an inet
    /// chain on Ingress (isNetDevHook).
    /// </summary>
    private static bool IsNetDevHook(AddressFamily family, uint hookNum) =>
        family == AddressFamily.Netdev || (family == AddressFamily.Inet && hookNum == Linux.NF_INET_INGRESS);

    private static int PayloadSize(in NetlinkMessageHeader h) => (int)h.Length - Linux.NetlinkMessageHeaderSize;

    private static TcpipStack StackOf(IContext ctx) => ((NetstackStack)InetPkg.StackFromContext(ctx)!).TcpipStack;

    /// <summary>
    /// Processes one message (ProcessMessage). Packet hooks read the published
    /// NFTables without locks; requests serialize on the stack's update lock,
    /// and batches publish a modified deep copy.
    /// </summary>
    public SysErr? ProcessMessage(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms)
    {
        NetlinkMessageHeader hdr = msg.Header();
        if (ProcessXplat(ctx, s, msg, ms, out SysErr? xerr))
        {
            return xerr;
        }
        // Linux drops payloads shorter than the genmsg (nfnetlink.c).
        if (PayloadSize(hdr) < Linux.SizeOfNetfilterGenMsg)
        {
            return null;
        }
        NfTableMsgType msgType = hdr.NetFilterMsgType();
        TcpipStack st = StackOf(ctx);
        st.LockNFTablesUpdate();
        try
        {
            var nft = (NFTables)st.NFTables()!;
            NetFilterGenMsg nfGenMsg = default;
            if (!msg.GetData(ref nfGenMsg, out AttrsView atr))
            {
                return Syserr.ErrInvalidArgument;
            }
            if (!NftAttrs.NfParse(atr, out Dictionary<ushort, BytesView> attrs))
            {
                return Syserr.ErrInvalidArgument;
            }
            // The nftables functions check the family.
            Nft.AFtoNetlinkAF(nfGenMsg.Family, out AddressFamily family);
            if (hdr.NetFilterSubsysID() == Linux.NFNL_SUBSYS_NFT_COMPAT)
            {
                return nft.ProcessCompatMessage(hdr, ms, attrs, family)?.GetError();
            }
            AnnotatedError? err;
            switch (msgType.Value)
            {
                case Linux.NFT_MSG_GETTABLE:
                    err = GetTable(nft, attrs, family, hdr.Flags, ms);
                    break;
                case Linux.NFT_MSG_GETCHAIN:
                    err = GetChainMsg(nft, attrs, family, hdr.Flags, ms);
                    break;
                case Linux.NFT_MSG_GETRULE:
                    err = GetRule(nft, attrs, family, hdr.Flags, ms);
                    break;
                case Linux.NFT_MSG_GETGEN:
                    err = GetGen(nft, KernelT.TaskFromContext(ctx)!, ms);
                    break;
                case Linux.NFT_MSG_GETSET:
                    err = nft.GetSet(attrs, family, hdr.Flags, ms);
                    break;
                case Linux.NFT_MSG_GETSETELEM:
                    err = nft.GetSetElements(attrs, family, hdr.Flags, ms);
                    break;
                case Linux.NFT_MSG_GETRULE_RESET:
                case Linux.NFT_MSG_GETSETELEM_RESET:
                case Linux.NFT_MSG_GETOBJ:
                case Linux.NFT_MSG_GETOBJ_RESET:
                case Linux.NFT_MSG_GETFLOWTABLE:
                    Log.Debugf($"Nftables: Unsupported message type: {msgType.Value}");
                    return NotSupported;
                default:
                    Log.Debugf($"Nftables: Received an invalid single message type: {msgType.Value}");
                    return Syserr.ErrInvalidArgument;
            }
            return err?.GetError();
        }
        finally
        {
            st.UnlockNFTablesUpdate();
        }
    }

    /// <summary>Processes a batch, whose first message is the batch begin (receiveBatchMessage).</summary>
    private AnnotatedError? ReceiveBatchMessage(IContext ctx, NetlinkSocket s, MessageSet ms, ReadOnlyMemory<byte> buf)
    {
        // Linux ignores batches that are too small (nfnetlink_rcv_skb_batch).
        if (buf.Length < Linux.NetlinkMessageHeaderSize + Linux.SizeOfNetfilterGenMsg)
        {
            return null;
        }
        if (!Nlmsg.Nlmsg.ParseMessage(buf, out Message? msg, out ReadOnlyMemory<byte> rest))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Failed to parse first batch message");
        }
        NetlinkMessageHeader hdr = msg!.Header();
        NetFilterGenMsg nfGenMsg = default;
        if (!msg.GetData(ref nfGenMsg, out AttrsView atr))
        {
            return E(Syserr.ErrInvalidArgument, "Nftables: Failed to get message data");
        }
        if (!NftAttrs.NfParse(atr, out Dictionary<ushort, BytesView> attrs))
        {
            return E(Syserr.ErrInvalidArgument, "Failed to parse message attributes for batch message");
        }
        // The generation ID is unused, but it must be well formed.
        if (attrs.TryGetValue(Linux.NFNL_BATCH_GENID, out BytesView genIDBytes) && !genIDBytes.TryUint32(out _))
        {
            return E(Syserr.ErrInvalidArgument, "Failed to parse batch message genid attribute");
        }
        // The resource ID is in network order.
        ushort resID = Nlmsg.Nlmsg.NetToHostU16(nfGenMsg.ResourceID);
        if (ProcessBatchMessage(ctx, s, rest, ms, hdr, resID) is { } err)
        {
            Log.Debugf($"Failed to process batch message: {err}");
            s.DumpError(msg, ms, err.GetError());
        }
        return null;
    }

    private AnnotatedError? ProcessBatchMessage(IContext ctx, NetlinkSocket s, ReadOnlyMemory<byte> buf, MessageSet ms, NetlinkMessageHeader batchHdr, ushort subsysID)
    {
        if (subsysID >= Linux.NFNL_SUBSYS_COUNT)
        {
            return E(Syserr.ErrInvalidArgument, $"Nftables: Unknown subsystem id {subsysID}");
        }
        // Only NFTABLES batches are supported.
        if (subsysID != Linux.NFNL_SUBSYS_NFTABLES)
        {
            return E(NotSupported, $"Nftables: Unsupported subsystem id {subsysID}");
        }
        if ((batchHdr.Flags & Linux.NLM_F_ACK) != 0)
        {
            s.DumpAck(batchHdr, ms);
        }
        TcpipStack st = StackOf(ctx);
        st.LockNFTablesUpdate();
        try
        {
            var nft = (NFTables)st.NFTables()!;
            NFTables nftCopy = nft.DeepCopy();
            // New chains of the batch, to check chain bindings before commit.
            var newChains = new List<Chain>();
            int minHeader = (Linux.NetlinkMessageHeaderSize + Linux.NLMSG_ALIGNTO - 1) & ~(Linux.NLMSG_ALIGNTO - 1);
            while (buf.Length >= minHeader)
            {
                if (!Nlmsg.Nlmsg.ParseMessage(buf, out Message? msg, out ReadOnlyMemory<byte> rest))
                {
                    return E(Syserr.ErrInvalidArgument, "Nftables: Failed to parse the next message in the batch");
                }
                NetlinkMessageHeader hdr = msg!.Header();
                // A message that is too small clears the replies (nfnetlink_rcv_batch).
                if (hdr.Length < Linux.NetlinkMessageHeaderSize || (uint)buf.Length < hdr.Length || PayloadSize(hdr) < Linux.SizeOfNetfilterGenMsg)
                {
                    ms.Clear();
                    return null;
                }
                buf = rest;
                if ((hdr.Flags & Linux.NLM_F_REQUEST) == 0)
                {
                    s.DumpError(msg, ms, Syserr.ErrInvalidArgument);
                    continue;
                }
                if (hdr.Type == Linux.NFNL_MSG_BATCH_BEGIN)
                {
                    ms.Clear();
                    return null;
                }
                if (hdr.Type == Linux.NFNL_MSG_BATCH_END)
                {
                    // Commit when no message failed.
                    if (!ms.ContainsError)
                    {
                        if (nftCopy.CanCommitChains(newChains) is { } cerr)
                        {
                            s.DumpError(msg, ms, cerr.GetError());
                            return null;
                        }
                        // Only a successful batch acks its end.
                        if ((hdr.Flags & Linux.NLM_F_ACK) != 0)
                        {
                            s.DumpAck(hdr, ms);
                        }
                        nftCopy.PruneUnused();
                        nftCopy.SetGenID(nftCopy.GetGenID() + 1);
                        st.SetNFTables(nftCopy);
                    }
                    return null;
                }
                if (hdr.Type < Linux.NLMSG_MIN_TYPE || hdr.NetFilterSubsysID() != subsysID)
                {
                    s.DumpError(msg, ms, Syserr.ErrInvalidArgument);
                    continue;
                }
                NetFilterGenMsg nfGenMsg = default;
                if (!msg.GetData(ref nfGenMsg, out AttrsView atr) || !NftAttrs.NfParse(atr, out Dictionary<ushort, BytesView> attrs))
                {
                    s.DumpError(msg, ms, Syserr.ErrInvalidArgument);
                    continue;
                }
                SysErr? famErr = Nft.AFtoNetlinkAF(nfGenMsg.Family, out AddressFamily family);
                NfTableMsgType msgType = hdr.NetFilterMsgType();
                AnnotatedError? subErr;
                switch (msgType.Value)
                {
                    case Linux.NFT_MSG_NEWTABLE:
                        // Only NEWTABLE reports the family error; Linux answers
                        // EOPNOTSUPP there.
                        if (famErr is not null)
                        {
                            s.DumpError(msg, ms, famErr);
                            continue;
                        }
                        subErr = NewTable(nftCopy, attrs, family, hdr.Flags, ms);
                        break;
                    case Linux.NFT_MSG_DELTABLE:
                    case Linux.NFT_MSG_DESTROYTABLE:
                        subErr = DeleteTable(nftCopy, attrs, family, hdr, msgType, ms);
                        break;
                    case Linux.NFT_MSG_NEWCHAIN:
                        subErr = NewChain(nftCopy, attrs, family, hdr.Flags, ms, out Chain? chain);
                        if (subErr is null && chain is not null)
                        {
                            newChains.Add(chain);
                        }
                        break;
                    case Linux.NFT_MSG_DELCHAIN:
                    case Linux.NFT_MSG_DESTROYCHAIN:
                        subErr = DeleteChain(nftCopy, attrs, family, hdr.Flags, msgType, ms);
                        break;
                    case Linux.NFT_MSG_NEWRULE:
                        subErr = NewRule(nftCopy, st, attrs, family, hdr.Flags, ms);
                        break;
                    case Linux.NFT_MSG_DELRULE:
                    case Linux.NFT_MSG_DESTROYRULE:
                        subErr = nftCopy.DeleteRule(attrs, family, msgType, ms);
                        break;
                    case Linux.NFT_MSG_NEWSET:
                        subErr = nftCopy.NewSet(attrs, family, hdr.Flags, ms);
                        break;
                    case Linux.NFT_MSG_NEWSETELEM:
                        // The raw attributes ease the netlink validation policies.
                        subErr = nftCopy.NewSetElements(atr, family, hdr.Flags, ms);
                        break;
                    case Linux.NFT_MSG_DELSETELEM:
                    case Linux.NFT_MSG_DESTROYSETELEM:
                        subErr = nftCopy.DeleteSetElements(atr, family, hdr.Flags, msgType, ms);
                        break;
                    case Linux.NFT_MSG_DELSET:
                    case Linux.NFT_MSG_DESTROYSET:
                    case Linux.NFT_MSG_NEWOBJ:
                    case Linux.NFT_MSG_DELOBJ:
                    case Linux.NFT_MSG_DESTROYOBJ:
                    case Linux.NFT_MSG_NEWFLOWTABLE:
                    case Linux.NFT_MSG_DELFLOWTABLE:
                    case Linux.NFT_MSG_DESTROYFLOWTABLE:
                        subErr = E(NotSupported, $"Received a currently unsupported batch message of type {msgType.Value}");
                        break;
                    default:
                        subErr = E(Syserr.ErrInvalidArgument, $"Received a non-batch message type {msgType.Value}");
                        break;
                }
                if (subErr is not null)
                {
                    Log.Debugf($"{msgType} error: {subErr}");
                    s.DumpError(msg, ms, subErr.GetError());
                }
                else if ((hdr.Flags & Linux.NLM_F_ACK) > 0)
                {
                    s.DumpAck(hdr, ms);
                }
            }
            return null;
        }
        finally
        {
            st.UnlockNFTablesUpdate();
        }
    }
}
