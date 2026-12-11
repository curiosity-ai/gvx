// Port of the deep copy functions of pkg/tcpip/nftables/nftables_types.go
// (deepCopyRule, deepCopyChain, deepCopySet, deepCopyTable, the
// updateReferences methods, and NFTables.DeepCopy).

using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Nftables;

public sealed partial class NFTables
{
    private static Chain DeepCopyChain(Chain chain, Table tableCopy)
    {
        Chain c = Chain.CopyOf(chain, tableCopy);
        if (chain.Counter() is { } counter)
        {
            (ulong pktBytes, ulong pkts) = counter.Value();
            c.SetCounter(new ChainCounter(pktBytes, pkts));
        }
        if (chain.BaseChainInfoValue is not null)
        {
            c.BaseChainInfoValue = chain.BaseChainInfoValue.Clone();
        }
        foreach (Rule rule in chain.Rules)
        {
            Rule r = Rule.CopyOf(rule, c);
            c.Rules.Add(r);
            c.HandleToRule![r.Handle] = r;
        }
        return c;
    }

    private static Table DeepCopyTable(Table table, AddressFamilyFilter afFilter)
    {
        Table t = Table.CopyOf(table, afFilter);
        foreach (TableFlag flag in table.FlagSet!)
        {
            t.FlagSet!.Add(flag);
        }
        foreach ((string setName, NftSet set) in table.Sets!)
        {
            NftSet s = set.DeepCopy();
            t.Sets![setName] = s;
            t.SetHandles![s.Handle] = s;
        }
        foreach ((string chainName, Chain chain) in table.Chains!)
        {
            Chain c = DeepCopyChain(chain, t);
            t.Chains![chainName] = c;
            t.ChainHandles![c.Handle] = c;
        }
        return t;
    }

    private static void UpdateTableReferences(Table t, Table source)
    {
        foreach (Chain chain in t.Chains!.Values)
        {
            Chain src = source.Chains![chain.Name];
            for (int i = 0; i < chain.Rules.Count; i++)
            {
                chain.Rules[i].UpdateReferences(t, source, src.Rules[i]);
            }
        }
        foreach (NftSet set in t.Sets!.Values)
        {
            set.UpdateReferences(t, source, source.Sets![set.Name]);
        }
    }

    /// <summary>Copies the whole state; the copy shares the clock, RNG, conntrack, and stack (DeepCopy).</summary>
    public NFTables DeepCopy()
    {
        var copy = new NFTables(Stack, Clock, Rng, StartTime, _genid)
        {
            ConnTrack = ConnTrack,
            ConnTrackReaper = ConnTrackReaper,
            NatEnabled = NatEnabled,
            _tableHandleCounter = TableHandleCounter,
        };
        for (int i = 0; i < Filters.Length; i++)
        {
            AddressFamilyFilter? filter = Filters[i];
            if (filter is null)
            {
                continue;
            }
            var f = new AddressFamilyFilter(filter.Family, copy);
            copy.Filters[i] = f;
            foreach ((string name, Table table) in filter.Tables)
            {
                Table t = DeepCopyTable(table, f);
                f.Tables[name] = t;
                f.TableHandles[t.GetHandle()] = t;
            }
            foreach (Table t in f.Tables.Values)
            {
                UpdateTableReferences(t, filter.Tables[t.Name]);
            }
            foreach ((NFHook hook, HookFunctionStack hf) in filter.HfStacks)
            {
                var hfCopy = new HookFunctionStack();
                if (hf.BaseChains is not null)
                {
                    foreach (Chain chain in hf.BaseChains)
                    {
                        Chain c = f.Tables[chain.Table!.Name].Chains![chain.Name];
                        (hfCopy.BaseChains ??= []).Add(c);
                        copy.AddChainToCache(c);
                    }
                }
                if (hf.NatBaseChains is not null)
                {
                    foreach (Chain chain in hf.NatBaseChains)
                    {
                        Chain c = f.Tables[chain.Table!.Name].Chains![chain.Name];
                        (hfCopy.NatBaseChains ??= []).Add(c);
                        copy.AddChainToCache(c);
                    }
                }
                f.HfStacks[hook] = hfCopy;
            }
        }
        return copy;
    }
}
