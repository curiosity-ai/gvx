// Port of pkg/ipset/listset.go: the list:set type.

namespace Gvx.Ipset;

/// <summary>One member set of a list:set set (ipset.member).</summary>
internal struct Member
{
    public ushort Id;
    public ExtensionData Ext;
}

public sealed partial class Set
{
    private struct ListSetOp
    {
        public ushort Id;
        public ushort RefID;

        // Positive for "before", negative for "after", zero for no position.
        public int Before;
    }

    internal int CreateListSet(CreateParams p)
    {
        ListSize = Ipset.ListDefaultSize;
        if (p.IsGiven(CreateGiven.GivenSize))
        {
            ListSize = p.Size;
        }
        ListSize = Math.Min(Math.Max(ListSize, Ipset.ListMinSize), Ipset.ListMaxSize);
        return 0;
    }

    private int ListUadt(Adt adt, in Element e, uint flags)
    {
        if (!e.HasAttr(Present.HasName))
        {
            return -Ipset.ErrProtocol;
        }
        int ret = GetExtensions(e, out Ext x);
        if (ret != 0)
        {
            return ret;
        }
        Registry reg = Reg;
        var op = new ListSetOp { RefID = Ipset.InvalidID };
        Set? sub;
        (op.Id, sub) = reg.GetByName(e.Name);
        if (sub is null)
        {
            return -Ipset.ErrListName;
        }
        if ((sub.Spec.Features & TypeSpec.FeatureName) != 0)
        {
            reg.Put(op.Id);
            return -Ipset.ErrListLoop;
        }
        if (e.HasAttr(Present.HasCadtFlags) && (e.CadtFlags & Ipset.CadtBefore) != 0)
        {
            op.Before = 1;
        }
        int Finish(int r, in ListSetOp o)
        {
            if (o.RefID != Ipset.InvalidID)
            {
                reg.Put(o.RefID);
            }
            if (adt != Adt.AdtAdd || r != 0)
            {
                reg.Put(o.Id);
            }
            return r == -Ipset.ErrExist && (flags & Ipset.FlagExist) != 0 ? 0 : r;
        }
        if (op.Before != 0 && !e.HasAttr(Present.HasNameRef))
        {
            return Finish(-Ipset.ErrListBefore, op);
        }
        if (e.HasAttr(Present.HasNameRef))
        {
            Set? refSet;
            (op.RefID, refSet) = reg.GetByName(e.NameRef);
            if (refSet is null)
            {
                op.RefID = Ipset.InvalidID;
                return Finish(-Ipset.ErrListNameref, op);
            }
            if (op.Before == 0)
            {
                op.Before = -1;
            }
        }
        long now = Now();
        lock (Mu)
        {
            if (adt != Adt.AdtTest && WithTimeout)
            {
                CleanupMembers(now);
            }
            ret = adt switch
            {
                Adt.AdtAdd => ListAdd(op, x, flags, now),
                Adt.AdtDel => ListDel(op, now),
                _ => ListTest(op, now),
            };
        }
        return Finish(ret, op);
    }

    private void CleanupMembers(long now)
    {
        var kept = new List<Member>(List.Count);
        foreach (Member m in List)
        {
            if (Ipset.ExpiredAt(m.Ext.Expires, now))
            {
                Reg.Put(m.Id);
                continue;
            }
            kept.Add(m);
        }
        List = kept;
    }

    private int ListTest(in ListSetOp op, long now)
    {
        int prev = -1;
        for (int i = 0; i < List.Count; i++)
        {
            Member m = List[i];
            if (Expired(m.Ext, now))
            {
                continue;
            }
            if (m.Id != op.Id)
            {
                prev = i;
                continue;
            }
            if (op.Before == 0)
            {
                return 1;
            }
            if (op.Before > 0)
            {
                int next = NextLive(i, now);
                return next >= 0 && List[next].Id == op.RefID ? 1 : 0;
            }
            return prev >= 0 && List[prev].Id == op.RefID ? 1 : 0;
        }
        return 0;
    }

    private int NextLive(int i, long now)
    {
        for (int j = i + 1; j < List.Count; j++)
        {
            if (!Expired(List[j].Ext, now))
            {
                return j;
            }
        }
        return -1;
    }

    private int LastLive(long now)
    {
        for (int i = List.Count - 1; i >= 0; i--)
        {
            if (!Expired(List[i].Ext, now))
            {
                return i;
            }
        }
        return -1;
    }

    private int ListLiveCount(long now)
    {
        int n = 0;
        foreach (Member m in List)
        {
            if (!Expired(m.Ext, now))
            {
                n++;
            }
        }
        return n;
    }

    private int ListAdd(in ListSetOp op, in Ext x, uint flags, long now)
    {
        int existing = -1, nextPos = -1, prevPos = -1;
        for (int i = 0; i < List.Count; i++)
        {
            Member m = List[i];
            if (Expired(m.Ext, now))
            {
                continue;
            }
            if (m.Id == op.Id)
            {
                existing = i;
            }
            else if (op.Before == 0 || m.Id != op.RefID)
            {
            }
            else if (op.Before > 0)
            {
                nextPos = i;
            }
            else
            {
                prevPos = i;
            }
        }
        if ((op.Before > 0 && nextPos < 0) || (op.Before < 0 && prevPos < 0))
        {
            return -Ipset.ErrListRefExist;
        }
        if (existing >= 0)
        {
            if ((flags & Ipset.FlagExist) == 0)
            {
                return -Ipset.ErrExist;
            }
            Member ex = List[existing];
            ex.Ext = default;
            InitExtensions(ref ex.Ext, x, now);
            List[existing] = ex;
            Reg.Put(op.Id);
            return 0;
        }
        if (ListLiveCount(now) >= (int)ListSize)
        {
            int victim = LastLive(now);
            if (!Forceadd || victim < 0 || victim == nextPos || victim == prevPos)
            {
                return -Ipset.ErrListFull;
            }
            Reg.Put(List[victim].Id);
            List.RemoveAt(victim);
        }
        var nm = new Member { Id = op.Id };
        InitExtensions(ref nm.Ext, x, now);
        if (op.Before == 0)
        {
            List.Add(nm);
        }
        else if (op.Before > 0)
        {
            List.Insert(nextPos, nm);
        }
        else
        {
            List.Insert(prevPos + 1, nm);
        }
        return 0;
    }

    private int ListDel(in ListSetOp op, long now)
    {
        int prev = -1;
        for (int i = 0; i < List.Count; i++)
        {
            Member m = List[i];
            if (Expired(m.Ext, now))
            {
                continue;
            }
            if (m.Id != op.Id)
            {
                prev = i;
                continue;
            }
            if (op.Before > 0)
            {
                if (i + 1 >= List.Count || List[i + 1].Id != op.RefID)
                {
                    return -Ipset.ErrListRefExist;
                }
            }
            else if (op.Before < 0)
            {
                if (prev < 0 || List[prev].Id != op.RefID)
                {
                    return -Ipset.ErrListRefExist;
                }
            }
            Reg.Put(m.Id);
            List.RemoveAt(i);
            return 0;
        }
        return op.Before != 0 ? -Ipset.ErrListRefExist : -Ipset.ErrExist;
    }

    private int ListKadt(Adt adt, in Packet pkt, ref KOpt o)
    {
        long now = Now();
        var ids = new List<ushort>(List.Count);
        lock (Mu)
        {
            foreach (Member m in List)
            {
                if (!Expired(m.Ext, now))
                {
                    ids.Add(m.Id);
                }
            }
        }
        switch (adt)
        {
            case Adt.AdtTest:
                return ListKtest(ids, pkt, ref o, now);
            case Adt.AdtAdd:
                foreach (ushort id in ids)
                {
                    if (Reg.Add(id, pkt, ref o) == 0)
                    {
                        return 0;
                    }
                }
                return 0;
            case Adt.AdtDel:
                foreach (ushort id in ids)
                {
                    if (Reg.Del(id, pkt, ref o) == 0)
                    {
                        return 0;
                    }
                }
                return 0;
        }
        return -Ipset.ErrnoEINVAL;
    }

    private int ListKtest(List<ushort> ids, in Packet pkt, ref KOpt o, long now)
    {
        KOpt sub = o;
        sub.CmdFlags &= ~Ipset.FlagMatchCounters;
        if ((sub.CmdFlags & Ipset.FlagSkipSubcounterUpdte) != 0)
        {
            sub.CmdFlags |= Ipset.FlagSkipCounterUpdate;
        }
        var x = new Ext { Timeout = o.TimeoutOr(DefTimeout), Packets = 1, Bytes = pkt.Len, Target = true };
        foreach (ushort id in ids)
        {
            if (Reg.Test(id, pkt, ref sub) <= 0)
            {
                continue;
            }
            o.SkbInfo = sub.SkbInfo;
            bool hit = false;
            lock (Mu)
            {
                for (int i = 0; i < List.Count; i++)
                {
                    if (List[i].Id == id)
                    {
                        Member m = List[i];
                        hit = MatchExtensions(ref m.Ext, x, ref o, true, o.CmdFlags, now);
                        List[i] = m;
                        break;
                    }
                }
            }
            if (hit)
            {
                return 1;
            }
        }
        return 0;
    }

    internal Element ListElement(in Member m, long now)
    {
        Reg.NameByIndex(m.Id, out string name);
        var o = new Element { Has = Present.HasName, Name = name };
        OutputExtensions(ref o, m.Ext, now);
        return o;
    }

    private void FlushMembers()
    {
        List<Member> list;
        lock (Mu)
        {
            list = List;
            List = [];
        }
        foreach (Member m in list)
        {
            Reg.Put(m.Id);
        }
    }
}
