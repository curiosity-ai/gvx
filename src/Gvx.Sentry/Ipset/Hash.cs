// Port of pkg/ipset/hash.go and bitmap.go: element storage, the hash set
// types, and bitmap:port.

namespace Gvx.Ipset;

/// <summary>The identity of an element of a hash or bitmap set (ipset.hashKey).</summary>
internal readonly record struct HashKey(Addr Ip, Addr Ip2, ushort Port, byte Proto, byte Cidr, byte Cidr2);

/// <summary>A stored element (ipset.entry).</summary>
internal struct Entry
{
    public HashKey Key;
    public bool Live;
    public bool Nomatch;
    public ExtensionData Ext;
}

/// <summary>The prefix lengths in use, longest first (ipset.prefixSet).</summary>
internal sealed class PrefixSet
{
    public readonly uint[] Counts = new uint[129];
    public readonly List<byte> List = [];

    public void Add(byte cidr)
    {
        if (++Counts[cidr] > 1)
        {
            return;
        }
        // slices.BinarySearchFunc with cmp(have, want) = want - have over a descending list.
        int lo = 0, hi = List.Count;
        while (lo < hi)
        {
            int mid = (lo + hi) >>> 1;
            if (cidr - List[mid] < 0)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid;
            }
        }
        List.Insert(lo, cidr);
    }

    public void Del(byte cidr)
    {
        if (Counts[cidr] == 0)
        {
            return;
        }
        if (--Counts[cidr] > 0)
        {
            return;
        }
        int i = List.IndexOf(cidr);
        if (i >= 0)
        {
            List.RemoveAt(i);
        }
    }
}

/// <summary>The elements of a hash or bitmap set in insertion order (ipset.store).</summary>
internal sealed class Store
{
    public Dictionary<HashKey, int> Index = [];
    private Entry[] _entries = [];
    public int Count;
    public int Live;
    public int Listings;
    public PrefixSet[] Prefix = [new(), new()];
    public int PurgeAt;

    public ref Entry this[int i] => ref _entries[i];

    public void Init()
    {
        Index = [];
        PurgeAt = 1024;
    }

    public int LiveCount(Set s, long now)
    {
        if (!s.WithTimeout)
        {
            return Live;
        }
        int n = 0;
        for (int i = 0; i < Count; i++)
        {
            ref Entry e = ref _entries[i];
            if (e.Live && !s.Expired(e.Ext, now))
            {
                n++;
            }
        }
        return n;
    }

    public void Insert(Set s, Entry e)
    {
        e.Live = true;
        Index[e.Key] = Count;
        if (Count == _entries.Length)
        {
            Array.Resize(ref _entries, Math.Max(4, Count * 2));
        }
        _entries[Count++] = e;
        Live++;
        Track(s, e.Key, true);
    }

    public void Remove(Set s, int i)
    {
        RemoveSlot(s, i);
        Compact();
    }

    public void RemoveSlot(Set s, int i)
    {
        ref Entry e = ref _entries[i];
        Index.Remove(e.Key);
        Track(s, e.Key, false);
        e = default;
        Live--;
    }

    private void Track(Set s, HashKey k, bool add)
    {
        if (s.Spec.IPNet)
        {
            if (add)
            {
                Prefix[0].Add(k.Cidr);
            }
            else
            {
                Prefix[0].Del(k.Cidr);
            }
        }
        if (s.Spec.IP2Net)
        {
            if (add)
            {
                Prefix[1].Add(k.Cidr2);
            }
            else
            {
                Prefix[1].Del(k.Cidr2);
            }
        }
    }

    public void Compact()
    {
        if (Listings > 0 || Count < 64 || Live * 2 > Count)
        {
            return;
        }
        int kept = 0;
        for (int i = 0; i < Count; i++)
        {
            if (_entries[i].Live)
            {
                _entries[kept++] = _entries[i];
            }
        }
        Array.Clear(_entries, kept, Count - kept);
        Count = kept;
        Index.Clear();
        for (int i = 0; i < kept; i++)
        {
            Index[_entries[i].Key] = i;
        }
    }

    public void Flush()
    {
        Index.Clear();
        Array.Clear(_entries, 0, Count);
        if (Listings == 0)
        {
            Count = 0;
        }
        Live = 0;
        Prefix = [new(), new()];
    }

    public void PurgeExpired(Set s, long now)
    {
        if (!s.WithTimeout)
        {
            return;
        }
        for (int i = 0; i < Count; i++)
        {
            ref Entry e = ref _entries[i];
            if (e.Live && s.Expired(e.Ext, now))
            {
                RemoveSlot(s, i);
            }
        }
        Compact();
        PurgeAt = Math.Max(1024, 2 * Live);
    }
}

/// <summary>One address of an element with its prefix length (ipset.component).</summary>
internal readonly record struct Component(Addr Addr, byte Cidr);

/// <summary>The addresses that one address attribute names (ipset.dimension).</summary>
internal struct Dimension
{
    public Component One;
    public uint From;
    public uint To;
    public bool Ranged;
    public bool Blocks;
    public uint Step;
    public bool Done;

    public bool Next(out Component c)
    {
        c = default;
        if (Done)
        {
            return false;
        }
        if (!Ranged)
        {
            Done = true;
            c = One;
            return true;
        }
        if (Blocks)
        {
            (uint last, byte cidr) = Ipset.RangeToCIDR(From, To);
            c = new Component(Addr.Addr4(From), cidr);
            if (last >= To || last == uint.MaxValue)
            {
                Done = true;
            }
            else
            {
                From = last + 1;
            }
            return true;
        }
        uint step = Math.Max(Step, 1);
        c = new Component(Addr.Addr4(From), 0);
        if (To - From < step)
        {
            Done = true;
        }
        else
        {
            From += step;
        }
        return true;
    }
}

public sealed partial class Set
{
    private const int RangeChunk = 1 << 14;

    internal int CreateHash(CreateParams p)
    {
        if (p.Family != Ipset.FamilyIPv4 && p.Family != Ipset.FamilyIPv6)
        {
            return -Ipset.ErrInvalidFamily;
        }
        byte host = Ipset.HostBits(Family);
        Netmask = host;
        Bitmask = Addr.PrefixMask(host, Ipset.AddrSize(Family));
        if (Spec.Netmask && p.IsGiven(CreateGiven.GivenNetmask))
        {
            if (p.Netmask == 0 || p.Netmask > host)
            {
                return -Ipset.ErrInvalidNetmask;
            }
            Netmask = p.Netmask;
            Bitmask = Addr.PrefixMask(p.Netmask, Ipset.AddrSize(Family));
        }
        if (Spec.Bitmask && p.IsGiven(CreateGiven.GivenBitmask))
        {
            if (p.IsGiven(CreateGiven.GivenNetmask))
            {
                return -Ipset.ErrBitmaskNetmaskExcl;
            }
            if (p.Bitmask == default)
            {
                return -Ipset.ErrInvalidNetmask;
            }
            Bitmask = p.Bitmask;
        }
        HashSize = Ipset.DefaultHashSize;
        if (p.IsGiven(CreateGiven.GivenHashSize))
        {
            HashSize = Math.Max(p.HashSize, Ipset.MinimalHashSize);
        }
        // 1 << bits.Len32(n-1); Go shifts a uint32 past 31 to zero.
        int len = 32 - System.Numerics.BitOperations.LeadingZeroCount(HashSize - 1);
        HashSize = len >= 32 ? 0 : 1u << len;
        MaxElem = Ipset.DefaultMaxElem;
        if (p.IsGiven(CreateGiven.GivenMaxElem))
        {
            MaxElem = p.MaxElem;
        }
        InitVal = RandomInitVal();
        if (p.IsGiven(CreateGiven.GivenInitVal))
        {
            InitVal = p.InitVal;
        }
        BucketSize = Ipset.AhashMaxSize;
        if (p.IsGiven(CreateGiven.GivenBucketSize))
        {
            BucketSize = Math.Min(Math.Max(p.BucketSize, Ipset.AhashInitSize), Ipset.AhashMaxSize);
            if (BucketSize % 2 != 0)
            {
                BucketSize++;
            }
        }
        return 0;
    }

    private bool IsHost(byte cidr) => cidr == Ipset.HostBits(Family);

    private int HashAdd(HashKey k, bool nomatch, in Ext x, uint flags, long now)
    {
        Store st = Store;
        if (st.Index.TryGetValue(k, out int i))
        {
            ref Entry e = ref st[i];
            bool expired = Expired(e.Ext, now);
            if (!expired && (flags & Ipset.FlagExist) == 0)
            {
                return -Ipset.ErrExist;
            }
            if (expired)
            {
                e.Ext = default;
            }
            e.Nomatch = nomatch;
            InitExtensions(ref e.Ext, x, now);
            return 0;
        }
        if (st.Count >= st.PurgeAt || st.Live >= (int)MaxElem)
        {
            st.PurgeExpired(this, now);
        }
        if (st.Live >= (int)MaxElem)
        {
            if (!Forceadd || st.Live == 0)
            {
                return -Ipset.ErrHashFull;
            }
            for (int j = 0; j < st.Count; j++)
            {
                if (st[j].Live)
                {
                    st.Remove(this, j);
                    break;
                }
            }
        }
        var ne = new Entry { Key = k, Nomatch = nomatch };
        InitExtensions(ref ne.Ext, x, now);
        st.Insert(this, ne);
        return 0;
    }

    private int HashDel(HashKey k, long now)
    {
        if (!Store.Index.TryGetValue(k, out int i))
        {
            return -Ipset.ErrExist;
        }
        bool expired = Expired(Store[i].Ext, now);
        Store.Remove(this, i);
        return expired ? -Ipset.ErrExist : 0;
    }

    private int HashDataMatch(ref Entry e, in Ext x, ref KOpt o, bool hasOpt, uint flags, long now)
    {
        if (!MatchExtensions(ref e.Ext, x, ref o, hasOpt, flags, now))
        {
            return 0;
        }
        return e.Nomatch ? -Ipset.ErrnoENOTEMPTY : 1;
    }

    private int HashTest(HashKey k, in Ext x, ref KOpt o, bool hasOpt, uint flags, long now)
    {
        if (Spec.IPNet || Spec.IP2Net)
        {
            bool hostQuery = (!Spec.IPNet || IsHost(k.Cidr)) && (!Spec.IP2Net || IsHost(k.Cidr2));
            if (hostQuery)
            {
                return HashTestCIDRs(k, x, ref o, hasOpt, flags, now);
            }
        }
        if (Store.Index.TryGetValue(k, out int i))
        {
            int ret = HashDataMatch(ref Store[i], x, ref o, hasOpt, flags, now);
            if (ret != 0)
            {
                return ret;
            }
        }
        return 0;
    }

    private static readonly List<byte> s_zeroPrefix = [0];

    private int HashTestCIDRs(HashKey k, in Ext x, ref KOpt o, bool hasOpt, uint flags, long now)
    {
        int size = Ipset.AddrSize(Family);
        List<byte> first = Spec.IPNet ? Store.Prefix[0].List : s_zeroPrefix;
        List<byte> second = Spec.IP2Net ? Store.Prefix[1].List : s_zeroPrefix;
        foreach (byte c0 in first)
        {
            foreach (byte c1 in second)
            {
                HashKey d = k;
                if (Spec.IPNet)
                {
                    d = d with { Ip = k.Ip.And(Addr.PrefixMask(c0, size)), Cidr = c0 };
                }
                if (Spec.IP2Net)
                {
                    d = d with { Ip2 = k.Ip2.And(Addr.PrefixMask(c1, size)), Cidr2 = c1 };
                }
                if (!Store.Index.TryGetValue(d, out int i))
                {
                    continue;
                }
                int ret = HashDataMatch(ref Store[i], x, ref o, hasOpt, flags, now);
                if (ret != 0)
                {
                    return ret;
                }
            }
        }
        return 0;
    }

    private int HashApply(Adt adt, HashKey k, bool nomatch, in Ext x, uint flags, long now)
    {
        switch (adt)
        {
            case Adt.AdtAdd:
                return HashAdd(k, nomatch, x, flags, now);
            case Adt.AdtDel:
                return HashDel(k, now);
        }
        KOpt none = default;
        return HashTest(k, x, ref none, false, flags, now);
    }

    private int NewDimension(Adt adt, Addr ip, Addr ipTo, bool hasTo, byte cidr, bool hasCIDR, bool isNet, out Dimension d)
    {
        d = default;
        byte host = Ipset.HostBits(Family);
        int size = Ipset.AddrSize(Family);
        if (hasCIDR && (cidr == 0 || cidr > host))
        {
            return -Ipset.ErrInvalidCIDR;
        }
        if (isNet)
        {
            if (!hasCIDR)
            {
                cidr = host;
            }
            if (adt == Adt.AdtTest || !hasTo)
            {
                d.One = new Component(ip.And(Addr.PrefixMask(cidr, size)), cidr);
                return 0;
            }
            if (Family == Ipset.FamilyIPv6)
            {
                return -Ipset.ErrHashRangeUnsupported;
            }
            uint f = ip.Ip4(), t = ipTo.Ip4();
            if (t < f)
            {
                (f, t) = (t, f);
            }
            if (f == 0 && t == uint.MaxValue)
            {
                return -Ipset.ErrHashRange;
            }
            d = new Dimension { From = f, To = t, Ranged = true, Blocks = true };
            return 0;
        }
        if (adt == Adt.AdtTest || (!hasTo && !hasCIDR))
        {
            d.One = new Component(ip, 0);
            return 0;
        }
        if (Family == Ipset.FamilyIPv6)
        {
            if (hasTo || cidr != host)
            {
                return -Ipset.ErrHashRangeUnsupported;
            }
            d.One = new Component(ip, 0);
            return 0;
        }
        uint from = ip.Ip4();
        uint to = from;
        if (hasTo)
        {
            to = ipTo.Ip4();
            if (from > to)
            {
                (from, to) = (to, from);
            }
        }
        else
        {
            // Go shifts a uint32 by 32 to zero.
            uint mask = cidr == 0 ? 0 : uint.MaxValue << (32 - cidr);
            from &= mask;
            to = from | ~mask;
        }
        uint step = 1;
        if (Spec.Netmask && Netmask < 32)
        {
            from &= Netmask == 0 ? 0 : uint.MaxValue << (32 - Netmask);
            step = 1u << (32 - Netmask);
        }
        d = new Dimension { From = from, To = to, Ranged = true, Step = step };
        return 0;
    }

    private int HashUadt(Adt adt, in Element e, uint flags)
    {
        int ret = GetExtensions(e, out Ext x);
        if (ret != 0)
        {
            return ret;
        }
        TypeSpec spec = Spec;
        if (!e.HasAttr(Present.HasIP) || (spec.HasIP2 && !e.HasAttr(Present.HasIP2)))
        {
            return -Ipset.ErrProtocol;
        }
        ushort port = 0, portTo = 0;
        byte proto = 0;
        if (spec.HasPort)
        {
            if (!e.HasAttr(Present.HasPort))
            {
                return -Ipset.ErrProtocol;
            }
            port = e.Port;
            if (!e.HasAttr(Present.HasProto))
            {
                return -Ipset.ErrMissingProto;
            }
            proto = e.Proto;
            if (proto == 0)
            {
                return -Ipset.ErrInvalidProto;
            }
            bool withPorts = Ipset.ProtoWithPorts(proto);
            bool icmp = Family == Ipset.FamilyIPv6 ? proto == Ipset.ProtoICMPv6 : proto == Ipset.ProtoICMP;
            if (!withPorts && !icmp)
            {
                port = 0;
            }
            portTo = port;
            if (withPorts && e.HasAttr(Present.HasPortTo) && adt != Adt.AdtTest)
            {
                portTo = e.PortTo;
                if (port > portTo)
                {
                    (port, portTo) = (portTo, port);
                }
            }
        }
        bool nomatch = e.HasAttr(Present.HasCadtFlags) && (spec.Features & TypeSpec.FeatureNomatch) != 0 && (e.CadtFlags & Ipset.CadtNomatch) != 0;
        Addr ip = e.IP;
        if (!spec.IPNet && (spec.Netmask || spec.Bitmask))
        {
            ip = ip.And(Bitmask);
            if (!e.HasAttr(Present.HasIPTo) && !e.HasAttr(Present.HasCIDR) && ip == default)
            {
                return spec.HasPort ? -Ipset.ErrnoEINVAL : -Ipset.ErrHashElem;
            }
        }
        ret = NewDimension(adt, ip, e.IPTo, e.HasAttr(Present.HasIPTo), e.CIDR, e.HasAttr(Present.HasCIDR), spec.IPNet, out Dimension first);
        if (ret != 0)
        {
            return ret;
        }
        Dimension second = default;
        if (spec.HasIP2)
        {
            ret = NewDimension(adt, e.IP2, e.IP2To, e.HasAttr(Present.HasIP2To), e.CIDR2, e.HasAttr(Present.HasCIDR2), spec.IP2Net, out second);
            if (ret != 0)
            {
                return ret;
            }
        }
        bool bitmask = spec.Bitmask && spec.IPNet;
        HashKey MakeKey(Component a, Component b, ushort p)
        {
            var k = new HashKey(a.Addr, b.Addr, p, proto, 0, 0);
            if (bitmask)
            {
                k = k with { Ip = k.Ip.And(Bitmask), Ip2 = k.Ip2.And(Bitmask) };
            }
            if (spec.IPNet)
            {
                k = k with { Cidr = a.Cidr };
            }
            if (spec.IP2Net)
            {
                k = k with { Cidr2 = b.Cidr };
            }
            return k;
        }
        long now = Now();
        Mu.Enter();
        try
        {
            if (adt == Adt.AdtTest)
            {
                first.Next(out Component a0);
                return TestResult(HashApply(adt, MakeKey(first.One, second.One, port), nomatch, x, flags, now), nomatch);
            }
            int changed = 0;
            while (first.Next(out Component a))
            {
                for (uint p = port; p <= portTo; p++)
                {
                    Dimension bDim = second;
                    while (bDim.Next(out Component b))
                    {
                        if (++changed % RangeChunk == 0)
                        {
                            Mu.Exit();
                            now = Now();
                            Mu.Enter();
                        }
                        int r = HashApply(adt, MakeKey(a, b, (ushort)p), nomatch, x, flags, now);
                        if (r != 0 && !(r == -Ipset.ErrExist && (flags & Ipset.FlagExist) != 0))
                        {
                            return r;
                        }
                    }
                }
            }
            return 0;
        }
        finally
        {
            Mu.Exit();
        }
    }

    private int TestResult(int ret, bool requestNomatch) =>
        (Spec.Features & TypeSpec.FeatureNomatch) != 0 && requestNomatch && (ret > 0 || ret == -Ipset.ErrnoENOTEMPTY) ? -ret : ret;

    private int HashKadt(Adt adt, in Packet pkt, ref KOpt o)
    {
        TypeSpec spec = Spec;
        uint oflags = o.Flags;
        Addr Pick(uint flag, Addr src, Addr dst) => (oflags & flag) != 0 ? src : dst;
        int size = Ipset.AddrSize(Family);
        Addr kip = default, kip2 = default;
        ushort kport = 0;
        byte kproto = 0, kcidr = 0, kcidr2 = 0;
        if (spec.HasIP2)
        {
            uint flag = spec.Dimension == 2 ? Ipset.KDimTwoSrc : Ipset.KDimThreeSrc;
            kip2 = Pick(flag, pkt.Src, pkt.Dst);
        }
        kip = Pick(Ipset.KDimOneSrc, pkt.Src, pkt.Dst);
        if (spec.HasPort)
        {
            if (!pkt.PortsOK)
            {
                return -Ipset.ErrnoEINVAL;
            }
            kport = (o.Flags & Ipset.KDimTwoSrc) != 0 ? pkt.SrcPort : pkt.DstPort;
            kproto = pkt.Proto;
        }
        long now = Now();
        lock (Mu)
        {
            if (!spec.IPNet && (spec.Netmask || spec.Bitmask))
            {
                kip = kip.And(Bitmask);
            }
            if (spec.IPNet || spec.IP2Net)
            {
                byte host = Ipset.HostBits(Family);
                byte Longest(int dim) => Store.Prefix[dim].List.Count > 0 ? Store.Prefix[dim].List[0] : host;
                if (spec.IPNet)
                {
                    kcidr = adt == Adt.AdtTest ? host : Longest(0);
                    kip = kip.And(Addr.PrefixMask(kcidr, size));
                }
                if (spec.IP2Net)
                {
                    kcidr2 = adt == Adt.AdtTest ? host : Longest(1);
                    kip2 = kip2.And(Addr.PrefixMask(kcidr2, size));
                }
                if (spec.Bitmask && spec.IPNet)
                {
                    kip = kip.And(Bitmask);
                    kip2 = kip2.And(Bitmask);
                }
            }
            else if (kip == default)
            {
                return -Ipset.ErrnoEINVAL;
            }
            var x = new Ext { Timeout = o.TimeoutOr(DefTimeout), Packets = 1, Bytes = pkt.Len, Target = true };
            var k = new HashKey(kip, kip2, kport, kproto, kcidr, kcidr2);
            if (adt == Adt.AdtTest)
            {
                return HashTest(k, x, ref o, true, o.CmdFlags, now);
            }
            return HashApply(adt, k, false, x, o.CmdFlags, now);
        }
    }

    internal Element HashElement(ref Entry e, long now)
    {
        TypeSpec spec = Spec;
        HashKey k = e.Key;
        var o = new Element { Has = Present.HasIP, IP = k.Ip };
        if (spec.IPNet)
        {
            o.Has |= Present.HasCIDR;
            o.CIDR = k.Cidr;
        }
        if (spec.HasPort)
        {
            o.Has |= Present.HasPort | Present.HasProto;
            o.Port = k.Port;
            o.Proto = k.Proto;
        }
        if (spec.HasIP2)
        {
            o.Has |= Present.HasIP2;
            o.IP2 = k.Ip2;
            if (spec.IP2Net)
            {
                o.Has |= Present.HasCIDR2;
                o.CIDR2 = k.Cidr2;
            }
        }
        if (e.Nomatch)
        {
            o.Has |= Present.HasCadtFlags;
            o.CadtFlags = Ipset.CadtNomatch;
        }
        OutputExtensions(ref o, e.Ext, now);
        return o;
    }

    internal int CreateBitmapPort(CreateParams p)
    {
        if (!p.IsGiven(CreateGiven.GivenPortFrom) || !p.IsGiven(CreateGiven.GivenPortTo))
        {
            return -Ipset.ErrProtocol;
        }
        PortFrom = p.PortFrom;
        PortTo = p.PortTo;
        if (PortFrom > PortTo)
        {
            (PortFrom, PortTo) = (PortTo, PortFrom);
        }
        MaxElem = 1 << 17;
        return 0;
    }

    private int BitmapUadt(Adt adt, in Element e, uint flags)
    {
        if (!e.HasAttr(Present.HasPort))
        {
            return -Ipset.ErrProtocol;
        }
        uint port = e.Port;
        if (port < PortFrom || port > PortTo)
        {
            return -Ipset.ErrBitmapRange;
        }
        int ret = GetExtensions(e, out Ext x);
        if (ret != 0)
        {
            return ret;
        }
        long now = Now();
        lock (Mu)
        {
            if (adt == Adt.AdtTest)
            {
                return HashApply(adt, new HashKey(default, default, (ushort)port, 0, 0, 0), false, x, flags, now);
            }
            uint portTo = port;
            if (e.HasAttr(Present.HasPortTo))
            {
                portTo = e.PortTo;
                if (port > portTo)
                {
                    (port, portTo) = (portTo, port);
                    if (port < PortFrom)
                    {
                        return -Ipset.ErrBitmapRange;
                    }
                }
            }
            if (portTo > PortTo)
            {
                return -Ipset.ErrBitmapRange;
            }
            for (; port <= portTo; port++)
            {
                ret = HashApply(adt, new HashKey(default, default, (ushort)port, 0, 0, 0), false, x, flags, now);
                if (ret != 0 && !(ret == -Ipset.ErrExist && (flags & Ipset.FlagExist) != 0))
                {
                    return ret;
                }
            }
            return 0;
        }
    }

    private int BitmapKadt(Adt adt, in Packet pkt, ref KOpt o)
    {
        if (!pkt.PortsOK)
        {
            return -Ipset.ErrnoEINVAL;
        }
        ushort port = (o.Flags & Ipset.KDimOneSrc) != 0 ? pkt.SrcPort : pkt.DstPort;
        if (port < PortFrom || port > PortTo)
        {
            return -Ipset.ErrBitmapRange;
        }
        var x = new Ext { Timeout = o.TimeoutOr(DefTimeout), Packets = 1, Bytes = pkt.Len, Target = true };
        long now = Now();
        lock (Mu)
        {
            var k = new HashKey(default, default, port, 0, 0, 0);
            return adt == Adt.AdtTest ? HashTest(k, x, ref o, true, o.CmdFlags, now) : HashApply(adt, k, false, x, o.CmdFlags, now);
        }
    }

    internal Element BitmapElement(ref Entry e, long now)
    {
        var o = new Element { Has = Present.HasPort, Port = e.Key.Port };
        OutputExtensions(ref o, e.Ext, now);
        return o;
    }
}
