// Port of pkg/ipset/set.go: sets, create parameters, extensions, and headers.

namespace Gvx.Ipset;

/// <summary>An operation on the elements of a set (ipset.Adt).</summary>
public enum Adt : byte
{
    AdtAdd,
    AdtDel,
    AdtTest,
}

/// <summary>A bit set of the create attributes of a request (ipset.CreateGiven).</summary>
[Flags]
public enum CreateGiven : ushort
{
    GivenHashSize = 1 << 0,
    GivenMaxElem = 1 << 1,
    GivenInitVal = 1 << 2,
    GivenBucketSize = 1 << 3,
    GivenNetmask = 1 << 4,
    GivenBitmask = 1 << 5,
    GivenTimeout = 1 << 6,
    GivenCadtFlags = 1 << 7,
    GivenPortFrom = 1 << 8,
    GivenPortTo = 1 << 9,
    GivenSize = 1 << 10,
}

/// <summary>The attributes of the CREATE command (ipset.CreateParams).</summary>
public sealed class CreateParams
{
    public string Name = "";
    public string TypeName = "";
    public byte Family;
    public byte Revision;

    /// <summary>True when the request has no NLM_F_EXCL flag.</summary>
    public bool Exist;
    public Present Has;
    public uint HashSize;
    public uint MaxElem;
    public uint InitVal;
    public byte BucketSize;
    public byte Netmask;
    public Addr Bitmask;
    public uint Timeout;
    public uint CadtFlags;
    public ushort PortFrom;
    public ushort PortTo;
    public uint Size;
    public CreateGiven Given;

    internal bool IsGiven(CreateGiven g) => (Given & g) != 0;
}

/// <summary>The extension part of a stored element (ipset.extensionData).</summary>
internal struct ExtensionData
{
    /// <summary>The expiry time in nanoseconds; zero means never.</summary>
    public long Expires;
    public ulong Packets, Bytes;
    public string? Comment;
    public SkbInfo SkbInfo;
}

/// <summary>The header of a set for the listing commands (ipset.Head).</summary>
public struct Head
{
    public bool HasHash;
    public uint HashSize;
    public uint MaxElem;
    public Addr Bitmask;
    public bool HasBitmask;
    public byte Netmask;
    public bool HasBucket;
    public byte BucketSize;
    public uint InitVal;
    public bool HasPort;
    public ushort PortFrom;
    public ushort PortTo;
    public bool HasSize;
    public uint Size;
    public uint References;
    public uint MemSize;
    public uint Elements;
    public bool HasTimeout;
    public uint Timeout;
    public uint CadtFlags;
}

/// <summary>The identity of a set for the HEADER command and the listing (ipset.SetInfo).</summary>
public readonly record struct SetInfo(string Name, string TypeName, byte Family, byte Revision, ushort Index);

/// <summary>One IP set (ipset.Set).</summary>
public sealed partial class Set
{
    internal Registry Reg;
    internal string NameValue;
    internal int Ref;
    internal int RefNetlink;
    internal TypeSpec Spec;
    internal byte Family;
    internal byte Revision;
    internal uint CreateFlags;
    internal bool WithTimeout, WithCounter, WithComment, WithSkbinfo, Forceadd;
    internal uint DefTimeout;
    internal uint HashSize;
    internal uint MaxElem;
    internal uint InitVal;
    internal byte BucketSize;
    internal byte Netmask;
    internal Addr Bitmask;
    internal ushort PortFrom, PortTo;
    internal uint ListSize;
    internal readonly Lock Mu = new();
    internal Store Store = new();
    internal List<Member> List = [];

    private Set(Registry reg, string name, TypeSpec spec, byte family, byte revision)
    {
        Reg = reg;
        NameValue = name;
        Spec = spec;
        Family = family;
        Revision = revision;
    }

    /// <summary>Builds a set from a create request; ret is zero or a negative error (newSet).</summary>
    internal static Set? NewSet(Registry reg, CreateParams p, out int ret)
    {
        TypeSpec? spec = TypeSpec.Find(p.TypeName);
        if (spec is null || p.Revision < spec.RevisionMin || p.Revision > spec.RevisionMax)
        {
            ret = -Ipset.ErrFindType;
            return null;
        }
        var s = new Set(reg, p.Name, spec, p.Family, p.Revision);
        if (p.Revision == spec.RevisionMax && spec.Kind == Kind.Hash)
        {
            s.CreateFlags |= Ipset.CreateFlagBucketsize;
        }
        ret = spec.Kind switch
        {
            Kind.Hash => s.CreateHash(p),
            Kind.BitmapPort => s.CreateBitmapPort(p),
            _ => s.CreateListSet(p),
        };
        if (ret != 0)
        {
            return null;
        }
        if (p.IsGiven(CreateGiven.GivenTimeout))
        {
            s.WithTimeout = true;
            s.DefTimeout = Math.Min(p.Timeout, Ipset.MaxTimeout);
        }
        else
        {
            s.DefTimeout = Ipset.NoTimeout;
        }
        uint flags = p.CadtFlags;
        s.WithCounter = (flags & Ipset.CadtWithCounters) != 0;
        s.WithComment = (flags & Ipset.CadtWithComment) != 0;
        s.WithSkbinfo = (flags & Ipset.CadtWithSkbinfo) != 0;
        if ((flags & Ipset.CadtWithForceadd) != 0)
        {
            s.Forceadd = true;
            s.CreateFlags |= Ipset.CreateFlagForceadd;
        }
        s.Store.Init();
        return s;
    }

    /// <summary>The name of the set.</summary>
    public string Name() => NameValue;

    internal long Now() => Reg.Now();

    internal int GetExtensions(in Element e, out Ext x)
    {
        x = new Ext { Timeout = DefTimeout, Packets = ulong.MaxValue, Bytes = ulong.MaxValue };
        if (e.HasAttr(Present.HasTimeout))
        {
            if (!WithTimeout)
            {
                return -Ipset.ErrTimeout;
            }
            x.Timeout = Math.Min(e.Timeout, Ipset.MaxTimeout);
        }
        if (e.HasAttr(Present.HasBytes) || e.HasAttr(Present.HasPackets))
        {
            if (!WithCounter)
            {
                return -Ipset.ErrCounter;
            }
            if (e.HasAttr(Present.HasBytes))
            {
                x.Bytes = e.Bytes;
            }
            if (e.HasAttr(Present.HasPackets))
            {
                x.Packets = e.Packets;
            }
        }
        if (e.HasAttr(Present.HasComment))
        {
            if (!WithComment)
            {
                return -Ipset.ErrComment;
            }
            x.Comment = e.Comment;
        }
        if (e.HasAttr(Present.HasSkbMark) || e.HasAttr(Present.HasSkbPrio) || e.HasAttr(Present.HasSkbQueue))
        {
            if (!WithSkbinfo)
            {
                return -Ipset.ErrSkbinfo;
            }
            if (e.HasAttr(Present.HasSkbMark))
            {
                x.SkbInfo.Mark = (uint)(e.SkbMark >> 32);
                x.SkbInfo.MarkMask = (uint)e.SkbMark;
            }
            if (e.HasAttr(Present.HasSkbPrio))
            {
                x.SkbInfo.Prio = e.SkbPrio;
            }
            if (e.HasAttr(Present.HasSkbQueue))
            {
                x.SkbInfo.Queue = e.SkbQueue;
            }
        }
        return 0;
    }

    internal void InitExtensions(ref ExtensionData d, in Ext x, long now)
    {
        if (WithCounter)
        {
            if (x.Bytes != ulong.MaxValue)
            {
                d.Bytes = x.Bytes;
            }
            if (x.Packets != ulong.MaxValue)
            {
                d.Packets = x.Packets;
            }
        }
        if (WithComment && !x.Target)
        {
            d.Comment = x.Comment;
        }
        if (WithSkbinfo)
        {
            d.SkbInfo = x.SkbInfo;
        }
        if (WithTimeout)
        {
            d.Expires = Ipset.TimeoutToExpiry(x.Timeout, now);
        }
    }

    internal bool Expired(in ExtensionData d, long now) => WithTimeout && Ipset.ExpiredAt(d.Expires, now);

    internal bool MatchExtensions(ref ExtensionData d, in Ext x, ref KOpt o, bool hasOpt, uint flags, long now)
    {
        if (Expired(d, now))
        {
            return false;
        }
        if (WithCounter)
        {
            if (x.Packets != ulong.MaxValue && (flags & Ipset.FlagSkipCounterUpdate) == 0)
            {
                d.Bytes += x.Bytes;
                d.Packets += x.Packets;
            }
            if ((flags & Ipset.FlagMatchCounters) != 0 && hasOpt &&
                !(Ipset.MatchCounter(d.Packets, o.PacketsValue, o.PacketsOp) && Ipset.MatchCounter(d.Bytes, o.BytesValue, o.BytesOp)))
            {
                return false;
            }
        }
        if (WithSkbinfo && hasOpt)
        {
            o.SkbInfo = d.SkbInfo;
        }
        return true;
    }

    internal void OutputExtensions(ref Element e, in ExtensionData d, long now)
    {
        if (WithTimeout)
        {
            e.Has |= Present.HasTimeout;
            if (d.Expires != 0)
            {
                uint remaining = (uint)((d.Expires - now) / Ipset.Second);
                e.Timeout = remaining == 0 ? 1 : remaining;
            }
        }
        if (WithCounter)
        {
            e.Has |= Present.HasBytes | Present.HasPackets;
            e.Bytes = d.Bytes;
            e.Packets = d.Packets;
        }
        if (WithComment && !string.IsNullOrEmpty(d.Comment))
        {
            e.Has |= Present.HasComment;
            e.Comment = d.Comment;
        }
        if (WithSkbinfo)
        {
            e.Has |= Present.HasSkbMark | Present.HasSkbPrio | Present.HasSkbQueue;
            e.SkbMark = ((ulong)d.SkbInfo.Mark << 32) | d.SkbInfo.MarkMask;
            e.SkbPrio = d.SkbInfo.Prio;
            e.SkbQueue = d.SkbInfo.Queue;
        }
    }

    internal Head HeadOf(int references)
    {
        lock (Mu)
        {
            var h = new Head { References = (uint)references };
            long now = Now();
            (int elements, int memory) = CountLocked(now);
            h.Elements = (uint)elements;
            h.MemSize = (uint)memory;
            switch (Spec.Kind)
            {
                case Kind.Hash:
                    h.HasHash = true;
                    h.HashSize = HashSize;
                    h.MaxElem = MaxElem;
                    byte host = Ipset.HostBits(Family);
                    if (Spec.Bitmask && Netmask == host && Bitmask != Addr.PrefixMask(host, Ipset.AddrSize(Family)))
                    {
                        h.HasBitmask = true;
                        h.Bitmask = Bitmask;
                    }
                    if (Spec.Netmask && Netmask != host)
                    {
                        h.Netmask = Netmask;
                    }
                    if ((CreateFlags & Ipset.CreateFlagBucketsize) != 0)
                    {
                        h.HasBucket = true;
                        h.BucketSize = BucketSize;
                        h.InitVal = InitVal;
                    }
                    break;
                case Kind.BitmapPort:
                    h.HasPort = true;
                    h.PortFrom = PortFrom;
                    h.PortTo = PortTo;
                    break;
                case Kind.ListSet:
                    h.HasSize = true;
                    h.Size = ListSize;
                    break;
            }
            if (WithTimeout)
            {
                h.HasTimeout = true;
                h.Timeout = DefTimeout;
            }
            if (WithCounter)
            {
                h.CadtFlags |= Ipset.CadtWithCounters;
            }
            if (WithComment)
            {
                h.CadtFlags |= Ipset.CadtWithComment;
            }
            if (WithSkbinfo)
            {
                h.CadtFlags |= Ipset.CadtWithSkbinfo;
            }
            if (Forceadd)
            {
                h.CadtFlags |= Ipset.CadtWithForceadd;
            }
            return h;
        }
    }

    private (int Elements, int Memory) CountLocked(long now)
    {
        const int baseSize = 128;
        int elements = 0;
        switch (Spec.Kind)
        {
            case Kind.ListSet:
                foreach (Member m in List)
                {
                    if (!Expired(m.Ext, now))
                    {
                        elements++;
                    }
                }
                return (elements, baseSize + (64 * List.Count));
            case Kind.BitmapPort:
                return (Store.LiveCount(this, now), baseSize + ((PortTo - PortFrom + 8) / 8));
        }
        return (Store.LiveCount(this, now), baseSize + (8 * (int)HashSize) + (64 * Store.Count));
    }

    internal bool SameSet(Set o)
    {
        if (Spec != o.Spec || Family != o.Family || DefTimeout != o.DefTimeout || WithTimeout != o.WithTimeout ||
            WithCounter != o.WithCounter || WithComment != o.WithComment || WithSkbinfo != o.WithSkbinfo || Forceadd != o.Forceadd)
        {
            return false;
        }
        return Spec.Kind switch
        {
            Kind.Hash => MaxElem == o.MaxElem && Netmask == o.Netmask && Bitmask == o.Bitmask,
            Kind.BitmapPort => PortFrom == o.PortFrom && PortTo == o.PortTo,
            _ => ListSize == o.ListSize,
        };
    }

    /// <summary>The seed of a hash set when the request gives none (randomInitVal).</summary>
    internal static uint RandomInitVal() => (uint)Random.Shared.NextInt64(0, 1L << 32);

    internal SetInfo Info(ushort id) => new(NameValue, Spec.Name, Family, Revision, id);

    /// <summary>Dispatches a request operation to the type of the set (uadt).</summary>
    internal int Uadt(Adt adt, in Element e, uint flags) => Spec.Kind switch
    {
        Kind.Hash => HashUadt(adt, e, flags),
        Kind.BitmapPort => BitmapUadt(adt, e, flags),
        _ => ListUadt(adt, e, flags),
    };

    /// <summary>Dispatches a packet operation to the type of the set (kadt).</summary>
    internal int Kadt(Adt adt, in Packet pkt, ref KOpt o) => Spec.Kind switch
    {
        Kind.Hash => HashKadt(adt, pkt, ref o),
        Kind.BitmapPort => BitmapKadt(adt, pkt, ref o),
        _ => ListKadt(adt, pkt, ref o),
    };

    internal bool Usable(in Packet pkt, in KOpt o) => o.Dim >= Spec.Dimension && (pkt.Family == Family || Family == Ipset.FamilyUnspec);

    /// <summary>Removes every element (flush).</summary>
    internal void Flush()
    {
        if (Spec.Kind == Kind.ListSet)
        {
            FlushMembers();
            return;
        }
        lock (Mu)
        {
            Store.Flush();
        }
    }
}
