// Port of pkg/sentry/socket/netfilter/recent_matcher_xplat.go and
// recent_module_xplat.go: the "recent" match (xt_recent) and its module
// parameters.
//
// Go also releases a list when the garbage collector frees its matcher
// (runtime.AddCleanup). Here a list is released only when the table that
// holds the matcher is replaced. Checkpoint hooks are not ported.

using System.Buffers.Binary;
using System.Numerics;
using Gvx.Abi;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>The xt_recent module parameters of a network namespace (netfilter.RecentModule).</summary>
public sealed class RecentModule
{
    /// <summary>The default ip_list_tot (RecentDefaultListTot).</summary>
    public const uint RecentDefaultListTot = 100;

    private uint _listTot;
    private uint _pktListTot;
    internal readonly System.Threading.Lock Mu = new();
    internal int Lists;

    /// <summary>The ip_list_tot parameter (ListTot).</summary>
    public uint ListTot()
    {
        uint v = Volatile.Read(ref _listTot);
        return v != 0 ? v : RecentDefaultListTot;
    }

    /// <summary>The ip_pkt_list_tot parameter (PktListTot).</summary>
    public uint PktListTot() => Volatile.Read(ref _pktListTot);

    /// <summary>Sets ip_list_tot; null on success (SetListTot).</summary>
    public string? SetListTot(uint v) => v == 0 ? Netfilter.ErrRecentParam : Set(ref _listTot, v);

    /// <summary>Sets ip_pkt_list_tot; null on success (SetPktListTot).</summary>
    public string? SetPktListTot(uint v) => v >= Netfilter.RecentMaxStamps ? Netfilter.ErrRecentParam : Set(ref _pktListTot, v);

    private string? Set(ref uint p, uint v)
    {
        lock (Mu)
        {
            if (Lists > 0)
            {
                return Netfilter.ErrRecentModuleBusy;
            }
            Volatile.Write(ref p, v);
            return null;
        }
    }
}

/// <summary>The "recent" match (netfilter.RecentMatcher).</summary>
public sealed class RecentMatcher : INfMatcher, IStackBinder, IStackReleaser
{
    internal byte Rev;
    internal byte[] Raw = [];
    internal uint Seconds, HitCount;
    internal byte CheckSet;
    internal bool Invert;
    internal byte Side;
    internal readonly byte[] Mask = new byte[16];
    internal string ListName = "";
    internal RecentTable? Table;
    private RecentTable? _releaseTable;
    private int _released;

    public string Name => "recent";

    public byte Revision => Rev;

    internal string? Check()
    {
        if ((CheckSet & ~Netfilter.RecentValidFlags) != 0)
        {
            return $"recent: invalid flags 0x{CheckSet:x}";
        }
        if (BitOperations.PopCount((uint)(CheckSet & (Netfilter.RecentSet | Netfilter.RecentRemove | Netfilter.RecentCheck | Netfilter.RecentUpdate))) != 1)
        {
            return "recent: need exactly one of --set, --remove, --rcheck and --update";
        }
        if ((CheckSet & (Netfilter.RecentSet | Netfilter.RecentRemove)) != 0 && (Seconds != 0 || HitCount != 0 || (CheckSet & Netfilter.RecentModifiers) != 0))
        {
            return "recent: --set and --remove take no --seconds, --hitcount, --rttl or --reap";
        }
        if ((CheckSet & Netfilter.RecentReap) != 0 && Seconds == 0)
        {
            return "recent: --reap needs --seconds";
        }
        if (HitCount >= Netfilter.RecentMaxStamps)
        {
            return $"recent: hitcount {HitCount} is larger than the maximum {Netfilter.RecentMaxStamps - 1}";
        }
        if (ListName is "." or ".." || ListName.Contains('/'))
        {
            return $"recent: invalid list name {GoText.Quote(ListName)}";
        }
        return null;
    }

    /// <summary>The number of time stamps a list entry keeps (stampCount).</summary>
    internal int StampCount(uint pktListTot)
    {
        int n = Netfilter.RecentDefaultStamps;
        if (pktListTot != 0 && HitCount < pktListTot)
        {
            n = (int)pktListTot;
        }
        else if (HitCount != 0)
        {
            n = (int)HitCount;
        }
        else
        {
            return n;
        }
        return 1 << (64 - BitOperations.LeadingZeroCount((ulong)(n - 1)));
    }

    SysErr? IStackBinder.BindStack(TcpipStack stk)
    {
        RecentTable t = Netfilter.RecentRegistryForStack(stk).Acquire(ListName, Mask, StampCount);
        Table = t;
        _releaseTable = t;
        _released = 0;
        return null;
    }

    void IStackReleaser.ReleaseStack()
    {
        if (_releaseTable is { } t && Interlocked.CompareExchange(ref _released, 1, 0) == 0)
        {
            t.Owner.Release(t);
        }
    }

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        if (!Netfilter.PacketAddresses(pkt, out Address src, out Address dst) || Table is null)
        {
            hotdrop = true;
            return false;
        }
        Address addr = Side == Netfilter.RecentSideDest ? dst : src;
        byte ttl = PacketTTL(pkt);
        if (hook == Hook.Postrouting && pkt.Owner is null)
        {
            ttl++;
        }
        return Table.Match(this, pkt.NetworkProtocolNumber, addr.AsSlice(), ttl);
    }

    private static byte PacketTTL(PacketBuffer pkt)
    {
        Span<byte> nh = pkt.NetworkHeader().Slice();
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
                if (nh.Length >= H.IPv4MinimumSize)
                {
                    return nh[8];
                }
                break;
            case H.IPv6ProtocolNumber:
                if (nh.Length >= H.IPv6MinimumSize)
                {
                    return nh[7];
                }
                break;
        }
        return 0;
    }
}

/// <summary>The key of a recent list entry: the protocol and masked address (recentKey).</summary>
internal readonly record struct RecentKey(NetworkProtocolNumber Proto, UInt128 Addr);

/// <summary>An address in a recent list (recentEntry).</summary>
internal sealed class RecentEntry(RecentKey key, byte ttl, int stamps)
{
    public readonly RecentKey Key = key;
    public byte Ttl = ttl;
    public readonly long[] Stamps = new long[stamps];
    public int NStamps;
    public int Index;
    public LinkedListNode<RecentEntry>? Lru;

    public long Last() => Stamps[(Index + Stamps.Length - 1) % Stamps.Length];
}

/// <summary>A named recent list (recentTable).</summary>
internal sealed class RecentTable(RecentRegistry owner, string name, byte[] mask, int stamps)
{
    public readonly RecentRegistry Owner = owner;
    public readonly string Name = name;
    private readonly byte[] _mask = (byte[])mask.Clone();
    private readonly System.Threading.Lock _mu = new();
    public int Refs;
    public int StampsN = stamps;
    private readonly Dictionary<RecentKey, RecentEntry> _entries = [];
    private readonly LinkedList<RecentEntry> _lru = new();

    /// <summary>Drops every entry, for a larger stamp count (part of acquire).</summary>
    public void Reset(int stamps)
    {
        lock (_mu)
        {
            StampsN = stamps;
            _entries.Clear();
            _lru.Clear();
        }
    }

    public bool Match(RecentMatcher m, NetworkProtocolNumber proto, ReadOnlySpan<byte> addr, byte ttl)
    {
        Span<byte> k = stackalloc byte[16];
        k.Clear();
        for (int i = 0; i < addr.Length; i++)
        {
            k[i] = (byte)(addr[i] & _mask[i]);
        }
        var key = new RecentKey(proto, BinaryPrimitives.ReadUInt128BigEndian(k));
        long now = Owner.ReadClock();
        bool ret = m.Invert;
        lock (_mu)
        {
            _entries.TryGetValue(key, out RecentEntry? e);
            if (e is not null && (m.CheckSet & Netfilter.RecentTTL) != 0 && ttl != 0 && e.Ttl != 0 && e.Ttl != ttl)
            {
                e = null;
            }
            if (e is null)
            {
                if ((m.CheckSet & Netfilter.RecentSet) == 0)
                {
                    return ret;
                }
                Insert(key, ttl, now);
                return !ret;
            }
            if ((m.CheckSet & Netfilter.RecentSet) != 0)
            {
                ret = !ret;
            }
            else if ((m.CheckSet & Netfilter.RecentRemove) != 0)
            {
                Remove(e);
                return !ret;
            }
            else if ((m.CheckSet & (Netfilter.RecentCheck | Netfilter.RecentUpdate)) != 0)
            {
                long limit = now - ((long)m.Seconds * 1_000_000_000L);
                uint hits = 0;
                for (int i = 0; i < e.NStamps; i++)
                {
                    if (m.Seconds != 0 && e.Stamps[i] < limit)
                    {
                        continue;
                    }
                    hits++;
                    if (m.HitCount == 0 || hits >= m.HitCount)
                    {
                        ret = !ret;
                        break;
                    }
                }
                if ((m.CheckSet & Netfilter.RecentReap) != 0)
                {
                    Reap(limit, e, (m.CheckSet & Netfilter.RecentUpdate) != 0 && ret);
                    if (!_entries.ContainsKey(key))
                    {
                        return ret;
                    }
                }
            }
            if ((m.CheckSet & Netfilter.RecentSet) != 0 || ((m.CheckSet & Netfilter.RecentUpdate) != 0 && ret))
            {
                Update(e, now);
                e.Ttl = ttl;
            }
            return ret;
        }
    }

    private void Insert(RecentKey key, byte ttl, long now)
    {
        if ((ulong)_entries.Count >= Owner.Module.ListTot())
        {
            Remove(_lru.First!.Value);
        }
        var e = new RecentEntry(key, ttl, StampsN) { NStamps = 1, Index = 1 };
        e.Stamps[0] = now;
        e.Lru = _lru.AddLast(e);
        _entries[key] = e;
    }

    private void Update(RecentEntry e, long now)
    {
        if (e.Index >= e.Stamps.Length)
        {
            e.Index = 0;
        }
        e.Stamps[e.Index] = now;
        e.Index++;
        if (e.Index > e.NStamps)
        {
            e.NStamps = e.Index;
        }
        _lru.Remove(e.Lru!);
        _lru.AddLast(e.Lru!);
    }

    private void Remove(RecentEntry e)
    {
        _lru.Remove(e.Lru!);
        _entries.Remove(e.Key);
    }

    private void Reap(long limit, RecentEntry working, bool update)
    {
        if (_lru.First is not { } front)
        {
            return;
        }
        RecentEntry e = front.Value;
        if (e == working && update)
        {
            return;
        }
        if (e.Last() < limit)
        {
            Remove(e);
        }
    }
}

/// <summary>The recent lists of a stack (recentRegistry).</summary>
internal sealed class RecentRegistry(Func<long> clock, RecentModule module)
{
    private readonly System.Threading.Lock _mu = new();
    private readonly Dictionary<string, RecentTable> _tables = [];
    public readonly RecentModule Module = module;

    public long ReadClock() => clock();

    public RecentTable Acquire(string name, byte[] mask, Func<uint, int> stampsFor)
    {
        lock (_mu)
        {
            lock (Module.Mu)
            {
                int stamps = stampsFor(Module.PktListTot());
                if (!_tables.TryGetValue(name, out RecentTable? t))
                {
                    t = new RecentTable(this, name, mask, stamps);
                    _tables[name] = t;
                    Module.Lists++;
                }
                t.Refs++;
                if (stamps > t.StampsN)
                {
                    t.Reset(stamps);
                }
                return t;
            }
        }
    }

    public void Release(RecentTable t)
    {
        lock (_mu)
        {
            t.Refs--;
            if (t.Refs == 0 && _tables.TryGetValue(t.Name, out RecentTable? cur) && cur == t)
            {
                _tables.Remove(t.Name);
                lock (Module.Mu)
                {
                    Module.Lists--;
                }
            }
        }
    }
}

public static partial class Netfilter
{
    internal const int RecentNameLen = 200;
    private const int RecentOffSeconds = 0, RecentOffHitCount = 4, RecentOffCheckSet = 8, RecentOffInvert = 9, RecentOffName = 10;
    private const int RecentOffSide = RecentOffName + RecentNameLen, RecentOffMask = 212;
    private const int RecentInfoSizeV0 = 212, RecentInfoSizeV1 = RecentOffMask + 16;
    internal const byte RecentCheck = 1 << 0, RecentSet = 1 << 1, RecentUpdate = 1 << 2, RecentRemove = 1 << 3, RecentTTL = 1 << 4, RecentReap = 1 << 5;
    internal const byte RecentValidFlags = RecentCheck | RecentSet | RecentUpdate | RecentRemove | RecentTTL | RecentReap;
    internal const byte RecentModifiers = RecentTTL | RecentReap;
    internal const byte RecentSideDest = 1;
    internal const uint RecentMaxStamps = 65536;
    internal const int RecentDefaultStamps = 32;

    private const string StackRecentRegistryKey = "nf_recent.registry";
    private const string StackRecentModuleKey = "nf_recent.module";

    /// <summary>The error of a parameter change while a list exists (ErrRecentModuleBusy).</summary>
    public const string ErrRecentModuleBusy = "netfilter: xt_recent has a list, so its parameters are fixed";

    /// <summary>The error of an invalid parameter (ErrRecentParam).</summary>
    public const string ErrRecentParam = "netfilter: invalid xt_recent parameter";

    private static void RegisterRecentMatchers()
    {
        RegisterMatchMaker(new RecentMarshaler(0));
        RegisterMatchMaker(new RecentMarshaler(1));
    }

    /// <summary>The xt_recent parameters of the stack, made at the first call (RecentModuleOf).</summary>
    public static RecentModule RecentModuleOf(TcpipStack? stk) =>
        stk is null ? new RecentModule() : (RecentModule)stk.LoadOrStoreExtensionState(StackRecentModuleKey, () => new RecentModule());

    /// <summary>Makes child use the xt_recent parameters of parent (ShareRecentModule).</summary>
    public static void ShareRecentModule(TcpipStack? child, TcpipStack? parent)
    {
        if (child is null || parent is null)
        {
            return;
        }
        child.SetExtensionState(StackRecentModuleKey, RecentModuleOf(parent));
    }

    internal static RecentRegistry RecentRegistryForStack(TcpipStack stk)
    {
        if (stk.ExtensionState(StackRecentRegistryKey, out object? v))
        {
            return (RecentRegistry)v!;
        }
        RecentModule mod = RecentModuleOf(stk);
        return (RecentRegistry)stk.LoadOrStoreExtensionState(StackRecentRegistryKey, () =>
        {
            IClock clock = stk.Clock();
            MonotonicTime epoch = clock.NowMonotonic();
            return new RecentRegistry(() => clock.NowMonotonic().Sub(epoch).Nanoseconds(), mod);
        });
    }

    private sealed class RecentMarshaler(byte rev) : IMatchMaker
    {
        public string Name => "recent";

        public byte Revision => rev;

        public byte[] Marshal(INfMatcher mr)
        {
            var m = (RecentMatcher)mr;
            byte[] buf = MarshalEntryMatch("recent", m.Raw);
            buf[RevisionOffset] = m.Rev;
            return buf;
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int size = rev == 0 ? RecentInfoSizeV0 : RecentInfoSizeV1;
            int want = AlignUp8(size);
            if (buf.Length != want)
            {
                err = $"recent: buf has size {buf.Length}, want {want}";
                return null;
            }
            var m = new RecentMatcher
            {
                Rev = rev,
                Raw = buf[..size].ToArray(),
                Seconds = BinaryPrimitives.ReadUInt32LittleEndian(buf[RecentOffSeconds..]),
                HitCount = BinaryPrimitives.ReadUInt32LittleEndian(buf[RecentOffHitCount..]),
                CheckSet = buf[RecentOffCheckSet],
                Invert = buf[RecentOffInvert] != 0,
                Side = buf[RecentOffSide],
            };
            m.Mask.AsSpan().Fill(0xff);
            if (rev == 1)
            {
                buf.Slice(RecentOffMask, 16).CopyTo(m.Mask);
            }
            ReadOnlySpan<byte> name = buf.Slice(RecentOffName, RecentNameLen);
            int end = name.IndexOf((byte)0);
            if (end <= 0)
            {
                err = "recent: the list name is empty or not terminated";
                return null;
            }
            m.ListName = Latin1(name[..end]);
            if (m.Check() is { } e)
            {
                err = e;
                return null;
            }
            err = null;
            return m;
        }
    }
}
