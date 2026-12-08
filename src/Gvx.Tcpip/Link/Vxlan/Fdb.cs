// Port of pkg/tcpip/link/vxlan/fdb.go.
//
// Go keeps times as time.Time from time.Now. The port keeps them as Unix
// nanoseconds (0 for the zero time) from Vxlan.Now, which reads the wall
// clock and which tests may replace.

using Gvx.Errors;
using H = Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Link.Vxlan;

/// <summary>A tunnel endpoint of a forwarding entry (vxlan.Remote).</summary>
public readonly record struct Remote
{
    /// <summary>The underlay address of the peer.</summary>
    public Address IP { get; init; }

    /// <summary>The UDP destination port.</summary>
    public ushort Port { get; init; }

    /// <summary>The VXLAN network identifier.</summary>
    public uint VNI { get; init; }

    /// <summary>The underlay NIC, or 0.</summary>
    public NICID Link { get; init; }
}

/// <summary>A snapshot of a forwarding entry (vxlan.FDBEntry).</summary>
public sealed class FDBEntry
{
    /// <summary>The inner destination MAC; all zeros is the default entry.</summary>
    public LinkAddress MAC;

    /// <summary>The NUD state bits.</summary>
    public ushort State;

    /// <summary>The NTF flag bits.</summary>
    public byte Flags;

    /// <summary>The tunnel endpoints.</summary>
    public Remote[] Remotes = [];

    /// <summary>When the entry last changed, in Unix nanoseconds.</summary>
    public long Updated;

    /// <summary>When a lookup last used the entry, in Unix nanoseconds.</summary>
    public long Used;

    /// <summary>Reports whether the entry never ages (Static).</summary>
    public bool Static() => (State & (Vxlan.NUDPermanent | Vxlan.NUDNoARP)) != 0;
}

/// <summary>How FDBUpdate treats an existing entry (vxlan.UpdateMode).</summary>
public record struct UpdateMode
{
    /// <summary>Create the entry when missing.</summary>
    public bool Create;

    /// <summary>Fail when the entry exists.</summary>
    public bool Excl;

    /// <summary>Replace the remotes of a unicast entry.</summary>
    public bool Replace;

    /// <summary>Add a remote to a default or multicast entry.</summary>
    public bool Append;
}

/// <summary>The forwarding table of one link (vxlan.fdb).</summary>
internal sealed class Fdb
{
    private sealed class Entry
    {
        public LinkAddress Mac;
        public ushort State;
        public byte Flags;
        public List<Remote> Remotes = [];
        public long Updated;
        public long Used;

        public bool Static() => (State & (Vxlan.NUDPermanent | Vxlan.NUDNoARP)) != 0;
    }

    private readonly Lock _mu = new();
    private Dictionary<LinkAddress, Entry>? _entries;
    private long _nextExpiry;

    private void NoteDynamicLocked(Entry f, long ageing)
    {
        if (ageing <= 0 || f.Static())
        {
            return;
        }
        long exp = f.Used + ageing;
        if (_nextExpiry == 0 || exp < _nextExpiry)
        {
            _nextExpiry = exp;
        }
    }

    private static bool Full(int n, uint limit) => limit != 0 && (ulong)n >= limit;

    private void ExpiredLocked(long now, long ageing)
    {
        if (ageing <= 0 || _nextExpiry == 0 || now < _nextExpiry || _entries is null)
        {
            return;
        }
        long next = 0;
        foreach ((LinkAddress mac, Entry f) in _entries)
        {
            if (f.Static())
            {
                continue;
            }
            long exp = f.Used + ageing;
            if (now >= exp)
            {
                _entries.Remove(mac);
            }
            else if (next == 0 || exp < next)
            {
                next = exp;
            }
        }
        _nextExpiry = next;
    }

    internal static bool IsMulticastOrZero(LinkAddress mac) => mac == Vxlan.ZeroMAC || H.IsMulticastEthernetAddress(mac);

    // Appends the remotes for mac, or of the default entry, to dst (lookup).
    public void Lookup(LinkAddress mac, long now, long ageing, List<Remote> dst)
    {
        lock (_mu)
        {
            ExpiredLocked(now, ageing);
            if (_entries is null)
            {
                return;
            }
            if (!_entries.TryGetValue(mac, out Entry? f) && !_entries.TryGetValue(Vxlan.ZeroMAC, out f))
            {
                return;
            }
            f.Used = now;
            dst.AddRange(f.Remotes);
        }
    }

    // Creates or changes the entry for mac (update).
    public GoError? Update(LinkAddress mac, ushort state, byte flags, Remote r, UpdateMode mode, long now, long ageing, uint limit)
    {
        lock (_mu)
        {
            _entries ??= [];
            if (!_entries.TryGetValue(mac, out Entry? f))
            {
                if (!mode.Create)
                {
                    return Vxlan.ErrNotFound;
                }
                ExpiredLocked(now, ageing);
                if (Full(_entries.Count, limit))
                {
                    return Vxlan.ErrNoSpace;
                }
                f = new Entry { Mac = mac, State = state, Flags = flags, Remotes = [r], Updated = now, Used = now };
                _entries[mac] = f;
                NoteDynamicLocked(f, ageing);
                return null;
            }
            if (mode.Excl)
            {
                return Vxlan.ErrExists;
            }
            if (f.State != state || f.Flags != flags)
            {
                f.State = state;
                f.Flags = flags;
                f.Updated = now;
                NoteDynamicLocked(f, ageing);
            }
            if (mode.Replace)
            {
                if (IsMulticastOrZero(mac))
                {
                    return Vxlan.ErrNotSupported;
                }
                if (f.Remotes.Count != 1 || f.Remotes[0] != r)
                {
                    f.Remotes = [r];
                    f.Updated = now;
                }
            }
            if (mode.Append && IsMulticastOrZero(mac) && !f.Remotes.Contains(r))
            {
                f.Remotes.Add(r);
                f.Updated = now;
            }
            return null;
        }
    }

    // Removes one remote of mac, or the whole entry (remove).
    public GoError? Remove(LinkAddress mac, Remote r)
    {
        lock (_mu)
        {
            if (_entries is null || !_entries.TryGetValue(mac, out Entry? f))
            {
                return Vxlan.ErrNotFound;
            }
            if (!r.IP.Unspecified())
            {
                int i = f.Remotes.IndexOf(r);
                if (i < 0)
                {
                    return Vxlan.ErrNotFound;
                }
                if (f.Remotes.Count > 1)
                {
                    f.Remotes.RemoveAt(i);
                    return null;
                }
            }
            _entries.Remove(mac);
            return null;
        }
    }

    // Returns the entries sorted by MAC (snapshot).
    public List<FDBEntry> Snapshot(long now, long ageing)
    {
        lock (_mu)
        {
            ExpiredLocked(now, ageing);
            var out_ = new List<FDBEntry>(_entries?.Count ?? 0);
            if (_entries is not null)
            {
                foreach (Entry f in _entries.Values)
                {
                    out_.Add(new FDBEntry { MAC = f.Mac, State = f.State, Flags = f.Flags, Remotes = [.. f.Remotes], Updated = f.Updated, Used = f.Used });
                }
            }
            out_.Sort((a, b) => a.MAC.AsSpan().SequenceCompareTo(b.MAC.AsSpan()));
            return out_;
        }
    }

    // Records that mac lives behind src; false drops the frame (learn).
    public bool Learn(LinkAddress mac, Remote src, uint limit, long now, long ageing)
    {
        lock (_mu)
        {
            _entries ??= [];
            ExpiredLocked(now, ageing);
            if (_entries.TryGetValue(mac, out Entry? f))
            {
                f.Used = now;
                if (f.Remotes.Count > 0 && f.Remotes[0].IP == src.IP)
                {
                    f.Updated = now;
                    return true;
                }
                if (f.Static())
                {
                    return false;
                }
                f.Remotes = [src];
                f.Updated = now;
                return true;
            }
            if (Full(_entries.Count, limit))
            {
                return true;
            }
            f = new Entry { Mac = mac, State = Vxlan.NUDReachable, Flags = Vxlan.NTFSelf, Remotes = [src], Updated = now, Used = now };
            _entries[mac] = f;
            NoteDynamicLocked(f, ageing);
            return true;
        }
    }
}
