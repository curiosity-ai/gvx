// Port of pkg/tcpip/transport/tcp/sack_scoreboard.go: the sender's record of
// SACKed ranges (RFC 6675).
//
// Go keeps the ranges in a google/btree ordered by Start with seqnum's
// wrapping LessThan. Here a sorted list with the same order stands in for it:
// at most 100 ranges are kept, and every walk visits the ranges in the order
// the btree would.

using System.Text;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>Stores the SACKed ranges of a sender (tcp.SACKScoreboard).</summary>
public sealed class SACKScoreboard
{
    // The most SACK blocks the scoreboard keeps (maxSACKBlocks).
    private const int MaxScoreboardBlocks = 100;

    // The duplicate ACK threshold of RFC 6675 (nDupAckThreshold in snd.go).
    internal const int NDupAckThreshold = 3;

    internal ushort _smss;
    internal Value _maxSACKED;
    private Size _sacked;

    // The ranges, ascending by Start under seqnum order; null like Go's nil tree.
    private List<SACKBlock>? _ranges;

    private SACKScoreboard(ushort smss, Value iss)
    {
        _smss = smss;
        _maxSACKED = iss;
    }

    /// <summary>Returns an empty scoreboard (NewSACKScoreboard).</summary>
    public static SACKScoreboard NewSACKScoreboard(ushort smss, Value iss) => new(smss, iss);

    private static bool Less(SACKBlock a, SACKBlock b) => a.Start.LessThan(b.Start);

    /// <summary>Erases all ranges (Reset).</summary>
    public void Reset()
    {
        _ranges = null;
        _sacked = default;
    }

    // The index of the first range not less than r (the btree's ascend start).
    private int LowerBound(SACKBlock r)
    {
        List<SACKBlock> l = _ranges!;
        int i = 0;
        while (i < l.Count && Less(l[i], r))
        {
            i++;
        }
        return i;
    }

    // The index of the last range not greater than r, or -1 (the btree's descend start).
    private int UpperBoundIndex(SACKBlock r)
    {
        List<SACKBlock> l = _ranges!;
        int i = l.Count - 1;
        while (i >= 0 && Less(r, l[i]))
        {
            i--;
        }
        return i;
    }

    // btree.Delete: removes the range equal to r under Less.
    private bool TreeDelete(SACKBlock r, out SACKBlock removed)
    {
        List<SACKBlock> l = _ranges!;
        int i = LowerBound(r);
        if (i < l.Count && !Less(r, l[i]))
        {
            removed = l[i];
            l.RemoveAt(i);
            return true;
        }
        removed = default;
        return false;
    }

    // btree.ReplaceOrInsert: reports whether an equal range was replaced.
    private bool TreeReplaceOrInsert(SACKBlock r)
    {
        List<SACKBlock> l = _ranges!;
        int i = LowerBound(r);
        if (i < l.Count && !Less(r, l[i]))
        {
            l[i] = r;
            return true;
        }
        l.Insert(i, r);
        return false;
    }

    /// <summary>Adds a SACKed range, merging it with the ranges it touches (Insert).</summary>
    public void Insert(SACKBlock r)
    {
        _ranges ??= [];
        if (_ranges.Count >= MaxScoreboardBlocks)
        {
            return;
        }

        var toDelete = new List<SACKBlock>();
        if (_maxSACKED.LessThan(new Value(r.End.Raw - 1)))
        {
            _maxSACKED = new Value(r.End.Raw - 1);
        }

        // Merge the ranges that start at or after r.
        for (int i = LowerBound(r); i < _ranges.Count; i++)
        {
            SACKBlock sacked = _ranges[i];
            if (sacked == r)
            {
                continue;
            }
            if (r.End.LessThan(sacked.Start))
            {
                // This range is beyond the block we are trying to insert.
                break;
            }
            if (sacked.End.LessThan(r.End))
            {
                // The current range is contained in r.
                toDelete.Add(sacked);
                continue;
            }
            // The current range overlaps r and extends beyond it.
            r.End = sacked.End;
            toDelete.Add(sacked);
        }

        // Merge the ranges that start at or before r.
        for (int i = UpperBoundIndex(r); i >= 0; i--)
        {
            SACKBlock sacked = _ranges[i];
            if (sacked == r)
            {
                continue;
            }
            if (sacked.End.LessThan(r.Start))
            {
                break;
            }
            // r overlaps or touches the current range.
            r.Start = sacked.Start;
            if (r.End.LessThan(sacked.End))
            {
                r.End = sacked.End;
            }
            toDelete.Add(sacked);
        }
        foreach (SACKBlock sb in toDelete)
        {
            if (TreeDelete(sb, out _))
            {
                _sacked = new Size(_sacked.Raw - sb.Start.Size(sb.End).Raw);
            }
        }

        if (!TreeReplaceOrInsert(r))
        {
            _sacked = new Size(_sacked.Raw + r.Start.Size(r.End).Raw);
        }
    }

    /// <summary>Reports whether r lies within a SACKed range (IsSACKED).</summary>
    public bool IsSACKED(SACKBlock r)
    {
        if (Empty())
        {
            return false;
        }
        for (int i = UpperBoundIndex(r); i >= 0; i--)
        {
            SACKBlock sacked = _ranges![i];
            if (sacked.End.LessThan(r.Start))
            {
                return false;
            }
            if (sacked.Contains(r))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The ranges in Go's %v form (String).</summary>
    public override string ToString()
    {
        var str = new StringBuilder("SACKScoreboard: {");
        if (!Empty())
        {
            foreach (SACKBlock sb in _ranges!)
            {
                str.Append('{').Append(sb.Start).Append(' ').Append(sb.End).Append("},");
            }
        }
        str.Append("}\n");
        return str.ToString();
    }

    /// <summary>Removes the ranges below seq and trims one that straddles it (Delete).</summary>
    public void Delete(Value seq)
    {
        if (Empty())
        {
            return;
        }
        var toDelete = new List<SACKBlock>();
        var toInsert = new List<SACKBlock>();
        var r = new SACKBlock(seq, seq.Add(new Size(1)));
        for (int i = UpperBoundIndex(r); i >= 0; i--)
        {
            SACKBlock sb = _ranges![i];
            if (sb == r)
            {
                continue;
            }
            toDelete.Add(sb);
            if (sb.End.LessThanEq(seq))
            {
                _sacked = new Size(_sacked.Raw - sb.Start.Size(sb.End).Raw);
            }
            else
            {
                toInsert.Add(new SACKBlock(seq, sb.End));
                _sacked = new Size(_sacked.Raw - sb.Start.Size(seq).Raw);
            }
        }
        foreach (SACKBlock sb in toDelete)
        {
            TreeDelete(sb, out _);
        }
        foreach (SACKBlock sb in toInsert)
        {
            TreeReplaceOrInsert(sb);
        }
    }

    /// <summary>A copy of the ranges and the highest SACKed sequence number (Copy).</summary>
    public (SACKBlock[]? SackBlocks, Value MaxSACKED) Copy() =>
        Empty() ? (null, _maxSACKED) : (_ranges!.ToArray(), _maxSACKED);

    /// <summary>
    /// Reports whether r is lost: some later bytes are SACKed in at least
    /// NDupAckThreshold ranges or beyond (NDupAckThreshold-1)*SMSS bytes (IsRangeLost).
    /// </summary>
    public bool IsRangeLost(SACKBlock r)
    {
        if (Empty())
        {
            return false;
        }
        int nDupSACK = 0;
        uint nDupSACKBytes = 0;

        // Find the range that contains or precedes r.
        int d = UpperBoundIndex(r);
        if (d >= 0)
        {
            SACKBlock sacked = _ranges![d];
            if (sacked.Contains(r))
            {
                // A range contains r, so r is SACKed and not lost.
                return false;
            }
            if (!sacked.End.LessThanEq(r.Start))
            {
                // r is partially SACKed; look beyond the SACKed part.
                r.Start = sacked.End;
            }
        }

        for (int i = LowerBound(r); i < _ranges!.Count; i++)
        {
            SACKBlock sacked = _ranges[i];
            if (sacked.Contains(r))
            {
                return false;
            }
            nDupSACKBytes += sacked.Start.Size(sacked.End).Raw;
            nDupSACK++;
            if (nDupSACK >= NDupAckThreshold || nDupSACKBytes > (uint)((NDupAckThreshold - 1) * _smss))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether the byte at seq is lost (IsLost).</summary>
    public bool IsLost(Value seq) => IsRangeLost(new SACKBlock(seq, seq.Add(new Size(1))));

    /// <summary>Reports whether no range is SACKed (Empty).</summary>
    public bool Empty() => _ranges is null || _ranges.Count == 0;

    /// <summary>The end of the highest range (maxEnd).</summary>
    internal bool MaxEnd(out Value end)
    {
        if (_ranges is null || _ranges.Count == 0)
        {
            end = default;
            return false;
        }
        end = _ranges[^1].End;
        return true;
    }

    /// <summary>The number of SACKed bytes (Sacked).</summary>
    public Size Sacked() => _sacked;

    /// <summary>The highest SACKed sequence number (MaxSACKED).</summary>
    public Value MaxSACKED() => _maxSACKED;

    /// <summary>The sender MSS used for loss detection (SMSS).</summary>
    public ushort SMSS() => _smss;

    /// <summary>Sets the sender MSS after a path MTU change (the smss field).</summary>
    internal void SetSMSS(ushort smss) => _smss = smss;
}
