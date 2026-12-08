// Port of the iptables and conntrack Stack methods of pkg/tcpip/stack:
// IPTables and SetIPTables (stack.go), the ctnetlink methods of
// conntrack_xplat.go, and the sysctl methods of conntrack_limits_xplat.go.

using Gvx.Time;

namespace Gvx.Tcpip.Stack;

public sealed partial class Stack
{
    private IPTables _tables;

    /// <summary>The stack's iptables (IPTables).</summary>
    public IPTables IPTables() => _tables;

    /// <summary>Sets the stack's iptables (SetIPTables).</summary>
    public void SetIPTables(IPTables tables) => _tables = tables;

    private struct CollectVisitor : IConnVisitor
    {
        internal List<ConntrackEntry>? Entries;

        public bool Visit(Conn cn, MonotonicTime now)
        {
            (Entries ??= []).Add(cn.Snapshot(now));
            return true;
        }
    }

    /// <summary>Snapshots of every confirmed connection, in table order (ConntrackEntries).</summary>
    public List<ConntrackEntry> ConntrackEntries()
    {
        var v = new CollectVisitor();
        _tables.Connections.ForEachConfirmed(ref v);
        return v.Entries ?? [];
    }

    /// <summary>
    /// Reads the connection table one bucket per call (ConntrackScan). Each
    /// call appends the next bucket's snapshots to dst and reports whether
    /// buckets remain.
    /// </summary>
    public delegate bool ConntrackScan(List<ConntrackEntry> dst);

    /// <summary>Starts a scan of the connection table at its first bucket (ConntrackScanner).</summary>
    public ConntrackScan ConntrackScanner()
    {
        ConnTrack ct = _tables.Connections;
        ConnBucket[] buckets = ct.TableBuckets();
        int next = 0;
        return dst =>
        {
            if (next >= buckets.Length)
            {
                return false;
            }
            var v = new CollectVisitor { Entries = dst };
            ConnTrack.ForEachConfirmedInBucket(ref buckets[next], ct.Clock.NowMonotonic(), ref v);
            next++;
            return next < buckets.Length;
        };
    }

    /// <summary>The connection that owns the tuple in either direction (ConntrackLookup).</summary>
    public bool ConntrackLookup(ConntrackTuple t, out ConntrackEntry e)
    {
        Conn? cn = _tables.Connections.ConfirmedForTuple(t);
        if (cn is null)
        {
            e = default;
            return false;
        }
        e = cn.Snapshot(_tables.Connections.Clock.NowMonotonic());
        return true;
    }

    /// <summary>
    /// Expires the connection of the tuple when accept (null accepts all)
    /// returns true for its snapshot (ConntrackDeleteTuple).
    /// </summary>
    public bool ConntrackDeleteTuple(ConntrackTuple t, Func<ConntrackEntry, bool>? accept, out ConntrackEntry e)
    {
        ConnTrack ct = _tables.Connections;
        Conn? cn = ct.ConfirmedForTuple(t);
        if (cn is null)
        {
            e = default;
            return false;
        }
        e = cn.Snapshot(ct.Clock.NowMonotonic());
        if (accept is not null && !accept(e))
        {
            return false;
        }
        cn.Expire();
        return true;
    }

    private struct DeleteVisitor(Func<ConntrackEntry, bool> match) : IConnVisitor
    {
        internal int Deleted;

        public bool Visit(Conn cn, MonotonicTime now)
        {
            if (match(cn.Snapshot(now)))
            {
                cn.Expire();
                Deleted++;
            }
            return true;
        }
    }

    /// <summary>Expires every confirmed connection that match accepts and returns their number (ConntrackDelete).</summary>
    public long ConntrackDelete(Func<ConntrackEntry, bool> match)
    {
        var v = new DeleteVisitor(match);
        _tables.Connections.ForEachConfirmed(ref v);
        return v.Deleted;
    }

    /// <summary>The timeout of the stack (ConntrackTimeout).</summary>
    public Duration ConntrackTimeout(ConntrackTimeout t) => _tables.Connections.Config()[t];

    /// <summary>Sets a timeout; live connections keep theirs until their next packet (SetConntrackTimeout).</summary>
    public void SetConntrackTimeout(ConntrackTimeout t, Duration d) =>
        _tables.Connections.UpdateConfig((t, d), static (c, s) => c.Timeouts[(int)s.t] = s.d);

    /// <summary>nf_conntrack_tcp_max_retrans (ConntrackTCPMaxRetrans).</summary>
    public byte ConntrackTCPMaxRetrans() => _tables.Connections.Config().TcpMaxRetrans;

    /// <summary>Sets nf_conntrack_tcp_max_retrans (SetConntrackTCPMaxRetrans).</summary>
    public void SetConntrackTCPMaxRetrans(byte n) =>
        _tables.Connections.UpdateConfig(n, static (c, s) => c.TcpMaxRetrans = s);

    /// <summary>The limit the stack obeys, or null (ConntrackLimit).</summary>
    public ConntrackLimit? ConntrackLimit() => _tables.Connections.Limit;

    /// <summary>Sets the limit; null removes it (SetConntrackLimit).</summary>
    public void SetConntrackLimit(ConntrackLimit? l) => _tables.Connections.Limit = l;

    /// <summary>nf_conntrack_count, including timed out connections the reaper has not removed (ConntrackCount).</summary>
    public long ConntrackCount() => _tables.Connections.Count;

    /// <summary>nf_conntrack_buckets (ConntrackBuckets).</summary>
    public long ConntrackBuckets() => ConnTrack.ConntrackBucketCount;
}
