// Port of pkg/sentry/platform/systrap/viewmap_xplat.go: the placeholder and
// view bookkeeping of a stub window. Windows allows only a few operations
// on a window; windowMap turns arbitrary Map, Unmap, and Protect ranges into
// them. Go errors become ViewMapException with Go's message; a wrapped
// errWindowBroken keeps it in IsBroken.

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The protection of a view (Go: viewProt).</summary>
public enum ViewProt : byte
{
    None,
    Read,
    ReadWrite,
    ReadExec,
    ReadWriteExec,
}

/// <summary>The host memory calls on one stub window (Go: viewHost).</summary>
public interface IViewHost
{
    /// <summary>Makes [addr, addr+size) its own placeholder.</summary>
    void SplitPlaceholder(ulong addr, ulong size);

    /// <summary>Merges the adjacent placeholders that tile [addr, addr+size).</summary>
    void CoalescePlaceholders(ulong addr, ulong size);

    /// <summary>Replaces the placeholder [addr, addr+size) with a view of backing at off.</summary>
    void MapView(ulong addr, ulong size, object? backing, ulong off, ViewProt prot);

    /// <summary>Turns the whole view at addr into a placeholder.</summary>
    void UnmapView(ulong addr);

    /// <summary>Changes the protection of the whole view at addr.</summary>
    void ProtectView(ulong addr, ulong size, ViewProt prot);
}

/// <summary>A failure of the window map (Go: the errors of windowMap).</summary>
public sealed class ViewMapException(string message, bool broken, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>The Go text of errWindowBroken.</summary>
    public const string BrokenText = "stub window is in an unknown state after a failed host call";

    /// <summary>Whether the error wraps errWindowBroken.</summary>
    public bool IsBroken { get; } = broken;
}

/// <summary>The section that a view maps, at an offset, with a protection (Go: viewInfo).</summary>
public sealed record ViewInfo(object? Backing, ulong Off, ViewProt Prot);

/// <summary>The placeholders and views of one stub window (Go: windowMap).</summary>
public sealed class WindowMap
{
    // extent is one placeholder (View null) or view (Go: extent).
    private struct Extent(ulong addr, ulong size, ViewInfo? view)
    {
        public ulong Addr = addr;
        public ulong Size = size;
        public ViewInfo? View = view;

        public readonly ulong End => Addr + Size;
    }

    private readonly record struct Piece(ulong Addr, ulong Size, ViewInfo View);

    private readonly IViewHost _host;
    private readonly List<Extent> _ext;
    private bool _broken;

    /// <summary>Returns a map whose window [base, limit) is one placeholder (Go: newWindowMap).</summary>
    public WindowMap(IViewHost host, ulong @base, ulong limit)
    {
        _host = host;
        Base = @base;
        Limit = limit;
        _ext = [new Extent(@base, limit - @base, null)];
    }

    /// <summary>The start of the window.</summary>
    public ulong Base { get; }

    /// <summary>The end of the window.</summary>
    public ulong Limit { get; }

    /// <summary>Whether a host call failed and the window state is unknown.</summary>
    public bool Broken => _broken;

    /// <summary>The extents as (addr, size, view) for tests.</summary>
    public IEnumerable<(ulong Addr, ulong Size, ViewInfo? View)> Extents => _ext.Select(e => (e.Addr, e.Size, e.View));

    private static string Hex(ulong v) => PatcherArm64.Hex(v);

    private void CheckRange(ulong addr, ulong size, ulong align)
    {
        if (_broken)
        {
            throw new ViewMapException(ViewMapException.BrokenText, true);
        }
        if (size == 0 || addr % align != 0 || size % align != 0 || addr < Base || addr + size > Limit || addr + size < addr)
        {
            throw new ViewMapException($"window range {Hex(addr)}+{Hex(size)} is empty, unaligned, or outside [{Hex(Base)}, {Hex(Limit)})", false);
        }
    }

    // first returns the index of the extent that contains addr.
    private int First(ulong addr)
    {
        int lo = 0, hi = _ext.Count;
        while (lo < hi)
        {
            int mid = (lo + hi) >>> 1;
            if (_ext[mid].End > addr)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }
        return lo;
    }

    // fail marks the window broken and wraps err.
    private ViewMapException Fail(string op, Exception err)
    {
        _broken = true;
        return new ViewMapException($"{op}: {ViewMapException.BrokenText}: {err.Message}", true, err);
    }

    private void Splice(int i, int j, params ReadOnlySpan<Extent> repl)
    {
        _ext.RemoveRange(i, j - i);
        _ext.InsertRange(i, repl);
    }

    // placeholder makes [addr, addr+size) exactly one placeholder and returns
    // the parts of overlapping views outside the range.
    private List<Piece> Placeholder(ulong addr, ulong size)
    {
        ulong end = addr + size;
        var keep = new List<Piece>();
        int i = First(addr);
        for (int j = i; j < _ext.Count && _ext[j].Addr < end; j++)
        {
            Extent e = _ext[j];
            if (e.View is null)
            {
                continue;
            }
            try
            {
                _host.UnmapView(e.Addr);
            }
            catch (Exception err) when (err is not ViewMapException)
            {
                throw Fail("unmap view", err);
            }
            if (e.Addr < addr)
            {
                keep.Add(new Piece(e.Addr, addr - e.Addr, e.View));
            }
            if (e.End > end)
            {
                keep.Add(new Piece(end, e.End - end, new ViewInfo(e.View.Backing, e.View.Off + (end - e.Addr), e.View.Prot)));
            }
            e.View = null;
            _ext[j] = e;
        }
        // Every overlapping extent is a placeholder. Trim the ends, then merge.
        i = First(addr);
        int jj = First(end - 1);
        if (i == jj)
        {
            SplitOut(i, addr, size);
            return keep;
        }
        if (_ext[i].Addr < addr)
        {
            Extent e = _ext[i];
            SplitOut(i, addr, e.End - addr);
            i++;
        }
        jj = First(end - 1);
        if (_ext[jj].End > end)
        {
            Extent e = _ext[jj];
            SplitOut(jj, e.Addr, end - e.Addr);
        }
        jj = First(end - 1);
        if (jj > i)
        {
            try
            {
                _host.CoalescePlaceholders(addr, size);
            }
            catch (Exception err) when (err is not ViewMapException)
            {
                throw Fail("coalesce placeholders", err);
            }
            Splice(i, jj + 1, new Extent(addr, size, null));
        }
        return keep;
    }

    // splitOut makes [addr, addr+size) its own extent inside placeholder extent i.
    private void SplitOut(int i, ulong addr, ulong size)
    {
        Extent e = _ext[i];
        if (e.Addr == addr && e.Size == size)
        {
            return;
        }
        try
        {
            _host.SplitPlaceholder(addr, size);
        }
        catch (Exception err) when (err is not ViewMapException)
        {
            throw Fail("split placeholder", err);
        }
        var list = new List<Extent>(3);
        if (e.Addr < addr)
        {
            list.Add(new Extent(e.Addr, addr - e.Addr, null));
        }
        list.Add(new Extent(addr, size, null));
        if (e.End > addr + size)
        {
            list.Add(new Extent(addr + size, e.End - addr - size, null));
        }
        Splice(i, i + 1, System.Runtime.InteropServices.CollectionsMarshal.AsSpan(list));
    }

    // remap maps the pieces that placeholder returned.
    private void Remap(List<Piece> keep)
    {
        foreach (Piece p in keep)
        {
            MapAt(p.Addr, p.Size, p.View);
        }
    }

    // mapAt maps a view over a range that is already part of placeholders.
    private void MapAt(ulong addr, ulong size, ViewInfo v)
    {
        int i = First(addr);
        SplitOut(i, addr, size);
        i = First(addr);
        try
        {
            _host.MapView(addr, size, v.Backing, v.Off, v.Prot);
        }
        catch (Exception err) when (err is not ViewMapException)
        {
            throw Fail("map view", err);
        }
        Extent e = _ext[i];
        e.View = v;
        _ext[i] = e;
    }

    /// <summary>Replaces [addr, addr+size) with a view of backing at off (Go: Map).</summary>
    public void Map(ulong addr, ulong size, object? backing, ulong off, ViewProt prot)
    {
        CheckRange(addr, size, 0x1000);
        List<Piece> keep = Placeholder(addr, size);
        MapAt(addr, size, new ViewInfo(backing, off, prot));
        Remap(keep);
    }

    /// <summary>Turns [addr, addr+size) into placeholders and merges adjacent ones (Go: Unmap).</summary>
    public void Unmap(ulong addr, ulong size)
    {
        CheckRange(addr, size, 0x1000);
        ulong end = addr + size;
        int i = First(addr);
        var keep = new List<Piece>();
        bool mapped = false;
        for (int j = i; j < _ext.Count && _ext[j].Addr < end; j++)
        {
            Extent e = _ext[j];
            if (e.View is null)
            {
                continue;
            }
            mapped = true;
            try
            {
                _host.UnmapView(e.Addr);
            }
            catch (Exception err) when (err is not ViewMapException)
            {
                throw Fail("unmap view", err);
            }
            if (e.Addr < addr)
            {
                keep.Add(new Piece(e.Addr, addr - e.Addr, e.View));
            }
            if (e.End > end)
            {
                keep.Add(new Piece(end, e.End - end, new ViewInfo(e.View.Backing, e.View.Off + (end - e.Addr), e.View.Prot)));
            }
            e.View = null;
            _ext[j] = e;
        }
        if (!mapped)
        {
            return;
        }
        Remap(keep);
        i = First(addr);
        while (i > 0 && _ext[i - 1].View is null)
        {
            i--;
        }
        int jj = First(end - 1);
        while (jj + 1 < _ext.Count && _ext[jj + 1].View is null)
        {
            jj++;
        }
        if (jj > i)
        {
            ulong cAddr = _ext[i].Addr;
            ulong cSize = _ext[jj].End - cAddr;
            try
            {
                _host.CoalescePlaceholders(cAddr, cSize);
            }
            catch (Exception err) when (err is not ViewMapException)
            {
                throw Fail("coalesce placeholders", err);
            }
            Splice(i, jj + 1, new Extent(cAddr, cSize, null));
        }
    }

    /// <summary>Changes the protection of [addr, addr+size); every page must belong to a view (Go: Protect).</summary>
    public void Protect(ulong addr, ulong size, ViewProt prot)
    {
        while (true)
        {
            CheckRange(addr, size, 0x1000);
            ulong end = addr + size;
            int i = First(addr);
            ulong next = addr;
            for (int j = i; j < _ext.Count && _ext[j].Addr < end; j++)
            {
                if (_ext[j].View is null || _ext[j].Addr > next)
                {
                    throw new ViewMapException($"protect {Hex(addr)}+{Hex(size)}: the range has an unmapped page", false);
                }
                next = _ext[j].End;
            }
            bool restart = false;
            for (int j = i; j < _ext.Count && _ext[j].Addr < end; j++)
            {
                Extent e = _ext[j];
                ViewInfo ev = e.View!;
                if (ev.Prot == prot)
                {
                    continue;
                }
                ulong lo = Math.Max(e.Addr, addr), hi = Math.Min(e.End, end);
                if (lo == e.Addr && hi == e.End)
                {
                    try
                    {
                        _host.ProtectView(e.Addr, e.Size, prot);
                    }
                    catch (Exception err) when (err is not ViewMapException)
                    {
                        throw Fail("protect view", err);
                    }
                    e.View = new ViewInfo(ev.Backing, ev.Off, prot);
                    _ext[j] = e;
                    continue;
                }
                // A partial change splits the view, because one view has one protection.
                ViewInfo old = ev;
                try
                {
                    _host.UnmapView(e.Addr);
                }
                catch (Exception err) when (err is not ViewMapException)
                {
                    throw Fail("unmap view", err);
                }
                e.View = null;
                _ext[j] = e;
                if (lo > e.Addr)
                {
                    MapAt(e.Addr, lo - e.Addr, old);
                }
                MapAt(lo, hi - lo, new ViewInfo(old.Backing, old.Off + (lo - e.Addr), prot));
                if (hi < e.End)
                {
                    MapAt(hi, e.End - hi, new ViewInfo(old.Backing, old.Off + (hi - e.Addr), old.Prot));
                }
                // The splice added extents. Restart the scan after them.
                restart = true;
                break;
            }
            if (!restart)
            {
                return;
            }
        }
    }

    /// <summary>
    /// The view that covers addr with the section offset of addr, and the
    /// start of that view (Go: Lookup). False for a placeholder.
    /// </summary>
    public bool Lookup(ulong addr, out ViewInfo? view, out ulong start)
    {
        view = null;
        start = 0;
        if (addr < Base || addr >= Limit)
        {
            return false;
        }
        Extent e = _ext[First(addr)];
        if (e.View is null)
        {
            return false;
        }
        view = new ViewInfo(e.View.Backing, e.View.Off + (addr - e.Addr), e.View.Prot);
        start = e.Addr;
        return true;
    }
}

/// <summary>The window maps of one stub, ascending and disjoint (Go: guestWindows).</summary>
public sealed class GuestWindows(params WindowMap[] maps)
{
    private readonly WindowMap[] _maps = (WindowMap[])maps.Clone();
    private ulong _gen;

    /// <summary>The number of changes of the views so far (Go: generation).</summary>
    public ulong Generation() => Volatile.Read(ref _gen);

    /// <summary>The map whose window contains addr, or null (Go: window).</summary>
    public WindowMap? Window(ulong addr)
    {
        foreach (WindowMap w in _maps)
        {
            if (addr >= w.Base && addr < w.Limit)
            {
                return w;
            }
        }
        return null;
    }

    private static string Hex(ulong v) => PatcherArm64.Hex(v);

    /// <summary>Maps a range that lies in one window (Go: Map).</summary>
    public void Map(ulong addr, ulong size, object? backing, ulong off, ViewProt prot)
    {
        try
        {
            WindowMap w = Window(addr) ?? throw new ViewMapException($"window range {Hex(addr)}+{Hex(size)} starts outside every window", false);
            w.Map(addr, size, backing, off, prot);
        }
        finally
        {
            Interlocked.Increment(ref _gen);
        }
    }

    /// <summary>Unmaps the parts of a range that lie in a window (Go: Unmap).</summary>
    public void Unmap(ulong addr, ulong size)
    {
        try
        {
            ulong end = addr + size;
            foreach (WindowMap w in _maps)
            {
                ulong lo = Math.Max(addr, w.Base), hi = Math.Min(end, w.Limit);
                if (lo >= hi)
                {
                    continue;
                }
                w.Unmap(lo, hi - lo);
            }
        }
        finally
        {
            Interlocked.Increment(ref _gen);
        }
    }

    /// <summary>Changes the protection of a range that lies in one window (Go: Protect).</summary>
    public void Protect(ulong addr, ulong size, ViewProt prot)
    {
        try
        {
            WindowMap w = Window(addr) ?? throw new ViewMapException($"window range {Hex(addr)}+{Hex(size)} starts outside every window", false);
            w.Protect(addr, size, prot);
        }
        finally
        {
            Interlocked.Increment(ref _gen);
        }
    }

    /// <summary>The view that covers addr, as WindowMap.Lookup does (Go: Lookup).</summary>
    public bool Lookup(ulong addr, out ViewInfo? view, out ulong start)
    {
        WindowMap? w = Window(addr);
        if (w is null)
        {
            view = null;
            start = 0;
            return false;
        }
        return w.Lookup(addr, out view, out start);
    }
}
