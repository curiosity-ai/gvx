// Port of pkg/sentry/blockdev/touch_xplat.go.

using System.Numerics;

namespace Gvx.Sentry.Blockdev;

/// <summary>
/// Records which pages of an image a reader has touched (Go:
/// blockdev.FirstTouch). A disk behind the host page cache sees each page
/// once, so the counters count a page at its first read. One bit per page,
/// no lock.
/// </summary>
public sealed class FirstTouch
{
    private const ulong PageSize = Blockdev.PageSize;

    private readonly ulong _size;
    private readonly ulong[] _words;

    private FirstTouch(ulong size, ulong[] words)
    {
        _size = size;
        _words = words;
    }

    /// <summary>The checkpoint model of the set (Go: the stateify fields of FirstTouch).</summary>
    internal StateModel.Sentry.Blockdev.FirstTouch ToModel(StateModel.ModelSaver s)
    {
        if (s.TryGet(this, out StateModel.Sentry.Blockdev.FirstTouch m))
        {
            return m;
        }
        ulong[] words = new ulong[_words.Length];
        for (int i = 0; i < words.Length; i++)
        {
            words[i] = Volatile.Read(ref _words[i]);
        }
        return s.Add(this, new StateModel.Sentry.Blockdev.FirstTouch { size = _size, words = new Gvx.State.GoSlice<ulong>(words, words.Length) });
    }

    /// <summary>The set a checkpoint saved, or null.</summary>
    internal static FirstTouch? Load(StateModel.Sentry.Blockdev.FirstTouch? m) =>
        m is null ? null : new FirstTouch(m.size, m.words.Span.ToArray());

    /// <summary>Returns an empty set for an image of size bytes.</summary>
    public static FirstTouch NewFirstTouch(ulong size)
    {
        ulong pages = (size + PageSize - 1) / PageSize;
        return new FirstTouch(size, new ulong[(pages + 63) / 64]);
    }

    /// <summary>
    /// Marks the pages of [off, off+n) as touched and returns the bytes of the
    /// pages that no earlier call marked. A page counts in full; a range past
    /// the end counts up to the last page of the image.
    /// </summary>
    public ulong Claim(ulong off, ulong n)
    {
        if (n == 0 || off >= _size)
        {
            return 0;
        }
        ulong end = Math.Min(off + n, _size);
        ulong first = off / PageSize, last = (end - 1) / PageSize;
        ulong fresh = 0;
        for (ulong w = first / 64; w <= last / 64; w++)
        {
            ulong lo = Math.Max(first, w * 64), hi = Math.Min(last, (w * 64) + 63);
            // hi - lo <= 63 and lo - w*64 <= 63, so neither shift reaches 64.
            ulong mask = (~0UL >> (int)(63 - (hi - lo))) << (int)(lo - (w * 64));
            ulong old = Interlocked.Or(ref _words[w], mask);
            fresh += (ulong)BitOperations.PopCount(mask & ~old);
        }
        return fresh * PageSize;
    }
}
