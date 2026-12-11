// Ports pkg/sentry/fsimpl/hostfs/dirlinks.go: the counted link count of a
// directory on a host that reports none (NTFS reports one link for every
// directory), or on any host when a test asks for it.

using Gvx.Abi;
using Gvx.Errors;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>
/// The counted link count of a directory, with the host modification time
/// and the metadata sequence of the inode that the count matches (Go:
/// dirLinkCache).
/// </summary>
internal sealed class DirLinkCache
{
    public readonly HostLock Mu = new();
    public long Mtime;
    public ulong Seq;
    public uint Links;
}

internal static class DirLinksPkg
{
    /// <summary>
    /// dirLinks: the link count that stat reports for the directory d with
    /// the host entry e. Linux counts "." and the ".." of each subdirectory,
    /// so a directory has 2 links plus one for each subdirectory that the
    /// guest sees. The count stays cached while the metadata sequence of the
    /// inode and the host modification time stay the same; the time alone is
    /// not enough, because NTFS advances it in steps of up to 16 ms.
    /// </summary>
    public static uint DirLinks(this HostfsDentry d, in Entry e, uint hostLinks)
    {
        if (!d.Fs.Ws.CountsDirLinks || d.Inode.Unlinked)
        {
            return hostLinks;
        }
        DirLinkCache c = d.Inode.DirLinks;
        long mtime = e.Info.Mtime;
        ulong seq = d.Inode.BeginMeta();
        lock (c.Mu)
        {
            if (c.Links != 0 && c.Mtime == mtime && c.Seq == seq)
            {
                return c.Links;
            }
            if (d.Fs.Ws.ListDir(d.Path(), out List<DirListing> entries) != Errno.NOERRNO)
            {
                return hostLinks;
            }
            uint links = 2;
            foreach (DirListing l in entries)
            {
                if (l.Kind == HostKind.Dir && !l.Virtual)
                {
                    links++;
                }
            }
            (c.Mtime, c.Seq, c.Links) = (mtime, seq, links);
            return links;
        }
    }

    /// <summary>
    /// The link count rule of StatAt and the directory Stat: with STATX_NLINK
    /// asked for, the counted count; without it, no link count at all.
    /// </summary>
    public static void ApplyDirLinks(this HostfsDentry d, in Entry e, uint mask, ref Statx stat)
    {
        if ((mask & Linux.STATX_NLINK) != 0)
        {
            stat.Nlink = d.DirLinks(e, stat.Nlink);
        }
        else
        {
            stat.Mask &= ~(uint)Linux.STATX_NLINK;
        }
    }
}
