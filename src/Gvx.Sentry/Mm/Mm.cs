// Package-level functions of pkg/sentry/mm: Unpin from pma.go and
// mapInternalOf from hostwrite_observe_xplat.go.

using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;

namespace Gvx.Sentry.Mm;

/// <summary>Package-level declarations of pkg/sentry/mm.</summary>
public static class Mm
{
    /// <summary>Drops the references that MemoryManager.Pin took.</summary>
    public static void Unpin(ReadOnlySpan<PinnedRange> prs)
    {
        foreach (PinnedRange pr in prs)
        {
            pr.File.DecRef(pr.FileRange());
        }
    }

    /// <summary>
    /// Returns internal mappings of fr in file. A MemoryFile maps without
    /// reporting host writes, since the memory manager reports them after
    /// the I/O.
    /// </summary>
    internal static Errno MapInternalOf(IFile file, FileRange fr, AccessType perms, out BlockSeq bs) =>
        file is MemoryFile mf ? mf.MapInternalUnreported(fr, perms, out bs) : file.MapInternal(fr, perms, out bs);
}
