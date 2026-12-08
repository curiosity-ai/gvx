// Port of ChunkedFile and ImmutableReadOnlyFile of
// pkg/sentry/platform/hvcommon/regions.go. They live in Gvx.Sentry, below the
// platform layer, so that pgalloc.MemoryFile can implement IChunkedFile.

using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>
/// A memmap.File whose full host range stays mapped for the life of the file
/// (ChunkedFile). pgalloc.MemoryFile implements this contract.
/// </summary>
public interface IChunkedFile : IFile
{
    /// <summary>The size of the file's host mapping in bytes.</summary>
    ulong TotalSize();
}

/// <summary>
/// A memmap.File whose bytes never change while the file exists
/// (ImmutableReadOnlyFile), such as an EROFS image. RegionMap keeps idle
/// private read-only copies of such files in a bounded LRU cache.
/// </summary>
public interface IImmutableReadOnlyFile : IFile
{
    /// <summary>Reports whether the file's bytes are immutable.</summary>
    bool ImmutableReadOnly();
}
