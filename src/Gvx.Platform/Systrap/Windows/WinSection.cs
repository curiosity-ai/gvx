// Port of pkg/sentry/platform/systrap/section_windows.go: the section objects
// that a stub window maps, the cache of the sections of each memory file,
// the anonymous sections of patched code, and the pool of private pages.

using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>A section object that a stub window can map (Go: sectionRef).</summary>
public sealed class SectionRef
{
    /// <summary>The section handle.</summary>
    public nint H;

    /// <summary>Identifies the host file of the section, or 0 for an anonymous section.</summary>
    public ulong File;

    /// <summary>The offset in the file where offset 0 of this section starts.</summary>
    public ulong FileBase;

    /// <summary>The size of the section in bytes.</summary>
    public ulong Size;

    /// <summary>Whether the file has no write access.</summary>
    public bool ReadOnly;

    /// <summary>Whether the cache owns H.</summary>
    public bool Owned;
}

/// <summary>The section of each memory file (Go: sectionCache).</summary>
public sealed class SectionCache
{
    private readonly record struct FileID(uint Vol, uint IdxHigh, uint IdxLow, ulong Ctime);

    private readonly record struct ChunkKey(ulong FileID, ulong FileBase);

    private readonly Lock _mu = new();
    private Dictionary<FileID, SectionRef>? _files;
    private Dictionary<ChunkKey, SectionRef>? _chunks;
    private Dictionary<ulong, ulong>? _chunkF;
    private ulong _nextID;
    private List<SectionRef> _all = [];

    /// <summary>The error of a writable mapping of a file without write access (Go: errReadOnlyFile).</summary>
    public static readonly Exception ErrReadOnlyFile = new("the file has no write access");

    /// <summary>A cached reference to an externally owned chunk section (Go: forChunk).</summary>
    public SectionRef ForChunk(nint h, ulong externalFileID, ulong fileBase, ulong size)
    {
        lock (_mu)
        {
            _chunkF ??= [];
            if (!_chunkF.TryGetValue(externalFileID, out ulong fileID))
            {
                _nextID++;
                fileID = _nextID;
                _chunkF[externalFileID] = fileID;
            }
            var key = new ChunkKey(fileID, fileBase);
            if (_chunks is not null && _chunks.TryGetValue(key, out SectionRef? r) && r.H == h && r.Size == size)
            {
                return r;
            }
            var reference = new SectionRef { H = h, File = fileID, FileBase = fileBase, Size = size, Owned = false };
            _chunks ??= [];
            _chunks[key] = reference;
            return reference;
        }
    }

    /// <summary>A section of the file that covers [0, end) (Go: get).</summary>
    [SupportedOSPlatform("windows")]
    public SectionRef Get(nint file, ulong end, bool write)
    {
        int ierr = Nt.GetFileInformationByHandle(file, out Nt.ByHandleFileInformation info);
        if (ierr != 0)
        {
            throw WinErrors.Wrap("GetFileInformationByHandle", new Win32Error(ierr));
        }
        var key = new FileID(info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow, info.CreationTime);
        ulong size = ((ulong)info.FileSizeHigh << 32) | info.FileSizeLow;
        lock (_mu)
        {
            ulong fileID = 0;
            bool prevRO = false;
            if (_files is not null && _files.TryGetValue(key, out SectionRef? r))
            {
                fileID = r.File;
                prevRO = r.ReadOnly;
                if (r.Size >= end && (!write || !r.ReadOnly))
                {
                    return r;
                }
            }
            if (size < end)
            {
                throw new Exception($"the file has {size} bytes and the mapping needs {end}");
            }
            bool readOnly = false;
            int err = Win32.CreateFileMapping(file, WinNt.PageReadWrite, 0, out nint h);
            if (err != 0)
            {
                if (write)
                {
                    if (prevRO)
                    {
                        throw new WinWrapError($"{ErrReadOnlyFile.Message}: {new Win32Error(err).Message}", ErrReadOnlyFile, new Win32Error(err));
                    }
                    throw WinErrors.Wrap("CreateFileMapping of the file", new Win32Error(err));
                }
                // The handle has no write access. A read-only section serves every mapping without write.
                readOnly = true;
                err = Win32.CreateFileMapping(file, WinNt.PageReadOnly, 0, out h);
                if (err != 0)
                {
                    throw WinErrors.Wrap("CreateFileMapping of the file", new Win32Error(err));
                }
            }
            if (fileID == 0)
            {
                _nextID++;
                fileID = _nextID;
            }
            var reference = new SectionRef { H = h, File = fileID, Size = size, ReadOnly = readOnly, Owned = true };
            _files ??= [];
            _files[key] = reference;
            _all.Add(reference);
            return reference;
        }
    }

    /// <summary>Closes the owned handles (Go: close).</summary>
    [SupportedOSPlatform("windows")]
    public void Close()
    {
        lock (_mu)
        {
            foreach (SectionRef r in _all)
            {
                if (r.Owned)
                {
                    Win32.Close(r.H);
                }
            }
            _all = [];
            _files = null;
            _chunks = null;
            _chunkF = null;
        }
    }
}

/// <summary>A pagefile section that the Sentry maps for writing and a stub maps for execution (Go: anonSection).</summary>
[SupportedOSPlatform("windows")]
public sealed class AnonSection
{
    private const uint SecCommit = 0x08000000;

    /// <summary>The section that views map.</summary>
    public readonly SectionRef Ref;

    /// <summary>The address of the Sentry view.</summary>
    public readonly nint Local;

    /// <summary>The size of the section.</summary>
    public readonly ulong Size;

    private AnonSection(SectionRef r, nint local, ulong size)
    {
        Ref = r;
        Local = local;
        Size = size;
    }

    /// <summary>The bytes [off, off+len) of the Sentry view.</summary>
    public Span<byte> Bytes(ulong off, int len) => HostMemory.Span(Local + (nint)off, len);

    /// <summary>Creates a section of size bytes and maps it into the Sentry for writing (Go: newAnonSection).</summary>
    public static AnonSection New(ulong size)
    {
        int err = Win32.CreateFileMapping(Win32.InvalidHandle, WinNt.PageExecuteReadWrite | SecCommit, size, out nint h);
        if (err != 0)
        {
            throw WinErrors.Wrap($"CreateFileMapping(anonymous {size} bytes)", new Win32Error(err));
        }
        err = Win32.MapViewOfFile(h, 0x2 | 0x4, 0, (nuint)size, out nint addr);
        if (err != 0)
        {
            Win32.Close(h);
            throw WinErrors.Wrap($"MapViewOfFile(anonymous {size} bytes)", new Win32Error(err));
        }
        return new AnonSection(new SectionRef { H = h, Size = size }, addr, size);
    }

    /// <summary>Unmaps and closes the section (Go: close).</summary>
    public void Close()
    {
        Win32.UnmapViewOfFile(Local);
        Win32.Close(Ref.H);
    }

    /// <summary>An anonymous section with a copy of the bytes of fr (Go: copyRange).</summary>
    public static AnonSection CopyRange(IFile f, FileRange fr)
    {
        Errno e = f.MapInternal(fr, AccessType.ReadOnly, out BlockSeq bs);
        if (e != Errno.NOERRNO)
        {
            throw WinErrors.Wrap($"copy the file range {fr}", new LinuxErrorException(e));
        }
        AnonSection sec = New(fr.Length());
        ulong off = 0;
        for (; !bs.IsEmpty; bs = bs.Tail())
        {
            Span<byte> src = bs.Head().ToSpan();
            int n = (int)Math.Min((ulong)src.Length, sec.Size - off);
            src[..n].CopyTo(sec.Bytes(off, n));
            off += (ulong)n;
        }
        return sec;
    }
}

/// <summary>One 4KB page of the private pool (Go: privPage).</summary>
[SupportedOSPlatform("windows")]
public readonly record struct PrivPage(AnonSection Chunk, ulong Off)
{
    /// <summary>The Sentry view of the page (Go: bytes).</summary>
    public Span<byte> Bytes() => Chunk.Bytes(Off, (int)WinPlatform.BlockSize);

    /// <summary>The Sentry address of the page.</summary>
    public nint Addr => Chunk.Local + (nint)Off;
}

/// <summary>The pages that hold patched copies of guest code (Go: privPool).</summary>
[SupportedOSPlatform("windows")]
public sealed class PrivPool
{
    /// <summary>The size of one chunk.</summary>
    public const ulong ChunkSize = 4 << 20;

    private readonly Lock _mu = new();
    private List<AnonSection> _chunks = [];
    private List<PrivPage> _free = [];
    private ulong _next;

    /// <summary>A zeroed page (Go: alloc).</summary>
    public PrivPage Alloc()
    {
        lock (_mu)
        {
            if (_free.Count > 0)
            {
                PrivPage pg = _free[^1];
                _free.RemoveAt(_free.Count - 1);
                return pg;
            }
            if (_chunks.Count == 0 || _next == ChunkSize)
            {
                _chunks.Add(AnonSection.New(ChunkSize));
                _next = 0;
            }
            var p = new PrivPage(_chunks[^1], _next);
            _next += WinPlatform.BlockSize;
            return p;
        }
    }

    /// <summary>Zeroes the page and returns it to the pool (Go: release).</summary>
    public void Release(PrivPage pg)
    {
        pg.Bytes().Clear();
        lock (_mu)
        {
            _free.Add(pg);
        }
    }

    /// <summary>Closes every chunk (Go: close).</summary>
    public void Close()
    {
        lock (_mu)
        {
            foreach (AnonSection c in _chunks)
            {
                c.Close();
            }
            _chunks = [];
            _free = [];
        }
    }
}
