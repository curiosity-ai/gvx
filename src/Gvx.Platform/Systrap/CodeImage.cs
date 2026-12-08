// Port of pkg/sentry/platform/systrap/code_image_xplat.go: the parse of the
// program and section headers of the ELF or PE32+ file that backs a guest
// code page, and the code scope of a block. Go uses debug/elf and debug/pe;
// the port reads the few header fields it needs, and rejects every file
// that Go rejects for the patcher's purpose. Platform.scopeOf needs the
// Windows engine and stays with it.

using System.Buffers.Binary;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>A half-open range of addresses (Go: span).</summary>
public readonly record struct Span64(ulong Lo, ulong Hi);

/// <summary>One executable PT_LOAD entry (Go: loadSegment).</summary>
public readonly record struct LoadSegment(ulong Vaddr, ulong Off, ulong Filesz);

/// <summary>What the patcher needs from the headers of one file (Go: codeImage).</summary>
public sealed class CodeImage
{
    /// <summary>The block size of the Windows engine (Go: blockSize).</summary>
    public const ulong BlockSize = 0x1000;

    /// <summary>The executable loadable segments.</summary>
    public List<LoadSegment> Loads { get; } = [];

    /// <summary>The sections that hold instructions, as file virtual addresses.</summary>
    public List<Span64> Exec { get; } = [];

    private const uint PT_LOAD = 1;
    private const uint PF_X = 1;
    private const ulong SHF_EXECINSTR = 4;
    private const uint SHT_NOBITS = 8;
    private const ushort EM_X86_64 = 62;
    private const ushort EM_AARCH64 = 183;
    private const ushort MachineAMD64 = 0x8664;
    private const ushort MachineARM64 = 0xaa64;

    /// <summary>
    /// Reads the headers of an ELF or PE32+ file of the guest architecture
    /// (Go: parseCodeImage). Returns null with a reason for anything else.
    /// </summary>
    public static CodeImage? Parse(ReadOnlySpan<byte> f, bool arm64, out string? error)
    {
        if (!TryElf(f, out bool elf64, out ushort machine, out var progs, out var sections, out error))
        {
            CodeImage? pe = ParsePE(f, arm64, out string? peErr);
            if (pe is not null)
            {
                error = null;
                return pe;
            }
            _ = peErr;
            return null;
        }
        ushort want = arm64 ? EM_AARCH64 : EM_X86_64;
        if (!elf64 || machine != want)
        {
            error = "the file is not a 64-bit ELF file of the guest architecture";
            return null;
        }
        var ci = new CodeImage();
        foreach (var p in progs)
        {
            if (p.Type == PT_LOAD && (p.Flags & PF_X) != 0)
            {
                ci.Loads.Add(new LoadSegment(p.Vaddr, p.Off, p.Filesz));
            }
        }
        foreach (var s in sections)
        {
            if ((s.Flags & SHF_EXECINSTR) != 0 && s.Type != SHT_NOBITS && s.Size > 0)
            {
                ci.Exec.Add(new Span64(s.Addr, s.Addr + s.Size));
            }
        }
        if (ci.Loads.Count == 0)
        {
            error = "the file has no loadable segment";
            return null;
        }
        if (ci.Exec.Count == 0 && sections.Count == 0)
        {
            // A stripped ELF has no section headers. Use the PT_LOAD segments
            // with PF_X, without the ELF header and program header table.
            ulong hdrEnd = (ulong)((64 + (progs.Count * 56) + 3) & ~3);
            foreach (var p in progs)
            {
                if (p.Type != PT_LOAD || (p.Flags & PF_X) == 0 || p.Filesz == 0)
                {
                    continue;
                }
                ulong lo = p.Vaddr, hi = p.Vaddr + p.Filesz;
                if (p.Off < hdrEnd)
                {
                    ulong skip = hdrEnd - p.Off;
                    if (skip >= p.Filesz)
                    {
                        continue;
                    }
                    lo += skip;
                }
                if (lo < hi)
                {
                    ci.Exec.Add(new Span64(lo, hi));
                }
            }
        }
        if (ci.Exec.Count == 0)
        {
            error = "the file has no executable section";
            return null;
        }
        error = null;
        return ci;
    }

    private readonly record struct Prog(uint Type, uint Flags, ulong Off, ulong Vaddr, ulong Filesz);

    private readonly record struct Section(uint Type, ulong Flags, ulong Addr, ulong Size);

    // TryElf reads the ELF header, the program headers, and the section headers.
    private static bool TryElf(ReadOnlySpan<byte> f, out bool elf64, out ushort machine, out List<Prog> progs, out List<Section> sections, out string? error)
    {
        elf64 = false;
        machine = 0;
        progs = [];
        sections = [];
        if (f.Length < 16 || !(f[0] == 0x7f && f[1] == (byte)'E' && f[2] == (byte)'L' && f[3] == (byte)'F'))
        {
            error = "bad magic number";
            return false;
        }
        if (f[4] != 2)
        {
            // An ELF32 file parses in Go, then fails the class check.
            error = null;
            elf64 = false;
            return f[4] == 1 && f[5] is 1 or 2 && f[6] == 1;
        }
        if (f[5] != 1 || f[6] != 1)
        {
            // Big-endian files of the guest architectures do not exist.
            error = "unsupported data encoding or version";
            return false;
        }
        if (f.Length < 64)
        {
            error = "short header";
            return false;
        }
        elf64 = true;
        machine = BinaryPrimitives.ReadUInt16LittleEndian(f[18..]);
        ulong phoff = BinaryPrimitives.ReadUInt64LittleEndian(f[32..]);
        ulong shoff = BinaryPrimitives.ReadUInt64LittleEndian(f[40..]);
        int phentsize = BinaryPrimitives.ReadUInt16LittleEndian(f[54..]);
        int phnum = BinaryPrimitives.ReadUInt16LittleEndian(f[56..]);
        int shentsize = BinaryPrimitives.ReadUInt16LittleEndian(f[58..]);
        int shnum = BinaryPrimitives.ReadUInt16LittleEndian(f[60..]);
        if (phnum > 0 && phentsize < 56)
        {
            error = "invalid program header entry size";
            return false;
        }
        for (int i = 0; i < phnum; i++)
        {
            ulong at = phoff + ((ulong)i * (ulong)phentsize);
            if (at + 56 > (ulong)f.Length)
            {
                error = "program header out of range";
                return false;
            }
            ReadOnlySpan<byte> p = f.Slice((int)at, 56);
            progs.Add(new Prog(
                BinaryPrimitives.ReadUInt32LittleEndian(p),
                BinaryPrimitives.ReadUInt32LittleEndian(p[4..]),
                BinaryPrimitives.ReadUInt64LittleEndian(p[8..]),
                BinaryPrimitives.ReadUInt64LittleEndian(p[16..]),
                BinaryPrimitives.ReadUInt64LittleEndian(p[32..])));
        }
        if (shoff != 0 && shnum > 0)
        {
            if (shentsize < 64)
            {
                error = "invalid section header entry size";
                return false;
            }
            for (int i = 0; i < shnum; i++)
            {
                ulong at = shoff + ((ulong)i * (ulong)shentsize);
                if (at + 64 > (ulong)f.Length)
                {
                    error = "section header out of range";
                    return false;
                }
                ReadOnlySpan<byte> s = f.Slice((int)at, 64);
                sections.Add(new Section(
                    BinaryPrimitives.ReadUInt32LittleEndian(s[4..]),
                    BinaryPrimitives.ReadUInt64LittleEndian(s[8..]),
                    BinaryPrimitives.ReadUInt64LittleEndian(s[16..]),
                    BinaryPrimitives.ReadUInt64LittleEndian(s[32..])));
            }
        }
        error = null;
        return true;
    }

    /// <summary>Reads the section headers of a 64-bit PE32+ image (Go: parsePECodeImage).</summary>
    public static CodeImage? ParsePE(ReadOnlySpan<byte> f, bool arm64, out string? error)
    {
        if (f.Length < 0x40 || f[0] != 'M' || f[1] != 'Z')
        {
            error = "not a PE file";
            return null;
        }
        int lfanew = (int)BinaryPrimitives.ReadUInt32LittleEndian(f[0x3C..]);
        if (lfanew < 0 || lfanew + 24 > f.Length || !f.Slice(lfanew, 4).SequenceEqual("PE\0\0"u8))
        {
            error = "invalid PE file signature";
            return null;
        }
        ReadOnlySpan<byte> coff = f[(lfanew + 4)..];
        ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(coff);
        int nsec = BinaryPrimitives.ReadUInt16LittleEndian(coff[2..]);
        int optSize = BinaryPrimitives.ReadUInt16LittleEndian(coff[16..]);
        int optAt = lfanew + 24;
        if (machine != (arm64 ? MachineARM64 : MachineAMD64))
        {
            error = $"the file is not a PE32+ file of the guest architecture (machine {PatcherArm64.Hex(machine)})";
            return null;
        }
        if (optSize < 2 || optAt + 2 > f.Length || BinaryPrimitives.ReadUInt16LittleEndian(f[optAt..]) != 0x20B)
        {
            error = "the PE file has no 64-bit optional header";
            return null;
        }
        const uint imageScnCntCode = 0x00000020;
        const uint imageScnMemExecute = 0x20000000;
        var ci = new CodeImage();
        int secAt = optAt + optSize;
        for (int i = 0; i < nsec; i++)
        {
            int at = secAt + (i * 40);
            if (at + 40 > f.Length)
            {
                error = "section header out of range";
                return null;
            }
            ReadOnlySpan<byte> s = f.Slice(at, 40);
            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(s[8..]);
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(s[12..]);
            uint size = BinaryPrimitives.ReadUInt32LittleEndian(s[16..]);
            uint offset = BinaryPrimitives.ReadUInt32LittleEndian(s[20..]);
            uint characteristics = BinaryPrimitives.ReadUInt32LittleEndian(s[36..]);
            if (size == 0 || (characteristics & (imageScnCntCode | imageScnMemExecute)) == 0)
            {
                continue;
            }
            ci.Loads.Add(new LoadSegment(virtualAddress, offset, size));
            ulong execSize = virtualSize;
            if (execSize == 0 || execSize > size)
            {
                execSize = size;
            }
            ci.Exec.Add(new Span64(virtualAddress, virtualAddress + execSize));
        }
        if (ci.Loads.Count == 0 || ci.Exec.Count == 0)
        {
            error = "the PE32+ file has no executable section";
            return null;
        }
        error = null;
        return ci;
    }

    /// <summary>
    /// The difference between a guest address and a file virtual address for
    /// the page at guest address base that maps file offset off (Go: bias).
    /// </summary>
    public bool Bias(ulong @base, ulong off, out ulong bias)
    {
        foreach (LoadSegment l in Loads)
        {
            ulong start = l.Off & ~(BlockSize - 1);
            ulong end = (l.Off + l.Filesz + BlockSize - 1) & ~(BlockSize - 1);
            if (off < start || off >= end)
            {
                continue;
            }
            ulong vaddr = l.Vaddr - l.Off + off;
            bias = @base - vaddr;
            return true;
        }
        bias = 0;
        return false;
    }

    /// <summary>The parts of [base, base+size) in executable sections (Go: codeInRange).</summary>
    public List<Span64> CodeInRange(ulong @base, ulong size, ulong bias)
    {
        var o = new List<Span64>();
        foreach (Span64 s in Exec)
        {
            ulong lo = Math.Max(s.Lo + bias, @base);
            ulong hi = Math.Min(s.Hi + bias, @base + size);
            if (lo < hi)
            {
                o.Add(new Span64(lo, hi));
            }
        }
        return o;
    }
}

/// <summary>Which words of a block may hold instructions that a scan rewrites (Go: codeScope).</summary>
public readonly record struct CodeScope(bool All, bool None, bool Unbacked, List<Span64>? Spans)
{
    /// <summary>Whether the section headers of a file describe the block (Go: proven).</summary>
    public bool Proven() => !All && !None;

    /// <summary>Whether the n bytes at a all belong to code (Go: containsRange).</summary>
    public bool ContainsRange(ulong a, ulong n)
    {
        if (All)
        {
            return true;
        }
        if (None)
        {
            return false;
        }
        foreach (Span64 r in Spans ?? [])
        {
            if (a >= r.Lo && a + n <= r.Hi)
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>The parsed headers of the files that a guest maps as code (Go: imageCache).</summary>
public sealed class ImageCache
{
    /// <summary>The bound of the cache (Go: maxCachedImages).</summary>
    public const int MaxCachedImages = 4096;

    private readonly Lock _mu = new();
    private Dictionary<(ulong Dev, ulong Ino), CodeImage?>? _images;

    /// <summary>The cached image of a file; a null image means no usable headers (Go: lookup).</summary>
    public bool Lookup(ulong dev, ulong ino, out CodeImage? ci)
    {
        lock (_mu)
        {
            ci = null;
            return _images is not null && _images.TryGetValue((dev, ino), out ci);
        }
    }

    /// <summary>Stores an image; a full cache starts over (Go: store).</summary>
    public void Store(ulong dev, ulong ino, CodeImage? ci)
    {
        lock (_mu)
        {
            if (_images is null || _images.Count >= MaxCachedImages)
            {
                _images = [];
            }
            _images[(dev, ino)] = ci;
        }
    }
}
