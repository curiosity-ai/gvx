// Port of pkg/sentry/loader/vdso.go and vdso_state.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Pgalloc;
using Gvx.Usermem;
using ArchKind = Gvx.Sentry.Arch.Arch;
using MemoryKind = Gvx.Sentry.Usage.MemoryKind;

namespace Gvx.Sentry.Loader;

/// <summary>
/// The vDSO (Go loader.VDSO). To support several architectures or
/// operating systems, it would need one vDSO for each.
/// </summary>
public sealed partial class VDSO
{
    /// <summary>The vDSO parameter page, which the kernel updates for timekeeping.</summary>
    public SpecialMappable ParamPage { get; }

    // The vDSO ELF itself.
    internal readonly SpecialMappable Image;

    // The operating system and architecture the vDSO targets.
    internal readonly OS Os;
    internal readonly ArchKind Arch;

    // The program headers of the vDSO ELF.
    internal readonly ProgHeader[] Phdrs;

    // The value of __kernel_rt_sigreturn in the vDSO (Go vdsoSigreturnOffset).
    internal readonly ulong SigreturnOffset;

    internal VDSO(SpecialMappable paramPage, SpecialMappable image, OS os, ArchKind arch, ProgHeader[] phdrs, ulong sigreturnOffset)
    {
        ParamPage = paramPage;
        Image = image;
        Os = os;
        Arch = arch;
        Phdrs = phdrs;
        SigreturnOffset = sigreturnOffset;
    }

    /// <summary>
    /// Returns the range of ParamPage at which the vDSO expects its
    /// parameters (see kernel.VDSOParamPage). The parameter page is mapped
    /// just before the vDSO, which expects its parameters vdsoParamsOffset
    /// bytes before its start, so on pages larger than that they are at the
    /// end of the page.
    /// </summary>
    public FileRange ParamsFileRange()
    {
        FileRange fr = ParamPage.FileRange();
        return new FileRange(fr.End - Vdso.VdsoParamsOffset, fr.End);
    }

    /// <summary>Drops the references on the mappings this vDSO holds.</summary>
    public void Release(IContext ctx)
    {
        ParamPage.DecRef(ctx);
        Image.DecRef(ctx);
    }
}

/// <summary>vDSO validation and mapping (Go loader/vdso.go).</summary>
public static class Vdso
{
    internal const ulong VdsoPrelink = 0xffffffffff700000;

    // The offset of the vDSO parameters before the start of the vDSO, fixed
    // when the vDSO is linked (vdso/vdso_*.lds:_params).
    internal const ulong VdsoParamsOffset = 0x1000;

    /// <summary>Reads a byte slice (Go loader.byteFullReader).</summary>
    internal sealed class ByteFullReader(byte[] data) : IFullReader
    {
        public Errno ReadFull(IContext ctx, IOSequence dst, long offset, out long n)
        {
            n = 0;
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            if (offset >= data.Length)
            {
                return GoErr.EOF;
            }
            Errno err = dst.CopyOut(ctx, data.AsSpan((int)offset), out int c);
            n = c;
            return err;
        }
    }

    // validateVDSO checks that loadVDSO can load the vDSO. The vDSO is mapped
    // whole rather than loaded, so its PT_LOAD segments must have the same
    // layout in the file as in memory: file offsets equal to memory offsets
    // from the first segment, no extra zeroed space, segments in order, no
    // two segments in one page, and no segment past the end of the file.
    internal static Errno ValidateVDSO(IContext? ctx, IFullReader f, ulong size, out ElfInfo info)
    {
        Errno err = Elf.ParseHeader(ctx!, f, out info);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Unable to parse VDSO header: {err.Message()}");
            return err;
        }

        int first = -1;
        int prev = -1;
        Addr prevEnd = default;
        for (int i = 0; i < info.Phdrs.Length; i++)
        {
            ProgHeader phdr = info.Phdrs[i];
            if (phdr.Type != Elf.PT_LOAD)
            {
                continue;
            }

            if (first < 0)
            {
                first = i;
                if (phdr.Off != 0)
                {
                    Log.Warningf($"First PT_LOAD segment has non-zero file offset");
                    return Fail(out info);
                }
            }

            ulong memoryOffset = phdr.Vaddr - info.Phdrs[first].Vaddr;
            if (memoryOffset != phdr.Off)
            {
                Log.Warningf($"PT_LOAD segment memory offset 0x{memoryOffset:x} != file offset 0x{phdr.Off:x}");
                return Fail(out info);
            }

            // A memsz larger than filesz asks for zeroed space at the end of
            // the segment. The ELF is mapped directly, so that would
            // overwrite part of it.
            if (phdr.Memsz != phdr.Filesz)
            {
                Log.Warningf($"PT_LOAD segment memsz 0x{phdr.Memsz:x} != filesz 0x{phdr.Filesz:x}");
                return Fail(out info);
            }

            var start = new Addr(memoryOffset);
            Addr end = start.AddLength(phdr.Memsz, out bool ok);
            if (!ok)
            {
                Log.Warningf($"PT_LOAD segment size overflows: {start} + {end}");
                return Fail(out info);
            }
            if (end.Value > size)
            {
                Log.Warningf($"PT_LOAD segment end {end} extends beyond end of file 0x{size:x}");
                return Fail(out info);
            }

            if (prev >= 0)
            {
                if (start < prevEnd)
                {
                    Log.Warningf($"PT_LOAD segments out of order");
                    return Fail(out info);
                }

                // Whole pages are mprotected, so each segment needs its own page.
                Addr prevEndPage = prevEnd.RoundDown();
                Addr startPage = start.RoundDown();
                if (prevEndPage >= startPage)
                {
                    Log.Warningf($"PT_LOAD segments share a page: {prevEndPage}");
                    return Fail(out info);
                }
            }
            prev = i;
            prevEnd = end;
        }
        return Errno.NOERRNO;
    }

    private static Errno Fail(out ElfInfo info)
    {
        info = default;
        return Errno.ENOEXEC;
    }

    /// <summary>
    /// Validates the host vDSO and returns a VDSO with its parameter page,
    /// which the kernel updates (Go PrepareVDSO). Failures other than
    /// invalid images throw with Go's error text.
    /// </summary>
    public static Errno PrepareVDSO(MemoryFile mf, out VDSO? vdso) => PrepareVDSO(mf, VdsoData.Binary, out vdso);

    /// <summary>PrepareVDSO for a given image, so tests can prepare the vDSO of either architecture.</summary>
    internal static Errno PrepareVDSO(MemoryFile mf, ReadOnlySpan<byte> binary, out VDSO? vdso)
    {
        vdso = null;
        byte[] data = binary.ToArray();
        var vdsoFile = new ByteFullReader(data);

        // First check that the vDSO is valid. vdsoFile needs no context.
        Errno err = ValidateVDSO(null, vdsoFile, (ulong)data.Length, out ElfInfo info);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong sigreturn = SigreturnOffsetOf(data);

        // Then copy it into a vDSO mapping.
        Addr size = new Addr((ulong)data.Length).RoundUp(out bool ok);
        if (!ok)
        {
            throw new InvalidOperationException($"VDSO size overflows? 0x{data.Length:x}");
        }

        err = mf.Allocate(size.Value, new AllocOpts { Kind = MemoryKind.System }, out FileRange image);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"unable to allocate VDSO memory: {err.Message()}");
        }

        err = mf.MapInternal(image, AccessType.ReadWrite, out BlockSeq ims);
        if (err != Errno.NOERRNO)
        {
            mf.DecRef(image);
            throw new InvalidOperationException($"unable to map VDSO memory: {err.Message()}");
        }

        err = BlockSeq.CopySeq(ims, BlockSeq.Of(Block.FromSafeSlice(data)), out _);
        if (err != Errno.NOERRNO)
        {
            mf.DecRef(image);
            throw new InvalidOperationException($"unable to copy VDSO into memory: {err.Message()}");
        }

        // Finally, allocate a parameter page for this vDSO.
        err = mf.Allocate(HostArch.PageSize, new AllocOpts { Kind = MemoryKind.System }, out FileRange paramPage);
        if (err != Errno.NOERRNO)
        {
            mf.DecRef(image);
            throw new InvalidOperationException($"unable to allocate VDSO param page: {err.Message()}");
        }

        vdso = new VDSO(
            new SpecialMappable("[vvar]", mf, paramPage),
            // TODO(gvisor.dev/issue/157): Don't advertise the VDSO, as some
            // applications may not be able to handle multiple [vdso] hints.
            new SpecialMappable("", mf, image),
            info.Os,
            info.Arch,
            info.Phdrs,
            sigreturn);
        return Errno.NOERRNO;
    }

    // loadVDSO maps v into m and returns its address. Linux maps the whole
    // vDSO file with little ELF parsing rather than loading its PT_LOAD
    // segments, and userspace depends on parts of the ELF that a normal
    // load would not map (b/25323870), so this does the same. It takes
    // references on the vDSO and parameter page mappables.
    internal static Errno LoadVDSO(IContext ctx, MemoryManager m, VDSO v, in LoadedELF bin, out Addr vdsoAddr)
    {
        vdsoAddr = default;
        if (v.Os != bin.Os)
        {
            Log.Warningf($"Binary ELF OS {bin.Os} and VDSO ELF OS {v.Os} differ");
            return Errno.ENOEXEC;
        }
        if (v.Arch != bin.Arch)
        {
            Log.Warningf($"Binary ELF arch {bin.Arch} and VDSO ELF arch {v.Arch} differ");
            return Errno.ENOEXEC;
        }

        // Reserve address space for the vDSO and its parameter page, which
        // is mapped just before it.
        ulong mapSize = v.Image.Length() + v.ParamPage.Length();
        Errno err = m.MMap(ctx, new MMapOpts { Length = mapSize, Private = true }, out Addr addr);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Unable to reserve VDSO address space: {err.Message()}");
            return err;
        }

        // Map the parameter page.
        err = m.MMap(ctx, new MMapOpts
        {
            Length = v.ParamPage.Length(),
            MappingIdentity = v.ParamPage,
            Mappable = v.ParamPage,
            Addr = addr,
            Fixed = true,
            Unmap = true,
            Private = true,
            Perms = AccessType.ReadOnly,
            MaxPerms = AccessType.ReadOnly,
        }, out _);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Unable to map VDSO param page: {err.Message()}");
            return err;
        }

        // Map the vDSO itself.
        Addr va = addr.AddLength(v.ParamPage.Length(), out bool ok);
        if (!ok)
        {
            throw new InvalidOperationException($"Part of mapped range overflows? {addr} + 0x{v.ParamPage.Length():x}");
        }
        err = m.MMap(ctx, new MMapOpts
        {
            Length = v.Image.Length(),
            MappingIdentity = v.Image,
            Mappable = v.Image,
            Addr = va,
            Fixed = true,
            Unmap = true,
            Private = true,
            Perms = AccessType.ReadOnly,
            MaxPerms = AccessType.AnyAccess,
        }, out _);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Unable to map VDSO: {err.Message()}");
            return err;
        }

        Addr vdsoEnd = va.AddLength(v.Image.Length(), out ok);
        if (!ok)
        {
            throw new InvalidOperationException($"VDSO mapping overflows? {va} + 0x{v.Image.Length():x}");
        }

        // Set the protections of the segments.
        int first = -1;
        for (int i = 0; i < v.Phdrs.Length; i++)
        {
            ProgHeader phdr = v.Phdrs[i];
            if (phdr.Type != Elf.PT_LOAD)
            {
                continue;
            }
            if (first < 0)
            {
                first = i;
            }

            ulong memoryOffset = phdr.Vaddr - v.Phdrs[first].Vaddr;
            Addr segAddr = va.AddLength(memoryOffset, out ok);
            if (!ok)
            {
                Log.Warningf($"PT_LOAD segment address overflows: {segAddr} + 0x{memoryOffset:x}");
                return Errno.ENOEXEC;
            }
            Addr segPage = segAddr.RoundDown();
            Addr segSize = new Addr(phdr.Memsz).AddLength(segAddr.PageOffset(), out ok);
            if (!ok)
            {
                Log.Warningf($"PT_LOAD segment memsize 0x{phdr.Memsz:x} + offset 0x{segAddr.PageOffset():x} overflows");
                return Errno.ENOEXEC;
            }
            segSize = segSize.RoundUp(out ok);
            if (!ok)
            {
                Log.Warningf($"PT_LOAD segment size overflows: 0x{phdr.Memsz + segAddr.PageOffset():x}");
                return Errno.ENOEXEC;
            }
            Addr segEnd = segPage.AddLength(segSize.Value, out ok);
            if (!ok)
            {
                Log.Warningf($"PT_LOAD segment range overflows: {segAddr} + {segSize}");
                return Errno.ENOEXEC;
            }
            if (segEnd > vdsoEnd)
            {
                Log.Warningf($"PT_LOAD segment ends beyond VDSO: {segEnd} > {vdsoEnd}");
                return Errno.ENOEXEC;
            }

            AccessType perms = Elf.ProgFlagsAsPerms(phdr.Flags);
            if (perms != AccessType.ReadOnly)
            {
                err = m.MProtect(segPage, segSize.Value, perms, false);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"Unable to set PT_LOAD segment protections {perms} at [{segAddr}, {segEnd}): {err.Message()}");
                    return Errno.ENOEXEC;
                }
            }
        }

        vdsoAddr = va;
        return Errno.NOERRNO;
    }

    // ELF section and symbol constants (debug/elf).
    private const uint SHT_SYMTAB = 2;
    private const byte STB_LOCAL = 0;
    private const ushort SHN_UNDEF = 0;
    private const int Sym64Size = 24;
    private const int Section64Size = 64;

    /// <summary>
    /// Returns the value of the non-local, defined symbol
    /// __kernel_rt_sigreturn of a vDSO image, as Go's vdsoSigreturnOffset
    /// finds it with elf.File.Symbols (the first SHT_SYMTAB section, linked
    /// to its string table). Throws, as Go panics, if it is missing.
    /// </summary>
    internal static ulong SigreturnOffsetOf(ReadOnlySpan<byte> elf)
    {
        const string sigreturnSymbol = "__kernel_rt_sigreturn";
        ulong shoff = BinaryPrimitives.ReadUInt64LittleEndian(elf[0x28..]);
        int shentsize = BinaryPrimitives.ReadUInt16LittleEndian(elf[0x3A..]);
        int shnum = BinaryPrimitives.ReadUInt16LittleEndian(elf[0x3C..]);
        if (shentsize != Section64Size)
        {
            throw new InvalidOperationException("failed to parse vdso.so as ELF file: invalid section header size");
        }
        for (int i = 0; i < shnum; i++)
        {
            ReadOnlySpan<byte> sh = SectionAt(elf, shoff, i);
            if (BinaryPrimitives.ReadUInt32LittleEndian(sh[4..]) != SHT_SYMTAB)
            {
                continue;
            }
            int off = checked((int)BinaryPrimitives.ReadUInt64LittleEndian(sh[0x18..]));
            int size = checked((int)BinaryPrimitives.ReadUInt64LittleEndian(sh[0x20..]));
            int link = (int)BinaryPrimitives.ReadUInt32LittleEndian(sh[0x28..]);
            ReadOnlySpan<byte> strSh = SectionAt(elf, shoff, link);
            ReadOnlySpan<byte> strtab = elf.Slice(
                checked((int)BinaryPrimitives.ReadUInt64LittleEndian(strSh[0x18..])),
                checked((int)BinaryPrimitives.ReadUInt64LittleEndian(strSh[0x20..])));
            ReadOnlySpan<byte> syms = elf.Slice(off, size);
            // Go skips the first, null symbol.
            for (int s = Sym64Size; s + Sym64Size <= syms.Length; s += Sym64Size)
            {
                ReadOnlySpan<byte> sym = syms.Slice(s, Sym64Size);
                uint nameOff = BinaryPrimitives.ReadUInt32LittleEndian(sym);
                byte info = sym[4];
                ushort shndx = BinaryPrimitives.ReadUInt16LittleEndian(sym[6..]);
                ulong value = BinaryPrimitives.ReadUInt64LittleEndian(sym[8..]);
                ReadOnlySpan<byte> name = strtab[(int)nameOff..];
                int nul = name.IndexOf((byte)0);
                if (nul >= 0)
                {
                    name = name[..nul];
                }
                if ((info >> 4) != STB_LOCAL && shndx != SHN_UNDEF && name.SequenceEqual("__kernel_rt_sigreturn"u8))
                {
                    return value;
                }
            }
            throw new InvalidOperationException($"no symbol {GoText.Quote(sigreturnSymbol)} in vdso.so");
        }
        throw new InvalidOperationException("failed to read symbols from vdso.so: no symbol section");
    }

    // Returns section header i of a little-endian ELF64 image.
    private static ReadOnlySpan<byte> SectionAt(ReadOnlySpan<byte> elf, ulong shoff, int i) =>
        elf.Slice(checked((int)shoff + (i * Section64Size)), Section64Size);
}
