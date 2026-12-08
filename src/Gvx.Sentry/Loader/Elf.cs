// Port of pkg/sentry/loader/elf.go and elf_sharedpage_xplat.go.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using ArchKind = Gvx.Sentry.Arch.Arch;
using AuxEntry = Gvx.Sentry.Arch.AuxEntry;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using IArchContext = Gvx.Sentry.Arch.IArchContext;

namespace Gvx.Sentry.Loader;

/// <summary>An ELF program header (Go debug/elf.ProgHeader).</summary>
public struct ProgHeader
{
    public uint Type;
    public uint Flags;
    public ulong Off;
    public ulong Vaddr;
    public ulong Paddr;
    public ulong Filesz;
    public ulong Memsz;
    public ulong Align;

    /// <summary>Formats like Go's %+v of elf.ProgHeader.</summary>
    public override readonly string ToString() =>
        $"{{Type:{Elf.ProgTypeString(Type)} Flags:{Elf.ProgFlagString(Flags)} Off:{Off} Vaddr:{Vaddr} Paddr:{Paddr} Filesz:{Filesz} Memsz:{Memsz} Align:{Align}}}";
}

/// <summary>Reads a file at an offset (Go loader.fullReader).</summary>
internal interface IFullReader
{
    /// <summary>The same as FileDescription.ReadFull.</summary>
    Errno ReadFull(IContext ctx, IOSequence dst, long offset, out long n);
}

/// <summary>A FileDescription as an IFullReader.</summary>
internal sealed class FDReader(FileDescription fd) : IFullReader
{
    public Errno ReadFull(IContext ctx, IOSequence dst, long offset, out long n) => fd.ReadFull(ctx, dst, offset, out n);
}

/// <summary>The metadata needed to load an ELF binary (Go loader.elfInfo).</summary>
internal struct ElfInfo
{
    public OS Os;
    public ArchKind Arch;
    public Addr Entry;
    public ProgHeader[] Phdrs;
    public int PhdrSize;
    public ulong PhdrOff;
    public bool SharedObject;
}

/// <summary>An ELF that has been loaded (Go loader.loadedELF).</summary>
internal struct LoadedELF
{
    public OS Os;
    public ArchKind Arch;
    public Addr Entry;
    public Addr Start;
    public Addr End;
    public byte[]? Interpreter;
    public Addr PhdrAddr;
    public int PhdrSize;
    public int PhdrNum;

    // A subset of the ELF-specific auxiliary vector: AT_PHDR, AT_PHENT,
    // AT_PHNUM, AT_ENTRY, and AT_BASE.
    public AuxEntry[]? Auxv;

    public readonly bool HasInterpreter => Interpreter is { Length: > 0 };
}

/// <summary>ELF parsing and mapping (Go loader/elf.go).</summary>
public static class Elf
{
    // debug/elf constants.
    internal const int EI_NIDENT = 16;
    internal const int EI_CLASS = 4;
    internal const int EI_DATA = 5;
    internal const int EI_VERSION = 6;
    internal const byte ELFCLASS64 = 2;
    internal const byte ELFDATA2LSB = 1;
    internal const byte EV_CURRENT = 1;
    internal const ushort EM_X86_64 = 62;
    internal const ushort EM_AARCH64 = 183;
    internal const ushort ET_EXEC = 2;
    internal const ushort ET_DYN = 3;
    internal const uint PT_LOAD = 1;
    internal const uint PT_INTERP = 3;
    internal const uint PF_X = 1;
    internal const uint PF_W = 2;
    internal const uint PF_R = 4;

    /// <summary>The magic of an ELF file.</summary>
    internal static ReadOnlySpan<byte> ElfMagic => [0x7f, (byte)'E', (byte)'L', (byte)'F'];

    // The maximum combined size of all program headers. Linux allows one page.
    private static readonly int s_maxTotalPhdrSize = (int)HostArch.PageSize;

    internal const int Header64Size = 64;
    internal const int Prog64Size = 56;

    internal static AccessType ProgFlagsAsPerms(uint f) =>
        new((f & PF_R) == PF_R, (f & PF_W) == PF_W, (f & PF_X) == PF_X);

    // parseHeader parses the ELF header, checks that this is a supported ELF
    // file, and returns the program headers. It is stricter than
    // elf.NewFile and parses only what loading needs.
    internal static Errno ParseHeader(IContext ctx, IFullReader f, out ElfInfo info)
    {
        info = default;
        // The ident gives the byte order of the rest of the structs.
        var ident = new byte[EI_NIDENT];
        Errno err = f.ReadFull(ctx, IOSequence.OfBytes(ident), 0, out _);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Error reading ELF ident: {err.Message()}");
            // The entire ident array always exists.
            if (err == GoErr.EOF || err == GoErr.UnexpectedEOF)
            {
                err = Errno.ENOEXEC;
            }
            return err;
        }

        // Only some callers check the magic first.
        if (!ident.AsSpan(0, ElfMagic.Length).SequenceEqual(ElfMagic))
        {
            Log.Infof($"File is not an ELF");
            return Errno.ENOEXEC;
        }

        // Only 64-bit, little endian binaries are supported.
        if (ident[EI_CLASS] != ELFCLASS64)
        {
            Log.Infof($"Unsupported ELF class: {ident[EI_CLASS]}");
            return Errno.ENOEXEC;
        }
        if (ident[EI_DATA] != ELFDATA2LSB)
        {
            Log.Infof($"Unsupported ELF endianness: {ident[EI_DATA]}");
            return Errno.ENOEXEC;
        }
        if (ident[EI_VERSION] != EV_CURRENT)
        {
            Log.Infof($"Unsupported ELF version: {ident[EI_VERSION]}");
            return Errno.ENOEXEC;
        }
        // EI_OSABI is ignored by Linux, which is the only OS supported.
        OS os = OS.Linux;

        var hdrBuf = new byte[Header64Size];
        err = f.ReadFull(ctx, IOSequence.OfBytes(hdrBuf), 0, out _);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Error reading ELF header: {err.Message()}");
            // The entire header always exists.
            if (err == GoErr.EOF || err == GoErr.UnexpectedEOF)
            {
                err = Errno.ENOEXEC;
            }
            return err;
        }
        ElfHeader64 hdr = MemoryMarshal.Read<ElfHeader64>(hdrBuf);

        // amd64 and arm64 are supported.
        ArchKind a;
        switch (hdr.Machine)
        {
            case EM_X86_64:
                a = ArchKind.AMD64;
                break;
            case EM_AARCH64:
                a = ArchKind.ARM64;
                break;
            default:
                Log.Infof($"Unsupported ELF machine {hdr.Machine}");
                return Errno.ENOEXEC;
        }

        bool sharedObject;
        switch (hdr.Type)
        {
            case ET_EXEC:
                sharedObject = false;
                break;
            case ET_DYN:
                sharedObject = true;
                break;
            default:
                Log.Infof($"Unsupported ELF type {hdr.Type}");
                return Errno.ENOEXEC;
        }

        if (hdr.Phentsize != Prog64Size)
        {
            Log.Infof($"Unsupported phdr size {hdr.Phentsize}");
            return Errno.ENOEXEC;
        }
        int totalPhdrSize = Prog64Size * hdr.Phnum;
        if (totalPhdrSize < Prog64Size)
        {
            Log.Warningf($"No phdrs or total phdr size overflows: prog64Size: {Prog64Size} phnum: {hdr.Phnum}");
            return Errno.ENOEXEC;
        }
        if (totalPhdrSize > s_maxTotalPhdrSize)
        {
            Log.Infof($"Too many phdrs ({hdr.Phnum}): total size {totalPhdrSize} > {s_maxTotalPhdrSize}");
            return Errno.ENOEXEC;
        }
        if ((long)hdr.Phoff < 0 || (long)(hdr.Phoff + (ulong)totalPhdrSize) < 0)
        {
            Log.Infof($"Unsupported phdr offset {hdr.Phoff}");
            return Errno.ENOEXEC;
        }

        var phdrBuf = new byte[totalPhdrSize];
        err = f.ReadFull(ctx, IOSequence.OfBytes(phdrBuf), (long)hdr.Phoff, out _);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Error reading ELF phdrs: {err.Message()}");
            // If phdrs were specified, they should all exist.
            if (err == GoErr.EOF || err == GoErr.UnexpectedEOF)
            {
                err = Errno.ENOEXEC;
            }
            return err;
        }

        var phdrs = new ProgHeader[hdr.Phnum];
        for (int i = 0; i < phdrs.Length; i++)
        {
            ElfProg64 p = MemoryMarshal.Read<ElfProg64>(phdrBuf.AsSpan(i * Prog64Size));
            phdrs[i] = new ProgHeader
            {
                Type = p.Type,
                Flags = p.Flags,
                Off = p.Off,
                Vaddr = p.Vaddr,
                Paddr = p.Paddr,
                Filesz = p.Filesz,
                Memsz = p.Memsz,
                Align = p.Align,
            };
        }

        info = new ElfInfo
        {
            Os = os,
            Arch = a,
            Entry = hdr.Entry,
            Phdrs = phdrs,
            PhdrOff = hdr.Phoff,
            PhdrSize = Prog64Size,
            SharedObject = sharedObject,
        };
        return Errno.NOERRNO;
    }

    // mapSegment maps phdr into m. offset is added to phdr.Vaddr.
    private static Errno MapSegment(IContext ctx, MemoryManager m, FileDescription fd, in ProgHeader phdr, Addr offset)
    {
        // The mapping must be page-aligned.
        ulong adjust = new Addr(phdr.Vaddr).PageOffset();

        Addr addr = offset.AddLength(phdr.Vaddr, out bool ok);
        if (!ok)
        {
            // If offset != 0, the caller ensured that this fits.
            Log.Warningf($"Computed segment load address overflows: {phdr.Vaddr:x} + {offset}");
            return Errno.ENOEXEC;
        }
        addr -= adjust;

        ulong fileSize = phdr.Filesz + adjust;
        if (fileSize < phdr.Filesz)
        {
            Log.Infof($"Computed segment file size overflows: {phdr.Filesz:x} + {adjust:x}");
            return Errno.ENOEXEC;
        }
        Addr ms = new Addr(fileSize).RoundUp(out ok);
        if (!ok)
        {
            Log.Infof($"fileSize {fileSize:x} too large");
            return Errno.ENOEXEC;
        }
        ulong mapSize = ms.Value;

        if (mapSize > 0)
        {
            // This must give a page-aligned offset: phdr.Off must have the
            // alignment of phdr.Vaddr, or MMap rejects the mapping.
            ulong fileOffset = phdr.Off - adjust;

            var mopts = new MMapOpts
            {
                Length = mapSize,
                Offset = fileOffset,
                Addr = addr,
                Fixed = true,
                // Linux lets conflicting segments map over one another.
                Unmap = true,
                Private = true,
                Perms = ProgFlagsAsPerms(phdr.Flags),
                MaxPerms = AccessType.AnyAccess,
            };
            try
            {
                Errno err = fd.ConfigureMMap(ctx, mopts);
                if (err != Errno.NOERRNO)
                {
                    Log.Infof($"File is not memory-mappable: {err.Message()}");
                    return err;
                }
                err = m.MMap(ctx, mopts, out _);
                if (err != Errno.NOERRNO)
                {
                    Log.Infof($"Error mapping PT_LOAD segment {phdr} at {addr}: {err.Message()}");
                    return err;
                }
            }
            finally
            {
                mopts.MappingIdentity?.DecRef(ctx);
            }

            // When Memsz > Filesz, clear the end of the last page past
            // fileSize, so the mapping does not show file bytes beyond it.
            //
            // Linux does not clear the part of the first page before
            // phdr.Off. Linux also does not clear sections (such as
            // DYNAMIC) past Memsz but inside the last page when Memsz <=
            // Filesz, so neither does this.
            if (phdr.Memsz > phdr.Filesz && mapSize > fileSize)
            {
                Addr zeroAddr = addr.AddLength(fileSize, out ok);
                if (!ok)
                {
                    throw new InvalidOperationException($"successfully mmaped address overflows? {addr} + 0x{fileSize:x}");
                }
                long zeroSize = (long)(mapSize - fileSize);
                if (zeroSize < 0)
                {
                    throw new InvalidOperationException($"zeroSize too big? 0x{(ulong)zeroSize:x}");
                }
                Errno err = m.ZeroOut(ctx, zeroAddr, zeroSize, new IOOpts(IgnorePermissions: true), out _);
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"Failed to zero end of page [{zeroAddr}, {zeroAddr + (ulong)zeroSize}): {err.Message()}");
                    return err;
                }
            }
        }

        ulong memSize = phdr.Memsz + adjust;
        if (memSize < phdr.Memsz)
        {
            Log.Infof($"Computed segment mem size overflows: {phdr.Memsz:x} + {adjust:x}");
            return Errno.ENOEXEC;
        }

        // Allocate more anonymous pages if necessary.
        if (mapSize < memSize)
        {
            Addr anonAddr = addr.AddLength(mapSize, out ok);
            if (!ok)
            {
                throw new InvalidOperationException($"anonymous memory doesn't fit in pre-sized range? {addr} + 0x{mapSize:x}");
            }
            Addr anonSize = new Addr(memSize - mapSize).RoundUp(out ok);
            if (!ok)
            {
                Log.Infof($"extra anon pages too large: 0x{memSize - mapSize:x}");
                return Errno.ENOEXEC;
            }

            // Linux maps these pages with vm_brk_flags, which honors only
            // the X bit and always maps at least RW. These pages are not
            // part of the final brk region.
            AccessType prot = AccessType.ReadWrite;
            if ((phdr.Flags & PF_X) == PF_X)
            {
                prot = prot with { Execute = true };
            }

            Errno err = m.MMap(ctx, new MMapOpts
            {
                Length = anonSize.Value,
                Addr = anonAddr,
                // Fixed without Unmap fails if something is at addr.
                Fixed = true,
                Private = true,
                Perms = prot,
                MaxPerms = AccessType.AnyAccess,
            }, out _);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"Error mapping PT_LOAD segment {phdr} anonymous memory: {err.Message()}");
                return err;
            }
        }

        return Errno.NOERRNO;
    }

    // loadParsedELF maps the PT_LOAD segments of fd into m. It does not load
    // the interpreter or return auxv entries. fd must be an ELF file.
    internal static Errno LoadParsedELF(IContext ctx, MemoryManager m, FileDescription fd, ElfInfo info, Addr sharedLoadOffset, out LoadedELF loaded)
    {
        loaded = default;
        bool first = true;
        Addr start = default, end = default;
        byte[]? interpreter = null;
        foreach (ProgHeader phdr in info.Phdrs)
        {
            switch (phdr.Type)
            {
                case PT_LOAD:
                {
                    var vaddr = new Addr(phdr.Vaddr);
                    if (first)
                    {
                        first = false;
                        start = vaddr;
                    }
                    if (vaddr < end)
                    {
                        // NOTE(b/37474556): Linux allows out-of-order
                        // segments, in violation of the spec.
                        Log.Infof($"PT_LOAD headers out-of-order. {vaddr} < {end}");
                        return Errno.ENOEXEC;
                    }
                    end = vaddr.AddLength(phdr.Memsz, out bool ok);
                    if (!ok)
                    {
                        Log.Infof($"PT_LOAD header size overflows. {vaddr} + 0x{phdr.Memsz:x}");
                        return Errno.ENOEXEC;
                    }
                    break;
                }
                case PT_INTERP:
                {
                    if (phdr.Filesz < 2)
                    {
                        Log.Infof($"PT_INTERP path too small: {phdr.Filesz}");
                        return Errno.ENOEXEC;
                    }
                    if (phdr.Filesz > Linux.PATH_MAX)
                    {
                        Log.Infof($"PT_INTERP path too big: {phdr.Filesz}");
                        return Errno.ENOEXEC;
                    }
                    if ((long)phdr.Off < 0 || (long)(phdr.Off + phdr.Filesz) < 0)
                    {
                        Log.Infof($"Unsupported PT_INTERP offset {phdr.Off}");
                        return Errno.ENOEXEC;
                    }

                    var path = new byte[phdr.Filesz];
                    Errno err = fd.ReadFull(ctx, IOSequence.OfBytes(path), (long)phdr.Off, out _);
                    if (err != Errno.NOERRNO)
                    {
                        // If an interpreter was specified, it should exist.
                        Log.Infof($"Error reading PT_INTERP path: {err.Message()}");
                        return Errno.ENOEXEC;
                    }

                    if (path[^1] != 0)
                    {
                        Log.Infof($"PT_INTERP path not NUL-terminated: {Convert.ToHexString(path)}");
                        return Errno.ENOEXEC;
                    }

                    // Strip the NUL terminator and everything past it. A NUL
                    // may come before the last byte.
                    interpreter = path.AsSpan(0, path.AsSpan().IndexOf((byte)0)).ToArray();
                    if (interpreter.Length == 0)
                    {
                        // Linux attempts open_exec("\0"), which opens the
                        // working directory and fails with EACCES because a
                        // directory is not a regular file. Short-circuit
                        // with EACCES; some edge cases where the open would
                        // fail differently may differ.
                        Log.Infof($"PT_INTERP path is empty: {Convert.ToHexString(path)}");
                        return Errno.EACCES;
                    }
                    break;
                }
            }
        }

        // Shared objects have no fixed load address. Pick a base address
        // that fits all segments by mapping the total size, then unmap it.
        // This is safe because nothing else controls the MemoryManager.
        //
        // The vaddr of the first PT_LOAD segment is ignored when choosing
        // the load address, even if it is non-zero; it becomes an offset
        // from that address.
        Addr offset = default;
        if (info.SharedObject)
        {
            Addr totalSize = new Addr(end - start).RoundUp(out bool ok);
            if (!ok)
            {
                Log.Infof($"ELF PT_LOAD segments too big");
                return Errno.ENOEXEC;
            }

            Errno err = m.MMap(ctx, new MMapOpts
            {
                Length = totalSize.Value,
                Addr = sharedLoadOffset,
                Private = true,
            }, out offset);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"Error allocating address space for shared object: {err.Message()}");
                return err;
            }
            err = m.MUnmap(ctx, offset, totalSize.Value);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"Failed to unmap base address: {err.Message()}");
            }

            start = start.AddLength(offset.Value, out ok);
            if (!ok)
            {
                Log.Infof($"Start {start} + offset {offset} overflows?");
                return Errno.EINVAL;
            }

            end = end.AddLength(offset.Value, out ok);
            if (!ok)
            {
                Log.Infof($"End {end} + offset {offset} overflows?");
                return Errno.EINVAL;
            }

            info.Entry = info.Entry.AddLength(offset.Value, out ok);
            if (!ok)
            {
                Log.Infof($"Entrypoint {info.Entry} + offset {offset} overflows? Is the entrypoint within a segment?");
                // Go returns its last error here, which is nil.
                return err;
            }
        }

        // Map PT_LOAD segments.
        foreach (ProgHeader phdr in info.Phdrs)
        {
            if (phdr.Type != PT_LOAD)
            {
                continue;
            }
            if (phdr.Memsz == 0)
            {
                // Segments of size 0 need no mapping, but some binaries
                // have them.
                continue;
            }
            Errno err = MapSegment(ctx, m, fd, phdr, offset);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"Failed to map PT_LOAD segment: {phdr}");
                return err;
            }
        }

        Errno merr = MergeSharedPagePerms(ctx, m, info.Phdrs, offset);
        if (merr != Errno.NOERRNO)
        {
            return merr;
        }

        // This assumes that the first segment holds the ELF headers. A
        // malformed ELF may break this, but Linux assumes it too.
        Addr phdrAddr = start.AddLength(info.PhdrOff, out bool pok);
        if (!pok)
        {
            Log.Warningf($"ELF start address {start} + phdr offset 0x{info.PhdrOff:x} overflows");
            phdrAddr = default;
        }

        loaded = new LoadedELF
        {
            Os = info.Os,
            Arch = info.Arch,
            Entry = info.Entry,
            Start = start,
            End = end,
            Interpreter = interpreter,
            PhdrAddr = phdrAddr,
            PhdrSize = info.PhdrSize,
            PhdrNum = info.Phdrs.Length,
        };
        return Errno.NOERRNO;
    }

    // loadInitialELF loads fd, the first ELF loaded into m. It creates the
    // arch context for the ELF and prepares m's layout for it. host is the
    // architecture the binary must target (Go arch.Host).
    internal static Errno LoadInitialELF(IContext ctx, MemoryManager m, FileDescription fd, ArchKind host, out LoadedELF loaded, out IArchContext? ac)
    {
        loaded = default;
        ac = null;
        Errno err = ParseHeader(ctx, new FDReader(fd), out ElfInfo info);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Failed to parse initial ELF: {err.Message()}");
            return err;
        }

        // Check image compatibility.
        if (host != info.Arch)
        {
            Log.Warningf($"Found mismatch for platform {host} with ELF type {info.Arch}");
            return Errno.ENOEXEC;
        }

        // Create the context now, so the mmap layout is ready before
        // anything is mapped.
        IArchContext c = NewContext(info.Arch);
        err = m.SetMmapLayout(c, LimitsPkg.FromContext(ctx)!, out Arch.MmapLayout l);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"Failed to set mmap layout: {err.Message()}");
            return err;
        }

        // PIELoadAddress moves the ELF away from the default mmap base, so
        // the initial brk has room to grow.
        err = LoadParsedELF(ctx, m, fd, info, c.PIELoadAddress(l), out loaded);
        ac = c;
        return err;
    }

    // Returns a new context for arch a (Go arch.New).
    internal static IArchContext NewContext(ArchKind a) =>
        a == ArchKind.ARM64 ? Gvx.Sentry.Arch.Arm64.Context64.New(a) : Gvx.Sentry.Arch.Amd64.Context64.New(a);

    // loadInterpreterELF loads the interpreter fd, which must have the OS
    // and architecture of the initial ELF.
    internal static Errno LoadInterpreterELF(IContext ctx, MemoryManager m, FileDescription fd, in LoadedELF initial, out LoadedELF loaded)
    {
        loaded = default;
        Errno err = ParseHeader(ctx, new FDReader(fd), out ElfInfo info);
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.ENOEXEC)
            {
                // Bad interpreter.
                err = Errno.ELIBBAD;
            }
            return err;
        }

        if (info.Os != initial.Os)
        {
            Log.Infof($"Initial ELF OS {initial.Os} and interpreter ELF OS {info.Os} differ");
            return Errno.ELIBBAD;
        }
        if (info.Arch != initial.Arch)
        {
            Log.Infof($"Initial ELF arch {initial.Arch} and interpreter ELF arch {info.Arch} differ");
            return Errno.ELIBBAD;
        }

        // The interpreter gets no load offset; its place does not affect brk.
        return LoadParsedELF(ctx, m, fd, info, default, out loaded);
    }

    // loadELF loads args.File, an ELF file, and its interpreter.
    internal static Errno LoadELF(IContext ctx, LoadArgs args, WouldDumpState wds, ArchKind host, out LoadedELF bin, out IArchContext? ac)
    {
        Errno err = LoadInitialELF(ctx, args.MemoryManager, args.File!, host, out bin, out ac);
        if (err != Errno.NOERRNO)
        {
            Log.Infof($"Error loading binary: {err.Message()}");
            bin = default;
            ac = null;
            return err;
        }

        LoadedELF interp = default;
        if (bin.HasInterpreter)
        {
            // Resolve the interpreter even if it is a symlink and the final
            // link of the script was not to be resolved.
            args.ResolveFinal = true;
            // Refresh the traversal limit.
            if (args.RemainingTraversals is not null)
            {
                args.RemainingTraversals.Value = Linux.MaxSymlinkTraversals;
            }
            args.Filename = new ByteString(bin.Interpreter!);
            err = Loader.OpenPath(ctx, args, out FileDescription? intFile);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"Error opening interpreter {args.Filename}: {err.Message()}");
                bin = default;
                ac = null;
                return err;
            }
            try
            {
                Loader.WouldDump(ctx, intFile!, wds);
                err = LoadInterpreterELF(ctx, args.MemoryManager, intFile!, bin, out interp);
                if (err != Errno.NOERRNO)
                {
                    Log.Infof($"Error loading interpreter: {err.Message()}");
                    bin = default;
                    ac = null;
                    return err;
                }
                if (interp.HasInterpreter)
                {
                    // No recursive interpreters.
                    Log.Infof($"Interpreter requires an interpreter");
                    bin = default;
                    ac = null;
                    return Errno.ENOEXEC;
                }
            }
            finally
            {
                intFile!.DecRef(ctx);
            }
        }

        // ELF-specific auxv entries.
        var auxv = new List<AuxEntry>(5)
        {
            new(Linux.AT_PHDR, bin.PhdrAddr),
            new(Linux.AT_PHENT, (ulong)bin.PhdrSize),
            new(Linux.AT_PHNUM, (ulong)bin.PhdrNum),
            new(Linux.AT_ENTRY, bin.Entry),
        };
        if (bin.HasInterpreter)
        {
            auxv.Add(new AuxEntry(Linux.AT_BASE, interp.Start));
            // Start in the interpreter. AT_ENTRY above holds the original
            // entry point.
            bin.Entry = interp.Entry;
        }
        else
        {
            // Always add AT_BASE, even without an interpreter.
            auxv.Add(new AuxEntry(Linux.AT_BASE, default));
        }
        bin.Auxv = [.. auxv];
        return Errno.NOERRNO;
    }

    // mergeSharedPagePerms grants the union of permissions to every host
    // page that holds parts of two or more PT_LOAD segments. On 16 KiB-page
    // hosts, 4 KiB-aligned segments can put the tail of code and the head
    // of data in one page; mapping the later segment would strip execute
    // access from the shared code. Ordered PT_LOAD segments can share only
    // their first or last host page.
    internal static Errno MergeSharedPagePerms(IContext ctx, MemoryManager m, ProgHeader[] phdrs, Addr offset)
    {
        // Go iterates a map, so the order of MProtect calls is random. The
        // pages are disjoint, so the result does not depend on it; the port
        // visits pages in first-touch order.
        var pages = new Dictionary<Addr, (AccessType Perms, int Segs)>();
        var order = new List<Addr>();
        void Touch(Addr page, AccessType perms)
        {
            if (!pages.TryGetValue(page, out (AccessType Perms, int Segs) u))
            {
                order.Add(page);
            }
            pages[page] = (u.Perms.Union(perms), u.Segs + 1);
        }
        foreach (ProgHeader phdr in phdrs)
        {
            if (phdr.Type != PT_LOAD || phdr.Memsz == 0)
            {
                continue;
            }
            Addr start = offset.AddLength(phdr.Vaddr, out bool ok);
            if (!ok)
            {
                return Errno.ENOEXEC;
            }
            Addr end = start.AddLength(phdr.Memsz, out ok);
            if (!ok)
            {
                return Errno.ENOEXEC;
            }
            Addr limit = end.RoundUp(out ok);
            if (!ok)
            {
                return Errno.ENOEXEC;
            }
            AccessType perms = ProgFlagsAsPerms(phdr.Flags);
            Addr first = start.RoundDown(), last = limit - HostArch.PageSize;
            Touch(first, perms);
            if (last != first)
            {
                Touch(last, perms);
            }
        }
        foreach (Addr page in order)
        {
            (AccessType perms, int segs) = pages[page];
            if (segs < 2)
            {
                continue;
            }
            Errno err = m.MProtect(page, HostArch.PageSize, perms, false);
            if (err != Errno.NOERRNO)
            {
                Log.Infof($"Error merging permissions of the shared page at {page}: {err.Message()}");
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Formats a program header type like Go's elf.ProgType.String.</summary>
    internal static string ProgTypeString(uint t) => t switch
    {
        0 => "PT_NULL",
        1 => "PT_LOAD",
        2 => "PT_DYNAMIC",
        3 => "PT_INTERP",
        4 => "PT_NOTE",
        5 => "PT_SHLIB",
        6 => "PT_PHDR",
        7 => "PT_TLS",
        _ => $"0x{t:x}",
    };

    /// <summary>Formats program header flags like Go's elf.ProgFlag.String.</summary>
    internal static string ProgFlagString(uint f)
    {
        var parts = new List<string>();
        if ((f & PF_X) != 0)
        {
            parts.Add("PF_X");
        }
        if ((f & PF_W) != 0)
        {
            parts.Add("PF_W");
        }
        if ((f & PF_R) != 0)
        {
            parts.Add("PF_R");
        }
        uint rest = f & ~(PF_X | PF_W | PF_R);
        if (rest != 0 || parts.Count == 0)
        {
            parts.Add($"0x{rest:x}");
        }
        return string.Join('+', parts);
    }
}
