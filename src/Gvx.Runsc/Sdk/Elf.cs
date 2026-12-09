// Port of pkg/gvx/elfheader.go (parseLoadSegments), pkg/gvx/nonpie.go
// (lowestLoadAddress, hardwareEngine, nonPIEHint), and elfMachine and
// validateELF64Arch of pkg/gvx/image.go, with the header checks of Go's
// debug/elf NewFile (file.go) that decide whether a file parses.

using System.Buffers.Binary;
using System.Globalization;

namespace Gvx.Sdk;

/// <summary>A PT_LOAD program header that maps memory (Go: loadSegment).</summary>
internal readonly record struct LoadSegment(int Index, uint Flags, ulong Offset, ulong Vaddr, ulong Memsz);

public static partial class GvxSdk
{
    /// <summary>The size of the file prefix that the executable checks read.</summary>
    internal const int ElfProbeBytes = 16 << 10;

    private const int ElfHeaderSize = 64;
    private const ushort ElfTypeExec = 2;
    private const uint ElfProgLoad = 1;
    private const int ElfProgHdrSize = 56;

    /// <summary>EM_X86_64.</summary>
    internal const ushort EMX8664 = 62;

    /// <summary>EM_AARCH64.</summary>
    internal const ushort EMAArch64 = 183;

    /// <summary>
    /// parseLoadSegments: the file type and the PT_LOAD segments with memory
    /// of a little-endian ELF64 prefix. False for another kind of file or a
    /// prefix that cuts off the program header table.
    /// </summary>
    internal static bool ParseLoadSegments(ReadOnlySpan<byte> header, out ushort fileType, out List<LoadSegment>? segments)
    {
        fileType = 0;
        segments = null;
        if (header.Length < ElfHeaderSize || header[0] != 0x7f || header[1] != (byte)'E' || header[2] != (byte)'L' || header[3] != (byte)'F' || header[4] != 2 || header[5] != 1)
        {
            return false;
        }
        ulong phoff = BinaryPrimitives.ReadUInt64LittleEndian(header[32..]);
        ulong phentsize = BinaryPrimitives.ReadUInt16LittleEndian(header[54..]);
        ulong phnum = BinaryPrimitives.ReadUInt16LittleEndian(header[56..]);
        if (phentsize < ElfProgHdrSize)
        {
            return false;
        }
        for (ulong i = 0; i < phnum; i++)
        {
            ulong off = phoff + (i * phentsize);
            if (off + ElfProgHdrSize > (ulong)header.Length)
            {
                segments = null;
                return false;
            }
            // Go slices header[off:off+56]; a sum that wrapped passed the
            // check above and fails the slice bounds.
            if (off > (ulong)header.Length)
            {
                throw new IndexOutOfRangeException();
            }
            ReadOnlySpan<byte> ph = header.Slice((int)off, ElfProgHdrSize);
            if (BinaryPrimitives.ReadUInt32LittleEndian(ph) != ElfProgLoad || BinaryPrimitives.ReadUInt64LittleEndian(ph[40..]) == 0)
            {
                continue;
            }
            (segments ??= []).Add(new LoadSegment(
                (int)i,
                BinaryPrimitives.ReadUInt32LittleEndian(ph[4..]),
                BinaryPrimitives.ReadUInt64LittleEndian(ph[8..]),
                BinaryPrimitives.ReadUInt64LittleEndian(ph[16..]),
                BinaryPrimitives.ReadUInt64LittleEndian(ph[40..])));
        }
        fileType = BinaryPrimitives.ReadUInt16LittleEndian(header[16..]);
        return true;
    }

    /// <summary>lowestLoadAddress: the lowest PT_LOAD address of an ET_EXEC executable.</summary>
    internal static bool LowestLoadAddress(ReadOnlySpan<byte> header, out ulong lowest)
    {
        lowest = 0;
        if (!ParseLoadSegments(header, out ushort fileType, out List<LoadSegment>? segments) || fileType != ElfTypeExec || segments is null)
        {
            return false;
        }
        lowest = segments[0].Vaddr;
        for (int i = 1; i < segments.Count; i++)
        {
            lowest = Math.Min(lowest, segments[i].Vaddr);
        }
        return true;
    }

    /// <summary>hardwareEngine names the hardware engine of a host OS, or "".</summary>
    internal static string HardwareEngine(string goos) => goos switch
    {
        "darwin" => "hvf",
        "windows" => "whpx",
        _ => "",
    };

    /// <summary>nonPIEHint: why systrap cannot start an executable that links below guestMin.</summary>
    internal static string NonPIEHint(ReadOnlySpan<byte> header, ulong guestMin, string goos)
    {
        if (!LowestLoadAddress(header, out ulong lowest) || lowest >= guestMin)
        {
            return "";
        }
        string hint = $"the executable is not position-independent and links at {GoText.Hx(lowest)}, below the lowest guest address {GoText.Hx(guestMin)} of the systrap engine";
        string hw = HardwareEngine(goos);
        if (hw.Length != 0)
        {
            hint += $"; run it with -platform={hw}";
        }
        return hint;
    }

    /// <summary>elfMachine maps a Linux architecture name to its ELF e_machine value.</summary>
    internal static ushort ElfMachine(string arch) => arch switch
    {
        "amd64" => EMX8664,
        "arm64" => EMAArch64,
        _ => throw GvxErrors.Errorf($"gvx: invalid configuration: unsupported guest architecture {GoText.Quote(arch)} (want amd64 or arm64)", GvxErrors.ErrInvalidConfig),
    };

    /// <summary>validateELF64Arch: elfData is an ELF64 executable for arch.</summary>
    internal static void ValidateELF64Arch(byte[] elfData, string arch)
    {
        ushort want = ElfMachine(arch);
        string? perr = GoElf.Check(elfData, out byte cls, out ushort machine);
        if (perr is not null)
        {
            throw new GvxException("gvx: parse ELF64 binary: " + perr);
        }
        if (cls != 2 || machine != want)
        {
            throw new GvxException($"gvx: ELF architecture mismatch: got ({GoElf.ClassName(cls)}, {GoElf.MachineName(machine)}), want (ELFCLASS64, {GoElf.MachineName(want)}) for guest architecture {arch}");
        }
    }
}

/// <summary>
/// The checks of Go's debug/elf NewFile (file.go) over an in-memory file:
/// the identifier, the file header, and the program and section header
/// tables, with Go's error text.
/// </summary>
internal static class GoElf
{
    private static readonly (uint Value, string Name)[] s_machines =
    [
        (0, "EM_NONE"), (1, "EM_M32"), (2, "EM_SPARC"), (3, "EM_386"), (4, "EM_68K"), (5, "EM_88K"), (7, "EM_860"), (8, "EM_MIPS"), (9, "EM_S370"),
        (10, "EM_MIPS_RS3_LE"), (15, "EM_PARISC"), (17, "EM_VPP500"), (18, "EM_SPARC32PLUS"), (19, "EM_960"), (20, "EM_PPC"), (21, "EM_PPC64"),
        (22, "EM_S390"), (36, "EM_V800"), (37, "EM_FR20"), (38, "EM_RH32"), (39, "EM_RCE"), (40, "EM_ARM"), (42, "EM_SH"), (43, "EM_SPARCV9"),
        (44, "EM_TRICORE"), (45, "EM_ARC"), (46, "EM_H8_300"), (47, "EM_H8_300H"), (48, "EM_H8S"), (49, "EM_H8_500"), (50, "EM_IA_64"),
        (51, "EM_MIPS_X"), (52, "EM_COLDFIRE"), (53, "EM_68HC12"), (54, "EM_MMA"), (55, "EM_PCP"), (56, "EM_NCPU"), (57, "EM_NDR1"),
        (58, "EM_STARCORE"), (59, "EM_ME16"), (60, "EM_ST100"), (61, "EM_TINYJ"), (62, "EM_X86_64"), (63, "EM_PDSP"), (64, "EM_PDP10"),
        (65, "EM_PDP11"), (66, "EM_FX66"), (67, "EM_ST9PLUS"), (68, "EM_ST7"), (69, "EM_68HC16"), (70, "EM_68HC11"), (71, "EM_68HC08"),
        (72, "EM_68HC05"), (73, "EM_SVX"), (74, "EM_ST19"), (75, "EM_VAX"), (76, "EM_CRIS"), (77, "EM_JAVELIN"), (78, "EM_FIREPATH"), (79, "EM_ZSP"),
        (80, "EM_MMIX"), (81, "EM_HUANY"), (82, "EM_PRISM"), (83, "EM_AVR"), (84, "EM_FR30"), (85, "EM_D10V"), (86, "EM_D30V"), (87, "EM_V850"),
        (88, "EM_M32R"), (89, "EM_MN10300"), (90, "EM_MN10200"), (91, "EM_PJ"), (92, "EM_OPENRISC"), (93, "EM_ARC_COMPACT"), (94, "EM_XTENSA"),
        (95, "EM_VIDEOCORE"), (96, "EM_TMM_GPP"), (97, "EM_NS32K"), (98, "EM_TPC"), (99, "EM_SNP1K"), (100, "EM_ST200"), (101, "EM_IP2K"),
        (102, "EM_MAX"), (103, "EM_CR"), (104, "EM_F2MC16"), (105, "EM_MSP430"), (106, "EM_BLACKFIN"), (107, "EM_SE_C33"), (108, "EM_SEP"),
        (109, "EM_ARCA"), (110, "EM_UNICORE"), (111, "EM_EXCESS"), (112, "EM_DXP"), (113, "EM_ALTERA_NIOS2"), (114, "EM_CRX"), (115, "EM_XGATE"),
        (116, "EM_C166"), (117, "EM_M16C"), (118, "EM_DSPIC30F"), (119, "EM_CE"), (120, "EM_M32C"), (131, "EM_TSK3000"), (132, "EM_RS08"),
        (133, "EM_SHARC"), (134, "EM_ECOG2"), (135, "EM_SCORE7"), (136, "EM_DSP24"), (137, "EM_VIDEOCORE3"), (138, "EM_LATTICEMICO32"),
        (139, "EM_SE_C17"), (140, "EM_TI_C6000"), (141, "EM_TI_C2000"), (142, "EM_TI_C5500"), (143, "EM_TI_ARP32"), (144, "EM_TI_PRU"),
        (160, "EM_MMDSP_PLUS"), (161, "EM_CYPRESS_M8C"), (162, "EM_R32C"), (163, "EM_TRIMEDIA"), (164, "EM_QDSP6"), (165, "EM_8051"),
        (166, "EM_STXP7X"), (167, "EM_NDS32"), (168, "EM_ECOG1"), (168, "EM_ECOG1X"), (169, "EM_MAXQ30"), (170, "EM_XIMO16"), (171, "EM_MANIK"),
        (172, "EM_CRAYNV2"), (173, "EM_RX"), (174, "EM_METAG"), (175, "EM_MCST_ELBRUS"), (176, "EM_ECOG16"), (177, "EM_CR16"), (178, "EM_ETPU"),
        (179, "EM_SLE9X"), (180, "EM_L10M"), (181, "EM_K10M"), (183, "EM_AARCH64"), (185, "EM_AVR32"), (186, "EM_STM8"), (187, "EM_TILE64"),
        (188, "EM_TILEPRO"), (189, "EM_MICROBLAZE"), (190, "EM_CUDA"), (191, "EM_TILEGX"), (192, "EM_CLOUDSHIELD"), (193, "EM_COREA_1ST"),
        (194, "EM_COREA_2ND"), (195, "EM_ARC_COMPACT2"), (196, "EM_OPEN8"), (197, "EM_RL78"), (198, "EM_VIDEOCORE5"), (199, "EM_78KOR"),
        (200, "EM_56800EX"), (201, "EM_BA1"), (202, "EM_BA2"), (203, "EM_XCORE"), (204, "EM_MCHP_PIC"), (205, "EM_INTEL205"), (206, "EM_INTEL206"),
        (207, "EM_INTEL207"), (208, "EM_INTEL208"), (209, "EM_INTEL209"), (210, "EM_KM32"), (211, "EM_KMX32"), (212, "EM_KMX16"), (213, "EM_KMX8"),
        (214, "EM_KVARC"), (215, "EM_CDP"), (216, "EM_COGE"), (217, "EM_COOL"), (218, "EM_NORC"), (223, "EM_MOXIE"), (224, "EM_AMDGPU"),
        (243, "EM_RISCV"), (244, "EM_LANAI"), (247, "EM_BPF"), (258, "EM_LOONGARCH"), (6, "EM_486"), (10, "EM_MIPS_RS4_BE"), (41, "EM_ALPHA_STD"),
    ];

    private static readonly (uint Value, string Name)[] s_sectionTypes =
    [
        (0, "SHT_NULL"), (1, "SHT_PROGBITS"), (2, "SHT_SYMTAB"), (3, "SHT_STRTAB"), (4, "SHT_RELA"), (5, "SHT_HASH"), (6, "SHT_DYNAMIC"),
        (7, "SHT_NOTE"), (8, "SHT_NOBITS"), (9, "SHT_REL"), (10, "SHT_SHLIB"), (11, "SHT_DYNSYM"), (14, "SHT_INIT_ARRAY"), (15, "SHT_FINI_ARRAY"),
        (16, "SHT_PREINIT_ARRAY"), (17, "SHT_GROUP"), (18, "SHT_SYMTAB_SHNDX"), (0x60000000, "SHT_LOOS"), (0x6ffffff5, "SHT_GNU_ATTRIBUTES"),
        (0x6ffffff6, "SHT_GNU_HASH"), (0x6ffffff7, "SHT_GNU_LIBLIST"), (0x6ffffffd, "SHT_GNU_VERDEF"), (0x6ffffffe, "SHT_GNU_VERNEED"),
        (0x6fffffff, "SHT_GNU_VERSYM"), (0x70000000, "SHT_LOPROC"), (0x7000002a, "SHT_MIPS_ABIFLAGS"), (0x7fffffff, "SHT_HIPROC"),
        (0x80000000, "SHT_LOUSER"), (0xffffffff, "SHT_HIUSER"),
    ];

    private static readonly (uint Value, string Name)[] s_classes = [(0, "ELFCLASSNONE"), (1, "ELFCLASS32"), (2, "ELFCLASS64")];

    private static readonly (uint Value, string Name)[] s_data = [(0, "ELFDATANONE"), (1, "ELFDATA2LSB"), (2, "ELFDATA2MSB")];

    private static readonly (uint Value, string Name)[] s_versions = [(0, "EV_NONE"), (1, "EV_CURRENT")];

    // stringName of debug/elf: the exact name, or the nearest smaller name
    // plus the difference, or the number.
    private static string StringName(uint i, (uint Value, string Name)[] names)
    {
        foreach ((uint v, string n) in names)
        {
            if (v == i)
            {
                return n;
            }
        }
        for (int j = names.Length - 1; j >= 0; j--)
        {
            if (names[j].Value < i)
            {
                return names[j].Name + "+" + (i - names[j].Value).ToString(CultureInfo.InvariantCulture);
            }
        }
        return i.ToString(CultureInfo.InvariantCulture);
    }

    public static string MachineName(ushort m) => StringName(m, s_machines);

    public static string ClassName(byte c) => StringName(c, s_classes);

    // FormatError.Error.
    private static string Fe(long off, string msg, string val) => $"{msg} '{val}' in record at byte {GoText.Hx((ulong)off)}";

    private static string Dec(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string UDec(ulong v) => v.ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Runs NewFile's checks; returns Go's error text or null, with the
    /// class and machine of a file that parses.
    /// </summary>
    public static string? Check(byte[] f, out byte cls, out ushort machine)
    {
        cls = 0;
        machine = 0;
        if (f.Length < 16)
        {
            return Fe(0, "cannot read ELF identifier", "EOF");
        }
        if (f[0] != 0x7f || f[1] != 'E' || f[2] != 'L' || f[3] != 'F')
        {
            return Fe(0, "bad magic number", $"[{f[0]} {f[1]} {f[2]} {f[3]}]");
        }
        cls = f[4];
        if (cls is not (1 or 2))
        {
            return Fe(0, "unknown ELF class", StringName(cls, s_classes));
        }
        byte data = f[5];
        if (data is not (1 or 2))
        {
            return Fe(0, "unknown ELF data encoding", StringName(data, s_data));
        }
        bool le = data == 1;
        byte version = f[6];
        if (version != 1)
        {
            return Fe(0, "unknown ELF version", StringName(version, s_versions));
        }
        ushort U16(ReadOnlySpan<byte> b) => le ? BinaryPrimitives.ReadUInt16LittleEndian(b) : BinaryPrimitives.ReadUInt16BigEndian(b);
        uint U32(ReadOnlySpan<byte> b) => le ? BinaryPrimitives.ReadUInt32LittleEndian(b) : BinaryPrimitives.ReadUInt32BigEndian(b);
        ulong U64(ReadOnlySpan<byte> b) => le ? BinaryPrimitives.ReadUInt64LittleEndian(b) : BinaryPrimitives.ReadUInt64BigEndian(b);

        bool is64 = cls == 2;
        int hdrSize = is64 ? 64 : 52;
        if (f.Length < hdrSize)
        {
            return "EOF";
        }
        ReadOnlySpan<byte> h = f.AsSpan(0, hdrSize);
        machine = U16(h[18..]);
        uint hv = U32(h[20..]);
        if (hv != version)
        {
            return Fe(0, "mismatched ELF version", StringName(hv, s_versions));
        }
        long phoff, shoff;
        int phentsize, phnum, shentsize, shstrndx;
        long shnum;
        if (is64)
        {
            phoff = (long)U64(h[32..]);
            shoff = (long)U64(h[40..]);
            phentsize = U16(h[54..]);
            phnum = U16(h[56..]);
            shentsize = U16(h[58..]);
            shnum = U16(h[60..]);
            shstrndx = U16(h[62..]);
        }
        else
        {
            phoff = U32(h[28..]);
            shoff = U32(h[32..]);
            phentsize = U16(h[42..]);
            phnum = U16(h[44..]);
            shentsize = U16(h[46..]);
            shnum = U16(h[48..]);
            shstrndx = U16(h[50..]);
        }
        if (shoff < 0)
        {
            return Fe(0, "invalid shoff", Dec(shoff));
        }
        if (phoff < 0)
        {
            return Fe(0, "invalid phoff", Dec(phoff));
        }
        if (shoff == 0 && shnum != 0)
        {
            return Fe(0, "invalid ELF shnum for shoff=0", Dec(shnum));
        }
        if (shnum > 0 && shstrndx >= shnum)
        {
            return Fe(0, "invalid ELF shstrndx", Dec(shstrndx));
        }
        int wantPhentsize = is64 ? 56 : 32;
        int wantShentsize = is64 ? 64 : 40;
        if (phnum > 0 && phentsize < wantPhentsize)
        {
            return Fe(0, "invalid ELF phentsize", Dec(phentsize));
        }
        // A zero shnum or a phnum of PN_XNUM takes the real counts from the
        // section header at index 0 (binary.Read through io.ReadFull).
        const int PnXnum = 0xffff;
        long phCount = phnum;
        if (shoff > 0 && (shnum == 0 || phnum == PnXnum))
        {
            int shSize = is64 ? 64 : 40;
            if (shoff >= f.Length)
            {
                return "EOF";
            }
            if (f.Length - shoff < shSize)
            {
                return "unexpected EOF";
            }
            ReadOnlySpan<byte> s0 = f.AsSpan((int)shoff, shSize);
            uint typ = U32(s0[4..]);
            uint link = is64 ? U32(s0[40..]) : U32(s0[24..]);
            uint info = is64 ? U32(s0[44..]) : U32(s0[28..]);
            ulong size = is64 ? U64(s0[32..]) : U32(s0[20..]);
            if (typ != 0)
            {
                return Fe(shoff, "invalid type of the initial section", StringName(typ, s_sectionTypes));
            }
            if (shnum == 0)
            {
                if (size < 0xff00)
                {
                    return Fe(shoff, "invalid ELF shnum contained in sh_size", Dec(shnum));
                }
                shnum = (long)size;
            }
            if (phnum == PnXnum)
            {
                if (info < 0xffff)
                {
                    return Fe(shoff, "invalid ELF phnum contained in sh_info", UDec(info));
                }
                phCount = info;
            }
            if (shstrndx == 0xffff)
            {
                shstrndx = (int)link;
                if (shstrndx < 0xff00 || shstrndx >= shnum)
                {
                    return Fe(shoff, "invalid ELF shstrndx contained in sh_link", Dec(shstrndx));
                }
            }
        }
        if (phCount > 0 && ulong.MaxValue / (ulong)phCount < (ulong)phentsize)
        {
            return Fe(0, "segment header overflow", Dec(phCount));
        }
        string? err = ReadData(f, (long)((ulong)phCount * (ulong)phentsize), phoff);
        if (err is not null)
        {
            return err;
        }
        for (long i = 0; i < phCount; i++)
        {
            long off = phoff + (i * phentsize);
            ReadOnlySpan<byte> p = f.AsSpan((int)off, wantPhentsize);
            ulong pOff = is64 ? U64(p[8..]) : U32(p[4..]);
            ulong pFilesz = is64 ? U64(p[32..]) : U32(p[16..]);
            if ((long)pOff < 0)
            {
                return Fe(off, "invalid program header offset", UDec(pOff));
            }
            if ((long)pFilesz < 0)
            {
                return Fe(off, "invalid program header file size", UDec(pFilesz));
            }
        }
        if (shnum > 0 && shentsize < wantShentsize)
        {
            return Fe(0, "invalid ELF shentsize", Dec(shentsize));
        }
        if (shnum < 0)
        {
            return Fe(0, "too many sections", Dec(shnum));
        }
        if (shnum > 0 && ulong.MaxValue / (ulong)shnum < (ulong)shentsize)
        {
            return Fe(0, "section header overflow", Dec(shnum));
        }
        err = ReadData(f, (long)((ulong)shnum * (ulong)shentsize), shoff);
        if (err is not null)
        {
            return err;
        }
        int count = (int)shnum;
        var types = new uint[count];
        var names = new uint[count];
        var offsets = new ulong[count];
        var sizes = new ulong[count];
        for (int i = 0; i < count; i++)
        {
            long off = shoff + ((long)i * shentsize);
            ReadOnlySpan<byte> s = f.AsSpan((int)off, wantShentsize);
            names[i] = U32(s);
            types[i] = U32(s[4..]);
            ulong flags = is64 ? U64(s[8..]) : U32(s[8..]);
            offsets[i] = is64 ? U64(s[24..]) : U32(s[16..]);
            sizes[i] = is64 ? U64(s[32..]) : U32(s[20..]);
            if ((long)offsets[i] < 0)
            {
                return Fe(off, "invalid section offset", Dec((long)offsets[i]));
            }
            if ((long)sizes[i] < 0)
            {
                return Fe(off, "invalid section size", Dec((long)sizes[i]));
            }
            if ((flags & 0x800) != 0)
            {
                // SHF_COMPRESSED: the compression header is read through a
                // reader limited to the section.
                int chSize = is64 ? 24 : 12;
                if (sizes[i] < (ulong)chSize || offsets[i] >= (ulong)f.Length || (ulong)f.Length - offsets[i] < (ulong)chSize)
                {
                    return "EOF";
                }
                if (i == shstrndx)
                {
                    // Section.Data of a compressed string table decompresses
                    // it; that path is not ported (docs/port/divergences.md).
                    return "gvx: compressed ELF section name tables are not supported";
                }
            }
        }
        if (count == 0 || shstrndx == 0)
        {
            return null;
        }
        if (types[shstrndx] != 3)
        {
            return Fe(shoff + ((long)shstrndx * shentsize), "invalid ELF section name string table type", StringName(types[shstrndx], s_sectionTypes));
        }
        // Section.Data: saferio.ReadData over the section through io.ReadFull.
        ulong strOff = offsets[shstrndx];
        ulong strSize = sizes[shstrndx];
        ulong avail = strOff >= (ulong)f.Length ? 0 : (ulong)f.Length - strOff;
        if (avail < strSize)
        {
            return avail == 0 ? "EOF" : "unexpected EOF";
        }
        ReadOnlySpan<byte> shstrtab = f.AsSpan((int)strOff, (int)strSize);
        for (int i = 0; i < count; i++)
        {
            long start = names[i];
            if (start >= shstrtab.Length || shstrtab[(int)start..].IndexOf((byte)0) < 0)
            {
                return Fe(shoff + ((long)i * shentsize), "bad section name index", UDec(names[i]));
            }
        }
        return null;
    }

    // saferio.ReadDataAt over an io.SectionReader of the file: a short read
    // (or a read past the end) is io.EOF; zero bytes always succeed.
    private static string? ReadData(byte[] f, long n, long off)
    {
        if (n < 0)
        {
            return "unexpected EOF";
        }
        if (n == 0)
        {
            return null;
        }
        if (off >= f.Length || f.Length - off < n)
        {
            return "EOF";
        }
        return null;
    }
}
