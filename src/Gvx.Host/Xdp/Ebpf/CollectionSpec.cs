// The subset of github.com/cilium/ebpf's ELF reader (elf_reader.go,
// asm/instruction.go) that runsc/sandbox/xdp.go and tools/xdp/cmd use: an
// eBPF object compiled by clang with a legacy "maps" section, XDP programs,
// a license, and R_BPF_64_64 relocations of map loads. BTF, data sections,
// subprograms, and the other program types are not supported and give an
// EbpfException.

using System.Buffers.Binary;
using System.Text;

namespace Gvx.Xdp.Ebpf;

/// <summary>An error of the eBPF loader, with cilium/ebpf's message text where the port has one.</summary>
public sealed class EbpfException : Exception
{
    /// <summary>The errno of a failed bpf(2) call, or NOERRNO.</summary>
    public Gvx.Errors.Errno Errno { get; }

    public EbpfException(string message)
        : base(message)
    {
    }

    public EbpfException(string message, Gvx.Errors.Errno errno)
        : base(message) => Errno = errno;
}

/// <summary>The BPF program types the subset knows (ebpf.ProgramType).</summary>
public enum ProgramType : uint
{
    Unspecified = 0,
    XDP = 6,
}

/// <summary>The BPF map types (ebpf.MapType); numbers are the kernel's.</summary>
public enum MapType : uint
{
    UnspecifiedMap = 0,
    Hash = 1,
    Array = 2,
    DevMap = 14,
    XSKMap = 17,
}

/// <summary>A map of an object file (ebpf.MapSpec).</summary>
public sealed class MapSpec
{
    public string Name = "";
    public MapType Type;
    public uint KeySize;
    public uint ValueSize;
    public uint MaxEntries;
    public uint Flags;

    /// <summary>Bytes of the definition after the five fields (MapSpec.Extra), or null.</summary>
    public byte[]? Extra;
}

/// <summary>A program of an object file (ebpf.ProgramSpec).</summary>
public sealed class ProgramSpec
{
    public string Name = "";
    public string SectionName = "";
    public ProgramType Type;

    /// <summary>The expected attach type; 0 is AttachNone.</summary>
    public uint AttachType;

    public uint Flags;
    public string License = "";
    public uint KernelVersion;

    /// <summary>The raw instruction slots as the object holds them; a 64-bit load takes two.</summary>
    public byte[] Insns = [];

    /// <summary>The slot index of each map load and the map it references.</summary>
    public List<(int Slot, string Map)> MapReferences = [];

    /// <summary>The number of instructions, counting a 64-bit load once (len(ProgramSpec.Instructions)).</summary>
    public int InstructionCount
    {
        get
        {
            int n = 0;
            for (int i = 0; i < Insns.Length / 8; i++, n++)
            {
                if (Insns[i * 8] == LdDW)
                {
                    i++;
                }
            }
            return n;
        }
    }

    // BPF_LD | BPF_IMM | BPF_DW.
    internal const byte LdDW = 0x18;

    /// <summary>
    /// Encodes the instructions with each map load pointing at the fd that
    /// mapFd gives, as cilium/ebpf does before BPF_PROG_LOAD
    /// (Instruction.RewriteMapPtr, then Instructions.Marshal).
    /// </summary>
    public byte[] Marshal(Func<string, int> mapFd)
    {
        byte[] b = (byte[])Insns.Clone();
        foreach ((int slot, string map) in MapReferences)
        {
            int off = slot * 8;
            // src_reg = BPF_PSEUDO_MAP_FD; the high half of the constant, a
            // direct load's offset, stays.
            b[off + 1] = (byte)((b[off + 1] & 0x0f) | (1 << 4));
            BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(off + 4), mapFd(map));
        }
        return b;
    }
}

/// <summary>The programs and maps of an object file (ebpf.CollectionSpec).</summary>
public sealed class CollectionSpec
{
    public readonly Dictionary<string, MapSpec> Maps = new(StringComparer.Ordinal);
    public readonly Dictionary<string, ProgramSpec> Programs = new(StringComparer.Ordinal);

    private const uint SHT_PROGBITS = 1;
    private const uint SHT_SYMTAB = 2;
    private const uint SHT_REL = 9;
    private const ulong SHF_EXECINSTR = 4;
    private const int STT_NOTYPE = 0;
    private const int STT_OBJECT = 1;
    private const int STT_FUNC = 2;
    private const int STB_LOCAL = 0;
    private const int STB_GLOBAL = 1;
    private const uint R_BPF_64_64 = 1;

    private readonly record struct Section(string Name, uint Type, ulong Flags, ulong Offset, ulong Size, uint Link, uint Info);

    private readonly record struct Symbol(string Name, int Type, int Bind, ushort Shndx, ulong Value, ulong Size);

    /// <summary>
    /// Parses a little-endian ELF64 eBPF object (ebpf.LoadCollectionSpecFromReader),
    /// within the subset this port supports.
    /// </summary>
    public static CollectionSpec Load(ReadOnlySpan<byte> elf)
    {
        if (elf.Length < 64 || !elf[..4].SequenceEqual((ReadOnlySpan<byte>)[0x7f, (byte)'E', (byte)'L', (byte)'F']))
        {
            throw new EbpfException("load ELF: bad magic number");
        }
        if (elf[4] != 2 || elf[5] != 1)
        {
            throw new EbpfException("load ELF: only little-endian ELF64 objects are supported");
        }
        // e_machine EM_BPF.
        if (BinaryPrimitives.ReadUInt16LittleEndian(elf[18..]) != 247)
        {
            throw new EbpfException("load ELF: not an eBPF object");
        }
        ulong shoff = BinaryPrimitives.ReadUInt64LittleEndian(elf[0x28..]);
        int shentsize = BinaryPrimitives.ReadUInt16LittleEndian(elf[0x3a..]);
        int shnum = BinaryPrimitives.ReadUInt16LittleEndian(elf[0x3c..]);
        int shstrndx = BinaryPrimitives.ReadUInt16LittleEndian(elf[0x3e..]);
        if (shentsize != 64 || shnum == 0 || shstrndx >= shnum)
        {
            throw new EbpfException("load ELF: bad section headers");
        }
        var raw = new (uint Name, uint Type, ulong Flags, ulong Offset, ulong Size, uint Link, uint Info)[shnum];
        for (int i = 0; i < shnum; i++)
        {
            ReadOnlySpan<byte> h = Slice(elf, shoff + (ulong)(i * 64), 64);
            raw[i] = (BinaryPrimitives.ReadUInt32LittleEndian(h), BinaryPrimitives.ReadUInt32LittleEndian(h[4..]),
                BinaryPrimitives.ReadUInt64LittleEndian(h[8..]), BinaryPrimitives.ReadUInt64LittleEndian(h[24..]),
                BinaryPrimitives.ReadUInt64LittleEndian(h[32..]), BinaryPrimitives.ReadUInt32LittleEndian(h[40..]),
                BinaryPrimitives.ReadUInt32LittleEndian(h[44..]));
        }
        ReadOnlySpan<byte> shstr = Slice(elf, raw[shstrndx].Offset, raw[shstrndx].Size);
        var sections = new Section[shnum];
        for (int i = 0; i < shnum; i++)
        {
            var r = raw[i];
            sections[i] = new Section(CString(shstr, r.Name), r.Type, r.Flags, r.Offset, r.Size, r.Link, r.Info);
        }

        // Symbols.
        int symtab = Array.FindIndex(sections, s => s.Type == SHT_SYMTAB);
        if (symtab < 0)
        {
            throw new EbpfException("load symbols: no symbol section");
        }
        ReadOnlySpan<byte> strtab = Data(elf, sections[(int)sections[symtab].Link]);
        ReadOnlySpan<byte> symData = Data(elf, sections[symtab]);
        var symbols = new Symbol[symData.Length / 24];
        for (int i = 0; i < symbols.Length; i++)
        {
            ReadOnlySpan<byte> s = symData.Slice(i * 24, 24);
            symbols[i] = new Symbol(CString(strtab, BinaryPrimitives.ReadUInt32LittleEndian(s)), s[4] & 0xf, s[4] >> 4,
                BinaryPrimitives.ReadUInt16LittleEndian(s[6..]), BinaryPrimitives.ReadUInt64LittleEndian(s[8..]),
                BinaryPrimitives.ReadUInt64LittleEndian(s[16..]));
        }

        var spec = new CollectionSpec();
        string license = "";
        uint version = 0;
        for (int i = 0; i < shnum; i++)
        {
            Section sec = sections[i];
            if (sec.Name == "license")
            {
                license = CString(Data(elf, sec), 0);
            }
            else if (sec.Name == "version")
            {
                ReadOnlySpan<byte> v = Data(elf, sec);
                if (v.Length != 4)
                {
                    throw new EbpfException($"section {sec.Name}: invalid size {v.Length}, expected 4");
                }
                version = BinaryPrimitives.ReadUInt32LittleEndian(v);
            }
            else if (sec.Name is ".maps" or ".BTF" or ".data" or ".rodata" or ".bss" || sec.Name.StartsWith(".data.", StringComparison.Ordinal) ||
                sec.Name.StartsWith(".rodata.", StringComparison.Ordinal) || sec.Name.StartsWith(".bss.", StringComparison.Ordinal))
            {
                throw new EbpfException($"section {sec.Name}: BTF and data sections are not supported by this loader");
            }
        }

        // Maps: each symbol of the "maps" section is one bpf_map_def.
        for (int i = 0; i < shnum; i++)
        {
            if (sections[i].Name != "maps")
            {
                continue;
            }
            var syms = SectionSymbols(symbols, i, STT_OBJECT);
            if (syms.Count == 0)
            {
                throw new EbpfException($"section {sections[i].Name}: no symbols");
            }
            if (sections[i].Size % (ulong)syms.Count != 0)
            {
                throw new EbpfException($"section {sections[i].Name}: map descriptors are not of equal size");
            }
            ReadOnlySpan<byte> data = Data(elf, sections[i]);
            ulong size = sections[i].Size / (ulong)syms.Count;
            for (ulong off = 0; off < sections[i].Size; off += size)
            {
                if (!syms.TryGetValue(off, out Symbol sym))
                {
                    throw new EbpfException($"section {sections[i].Name}: missing symbol for map at offset {off}");
                }
                if (spec.Maps.ContainsKey(sym.Name))
                {
                    throw new EbpfException($"section {sections[i].Name}: map {sym.Name} already exists");
                }
                ReadOnlySpan<byte> d = data.Slice((int)off, (int)size);
                string[] fields = ["type", "key size", "value size", "max entries", "flags"];
                var v = new uint[5];
                for (int f = 0; f < 5; f++)
                {
                    if (d.Length < (f + 1) * 4)
                    {
                        throw new EbpfException($"map {sym.Name}: missing {fields[f]}");
                    }
                    v[f] = BinaryPrimitives.ReadUInt32LittleEndian(d[(f * 4)..]);
                }
                spec.Maps[sym.Name] = new MapSpec
                {
                    Name = SanitizeName(sym.Name),
                    Type = (MapType)v[0],
                    KeySize = v[1],
                    ValueSize = v[2],
                    MaxEntries = v[3],
                    Flags = v[4],
                    Extra = d.Length > 20 ? d[20..].ToArray() : null,
                };
            }
        }

        // Programs: executable sections with code.
        for (int i = 0; i < shnum; i++)
        {
            Section sec = sections[i];
            if (sec.Type != SHT_PROGBITS || (sec.Flags & SHF_EXECINSTR) == 0 || sec.Size == 0)
            {
                continue;
            }
            if (sec.Name != "xdp")
            {
                throw new EbpfException($"section {sec.Name}: only XDP programs are supported by this loader");
            }
            var funcs = SectionSymbols(symbols, i, STT_FUNC);
            if (funcs.Count != 1 || !funcs.TryGetValue(0, out Symbol fn))
            {
                throw new EbpfException($"section {sec.Name}: subprograms are not supported by this loader");
            }
            var prog = new ProgramSpec
            {
                Name = fn.Name,
                SectionName = sec.Name,
                Type = ProgramType.XDP,
                License = license,
                KernelVersion = version,
                Insns = Data(elf, sec).ToArray(),
            };
            if (prog.Insns.Length % 8 != 0)
            {
                throw new EbpfException($"section {sec.Name}: size is not a multiple of the instruction size");
            }
            // Relocations of this section.
            for (int r = 0; r < shnum; r++)
            {
                if (sections[r].Type != SHT_REL || sections[r].Info != i)
                {
                    continue;
                }
                ReadOnlySpan<byte> rels = Data(elf, sections[r]);
                for (int k = 0; k + 16 <= rels.Length; k += 16)
                {
                    ulong offset = BinaryPrimitives.ReadUInt64LittleEndian(rels[k..]);
                    ulong rinfo = BinaryPrimitives.ReadUInt64LittleEndian(rels[(k + 8)..]);
                    uint type = (uint)rinfo;
                    Symbol sym = symbols[(int)(rinfo >> 32)];
                    if (type != R_BPF_64_64)
                    {
                        throw new EbpfException($"section {sec.Name}: relocation type {type} is not supported by this loader");
                    }
                    if (sym.Shndx >= shnum || sections[sym.Shndx].Name != "maps")
                    {
                        throw new EbpfException($"section {sec.Name}: relocation against a symbol outside maps is not supported by this loader");
                    }
                    if (sym.Bind == STB_LOCAL)
                    {
                        throw new EbpfException($"possible erroneous static qualifier on map definition: found reference to {GoText.Quote(sym.Name)}");
                    }
                    if (sym.Bind != STB_GLOBAL)
                    {
                        throw new EbpfException($"map {GoText.Quote(sym.Name)}: unsupported binding: {sym.Bind}");
                    }
                    if (offset % 8 != 0 || offset + 16 > (ulong)prog.Insns.Length || prog.Insns[(int)offset] != ProgramSpec.LdDW)
                    {
                        throw new EbpfException($"section {sec.Name}: map relocation at offset {offset} is not a 64-bit load");
                    }
                    prog.MapReferences.Add(((int)(offset / 8), sym.Name));
                }
            }
            prog.MapReferences.Sort((a, b) => a.Slot.CompareTo(b.Slot));
            spec.Programs[fn.Name] = prog;
        }
        return spec;
    }

    // Collects the symbols of a section by value, as elfCode.loadSymbols does:
    // the given type, or NOTYPE that is not a local LBB label.
    private static Dictionary<ulong, Symbol> SectionSymbols(Symbol[] symbols, int section, int type)
    {
        var m = new Dictionary<ulong, Symbol>();
        foreach (Symbol s in symbols)
        {
            if (s.Shndx != section || s.Name.Length == 0)
            {
                continue;
            }
            if (s.Type == type || (s.Type == STT_NOTYPE && !(s.Bind == STB_LOCAL && s.Name.StartsWith("LBB", StringComparison.Ordinal))))
            {
                m[s.Value] = s;
            }
        }
        return m;
    }

    /// <summary>Removes the characters the kernel rejects in object names (ebpf.SanitizeName with replacement -1).</summary>
    public static string SanitizeName(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '.')
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    private static ReadOnlySpan<byte> Data(ReadOnlySpan<byte> elf, Section s) => Slice(elf, s.Offset, s.Size);

    private static ReadOnlySpan<byte> Slice(ReadOnlySpan<byte> elf, ulong off, ulong len)
    {
        if (off > (ulong)elf.Length || len > (ulong)elf.Length - off)
        {
            throw new EbpfException("load ELF: section out of bounds");
        }
        return elf.Slice((int)off, (int)len);
    }

    private static string CString(ReadOnlySpan<byte> b, uint off)
    {
        if (off >= b.Length)
        {
            return "";
        }
        ReadOnlySpan<byte> s = b[(int)off..];
        int n = s.IndexOf((byte)0);
        return Encoding.Latin1.GetString(n < 0 ? s : s[..n]);
    }
}
