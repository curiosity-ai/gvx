// Port of pkg/sentry/platform/systrap/patcher_amd64_xplat.go and
// sites_amd64_xplat.go: the scan that finds the SYSCALL, FSGSBASE, and GS
// memory instructions of a guest code page, the patch that traps them, the
// hidden kernel-entry scan, and the island placement checks.

using System.Buffers;
using Gvx.X86asm;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>What a scanned amd64 instruction is (Go: amd64SiteKind).</summary>
public enum Amd64SiteKind : byte
{
    /// <summary>No site.</summary>
    None = 0,

    /// <summary>SYSCALL, bytes 0F 05.</summary>
    Syscall = 1,

    /// <summary>RDFSBASE r32 or r64.</summary>
    RDFSBASE,

    /// <summary>RDGSBASE r32 or r64.</summary>
    RDGSBASE,

    /// <summary>WRFSBASE r32 or r64.</summary>
    WRFSBASE,

    /// <summary>WRGSBASE r32 or r64.</summary>
    WRGSBASE,

    /// <summary>A memory instruction with a GS segment override prefix.</summary>
    GSMem,

    /// <summary>INT 0x2E, bytes CD 2E.</summary>
    Int2E,

    /// <summary>SYSENTER, bytes 0F 34.</summary>
    Sysenter,

    /// <summary>The start of an outer instruction that hides a raw kernel-entry byte pair.</summary>
    GuardedInsn,

    /// <summary>The SYSCALL that became a JMP to a slot (Go: winSiteJump).</summary>
    WinJump = 0x80,

    /// <summary>The JMP that replaced the instructions in front of a SYSCALL (Go: winSiteJumpBefore).</summary>
    WinJumpBefore,

    /// <summary>The start of a relocated instruction of a pre-window (Go: winSiteRelocated).</summary>
    WinRelocated,
}

/// <summary>One instruction that the patcher replaces (Go: amd64Site).</summary>
public record struct Amd64Site(int Offset, int Len, Amd64SiteKind Kind, byte Reg = 0, bool Wide = false);

/// <summary>A raw kernel-entry byte pair that remains after patching (Go: amd64HiddenExit).</summary>
public record struct Amd64HiddenExit(int ExitOffset, Amd64SiteKind ExitKind, bool HasOuter = false, int OuterOffset = 0, int OuterLen = 0);

/// <summary>One patched instruction (Go: siteInfo).</summary>
public record struct SiteInfo(
    Amd64SiteKind Kind,
    byte Reg = 0,
    byte Scratch = 0,
    bool Wide = false,
    bool Store = false,
    byte Length = 0,
    int Disp = 0,
    ulong Tail = 0,
    ulong Entry = 0)
{
    /// <summary>The width in bytes of a patched GS-segment MOV (Go: gsAccessSize).</summary>
    public readonly ulong GsAccessSize() => Wide ? 8UL : 4UL;
}

/// <summary>The amd64 patcher (Go: patcher_amd64_xplat.go and sites_amd64_xplat.go).</summary>
public static class PatcherAmd64
{
    /// <summary>The page size of the Windows engine.</summary>
    public const int PageSize = 4096;

    /// <summary>The longest amd64 instruction in bytes.</summary>
    public const int MaxInsnLen = X86Decode.Amd64MaxInsnLen;

    /// <summary>The number of linear decode sweeps of one scan.</summary>
    public const int SweepCount = MaxInsnLen + 1;

    /// <summary>The number of bytes before a page that the patcher gives the scan.</summary>
    public const int ScanLead = 64;

    /// <summary>INT3.</summary>
    public const byte INT3 = 0xCC;

    /// <summary>NOP.</summary>
    public const byte NOP = 0x90;

    /// <summary>The Offset of a SYSCALL whose first byte is the last byte of the previous page.</summary>
    public const int SiteBeforePage = -1;

    /// <summary>The signed 32-bit reach of a rel32 jump (Go: winIslandReach32).</summary>
    public const long IslandReach32 = 1L << 31;

    /// <summary>The bound of the offset adjustments between a site and a slot (Go: amd64IslandRelMargin).</summary>
    public const long IslandRelMargin = 64;

    /// <summary>The size of an island page (Go: winIslandBytes).</summary>
    public const long IslandBytes = 4096;

    /// <summary>The page size of the guest for GS faults (Go: gsFaultPage).</summary>
    public const ulong GsFaultPage = 0x1000;

    // The decode result of one buffer position (Go: amd64Decoded).
    private struct Decoded
    {
        public byte Size;
        public Amd64SiteKind Kind;
        public byte Reg;
        public bool Wide;
        public bool Known;
    }

    /// <summary>Returns the sites that overlap page and that most decode sweeps agree on (Go: scanAMD64).</summary>
    public static List<Amd64Site> Scan(ReadOnlySpan<byte> before, ReadOnlySpan<byte> page, ReadOnlySpan<byte> after) =>
        ScanGS(before, page, after, false);

    /// <summary>
    /// Reports whether buf contains the opcode bytes of a SYSCALL (0F 05),
    /// FSGSBASE (0F AE), or GS-prefixed instruction (Go: hasAMD64CandidateBytes).
    /// </summary>
    public static bool HasCandidateBytes(ReadOnlySpan<byte> buf, bool gsMem)
    {
        if (gsMem && buf.Contains((byte)0x65))
        {
            return true;
        }
        int i = 0;
        while (true)
        {
            int j = buf[i..].IndexOf((byte)0x0F);
            if (j < 0)
            {
                return false;
            }
            i += j;
            if (i + 1 < buf.Length && (buf[i + 1] == 0x05 || buf[i + 1] == 0xAE))
            {
                return true;
            }
            i++;
        }
    }

    /// <summary>
    /// Runs <see cref="Scan"/> and, when gsMem is set, also reports memory
    /// instructions with a GS segment override prefix (Go: scanAMD64GS).
    /// Sites are sorted by Offset and never overlap.
    /// </summary>
    public static List<Amd64Site> ScanGS(ReadOnlySpan<byte> before, ReadOnlySpan<byte> page, ReadOnlySpan<byte> after, bool gsMem)
    {
        var sites = new List<Amd64Site>();
        if (page.Length == 0)
        {
            return sites;
        }
        int total = before.Length + page.Length + after.Length;
        byte[] bufArr = ArrayPool<byte>.Shared.Rent(total);
        Decoded[] decodedArr = ArrayPool<Decoded>.Shared.Rent(before.Length + page.Length);
        try
        {
            Span<byte> buf = bufArr.AsSpan(0, total);
            before.CopyTo(buf);
            page.CopyTo(buf[before.Length..]);
            after.CopyTo(buf[(before.Length + page.Length)..]);
            if (!HasCandidateBytes(buf, gsMem))
            {
                return sites;
            }
            int pageStart = before.Length;
            int pageEnd = pageStart + page.Length;

            // Each position decodes at most once.
            Span<Decoded> decoded = decodedArr.AsSpan(0, pageEnd);
            decoded.Clear();
            Span<int> skipped = stackalloc int[SweepCount];
            var runs = new List<Amd64Site>[SweepCount];
            int nruns = 0;
            int fewest = -1;
            int prevStart = -1;
            for (int k = 0; k < SweepCount; k++)
            {
                int start = Math.Min(k, pageStart);
                if (start == prevStart)
                {
                    continue;
                }
                prevStart = start;
                var runSites = new List<Amd64Site>();
                int runSkipped = 0;
                for (int pos = start; pos < pageEnd;)
                {
                    ref Decoded d = ref decoded[pos];
                    if (!d.Known)
                    {
                        d = DecodeWithGS(buf[pos..], gsMem);
                    }
                    if (d.Size == 0)
                    {
                        runSkipped++;
                    }
                    if (d.Kind != 0)
                    {
                        var site = new Amd64Site(pos - pageStart, d.Size, d.Kind, d.Reg, d.Wide);
                        if (d.Kind == Amd64SiteKind.Syscall)
                        {
                            site.Offset += d.Size - 2;
                            site.Len = 2;
                        }
                        if (site.Offset + site.Len > 0 && site.Offset < page.Length)
                        {
                            runSites.Add(site);
                        }
                    }
                    pos += Math.Max((int)d.Size, 1);
                }
                runs[nruns] = runSites;
                skipped[nruns] = runSkipped;
                nruns++;
                if (fewest < 0 || runSkipped < fewest)
                {
                    fewest = runSkipped;
                }
            }

            // Only the sweeps with the fewest skipped bytes vote.
            var candidates = new Dictionary<int, (Amd64Site Site, int Votes)>();
            int sweeps = 0;
            for (int r = 0; r < nruns; r++)
            {
                if (skipped[r] != fewest)
                {
                    continue;
                }
                sweeps++;
                foreach (Amd64Site site in runs[r])
                {
                    if (candidates.TryGetValue(site.Offset, out var c))
                    {
                        candidates[site.Offset] = (c.Site, c.Votes + 1);
                    }
                    else
                    {
                        candidates[site.Offset] = (site, 1);
                    }
                }
            }

            foreach (var c in candidates.Values)
            {
                if (2 * c.Votes > sweeps)
                {
                    sites.Add(c.Site);
                }
            }
            sites.Sort(static (a, b) => a.Offset.CompareTo(b.Offset));
            if (sites.Count > 1)
            {
                int kept = 1;
                for (int i = 1; i < sites.Count; i++)
                {
                    Amd64Site prev = sites[kept - 1];
                    if (sites[i].Offset >= prev.Offset + prev.Len)
                    {
                        sites[kept++] = sites[i];
                    }
                }
                sites.RemoveRange(kept, sites.Count - kept);
            }
            return sites;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(bufArr);
            ArrayPool<Decoded>.Shared.Return(decodedArr);
        }
    }

    // decodeAMD64WithGS decodes the instruction at the start of b.
    private static Decoded DecodeWithGS(ReadOnlySpan<byte> b, bool gsMem)
    {
        DecodeError err = X86Decode.Decode(b, out Inst inst);
        if (err != DecodeError.None || inst.Op == 0 || inst.Len == 0)
        {
            return new Decoded { Known = true };
        }
        var d = new Decoded { Size = (byte)inst.Len, Known = true };
        switch (inst.Op)
        {
            case Op.SYSCALL:
                d.Kind = Amd64SiteKind.Syscall;
                break;
            case Op.RDFSBASE:
            case Op.RDGSBASE:
            case Op.WRFSBASE:
            case Op.WRGSBASE:
                {
                    // Register-operand FSGSBASE instructions end with 0F AE ModRM (mod=11).
                    if (inst.Len < 4 || b[inst.Len - 3] != 0x0F || b[inst.Len - 2] != 0xAE)
                    {
                        return d;
                    }
                    byte modrm = b[inst.Len - 1];
                    if (modrm >> 6 != 3)
                    {
                        return d;
                    }
                    switch ((modrm >> 3) & 7)
                    {
                        case 0:
                            d.Kind = Amd64SiteKind.RDFSBASE;
                            break;
                        case 1:
                            if (!gsMem)
                            {
                                return d;
                            }
                            d.Kind = Amd64SiteKind.RDGSBASE;
                            break;
                        case 2:
                            if (!gsMem)
                            {
                                return d;
                            }
                            d.Kind = Amd64SiteKind.WRFSBASE;
                            break;
                        case 3:
                            if (!gsMem)
                            {
                                return d;
                            }
                            d.Kind = Amd64SiteKind.WRGSBASE;
                            break;
                        default:
                            return d;
                    }
                    d.Reg = (byte)(modrm & 7);
                    byte rex = b[inst.Len - 4];
                    if ((rex & 0xF0) == 0x40)
                    {
                        d.Reg |= (byte)((rex & 1) << 3);
                        d.Wide = (rex & 8) != 0;
                    }
                    break;
                }
            default:
                if (gsMem && inst.Op != Op.LEA && inst.Len >= 2)
                {
                    for (int i = 0; i < 6; i++)
                    {
                        if (inst.Args[i].Kind == ArgKind.Mem && inst.Args[i].Mem.Segment == Gvx.X86asm.Reg.GS)
                        {
                            d.Kind = Amd64SiteKind.GSMem;
                            break;
                        }
                    }
                }
                break;
        }
        return d;
    }

    private static bool IsTrapKind(Amd64SiteKind k) => k is Amd64SiteKind.Syscall or Amd64SiteKind.Int2E or Amd64SiteKind.Sysenter;

    /// <summary>
    /// Overwrites the bytes of page for every site (Go: patchAMD64). It
    /// returns the number of site bytes beyond the end of page, or throws
    /// <see cref="ArgumentException"/> with Go's message and writes nothing.
    /// </summary>
    public static int Patch(Span<byte> page, IReadOnlyList<Amd64Site> sites)
    {
        string? err = CheckPatch(page, sites);
        if (err is not null)
        {
            throw new ArgumentException(err);
        }
        int spill = 0;
        foreach (Amd64Site s in sites)
        {
            for (int j = 0; j < s.Len; j++)
            {
                int i = s.Offset + j;
                if (i < 0)
                {
                    continue;
                }
                if (i >= page.Length)
                {
                    spill++;
                    continue;
                }
                if (IsTrapKind(s.Kind))
                {
                    page[i] = j == 0 ? INT3 : NOP;
                }
                else if (s.Kind == Amd64SiteKind.GuardedInsn)
                {
                    if (j == 0)
                    {
                        page[i] = INT3;
                    }
                }
                else
                {
                    page[i] = j == 0 ? INT3 : NOP;
                }
            }
        }
        return spill;
    }

    private static string? CheckPatch(ReadOnlySpan<byte> page, IReadOnlyList<Amd64Site> sites)
    {
        foreach (Amd64Site s in sites)
        {
            if (s.Offset >= page.Length || s.Offset + s.Len <= 0)
            {
                return $"site at {s.Offset} with length {s.Len} lies outside a page of {page.Length} bytes";
            }
            switch (s.Kind)
            {
                case Amd64SiteKind.Syscall:
                case Amd64SiteKind.Int2E:
                case Amd64SiteKind.Sysenter:
                    {
                        if (s.Len != 2)
                        {
                            return $"syscall site at {s.Offset} has length {s.Len}";
                        }
                        if (s.Offset < SiteBeforePage)
                        {
                            return $"syscall site at {s.Offset} starts too far before the page";
                        }
                        (byte w0, byte w1) = s.Kind switch
                        {
                            Amd64SiteKind.Int2E => ((byte)0xCD, (byte)0x2E),
                            Amd64SiteKind.Sysenter => ((byte)0x0F, (byte)0x34),
                            _ => ((byte)0x0F, (byte)0x05),
                        };
                        for (int j = 0; j < 2; j++)
                        {
                            byte w = j == 0 ? w0 : w1;
                            int i = s.Offset + j;
                            if (i >= 0 && i < page.Length && page[i] != w)
                            {
                                return $"syscall site at {s.Offset}: byte {j} is {GoHex(page[i])}, want {GoHex(w)}";
                            }
                        }
                        break;
                    }
                case Amd64SiteKind.RDFSBASE:
                case Amd64SiteKind.RDGSBASE:
                case Amd64SiteKind.WRFSBASE:
                case Amd64SiteKind.WRGSBASE:
                    if (s.Len < 4)
                    {
                        return $"fsgsbase site at {s.Offset} has length {s.Len}";
                    }
                    break;
                case Amd64SiteKind.GSMem:
                    if (s.Len < 2)
                    {
                        return $"gs memory site at {s.Offset} has length {s.Len}";
                    }
                    break;
                case Amd64SiteKind.GuardedInsn:
                    if (s.Len < 2)
                    {
                        return $"guarded instruction site at {s.Offset} has length {s.Len}";
                    }
                    break;
                default:
                    return $"site at {s.Offset} has unknown kind {(byte)s.Kind}";
            }
        }
        return null;
    }

    // GoHex formats a byte as Go's %#x does.
    private static string GoHex(byte b) => b == 0 ? "0x0" : "0x" + b.ToString("x");

    /// <summary>Classifies a byte pair that can leave 64-bit user mode (Go: amd64KernelExitKind).</summary>
    public static Amd64SiteKind KernelExitKind(byte b0, byte b1)
    {
        if (b0 == 0x0F && b1 == 0x05)
        {
            return Amd64SiteKind.Syscall;
        }
        if (b0 == 0xCD && b1 == 0x2E)
        {
            return Amd64SiteKind.Int2E;
        }
        if (b0 == 0x0F && b1 == 0x34)
        {
            return Amd64SiteKind.Sysenter;
        }
        return 0;
    }

    /// <summary>Reports whether (b0, b1) forms a raw kernel-entry opcode (Go: isRawKernelExitPair).</summary>
    public static bool IsRawKernelExitPair(byte b0, byte b1) => KernelExitKind(b0, b1) != 0;

    /// <summary>Reports whether b contains a raw kernel-entry byte pair (Go: hasRawKernelExit).</summary>
    public static bool HasRawKernelExit(ReadOnlySpan<byte> b)
    {
        for (int i = 0; i + 1 < b.Length; i++)
        {
            if (IsRawKernelExitPair(b[i], b[i + 1]))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Reports whether a signed 32-bit displacement in [lo, hi] has an upper
    /// halfword that forms a raw kernel-entry byte pair (Go: rel32UpperHalfPoisoned).
    /// </summary>
    public static bool Rel32UpperHalfPoisoned(long lo, long hi)
    {
        if (lo > hi || lo <= -IslandReach32 || hi >= IslandReach32)
        {
            return true;
        }
        ushort hiLo = (ushort)((uint)(int)lo >> 16);
        ushort hiHi = (ushort)((uint)(int)hi >> 16);
        for (ushort h = hiLo; ; h++)
        {
            if (IsRawKernelExitPair((byte)h, (byte)(h >> 8)))
            {
                return true;
            }
            if (h == hiHi)
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Reports whether an island at islandBase can hold the rel32 jumps of
    /// site without a raw kernel-exit pair in their displacements (Go: amd64IslandBaseSafe).
    /// </summary>
    public static bool IslandBaseSafe(ulong site, ulong islandBase)
    {
        islandBase &= ~(ulong)(IslandBytes - 1);
        const long maxDist = IslandReach32 - IslandBytes - IslandRelMargin;
        long d;
        if (islandBase >= site)
        {
            if (islandBase - site >= maxDist)
            {
                return false;
            }
            d = (long)(islandBase - site);
        }
        else
        {
            if (site - islandBase >= maxDist)
            {
                return false;
            }
            d = -(long)(site - islandBase);
        }
        long fwdLo = d - IslandRelMargin;
        long fwdHi = d + IslandBytes + IslandRelMargin;
        long revLo = -d - IslandBytes - IslandRelMargin;
        long revHi = -d + IslandRelMargin;
        return !Rel32UpperHalfPoisoned(fwdLo, fwdHi) && !Rel32UpperHalfPoisoned(revLo, revHi);
    }

    /// <summary>Reports whether an island is safe for every site of a code page (Go: amd64IslandBaseSafeForPage).</summary>
    public static bool IslandBaseSafeForPage(ulong codePage, ulong islandBase)
    {
        codePage &= ~(ulong)(IslandBytes - 1);
        islandBase &= ~(ulong)(IslandBytes - 1);
        const long maxDist = IslandReach32 - (2 * IslandBytes) - IslandRelMargin;
        long d;
        if (islandBase >= codePage)
        {
            if (islandBase - codePage >= maxDist)
            {
                return false;
            }
            d = (long)(islandBase - codePage);
        }
        else
        {
            if (codePage - islandBase >= maxDist)
            {
                return false;
            }
            d = -(long)(codePage - islandBase);
        }
        const long span = IslandBytes + IslandRelMargin;
        return !Rel32UpperHalfPoisoned(d - span, d + span) && !Rel32UpperHalfPoisoned(-d - span, -d + span);
    }

    /// <summary>
    /// Reports whether patchedPage, its seams with before and after, or after
    /// still hold a raw kernel-entry byte pair (Go: hasRemainingKernelExit).
    /// </summary>
    public static bool HasRemainingKernelExit(ReadOnlySpan<byte> before, ReadOnlySpan<byte> patchedPage, ReadOnlySpan<byte> after)
    {
        if (patchedPage.Length == 0)
        {
            return false;
        }
        if (before.Length > 0 && IsRawKernelExitPair(before[^1], patchedPage[0]))
        {
            return true;
        }
        if (HasRawKernelExit(patchedPage))
        {
            return true;
        }
        if (after.Length > 0 && IsRawKernelExitPair(patchedPage[^1], after[0]))
        {
            return true;
        }
        return HasRawKernelExit(after);
    }

    /// <summary>
    /// Finds every raw kernel-entry pair overlapping patchedPage and resolves
    /// the outer instruction that covers it (Go: scanAMD64HiddenExits).
    /// When patchedPage is null, origPage serves both roles.
    /// </summary>
    public static List<Amd64HiddenExit> ScanHiddenExits(ReadOnlySpan<byte> before, ReadOnlySpan<byte> origPage, ReadOnlySpan<byte> after, byte[]? patchedPage)
    {
        var outList = new List<Amd64HiddenExit>();
        if (origPage.Length == 0)
        {
            return outList;
        }
        ReadOnlySpan<byte> patched = patchedPage is null ? origPage : patchedPage;
        if (!HasRemainingKernelExit(before, patched, after))
        {
            return outList;
        }

        int pageStart = before.Length;
        int pageEnd = pageStart + origPage.Length;
        byte[] origBuf = [.. before, .. origPage, .. after];

        byte CurByte(int bufPos, ReadOnlySpan<byte> p) =>
            bufPos >= pageStart && bufPos < pageEnd ? p[bufPos - pageStart] : origBuf[bufPos];

        var hits = new List<(int Pos, Amd64SiteKind Kind)>();
        int loPos = Math.Max(0, pageStart - 1);
        for (int pos = loPos; pos + 1 < origBuf.Length; pos++)
        {
            Amd64SiteKind kind = KernelExitKind(CurByte(pos, patched), CurByte(pos + 1, patched));
            if (kind != 0)
            {
                hits.Add((pos, kind));
            }
        }
        if (hits.Count == 0)
        {
            return outList;
        }

        var insnLens = new sbyte[pageEnd];
        var runs = new List<(int Skipped, List<(int Pos, byte Len)> Steps)>();
        int fewest = -1;
        int prevStart = -1;
        for (int k = 0; k < SweepCount; k++)
        {
            int start = Math.Min(k, pageStart);
            if (start == prevStart)
            {
                continue;
            }
            prevStart = start;
            int skipped = 0;
            var steps = new List<(int Pos, byte Len)>();
            for (int pos = start; pos < pageEnd;)
            {
                sbyte l = insnLens[pos];
                if (l == 0)
                {
                    DecodeError err = X86Decode.Decode(origBuf.AsSpan(pos), out Inst inst);
                    l = err != DecodeError.None || inst.Op == 0 || inst.Len == 0 ? (sbyte)-1 : (sbyte)inst.Len;
                    insnLens[pos] = l;
                }
                if (l < 0)
                {
                    skipped++;
                    pos++;
                    continue;
                }
                steps.Add((pos, (byte)l));
                pos += l;
            }
            runs.Add((skipped, steps));
            if (fewest < 0 || skipped < fewest)
            {
                fewest = skipped;
            }
        }

        bool IsStandaloneExit((int Pos, byte Len) st, int hitPos)
        {
            if (st.Len < 2 || st.Pos + st.Len != hitPos + 2)
            {
                return false;
            }
            for (int i = st.Pos; i < hitPos; i++)
            {
                if (!X86Decode.IsX86Prefix(origBuf[i]))
                {
                    return false;
                }
            }
            return true;
        }

        foreach (var h in hits)
        {
            int sweeps = 0;
            int standaloneVotes = 0;
            var outerOrder = new List<(int Off, int Len)>();
            var outerVotes = new Dictionary<(int Off, int Len), int>(2);
            foreach (var run in runs)
            {
                if (run.Skipped != fewest)
                {
                    continue;
                }
                sweeps++;
                // Binary search for the unique decoded step with st.Pos <= h.Pos.
                int lo = 0, hi = run.Steps.Count;
                while (lo < hi)
                {
                    int mid = (lo + hi) >>> 1;
                    if (run.Steps[mid].Pos > h.Pos)
                    {
                        hi = mid;
                    }
                    else
                    {
                        lo = mid + 1;
                    }
                }
                int idx = lo - 1;
                if (idx < 0)
                {
                    continue;
                }
                var st = run.Steps[idx];
                if (h.Pos >= st.Pos + st.Len)
                {
                    continue;
                }
                if (IsStandaloneExit(st, h.Pos))
                {
                    standaloneVotes++;
                    continue;
                }
                if (st.Pos < h.Pos)
                {
                    var key = (st.Pos - pageStart, (int)st.Len);
                    if (!outerVotes.TryGetValue(key, out int v))
                    {
                        outerOrder.Add(key);
                    }
                    outerVotes[key] = v + 1;
                }
            }
            var entry = new Amd64HiddenExit(h.Pos - pageStart, h.Kind);
            if (2 * standaloneVotes <= sweeps && outerOrder.Count > 0)
            {
                var best = outerOrder[0];
                int bestVotes = outerVotes[best];
                for (int i = 1; i < outerOrder.Count; i++)
                {
                    var k = outerOrder[i];
                    int v = outerVotes[k];
                    if (v > bestVotes || (v == bestVotes && k.Off > best.Off))
                    {
                        best = k;
                        bestVotes = v;
                    }
                }
                entry.HasOuter = true;
                entry.OuterOffset = best.Off;
                entry.OuterLen = best.Len;
            }
            bool touchesExit = entry.ExitOffset >= -1 && entry.ExitOffset < origPage.Length;
            bool touchesOuter = entry.HasOuter && entry.OuterOffset < origPage.Length && entry.OuterOffset + entry.OuterLen > 0;
            if (touchesExit || touchesOuter)
            {
                outList.Add(entry);
            }
        }
        return outList;
    }

    /// <summary>
    /// Installs single-byte INT3 traps in page for every hidden exit (Go:
    /// applyAMD64HiddenExits). It returns the added sites sorted by Offset
    /// and the tail offsets of the preceding block that must also trap.
    /// </summary>
    public static (List<Amd64Site> Added, List<ushort> PrevTail) ApplyHiddenExits(Span<byte> page, ReadOnlySpan<byte> origPage, IReadOnlyList<Amd64HiddenExit> hidden)
    {
        var prevTail = new List<ushort>();
        var added = new List<Amd64Site>();
        if (hidden.Count == 0)
        {
            return (added, prevTail);
        }
        var byOff = new Dictionary<int, Amd64Site>(2 * hidden.Count);
        int pageLen = page.Length;
        void AddPrev(int negOff)
        {
            if (pageLen + negOff < 0)
            {
                return;
            }
            ushort want = (ushort)(pageLen + negOff);
            if (!prevTail.Contains(want))
            {
                prevTail.Add(want);
            }
        }
        foreach (Amd64HiddenExit h in hidden)
        {
            if (h.HasOuter)
            {
                if (h.OuterOffset < 0)
                {
                    AddPrev(h.OuterOffset);
                }
                else if (h.OuterOffset < page.Length)
                {
                    if (!byOff.ContainsKey(h.OuterOffset) && page[h.OuterOffset] == origPage[h.OuterOffset])
                    {
                        page[h.OuterOffset] = INT3;
                        byOff[h.OuterOffset] = new Amd64Site(h.OuterOffset, h.OuterLen, Amd64SiteKind.GuardedInsn);
                    }
                }
            }
            if (h.ExitOffset < 0)
            {
                AddPrev(h.ExitOffset);
            }
            else if (h.ExitOffset < page.Length)
            {
                page[h.ExitOffset] = INT3;
                byOff[h.ExitOffset] = new Amd64Site(h.ExitOffset, 2, h.ExitKind);
            }
        }
        added.AddRange(byOff.Values);
        added.Sort(static (a, b) => a.Offset.CompareTo(b.Offset));
        return (added, prevTail);
    }

    /// <summary>
    /// The fault address that the Sentry reports for a GS access of size bytes
    /// at start that faulted in hardware at hw (Go: gsFaultAddr).
    /// </summary>
    public static ulong GsFaultAddr(ulong hw, ulong start, ulong size)
    {
        ulong next = (start | (GsFaultPage - 1)) + 1;
        if ((start & (GsFaultPage - 1)) + size > GsFaultPage && hw == next)
        {
            return hw;
        }
        return start;
    }

    /// <summary>The sites of a pre-window patch by page offset (Go: preWindowSites).</summary>
    public static Dictionary<ushort, SiteInfo> PreWindowSites(int start, ulong slotVA, ReadOnlySpan<byte> insn, Amd64Site s)
    {
        var sites = new Dictionary<ushort, SiteInfo>(insn.Length + 1)
        {
            [(ushort)start] = new SiteInfo(Amd64SiteKind.WinJumpBefore),
        };
        foreach (byte off in insn[1..])
        {
            sites[(ushort)(start + off)] = new SiteInfo(Amd64SiteKind.WinRelocated, Entry: slotVA + off);
        }
        sites[(ushort)s.Offset] = new SiteInfo(s.Kind, Reg: s.Reg, Wide: s.Wide, Length: (byte)s.Len, Entry: slotVA + (ulong)(long)(s.Offset - start));
        return sites;
    }
}
