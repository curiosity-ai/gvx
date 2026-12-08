// Replays tests/golden/pgallochost (oracle/golden_pgallochost.go): the host
// constants and the pure logic of the Windows and macOS backings of
// pkg/sentry/pgalloc (memory_file_windows.go, residency_windows.go, and
// memory_file_darwin.go), which the port compiles on every host.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;

#pragma warning disable CA1416 // Windows-only constants are read for comparison only.

namespace Gvx.Tests;

public sealed class PgallocHostGoldenTests
{
    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static string Lower(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    [Fact]
    public void ConstantsMatchGo()
    {
        // Go's winErrno table in internal/xsys/unix (gvx_memory_windows.go).
        var winErrno = new Dictionary<string, string>
        {
            ["ERROR_NOT_ENOUGH_MEMORY"] = "ENOMEM",
            ["ERROR_OUTOFMEMORY"] = "ENOMEM",
            ["ERROR_COMMITMENT_LIMIT"] = "ENOMEM",
            ["ERROR_WORKING_SET_QUOTA"] = "ENOMEM",
            ["ERROR_INVALID_PARAMETER"] = "EINVAL",
            ["ERROR_INVALID_ADDRESS"] = "EINVAL",
            ["ERROR_NEGATIVE_SEEK"] = "EINVAL",
            ["ERROR_ACCESS_DENIED"] = "EACCES",
            ["ERROR_INVALID_HANDLE"] = "EBADF",
            ["ERROR_FILE_NOT_FOUND"] = "ENOENT",
            ["ERROR_DISK_FULL"] = "ENOSPC",
            ["ERROR_USER_MAPPED_FILE"] = "EBUSY",
            ["ERROR_NOT_SUPPORTED"] = "ENOTSUP",
            ["ERROR_CALL_NOT_IMPLEMENTED"] = "ENOTSUP",
        };
        var port = new Dictionary<string, long>
        {
            ["darwin unix MADV_FREE"] = MemoryFile.DarwinMadvFree,
            ["darwin unix MADV_FREE_REUSABLE"] = MemoryFile.DarwinMadvFreeReusable,
            ["darwin unix MADV_ZERO"] = MemoryFile.DarwinMadvZero,
            ["darwin unix MADV_POPULATE_READ"] = MemoryFile.MadvPopulateRead,
            ["darwin unix MADV_POPULATE_WRITE"] = MemoryFile.MadvPopulateWrite,
            ["darwin unix MADV_HUGEPAGE"] = MemoryFile.MadvHugepage,
            ["darwin unix MADV_NOHUGEPAGE"] = MemoryFile.MadvNohugepage,
            ["darwin unix MINCORE_INCORE"] = MemoryFile.DarwinMincoreIncore,
            ["darwin unix MINCORE_MODIFIED"] = MemoryFile.DarwinMincoreModified,
            ["darwin unix MINCORE_MODIFIED_OTHER"] = MemoryFile.DarwinMincoreModifiedOther,
            ["darwin unix MINCORE_PAGED_OUT"] = MemoryFile.DarwinMincorePagedOut,
            ["darwin unix MAP_ANON"] = MemoryFile.DarwinMapAnon,
            ["darwin unix MAP_PRIVATE"] = MemoryFile.DarwinMapPrivate,
            ["darwin unix MAP_SHARED"] = MemoryFile.MapShared,
            ["darwin unix PROT_READ"] = MemoryFile.ProtRead,
            ["darwin unix PROT_WRITE"] = MemoryFile.ProtWrite,
            ["darwin unix EINVAL"] = Posix.DarwinEinval,
            ["darwin unix ENOTSUP"] = 45,
            ["darwin unix F_PUNCHHOLE"] = Posix.DarwinFPunchhole,
            ["darwin unix MincorePageSize"] = (long)HostArch.PageSize,
            ["darwin pgalloc darwinAnonCommitMask"] = MemoryFile.DarwinAnonCommitMask,
            ["windows pgalloc winSecReserve"] = Win32Mem.SecReserve,
            ["windows pgalloc winMemDecommit"] = Win32Mem.MemDecommit,
            ["windows pgalloc winMemReset"] = Win32Mem.MemReset,
            ["windows windows MEM_COMMIT"] = Win32Mem.MemCommit,
            ["windows windows MEM_RESERVE"] = Win32Mem.MemReserve,
            ["windows windows MEM_RELEASE"] = Win32Mem.MemRelease,
            ["windows windows PAGE_READWRITE"] = Win32Mem.PageReadwrite,
            ["windows windows FILE_MAP_WRITE"] = Win32Mem.FileMapWrite,
            ["windows windows FILE_MAP_READ"] = Win32Mem.FileMapRead,
            ["windows unix MADV_POPULATE_READ"] = MemoryFile.MadvPopulateRead,
            ["windows unix MADV_POPULATE_WRITE"] = MemoryFile.MadvPopulateWrite,
            ["windows unix MADV_HUGEPAGE"] = MemoryFile.MadvHugepage,
            ["windows unix MADV_NOHUGEPAGE"] = MemoryFile.MadvNohugepage,
        };
        var winUnix = new Dictionary<string, long>();
        var winCodes = new Dictionary<string, int>();
        int checkedN = 0;
        foreach (string line in Golden.Lines("pgallochost", "consts.txt"))
        {
            int sp = line.LastIndexOf(' ');
            string key = line[..sp];
            long v = long.Parse(line[(sp + 1)..], CultureInfo.InvariantCulture);
            if (key.StartsWith("windows unix E", StringComparison.Ordinal))
            {
                winUnix[key["windows unix ".Length..]] = v;
                continue;
            }
            if (key.StartsWith("windows windows ERROR_", StringComparison.Ordinal))
            {
                winCodes[key["windows windows ".Length..]] = (int)v;
                if (key.EndsWith("ERROR_INVALID_PARAMETER", StringComparison.Ordinal))
                {
                    Assert.Equal(Win32Mem.ErrorInvalidParameter, v);
                }
                continue;
            }
            Assert.True(port.TryGetValue(key, out long got), key);
            Assert.True(got == v, $"{key}: port {got}, Go {v}");
            checkedN++;
        }
        Assert.Equal(port.Count, checkedN);
        Assert.Equal(winErrno.Count, winCodes.Count);
        foreach ((string code, string errno) in winErrno)
        {
            Assert.Equal((Errno)winUnix[errno], MemoryFile.WinMemErrno(winCodes[code]));
        }
        // The Darwin errnos the backing compares come back as Linux values.
        Assert.Equal(Errno.EINVAL, Host.HostErrno.FromDarwin(Posix.DarwinEinval));
        Assert.Equal(Errno.EOPNOTSUPP, Host.HostErrno.FromDarwin(45));
    }

    [Fact]
    public void PureLogicMatchesGo()
    {
        const nint spanBase = 0x100000;
        int n = 0;
        foreach (string line in Golden.Lines("pgallochost", "shadow.txt"))
        {
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            if (sep < 0)
            {
                continue;
            }
            string[] a = line[..sep].Split(' ');
            string want = line[(sep + 4)..];
            string got;
            switch (a[0])
            {
                case "walign":
                {
                    bool ok = MemoryFile.AlignSmallAllocRange(new FileRange(U(a[1]), U(a[2])), U(a[3]), (Direction)U(a[4]), HostArch.PageSize, out FileRange fr);
                    got = $"{(ok ? "true" : "false")} {fr.Start} {fr.End}";
                    break;
                }
                case "span":
                {
                    nint start = spanBase + I(a[1]);
                    ulong len = U(a[2]);
                    (nint aS, nuint aL) = MemoryFile.AlignedHostPageSpan(start, len, 4096);
                    (nint oS, nuint oL) = MemoryFile.OutwardHostPageSpan(start, len, 4096);
                    long aRel = aL != 0 ? aS - spanBase : aS;
                    long oRel = oL != 0 || oS != 0 ? oS - spanBase : oS;
                    got = $"{aRel} {aL} {oRel} {oL}";
                    break;
                }
                case "normalize":
                {
                    byte[] b = Hex(a[1]);
                    MemoryFile.NormalizeDarwinResidentBuf(b);
                    got = Lower(b);
                    break;
                }
                case "zero":
                    got = Zero(I(a[1]), I(a[2]), a[3] == "true", a[4]);
                    break;
                case "expand":
                    got = Expand(I(a[1]), I(a[2]), I(a[3]));
                    break;
                default:
                    continue;
            }
            if (got != want)
            {
                Assert.Fail($"{line[..sep]}\n got: {got}\nwant: {want}");
            }
            n++;
        }
        Assert.Equal(300 + 300 + 8 + 40 + 200, n);
    }

    private static string Zero(int hp, int n, bool fail, string statuses)
    {
        const nint zbase = 0x40000000;
        byte[] st;
        if (statuses == "formula")
        {
            byte[] vals = [0, 1, 2, 3, 0x4, 0x20, 0x21, 0x80, 0x81, 0x83];
            st = new byte[(n + 4095) / 4096];
            for (int j = 0; j < st.Length; j++)
            {
                st[j] = vals[(j / 4) % vals.Length];
            }
        }
        else
        {
            st = Hex(statuses);
        }
        byte[] bs = new byte[n];
        Array.Fill(bs, (byte)0xff);
        MemoryFile.ZeroResidentHostPages(bs, zbase, hp, (addr, len, vec) =>
        {
            if (fail)
            {
                return -1;
            }
            int off = (int)((addr - zbase) / 4096);
            st.AsSpan(off, vec.Length).CopyTo(vec);
            return 0;
        });
        var zm = new StringBuilder();
        for (int p = 0; p < n; p += 4096)
        {
            ReadOnlySpan<byte> pg = bs.AsSpan(p, Math.Min(4096, n - p));
            zm.Append(pg.IndexOfAnyExcept((byte)0) < 0 ? 'z' : pg.IndexOfAnyExcept((byte)0xff) < 0 ? 'f' : 'm');
        }
        string text = zm.ToString();
        if (statuses == "formula")
        {
            ulong h = 14695981039346656037UL;
            foreach (char c in text)
            {
                h ^= c;
                h *= 1099511628211UL;
            }
            text = $"fnv:{h:x}:{text.Count(c => c == 'z')}";
        }
        return text;
    }

    private static string Expand(int hp, int off, int n)
    {
        const nint mbase = 0x2000000;
        byte[] buf = new byte[(n + 4095) / 4096];
        string calls = "";
        int r = MemoryFile.MincoreExpandHostPages(mbase + off, (ulong)n, buf, hp, (b, span, vec) =>
        {
            calls = $"{b - mbase} {span} {vec.Length}";
            for (int j = 0; j < vec.Length; j++)
            {
                vec[j] = (byte)((((int)(b - mbase) / hp) + j) * 7 + 3);
            }
            return 0;
        });
        string res = r == 0 ? "ok" : $"errno {-r}";
        return $"{res} [{calls}] {Lower(buf)}";
    }

    [Fact]
    public void ResidencyScenariosMatchGo()
    {
        if (!OperatingSystem.IsLinux() || Environment.SystemPageSize != 4096)
        {
            return;
        }
        string[] lines = Golden.Lines("pgallochost", "shadow.txt");
        MemoryFile? f = null;
        MemoryLocked? acct = null;
        ulong pg = HostArch.PageSize;
        var observers = new Dictionary<int, Action>();
        var obsLog = new List<string>();
        int n = 0;
        try
        {
            for (int li = 0; li < lines.Length; li++)
            {
                string line = lines[li];
                if (line.StartsWith("new ", StringComparison.Ordinal))
                {
                    f?.Destroy();
                    acct = MemoryLocked.NewMemoryLocked();
                    f = PgallocGoldenTests.NewFile(false, acct);
                    observers.Clear();
                    continue;
                }
                if (f is null)
                {
                    continue;
                }
                int sep = line.IndexOf(" => ", StringComparison.Ordinal);
                string want = line[(sep + 4)..];
                string[] a = line[..sep].Split(' ');
                string res = "ok";
                obsLog.Clear();
                switch (a[0])
                {
                    case "alloc":
                    {
                        var opts = new AllocOpts
                        {
                            Kind = (MemoryKind)U(a[2]),
                            MemCgID = (uint)U(a[3]),
                            Mode = (AllocationMode)U(a[4]),
                            Dir = (Direction)U(a[5]),
                        };
                        Errno e = f.Allocate(U(a[1]), opts, out FileRange fr);
                        res = e == Errno.NOERRNO ? fr.ToString() : "err " + e.Message();
                        break;
                    }
                    case "decref":
                        f.DecRef(new FileRange(U(a[1]), U(a[2])));
                        Assert.Equal(Errno.NOERRNO, f.WaitReleaserIdle(TestContext.Current.CancellationToken));
                        break;
                    case "decommit":
                        f.Decommit(new FileRange(U(a[1]), U(a[2])));
                        break;
                    case "uncommitted":
                    {
                        List<FileRange> rs = f.UncommittedRanges(new FileRange(U(a[1]), U(a[2])), out ulong seq);
                        res = $"{seq} [{string.Join(" ", rs)}]";
                        break;
                    }
                    case "mark":
                        f.MarkCommittedPages(new FileRange(U(a[1]), U(a[2])), Hex(a[3]), U(a[4]));
                        break;
                    case "observe":
                    {
                        int id = I(a[1]);
                        ulong mod = U(a[2]);
                        observers[id] = f.ObserveResidency((fr, resident) =>
                        {
                            int zeros = 0;
                            for (int j = 0; j < resident.Length; j++)
                            {
                                if ((resident[j] & 1) == 0)
                                {
                                    zeros++;
                                }
                                if ((fr.Start / pg + (ulong)j) % mod == 0)
                                {
                                    resident[j] |= 1;
                                }
                            }
                            obsLog.Add($"  obs {id} {fr.Start} {fr.End} {resident.Length} {zeros}");
                        });
                        break;
                    }
                    case "stop":
                        if (a[1] != "none")
                        {
                            int id = I(a[1]);
                            observers[id]();
                            // A second call of a stop function does nothing.
                            observers[id]();
                        }
                        break;
                    case "scan":
                    {
                        Errno e = f.UpdateUsage([0, 1, 2]);
                        if (e != Errno.NOERRNO)
                        {
                            res = "err " + e.Message();
                            break;
                        }
                        f.TotalUsage(out ulong total);
                        f.UnaccountedUsage(out ulong unacct);
                        res = $"{total} {unacct}";
                        break;
                    }
                    case "dump":
                        break;
                    default:
                        throw new FormatException(a[0]);
                }
                AllocationStats st = f.AllocationStats();
                string got = $"{res} ; {PgallocGoldenTests.Acct(acct!)} ; {st.AllocatedBytes} {st.PendingReleaseBytes} {f.TotalSize()}";
                if (got != want)
                {
                    Assert.Fail($"line {li + 1}: {line[..sep]}\n got: {got}\nwant: {want}");
                }
                foreach (string l in obsLog)
                {
                    Assert.Equal(lines[++li], l);
                }
                Assert.False(li + 1 < lines.Length && lines[li + 1].StartsWith("  obs ", StringComparison.Ordinal), $"line {li + 2}: missing observer call");
                if (a[0] == "dump")
                {
                    var sb = new StringBuilder();
                    while (lines[++li] != "end")
                    {
                        sb.Append(lines[li]).Append('\n');
                    }
                    Assert.Equal(sb.ToString(), f.ToString());
                }
                n++;
            }
        }
        finally
        {
            f?.Destroy();
        }
        Assert.Equal(700, n);
    }
    /// <summary>
    /// The residency paths that the Windows systrap engine calls on every
    /// scan allocate nothing once the pages are known: MarkCommittedPages over
    /// committed pages and the observer pass of a scan.
    /// </summary>
    [Fact]
    public void ResidencyMarkingDoesNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var acct = MemoryLocked.NewMemoryLocked();
        MemoryFile f = PgallocGoldenTests.NewFile(false, acct);
        try
        {
            Assert.Equal(Errno.NOERRNO, f.Allocate(64 * HostArch.PageSize, new AllocOpts { Kind = MemoryKind.Anonymous }, out FileRange fr));
            byte[] resident = new byte[64];
            Array.Fill(resident, (byte)1);
            List<FileRange> rs = f.UncommittedRanges(fr, out ulong seq);
            Assert.Single(rs);
            f.MarkCommittedPages(fr, resident, seq);
            Assert.Empty(f.UncommittedRanges(fr, out _));
            long allocated = Alloc.Min(() =>
            {
                for (int i = 0; i < 1000; i++)
                {
                    f.MarkCommittedPages(fr, resident, seq);
                }
            });
            Assert.Equal(0, allocated);
            f.DecRef(fr);
        }
        finally
        {
            f.Destroy();
        }
    }

    private static Span<byte> Bytes(MemoryFile f, FileRange fr)
    {
        Assert.Equal(Errno.NOERRNO, f.MapInternal(fr, AccessType.ReadWrite, out Gvx.Safemem.BlockSeq bs));
        Assert.Equal(1, bs.NumBlocks());
        return bs.Head().ToSpan();
    }

    private static string ErrText(Errno e) => e == Errno.NOERRNO ? "ok" : $"errno {(int)e}";

    private static MemoryFile NewHostFile(MemoryFileOpts opts)
    {
        MemoryFile? f;
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            Assert.Equal(Errno.NOERRNO, MemoryFile.NewDefaultMemoryFile(opts, out f));
            return f!;
        }
        Assert.Equal(Errno.NOERRNO, Gvx.Memutil.Memutil.CreateMemFD("hostgolden-pgalloc", 0, out long fd));
        opts.DisableIMAWorkAround = true;
        Assert.Equal(Errno.NOERRNO, MemoryFile.NewMemoryFile(fd, opts, out f));
        return f!;
    }

    /// <summary>
    /// Replays the pgalloc step of oracle/hostgolden: the default memory file
    /// of the host (memfd, macOS anonymous memory, or Windows VirtualAlloc and
    /// pagefile sections) and the shared page helpers.
    /// </summary>
    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void HostBackingMatchesGo()
    {
        string[] golden = HostGolden.Lines("pgalloc");
        var lines = new List<string>();
        var acct = MemoryLocked.NewMemoryLocked();
        MemoryFile f = NewHostFile(new MemoryFileOpts { DelayedEviction = DelayedEvictionType.DelayedEvictionManual, Accounting = acct });
        ulong pg = HostArch.PageSize;
        var frs = new List<FileRange>();
        AllocationMode[] modes = [AllocationMode.AllocateUncommitted, AllocationMode.AllocateCallerIndirectCommit, AllocationMode.AllocateAndCommit, AllocationMode.AllocateAndWritePopulate];
        for (int i = 0; i < modes.Length; i++)
        {
            Assert.Equal(Errno.NOERRNO, f.Allocate(16 * pg, new AllocOpts { Kind = MemoryKind.Anonymous, Mode = modes[i] }, out FileRange fr));
            frs.Add(fr);
            Span<byte> b = Bytes(f, fr);
            bool zero = b.IndexOfAnyExcept((byte)0) < 0;
            for (int j = 0; j < b.Length; j++)
            {
                b[j] = (byte)(j * 13 + i + 1);
            }
            bool same = true;
            for (int j = 0; j < b.Length; j++)
            {
                same &= b[j] == (byte)(j * 13 + i + 1);
            }
            lines.Add($"alloc {(long)modes[i]} {fr} zero={B(zero)} written={B(same)}");
        }
        var dfr = new FileRange(frs[2].Start + (4 * pg), frs[2].Start + (8 * pg));
        f.Decommit(dfr);
        {
            Span<byte> b = Bytes(f, frs[2]);
            bool zeroMid = true, keptRest = true;
            for (int j = 0; j < b.Length; j++)
            {
                if ((ulong)j >= 4 * pg && (ulong)j < 8 * pg)
                {
                    zeroMid &= b[j] == 0;
                }
                else
                {
                    keptRest &= b[j] == (byte)(j * 13 + 3);
                }
            }
            lines.Add($"decommit {dfr} zero={B(zeroMid)} kept={B(keptRest)}");
        }
        f.DecRef(frs[0]);
        Assert.Equal(Errno.NOERRNO, f.WaitReleaserIdle(TestContext.Current.CancellationToken));
        AllocationStats st = f.AllocationStats();
        lines.Add($"decref {frs[0]} stats={st.AllocatedBytes} {st.PendingReleaseBytes}");
        foreach (AllocationMode mode in new[] { AllocationMode.AllocateAndCommit, AllocationMode.AllocateUncommitted })
        {
            Assert.Equal(Errno.NOERRNO, f.Allocate(8 * pg, new AllocOpts { Kind = MemoryKind.Anonymous, Mode = mode }, out FileRange fr));
            lines.Add($"realloc {(long)mode} {fr} zero={B(Bytes(f, fr).IndexOfAnyExcept((byte)0) < 0)}");
        }
        lines.Add($"update {ErrText(f.UpdateUsage(null))}");
        Errno terr = f.TotalUsage(out ulong total);
        lines.Add($"total {ErrText(terr)} nonzero={B(total != 0)}");
        st = f.AllocationStats();
        lines.Add($"stats {st.AllocatedBytes} {st.PendingReleaseBytes} size={f.TotalSize()}");
        f.Destroy();
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            lines.AddRange(SharedPages());
        }
        else
        {
            lines.Add("shared none");
        }
        if (OperatingSystem.IsWindows())
        {
            lines.AddRange(ChunkSections());
        }
        else
        {
            lines.Add("chunksection none");
        }
        Assert.Equal(golden, lines);
    }

    private static string B(bool b) => b ? "true" : "false";

    private static List<string> SharedPages()
    {
        var lines = new List<string>();
        lines.Add($"shared alloc0 {ErrText(MemoryFile.AllocateSharedPages(0, out _))}");
        Assert.Equal(Errno.NOERRNO, MemoryFile.AllocateSharedPages((3 * 4096) + 5, out Gvx.Memutil.HostSlice region));
        Span<byte> r = region.Span;
        for (int i = 0; i < r.Length; i++)
        {
            r[i] = (byte)(i * 7 + 1);
        }
        Gvx.Memutil.HostSlice view = MemoryFile.RemapSharedPages(region);
        Span<byte> v = view.Span;
        lines.Add($"shared len={region.Length} view={B(view.Length == region.Length && v[5000] == r[5000])}");
        lines.Add($"shared decommit {ErrText(MemoryFile.DecommitSharedPages(region.Address + 4096, 4096))}");
        bool zero = true, kept = true;
        for (int i = 0; i < r.Length; i++)
        {
            if (i is >= 4096 and < 8192)
            {
                zero &= r[i] == 0 && v[i] == 0;
            }
            else
            {
                kept &= r[i] == (byte)(i * 7 + 1);
            }
        }
        lines.Add($"shared zero={B(zero)} kept={B(kept)}");
        lines.Add($"shared decommit-empty {ErrText(MemoryFile.DecommitSharedPages(0, 0))}");
        MemoryFile.ReleaseSharedPages(region);
        lines.Add("shared release ok");
        return lines;
    }

    private static List<string> ChunkSections()
    {
        var lines = new List<string>();
        Assert.Equal(Errno.NOERRNO, MemoryFile.NewDefaultMemoryFile(new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            Accounting = MemoryLocked.NewMemoryLocked(),
            SharedSection = true,
        }, out MemoryFile? f));
        try
        {
            Assert.Equal(Errno.NOERRNO, f!.Allocate(4 * HostArch.PageSize, new AllocOpts { Kind = MemoryKind.Anonymous, Mode = AllocationMode.AllocateAndCommit }, out FileRange fr));
            Span<byte> b = Bytes(f, fr);
            for (int i = 0; i < b.Length; i++)
            {
                b[i] = (byte)(i + 9);
            }
            bool ok = f.ChunkSection(fr.Start, out nint sec, out ulong start, out ulong length, out ulong id);
            bool beyond = f.ChunkSection(1UL << 40, out _, out _, out _, out _);
            lines.Add($"chunksection {fr} {B(ok)} {B(sec != 0)} {start} {length} {B(id != 0)} {B(beyond)}");
            f.Decommit(fr);
            lines.Add($"chunksection decommit zero={B(b.IndexOfAnyExcept((byte)0) < 0)}");
        }
        finally
        {
            f!.Destroy();
        }
        return lines;
    }
}
