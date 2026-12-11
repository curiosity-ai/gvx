// Replays tests/golden/hvregions/regions.txt, produced by
// oracle/golden_hvregions.go and oracle/hvrshadow/emit.go: RegionMap and
// RegionUser over a recording fake Stage2Backend and fake memmap.Files. Each
// "> op" line runs here too and must print the lines that follow it.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Tests;

public sealed partial class RegionMapGoldenTests
{
    private const ulong ArenaSize = 32 << 20;

    private static readonly Exception s_errClosed = new("test: closed");
    private static readonly Exception s_errExhausted = new("test: gpa exhausted");
    private static readonly Exception s_errRejected = new("test: rejected");
    private static readonly Exception s_errRefused = new("test: refused");
    private static readonly Exception s_errMap = new("test: map failed");
    private static readonly Exception s_errCopyMap = new("test: copy map failed");
    private static readonly Exception s_errUnmap = new("test: unmap failed");
    private static readonly Exception s_errAlloc = new("test: alloc failed");
    private static readonly Exception s_errFree = new("test: free failed");

    private class FakeFile(string name) : IFile
    {
        public string Name => name;

        public void IncRef(FileRange fr, uint memCgID) => throw new NotImplementedException();

        public void DecRef(FileRange fr) => throw new NotImplementedException();

        public virtual Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => throw new NotImplementedException();

        public MemoryType MemoryType() => throw new NotImplementedException();

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotImplementedException();

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotImplementedException();

        public Errno DataFD(FileRange fr, out long fd) => throw new NotImplementedException();

        public long FD() => throw new NotImplementedException();
    }

    private sealed class ImmFile(string name, bool imm) : FakeFile(name), IImmutableReadOnlyFile
    {
        public bool ImmutableReadOnly() => imm;
    }

    private sealed class ChunkFile(string name, Env env) : FakeFile(name), IChunkedFile
    {
        public readonly List<(ulong Off, ulong Len)> Chunks = [];

        public ulong TotalSize()
        {
            ulong n = 0;
            foreach ((_, ulong len) in Chunks)
            {
                n += len;
            }
            return n;
        }

        public override Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
        {
            bs = BlockSeq.FromSlice([.. Chunks.Select(c => Block.FromSafePointer(env.Arena.Address + (nint)c.Off, (int)c.Len))]);
            return Errno.NOERRNO;
        }
    }

    private sealed class Backend(Env env) : IStage2Backend
    {
        public ulong RefuseLo;
        public ulong RefuseHi;
        public bool RefuseFake;
        public string FailMap = "";
        public bool FailUnmap;
        public bool FailAlloc;
        public bool FailCopyMap;
        public bool FailFree;

        public Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable)
        {
            string name = env.HostName(host);
            Exception? err = null;
            if (name.StartsWith('c'))
            {
                if (FailCopyMap)
                {
                    err = s_errCopyMap;
                }
            }
            else if (name == FailMap)
            {
                err = s_errMap;
            }
            else if (name.StartsWith('a'))
            {
                ulong off = host - (ulong)env.Arena.Address;
                if (off >= RefuseLo && off < RefuseHi)
                {
                    err = s_errRefused;
                }
            }
            else if (RefuseFake)
            {
                err = s_errRefused;
            }
            env.P($"  map {name} {gpa:x} {size:x} {B(writable)} -> {ErrText(err)}");
            return err;
        }

        public Exception? UnmapGPA(ulong gpa, ulong size)
        {
            Exception? err = FailUnmap ? s_errUnmap : null;
            env.P($"  unmap {gpa:x} {size:x} -> {ErrText(err)}");
            return err;
        }

        public bool RefusedMemory(Exception err) => ErrorChain.Is(err, s_errRefused);

        public Exception? AllocCopy(ulong size, out HostBuffer? mem)
        {
            if (FailAlloc)
            {
                env.P($"  alloc {size:x} -> {s_errAlloc.Message}");
                mem = null;
                return s_errAlloc;
            }
            mem = HostBuffer.Allocate(size);
            env.Copies.Add(mem);
            env.P($"  alloc {size:x} -> c{env.Copies.Count - 1}");
            return null;
        }

        public Exception? FreeCopy(HostBuffer mem)
        {
            int id = env.CopyID(mem);
            env.Copies[id] = null;
            mem.Dispose();
            Exception? err = FailFree ? s_errFree : null;
            env.P($"  free c{id} -> {ErrText(err)}");
            return err;
        }
    }

    private static int B(bool b) => b ? 1 : 0;

    private static string ErrText(Exception? err) => err is null ? "ok" : err.Message.Replace('\n', '|');

    private static ulong X(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    [GeneratedRegex("0x[0-9a-f]+")]
    private static partial Regex HexRe();

    private sealed class Env : IDisposable
    {
        public readonly HostBuffer Arena = HostBuffer.Allocate(ArenaSize, 2 << 20);
        public readonly List<HostBuffer?> Copies = [];
        public readonly List<string> Out = [];
        public RegionMap M = null!;
        public Backend Be = null!;
        public Dictionary<string, FakeFile> Files = [];
        public RegionUser[] Users = [];

        public Env()
        {
            for (ulong i = 0; i < ArenaSize; i += 1 << 20)
            {
                Span<byte> s = Arena.Span(i, 1 << 20);
                for (int j = 0; j < s.Length; j++)
                {
                    ulong k = i + (ulong)j;
                    ulong v = k + ((k >> 12) * 31);
                    s[j] = (byte)((v % 251) + 1);
                }
            }
        }

        public void Dispose()
        {
            foreach (HostBuffer? c in Copies)
            {
                c?.Dispose();
            }
            Arena.Dispose();
        }

        public void P(string s) => Out.Add(s);

        public int CopyID(HostBuffer mem)
        {
            for (int i = 0; i < Copies.Count; i++)
            {
                if (ReferenceEquals(Copies[i], mem))
                {
                    return i;
                }
            }
            throw new InvalidOperationException("unknown copy");
        }

        public string HostName(ulong host)
        {
            ulong a = (ulong)Arena.Address;
            if (host >= a && host < a + ArenaSize)
            {
                return $"a{host - a:x}";
            }
            for (int i = 0; i < Copies.Count; i++)
            {
                if (Copies[i] is not { } c)
                {
                    continue;
                }
                ulong start = (ulong)c.Address;
                if (host >= start && host < start + c.Length)
                {
                    return host == start ? $"c{i}" : $"c{i}+{host - start:x}";
                }
            }
            return $"x{host:x}";
        }

        public string ErrLine(Exception err)
        {
            var isList = new List<string>();
            foreach ((string n, Exception e) in new[]
            {
                ("closed", s_errClosed), ("exhausted", s_errExhausted), ("rejected", s_errRejected), ("refused", s_errRefused),
                ("map", s_errMap), ("copymap", s_errCopyMap), ("unmap", s_errUnmap), ("alloc", s_errAlloc), ("free", s_errFree),
            })
            {
                if (ErrorChain.Is(err, e))
                {
                    isList.Add(n);
                }
            }
            string text = HexRe().Replace(ErrText(err), m =>
            {
                string n = HostName(X(m.Value[2..]));
                return n[0] != 'x' ? "{" + n + "}" : m.Value;
            });
            return $"err {text} [{string.Join(' ', isList)}]";
        }

        public FakeFile? File(string name)
        {
            if (name == "nil")
            {
                return null;
            }
            if (Files.TryGetValue(name, out FakeFile? f))
            {
                return f;
            }
            f = name[0] switch
            {
                't' => new FakeFile(name),
                'i' => new ImmFile(name, true),
                'm' => new ImmFile(name, false),
                'c' => new ChunkFile(name, this),
                _ => throw new InvalidOperationException(name),
            };
            Files[name] = f;
            return f;
        }

        public HostBlock[] Blocks(IEnumerable<string> args)
        {
            var o = new List<HostBlock>();
            foreach (string a in args)
            {
                string rest = a[1..];
                int colon = rest.IndexOf(':', StringComparison.Ordinal);
                string addrLen = colon < 0 ? rest : rest[..colon];
                int plus = addrLen.IndexOf('+', StringComparison.Ordinal);
                ulong addr = X(addrLen[..plus]), n = X(addrLen[(plus + 1)..]);
                if (a[0] == 'x')
                {
                    o.Add(new HostBlock(addr, n));
                    continue;
                }
                ulong sl = colon < 0 ? n : X(rest[(colon + 1)..]);
                o.Add(new HostBlock((ulong)Arena.Address + addr, n, sl));
            }
            return [.. o];
        }

        public BlockSeq Seq(IEnumerable<string> args)
        {
            var bs = new List<Block>();
            foreach (string a in args)
            {
                if (a == "e")
                {
                    bs.Add(default);
                    continue;
                }
                int plus = a.IndexOf('+', StringComparison.Ordinal);
                ulong addr = X(a[1..plus]), n = X(a[(plus + 1)..]);
                bs.Add(Block.FromSafePointer(Arena.Address + (nint)addr, (int)n));
            }
            return BlockSeq.FromSlice([.. bs]);
        }

        public RegionUser? User(string s) => s == "u-" ? null : Users[int.Parse(s[1..], CultureInfo.InvariantCulture)];

        private static string G(Region? r) => r is null ? "-" : r.GPA.ToString("x", CultureInfo.InvariantCulture);

        public static string Regions(List<Region>? rs) => "[" + string.Join(' ', (rs ?? []).Select(G)) + "]";

        public static string Runs(IEnumerable<GPARun>? runs) =>
            "[" + string.Join(' ', (runs ?? []).Select(r => $"{r.GPA:x}+{r.Size:x}@{G(r.RegionForTest)}")) + "]";

        private string Region(Region r)
        {
            string s = $"{r.GPA:x}:{HostName(r.Host)}+{r.Size:x}:w{B(r.WritableForTest)}:r{r.RefsForTest}:i{B(r.InIdleForTest)}";
            if (r.Copied is { } c)
            {
                var f = new StringBuilder();
                foreach (bool b in r.FilledForTest!)
                {
                    f.Append(b ? '1' : '0');
                }
                s += $":c{CopyID(c)}:{f}";
            }
            return s;
        }

        private string List(Region[] l) => "[" + string.Join(' ', l.Select(Region)) + "]";

        private void Owner(string name, OwnerSnapshot o) =>
            P($"O {name} p{B(o.Persistent)} c{B(o.CacheReadOnly)} ct={o.ChunkTotal:x} use={o.InUse} st{B(o.Stored)} rw={List(o.RW)} ro={List(o.RO)}");

        private static Region[] ByGPA(IEnumerable<Region> rs) => [.. rs.OrderBy(r => r.GPA)];

        public void Dump()
        {
            (GPAFreeSpan[] free, ulong next) = M.AllocatorStateForTest();
            string freeText = string.Join(' ', free.Select(s => $"{s.Start:x}-{s.End:x}"));
            string lru = string.Join(' ', M.IdleOrderForTest().Select(G));
            P($"S free=[{freeText}] next={next:x} count={M.RegionCount()} idle={M.IdleCopyBytes():x} lru=[{lru}] closed={B(M.ClosedForTest)}");
            (OwnerSnapshot[] stored, OwnerSnapshot[] unowned) = M.OwnersForTest();
            foreach (OwnerSnapshot o in stored.OrderBy(o => ((FakeFile)o.Key!).Name, StringComparer.Ordinal))
            {
                Owner(((FakeFile)o.Key!).Name, o);
            }
            foreach (OwnerSnapshot o in unowned)
            {
                Owner("nil", o);
            }
            for (int i = 0; i < Users.Length; i++)
            {
                RegionUser u = Users[i];
                if (u.SetForTest.Count == 0 && u.LastForTest is null && u.ExtentsForTest.Count == 0 && u.ExtCountsForTest.Count == 0)
                {
                    continue;
                }
                string set = string.Join(' ', ByGPA(u.SetForTest).Select(G));
                string ext = string.Join(' ', u.ExtentsForTest.Select(x => $"{x.Start:x}-{x.End:x}@{G(x.Region)}"));
                string cnt = string.Join(' ', ByGPA(u.ExtCountsForTest.Keys).Select(r => $"{G(r)}:{u.ExtCountsForTest[r]}"));
                P($"U{i} last={G(u.LastForTest)} set=[{set}] ext=[{ext}] cnt=[{cnt}]");
            }
        }

        private static ulong Fnv(ReadOnlySpan<byte> b)
        {
            ulong h = 14695981039346656037;
            foreach (byte c in b)
            {
                h ^= c;
                h *= 1099511628211;
            }
            return h;
        }

        public void Run(string op)
        {
            P("> " + op);
            string[] a = op.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            switch (a[0])
            {
                case "new":
                    {
                        var kv = a[1..].Select(f => f.Split('=', 2)).ToDictionary(p => p[0], p => p[1]);
                        bool errs = kv["errs"] == "1";
                        Be = new Backend(this);
                        M = new RegionMap(Be, new RegionMapConfig
                        {
                            Granule = X(kv["g"]),
                            Base = X(kv["base"]),
                            Limit = X(kv["limit"]),
                            SeparateReadOnly = kv["sep"] == "1",
                            MaxIdleCopyBytes = X(kv["idle"]),
                            LogPrefix = kv["prefix"] == "-" ? null : kv["prefix"],
                            ErrClosed = errs ? s_errClosed : null,
                            ErrExhausted = errs ? s_errExhausted : null,
                            ErrRejected = errs ? s_errRejected : null,
                        });
                        Files = [];
                        Users = [new(), new(), new(), new()];
                        break;
                    }
                case "be":
                    switch (a[1])
                    {
                        case "refuse":
                            Be.RefuseLo = X(a[2]);
                            Be.RefuseHi = X(a[3]);
                            break;
                        case "refusefake":
                            Be.RefuseFake = a[2] == "1";
                            break;
                        case "failmap":
                            Be.FailMap = a[2];
                            break;
                        case "failunmap":
                            Be.FailUnmap = a[2] == "1";
                            break;
                        case "failalloc":
                            Be.FailAlloc = a[2] == "1";
                            break;
                        case "failcopymap":
                            Be.FailCopyMap = a[2] == "1";
                            break;
                        case "failfree":
                            Be.FailFree = a[2] == "1";
                            break;
                        default:
                            throw new InvalidOperationException(op);
                    }
                    break;
                case "chunk":
                    ((ChunkFile)File(a[1])!).Chunks.Add((X(a[2]), X(a[3])));
                    break;
                case "resolve":
                case "resolveseq":
                    {
                        RegionUser? u = User(a[1]);
                        FakeFile? f = File(a[2]);
                        bool w = a[3] == "w";
                        List<GPARun>? runs;
                        Exception? err = a[0] == "resolve"
                            ? M.ResolveBlocks(u, f, Blocks(a[4..]), w, out runs)
                            : M.Resolve(u, f, Seq(a[4..]), w, out runs);
                        P(err is not null ? "= " + ErrLine(err) : $"= runs={Runs(runs)} reserve={HV.ReserveForRuns(runs!.ToArray())}");
                        break;
                    }
                case "pin":
                case "pinseq":
                    {
                        RegionUser u = User(a[1])!;
                        FakeFile? f = File(a[2]);
                        bool w = a[3] == "w";
                        ulong gva = X(a[4]);
                        List<GPARun>? runs;
                        Exception? err = a[0] == "pin"
                            ? M.ResolvePinnedBlocks(u, f, Blocks(a[5..]), w, out runs)
                            : M.ResolvePinned(u, f, Seq(a[5..]), w, out runs);
                        if (err is not null)
                        {
                            P("= " + ErrLine(err));
                            break;
                        }
                        GPARun[] arr = [.. runs!];
                        u.RecordRuns(gva, arr, out List<Region>? acq, out List<Region>? drop);
                        P($"= runs={Runs(arr)} acq={Regions(acq)} drop={Regions(drop)}");
                        M.FinishPin(arr, acq, drop);
                        break;
                    }
                case "clear":
                    {
                        List<Region>? dropped = User(a[1])!.ClearRange(X(a[2]), X(a[3]));
                        P($"= drop={Regions(dropped)}");
                        M.ReleaseRegions(dropped);
                        break;
                    }
                case "release":
                    M.Release(User(a[1])!);
                    break;
                case "evict":
                    M.EvictIdle();
                    break;
                case "markclosed":
                    M.MarkClosed();
                    break;
                case "freeafter":
                    M.FreeAfterDestroy();
                    break;
                case "close":
                    {
                        Exception? err = M.Close();
                        P(err is not null ? "= " + ErrLine(err) : "= ok");
                        break;
                    }
                case "alloc":
                    {
                        Exception? err = M.AllocGPAForTest(X(a[1]), out ulong gpa);
                        P(err is not null ? "= " + ErrLine(err) : $"= {gpa:x}");
                        break;
                    }
                case "freegpa":
                    M.FreeGPAForTest(X(a[1]), X(a[2]));
                    break;
                case "counts":
                    P($"= regions={M.RegionCount()} copies={M.CopyCount()} idle={M.IdleCopyBytes():x}");
                    break;
                case "regions":
                    {
                        var s = (M.RegionsOfForTest(File(a[1])) ?? []).Select(r =>
                            $"{r.GPA:x}:{HostName(r.Host)}+{r.Size:x}:{(r.Copied is { } c ? "c" + CopyID(c).ToString(CultureInfo.InvariantCulture) : "-")}");
                        P($"= [{string.Join(' ', s)}]");
                        break;
                    }
                case "hash":
                    {
                        var s = new List<string>();
                        for (int i = 0; i < Copies.Count; i++)
                        {
                            if (Copies[i] is { } c)
                            {
                                s.Add($"c{i}={Fnv(c.Span(0, (int)c.Length)):x}");
                            }
                        }
                        P($"= [{string.Join(' ', s)}]");
                        break;
                    }
                case "seq":
                    {
                        var s = HV.HostBlocksFromSeq(Seq(a[1..])).Select(b => $"{HostName(b.Addr)}+{b.Len:x}:{b.SliceLen:x}");
                        P($"= [{string.Join(' ', s)}]");
                        break;
                    }
                case "gparun":
                    {
                        var runs = new List<GPARun>();
                        foreach (string x in a[1..])
                        {
                            int plus = x.IndexOf('+', StringComparison.Ordinal);
                            HV.AppendGPARun(runs, X(x[..plus]), X(x[(plus + 1)..]));
                        }
                        P($"= {Runs(runs)} reserve={HV.ReserveForRuns(runs.ToArray())}");
                        break;
                    }
                default:
                    throw new InvalidOperationException(op);
            }
            Dump();
        }
    }

    [Fact]
    public void Replay()
    {
        using var env = new Env();
        string[] lines = Golden.Lines("hvregions", "regions.txt").ToArray();
        int i = 0;
        while (i < lines.Length)
        {
            Assert.StartsWith("> ", lines[i], StringComparison.Ordinal);
            int j = i + 1;
            while (j < lines.Length && !lines[j].StartsWith("> ", StringComparison.Ordinal))
            {
                j++;
            }
            env.Out.Clear();
            env.Run(lines[i][2..]);
            string[] want = lines[i..j];
            if (!want.SequenceEqual(env.Out))
            {
                Assert.Fail($"line {i + 1}:\nwant:\n{string.Join('\n', want)}\ngot:\n{string.Join('\n', env.Out)}");
            }
            i = j;
        }
    }
}
