// Replays tests/golden/ptalloc/ptalloc.txt, produced by
// oracle/golden_ptalloc.go: hvcommon.PTAllocator over a fake page pool,
// alone and under the amd64 page table walker.

using System.Globalization;
using Gvx.Interop;
using Gvx.Ring0.Pagetables;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Tests;

[Collection(Ring0Collection.Name)]
public sealed class PTAllocatorGoldenTests
{
    private sealed class Pool(int limit) : IPagePool
    {
        private readonly PinnedPageSlab _slab = new(4096);
        private ulong _next;
        public readonly SortedDictionary<ulong, (nint Host, object Owner)> Pages = [];
        public readonly List<ulong> Freed = [];

        public Exception? AllocPage(out nint page, out ulong gpa)
        {
            page = 0;
            gpa = 0;
            if (Pages.Count >= limit)
            {
                return new InvalidOperationException("pool exhausted");
            }
            gpa = 0x100000 + (_next * HV.PageSize4K);
            _next++;
            page = _slab.Allocate(out object owner);
            Pages[gpa] = (page, owner);
            return null;
        }

        public void FreePage(nint page, ulong gpa)
        {
            Assert.Equal(Pages[gpa].Host, page);
            Pages.Remove(gpa);
            Freed.Add(gpa);
        }

        public string Dump()
        {
            var o = new List<string>();
            foreach ((ulong g, (nint host, _)) in Pages)
            {
                for (int i = 0; i < 512; i++)
                {
                    ulong v = HostMemory.Ref<ulong>(host + (i * 8));
                    if (v != 0)
                    {
                        o.Add($"{g:x}[{i}]={v:x}");
                    }
                }
            }
            return string.Join(',', o);
        }
    }

    private static ulong X(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static long D(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static string Err(Exception? e) => e?.Message ?? "<nil>";

    private static string Recover(Func<string> f)
    {
        try
        {
            return f();
        }
        catch (InvalidOperationException e)
        {
            return e.Message.Contains("does not belong", StringComparison.Ordinal) ? "panic does not belong" : "panic " + e.Message;
        }
    }

    [Fact]
    public void MatchesGo()
    {
        Pool? pool = null;
        PTAllocator? a = null;
        PageTables? pt = null;
        var held = new List<PTEs>();
        PTEs foreign = PTEs.NewPinned();
        var opts = new MapOpts(AccessType.ReadWrite, false, true, default);
        int n = 0;
        foreach (string line in Golden.Lines("ptalloc", "ptalloc.txt"))
        {
            n++;
            string[] f = line.Split(' ');
            int arrow = line.IndexOf(" =>", StringComparison.Ordinal);
            string head = arrow >= 0 ? line[..arrow] : line;
            string got;
            switch (f[0])
            {
                case "pool":
                    pool = new Pool((int)D(f[1]));
                    a = HV.NewPTAllocator(pool);
                    held.Clear();
                    got = line;
                    break;
                case "reserve":
                {
                    Exception? err = a!.Reserve(D(f[1]));
                    got = $"{head} => {Err(err)} {a.Ready.Count}";
                    break;
                }
                case "new":
                {
                    int idx = (int)D(f[1]);
                    ulong v = X(f[2]);
                    got = $"{head} => " + Recover(() =>
                    {
                        PTEs p = a!.NewPTEs();
                        held.Add(p);
                        p[idx].V = v;
                        return $"{a.PhysicalFor(p):x} {a.Ready.Count}";
                    });
                    break;
                }
                case "free":
                {
                    int i = (int)D(f[1]);
                    a!.FreePTEs(held[i]);
                    held.RemoveAt(i);
                    got = $"{head} => {a.Quarantined()}";
                    break;
                }
                case "recycle":
                    a!.Recycle();
                    got = $"{head} => {a.Ready.Count} {a.Quarantined()} {pool!.Dump()}";
                    break;
                case "lookup" when pt is null:
                    got = $"{head} => " + Recover(() => $"{a!.PhysicalFor(a.LookupPTEs(X(f[1]))):x}");
                    break;
                case "foreign":
                    got = $"{head} => " + Recover(() => a!.PhysicalFor(foreign).ToString(CultureInfo.InvariantCulture));
                    break;
                case "reservemap":
                    got = $"{head} => {HV.ReserveForMap((ulong)D(f[1]))}";
                    break;
                case "dump":
                    got = $"{head} => {pool!.Dump()}";
                    break;
                case "drain":
                {
                    a!.Drain();
                    pool!.Freed.Sort();
                    got = $"drain => [{string.Join(' ', pool.Freed.Select(g => g.ToString("x", CultureInfo.InvariantCulture)))}] {pool.Pages.Count} {a.Ready.Count}";
                    break;
                }
                case "walker":
                    Pagetables.DisableLA57();
                    // Another test may have widened the global layout on an LA57 host;
                    // the oracle runs in a fresh process with 4-level paging.
                    Pagetables.ResetLayout();
                    pool = new Pool(64);
                    a = HV.NewPTAllocator(pool);
                    pt = PageTables.New(a);
                    got = $"walker {pt.CR3(false, 0):x}";
                    break;
                case "map":
                    got = $"{head} => {(pt!.Map(X(f[1]), X(f[2]), opts, X(f[3])) ? "true" : "false")}";
                    break;
                case "unmap":
                    got = $"{head} => {(pt!.Unmap(X(f[1]), X(f[2])) ? "true" : "false")}";
                    break;
                case "lookup":
                {
                    (Addr va, ulong ph, ulong sz, _) = pt.Lookup(X(f[1]), false);
                    got = $"{head} => {va.Value:x} {ph:x} {sz:x} {a!.Quarantined()}";
                    break;
                }
                case "wrecycle":
                    a!.Recycle();
                    got = line;
                    break;
                case "pages":
                    got = $"pages => {pool!.Dump()}";
                    break;
                default:
                    got = "<unknown>";
                    break;
            }
            Assert.True(line == got, $"line {n}\nwant: {line}\ngot:  {got}");
        }
    }
}
