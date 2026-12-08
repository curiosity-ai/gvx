using System.Globalization;
using System.Text;
using A64 = Gvx.Ring0.Pagetables.Amd64;
using R64 = Gvx.Ring0.Pagetables.Arm64;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/pagetables (pkg/ring0/pagetables, both
/// architectures). The tests share the packages' static layout state, so
/// they live in one class and run one at a time.
/// </summary>
[Collection(Ring0Collection.Name)]
public sealed class PagetablesGoldenTests
{
    private static ulong H(string s) => ulong.Parse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string X(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    private static string[] Lines(string arch) =>
        Encoding.UTF8.GetString(Golden.Gunzip("pagetables", arch + ".txt.gz")).Split('\n')[..^1];

    private static AccessType Access(int v) => new((v & 1) != 0, (v & 2) != 0, (v & 4) != 0);

    private static int Enc(AccessType a, bool g, bool u, MemoryType mt) =>
        (a.Read ? 1 : 0) | (a.Write ? 2 : 0) | (a.Execute ? 4 : 0) | (g ? 8 : 0) | (u ? 16 : 0) | ((int)mt << 5);

    private static string Catch(Func<string> f)
    {
        try
        {
            return f();
        }
        catch (InvalidOperationException e)
        {
            return "panic " + e.Message;
        }
    }

    private static int B(bool b) => b ? 1 : 0;

    /// <summary>The C# twin of ptDumpTable in oracle/ptshadow/emit_common.go.</summary>
    private static void DumpTable(List<string> w, ReadOnlySpan<ulong> entries, string path, int depth, int levels, Func<ulong, bool> leaf, Func<ulong, ulong[]> child, Func<ulong, bool> valid, Func<ulong, ulong> address)
    {
        bool Recurse(ulong e) => valid(e) && depth < levels - 1 && !leaf(e);
        for (int i = 0; i < entries.Length; i++)
        {
            ulong e = entries[i];
            if (e == 0)
            {
                continue;
            }
            string p = path.Length == 0 ? i.ToString(CultureInfo.InvariantCulture) : path + "." + i.ToString(CultureInfo.InvariantCulture);
            if (Recurse(e))
            {
                w.Add($"d {p} {X(e)}");
                DumpTable(w, child(address(e)), p, depth + 1, levels, leaf, child, valid, address);
                continue;
            }
            int j = i + 1;
            ulong step = 0;
            if (j < entries.Length && entries[j] != 0 && !Recurse(entries[j]))
            {
                step = entries[j] - e;
                while (j < entries.Length && entries[j] != 0 && !Recurse(entries[j]) && entries[j] - entries[j - 1] == step)
                {
                    j++;
                }
            }
            w.Add(j - i == 1 ? $"d {p} {X(e)}" : $"r {p} {X(e)} {j - i} {X(step)}");
            i = j - 1;
        }
    }

    private static ulong[] Raw(Span<A64.PTE> s)
    {
        var r = new ulong[s.Length];
        for (int i = 0; i < s.Length; i++)
        {
            r[i] = s[i].Value;
        }
        return r;
    }

    private static ulong[] Raw(Span<R64.PTE> s)
    {
        var r = new ulong[s.Length];
        for (int i = 0; i < s.Length; i++)
        {
            r[i] = s[i].Value;
        }
        return r;
    }

    private static void Compare(string[] want, List<string> got)
    {
        for (int i = 0; i < Math.Min(want.Length, got.Count); i++)
        {
            Assert.True(want[i] == got[i], $"line {i + 1}: want {want[i]}\n got {got[i]}");
        }
        Assert.Equal(want.Length, got.Count);
    }

    [Fact]
    public void Amd64MatchesGo()
    {
        string[] want = Lines("amd64");
        var got = new List<string>();
        A64.RuntimeAllocator a = null!;
        var tables = new List<A64.PageTables>();
        A64.PCIDs? pcids = null;
        var pcidTables = new List<A64.PageTables>();
        try
        {
            for (int li = 0; li < want.Length; li++)
            {
                string line = want[li];
                string[] f = line.Split(' ');
                switch (f[0])
                {
                    case "d":
                    case "r":
                    case "end":
                        continue;
                    case "config":
                        A64.Pagetables.ResetLayout();
                        A64.Pagetables.La57Enabled = f[1] == "5level";
                        A64.Pagetables.ForceLA57 = f[1] == "5level";
                        if (f[1] == "pcids")
                        {
                            a = new A64.RuntimeAllocator(new Ring0.Pagetables.PteAddressSpace<A64.PTEs>());
                            pcids = A64.PCIDs.New(3, 5);
                            for (int i = 0; i < 6; i++)
                            {
                                pcidTables.Add(A64.PageTables.New(a));
                            }
                        }
                        got.Add(line);
                        break;
                    case "reset":
                        a = new A64.RuntimeAllocator(new Ring0.Pagetables.PteAddressSpace<A64.PTEs>());
                        tables.Clear();
                        got.Add(line);
                        break;
                    case "new":
                        {
                            A64.PageTables pt = f[2] == "upper"
                                ? A64.PageTables.NewWithUpper(a, tables[int.Parse(f[3])], H(f[4]))
                                : A64.PageTables.New(a);
                            tables.Add(pt);
                            got.Add(f[2] == "upper" ? $"new {f[1]} upper {f[3]} {f[4]} = {X(pt.RootPhysicalAddress)}" : $"new {f[1]} = {X(pt.RootPhysicalAddress)}");
                            break;
                        }
                    case "map":
                        {
                            A64.PageTables pt = tables[int.Parse(f[1])];
                            int o = int.Parse(f[4]);
                            var opts = new A64.MapOpts(Access(o), (o & 8) != 0, (o & 16) != 0, (MemoryType)(o >> 5));
                            string res = Catch(() => B(pt.Map(H(f[2]), H(f[3]), opts, H(f[5]))).ToString(CultureInfo.InvariantCulture));
                            got.Add($"map {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} = {res}");
                            break;
                        }
                    case "unmap":
                        {
                            A64.PageTables pt = tables[int.Parse(f[1])];
                            string res = Catch(() => B(pt.Unmap(H(f[2]), H(f[3]))).ToString(CultureInfo.InvariantCulture));
                            got.Add($"unmap {f[1]} {f[2]} {f[3]} = {res}");
                            break;
                        }
                    case "lookup":
                        {
                            A64.PageTables pt = tables[int.Parse(f[1])];
                            string res = Catch(() =>
                            {
                                var (v, p, s, o) = pt.Lookup(H(f[2]), f[3] == "1");
                                return $"{X(v.Value)} {X(p)} {X(s)} {Enc(o.AccessType, o.Global, o.User, o.MemoryType)}";
                            });
                            got.Add($"lookup {f[1]} {f[2]} {f[3]} = {res}");
                            break;
                        }
                    case "empty":
                        {
                            A64.PageTables pt = tables[int.Parse(f[1])];
                            string res = Catch(() => B(pt.IsEmpty(H(f[2]), H(f[3]))).ToString(CultureInfo.InvariantCulture));
                            got.Add($"empty {f[1]} {f[2]} {f[3]} = {res}");
                            break;
                        }
                    case "recycle":
                        a.Recycle();
                        got.Add(line);
                        break;
                    case "alloc":
                        got.Add($"alloc = {a.Space.Count} {a.PoolCount} {a.FreedCount}");
                        break;
                    case "ro":
                        tables[int.Parse(f[1])].MarkReadOnlyShared();
                        got.Add(line);
                        break;
                    case "cr3":
                        got.Add($"cr3 {f[1]} {f[2]} {f[3]} = {X(tables[int.Parse(f[1])].CR3(f[2] == "1", ushort.Parse(f[3])))}");
                        break;
                    case "dump":
                        {
                            A64.PageTables pt = tables[int.Parse(f[1])];
                            got.Add(line);
                            A64.RuntimeAllocator al = a;
                            DumpTable(got, Raw(pt.Root.AsSpan()), "", 0, pt.LargeAddresses ? 5 : 4,
                                e => (e & 0x80) != 0, p => Raw(al.LookupPTEs(p).AsSpan()),
                                e => (e & 1) != 0, e => e & ~(0xfffUL | (1UL << 63)));
                            got.Add("end");
                            break;
                        }
                    case "newpcids":
                        got.Add($"newpcids {f[1]} {f[2]} = {B(A64.PCIDs.New(ushort.Parse(f[1]), ushort.Parse(f[2])) is not null)}");
                        break;
                    case "drop":
                        pcids!.Drop(pcidTables[int.Parse(f[1])]);
                        got.Add(line);
                        break;
                    case "assign":
                        {
                            (ushort pcid, bool flush) = pcids!.Assign(pcidTables[int.Parse(f[1])]);
                            got.Add($"assign {f[1]} = {pcid} {B(flush)}");
                            break;
                        }
                    default:
                        throw new InvalidDataException(line);
                }
            }
        }
        finally
        {
            A64.Pagetables.ResetLayout();
            A64.Pagetables.La57Enabled = true;
            A64.Pagetables.ForceLA57 = null;
        }
        Compare(want, got);
    }

    [Fact]
    public void Arm64MatchesGo()
    {
        string[] want = Lines("arm64");
        var got = new List<string>();
        R64.RuntimeAllocator a = null!;
        var tables = new List<R64.PageTables>();
        try
        {
            foreach (string line in want)
            {
                string[] f = line.Split(' ');
                switch (f[0])
                {
                    case "d":
                    case "r":
                    case "end":
                    case "lower":
                    case "upper":
                        continue;
                    case "config":
                        R64.Pagetables.SetGranule(f[1] == "64k" ? R64.Granule.Granule64K : R64.Granule.Granule4K);
                        got.Add(line);
                        break;
                    case "reset":
                        a = new R64.RuntimeAllocator(new Ring0.Pagetables.PteAddressSpace<R64.PTEs>());
                        tables.Clear();
                        got.Add(line);
                        break;
                    case "new":
                        {
                            R64.PageTables pt = f[2] == "upper"
                                ? R64.PageTables.NewWithUpper(a, tables[int.Parse(f[3])], H(f[4]))
                                : R64.PageTables.New(a);
                            tables.Add(pt);
                            got.Add(f[2] == "upper" ? $"new {f[1]} upper {f[3]} {f[4]} = {X(pt.RootPhysicalAddress)}" : $"new {f[1]} = {X(pt.RootPhysicalAddress)}");
                            break;
                        }
                    case "map":
                        {
                            R64.PageTables pt = tables[int.Parse(f[1])];
                            int o = int.Parse(f[4]);
                            var opts = new R64.MapOpts(Access(o), (o & 8) != 0, (o & 16) != 0, (MemoryType)(o >> 5));
                            string res = Catch(() => B(pt.Map(H(f[2]), H(f[3]), opts, H(f[5]))).ToString(CultureInfo.InvariantCulture));
                            got.Add($"map {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} = {res}");
                            break;
                        }
                    case "unmap":
                        {
                            R64.PageTables pt = tables[int.Parse(f[1])];
                            string res = Catch(() => B(pt.Unmap(H(f[2]), H(f[3]))).ToString(CultureInfo.InvariantCulture));
                            got.Add($"unmap {f[1]} {f[2]} {f[3]} = {res}");
                            break;
                        }
                    case "lookup":
                        {
                            R64.PageTables pt = tables[int.Parse(f[1])];
                            string res = Catch(() =>
                            {
                                var (v, p, s, o) = pt.Lookup(H(f[2]), f[3] == "1");
                                return $"{X(v.Value)} {X(p)} {X(s)} {Enc(o.AccessType, o.Global, o.User, o.MemoryType)}";
                            });
                            got.Add($"lookup {f[1]} {f[2]} {f[3]} = {res}");
                            break;
                        }
                    case "empty":
                        {
                            R64.PageTables pt = tables[int.Parse(f[1])];
                            string res = Catch(() => B(pt.IsEmpty(H(f[2]), H(f[3]))).ToString(CultureInfo.InvariantCulture));
                            got.Add($"empty {f[1]} {f[2]} {f[3]} = {res}");
                            break;
                        }
                    case "recycle":
                        a.Recycle();
                        got.Add(line);
                        break;
                    case "alloc":
                        got.Add($"alloc = {a.Space.Count} {a.PoolCount} {a.FreedCount}");
                        break;
                    case "ro":
                        tables[int.Parse(f[1])].MarkReadOnlyShared();
                        got.Add(line);
                        break;
                    case "ttbr":
                        {
                            R64.PageTables pt = tables[int.Parse(f[1])];
                            ushort asid = ushort.Parse(f[2]);
                            got.Add($"ttbr {f[1]} {f[2]} = {X(pt.TTBR0_EL1(false, asid))} {X(pt.TTBR1_EL1(false, asid))}");
                            break;
                        }
                    case "dump":
                        {
                            R64.PageTables pt = tables[int.Parse(f[1])];
                            got.Add(line);
                            int levels = R64.Pagetables.ActiveGranule == R64.Granule.Granule64K ? 3 : 4;
                            R64.RuntimeAllocator al = a;
                            foreach ((string name, R64.PTEs root) in new[] { ("lower", pt.Root), ("upper", pt.ArchRoot) })
                            {
                                got.Add(name);
                                DumpTable(got, Raw(root.AsSpan()), "", 0, levels,
                                    e => (e & 3) == 1, p => Raw(al.LookupPTEs(p).AsSpan()),
                                    e => (e & 3) != 0, e => e & ~(0xfffUL | (0xffffUL << 48)));
                            }
                            got.Add("end");
                            break;
                        }
                    default:
                        throw new InvalidDataException(line);
                }
            }
        }
        finally
        {
            R64.Pagetables.SetGranule(R64.Granule.Granule4K);
        }
        Compare(want, got);
    }

    [Fact]
    public void RuntimeAllocatorReusesAddresses()
    {
        var space = new Ring0.Pagetables.PteAddressSpace<A64.PTEs>();
        var a = new A64.RuntimeAllocator(space);
        A64.PTEs p1 = a.NewPTEs(), p2 = a.NewPTEs();
        Assert.Equal(0x10000000ul, a.PhysicalFor(p1));
        Assert.Equal(0x10010000ul, a.PhysicalFor(p2));
        Assert.Same(p2, a.LookupPTEs(0x10010000));
        a.FreePTEs(p2);
        Assert.Same(p1, a.LookupPTEs(0x10000000));
        a.Drain();
        A64.PTEs p3 = a.NewPTEs();
        Assert.Equal(0x10010000ul, a.PhysicalFor(p3));
        Assert.Equal(64ul << 10, R64.Pagetables.PageSizeOf(R64.Granule.Granule64K));
        Assert.Equal(4096ul, A64.Pagetables.PageSize());
    }

    [Fact]
    public void PcidEvictionReusesAnAssignedPcid()
    {
        var a = new A64.RuntimeAllocator(new Ring0.Pagetables.PteAddressSpace<A64.PTEs>());
        A64.PCIDs p = A64.PCIDs.New(1, 2)!;
        A64.PageTables t1 = A64.PageTables.New(a), t2 = A64.PageTables.New(a), t3 = A64.PageTables.New(a);
        (ushort c1, _) = p.Assign(t1);
        (ushort c2, _) = p.Assign(t2);
        (ushort c3, bool flush) = p.Assign(t3);
        Assert.True(flush);
        Assert.Contains(c3, new[] { c1, c2 });
        Assert.Null(A64.PCIDs.New(4000, 100));
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        A64.Pagetables.ResetLayout();
        A64.Pagetables.La57Enabled = false;
        try
        {
            var a = new A64.RuntimeAllocator(new Ring0.Pagetables.PteAddressSpace<A64.PTEs>());
            A64.PageTables pt = A64.PageTables.New(a);
            var opts = new A64.MapOpts(AccessType.ReadWrite, false, true, MemoryType.WriteBack);
            pt.Map(0x400000, 0x400000, opts, 0x1000000);
            long sink = 0;
            long bytes = Alloc.Min(() =>
            {
                for (ulong i = 0; i < 1000; i++)
                {
                    ulong va = 0x400000 + ((i & 1023) << 12);
                    pt.Map(va, 0x1000, opts, 0x2000000 + (i << 12));
                    sink += (long)pt.Lookup(va, false).Physical;
                    sink += pt.IsEmpty(0x10000000, 0x1000) ? 1 : 0;
                }
            });
            Assert.Equal(0, bytes);
            Assert.NotEqual(0, sink);
        }
        finally
        {
            A64.Pagetables.La57Enabled = true;
        }
    }
}
