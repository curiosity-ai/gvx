using Gvx.Ilist;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/ilist (pkg/ilist).</summary>
public sealed class IlistGoldenTests
{
    private sealed class Elem(int id) : ILinked<Elem>
    {
        private Entry<Elem> _entry;
        private Entry<Elem> _other;

        public int Id { get; } = id;

        public ref Entry<Elem> Entry => ref _entry;

        public struct OtherLinker : ILinker<Elem>
        {
            public static ref Entry<Elem> Links(Elem e) => ref e._other;
        }
    }

    private static string Ids<TLinker>(in List<Elem, TLinker> l, bool forward)
        where TLinker : struct, ILinker<Elem>
    {
        var ids = new List<int>();
        for (Elem? e = forward ? l.Front() : l.Back(); e is not null; e = forward ? TLinker.Links(e).Next : TLinker.Links(e).Prev)
        {
            ids.Add(e.Id);
        }
        return ids.Count == 0 ? "-" : string.Join(',', ids);
    }

    [Fact]
    public void ReplaysGoTrace()
    {
        var elems = new Elem[32];
        for (int i = 0; i < elems.Length; i++)
        {
            elems[i] = new Elem(i);
        }
        List<Elem, DefaultLinker<Elem>> l = default;
        string[] lines = Golden.Lines("ilist", "trace.txt");
        for (int i = 0; i < lines.Length; i += 2)
        {
            string[] f = lines[i].Split(' ');
            Elem E(int k) => elems[int.Parse(f[k])];
            switch (f[0])
            {
                case "nop": break;
                case "reset":
                    l.Reset();
                    foreach (Elem e in elems)
                    {
                        e.Entry = default;
                    }
                    break;
                case "pf": l.PushFront(E(1)); break;
                case "pb": l.PushBack(E(1)); break;
                case "ia": l.InsertAfter(E(1), E(2)); break;
                case "ib": l.InsertBefore(E(1), E(2)); break;
                case "rm": l.Remove(E(1)); break;
                case "pfl":
                case "pbl":
                {
                    List<Elem, DefaultLinker<Elem>> m = default;
                    if (f[1] != "-")
                    {
                        foreach (string id in f[1].Split(','))
                        {
                            m.PushBack(elems[int.Parse(id)]);
                        }
                    }
                    if (f[0] == "pfl")
                    {
                        l.PushFrontList(ref m);
                    }
                    else
                    {
                        l.PushBackList(ref m);
                    }
                    Assert.True(m.Empty());
                    break;
                }
                default: Assert.Fail($"unknown line {lines[i]}"); break;
            }
            string got = $"= {l.Len()} {(l.Empty() ? "true" : "false")} {Ids(l, true)} {Ids(l, false)}";
            Assert.True(lines[i + 1] == got, $"line {i + 2}: want {lines[i + 1]}\n got {got}");
        }
        Assert.Equal(40000, lines.Length);
    }

    [Fact]
    public void ElementCanSitInTwoLists()
    {
        var a = new Elem(1);
        var b = new Elem(2);
        List<Elem, DefaultLinker<Elem>> l1 = default;
        List<Elem, Elem.OtherLinker> l2 = default;
        l1.PushBack(a);
        l1.PushBack(b);
        l2.PushBack(b);
        l2.PushBack(a);
        Assert.Equal("1,2", Ids(l1, true));
        Assert.Equal("2,1", Ids(l2, true));
        l1.Remove(a);
        Assert.Equal("2", Ids(l1, true));
        Assert.Equal("2,1", Ids(l2, true));
    }

    [Fact]
    public void OperationsDoNotAllocate()
    {
        var elems = new Elem[64];
        for (int i = 0; i < elems.Length; i++)
        {
            elems[i] = new Elem(i);
        }
        List<Elem, Elem.OtherLinker> l = default;
        long allocated = Alloc.Min(() =>
        {
            for (int round = 0; round < 100; round++)
            {
                foreach (Elem e in elems)
                {
                    l.PushBack(e);
                }
                foreach (Elem e in elems)
                {
                    l.Remove(e);
                }
            }
        });
        Assert.Equal(0, allocated);
        Assert.True(l.Empty());
    }
}
