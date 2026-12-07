using BenchmarkDotNet.Attributes;
using Gvx.Fspath;
using Gvx.Ilist;
using Gvx.Ringdeque;
using Gvx.Tcpip.Hash.Jenkins;
using Gvx.Tcpip.Seqnum;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_{jenkins,seqnum,ringdeque,fspath,ilist}_test.go.

[Config(typeof(PortConfig))]
public class JenkinsBench
{
    private byte[] _buf = [];

    [Params("16", "1500")]
    public string Case { get; set; } = "";

    [GlobalSetup]
    public void Setup() => _buf = Data.Pattern(int.Parse(Case), 13);

    [Benchmark(Description = "Jenkins")]
    public uint Hash()
    {
        Sum32 s = default;
        s.Write(_buf);
        return s.Hash();
    }
}

[Config(typeof(PortConfig))]
public class SeqnumBench
{
    private Value[] _vs = [];
    private Value[] _ws = [];

    [GlobalSetup]
    public void Setup()
    {
        // Same xorshift64 pairs as seqnumPairs in oracle/bench_seqnum_test.go.
        ulong x = 88172645463325252;
        _vs = new Value[1024];
        _ws = new Value[1024];
        for (int i = 0; i < _vs.Length; i++)
        {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            _vs[i] = new Value((uint)x);
            _ws[i] = new Value((uint)x + ((uint)(x >> 32) & 0xffff) - 0x8000);
        }
    }

    [Benchmark(Description = "Seqnum/LessThan")]
    public int LessThan()
    {
        Value[] vs = _vs, ws = _ws;
        int n = 0;
        for (int i = 0; i < vs.Length && i < ws.Length; i++)
        {
            if (vs[i].LessThan(ws[i]))
            {
                n++;
            }
        }
        return n;
    }

    [Benchmark(Description = "Seqnum/InWindow")]
    public int InWindow()
    {
        Value[] vs = _vs, ws = _ws;
        int n = 0;
        for (int i = 0; i < vs.Length && i < ws.Length; i++)
        {
            if (ws[i].InWindow(vs[i], new Size(0x4000)))
            {
                n++;
            }
        }
        return n;
    }
}

[Config(typeof(PortConfig))]
public class RingdequeBench
{
    private Deque<ulong> _back;
    private Deque<ulong> _front;

    [GlobalSetup]
    public void Setup()
    {
        for (ulong i = 0; i < 64; i++)
        {
            _back.PushBack(i);
            _front.PushFront(i);
        }
    }

    [Benchmark(Description = "Ringdeque/PushBackPopFront")]
    public ulong PushBackPopFront()
    {
        ulong sum = 0;
        for (ulong i = 0; i < 64; i++)
        {
            _back.PushBack(i);
            sum += _back.PopFront();
        }
        return sum;
    }

    [Benchmark(Description = "Ringdeque/PushFrontPopBack")]
    public ulong PushFrontPopBack()
    {
        ulong sum = 0;
        for (ulong i = 0; i < 64; i++)
        {
            _front.PushFront(i);
            sum += _front.PopBack();
        }
        return sum;
    }
}

[Config(typeof(PortConfig))]
public class FspathBench
{
    private Builder _builder;

    [Benchmark(Description = "Fspath/ParseIterate")]
    public int ParseIterate()
    {
        int n = 0;
        Gvx.Fspath.Path p = Gvx.Fspath.Path.Parse("//usr/lib//x86_64-linux-gnu/libc.so.6/"u8);
        for (Iterator it = p.Begin; it.Ok(); it = it.Next())
        {
            n += it.Component.Length;
        }
        return n;
    }

    [Benchmark(Description = "Fspath/BuilderPrepend")]
    public int BuilderPrepend()
    {
        _builder.Reset();
        _builder.PrependComponent("libc.so.6"u8);
        _builder.PrependComponent("x86_64-linux-gnu"u8);
        _builder.PrependComponent("lib"u8);
        _builder.PrependComponent("usr"u8);
        _builder.PrependByte((byte)'/');
        return _builder.Len();
    }
}

[Config(typeof(PortConfig))]
public class IlistBench
{
    private sealed class Elem(int id)
    {
        private Entry<Elem> _entry;

        public int Id { get; } = id;

        public struct Linker : ILinker<Elem>
        {
            public static ref Entry<Elem> Links(Elem e) => ref e._entry;
        }
    }

    private Elem[] _elems = [];
    private Elem[] _iterElems = [];
    private List<Elem, Elem.Linker> _list;
    private List<Elem, Elem.Linker> _iter;

    [GlobalSetup]
    public void Setup()
    {
        _elems = new Elem[64];
        _iterElems = new Elem[64];
        for (int i = 0; i < 64; i++)
        {
            _elems[i] = new Elem(i);
            _iterElems[i] = new Elem(i);
            _iter.PushBack(_iterElems[i]);
        }
    }

    [Benchmark(Description = "Ilist/PushBackRemove")]
    public void PushBackRemove()
    {
        foreach (Elem e in _elems)
        {
            _list.PushBack(e);
        }
        foreach (Elem e in _elems)
        {
            _list.Remove(e);
        }
    }

    [Benchmark(Description = "Ilist/Iterate")]
    public long Iterate()
    {
        long sum = 0;
        for (Elem? e = _iter.Front(); e is not null; e = Elem.Linker.Links(e).Next)
        {
            sum += e.Id;
        }
        return sum;
    }
}
