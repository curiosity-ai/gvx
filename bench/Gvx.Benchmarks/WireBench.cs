// C# twin of oracle/bench_wire_test.go: wire encoding and decoding.
using BenchmarkDotNet.Attributes;
using Gvx.State.Wire;
using WArray = Gvx.State.Wire.Array;
using WIndex = Gvx.State.Wire.Index;
using WReader = Gvx.State.Wire.Reader;
using WString = Gvx.State.Wire.String;
using WWriter = Gvx.State.Wire.Writer;

namespace Gvx.Benchmarks;

internal static class WireBenchData
{
    /// <summary>wireSample in the Go benchmark.</summary>
    public static Struct Sample()
    {
        var inner = new Struct { TypeID = 7 };
        inner.Alloc(2);
        inner.Field(0) = new Int(-12345);
        inner.Field(1) = new Float64(3.5);
        var s = new Struct { TypeID = 42 };
        s.Alloc(5);
        s.Field(0) = new Uint(1UL << 40);
        s.Field(1) = new WString(ByteString.FromString("hello, wire"));
        s.Field(2) = new WArray { Contents = [new Uint(1), new Uint(200), new Uint(30000), new Uint(4)] };
        s.Field(3) = inner;
        s.Field(4) = new Ref { Root = 9, Dots = [new WIndex(2), new FieldName(ByteString.FromString("f"))], Type = new TypeID(3) };
        return s;
    }
}

[Config(typeof(PortConfig))]
public class WireBench
{
    private readonly Struct _sample = WireBenchData.Sample();
    private readonly MemoryStream _out = new(256);
    private WWriter _w = null!;
    private MemoryStream _in = null!;
    private WReader _r = null!;

    [GlobalSetup]
    public void Setup()
    {
        _w = new WWriter(_out);
        var enc = new MemoryStream();
        Wire.Save(new WWriter(enc), _sample);
        _in = new MemoryStream(enc.ToArray(), writable: false);
        _r = new WReader(_in);
    }

    [Benchmark(Description = "WireSave")]
    public void Save()
    {
        _out.Position = 0;
        Wire.Save(_w, _sample);
    }

    [Benchmark(Description = "WireLoad")]
    public IObject Load()
    {
        _in.Position = 0;
        return Wire.Load(_r);
    }
}
