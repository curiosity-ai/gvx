// C# twin of BenchmarkGvxControl in oracle/bench_gvxctl_test.go: the
// pkg/gvx/control frame codec on an in-memory buffer, 64 frames per op.

using BenchmarkDotNet.Attributes;
using Gvx.GvxControl;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class GvxControlBench
{
    private readonly MemoryStream _w = new(64 * (4096 + 12));
    private MemoryStream _r = null!;
    private Frame _f;

    [GlobalSetup]
    public void Setup()
    {
        byte[] payload = new byte[4096];
        for (int i = 0; i < payload.Length; i++)
        {
            payload[i] = (byte)(i * 7);
        }
        _f = new Frame { Type = FrameType.Data, Channel = Channel.Stdout, StreamID = 3, Payload = payload };
        var ms = new MemoryStream();
        for (int i = 0; i < 64; i++)
        {
            ControlProtocol.WriteFrame(ms, _f, 0);
        }
        _r = new MemoryStream(ms.ToArray(), false);
    }

    [Benchmark(Description = "GvxControl/WriteFrame4K")]
    public long WriteFrame4K()
    {
        _w.Position = 0;
        for (int i = 0; i < 64; i++)
        {
            ControlProtocol.WriteFrame(_w, _f, 0);
        }
        return _w.Position;
    }

    [Benchmark(Description = "GvxControl/ReadFrame4K")]
    public int ReadFrame4K()
    {
        _r.Position = 0;
        int n = 0;
        for (int i = 0; i < 64; i++)
        {
            n += ControlProtocol.ReadFrame(_r, 0).Payload.Length;
        }
        return n;
    }
}
