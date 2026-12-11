// Twin of BenchmarkLog in oracle/bench_log_test.go.

using BenchmarkDotNet.Attributes;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class LogBench
{
    private static readonly DateTimeOffset s_ts = DateTimeOffset.FromUnixTimeSeconds(1700000000).AddTicks(1234567);
    private readonly GoogleEmitter _google = new(new LogWriter(Stream.Null));
    private readonly JsonEmitter _json = new(new LogWriter(Stream.Null));
    private BasicLogger _logger = null!;
    private int _i;

    [GlobalSetup]
    public void Setup() => _logger = new BasicLogger(LogLevel.Info, _google);

    [Benchmark(Description = "Log/GoogleEmit")]
    public void GoogleEmit() =>
        _google.Emit(LogLevel.Info, s_ts, "Unsupported data layout 0x1 at inode (nid=3)", "/src/Gvx.Erofs/Image.cs", 298);

    [Benchmark(Description = "Log/JSONEmit")]
    public void JsonEmit() =>
        _json.Emit(LogLevel.Info, s_ts, "Unsupported data layout 0x1 at inode (nid=3)", "/src/Gvx.Erofs/Image.cs", 298);

    [Benchmark(Description = "Log/DisabledDebugf")]
    public void DisabledDebugf() => _logger.Debugf($"value {_i++}");
}
