// C# twin of oracle/bench_stateipc_test.go: one read round trip through a
// stateipc client and server over Flipcall.

using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.State.Stateipc;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;
using UrpcServer = Gvx.Urpc.Server;

namespace Gvx.Benchmarks;

/// <summary>A reader that completes each read at once without copying.</summary>
internal sealed class StateipcBenchReader : IAsyncReader
{
    private readonly List<Completion> _pending = new(4);

    public Errno Close() => Errno.NOERRNO;

    public ulong MaxReadBytes() => 1 << 20;

    public int MaxRanges() => 4;

    public int MaxParallel() => 4;

    public bool NeedRegisterDestinationFD() => false;

    public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df)
    {
        df = null;
        return Errno.NOERRNO;
    }

    public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap) => _pending.Add(new Completion(id, dstMap.Len, Errno.NOERRNO));

    public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps) => throw new NotSupportedException();

    public Errno Wait(List<Completion> cs, int minCompletions)
    {
        cs.AddRange(_pending);
        _pending.Clear();
        return Errno.NOERRNO;
    }
}

internal sealed class StateipcBenchImpl : IAsyncFileServerImpl
{
    public void Destroy()
    {
    }

    public IAsyncReader OpenRead(string path) => new StateipcBenchReader();

    public IAsyncWriter OpenWrite(string path) => throw new NotSupportedException();
}

[Config(typeof(PortConfig))]
public class StateipcBench
{
    private UrpcServer? _us;
    private AsyncFileClient? _client;
    private IAsyncReader? _ar;
    private object? _dst;
    private int _fd;
    private long _off;
    private readonly List<Completion> _cs = new(4);

    [GlobalSetup]
    public void Setup()
    {
        AsyncFileServer srv = AsyncFileServer.New(new StateipcBenchImpl());
        _us = new UrpcServer();
        srv.RegisterOn(_us);
        UnetSocket.SocketPair(false, out UnetSocket? cA, out UnetSocket? sB);
        _us.StartHandling(sB!);
        _client = AsyncFileClient.New(new UrpcClient(cA!));
        _ar = _client.OpenRead("bench");
        Gvx.Memutil.Memutil.CreateMemFD("stateipc-bench", 0, out long fd);
        _fd = (int)fd;
        Posix.Ftruncate(_fd, 1 << 16);
        _ar.RegisterDestinationFD(_fd, 1 << 16, null, out _dst);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _ar!.Close();
        _client!.DecRef();
        _us!.Stop(0);
        Posix.Close(_fd);
    }

    [Benchmark]
    public ulong StateipcReadRoundTrip()
    {
        _ar!.AddRead(0, _off, _dst, new FileRange(0, 4096), default);
        _cs.Clear();
        if (_ar.Wait(_cs, 1) != Errno.NOERRNO || _cs.Count != 1)
        {
            throw new InvalidOperationException("wait failed");
        }
        _off += 4096;
        return _cs[0].N;
    }
}
