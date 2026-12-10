using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.Usage;
using MemutilPkg = Gvx.Memutil.Memutil;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_pgallocload_test.go: MemoryFile.LoadFrom of 32 MiB of
// committed pages from the metadata stream (Stream), from a pages file until
// LoadFrom returns while pages load in the background (AsyncStart), and from
// a pages file until every page is loaded (AsyncAll). Making the
// MemoryFile, waiting for background loading to end, and destroying the
// file are not timed.

[Config(typeof(PortConfig))]
public class PgallocLoadBench
{
    private byte[] _stream = null!;
    private byte[] _meta = null!;
    private byte[] _pages = null!;
    private MemoryFile _f = null!;
    private AsyncPagesFileLoad? _apfl;
    private TaskCompletionSource<Exception?>? _done;

    private static MemoryFile NewFile()
    {
        MemutilPkg.CreateMemFD("pgalloc-load-bench", 0, out long fd);
        if (MemoryFile.NewMemoryFile(fd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            Accounting = MemoryLocked.NewMemoryLocked(),
        }, out MemoryFile? f) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile");
        }
        return f!;
    }

    private sealed class Sink : Gvx.Io.IWriter
    {
        public readonly MemoryStream Data = new();

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Data.Write(p);
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    // Go: benchPgallocLoadSource.
    [GlobalSetup]
    public void GlobalSetup()
    {
        MemoryFile f = NewFile();
        for (int i = 0; i < 8; i++)
        {
            var opts = new AllocOpts { Kind = i % 2 == 1 ? MemoryKind.Tmpfs : MemoryKind.Anonymous, Mode = AllocationMode.AllocateAndCommit };
            if (f.Allocate(4 << 20, opts, out FileRange fr) != Errno.NOERRNO || f.MapInternal(fr, AccessType.WriteOnly, out BlockSeq bs) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("Allocate");
            }
            byte[] buf = new byte[fr.Length()];
            for (int j = 0; j < buf.Length; j++)
            {
                buf[j] = (byte)((j * 7) + i);
            }
            BlockSeq.CopySeq(bs, BlockSeq.Of(Block.FromSafeSlice(buf)), out _);
        }
        var stream = new MemoryStream();
        f.SaveTo(Gvx.Context.Background(), stream, new SaveOpts());
        _stream = stream.ToArray();
        var meta = new MemoryStream();
        var pages = new Sink();
        Exception? serr = null;
        AsyncPagesFileSave apfs = AsyncPagesFileSave.Start(new IOWriter(pages, 1 << 20, 16, 4), e => serr = e);
        f.SaveTo(Gvx.Context.Background(), meta, new SaveOpts { PagesFile = apfs });
        apfs.MemoryFilesDone();
        if (serr is not null)
        {
            throw serr;
        }
        _meta = meta.ToArray();
        _pages = pages.Data.ToArray();
        f.Destroy();
    }

    [IterationSetup(Target = nameof(Stream))]
    public void StreamSetup() => _f = NewFile();

    [IterationCleanup(Target = nameof(Stream))]
    public void StreamCleanup() => _f.Destroy();

    [Benchmark(Description = "PgallocLoad/Stream")]
    public void Stream() => _f.LoadFrom(Gvx.Context.Background(), new MemoryStream(_stream), new LoadOpts());

    [IterationSetup(Targets = [nameof(AsyncStart), nameof(AsyncAll)])]
    public void AsyncSetup()
    {
        _f = NewFile();
        var done = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _done = done;
        _apfl = AsyncPagesFileLoad.Start(new IOReader(new Gvx.Secio.BytesReaderAt(_pages), 1 << 20, 16, 4), e => done.SetResult(e));
    }

    [IterationCleanup(Targets = [nameof(AsyncStart), nameof(AsyncAll)])]
    public void AsyncCleanup()
    {
        _apfl!.MemoryFilesDone();
        if (_done!.Task.GetAwaiter().GetResult() is { } err)
        {
            throw err;
        }
        _f.Destroy();
    }

    [Benchmark(Description = "PgallocLoad/AsyncStart")]
    public void AsyncStart() => _f.LoadFrom(Gvx.Context.Background(), new MemoryStream(_meta), new LoadOpts { PagesFile = _apfl });

    [Benchmark(Description = "PgallocLoad/AsyncAll")]
    public void AsyncAll()
    {
        _f.LoadFrom(Gvx.Context.Background(), new MemoryStream(_meta), new LoadOpts { PagesFile = _apfl });
        if (_f.AwaitLoadAll() is var err && err != Errno.NOERRNO)
        {
            throw new IOException(err.Message());
        }
    }
}
