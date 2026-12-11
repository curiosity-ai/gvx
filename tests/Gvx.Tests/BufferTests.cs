namespace Gvx.Tests;

/// <summary>Pool reuse, reference counts, allocation, and divergence tests for Gvx.Buffer.</summary>
public sealed class BufferTests
{
    private static readonly byte[] s_payload = MakePayload(1 << 16);

    private static byte[] MakePayload(int n)
    {
        var b = new byte[n];
        new Random(5).NextBytes(b);
        return b;
    }

    [Fact]
    public void ReleasedViewAndChunkAreReusedAndCleared()
    {
        View v = View.NewWithData(s_payload.AsSpan(0, 100));
        Chunk c = v._chunk;
        Assert.Equal(128, v.Capacity);
        v.Release();

        // Same thread, same size class: the pool hands back the same objects.
        View w = View.New(120);
        Assert.Same(v, w);
        Assert.Same(c, w._chunk);
        Assert.Equal(1, w.ChunkRefs);
        w.Grow(128);
        Assert.True(w.AsSlice().IndexOfAnyExcept((byte)0) < 0, "reused chunk not cleared");
        w.Release();
    }

    [Theory]
    [InlineData(0, 64)]
    [InlineData(1, 64)]
    [InlineData(64, 64)]
    [InlineData(65, 128)]
    [InlineData(1500, 2048)]
    [InlineData(65536, 65536)]
    [InlineData(65537, 65537)]
    public void CapacityFollowsSizeClasses(int size, int capacity)
    {
        View v = View.New(size);
        Assert.Equal(capacity, v.Capacity);
        v.Release();
    }

    [Fact]
    public void HeapChunksAreNotPooled()
    {
        View v = View.New(Buffer.MaxChunkSize + 1);
        Chunk c = v._chunk;
        v.Release();
        Assert.Empty(c.Data);
    }

    [Fact]
    public void CloneSharesUntilWrite()
    {
        Buffer a = Buffer.MakeWithData(s_payload.AsSpan(0, 3000));
        Buffer b = a.Clone();
        View va = a.AsViewList().Front!;
        View vb = b.AsViewList().Front!;
        Assert.Same(va._chunk, vb._chunk);
        Assert.Equal(2, va.ChunkRefs);

        vb.WriteAt([1, 2, 3], 0);
        Assert.NotSame(va._chunk, vb._chunk);
        Assert.Equal(1, va.ChunkRefs);
        Assert.Equal(1, vb.ChunkRefs);
        Assert.True(a.Flatten().AsSpan().SequenceEqual(s_payload.AsSpan(0, 3000)));
        Assert.Equal([1, 2, 3], b.Flatten().AsSpan(0, 3).ToArray());
        a.Release();
        b.Release();
    }

    [Fact]
    public void RefCountErrorsThrowLikeGoPanics()
    {
        Chunk c = Chunk.New(10);
        c.DecRef();
        Assert.False(c.TryIncRef());
        Assert.Throws<InvalidOperationException>(c.IncRef);
        Chunk d = Chunk.New(Buffer.MaxChunkSize + 10);
        d.DecRef();
        Assert.Throws<InvalidOperationException>(d.DecRef);
    }

    [Fact]
    public void TryIncRefAddsARealReference()
    {
        Chunk c = Chunk.New(Buffer.MaxChunkSize + 10);
        Assert.True(c.TryIncRef());
        Assert.Equal(2, c.ReadRefs());
        c.DecRef();
        c.DecRef();
    }

    [Fact]
    public void PanicsMapToExceptions()
    {
        View v = View.NewWithData([1, 2, 3]);
        Assert.Throws<InvalidOperationException>(() => v.TrimFront(4));
        Assert.Throws<ArgumentOutOfRangeException>(() => v.CapLength(-1));
        var e = Assert.Throws<ArgumentOutOfRangeException>(() => v.ReadAt(new byte[1], 4));
        Assert.StartsWith("ReadAt(): offset out of bounds: want 0 < off < 3, got off=4", e.Message, StringComparison.Ordinal);
        e = Assert.Throws<ArgumentOutOfRangeException>(() => v.WriteAt([1], -1));
        Assert.StartsWith("write offset out of bounds: want 0 < off < 3, got off=-1", e.Message, StringComparison.Ordinal);
        v.Release();

        Buffer b = Buffer.MakeWithData([1, 2, 3]);
        Assert.Throws<ArgumentOutOfRangeException>(() => b.Truncate(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => b.GrowTo(-1, true));
        Assert.False(b.TryPullUp(2, 2, out _));
        Assert.True(b.TryPullUp(9, 0, out ArraySegment<byte> empty));
        Assert.Equal(0, empty.Count);
        b.Release();
    }

    [Fact]
    public void WriteFromReaderStopsAtEndOfStream()
    {
        // Go loops forever when the reader ends before count bytes; see docs/port/divergences.md.
        Buffer b = default;
        using var src = new MemoryStream(s_payload, 0, 10);
        Assert.Equal(10, b.WriteFromReader(src, 100));
        Assert.Equal(10, b.Size);
        Assert.Equal(s_payload.AsSpan(0, 10).ToArray(), b.Flatten());

        // Bytes past the read stay zero, as in Go's cleared chunk.
        b.GrowTo(60, zero: false);
        Assert.True(b.Flatten().AsSpan(10).IndexOfAnyExcept((byte)0) < 0);
        b.Release();
    }

    [Fact]
    public void ViewReadFromDoesNotGrowAtEndOfStream()
    {
        View v = View.New(64);
        using var src = new MemoryStream(s_payload, 0, 64);
        Assert.Equal(64, v.ReadFrom(src));
        Assert.Equal(64, v.Capacity);
        using var more = new MemoryStream(s_payload, 0, 65);
        v.Reset();
        Assert.Equal(65, v.ReadFrom(more));
        Assert.Equal(1024, v.Capacity);
        v.Release();
    }

    [Fact]
    public void ConcurrentCloneAndReleaseKeepCountsExact()
    {
        Buffer root = Buffer.MakeWithData(s_payload.AsSpan(0, 5000));
        View front = root.AsViewList().Front!;
        Parallel.For(0, 8, _ =>
        {
            for (int i = 0; i < 20000; i++)
            {
                Buffer c = root.Clone();
                Buffer d = Buffer.MakeWithData(s_payload.AsSpan(i % 100, 1400));
                d.Merge(ref c);
                d.Release();
            }
        });
        Assert.Equal(1, front.ChunkRefs);
        Assert.True(root.Flatten().AsSpan().SequenceEqual(s_payload.AsSpan(0, 5000)));
        root.Release();
    }

    private struct SizeSum : IViewVisitor
    {
        public long Sum;

        public void Visit(View v) => Sum += v.Size;
    }

    private static long Allocated(Action body)
    {
        for (int i = 0; i < 200; i++)
        {
            body();
        }
        // Alloc.Min retries, so a one-off tiering allocation under load does
        // not fail the test; a real per-call allocation shows every time.
        return Alloc.Min(() =>
        {
            for (int i = 0; i < 2000; i++)
            {
                body();
            }
        });
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        byte[] p = new byte[1500];
        Buffer fixedBuf = default;
        for (int off = 0; off < s_payload.Length; off += 1460)
        {
            Buffer part = Buffer.MakeWithData(s_payload.AsSpan(off, Math.Min(1460, s_payload.Length - off)));
            fixedBuf.Merge(ref part);
        }

        long appendTruncate = Allocated(() =>
        {
            Buffer b = default;
            b.Append(View.NewWithData(s_payload.AsSpan(0, 54)));
            b.Append(View.NewWithData(s_payload.AsSpan(54, 1400)));
            b.Prepend(View.NewWithData(s_payload.AsSpan(0, 14)));
            b.TrimFront(14);
            b.Truncate(100);
            b.Truncate(0);
        });
        long clone = Allocated(() =>
        {
            Buffer c = fixedBuf.Clone();
            c.Release();
        });
        long pullUp = Allocated(() =>
        {
            Buffer a = Buffer.MakeWithData(s_payload.AsSpan(0, 8));
            Buffer b = Buffer.MakeWithData(s_payload.AsSpan(8, 1492));
            a.Merge(ref b);
            a.TryPullUp(0, 40, out _);
            a.Release();
        });
        long writeRead = Allocated(() =>
        {
            Buffer b = default;
            for (int off = 0; off < s_payload.Length; off += 1500)
            {
                b.Append(View.NewWithData(s_payload.AsSpan(off, Math.Min(1500, s_payload.Length - off))));
            }
            BufferReader r = b.AsBufferReader();
            while (r.Len > 0)
            {
                r.Read(p);
            }
        });
        long visit = Allocated(() =>
        {
            var v = new SizeSum();
            fixedBuf.Apply(ref v);
            fixedBuf.SubApply(100, 5000, ref v);
            fixedBuf.Checksum(7);
            fixedBuf.ReadAt(p, 3000);
        });
        long deepClone = Allocated(() =>
        {
            Buffer c = fixedBuf.DeepClone();
            c.Release();
        });
        fixedBuf.Release();

        Assert.Equal(0, appendTruncate);
        Assert.Equal(0, clone);
        Assert.Equal(0, pullUp);
        Assert.Equal(0, writeRead);
        Assert.Equal(0, visit);
        Assert.Equal(0, deepClone);
    }

    [Fact]
    public void ViewListOperations()
    {
        View a = View.NewWithData([1]), b = View.NewWithData([2]), c = View.NewWithData([3]);
        ViewList l = default;
        Assert.True(l.Empty);
        l.PushBack(b);
        l.PushFront(a);
        l.InsertAfter(b, c);
        Assert.Equal(3, l.Len());
        Assert.Same(a, l.Front);
        Assert.Same(c, l.Back);
        l.Remove(b);
        Assert.Same(c, a.Next);
        Assert.Same(a, c.Prev);
        l.InsertBefore(c, b);
        ViewList m = default;
        m.PushBackList(ref l);
        Assert.True(l.Empty);
        var got = new List<int>();
        foreach (View v in m)
        {
            got.Add(v.AsSlice()[0]);
        }
        Assert.Equal([1, 2, 3], got);
        ViewList n = default;
        View d = View.NewWithData([0]);
        n.PushBack(d);
        m.PushFrontList(ref n);
        Assert.Same(d, m.Front);
        Assert.Equal(4, m.Len());
        foreach (View v in new[] { a, b, c, d })
        {
            v.Release();
        }
    }
}
