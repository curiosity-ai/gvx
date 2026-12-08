// Unit and allocation tests for the port of pkg/sentry/state/stateio.

using System.Collections.Concurrent;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Io;
using Gvx.Secio;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Tests;

public sealed class StateioTests
{
    private static int Open(string path, int flags)
    {
        int fd = Posix.Open(Encoding.UTF8.GetBytes(path + "\0"), flags | 0x80000, 0);
        Assert.True(fd >= 0);
        return fd;
    }

    [Fact]
    public void BufReaderOverFDReaderDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "reads /dev/zero");
        BufReader br = BufReader.New(new FDReader(Open("/dev/zero", 0), 256 << 10, 1, 4), 1 << 20);
        var buf = new byte[64 << 10];
        for (int i = 0; i < 64; i++)
        {
            Assert.Equal(Errno.NOERRNO, br.Read(buf, out _));
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 256; i++)
        {
            br.Read(buf, out _);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(Errno.NOERRNO, br.Close());
        Assert.Equal(0, allocated);
    }

    [Fact]
    public void BufWriterOverFDWriterDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "writes /dev/null");
        BufWriter bw = BufWriter.New(new FDWriter(Open("/dev/null", 1), 256 << 10, 1, 4), 1 << 20);
        var buf = new byte[64 << 10];
        for (int i = 0; i < 64; i++)
        {
            Assert.Equal(Errno.NOERRNO, bw.Write(buf, out _));
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 256; i++)
        {
            bw.Write(buf, out _);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(Errno.NOERRNO, bw.Close());
        Assert.Equal(0, allocated);
    }

    private sealed class ListWriter : IWriter, IDisposable
    {
        public readonly List<byte> Data = [];
        public bool Disposed;

        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Data.AddRange(p.ToArray());
            n = p.Length;
            return Errno.NOERRNO;
        }

        public void Dispose() => Disposed = true;
    }

    [Fact]
    public void IOReaderAndIOWriterRoundTrip()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "uses memfd buffers");
        var src = new byte[100_000];
        for (int i = 0; i < src.Length; i++)
        {
            src[i] = StateioGoldenTests.FileByte(i);
        }
        var w = new ListWriter();
        BufWriter bw = BufWriter.New(new IOWriter(w, 7000, 1, 3), 0);
        Assert.Equal(Errno.NOERRNO, bw.Write(src, out int wn));
        Assert.Equal(src.Length, wn);
        Assert.Equal(Errno.NOERRNO, bw.Close());
        Assert.True(w.Disposed);
        Assert.Equal(src, w.Data.ToArray());

        BufReader br = BufReader.New(new IOReader(new BytesReaderAt(src), 5000, 1, 3), 0);
        var got = new byte[src.Length + 10];
        Errno e = br.Read(got, out int rn);
        Assert.Equal(GoErr.EOF, e);
        Assert.Equal(src.Length, rn);
        Assert.Equal(src, got[..rn]);
        Assert.Equal(Errno.NOERRNO, br.Close());
    }

    [Fact]
    public void CompletionChanWaitTakesMinimumThenReady()
    {
        var ch = new BlockingCollection<Completion>(8);
        for (int i = 0; i < 5; i++)
        {
            ch.Add(new Completion(i, (ulong)i, Errno.NOERRNO), TestContext.Current.CancellationToken);
        }
        var cs = new List<Completion>();
        Assert.Equal(Errno.NOERRNO, Stateio.CompletionChanWait(ch, cs, 2));
        Assert.Equal([0, 1, 2, 3, 4], cs.Select(c => c.ID));
    }

    [Fact]
    public void ConstructorsRejectNonPositiveLimits()
    {
        Assert.Throws<ArgumentException>(() => new FDReader(-1, 0, 1, 1));
        Assert.Throws<ArgumentException>(() => new FDReader(-1, 1, 0, 1));
        Assert.Throws<ArgumentException>(() => new FDReader(-1, 1, 1, 0));
        Assert.Throws<ArgumentException>(() => new IOReader(new BytesReaderAt([]), 1, 1, 0));
        Assert.Throws<ArgumentException>(() => new IOWriter(new ListWriter(), 0, 1, 1));
    }

    [Fact]
    public void BufioWrappersCloseTheUnderlyingStream()
    {
        var ms = new MemoryStream();
        using (var w = new BufioWriteCloser(ms))
        {
            w.Write("hello"u8);
        }
        Assert.Equal("hello"u8.ToArray(), ms.ToArray());
        Assert.Throws<ObjectDisposedException>(() => ms.WriteByte(0));
        var rs = new MemoryStream("abc"u8.ToArray());
        using (var r = new BufioReadCloser(rs))
        {
            var b = new byte[3];
            Assert.Equal(3, r.Read(b));
        }
        Assert.Throws<ObjectDisposedException>(() => rs.ReadByte());
    }
}
