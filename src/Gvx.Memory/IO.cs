// Port of pkg/safemem/io.go. FromVecReaderFunc and FromVecWriterFunc wait for
// the host file layer, which owns vectored host I/O.

using Gvx.Errors;

namespace Gvx.Safemem;

/// <summary>Reads into block sequences (Go: safemem.Reader).</summary>
public interface IReader
{
    /// <summary>Reads up to dsts.NumBytes bytes. n is the count read even on error.</summary>
    Errno ReadToBlocks(BlockSeq dsts, out ulong n);
}

/// <summary>Writes from block sequences (Go: safemem.Writer).</summary>
public interface IWriter
{
    /// <summary>Writes up to srcs.NumBytes bytes. n is the count written even on error.</summary>
    Errno WriteFromBlocks(BlockSeq srcs, out ulong n);
}

/// <summary>A read function (Go: ReaderFunc).</summary>
public delegate Errno ReaderFunc(BlockSeq dsts, out ulong n);

/// <summary>A write function (Go: WriterFunc).</summary>
public delegate Errno WriterFunc(BlockSeq srcs, out ulong n);

/// <summary>Helpers over <see cref="IReader"/> and <see cref="IWriter"/>.</summary>
public static class SafememIO
{
    /// <summary>Reads until dsts is full or r fails.</summary>
    public static Errno ReadFullToBlocks<TReader>(ref TReader r, BlockSeq dsts, out ulong done)
        where TReader : IReader, allows ref struct
    {
        done = 0;
        while (!dsts.IsEmpty)
        {
            var e = r.ReadToBlocks(dsts, out ulong n);
            done += n;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            dsts = dsts.DropFirst64(n);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Writes until srcs is empty or w fails.</summary>
    public static Errno WriteFullFromBlocks<TWriter>(ref TWriter w, BlockSeq srcs, out ulong done)
        where TWriter : IWriter, allows ref struct
    {
        done = 0;
        while (!srcs.IsEmpty)
        {
            var e = w.WriteFromBlocks(srcs, out ulong n);
            done += n;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            srcs = srcs.DropFirst64(n);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Reads with a delegate until dsts is full or it fails.</summary>
    public static Errno ReadFullToBlocks(ReaderFunc r, BlockSeq dsts, out ulong done)
    {
        var a = new FuncReader(r);
        return ReadFullToBlocks(ref a, dsts, out done);
    }

    /// <summary>Writes with a delegate until srcs is empty or it fails.</summary>
    public static Errno WriteFullFromBlocks(WriterFunc w, BlockSeq srcs, out ulong done)
    {
        var a = new FuncWriter(w);
        return WriteFullFromBlocks(ref a, srcs, out done);
    }

    private readonly struct FuncReader(ReaderFunc f) : IReader
    {
        public Errno ReadToBlocks(BlockSeq dsts, out ulong n) => f(dsts, out n);
    }

    private readonly struct FuncWriter(WriterFunc f) : IWriter
    {
        public Errno WriteFromBlocks(BlockSeq srcs, out ulong n) => f(srcs, out n);
    }
}

/// <summary>Reads from a block sequence, consuming it.</summary>
public struct BlockSeqReader(BlockSeq blocks) : IReader
{
    /// <summary>The unread blocks.</summary>
    public BlockSeq Blocks = blocks;

    /// <inheritdoc/>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        var e = BlockSeq.CopySeq(dsts, Blocks, out n);
        Blocks = Blocks.DropFirst64(n);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        return n < dsts.NumBytes ? GoErr.EOF : Errno.NOERRNO;
    }
}

/// <summary>Writes into a block sequence, consuming it.</summary>
public struct BlockSeqWriter(BlockSeq blocks) : IWriter
{
    /// <summary>The unwritten blocks.</summary>
    public BlockSeq Blocks = blocks;

    /// <inheritdoc/>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        var e = BlockSeq.CopySeq(Blocks, srcs, out n);
        Blocks = Blocks.DropFirst64(n);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        return n < srcs.NumBytes ? GoErr.EndOfBlockSeq : Errno.NOERRNO;
    }
}

/// <summary>Adapts a <see cref="Stream"/> to <see cref="IReader"/> (Go: FromIOReader).</summary>
public readonly struct FromIOReader(Stream reader) : IReader
{
    /// <inheritdoc/>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong done)
    {
        done = 0;
        byte[]? buf = null;
        while (!dsts.IsEmpty)
        {
            Block dst = dsts.Head();
            var e = ReadToBlock(dst, ref buf, out int n);
            done += (ulong)n;
            if (n != dst.Len)
            {
                return e;
            }
            dsts = dsts.Tail();
            if (e != Errno.NOERRNO)
            {
                return dsts.IsEmpty && e == GoErr.EOF ? Errno.NOERRNO : e;
            }
        }
        return Errno.NOERRNO;
    }

    // Go's io.Reader may return data and io.EOF together; Stream returns 0 at
    // end of stream, which maps to io.EOF.
    private Errno ReadToBlock(Block dst, ref byte[]? buf, out int n)
    {
        if (!dst.NeedSafecopy)
        {
            n = reader.Read(dst.ToSpan());
            return n == 0 && dst.Len != 0 ? GoErr.EOF : Errno.NOERRNO;
        }
        if (buf is null || buf.Length < dst.Len)
        {
            buf = new byte[dst.Len];
        }
        int rn = reader.Read(buf, 0, dst.Len);
        var we = Block.Copy(dst, Block.FromSafeSlice(buf, 0, rn), out n);
        if (we != Errno.NOERRNO)
        {
            return we;
        }
        return rn == 0 && dst.Len != 0 ? GoErr.EOF : Errno.NOERRNO;
    }
}

/// <summary>Adapts a <see cref="Stream"/> to <see cref="IWriter"/> (Go: FromIOWriter).</summary>
public readonly struct FromIOWriter(Stream writer) : IWriter
{
    /// <inheritdoc/>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong done)
    {
        // Stream.Write writes everything or throws, so each block is written whole.
        done = 0;
        foreach (Block src in srcs)
        {
            writer.Write(src.ToSpan());
            done += (ulong)src.Len;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Adapts an <see cref="IReader"/> to a read-only <see cref="Stream"/> (Go: ToIOReader).</summary>
public sealed class ToIOReader<TReader>(TReader reader) : Stream where TReader : IReader
{
    private TReader _reader = reader;

    /// <summary>The last non-EOF error, if any.</summary>
    public Errno LastError { get; private set; }

    /// <inheritdoc/>
    public override int Read(Span<byte> buffer)
    {
        // A Block cannot hold a span, so read through a pooled array.
        byte[] tmp = System.Buffers.ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            var e = _reader.ReadToBlocks(BlockSeq.Of(Block.FromSafeSlice(tmp, 0, buffer.Length)), out ulong n);
            tmp.AsSpan(0, (int)n).CopyTo(buffer);
            if (e != Errno.NOERRNO && e != GoErr.EOF)
            {
                LastError = e;
                if (n == 0)
                {
                    throw e.ToException();
                }
            }
            return (int)n;
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(tmp);
        }
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <inheritdoc/>
    public override bool CanRead => true;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override bool CanWrite => false;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <inheritdoc/>
    public override void Flush() { }

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
