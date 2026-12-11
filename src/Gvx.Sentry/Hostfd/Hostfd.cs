// Port of pkg/sentry/hostfd: hostfd.go, hostfd_unsafe.go, hostfd_linux.go,
// hostfd_darwin.go, and hostfd_windows.go.
//
// Go hands the kernel raw block addresses. Array-backed blocks can move, so
// the multi-block path pins their arrays for the length of the call: the
// first array with `fixed` inside Gvx.Interop.Posix, any other with GCHandle. Go's sync.Pool of *ReadWriterAt becomes a mutable struct, which needs
// no pool.

using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Safemem;

namespace Gvx.Sentry.Hostfd;

/// <summary>
/// Reads from and writes to a host file descriptor as a safemem reader and
/// writer (Go: ReadWriterAt). An offset of -1 uses the descriptor's file
/// offset; otherwise each call advances the offset by the count moved.
/// </summary>
public struct ReadWriterAt(int fd, long offset, uint flags) : IReader, IWriter
{
    private readonly int _fd = fd;
    private long _offset = offset;
    private readonly uint _flags = flags;

    /// <summary>The offset of the next call, or -1.</summary>
    public readonly long Offset => _offset;

    /// <summary>Implements IReader.ReadToBlocks.</summary>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        if (dsts.IsEmpty)
        {
            n = 0;
            return Errno.NOERRNO;
        }
        Errno err = Hostfd.Preadv2(_fd, dsts, _offset, _flags, out n);
        if (_offset >= 0)
        {
            _offset += (long)n;
        }
        return err;
    }

    /// <summary>Implements IWriter.WriteFromBlocks.</summary>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        if (srcs.IsEmpty)
        {
            n = 0;
            return Errno.NOERRNO;
        }
        Errno err = Hostfd.Pwritev2(_fd, srcs, _offset, _flags, out n);
        if (_offset >= 0)
        {
            _offset += (long)n;
        }
        return err;
    }
}

/// <summary>Efficient I/O with host file descriptors (Go: package hostfd).</summary>
public static class Hostfd
{
    /// <summary>The most iovecs a readv, writev, preadv, or pwritev host call takes (UIO_MAXIOV).</summary>
    public const long MaxReadWriteIov = 1024;

    /// <summary>The most iovecs a sendmsg or recvmsg host call takes (UIO_MAXIOV).</summary>
    public const long MaxSendRecvMsgIov = 1024;

    // Sequences up to this many blocks build their iovecs on the stack.
    private const int StackIovecs = 8;

    /// <summary>
    /// Go: GetReadWriterAt. Returns a reader and writer over fd at offset
    /// with preadv2(2) and pwritev2(2) flags. fd must stay open while in use.
    /// </summary>
    public static ReadWriterAt GetReadWriterAt(int fd, long offset, uint flags) => new(fd, offset, flags);

    /// <summary>
    /// Reads up to dsts.NumBytes bytes from fd into dsts. offset and flags
    /// are as for preadv2(2). n is zero on error; reading nothing at all is
    /// <see cref="GoErr.EOF"/>.
    /// </summary>
    /// <remarks>Preconditions: !dsts.IsEmpty.</remarks>
    public static Errno Preadv2(int fd, BlockSeq dsts, long offset, uint flags, out ulong n)
    {
        // No buffering is needed: host system calls return EFAULT for bad
        // addresses instead of raising SIGBUS.
        long r;
        if (flags == 0 && dsts.NumBlocks() == 1)
        {
            // read(2) or pread(2) avoid building iovecs.
            Span<byte> dst = dsts.Head().ToSpan();
            r = offset == -1 ? Posix.Read(fd, dst) : Posix.Pread(fd, dst, offset);
        }
        else
        {
            r = IovecsReadWrite(false, fd, dsts, offset, flags);
        }
        if (r < 0)
        {
            n = 0;
            return HostErrno.FromResult(r);
        }
        n = (ulong)r;
        return r == 0 ? GoErr.EOF : Errno.NOERRNO;
    }

    /// <summary>
    /// Writes up to srcs.NumBytes bytes from srcs to fd. offset and flags
    /// are as for pwritev2(2). n is zero on error.
    /// </summary>
    /// <remarks>Preconditions: !srcs.IsEmpty.</remarks>
    public static Errno Pwritev2(int fd, BlockSeq srcs, long offset, uint flags, out ulong n)
    {
        long r;
        if (flags == 0 && srcs.NumBlocks() == 1)
        {
            // write(2) or pwrite(2) avoid building iovecs.
            ReadOnlySpan<byte> src = srcs.Head().ToSpan();
            r = offset == -1 ? Posix.Write(fd, src) : Posix.Pwrite(fd, src, offset);
        }
        else
        {
            r = IovecsReadWrite(true, fd, srcs, offset, flags);
        }
        if (r < 0)
        {
            n = 0;
            return HostErrno.FromResult(r);
        }
        n = (ulong)r;
        return Errno.NOERRNO;
    }

    // Go: safemem.IovecsFromBlockSeq followed by iovecsReadWrite. Returns the
    // total moved, or a negated errno when the first call fails. A failure
    // after some bytes moved reports the partial count, as Linux does.
    private static long IovecsReadWrite(bool write, int fd, BlockSeq bs, long offset, uint flags)
    {
        int nb = bs.NumBlocks();
        Iovec[]? rentedIovs = null;
        bool[]? rentedFlags = null;
        scoped Span<Iovec> iovs;
        scoped Span<bool> inArray;
        if (nb <= StackIovecs)
        {
            iovs = stackalloc Iovec[StackIovecs];
            inArray = stackalloc bool[StackIovecs];
        }
        else
        {
            iovs = rentedIovs = ArrayPool<Iovec>.Shared.Rent(nb);
            inArray = rentedFlags = ArrayPool<bool>.Shared.Rent(nb);
        }
        var pins = new Pins();
        try
        {
            // Blocks of the first array hold offsets that Posix turns into
            // addresses once it pins that array.
            byte[]? primary = null;
            int i = 0;
            foreach (Block b in bs)
            {
                nint addr = b.Start;
                bool rel = false;
                if (b.Array is { } array)
                {
                    primary ??= array;
                    rel = ReferenceEquals(array, primary);
                    if (!rel)
                    {
                        addr = pins.AddressOf(array, b.Start);
                    }
                }
                iovs[i] = new Iovec { Base = addr, Len = (ulong)b.Len };
                inArray[i] = rel;
                i++;
            }
            return ReadWriteChunks(write, fd, iovs[..nb], inArray[..nb], primary, offset, flags);
        }
        finally
        {
            pins.Release();
            if (rentedIovs is not null)
            {
                ArrayPool<Iovec>.Shared.Return(rentedIovs);
                ArrayPool<bool>.Shared.Return(rentedFlags!);
            }
        }
    }

    // Go: iovecsReadWrite. Issues one call per MaxReadWriteIov iovecs and
    // stops after a short transfer.
    private static long ReadWriteChunks(bool write, int fd, Span<Iovec> iovs, ReadOnlySpan<bool> inArray, byte[]? primary, long offset, uint flags)
    {
        long total = 0;
        for (int start = 0; start < iovs.Length; start += (int)MaxReadWriteIov)
        {
            bool last = true;
            int size = iovs.Length - start;
            if (size > MaxReadWriteIov)
            {
                last = false;
                size = (int)MaxReadWriteIov;
            }
            long curOff = offset;
            if (offset >= 0)
            {
                curOff = offset + total;
            }
            Span<Iovec> chunk = iovs.Slice(start, size);
            ReadOnlySpan<bool> rel = inArray.Slice(start, size);
            long cur = write
                ? Posix.Pwritev2(fd, chunk, rel, primary, curOff, (int)flags)
                : Posix.Preadv2(fd, chunk, rel, primary, curOff, (int)flags);
            if (cur < 0)
            {
                return total > 0 ? total : cur;
            }
            total += cur;
            if (last)
            {
                break;
            }
            ulong curTotal = 0;
            foreach (Iovec iov in chunk)
            {
                curTotal += iov.Len;
            }
            if ((ulong)cur < curTotal)
            {
                break;
            }
        }
        return total;
    }

    // Pins arrays other than the first behind array-backed blocks.
    // Consecutive blocks usually share one array, so one handle serves a run.
    internal struct Pins
    {
        private byte[]? _last;
        private nint _lastBase;
        private GCHandle _first;
        private GCHandle[]? _more;
        private int _count;

        public nint AddressOf(byte[] array, nint offset)
        {
            if (!ReferenceEquals(array, _last))
            {
                _lastBase = Pin(array);
                _last = array;
            }
            return _lastBase + offset;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private nint Pin(byte[] array)
        {
            var h = GCHandle.Alloc(array, GCHandleType.Pinned);
            if (_count == 0)
            {
                _first = h;
            }
            else
            {
                if (_more is null || _more.Length < _count)
                {
                    GCHandle[] grown = ArrayPool<GCHandle>.Shared.Rent(Math.Max(8, _count * 2));
                    _more?.AsSpan().CopyTo(grown);
                    if (_more is not null)
                    {
                        ArrayPool<GCHandle>.Shared.Return(_more);
                    }
                    _more = grown;
                }
                _more[_count - 1] = h;
            }
            _count++;
            return h.AddrOfPinnedObject();
        }

        public void Release()
        {
            if (_count == 0)
            {
                return;
            }
            _first.Free();
            for (int i = 0; i < _count - 1; i++)
            {
                _more![i].Free();
            }
            if (_more is not null)
            {
                ArrayPool<GCHandle>.Shared.Return(_more, clearArray: true);
            }
            _count = 0;
            _last = null;
        }
    }
}
