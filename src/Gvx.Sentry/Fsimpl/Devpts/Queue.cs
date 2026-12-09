// Port of pkg/sentry/fsimpl/devpts/queue.go.
//
// Go keeps the wait buffer as a list of byte slices, one per write. The port
// keeps the bytes in one growable buffer and the chunk lengths in a ring, so
// steady-state writes do not allocate. Chunk boundaries are kept because the
// transformers process one chunk at a time, which is visible when a UTF-8
// rune spans two writes.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Usermem;
using Gvx.Waiter;

using Task = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>
/// One of the input or output queues between a pty master and replica (Go
/// queue). Written bytes go to the wait buffer; they are processed into the
/// read buffer as it has room.
/// </summary>
internal sealed partial class Queue(bool input)
{
    /// <summary>The maximum size of the wait buffer, TTYB_DEFAULT_MEM_LIMIT (Go waitBufMaxBytes).</summary>
    public const long WaitBufMaxBytes = 131072;

    internal readonly System.Threading.Lock Mu = new();

    // True for the input queue, whose transformer is the input transformer
    // (Go queue.transformer).
    internal readonly bool Input = input;

    // The processed bytes ready to read: _readBufArr[_readStart.._readStart+ReadLen].
    // The bytes lay out Go's readBuf slice, whose array is
    // _readBufArr[_readStart.._readStart+_readCap]: appends grow the
    // capacity as Go's append does, moving the bytes to the front and
    // zeroing the new tail as Go's fresh array would be, and reads advance
    // _readStart. The physical array is reused, so nothing allocates after
    // the first append. Checkpoints save the bytes up to the capacity.
    // _readBufSet is false while Go's slice is nil; _readZeroBase marks a
    // restored empty slice, which Go points at its zero-sized allocation.
    private byte[]? _readBufArr;
    private int _readStart;
    private int _readCap;
    private bool _readBufSet;
    private bool _readZeroBase;
    internal int ReadLen;

    // The physical size of the read buffer: more than Go's capacity can
    // reach, since the line discipline keeps the length near canonMaxBytes.
    private const int ReadBufPhysical = 2 * LineDiscipline.CanonMaxBytes;

    // The unprocessed bytes: _waitArr[_waitStart.._waitEnd], split into
    // chunks whose lengths are in the ring _chunks[_chunkHead..].
    private byte[]? _waitArr;
    private int _waitStart;
    private int _waitEnd;
    private int[] _chunks = new int[4];
    private int _chunkHead;
    private int _chunkCount;

    // Go's waitBuf slice header beyond its contents: whether it is not nil
    // (set by the first append, cleared by Flush), its capacity, which
    // grows as Go's append does, and whether it is Go's shared zero-sized
    // allocation, which a restore gives an empty slice. Checkpoints save
    // them.
    private bool _waitBufSet;
    private long _waitBufCap;
    private bool _waitBufZeroBase;

    // The number of bytes in the wait buffer (Go waitBufLen).
    internal ulong WaitBufLen;

    // Whether the read buffer can be read from (Go readable).
    internal bool Readable;

    /// <summary>The readable bytes. Mu must be held.</summary>
    internal ReadOnlySpan<byte> ReadBuf => _readBufArr is null ? default : _readBufArr.AsSpan(_readStart, ReadLen);

    /// <summary>Appends bytes to the read buffer. Mu must be held.</summary>
    internal void ReadBufAppend(ReadOnlySpan<byte> b)
    {
        if (b.IsEmpty)
        {
            // Go's append of nothing leaves a nil read buffer nil.
            return;
        }
        ReadBufGrow(b.Length);
        b.CopyTo(_readBufArr.AsSpan(_readStart + ReadLen));
        ReadLen += b.Length;
    }

    /// <summary>Appends one byte to the read buffer. Mu must be held.</summary>
    internal void ReadBufAppend(byte b)
    {
        ReadBufGrow(1);
        _readBufArr[_readStart + ReadLen] = b;
        ReadLen++;
    }

    // Makes room for n more bytes as Go's append does.
    [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(_readBufArr))]
    private void ReadBufGrow(int n)
    {
        if (_readBufArr is not null && ReadLen + n <= _readCap)
        {
            return;
        }
        ReadBufGrowSlow(n);
    }

    [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(_readBufArr))]
    private void ReadBufGrowSlow(int n)
    {
        int newCap = (int)GoSliceGrowth.Cap(_readBufSet ? _readCap : 0, ReadLen + n, 1, noscan: true);
        if (_readBufArr is null || _readBufArr.Length < newCap)
        {
            var arr = new byte[Math.Max(newCap, ReadBufPhysical)];
            _readBufArr?.AsSpan(_readStart, ReadLen).CopyTo(arr);
            _readBufArr = arr;
        }
        else
        {
            _readBufArr.AsSpan(_readStart, ReadLen).CopyTo(_readBufArr);
        }
        _readBufArr.AsSpan(ReadLen, newCap - ReadLen).Clear();
        _readStart = 0;
        _readCap = newCap;
        _readBufSet = true;
        _readZeroBase = false;
    }

    /// <summary>Drops the last n bytes of the read buffer. Mu must be held.</summary>
    internal void ReadBufTruncate(int n) => ReadLen -= n;

    private void ReadBufConsume(int n)
    {
        // Go: q.readBuf = q.readBuf[n:], which keeps the rest of the capacity.
        _readStart += n;
        _readCap -= n;
        ReadLen -= n;
    }

    /// <summary>Returns whether the queue is ready to be read from (Go readReadiness).</summary>
    public EventMask ReadReadiness()
    {
        lock (Mu)
        {
            return ReadLen > 0 && Readable ? EventMask.ReadableEvents : EventMask.None;
        }
    }

    /// <summary>Returns whether the queue is ready to be written to (Go writeReadiness).</summary>
    public EventMask WriteReadiness()
    {
        lock (Mu)
        {
            return WaitBufLen < WaitBufMaxBytes ? EventMask.WritableEvents : EventMask.None;
        }
    }

    /// <summary>Copies the number of readable bytes to args[2] (Go readableSize).</summary>
    public Errno ReadableSize(Task t, in Arch.SyscallArguments args)
    {
        int size;
        lock (Mu)
        {
            size = Readable ? ReadLen : 0;
        }
        return Marshalling.Marshaller.CopyOut(t, args[2].Pointer(), in size);
    }

    /// <summary>
    /// Reads from the queue to dst (Go read). pushed says whether bytes moved
    /// from the wait buffer; notifyEcho whether master readers may see echo.
    /// The line discipline's termios lock must be held for reading.
    /// </summary>
    public Errno Read(IContext ctx, IOSequence dst, LineDiscipline l, bool packet, out long n, out bool pushed, out bool notifyEcho)
    {
        n = 0;
        pushed = false;
        notifyEcho = false;
        lock (Mu)
        {
            if (!Readable)
            {
                return l.ReplicaHungUp() ? Errno.EIO : Errno.EAGAIN;
            }

            // In packet mode, a leading data header byte counts toward n.
            int pktHdrLen = 0;
            if (packet)
            {
                ReadOnlySpan<byte> hdr = [Linux.TIOCPKT_DATA];
                Errno herr = dst.CopyOut(ctx, hdr, out pktHdrLen);
                if (herr != Errno.NOERRNO)
                {
                    return herr;
                }
                dst = dst.DropFirst(pktHdrLen);
            }

            if (dst.NumBytes > LineDiscipline.CanonMaxBytes)
            {
                dst = dst.TakeFirst(LineDiscipline.CanonMaxBytes);
            }

            Errno err = dst.CopyOut(ctx, ReadBuf, out int copied);
            ReadBufConsume(copied);
            if (ReadLen == 0)
            {
                Readable = false;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // Move data from the wait buffer to the read buffer.
            int nPushed = PushWaitBufLocked(l, out notifyEcho);
            n = copied + pktHdrLen;
            pushed = nPushed > 0;
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// Writes src to the queue (Go write). notifyEcho says whether master
    /// readers may see echo. The termios lock must be held for reading.
    /// </summary>
    public Errno Write(IContext ctx, IOSequence src, LineDiscipline l, out long n, out bool notifyEcho)
    {
        n = 0;
        notifyEcho = false;
        lock (Mu)
        {
            long copyLen = src.NumBytes;
            ulong room = (ulong)WaitBufMaxBytes - WaitBufLen;
            if (room == 0 && copyLen > 0)
            {
                return Errno.EAGAIN;
            }
            if ((ulong)copyLen > room)
            {
                copyLen = (long)room;
                src = src.TakeFirst(copyLen);
            }
            int copied = 0;
            if (copyLen > 0)
            {
                Span<byte> dst = WaitBufReserve((int)copyLen);
                Errno err = src.CopyIn(ctx, dst, out copied);
                if (err != Errno.NOERRNO)
                {
                    // Go drops the partially filled chunk on a failed copy.
                    return err;
                }
                WaitBufCommit(copied);
            }
            PushWaitBufLocked(l, out notifyEcho);
            n = copied;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Writes b to the queue and processes it (Go writeBytes).</summary>
    public bool WriteBytes(ReadOnlySpan<byte> b, LineDiscipline l)
    {
        lock (Mu)
        {
            b.CopyTo(WaitBufReserve(b.Length));
            WaitBufCommit(b.Length);
            PushWaitBufLocked(l, out bool notifyEcho);
            return notifyEcho;
        }
    }

    /// <summary>
    /// Fills the read buffer from the wait buffer (Go pushWaitBufLocked).
    /// Returns the number of bytes consumed. Mu must be held.
    /// </summary>
    internal int PushWaitBufLocked(LineDiscipline l, out bool notifyEcho)
    {
        notifyEcho = false;
        if (WaitBufLen == 0)
        {
            return 0;
        }
        int total = 0;
        while (_chunkCount > 0)
        {
            int len = _chunks[_chunkHead];
            ReadOnlySpan<byte> chunk = _waitArr.AsSpan(_waitStart, len);
            int n = Input ? l.TransformInput(this, chunk, out bool echo) : l.TransformOutput(this, chunk, out echo);
            total += n;
            notifyEcho = notifyEcho || echo;
            _waitStart += n;
            if (n != len)
            {
                // The read buffer filled up before the chunk was consumed.
                _chunks[_chunkHead] = len - n;
                break;
            }
            _chunkHead = (_chunkHead + 1) % _chunks.Length;
            _chunkCount--;
            // Go: q.waitBuf = q.waitBuf[i:].
            _waitBufCap--;
        }
        WaitBufLen -= (ulong)total;
        if (_chunkCount == 0)
        {
            _waitStart = _waitEnd = 0;
            _chunkHead = 0;
        }
        return total;
    }

    // Returns room for n bytes at the end of the wait buffer.
    private Span<byte> WaitBufReserve(int n)
    {
        int used = _waitEnd - _waitStart;
        if (_waitArr is null || _waitEnd + n > _waitArr.Length)
        {
            int need = used + n;
            if (_waitArr is not null && need <= _waitArr.Length)
            {
                _waitArr.AsSpan(_waitStart, used).CopyTo(_waitArr);
            }
            else
            {
                int cap = Math.Max(_waitArr?.Length * 2 ?? 0, Math.Max(need, 4096));
                var arr = new byte[cap];
                _waitArr?.AsSpan(_waitStart, used).CopyTo(arr);
                _waitArr = arr;
            }
            _waitStart = 0;
            _waitEnd = used;
        }
        return _waitArr.AsSpan(_waitEnd, n);
    }

    // Appends the n reserved bytes as one chunk (Go waitBufAppend).
    private void WaitBufCommit(int n)
    {
        if (_chunkCount == _chunks.Length)
        {
            var chunks = new int[_chunks.Length * 2];
            for (int i = 0; i < _chunkCount; i++)
            {
                chunks[i] = _chunks[(_chunkHead + i) % _chunks.Length];
            }
            _chunks = chunks;
            _chunkHead = 0;
        }
        _chunks[(_chunkHead + _chunkCount) % _chunks.Length] = n;
        _chunkCount++;
        if (_chunkCount > _waitBufCap)
        {
            _waitBufCap = GoSliceGrowth.Cap(_waitBufCap, _chunkCount, 24, noscan: false);
            _waitBufZeroBase = false;
        }
        _waitBufSet = true;
        _waitEnd += n;
        WaitBufLen += (ulong)n;
    }

    /// <summary>Discards the read and wait buffers (Go flush; Linux __tty_perform_flush).</summary>
    public void Flush()
    {
        lock (Mu)
        {
            _readStart = 0;
            ReadLen = 0;
            // Go sets both buffers to nil.
            _readCap = 0;
            _readBufSet = false;
            _readZeroBase = false;
            _waitBufSet = false;
            _waitBufCap = 0;
            _waitBufZeroBase = false;
            Readable = false;
            _waitStart = _waitEnd = 0;
            _chunkHead = 0;
            _chunkCount = 0;
            WaitBufLen = 0;
        }
    }
}
