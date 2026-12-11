// Port of pkg/aio: aio.go, aio_unsafe.go, aio_linux_unsafe.go,
// aio_darwin.go, and aio_windows.go.
//
// Requests carry raw host addresses, as in Go. Managed buffers must be pinned
// (GC.AllocateArray with pinned: true, a pinned handle, or native memory)
// until their completion arrives. GoQueue workers are dedicated threads
// instead of goroutines. Go's LinuxQueue type is an alias of GoQueue on macOS
// and Windows; the port's NewLinuxQueue picks the implementation at run time.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sync;

namespace Gvx.Aio;

/// <summary>Thrown with Go's error text when a queue cannot be created.</summary>
public sealed class AioException(string message) : Exception(message);

/// <summary>
/// Runs several reads and writes on host file descriptors at once (Go:
/// Queue). A queue is not safe for concurrent use by several threads.
/// </summary>
public interface IQueue
{
    /// <summary>
    /// Cancels inflight operations and releases the queue's resources. It
    /// waits for cancellation, so the queue touches no request memory after
    /// it returns.
    /// </summary>
    void Destroy();

    /// <summary>The most operations the queue runs at once.</summary>
    long Cap();

    /// <summary>
    /// Enqueues an operation. Some queues start it only at the next
    /// <see cref="Wait"/>. Precondition: fewer than Cap() operations are inflight.
    /// </summary>
    void Add(Request req);

    /// <summary>
    /// Blocks until at least minCompletions operations complete, then appends
    /// every completed operation to cs. After an error only Destroy may be
    /// called. Precondition: 0 &lt;= minCompletions &lt;= Cap().
    /// </summary>
    Errno Wait(List<Completion> cs, long minCompletions);
}

/// <summary>Selects an operation (Go: Op).</summary>
public enum Op : byte
{
    /// <summary>A read into [Buf, Buf+Len) (Go: OpRead).</summary>
    Read,

    /// <summary>A write from [Buf, Buf+Len) (Go: OpWrite).</summary>
    Write,

    /// <summary>A read into the Len iovecs at Buf (Go: OpReadv).</summary>
    Readv,

    /// <summary>A write from the Len iovecs at Buf (Go: OpWritev).</summary>
    Writev,
}

/// <summary>The inputs of an operation (Go: Request).</summary>
public struct Request
{
    /// <summary>Copied to the completion's ID.</summary>
    public ulong ID;

    /// <summary>The operation.</summary>
    public Op Op;

    /// <summary>The host file descriptor.</summary>
    public int FD;

    /// <summary>The offset into FD.</summary>
    public long Off;

    /// <summary>A buffer or iovec array address, depending on Op.</summary>
    public nint Buf;

    /// <summary>A byte or iovec count, depending on Op.</summary>
    public long Len;
}

/// <summary>The outputs of an operation (Go: Completion).</summary>
public readonly record struct Completion(ulong ID, long Result)
{
    /// <summary>Returns NOERRNO if Result is a byte count, or the errno it holds.</summary>
    public Errno Err() => Result >= 0 ? Errno.NOERRNO : (Errno)(-Result);
}

/// <summary>Request helpers (Go: package aio functions).</summary>
public static class Aio
{
    /// <summary>
    /// Enqueues a read into the len bytes at dst. The memory must stay valid
    /// and pinned until the read completes.
    /// </summary>
    public static void Read(IQueue q, ulong id, int fd, long off, nint dst, long len) =>
        q.Add(new Request { ID = id, Op = Op.Read, FD = fd, Off = off, Buf = dst, Len = len });

    /// <summary>Enqueues a write from the len bytes at src. The memory must stay pinned until it completes.</summary>
    public static void Write(IQueue q, ulong id, int fd, long off, nint src, long len) =>
        q.Add(new Request { ID = id, Op = Op.Write, FD = fd, Off = off, Buf = src, Len = len });

    /// <summary>
    /// Enqueues a vectored read through the count iovecs at iovecs. The
    /// iovecs and the memory they name must stay pinned until it completes.
    /// </summary>
    public static void Readv(IQueue q, ulong id, int fd, long off, nint iovecs, long count) =>
        q.Add(new Request { ID = id, Op = Op.Readv, FD = fd, Off = off, Buf = iovecs, Len = count });

    /// <summary>Enqueues a vectored write. See <see cref="Readv"/>.</summary>
    public static void Writev(IQueue q, ulong id, int fd, long off, nint iovecs, long count) =>
        q.Add(new Request { ID = id, Op = Op.Writev, FD = fd, Off = off, Buf = iovecs, Len = count });

    /// <summary>
    /// Returns a LinuxQueue on Linux hosts and a GoQueue elsewhere. Throws
    /// <see cref="AioException"/> when cap exceeds uint.MaxValue; returns
    /// the io_setup(2) error otherwise.
    /// </summary>
    public static Errno NewLinuxQueue(long cap, out IQueue? q)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            q = GoQueue.New(cap);
            return Errno.NOERRNO;
        }
        Errno err = LinuxQueue.New(cap, out LinuxQueue? lq);
        q = lq;
        return err;
    }
}

/// <summary>Runs operations on a pool of worker threads (Go: GoQueue).</summary>
/// <remarks>
/// Go's channel handoff usually runs the woken worker goroutine on the
/// caller's own OS thread. A .NET worker thread needs a cross-thread wake
/// instead, so <see cref="Wait"/> runs requests that no worker has taken yet
/// on the calling thread. A serial queue still runs one request at a time, in
/// order: the worker and the waiter take requests under one lock, and the
/// worker stands aside while a thread is inside Wait.
/// </remarks>
public sealed class GoQueue : IQueue
{
    private readonly Chan<Request> _requests;
    private readonly Chan<Completion> _completions;
    private readonly Thread[] _workers;
    private readonly long _cap;
    private readonly long _extraProcs;
    private readonly Lock? _serialMu;

    private GoQueue(long cap, long workers, long extraProcs)
    {
        _cap = cap;
        _serialMu = workers == 1 ? new Lock() : null;
        _requests = new Chan<Request>(cap);
        _completions = new Chan<Completion>(cap);
        _extraProcs = extraProcs;
        _workers = new Thread[workers];
        for (long i = 0; i < workers; i++)
        {
            _workers[i] = new Thread(WorkerMain) { IsBackground = true, Name = "aio-worker" };
            _workers[i].Start();
        }
        if (extraProcs != 0)
        {
            Gomaxprocs.Gomaxprocs.Add(extraProcs);
        }
    }

    /// <summary>Returns a queue with cap workers that share the existing processor budget.</summary>
    public static GoQueue New(long cap) => new(cap, cap, 0);

    /// <summary>
    /// Returns a queue that runs one operation at a time, in order. It adds
    /// one to the gomaxprocs budget until destroyed, so its blocking host
    /// calls do not use the caller's budget.
    /// </summary>
    public static GoQueue NewSerial(long cap) => new(cap, 1, 1);

    private void WorkerMain()
    {
        // Go selects between the shutdown channel and the request channel.
        if (_serialMu is null)
        {
            while (_requests.Receive(out Request r))
            {
                _completions.Send(new Completion(r.ID, Execute(in r)));
            }
            return;
        }
        // A serial worker sleeps while Wait pauses the request channel, so
        // the waiter runs the requests without a lock handoff per request.
        while (_requests.WaitAvailable())
        {
            lock (_serialMu)
            {
                if (_requests.TryReceive(out Request r))
                {
                    _completions.Send(new Completion(r.ID, Execute(in r)));
                }
            }
        }
    }

    // Runs one request that no worker has taken, if the queue allows it now.
    // A serial queue hands the completion back directly when no earlier
    // completion is queued, which keeps the channel order; otherwise the
    // completion goes through the channel and direct is false.
    private bool RunOne(out Completion c, out bool direct)
    {
        c = default;
        direct = false;
        if (_serialMu is null)
        {
            if (!_requests.TryReceive(out Request r))
            {
                return false;
            }
            _completions.Send(new Completion(r.ID, Execute(in r)));
            return true;
        }
        if (!_requests.HasItems)
        {
            return false;
        }
        // The worker may hold the lock for the request it took before Wait
        // paused the channel. It holds it only for that request and then
        // leaves the rest to this thread, so waiting for the lock is short.
        // Waiting for a completion instead could miss the worker's release
        // and sleep with requests still queued.
        lock (_serialMu)
        {
            if (!_requests.TryReceive(out Request r))
            {
                return false;
            }
            c = new Completion(r.ID, Execute(in r));
            // Completions are only sent under the lock, so none can arrive
            // between this check and the caller's use of c.
            if (_completions.HasItems)
            {
                _completions.Send(c);
                return true;
            }
            direct = true;
            return true;
        }
    }

    // Returns the byte count or the negated errno, in Linux numbering.
    private static long Execute(in Request r)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
        {
            long sysno = r.Op switch
            {
                Op.Read => Sysno.Pread64,
                Op.Write => Sysno.Pwrite64,
                Op.Readv => Sysno.Preadv2,
                Op.Writev => Sysno.Pwritev2,
                _ => ThrowUnknownOp(r.Op),
            };
            return Posix.Syscall6(sysno, (ulong)r.FD, (ulong)r.Buf, (ulong)r.Len, (ulong)r.Off, 0, 0);
        }
        long res = r.Op switch
        {
            Op.Read => Posix.Pread(r.FD, Posix.SpanAt(r.Buf, (int)r.Len), r.Off),
            Op.Write => Posix.Pwrite(r.FD, Posix.SpanAt(r.Buf, (int)r.Len), r.Off),
            Op.Readv => Posix.Preadv2(r.FD, Iovecs(r), r.Off, 0),
            Op.Writev => Posix.Pwritev2(r.FD, Iovecs(r), r.Off, 0),
            _ => ThrowUnknownOp(r.Op),
        };
        return res >= 0 ? res : -(long)HostErrno.FromResult(res);
    }

    private static ReadOnlySpan<Iovec> Iovecs(in Request r) =>
        MemoryMarshal.Cast<byte, Iovec>(Posix.SpanAt(r.Buf, checked((int)r.Len * Unsafe.SizeOf<Iovec>())));

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static long ThrowUnknownOp(Op op) =>
        throw new InvalidOperationException("unknown op " + ((byte)op).ToString(CultureInfo.InvariantCulture));

    /// <inheritdoc/>
    public void Destroy()
    {
        _requests.Close();
        foreach (Thread t in _workers)
        {
            t.Join();
        }
        if (_extraProcs != 0)
        {
            Gomaxprocs.Gomaxprocs.Add(-_extraProcs);
        }
    }

    /// <inheritdoc/>
    public long Cap() => _cap;

    /// <inheritdoc/>
    public void Add(Request req) => _requests.Send(req);

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, long minCompletions)
    {
        if (_serialMu is null)
        {
            return WaitLoop(cs, minCompletions);
        }
        _requests.SetPaused(true);
        try
        {
            return WaitLoop(cs, minCompletions);
        }
        finally
        {
            _requests.SetPaused(false);
        }
    }

    private Errno WaitLoop(List<Completion> cs, long minCompletions)
    {
        long i = 0;
        while (true)
        {
            if (i < minCompletions)
            {
                if (!_completions.TryReceive(out Completion c0))
                {
                    if (RunOne(out c0, out bool direct))
                    {
                        if (!direct)
                        {
                            // Its completion is queued; the next pass takes it.
                            continue;
                        }
                    }
                    else
                    {
                        _completions.Receive(out c0);
                    }
                }
                cs.Add(c0);
                i++;
            }
            else if (_completions.TryReceive(out Completion c))
            {
                cs.Add(c);
                i++;
            }
            else
            {
                return Errno.NOERRNO;
            }
        }
    }
}

/// <summary>
/// A bounded channel (Go: make(chan T, cap)) with close-as-shutdown. Receive
/// spins briefly before blocking, since a worker usually answers within a
/// few microseconds; Go's scheduler hands such a wake to a spinning M.
/// </summary>
internal sealed class Chan<T>
{
    private const int SpinIterations = 30;

    private readonly T[] _ring;
    private readonly object _mu = new();
    private int _head;
    private int _count;
    private int _recvWaiters;
    private int _sendWaiters;
    private volatile bool _closed;
    private volatile bool _paused;

    // Signals WaitAvailable after a send, an unpause, or a close.
    private readonly Notification _available = new();

    public Chan(long cap) => _ring = new T[Math.Max(1, cap)];

    /// <summary>Blocks while the channel is full, then enqueues v.</summary>
    public void Send(T v)
    {
        lock (_mu)
        {
            while (_count == _ring.Length)
            {
                _sendWaiters++;
                Monitor.Wait(_mu);
                _sendWaiters--;
            }
            int tail = _head + _count;
            if (tail >= _ring.Length)
            {
                tail -= _ring.Length;
            }
            _ring[tail] = v;
            Volatile.Write(ref _count, _count + 1);
            // A sender waits only when the channel is full, so the waiters
            // here are receivers.
            if (_recvWaiters > 0)
            {
                Monitor.Pulse(_mu);
            }
        }
        if (!_paused)
        {
            _available.Notify();
        }
    }

    /// <summary>Reports whether a value is queued.</summary>
    public bool HasItems => Volatile.Read(ref _count) != 0;

    /// <summary>Dequeues without blocking.</summary>
    public bool TryReceive(out T v)
    {
        if (Volatile.Read(ref _count) == 0)
        {
            v = default!;
            return false;
        }
        lock (_mu)
        {
            return DequeueLocked(out v);
        }
    }

    /// <summary>Blocks until a value arrives, or returns false once closed.</summary>
    public bool Receive(out T v)
    {
        SpinWait spin = default;
        for (int i = 0; i < SpinIterations && Volatile.Read(ref _count) == 0 && !_closed; i++)
        {
            spin.SpinOnce(sleep1Threshold: -1);
        }
        lock (_mu)
        {
            while (_count == 0 && !_closed)
            {
                _recvWaiters++;
                Monitor.Wait(_mu);
                _recvWaiters--;
            }
            if (_closed)
            {
                v = default!;
                return false;
            }
            return DequeueLocked(out v);
        }
    }

    /// <summary>
    /// Blocks until a value is queued or the channel closes, without taking
    /// the value. Returns false once closed.
    /// </summary>
    public bool WaitAvailable()
    {
        while (true)
        {
            if (_closed)
            {
                return false;
            }
            if (Volatile.Read(ref _count) > 0 && !_paused)
            {
                return true;
            }
            // Notify after a send or unpause; the Parker spins before it
            // blocks, so a busy queue wakes its worker without a system call.
            _available.Receive();
        }
    }

    /// <summary>
    /// While paused, <see cref="WaitAvailable"/> blocks even if values are
    /// queued. Receive and TryReceive ignore the pause.
    /// </summary>
    public void SetPaused(bool paused)
    {
        lock (_mu)
        {
            _paused = paused;
        }
        if (!paused && Volatile.Read(ref _count) > 0)
        {
            _available.Notify();
        }
    }

    /// <summary>Wakes every receiver; later receives return false.</summary>
    public void Close()
    {
        lock (_mu)
        {
            _closed = true;
            Monitor.PulseAll(_mu);
        }
        _available.Notify();
    }

    private bool DequeueLocked(out T v)
    {
        if (_count == 0)
        {
            v = default!;
            return false;
        }
        v = _ring[_head];
        _ring[_head] = default!;
        _head = _head + 1 == _ring.Length ? 0 : _head + 1;
        Volatile.Write(ref _count, _count - 1);
        if (_sendWaiters > 0)
        {
            // Paused receivers may wait too; wake everyone.
            Monitor.PulseAll(_mu);
        }
        return true;
    }
}

/// <summary>
/// Runs operations with Linux native AIO (Go: LinuxQueue). Requests are
/// submitted by io_submit(2) in <see cref="Wait"/>. Linux runs most
/// buffered file operations synchronously inside io_submit; O_DIRECT reads,
/// and O_DIRECT writes that do not extend the file, usually run
/// asynchronously.
/// </summary>
public sealed class LinuxQueue : IQueue
{
    private const int SizeofIOEvent = 32;

    private readonly ulong _ctxID;
    private readonly IOCallback[] _iocbs;   // pinned
    private readonly ulong[] _iocbPtrs;     // pinned; _iocbPtrs[i] = &_iocbs[i]
    private readonly IOEvent[] _ioevs;      // pinned
    private int _pending;

    private LinuxQueue(ulong ctxID, long cap)
    {
        _ctxID = ctxID;
        _iocbs = GC.AllocateArray<IOCallback>((int)cap, pinned: true);
        _iocbPtrs = GC.AllocateArray<ulong>((int)cap, pinned: true);
        _ioevs = GC.AllocateArray<IOEvent>((int)cap, pinned: true);
        for (int i = 0; i < _iocbPtrs.Length; i++)
        {
            _iocbPtrs[i] = (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_iocbs, i);
        }
    }

    /// <summary>
    /// Go: NewLinuxQueue on Linux. Throws <see cref="AioException"/> when cap
    /// exceeds uint.MaxValue; returns the io_setup(2) error otherwise.
    /// </summary>
    public static Errno New(long cap, out LinuxQueue? q)
    {
        q = null;
        // io_setup(2) takes unsigned int nr_events.
        if (cap > uint.MaxValue)
        {
            throw new AioException($"capacity {cap.ToString(CultureInfo.InvariantCulture)} exceeds maximum {uint.MaxValue.ToString(CultureInfo.InvariantCulture)}");
        }
        Span<byte> ctx = stackalloc byte[8];
        ctx.Clear();
        long r = Posix.SyscallPtr2(Sysno.IoSetup, (ulong)cap, ctx, 0);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        q = new LinuxQueue(MemoryMarshal.Read<ulong>(ctx), cap);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void Destroy() => Posix.Syscall6(Sysno.IoDestroy, _ctxID, 0, 0, 0, 0, 0);

    /// <inheritdoc/>
    public long Cap() => _ioevs.Length;

    /// <inheritdoc/>
    public void Add(Request r)
    {
        ushort opcode = r.Op switch
        {
            Op.Read => (ushort)Linux.IOCB_CMD_PREAD,
            Op.Write => (ushort)Linux.IOCB_CMD_PWRITE,
            Op.Readv => (ushort)Linux.IOCB_CMD_PREADV,
            Op.Writev => (ushort)Linux.IOCB_CMD_PWRITEV,
            _ => (ushort)GoQueue.ThrowUnknownOp(r.Op),
        };
        // Go appends to a slice with capacity Cap(); one more panics there
        // and throws here.
        _iocbs[_pending] = new IOCallback
        {
            Data = r.ID,
            OpCode = opcode,
            FD = r.FD,
            Buf = (ulong)r.Buf,
            Bytes = (ulong)r.Len,
            Offset = r.Off,
        };
        _pending++;
    }

    /// <inheritdoc/>
    public Errno Wait(List<Completion> cs, long minCompletions)
    {
        // io_submit returns the number of accepted requests even if a later
        // one fails. Submit the rest before waiting for completions.
        for (int done = 0; done < _pending;)
        {
            nint ptrs = Marshal.UnsafeAddrOfPinnedArrayElement(_iocbPtrs, done);
            long n = Posix.Syscall6(Sysno.IoSubmit, _ctxID, (ulong)(_pending - done), (ulong)ptrs, 0, 0, 0);
            if (n < 0)
            {
                return HostErrno.FromResult(n);
            }
            done += (int)n;
        }
        _pending = 0;
        while (true)
        {
            ref AIORing ring = ref HostMemory.Ref<AIORing>((nint)_ctxID);
            if (ring.Magic == Linux.AIO_RING_MAGIC)
            {
                uint nr = ring.Nr;
                uint head = ring.Head;
                if (head >= nr)
                {
                    ThrowBadHead(head, nr);
                }
                uint origHead = head;
                uint tail = Volatile.Read(ref ring.Tail);
                while (head != tail)
                {
                    ref IOEvent ev = ref RingAt(ref ring, head);
                    cs.Add(new Completion(ev.Data, ev.Result));
                    head++;
                    if (head >= nr)
                    {
                        head = 0;
                    }
                    minCompletions--;
                }
                if (head != origHead)
                {
                    Volatile.Write(ref ring.Head, head);
                    if (minCompletions <= 0)
                    {
                        return Errno.NOERRNO;
                    }
                }
            }
            nint evs = Marshal.UnsafeAddrOfPinnedArrayElement(_ioevs, 0);
            long got = Posix.Syscall6(Sysno.IoGetevents, _ctxID, (ulong)minCompletions, (ulong)_ioevs.Length, (ulong)evs, 0, 0);
            if (got < 0)
            {
                Errno e = HostErrno.FromResult(got);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                return e;
            }
            for (int i = 0; i < got; i++)
            {
                cs.Add(new Completion(_ioevs[i].Data, _ioevs[i].Result));
            }
            return Errno.NOERRNO;
        }
    }

    // Precondition: idx < ring.Nr.
    private ref IOEvent RingAt(ref AIORing ring, uint idx) =>
        ref HostMemory.Ref<IOEvent>((nint)(_ctxID + ring.HeaderLength + (ulong)idx * SizeofIOEvent));

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowBadHead(uint head, uint nr) =>
        throw new InvalidOperationException($"aio_ring::head ({head.ToString(CultureInfo.InvariantCulture)}) >= aio_ring::nr ({nr.ToString(CultureInfo.InvariantCulture)})");
}
