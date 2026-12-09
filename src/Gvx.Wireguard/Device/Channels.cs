// Port of golang.zx2c4.com/wireguard/device/channels.go and pools.go, with
// the Go channel, WaitGroup, and sync.Pool pieces they rely on.

using System.Runtime.CompilerServices;

namespace Gvx.Wireguard;

/// <summary>
/// A bounded Go channel: blocking and non-blocking send and receive, and
/// close after which receivers drain the buffer and then see false.
/// </summary>
internal sealed class GoChan<T>
{
    private readonly T[] _buf;
    private readonly object _mu = new();
    private int _head;
    private int _count;
    private bool _closed;
    private int _waitingReceivers;
    private int _waitingSenders;

    public GoChan(int capacity) => _buf = new T[capacity];

    /// <summary>len(c).</summary>
    public int Count => Volatile.Read(ref _count);

    /// <summary>c &lt;- v; throws after Close, as Go panics.</summary>
    public void Send(T v)
    {
        lock (_mu)
        {
            while (_count == _buf.Length && !_closed)
            {
                _waitingSenders++;
                Monitor.Wait(_mu);
                _waitingSenders--;
            }
            if (_closed)
            {
                ThrowClosed();
            }
            Push(v);
        }
    }

    /// <summary>select { case c &lt;- v: return true; default: return false }.</summary>
    public bool TrySend(T v)
    {
        lock (_mu)
        {
            if (_closed)
            {
                ThrowClosed();
            }
            if (_count == _buf.Length)
            {
                return false;
            }
            Push(v);
            return true;
        }
    }

    private void Push(T v)
    {
        _buf[(_head + _count) % _buf.Length] = v;
        Volatile.Write(ref _count, _count + 1);
        if (_waitingReceivers > 0)
        {
            Monitor.Pulse(_mu);
        }
    }

    private T Pop()
    {
        T v = _buf[_head];
        _buf[_head] = default!;
        _head = (_head + 1) % _buf.Length;
        Volatile.Write(ref _count, _count - 1);
        if (_waitingSenders > 0)
        {
            Monitor.Pulse(_mu);
        }
        return v;
    }

    /// <summary>v, ok := &lt;-c. Blocks until a value or close.</summary>
    public bool Receive(out T v)
    {
        // Spin briefly before blocking: handoffs between pipeline stages are short.
        for (int i = 0; i < 64 && Volatile.Read(ref _count) == 0 && !Volatile.Read(ref _closed); i++)
        {
            Thread.SpinWait(8);
        }
        lock (_mu)
        {
            while (_count == 0)
            {
                if (_closed)
                {
                    v = default!;
                    return false;
                }
                _waitingReceivers++;
                Monitor.Wait(_mu);
                _waitingReceivers--;
            }
            v = Pop();
            return true;
        }
    }

    /// <summary>select { case v := &lt;-c: return true; default: return false }.</summary>
    public bool TryReceive(out T v)
    {
        lock (_mu)
        {
            if (_count == 0)
            {
                v = default!;
                return false;
            }
            v = Pop();
            return true;
        }
    }

    /// <summary>close(c).</summary>
    public void Close()
    {
        lock (_mu)
        {
            _closed = true;
            Monitor.PulseAll(_mu);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowClosed() => throw new InvalidOperationException("send on closed channel");
}

/// <summary>A sync.WaitGroup.</summary>
internal sealed class WaitGroup
{
    private readonly object _mu = new();
    private int _n;

    public void Add(int n)
    {
        lock (_mu)
        {
            _n += n;
            if (_n < 0)
            {
                throw new InvalidOperationException("sync: negative WaitGroup counter");
            }
            if (_n == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    public void Done() => Add(-1);

    public void Wait()
    {
        lock (_mu)
        {
            while (_n != 0)
            {
                Monitor.Wait(_mu);
            }
        }
    }
}

/// <summary>A queue whose channel closes once every writer is done (outboundQueue, inboundQueue, handshakeQueue).</summary>
internal sealed class WorkQueue<T>
{
    private int _writers = 1;

    public readonly GoChan<T> C;

    public WorkQueue(int size) => C = new GoChan<T>(size);

    /// <summary>wg.Add(n).</summary>
    public void Add(int n) => Interlocked.Add(ref _writers, n);

    /// <summary>wg.Done(); closes the channel at zero.</summary>
    public void Done()
    {
        if (Interlocked.Decrement(ref _writers) == 0)
        {
            C.Close();
        }
    }
}

/// <summary>
/// A sync.Mutex used across threads as a completion signal: the producer
/// locks it, a worker unlocks it, and the consumer waits by locking it.
/// </summary>
internal sealed class DoneGate
{
    private volatile bool _locked;

    public void Lock()
    {
        if (!_locked)
        {
            _locked = true;
            return;
        }
        for (int i = 0; i < 200 && _locked; i++)
        {
            Thread.SpinWait(16);
        }
        lock (this)
        {
            while (_locked)
            {
                Monitor.Wait(this);
            }
            _locked = true;
        }
    }

    public void Unlock()
    {
        lock (this)
        {
            _locked = false;
            Monitor.PulseAll(this);
        }
    }

    public void Reset() => _locked = false;
}

/// <summary>A sync.Pool with a lock-protected free list; unbounded (PreallocatedBuffersPerPool is 0).</summary>
internal sealed class WaitPool<T>(Func<T> create)
    where T : class
{
    private readonly Lock _mu = new();
    private T[] _free = new T[64];
    private int _n;

    public T Get()
    {
        lock (_mu)
        {
            if (_n > 0)
            {
                T v = _free[--_n];
                _free[_n] = null!;
                return v;
            }
        }
        return create();
    }

    public void Put(T v)
    {
        lock (_mu)
        {
            if (_n == _free.Length)
            {
                if (_n >= 1 << 16)
                {
                    return;
                }
                Array.Resize(ref _free, _n * 2);
            }
            _free[_n++] = v;
        }
    }
}
