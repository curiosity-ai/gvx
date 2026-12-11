// Port of pkg/tcpip/link/qdisc/fifo/fifo.go.
//
// Each queue dispatcher runs on a dedicated background thread, as Go runs a
// goroutine, and Close joins them as Go waits on its WaitGroup.

using System.Threading;
using Gvx.Sleep;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Qdisc.Fifo;

/// <summary>One queue and the thread that drains it (fifo.queueDispatcher).</summary>
internal sealed class QueueDispatcher
{
    internal ILinkWriter Lower = null!;
    internal readonly Lock Mu = new();
    internal PacketBufferCircularList Queue;
    internal readonly Waker NewPacketWaker = new();
    internal readonly Waker CloseWaker = new();

    /// <summary>Drains the queue in batches until closed (dispatchLoop).</summary>
    internal void DispatchLoop()
    {
        var s = new Sleeper();
        s.AddWaker(NewPacketWaker);
        s.AddWaker(CloseWaker);
        try
        {
            var batch = default(PacketBufferList);
            while (true)
            {
                Waker? w = s.Fetch(true);
                if (w == CloseWaker)
                {
                    lock (Mu)
                    {
                        for (PacketBuffer? p = Queue.RemoveFront(); p is not null; p = Queue.RemoveFront())
                        {
                            p.DecRef();
                        }
                        Queue.DecRef();
                    }
                    return;
                }
                if (w != NewPacketWaker)
                {
                    throw new InvalidOperationException("unknown waker");
                }

                Mu.Enter();
                for (PacketBuffer? pkt = Queue.RemoveFront(); pkt is not null; pkt = Queue.RemoveFront())
                {
                    batch.PushBack(pkt);
                    if (batch.Len() < Fifo.BatchSize && !Queue.IsEmpty())
                    {
                        continue;
                    }
                    Mu.Exit();
                    _ = Lower.WritePackets(batch, out _);
                    batch.Reset();
                    Mu.Enter();
                }
                Mu.Exit();
            }
        }
        finally
        {
            s.Done();
        }
    }
}

/// <summary>A FIFO queueing discipline with one or more queues (fifo.discipline).</summary>
internal sealed class Discipline : IQueueingDiscipline
{
    private const int QDiscClosed = 1;

    private readonly QueueDispatcher[] _dispatchers;
    private readonly Thread[] _threads;
    private int _closed;

    internal Discipline(ILinkWriter lower, int n, int queueLen)
    {
        _dispatchers = new QueueDispatcher[n];
        _threads = new Thread[n];
        for (int i = 0; i < n; i++)
        {
            var qd = new QueueDispatcher { Lower = lower };
            qd.Queue.Init(queueLen);
            _dispatchers[i] = qd;
            _threads[i] = new Thread(qd.DispatchLoop) { IsBackground = true, Name = "fifo-qdisc" };
            _threads[i].Start();
        }
    }

    /// <summary>Queues the packet for its hash's dispatcher (WritePacket).</summary>
    public Error? WritePacket(PacketBuffer pkt)
    {
        if (Volatile.Read(ref _closed) == QDiscClosed)
        {
            return ErrClosedForSend.Instance;
        }
        QueueDispatcher qd = _dispatchers[(int)((long)pkt.Hash % _dispatchers.Length)];
        bool haveSpace;
        lock (qd.Mu)
        {
            if (Volatile.Read(ref _closed) == QDiscClosed)
            {
                return ErrClosedForSend.Instance;
            }
            haveSpace = qd.Queue.HasSpace();
            if (haveSpace)
            {
                qd.Queue.PushBack(pkt.IncRef());
            }
        }
        if (!haveSpace)
        {
            return ErrNoBufferSpace.Instance;
        }
        qd.NewPacketWaker.Assert();
        return null;
    }

    /// <summary>Stops the dispatchers after they drop their queued packets (Close).</summary>
    public void Close()
    {
        Volatile.Write(ref _closed, QDiscClosed);
        foreach (QueueDispatcher qd in _dispatchers)
        {
            qd.CloseWaker.Assert();
        }
        foreach (Thread t in _threads)
        {
            t.Join();
        }
    }
}

/// <summary>Functions and constants of package fifo.</summary>
public static class Fifo
{
    /// <summary>The largest batch written to the lower endpoint at once (BatchSize).</summary>
    public const int BatchSize = 47;

    /// <summary>Creates a discipline with n queues of queueLen packets over lower (New).</summary>
    public static IQueueingDiscipline New(ILinkWriter lower, long n, long queueLen) => new Discipline(lower, (int)n, (int)queueLen);
}
