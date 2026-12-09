// Port of containerd/v2 pkg/shim/publisher.go, with pkg/ttrpcutil
// (client.go) and pkg/dialer: the publisher that forwards the shim's events
// to containerd's ttRPC events service, retrying failed events from a queue.

using System.Net.Sockets;
using System.Threading.Channels;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Gvx.Containerd.Services.Ttrpc.Events.V1.Proto;
using Gvx.Containerd.Types.Proto;
using Gvx.Errors;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;
using Gvx.Time;

namespace Gvx.Containerd;

/// <summary>A lazily dialed ttRPC client to containerd (Go: ttrpcutil.Client).</summary>
public sealed class TtrpcutilClient
{
    private const long DialTimeoutNanos = 5_000_000_000;

    private readonly Lock _mu = new();
    private readonly string _address;
    private Client? _client;
    private bool _closed;

    /// <summary>Go: ttrpcutil.NewClient. Nothing is dialed until the first call.</summary>
    public TtrpcutilClient(string address) => _address = address;

    // Go: the connector: dialer.ContextDialer with a five-second timeout.
    private Client Connect()
    {
        int fd;
        try
        {
            fd = Dial(_address, DialTimeoutNanos);
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to connect: {e.Message}", e);
        }
        return new Client(new SocketConnection(new Socket(new SafeSocketHandle(fd, ownsHandle: true))));
    }

    /// <summary>
    /// Go: dialer.timeoutDialer: dials address ("unix://" optional), retrying
    /// every 10 ms while the socket does not exist, until timeout.
    /// </summary>
    public static int Dial(string address, long timeoutNanos)
    {
        string path = address.StartsWith("unix://", StringComparison.Ordinal) ? address["unix://".Length..] : address;
        long deadline = Environment.TickCount64 + timeoutNanos / 1_000_000;
        while (true)
        {
            try
            {
                return ShimUtil.AnonDialer("unix://" + path, TimeSpan.Zero);
            }
            catch (NetOpError e) when (e.Err == Errno.ENOENT)
            {
                if (Environment.TickCount64 >= deadline)
                {
                    throw new RunscException($"dial {address}: timeout");
                }
                Thread.Sleep(10);
            }
        }
    }

    /// <summary>Go: Reconnect: closes the old connection and dials again.</summary>
    public void Reconnect()
    {
        lock (_mu)
        {
            if (_closed)
            {
                throw new RunscException("client is closed");
            }
            _client?.Dispose();
            _client = null;
            _client = Connect();
        }
    }

    /// <summary>Go: Client: the connection, dialed on first use.</summary>
    public Client Get()
    {
        lock (_mu)
        {
            return _client ??= Connect();
        }
    }

    /// <summary>Go: Close.</summary>
    public void Close()
    {
        lock (_mu)
        {
            _closed = true;
            _client?.Dispose();
        }
    }
}

/// <summary>Forwards events to containerd over ttRPC (Go: RemoteEventsPublisher).</summary>
public sealed class RemoteEventsPublisher : IPublisher
{
    /// <summary>The ttRPC service of containerd's events.</summary>
    public const string EventsService = "containerd.services.events.ttrpc.v1.Events";

    private const int QueueSize = 2048;
    private const int MaxRequeue = 5;
    private const long ForwardTimeoutNanos = 5_000_000_000;

    private readonly TtrpcutilClient _client;
    private readonly Channel<Item> _requeue = Channel.CreateBounded<Item>(new BoundedChannelOptions(QueueSize) { SingleReader = true });
    private readonly CancellationTokenSource _closed = new();
    private int _closeOnce;

    private sealed class Item(Envelope ev, string ns)
    {
        public readonly Envelope Ev = ev;
        public readonly string Namespace = ns;
        public int Count;
    }

    private RemoteEventsPublisher(string address) => _client = new TtrpcutilClient(address);

    /// <summary>Go: NewPublisher. Starts the retry queue's thread.</summary>
    public static RemoteEventsPublisher New(string address)
    {
        var l = new RemoteEventsPublisher(address);
        var t = new Thread(l.ProcessQueue) { IsBackground = true, Name = "events-requeue" };
        t.Start();
        return l;
    }

    /// <summary>Canceled once the publisher closes (Go: Done).</summary>
    public CancellationToken Done => _closed.Token;

    /// <summary>The time stamped on events; tests pin it.</summary>
    internal static Func<GoTime> Now = GoTime.Now;

    /// <summary>Delays a requeued event by its retry count in seconds; tests shorten it.</summary>
    internal static long RequeueDelayNanos = 1_000_000_000;

    /// <summary>Go: Close: closes the connection and the done channel.</summary>
    public void Close()
    {
        _client.Close();
        if (Interlocked.Exchange(ref _closeOnce, 1) == 0)
        {
            _closed.Cancel();
        }
    }

    private void ProcessQueue()
    {
        ChannelReader<Item> r = _requeue.Reader;
        while (r.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
        {
            while (r.TryRead(out Item? i))
            {
                if (i.Count > MaxRequeue)
                {
                    Gvx.Log.Warningf($"evicting {i.Ev.Topic} from queue because of retry count");
                    continue;
                }
                try
                {
                    ForwardRequest(i.Namespace, new ForwardRequest { Envelope = i.Ev });
                }
                catch (Exception e) when (IsErr(e))
                {
                    Gvx.Log.Warningf($"forward event: {e.Message}");
                    Queue(i);
                }
            }
        }
    }

    // Go: queue: requeues i after count seconds.
    private void Queue(Item i)
    {
        var t = new Thread(() =>
        {
            i.Count++;
            Thread.Sleep(TimeSpan.FromTicks(RequeueDelayNanos * i.Count / 100));
            _requeue.Writer.WriteAsync(i).AsTask().GetAwaiter().GetResult();
        })
        { IsBackground = true, Name = "events-requeue-delay" };
        t.Start();
    }

    /// <summary>
    /// Forwards evt on topic; a failed event is queued for a retry and the
    /// error thrown (Go: Publish).
    /// </summary>
    public void Publish(ShimContext ctx, string topic, IMessage evt)
    {
        string ns = Namespaces.NamespaceRequired(ctx);
        Envelope ev = NewEnvelope(ns, topic, evt, Now());
        var i = new Item(ev, ns);
        try
        {
            ForwardRequest(ns, new ForwardRequest { Envelope = ev });
        }
        catch (Exception e) when (IsErr(e))
        {
            Queue(i);
            throw;
        }
    }

    /// <summary>The envelope of evt (Go: typeurl.MarshalAnyToProto and types.Envelope).</summary>
    public static Envelope NewEnvelope(string ns, string topic, IMessage evt, GoTime now) => new()
    {
        Timestamp = new Timestamp { Seconds = now.Unix(), Nanos = (int)now.Nanosecond() },
        Namespace = ns,
        Topic = topic,
        Event = new Any { TypeUrl = evt.Descriptor.FullName, Value = evt.ToByteString() },
    };

    private static bool IsErr(Exception e) => e is RunscException or RpcException or IOException or SocketException or ObjectDisposedException;

    // Go: ttrpc.ErrClosed, which the client returns once its connection ends.
    private static bool IsClosed(Exception e) =>
        e is RpcException { StatusCode: StatusCode.Unavailable } r && r.Status.Detail == "ttrpc: closed" ||
        e is SocketException or IOException or ObjectDisposedException;

    private void ForwardRequest(string ns, ForwardRequest req)
    {
        KeyValuePair<string, string>[] md = [new(Namespaces.TTRPCHeader, ns)];
        try
        {
            Client c = _client.Get();
            c.Call(EventsService, "Forward", req, md, ForwardTimeoutNanos);
            return;
        }
        catch (Exception e) when (IsErr(e))
        {
            if (!IsClosed(e))
            {
                throw;
            }
        }
        _client.Reconnect();
        _client.Get().Call(EventsService, "Forward", req, md, ForwardTimeoutNanos);
    }
}
