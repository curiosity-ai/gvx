// Port of pkg/tcpip/transport/tcp/forwarder.go and the request methods of
// relay_owner_xplat.go (CreateNATRelayEndpoint, CompleteNATRejection).

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>
/// Hands SYNs for unknown endpoints to a handler that may create endpoints
/// for them (Forwarder). Install HandlePacket with SetTransportProtocolHandler.
/// </summary>
public sealed class Forwarder
{
    private readonly StackT _stack;
    private readonly long _maxInFlight;
    private readonly Action<ForwarderRequest> _handler;
    private readonly Lock _mu = new();
    private readonly HashSet<TransportEndpointID> _inFlight = [];
    internal readonly ListenContext Listen;

    private Forwarder(StackT s, long maxInFlight, Action<ForwarderRequest> handler, ListenContext listen)
    {
        _stack = s;
        _maxInFlight = maxInFlight;
        _handler = handler;
        Listen = listen;
    }

    /// <summary>
    /// Creates a forwarder. rcvWnd zero means the default receive buffer;
    /// maxInFlight bounds the handshakes in progress (NewForwarder).
    /// </summary>
    public static Forwarder NewForwarder(StackT s, long rcvWnd, long maxInFlight, Action<ForwarderRequest> handler)
    {
        if (rcvWnd == 0)
        {
            rcvWnd = Tcp.DefaultReceiveBufferSize;
        }
        var listen = new ListenContext(s, TcpProtocol.FromStack(s), null, new Size((uint)rcvWnd), true, 0);
        return new Forwarder(s, maxInFlight, handler, listen);
    }

    /// <summary>Reports whether id has a handshake in flight and how many do (test hook for the in-flight set).</summary>
    internal bool InFlight(TransportEndpointID id, out int count)
    {
        lock (_mu)
        {
            count = _inFlight.Count;
            return _inFlight.Contains(id);
        }
    }

    /// <summary>
    /// Takes a SYN and starts the handler on its own thread, as Go does on a
    /// goroutine; false lets the stack handle the packet (HandlePacket).
    /// </summary>
    public bool HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
        Segment? s = Segment.NewIncomingSegment(id, _stack.Clock(), pkt);
        if (s is null)
        {
            return false;
        }
        try
        {
            // Only SYNs without ACK start connections.
            if (!s.CsumValid || !s.Flags.Contains(H.TCPFlagSyn) || s.Flags.Contains(H.TCPFlagAck))
            {
                return false;
            }

            TCPSynOptions opts = Tcp.ParseSynSegmentOptions(s);

            lock (_mu)
            {
                // A retransmitted SYN of a handshake in progress.
                if (_inFlight.Contains(id))
                {
                    return true;
                }

                if (_inFlight.Count >= _maxInFlight)
                {
                    _stack.StatsValue.TCP.ForwardMaxInFlightDrop.Increment();
                    return true;
                }

                _inFlight.Add(id);
                s.IncRef();
                var req = new ForwarderRequest(this, s, opts);
                ThreadPool.UnsafeQueueUserWorkItem(static r => r.Forwarder!._handler(r), req, false);
                return true;
            }
        }
        finally
        {
            s.DecRef();
        }
    }

    internal void Done(TransportEndpointID id)
    {
        lock (_mu)
        {
            _inFlight.Remove(id);
        }
    }

    internal StackT Stack => _stack;
}

/// <summary>A SYN the forwarder handed to its handler (ForwarderRequest).</summary>
public sealed class ForwarderRequest
{
    private readonly Lock _mu = new();
    internal Forwarder? Forwarder;
    private Segment? _segment;
    private readonly TCPSynOptions _synOptions;
    private readonly TransportEndpointID _id;

    internal ForwarderRequest(Forwarder f, Segment s, TCPSynOptions opts)
    {
        Forwarder = f;
        _segment = s;
        _synOptions = opts;
        _id = s.Id;
    }

    /// <summary>The 4-tuple of the SYN (ID).</summary>
    public TransportEndpointID ID() => _id;

    /// <summary>Finishes the request, optionally answering with a RST (Complete).</summary>
    public void Complete(bool sendReset)
    {
        lock (_mu)
        {
            if (_segment is null)
            {
                throw new InvalidOperationException("Completing already completed forwarder request");
            }

            Forwarder!.Done(_segment.Id);

            if (sendReset)
            {
                Tcp.ReplyWithReset(Forwarder.Stack, _segment, StackT.DefaultTOS, (byte)Tcpip.UseDefaultIPv4TTL, Tcpip.UseDefaultIPv6HopLimit);
            }

            _segment.DecRef();
            _segment = null;
            Forwarder = null;
        }
    }

    /// <summary>Completes the handshake and returns the connected endpoint (CreateEndpoint).</summary>
    public Error? CreateEndpoint(Queue queue, out IEndpoint? ep)
    {
        ep = null;
        lock (_mu)
        {
            if (_segment is null)
            {
                return ErrInvalidEndpointState.Instance;
            }
            Error? err = Forwarder!.Listen.PerformHandshake(_segment, _synOptions, queue, null, out Endpoint? n);
            if (err is not null)
            {
                return err;
            }
            ep = n;
            return null;
        }
    }

    /// <summary>
    /// Starts a handshake for an admitted private NAT flow
    /// (CreateNATRelayEndpoint). Cancellation aborts the handshake; the caller
    /// must still complete the request.
    /// </summary>
    public Error? CreateNATRelayEndpoint(CancellationToken ct, Queue queue, out IEndpoint? ep)
    {
        ep = null;
        lock (_mu)
        {
            if (_segment is null)
            {
                return ErrInvalidEndpointState.Instance;
            }
            if (ct.IsCancellationRequested)
            {
                return ErrAborted.Instance;
            }
            IPacketOwner? owner = _segment.Pkt.NATInput().RelayOwner();
            Error? err = Forwarder!.Listen.PerformHandshakeCancelable(_segment, _synOptions, queue, owner, ct, out Endpoint? n);
            if (err is not null)
            {
                return err;
            }
            ep = n;
            return null;
        }
    }

    /// <summary>
    /// Admits the retained SYN as packet-only traffic before it sends a
    /// rejection (CompleteNATRejection). A null reply sends a TCP reset. The
    /// caller gives up the request, even when the meter drops the SYN.
    /// </summary>
    public void CompleteNATRejection(Action<TransportEndpointID>? reply)
    {
        PacketBuffer syn = _segment!.Pkt;
        NATPacketInput? input = syn.NATInput();
        void Finish()
        {
            reply?.Invoke(ID());
            Complete(reply is null);
        }
        if (input is null)
        {
            Finish();
            return;
        }
        bool completed = false;
        input.AdmitWithRelease(syn, _ =>
        {
            completed = true;
            Finish();
        }, () =>
        {
            if (!completed)
            {
                Complete(false);
            }
        });
    }

    /// <summary>The experiment option of the SYN, if it carried one (ForwardedPacketExperimentOption).</summary>
    public bool ForwardedPacketExperimentOption(out ushort value)
    {
        lock (_mu)
        {
            return _segment!.Pkt.ExperimentOptionValue(out value);
        }
    }
}
