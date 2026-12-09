// Port of pkg/tcpip/transport/tcp/protocol.go and keepalive_xplat.go.

using System.Buffers.Binary;
using System.Security.Cryptography;
using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using SRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;
using TSOffset = Gvx.Tcpip.Internal.Tcp.TSOffset;

namespace Gvx.Tcpip.Transport.Tcp;

public static partial class Tcp
{
    /// <summary>The TCP protocol number (ProtocolNumber).</summary>
    public const TransportProtocolNumber ProtocolNumber = H.TCPProtocolNumber;

    /// <summary>The smallest send and receive buffer (MinBufferSize).</summary>
    public const int MinBufferSize = 4 << 10;

    /// <summary>The default send buffer (DefaultSendBufferSize).</summary>
    public const int DefaultSendBufferSize = 1 << 20;

    /// <summary>The default receive buffer (DefaultReceiveBufferSize).</summary>
    public const int DefaultReceiveBufferSize = 1 << 20;

    /// <summary>The largest send and receive buffer (MaxBufferSize).</summary>
    public const int MaxBufferSize = 4 << 20;

    /// <summary>The default FIN-WAIT-2 timeout (DefaultTCPLingerTimeout).</summary>
    public static readonly Duration DefaultTCPLingerTimeout = 60 * Duration.Second;

    /// <summary>The largest FIN-WAIT-2 timeout (MaxTCPLingerTimeout).</summary>
    public static readonly Duration MaxTCPLingerTimeout = 120 * Duration.Second;

    /// <summary>The default TIME-WAIT timeout (DefaultTCPTimeWaitTimeout).</summary>
    public static readonly Duration DefaultTCPTimeWaitTimeout = 60 * Duration.Second;

    /// <summary>The default SYN retransmission count (DefaultSynRetries).</summary>
    public const byte DefaultSynRetries = 6;

    /// <summary>The default keepalive idle time (DefaultKeepaliveIdle).</summary>
    public static readonly Duration DefaultKeepaliveIdle = 2 * Duration.Hour;

    /// <summary>The default keepalive interval (DefaultKeepaliveInterval).</summary>
    public static readonly Duration DefaultKeepaliveInterval = 75 * Duration.Second;

    /// <summary>The default keepalive probe count (DefaultKeepaliveCount).</summary>
    public const int DefaultKeepaliveCount = 9;

    /// <summary>The memory a segment costs beyond its payload (SegOverheadSize).</summary>
    public const int SegOverheadSize = Segment.SegSize + PacketBuffer.PacketBufferStructSize + H.IPv4MaximumHeaderSize;

    internal const string CcReno = "reno";
    internal const string CcCubic = "cubic";

    /// <summary>Creates the protocol with reno congestion control (NewProtocol).</summary>
    public static ITransportProtocol NewProtocol(StackT s) => TcpProtocol.Create(s, CcReno, null, (int)Gomaxprocs.Gomaxprocs.Base());

    /// <summary>A factory for a protocol that reports state to probe (NewProtocolProbe).</summary>
    public static TransportProtocolFactory NewProtocolProbe(TCPProbeFunc probe) =>
        s => TcpProtocol.Create(s, CcReno, probe, (int)Gomaxprocs.Gomaxprocs.Base());

    /// <summary>Creates the protocol with CUBIC congestion control (NewProtocolCUBIC).</summary>
    public static ITransportProtocol NewProtocolCUBIC(StackT s) => TcpProtocol.Create(s, CcCubic, null, (int)Gomaxprocs.Gomaxprocs.Base());

    /// <summary>
    /// A factory with a fixed processor count. Tests use one processor to
    /// replay oracle runs, which the oracle makes with GOMAXPROCS=1.
    /// </summary>
    internal static TransportProtocolFactory NewProtocolWithProcessors(string cc, TCPProbeFunc? probe, int processors) =>
        s => TcpProtocol.Create(s, cc, probe, processors);

    /// <summary>Sends a RST in reply to s (replyWithReset).</summary>
    internal static Error? ReplyWithReset(StackT st, Segment s, byte tos, byte ipv4TTL, short ipv6HopLimit)
    {
        Error? err = st.FindRoute(s.Pkt.NICID, IPTablesNat.NetworkDestination(s.Pkt), IPTablesNat.NetworkSource(s.Pkt), s.Pkt.NetworkProtocolNumber, false, out SRoute? route);
        if (err is not null)
        {
            return err;
        }
        try
        {
            byte ttl = Endpoint.CalculateTTL(route!, ipv4TTL, ipv6HopLimit);

            // RFC 9293 section 3.10.7.1: take the sequence number from the ACK,
            // or else ACK the segment.
            Value seq = default;
            Value ack = default;
            TCPFlags flags = H.TCPFlagRst;
            if (s.Flags.Contains(H.TCPFlagAck))
            {
                seq = s.AckNumber;
            }
            else
            {
                flags |= H.TCPFlagAck;
                ack = s.SequenceNumber.Add(s.LogicalLen());
            }

            ushort expOptVal = 0;
            if (s.Ep is not null)
            {
                expOptVal = s.Ep.GetExperimentOptionValue(route!);
            }
            int hdrSize = H.TCPMinimumSize + route!.MaxHeaderLength();
            if (route.NetProto() == H.IPv6ProtocolNumber && expOptVal != 0)
            {
                hdrSize += H.IPv6ExperimentHdrLength;
            }
            PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = hdrSize });
            try
            {
                return SendTCP(route, new TcpFields
                {
                    Id = s.Id,
                    Ttl = ttl,
                    Tos = tos,
                    Flags = flags,
                    Seq = seq,
                    Ack = ack,
                    RcvWnd = default,
                    ExpOptVal = expOptVal,
                }, p, default, null);
            }
            finally
            {
                p.DecRef();
            }
        }
        finally
        {
            route!.Release();
        }
    }
}

/// <summary>The TCP transport protocol (protocol).</summary>
internal sealed class TcpProtocol : ITransportProtocol, IQueuedTransportProtocol, ISendBufSizeProto
{
    internal readonly StackT _stack;
    internal RWMutex _mu;
    internal bool _sackEnabled;
    internal int _recovery;
    internal bool _delayEnabled;
    internal bool _alwaysUseSynCookies;
    internal (long Min, long Default, long Max) _sendBufferSize;
    internal (long Min, long Default, long Max) _recvBufferSize;
    internal string _congestionControl;
    internal readonly string[] _availableCongestionControl;
    internal bool _moderateReceiveBuffer;
    internal bool _delayedACK;
    internal Duration _lingerTimeout;
    internal Duration _timeWaitTimeout;
    internal byte _timeWaitReuse;
    internal Duration _minRTO;
    internal Duration _maxRTO;
    internal uint _maxRetries;
    internal byte _synRetries;
    internal readonly Dispatcher Dispatcher = new();
    internal readonly TCPProbeFunc? ProbeFunc;
    internal readonly byte[] SeqnumSecret = new byte[16];
    internal readonly byte[] _tsOffsetSecret = new byte[16];

    private TcpProtocol(StackT s, string cc, TCPProbeFunc? probe)
    {
        _stack = s;
        _congestionControl = cc;
        ProbeFunc = probe;
        _availableCongestionControl = [Tcp.CcReno, Tcp.CcCubic];
    }

    /// <summary>Creates the protocol (newProtocol).</summary>
    internal static TcpProtocol Create(StackT s, string cc, TCPProbeFunc? probe, int processors)
    {
        var p = new TcpProtocol(s, cc, probe);
        var rng = s.SecureRNG();
        if (rng.Reader.ReadAtLeast(p.SeqnumSecret, p.SeqnumSecret.Length, false) != p.SeqnumSecret.Length)
        {
            throw new InvalidOperationException("Read() failed");
        }
        if (rng.Reader.ReadAtLeast(p._tsOffsetSecret, p._tsOffsetSecret.Length, false) != p._tsOffsetSecret.Length)
        {
            throw new InvalidOperationException("Read() failed");
        }
        p._sendBufferSize = (Tcp.MinBufferSize, Tcp.DefaultSendBufferSize, Tcp.MaxBufferSize);
        p._recvBufferSize = (Tcp.MinBufferSize, Tcp.DefaultReceiveBufferSize, Tcp.MaxBufferSize);
        p._sackEnabled = true;
        p._moderateReceiveBuffer = true;
        p._delayedACK = true;
        p._lingerTimeout = Tcp.DefaultTCPLingerTimeout;
        p._timeWaitTimeout = Tcp.DefaultTCPTimeWaitTimeout;
        p._timeWaitReuse = TCPTimeWaitReuseOption.TCPTimeWaitReuseLoopbackOnly;
        p._synRetries = Tcp.DefaultSynRetries;
        p._minRTO = Tcp.MinRTO;
        p._maxRTO = Tcp.MaxRTO;
        p._maxRetries = Tcp.MaxRetries;
        p._recovery = TCPRecovery.TCPRACKLossDetection;
        p.Dispatcher.Init(s.InsecureRNG(), processors);
        return p;
    }

    public TransportProtocolNumber Number() => Tcp.ProtocolNumber;

    public Error? NewEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = new Endpoint(_stack, this, netProto, waitQueue);
        return null;
    }

    public Error? NewRawEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = null;
        return Raw.Raw.NewEndpoint(_stack, netProto, H.TCPProtocolNumber, waitQueue, out ep);
    }

    public Error? ParsePorts(ReadOnlySpan<byte> b, out ushort src, out ushort dst)
    {
        src = BinaryPrimitives.ReadUInt16BigEndian(b);
        dst = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        return null;
    }

    /// <summary>Queues a packet for its endpoint's processor (QueuePacket).</summary>
    public void QueuePacket(ITransportEndpoint ep, TransportEndpointID id, PacketBuffer pkt) =>
        Dispatcher.QueuePacket(ep, id, _stack.Clock(), pkt);

    /// <summary>Resets segments for ports without an endpoint (HandleUnknownDestinationPacket).</summary>
    public UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt)
    {
        Segment? s = Segment.NewIncomingSegment(id, _stack.Clock(), pkt);
        if (s is null)
        {
            return UnknownDestinationPacketDisposition.UnknownDestinationPacketMalformed;
        }
        try
        {
            if (!s.CsumValid)
            {
                return UnknownDestinationPacketDisposition.UnknownDestinationPacketMalformed;
            }
            if (!s.Flags.Contains(H.TCPFlagRst))
            {
                Tcp.ReplyWithReset(_stack, s, StackT.DefaultTOS, (byte)Tcpip.UseDefaultIPv4TTL, Tcpip.UseDefaultIPv6HopLimit);
            }
            return UnknownDestinationPacketDisposition.UnknownDestinationPacketHandled;
        }
        finally
        {
            s.DecRef();
        }
    }

    /// <summary>The timestamp offset for a pair of addresses (tsOffset).</summary>
    internal TSOffset TsOffset(Address src, Address dst)
    {
        // The offset must be stable for a pair of addresses across connections
        // so that PAWS works (RFC 7323 section 5.4).
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(_tsOffsetSecret);
        h.AppendData(src.AsSlice());
        h.AppendData(dst.AsSlice());
        Span<byte> sum = stackalloc byte[32];
        h.GetHashAndReset(sum);
        return TSOffset.NewTSOffset(BinaryPrimitives.ReadUInt32LittleEndian(sum));
    }

    public Error? SetOption(ISettableTransportProtocolOption option)
    {
        switch (option)
        {
            case TCPSACKEnabled v:
                _mu.Lock();
                _sackEnabled = v.Value;
                _mu.Unlock();
                return null;
            case TCPRecovery v:
                _mu.Lock();
                _recovery = v.Value;
                _mu.Unlock();
                return null;
            case TCPDelayEnabled v:
                _mu.Lock();
                _delayEnabled = v.Value;
                _mu.Unlock();
                return null;
            case TCPSendBufferSizeRangeOption v:
                if (v.Min <= 0 || v.Default < v.Min || v.Default > v.Max)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.Lock();
                _sendBufferSize = (v.Min, v.Default, v.Max);
                _mu.Unlock();
                return null;
            case TCPReceiveBufferSizeRangeOption v:
                if (v.Min <= 0 || v.Default < v.Min || v.Default > v.Max)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.Lock();
                _recvBufferSize = (v.Min, v.Default, v.Max);
                _mu.Unlock();
                return null;
            case CongestionControlOption v:
                foreach (string c in _availableCongestionControl)
                {
                    if (v.Value == c)
                    {
                        _mu.Lock();
                        _congestionControl = v.Value;
                        _mu.Unlock();
                        return null;
                    }
                }
                return ErrNoSuchFile.Instance;
            case TCPModerateReceiveBufferOption v:
                _mu.Lock();
                _moderateReceiveBuffer = v.Value;
                _mu.Unlock();
                return null;
            case TCPDelayedACKEnabled v:
                _mu.Lock();
                _delayedACK = v.Value;
                _mu.Unlock();
                return null;
            case TCPLingerTimeoutOption v:
                _mu.Lock();
                _lingerTimeout = v.Value < Duration.Zero ? Duration.Zero : v.Value;
                _mu.Unlock();
                return null;
            case TCPKeepaliveDefaultsOption v:
                return SetKeepaliveDefaults(v);
            case TCPTimeWaitTimeoutOption v:
                _mu.Lock();
                _timeWaitTimeout = v.Value < Duration.Zero ? Duration.Zero : v.Value;
                _mu.Unlock();
                return null;
            case TCPTimeWaitReuseOption v:
                if (v.Value < TCPTimeWaitReuseOption.TCPTimeWaitReuseDisabled || v.Value > TCPTimeWaitReuseOption.TCPTimeWaitReuseLoopbackOnly)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.Lock();
                _timeWaitReuse = v.Value;
                _mu.Unlock();
                return null;
            case TCPMinRTOOption v:
                _mu.Lock();
                try
                {
                    if (v.Value < Duration.Zero)
                    {
                        _minRTO = Tcp.MinRTO;
                    }
                    else if (v.Value <= _maxRTO)
                    {
                        _minRTO = v.Value;
                    }
                    else
                    {
                        return ErrInvalidOptionValue.Instance;
                    }
                    return null;
                }
                finally
                {
                    _mu.Unlock();
                }
            case TCPMaxRTOOption v:
                _mu.Lock();
                try
                {
                    if (v.Value < Duration.Zero)
                    {
                        _maxRTO = Tcp.MaxRTO;
                    }
                    else if (v.Value >= _minRTO)
                    {
                        _maxRTO = v.Value;
                    }
                    else
                    {
                        return ErrInvalidOptionValue.Instance;
                    }
                    return null;
                }
                finally
                {
                    _mu.Unlock();
                }
            case TCPMaxRetriesOption v:
                _mu.Lock();
                _maxRetries = (uint)v.Value;
                _mu.Unlock();
                return null;
            case TCPAlwaysUseSynCookies v:
                _mu.Lock();
                _alwaysUseSynCookies = v.Value;
                _mu.Unlock();
                return null;
            case TCPSynRetriesOption v:
                if (v.Value < 1)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                _mu.Lock();
                _synRetries = v.Value;
                _mu.Unlock();
                return null;
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    internal bool SackPermitted()
    {
        _mu.RLock();
        bool v = _sackEnabled;
        _mu.RUnlock();
        return v;
    }

    public Error? Option(IGettableTransportProtocolOption option)
    {
        switch (option)
        {
            case TCPSACKEnabled v:
                v.Value = SackPermitted();
                return null;
            case TCPRecovery v:
                _mu.RLock();
                v.Value = _recovery;
                _mu.RUnlock();
                return null;
            case TCPDelayEnabled v:
                _mu.RLock();
                v.Value = _delayEnabled;
                _mu.RUnlock();
                return null;
            case TCPSendBufferSizeRangeOption v:
                _mu.RLock();
                (v.Min, v.Default, v.Max) = _sendBufferSize;
                _mu.RUnlock();
                return null;
            case TCPReceiveBufferSizeRangeOption v:
                _mu.RLock();
                (v.Min, v.Default, v.Max) = _recvBufferSize;
                _mu.RUnlock();
                return null;
            case CongestionControlOption v:
                _mu.RLock();
                v.Value = _congestionControl;
                _mu.RUnlock();
                return null;
            case TCPAvailableCongestionControlOption v:
                _mu.RLock();
                v.Value = string.Join(' ', _availableCongestionControl);
                _mu.RUnlock();
                return null;
            case TCPModerateReceiveBufferOption v:
                _mu.RLock();
                v.Value = _moderateReceiveBuffer;
                _mu.RUnlock();
                return null;
            case TCPDelayedACKEnabled v:
                _mu.RLock();
                v.Value = _delayedACK;
                _mu.RUnlock();
                return null;
            case TCPLingerTimeoutOption v:
                _mu.RLock();
                v.Value = _lingerTimeout;
                _mu.RUnlock();
                return null;
            case TCPKeepaliveDefaultsOption v:
            {
                TCPKeepaliveDefaultsOption d = GetKeepaliveDefaults();
                v.Idle = d.Idle;
                v.Interval = d.Interval;
                v.Count = d.Count;
                return null;
            }
            case TCPTimeWaitTimeoutOption v:
                _mu.RLock();
                v.Value = _timeWaitTimeout;
                _mu.RUnlock();
                return null;
            case TCPTimeWaitReuseOption v:
                _mu.RLock();
                v.Value = _timeWaitReuse;
                _mu.RUnlock();
                return null;
            case TCPMinRTOOption v:
                _mu.RLock();
                v.Value = _minRTO;
                _mu.RUnlock();
                return null;
            case TCPMaxRTOOption v:
                _mu.RLock();
                v.Value = _maxRTO;
                _mu.RUnlock();
                return null;
            case TCPMaxRetriesOption v:
                _mu.RLock();
                v.Value = _maxRetries;
                _mu.RUnlock();
                return null;
            case TCPAlwaysUseSynCookies v:
                _mu.RLock();
                v.Value = _alwaysUseSynCookies;
                _mu.RUnlock();
                return null;
            case TCPSynRetriesOption v:
                _mu.RLock();
                v.Value = _synRetries;
                _mu.RUnlock();
                return null;
            default:
                return ErrUnknownProtocolOption.Instance;
        }
    }

    /// <summary>The send buffer limits (SendBufferSize).</summary>
    public (long Min, long Default, long Max) SendBufferSize()
    {
        _mu.RLock();
        (long, long, long) v = _sendBufferSize;
        _mu.RUnlock();
        return v;
    }

    public void Close() => Dispatcher.Close();

    public void Wait() => Dispatcher.Wait();

    public void Pause() => Dispatcher.Pause();

    public void Resume() => Dispatcher.Resume();

    public void Restore() => Dispatcher.Start();

    public bool Parse(PacketBuffer pkt) => Header.Parse.Parse.TCP(pkt);

    internal bool DelayedACKEnabled()
    {
        _mu.RLock();
        bool v = _delayedACK;
        _mu.RUnlock();
        return v;
    }

    // ---- keepalive_xplat.go ----

    private Error? SetKeepaliveDefaults(TCPKeepaliveDefaultsOption v)
    {
        if (v.Idle <= Duration.Zero || v.Interval <= Duration.Zero || v.Count <= 0)
        {
            return ErrInvalidOptionValue.Instance;
        }
        var cp = new TCPKeepaliveDefaultsOption { Idle = v.Idle, Interval = v.Interval, Count = v.Count };
        _stack.SetExtensionState(Tcp.KeepaliveDefaultsExtKeyValue, cp);
        return null;
    }

    private TCPKeepaliveDefaultsOption GetKeepaliveDefaults()
    {
        if (_stack.ExtensionState(Tcp.KeepaliveDefaultsExtKeyValue, out object? raw)
            && raw is TCPKeepaliveDefaultsOption v
            && (v.Idle != Duration.Zero || v.Interval != Duration.Zero || v.Count != 0))
        {
            return v;
        }
        return new TCPKeepaliveDefaultsOption { Idle = Tcp.DefaultKeepaliveIdle, Interval = Tcp.DefaultKeepaliveInterval, Count = Tcp.DefaultKeepaliveCount };
    }

    internal (Duration Idle, Duration Interval, long Count) KeepaliveParameters()
    {
        TCPKeepaliveDefaultsOption v = GetKeepaliveDefaults();
        return (v.Idle, v.Interval, v.Count);
    }

    /// <summary>The TCP protocol of a stack (protocolFromStack).</summary>
    internal static TcpProtocol FromStack(StackT s) => (TcpProtocol)s.TransportProtocolInstance(Tcp.ProtocolNumber)!;
}

public static partial class Tcp
{
    // The extension state key of the keepalive defaults (keepaliveDefaultsExtKey).
    internal const string KeepaliveDefaultsExtKeyValue = "tcp/keepalive_defaults";
}
