// Port of the parts of pkg/tcpip/stack the IP protocols use:
// icmp_rate_limit.go, ext_state_xplat.go (ExtensionState and
// LoadOrStoreExtensionState), rpfilter_xplat.go, and from stack.go the ICMP
// limiter accessors, ParsePacketBufferTransport, FindNICNameFromID, and the
// multicast route API.

using Gvx.Sync;
using Gvx.Tcpip.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>The global rate limiter of ICMP messages (stack.ICMPRateLimiter).</summary>
public sealed class ICMPRateLimiter
{
    // icmpLimit and icmpBurst are Linux's defaults.
    private const double IcmpLimit = 1000;
    private const int IcmpBurst = 50;

    internal readonly RateLimiter _limiter = RateLimiter.FromLimit(IcmpLimit, IcmpBurst);
    internal readonly IClock _clock;

    private ICMPRateLimiter(IClock clock) => _clock = clock;

    /// <summary>A limiter with Linux's defaults (NewICMPRateLimiter).</summary>
    public static ICMPRateLimiter NewICMPRateLimiter(IClock clock) => new(clock);

    // Go reads the wall clock as a time.Time; nanoseconds since the Unix epoch
    // keep its differences.
    private long Now() => (_clock.Now().Ticks - DateTime.UnixEpoch.Ticks) * 100;

    /// <summary>Sets a new limit in events per second (SetLimit).</summary>
    public void SetLimit(double limit) => _limiter.SetLimitAt(Now(), limit);

    /// <summary>The maximum overall event rate (Limit).</summary>
    public double Limit() => _limiter.Limit;

    /// <summary>Sets a new burst size (SetBurst).</summary>
    public void SetBurst(long burst) => _limiter.SetBurstAt(Now(), (int)burst);

    /// <summary>The maximum burst size (Burst).</summary>
    public long Burst() => _limiter.Burst;

    /// <summary>Reports whether one ICMP message may be sent now (Allow).</summary>
    public bool Allow() => _limiter.AllowAt(Now());
}

/// <summary>The result of parsing a transport header (stack.ParseResult).</summary>
public enum ParseResult : long
{
    ParsedOK,
    UnknownTransportProtocol,
    TransportLayerParseError,
}

/// <summary>The reverse path settings of a NIC: mode 0 off, 1 strict, 2 loose (stack.RPFilterPolicy).</summary>
public delegate (int Mode, bool SrcValidMark) RPFilterPolicy(NICID nic);

public sealed partial class Stack
{
    /// <summary>The default type of service of network endpoints (DefaultTOS).</summary>
    public const byte DefaultTOS = 0;

    internal ICMPRateLimiter _icmpRateLimiter = null!;
    internal RWMutex _extMu;
    internal Dictionary<string, object>? _extValues;
    internal RPFilterPolicy? _rpFilter;

    /// <summary>The ICMP messages that may be sent per second (ICMPLimit).</summary>
    public double ICMPLimit() => _icmpRateLimiter.Limit();

    /// <summary>Sets the ICMP messages that may be sent per second (SetICMPLimit).</summary>
    public void SetICMPLimit(double newLimit) => _icmpRateLimiter.SetLimit(newLimit);

    /// <summary>The ICMP burst size (ICMPBurst).</summary>
    public long ICMPBurst() => _icmpRateLimiter.Burst();

    /// <summary>Sets the ICMP burst size (SetICMPBurst).</summary>
    public void SetICMPBurst(long burst) => _icmpRateLimiter.SetBurst(burst);

    /// <summary>Reports whether the limiter allows one ICMP message now (AllowICMPMessage).</summary>
    public bool AllowICMPMessage() => _icmpRateLimiter.Allow();

    /// <summary>The extension value stored under key (ExtensionState).</summary>
    public bool ExtensionState(string key, out object? value)
    {
        _extMu.RLock();
        try
        {
            value = null;
            return _extValues is not null && _extValues.TryGetValue(key, out value);
        }
        finally
        {
            _extMu.RUnlock();
        }
    }

    /// <summary>Stores val under key (SetExtensionState).</summary>
    public void SetExtensionState(string key, object val)
    {
        _extMu.Lock();
        try
        {
            (_extValues ??= [])[key] = val;
        }
        finally
        {
            _extMu.Unlock();
        }
    }

    /// <summary>The value under key, or the result of init stored under it (LoadOrStoreExtensionState).</summary>
    public object LoadOrStoreExtensionState(string key, Func<object> init)
    {
        if (ExtensionState(key, out object? v))
        {
            return v!;
        }
        _extMu.Lock();
        try
        {
            if (_extValues is not null && _extValues.TryGetValue(key, out v))
            {
                return v;
            }
            v = init();
            (_extValues ??= [])[key] = v;
            return v;
        }
        finally
        {
            _extMu.Unlock();
        }
    }

    /// <summary>Parses the transport header of pkt (ParsePacketBufferTransport).</summary>
    public ParseResult ParsePacketBufferTransport(TransportProtocolNumber protocol, PacketBuffer pkt)
    {
        pkt.TransportProtocolNumber = protocol;
        if (!TransportProtocols.TryGetValue(protocol, out TransportProtocolState? state))
        {
            return ParseResult.UnknownTransportProtocol;
        }
        return state.Proto.Parse(pkt) ? ParseResult.ParsedOK : ParseResult.TransportLayerParseError;
    }

    /// <summary>The name of the NIC, or "" (FindNICNameFromID).</summary>
    public string FindNICNameFromID(NICID id) => GetNIC(id)?.Name() ?? "";

    /// <summary>Installs the reverse path policy; null turns the check off (SetRPFilterPolicy).</summary>
    public void SetRPFilterPolicy(RPFilterPolicy? p) => Volatile.Write(ref _rpFilter, p);

    /// <summary>
    /// Reports whether an IPv4 packet that arrived on the NIC passes its
    /// reverse path check, as fib_validate_source() of Linux (SourceAddressValid).
    /// </summary>
    public bool SourceAddressValid(NICID nicID, Address src, Address dst, uint mark, TransportProtocolNumber transport)
    {
        RPFilterPolicy? policy = Volatile.Read(ref _rpFilter);
        if (policy is null)
        {
            return true;
        }
        (int mode, bool srcValidMark) = policy(nicID);
        if (mode != 1 && mode != 2)
        {
            return true;
        }
        if (src.Unspecified())
        {
            if (dst == Header.Header.IPv4Broadcast)
            {
                return true;
            }
            if (Header.Header.IsV4MulticastAddress(dst))
            {
                return Header.Header.IsV4LinkLocalMulticastAddress(dst) || transport == Header.Header.IGMPProtocolNumber;
            }
            return false;
        }
        if (!srcValidMark)
        {
            mark = 0;
        }
        ReversePathMode rpMode = mode == 2 ? ReversePathMode.ReversePathLoose : ReversePathMode.ReversePathStrict;
        return ReversePathValid(nicID, src, dst, mark, Header.Header.IPv4ProtocolNumber, rpMode, acceptLocal: false);
    }

    private Error? MulticastProtocol(NetworkProtocolNumber protocol, out IMulticastForwardingNetworkProtocol? p)
    {
        p = null;
        if (!NetworkProtocols.TryGetValue(protocol, out INetworkProtocol? netProto))
        {
            return ErrUnknownProtocol.Instance;
        }
        p = netProto as IMulticastForwardingNetworkProtocol;
        return p is null ? ErrNotSupported.Instance : null;
    }

    /// <summary>Adds a multicast route for the addresses (AddMulticastRoute).</summary>
    public Error? AddMulticastRoute(NetworkProtocolNumber protocol, UnicastSourceAndMulticastDestination addresses, MulticastRoute route) =>
        MulticastProtocol(protocol, out IMulticastForwardingNetworkProtocol? p) ?? p!.AddMulticastRoute(addresses, route);

    /// <summary>Removes the multicast route for the addresses (RemoveMulticastRoute).</summary>
    public Error? RemoveMulticastRoute(NetworkProtocolNumber protocol, UnicastSourceAndMulticastDestination addresses) =>
        MulticastProtocol(protocol, out IMulticastForwardingNetworkProtocol? p) ?? p!.RemoveMulticastRoute(addresses);

    /// <summary>When the multicast route was last used (MulticastRouteLastUsedTime).</summary>
    public Error? MulticastRouteLastUsedTime(NetworkProtocolNumber protocol, UnicastSourceAndMulticastDestination addresses, out MonotonicTime t)
    {
        t = default;
        return MulticastProtocol(protocol, out IMulticastForwardingNetworkProtocol? p) ?? p!.MulticastRouteLastUsedTime(addresses, out t);
    }

    /// <summary>Enables multicast forwarding; reports whether it was already on (EnableMulticastForwardingForProtocol).</summary>
    public Error? EnableMulticastForwardingForProtocol(NetworkProtocolNumber protocol, IMulticastForwardingEventDispatcher? disp, out bool alreadyEnabled)
    {
        alreadyEnabled = false;
        return MulticastProtocol(protocol, out IMulticastForwardingNetworkProtocol? p) ?? p!.EnableMulticastForwarding(disp, out alreadyEnabled);
    }

    /// <summary>Disables multicast forwarding (DisableMulticastForwardingForProtocol).</summary>
    public Error? DisableMulticastForwardingForProtocol(NetworkProtocolNumber protocol)
    {
        if (MulticastProtocol(protocol, out IMulticastForwardingNetworkProtocol? p) is { } err)
        {
            return err;
        }
        p!.DisableMulticastForwarding();
        return null;
    }
}
