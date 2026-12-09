// Port of pkg/netbackend/nat_bandwidth_packets.go: the host end of the NAT
// pipe when a bandwidth shaper or a NAT policy is set. It meters and
// filters packet-only traffic (ICMP, forwarded flows) per pipe epoch and
// never writes to a host socket from a shaper callback.

using Gvx.Errors;
using Gvx.Sync;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using static Gvx.Tcpip.Header.Header;
using NestedEP = Gvx.Tcpip.Link.Nested.Endpoint;

namespace Gvx.Netbackend;

/// <summary>Wraps only the host end of the NAT pipe (natBandwidthLink).</summary>
internal sealed class NatBandwidthLink : NestedEP
{
    private readonly GoContext _ctx;
    private readonly PauseFlag _paused;
    internal readonly BandwidthShaper? Shaper;
    private readonly NATRelayOwner _relay;
    internal readonly NatForwarder Nf;

    // gate drains callbacks before pause, rebind, or close. It must not nest
    // inside the forwarder's mutex: pipe delivery can enter a relay.
    private RWMutex _gate;
    private bool _retired;
    private NatPacketEpoch? _current;

    public NatBandwidthLink(ILinkEndpoint child, GoContext ctx, PauseFlag paused, BandwidthShaper? shaper, NATRelayOwner relay, NatForwarder nf)
    {
        _ctx = ctx;
        _paused = paused;
        Shaper = shaper;
        _relay = relay;
        Nf = nf;
        Init(child, this);
    }

    internal NatPacketEpoch? Current => Volatile.Read(ref _current);

    internal bool PausedNow => _paused.Load();

    internal bool TryEnter() => _gate.TryRLock();

    internal void Leave() => _gate.RUnlock();

    public void Start()
    {
        _gate.Lock();
        try
        {
            if (_retired || _ctx.Err() is not null || Current is not null)
            {
                return;
            }
            GoContext ctx = GoContext.WithCancel(_ctx, out Action cancel);
            var epoch = new NatPacketEpoch(this, ctx, cancel);
            epoch.Input = NATPacketInput.NewNATPacketInput(epoch, _relay);
            Volatile.Write(ref _current, epoch);
        }
        finally
        {
            _gate.Unlock();
        }
    }

    public void Stop(bool retire)
    {
        _gate.Lock();
        try
        {
            if (retire)
            {
                _retired = true;
            }
            NatPacketEpoch? epoch = Interlocked.Exchange(ref _current, null);
            if (epoch is not null)
            {
                epoch.Cancel();
                epoch.Input!.RetireReassembly();
            }
        }
        finally
        {
            _gate.Unlock();
        }
    }

    internal bool PacketFlow(PacketBuffer pkt, BandwidthDirection dir, out NATPolicyFlow flow)
    {
        if (dir == BandwidthDirection.RX)
        {
            return NatPolicyPackets.PacketPolicyFlow(pkt, NATPolicyDirection.Ingress, out flow);
        }
        if (!NatPolicyPackets.PacketPolicyFlow(pkt, NATPolicyDirection.Egress, out flow))
        {
            flow = default;
            return false;
        }
        if (flow.Protocol is (byte)ICMPv4ProtocolNumber or (byte)ICMPv6ProtocolNumber && flow.Remote.Unmap() != NatForwarder.NatVirtualDNSIP)
        {
            return Nf.ResolveOutboundTargetCore(0, flow.Remote, 0, out _) is null;
        }
        return true;
    }

    internal bool AllowsPacket(PacketBuffer pkt, BandwidthDirection dir)
    {
        NATPolicy? policy = Nf.Cfg.Policy;
        if (policy is null)
        {
            return true;
        }
        return PacketFlow(pkt, dir, out NATPolicyFlow flow) && policy.Allows(flow);
    }

    private bool PacketOnly(PacketBuffer pkt) =>
        // The pipe strips guest metadata. Only the private stack marks output
        // from an admitted relay or traffic already admitted for forwarding.
        !ReferenceEquals(pkt.Owner, _relay) && (pkt.NetworkProtocolNumber == IPv4ProtocolNumber || pkt.NetworkProtocolNumber == IPv6ProtocolNumber);

    // natBandwidthDispatcher.DeliverNetworkPacket.
    public override void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        NatPacketEpoch? epoch = Current;
        if (epoch is null)
        {
            return;
        }
        if (!TryEnter())
        {
            return;
        }
        try
        {
            if (Current != epoch || PausedNow || epoch.Ctx.Err() is not null)
            {
                return;
            }
            if (protocol == IPv4ProtocolNumber || protocol == IPv6ProtocolNumber)
            {
                pkt.Owner = epoch.Input;
            }
            base.DeliverNetworkPacket(protocol, pkt);
        }
        finally
        {
            Leave();
        }
    }

    public override Error? WritePackets(PacketBufferList pkts, out long n)
    {
        NatPacketEpoch? epoch = Current;
        if (epoch is null || PausedNow)
        {
            n = pkts.Len();
            return null;
        }
        if (!Shaper.Enabled(BandwidthDirection.RX))
        {
            long count = pkts.Len();
            Error? err = null;
            PacketBufferList list = pkts;
            epoch.Run(() =>
            {
                if (Nf.Cfg.Policy is null)
                {
                    err = base.WritePackets(list, out count);
                    return;
                }
                PacketBufferList filtered = default;
                int dropped = 0;
                ReadOnlySpan<PacketBuffer> all = list.AsSlice();
                for (int i = 0; i < all.Length; i++)
                {
                    PacketBuffer pkt = all[i];
                    if (PacketOnly(pkt) && !AllowsPacket(pkt, BandwidthDirection.RX))
                    {
                        if (dropped == 0)
                        {
                            for (int j = 0; j < i; j++)
                            {
                                filtered.PushBack(all[j]);
                            }
                        }
                        dropped++;
                    }
                    else if (dropped != 0)
                    {
                        filtered.PushBack(pkt);
                    }
                }
                if (dropped == 0)
                {
                    err = base.WritePackets(list, out count);
                }
                else if (filtered.Len() != 0)
                {
                    err = base.WritePackets(filtered, out count);
                    count += dropped;
                }
            });
            n = count;
            return err;
        }
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            if (!PacketOnly(pkt))
            {
                PacketBuffer p = pkt;
                epoch.Run(() => WriteOne(p));
                continue;
            }
            epoch.EnqueueDir(BandwidthDirection.RX, pkt, pkt.Size(), WriteOne, null);
        }
        n = pkts.Len();
        return null;
    }

    internal void WriteOne(PacketBuffer pkt)
    {
        PacketBufferList one = default;
        one.PushBack(pkt);
        // The in-memory pipe cannot return a write error.
        base.WritePackets(one, out _);
    }
}

/// <summary>One pipe epoch: the meter the host stack's NAT input calls (natPacketEpoch).</summary>
internal sealed class NatPacketEpoch(NatBandwidthLink link, GoContext ctx, Action cancel) : INATPacketMeter
{
    public readonly GoContext Ctx = ctx;
    public readonly Action Cancel = cancel;
    public NATPacketInput? Input;

    public bool Run(Action deliver)
    {
        // A synchronous pipe write can produce a second write on this link.
        // Drop it instead of waiting behind a pause or close on this same gate.
        if (!link.TryEnter())
        {
            return false;
        }
        try
        {
            if (link.Current != this || link.PausedNow || Ctx.Err() is not null)
            {
                return false;
            }
            deliver();
            return true;
        }
        finally
        {
            link.Leave();
        }
    }

    public bool Enabled() => link.Nf.Cfg.Policy is not null || link.Shaper.Enabled(BandwidthDirection.TX);

    public bool Allows(PacketBuffer pkt) => link.AllowsPacket(pkt, BandwidthDirection.TX);

    public void Enqueue(PacketBuffer pkt, long bytes, Action<PacketBuffer> deliver, Action? release) =>
        EnqueueDir(BandwidthDirection.TX, pkt, (int)bytes, deliver, release);

    internal void EnqueueDir(BandwidthDirection dir, PacketBuffer pkt, int bytes, Action<PacketBuffer> deliver, Action? release)
    {
        BandwidthShaper? shaper = link.Shaper;
        if (!shaper.Enabled(dir))
        {
            Run(() =>
            {
                if (link.AllowsPacket(pkt, dir))
                {
                    deliver(pkt);
                }
            });
            release?.Invoke();
            return;
        }
        NATPolicy? policy = link.Nf.Cfg.Policy;
        GoContext ctx = Ctx;
        Action? untrack = null;
        NATPolicyFlow flow = default;
        if (policy is not null)
        {
            bool ok = link.PacketFlow(pkt, dir, out flow);
            if (ok)
            {
                // Track even before activation so the first policy can revoke queued work.
                ok = policy.Track(ctx, [flow], out ctx, out untrack);
            }
            if (!ok)
            {
                release?.Invoke();
                return;
            }
        }
        pkt.IncRef();
        GoContext qctx = ctx;
        shaper.EnqueuePacket(qctx, dir, pkt.MemSize(), bytes, () =>
        {
            bool handedOff = false;
            Run(() =>
            {
                // Test cancellation last so a later allow cannot revive this packet.
                if (policy is null || (policy.Allows(flow) && qctx.Err() is null))
                {
                    deliver(pkt);
                    handedOff = true;
                }
            });
            return handedOff ? (bytes, null) : (0, (GoError?)null);
        }, () =>
        {
            untrack?.Invoke();
            pkt.DecRef();
            release?.Invoke();
        });
    }
}

public sealed partial class NatForwarder
{
    // hostLink: the host end of the pipe, paused with the forwarder, and
    // metered when a shaper or a policy is set.
    private ILinkEndpoint HostLink(ILinkEndpoint ep)
    {
        var baseLink = new PausableLink(ep, Paused);
        if (Cfg.Bandwidth is null && Cfg.Policy is null)
        {
            return baseLink;
        }
        var link = new NatBandwidthLink(baseLink, Ctx, Paused, Cfg.Bandwidth, RelayOwner, this);
        if (!Paused.Load())
        {
            link.Start();
        }
        Interlocked.Exchange(ref _packetLink, link)?.Stop(true);
        return link;
    }
}
