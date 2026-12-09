// Port of the restore entry points of pkg/netbackend/nat_forwarder.go
// (AttachRestoredStack, AttachRestoredStackWithConfig, RebindRestore, and
// rebindHostNIC) and packet_link.go (NewPacketLinkForRestore,
// AttachRestoredStack, AttachRestoredStackWithConfig).

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using static Gvx.Tcpip.Header.Header;
using NetStack = Gvx.Tcpip.Stack.Stack;
using NICID = Gvx.Tcpip.NICID;
using PipeEP = Gvx.Tcpip.Link.Pipe.Endpoint;
using TcpipRoute = Gvx.Tcpip.Route;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Netbackend;

public sealed partial class NatForwarder
{
    /// <summary>
    /// Rebinds a restored guest stack to the forwarder without opening host
    /// sockets (Go: AttachRestoredStack): it resets and configures lo and
    /// eth0, wires a fresh pipe to the host stack, and restores the saved
    /// guest endpoints.
    /// </summary>
    public GoError? AttachRestoredStack(NetStack? restored) => AttachRestoredStackWithConfig(restored, null);

    /// <summary>
    /// AttachRestoredStack followed by the saved eth0 settings (Go:
    /// AttachRestoredStackWithConfig). A setting the stack rejects is logged
    /// and skipped.
    /// </summary>
    public GoError? AttachRestoredStackWithConfig(NetStack? restored, Eth0Config? eth0)
    {
        if (restored is null)
        {
            return new GoError("netbackend: restored stack is nil");
        }
        lock (_mu)
        {
            if (_closed)
            {
                return new GoError("netbackend: NATForwarder is closed");
            }
        }
        (PipeEP guestEP, PipeEP hostEP) = Gvx.Tcpip.Link.Pipe.Pipe.New(default, default, (uint)Cfg.Tuning.Int(TuningKeys.NATMTU));
        GoError? err = RebindHostNIC(HostLink(new ChecksumOffloadEndpoint(hostEP)));
        if (err is null)
        {
            restored.ResetConfig();
            err = Netbackend.ConfigureLoopbackNIC(restored, (NICID)Netbackend.LoopbackNICID)
                ?? ConfigureNATNIC(restored, (NICID)Netbackend.Eth0NICID, new ChecksumOffloadEndpoint(guestEP), new ChecksumOffloadEndpoint(hostEP), this);
        }
        if (err is not null)
        {
            guestEP.Close();
            hostEP.Close();
            return err;
        }
        if (eth0 is not null && ApplyEth0Config(eth0, restored) is { } aerr)
        {
            _log?.Invoke("WARN", "netbackend: reapply the saved eth0 settings", "error", aerr);
        }
        lock (_mu)
        {
            if (_closed)
            {
                guestEP.Close();
                hostEP.Close();
                return new GoError("netbackend: NATForwarder is closed");
            }
            _guestStack = restored;
        }
        restored.Restore();
        return null;
    }

    /// <summary>Rebinds a restored guest stack to the forwarder (Go: RebindRestore).</summary>
    public GoError? RebindRestore(NetStack? restored) => AttachRestoredStack(restored);

    // Go: rebindHostNIC.
    private GoError? RebindHostNIC(ILinkEndpoint ep)
    {
        NetStack s = HostStack!;
        _ = s.RemoveNIC(HostNICID);
        if (s.CreateNIC(HostNICID, ep) is { } cerr)
        {
            return new GoError($"netbackend: create the NIC on the host stack: {cerr}");
        }
        if (s.SetPromiscuousMode(HostNICID, true) is { } perr)
        {
            return new GoError($"netbackend: set promiscuous mode on the host stack: {perr}");
        }
        if (s.SetSpoofing(HostNICID, true) is { } serr)
        {
            return new GoError($"netbackend: set spoofing on the host stack: {serr}");
        }
        s.SetRouteTable([new TcpipRoute { Destination = IPv4EmptySubnet, NIC = HostNICID }, new TcpipRoute { Destination = IPv6EmptySubnet, NIC = HostNICID }]);
        return null;
    }
}

public sealed partial class PacketLink
{
    /// <summary>
    /// Validates cfg and tunes the socket before lockdown, without a guest
    /// stack or frame loops until AttachRestoredStack (Go:
    /// NewPacketLinkForRestore). On error it closes cfg.Conn.
    /// </summary>
    public static GoError? NewPacketLinkForRestore(PacketLinkConfig cfg, out PacketLink? link) => NewLink(cfg, out link);

    /// <summary>Rebinds a restored guest stack with default eth0 settings and starts the frame loops (Go: AttachRestoredStack).</summary>
    public GoError? AttachRestoredStack(NetStack? restored) => AttachRestoredStackWithConfig(restored, null);

    /// <summary>
    /// Rebinds a restored guest stack, reapplies the saved eth0 settings,
    /// restores the transport endpoints, and starts the frame loops (Go:
    /// AttachRestoredStackWithConfig).
    /// </summary>
    public GoError? AttachRestoredStackWithConfig(NetStack? restored, Eth0Config? eth0)
    {
        if (restored is null)
        {
            return new GoError("netbackend: restored stack is nil");
        }
        lock (_mu)
        {
            if (_closed || _transportClosed)
            {
                return new GoError("netbackend: PacketLink is closed");
            }
            if (_started)
            {
                return new GoError("netbackend: PacketLink is already attached");
            }
            restored.ResetConfig();
            if (Netbackend.ConfigureLoopbackNIC(restored, (NICID)Netbackend.LoopbackNICID) is { } lerr)
            {
                return lerr;
            }
            var chEP = Gvx.Tcpip.Link.Channel.Channel.New(_queueLen, _mtu, default);
            if (ConfigureNIC(restored, chEP) is { } nerr)
            {
                chEP.Close();
                return nerr;
            }
            if (eth0 is not null)
            {
                _ = NatForwarder.ApplyEth0Config(eth0, restored, Address.AddrFrom4(_guestIPv4.Addr.As4()));
            }
            restored.Restore();
            _stack = restored;
            _channelEP = chEP;
            _started = true;
            StartLoopsLocked(chEP);
            return null;
        }
    }
}

public static partial class Netbackend
{
    /// <summary>
    /// Rebuilds the loopback NIC and route of a restored stack of the none
    /// mode and restores its endpoints (Go: AttachRestoredLoopbackStack).
    /// </summary>
    public static GoError? AttachRestoredLoopbackStack(NetStack? restored)
    {
        if (restored is null)
        {
            return new GoError("netbackend: restored stack is nil");
        }
        restored.ResetConfig();
        if (ConfigureLoopbackNIC(restored, (NICID)LoopbackNICID) is { } err)
        {
            return err;
        }
        restored.SetRouteTable([new TcpipRoute { Destination = IPv4LoopbackSubnet, NIC = (NICID)LoopbackNICID }]);
        restored.Restore();
        return null;
    }
}
