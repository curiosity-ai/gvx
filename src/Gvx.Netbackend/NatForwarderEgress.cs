// The NAT forwarder side of the C#-only egress proxy (docs/port/http-proxy.md).
// Go has no counterpart: these members run only when NATConfig.EgressProxy
// is set, so the Go behavior of the forwarder is unchanged without it.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Transport;
using Gvx.Waiter;
using static Gvx.GoNetip;
using IpAddr = Gvx.GoNetip.Addr;
using TcpFwdRequest = Gvx.Tcpip.Transport.Tcp.ForwarderRequest;

namespace Gvx.Netbackend;

public sealed partial class NatForwarder : IEgressDialer
{
    /// <summary>The longest DNS name the proxy resolves.</summary>
    private const int MaxResolveName = 253;

    // Handles a guest TCP SYN when an egress proxy is configured. Returns
    // false when the flow continues on the normal relay path.
    private bool HandleEgressProxyTCP(TcpFwdRequest r, IpAddr dstIP, ushort port, NATPolicyFlow flow)
    {
        IEgressProxy px = Cfg.EgressProxy!;
        bool explicitAddr = dstIP.Unmap() == NatVirtualDNSIP;
        switch (px.ClassifyTcp(dstIP, port, explicitAddr))
        {
            case EgressTcpVerdict.Relay:
                return false;
            case EgressTcpVerdict.Deny:
                Debug("netbackend: reject guest TCP connection: egress proxy policy", "port", port);
                r.Complete(true);
                return true;
        }
        if (!explicitAddr)
        {
            // The guest's own destination must pass the NAT checks too.
            GoError? err = ResolveOutboundTargetCore(6, dstIP, port, out _);
            if (err is not null)
            {
                Debug("netbackend: reject guest TCP connection", "error", err);
                r.Complete(true);
                return true;
            }
        }
        if (!SlotSemaphore.TryAcquire(_tcpRelaySem))
        {
            r.CompleteNATRejection(null);
            return true;
        }
        if (!Spawn(() =>
        {
            try
            {
                ServeEgressProxy(r, dstIP, port, flow, explicitAddr);
            }
            finally
            {
                SlotSemaphore.Release(_tcpRelaySem);
            }
        }, "netbe-nat-proxy"))
        {
            SlotSemaphore.Release(_tcpRelaySem);
            r.CompleteNATRejection(null);
        }
        return true;
    }

    private void ServeEgressProxy(TcpFwdRequest r, IpAddr dstIP, ushort port, NATPolicyFlow flow, bool explicitAddr)
    {
        if (!Cfg.Policy.Track(Ctx, [flow], out GoContext ctx, out Action? release))
        {
            r.Complete(false);
            return;
        }
        try
        {
            var wq = new Queue();
            Error? tcpErr = r.CreateNATRelayEndpoint(ctx.Done, wq, out IEndpoint? ep);
            if (tcpErr is not null)
            {
                r.CompleteNATRejection(null);
                return;
            }
            r.Complete(false);
            if (ctx.Err() is not null)
            {
                ep!.Abort();
                return;
            }
            var guestConn = new GonetTcpNetConn(new TcpConn(HostStack!.Clock(), wq, ep!));
            try
            {
                Cfg.EgressProxy!.Serve(ctx, new EgressFlow
                {
                    Destination = dstIP,
                    Port = port,
                    Explicit = explicitAddr,
                    Guest = guestConn,
                    Dialer = this,
                    Shaper = Cfg.Bandwidth,
                });
            }
            finally
            {
                guestConn.Close();
            }
        }
        finally
        {
            release!();
        }
    }

    /// <summary>
    /// Dials host:port for the egress proxy. A name resolves through the
    /// same relay that answers the guest; each address passes IsolateLAN,
    /// the NAT policy, and the control listener exclusion before the dial.
    /// </summary>
    public GoError? Dial(GoContext ctx, string host, int port, out INetConn? conn)
    {
        conn = null;
        List<IpAddr> addrs;
        try
        {
            addrs = [ParseAddr(host)];
        }
        catch (GoNetipException)
        {
            GoError? rerr = ResolveForProxy(ctx, host, out addrs);
            if (rerr is not null)
            {
                return rerr;
            }
        }
        GoError? last = null;
        foreach (IpAddr a in addrs)
        {
            GoError? err = ResolveOutboundTargetCore(6, a, (ushort)port, out AddrPort target);
            if (err is null && !Cfg.Policy.Allows(new NATPolicyFlow(NATPolicyDirection.Egress, 6, DnsGuestAddr, target.Addr, default, (ushort)port, true)))
            {
                err = ErrNATOutboundDenied;
            }
            if (err is not null)
            {
                last = err;
                continue;
            }
            GoContext dctx = GoContext.WithTimeout(ctx, DialTimeout(), out Action cancel);
            try
            {
                err = Cfg.DialContext!(dctx, "tcp", target.ToString(), out conn);
            }
            catch (System.Net.Sockets.SocketException e)
            {
                // The host lockdown can refuse the socket itself.
                err = new NetError($"dial tcp {target}: {e.Message} ({e.NativeErrorCode})", false, e);
            }
            cancel();
            if (err is null)
            {
                return null;
            }
            last = err;
        }
        return last ?? new GoError($"no address for {host}");
    }

    // Resolves name to IPv4 and IPv6 addresses through the guest's DNS view.
    private GoError? ResolveForProxy(GoContext ctx, string name, out List<IpAddr> addrs)
    {
        addrs = [];
        if (name.Length == 0 || name.Length > MaxResolveName)
        {
            return new GoError($"invalid host name {GoText.Quote(name)}");
        }
        foreach (ushort qtype in (ushort[])[DnsMessage.TypeA, DnsMessage.TypeAAAA])
        {
            byte[]? query = EgressDnsClient.BuildQuery(name, qtype, (ushort)Random.Shared.Next(1, 65536));
            if (query is null)
            {
                return new GoError($"invalid host name {GoText.Quote(name)}");
            }
            byte[]? resp = HandleDNSQuery(ctx, query);
            if (resp is not null)
            {
                EgressDnsClient.ParseAddresses(resp, query, qtype, addrs);
            }
        }
        return addrs.Count == 0 ? new GoError($"lookup {name}: no addresses") : null;
    }
}

/// <summary>A minimal DNS client for the egress proxy's name resolution.</summary>
public static class EgressDnsClient
{
    /// <summary>Builds a recursive query for name and qtype, or null for an invalid name.</summary>
    public static byte[]? BuildQuery(string name, ushort qtype, ushort id)
    {
        var b = new List<byte>(name.Length + 18);
        b.AddRange([(byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        foreach (string label in name.TrimEnd('.').Split('.'))
        {
            if (label.Length == 0 || label.Length > 63)
            {
                return null;
            }
            b.Add((byte)label.Length);
            foreach (char c in label)
            {
                if (c > 0x7E || c <= 0x20)
                {
                    return null;
                }
                b.Add((byte)c);
            }
        }
        b.AddRange([0, (byte)(qtype >> 8), (byte)qtype, 0, 1]);
        return [.. b];
    }

    /// <summary>Appends the addresses of qtype in the answer section of resp, when resp answers query.</summary>
    public static void ParseAddresses(byte[] resp, byte[] query, ushort qtype, List<IpAddr> addrs)
    {
        ReadOnlySpan<byte> m = resp;
        if (m.Length < 12 || m[0] != query[0] || m[1] != query[1] || (m[2] & 0x80) == 0 || (m[3] & 0x0F) != 0)
        {
            return;
        }
        int qd = BinaryPrimitives.ReadUInt16BigEndian(m[4..]);
        int an = BinaryPrimitives.ReadUInt16BigEndian(m[6..]);
        int pos = 12;
        for (int i = 0; i < qd; i++)
        {
            if (!SkipName(m, ref pos) || pos + 4 > m.Length)
            {
                return;
            }
            pos += 4;
        }
        for (int i = 0; i < an && addrs.Count < 32; i++)
        {
            if (!SkipName(m, ref pos) || pos + 10 > m.Length)
            {
                return;
            }
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(m[pos..]);
            int rdlen = BinaryPrimitives.ReadUInt16BigEndian(m[(pos + 8)..]);
            pos += 10;
            if (pos + rdlen > m.Length)
            {
                return;
            }
            if (type == qtype && qtype == DnsMessage.TypeA && rdlen == 4)
            {
                addrs.Add(IpAddr.From4(m.Slice(pos, 4)));
            }
            else if (type == qtype && qtype == DnsMessage.TypeAAAA && rdlen == 16)
            {
                addrs.Add(IpAddr.From16(m.Slice(pos, 16)));
            }
            pos += rdlen;
        }
    }

    private static bool SkipName(ReadOnlySpan<byte> m, ref int pos)
    {
        while (pos < m.Length)
        {
            byte l = m[pos];
            if (l == 0)
            {
                pos++;
                return true;
            }
            if ((l & 0xC0) == 0xC0)
            {
                pos += 2;
                return pos <= m.Length;
            }
            if ((l & 0xC0) != 0)
            {
                return false;
            }
            pos += 1 + l;
        }
        return false;
    }
}
