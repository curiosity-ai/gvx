// Port of pkg/oci/resolver.go: a resolver that sends every query to the
// configured servers, moving to the next server after a failed attempt.
// Go's resolver also applies the host's search domains; this one queries the
// name as given (see docs/port/divergences.md).

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Gvx.Oci;

/// <summary>newServerResolver: resolves registry host names through fixed DNS servers.</summary>
internal sealed class ServerResolver(IReadOnlyList<IPEndPoint> servers)
{
    private readonly IPEndPoint[] _servers = [.. servers];
    private ulong _next;

    /// <summary>SocketsHttpHandler.ConnectCallback: resolves the host and dials the first address that answers.</summary>
    public async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext ctx, CancellationToken ct)
    {
        DnsEndPoint ep = ctx.DnsEndPoint;
        IPAddress[] addrs = IPAddress.TryParse(ep.Host.Trim('[', ']'), out IPAddress? lit) ? [lit] : await LookupAsync(ep.Host, ct).ConfigureAwait(false);
        Exception? last = null;
        foreach (IPAddress a in addrs)
        {
            var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await s.ConnectAsync(new IPEndPoint(a, ep.Port), ct).ConfigureAwait(false);
                return new NetworkStream(s, ownsSocket: true);
            }
            catch (SocketException e)
            {
                s.Dispose();
                last = e;
            }
        }
        throw new HttpRequestException($"dial tcp: lookup {ep.Host}: no reachable address", last);
    }

    /// <summary>Looks up A then AAAA records of host.</summary>
    public async Task<IPAddress[]> LookupAsync(string host, CancellationToken ct)
    {
        var result = new List<IPAddress>();
        Exception? err = null;
        foreach (ushort qtype in (ushort[])[1, 28])
        {
            try
            {
                result.AddRange(await QueryAsync(host, qtype, ct).ConfigureAwait(false));
            }
            catch (Exception e) when (e is SocketException or IOException or TimeoutException)
            {
                err = e;
            }
        }
        if (result.Count == 0)
        {
            throw new HttpRequestException($"lookup {host}: no such host", err);
        }
        return [.. result];
    }

    private async Task<List<IPAddress>> QueryAsync(string host, ushort qtype, CancellationToken ct)
    {
        byte[] query = BuildQuery(host, qtype, (ushort)Random.Shared.Next(0, 65536));
        ulong start = Interlocked.Increment(ref _next) - 1;
        var errs = new List<Exception>();
        for (int i = 0; i < _servers.Length; i++)
        {
            IPEndPoint server = _servers[(int)((start + (ulong)i) % (ulong)_servers.Length)];
            using var udp = new UdpClient(server.AddressFamily);
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(5));
                await udp.SendAsync(query, server, cts.Token).ConfigureAwait(false);
                UdpReceiveResult r = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                return ParseAnswers(r.Buffer, query, qtype);
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                errs.Add(e);
            }
        }
        throw new IOException("dns: every server failed", errs.Count > 0 ? errs[^1] : null);
    }

    internal static byte[] BuildQuery(string host, ushort qtype, ushort id)
    {
        var b = new List<byte>(64);
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr, id);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..], 0x0100); // recursion desired
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..], 1);
        b.AddRange(hdr.ToArray());
        foreach (string label in host.TrimEnd('.').Split('.'))
        {
            byte[] l = Encoding.ASCII.GetBytes(label);
            b.Add((byte)l.Length);
            b.AddRange(l);
        }
        b.Add(0);
        b.Add((byte)(qtype >> 8));
        b.Add((byte)qtype);
        b.Add(0);
        b.Add(1);
        return [.. b];
    }

    internal static List<IPAddress> ParseAnswers(byte[] msg, byte[] query, ushort qtype)
    {
        var res = new List<IPAddress>();
        if (msg.Length < 12 || msg[0] != query[0] || msg[1] != query[1])
        {
            throw new IOException("dns: mismatched reply");
        }
        int an = BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(6));
        int pos = query.Length;
        for (int i = 0; i < an && pos < msg.Length; i++)
        {
            pos = SkipName(msg, pos);
            if (pos + 10 > msg.Length)
            {
                break;
            }
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(pos));
            int rdlen = BinaryPrimitives.ReadUInt16BigEndian(msg.AsSpan(pos + 8));
            pos += 10;
            if (pos + rdlen > msg.Length)
            {
                break;
            }
            if (type == qtype && (rdlen == 4 || rdlen == 16))
            {
                res.Add(new IPAddress(msg.AsSpan(pos, rdlen)));
            }
            pos += rdlen;
        }
        return res;
    }

    private static int SkipName(byte[] msg, int pos)
    {
        while (pos < msg.Length)
        {
            byte l = msg[pos];
            if (l == 0)
            {
                return pos + 1;
            }
            if ((l & 0xC0) == 0xC0)
            {
                return pos + 2;
            }
            pos += l + 1;
        }
        return pos;
    }
}
