// Port of pkg/tcpip/link/wgtun/wgtun.go.
//
// Go implements wireguard-go's tun.Device and returns conn.StdNetEndpoint
// values. wireguard-go is not ported, so Device keeps the same methods
// without the interface, Events is a channel reader of TunEvent, and
// endpoints are StdNetEndpoint records over GoNetip.AddrPort.

using System.Threading;
using System.Threading.Channels;
using Gvx.Tcpip.Stack;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using H = Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Link.Wgtun;

/// <summary>A wireguard-go tun event (tun.Event).</summary>
[Flags]
public enum TunEvent
{
    /// <summary>tun.EventUp.</summary>
    Up = 1,

    /// <summary>tun.EventDown.</summary>
    Down = 2,

    /// <summary>tun.EventMTUUpdate.</summary>
    MTUUpdate = 4,
}

/// <summary>A packet that is not a complete IPv4 or IPv6 packet (wraps ErrInvalidIPPacket).</summary>
public sealed class InvalidIPPacketException(string message) : Exception(message);

/// <summary>A WireGuard peer endpoint (conn.StdNetEndpoint).</summary>
public sealed record StdNetEndpoint(GoNetip.AddrPort AddrPort)
{
    /// <summary>The peer address and port as text (DstToString).</summary>
    public string DstToString() => AddrPort.ToString();

    /// <summary>The peer address (DstIP).</summary>
    public GoNetip.Addr DstIP() => AddrPort.Addr;
}

/// <summary>
/// A tun device on top of a channel endpoint (wgtun.Device). The stack's
/// outbound packets are read for encryption; decrypted packets are written
/// back as inbound packets. The caller closes the channel endpoint after Close.
/// </summary>
public sealed class Device
{
    private readonly ChannelEP _ep;
    private readonly string _name;
    private readonly CancellationTokenSource _cts = new();
    private readonly System.Threading.Channels.Channel<TunEvent> _events = System.Threading.Channels.Channel.CreateBounded<TunEvent>(1);
    private int _closeOnce;
    private readonly Lock _mu = new();
    private bool _closed;

    internal Device(ChannelEP ep, string name)
    {
        _ep = ep;
        _name = name;
    }

    /// <summary>Returns the channel endpoint (Endpoint).</summary>
    public ChannelEP Endpoint() => _ep;

    /// <summary>Queues one MTU update event; a queued event covers later changes (NotifyMTU).</summary>
    public void NotifyMTU()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            _events.Writer.TryWrite(TunEvent.MTUUpdate);
        }
    }

    /// <summary>Returns null: the device has no file descriptor (File).</summary>
    public object? File() => null;

    /// <summary>Returns the configured name (Name).</summary>
    public string Name() => _name;

    /// <summary>Returns the MTU of the channel endpoint (MTU).</summary>
    public long MTU() => _ep.MTU();

    /// <summary>Returns the MTU events; Close completes them (Events).</summary>
    public ChannelReader<TunEvent> Events() => _events.Reader;

    /// <summary>Returns the largest packet count of one Read or Write (BatchSize).</summary>
    public long BatchSize() => Wgtun.BatchSize;

    /// <summary>
    /// Waits for at least one outbound packet and copies up to bufs.Length
    /// packets into bufs[i][offset..], recording lengths in sizes (Read).
    /// Packets that do not fit are dropped. Returns the error, or null.
    /// </summary>
    public Exception? Read(ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, int offset, out int n)
    {
        n = 0;
        if (bufs.Length == 0 || sizes.Length < bufs.Length)
        {
            return new ArgumentException($"wgtun: tun read needs sizes for {bufs.Length} buffers, got {sizes.Length}");
        }
        while (true)
        {
            if (_cts.IsCancellationRequested)
            {
                return Wgtun.ErrClosed;
            }
            PacketBuffer? pkt = _ep.ReadContext(_cts.Token);
            if (pkt is null)
            {
                return Wgtun.ErrClosed;
            }
            while (pkt is not null)
            {
                if (offset <= bufs[n].Length && Wgtun.CopyPacket(pkt, bufs[n].Span[offset..], out int size))
                {
                    sizes[n] = size;
                    n++;
                }
                pkt.DecRef();
                if (n == bufs.Length)
                {
                    break;
                }
                pkt = _ep.Read();
            }
            if (n > 0)
            {
                return null;
            }
        }
    }

    /// <summary>
    /// Injects each bufs[i][offset..] into the stack as an inbound packet
    /// (Write). Invalid packets are skipped; returns the first error.
    /// </summary>
    public Exception? Write(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, int offset, out int n)
    {
        Exception? firstErr = null;
        n = 0;
        foreach (ReadOnlyMemory<byte> b in bufs)
        {
            if (_cts.IsCancellationRequested)
            {
                return Wgtun.ErrClosed;
            }
            if (offset > b.Length)
            {
                return new ArgumentException($"wgtun: tun write offset {offset} exceeds buffer length {b.Length}");
            }
            ReadOnlySpan<byte> packet = b.Span[offset..];
            Exception? err = Wgtun.IPPacketProtocol(packet, out NetworkProtocolNumber proto);
            if (err is not null)
            {
                firstErr ??= err;
                continue;
            }
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(packet) });
            _ep.InjectInbound(proto, pkt);
            pkt.DecRef();
            n++;
        }
        return firstErr;
    }

    /// <summary>Unblocks Read and completes Events; safe to call twice (Close).</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) != 0)
        {
            return;
        }
        _cts.Cancel();
        lock (_mu)
        {
            _closed = true;
            _events.Writer.Complete();
        }
    }
}

/// <summary>Functions and constants of package wgtun.</summary>
public static class Wgtun
{
    /// <summary>The default outbound queue capacity of a link (DefaultQueueSize).</summary>
    public const int DefaultQueueSize = 512;

    /// <summary>The largest packet count of one Read or Write (BatchSize).</summary>
    public const int BatchSize = 16;

    /// <summary>The text of ErrInvalidIPPacket.</summary>
    public const string ErrInvalidIPPacketText = "wgtun: packet is not IPv4 or IPv6";

    /// <summary>The error of a closed device (os.ErrClosed).</summary>
    public static readonly Exception ErrClosed = new IOException("file already closed");

    /// <summary>Creates a device over ep that reports name (New).</summary>
    public static Device New(ChannelEP ep, string name) => new(ep, name);

    /// <summary>Copies pkt into dst; false when dst is too small (CopyPacket).</summary>
    public static bool CopyPacket(PacketBuffer pkt, Span<byte> dst, out int n)
    {
        n = 0;
        if (pkt.Size() > dst.Length)
        {
            return false;
        }
        (ViewList views, int offset) = pkt.AsViewList();
        for (View? v = views.Front; v is not null; v = v.Next)
        {
            ReadOnlySpan<byte> s = v.AsSlice();
            if (offset >= s.Length)
            {
                offset -= s.Length;
                continue;
            }
            s[offset..].CopyTo(dst[n..]);
            n += s.Length - offset;
            offset = 0;
        }
        return true;
    }

    /// <summary>
    /// Returns the protocol of an IPv4 or IPv6 packet (IPPacketProtocol), or
    /// an InvalidIPPacketException.
    /// </summary>
    public static Exception? IPPacketProtocol(ReadOnlySpan<byte> packet, out NetworkProtocolNumber proto)
    {
        proto = 0;
        switch (H.IPVersion(packet))
        {
            case H.IPv4Version:
                if (packet.Length < H.IPv4MinimumSize)
                {
                    return new InvalidIPPacketException($"{ErrInvalidIPPacketText}: IPv4 packet has {packet.Length} bytes");
                }
                proto = H.IPv4ProtocolNumber;
                return null;
            case H.IPv6Version:
                if (packet.Length < H.IPv6MinimumSize)
                {
                    return new InvalidIPPacketException($"{ErrInvalidIPPacketText}: IPv6 packet has {packet.Length} bytes");
                }
                proto = H.IPv6ProtocolNumber;
                return null;
            default:
                return new InvalidIPPacketException($"{ErrInvalidIPPacketText}: IP version {H.IPVersion(packet)}");
        }
    }

    /// <summary>Returns a WireGuard endpoint with the address unmapped (NewEndpoint).</summary>
    public static StdNetEndpoint NewEndpoint(GoNetip.AddrPort ap) => new(new GoNetip.AddrPort(ap.Addr.Unmap(), ap.Port));

    /// <summary>
    /// Parses "ip:port" or "[ipv6]:port" into a WireGuard endpoint
    /// (ParseEndpoint). Throws FormatException with Go's text.
    /// </summary>
    public static StdNetEndpoint ParseEndpoint(string s)
    {
        GoNetip.AddrPort ap;
        try
        {
            ap = GoNetip.ParseAddrPort(s);
        }
        catch (GoNetipException e)
        {
            throw new FormatException($"wgtun: parse endpoint {GoText.Quote(s)}: {e.Message}", e);
        }
        return NewEndpoint(ap);
    }
}
