// Test doubles shared by the IPv4 and IPv6 golden replays: the twins of
// ip4Reader, ip4Transport, ip4Endpoint, ip4Raw, ip4McastDisp, and
// ip4StatValues in oracle/golden_ipv4.go, also used by oracle/golden_ipv6.go.

using System.Buffers.Binary;
using System.Reflection;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;

namespace Gvx.Tests;

/// <summary>An endless stream of splitmix64 bytes (ip4Reader).</summary>
internal sealed class IpTestReader(ulong seed) : Stream
{
    private readonly SplitMixSource _s = new(seed);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            buffer[i] = (byte)_s.Int63();
        }
        return buffer.Length;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>A transport with a 4-byte port header (ip4Transport, and ip6Transport with number 250).</summary>
internal sealed class IpTestTransport(List<string> log, TransportProtocolNumber number = IpTestTransport.Proto) : ITransportProtocol
{
    public const TransportProtocolNumber Proto = (TransportProtocolNumber)253;

    /// <summary>The IPv6 test protocol; 253 is the IPv6 experiment extension header.</summary>
    public const TransportProtocolNumber Proto6 = (TransportProtocolNumber)250;

    public TransportProtocolNumber Number() => number;

    public Error? NewEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = null;
        return ErrNotSupported.Instance;
    }

    public Error? NewRawEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep)
    {
        ep = null;
        return ErrNotSupported.Instance;
    }

    public Error? ParsePorts(ReadOnlySpan<byte> b, out ushort src, out ushort dst)
    {
        src = dst = 0;
        if (b.Length < 4)
        {
            return ErrMalformedHeader.Instance;
        }
        src = BinaryPrimitives.ReadUInt16BigEndian(b);
        dst = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        return null;
    }

    public UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt)
    {
        log.Add($"unknown:{id.LocalPort}:{id.LocalAddress}:{id.RemotePort}:{id.RemoteAddress}");
        return UnknownDestinationPacketDisposition.UnknownDestinationPacketUnhandled;
    }

    public Error? SetOption(ISettableTransportProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public Error? Option(IGettableTransportProtocolOption option) => ErrUnknownProtocolOption.Instance;

    public void Close()
    {
    }

    public void Wait()
    {
    }

    public void Pause()
    {
    }

    public void Resume()
    {
    }

    public void Restore()
    {
    }

    public bool Parse(PacketBuffer pkt) => pkt.TransportHeader().Consume(4, out _);
}

/// <summary>Logs packets and errors (ip4Endpoint).</summary>
internal sealed class IpTestEndpoint(string name, List<string> log) : ITransportEndpoint
{
    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt) =>
        log.Add($"rx:{name}:{id.LocalPort}:{id.LocalAddress}:{id.RemotePort}:{id.RemoteAddress}:{(int)pkt.NICID}:" +
            $"{TcpipGolden.B(pkt.NetworkPacketInfo.LocalAddressBroadcast)}/{TcpipGolden.B(pkt.NetworkPacketInfo.LocalAddressTemporary)}:" +
            $"{TestNet.Hex(pkt.Data().AsRange().ToSlice())}");

    public void HandleError(ITransportError err, PacketBuffer pkt) =>
        log.Add($"err:{name}:{(long)err.Kind()}:{(int)err.Origin()}/{err.Type()}/{err.Code()}/{err.Info()}:{TestNet.Hex(pkt.Data().AsRange().ToSlice())}");

    public void Abort()
    {
    }

    public void Wait()
    {
    }
}

/// <summary>Logs raw deliveries (ip4Raw).</summary>
internal sealed class IpTestRaw(string name, List<string> log) : IRawTransportEndpoint
{
    public void HandlePacket(PacketBuffer pkt)
    {
        View v = pkt.ToView();
        log.Add($"raw:{name}:{(int)pkt.NICID}:{TestNet.Hex(v.AsSlice())}");
        v.Release();
    }
}

/// <summary>Logs multicast forwarding events (ip4McastDisp).</summary>
internal sealed class IpTestMcastDisp(List<string> log) : IMulticastForwardingEventDispatcher
{
    public void OnMissingRoute(MulticastPacketContext c) =>
        log.Add($"mmiss:{c.SourceAndDestination.Source}:{c.SourceAndDestination.Destination}:{(int)c.InputInterface}");

    public void OnUnexpectedInputInterface(MulticastPacketContext c, NICID expected) =>
        log.Add($"mbad:{c.SourceAndDestination.Source}:{c.SourceAndDestination.Destination}:{(int)c.InputInterface}:{(int)expected}");
}

internal static class IpTestStats
{
    /// <summary>Every counter of a stats value in field order (ip4StatValues).</summary>
    public static string Values(object v)
    {
        var out_ = new List<string>();
        Walk(out_, v);
        return string.Join("/", out_);
    }

    private static void Walk(List<string> out_, object v)
    {
        foreach (FieldInfo fi in v.GetType().GetFields(BindingFlags.Public | BindingFlags.Instance).OrderBy(f => f.MetadataToken))
        {
            object? f = fi.GetValue(v);
            if (fi.FieldType == typeof(StatCounter))
            {
                out_.Add(((StatCounter)f!).Value().ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            else if (fi.FieldType.IsValueType && !fi.FieldType.IsPrimitive && !fi.FieldType.IsEnum && f is not null)
            {
                Walk(out_, f);
            }
        }
    }
}
