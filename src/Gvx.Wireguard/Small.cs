// Ports of golang.zx2c4.com/wireguard/tai64n (tai64n.go), replay
// (replay.go), ipc (the error codes of uapi_unix.go and uapi_windows.go),
// conn (conn.go: Bind, Endpoint, ReceiveFunc, StdNetEndpoint, errors), and
// tun (tun.go: Device and Event).

using System.Buffers.Binary;
using System.Threading.Channels;

namespace Gvx.Wireguard.Tai64n
{
    /// <summary>A TAI64N timestamp (tai64n.Timestamp), 12 bytes big-endian.</summary>
    public struct Timestamp
    {
        /// <summary>The encoded size (TimestampSize).</summary>
        public const int Size = 12;

        /// <summary>The seconds field with the TAI64 base added.</summary>
        public ulong Secs;

        /// <summary>The nanoseconds field, whitened.</summary>
        public uint Nano;

        /// <summary>Encodes the timestamp.</summary>
        public readonly void Write(Span<byte> b)
        {
            BinaryPrimitives.WriteUInt64BigEndian(b, Secs);
            BinaryPrimitives.WriteUInt32BigEndian(b[8..], Nano);
        }

        /// <summary>Decodes a timestamp.</summary>
        public static Timestamp Read(ReadOnlySpan<byte> b) =>
            new() { Secs = BinaryPrimitives.ReadUInt64BigEndian(b), Nano = BinaryPrimitives.ReadUInt32BigEndian(b[8..]) };

        /// <summary>Reports whether t1 sorts after t2 as bytes (After).</summary>
        public readonly bool After(Timestamp t2) => Secs != t2.Secs ? Secs > t2.Secs : Nano > t2.Nano;
    }

    /// <summary>Package tai64n.</summary>
    public static class Tai64n
    {
        private const ulong Base = 0x400000000000000a;
        private const uint WhitenerMask = 0x1000000 - 1;

        /// <summary>Stamps a wall time given in Unix nanoseconds (stamp).</summary>
        public static Timestamp Stamp(long unixNanos)
        {
            long sec = Math.DivRem(unixNanos, 1_000_000_000L, out long nsec);
            if (nsec < 0)
            {
                nsec += 1_000_000_000L;
                sec--;
            }
            return new Timestamp { Secs = Base + (ulong)sec, Nano = (uint)nsec & ~WhitenerMask };
        }
    }
}

namespace Gvx.Wireguard.Replay
{
    /// <summary>
    /// A sliding window replay filter (replay.Filter, RFC 6479). It is a
    /// class because a keypair owns one and the receiver mutates it in place.
    /// </summary>
    public sealed class Filter
    {
        private const int BlockBitLog = 6;
        private const int BlockBits = 1 << BlockBitLog;
        private const int RingBlocks = 1 << 7;
        private const ulong WindowSize = (RingBlocks - 1) * BlockBits;
        private const ulong BlockMask = RingBlocks - 1;
        private const ulong BitMask = BlockBits - 1;

        private ulong _last;
        private readonly ulong[] _ring = new ulong[RingBlocks];

        /// <summary>Resets the filter to its empty state (Reset).</summary>
        public void Reset()
        {
            _last = 0;
            _ring[0] = 0;
        }

        /// <summary>
        /// Checks counter against the window and records it (ValidateCounter);
        /// false for counters at or above limit, too old, or seen before.
        /// </summary>
        public bool ValidateCounter(ulong counter, ulong limit)
        {
            if (counter >= limit)
            {
                return false;
            }
            ulong indexBlock = counter >> BlockBitLog;
            if (counter > _last)
            {
                ulong current = _last >> BlockBitLog;
                ulong diff = indexBlock - current;
                if (diff > RingBlocks)
                {
                    diff = RingBlocks;
                }
                for (ulong i = current + 1; i <= current + diff; i++)
                {
                    _ring[i & BlockMask] = 0;
                }
                _last = counter;
            }
            else if (_last - counter > WindowSize)
            {
                return false;
            }
            indexBlock &= BlockMask;
            ulong indexBit = counter & BitMask;
            ulong old = _ring[indexBlock];
            ulong nw = old | (1UL << (int)indexBit);
            _ring[indexBlock] = nw;
            return old != nw;
        }
    }
}

namespace Gvx.Wireguard
{
    /// <summary>The UAPI error codes of package ipc (negated errno values).</summary>
    public static class Ipc
    {
        /// <summary>IpcErrorIO (-EIO).</summary>
        public const long IpcErrorIO = -5;

        /// <summary>IpcErrorProtocol (-EPROTO).</summary>
        public const long IpcErrorProtocol = -71;

        /// <summary>IpcErrorInvalid (-EINVAL).</summary>
        public const long IpcErrorInvalid = -22;

        /// <summary>IpcErrorPortInUse (-EADDRINUSE).</summary>
        public const long IpcErrorPortInUse = -98;

        /// <summary>IpcErrorUnknown (-ENOANO).</summary>
        public const long IpcErrorUnknown = -55;
    }
}

namespace Gvx.Wireguard.Conn
{
    /// <summary>
    /// Receives up to packets.Length datagrams (conn.ReceiveFunc). It sets n
    /// and returns the error, or null.
    /// </summary>
    public delegate Exception? ReceiveFunc(ReadOnlySpan<Memory<byte>> packets, Span<int> sizes, Span<IEndpoint?> eps, out int n);

    /// <summary>A UDP bind (conn.Bind).</summary>
    public interface IBind
    {
        /// <summary>Opens the bind on port; returns the receive functions and the actual port (Open).</summary>
        Exception? Open(ushort port, out ReceiveFunc[] fns, out ushort actualPort);

        /// <summary>Closes the bind; blocked receive functions return (Close).</summary>
        Exception? Close();

        /// <summary>Sets the socket mark (SetMark).</summary>
        Exception? SetMark(uint mark);

        /// <summary>Sends each buffer to ep (Send).</summary>
        Exception? Send(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, IEndpoint ep);

        /// <summary>Parses an endpoint (ParseEndpoint); throws FormatException with Go's text.</summary>
        IEndpoint ParseEndpoint(string s);

        /// <summary>The largest batch of one receive or send (BatchSize).</summary>
        int BatchSize();
    }

    /// <summary>A peer endpoint (conn.Endpoint).</summary>
    public interface IEndpoint
    {
        /// <summary>Clears the source address (ClearSrc).</summary>
        void ClearSrc();

        /// <summary>The local source address (SrcToString).</summary>
        string SrcToString();

        /// <summary>The destination address, ip:port (DstToString).</summary>
        string DstToString();

        /// <summary>Writes the destination bytes for the mac2 cookie (DstToBytes); returns the length.</summary>
        int DstToBytes(Span<byte> dst);

        /// <summary>The destination address (DstIP).</summary>
        GoNetip.Addr DstIP();

        /// <summary>The source address (SrcIP).</summary>
        GoNetip.Addr SrcIP();
    }

    /// <summary>A plain UDP endpoint (conn.StdNetEndpoint) over an address and port.</summary>
    public sealed record StdNetEndpoint(GoNetip.AddrPort AddrPort) : IEndpoint
    {
        /// <inheritdoc/>
        public void ClearSrc()
        {
        }

        /// <inheritdoc/>
        public string SrcToString() => "";

        /// <inheritdoc/>
        public string DstToString() => AddrPort.ToString();

        /// <summary>
        /// Writes the address bytes (4 or 16) and the little-endian port, as
        /// StdNetEndpoint.DstToBytes does with AddrPort.MarshalBinary.
        /// </summary>
        public int DstToBytes(Span<byte> dst)
        {
            GoNetip.Addr a = AddrPort.Addr;
            int n;
            if (a.Is4)
            {
                a.As4().CopyTo(dst);
                n = 4;
            }
            else if (a.Is6)
            {
                a.As16().CopyTo(dst);
                n = 16;
            }
            else
            {
                n = 0;
            }
            BinaryPrimitives.WriteUInt16LittleEndian(dst[n..], AddrPort.Port);
            return n + 2;
        }

        /// <inheritdoc/>
        public GoNetip.Addr DstIP() => AddrPort.Addr;

        /// <inheritdoc/>
        public GoNetip.Addr SrcIP() => default;
    }

    /// <summary>Package conn.</summary>
    public static class Conn
    {
        /// <summary>The largest number of packets per read or write (IdealBatchSize).</summary>
        public const int IdealBatchSize = 128;

        /// <summary>ErrBindAlreadyOpen.</summary>
        public static readonly Exception ErrBindAlreadyOpen = new InvalidOperationException("bind is already open");

        /// <summary>ErrWrongEndpointType.</summary>
        public static readonly Exception ErrWrongEndpointType = new ArgumentException("endpoint type does not correspond with bind type");

        /// <summary>The error a closed bind returns from receive (net.ErrClosed).</summary>
        public static readonly Exception ErrClosed = new IOException("use of closed network connection");
    }
}

namespace Gvx.Wireguard.Tun
{
    /// <summary>A tun event (tun.Event).</summary>
    [Flags]
    public enum TunEvent
    {
        /// <summary>EventUp.</summary>
        Up = 1,

        /// <summary>EventDown.</summary>
        Down = 2,

        /// <summary>EventMTUUpdate.</summary>
        MTUUpdate = 4,
    }

    /// <summary>The tun error sentinels.</summary>
    public static class TunErrors
    {
        /// <summary>os.ErrClosed, which a closed device returns.</summary>
        public static readonly Exception ErrClosed = new IOException("file already closed");

        /// <summary>ErrTooManySegments.</summary>
        public static readonly Exception ErrTooManySegments = new IOException("too many segments");

        /// <summary>errors.Is over the InnerException chain.</summary>
        public static bool Is(Exception? err, Exception target)
        {
            for (; err is not null; err = err.InnerException)
            {
                if (ReferenceEquals(err, target))
                {
                    return true;
                }
            }
            return false;
        }
    }

    /// <summary>A tun device (tun.Device).</summary>
    public interface IDevice
    {
        /// <summary>Reads up to bufs.Length packets at bufs[i][offset..] (Read).</summary>
        Exception? Read(ReadOnlySpan<Memory<byte>> bufs, Span<int> sizes, int offset, out int n);

        /// <summary>Writes the packets at bufs[i][offset..] (Write).</summary>
        Exception? Write(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, int offset, out int n);

        /// <summary>The MTU (MTU).</summary>
        Exception? MTU(out long mtu);

        /// <summary>The name (Name).</summary>
        string Name();

        /// <summary>The events; completed on Close (Events).</summary>
        ChannelReader<TunEvent> Events();

        /// <summary>Closes the device (Close).</summary>
        Exception? Close();

        /// <summary>The largest batch of one Read or Write (BatchSize).</summary>
        int BatchSize();
    }
}
