// Port of pkg/tcpip/link/sharedmem/queue/rx.go.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Interop;
using PipeRx = Gvx.Tcpip.Link.Sharedmem.Pipe.Rx;
using PipeTx = Gvx.Tcpip.Link.Sharedmem.Pipe.Tx;

namespace Gvx.Tcpip.Link.Sharedmem.Queue;

/// <summary>Package-level constants and codecs of pkg/tcpip/link/sharedmem/queue.</summary>
public static class Queue
{
    // Offsets within a posted buffer.
    internal const int PostedOffset = 0;
    internal const int PostedSize = 8;
    internal const int PostedRemainingInGroup = 12;
    internal const int PostedUserData = 16;
    internal const int PostedID = 24;
    internal const int SizeOfPostedBuffer = 32;

    // Offsets within a received packet header.
    internal const int ConsumedPacketSize = 0;
    internal const int ConsumedPacketReserved = 4;
    internal const int SizeOfConsumedPacketHeader = 8;

    // Offsets within a consumed buffer.
    internal const int ConsumedOffset = 0;
    internal const int ConsumedSize = 8;
    internal const int ConsumedUserData = 12;
    internal const int ConsumedID = 20;
    internal const int SizeOfConsumedBuffer = 28;

    // Offsets within a packet header.
    internal const int PacketID = 0;
    internal const int PacketSize = 8;
    internal const int PacketReserved = 12;
    internal const int SizeOfPacketHeader = 16;

    // Offsets within a buffer descriptor.
    internal const int BufferOffset = 0;
    internal const int BufferSize = 8;
    internal const int SizeOfBufferDescriptor = 12;

    /// <summary>The shared data value before initialization.</summary>
    public const uint EventFDUninitialized = 0;

    /// <summary>The shared data value when eventfd notifications are disabled.</summary>
    public const uint EventFDDisabled = 1;

    /// <summary>The shared data value when the peer may block and wants an eventfd notification.</summary>
    public const uint EventFDEnabled = 2;

    /// <summary>Decodes a posted buffer descriptor (DecodeRxBufferHeader).</summary>
    public static RxBuffer DecodeRxBufferHeader(ReadOnlySpan<byte> b) => new()
    {
        Offset = BinaryPrimitives.ReadUInt64LittleEndian(b[PostedOffset..]),
        Size = BinaryPrimitives.ReadUInt32LittleEndian(b[PostedSize..]),
        ID = BinaryPrimitives.ReadUInt64LittleEndian(b[PostedID..]),
        UserData = BinaryPrimitives.ReadUInt64LittleEndian(b[PostedUserData..]),
    };

    /// <summary>Returns the size of a completion with count buffers (RxCompletionSize).</summary>
    public static ulong RxCompletionSize(long count) => SizeOfConsumedPacketHeader + (ulong)count * SizeOfConsumedBuffer;

    /// <summary>Encodes the header of a completion (EncodeRxCompletion).</summary>
    public static void EncodeRxCompletion(Span<byte> b, uint size, uint reserved)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(b[ConsumedPacketSize..], size);
        BinaryPrimitives.WriteUInt32LittleEndian(b[ConsumedPacketReserved..], reserved);
    }

    /// <summary>Encodes buffer i of a completion (EncodeRxCompletionBuffer).</summary>
    public static void EncodeRxCompletionBuffer(Span<byte> b, long i, RxBuffer rxb)
    {
        b = b[checked((int)RxCompletionSize(i))..];
        BinaryPrimitives.WriteUInt64LittleEndian(b[ConsumedOffset..], rxb.Offset);
        BinaryPrimitives.WriteUInt32LittleEndian(b[ConsumedSize..], rxb.Size);
        BinaryPrimitives.WriteUInt64LittleEndian(b[ConsumedUserData..], rxb.UserData);
        BinaryPrimitives.WriteUInt64LittleEndian(b[ConsumedID..], rxb.ID);
    }

    /// <summary>Decodes a transmitted packet header (DecodeTxPacketHeader).</summary>
    public static TxPacketInfo DecodeTxPacketHeader(ReadOnlySpan<byte> b) => new()
    {
        ID = BinaryPrimitives.ReadUInt64LittleEndian(b[PacketID..]),
        Size = BinaryPrimitives.ReadUInt32LittleEndian(b[PacketSize..]),
        Reserved = BinaryPrimitives.ReadUInt32LittleEndian(b[PacketReserved..]),
        BufferCount = (b.Length - SizeOfPacketHeader) / SizeOfBufferDescriptor,
    };

    /// <summary>Decodes buffer descriptor i of a transmitted packet (DecodeTxBufferHeader).</summary>
    public static TxBuffer DecodeTxBufferHeader(ReadOnlySpan<byte> b, long i)
    {
        b = b[checked((int)(SizeOfPacketHeader + i * SizeOfBufferDescriptor))..];
        return new TxBuffer
        {
            Offset = BinaryPrimitives.ReadUInt64LittleEndian(b[BufferOffset..]),
            Size = BinaryPrimitives.ReadUInt32LittleEndian(b[BufferSize..]),
        };
    }

    /// <summary>Encodes a transmit completion (EncodeTxCompletion).</summary>
    public static void EncodeTxCompletion(Span<byte> b, ulong id) => BinaryPrimitives.WriteUInt64LittleEndian(b, id);

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void WarnHeader(int n) =>
        Log.Warningf($"Ignoring packet header: size ({n}) is less than header size ({SizeOfConsumedPacketHeader})");

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void WarnPacket(uint actual, uint expected) =>
        Log.Warningf($"Ignoring packet: actual data size ({actual}) less than expected size ({expected})");

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void WarnCompletion(int n) =>
        Log.Warningf($"Ignoring completed packet: size ({n}) is less than expected (8)");
}

/// <summary>A buffer posted to or consumed from the receive queue (queue.RxBuffer).</summary>
public struct RxBuffer
{
    /// <summary>The offset of the buffer in the data region.</summary>
    public ulong Offset;

    /// <summary>The size of the buffer.</summary>
    public uint Size;

    /// <summary>An identifier the peer echoes back.</summary>
    public ulong ID;

    /// <summary>Opaque data the peer may use.</summary>
    public ulong UserData;
}

/// <summary>
/// The receive queue (queue.Rx): posts buffers through a tx pipe and receives filled ones
/// through an rx pipe. A mutable struct: never store it in a readonly field.
/// </summary>
public struct Rx
{
    private PipeTx _tx;
    private PipeRx _rx;
    private nint _sharedEventFDState;

    /// <summary>
    /// Initializes the queue over the two pipes and the 4-byte shared state at
    /// sharedEventFDState (Init). The caller keeps the memory mapped or pinned.
    /// </summary>
    public void Init(nint tx, int txLen, nint rx, int rxLen, nint sharedEventFDState)
    {
        _sharedEventFDState = sharedEventFDState;
        _tx.Init(tx, txLen);
        _rx.Init(rx, rxLen);
    }

    /// <summary>Asks the peer to notify the eventfd (EnableNotification).</summary>
    public readonly void EnableNotification() =>
        Interlocked.Exchange(ref HostMemory.Ref<uint>(_sharedEventFDState), Queue.EventFDEnabled);

    /// <summary>Tells the peer not to notify the eventfd (DisableNotification).</summary>
    public readonly void DisableNotification() =>
        Interlocked.Exchange(ref HostMemory.Ref<uint>(_sharedEventFDState), Queue.EventFDDisabled);

    /// <summary>Returns the most buffers that can be posted at once (PostedBuffersLimit).</summary>
    public readonly ulong PostedBuffersLimit() => _tx.Capacity(Queue.SizeOfPostedBuffer);

    /// <summary>Posts buffers for the peer to fill; all or none (PostBuffers).</summary>
    public bool PostBuffers(ReadOnlySpan<RxBuffer> buffers)
    {
        for (int i = 0; i < buffers.Length; i++)
        {
            if (!_tx.TryPush(Queue.SizeOfPostedBuffer, out Span<byte> b))
            {
                _tx.Abort();
                return false;
            }

            ref readonly RxBuffer pb = ref buffers[i];
            BinaryPrimitives.WriteUInt64LittleEndian(b[Queue.PostedOffset..], pb.Offset);
            BinaryPrimitives.WriteUInt32LittleEndian(b[Queue.PostedSize..], pb.Size);
            BinaryPrimitives.WriteUInt32LittleEndian(b[Queue.PostedRemainingInGroup..], 0);
            BinaryPrimitives.WriteUInt64LittleEndian(b[Queue.PostedUserData..], pb.UserData);
            BinaryPrimitives.WriteUInt64LittleEndian(b[Queue.PostedID..], pb.ID);
        }

        _tx.Flush();
        return true;
    }

    /// <summary>
    /// Receives the buffers of the next filled packet (Dequeue). Appends them to bufs and
    /// returns the packet size; returns 0 with nothing appended when no packet is available.
    /// </summary>
    public uint Dequeue(List<RxBuffer> bufs)
    {
        while (true)
        {
            int start = bufs.Count;
            // Pull the next descriptor from the rx pipe.
            if (!_rx.TryPull(out Span<byte> b))
            {
                return 0;
            }

            if (b.Length < Queue.SizeOfConsumedPacketHeader)
            {
                Queue.WarnHeader(b.Length);
                _rx.Flush();
                continue;
            }

            uint totalDataSize = BinaryPrimitives.ReadUInt32LittleEndian(b[Queue.ConsumedPacketSize..]);

            // Calculate the number of buffer descriptors and copy them over to the output.
            int count = (b.Length - Queue.SizeOfConsumedPacketHeader) / Queue.SizeOfConsumedBuffer;
            int offset = Queue.SizeOfConsumedPacketHeader;
            uint buffersSize = 0;
            for (int i = count; i > 0; i--)
            {
                uint s = BinaryPrimitives.ReadUInt32LittleEndian(b[(offset + Queue.ConsumedSize)..]);
                buffersSize += s;
                if (buffersSize < s)
                {
                    // The buffer size overflows an unsigned 32-bit integer, so break out and
                    // force it to be ignored.
                    totalDataSize = 1;
                    buffersSize = 0;
                    break;
                }

                bufs.Add(new RxBuffer
                {
                    Offset = BinaryPrimitives.ReadUInt64LittleEndian(b[(offset + Queue.ConsumedOffset)..]),
                    Size = s,
                    ID = BinaryPrimitives.ReadUInt64LittleEndian(b[(offset + Queue.ConsumedID)..]),
                });

                offset += Queue.SizeOfConsumedBuffer;
            }

            _rx.Flush();

            if (buffersSize < totalDataSize)
            {
                // The descriptor is corrupted, ignore it. Go discards the appended buffers by
                // restarting from the caller's slice.
                Queue.WarnPacket(buffersSize, totalDataSize);
                bufs.RemoveRange(start, bufs.Count - start);
                continue;
            }

            return totalDataSize;
        }
    }

    /// <summary>The tx pipe (posted buffers).</summary>
    public readonly PipeTx TxPipe => _tx;

    /// <summary>The rx pipe (completions).</summary>
    public readonly PipeRx RxPipe => _rx;
}
