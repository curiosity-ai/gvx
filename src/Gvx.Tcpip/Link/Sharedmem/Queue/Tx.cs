// Port of pkg/tcpip/link/sharedmem/queue/tx.go.

using System.Buffers.Binary;
using Gvx.Interop;
using PipeRx = Gvx.Tcpip.Link.Sharedmem.Pipe.Rx;
using PipeTx = Gvx.Tcpip.Link.Sharedmem.Pipe.Tx;

namespace Gvx.Tcpip.Link.Sharedmem.Queue;

/// <summary>A buffer descriptor in a linked list of transmit buffers (queue.TxBuffer).</summary>
public sealed class TxBuffer
{
    /// <summary>The next buffer of the list, or null.</summary>
    public TxBuffer? Next;

    /// <summary>The offset of the buffer in the data region.</summary>
    public ulong Offset;

    /// <summary>The size of the buffer.</summary>
    public uint Size;
}

/// <summary>The decoded header of a transmitted packet (queue.TxPacketInfo).</summary>
public struct TxPacketInfo
{
    /// <summary>The packet id.</summary>
    public ulong ID;

    /// <summary>The total packet size.</summary>
    public uint Size;

    /// <summary>The reserved field.</summary>
    public uint Reserved;

    /// <summary>The number of buffer descriptors.</summary>
    public long BufferCount;
}

/// <summary>
/// The transmit queue (queue.Tx): sends packets through a tx pipe and receives completions
/// through an rx pipe. A mutable struct: never store it in a readonly field.
/// </summary>
public struct Tx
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
        _tx.Init(tx, txLen);
        _rx.Init(rx, rxLen);
        _sharedEventFDState = sharedEventFDState;
    }

    /// <summary>Reports whether the peer wants eventfd notifications (NotificationsEnabled).</summary>
    public readonly bool NotificationsEnabled() =>
        // Notifications are considered enabled unless explicitly disabled.
        Volatile.Read(ref HostMemory.Ref<uint>(_sharedEventFDState)) != Queue.EventFDDisabled;

    /// <summary>Queues a packet of bufferCount buffers starting at buffer (Enqueue).</summary>
    public bool Enqueue(ulong id, uint totalDataLen, uint bufferCount, TxBuffer? buffer)
    {
        // Reserve room in the tx pipe.
        ulong totalLen = Queue.SizeOfPacketHeader + (ulong)bufferCount * Queue.SizeOfBufferDescriptor;

        if (!_tx.TryPush(totalLen, out Span<byte> b))
        {
            return false;
        }

        // Initialize the packet and buffer descriptors.
        BinaryPrimitives.WriteUInt64LittleEndian(b[Queue.PacketID..], id);
        BinaryPrimitives.WriteUInt32LittleEndian(b[Queue.PacketSize..], totalDataLen);
        BinaryPrimitives.WriteUInt32LittleEndian(b[Queue.PacketReserved..], 0);

        int offset = Queue.SizeOfPacketHeader;
        for (uint i = bufferCount; i != 0; i--)
        {
            // A short list dereferences nil in Go; NullReferenceException here.
            BinaryPrimitives.WriteUInt64LittleEndian(b[(offset + Queue.BufferOffset)..], buffer!.Offset);
            BinaryPrimitives.WriteUInt32LittleEndian(b[(offset + Queue.BufferSize)..], buffer.Size);
            offset += Queue.SizeOfBufferDescriptor;
            buffer = buffer.Next;
        }

        _tx.Flush();

        return true;
    }

    /// <summary>Returns the id of the next completed packet (CompletedPacket).</summary>
    public bool CompletedPacket(out ulong id)
    {
        while (true)
        {
            if (!_rx.TryPull(out Span<byte> b))
            {
                id = 0;
                return false;
            }

            if (b.Length != 8)
            {
                _rx.Flush();
                Queue.WarnCompletion(b.Length);
                continue;
            }

            id = BinaryPrimitives.ReadUInt64LittleEndian(b);

            _rx.Flush();

            return true;
        }
    }

    /// <summary>The tx pipe (packets).</summary>
    public readonly PipeTx TxPipe => _tx;

    /// <summary>The rx pipe (completions).</summary>
    public readonly PipeRx RxPipe => _rx;
}
