// Port of pkg/tcpip/link/sharedmem/pipe/tx.go.

using static Gvx.Tcpip.Link.Sharedmem.Pipe.PipeFormat;

namespace Gvx.Tcpip.Link.Sharedmem.Pipe;

/// <summary>
/// The transmit side of the shared-memory pipe (pipe.Tx). A mutable struct: never store it in a
/// readonly field.
/// </summary>
public struct Tx
{
    private PipeBuffer _p;
    private ulong _maxPayloadSize;
    private ulong _head;
    private ulong _tail;
    private ulong _next;
    private ulong _tailHeader;

    /// <summary>
    /// Initializes the pipe over length bytes at addr (Init). The caller keeps the memory
    /// mapped or pinned, aligned to 8 bytes, for the lifetime of the pipe.
    /// </summary>
    public void Init(nint addr, int length)
    {
        _p.Init(addr, length);
        // maxPayloadSize excludes the header of the payload, and the header of the wrapping message.
        _maxPayloadSize = (ulong)_p.Length - 2 * SizeOfSlotHeader;
        _tail = 0xfffffffeUL * Jump;
        _next = _tail;
        _head = _tail + Jump;
        _p.Write(_tail, SlotFree);
    }

    /// <summary>Returns how many records of the given size fit in the pipe (Capacity).</summary>
    public readonly ulong Capacity(ulong recordSize)
    {
        ulong available = (ulong)_p.Length - SizeOfSlotHeader;
        ulong entryLen = PayloadToSlotSize(recordSize);
        return available / entryLen;
    }

    /// <summary>
    /// Reserves payloadSize bytes in the pipe (Push). Returns false when there is no room (Go
    /// returns nil). The buffer is visible to the receiver after Flush.
    /// </summary>
    public bool TryPush(ulong payloadSize, out Span<byte> b)
    {
        // Fail request if we know we will never have enough room.
        if (payloadSize > _maxPayloadSize)
        {
            b = default;
            return false;
        }

        while (true)
        {
            // True if the pipe currently has a pushed message, i.e., it is not flushed.
            bool messageAhead = _next != _tail;
            ulong totalLen = PayloadToSlotSize(payloadSize);
            ulong newNext = _next + totalLen;
            ulong nextWrap = (_next & RevolutionMask) | (uint)_p.Length;
            if ((long)(newNext - nextWrap) >= 0)
            {
                // The new buffer would overflow the pipe, so push a wrapping slot, then try to
                // add the actual slot to the front of the pipe.
                newNext = (newNext & RevolutionMask) + Jump;
                if (!Reclaim(newNext))
                {
                    b = default;
                    return false;
                }
                ulong wrappingPayloadSize = SlotToPayloadSize(newNext - _next);
                ulong oldNext = _next;
                _next = newNext;
                if (messageAhead)
                {
                    _p.Write(oldNext, wrappingPayloadSize);
                }
                else
                {
                    _tailHeader = wrappingPayloadSize;
                    Flush();
                }
                continue;
            }

            // Check that we have enough room for the buffer.
            if (!Reclaim(newNext))
            {
                b = default;
                return false;
            }

            if (messageAhead)
            {
                _p.Write(_next, payloadSize);
            }
            else
            {
                _tailHeader = payloadSize;
            }

            // Grab the buffer before updating next.
            b = _p.Data(_next, payloadSize);
            _next = newNext;
            return true;
        }
    }

    // Reclaims slots the receiver has freed until newNext fits (reclaim).
    private bool Reclaim(ulong newNext)
    {
        while ((long)(newNext - _head) > 0)
        {
            // Can't reclaim if slot is not free.
            ulong header = _p.ReadAtomic(_head);
            if ((header & SlotFree) == 0)
            {
                return false;
            }

            ulong payloadSize = header & SlotSizeMask;
            ulong newHead = _head + PayloadToSlotSize(payloadSize);

            // Check newHead is within bounds and valid.
            if ((long)(newHead - _tail) > (long)Jump || (newHead & OffsetMask) >= (ulong)_p.Length)
            {
                return false;
            }

            _head = newHead;
        }

        return true;
    }

    /// <summary>Discards every buffer pushed since the last Flush (Abort).</summary>
    public void Abort() => _next = _tail;

    /// <summary>Makes every buffer pushed since the last Flush visible to the receiver (Flush).</summary>
    public void Flush()
    {
        if (_next == _tail)
        {
            // Nothing to do if there are no pushed buffers.
            return;
        }

        if (_next != _head)
        {
            // The receiver will spin in next, so make sure that the slotFree bit is set.
            _p.Write(_next, SlotFree);
        }

        _p.WriteAtomic(_tail, _tailHeader);
        _tail = _next;
    }

    /// <summary>Returns the pipe memory (Bytes).</summary>
    public readonly Span<byte> Bytes() => _p.Bytes();

    /// <summary>The address of the pipe memory, for unmapping.</summary>
    public readonly nint BaseAddress => _p.Base;

    /// <summary>The length of the pipe memory in use.</summary>
    public readonly int Length => _p.Length;
}
