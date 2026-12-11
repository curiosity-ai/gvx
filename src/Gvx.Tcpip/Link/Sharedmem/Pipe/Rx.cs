// Port of pkg/tcpip/link/sharedmem/pipe/rx.go.

using static Gvx.Tcpip.Link.Sharedmem.Pipe.PipeFormat;

namespace Gvx.Tcpip.Link.Sharedmem.Pipe;

/// <summary>
/// The receive side of the shared-memory pipe (pipe.Rx). A mutable struct: never store it in a
/// readonly field.
/// </summary>
public struct Rx
{
    private PipeBuffer _p;
    private ulong _tail;
    private ulong _head;

    /// <summary>
    /// Initializes the pipe over length bytes at addr (Init). The caller keeps the memory
    /// mapped or pinned, aligned to 8 bytes, for the lifetime of the pipe.
    /// </summary>
    public void Init(nint addr, int length)
    {
        _p.Init(addr, length);
        _tail = 0xfffffffeUL * Jump;
        _head = _tail;
    }

    /// <summary>
    /// Reads the next buffer from the pipe (Pull). Returns false when no buffer is available
    /// (Go returns nil). The buffer stays valid until Flush.
    /// </summary>
    public bool TryPull(out Span<byte> b)
    {
        while (true)
        {
            if (_head == _tail + Jump)
            {
                // We've already pulled the whole pipe.
                b = default;
                return false;
            }

            ulong header = _p.ReadAtomic(_head);
            if ((header & SlotFree) != 0)
            {
                // The next slot is free, we can't pull it yet.
                b = default;
                return false;
            }

            ulong payloadSize = header & SlotSizeMask;
            ulong newHead = _head + PayloadToSlotSize(payloadSize);
            ulong headWrap = (_head & RevolutionMask) | (uint)_p.Length;

            // A wrapping slot carries no data: skip it and retry from the first slot.
            if ((long)(newHead - headWrap) >= 0)
            {
                // If newHead passes the tail, the pipe is either damaged or the RX view of the
                // pipe has completely wrapped without an intervening flush.
                if ((long)(newHead - (_tail + Jump)) > 0)
                {
                    b = default;
                    return false;
                }

                // The pipe is damaged if newHead doesn't point to the start of the ring.
                if ((newHead & OffsetMask) != 0)
                {
                    b = default;
                    return false;
                }

                if (_tail == _head)
                {
                    // First pull since the last Flush: flush the state so that the sender can
                    // use this space if it needs to.
                    _p.WriteAtomic(_head, SlotFree | SlotToPayloadSize(newHead - _head));
                    _tail = newHead;
                }

                _head = newHead;
                continue;
            }

            // Grab the buffer before updating head.
            b = _p.Data(_head, payloadSize);
            _head = newHead;
            return true;
        }
    }

    /// <summary>Tells the transmitter that all buffers pulled since the last Flush were consumed (Flush).</summary>
    public void Flush()
    {
        if (_head == _tail)
        {
            return;
        }
        _p.WriteAtomic(_tail, SlotFree | SlotToPayloadSize(_head - _tail));
        _tail = _head;
    }

    /// <summary>Unpulls every buffer pulled since the last Flush (Abort).</summary>
    public void Abort() => _head = _tail;

    /// <summary>Returns the pipe memory (Bytes).</summary>
    public readonly Span<byte> Bytes() => _p.Bytes();

    /// <summary>The address of the pipe memory, for unmapping.</summary>
    public readonly nint BaseAddress => _p.Base;

    /// <summary>The length of the pipe memory in use.</summary>
    public readonly int Length => _p.Length;
}
