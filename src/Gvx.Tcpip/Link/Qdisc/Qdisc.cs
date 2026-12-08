// Port of pkg/tcpip/link/qdisc/packet_buffer_circular_list.go.

using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Qdisc;

/// <summary>
/// A fixed-size slice of packets used as a FIFO ring
/// (qdisc.PacketBufferCircularList). The zero value needs Init.
/// </summary>
public struct PacketBufferCircularList
{
    private PacketBuffer?[] _pbs;
    private int _head;
    private int _size;

    /// <summary>Allocates room for size packets (Init).</summary>
    public void Init(long size) => _pbs = new PacketBuffer?[size];

    /// <summary>The number of packets (Length).</summary>
    public readonly long Length() => _size;

    /// <summary>Reports whether another packet fits (HasSpace).</summary>
    public readonly bool HasSpace() => _size < _pbs.Length;

    /// <summary>Reports whether the list is empty (IsEmpty).</summary>
    public readonly bool IsEmpty() => _size == 0;

    /// <summary>Appends a packet. The caller checks HasSpace (PushBack).</summary>
    public void PushBack(PacketBuffer pb)
    {
        int next = (_head + _size) % _pbs.Length;
        _pbs[next] = pb;
        _size++;
    }

    /// <summary>The first packet, or null (PeekFront).</summary>
    public readonly PacketBuffer? PeekFront() => IsEmpty() ? null : _pbs[_head];

    /// <summary>Removes and returns the first packet, or null (RemoveFront).</summary>
    public PacketBuffer? RemoveFront()
    {
        if (IsEmpty())
        {
            return null;
        }
        PacketBuffer? ret = _pbs[_head];
        _pbs[_head] = null;
        _head = (_head + 1) % _pbs.Length;
        _size--;
        return ret;
    }

    /// <summary>Drops a reference to every packet in the list (DecRef).</summary>
    public readonly void DecRef()
    {
        for (int i = 0; i < _size; i++)
        {
            _pbs[(_head + i) % _pbs.Length]!.DecRef();
        }
    }
}
