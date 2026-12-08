// Port of the ilist instantiations udp_packet_list.go, icmp_packet_list.go,
// and raw_packet_list.go. Datagram endpoints only push at the back and remove
// the front, so a singly linked FIFO does.

namespace Gvx.Tcpip.Transport;

/// <summary>An element of a <see cref="DatagramList{T}"/> (the generated packetEntry).</summary>
internal interface IDatagramEntry<T>
    where T : class
{
    T? Next { get; set; }
}

/// <summary>An intrusive FIFO of received datagrams (the generated packetList).</summary>
internal struct DatagramList<T>
    where T : class, IDatagramEntry<T>
{
    private T? _head;
    private T? _tail;

    public readonly bool Empty() => _head is null;

    public readonly T? Front() => _head;

    public void PushBack(T e)
    {
        e.Next = null;
        if (_tail is null)
        {
            _head = e;
        }
        else
        {
            _tail.Next = e;
        }
        _tail = e;
    }

    public T PopFront()
    {
        T e = _head!;
        _head = e.Next;
        if (_head is null)
        {
            _tail = null;
        }
        e.Next = null;
        return e;
    }
}
