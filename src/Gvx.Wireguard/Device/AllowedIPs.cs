// Port of golang.zx2c4.com/wireguard/device/allowedips.go.
//
// Go points each node at the pointer that holds it (parentIndirection with
// **trieEntry). The port names that slot by its owner (a node or a root
// holder) and the child index, 2 for a root.

using System.Buffers.Binary;
using System.Numerics;

namespace Gvx.Wireguard;

internal sealed class TrieRoot
{
    public TrieEntry? Entry;
}

internal struct ParentRef
{
    public object? Owner;
    public byte BitType;

    public ParentRef(object owner, byte bitType)
    {
        Owner = owner;
        BitType = bitType;
    }

    public readonly TrieEntry? Get() => BitType == 2 ? ((TrieRoot)Owner!).Entry : ((TrieEntry)Owner!).Child[BitType];

    public readonly void Set(TrieEntry? v)
    {
        if (BitType == 2)
        {
            ((TrieRoot)Owner!).Entry = v;
        }
        else
        {
            ((TrieEntry)Owner!).Child[BitType] = v;
        }
    }

    public void Insert(byte[] ip, byte cidr, Peer peer)
    {
        TrieEntry? root = Get();
        if (root is null)
        {
            var n = new TrieEntry(peer, ip, cidr) { Parent = this };
            n.MaskSelf();
            n.AddToPeerEntries();
            Set(n);
            return;
        }
        TrieEntry? node = root.NodePlacement(ip, cidr, out bool exact);
        if (exact)
        {
            node!.RemoveFromPeerEntries();
            node.Peer = peer;
            node.AddToPeerEntries();
            return;
        }
        var newNode = new TrieEntry(peer, ip, cidr);
        newNode.MaskSelf();
        newNode.AddToPeerEntries();

        TrieEntry down;
        if (node is null)
        {
            down = root;
        }
        else
        {
            byte bit = node.Choose(ip);
            TrieEntry? d = node.Child[bit];
            if (d is null)
            {
                newNode.Parent = new ParentRef(node, bit);
                node.Child[bit] = newNode;
                return;
            }
            down = d;
        }
        byte common = TrieEntry.CommonBits(down.Bits, ip);
        if (common < cidr)
        {
            cidr = common;
        }
        TrieEntry? parent = node;

        if (newNode.Cidr == cidr)
        {
            byte bit = newNode.Choose(down.Bits);
            down.Parent = new ParentRef(newNode, bit);
            newNode.Child[bit] = down;
            if (parent is null)
            {
                newNode.Parent = this;
                Set(newNode);
            }
            else
            {
                byte pbit = parent.Choose(newNode.Bits);
                newNode.Parent = new ParentRef(parent, pbit);
                parent.Child[pbit] = newNode;
            }
            return;
        }

        var mid = new TrieEntry(null, (byte[])newNode.Bits.Clone(), cidr);
        mid.MaskSelf();
        byte b1 = mid.Choose(down.Bits);
        down.Parent = new ParentRef(mid, b1);
        mid.Child[b1] = down;
        b1 = mid.Choose(newNode.Bits);
        newNode.Parent = new ParentRef(mid, b1);
        mid.Child[b1] = newNode;
        if (parent is null)
        {
            mid.Parent = this;
            Set(mid);
        }
        else
        {
            byte pbit = parent.Choose(mid.Bits);
            mid.Parent = new ParentRef(parent, pbit);
            parent.Child[pbit] = mid;
        }
    }
}

internal sealed class TrieEntry
{
    public Peer? Peer;
    public readonly TrieEntry?[] Child = new TrieEntry?[2];
    public ParentRef Parent;
    public readonly byte Cidr;
    public readonly byte BitAtByte;
    public readonly byte BitAtShift;
    public readonly byte[] Bits;
    public LinkedListNode<TrieEntry>? PerPeerElem;

    public TrieEntry(Peer? peer, byte[] bits, byte cidr)
    {
        Peer = peer;
        Bits = bits;
        Cidr = cidr;
        BitAtByte = (byte)(cidr / 8);
        BitAtShift = (byte)(7 - (cidr % 8));
    }

    public static byte CommonBits(ReadOnlySpan<byte> ip1, ReadOnlySpan<byte> ip2)
    {
        if (ip1.Length == 4)
        {
            uint x = BinaryPrimitives.ReadUInt32BigEndian(ip1) ^ BinaryPrimitives.ReadUInt32BigEndian(ip2);
            return (byte)BitOperations.LeadingZeroCount(x);
        }
        if (ip1.Length == 16)
        {
            ulong x = BinaryPrimitives.ReadUInt64BigEndian(ip1) ^ BinaryPrimitives.ReadUInt64BigEndian(ip2);
            if (x != 0)
            {
                return (byte)BitOperations.LeadingZeroCount(x);
            }
            x = BinaryPrimitives.ReadUInt64BigEndian(ip1[8..]) ^ BinaryPrimitives.ReadUInt64BigEndian(ip2[8..]);
            return (byte)(64 + BitOperations.LeadingZeroCount(x));
        }
        throw new InvalidOperationException("Wrong size bit string");
    }

    public void AddToPeerEntries() => PerPeerElem = Peer!.TrieEntries.AddLast(this);

    public void RemoveFromPeerEntries()
    {
        if (PerPeerElem is not null)
        {
            Peer!.TrieEntries.Remove(PerPeerElem);
            PerPeerElem = null;
        }
    }

    public byte Choose(ReadOnlySpan<byte> ip) => (byte)((ip[BitAtByte] >> BitAtShift) & 1);

    public void MaskSelf()
    {
        for (int i = 0; i < Bits.Length; i++)
        {
            int ones = Math.Clamp(Cidr - (i * 8), 0, 8);
            Bits[i] &= (byte)(0xff00 >> ones);
        }
    }

    public void ZeroizePointers()
    {
        Peer = null;
        Child[0] = null;
        Child[1] = null;
        Parent = default;
    }

    public TrieEntry? NodePlacement(ReadOnlySpan<byte> ip, byte cidr, out bool exact)
    {
        exact = false;
        TrieEntry? parent = null;
        TrieEntry? node = this;
        while (node is not null && node.Cidr <= cidr && CommonBits(node.Bits, ip) >= node.Cidr)
        {
            parent = node;
            if (parent.Cidr == cidr)
            {
                exact = true;
                return parent;
            }
            node = node.Child[node.Choose(ip)];
        }
        return parent;
    }

    public Peer? Lookup(ReadOnlySpan<byte> ip)
    {
        Peer? found = null;
        byte size = (byte)ip.Length;
        TrieEntry? node = this;
        while (node is not null && CommonBits(node.Bits, ip) >= node.Cidr)
        {
            if (node.Peer is not null)
            {
                found = node.Peer;
            }
            if (node.BitAtByte == size)
            {
                break;
            }
            node = node.Child[node.Choose(ip)];
        }
        return found;
    }

    public void Remove()
    {
        RemoveFromPeerEntries();
        Peer = null;
        if (Child[0] is not null && Child[1] is not null)
        {
            return;
        }
        int bit = Child[0] is null ? 1 : 0;
        TrieEntry? child = Child[bit];
        if (child is not null)
        {
            child.Parent = Parent;
        }
        Parent.Set(child);
        if (Child[0] is not null || Child[1] is not null || Parent.BitType > 1)
        {
            ZeroizePointers();
            return;
        }
        var parent = (TrieEntry)Parent.Owner!;
        if (parent.Peer is not null)
        {
            ZeroizePointers();
            return;
        }
        child = parent.Child[Parent.BitType ^ 1];
        if (child is not null)
        {
            child.Parent = parent.Parent;
        }
        parent.Parent.Set(child);
        ZeroizePointers();
        parent.ZeroizePointers();
    }
}

/// <summary>The allowed-IPs routing table (AllowedIPs).</summary>
public sealed class AllowedIPs
{
    private readonly TrieRoot _ipv4 = new();
    private readonly TrieRoot _ipv6 = new();
    private Gvx.Sync.RWMutex _mu;

    /// <summary>Visits peer's prefixes in insertion order until cb returns false (EntriesForPeer).</summary>
    public void EntriesForPeer(Peer peer, Func<GoNetip.Prefix, bool> cb)
    {
        _mu.RLock();
        try
        {
            for (LinkedListNode<TrieEntry>? e = peer.TrieEntries.First; e is not null; e = e.Next)
            {
                TrieEntry node = e.Value;
                GoNetip.Addr a = node.Bits.Length == 4 ? GoNetip.Addr.From4(node.Bits) : GoNetip.Addr.From16(node.Bits);
                if (!cb(GoNetip.PrefixFrom(a, node.Cidr)))
                {
                    return;
                }
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Removes prefix if peer owns it (Remove).</summary>
    public void Remove(GoNetip.Prefix prefix, Peer peer)
    {
        _mu.Lock();
        try
        {
            TrieEntry? node;
            bool exact = false;
            GoNetip.Addr a = prefix.Addr;
            if (a.Is6)
            {
                node = _ipv6.Entry is { } r6 ? r6.NodePlacement(a.As16(), (byte)prefix.Bits, out exact) : null;
                exact = node is not null && exact;
            }
            else if (a.Is4)
            {
                node = _ipv4.Entry is { } r4 ? r4.NodePlacement(a.As4(), (byte)prefix.Bits, out exact) : null;
                exact = node is not null && exact;
            }
            else
            {
                throw new InvalidOperationException("removing unknown address type");
            }
            if (!exact || node is null || peer != node.Peer)
            {
                return;
            }
            node.Remove();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Removes every prefix of peer (RemoveByPeer).</summary>
    public void RemoveByPeer(Peer peer)
    {
        _mu.Lock();
        LinkedListNode<TrieEntry>? next;
        for (LinkedListNode<TrieEntry>? e = peer.TrieEntries.First; e is not null; e = next)
        {
            next = e.Next;
            e.Value.Remove();
        }
        _mu.Unlock();
    }

    /// <summary>Routes prefix to peer (Insert).</summary>
    public void Insert(GoNetip.Prefix prefix, Peer peer)
    {
        _mu.Lock();
        try
        {
            GoNetip.Addr a = prefix.Addr;
            if (a.Is6)
            {
                new ParentRef(_ipv6, 2).Insert(a.As16(), (byte)prefix.Bits, peer);
            }
            else if (a.Is4)
            {
                new ParentRef(_ipv4, 2).Insert(a.As4(), (byte)prefix.Bits, peer);
            }
            else
            {
                throw new InvalidOperationException("inserting unknown address type");
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Returns the peer whose prefix covers ip (4 or 16 bytes) (Lookup).</summary>
    public Peer? Lookup(ReadOnlySpan<byte> ip)
    {
        _mu.RLock();
        try
        {
            return ip.Length switch
            {
                16 => _ipv6.Entry?.Lookup(ip),
                4 => _ipv4.Entry?.Lookup(ip),
                _ => throw new InvalidOperationException("looking up unknown address type"),
            };
        }
        finally
        {
            _mu.RUnlock();
        }
    }
}
