// Port of pkg/sentry/socket/netlink/genetlink/wireguard/memory.go: the memory
// accounting of guest wireguard links and the creation order of their peers.

using Gvx.Sentry.Usage;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using SysErr = Gvx.Syserr.Error;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard;

public static partial class Wireguard
{
    /// <summary>The estimated memory of one peer.</summary>
    internal const ulong PeerMemory = 32 << 10;

    /// <summary>The estimated memory of a device without its threads.</summary>
    internal const ulong DeviceBaseMemory = 64 << 10;

    /// <summary>The estimate for each CPU.</summary>
    internal const ulong CpuMemory = 48 << 10;

    /// <summary>MAX_PEERS_PER_DEVICE of drivers/net/wireguard/messages.h.</summary>
    internal const long MaxPeers = 1 << 20;

    /// <summary>The count of peers at which a new peer fails; tests lower it (Go: peerLimit).</summary>
    internal static long PeerLimit = MaxPeers;

    /// <summary>The estimated memory of one device (Go: deviceBytes).</summary>
    internal static ulong DeviceBytes() => DeviceBaseMemory + (ulong)Environment.ProcessorCount * CpuMemory;

    /// <summary>The memory accounting of the kernel that runs ctx (Go: accountingOf).</summary>
    internal static MemoryLocked? AccountingOf(IContext ctx)
    {
        if (KernelT.KernelFromContext(ctx) is { } k)
        {
            return k.MemoryFile()!.Accounting();
        }
        return UsagePkg.MemoryAccounting;
    }

    /// <summary>Adds n bytes to acct; ENOMEM past the memory of the host (Go: chargeMemory).</summary>
    internal static SysErr? ChargeMemory(MemoryLocked? acct, ulong n)
    {
        if (acct is null)
        {
            return null;
        }
        ulong limit = UsagePkg.MaximumTotalMemoryBytes;
        if (limit > 0 && acct.Total() + n > limit)
        {
            return Syserr.ErrNoMemory;
        }
        acct.Inc(n, MemoryKind.System, 0);
        return null;
    }

    /// <summary>Removes n bytes from acct (Go: refundMemory).</summary>
    internal static void RefundMemory(MemoryLocked? acct, ulong n)
    {
        if (acct is not null && n > 0)
        {
            acct.Dec(n, MemoryKind.System, 0);
        }
    }
}

/// <summary>
/// The public keys of the peers of a device in the order of their creation
/// (Go: peerSet). A dump follows that order.
/// </summary>
internal sealed partial class PeerSet
{
    private ulong _next;
    private readonly Dictionary<WgKey, ulong> _seq = [];

    public int Len => _seq.Count;

    public bool Has(in WgKey key) => _seq.ContainsKey(key);

    /// <summary>Records a new peer; keeps the place of a peer that exists.</summary>
    public void Add(in WgKey key)
    {
        if (_seq.ContainsKey(key))
        {
            return;
        }
        _next++;
        _seq[key] = _next;
    }

    public void Remove(in WgKey key) => _seq.Remove(key);

    public void Clear() => _seq.Clear();

    /// <summary>Orders peers by creation; unknown peers go last, by key (Go: sortPeers).</summary>
    public void SortPeers(List<PeerInfo> peers)
    {
        GoSort.Slice(peers, (a, b) =>
        {
            bool aok = _seq.TryGetValue(WgKey.From(a.PublicKey), out ulong x);
            bool bok = _seq.TryGetValue(WgKey.From(b.PublicKey), out ulong y);
            if (aok && bok)
            {
                return x < y;
            }
            if (aok != bok)
            {
                return aok;
            }
            return a.PublicKey.AsSpan().SequenceCompareTo(b.PublicKey) < 0;
        });
    }
}

/// <summary>A 32-byte WireGuard key as a value (Go: [keyLen]byte).</summary>
internal readonly record struct WgKey(ulong A, ulong B, ulong C, ulong D)
{
    public static WgKey From(ReadOnlySpan<byte> b)
    {
        Span<byte> k = stackalloc byte[Wireguard.KeyLen];
        k.Clear();
        b[..Math.Min(b.Length, Wireguard.KeyLen)].CopyTo(k);
        return new WgKey(
            System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(k),
            System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(k[8..]),
            System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(k[16..]),
            System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(k[24..]));
    }

    public bool IsZero => (A | B | C | D) == 0;

    public byte[] ToBytes()
    {
        var b = new byte[Wireguard.KeyLen];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(b, A);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), B);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(16), C);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(24), D);
        return b;
    }

    public string Hex() => Convert.ToHexStringLower(ToBytes());
}
