// Port of pkg/xdp/fillqueue.go, rxqueue.go, txqueue.go, completionqueue.go,
// and the queue setup of xdp_unsafe.go.
//
// Go holds each ring as a byte slice that the kernel shares, with typed views
// made by unsafe casts. The port holds the address and length of memory that
// the caller keeps mapped or pinned, and reaches the shared words through
// Gvx.Interop.HostMemory. Init checks that the whole ring fits in the memory;
// Go only checks that each field offset lies inside it.

using System.Runtime.CompilerServices;
using System.Threading;
using Gvx.Interop;

namespace Gvx.Xdp;

/// <summary>The shared words and descriptor array of one ring.</summary>
internal struct RingView
{
    public nint Mem;
    public ulong MemLen;
    public nint Ring;
    public nint Producer;
    public nint Consumer;
    public nint Flags;

    /// <summary>Points the view into mem (Go's init).</summary>
    public void Init(nint mem, ulong memLen, in XDPRingOffset off, uint nDescriptors, ulong descSize)
    {
        // Go indexes mem at each offset, which panics when one is out of range.
        CheckOffset(off.Desc, memLen);
        CheckOffset(off.Producer, memLen);
        CheckOffset(off.Consumer, memLen);
        CheckOffset(off.Flags, memLen);
        if (off.Producer + 4 > memLen || off.Consumer + 4 > memLen || off.Flags + 4 > memLen ||
            (ulong)nDescriptors * descSize > memLen - off.Desc)
        {
            throw new ArgumentException($"XDP ring of {nDescriptors} descriptors does not fit in {memLen} bytes");
        }
        Mem = mem;
        MemLen = memLen;
        Ring = mem + (nint)off.Desc;
        Producer = mem + (nint)off.Producer;
        Consumer = mem + (nint)off.Consumer;
        Flags = mem + (nint)off.Flags;
    }

    private static void CheckOffset(ulong off, ulong len)
    {
        if (off >= len)
        {
            throw new IndexOutOfRangeException($"index out of range [{off}] with length {len}");
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint LoadProducer() => Volatile.Read(ref HostMemory.Ref<uint>(Producer));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint LoadConsumer() => Volatile.Read(ref HostMemory.Ref<uint>(Consumer));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void StoreProducer(uint v) => Volatile.Write(ref HostMemory.Ref<uint>(Producer), v);

    /// <summary>Adds n to the consumer word, which only this side writes (Release).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void ReleaseConsumer(uint n)
    {
        ref uint c = ref HostMemory.Ref<uint>(Consumer);
        Volatile.Write(ref c, c + n);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint RacyFlags() => HostMemory.Ref<uint>(Flags);

    /// <summary>The 64-bit entry at masked index i.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly ref ulong Addr(uint i) => ref HostMemory.Ref<ulong>(Ring + (nint)((ulong)i * 8));

    /// <summary>The descriptor at masked index i.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly ref XDPDesc Desc(uint i) => ref HostMemory.Ref<XDPDesc>(Ring + (nint)((ulong)i * 16));
}

/// <summary>
/// The FillQueue is how a process tells the kernel which buffers are available
/// to be filled by incoming packets (xdp.FillQueue). It is not thread-safe.
/// </summary>
public struct FillQueue
{
    internal RingView _r;
    internal uint _mask;
    internal uint _cachedProducer;
    internal uint _cachedConsumer;

    /// <summary>
    /// Sets the queue up over mem, as NewFromSocket does: the mask, a cached
    /// consumer one ring ahead, and the views of off.
    /// </summary>
    public void Init(nint mem, ulong memLen, in XDPRingOffset off, uint nDescriptors)
    {
        _mask = nDescriptors - 1;
        _cachedConsumer = nDescriptors;
        _cachedProducer = 0;
        _r.Init(mem, memLen, in off, nDescriptors, 8);
    }

    /// <summary>The ring size.</summary>
    private readonly uint RingLen => _mask + 1;

    /// <summary>Returns the number of free descriptors (free).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal uint Free(uint toReserve)
    {
        uint available = _cachedConsumer - _cachedProducer;
        if (available >= toReserve)
        {
            return available;
        }
        _cachedConsumer = _r.LoadConsumer();
        _cachedConsumer += RingLen;
        return _cachedConsumer - _cachedProducer;
    }

    /// <summary>Updates the producer such that it is visible to the kernel (Notify).</summary>
    public readonly void Notify() => _r.StoreProducer(_cachedProducer);

    /// <summary>Sets the descriptor at index to addr (Set).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void Set(uint index, ulong addr) => _r.Addr(index & _mask) = addr;

    /// <summary>
    /// Posts as many empty buffers as possible for the kernel to fill, then
    /// notifies the kernel (FillAll). The caller holds the UMEM lock.
    /// </summary>
    public void FillAll(Umem umem)
    {
        uint available = Free(umem._nFreeFrames);
        if (available == 0)
        {
            return;
        }
        if (available > umem._nFreeFrames)
        {
            available = umem._nFreeFrames;
        }
        uint index = _cachedProducer;
        _cachedProducer += available;
        for (uint i = 0; i < available; i++)
        {
            Set(index + i, umem.AllocFrame());
        }
        Notify();
    }
}

/// <summary>
/// The RXQueue is how the kernel tells a process which buffers are full with
/// incoming packets (xdp.RXQueue). It is not thread-safe.
/// </summary>
public struct RXQueue
{
    internal RingView _r;
    internal uint _mask;
    internal uint _cachedProducer;
    internal uint _cachedConsumer;

    /// <summary>Sets the queue up over mem and loads the shared indexes, as NewFromSocket does.</summary>
    public void Init(nint mem, ulong memLen, in XDPRingOffset off, uint nDescriptors)
    {
        _mask = nDescriptors - 1;
        _r.Init(mem, memLen, in off, nDescriptors, 16);
        _cachedProducer = _r.LoadProducer();
        _cachedConsumer = _r.LoadConsumer();
    }

    /// <summary>
    /// Returns the number of packets available to read and the index at which
    /// they start (Peek). It returns each packet once.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public uint Peek(out uint index)
    {
        uint entries = Free();
        index = _cachedConsumer;
        _cachedConsumer += entries;
        return entries;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint Free()
    {
        uint entries = _cachedProducer - _cachedConsumer;
        if (entries == 0)
        {
            _cachedProducer = _r.LoadProducer();
            entries = _cachedProducer - _cachedConsumer;
        }
        return entries;
    }

    /// <summary>Tells the kernel that nDone packets were consumed (Release).</summary>
    public readonly void Release(uint nDone) => _r.ReleaseConsumer(nDone);

    /// <summary>Returns the descriptor at index (Get).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly XDPDesc Get(uint index) => _r.Desc(index & _mask);
}

/// <summary>
/// The TXQueue is how a process tells the kernel which buffers are available
/// to be sent via the NIC (xdp.TXQueue). It is not thread-safe.
/// </summary>
public struct TXQueue
{
    internal uint _sockfd;
    internal RingView _r;
    internal uint _mask;
    internal uint _cachedProducer;
    internal uint _cachedConsumer;

    /// <summary>
    /// Sets the queue up over mem for socket sockfd, as NewFromSocket does: the
    /// mask, a cached consumer one ring ahead, and the views of off.
    /// </summary>
    public void Init(uint sockfd, nint mem, ulong memLen, in XDPRingOffset off, uint nDescriptors)
    {
        _sockfd = sockfd;
        _mask = nDescriptors - 1;
        _cachedConsumer = nDescriptors;
        _cachedProducer = 0;
        _r.Init(mem, memLen, in off, nDescriptors, 16);
    }

    private readonly uint RingLen => _mask + 1;

    /// <summary>
    /// Reserves toReserve descriptors, or none if that many are not free
    /// (Reserve). Returns the number reserved. The caller holds the UMEM lock.
    /// </summary>
    public uint Reserve(Umem umem, uint toReserve, out uint index)
    {
        if (umem._nFreeFrames < toReserve || Free(toReserve) < toReserve)
        {
            index = 0;
            return 0;
        }
        index = _cachedProducer;
        _cachedProducer += toReserve;
        return toReserve;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint Free(uint toReserve)
    {
        uint available = _cachedConsumer - _cachedProducer;
        if (available >= toReserve)
        {
            return available;
        }
        _cachedConsumer = _r.LoadConsumer();
        _cachedConsumer += RingLen;
        return _cachedConsumer - _cachedProducer;
    }

    /// <summary>Updates the producer for the kernel and kicks it if it sleeps (Notify).</summary>
    public readonly void Notify()
    {
        _r.StoreProducer(_cachedProducer);
        _ = Kick();
    }

    /// <summary>Sets the descriptor at index (Set).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void Set(uint index, XDPDesc desc) => _r.Desc(index & _mask) = desc;

    /// <summary>
    /// Notifies the kernel that there are packets to transmit (kick). Returns
    /// the sendmsg result, which Notify ignores as Go does.
    /// </summary>
    internal readonly long Kick()
    {
        if ((_r.RacyFlags() & XdpConsts.XDP_RING_NEED_WAKEUP) == 0)
        {
            return 0;
        }
        return KickSlow((int)_sockfd);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static long KickSlow(int fd)
    {
        var msg = default(Msghdr);
        const int MSG_DONTWAIT = 0x40;
        const int MSG_NOSIGNAL = 0x4000;
        return Posix.Sendmsg(fd, ref msg, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
}

/// <summary>
/// The CompletionQueue is how the kernel tells a process which buffers have
/// been transmitted and can be reused (xdp.CompletionQueue). It is not thread-safe.
/// </summary>
public struct CompletionQueue
{
    internal RingView _r;
    internal uint _mask;
    internal uint _cachedProducer;
    internal uint _cachedConsumer;

    /// <summary>Sets the queue up over mem and loads the shared indexes, as NewFromSocket does.</summary>
    public void Init(nint mem, ulong memLen, in XDPRingOffset off, uint nDescriptors)
    {
        _mask = nDescriptors - 1;
        _r.Init(mem, memLen, in off, nDescriptors, 8);
        _cachedProducer = _r.LoadProducer();
        _cachedConsumer = _r.LoadConsumer();
    }

    /// <summary>
    /// Returns the number of buffers available to reuse and the index at which
    /// they start (Peek). It returns each buffer once.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public uint Peek(out uint index)
    {
        uint entries = Free();
        index = _cachedConsumer;
        _cachedConsumer += entries;
        return entries;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint Free()
    {
        uint entries = _cachedProducer - _cachedConsumer;
        if (entries == 0)
        {
            _cachedProducer = _r.LoadProducer();
            entries = _cachedProducer - _cachedConsumer;
        }
        return entries;
    }

    /// <summary>Tells the kernel that nDone buffers were consumed (Release).</summary>
    public readonly void Release(uint nDone) => _r.ReleaseConsumer(nDone);

    /// <summary>Returns the frame address at index (Get).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly ulong Get(uint index) => _r.Addr(index & _mask);

    /// <summary>
    /// Dequeues as many buffers as possible and returns them to the UMEM
    /// (FreeAll). The caller holds the UMEM lock.
    /// </summary>
    public void FreeAll(Umem umem)
    {
        uint available = Peek(out uint index);
        if (available < 1)
        {
            return;
        }
        for (uint i = 0; i < available; i++)
        {
            umem.FreeFrame(Get(index + i));
        }
        Release(available);
    }
}
