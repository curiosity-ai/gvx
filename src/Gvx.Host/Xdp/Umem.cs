// Port of pkg/xdp/umem.go.

using System.Runtime.CompilerServices;
using System.Threading;
using Gvx.Interop;

namespace Gvx.Xdp;

/// <summary>
/// UMEM is the shared memory area that the kernel and userspace put packets
/// in (xdp.UMEM). The port holds the address and length of memory the caller
/// keeps mapped or pinned.
/// </summary>
public sealed class Umem
{
    private readonly nint _mem;
    private readonly ulong _memLen;
    private readonly uint _sockfd;
    internal ulong _frameMask;
    private readonly Lock _mu = new();
    internal ulong[] _frameAddresses = [];
    internal uint _nFreeFrames;

    /// <summary>
    /// Creates a UMEM over memLen bytes at mem with nFrames free frames of
    /// frameSize bytes, as NewFromSocket does.
    /// </summary>
    public Umem(nint mem, ulong memLen, uint sockfd, uint nFrames, uint frameSize)
    {
        _mem = mem;
        _memLen = memLen;
        _sockfd = sockfd;
        _frameAddresses = new ulong[nFrames];
        _nFreeFrames = nFrames;
        _frameMask = ~((ulong)frameSize - 1);
        for (int i = 0; i < _frameAddresses.Length; i++)
        {
            _frameAddresses[i] = (ulong)i * frameSize;
        }
    }

    /// <summary>The start of the UMEM.</summary>
    public nint Address => _mem;

    /// <summary>The UMEM length in bytes.</summary>
    public ulong Length => _memLen;

    /// <summary>Returns the underlying AF_XDP socket (SockFD).</summary>
    public uint SockFD() => _sockfd;

    /// <summary>Locks the UMEM (Lock).</summary>
    public void Lock() => _mu.Enter();

    /// <summary>Unlocks the UMEM (Unlock).</summary>
    public void Unlock() => _mu.Exit();

    /// <summary>
    /// Returns the frame containing addr to the set of free frames
    /// (FreeFrame). The caller holds the lock.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void FreeFrame(ulong addr)
    {
        _frameAddresses[_nFreeFrames] = addr;
        _nFreeFrames++;
    }

    /// <summary>
    /// Returns the address of a free frame (AllocFrame). It throws when none
    /// is left, after decrementing the count as Go does. The caller holds the lock.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ulong AllocFrame()
    {
        _nFreeFrames--;
        return _frameAddresses[_nFreeFrames] & _frameMask;
    }

    /// <summary>Returns the bytes of the packet that desc points to (Get).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Span<byte> Get(XDPDesc desc)
    {
        ulong end = desc.Addr + desc.Len;
        if ((desc.Addr & _frameMask) != ((end - 1) & _frameMask))
        {
            ThrowCrosses(desc);
        }
        if (end > _memLen || desc.Addr > end)
        {
            ThrowRange(desc.Addr, end, _memLen);
        }
        return HostMemory.Span(_mem + (nint)desc.Addr, (int)desc.Len);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowCrosses(XDPDesc desc) =>
        throw new InvalidOperationException($"UMEM access crosses frame boundaries: {desc}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowRange(ulong lo, ulong hi, ulong len) =>
        throw new IndexOutOfRangeException($"slice bounds out of range [{lo}:{hi}] with capacity {len}");
}
