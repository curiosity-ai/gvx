// Port of pkg/safecopy: safecopy.go, safecopy_unsafe.go, safecopy_xplat.go,
// and the error unwrapper that both builds register with linuxerr.
//
// Go's Linux build replaces the SIGSEGV and SIGBUS handlers so that its
// assembly copy loops can return the faulting address. .NET cannot resume
// managed code after a fault, so every host follows Go's non-Linux build:
// the copies run directly and a fault crashes the process. Callers that can
// face unmapped or truncated memory must use host system calls, which return
// EFAULT instead (see pkg/sentry/hostfd). FindEndAddress (runtime.FuncForPC)
// and CheckXstate (XRSTOR) have no managed equivalent and are not ported.

using System.Globalization;
using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Safecopy;

/// <summary>Go: SegvError, returned when a copy receives SIGSEGV.</summary>
public sealed class SegvError(ulong addr) : GoError("SIGSEGV at " + Safecopy.Hex(addr)), ISafecopyFault
{
    /// <summary>The address at which the SIGSEGV occurred.</summary>
    public ulong Addr { get; } = addr;
}

/// <summary>Go: BusError, returned when a copy receives SIGBUS.</summary>
public sealed class BusError(ulong addr) : GoError("SIGBUS at " + Safecopy.Hex(addr)), ISafecopyFault
{
    /// <summary>The address at which the SIGBUS occurred.</summary>
    public ulong Addr { get; } = addr;
}

/// <summary>Go: AlignmentError, returned for an address that breaks an alignment rule.</summary>
public sealed class AlignmentError(ulong addr, ulong alignment)
    : GoError("address " + Safecopy.Hex(addr) + " is not aligned to a " + alignment.ToString(CultureInfo.InvariantCulture) + "-byte boundary"), ISafecopyFault
{
    /// <summary>The invalid address.</summary>
    public ulong Addr { get; } = addr;

    /// <summary>The required alignment.</summary>
    public ulong Alignment { get; } = alignment;
}

/// <summary>
/// Copies and atomics over host memory (Go: package safecopy). Every
/// function returns null (Go's nil error) or one of the error types above.
/// </summary>
public static class Safecopy
{
    // Spans hold at most int.MaxValue bytes; longer copies go in pieces.
    private const int Chunk = 1 << 30;

    /// <summary>Copies dst.Length bytes from src into dst. n is the count copied.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static GoError? CopyIn(Span<byte> dst, nint src, out int n)
    {
        if (dst.Length != 0)
        {
            HostMemory.Span(src, dst.Length).CopyTo(dst);
        }
        n = dst.Length;
        return null;
    }

    /// <summary>Copies src into src.Length bytes at dst. n is the count copied.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static GoError? CopyOut(nint dst, ReadOnlySpan<byte> src, out int n)
    {
        if (src.Length != 0)
        {
            src.CopyTo(HostMemory.Span(dst, src.Length));
        }
        n = src.Length;
        return null;
    }

    /// <summary>
    /// Copies toCopy bytes from src to dst. If the ranges overlap, the
    /// contents of dst are unspecified, as in Go.
    /// </summary>
    public static GoError? Copy(nint dst, nint src, ulong toCopy, out ulong n)
    {
        for (ulong done = 0; done < toCopy;)
        {
            int c = (int)Math.Min(toCopy - done, Chunk);
            HostMemory.Span(src + (nint)done, c).CopyTo(HostMemory.Span(dst + (nint)done, c));
            done += (ulong)c;
        }
        n = toCopy;
        return null;
    }

    /// <summary>Writes toZero zero bytes at dst. n is the count written.</summary>
    public static GoError? ZeroOut(nint dst, ulong toZero, out ulong n)
    {
        for (ulong done = 0; done < toZero;)
        {
            int c = (int)Math.Min(toZero - done, Chunk);
            HostMemory.Span(dst + (nint)done, c).Clear();
            done += (ulong)c;
        }
        n = toZero;
        return null;
    }

    /// <summary>Atomically stores value at ptr and returns the old value. ptr must be 4-byte aligned.</summary>
    public static GoError? SwapUint32(nint ptr, uint value, out uint old)
    {
        if ((ptr & 3) != 0)
        {
            old = 0;
            return Misaligned(ptr, 4);
        }
        old = Interlocked.Exchange(ref HostMemory.Ref<uint>(ptr), value);
        return null;
    }

    /// <summary>Atomically stores value at ptr and returns the old value. ptr must be 8-byte aligned.</summary>
    public static GoError? SwapUint64(nint ptr, ulong value, out ulong old)
    {
        if ((ptr & 7) != 0)
        {
            old = 0;
            return Misaligned(ptr, 8);
        }
        old = Interlocked.Exchange(ref HostMemory.Ref<ulong>(ptr), value);
        return null;
    }

    /// <summary>Atomic compare-and-swap. prev is the value stored at ptr before the call.</summary>
    public static GoError? CompareAndSwapUint32(nint ptr, uint old, uint value, out uint prev)
    {
        if ((ptr & 3) != 0)
        {
            prev = 0;
            return Misaligned(ptr, 4);
        }
        prev = Interlocked.CompareExchange(ref HostMemory.Ref<uint>(ptr), value, old);
        return null;
    }

    /// <summary>Atomically loads the value at ptr. ptr must be 4-byte aligned.</summary>
    public static GoError? LoadUint32(nint ptr, out uint value)
    {
        if ((ptr & 3) != 0)
        {
            value = 0;
            return Misaligned(ptr, 4);
        }
        value = Volatile.Read(ref HostMemory.Ref<uint>(ptr));
        return null;
    }

    /// <summary>
    /// The unwrapper Go registers with linuxerr.AddErrorUnwrapper: safecopy
    /// errors become EFAULT. Returns false for other errors.
    /// </summary>
    public static bool TryToErrno(GoError? err, out Errno errno)
    {
        if (err is SegvError or BusError or AlignmentError)
        {
            errno = Errno.EFAULT;
            return true;
        }
        errno = Errno.NOERRNO;
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static AlignmentError Misaligned(nint ptr, ulong alignment) => new((ulong)ptr, alignment);

    internal static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);
}
