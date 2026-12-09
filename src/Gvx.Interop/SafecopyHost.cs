// Fault-recovering memory copies for pkg/safecopy on linux/amd64 (Go:
// memcpy_amd64.s, memclr_amd64.s, atomic_amd64.s, sighandler_amd64.s, and
// sighandling.ReplaceSignalHandler).
//
// The routines and their signal handler are position-independent machine
// code (Native/safecopy_amd64.S, assembled by scripts/safecopy-thunk.sh).
// Install maps them into a private page, then replaces the SIGSEGV and SIGBUS
// actions with rt_sigaction(2), keeping the flags, mask, and restorer of the
// actions the .NET runtime installed. The handler recovers only kernel faults
// whose rip lies inside the routines; it jumps to the previous handler for
// everything else, with the kernel's registers and stack unchanged, so the
// runtime still turns managed null dereferences into NullReferenceException
// and still detects stack overflow. See docs/port/safecopy.md.
//
// Why unsafe: the routines are called through unmanaged function pointers,
// and the copies pin managed spans for the call.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

namespace Gvx.Interop;

/// <summary>
/// The result of a safecopy routine: Signal is 0 on success, or SIGSEGV (11)
/// or SIGBUS (7) after a fault. Value is the fault address after a fault, the
/// old or loaded value of an atomic, and 0 for a copy that succeeded.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public readonly struct SafecopyResult
{
    /// <summary>The fault address, or the atomic's value.</summary>
    public readonly ulong Value;

    /// <summary>The signal number, or 0.</summary>
    public readonly ulong Signal;
}

/// <summary>Copies and atomics over host memory that report faults instead of crashing.</summary>
public static unsafe class SafecopyHost
{
    private const int SIGBUS = 7, SIGSEGV = 11;
    private const int RtSigaction = 13; // x86-64
    private const ulong SaSiginfo = 0x4, SaOnstack = 0x0800_0000, SaRestorer = 0x0400_0000;

    // Copies from this size on go through a GC transition, so a long copy
    // or a page fault that waits for I/O does not hold up a collection.
    private const nuint TransitionMin = 16384;

    private static readonly nint s_base = Install();

    /// <summary>
    /// Whether the routines are installed. They are on linux/amd64 unless the
    /// page could not be mapped or a signal action could not be replaced.
    /// </summary>
    public static bool Enabled => s_base != 0;

    /// <summary>Forces installation, before seccomp filters forbid executable mappings.</summary>
    public static void EnsureInstalled() => _ = s_base;

    /// <summary>The code range [Begin, End) whose faults the handler recovers. For tests.</summary>
    public static (nint Begin, nint End) CodeRange =>
        s_base == 0 ? (0, 0) : (s_base + SafecopyThunkAmd64.Begin, s_base + SafecopyThunkAmd64.End);

    /// <summary>The installed signal handler, or 0. For tests.</summary>
    public static nint Handler => s_base == 0 ? 0 : s_base + SafecopyThunkAmd64.Handler;

    /// <summary>Copies n bytes from src to dst. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult Memcpy(nint dst, nint src, nuint n)
    {
        nint f = s_base + SafecopyThunkAmd64.Memcpy;
        return n < TransitionMin
            ? ((delegate* unmanaged[SuppressGCTransition]<nint, nint, nuint, SafecopyResult>)f)(dst, src, n)
            : ((delegate* unmanaged<nint, nint, nuint, SafecopyResult>)f)(dst, src, n);
    }

    /// <summary>Copies dst.Length bytes from src into dst. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult CopyIn(Span<byte> dst, nint src)
    {
        fixed (byte* d = dst)
        {
            return Memcpy((nint)d, src, (nuint)dst.Length);
        }
    }

    /// <summary>Copies src to dst. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult CopyOut(nint dst, ReadOnlySpan<byte> src)
    {
        fixed (byte* s = src)
        {
            return Memcpy(dst, (nint)s, (nuint)src.Length);
        }
    }

    /// <summary>Writes n zero bytes at dst. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult Memclr(nint dst, nuint n)
    {
        nint f = s_base + SafecopyThunkAmd64.Memclr;
        return n < TransitionMin
            ? ((delegate* unmanaged[SuppressGCTransition]<nint, nuint, SafecopyResult>)f)(dst, n)
            : ((delegate* unmanaged<nint, nuint, SafecopyResult>)f)(dst, n);
    }

    /// <summary>Atomically swaps the uint at the aligned address ptr. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult SwapUint32(nint ptr, uint value) =>
        ((delegate* unmanaged[SuppressGCTransition]<nint, uint, SafecopyResult>)(s_base + SafecopyThunkAmd64.Swap32))(ptr, value);

    /// <summary>Atomically swaps the ulong at the aligned address ptr. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult SwapUint64(nint ptr, ulong value) =>
        ((delegate* unmanaged[SuppressGCTransition]<nint, ulong, SafecopyResult>)(s_base + SafecopyThunkAmd64.Swap64))(ptr, value);

    /// <summary>Atomic compare-and-swap of the uint at ptr. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult CompareAndSwapUint32(nint ptr, uint old, uint value) =>
        ((delegate* unmanaged[SuppressGCTransition]<nint, uint, uint, SafecopyResult>)(s_base + SafecopyThunkAmd64.Cas32))(ptr, old, value);

    /// <summary>Atomically loads the uint at ptr. Requires <see cref="Enabled"/>.</summary>
    public static SafecopyResult LoadUint32(nint ptr) =>
        ((delegate* unmanaged[SuppressGCTransition]<nint, SafecopyResult>)(s_base + SafecopyThunkAmd64.Load32))(ptr);

    // The routines' 16-byte loops may stop up to this many bytes before the
    // fault (Go: maxRegisterSize); string instructions restart in them.
    private const ulong MaxRegisterSize = 16;

    /// <summary>
    /// Go's copyIn: copies dst.Length bytes from src and returns the count
    /// copied. After a fault, fault holds the signal and address, and the
    /// count reaches exactly up to the fault. Requires <see cref="Enabled"/>.
    /// </summary>
    public static ulong CopyIn(Span<byte> dst, nint src, out SafecopyResult fault)
    {
        fixed (byte* d = dst)
        {
            fault = Memcpy((nint)d, src, (nuint)dst.Length);
            return fault.Signal == 0 ? (ulong)dst.Length : CopyInFault((nint)d, src, (ulong)dst.Length, ref fault);
        }
    }

    /// <summary>Go's copyOut: copies src to dst, reporting a fault as CopyIn does.</summary>
    public static ulong CopyOut(nint dst, ReadOnlySpan<byte> src, out SafecopyResult fault)
    {
        fixed (byte* s = src)
        {
            fault = Memcpy(dst, (nint)s, (nuint)src.Length);
            return fault.Signal == 0 ? (ulong)src.Length : CopyOutFault(dst, (nint)s, (ulong)src.Length, ref fault);
        }
    }

    /// <summary>Go's copyN: copies n bytes between host addresses; either side may fault.</summary>
    public static ulong Copy(nint dst, nint src, ulong n, out SafecopyResult fault)
    {
        fault = Memcpy(dst, src, (nuint)n);
        return fault.Signal == 0 ? n : CopyNFault(dst, src, n, ref fault);
    }

    /// <summary>Go's copyN over spans that may both fault: copies src.Length bytes into dst.</summary>
    public static ulong Copy(Span<byte> dst, ReadOnlySpan<byte> src, out SafecopyResult fault)
    {
        fixed (byte* d = dst)
        fixed (byte* s = src)
        {
            return Copy((nint)d, (nint)s, (ulong)src.Length, out fault);
        }
    }

    /// <summary>Go's zeroOut: writes n zero bytes at dst and returns the count written.</summary>
    public static ulong ZeroOut(nint dst, ulong n, out SafecopyResult fault)
    {
        fault = Memclr(dst, (nuint)n);
        return fault.Signal == 0 ? n : ZeroOutFault(dst, n, ref fault);
    }

    /// <summary>Go's zeroOut over a span.</summary>
    public static ulong ZeroOut(Span<byte> dst, out SafecopyResult fault)
    {
        fixed (byte* d = dst)
        {
            return ZeroOut((nint)d, (ulong)dst.Length, out fault);
        }
    }

    // The slow paths follow pkg/safecopy/safecopy_unsafe.go: copy again up to
    // the fault, starting MaxRegisterSize bytes before it, so the count ends
    // exactly at the fault. A fault in the second copy wins, as in Go.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static ulong CopyInFault(nint dst, nint src, ulong n, ref SafecopyResult fault)
    {
        ulong addr = fault.Value;
        if (addr < (ulong)src || addr >= (ulong)src + n)
        {
            throw new InvalidOperationException($"CopyIn raised signal {fault.Signal} at {Hex(addr)}, which is outside source [{Hex((ulong)src)}, {Hex((ulong)src + n)})");
        }
        ulong upTo = addr - (ulong)src;
        ulong done = upTo > MaxRegisterSize ? upTo - MaxRegisterSize : 0;
        SafecopyResult r = Memcpy(dst + (nint)done, src + (nint)done, (nuint)(upTo - done));
        done += r.Signal == 0 ? upTo - done : CopyInFault(dst + (nint)done, src + (nint)done, upTo - done, ref r);
        if (r.Signal != 0)
        {
            fault = r;
        }
        return done;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static ulong CopyOutFault(nint dst, nint src, ulong n, ref SafecopyResult fault)
    {
        ulong addr = fault.Value;
        if (addr < (ulong)dst || addr >= (ulong)dst + n)
        {
            throw new InvalidOperationException($"CopyOut raised signal {fault.Signal} at {Hex(addr)}, which is outside destination [{Hex((ulong)dst)}, {Hex((ulong)dst + n)})");
        }
        ulong upTo = addr - (ulong)dst;
        ulong done = upTo > MaxRegisterSize ? upTo - MaxRegisterSize : 0;
        SafecopyResult r = Memcpy(dst + (nint)done, src + (nint)done, (nuint)(upTo - done));
        done += r.Signal == 0 ? upTo - done : CopyOutFault(dst + (nint)done, src + (nint)done, upTo - done, ref r);
        if (r.Signal != 0)
        {
            fault = r;
        }
        return done;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static ulong CopyNFault(nint dst, nint src, ulong n, ref SafecopyResult fault)
    {
        ulong addr = fault.Value;
        ulong afterSrc = addr >= (ulong)src ? addr - (ulong)src : ulong.MaxValue;
        ulong afterDst = addr >= (ulong)dst ? addr - (ulong)dst : ulong.MaxValue;
        if (afterSrc >= n && afterDst >= n)
        {
            throw new InvalidOperationException($"Copy raised signal {fault.Signal} at {Hex(addr)}, which is outside source [{Hex((ulong)src)}, {Hex((ulong)src + n)}) and destination [{Hex((ulong)dst)}, {Hex((ulong)dst + n)})");
        }
        ulong upTo = Math.Min(afterSrc, afterDst);
        ulong done = upTo > MaxRegisterSize ? upTo - MaxRegisterSize : 0;
        SafecopyResult r = Memcpy(dst + (nint)done, src + (nint)done, (nuint)(upTo - done));
        done += r.Signal == 0 ? upTo - done : CopyNFault(dst + (nint)done, src + (nint)done, upTo - done, ref r);
        if (r.Signal != 0)
        {
            fault = r;
        }
        return done;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static ulong ZeroOutFault(nint dst, ulong n, ref SafecopyResult fault)
    {
        ulong addr = fault.Value;
        if (addr < (ulong)dst || addr >= (ulong)dst + n)
        {
            throw new InvalidOperationException($"ZeroOut raised signal {fault.Signal} at {Hex(addr)}, which is outside destination [{Hex((ulong)dst)}, {Hex((ulong)dst + n)})");
        }
        ulong upTo = addr - (ulong)dst;
        ulong done = upTo > MaxRegisterSize ? upTo - MaxRegisterSize : 0;
        SafecopyResult r = Memclr(dst + (nint)done, (nuint)(upTo - done));
        done += r.Signal == 0 ? upTo - done : ZeroOutFault(dst + (nint)done, upTo - done, ref r);
        if (r.Signal != 0)
        {
            fault = r;
        }
        return done;
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    private static nint Install()
    {
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            Environment.GetEnvironmentVariable("GVX_SAFECOPY_DISABLE") == "1")
        {
            return 0;
        }
        const int protRead = 1, protWrite = 2, protExec = 4, mapPrivate = 2, mapAnonymous = 0x20, page = 4096;
        ReadOnlySpan<byte> code = SafecopyThunkAmd64.Code;
        long m = Posix.Mmap(0, page, protRead | protWrite, mapPrivate | mapAnonymous, -1, 0);
        if (m < 0)
        {
            return 0;
        }
        nint b = (nint)m;
        code.CopyTo(new Span<byte>((void*)b, code.Length));

        // Kernel struct sigaction on x86-64: handler, flags, restorer, mask.
        ulong* segv = stackalloc ulong[4];
        ulong* bus = stackalloc ulong[4];
        if (Sigaction(SIGSEGV, null, segv) < 0 || Sigaction(SIGBUS, null, bus) < 0)
        {
            _ = Posix.Munmap(b, page);
            return 0;
        }
        *(ulong*)(b + SafecopyThunkAmd64.PrevSegv) = segv[0];
        *(ulong*)(b + SafecopyThunkAmd64.PrevBus) = bus[0];
        // CPUID.(EAX=7,ECX=0):EBX bit 9: REP MOVSB and STOSB are fast.
        *(byte*)(b + SafecopyThunkAmd64.Erms) = X86Base.IsSupported && ((X86Base.CpuId(7, 0).Ebx >> 9) & 1) != 0 ? (byte)1 : (byte)0;
        if (Posix.Mprotect(b, page, protRead | protExec) < 0)
        {
            _ = Posix.Munmap(b, page);
            return 0;
        }
        if (Replace(SIGSEGV, segv, b) < 0)
        {
            return 0;
        }
        if (Replace(SIGBUS, bus, b) < 0)
        {
            // Put the old SIGSEGV action back.
            _ = Sigaction(SIGSEGV, segv, null);
            return 0;
        }
        return b;
    }

    private static long Replace(int sig, ulong* old, nint b)
    {
        ulong* sa = stackalloc ulong[4];
        sa[0] = (ulong)(b + SafecopyThunkAmd64.Handler);
        if (old[0] <= 1)
        {
            // SIG_DFL or SIG_IGN: the handler restores SIG_DFL on a foreign fault.
            sa[1] = SaSiginfo | SaOnstack | SaRestorer;
            sa[2] = (ulong)(b + SafecopyThunkAmd64.Restorer);
            sa[3] = 0;
        }
        else
        {
            // Keep the runtime's flags, restorer, and mask, as Go does.
            sa[1] = old[1] | SaSiginfo;
            sa[2] = old[2];
            sa[3] = old[3];
        }
        return Sigaction(sig, sa, null);
    }

    private static long Sigaction(int sig, ulong* act, ulong* old) =>
        Posix.RawSyscall6(RtSigaction, (ulong)sig, (ulong)act, (ulong)old, 8, 0, 0);
}
