// Port of pkg/hostarch: hostarch.go, sizes_util.go, hostarch_x86.go,
// hostarch_arm64.go, and hostarch_arm64_xplat.go.

using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx;

/// <summary>Host architecture constants and page arithmetic (pkg/hostarch).</summary>
public static class HostArch
{
    public const int CacheLineShift = 6;
    public const ulong CacheLineSize = 1UL << CacheLineShift;
    public const ulong CacheLineMask = CacheLineSize - 1;
    public const int JumboPageShift = 30;
    public const ulong JumboPageSize = 1UL << JumboPageShift;
    public const ulong JumboPageMask = ~(JumboPageSize - 1);

    /// <summary>Smallest page shift any supported host uses (4 KiB).</summary>
    public const int MinPageShift = 12;
    public const ulong MinPageSize = 1UL << MinPageShift;

    private static readonly bool s_isArm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    /// <summary>Largest supported page shift: 12 on amd64, 16 on arm64.</summary>
    public static int MaxPageShift => s_isArm64 ? 16 : 12;

    public static ulong MaxPageSize => 1UL << MaxPageShift;

    // On amd64 the Go values are constants. On arm64 they depend on the host
    // page size. static readonly fields are folded to constants by the tiered JIT.

    /// <summary>log2 of the guest page size.</summary>
    public static readonly int PageShift = s_isArm64 ? HostPageShiftFor(HostOs(), Environment.SystemPageSize, out _) : 12;
    public static readonly ulong PageSize = 1UL << PageShift;
    public static readonly ulong PageMask = PageSize - 1;
    public static readonly int HugePageShift = s_isArm64 ? PageShift + (PageShift - 3) : 21;
    public static readonly ulong HugePageSize = 1UL << HugePageShift;
    public static readonly ulong HugePageMask = HugePageSize - 1;

    /// <summary>Both supported architectures are little-endian.</summary>
    public static bool IsLittleEndian => BitConverter.IsLittleEndian;

    public static string EndianString() => BitConverter.IsLittleEndian ? "little" : "big";

    public static bool IsSupportedPageSize(long size) =>
        s_isArm64 ? size is 1 << 12 or 1 << 16 : size == 1 << 12;

    private static string HostOs() =>
        OperatingSystem.IsMacOS() ? "darwin" :
        OperatingSystem.IsAndroid() ? "android" :
        OperatingSystem.IsLinux() ? "linux" :
        OperatingSystem.IsWindows() ? "windows" : "unknown";

    /// <summary>
    /// Port of hostPageShiftFor (arm64): darwin and 16 KiB Linux or Android
    /// hosts use 4 KiB guest pages. warn reports an unexpected size.
    /// </summary>
    public static int HostPageShiftFor(string goos, long size, out bool warn)
    {
        warn = false;
        if (goos == "darwin")
        {
            return MinPageShift;
        }
        if (goos is "linux" or "android" && size == 1 << 14)
        {
            return MinPageShift;
        }
        if (size is 1 << 12 or 1 << 16)
        {
            return BitOperations.TrailingZeroCount((ulong)size);
        }
        warn = true;
        return MinPageShift;
    }

    /// <summary>Returns an error string if the host page size differs from PageSize, else null.</summary>
    public static string? CheckHostPageSize() => CheckPageSize(Environment.SystemPageSize, (long)PageSize);

    internal static string? CheckPageSize(long hostPageSize, long pageSize) =>
        !IsSupportedPageSize(hostPageSize) || hostPageSize != pageSize
            ? $"unsupported host page size {hostPageSize} (page size in use: {pageSize})"
            : null;

    // Generic page arithmetic. The JIT specializes these per value type, so
    // they cost the same as hand-written ulong versions.

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T PageRoundDown<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        x & ~T.CreateTruncating(PageMask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T PageRoundUp<T>(T x, out bool ok) where T : IBinaryInteger<T>, IUnsignedNumber<T>
    {
        T val = PageRoundDown(x + T.CreateTruncating(PageMask));
        ok = val >= x;
        return val;
    }

    public static T MustPageRoundUp<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T>
    {
        T val = PageRoundUp(x, out bool ok);
        return ok ? val : throw new OverflowException("PageRoundUp overflows");
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T PageOffset<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        x & T.CreateTruncating(PageMask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsPageAligned<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        PageOffset(x) == T.Zero;

    /// <summary>Returns the page count covering x bytes; ok is false on overflow and x is returned.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T ToPagesRoundUp<T>(T x, out bool ok) where T : IBinaryInteger<T>, IUnsignedNumber<T>
    {
        T y = x + T.CreateTruncating(PageMask);
        ok = y >= x;
        return ok ? y >> PageShift : x;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T HugePageRoundDown<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        x & ~T.CreateTruncating(HugePageMask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T HugePageRoundUp<T>(T x, out bool ok) where T : IBinaryInteger<T>, IUnsignedNumber<T>
    {
        T val = HugePageRoundDown(x + T.CreateTruncating(HugePageMask));
        ok = val >= x;
        return val;
    }

    public static T MustHugePageRoundUp<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T>
    {
        T val = HugePageRoundUp(x, out bool ok);
        return ok ? val : throw new OverflowException("HugePageRoundUp overflows");
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T HugePageOffset<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        x & T.CreateTruncating(HugePageMask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsHugePageAligned<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        HugePageOffset(x) == T.Zero;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T CacheLineRoundDown<T>(T x) where T : IBinaryInteger<T>, IUnsignedNumber<T> =>
        x & ~T.CreateTruncating(CacheLineMask);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T CacheLineRoundUp<T>(T x, out bool ok) where T : IBinaryInteger<T>, IUnsignedNumber<T>
    {
        T val = CacheLineRoundDown(x + T.CreateTruncating(CacheLineMask));
        ok = val >= x;
        return val;
    }

    // arm64 ESR decoding (hostarch_arm64.go). Kept on every host: whpx and hvf
    // on arm64 hosts decode guest faults with it.
    private const int EsrEcShift = 26;
    private const ulong EsrEcMask = 0x3FUL << EsrEcShift;
    private const ulong EsrEcIabtLow = 0x20;
    private const ulong EsrEcDabtLow = 0x24;
    private const ulong EsrWnr = 1 << 6;
    private const ulong EsrCm = 1 << 8;

    /// <summary>Decodes the access type of an arm64 abort from its ESR_ELx value.</summary>
    public static AccessType EsrAccessType(ulong code) => ((code & EsrEcMask) >> EsrEcShift) switch
    {
        EsrEcIabtLow => AccessType.ExecuteOnly,
        EsrEcDabtLow => (code & (EsrWnr | EsrCm)) == EsrWnr ? AccessType.WriteOnly : AccessType.ReadOnly,
        _ => AccessType.NoAccess,
    };

    /// <summary>Strips an arm64 top-byte tag; identity on amd64.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Addr UntaggedUserAddr(Addr addr) =>
        s_isArm64 ? new Addr((ulong)((long)(addr.Value << 8) >> 8)) : addr;
}
