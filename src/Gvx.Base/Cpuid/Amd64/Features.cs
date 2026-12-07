// Port of pkg/cpuid/features_amd64.go. The Feature constants and the
// allFeatures table are generated into Generated/Amd64.g.cs.

using System.Runtime.CompilerServices;
using static Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Cpuid.Amd64;

/// <summary>Methods of <see cref="Feature"/>.</summary>
public static class FeatureExtensions
{
    /// <summary>The short display name of f, or "[0x..?]" (Go <c>Feature.String</c>).</summary>
    public static string Name(this Feature f) => Table.Name((long)f);

    /// <summary>Sets f in s.</summary>
    public static void Set(this Feature f, IChangeableSet s) => f.SetIn(s, true);

    /// <summary>Unsets f in s.</summary>
    public static void Unset(this Feature f, IChangeableSet s) => f.SetIn(s, false);

    /// <summary>The 32-bit block of f (Go truncates toward zero, as C# does).</summary>
    internal static long Block(this Feature f) => (long)f / (long)blockSize;

    /// <summary>The bit of f within its block. Go panics on a negative shift.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static uint Bit(this Feature f)
    {
        long n = (long)f % (long)blockSize;
        if (n < 0)
        {
            ThrowNegativeShift();
        }
        return 1u << (int)n;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNegativeShift() => throw new OverflowException("negative shift amount");

    private static uint Apply(uint reg, uint bit, bool on) => on ? reg | bit : reg & ~bit;

    /// <summary>Sets or clears f in s (Go <c>Feature.set</c>).</summary>
    internal static void SetIn(this Feature f, IChangeableSet s, bool on)
    {
        var fi = new In((uint)featureInfo);
        var efi = new In((uint)extendedFeatureInfo);
        switch (f.Block())
        {
            case 0:
            {
                Out o = s.Query(fi);
                o.Ecx = Apply(o.Ecx, f.Bit(), on);
                s.Set(fi, o);
                break;
            }
            case 1:
            {
                Out o = s.Query(fi);
                o.Edx = Apply(o.Edx, f.Bit(), on);
                s.Set(fi, o);
                break;
            }
            case 2:
            {
                Out o = s.Query(efi);
                o.Ebx = Apply(o.Ebx, f.Bit(), on);
                s.Set(efi, o);
                break;
            }
            case 3:
            {
                Out o = s.Query(efi);
                o.Ecx = Apply(o.Ecx, f.Bit(), on);
                s.Set(efi, o);
                break;
            }
            case 4:
            {
                // Need to turn on the bit in block 0.
                Out o = s.Query(fi);
                o.Ecx |= 1u << 26;
                s.Set(fi, o);
                In sub = In.Of(xSaveInfoSub);
                o = s.Query(sub);
                o.Eax = Apply(o.Eax, f.Bit(), on);
                s.Set(sub, o);
                break;
            }
            case 5:
            case 6:
            {
                // Need to enable extended features.
                var efn = new In((uint)extendedFunctionInfo);
                Out o = s.Query(efn);
                if (o.Eax < (uint)extendedFeatures)
                {
                    o.Eax = (uint)extendedFeatures;
                }
                s.Set(efn, o);
                var ef = new In((uint)extendedFeatures);
                o = s.Query(ef);
                if (f.Block() == 5)
                {
                    o.Ecx = Apply(o.Ecx, f.Bit(), on);
                }
                else
                {
                    o.Edx = Apply(o.Edx, f.Bit(), on);
                }
                s.Set(ef, o);
                break;
            }
            case 7:
            {
                Out o = s.Query(efi);
                o.Edx = Apply(o.Edx, f.Bit(), on);
                s.Set(efi, o);
                break;
            }
            case 8:
            {
                if (on)
                {
                    // EAX in sub-leaf 0 reports the maximum supported sub-leaf.
                    Out o0 = s.Query(efi);
                    o0.Eax = Math.Max(o0.Eax, (uint)(extendedFeatureInfoSub >> 32));
                    s.Set(efi, o0);
                }
                In sub = In.Of(extendedFeatureInfoSub);
                Out o = s.Query(sub);
                o.Eax = Apply(o.Eax, f.Bit(), on);
                s.Set(sub, o);
                break;
            }
        }
    }

    /// <summary>Checks for f in fs (Go <c>Feature.check</c>).</summary>
    internal static bool Check(this Feature f, in FeatureSet fs)
    {
        switch (f.Block())
        {
            case 0:
                return (fs.QueryFn(featureInfo).Ecx & f.Bit()) != 0;
            case 1:
                return (fs.QueryFn(featureInfo).Edx & f.Bit()) != 0;
            case 2:
                return (fs.QueryFn(extendedFeatureInfo).Ebx & f.Bit()) != 0;
            case 3:
                return (fs.QueryFn(extendedFeatureInfo).Ecx & f.Bit()) != 0;
            case 4:
                // Need to check appropriate bit in block 0.
                if ((fs.QueryFn(featureInfo).Ecx & (1u << 26)) == 0)
                {
                    return false;
                }
                return (fs.QueryFn(xSaveInfoSub).Eax & f.Bit()) != 0;
            case 5:
            case 6:
            {
                // eax=0x80000000 gets supported extended levels. We use this
                // to determine if there are any non-zero block 5 or block 6
                // bits to find.
                if (fs.QueryFn(extendedFunctionInfo).Eax >= (uint)extendedFeatures)
                {
                    Out o = fs.QueryFn(extendedFeatures);
                    if (f.Block() == 5)
                    {
                        return (o.Ecx & f.Bit()) != 0;
                    }
                    // Ignore features duplicated from block 1 on AMD.
                    // These bits are reserved on Intel.
                    return ((o.Edx & ~(uint)block6DuplicateMask) & f.Bit()) != 0;
                }
                return false;
            }
            case 7:
                return (fs.QueryFn(extendedFeatureInfo).Edx & f.Bit()) != 0;
            case 8:
                if (fs.QueryFn(extendedFeatureInfo).Eax < (uint)(extendedFeatureInfoSub >> 32))
                {
                    return false;
                }
                return (fs.QueryFn(extendedFeatureInfoSub).Eax & f.Bit()) != 0;
            default:
                return false;
        }
    }

    /// <summary>The allFeatures table of amd64.</summary>
    internal static readonly FeatureTable Table = BuildTable();

    /// <summary>The order in which Linux organizes the feature blocks.</summary>
    private static ReadOnlySpan<byte> LinuxBlockOrder => [1, 6, 0, 5, 2, 4, 8, 3, 7];

    private static FeatureTable BuildTable()
    {
        var all = new (long, string, bool)[AllFeatureInfo.Length];
        for (int i = 0; i < all.Length; i++)
        {
            all[i] = ((long)AllFeatureInfo[i].Feature, AllFeatureInfo[i].Name, AllFeatureInfo[i].ShouldAppear);
        }
        return new FeatureTable(all, static t =>
        {
            var order = new List<long>();
            foreach (byte b in LinuxBlockOrder)
            {
                for (long i = 0; i < (long)blockSize; i++)
                {
                    long f = (long)blockSize * b + i;
                    if (t.Contains(f))
                    {
                        order.Add(f);
                    }
                }
            }
            return [.. order];
        });
    }
}
