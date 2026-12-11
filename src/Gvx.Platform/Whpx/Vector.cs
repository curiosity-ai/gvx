// Port of pkg/sentry/platform/whpx/vector.go, fp.go, and features_amd64.go:
// the vector state of amd64 guests, the floating-point converters between
// the Sentry image and the hypervisor formats, and the guest feature set.

using System.Buffers.Binary;
using Gvx.Cpuid.Amd64;
using ArchKind = Gvx.Sentry.Arch.Arch;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    // XSAVE state components.
    internal const ulong Xcr0X87 = 1UL << 0;
    internal const ulong Xcr0SSE = 1UL << 1;
    internal const ulong Xcr0AVX = 1UL << 2;
    internal const ulong Xcr0AVX512 = (1UL << 5) | (1UL << 6) | (1UL << 7);
    internal const ulong Xcr0Legacy = Xcr0X87 | Xcr0SSE;

    /// <summary>The bound of component numbers; bit 63 of XCOMP_BV is the compacted flag.</summary>
    internal const int XsaveComponents = 63;

    internal const int XsaveLegacySize = 512;
    internal const int XsaveOffXstateBV = 512;
    internal const int XsaveOffXcompBV = 520;
    internal const int XsaveHeaderEnd = 576;
    internal const ulong XcompBVCompacted = 1UL << 63;

    internal const ulong XsaveAVXFeatures = XsaveFeatAvx | XsaveFeatAvx2 | XsaveFeatFma | XsaveFeatVaes |
        XsaveFeatVpclmulqdq | XsaveFeatAvxVnni | XsaveFeatAvxIfma | XsaveFeatAvxNeConvert |
        XsaveFeatAvxVnniInt8 | XsaveFeatAvxVnniInt16;

    internal const ulong XsaveAVX512Features = XsaveFeatAvx512 | XsaveFeatAvx512DQ | XsaveFeatAvx512CD |
        XsaveFeatAvx512BW | XsaveFeatAvx512VL | XsaveFeatAvx512Bitalg | XsaveFeatAvx512Ifma |
        XsaveFeatAvx512VBmi | XsaveFeatAvx512VBmi2 | XsaveFeatAvx512Vnni |
        XsaveFeatAvx512VPopcntdq | XsaveFeatAvx512Bf16 | XsaveFeatAvx512Vp2Isect |
        XsaveFeatAvx512Fp16;

    /// <summary>The features a guest may see.</summary>
    internal const ulong XsaveKept = XsaveFeatXsave | XsaveFeatXsaveopt | XsaveFeatXsaveComp | XsaveFeatXsaveSupervisor |
        XsaveFeatGfni | XsaveAVXFeatures | XsaveAVX512Features;

    /// <summary>The ProcessorFeatures bits that need the AVX state.</summary>
    internal const ulong ProcVEXFeatures = ProcFeatXop | ProcFeatFma4 | ProcFeatF16C;

    /// <summary>
    /// Chooses the vector state from the XSAVE capability, the host layout, and
    /// fpLimit, the size of the Sentry image (selectGuestVector).
    /// </summary>
    internal static GuestVector SelectGuestVector(ulong capability, XsaveLayout layout, int fpLimit)
    {
        bool Fits(ulong mask)
        {
            for (int i = 2; i < XsaveComponents; i++)
            {
                if ((mask & (1UL << i)) == 0)
                {
                    continue;
                }
                XsaveArea a = layout[i];
                if (a.Size == 0 || a.Supervisor || a.Offset < XsaveHeaderEnd || (long)a.Offset + a.Size > fpLimit)
                {
                    return false;
                }
            }
            return true;
        }
        GuestVector v = new() { XsaveFeatures = capability & XsaveKept, Xcr0 = Xcr0Legacy, Layout = layout };
        if ((capability & XsaveFeatAvx) == 0 || !Fits(Xcr0AVX))
        {
            v.XsaveFeatures &= ~(XsaveAVXFeatures | XsaveAVX512Features);
            v.ClearProcFeatures = ProcVEXFeatures;
        }
        else if ((capability & XsaveFeatAvx512) == 0 || !Fits(Xcr0AVX512))
        {
            v.XsaveFeatures &= ~XsaveAVX512Features;
            v.Xcr0 |= Xcr0AVX;
        }
        else
        {
            v.Xcr0 |= Xcr0AVX | Xcr0AVX512;
        }
        v.ImageSize = layout.StandardSize(v.Xcr0);
        if (fpLimit >= XsaveHeaderEnd)
        {
            v.ImageSize = Math.Max(v.ImageSize, XsaveHeaderEnd);
        }
        return v;
    }

    /// <summary>The features that xcr0 needs and applied lacks (missingFeatures).</summary>
    internal static ulong MissingFeatures(ulong xcr0, ulong applied)
    {
        ulong need = XsaveFeatXsave;
        if ((xcr0 & Xcr0AVX) != 0)
        {
            need |= XsaveFeatAvx;
        }
        if ((xcr0 & Xcr0AVX512) != 0)
        {
            need |= XsaveFeatAvx512;
        }
        return need & ~applied;
    }

    // Offsets in the legacy region of an XSAVE area.
    internal const int FxOffFCW = 0;
    internal const int FxOffMXCSR = 24;
    internal const int FxOffMXCSRMask = 28;
    internal const int FxOffST = 32;
    internal const int FxOffXMM = 160;
    internal const int FxOffXMMEnd = 416;
    internal const ushort X86FCWInit = 0x037F;
    internal const uint X86MXCSRMaskDefault = 0xFFBF;

    /// <summary>
    /// Writes src, the compacted XSAVE state of a processor, into dst, the
    /// standard-format Sentry image (x86StandardFromCompacted).
    /// </summary>
    internal static Exception? X86StandardFromCompacted(Span<byte> dst, ReadOnlySpan<byte> src, ulong xcr0, XsaveLayout l)
    {
        Span<uint> offs = stackalloc uint[XsaveComponents];
        if (l.CheckCompacted(src, xcr0, offs) is { } err)
        {
            return err;
        }
        int need = l.StandardSize(xcr0);
        if (dst.Length < need)
        {
            return new Exception($"whpx: FP image is {dst.Length} bytes, XCR0 0x{xcr0:x} needs {need}");
        }
        ulong bv = BinaryPrimitives.ReadUInt64LittleEndian(src[XsaveOffXstateBV..]);
        src[..XsaveLegacySize].CopyTo(dst);
        if ((bv & Xcr0X87) == 0)
        {
            dst[..FxOffMXCSR].Clear();
            dst[FxOffST..FxOffXMM].Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(dst[FxOffFCW..], X86FCWInit);
        }
        if ((bv & Xcr0SSE) == 0)
        {
            dst[FxOffXMM..FxOffXMMEnd].Clear();
        }
        for (int i = 2; i < XsaveComponents; i++)
        {
            ulong bit = 1UL << i;
            if ((xcr0 & bit) == 0 || (bv & bit) == 0)
            {
                continue;
            }
            XsaveArea a = l[i];
            src.Slice((int)offs[i], (int)a.Size).CopyTo(dst[(int)a.Offset..]);
        }
        if (dst.Length < XsaveHeaderEnd)
        {
            return null;
        }
        dst[XsaveOffXstateBV..XsaveHeaderEnd].Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(dst[XsaveOffXstateBV..], (bv & xcr0) | Xcr0Legacy);
        return null;
    }

    /// <summary>
    /// Loads src, the standard-format Sentry image, into dst, the current
    /// compacted XSAVE state (x86CompactedFromStandard).
    /// </summary>
    internal static Exception? X86CompactedFromStandard(Span<byte> dst, ReadOnlySpan<byte> src, ulong xcr0, XsaveLayout l)
    {
        Span<uint> offs = stackalloc uint[XsaveComponents];
        if (l.CheckCompacted(dst, xcr0, offs) is { } err)
        {
            return err;
        }
        if (src.Length < XsaveLegacySize)
        {
            return new Exception($"whpx: FP image is {src.Length} bytes, shorter than the FXSAVE area");
        }
        ulong srcBV = Xcr0Legacy;
        if (src.Length >= XsaveHeaderEnd)
        {
            srcBV = BinaryPrimitives.ReadUInt64LittleEndian(src[XsaveOffXstateBV..]) & xcr0;
        }
        for (int i = 2; i < XsaveComponents; i++)
        {
            if ((srcBV & (1UL << i)) == 0)
            {
                continue;
            }
            XsaveArea a = l[i];
            if (src.Length < (long)a.Offset + a.Size)
            {
                return new Exception($"whpx: FP image is {src.Length} bytes, component {i} ends at {a.Offset + a.Size}");
            }
        }
        src[..FxOffMXCSR].CopyTo(dst);
        uint mask = BinaryPrimitives.ReadUInt32LittleEndian(dst[FxOffMXCSRMask..]);
        if (mask == 0)
        {
            mask = X86MXCSRMaskDefault;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(dst[FxOffMXCSR..], BinaryPrimitives.ReadUInt32LittleEndian(src[FxOffMXCSR..]) & mask);
        src[FxOffST..FxOffXMMEnd].CopyTo(dst[FxOffST..]);
        for (int i = 2; i < XsaveComponents; i++)
        {
            if ((srcBV & (1UL << i)) == 0)
            {
                continue;
            }
            XsaveArea a = l[i];
            src.Slice((int)a.Offset, (int)a.Size).CopyTo(dst[(int)offs[i]..]);
        }
        ulong bv = BinaryPrimitives.ReadUInt64LittleEndian(dst[XsaveOffXstateBV..]);
        BinaryPrimitives.WriteUInt64LittleEndian(dst[XsaveOffXstateBV..], (bv & ~xcr0) | srcBV | Xcr0Legacy);
        return null;
    }

    /// <summary>Q0 to Q31, FPCR, and FPSR.</summary>
    internal const int A64FPRegCount = 34;

    /// <summary>Appends the vector and FP control registers to a read batch (a64WantFP).</summary>
    internal static void A64WantFP(RegBatch b)
    {
        for (int i = 0; i < 32; i++)
        {
            b.Want(A64RegQ0 + (uint)i);
        }
        b.Want(A64RegFpcr);
        b.Want(A64RegFpsr);
    }

    /// <summary>Writes the registers that A64WantFP requested into image (a64FPFromRegs).</summary>
    internal static Exception? A64FPFromRegs(Span<byte> image, RegBatch b, int first)
    {
        if (image.Length < ArchKind.FPSIMDBodySize)
        {
            return new Exception($"whpx: FP image is {image.Length} bytes, want at least {ArchKind.FPSIMDBodySize}");
        }
        for (int i = 0; i < 32; i++)
        {
            (ulong lo, ulong hi) = b.U128(first + i);
            BinaryPrimitives.WriteUInt64LittleEndian(image[(ArchKind.FPSIMDOffV + i * 16)..], lo);
            BinaryPrimitives.WriteUInt64LittleEndian(image[(ArchKind.FPSIMDOffV + i * 16 + 8)..], hi);
        }
        BinaryPrimitives.WriteUInt32LittleEndian(image[ArchKind.FPSIMDOffFPCR..], (uint)b.U64(first + 32));
        BinaryPrimitives.WriteUInt32LittleEndian(image[ArchKind.FPSIMDOffFPSR..], (uint)b.U64(first + 33));
        return null;
    }

    /// <summary>Appends the writes that load image into a processor (a64FPToRegs).</summary>
    internal static Exception? A64FPToRegs(RegBatch b, ReadOnlySpan<byte> image)
    {
        if (image.Length < ArchKind.FPSIMDBodySize)
        {
            return new Exception($"whpx: FP image is {image.Length} bytes, want at least {ArchKind.FPSIMDBodySize}");
        }
        for (int i = 0; i < 32; i++)
        {
            b.Add128(A64RegQ0 + (uint)i,
                BinaryPrimitives.ReadUInt64LittleEndian(image[(ArchKind.FPSIMDOffV + i * 16)..]),
                BinaryPrimitives.ReadUInt64LittleEndian(image[(ArchKind.FPSIMDOffV + i * 16 + 8)..]));
        }
        b.Add64(A64RegFpcr, BinaryPrimitives.ReadUInt32LittleEndian(image[ArchKind.FPSIMDOffFPCR..]));
        b.Add64(A64RegFpsr, BinaryPrimitives.ReadUInt32LittleEndian(image[ArchKind.FPSIMDOffFPSR..]));
        return null;
    }

    /// <summary>Each WHV_PROCESSOR_XSAVE_FEATURES bit and the Sentry features of its CPUID bits.</summary>
    internal static readonly (ulong Bit, Feature[] Features)[] XsaveCPUIDFeatures =
    [
        (XsaveFeatXsaveopt, [Feature.X86FeatureXSAVEOPT]),
        (XsaveFeatAvx, [Feature.X86FeatureAVX]),
        (XsaveFeatAvx2, [Feature.X86FeatureAVX2]),
        (XsaveFeatFma, [Feature.X86FeatureFMA]),
        (XsaveFeatMpx, [Feature.X86FeatureMPX]),
        (XsaveFeatAvx512, [Feature.X86FeatureAVX512F]),
        (XsaveFeatAvx512DQ, [Feature.X86FeatureAVX512DQ]),
        (XsaveFeatAvx512CD, [Feature.X86FeatureAVX512CD]),
        (XsaveFeatAvx512BW, [Feature.X86FeatureAVX512BW]),
        (XsaveFeatAvx512VL, [Feature.X86FeatureAVX512VL]),
        (XsaveFeatXsaveComp, [Feature.X86FeatureXSAVEC]),
        (XsaveFeatXsaveSupervisor, [Feature.X86FeatureXSAVES]),
        (XsaveFeatAvx512Bitalg, [Feature.X86FeatureAVX512_BITALG]),
        (XsaveFeatAvx512Ifma, [Feature.X86FeatureAVX512IFMA]),
        (XsaveFeatAvx512VBmi, [Feature.X86FeatureAVX512VBMI]),
        (XsaveFeatAvx512VBmi2, [Feature.X86FeatureAVX512_VBMI2]),
        (XsaveFeatAvx512Vnni, [Feature.X86FeatureAVX512_VNNI]),
        (XsaveFeatGfni, [Feature.X86FeatureGFNI]),
        (XsaveFeatVaes, [Feature.X86FeatureVAES]),
        (XsaveFeatAvx512VPopcntdq, [Feature.X86FeatureAVX512_VPOPCNTDQ]),
        (XsaveFeatVpclmulqdq, [Feature.X86FeatureVPCLMULQDQ]),
        (XsaveFeatAvx512Bf16, [Feature.X86FeatureAVX512_BF16]),
        (XsaveFeatAvx512Vp2Isect, [Feature.X86FeatureAVX512_VP2INTERSECT]),
        (XsaveFeatAvx512Fp16, [Feature.X86FeatureAVX512_FP16]),
        (XsaveFeatAmxTile, [Feature.X86FeatureAMX_TILE]),
        (XsaveFeatAmxBf16, [Feature.X86FeatureAMX_BF16]),
        (XsaveFeatAmxInt8, [Feature.X86FeatureAMX_INT8]),
        (XsaveFeatAvxVnni, [Feature.X86FeatureAVX_VNNI]),
    ];

    /// <summary>Features that no guest of the partition can use.</summary>
    internal static readonly Feature[] AlwaysHidden =
    [
        Feature.X86FeaturePKU, Feature.X86FeatureOSPKE, Feature.X86FeatureAVX512PF, Feature.X86FeatureAVX512ER,
        Feature.X86FeatureAVX512_4VNNIW, Feature.X86FeatureAVX512_4FMAPS,
    ];

    /// <summary>The VEX and XOP features outside the XSAVE property.</summary>
    internal static readonly Feature[] VexHidden = [Feature.X86FeatureF16C, Feature.X86FeatureXOP, Feature.X86FeatureFMA4];

    /// <summary>The features a guest cannot use, given the applied XSAVE property and XCR0 (hiddenFeatures).</summary>
    internal static List<Feature> HiddenFeatures(ulong applied, ulong xcr0)
    {
        List<Feature> hidden = [.. AlwaysHidden];
        foreach ((ulong bit, Feature[] features) in XsaveCPUIDFeatures)
        {
            if ((applied & bit) == 0)
            {
                hidden.AddRange(features);
            }
        }
        if ((xcr0 & Xcr0AVX) == 0)
        {
            hidden.AddRange(VexHidden);
        }
        return hidden;
    }
}

/// <summary>The area of one state component, from CPUID leaf 0xD (xsaveArea).</summary>
internal readonly record struct XsaveArea(uint Size, uint Offset, bool Align64, bool Supervisor);

/// <summary>The areas of components 2 to 62, indexed by number (xsaveLayout).</summary>
internal sealed class XsaveLayout
{
    private readonly XsaveArea[] _areas = new XsaveArea[Whpx.XsaveComponents];

    internal XsaveArea this[int i]
    {
        get => _areas[i];
        set => _areas[i] = value;
    }

    /// <summary>Builds a layout from CPUID leaf 0xD; leaf returns EAX, EBX, and ECX of a sub-leaf (newXsaveLayout).</summary>
    internal static XsaveLayout New(Func<uint, (uint Eax, uint Ebx, uint Ecx)> leaf)
    {
        XsaveLayout l = new();
        for (uint i = 2; i < Whpx.XsaveComponents; i++)
        {
            (uint eax, uint ebx, uint ecx) = leaf(i);
            l._areas[i] = new XsaveArea(eax, ebx, (ecx & 2) != 0, (ecx & 1) != 0);
        }
        return l;
    }

    /// <summary>The size of a standard image that holds every component of xcr0 (standardSize).</summary>
    internal int StandardSize(ulong xcr0)
    {
        int size = Whpx.XsaveLegacySize;
        for (int i = 2; i < Whpx.XsaveComponents; i++)
        {
            if ((xcr0 & (1UL << i)) != 0)
            {
                size = Math.Max(size, (int)(_areas[i].Offset + _areas[i].Size));
            }
        }
        return size;
    }

    /// <summary>The offset of each component of xcompBV in a compacted image, and the end (compactedOffsets).</summary>
    internal Exception? CompactedOffsets(ulong xcompBV, Span<uint> offs, out int end)
    {
        uint off = Whpx.XsaveHeaderEnd;
        for (int i = 2; i < Whpx.XsaveComponents; i++)
        {
            if ((xcompBV & (1UL << i)) == 0)
            {
                continue;
            }
            XsaveArea a = _areas[i];
            if (a.Size == 0)
            {
                end = 0;
                return new Exception($"whpx: XCOMP_BV 0x{xcompBV:x} names component {i}, which CPUID leaf 0xD does not describe");
            }
            if (a.Align64)
            {
                off = (off + 63) & ~63u;
            }
            offs[i] = off;
            off += a.Size;
        }
        end = (int)off;
        return null;
    }

    /// <summary>Verifies that buf is a compacted image with every component of xcr0 (checkCompacted).</summary>
    internal Exception? CheckCompacted(ReadOnlySpan<byte> buf, ulong xcr0, Span<uint> offs)
    {
        if (buf.Length < Whpx.XsaveHeaderEnd)
        {
            return new Exception($"whpx: XSAVE state is {buf.Length} bytes, shorter than the XSAVE header");
        }
        ulong xcompBV = BinaryPrimitives.ReadUInt64LittleEndian(buf[Whpx.XsaveOffXcompBV..]);
        if ((xcompBV & Whpx.XcompBVCompacted) == 0)
        {
            return new Exception($"whpx: XSAVE state has XCOMP_BV 0x{xcompBV:x}, not the compacted format");
        }
        ulong missing = xcr0 & ~Whpx.Xcr0Legacy & ~xcompBV;
        if (missing != 0)
        {
            return new Exception($"whpx: XSAVE state with XCOMP_BV 0x{xcompBV:x} lacks components 0x{missing:x} of XCR0 0x{xcr0:x}");
        }
        if (CompactedOffsets(xcompBV & ~Whpx.XcompBVCompacted, offs, out int end) is { } err)
        {
            return err;
        }
        if (end > buf.Length)
        {
            return new Exception($"whpx: XSAVE state with XCOMP_BV 0x{xcompBV:x} needs {end} bytes, the hypervisor returned {buf.Length}");
        }
        return null;
    }
}

/// <summary>The vector state that the partition gives its guests (guestVector).</summary>
internal struct GuestVector
{
    public ulong XsaveFeatures;
    public ulong ClearProcFeatures;
    public ulong Xcr0;
    public int ImageSize;
    public XsaveLayout? Layout;
}
