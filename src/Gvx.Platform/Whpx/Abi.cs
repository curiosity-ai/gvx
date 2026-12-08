// Port of pkg/sentry/platform/whpx/abi.go and the register batch of
// backend.go. The values mirror winhvplatformdefs.h, the Windows Hypervisor
// Platform ABI, and compile on every host so tests check them anywhere.

using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Gvx.Sentry.Platform.Whpx;

/// <summary>Package-level constants and helpers of pkg/sentry/platform/whpx.</summary>
public static partial class Whpx
{
    // WHV_REGISTER_NAME values for x64 partitions.
    internal const uint X64RegRax = 0x00000000;
    internal const uint X64RegRcx = 0x00000001;
    internal const uint X64RegRdx = 0x00000002;
    internal const uint X64RegRbx = 0x00000003;
    internal const uint X64RegRsp = 0x00000004;
    internal const uint X64RegRbp = 0x00000005;
    internal const uint X64RegRsi = 0x00000006;
    internal const uint X64RegRdi = 0x00000007;
    internal const uint X64RegR8 = 0x00000008;
    internal const uint X64RegR9 = 0x00000009;
    internal const uint X64RegR10 = 0x0000000A;
    internal const uint X64RegR11 = 0x0000000B;
    internal const uint X64RegR12 = 0x0000000C;
    internal const uint X64RegR13 = 0x0000000D;
    internal const uint X64RegR14 = 0x0000000E;
    internal const uint X64RegR15 = 0x0000000F;
    internal const uint X64RegRip = 0x00000010;
    internal const uint X64RegRflags = 0x00000011;
    internal const uint X64RegEs = 0x00000012;
    internal const uint X64RegCs = 0x00000013;
    internal const uint X64RegSs = 0x00000014;
    internal const uint X64RegDs = 0x00000015;
    internal const uint X64RegFs = 0x00000016;
    internal const uint X64RegGs = 0x00000017;
    internal const uint X64RegLdtr = 0x00000018;
    internal const uint X64RegTr = 0x00000019;
    internal const uint X64RegIdtr = 0x0000001A;
    internal const uint X64RegGdtr = 0x0000001B;
    internal const uint X64RegCr0 = 0x0000001C;
    internal const uint X64RegCr2 = 0x0000001D;
    internal const uint X64RegCr3 = 0x0000001E;
    internal const uint X64RegCr4 = 0x0000001F;
    internal const uint X64RegXcr0 = 0x00000027;
    internal const uint X64RegTsc = 0x00002000;
    internal const uint X64RegEfer = 0x00002001;
    internal const uint X64RegKernelGsBase = 0x00002002;
    internal const uint X64RegStar = 0x00002008;
    internal const uint X64RegLstar = 0x00002009;
    internal const uint X64RegCstar = 0x0000200A;
    internal const uint X64RegSfmask = 0x0000200B;
    internal const uint X64RegTscVirtualOffset = 0x00002087;
    internal const uint X64RegInternalActivity = 0x80000005;
    internal const uint X64RegPendingInterrupt = 0x80000000;
    internal const uint X64RegPendingEvent = 0x80000002;
    internal const uint X64RegInterruptState = 0x80000001;
    internal const uint X64RegSysenterCs = 0x00002005;
    internal const uint X64RegSysenterEip = 0x00002006;
    internal const uint X64RegSysenterEsp = 0x00002007;
    internal const uint X64RegPat = 0x00002004;
    internal const uint X64RegDeliverabilityNot = 0x80000004;

    // WHV_REGISTER_NAME values for arm64 partitions.
    internal const uint A64RegX0 = 0x00020000; // X0..X28 follow in steps of one.
    internal const uint A64RegFp = 0x0002001D;
    internal const uint A64RegLr = 0x0002001E;
    internal const uint A64RegSp = 0x0002001F;
    internal const uint A64RegSpEl0 = 0x00020020;
    internal const uint A64RegSpEl1 = 0x00020021;
    internal const uint A64RegPc = 0x00020022;
    internal const uint A64RegPstate = 0x00020023;
    internal const uint A64RegQ0 = 0x00030000; // Q0..Q31 follow in steps of one.
    internal const uint A64RegSctlr = 0x00040002;
    internal const uint A64RegCpacr = 0x00040004;
    internal const uint A64RegTtbr0 = 0x00040005;
    internal const uint A64RegTtbr1 = 0x00040006;
    internal const uint A64RegTcr = 0x00040007;
    internal const uint A64RegEsr = 0x00040008;
    internal const uint A64RegFar = 0x00040009;
    internal const uint A64RegMair = 0x0004000B;
    internal const uint A64RegVbar = 0x0004000C;
    internal const uint A64RegTpidrEl1 = 0x0004000E;
    internal const uint A64RegTpidrro = 0x00040010;
    internal const uint A64RegTpidrEl0 = 0x00040011;
    internal const uint A64RegFpcr = 0x00040012;
    internal const uint A64RegFpsr = 0x00040013;
    internal const uint A64RegSpsrEl1 = 0x00040014;
    internal const uint A64RegElrEl1 = 0x00040015;
    internal const uint A64RegCntkctl = 0x00058008;
    internal const uint A64RegCntvCtl = 0x0005800E;
    internal const uint A64RegCntvct = 0x00058011;
    internal const uint A64RegGicrBase = 0x00063000;
    internal const uint A64RegInternalActivity = 0x00000004;

    // WHV_RUN_VP_EXIT_REASON values for x64 partitions.
    internal const uint X64ExitNone = 0x00000000;
    internal const uint X64ExitMemoryAccess = 0x00000001;
    internal const uint X64ExitIoPortAccess = 0x00000002;
    internal const uint X64ExitUnrecoverable = 0x00000004;
    internal const uint X64ExitInvalidVpRegister = 0x00000005;
    internal const uint X64ExitUnsupportedFeature = 0x00000006;
    internal const uint X64ExitInterruptWindow = 0x00000007;
    internal const uint X64ExitHalt = 0x00000008;
    internal const uint X64ExitApicEoi = 0x00000009;
    internal const uint X64ExitMsrAccess = 0x00001000;
    internal const uint X64ExitCpuid = 0x00001001;
    internal const uint X64ExitException = 0x00001002;
    internal const uint X64ExitRdtsc = 0x00001003;
    internal const uint X64ExitHypercall = 0x00001005;
    internal const uint X64ExitCanceled = 0x00002001;

    // WHV_RUN_VP_EXIT_REASON values for arm64 partitions.
    internal const uint A64ExitNone = 0x00000000;
    internal const uint A64ExitUnmappedGpa = 0x80000000;
    internal const uint A64ExitGpaIntercept = 0x80000001;
    internal const uint A64ExitInvalidVpRegister = 0x80000020;
    internal const uint A64ExitUnrecoverable = 0x80000021;
    internal const uint A64ExitUnsupportedFeature = 0x80000022;
    internal const uint A64ExitSynicSint = 0x80000062;
    internal const uint A64ExitReset = 0x8001000C;
    internal const uint A64ExitCanceled = 0xFFFFFFFF;

    // WHV_CAPABILITY_CODE and WHV_PARTITION_PROPERTY_CODE values.
    internal const uint CapCodeHypervisorPresent = 0x00000000;
    internal const uint CapCodeFeatures = 0x00000001;
    internal const uint CapCodeProcessorFeatures = 0x00001001;
    internal const uint CapCodeXsaveFeatures = 0x00001003;
    internal const uint CapCodePhysicalAddressWidth = 0x0000100A;
    internal const uint CapCodeGicLpiIntIdBits = 0x00002011;
    internal const uint PropCodeProcessorFeatures = 0x00001001;
    internal const uint PropCodeLocalApicEmulation = 0x00001005;
    internal const uint PropCodeXsaveFeatures = 0x00001006;
    internal const uint PropCodePhysicalAddressWidth = 0x00001011;
    internal const uint PropCodeArm64IcParameters = 0x00001012;
    internal const uint PropCodeProcessorCount = 0x00001FFF;

    /// <summary>The Arm64Support bit of WHV_CAPABILITY_FEATURES.</summary>
    internal const ulong FeatArm64Support = 1UL << 11;

    // Bits of WHV_PROCESSOR_XSAVE_FEATURES.
    internal const ulong XsaveFeatXsave = 1UL << 0;
    internal const ulong XsaveFeatXsaveopt = 1UL << 1;
    internal const ulong XsaveFeatAvx = 1UL << 2;
    internal const ulong XsaveFeatAvx2 = 1UL << 3;
    internal const ulong XsaveFeatFma = 1UL << 4;
    internal const ulong XsaveFeatMpx = 1UL << 5;
    internal const ulong XsaveFeatAvx512 = 1UL << 6;
    internal const ulong XsaveFeatAvx512DQ = 1UL << 7;
    internal const ulong XsaveFeatAvx512CD = 1UL << 8;
    internal const ulong XsaveFeatAvx512BW = 1UL << 9;
    internal const ulong XsaveFeatAvx512VL = 1UL << 10;
    internal const ulong XsaveFeatXsaveComp = 1UL << 11;
    internal const ulong XsaveFeatXsaveSupervisor = 1UL << 12;
    internal const ulong XsaveFeatXcr1 = 1UL << 13;
    internal const ulong XsaveFeatAvx512Bitalg = 1UL << 14;
    internal const ulong XsaveFeatAvx512Ifma = 1UL << 15;
    internal const ulong XsaveFeatAvx512VBmi = 1UL << 16;
    internal const ulong XsaveFeatAvx512VBmi2 = 1UL << 17;
    internal const ulong XsaveFeatAvx512Vnni = 1UL << 18;
    internal const ulong XsaveFeatGfni = 1UL << 19;
    internal const ulong XsaveFeatVaes = 1UL << 20;
    internal const ulong XsaveFeatAvx512VPopcntdq = 1UL << 21;
    internal const ulong XsaveFeatVpclmulqdq = 1UL << 22;
    internal const ulong XsaveFeatAvx512Bf16 = 1UL << 23;
    internal const ulong XsaveFeatAvx512Vp2Isect = 1UL << 24;
    internal const ulong XsaveFeatAvx512Fp16 = 1UL << 25;
    internal const ulong XsaveFeatXfd = 1UL << 26;
    internal const ulong XsaveFeatAmxTile = 1UL << 27;
    internal const ulong XsaveFeatAmxBf16 = 1UL << 28;
    internal const ulong XsaveFeatAmxInt8 = 1UL << 29;
    internal const ulong XsaveFeatAvxVnni = 1UL << 30;
    internal const ulong XsaveFeatAvxIfma = 1UL << 31;
    internal const ulong XsaveFeatAvxNeConvert = 1UL << 32;
    internal const ulong XsaveFeatAvxVnniInt8 = 1UL << 33;
    internal const ulong XsaveFeatAvxVnniInt16 = 1UL << 34;
    internal const ulong XsaveFeatAvx10_1_256 = 1UL << 35;
    internal const ulong XsaveFeatAvx10_1_512 = 1UL << 36;
    internal const ulong XsaveFeatAmxFp16 = 1UL << 37;

    // Bits of WHV_PROCESSOR_FEATURES whose instructions use VEX or XOP.
    internal const ulong ProcFeatXop = 1UL << 6;
    internal const ulong ProcFeatFma4 = 1UL << 19;
    internal const ulong ProcFeatF16C = 1UL << 20;
    internal const ulong ProcFeatRdWrFsGs = 1UL << 22;

    /// <summary>WHvVirtualProcessorStateTypeXsaveState.</summary>
    internal const uint VpStateTypeXsave = 0x00001001;

    /// <summary>WHV_E_INSUFFICIENT_BUFFER.</summary>
    internal const uint HrInsufficientBuffer = 0x80370301;

    // WHV_MAP_GPA_RANGE_FLAGS values.
    internal const uint MapFlagRead = 1 << 0;
    internal const uint MapFlagWrite = 1 << 1;
    internal const uint MapFlagExecute = 1 << 2;

    // Layout of WHV_REGISTER_VALUE and its members.
    internal const int RegValueSize = 16;
    internal const int SegOffBase = 0;
    internal const int SegOffLimit = 8;
    internal const int SegOffSelector = 12;
    internal const int SegOffAttr = 14;
    internal const int TblOffLimit = 6;
    internal const int TblOffBase = 8;

    /// <summary>Reports whether an HRESULT is a failure code (hresultFailed).</summary>
    internal static bool HresultFailed(ulong hr) => (int)(uint)hr < 0;
}

/// <summary>WHV_ARM64_IC_PARAMETERS (a64ICParameters).</summary>
[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct A64ICParameters
{
    [FieldOffset(0)] public uint EmulationMode;
    [FieldOffset(8)] public ulong Distributor;
    [FieldOffset(16)] public ulong Translator;
    [FieldOffset(28)] public uint LPIBits;
    [FieldOffset(32)] public uint TimerPPI;
    [FieldOffset(36)] public uint PMUPPI;
}

/// <summary>WHV_X64_SEGMENT_REGISTER (segmentValue).</summary>
internal readonly record struct SegmentValue(ulong Base, uint Limit, ushort Selector, ushort Attr);

/// <summary>
/// The names and 16-byte values of one register call (regBatch). The values
/// live in a pinned buffer aligned to 16 bytes, as WHV_REGISTER_VALUE needs.
/// </summary>
internal sealed class RegBatch
{
    private readonly byte[] _buf;
    private readonly int _off;

    internal readonly uint[] Names;
    internal int N;

    internal RegBatch(int capacity)
    {
        Names = new uint[capacity];
        _buf = GC.AllocateArray<byte>(capacity * Whpx.RegValueSize + Whpx.RegValueSize, pinned: true);
        nint addr = Marshal.UnsafeAddrOfPinnedArrayElement(_buf, 0);
        int rem = (int)(addr & (Whpx.RegValueSize - 1));
        _off = rem == 0 ? 0 : Whpx.RegValueSize - rem;
    }

    /// <summary>The value area of every slot.</summary>
    internal Span<byte> Raw => _buf.AsSpan(_off, Names.Length * Whpx.RegValueSize);

    internal void Reset() => N = 0;

    private Span<byte> Slot(uint name)
    {
        if (N >= Names.Length)
        {
            throw new InvalidOperationException("whpx: register batch overflow");
        }
        int i = N++;
        Names[i] = name;
        Span<byte> v = Raw.Slice(i * Whpx.RegValueSize, Whpx.RegValueSize);
        v.Clear();
        return v;
    }

    /// <summary>Appends a register to read with a zeroed value area.</summary>
    internal void Want(uint name) => Slot(name);

    /// <summary>Appends a 64-bit value.</summary>
    internal void Add64(uint name, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(Slot(name), v);

    /// <summary>Appends a 128-bit value.</summary>
    internal void Add128(uint name, ulong lo, ulong hi)
    {
        Span<byte> s = Slot(name);
        BinaryPrimitives.WriteUInt64LittleEndian(s, lo);
        BinaryPrimitives.WriteUInt64LittleEndian(s[8..], hi);
    }

    /// <summary>Appends a WHV_X64_SEGMENT_REGISTER value.</summary>
    internal void AddSegment(uint name, SegmentValue seg)
    {
        Span<byte> s = Slot(name);
        BinaryPrimitives.WriteUInt64LittleEndian(s[Whpx.SegOffBase..], seg.Base);
        BinaryPrimitives.WriteUInt32LittleEndian(s[Whpx.SegOffLimit..], seg.Limit);
        BinaryPrimitives.WriteUInt16LittleEndian(s[Whpx.SegOffSelector..], seg.Selector);
        BinaryPrimitives.WriteUInt16LittleEndian(s[Whpx.SegOffAttr..], seg.Attr);
    }

    /// <summary>Appends a WHV_X64_TABLE_REGISTER value.</summary>
    internal void AddTable(uint name, ulong @base, ushort limit)
    {
        Span<byte> s = Slot(name);
        BinaryPrimitives.WriteUInt16LittleEndian(s[Whpx.TblOffLimit..], limit);
        BinaryPrimitives.WriteUInt64LittleEndian(s[Whpx.TblOffBase..], @base);
    }

    /// <summary>The low 64 bits of value i.</summary>
    internal ulong U64(int i) => BinaryPrimitives.ReadUInt64LittleEndian(Raw[(i * Whpx.RegValueSize)..]);

    /// <summary>Both halves of value i.</summary>
    internal (ulong Lo, ulong Hi) U128(int i)
    {
        Span<byte> r = Raw;
        return (BinaryPrimitives.ReadUInt64LittleEndian(r[(i * Whpx.RegValueSize)..]),
            BinaryPrimitives.ReadUInt64LittleEndian(r[(i * Whpx.RegValueSize + 8)..]));
    }

    /// <summary>Value i as a segment register.</summary>
    internal SegmentValue Segment(int i)
    {
        Span<byte> s = Raw.Slice(i * Whpx.RegValueSize, Whpx.RegValueSize);
        return new SegmentValue(
            BinaryPrimitives.ReadUInt64LittleEndian(s[Whpx.SegOffBase..]),
            BinaryPrimitives.ReadUInt32LittleEndian(s[Whpx.SegOffLimit..]),
            BinaryPrimitives.ReadUInt16LittleEndian(s[Whpx.SegOffSelector..]),
            BinaryPrimitives.ReadUInt16LittleEndian(s[Whpx.SegOffAttr..]));
    }

    /// <summary>The names of the first N registers.</summary>
    internal ReadOnlySpan<uint> ViewNames => Names.AsSpan(0, N);

    /// <summary>The raw values of the first N registers.</summary>
    internal Span<byte> ViewValues => Raw[..(N * Whpx.RegValueSize)];

    /// <summary>Deletes every entry equal to name in place; reports whether one went.</summary>
    internal bool Remove(uint name)
    {
        int dst = 0;
        Span<byte> raw = Raw;
        for (int src = 0; src < N; src++)
        {
            if (Names[src] == name)
            {
                continue;
            }
            if (dst != src)
            {
                Names[dst] = Names[src];
                raw.Slice(src * Whpx.RegValueSize, Whpx.RegValueSize).CopyTo(raw.Slice(dst * Whpx.RegValueSize, Whpx.RegValueSize));
            }
            dst++;
        }
        bool removed = dst != N;
        N = dst;
        return removed;
    }
}
