// Port of pkg/sentry/platform/systrap/hostctx_xplat_amd64.go,
// hostctx_xplat_arm64.go, hostctx_windows_amd64.go, and
// hostctx_darwin_amd64.go: the Windows CONTEXT record of one stub thread,
// the copies between it and the guest registers, and the XSTATE area of an
// extended record. Go builds one architecture; the port carries both, and
// HostContext.New picks the host's.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Hvcommon;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using HvcommonPkg = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>One extended XSAVE component (Go: xstateComponent).</summary>
public readonly record struct XStateComponent(uint Id, int Offset, int Size);

/// <summary>Returns the bytes of a component in a record, or an empty span when it has none.</summary>
public delegate Span<byte> XStateLocator(XStateComponent comp);

/// <summary>The XSAVE components that the engine carries (Go: hostctx_xplat_amd64.go).</summary>
public static class XState
{
    /// <summary>The offset of the XSAVE header; its first word is XSTATE_BV (Go: xsaveHeaderOffset).</summary>
    public const int HeaderOffset = 512;

    /// <summary>AVX, the AVX-512 opmask, ZMM_Hi256, and Hi16_ZMM (Go: xstateComponents).</summary>
    public static readonly XStateComponent[] Components =
    [
        new(2, 576, 256),
        new(5, 1088, 64),
        new(6, 1152, 512),
        new(7, 1664, 1024),
    ];

    /// <summary>
    /// Copies the components of the Linux XSAVE image fp enabled by mask into
    /// the spans that locate returns, and returns the bits of the components
    /// that fp holds (Go: loadXStateComponents).
    /// </summary>
    public static ulong LoadComponents(ReadOnlySpan<byte> fp, ulong mask, XStateLocator locate)
    {
        ulong bv = 0;
        if (fp.Length >= HeaderOffset + 8)
        {
            bv = BinaryPrimitives.ReadUInt64LittleEndian(fp[HeaderOffset..]);
        }
        ulong loaded = 0;
        foreach (XStateComponent comp in Components)
        {
            ulong bit = 1UL << (int)comp.Id;
            if ((mask & bit) == 0)
            {
                continue;
            }
            Span<byte> dst = locate(comp);
            if (dst.IsEmpty)
            {
                continue;
            }
            if ((bv & bit) != 0 && fp.Length >= comp.Offset + comp.Size)
            {
                fp.Slice(comp.Offset, comp.Size).CopyTo(dst);
                loaded |= bit;
            }
            else
            {
                dst.Clear();
            }
        }
        return loaded;
    }

    /// <summary>
    /// Copies the components from locate into the Linux XSAVE image fp and
    /// updates XSTATE_BV (Go: storeXStateComponents).
    /// </summary>
    public static void StoreComponents(Span<byte> fp, ulong mask, ulong have, XStateLocator locate)
    {
        if (fp.Length < HeaderOffset + 8)
        {
            return;
        }
        ulong bv = BinaryPrimitives.ReadUInt64LittleEndian(fp[HeaderOffset..]);
        foreach (XStateComponent comp in Components)
        {
            ulong bit = 1UL << (int)comp.Id;
            if ((mask & bit) == 0 || fp.Length < comp.Offset + comp.Size)
            {
                continue;
            }
            Span<byte> dst = fp.Slice(comp.Offset, comp.Size);
            if ((have & bit) == 0)
            {
                dst.Clear();
                bv &= ~bit;
                continue;
            }
            Span<byte> src = locate(comp);
            if (!src.IsEmpty)
            {
                src.CopyTo(dst);
                bv |= bit;
            }
        }
        BinaryPrimitives.WriteUInt64LittleEndian(fp[HeaderOffset..], bv);
    }

    /// <summary>Sets the XSTATE_BV bits of x87 and SSE in fp (Go: markLegacyState).</summary>
    public static void MarkLegacyState(Span<byte> fp)
    {
        if (fp.Length < HeaderOffset + 8)
        {
            return;
        }
        ulong bv = BinaryPrimitives.ReadUInt64LittleEndian(fp[HeaderOffset..]);
        BinaryPrimitives.WriteUInt64LittleEndian(fp[HeaderOffset..], bv | WinLayoutAmd64.XsaveLegacy);
    }
}

/// <summary>
/// One Windows CONTEXT record (Go: hostContext). The record needs 16-byte
/// alignment, so it lives in a pinned array at an aligned offset; Ptr is
/// its address for GetThreadContext and SetThreadContext.
/// </summary>
public abstract class HostContext
{
    private readonly byte[] _raw;
    private readonly int _start;
    private readonly int _size;

    private protected HostContext(int size)
    {
        _raw = GC.AllocateArray<byte>(size + 16, pinned: true);
        _start = (int)((16 - (Marshal.UnsafeAddrOfPinnedArrayElement(_raw, 0) & 15)) & 15);
        _size = size;
    }

    // Wraps a record at start inside raw, which must be pinned.
    private protected HostContext(byte[] raw, int start, int size)
    {
        _raw = raw;
        _start = start;
        _size = size;
    }

    /// <summary>The bytes of the record.</summary>
    public Span<byte> Buf => _raw.AsSpan(_start, _size);

    /// <summary>The bytes of the pinned array that holds the record.</summary>
    private protected byte[] Raw => _raw;

    /// <summary>The address of the record (Go: ptr).</summary>
    public nint Ptr => Marshal.UnsafeAddrOfPinnedArrayElement(_raw, _start);

    /// <summary>Returns a new record for the host architecture (Go: newHostContext).</summary>
    public static HostContext New()
    {
        if (RuntimeInformation.ProcessArchitecture == Architecture.Arm64)
        {
            return new HostContextArm64();
        }
        if (OperatingSystem.IsWindows())
        {
            return HostContextAmd64.NewWindows();
        }
        return new HostContextAmd64();
    }

    public uint U32(int off) => BinaryPrimitives.ReadUInt32LittleEndian(Buf[off..]);

    public ulong U64(int off) => BinaryPrimitives.ReadUInt64LittleEndian(Buf[off..]);

    public void Put32(int off, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(Buf[off..], v);

    public void Put64(int off, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(Buf[off..], v);

    /// <summary>The offset of ContextFlags.</summary>
    public abstract int FlagsOffset { get; }

    /// <summary>Sets ContextFlags (Go: setFlags).</summary>
    public void SetFlags(uint f) => Put32(FlagsOffset, f);

    /// <summary>The flags that carry the whole guest state (Go: guestFlags).</summary>
    public abstract uint GuestFlags();

    /// <summary>The flags of the general registers, the stack and program counters, and the flags (Go: gprFlags).</summary>
    public abstract uint GprFlags();

    /// <summary>The flags of the vector state (Go: fpFlags).</summary>
    public abstract uint FpFlags();

    /// <summary>The flag of the control registers alone (Go: ctxFlagControl).</summary>
    public abstract uint ControlFlags { get; }

    /// <summary>Asks Windows for every component the record carries (Go: prepareGet).</summary>
    public virtual void PrepareGet()
    {
    }

    public abstract ulong PC();

    public abstract void SetPC(ulong v);

    public abstract ulong SP();

    public abstract void SetSP(ulong v);

    /// <summary>Sets or clears the single-step flag (Go: setSingleStep).</summary>
    public abstract void SetSingleStep(bool on);

    /// <summary>Copies the guest registers of ac into the record, with the vector state when fp (Go: loadFrom).</summary>
    public abstract void LoadFrom(IArchContext ac, bool fp);

    /// <summary>Copies the general state of the record into ac (Go: storeTo).</summary>
    public abstract void StoreTo(IArchContext ac);

    /// <summary>Copies the vector state of the record into ac (Go: storeFP).</summary>
    public abstract void StoreFP(IArchContext ac);
}

/// <summary>A Windows AMD64 CONTEXT record (Go: hostctx_xplat_amd64.go).</summary>
public sealed class HostContextAmd64 : HostContext
{
    public const int Size = 1232;
    public const int OffFlags = 48;
    public const int OffMxCsr = 52;
    public const int OffSegCs = 56;
    public const int OffSegSs = 66;
    public const int OffEFlags = 68;
    public const int OffRax = 120;
    public const int OffRcx = 128;
    public const int OffRdx = 136;
    public const int OffRbx = 144;
    public const int OffRsp = 152;
    public const int OffRbp = 160;
    public const int OffRsi = 168;
    public const int OffRdi = 176;
    public const int OffR8 = 184;
    public const int OffRip = 248;
    public const int OffFlt = 256;

    public const ushort UserSegCs = HvcommonPkg.SelUserCS64;
    public const ushort UserSegSs = HvcommonPkg.SelUserSS;

    public const uint CtxAMD64 = 0x00100000;
    public const uint FlagControl = CtxAMD64 | 0x1;
    public const uint FlagInteger = CtxAMD64 | 0x2;
    public const uint FlagFloat = CtxAMD64 | 0x8;
    public const uint FlagGuestAll = FlagControl | FlagInteger | FlagFloat;
    public const uint FlagXState = CtxAMD64 | 0x40;
    public const uint EflagsTrap = 1 << 8;

    // ext is the XSTATE mask of an extended record, or 0.
    private readonly ulong _xmask;

    /// <summary>A plain record, as on macOS (Go: hostctx_darwin_amd64.go).</summary>
    public HostContextAmd64()
        : base(Size)
    {
    }

    private HostContextAmd64(byte[] raw, int start, ulong mask)
        : base(raw, start, Size)
    {
        _xmask = mask;
    }

    /// <summary>The XSTATE components that Windows enabled (Go: xstateMask).</summary>
    public static ulong XStateMask => s_xstateMask.Value;

    private static readonly Lazy<ulong> s_xstateMask = new(() =>
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }
        ulong enabled = Nt.EnabledXStateFeatures();
        ulong m = 0;
        foreach (XStateComponent c in XState.Components)
        {
            if ((enabled & (1UL << (int)c.Id)) != 0)
            {
                m |= 1UL << (int)c.Id;
            }
        }
        return m;
    });

    /// <summary>The Windows record: an extended one when Windows enables extended state (Go: newHostContext).</summary>
    public static HostContextAmd64 NewWindows()
    {
        if (OperatingSystem.IsWindows() && XStateMask != 0 && NewXState(XStateMask) is { } c)
        {
            return c;
        }
        return new HostContextAmd64();
    }

    // newXStateContext allocates a record with an XSAVE area for mask.
    private static HostContextAmd64? NewXState(ulong mask)
    {
        if (!OperatingSystem.IsWindows() || !Nt.HasXStateContext)
        {
            return null;
        }
        uint flags = FlagGuestAll | FlagXState;
        uint length = 0;
        // The first call fails and reports the size.
        Nt.InitializeContext(0, flags, out _, ref length);
        if (length == 0)
        {
            return null;
        }
        byte[] raw = GC.AllocateArray<byte>((int)length, pinned: true);
        nint bas = Marshal.UnsafeAddrOfPinnedArrayElement(raw, 0);
        if (!Nt.InitializeContext(bas, flags, out nint ctxp, ref length) || ctxp == 0)
        {
            return null;
        }
        long start = ctxp - bas;
        if (start < 0 || start + Size > raw.Length || (ctxp & 15) != 0)
        {
            return null;
        }
        return new HostContextAmd64(raw, (int)start, mask);
    }

    /// <summary>Whether the record has an XSAVE area.</summary>
    public bool Extended => _xmask != 0;

    public override int FlagsOffset => OffFlags;

    public override uint ControlFlags => FlagControl;

    public override uint GuestFlags() => Extended ? FlagGuestAll | FlagXState : FlagGuestAll;

    public override uint GprFlags() => FlagControl | FlagInteger;

    public override uint FpFlags() => Extended ? FlagFloat | FlagXState : FlagFloat;

    public override void PrepareGet()
    {
        if (Extended && OperatingSystem.IsWindows())
        {
            Nt.SetXStateFeaturesMask(Ptr, _xmask);
        }
    }

    // locate returns the bytes of one component inside the record.
    private Span<byte> Locate(uint id, int size)
    {
        if (!OperatingSystem.IsWindows())
        {
            return default;
        }
        nint p = Nt.LocateXStateFeature(Ptr, id, out uint n);
        if (p == 0 || (int)n < size)
        {
            return default;
        }
        long off = p - Marshal.UnsafeAddrOfPinnedArrayElement(Raw, 0);
        if (off < 0 || off + size > Raw.Length)
        {
            return default;
        }
        return Raw.AsSpan((int)off, size);
    }

    // loadXState copies the extended components of fp into the record.
    private void LoadXState(ReadOnlySpan<byte> fp)
    {
        if (!Extended || !OperatingSystem.IsWindows())
        {
            return;
        }
        XState.LoadComponents(fp, _xmask, c => Locate(c.Id, c.Size));
        Nt.SetXStateFeaturesMask(Ptr, _xmask);
    }

    // storeXState copies the extended components of the record into fp.
    private void StoreXState(Span<byte> fp)
    {
        if (!Extended || fp.Length < XState.HeaderOffset + 8 || !OperatingSystem.IsWindows())
        {
            return;
        }
        ulong have = Nt.GetXStateFeaturesMask(Ptr);
        XState.StoreComponents(fp, _xmask, have, c => Locate(c.Id, c.Size));
    }

    public override ulong PC() => U64(OffRip);

    public override void SetPC(ulong v) => Put64(OffRip, v);

    public override ulong SP() => U64(OffRsp);

    public override void SetSP(ulong v) => Put64(OffRsp, v);

    public override void SetSingleStep(bool on)
    {
        uint v = U32(OffEFlags);
        v = on ? v | EflagsTrap : v & ~EflagsTrap;
        Put32(OffEFlags, v);
    }

    /// <summary>General register n in hardware order (RAX is 0).</summary>
    public ulong Reg(int n) => U64(OffRax + (8 * n));

    /// <summary>Sets general register n in hardware order.</summary>
    public void SetReg(int n, ulong v) => Put64(OffRax + (8 * n), v);

    public override void LoadFrom(IArchContext ac, bool fp)
    {
        var c = (Amd64Context)ac;
        ref Gvx.Abi.Amd64.PtraceRegs r = ref c.StateData().Regs;
        SetFlags(fp ? GuestFlags() : GprFlags());
        Span<byte> b = Buf;
        BinaryPrimitives.WriteUInt16LittleEndian(b[OffSegCs..], UserSegCs);
        BinaryPrimitives.WriteUInt16LittleEndian(b[OffSegSs..], UserSegSs);
        Put32(OffEFlags, (uint)r.Eflags);
        Put64(OffRax, r.Rax);
        Put64(OffRcx, r.Rcx);
        Put64(OffRdx, r.Rdx);
        Put64(OffRbx, r.Rbx);
        Put64(OffRsp, r.Rsp);
        Put64(OffRbp, r.Rbp);
        Put64(OffRsi, r.Rsi);
        Put64(OffRdi, r.Rdi);
        Put64(OffR8 + (0 * 8), r.R8);
        Put64(OffR8 + (1 * 8), r.R9);
        Put64(OffR8 + (2 * 8), r.R10);
        Put64(OffR8 + (3 * 8), r.R11);
        Put64(OffR8 + (4 * 8), r.R12);
        Put64(OffR8 + (5 * 8), r.R13);
        Put64(OffR8 + (6 * 8), r.R14);
        Put64(OffR8 + (7 * 8), r.R15);
        Put64(OffRip, r.Rip);
        if (!fp)
        {
            return;
        }
        // The first 512 bytes of the Linux xsave image are an FXSAVE image.
        Span<byte> state = c.FloatingPointData().Bytes;
        if (state.Length >= 512)
        {
            state[..512].CopyTo(b[OffFlt..]);
            Put32(OffMxCsr, BinaryPrimitives.ReadUInt32LittleEndian(state[24..]));
        }
        LoadXState(state);
    }

    public override void StoreTo(IArchContext ac)
    {
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ((Amd64Context)ac).StateData().Regs;
        r.Eflags = U32(OffEFlags);
        r.Rax = U64(OffRax);
        r.Rcx = U64(OffRcx);
        r.Rdx = U64(OffRdx);
        r.Rbx = U64(OffRbx);
        r.Rsp = U64(OffRsp);
        r.Rbp = U64(OffRbp);
        r.Rsi = U64(OffRsi);
        r.Rdi = U64(OffRdi);
        r.R8 = U64(OffR8 + (0 * 8));
        r.R9 = U64(OffR8 + (1 * 8));
        r.R10 = U64(OffR8 + (2 * 8));
        r.R11 = U64(OffR8 + (3 * 8));
        r.R12 = U64(OffR8 + (4 * 8));
        r.R13 = U64(OffR8 + (5 * 8));
        r.R14 = U64(OffR8 + (6 * 8));
        r.R15 = U64(OffR8 + (7 * 8));
        r.Rip = U64(OffRip);
    }

    public override void StoreFP(IArchContext ac)
    {
        Span<byte> state = ((Amd64Context)ac).FloatingPointData().Bytes;
        if (state.Length >= 512)
        {
            Buf.Slice(OffFlt, 512).CopyTo(state);
        }
        XState.MarkLegacyState(state);
        StoreXState(state);
    }

    /// <summary>The FNV-1a hash of EFlags through R15 (Go: registerSum).</summary>
    public ulong RegisterSum()
    {
        ulong h = 14695981039346656037UL;
        foreach (byte v in Buf[OffEFlags..OffRip])
        {
            h ^= v;
            h *= 1099511628211UL;
        }
        return h;
    }
}

/// <summary>A Windows ARM64_NT_CONTEXT record (Go: hostctx_xplat_arm64.go).</summary>
public sealed class HostContextArm64 : HostContext
{
    public const int Size = 912;
    public const int OffFlags = 0;
    public const int OffCpsr = 4;
    public const int OffX = 8;
    public const int OffSP = 256;
    public const int OffPC = 264;
    public const int OffV = 272;
    public const int OffFpcr = 784;
    public const int OffFpsr = 788;

    public const uint CtxARM64 = 0x00400000;
    public const uint FlagControl = CtxARM64 | 0x1;
    public const uint FlagInteger = CtxARM64 | 0x2;
    public const uint FlagFloat = CtxARM64 | 0x4;
    public const uint FlagX18 = CtxARM64 | 0x10;
    public const uint FlagGuestAll = FlagControl | FlagInteger | FlagFloat | FlagX18;

    /// <summary>The software single-step bit of PSTATE.</summary>
    public const uint PstateSS = 1 << 21;

    /// <summary>The condition flags of PSTATE.</summary>
    public const uint PstateNZCV = 0xf0000000;

    public HostContextArm64()
        : base(Size)
    {
    }

    public override int FlagsOffset => OffFlags;

    public override uint ControlFlags => FlagControl;

    public override uint GuestFlags() => FlagGuestAll;

    public override uint GprFlags() => FlagControl | FlagInteger | FlagX18;

    public override uint FpFlags() => FlagFloat;

    public override ulong PC() => U64(OffPC);

    public override void SetPC(ulong v) => Put64(OffPC, v);

    public override ulong SP() => U64(OffSP);

    public override void SetSP(ulong v) => Put64(OffSP, v);

    /// <summary>General register n (0 to 30) (Go: reg).</summary>
    public ulong Reg(int n) => U64(OffX + (8 * n));

    /// <summary>Sets general register n (0 to 30) (Go: setReg).</summary>
    public void SetReg(int n, ulong v) => Put64(OffX + (8 * n), v);

    public override void SetSingleStep(bool on)
    {
        uint v = U32(OffCpsr);
        v = on ? v | PstateSS : v & ~PstateSS;
        Put32(OffCpsr, v);
    }

    /// <summary>Copies V0 to V31, FPSR, and FPCR of ac into vec (Go: copyFPFromArch).</summary>
    public static bool CopyFPFromArch(Span<byte> vec, Arm64Context ac, out uint fpsr, out uint fpcr)
    {
        Span<byte> state = ac.FloatingPointData().Bytes;
        if (state.Length < Arch.Arch.FPSIMDOffV + (32 * 16))
        {
            fpsr = fpcr = 0;
            return false;
        }
        state.Slice(Arch.Arch.FPSIMDOffV, 32 * 16).CopyTo(vec);
        fpsr = BinaryPrimitives.ReadUInt32LittleEndian(state[Arch.Arch.FPSIMDOffFPSR..]);
        fpcr = BinaryPrimitives.ReadUInt32LittleEndian(state[Arch.Arch.FPSIMDOffFPCR..]);
        return true;
    }

    /// <summary>Copies V0 to V31, FPSR, and FPCR into ac from vec (Go: copyFPToArch).</summary>
    public static void CopyFPToArch(Arm64Context ac, ReadOnlySpan<byte> vec, uint fpsr, uint fpcr)
    {
        Span<byte> state = ac.FloatingPointData().Bytes;
        if (state.Length < Arch.Arch.FPSIMDOffV + (32 * 16))
        {
            return;
        }
        vec[..(32 * 16)].CopyTo(state[Arch.Arch.FPSIMDOffV..]);
        BinaryPrimitives.WriteUInt32LittleEndian(state[Arch.Arch.FPSIMDOffFPSR..], fpsr);
        BinaryPrimitives.WriteUInt32LittleEndian(state[Arch.Arch.FPSIMDOffFPCR..], fpcr);
    }

    public override void LoadFrom(IArchContext ac, bool fp)
    {
        var c = (Arm64Context)ac;
        ref Gvx.Sentry.Arch.Arm64.Registers regs = ref c.StateData().Regs;
        SetFlags(fp ? GuestFlags() : GprFlags());
        Put32(OffCpsr, (uint)(regs.Pstate & PstateNZCV));
        for (int i = 0; i < 31; i++)
        {
            Put64(OffX + (8 * i), regs.Regs[i]);
        }
        Put64(OffSP, regs.Sp);
        Put64(OffPC, regs.Pc);
        if (!fp)
        {
            return;
        }
        if (CopyFPFromArch(Buf.Slice(OffV, 32 * 16), c, out uint fpsr, out uint fpcr))
        {
            Put32(OffFpsr, fpsr);
            Put32(OffFpcr, fpcr);
        }
    }

    public override void StoreTo(IArchContext ac)
    {
        ref Gvx.Sentry.Arch.Arm64.Registers regs = ref ((Arm64Context)ac).StateData().Regs;
        for (int i = 0; i < 31; i++)
        {
            regs.Regs[i] = U64(OffX + (8 * i));
        }
        regs.Sp = U64(OffSP);
        regs.Pc = U64(OffPC);
        regs.Pstate = (regs.Pstate & ~(ulong)PstateNZCV) | (U32(OffCpsr) & PstateNZCV);
    }

    public override void StoreFP(IArchContext ac) =>
        CopyFPToArch((Arm64Context)ac, Buf.Slice(OffV, 32 * 16), U32(OffFpsr), U32(OffFpcr));
}
