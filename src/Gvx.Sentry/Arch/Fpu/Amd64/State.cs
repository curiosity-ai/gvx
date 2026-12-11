// Port of pkg/sentry/arch/fpu/fpu.go (State), fpu_amd64.go, and
// fpu_amd64_unsafe.go for amd64 guests.

using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Io;
using static Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sentry.Arch.Fpu.Amd64;

/// <summary>
/// Equivalent to struct _fpx_sw_bytes, the data Linux stores in bytes 464:511
/// of the fxsave or xsave frame (Go <c>fpu.FPSoftwareFrame</c>).
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 48)]
public struct FPSoftwareFrame
{
    [FieldOffset(0)] public uint Magic1;
    [FieldOffset(4)] public uint ExtendedSize;
    [FieldOffset(8)] public ulong Xfeatures;
    [FieldOffset(16)] public uint XstateSize;
    [FieldOffset(20)] public Gvx.Abi.Array7<uint> Padding;
}

/// <summary>
/// The x86 floating point state: an fxsave or xsave area followed by room for
/// FP_XSTATE_MAGIC2 (Go <c>fpu.State</c>, a byte slice). Copies share the
/// buffer, as Go slices do. The buffer may be longer than <see cref="Length"/>;
/// the extra bytes are the Go slice capacity.
/// </summary>
/// <remarks>
/// Go aligns the buffer to the XSAVE alignment so assembly can use it in
/// place. Managed arrays move, so a platform that runs XSAVE must copy
/// through aligned native memory (see docs/port/divergences.md).
/// </remarks>
public readonly struct State
{
    private readonly byte[]? _buf;
    private readonly int _len;

    /// <summary>Wraps the first len bytes of buf.</summary>
    public State(byte[] buf, int len)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan((uint)len, (uint)buf.Length, nameof(len));
        _buf = buf;
        _len = len;
    }

    /// <summary>Wraps all of buf.</summary>
    public State(byte[] buf)
        : this(buf, buf.Length)
    {
    }

    /// <summary>The state length (Go <c>len(s)</c>).</summary>
    public int Length => _len;

    /// <summary>Reports whether the state has no buffer (Go nil slice).</summary>
    public bool IsNil => _buf is null;

    /// <summary>The state bytes, FP_XSTATE_MAGIC2 slot included.</summary>
    public Span<byte> Bytes => _buf.AsSpan(0, _len);

    /// <summary>The whole buffer, up to the Go slice capacity.</summary>
    public Span<byte> CapacityBytes => _buf;

    /// <summary>The buffer itself, for a checkpoint model that the save drops before the task runs again.</summary>
    internal byte[]? Buffer => _buf;

    /// <summary>Returns a state over the first len bytes of the same buffer (Go <c>s[:len]</c>).</summary>
    public State WithLength(int len) => new(_buf!, len);

    /// <summary>The fpu state without FP_XSTATE_MAGIC2.</summary>
    public Span<byte> Slice() => _buf.AsSpan(0, _len - Fpu.FP_XSTATE_MAGIC2_SIZE);

    /// <summary>Returns a reference to the first byte (Go <c>BytePointer</c>).</summary>
    public ref byte BytePointer() => ref _buf![0];

    /// <summary>Returns an identical copy in a new host-sized buffer.</summary>
    public State Fork()
    {
        State n = Fpu.NewStateSlice();
        int c = Math.Min(n._len, _len);
        _buf.AsSpan(0, c).CopyTo(n._buf);
        return n;
    }

    /// <summary>Resets the state to the initial FPU state.</summary>
    public void Reset()
    {
        Span<byte> f = Bytes;
        _ = f[0]; // Go indexes &f[0] and panics on an empty state.
        f.Clear();
        Fpu.InitX86FPState(f);
    }

    /// <summary>Sets the MXCSR control and status register.</summary>
    public void SetMXCSR(uint mxcsr) => BinaryPrimitives.WriteUInt32LittleEndian(Bytes[Fpu.MxcsrOffset..], mxcsr);

    /// <summary>Returns the MXCSR control and status register.</summary>
    public uint GetMXCSR() => BinaryPrimitives.ReadUInt32LittleEndian(Bytes[Fpu.MxcsrOffset..]);

    /// <summary>Implements PTRACE_GETFPREGS: writes the 512-byte FXSAVE area to dst.</summary>
    public Errno PtraceGetFPRegs(IWriter dst, int maxlen, out int n)
    {
        if (maxlen < Fpu.PtraceFPRegsSize)
        {
            n = 0;
            return Errno.EFAULT;
        }
        return dst.Write(Bytes[..Fpu.PtraceFPRegsSize], out n);
    }

    /// <summary>Implements PTRACE_SETFPREGS: reads the 512-byte FXSAVE area from src.</summary>
    public Errno PtraceSetFPRegs(IReader src, int maxlen, out int n)
    {
        n = 0;
        if (maxlen < Fpu.PtraceFPRegsSize)
        {
            return Errno.EFAULT;
        }
        Span<byte> f = stackalloc byte[Fpu.PtraceFPRegsSize];
        f.Clear();
        Errno err = GoIo.ReadFull(src, f, out int nr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Force reserved bits in MXCSR to 0. This is consistent with Linux.
        Fpu.SanitizeMXCSR(f);
        // This only copies the beginning of the FP state, the FXSAVE area.
        f[..Math.Min(f.Length, _len)].CopyTo(Bytes);
        n = nr;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Implements ptrace(PTRACE_GETREGSET, NT_X86_XSTATE): writes the subset
    /// of the state that the application's XSAVE area holds, at most maxlen
    /// bytes, with the XCR0 mask at byte 464 as Linux and GDB expect.
    /// </summary>
    public Errno PtraceGetXstateRegs(IWriter dst, int maxlen, FeatureSet featureSet, out int n)
    {
        int ess = (int)featureSet.ExtendedStateSize().Size;
        byte[] rented = ArrayPool<byte>.Shared.Rent(ess);
        try
        {
            Span<byte> f = rented.AsSpan(0, ess);
            f.Clear();
            Bytes[..Math.Min(_len, ess)].CopyTo(f);
            BinaryPrimitives.WriteUInt64LittleEndian(f[Fpu.UserXstateXCR0Offset..], featureSet.ValidXCR0Mask());
            if (f.Length > maxlen)
            {
                f = f[..maxlen];
            }
            return dst.Write(f, out n);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Implements ptrace(PTRACE_SETREGSET, NT_X86_XSTATE): reads at most
    /// maxlen bytes, capped at the application's XSAVE area size, then
    /// sanitizes the state. maxlen must be at least 576.
    /// </summary>
    public Errno PtraceSetXstateRegs(IReader src, int maxlen, FeatureSet featureSet, out int n)
    {
        n = 0;
        if (maxlen < Fpu.MinXstateBytes)
        {
            return Errno.EFAULT;
        }
        int ess = (int)featureSet.ExtendedStateSize().Size;
        if (maxlen > ess)
        {
            maxlen = ess;
        }
        byte[] rented = ArrayPool<byte>.Shared.Rent(maxlen);
        try
        {
            Span<byte> f = rented.AsSpan(0, maxlen);
            f.Clear();
            Errno err = GoIo.ReadFull(src, f, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            n = Math.Min(_len, maxlen);
            f[..n].CopyTo(Bytes);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
        _ = SanitizeUser(featureSet);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Mutates the state so that restoring it is safe: clears reserved MXCSR
    /// bits, XSTATE_BV bits that neither the feature set nor the sentry
    /// allows, XCOMP_BV, and the reserved XSAVE header bytes. Returns an
    /// error when the state uses features the sentry does not support.
    /// </summary>
    public Exception? SanitizeUser(FeatureSet featureSet)
    {
        Exception? err = null;
        Span<byte> f = Bytes;

        // Force reserved bits in MXCSR to 0. This is consistent with Linux.
        Fpu.SanitizeMXCSR(f);

        if (f.Length >= Fpu.MinXstateBytes)
        {
            // Users can't enable more XCR0 bits than the sentry and the CPU support.
            ulong xstateBV = BinaryPrimitives.ReadUInt64LittleEndian(f[Fpu.XstateBVOffset..]) & ~Fpu.IgnoredXFeatureStates;
            ulong allowedMask = featureSet.ValidXCR0Mask() & Fpu.SupportedXFeatureStates;
            ulong disallowed = xstateBV & ~allowedMask;
            if (disallowed != 0)
            {
                // Features hidden from the app feature set for cross-CPU
                // migration but supported by the sentry and the CPU only
                // warn; the app may no longer migrate, but keeps running.
                ulong supportedMask = Fpu.Host.ValidXCR0Mask & Fpu.SupportedXFeatureStates;
                ulong unsupported = xstateBV & ~supportedMask;
                if (unsupported == 0)
                {
                    Fpu.WarnDisallowedXFeature(disallowed);
                    xstateBV &= supportedMask;
                }
                else
                {
                    err = Fpu.XFeaturesError(disallowed, unsupported);
                    xstateBV &= allowedMask;
                }
            }
            BinaryPrimitives.WriteUInt64LittleEndian(f[Fpu.XstateBVOffset..], xstateBV);
            // Force XCOMP_BV and reserved bytes in the XSAVE header to 0.
            f.Slice(Fpu.XsaveHeaderZeroedOffset, Fpu.XsaveHeaderZeroedBytes).Clear();
        }
        return err;
    }

    /// <summary>
    /// Prepares the software reserved part of the fxsave layout and writes
    /// FP_XSTATE_MAGIC2, for state that the host restores with rt_sigreturn
    /// (Linux save_xstate_epilog).
    /// </summary>
    public void PrepForHostSigframe()
    {
        Span<byte> s = Bytes;
        // Go writes the four fields through a pointer; Padding keeps its bytes.
        BinaryPrimitives.WriteUInt32LittleEndian(s[Fpu.FP_SW_FRAME_OFFSET..], Fpu.FP_XSTATE_MAGIC1);
        BinaryPrimitives.WriteUInt32LittleEndian(s[(Fpu.FP_SW_FRAME_OFFSET + 4)..], (uint)Fpu.HostFPSize + Fpu.FP_XSTATE_MAGIC2_SIZE);
        BinaryPrimitives.WriteUInt64LittleEndian(s[(Fpu.FP_SW_FRAME_OFFSET + 8)..], Fpu.XFEATURE_MASK_FPSSE | Fpu.HostXCR0Mask);
        BinaryPrimitives.WriteUInt32LittleEndian(s[(Fpu.FP_SW_FRAME_OFFSET + 16)..], (uint)Fpu.HostFPSize);
        if (!Fpu.HostUseXsave)
        {
            return;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(s[(int)Fpu.HostFPSize..], Fpu.FP_XSTATE_MAGIC2);
    }

    /// <summary>
    /// Converts loaded state to the format of the current processor: copies
    /// it into a new host-sized buffer and checks that it uses no feature the
    /// host lacks (Go <c>AfterLoad</c>, which replaces *s).
    /// </summary>
    /// <remarks>Go also runs XRSTOR on the result (safecopy.CheckXstate); the port cannot.</remarks>
    public static void AfterLoad(ref State s)
    {
        Span<byte> old = s.Slice();

        s = Fpu.NewState();

        ulong supportedBV = Fpu.FxsaveBV;
        Fpu.HostParams host = Fpu.Host;
        if (host.UseXsave)
        {
            supportedBV = host.ValidXCR0Mask & Fpu.SupportedXFeatureStates;
        }

        ulong savedBV = Fpu.FxsaveBV;
        if (old.Length >= Fpu.XstateBVOffset + 8)
        {
            savedBV = BinaryPrimitives.ReadUInt64LittleEndian(old[Fpu.XstateBVOffset..]);
        }

        // Supported features must be a superset of saved features.
        if ((savedBV & ~(supportedBV | Fpu.IgnoredXFeatureStates)) != 0)
        {
            throw new ErrLoadingState(supportedBV, savedBV);
        }
        // Clear ignored features, or XRSTOR could fault on a CPU without them.
        if ((savedBV & Fpu.IgnoredXFeatureStates) != 0)
        {
            savedBV &= ~Fpu.IgnoredXFeatureStates;
            BinaryPrimitives.WriteUInt64LittleEndian(old[Fpu.XstateBVOffset..], savedBV);
        }

        old[..Math.Min(old.Length, s._len)].CopyTo(s.Bytes);

        uint before = s.GetMXCSR();
        Fpu.SanitizeMXCSR(s.Bytes);
        uint after = s.GetMXCSR();
        if (before != after)
        {
            throw new InvalidOperationException($"incompatible mxcsr value: {before:x} ({after:x})");
        }
    }
}

/// <summary>Package-level members of pkg/sentry/arch/fpu for amd64.</summary>
public static class Fpu
{
    /// <summary>The value of FPSoftwareFrame.Magic1.</summary>
    public const uint FP_XSTATE_MAGIC1 = 0x46505853;

    /// <summary>The offset of FPSoftwareFrame in the fxsave or xsave area.</summary>
    public const int FP_SW_FRAME_OFFSET = 464;

    /// <summary>The value Linux writes after the xsave area in a signal frame.</summary>
    public const uint FP_XSTATE_MAGIC2 = 0x46505845;

    /// <summary>The size of FP_XSTATE_MAGIC2.</summary>
    public const int FP_XSTATE_MAGIC2_SIZE = 4;

    /// <summary>The xsave features that signal frame fpstate always enables.</summary>
    public const ulong XFEATURE_MASK_FPSSE = XSAVEFeatureX87 | XSAVEFeatureSSE;

    /// <summary>The size of the FXSAVE area.</summary>
    public const int FXSAVE_AREA_SIZE = 512;

    /// <summary>Every xfeature the sentry supports.</summary>
    public const ulong SupportedXFeatureStates = XSAVEFeatureX87 | XSAVEFeatureSSE | XSAVEFeatureAVX |
        XSAVEFeatureAVX512op | XSAVEFeatureAVX512zmm0 | XSAVEFeatureAVX512zmm16;

    /// <summary>Xfeatures that may be present in a buffer but are skipped on restore.</summary>
    internal const ulong IgnoredXFeatureStates = XSAVEFeatureBNDREGS | XSAVEFeatureBNDCSR | XSAVEFeaturePKRU;

    /// <summary>The XSTATE_BV equivalent of FXSAVE, which saves x87 and SSE state.</summary>
    internal const ulong FxsaveBV = XSAVEFeatureX87 | XSAVEFeatureSSE;

    internal const int PtraceFPRegsSize = 512;
    internal const int MxcsrOffset = 24;
    internal const int MxcsrMaskOffset = 28;
    internal const int MinXstateBytes = 512 + 64;
    internal const int UserXstateXCR0Offset = 464;
    internal const int XstateBVOffset = 512;
    internal const int XcompBVOffset = 520;
    internal const int XsaveHeaderZeroedOffset = 512 + 8;
    internal const int XsaveHeaderZeroedBytes = 64 - 8;

    private const ushort FcwDefault = 0x037f;
    private const uint MxcsrDefault = 0x1f80;

    private static readonly Lock s_initLock = new();
    private static bool s_hostInit;
    private static ulong s_hostXCR0Mask;
    private static ulong s_hostFPSize;
    private static bool s_hostUseXsave;
    private static int s_warnedDisallowed;

    private static uint s_mxcsrMask;
    private static bool s_newStateInit;
    private static bool s_newStateUseXsave;
    private static int s_newStateCap;
    private static int s_newStateLen;

    private static HostParams? s_hostParams;
    private static HostParams? s_pinnedParams;

    /// <summary>
    /// The host values the floating point state depends on: whether the
    /// host saves with XSAVE, the XSAVE area size with and without the AMX
    /// tile data, the valid XCR0 bits, and the MXCSR_MASK that FXSAVE
    /// reports. Go reads them from cpuid.HostFeatureSet and the CPU.
    /// </summary>
    internal readonly record struct HostParams(bool UseXsave, ulong MaxSize, ulong AMXSize, ulong ValidXCR0Mask, uint MxcsrMask)
    {
        /// <summary>The parameters of a feature set (the host's in production).</summary>
        public static HostParams Of(FeatureSet fs) =>
            new(fs.UseXsave(), fs.ExtendedStateSize().Size, fs.AMXExtendedStateSize(), fs.ValidXCR0Mask(), HostMxcsrMask(fs));
    }

    /// <summary>The parameters in effect: the pinned ones, or the host's.</summary>
    internal static HostParams Host
    {
        get
        {
            lock (s_initLock)
            {
                return s_pinnedParams ?? (s_hostParams ??= HostParams.Of(HostFeatureSet()));
            }
        }
    }

    /// <summary>
    /// Makes the floating point state behave as on a host with parameters
    /// p (null restores the real host), for tests that replay checkpoints
    /// recorded on another CPU. Every state made afterwards uses p; callers
    /// must hold off other users of the floating point state meanwhile.
    /// </summary>
    internal static void PinHostForTest(HostParams? p)
    {
        bool reinit;
        lock (s_initLock)
        {
            s_pinnedParams = p;
            // InitHostState runs only when a platform asks for it; redo it
            // only if it ran, so the values PrepForHostSigframe reads follow p.
            reinit = s_hostInit;
            s_hostInit = false;
            Volatile.Write(ref s_newStateInit, false);
        }
        if (reinit)
        {
            InitHostState();
        }
    }

    internal static ulong HostXCR0Mask => s_hostXCR0Mask;

    internal static ulong HostFPSize => s_hostFPSize;

    internal static bool HostUseXsave => s_hostUseXsave;

    /// <summary>Initializes the host parameters that PrepForHostSigframe uses.</summary>
    public static void InitHostState()
    {
        lock (s_initLock)
        {
            if (s_hostInit)
            {
                return;
            }
            HostParams p = Host;
            s_hostXCR0Mask = p.ValidXCR0Mask;
            s_hostUseXsave = p.UseXsave;
            s_hostFPSize = p.MaxSize - p.AMXSize;
            s_hostInit = true;
        }
    }

    /// <summary>
    /// Returns an initialized floating point state large enough for every
    /// state component the host supports, AMX excepted.
    /// </summary>
    public static State NewState()
    {
        State f = NewStateSlice();
        InitX86FPState(f.Bytes);
        return f;
    }

    /// <summary>Go <c>newX86FPStateSlice</c>: a zeroed state of the host size.</summary>
    internal static State NewStateSlice()
    {
        EnsureNewStateParams();
        return new State(new byte[s_newStateCap], s_newStateLen);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void EnsureNewStateParams()
    {
        if (Volatile.Read(ref s_newStateInit))
        {
            return;
        }
        lock (s_initLock)
        {
            if (s_newStateInit)
            {
                return;
            }
            HostParams p = Host;
            ulong maxsize = p.MaxSize;
            // ptrace assumes room for the AMX state, so the capacity covers it.
            ulong capacity = maxsize + FP_XSTATE_MAGIC2_SIZE;
            ulong size = maxsize - p.AMXSize;
            // The KVM platform uses a fixed 4096 bytes.
            if (capacity < 4096)
            {
                capacity = 4096;
            }
            s_newStateUseXsave = p.UseXsave;
            s_mxcsrMask = p.MxcsrMask;
            s_newStateCap = (int)capacity;
            s_newStateLen = (int)size + FP_XSTATE_MAGIC2_SIZE;
            Volatile.Write(ref s_newStateInit, true);
        }
    }

    /// <summary>
    /// The MXCSR_MASK that FXSAVE reports. Every x86-64 CPU supports DAZ, so
    /// bits 0 to 15 are writable; AMD CPUs with MisAlignSse add bit 17.
    /// </summary>
    internal static uint HostMxcsrMask(FeatureSet fs)
    {
        uint mask = 0xffff;
        if (fs.HasFeature(Feature.X86FeatureMISALIGNSSE))
        {
            mask |= 1u << 17;
        }
        return mask;
    }

    /// <summary>The MXCSR mask that SanitizeMXCSR applies.</summary>
    internal static uint MxcsrMask
    {
        get
        {
            EnsureNewStateParams();
            return s_mxcsrMask;
        }
    }

    /// <summary>
    /// Writes the state that Go's initX86FPState assembly produces into a
    /// zeroed area: FNINIT and LDMXCSR defaults, or XRSTOR from an all-init
    /// header followed by XSAVE. Both store FCW 0x037f, MXCSR 0x1f80, the
    /// host MXCSR_MASK, and zero elsewhere (XSTATE_BV stays 0).
    /// </summary>
    internal static void InitX86FPState(Span<byte> data)
    {
        EnsureNewStateParams();
        BinaryPrimitives.WriteUInt16LittleEndian(data, FcwDefault);
        BinaryPrimitives.WriteUInt32LittleEndian(data[MxcsrOffset..], MxcsrDefault);
        BinaryPrimitives.WriteUInt32LittleEndian(data[MxcsrMaskOffset..], s_mxcsrMask);
    }

    /// <summary>Clears the reserved bits of MXCSR in f.</summary>
    internal static void SanitizeMXCSR(Span<byte> f)
    {
        uint mxcsr = BinaryPrimitives.ReadUInt32LittleEndian(f[MxcsrOffset..]);
        mxcsr &= MxcsrMask;
        BinaryPrimitives.WriteUInt32LittleEndian(f[MxcsrOffset..], mxcsr);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void WarnDisallowedXFeature(ulong disallowed)
    {
        if (Interlocked.Exchange(ref s_warnedDisallowed, 1) == 0)
        {
            Log.Warningf($"Application using supported but disallowed xfeatures {ErrLoadingState.GoHex(disallowed)}");
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static Exception XFeaturesError(ulong disallowed, ulong unsupported) =>
        new InvalidOperationException($"xfeatures {ErrLoadingState.GoHex(disallowed)} disallowed, {ErrLoadingState.GoHex(unsupported)} unsupported");
}
