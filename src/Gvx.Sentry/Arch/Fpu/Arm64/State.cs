// Port of pkg/sentry/arch/fpu/fpu.go (State) and fpu_arm64.go for arm64
// guests.

namespace Gvx.Sentry.Arch.Fpu.Arm64;

/// <summary>
/// The aarch64 floating point state: the body of struct fpsimd_context
/// (Go <c>fpu.State</c>, a byte slice). Copies share the buffer, as Go
/// slices do.
/// </summary>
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

    /// <summary>The state bytes.</summary>
    public Span<byte> Bytes => _buf.AsSpan(0, _len);

    /// <summary>The whole buffer, up to the Go slice capacity.</summary>
    public Span<byte> CapacityBytes => _buf;

    /// <summary>The underlying buffer, for the state model.</summary>
    internal byte[]? Buffer => _buf;

    /// <summary>Returns a reference to the first byte (Go <c>BytePointer</c>).</summary>
    public ref byte BytePointer() => ref _buf![0];

    /// <summary>Returns an identical copy in a new buffer.</summary>
    public State Fork()
    {
        State n = Fpu.NewStateSlice();
        _buf.AsSpan(0, Math.Min(_len, n._len)).CopyTo(n._buf);
        return n;
    }
}

/// <summary>Package-level members of pkg/sentry/arch/fpu for arm64.</summary>
public static class Fpu
{
    /// <summary>The magic number of fpsimd_context.</summary>
    internal const uint FpsimdMagic = 0x46508001;

    /// <summary>The size of fpsimd_context.</summary>
    internal const int FpsimdContextSize = 0x210;

    /// <summary>
    /// Returns an initialized floating point state. Linux fpsimd_flush_thread
    /// sets FPCR to round-to-nearest, which is zero, so the state is all zero.
    /// </summary>
    public static State NewState() => NewStateSlice();

    /// <summary>Go <c>newAarch64FPStateSlice</c>: 0x210 bytes of a 4096-byte buffer.</summary>
    internal static State NewStateSlice() => new(new byte[4096], FpsimdContextSize);
}
