// Port of pkg/abi/linux/signal.go (methods).

using System.Buffers.Binary;

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>Returns a set with the given signals.</summary>
    public static SignalSet MakeSignalSet(params ReadOnlySpan<Signal> sigs)
    {
        ulong ret = 0;
        foreach (var s in sigs)
        {
            ret |= Bits.MaskOf<ulong>(s.Index());
        }
        return new(ret);
    }

    /// <summary>Returns a set with one signal.</summary>
    public static SignalSet SignalSetOf(Signal sig) => new(Bits.MaskOf<ulong>(sig.Index()));

    /// <summary>Enumerates the signals in mask, lowest first.</summary>
    public static SignalEnumerator ForEachSignal(SignalSet mask) => new(mask.Value);
}

/// <summary>Enumerates the signals in a <see cref="SignalSet"/>.</summary>
public ref struct SignalEnumerator(ulong mask)
{
    private Bits.SetBitEnumerator _bits = new(mask);

    /// <summary>The current signal.</summary>
    public readonly Signal Current => new(_bits.Current + 1);

    /// <summary>Returns this enumerator.</summary>
    public readonly SignalEnumerator GetEnumerator() => this;

    /// <summary>Advances to the next signal.</summary>
    public bool MoveNext() => _bits.MoveNext();
}

public readonly partial record struct Signal
{
    /// <summary>Reports whether the signal is in [1, SignalMaximum].</summary>
    public bool IsValid() => Value > 0 && Value <= Linux.SignalMaximum;

    /// <summary>Reports whether the signal is a standard signal. Assumes it is valid.</summary>
    public bool IsStandard() => Value <= Linux.LastStdSignal;

    /// <summary>Reports whether the signal is a realtime signal. Assumes it is valid.</summary>
    public bool IsRealtime() => Value >= Linux.FirstRTSignal;

    /// <summary>Returns the bit index of the signal in a SignalSet.</summary>
    public int Index() => (int)(Value - 1);
}

public partial struct SignalStack
{
    /// <summary>Reports whether sp is inside the stack, exclusive of the base.</summary>
    public readonly bool Contains(Gvx.Addr sp) => Addr < sp.Value && sp.Value <= Addr + Size;

    /// <summary>Returns the stack top.</summary>
    public readonly Gvx.Addr Top() => new(Addr + Size);

    /// <summary>Reports whether the stack is enabled.</summary>
    public readonly bool IsEnabled() => (Flags & Linux.SS_DISABLE) == 0;
}

public partial struct SignalInfo
{
    private readonly uint U32(int off) => BinaryPrimitives.ReadUInt32LittleEndian(((ReadOnlySpan<byte>)Fields)[off..]);

    private readonly ulong U64(int off) => BinaryPrimitives.ReadUInt64LittleEndian(((ReadOnlySpan<byte>)Fields)[off..]);

    private void SetU32(int off, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(((Span<byte>)Fields)[off..], v);

    private void SetU64(int off, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(((Span<byte>)Fields)[off..], v);

    /// <summary>Masks the code for user space, as the kernel does.</summary>
    public void FixSignalCodeForUser()
    {
        if (Code > 0)
        {
            Code &= 0x0000ffff;
        }
    }

    /// <summary>The si_pid field.</summary>
    public readonly int PID() => (int)U32(0);

    /// <summary>Sets the si_pid field.</summary>
    public void SetPID(int val) => SetU32(0, (uint)val);

    /// <summary>The si_uid field.</summary>
    public readonly int UID() => (int)U32(4);

    /// <summary>Sets the si_uid field.</summary>
    public void SetUID(int val) => SetU32(4, (uint)val);

    /// <summary>The si_ptr or si_int field.</summary>
    public readonly ulong Sigval() => U64(8);

    /// <summary>Sets the si_ptr or si_int field.</summary>
    public void SetSigval(ulong val) => SetU64(8, val);

    /// <summary>The si_timerid field.</summary>
    public readonly TimerID TimerID() => new((int)U32(0));

    /// <summary>Sets the si_timerid field.</summary>
    public void SetTimerID(TimerID val) => SetU32(0, (uint)val.Value);

    /// <summary>The si_overrun field.</summary>
    public readonly int Overrun() => (int)U32(4);

    /// <summary>Sets the si_overrun field.</summary>
    public void SetOverrun(int val) => SetU32(4, (uint)val);

    /// <summary>The si_addr field.</summary>
    public readonly ulong Addr() => U64(0);

    /// <summary>Sets the si_addr field.</summary>
    public void SetAddr(ulong val) => SetU64(0, val);

    /// <summary>The si_status field.</summary>
    public readonly int Status() => (int)U32(8);

    /// <summary>Sets the si_status field.</summary>
    public void SetStatus(int val) => SetU32(8, (uint)val);

    /// <summary>The si_call_addr field.</summary>
    public readonly ulong CallAddr() => U64(0);

    /// <summary>Sets the si_call_addr field.</summary>
    public void SetCallAddr(ulong val) => SetU64(0, val);

    /// <summary>The si_syscall field.</summary>
    public readonly int Syscall() => (int)U32(8);

    /// <summary>Sets the si_syscall field.</summary>
    public void SetSyscall(int val) => SetU32(8, (uint)val);

    /// <summary>The si_arch field.</summary>
    public readonly uint Arch() => U32(12);

    /// <summary>Sets the si_arch field.</summary>
    public void SetArch(uint val) => SetU32(12, val);

    /// <summary>The si_band field.</summary>
    public readonly long Band() => (long)U64(0);

    /// <summary>Sets the si_band field.</summary>
    public void SetBand(long val) => SetU64(0, (ulong)val);

    /// <summary>The si_fd field.</summary>
    public readonly uint FD() => U32(8);

    /// <summary>Sets the si_fd field.</summary>
    public void SetFD(uint val) => SetU32(8, val);
}
