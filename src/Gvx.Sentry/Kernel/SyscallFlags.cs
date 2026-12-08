// Port of the feature-enable parts of pkg/sentry/kernel/syscalls.go: the
// per-syscall enable bits (SyscallFlagsTable), the Stracer interface, and
// the seccheck syscall point callback types.

using Google.Protobuf;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using SeccheckState = Gvx.Sentry.Seccheck.State;

namespace Gvx.Sentry.Kernel;

/// <summary>The enable bits of <see cref="SyscallFlagsTable"/> (Go: the syscallPresent iota block).</summary>
public static class SyscallFlags
{
    // syscallPresent marks a syscall that is not missing. Used only inside
    // SyscallFlagsTable.
    internal const uint SyscallPresent = 1 << 0;

    /// <summary>Enables syscall log tracing (Go: StraceEnableLog).</summary>
    public const uint StraceEnableLog = 1 << 1;

    /// <summary>Enables syscall event tracing (Go: StraceEnableEvent).</summary>
    public const uint StraceEnableEvent = 1 << 2;

    /// <summary>Enables the external hook before syscall execution (Go: ExternalBeforeEnable).</summary>
    public const uint ExternalBeforeEnable = 1 << 3;

    /// <summary>Enables the external hook after syscall execution (Go: ExternalAfterEnable).</summary>
    public const uint ExternalAfterEnable = 1 << 4;

    /// <summary>A schematized enter seccheck event (Go: SecCheckEnter).</summary>
    public const uint SecCheckEnter = 1 << 5;

    /// <summary>A schematized exit seccheck event (Go: SecCheckExit).</summary>
    public const uint SecCheckExit = 1 << 6;

    /// <summary>A raw enter seccheck event (Go: SecCheckRawEnter).</summary>
    public const uint SecCheckRawEnter = 1 << 7;

    /// <summary>A raw exit seccheck event (Go: SecCheckRawExit).</summary>
    public const uint SecCheckRawExit = 1 << 8;

    /// <summary>Both strace bits (Go: StraceEnableBits).</summary>
    public const uint StraceEnableBits = StraceEnableLog | StraceEnableEvent;
}

/// <summary>
/// Traces the syscalls of a table (Go: Stracer). SyscallEnter returns private
/// data that the matching SyscallExit receives.
/// </summary>
public interface IStracer
{
    /// <summary>Called on syscall entry with the table's enable bits.</summary>
    object? SyscallEnter(Task t, ulong sysno, in SyscallArguments args, uint flags);

    /// <summary>Called on syscall exit.</summary>
    void SyscallExit(object? context, Task t, ulong sysno, ulong rval, Errno err);
}

/// <summary>The syscall details a seccheck point callback sees (Go: SyscallInfo).</summary>
public struct SyscallInfo
{
    public bool Exit;
    public ulong Sysno;
    public SyscallArguments Args;
    public ulong Rval;
    public int Errno;
}

/// <summary>
/// Converts syscall arguments to a proto for seccheck sinks (Go:
/// SyscallToProto).
/// </summary>
public delegate IMessage SyscallToProto(Task t, FieldSet fields, ContextData? ctxData, in SyscallInfo info, out MessageType msgType);

/// <summary>
/// The enable bits of each syscall of a table (Go: SyscallFlagsTable).
/// Missing syscalls keep the value of the missing entry, so
/// <see cref="Word"/> needs no extra branch.
/// </summary>
public sealed class SyscallFlagsTable : ISyscallFlagListener
{
    private const ulong MaxSyscallNum = SyscallFilter.MaxSyscallNum;

    // Protects writes. Reads are atomic loads; stores happen with it held.
    private readonly Lock _mu = new();

    private readonly uint[] _enable = new uint[MaxSyscallNum + 1];

    private uint _missingEnable;

    private bool _listening;

    // Go: init. Go registers a listener on every call; the port registers
    // once, because tests initialize a table more than once.
    internal void Init(Dictionary<ulong, Syscall> table)
    {
        lock (_mu)
        {
            foreach (ulong num in table.Keys)
            {
                Volatile.Write(ref _enable[num], SyscallFlags.SyscallPresent);
            }
        }
        if (!_listening)
        {
            _listening = true;
            Seccheck.Seccheck.Global.AddSyscallFlagListener(this);
        }
        UpdateSecCheck(Seccheck.Seccheck.Global);
    }

    /// <summary>Recomputes the seccheck bits of every present syscall (Go: UpdateSecCheck).</summary>
    public void UpdateSecCheck(SeccheckState state)
    {
        lock (_mu)
        {
            for (ulong sysno = 0; sysno <= MaxSyscallNum; sysno++)
            {
                uint oldFlags = Volatile.Read(ref _enable[sysno]);
                if ((oldFlags & SyscallFlags.SyscallPresent) == 0)
                {
                    continue;
                }
                uint flags = oldFlags;
                flags = Set(flags, SyscallFlags.SecCheckEnter, state.SyscallEnabled(SyscallType.Enter, sysno));
                flags = Set(flags, SyscallFlags.SecCheckExit, state.SyscallEnabled(SyscallType.Exit, sysno));
                flags = Set(flags, SyscallFlags.SecCheckRawEnter, state.SyscallEnabled(SyscallType.RawEnter, sysno));
                flags = Set(flags, SyscallFlags.SecCheckRawExit, state.SyscallEnabled(SyscallType.RawExit, sysno));
                if (flags != oldFlags)
                {
                    Volatile.Write(ref _enable[sysno], flags);
                }
            }
        }
    }

    private static uint Set(uint flags, uint bit, bool on) => on ? flags | bit : flags & ~bit;

    /// <summary>The enable bits of sysno (Go: Word).</summary>
    public uint Word(ulong sysno) =>
        sysno <= MaxSyscallNum ? Volatile.Read(ref _enable[sysno]) : Volatile.Read(ref _missingEnable);

    /// <summary>
    /// Sets bit for the syscalls in s and clears it for the others; missing
    /// syscalls get missingEnable (Go: Enable). A null set clears every
    /// present syscall.
    /// </summary>
    public void Enable(uint bit, IReadOnlySet<ulong>? s, bool missingEnable)
    {
        lock (_mu)
        {
            uint missingVal = Set(Volatile.Read(ref _missingEnable), bit, missingEnable);
            Volatile.Write(ref _missingEnable, missingVal);
            for (ulong num = 0; num < (ulong)_enable.Length; num++)
            {
                uint val = Volatile.Read(ref _enable[num]);
                if ((val & SyscallFlags.SyscallPresent) == 0)
                {
                    Volatile.Write(ref _enable[num], missingVal);
                    continue;
                }
                Volatile.Write(ref _enable[num], Set(val, bit, s is not null && s.Contains(num)));
            }
        }
    }

    /// <summary>Sets bit for every syscall, missing ones included (Go: EnableAll).</summary>
    public void EnableAll(uint bit)
    {
        lock (_mu)
        {
            uint missingVal = Volatile.Read(ref _missingEnable) | bit;
            Volatile.Write(ref _missingEnable, missingVal);
            for (int num = 0; num < _enable.Length; num++)
            {
                uint val = Volatile.Read(ref _enable[num]);
                if ((val & SyscallFlags.SyscallPresent) == 0)
                {
                    Volatile.Write(ref _enable[num], missingVal);
                    continue;
                }
                Volatile.Write(ref _enable[num], val | bit);
            }
        }
    }
}
