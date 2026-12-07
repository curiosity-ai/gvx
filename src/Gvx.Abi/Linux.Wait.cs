// Port of pkg/abi/linux/wait.go (WaitStatus).

using System.Globalization;

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>Returns the status of a task that exited with status.</summary>
    public static WaitStatus WaitStatusExit(int status) => new((uint)status << 8);

    /// <summary>Returns the status of a task killed by sig.</summary>
    public static WaitStatus WaitStatusTerminationSignal(Signal sig) => new((uint)sig.Value);

    /// <summary>Returns the status of a task stopped by code.</summary>
    public static WaitStatus WaitStatusStopped(uint code) => new(code << 8 | 0x7f);

    /// <summary>Returns the status of a continued task.</summary>
    public static WaitStatus WaitStatusContinued() => new(0xffff);
}

public readonly partial record struct WaitStatus
{
    /// <summary>Returns the status with the core dump bit set.</summary>
    public WaitStatus WithCoreDump() => new(Value | 0x80);

    /// <summary>Reports whether the task exited normally.</summary>
    public bool Exited() => (Value & 0x7f) == 0;

    /// <summary>Reports whether a signal killed the task.</summary>
    public bool Signaled()
    {
        uint bits = Value & 0x7f;
        return bits != 0 && bits != 0x7f;
    }

    /// <summary>Reports whether the task dumped core.</summary>
    public bool CoreDumped() => (Value & 0x80) != 0;

    /// <summary>Reports whether the task is stopped.</summary>
    public bool Stopped() => (Value & 0xff) == 0x7f;

    /// <summary>Reports whether the task continued.</summary>
    public bool Continued() => Value == 0xffff;

    /// <summary>Returns the exit status.</summary>
    public uint ExitStatus() => (Value & 0xff00) >> 8;

    /// <summary>Returns the signal that killed the task.</summary>
    public Signal TerminationSignal() => new(Value & 0x7f);

    /// <summary>Returns the signal that stopped the task.</summary>
    public Signal StopSignal() => new((Value & 0xff00) >> 8);

    /// <summary>Returns the ptrace event, if any.</summary>
    public uint PtraceEvent() => Value >> 16;

    /// <summary>Formats the status as Go does.</summary>
    public override string ToString()
    {
        var c = CultureInfo.InvariantCulture;
        if (Exited())
        {
            return string.Create(c, $"exit status {ExitStatus()}");
        }
        if (Signaled())
        {
            return CoreDumped()
                ? string.Create(c, $"killed by signal {TerminationSignal().Value} (core dumped)")
                : string.Create(c, $"killed by signal {TerminationSignal().Value}");
        }
        if (Stopped())
        {
            uint ev = PtraceEvent();
            return ev != 0
                ? string.Create(c, $"stopped by signal {StopSignal().Value} (PTRACE_EVENT {ev})")
                : string.Create(c, $"stopped by signal {StopSignal().Value}");
        }
        if (Continued())
        {
            return "continued";
        }
        return "unknown status 0x" + Value.ToString("x", c);
    }
}
