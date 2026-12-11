// Port of runsc/boot/compat.go, compat_amd64.go, and compat_arm64.go: an
// event channel emitter that logs unimplemented syscalls, once per syscall
// or once per distinct command argument, to the Sentry log and the user log.

using System.Globalization;
using Gvx.Errors;
using Gvx.Sentry.Strace;
using Google.Protobuf;
using EventchannelPkg = Gvx.Eventchannel.Eventchannel;
using EventEmitter = Gvx.Eventchannel.IEmitter;
using RegistersProto = Gvx.Sentry.Arch.Proto.Registers;
using StracePkg = Gvx.Sentry.Strace.Strace;
using UnimplementedSyscall = Gvx.Sentry.Unimpl.Proto.UnimplementedSyscall;

namespace Gvx.Runsc.Boot;

/// <summary>Go: compat.go.</summary>
internal static class Compat
{
    /// <summary>
    /// Registers the compatibility log emitter (Go: initCompatLogs). A
    /// positive fd also receives the messages as Kubernetes JSON lines; the
    /// emitter owns it.
    /// </summary>
    public static void InitCompatLogs(int fd)
    {
        EventchannelPkg.AddEmitter(CompatEmitter.New(fd, CompatArch.Host));
    }
}

/// <summary>The per-architecture parts of the compatibility log (Go: compat_amd64.go, compat_arm64.go).</summary>
internal sealed class CompatArch
{
    public static readonly CompatArch Amd64 = new(
        isArm64: false, link: "https://gvisor.dev/c/linux/amd64",
        prctl: 157, ioctl: 16, epollCtl: 233, shmctl: 31, futex: 202, fallocate: 285,
        getsockopt: 55, setsockopt: 54, semctl: 66, archPrctl: 158);

    public static readonly CompatArch Arm64 = new(
        isArm64: true, link: "https://gvisor.dev/c/linux/arm64",
        prctl: 167, ioctl: 29, epollCtl: 21, shmctl: 195, futex: 98, fallocate: 47,
        getsockopt: 209, setsockopt: 208, semctl: 191, archPrctl: -1);

    /// <summary>The architecture this process runs on.</summary>
    public static CompatArch Host =>
        System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? Arm64 : Amd64;

    public readonly bool IsArm64;
    public readonly string SyscallLink;
    public readonly long Prctl, Ioctl, EpollCtl, Shmctl, Futex, Fallocate, Getsockopt, Setsockopt, Semctl, ArchPrctl;

    private CompatArch(bool isArm64, string link, long prctl, long ioctl, long epollCtl, long shmctl, long futex, long fallocate,
        long getsockopt, long setsockopt, long semctl, long archPrctl)
    {
        IsArm64 = isArm64;
        SyscallLink = link;
        Prctl = prctl;
        Ioctl = ioctl;
        EpollCtl = epollCtl;
        Shmctl = shmctl;
        Futex = futex;
        Fallocate = fallocate;
        Getsockopt = getsockopt;
        Setsockopt = setsockopt;
        Semctl = semctl;
        ArchPrctl = archPrctl;
    }

    /// <summary>The maximum number of reports per tracker (Go: reportLimit).</summary>
    public const int ReportLimit = 100;

    /// <summary>Go: getSyscallNameMap.</summary>
    public bool GetSyscallNameMap(out SyscallMap? map) =>
        StracePkg.Lookup(Gvx.Abi.OS.Linux, IsArm64 ? Gvx.Sentry.Arch.Arch.ARM64 : Gvx.Sentry.Arch.Arch.AMD64, out map);

    /// <summary>Go: argVal. Throws for an index other than 0 to 5, or registers of the other architecture.</summary>
    public ulong ArgVal(int argIdx, RegistersProto regs)
    {
        if (IsArm64)
        {
            var r = regs.Arm64 ?? throw new InvalidCastException("registers are not arm64");
            return argIdx switch
            {
                0 => r.R0,
                1 => r.R1,
                2 => r.R2,
                3 => r.R3,
                4 => r.R4,
                5 => r.R5,
                _ => throw new InvalidOperationException($"invalid syscall argument index {argIdx}"),
            };
        }
        var a = regs.Amd64 ?? throw new InvalidCastException("registers are not amd64");
        return argIdx switch
        {
            0 => a.Rdi,
            1 => a.Rsi,
            2 => a.Rdx,
            3 => a.R10,
            4 => a.R8,
            5 => a.R9,
            _ => throw new InvalidOperationException($"invalid syscall argument index {argIdx}"),
        };
    }

    /// <summary>Go: syscallNum.</summary>
    public ulong SyscallNum(RegistersProto regs) =>
        IsArm64 ? (regs.Arm64 ?? throw new InvalidCastException("registers are not arm64")).R8
            : (regs.Amd64 ?? throw new InvalidCastException("registers are not amd64")).OrigRax;

    /// <summary>Go: newArchArgsTracker.</summary>
    public ISyscallTracker? NewArchArgsTracker(ulong sysnr) =>
        !IsArm64 && (long)sysnr == ArchPrctl ? new ArgsTracker(this, 0) : null;
}

/// <summary>Decides whether a syscall is reported (Go: syscallTracker).</summary>
internal interface ISyscallTracker
{
    /// <summary>Reports whether the syscall should be reported.</summary>
    bool ShouldReport(RegistersProto regs);

    /// <summary>Marks the syscall as reported.</summary>
    void OnReported(RegistersProto regs);
}

/// <summary>Reports only once (Go: onceTracker).</summary>
internal sealed class OnceTracker : ISyscallTracker
{
    private bool _reported;

    public bool ShouldReport(RegistersProto regs) => !_reported;

    public void OnReported(RegistersProto regs) => _reported = true;
}

/// <summary>Reports once per combination of the given arguments (Go: argsTracker).</summary>
internal sealed class ArgsTracker(CompatArch arch, params int[] argsIdx) : ISyscallTracker
{
    private readonly HashSet<string> _reported = new(StringComparer.Ordinal);
    private int _count;

    private string Key(RegistersProto regs)
    {
        string rv = "";
        foreach (int idx in argsIdx)
        {
            rv += arch.ArgVal(idx, regs).ToString(CultureInfo.InvariantCulture) + "|";
        }
        return rv;
    }

    public bool ShouldReport(RegistersProto regs) => _count < CompatArch.ReportLimit && !_reported.Contains(Key(regs));

    public void OnReported(RegistersProto regs)
    {
        _count++;
        _reported.Add(Key(regs));
    }
}

/// <summary>Logs unimplemented syscalls from the event channel (Go: compatEmitter).</summary>
internal sealed class CompatEmitter : EventEmitter
{
    // Set at construction and cleared by Close.
    private ILogger? _sink;

    // Fixed at construction.
    private readonly SyscallMap _nameMap;
    private readonly CompatArch _arch;

    private readonly Lock _mu = new();

    // Maps syscall number to its tracker. Guarded by _mu.
    private readonly Dictionary<ulong, ISyscallTracker> _trackers = [];

    internal CompatEmitter(ILogger sink, SyscallMap nameMap, CompatArch arch)
    {
        _sink = sink;
        _nameMap = nameMap;
        _arch = arch;
    }

    /// <summary>Go: newCompatEmitter. A positive logFD also gets Kubernetes JSON lines.</summary>
    public static CompatEmitter New(int logFD, CompatArch arch)
    {
        if (!arch.GetSyscallNameMap(out SyscallMap? nameMap))
        {
            throw new InvalidOperationException("syscall table not found");
        }
        // Always logs to the default logger.
        ILogger sink = Log.Current;
        if (logFD > 0)
        {
            var file = new Gvx.Fd.FDStream(Gvx.Fd.FD.New(logFD));
            var target = new MultiEmitter(Log.Current.Emitter, new K8sJsonEmitter(new LogWriter(file)));
            sink = new BasicLogger(LogLevel.Info, target);
        }
        return new CompatEmitter(sink, nameMap!, arch);
    }

    /// <summary>Go: Emit. Only UnimplementedSyscall messages are logged.</summary>
    public GoError? Emit(IMessage msg, out bool hangup)
    {
        hangup = false;
        if (msg is UnimplementedSyscall us)
        {
            EmitUnimplementedSyscall(us);
        }
        return null;
    }

    private void EmitUnimplementedSyscall(UnimplementedSyscall us)
    {
        // Go reads a nil Registers as an empty message, whose Arch type
        // assertion then panics.
        RegistersProto regs = us.Registers ?? new RegistersProto();
        lock (_mu)
        {
            ulong sysnr = _arch.SyscallNum(regs);
            if (!_trackers.TryGetValue(sysnr, out ISyscallTracker? tr))
            {
                long n = (long)sysnr;
                if (n == _arch.Prctl)
                {
                    // args: cmd, ...
                    tr = new ArgsTracker(_arch, 0);
                }
                else if (n == _arch.Ioctl || n == _arch.EpollCtl || n == _arch.Shmctl || n == _arch.Futex || n == _arch.Fallocate)
                {
                    // args: fd/addr, cmd, ...
                    tr = new ArgsTracker(_arch, 1);
                }
                else if (n == _arch.Getsockopt || n == _arch.Setsockopt)
                {
                    // args: fd, level, name, ...
                    tr = new ArgsTracker(_arch, 1, 2);
                }
                else if (n == _arch.Semctl)
                {
                    // args: semid, semnum, cmd, ...
                    tr = new ArgsTracker(_arch, 2);
                }
                else
                {
                    tr = _arch.NewArchArgsTracker(sysnr) ?? new OnceTracker();
                }
                _trackers[sysnr] = tr;
            }

            if (tr.ShouldReport(regs))
            {
                string name = _nameMap.Name(sysnr);
                ILogger sink = _sink!;
                sink.Infof($"Unsupported syscall {name}({Hex(_arch.ArgVal(0, regs))},{Hex(_arch.ArgVal(1, regs))},{Hex(_arch.ArgVal(2, regs))},{Hex(_arch.ArgVal(3, regs))},{Hex(_arch.ArgVal(4, regs))},{Hex(_arch.ArgVal(5, regs))}). It is likely that you can safely ignore this message and that this is not the cause of any error. Please, refer to {_arch.SyscallLink}/{name} for more information.");
                tr.OnReported(regs);
            }
        }
    }

    // Go: %#x of a uint64.
    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Go: Close.</summary>
    public GoError? Close()
    {
        _sink = null;
        return null;
    }
}
