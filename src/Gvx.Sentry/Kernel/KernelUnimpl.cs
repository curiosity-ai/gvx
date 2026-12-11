// Port of Kernel.EmitUnimplementedEvent in pkg/sentry/kernel/kernel.go.
// Task.Value returns the kernel for unimpl.CtxEvents, so the kernel must
// implement unimpl.Events. The event carries the thread ID and the task's
// registers (arch State.Proto), as the compatibility log of runsc/boot reads
// them.

using EventEmitter = Gvx.Eventchannel.IEmitter;
using EventchannelPkg = Gvx.Eventchannel.Eventchannel;
using Gvx.Sentry.Unimpl;
using RegistersProto = Gvx.Sentry.Arch.Proto.Registers;
using UnimplementedSyscall = Gvx.Sentry.Unimpl.Proto.UnimplementedSyscall;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel : IEvents
{
    // Go unimplementedSyscallsMaxRate and unimplementedSyscallBurst.
    private const double UnimplementedSyscallsMaxRate = 100;
    private const int UnimplementedSyscallBurst = 1000;

    private readonly Lazy<EventEmitter> _unimplementedSyscallEmitter = new(() =>
        EventchannelPkg.RateLimitedEmitterFrom(EventchannelPkg.DefaultEmitter, UnimplementedSyscallsMaxRate, UnimplementedSyscallBurst));

    /// <summary>
    /// Counts an unimplemented syscall of the task in ctx and emits an
    /// UnimplementedSyscall event with its registers (Go EmitUnimplementedEvent).
    /// </summary>
    public void EmitUnimplementedEvent(IContext ctx, ulong sysno)
    {
        var t = TaskFromContext(ctx);
        Gvx.Sentry.Syscalls.UnimplementedCounter.Increment(sysno);
        _unimplementedSyscallEmitter.Value.Emit(new UnimplementedSyscall
        {
            Tid = t!.ThreadID().Value,
            Registers = RegistersOf(t.Arch()),
        }, out _);
    }

    /// <summary>Go: t.Arch().StateData().Proto().</summary>
    internal static RegistersProto RegistersOf(Gvx.Sentry.Arch.IArchContext ac) => ac switch
    {
        Gvx.Sentry.Arch.Amd64.State s => s.ToProto(),
        Gvx.Sentry.Arch.Arm64.State s => s.ToProto(),
        _ => throw new InvalidOperationException($"unknown architecture context {ac.GetType()}"),
    };
}
