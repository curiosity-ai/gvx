// Port of Kernel.EmitUnimplementedEvent in pkg/sentry/kernel/kernel.go.
// Task.Value returns the kernel for unimpl.CtxEvents, so the kernel must
// implement unimpl.Events. The event carries the thread ID; the register
// dump and the /unimplemented_syscalls counter belong to the syscall layer
// and are not ported yet (docs/port/divergences.md).

using EventEmitter = Gvx.Eventchannel.IEmitter;
using EventchannelPkg = Gvx.Eventchannel.Eventchannel;
using Gvx.Sentry.Unimpl;
using UnimplementedSyscall = Gvx.Sentry.Unimpl.Proto.UnimplementedSyscall;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel : IEvents
{
    // Go unimplementedSyscallsMaxRate and unimplementedSyscallBurst.
    private const double UnimplementedSyscallsMaxRate = 100;
    private const int UnimplementedSyscallBurst = 1000;

    private readonly Lazy<EventEmitter> _unimplementedSyscallEmitter = new(() =>
        EventchannelPkg.RateLimitedEmitterFrom(EventchannelPkg.DefaultEmitter, UnimplementedSyscallsMaxRate, UnimplementedSyscallBurst));

    /// <summary>Emits an UnimplementedSyscall event for the task in ctx (Go EmitUnimplementedEvent).</summary>
    public void EmitUnimplementedEvent(IContext ctx, ulong sysno)
    {
        var t = TaskFromContext(ctx);
        _unimplementedSyscallEmitter.Value.Emit(new UnimplementedSyscall { Tid = t?.ThreadID().Value ?? 0 }, out _);
    }
}
