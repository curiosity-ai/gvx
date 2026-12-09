// Port of pkg/sentry/platform/kvm/context.go: the platform.Context of one
// application thread.

using Gvx.Abi;
using Gvx.Ring0.Amd64;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Interrupt;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>The execution context of one application thread (platformContext).</summary>
internal sealed class KvmContext : IContext, IReceiver
{
    private readonly Machine _machine;
    private SignalInfo _info;
    private readonly Forwarder _interrupt = new();
    private Vcpu? _cpu;
    private int _lastUsedCPU;

    internal KvmContext(Machine machine)
    {
        _machine = machine;
        _interrupt.Dst = this;
    }

    public void NotifyInterrupt()
    {
        Vcpu? cpu = Volatile.Read(ref _cpu);
        cpu?.NotifyInterrupt();
    }

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int rseqCPU, out SignalInfo? info, out AccessType at)
    {
        var localAS = (KvmAddressSpace)mm.AddressSpace()!;
        var ac64 = (Amd64Context)ac;
        while (true)
        {
            Vcpu cpu = _machine.Get();
            if (Volatile.Read(ref _cpu) != cpu)
            {
                Volatile.Write(ref _cpu, cpu);
            }
            if (!_interrupt.Enable())
            {
                _machine.Put(cpu);
                info = null;
                at = AccessType.NoAccess;
                return Platform.ErrContextInterrupt;
            }
            KvmContext? last = cpu.SwapLastCtx(this);
            Volatile.Write(ref _lastUsedCPU, cpu.Id);
            if (rseqCPU >= 0 && (last != this || rseqCPU != cpu.Id))
            {
                _machine.Put(cpu);
                _interrupt.Disable();
                info = null;
                at = AccessType.NoAccess;
                return Platform.ErrContextCPUPreempted;
            }
            cpu.Active = localAS;
            var switchOpts = new SwitchOpts
            {
                Registers = ac64.StateData().Regs,
                FloatingPointState = ac64.FloatingPointData(),
                PageTables = localAS.PageTables,
                Flush = localAS.Touch(cpu),
                FullRestore = ac64.FullRestore(),
            };
            at = cpu.SwitchToUser(switchOpts, ref _info, out Exception? err);
            cpu.Active = null;
            cpu.AddUserExit();
            _machine.Put(cpu);
            _interrupt.Disable();
            if (err is TryCPUIDError)
            {
                if (Platform.TryCPUIDEmulate(ctx, mm, ac))
                {
                    continue;
                }
                err = Platform.ErrContextSignal;
            }
            info = _info;
            return err;
        }
    }

    public void Interrupt() => _interrupt.NotifyInterrupt();

    public void Preempt() => _interrupt.Preempt();

    public void Release()
    {
    }

    public void FullStateChanged()
    {
    }

    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac) => null;

    public void PrepareSleep()
    {
    }

    public void PrepareUninterruptibleSleep()
    {
    }

    public void PrepareStop()
    {
    }

    public void PrepareExecve()
    {
    }

    public void PrepareExit()
    {
    }

    public int LastCPUNumber() => Volatile.Read(ref _lastUsedCPU);
}
