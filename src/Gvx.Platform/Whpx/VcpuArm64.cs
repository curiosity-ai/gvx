// Port of pkg/sentry/platform/whpx/vcpu_arm64.go: arm64 bring-up and the
// register moves between arch.Context64, the CommPage, and the processor. Go
// builds this file for GOARCH=arm64 only; the port selects it at run time
// from WhpxPlatform.Arm64.

using Gvx.Sentry.Platform.Hvcommon;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;

namespace Gvx.Sentry.Platform.Whpx;

internal sealed partial class Vcpu
{
    /// <summary>Brings up a processor for the platform's architecture (archBringUp).</summary>
    internal Exception? ArchBringUp() => P.Arm64 ? ArchBringUpArm64() : ArchBringUpAmd64();

    /// <summary>Configures EL1 of a new arm64 processor: MMU, vectors, and kernel stack.</summary>
    private Exception? ArchBringUpArm64()
    {
        WhpxPlatform p = P;
        KernelLayout layout = p.Kernel!.Layout;
        A64Stubs stubs = p.Kernel.A64!;
        RegBatch b = Regs;

        // SCTLR_EL1 keeps its reserved-to-one bits, so read it first.
        b.Reset();
        b.Want(Whpx.A64RegSctlr);
        if (p.Be.GetRegs(Index, b) is { } err)
        {
            return new WrappedError("read SCTLR_EL1: " + err.Message, err);
        }
        ulong sctlr = b.U64(0);

        b.Reset();
        b.Add64(Whpx.A64RegGicrBase, Whpx.A64GicRedistBase + Index * Whpx.A64GicRedistSize);
        b.Add64(Whpx.A64RegMair, Whpx.A64Mair);
        b.Add64(Whpx.A64RegTcr, Whpx.A64TCRForBits(p.GpaBits));
        b.Add64(Whpx.A64RegTtbr0, p.Kernel.PT!.Root());
        b.Add64(Whpx.A64RegTtbr1, p.Kernel.PT.Ttbr1());
        b.Add64(Whpx.A64RegCpacr, Whpx.A64CpacrNoTrap);
        b.Add64(Whpx.A64RegCntkctl, Whpx.A64CntkctlEL0);
        b.Add64(Whpx.A64RegCntvCtl, 2);
        b.Add64(Whpx.A64RegSctlr, sctlr | Whpx.A64SctlrSet);
        b.Add64(Whpx.A64RegVbar, layout.Code() + (ulong)stubs.Vectors);
        b.Add64(Whpx.A64RegTpidrro, 0);
        // Secondary processors start suspended; the Sentry schedules threads
        // itself, so every processor starts active.
        b.Add64(Whpx.A64RegInternalActivity, 0);
        AddParkRegsArm64(b);
        if (p.Be.SetRegs(Index, b) is { } serr)
        {
            return serr;
        }
        St.Invalidate();
        return null;
    }

    /// <summary>The registers that place the processor at the start of the reload path at EL1 (addParkRegs).</summary>
    internal void AddParkRegsArm64(RegBatch b)
    {
        b.Add64(Whpx.A64RegSpEl1, CommVA);
        b.Add64(Whpx.A64RegPstate, Whpx.A64PstateKernel);
        b.Add64(Whpx.A64RegPc, ReloadVA());
    }

    internal ulong ReloadVA() => P.Kernel!.Layout.Code() + (ulong)P.Kernel.A64!.Reload;

    /// <summary>The guest addresses of the entry and reload phases (stubRanges).</summary>
    internal (AddrRange64 Entry, AddrRange64 Reload) StubRangesArm64()
    {
        ulong code = P.Kernel!.Layout.Code();
        A64Stubs s = P.Kernel.A64!;
        return (new AddrRange64(code + (ulong)s.Vectors, code + (ulong)s.Exit + 4),
            new AddrRange64(code + (ulong)s.Reload, code + (ulong)s.ReloadEnd));
    }
}

internal sealed partial class WhpxContext
{
    /// <summary>Loads the registers of ac into the CommPage and arranges the reload path (prepareRun).</summary>
    private RunResult PrepareRunArm64(Vcpu v, WhpxAddressSpace @as, Arm64Context ac, out bool done)
    {
        done = true;
        ref Gvx.Sentry.Arch.Arm64.Registers r = ref ac.Regs;
        if (EnsureFP(v, ac.FloatingPointData().Bytes) is { } ferr)
        {
            return RunResult.Error(ferr);
        }

        ref CommPageData comm = ref v.Comm.D;
        comm.Regs = r.Regs;
        comm.SP = r.Sp;
        comm.PC = r.Pc;
        comm.Pstate = r.Pstate & Whpx.A64PstateUserMask;
        comm.TLS = r.TPIDR_EL0;
        comm.Root = @as.RootValue();

        ref VpState st = ref v.St;
        ulong gen = @as.Gen;
        uint cflags = 0;
        if (RootStale(in st, @as, gen))
        {
            cflags |= Whpx.FlagReloadRoot;
        }
        ulong icGen = v.P.ICGen;
        ulong pendingIC = 0;
        if (v.P.ICFlushed < icGen)
        {
            cflags |= Whpx.FlagICacheSync;
            pendingIC = icGen;
        }
        v.Comm.Flags = cflags;
        v.Comm.ExitReason = (uint)ExitReason.ExitNone;

        RegBatch b = v.Regs;
        b.Reset();
        if (!st.Valid || !st.Parked)
        {
            v.AddParkRegsArm64(b);
        }
        else if (st.ExitPC != v.ReloadVA())
        {
            // The stub stops with a load from an unbacked GPA, and the memory
            // exit leaves PC at that load, so every stop costs a PC write.
            b.Add64(Whpx.A64RegPc, v.ReloadVA());
        }
        if (!st.Valid || st.AsID != @as.ID)
        {
            // Point TTBR0_EL1 at the live address space before entering EL1,
            // so speculative walks never follow freed page tables.
            b.Add64(Whpx.A64RegTtbr0, @as.RootValue());
        }
        if (b.N > 0 && v.P.Be.SetRegs(v.Index, b) is { } serr)
        {
            st.Invalidate();
            return RunResult.Error(new WrappedError($"whpx: resume virtual processor {v.Index}: {serr.Message}", serr));
        }
        st.Valid = true;
        st.Parked = true;
        st.ExitPC = v.ReloadVA();
        st.AsID = @as.ID;
        st.AsGen = gen;
        st.PendingIC = pendingIC;
        done = false;
        return default;
    }

    /// <summary>Reads the CommPage after the stub completed its spill (onStubExit).</summary>
    private RunResult OnStubExitArm64(Vcpu v, in ExitInfo ex, Arm64Context ac, out bool resume)
    {
        resume = false;
        ref CommPageData comm = ref v.Comm.D;
        var reason = (ExitReason)v.Comm.ExitReason;
        if (reason != ExitReason.ExitException)
        {
            v.St.Invalidate();
            return RunResult.Error(new Exception($"whpx: virtual processor {v.Index} stopped with stub exit reason {(uint)reason}"));
        }
        ulong gen = v.St.PendingIC;
        if (gen != 0 && comm.Vector >= Whpx.A64SlotLowA64Sync)
        {
            v.St.PendingIC = 0;
            v.P.NoteICFlushed(gen);
        }
        v.St.Parked = true;
        v.St.ExitPC = ex.PC;
        if (v.P.CounterCheckDue && v.P.SwapCounterCheckDue())
        {
            v.P.CheckVPCounterDrift(v);
        }

        Trap t;
        if (Whpx.EmulateA64SysReg(v.Comm, in v.Ids))
        {
            t = new Trap(TrapKind.Skip, 0, 0, 0, default, false);
        }
        else if (Whpx.ClassifyA64(comm.Vector, comm.ESR, comm.FaultAddr, comm.PC, comm.SP, out t) is { } err)
        {
            v.St.Invalidate();
            return RunResult.Error(err);
        }
        if (t.Kind == TrapKind.Skip)
        {
            // Resume after the instruction, as the KVM platform does for WFI.
            comm.PC += 4;
            v.Comm.Flags = 0;
            v.Comm.ExitReason = (uint)ExitReason.ExitNone;
            if (ex.PC != v.ReloadVA())
            {
                RegBatch b = v.Regs;
                b.Reset();
                b.Add64(Whpx.A64RegPc, v.ReloadVA());
                if (v.P.Be.SetRegs(v.Index, b) is { } serr)
                {
                    v.St.Invalidate();
                    return RunResult.Error(new WrappedError($"whpx: resume virtual processor {v.Index}: {serr.Message}", serr));
                }
                v.St.ExitPC = v.ReloadVA();
            }
            resume = true;
            return default;
        }

        ref Gvx.Sentry.Arch.Arm64.Registers r = ref ac.Regs;
        r.Regs = comm.Regs;
        r.Sp = comm.SP;
        r.Pc = comm.PC;
        r.Pstate = comm.Pstate;
        r.TPIDR_EL0 = comm.TLS;
        if (t.Kind == TrapKind.Syscall)
        {
            ac.OrigR0 = r.Regs[0];
            return default;
        }
        return t.Result();
    }

    /// <summary>Reads the registers of a processor that stopped at EL0 (saveUserRegs).</summary>
    private Exception? SaveUserRegsArm64(Vcpu v, Arm64Context ac)
    {
        ref Gvx.Sentry.Arch.Arm64.Registers r = ref ac.Regs;
        RegBatch b = v.Regs;
        b.Reset();
        for (int i = 0; i < 31; i++)
        {
            b.Want(Whpx.A64RegX0 + (uint)i);
        }
        b.Want(Whpx.A64RegSpEl0);
        b.Want(Whpx.A64RegPc);
        b.Want(Whpx.A64RegPstate);
        b.Want(Whpx.A64RegTpidrEl0);
        if (v.P.Be.GetRegs(v.Index, b) is { } err)
        {
            return new WrappedError($"whpx: read user registers of virtual processor {v.Index}: {err.Message}", err);
        }
        for (int i = 0; i < 31; i++)
        {
            r.Regs[i] = b.U64(i);
        }
        r.Sp = b.U64(31);
        r.Pc = b.U64(32);
        r.Pstate = b.U64(33);
        r.TPIDR_EL0 = b.U64(34);
        return null;
    }

    /// <summary>Decides what to do after a cancelled run; the cancel context has no PC (onCancel).</summary>
    private Exception? OnCancelArm64(Vcpu v, Arm64Context ac, out CancelAction action)
    {
        action = CancelAction.Interrupt;
        RegBatch b = v.Regs;
        b.Reset();
        b.Want(Whpx.A64RegPc);
        b.Want(Whpx.A64RegPstate);
        if (v.P.Be.GetRegs(v.Index, b) is { } err)
        {
            return new WrappedError($"whpx: read state of cancelled virtual processor {v.Index}: {err.Message}", err);
        }
        ulong pc = b.U64(0), pstate = b.U64(1);
        if ((pstate & Whpx.A64PstateModeMask) == 0)
        {
            ulong gen = v.St.PendingIC;
            if (gen != 0)
            {
                v.St.PendingIC = 0;
                v.P.NoteICFlushed(gen);
            }
            if (SaveUserRegsArm64(v, ac) is { } serr)
            {
                return serr;
            }
            v.St.Parked = false;
            if (v.P.CounterCheckDue && v.P.SwapCounterCheckDue())
            {
                v.P.CheckVPCounterDrift(v);
            }
            return null;
        }
        (AddrRange64 entry, AddrRange64 reload) = v.StubRangesArm64();
        if (entry.Contains(pc))
        {
            action = CancelAction.Continue;
            return null;
        }
        if (reload.Contains(pc))
        {
            v.St.Invalidate();
            return null;
        }
        return new Exception($"whpx: virtual processor {v.Index} was cancelled at unknown kernel address 0x{pc:x}");
    }
}
