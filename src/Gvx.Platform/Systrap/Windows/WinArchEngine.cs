// Port of the engine parts of pkg/sentry/platform/systrap/
// arch_windows_amd64.go and arch_windows_arm64.go, and scopeOf of
// code_image_xplat.go: the per-architecture thread start, the trap and
// fault handlers, the FS base trampolines and guarded-site emulation of
// amd64, the TLS routine of arm64, and the patch of one code page.

using System.Buffers.Binary;
using System.Runtime.Versioning;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.X86asm;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using HvcommonPkg = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap.Windows;

internal sealed partial class WinThread
{
    private static bool IsArm64 => WinPlatform.IsArm64;

    // archThread of amd64.
    private int _slot;
    private ulong _fsFixPC;
    private ulong _fsFixSum;
    private int _fsFixN;
    private bool _fsNonZero;
    private long _restartPC;
    private ulong _guardSite;
    private ulong _guardResume;
    private ulong _guardSavedVal;
    private byte _guardInsnLen;
    private byte _guardScratchReg;
    private bool _guardScratchUsed;

    // archThread of arm64.
    private ulong _tls;
    private bool _tlsKnown;
    private HostContext? _spare;

    private HostContextAmd64 CtxAmd => (HostContextAmd64)Ctx!;

    private HostContextArm64 CtxArm => (HostContextArm64)Ctx!;

    private void InitArch()
    {
        if (IsArm64)
        {
            _spare = HostContext.New();
        }
    }

    private void ResetArch()
    {
        _fsFixPC = _fsFixSum = 0;
        _fsFixN = 0;
        _guardSite = _guardResume = _guardSavedVal = 0;
        _guardInsnLen = _guardScratchReg = 0;
        _guardScratchUsed = false;
    }

    private void ReleaseArch()
    {
        if (_slot != 0)
        {
            lock (Sp.Mu)
            {
                Sp.TrampSlots[_slot - 1] = false;
            }
            _slot = 0;
        }
    }

    // ensureSlot takes a trampoline slot of the stub (Go: ensureSlot).
    private int EnsureSlot()
    {
        if (_slot != 0)
        {
            return _slot - 1;
        }
        lock (Sp.Mu)
        {
            for (int i = 0; i < Sp.TrampSlots.Length; i++)
            {
                if (!Sp.TrampSlots[i])
                {
                    Sp.TrampSlots[i] = true;
                    _slot = i + 1;
                    return i;
                }
            }
        }
        throw new Exception($"the stub process already has {WinArch.MaxSlots} threads");
    }

    // goThroughTrampoline makes the thread load fsBase through its trampoline first (Go: goThroughTrampoline).
    private void GoThroughTrampoline(ulong fsBase)
    {
        int slot = EnsureSlot();
        Span<byte> data = Sp.Internal!.Bytes((ulong)(WinArch.SlotBase + (WinArch.SlotStride * slot)), 16);
        BinaryPrimitives.WriteUInt64LittleEndian(data, CtxAmd.U64(HostContextAmd64.OffRax));
        BinaryPrimitives.WriteUInt64LittleEndian(data[8..], Ctx!.PC());
        Ctx.Put64(HostContextAmd64.OffRax, fsBase);
        Ctx.SetPC(WinArch.TrampAddr(slot));
    }

    /// <summary>Prepares a parked thread to run ac (Go: archStart).</summary>
    public void ArchStart(IArchContext ac)
    {
        if (IsArm64)
        {
            ulong want = ((Arm64Context)ac).StateData().Regs.TPIDR_EL0;
            if (Fast is { } f)
            {
                Volatile.Write(ref f.Slot.Sm.Header.TLS, want);
                want = f.Slot.VA;
            }
            if (_tlsKnown && _tls == want)
            {
                return;
            }
            SetTLS(want);
            return;
        }
        _fsFixN = 0;
        Ctx!.SetPC(StartPC(Ctx.PC()));
        if (Fast is { } fa)
        {
            WinSysmsgAmd64.LoadTLSFrom(fa.Slot.Sm, ac);
        }
        ulong fs = ((Amd64Context)ac).StateData().Regs.Fs_base;
        if (fs == 0)
        {
            if (!_fsNonZero)
            {
                return;
            }
            _fsNonZero = false;
            GoThroughTrampoline(0);
            return;
        }
        _fsNonZero = true;
        GoThroughTrampoline(fs);
    }

    // setTLS runs the TLS routine of the engine pages with x16 = value (Go: setTLS on arm64).
    private void SetTLS(ulong value)
    {
        HostContext spare = _spare!;
        Ctx!.Buf.CopyTo(spare.Buf);
        spare.SetFlags(spare.GprFlags());
        ((HostContextArm64)spare).SetReg(16, value);
        spare.SetPC(WinStubLayout.InternalBase);
        (Ctx, _spare) = (spare, Ctx);
        try
        {
            ResumeParked();
        }
        finally
        {
            (Ctx, _spare) = (_spare, Ctx);
        }
        DebugEvent ev;
        try
        {
            ev = WaitEvent(WinStubLayout.StartTimeoutMs);
        }
        catch (Exception e)
        {
            throw WinErrors.Wrap("wait for the TLS routine", e);
        }
        if (ev.Addr != WinStubLayout.InternalBase + 4)
        {
            throw new Exception($"the TLS routine stopped at {WinNt.Hex(ev.Addr)} with code {WinNt.Hex(ev.Code)}");
        }
        Park(ev);
        _tls = value;
        _tlsKnown = true;
    }

    /// <summary>Where a thread at pc starts (Go: startPC).</summary>
    public ulong StartPC(ulong pc) => IsArm64 ? pc : ContinueAt(pc, true);

    /// <summary>Where a thread at pc resumes after a fault (Go: resumePC).</summary>
    public ulong ResumePC(ulong pc) => IsArm64 ? pc : ContinueAt(pc, false);

    // continueAt moves a thread at a relocated or replaced instruction into its slot (Go: continueAt).
    private ulong ContinueAt(ulong pc, bool syscall)
    {
        if (Sp.Owner is not { } a)
        {
            return pc;
        }
        lock (a.Mu)
        {
            EpochReader? reader = SlotReader();
            if (a.RelocatedEntryLocked(pc, syscall, reader, out ulong entry))
            {
                Volatile.Write(ref _restartPC, 0);
                return entry;
            }
            if (a.JumpTailLocked(pc, reader, out ulong tail))
            {
                Volatile.Write(ref _restartPC, 0);
                return tail;
            }
            a.PinSlotLocked(reader, pc);
            Volatile.Write(ref _restartPC, (long)pc);
            return pc;
        }
    }

    /// <summary>The address where the thread continues, for the patch planner.</summary>
    public ulong RestartPC => (ulong)Volatile.Read(ref _restartPC);

    /// <summary>Forgets the restart address and the slot pin (Go: clearRestart).</summary>
    public void ClearRestart()
    {
        if (IsArm64)
        {
            return;
        }
        Volatile.Write(ref _restartPC, 0);
        Fast?.Slot.Reader.GoOffline(0);
    }

    /// <summary>The guest address of a pc in a slot (Go: guestPC).</summary>
    public ulong GuestPC(ulong pc)
    {
        if (IsArm64)
        {
            return pc;
        }
        if (WinArch.InGuardCode(pc) && _guardSite != 0 && _slot != 0)
        {
            ulong slotAddr = WinArch.GuardCodeAddr(_slot - 1);
            if (pc == slotAddr)
            {
                return _guardSite;
            }
            if (pc > slotAddr && pc < slotAddr + WinArch.GuardCodeStride)
            {
                return _guardResume;
            }
        }
        if (Sp.Owner is not { } a || !a.SlotContaining(pc, out IslandSlot slot, out ulong slotVA))
        {
            return pc;
        }
        return slot.GuestPC(slotVA, pc, out ulong g) ? g : pc;
    }

    /// <summary>Fixes the registers that the engine changed (Go: pullArch).</summary>
    public void PullArch(IArchContext ac)
    {
        if (IsArm64)
        {
            ref Gvx.Sentry.Arch.Arm64.Registers regs = ref ((Arm64Context)ac).StateData().Regs;
            if (Fast is { } f)
            {
                regs.TPIDR_EL0 = Volatile.Read(ref f.Slot.Sm.Header.TLS);
                return;
            }
            if (_tlsKnown)
            {
                regs.TPIDR_EL0 = _tls;
            }
            return;
        }
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ((Amd64Context)ac).StateData().Regs;
        ulong rawPC = r.Rip;
        if (WinArch.InGuardCode(rawPC) && _guardSite != 0 && _slot != 0)
        {
            ulong slotAddr = WinArch.GuardCodeAddr(_slot - 1);
            if (rawPC >= slotAddr && rawPC < slotAddr + WinArch.GuardCodeStride)
            {
                if (_guardScratchUsed && rawPC <= slotAddr + _guardInsnLen)
                {
                    WinArch.PutArchGPR(ref r, _guardScratchReg, _guardSavedVal);
                }
                r.Rip = GuestPC(rawPC);
                _guardSite = 0;
                _guardScratchUsed = false;
                return;
            }
        }
        r.Rip = GuestPC(rawPC);
    }

    /// <summary>Whether pc lies in engine code (Go: inEngineCode).</summary>
    public bool InEngineCode(ulong pc) => WinAddressSpace.InInternal(pc) || InIslandPC(pc);

    /// <summary>Whether the instruction at pc cannot run twice (Go: archNoStoreStep).</summary>
    public bool ArchNoStoreStep(WinAddressSpace a, ulong pc)
    {
        if (!IsArm64)
        {
            return false;
        }
        byte[] b = a.CodeBytes(pc, 4);
        return b.Length == 4 && PatcherArm64.IsStoreExclusive(BinaryPrimitives.ReadUInt32LittleEndian(b));
    }

    /// <summary>The signal of an illegal instruction at pc (Go: illegalSignal).</summary>
    public (int Sig, int Code) IllegalSignal(WinAddressSpace a, ulong pc)
    {
        if (IsArm64)
        {
            byte[] b = a.CodeBytes(pc, 4);
            if (b.Length == 4 && (BinaryPrimitives.ReadUInt32LittleEndian(b) & 0xffe0001f) == WinArch.Arm64BRK)
            {
                return ((int)Linux.SIGTRAP, HvcommonPkg.TrapBrkpt);
            }
        }
        return ((int)Linux.SIGILL, HvcommonPkg.IllIllOpc);
    }

    // ---- Trap handling ----

    /// <summary>Serves the traps of patched sites (Go: archEvent).</summary>
    public bool ArchEvent(WinAddressSpace a, IArchContext ac, in DebugEvent ev, out Outcome o)
    {
        try
        {
            return IsArm64 ? ArchEventArm64(a, ac, ev, out o) : ArchEventAmd64(a, ac, ev, out o);
        }
        catch (Exception e)
        {
            o = Outcome.Fatal(e, Errno.EFAULT);
            return true;
        }
    }

    private static Outcome SignalOutcome(int sig, int code, ulong addr, bool setAddr)
    {
        var si = new SignalInfo { Signo = sig, Code = code };
        if (setAddr)
        {
            si.SetAddr(addr);
        }
        return new Outcome(true, si, Err: Platform.ErrContextSignal);
    }

    private bool ArchEventAmd64(WinAddressSpace a, IArchContext ac, in DebugEvent ev, out Outcome o)
    {
        o = default;
        Volatile.Write(ref _restartPC, 0);
        if (ev.Code != WinNt.StatusBreakpoint || ev.State == WinNt.DbgStateSingleStep)
        {
            return false;
        }
        if (IsFastExit(ev))
        {
            o = FastExit(ac, ev);
            return true;
        }
        if (!a.SiteAt(ev.Addr, out WinSite ws))
        {
            return false;
        }
        SiteInfo site = ws.Amd;
        _fsFixN = 0;
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ((Amd64Context)ac).StateData().Regs;
        switch (site.Kind)
        {
            case Amd64SiteKind.Syscall:
                Ctx!.SetPC(ev.Addr + 2);
                StopAndPull(ac, ev);
                r.Rcx = r.Rip;
                r.R11 = r.Eflags;
                r.Orig_rax = r.Rax;
                o = new Outcome(true);
                return true;
            case Amd64SiteKind.RDFSBASE or Amd64SiteKind.RDGSBASE:
            {
                ulong v = site.Kind == Amd64SiteKind.RDGSBASE ? r.Gs_base : r.Fs_base;
                if (!site.Wide)
                {
                    v &= 0xFFFFFFFF;
                }
                Ctx!.Put64(HostContextAmd64.OffRax + (8 * site.Reg), v);
                Ctx.SetPC(ResumePC(ev.Addr + site.Length));
                ContinueEvent(ev);
                o = Outcome.Running;
                return true;
            }
            case Amd64SiteKind.WRFSBASE or Amd64SiteKind.WRGSBASE:
            {
                ulong v = Ctx!.U64(HostContextAmd64.OffRax + (8 * site.Reg));
                if (!site.Wide)
                {
                    v &= 0xFFFFFFFF;
                }
                if (v >= a.P.UserMax)
                {
                    Ctx.SetPC(ev.Addr);
                    StopAndPull(ac, ev);
                    o = SignalOutcome((int)Linux.SIGSEGV, (int)Linux.SI_KERNEL, 0, false);
                    return true;
                }
                Ctx.SetPC(ResumePC(ev.Addr + site.Length));
                if (site.Kind == Amd64SiteKind.WRFSBASE)
                {
                    r.Fs_base = v;
                    if (v != 0 || _fsNonZero)
                    {
                        _fsNonZero = v != 0;
                        GoThroughTrampoline(v);
                    }
                }
                else
                {
                    r.Gs_base = v;
                }
                if (Fast is { } f)
                {
                    WinSysmsgAmd64.LoadTLSFrom(f.Slot.Sm, ac);
                }
                ContinueEvent(ev);
                o = Outcome.Running;
                return true;
            }
            case Amd64SiteKind.GSMem:
                o = EmulateGSMemSite(a, ac, ev, site, out bool handled);
                return handled;
            case Amd64SiteKind.Int2E:
                Ctx!.SetPC(ev.Addr);
                StopAndPull(ac, ev);
                o = SignalOutcome((int)Linux.SIGSEGV, (int)Linux.SI_KERNEL, 0, false);
                return true;
            case Amd64SiteKind.Sysenter:
                Ctx!.SetPC(ev.Addr);
                StopAndPull(ac, ev);
                o = SignalOutcome((int)Linux.SIGILL, HvcommonPkg.IllIllOpc, ev.Addr, true);
                return true;
            case Amd64SiteKind.GuardedInsn:
                o = EmulateGuardedSite(a, ac, ev, site, out bool gh);
                return gh;
        }
        return false;
    }

    // guardedMemAccessors returns the guest memory readers of the emulators (Go: guardedMemAccessors).
    private static (GuestMemReader, GuestMemWriter) GuardedMemAccessors(WinAddressSpace a, ulong pc, ulong[] precise)
    {
        bool Read(ulong addr, Span<byte> buf)
        {
            if (a.ReadGuest(addr, buf))
            {
                return true;
            }
            precise[0] = addr;
            if (buf.Length > 1 && a.InGuestRange(addr, buf.Length))
            {
                ulong nextPage = WinEngine.BlockRound(addr) + WinEngine.BlockSize;
                if (nextPage > addr && nextPage < addr + (ulong)buf.Length)
                {
                    Span<byte> probe = stackalloc byte[8];
                    int firstLen = (int)(nextPage - addr);
                    if (a.ReadGuest(addr, probe[..firstLen]))
                    {
                        precise[0] = nextPage;
                    }
                }
            }
            return false;
        }
        bool Write(ulong addr, ReadOnlySpan<byte> buf)
        {
            if (!a.InGuestRange(addr, buf.Length))
            {
                precise[0] = addr;
                return false;
            }
            ulong end = addr + (ulong)buf.Length;
            for (ulong pg = WinEngine.BlockRound(addr); pg <= WinEngine.BlockRound(end - 1); pg += WinEngine.BlockSize)
            {
                if (pg != WinEngine.BlockRound(pc))
                {
                    try
                    {
                        a.AliasWriteFault(Math.Max(addr, pg));
                    }
                    catch (Exception)
                    {
                    }
                    try
                    {
                        a.RestoreData(pg);
                    }
                    catch (Exception)
                    {
                    }
                }
            }
            bool ok = a.WriteGuestSpanWritable(addr, buf, out ulong bad);
            if (!ok)
            {
                precise[0] = bad;
            }
            return ok;
        }
        return (Read, Write);
    }

    private Outcome GuardedIllegalStop(IArchContext ac, in DebugEvent ev)
    {
        Ctx!.SetPC(ev.Addr);
        StopAndPull(ac, ev);
        return SignalOutcome((int)Linux.SIGILL, HvcommonPkg.IllIllOpc, ev.Addr, true);
    }

    private Outcome GuardedFaultStop(WinAddressSpace a, IArchContext ac, in DebugEvent ev, ulong faultAddr, bool write)
    {
        Ctx!.SetPC(ev.Addr);
        StopAndPull(ac, ev);
        AccessType at = write ? AccessType.WriteOnly : AccessType.ReadOnly;
        int code = a.Mapped(faultAddr) ? HvcommonPkg.SegvAccErr : HvcommonPkg.SegvMapErr;
        var si = new SignalInfo { Signo = (int)Linux.SIGSEGV, Code = code };
        si.SetAddr(faultAddr);
        return new Outcome(true, si, at, Platform.ErrContextSignal);
    }

    private ulong[] ReadRegs()
    {
        ulong[] regs = new ulong[16];
        for (int i = 0; i < 16; i++)
        {
            regs[i] = CtxAmd.Reg(i);
        }
        return regs;
    }

    private void WriteRegs(ulong[] regs, uint eflags, ulong next, in DebugEvent ev)
    {
        for (int i = 0; i < 16; i++)
        {
            CtxAmd.SetReg(i, regs[i]);
        }
        Ctx!.Put32(HostContextAmd64.OffEFlags, eflags);
        Ctx.SetPC(ResumePC(next));
        ContinueEvent(ev);
    }

    // emulateGuardedSite emulates a guarded instruction (Go: emulateGuardedSite).
    private Outcome EmulateGuardedSite(WinAddressSpace a, IArchContext ac, in DebugEvent ev, SiteInfo site, out bool handled)
    {
        handled = true;
        byte[] code = a.CodeBytes(ev.Addr, site.Length);
        if (code.Length < site.Length)
        {
            handled = false;
            return default;
        }
        ulong[] regs = ReadRegs();
        uint eflags = Ctx!.U32(HostContextAmd64.OffEFlags);
        ulong[] precise = new ulong[1];
        (GuestMemReader rd, GuestMemWriter wr) = GuardedMemAccessors(a, ev.Addr, precise);
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ((Amd64Context)ac).StateData().Regs;
        ulong fsBase = r.Fs_base, gsBase = r.Gs_base;
        ulong next = 0;
        SegEmulOutcome res = SegMemEmul.EmulateGuardedX86Insn(code, ev.Addr, fsBase, gsBase, regs, ref eflags, ref next, rd, wr);
        if (res.Illegal)
        {
            return GuardedIllegalStop(ac, ev);
        }
        if (res.Fault)
        {
            return GuardedFaultStop(a, ac, ev, precise[0] != 0 ? precise[0] : res.FaultAddr, res.FaultWrite);
        }
        if (res.Ok)
        {
            WriteRegs(regs, eflags, next, ev);
            return Outcome.Running;
        }
        return RunGuardedScratch(a, ac, ev, site, code, fsBase, gsBase, regs, out handled);
    }

    // runGuardedScratch runs a rewritten guarded instruction from the thread's scratch slot (Go: runGuardedScratch).
    private Outcome RunGuardedScratch(WinAddressSpace a, IArchContext ac, in DebugEvent ev, SiteInfo site, byte[] code, ulong fsBase, ulong gsBase, ulong[] regs, out bool handled)
    {
        handled = true;
        if (!SegMemEmul.PlanGuardedScratchInsn(code, ev.Addr, fsBase, gsBase, regs, out GuardedScratchPlan plan) ||
            plan.Insn is null || plan.Insn.Length == 0 || plan.Insn.Length > X86Decode.Amd64MaxInsnLen)
        {
            handled = false;
            return default;
        }
        ulong savedVal = 0;
        if (plan.UseScratch)
        {
            int accessLen = 1;
            if (X86Decode.Decode(code, out Inst inst) == DecodeError.None)
            {
                accessLen = SegMemEmul.GuardedMemBytes(in inst);
            }
            if (!a.InGuestRange(plan.EffAddr, accessLen))
            {
                return GuardedFaultStop(a, ac, ev, plan.EffAddr, false);
            }
            savedVal = regs[plan.ScratchReg];
        }
        int slot = EnsureSlot();
        ulong guestResume = ev.Addr + site.Length;
        ulong resumeAddr = ResumePC(guestResume);
        int codeOff = WinArch.GuardCodeBase + (slot * WinArch.GuardCodeStride);
        int dataOff = WinArch.GuardDataBase + (slot * WinArch.GuardDataStride);
        Span<byte> dataBuf = Sp.Internal!.Bytes((ulong)dataOff, WinArch.GuardDataStride);
        BinaryPrimitives.WriteUInt64LittleEndian(dataBuf, savedVal);
        BinaryPrimitives.WriteUInt64LittleEndian(dataBuf[8..], resumeAddr);
        Span<byte> codeBuf = Sp.Internal.Bytes((ulong)codeOff, WinArch.GuardCodeStride);
        plan.Insn.CopyTo(codeBuf);
        int len = plan.Insn.Length;
        int pos = len;
        if (plan.UseScratch)
        {
            codeBuf[pos] = plan.ScratchReg >= 8 ? (byte)0x4C : (byte)0x48;
            codeBuf[pos + 1] = 0x8B;
            codeBuf[pos + 2] = (byte)(((plan.ScratchReg & 7) << 3) | 0x05);
            BinaryPrimitives.WriteUInt32LittleEndian(codeBuf[(pos + 3)..], (uint)(dataOff - (codeOff + pos + 7)));
            pos += 7;
        }
        codeBuf[pos] = 0xFF;
        codeBuf[pos + 1] = 0x25;
        BinaryPrimitives.WriteUInt32LittleEndian(codeBuf[(pos + 2)..], (uint)(dataOff + 8 - (codeOff + pos + 6)));
        pos += 6;
        codeBuf[pos..].Fill(PatcherAmd64.INT3);
        if (PatcherAmd64.HasRawKernelExit(codeBuf))
        {
            codeBuf.Fill(PatcherAmd64.INT3);
            handled = false;
            return default;
        }
        ulong slotAddr = WinArch.GuardCodeAddr(slot);
        WinNt.FlushInstructionCache(Sp.Proc, slotAddr, WinArch.GuardCodeStride);
        _guardSite = ev.Addr;
        _guardResume = guestResume;
        _guardSavedVal = savedVal;
        _guardInsnLen = (byte)len;
        _guardScratchReg = plan.ScratchReg;
        _guardScratchUsed = plan.UseScratch;
        if (plan.UseScratch)
        {
            CtxAmd.SetReg(plan.ScratchReg, plan.EffAddr);
        }
        Ctx!.SetPC(slotAddr);
        try
        {
            ContinueEvent(ev);
        }
        catch (Exception)
        {
            _guardSite = 0;
            _guardScratchUsed = false;
            throw;
        }
        return Outcome.Running;
    }

    // emulateGSMemSite emulates a GS-segment memory instruction (Go: emulateGSMemSite).
    private Outcome EmulateGSMemSite(WinAddressSpace a, IArchContext ac, in DebugEvent ev, SiteInfo site, out bool handled)
    {
        handled = true;
        byte[] code = a.CodeBytes(ev.Addr, site.Length);
        if (code.Length < site.Length)
        {
            handled = false;
            return default;
        }
        ulong[] regs = ReadRegs();
        uint eflags = Ctx!.U32(HostContextAmd64.OffEFlags);
        ulong[] precise = new ulong[1];
        (GuestMemReader rd, GuestMemWriter wr) = GuardedMemAccessors(a, ev.Addr, precise);
        ref Gvx.Abi.Amd64.PtraceRegs r = ref ((Amd64Context)ac).StateData().Regs;
        ulong fsBase = r.Fs_base, gsBase = r.Gs_base;
        ulong next = ev.Addr + site.Length;
        SegEmulOutcome res = SegMemEmul.EmulateSegMemInsn(code, Reg.GS, gsBase, regs, ref eflags, rd, wr);
        if (!res.Ok && !res.Fault && !res.Illegal)
        {
            res = SegMemEmul.EmulateGuardedX86Insn(code, ev.Addr, fsBase, gsBase, regs, ref eflags, ref next, rd, wr);
        }
        if (res.Illegal)
        {
            return GuardedIllegalStop(ac, ev);
        }
        if (res.Fault)
        {
            return GuardedFaultStop(a, ac, ev, precise[0] != 0 ? precise[0] : res.FaultAddr, res.FaultWrite);
        }
        if (!res.Ok)
        {
            return RunGuardedScratch(a, ac, ev, site, code, fsBase, gsBase, regs, out handled);
        }
        WriteRegs(regs, eflags, next, ev);
        return Outcome.Running;
    }

    // emulateFSAccess emulates an FS memory instruction at pc (Go: emulateFSAccess).
    private bool EmulateFSAccess(WinAddressSpace a, ulong pc, ulong fs, byte[] code)
    {
        if (X86Decode.Decode(code, out Inst inst) != DecodeError.None || inst.Len == 0 || SegMemEmul.IsAtomicMemInsn(in inst))
        {
            return false;
        }
        ulong[] regs = ReadRegs();
        uint eflags = Ctx!.U32(HostContextAmd64.OffEFlags);
        SegEmulOutcome res = SegMemEmul.EmulateSegMemInsn(code, Reg.FS, fs, regs, ref eflags, a.ReadGuest, a.WriteGuestWritable);
        if (!res.Ok)
        {
            return false;
        }
        for (int i = 0; i < 16; i++)
        {
            CtxAmd.SetReg(i, regs[i]);
        }
        Ctx.Put32(HostContextAmd64.OffEFlags, eflags);
        Ctx.SetPC(ResumePC(pc + (ulong)inst.Len));
        return true;
    }

    /// <summary>Repairs a fault that a stale FS base caused (Go: archFault).</summary>
    public bool ArchFault(WinAddressSpace a, IArchContext ac, in DebugEvent ev)
    {
        if (IsArm64)
        {
            return false;
        }
        ulong fs = ((Amd64Context)ac).StateData().Regs.Fs_base;
        ulong pc = Ctx!.PC();
        if (fs != 0 && ev.Info0 != WinEngine.AvExecute && !WinArch.NearZeroBase(ev.Info1, a.P.UserMin))
        {
            return false;
        }
        if (fs == 0 || ev.Info0 == WinEngine.AvExecute)
        {
            if (WinDebugTrace.TraceEvents && ev.Info0 != WinEngine.AvExecute && ev.Info1 < 0x10000)
            {
                WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: no FS repair, the guest FS base is zero, fault at {WinNt.Hex(ev.Info1)}, pc {WinNt.Hex(pc)}");
            }
            return false;
        }
        byte[] code = a.CodeBytes(pc, 15);
        if (!WinArch.HasFSPrefix(code))
        {
            if (WinDebugTrace.TraceEvents && ev.Info1 < 0x10000)
            {
                WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: no FS repair, no FS prefix at pc {WinNt.Hex(pc)}, fault at {WinNt.Hex(ev.Info1)}, code {Convert.ToHexString(code)}");
            }
            return false;
        }
        if (EmulateFSAccess(a, pc, fs, code))
        {
            try
            {
                GoThroughTrampoline(fs);
            }
            catch (Exception e)
            {
                WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: FS access emulated at pc {WinNt.Hex(pc)}, no base reload: {e.Message}");
            }
            _fsFixN = 0;
            Interlocked.Increment(ref Sp.FsRepairs);
            return true;
        }
        ulong sum = CtxAmd.RegisterSum();
        if (_fsFixPC == pc && _fsFixSum == sum && _fsFixN >= WinArch.FsRepairLimit)
        {
            WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: no FS repair, {_fsFixN} repairs at pc {WinNt.Hex(pc)} without progress: fs {WinNt.Hex(fs)}, fault at {WinNt.Hex(ev.Info1)}, access {ev.Info0}, code {Convert.ToHexString(code)}");
            return false;
        }
        try
        {
            GoThroughTrampoline(fs);
        }
        catch (Exception e)
        {
            WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: no FS repair, trampoline: {e.Message}");
            return false;
        }
        if (_fsFixPC == pc && _fsFixSum == sum)
        {
            _fsFixN++;
        }
        else
        {
            _fsFixN = 1;
        }
        _fsFixPC = pc;
        _fsFixSum = sum;
        Interlocked.Increment(ref Sp.FsRepairs);
        return true;
    }

    /// <summary>Moves a fault inside a GS slot or a guarded slot back to its site (Go: recoverIslandFault).</summary>
    public bool RecoverIslandFault(WinAddressSpace a, IArchContext ac, ref DebugEvent ev)
    {
        if (IsArm64 || ev.Info0 == WinEngine.AvExecute)
        {
            return false;
        }
        ulong pc = Ctx!.PC();
        if (WinArch.InGuardCode(pc) && _guardSite != 0 && _slot != 0)
        {
            ulong slotAddr = WinArch.GuardCodeAddr(_slot - 1);
            if (pc == slotAddr)
            {
                if (_guardScratchUsed)
                {
                    CtxAmd.SetReg(_guardScratchReg, _guardSavedVal);
                }
                Ctx.SetPC(_guardSite);
                _guardSite = 0;
                _guardScratchUsed = false;
                return true;
            }
        }
        if (!a.SlotContaining(pc, out IslandSlot slot, out ulong slotVA))
        {
            return false;
        }
        ulong site = slot.Site;
        if (!a.SiteAt(site, out WinSite ws) || ws.Amd.Kind != Amd64SiteKind.GSMem)
        {
            return false;
        }
        SiteInfo info = ws.Amd;
        if (pc > slotVA)
        {
            Span<byte> saved = stackalloc byte[8];
            int err = Nt.ReadProcessMemory(Sp.Proc, Teb + WinLayout.TEBScratchA, saved, out ulong read);
            if (err != 0 || read != 8)
            {
                throw WinErrors.Wrap($"ReadProcessMemory(TEB scratch of thread {Tid})", new Win32Error(err));
            }
            CtxAmd.SetReg(info.Scratch, BinaryPrimitives.ReadUInt64LittleEndian(saved));
        }
        Ctx.SetPC(site);
        ulong start = ((Amd64Context)ac).StateData().Regs.Gs_base + (ulong)(long)info.Disp;
        ev.Info1 = PatcherAmd64.GsFaultAddr(ev.Info1, start, info.GsAccessSize());
        ev.Info0 = info.Store ? WinEngine.AvWrite : WinEngine.AvRead;
        return true;
    }

    // ---- arm64 traps ----

    private bool ArchEventArm64(WinAddressSpace a, IArchContext ac, in DebugEvent ev, out Outcome o)
    {
        o = default;
        switch (ev.Code)
        {
            case WinNt.StatusAccessViol or WinNt.StatusInPageError or WinNt.StatusDatatypeMis:
                return SvcSlotFault(a, ac, ev, out o);
            case WinNt.StatusIllegalInsn or WinNt.StatusBreakpoint:
                break;
            default:
                return false;
        }
        if (IsFastExit(ev))
        {
            o = FastExit(ac, ev);
            return true;
        }
        if (!a.SiteAt(ev.Addr, out WinSite site))
        {
            if (ev.Code == WinNt.StatusIllegalInsn && EmulateARM64MRS(a, ev.Addr))
            {
                ContinueEvent(ev);
                o = Outcome.Running;
                return true;
            }
            return false;
        }
        ulong pc = ev.Addr;
        switch (site.ArmKind)
        {
            case Arm64SiteKind.SVC:
                Ctx!.SetPC(pc + 4);
                StopAndPull(ac, ev);
                Gvx.Sentry.Arch.Arm64.State st = ((Arm64Context)ac).StateData();
                st.OrigR0 = st.Regs.Regs[0];
                o = new Outcome(true);
                return true;
            case Arm64SiteKind.CTR:
                if (site.ArmReg != 31)
                {
                    CtxArm.SetReg(site.ArmReg, PatcherArm64.CtrEL0Value);
                }
                break;
            case Arm64SiteKind.MSR:
            {
                ulong v = site.ArmReg != 31 ? CtxArm.Reg(site.ArmReg) : 0;
                Ctx!.SetPC(pc + 4);
                if (Fast is { } f)
                {
                    Volatile.Write(ref f.Slot.Sm.Header.TLS, v);
                    ContinueEvent(ev);
                    o = Outcome.Running;
                    return true;
                }
                Park(ev);
                SetTLS(v);
                ResumeParked();
                o = Outcome.Running;
                return true;
            }
            case Arm64SiteKind.MRS:
                if (Fast is { } fm && site.ArmReg != 31)
                {
                    CtxArm.SetReg(site.ArmReg, Volatile.Read(ref fm.Slot.Sm.Header.TLS));
                }
                break;
            default:
                return false;
        }
        Ctx!.SetPC(pc + 4);
        ContinueEvent(ev);
        o = Outcome.Running;
        return true;
    }

    // svcSlotFault serves a fault of the stack store in a syscall slot as the system call (Go: svcSlotFault).
    private bool SvcSlotFault(WinAddressSpace a, IArchContext ac, in DebugEvent ev, out Outcome o)
    {
        o = default;
        if (Fast is null || !a.SlotStart(Ctx!.PC(), out IslandSlot slot) || slot.Size != WinLayoutArm64.SlotSize)
        {
            return false;
        }
        Ctx.SetPC(WinLayoutArm64.SiteReturn(slot.Site));
        StopAndPull(ac, ev);
        Gvx.Sentry.Arch.Arm64.State st = ((Arm64Context)ac).StateData();
        st.OrigR0 = st.Regs.Regs[0];
        o = new Outcome(true);
        return true;
    }

    // emulateARM64MRS emulates an MRS of a system register that user code cannot read (Go: emulateARM64MRS).
    private bool EmulateARM64MRS(WinAddressSpace a, ulong pc)
    {
        byte[] b = a.CodeBytes(pc, 4);
        if (b.Length != 4 || !PatcherArm64.DecodeSysRegMRS(BinaryPrimitives.ReadUInt32LittleEndian(b), out byte rt, out ulong val))
        {
            return false;
        }
        if (rt != 31)
        {
            CtxArm.SetReg(rt, val);
        }
        Ctx!.SetPC(pc + 4);
        return true;
    }

    // ---- fast path ----

    /// <summary>Updates the thread after a fast trap (Go: archFastTrap).</summary>
    public void ArchFastTrap(IArchContext ac)
    {
        if (IsArm64)
        {
            PullArch(ac);
            return;
        }
        _fsFixN = 0;
        Volatile.Write(ref _restartPC, 0);
        if (((Amd64Context)ac).StateData().Regs.Fs_base != 0)
        {
            _fsNonZero = true;
        }
    }

    /// <summary>Whether a hot resume can reload ac (Go: archFastHot).</summary>
    public bool ArchFastHot(IArchContext ac)
    {
        if (IsArm64 && Fast is { } f)
        {
            Volatile.Write(ref f.Slot.Sm.Header.TLS, ((Arm64Context)ac).StateData().Regs.TPIDR_EL0);
        }
        return true;
    }

    /// <summary>The resume state of a recycled thread (Go: archFastRecycleStart).</summary>
    public uint ArchFastRecycleStart(FastThread f, IArchContext ac)
    {
        if (IsArm64)
        {
            Volatile.Write(ref f.Slot.Sm.Header.TLS, ((Arm64Context)ac).StateData().Regs.TPIDR_EL0);
            return WinLayout.StateRunCold;
        }
        Volatile.Write(ref f.Slot.Sm.Header.Tail, StartPC(WinArch.ArchPC(ac)));
        return WinLayout.StateRunHot;
    }

    /// <summary>Points the TEB of the thread at its slot on amd64 (Go: archAttachFast).</summary>
    public void ArchAttachFast(FastSlot slot)
    {
        if (!IsArm64)
        {
            WriteTEBSysmsg(slot.VA);
        }
    }

    /// <summary>Loads the vector state into the slot (Go: archFastSetFP).</summary>
    public void ArchFastSetFP(FastThread f, IArchContext ac)
    {
        if (IsArm64)
        {
            WinSysmsgArm64.LoadVector(f.Slot.Sm, ac);
        }
        else
        {
            WinSysmsgAmd64.LoadVector(f.Slot.Sm, ac, HostContextAmd64.XStateMask);
        }
    }

    /// <summary>Copies the vector state of the slot into ac (Go: archFastGetFP).</summary>
    public void ArchFastGetFP(FastThread f, IArchContext ac)
    {
        if (IsArm64)
        {
            WinSysmsgArm64.StoreVector(f.Slot.Sm, ac);
        }
        else
        {
            WinSysmsgAmd64.StoreVector(f.Slot.Sm, ac);
        }
    }
}

[SupportedOSPlatform("windows")]
public sealed partial class WinAddressSpace
{
    private static bool IsArm64 => WinPlatform.IsArm64;

    // continuationsIn lists the addresses in the block at b where threads continue (Go: continuationsIn).
    internal List<ulong> ContinuationsIn(ulong b)
    {
        var o = new List<ulong>();
        if (IsArm64)
        {
            return o;
        }
        lock (Sp.Mu)
        {
            foreach (WinThread th in Sp.Threads.Values)
            {
                ulong pc = th.RestartPC;
                if (pc - b < WinEngine.BlockSize)
                {
                    o.Add(pc);
                }
            }
        }
        IslandsMu.RLock();
        try
        {
            foreach (Island isl in Islands.Values)
            {
                isl.Arena.Resumes(pc =>
                {
                    if (pc - b < WinEngine.BlockSize)
                    {
                        o.Add(pc);
                    }
                });
            }
        }
        finally
        {
            IslandsMu.RUnlock();
        }
        return o;
    }

    // restartInsideLocked reports whether a thread continues inside a span of a patch (Go: restartInsideLocked).
    internal bool RestartInsideLocked(ulong b, List<PatchSpan>? spans)
    {
        if (IsArm64 || spans is null || spans.Count == 0)
        {
            return false;
        }
        lock (Sp.Mu)
        {
            foreach (WinThread th in Sp.Threads.Values)
            {
                ulong pc = th.RestartPC;
                if (pc - b >= WinEngine.BlockSize)
                {
                    continue;
                }
                int off = (int)(pc - b);
                if (spans.Exists(s => off >= s.Lo && off < s.Hi))
                {
                    return true;
                }
            }
        }
        return false;
    }

    // relocatedEntryLocked returns the slot entry of a relocated instruction at pc (Go: relocatedEntryLocked).
    internal bool RelocatedEntryLocked(ulong pc, bool syscall, EpochReader? reader, out ulong entry)
    {
        entry = 0;
        if (!Blocks.TryGetValue(WinEngine.BlockRound(pc), out ExecBlock? blk) || blk.State != BlockState.Exec || blk.Sites is null)
        {
            return false;
        }
        if (!blk.Sites.TryGetValue((ushort)(pc - blk.Base), out WinSite ws))
        {
            return false;
        }
        SiteInfo s = ws.Amd;
        if (s.Entry == 0 || (s.Kind == Amd64SiteKind.Syscall && !syscall))
        {
            return false;
        }
        PinSlotLocked(reader, s.Entry);
        entry = s.Entry;
        return true;
    }

    // jumpTailLocked returns the slot tail of a thread right behind a replaced SYSCALL (Go: jumpTailLocked).
    internal bool JumpTailLocked(ulong pc, EpochReader? reader, out ulong tail)
    {
        tail = 0;
        if (!Blocks.TryGetValue(WinEngine.BlockRound(pc), out ExecBlock? blk) || blk.State != BlockState.Exec || pc - blk.Base < WinLayoutAmd64.SiteLen || blk.Sites is null)
        {
            return false;
        }
        if (!blk.Sites.TryGetValue((ushort)(pc - blk.Base - WinLayoutAmd64.SiteLen), out WinSite ws) || ws.Amd.Kind != Amd64SiteKind.WinJump)
        {
            return false;
        }
        PinSlotLocked(reader, ws.Amd.Tail);
        tail = ws.Amd.Tail;
        return true;
    }

    /// <summary>Whether [addr, addr+n) lies in the guest range (Go: inGuestRange).</summary>
    internal bool InGuestRange(ulong addr, int n) =>
        n > 0 && addr >= P.UserMin && addr <= P.UserMax && (ulong)n <= P.UserMax - addr;

    /// <summary>Reads guest memory of the stub (Go: readGuest).</summary>
    internal bool ReadGuest(ulong addr, Span<byte> buf)
    {
        if (!InGuestRange(addr, buf.Length))
        {
            return false;
        }
        return Nt.ReadProcessMemory(Sp.Proc, addr, buf, out ulong n) == 0 && n == (ulong)buf.Length;
    }

    private bool WritableRegion(ulong addr, out ulong regionEnd)
    {
        regionEnd = 0;
        if (Nt.VirtualQueryEx(Sp.Proc, addr, out Nt.MemoryBasicInformation mbi) != 0)
        {
            return false;
        }
        if (mbi.State != WinNt.MemCommit || (mbi.Protect != WinNt.PageReadWrite && mbi.Protect != WinNt.PageExecuteReadWrite))
        {
            return false;
        }
        regionEnd = mbi.BaseAddress + mbi.RegionSize;
        return true;
    }

    /// <summary>Writes guest memory of a writable committed region (Go: writeGuestWritable).</summary>
    internal bool WriteGuestWritable(ulong addr, ReadOnlySpan<byte> buf)
    {
        if (!InGuestRange(addr, buf.Length))
        {
            return false;
        }
        lock (Mu)
        {
            if (Released || !WritableRegion(addr, out ulong end) || end < addr + (ulong)buf.Length)
            {
                return false;
            }
            return Nt.WriteProcessMemory(Sp.Proc, addr, buf, out ulong n) == 0 && n == (ulong)buf.Length;
        }
    }

    /// <summary>Writes guest memory that spans writable regions; bad is the first address that failed (Go: writeGuestSpanWritable).</summary>
    internal bool WriteGuestSpanWritable(ulong addr, ReadOnlySpan<byte> buf, out ulong bad)
    {
        bad = addr;
        if (!InGuestRange(addr, buf.Length))
        {
            return false;
        }
        lock (Mu)
        {
            if (Released)
            {
                return false;
            }
            ulong end = addr + (ulong)buf.Length;
            for (ulong cur = addr; cur < end;)
            {
                if (!WritableRegion(cur, out ulong regionEnd) || regionEnd <= cur)
                {
                    bad = cur;
                    return false;
                }
                cur = regionEnd;
            }
            if (Nt.WriteProcessMemory(Sp.Proc, addr, buf, out ulong n) != 0 || n != (ulong)buf.Length)
            {
                bad = addr + n;
                return false;
            }
            bad = 0;
            return true;
        }
    }

    // ---- patchPage ----

    /// <summary>Patches one code page copy (Go: patchPage).</summary>
    internal (Dictionary<ushort, WinSite>?, List<WinSlotRef>?, List<PatchSpan>?, List<ushort>?) PatchPage(TaskContext ctx, IMemoryManager mm, ulong b, byte[] page, bool writable, List<ulong>? continuations) =>
        IsArm64 ? PatchPageArm64(ctx, mm, b, page) : PatchPageAmd64(ctx, mm, b, page, writable, continuations ?? []);

    private (Dictionary<ushort, WinSite>?, List<WinSlotRef>?, List<PatchSpan>?, List<ushort>?) PatchPageAmd64(TaskContext ctx, IMemoryManager mm, ulong b, byte[] page, bool writable, List<ulong> continuations)
    {
        byte[] before = NeighborBytes(b, true, PatcherAmd64.ScanLead);
        byte[] after = NeighborBytes(b, false, PatcherAmd64.MaxInsnLen);
        List<Amd64Site> found = PatcherAmd64.Scan(before, page, after);
        bool hasRaw = PatcherAmd64.HasRemainingKernelExit(before, page, after);
        if (found.Count == 0 && !hasRaw)
        {
            return (null, null, null, null);
        }
        CodeScope scope = P.ScopeOf(ctx, mm, b);
        if (writable && scope.Unbacked)
        {
            return (null, null, null, null);
        }
        byte[] origPage = (byte[])page.Clone();
        JmpPlanner? plan = null;
        byte[] jmpBefore = [];
        if (P.Fast && found.Count > 0)
        {
            jmpBefore = NeighborBytes(b, true, StubCodeAmd64.JmpNeighborLen);
            byte[] jmpAfter = NeighborBytes(b, false, StubCodeAmd64.JmpNeighborLen);
            plan = new JmpPlanner(jmpBefore, origPage, jmpAfter);
            foreach (ulong pc in continuations)
            {
                plan.RestartAt((int)(pc - b));
            }
        }
        var keep = new List<Amd64Site>();
        var slots = new List<WinSlotRef>();
        var spans = new List<PatchSpan>();
        var prevTail = new List<ushort>();
        void AddPrevTail(int negOff)
        {
            if ((int)WinEngine.BlockSize + negOff < 0)
            {
                return;
            }
            ushort want = (ushort)((int)WinEngine.BlockSize + negOff);
            if (!prevTail.Contains(want))
            {
                prevTail.Add(want);
            }
        }
        var sites = new Dictionary<ushort, WinSite>(found.Count);
        int jumpEnd = 0, prevEnd = 0;
        foreach (Amd64Site s in found)
        {
            int floor = Math.Max(jumpEnd, prevEnd);
            prevEnd = Math.Max(prevEnd, s.Offset + s.Len);
            ulong startOff = (ulong)Math.Max(s.Offset, 0);
            ulong endOff = (ulong)Math.Min(s.Offset + s.Len, (int)WinEngine.BlockSize);
            if (scope.Proven() && !scope.ContainsRange(b + startOff, endOff - startOff))
            {
                continue;
            }
            if (jumpEnd > 0 && s.Offset < jumpEnd)
            {
                continue;
            }
            if (P.Fast && s.Offset >= 0)
            {
                switch (s.Kind)
                {
                    case Amd64SiteKind.Syscall:
                    {
                        SitePlan pl = plan!.PlanSite(s.Offset, floor);
                        if (pl.Kind == PlanKind.Pre && scope.Proven() && !scope.ContainsRange(b + (ulong)pl.Start, (ulong)(s.Offset - pl.Start)))
                        {
                            pl = new SitePlan(PlanKind.Trap, pl.Reject, null, 0);
                        }
                        if (pl.Kind == PlanKind.Post)
                        {
                            if (PatchJump(ctx, mm, b, page, s.Offset, pl.Reloc!, out int end, out ulong tail, out WinSlotRef r))
                            {
                                jumpEnd = end;
                                sites[(ushort)s.Offset] = new WinSite(new SiteInfo(Amd64SiteKind.WinJump, Tail: tail));
                                slots.Add(r);
                                spans.Add(new PatchSpan(s.Offset + 1, end));
                                continue;
                            }
                        }
                        else if (pl.Kind == PlanKind.Pre)
                        {
                            if (PatchJumpBefore(ctx, mm, b, page, s.Offset, pl, out WinSlotRef pref, out ulong pslotVA, out byte[] insn))
                            {
                                jumpEnd = s.Offset;
                                slots.Add(pref);
                                spans.Add(new PatchSpan(pl.Start + 1, s.Offset));
                                foreach ((ushort k, SiteInfo v) in PatcherAmd64.PreWindowSites(pl.Start, pslotVA, insn, s))
                                {
                                    sites[k] = new WinSite(v);
                                }
                                keep.Add(s);
                                continue;
                            }
                        }
                        else
                        {
                            Interlocked.Increment(ref WinArch.SitesTrap[(int)pl.Reject]);
                        }
                        break;
                    }
                    case Amd64SiteKind.RDFSBASE or Amd64SiteKind.RDGSBASE:
                        if (PatchTLSBaseJump(ctx, mm, b, plan!, jmpBefore, origPage, page, s, out WinSlotRef tref))
                        {
                            slots.Add(tref);
                            spans.Add(new PatchSpan(s.Offset + 1, s.Offset + s.Len));
                            continue;
                        }
                        break;
                    case Amd64SiteKind.GSMem:
                        if (PatchGSMovJump(ctx, mm, b, plan!, jmpBefore, origPage, page, s, out GsMovPlan gp, out WinSlotRef gref))
                        {
                            sites[(ushort)s.Offset] = new WinSite(new SiteInfo(Amd64SiteKind.GSMem, gp.Reg, gp.Scratch, gp.Wide, gp.Store, (byte)s.Len, gp.Disp));
                            slots.Add(gref);
                            spans.Add(new PatchSpan(s.Offset + 1, s.Offset + s.Len));
                            continue;
                        }
                        break;
                }
            }
            keep.Add(s);
            if (s.Offset >= 0)
            {
                sites[(ushort)s.Offset] = new WinSite(new SiteInfo(s.Kind, s.Reg, Wide: s.Wide, Length: (byte)s.Len));
            }
            else
            {
                AddPrevTail(s.Offset);
            }
        }
        try
        {
            PatcherAmd64.Patch(page, keep);
        }
        catch (Exception)
        {
            DiscardSlotRefs(slots);
            throw;
        }
        List<Amd64HiddenExit> hidden = PatcherAmd64.ScanHiddenExits(before, origPage, after, page);
        if (hidden.Count > 0)
        {
            bool InJumpSpan(int off) => spans.Exists(sp => off >= sp.Lo - 1 && off < sp.Hi);
            var filtered = new List<Amd64HiddenExit>();
            foreach (Amd64HiddenExit h0 in hidden)
            {
                Amd64HiddenExit h = h0;
                if (h.ExitOffset < 0 && b < WinEngine.BlockSize)
                {
                    continue;
                }
                if (h.ExitOffset >= 0 && h.ExitOffset < page.Length && InJumpSpan(h.ExitOffset))
                {
                    continue;
                }
                if (h.HasOuter)
                {
                    if (h.OuterOffset < 0 && b < WinEngine.BlockSize)
                    {
                        h.HasOuter = false;
                    }
                    else if (h.OuterOffset >= 0 && h.OuterOffset < page.Length && InJumpSpan(h.OuterOffset))
                    {
                        h.HasOuter = false;
                    }
                }
                if (h.ExitOffset >= page.Length && (!h.HasOuter || h.OuterOffset >= page.Length))
                {
                    continue;
                }
                filtered.Add(h);
            }
            (List<Amd64Site> added, List<ushort> hiddenPrev) = PatcherAmd64.ApplyHiddenExits(page, origPage, filtered);
            foreach (Amd64Site s in added)
            {
                sites[(ushort)s.Offset] = new WinSite(new SiteInfo(s.Kind, Length: (byte)s.Len));
            }
            foreach (ushort off in hiddenPrev)
            {
                if (!prevTail.Contains(off))
                {
                    prevTail.Add(off);
                }
            }
        }
        return (sites, slots, spans, prevTail);
    }

    // patchJump replaces a SYSCALL with a JMP to a slot that runs it and the relocated instructions behind it (Go: patchJump).
    private bool PatchJump(TaskContext ctx, IMemoryManager mm, ulong b, byte[] page, int off, byte[] reloc, out int end, out ulong tail, out WinSlotRef r)
    {
        ulong site = b + (ulong)off;
        int spanLen = Math.Max(StubCodeAmd64.JmpLen, WinLayoutAmd64.SiteLen + reloc.Length);
        IslandSlot rec = IslandSlot.Plain(site, WinLayoutAmd64.SlotSize);
        rec.Resume = site + WinLayoutAmd64.SiteLen + (ulong)reloc.Length;
        bool ok = InstallSlot(ctx, mm, rec, (buf, slotVA) =>
        {
            StubCodeAmd64.EncodeJmpSite(page, off, spanLen, site, slotVA);
            StubCodeAmd64.EncodeWinSlot(buf, slotVA, site, P.SpillVA(), reloc);
        }, out ulong va, out r, out Exception? err);
        if (ok)
        {
            try
            {
                StubCodeAmd64.PatchJmpSite(page, off, spanLen, site, va);
            }
            catch (Exception e)
            {
                DiscardSlotRefs([r]);
                ok = false;
                err = e;
            }
        }
        if (!ok)
        {
            if (WinDebugTrace.TraceEvents)
            {
                WinDebugTrace.Tracef($"no trampoline slot for the SYSCALL at {WinNt.Hex(site)}: {err?.Message}");
            }
            Interlocked.Increment(ref WinArch.SitesNoSlot);
            end = 0;
            tail = 0;
            r = default;
            return false;
        }
        Interlocked.Increment(ref WinArch.SitesPost);
        end = off + WinLayoutAmd64.SiteLen + reloc.Length;
        tail = va + (ulong)StubCodeAmd64.SlotTailOffset;
        return true;
    }

    // patchJumpBefore replaces the instructions in front of a SYSCALL with a JMP to a pre-window slot (Go: patchJumpBefore).
    private bool PatchJumpBefore(TaskContext ctx, IMemoryManager mm, ulong b, byte[] page, int off, SitePlan pl, out WinSlotRef r, out ulong slotVA, out byte[] insn)
    {
        r = default;
        slotVA = 0;
        insn = [];
        if (StubCodeAmd64.InsnOffsets(pl.Reloc) is not { } offsets)
        {
            return false;
        }
        insn = offsets;
        ulong site = b + (ulong)off, jmpVA = b + (ulong)pl.Start;
        var rec = new IslandSlot { Site = site, Size = WinLayoutAmd64.SlotSize, JmpVA = jmpVA, Resume = site + WinLayoutAmd64.SiteLen, Insn = insn };
        bool ok = InstallSlot(ctx, mm, rec, (buf, va) =>
        {
            StubCodeAmd64.EncodeJmpSite(page, pl.Start, off - pl.Start, jmpVA, va);
            StubCodeAmd64.EncodeWinPreSlot(buf, va, site, P.SpillVA(), pl.Reloc);
        }, out ulong sva, out r, out Exception? err);
        if (ok)
        {
            try
            {
                StubCodeAmd64.PatchJmpSite(page, pl.Start, off - pl.Start, jmpVA, sva);
            }
            catch (Exception e)
            {
                DiscardSlotRefs([r]);
                ok = false;
                err = e;
            }
        }
        if (!ok)
        {
            if (WinDebugTrace.TraceEvents)
            {
                WinDebugTrace.Tracef($"no trampoline slot for the instructions before the SYSCALL at {WinNt.Hex(site)}: {err?.Message}");
            }
            Interlocked.Increment(ref WinArch.SitesNoSlot);
            return false;
        }
        Interlocked.Increment(ref WinArch.SitesPre);
        slotVA = sva;
        return true;
    }

    // patchTLSBaseJump replaces RDFSBASE or RDGSBASE with a JMP to a slot (Go: patchTLSBaseJump).
    private bool PatchTLSBaseJump(TaskContext ctx, IMemoryManager mm, ulong b, JmpPlanner plan, byte[] before, byte[] origPage, byte[] page, Amd64Site s, out WinSlotRef r)
    {
        r = default;
        if (StubCodeAmd64.HasPrefixBefore(before, origPage, s.Offset) || !plan.CanReplaceInPlace(s.Offset, s.Len))
        {
            return false;
        }
        ulong site = b + (ulong)s.Offset;
        bool isGS = s.Kind == Amd64SiteKind.RDGSBASE;
        bool ok = InstallSlot(ctx, mm, IslandSlot.Plain(site, WinLayoutAmd64.TLSSlotSize), (buf, va) =>
        {
            StubCodeAmd64.EncodeJmpSite(page, s.Offset, s.Len, site, va);
            StubCodeAmd64.EncodeWinTLSBaseSlot(buf, va, site, s.Len, s.Reg, s.Wide, isGS);
        }, out ulong sva, out r, out _);
        if (ok)
        {
            try
            {
                StubCodeAmd64.PatchJmpSite(page, s.Offset, s.Len, site, sva);
            }
            catch (Exception)
            {
                DiscardSlotRefs([r]);
                ok = false;
            }
        }
        return ok;
    }

    // patchGSMovJump replaces a GS-segment MOV with a JMP to a slot (Go: patchGSMovJump).
    private bool PatchGSMovJump(TaskContext ctx, IMemoryManager mm, ulong b, JmpPlanner plan, byte[] before, byte[] origPage, byte[] page, Amd64Site s, out GsMovPlan gp, out WinSlotRef r)
    {
        r = default;
        gp = default;
        if (StubCodeAmd64.HasPrefixBefore(before, origPage, s.Offset) || !plan.CanReplaceInPlace(s.Offset, s.Len))
        {
            return false;
        }
        if (!StubCodeAmd64.PlanGSMov(origPage.AsSpan(s.Offset, s.Len), out GsMovPlan p))
        {
            return false;
        }
        gp = p;
        ulong site = b + (ulong)s.Offset;
        bool ok = InstallSlot(ctx, mm, IslandSlot.Plain(site, WinLayoutAmd64.GSMovSlotSize), (buf, va) =>
        {
            StubCodeAmd64.EncodeJmpSite(page, s.Offset, s.Len, site, va);
            StubCodeAmd64.EncodeWinGSMovSlot(buf, va, site, s.Len, p);
        }, out ulong sva, out r, out _);
        if (ok)
        {
            try
            {
                StubCodeAmd64.PatchJmpSite(page, s.Offset, s.Len, site, sva);
            }
            catch (Exception)
            {
                DiscardSlotRefs([r]);
                ok = false;
            }
        }
        return ok;
    }

    private (Dictionary<ushort, WinSite>?, List<WinSlotRef>?, List<PatchSpan>?, List<ushort>?) PatchPageArm64(TaskContext ctx, IMemoryManager mm, ulong b, byte[] page)
    {
        var sites = new Dictionary<ushort, WinSite>();
        var slots = new List<WinSlotRef>();
        CodeScope? scope = null;
        foreach (Arm64PatchSite s in PatcherArm64.Scan(page))
        {
            uint imm;
            switch (s.Kind)
            {
                case Arm64SiteKind.SVC:
                    if (s.Orig != PatcherArm64.SVC0)
                    {
                        scope ??= P.ScopeOf(ctx, mm, b);
                        if (!scope.Value.ContainsRange(b + s.Offset, 4))
                        {
                            continue;
                        }
                    }
                    else if (P.Fast && FastBranch(ctx, mm, b + s.Offset, out uint word, out WinSlotRef r))
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)s.Offset), word);
                        slots.Add(r);
                        continue;
                    }
                    imm = WinArch.BrkSyscall;
                    break;
                case Arm64SiteKind.CTR:
                    imm = WinArch.BrkCTR;
                    break;
                case Arm64SiteKind.MSR:
                    imm = WinArch.BrkMSRTLS;
                    break;
                case Arm64SiteKind.MRS:
                    if (!P.Fast || s.Reg == 31)
                    {
                        continue;
                    }
                    if (s.Reg != 18 && FastTLSBranch(ctx, mm, b + s.Offset, s.Reg, out uint tword, out WinSlotRef tr))
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)s.Offset), tword);
                        slots.Add(tr);
                        continue;
                    }
                    imm = WinArch.BrkMRSTLS;
                    break;
                default:
                    continue;
            }
            BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan((int)s.Offset), WinArch.BrkWord(imm));
            sites[(ushort)s.Offset] = new WinSite(default, s.Kind, s.Reg);
        }
        for (int off = 0; off + 4 <= page.Length; off += 4)
        {
            uint w = BinaryPrimitives.ReadUInt32LittleEndian(page.AsSpan(off));
            if (PatcherArm64.IsDataCacheMaintenance(w) || (w & ~PatcherArm64.RegMask) == WinArch.Arm64ICIVAU)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(page.AsSpan(off), PatcherArm64.NOP);
            }
        }
        return (sites, slots, null, null);
    }

    // fastTLSBranch replaces an mrs of TPIDR_EL0 with a branch to a TLS slot (Go: fastTLSBranch).
    private bool FastTLSBranch(TaskContext ctx, IMemoryManager mm, ulong site, byte reg, out uint word, out WinSlotRef r)
    {
        word = 0;
        bool ok = InstallSlot(ctx, mm, IslandSlot.Plain(site, StubCodeArm64.WinTLSSlotSize), (buf, va) => StubCodeArm64.EncodeWinTLSSlot(buf, va, site, reg), out ulong slotVA, out r, out Exception? err);
        if (ok)
        {
            try
            {
                word = PatcherArm64.EncodeBranch(site, slotVA);
            }
            catch (Exception e)
            {
                DiscardSlotRefs([r]);
                ok = false;
                err = e;
            }
        }
        if (!ok && WinDebugTrace.TraceEvents)
        {
            WinDebugTrace.Tracef($"no trampoline slot for the mrs at {WinNt.Hex(site)}: {err?.Message}");
        }
        return ok;
    }

    // fastBranch replaces an svc with a branch to a syscall slot (Go: fastBranch).
    private bool FastBranch(TaskContext ctx, IMemoryManager mm, ulong site, out uint word, out WinSlotRef r)
    {
        word = 0;
        bool ok = InstallSlot(ctx, mm, IslandSlot.Plain(site, WinLayoutArm64.SlotSize), (buf, va) => StubCodeArm64.EncodeWinSlot(buf, va, site, P.SpillVA()), out ulong slotVA, out r, out Exception? err);
        if (ok)
        {
            try
            {
                word = PatcherArm64.EncodeBranch(site, slotVA);
            }
            catch (Exception e)
            {
                DiscardSlotRefs([r]);
                ok = false;
                err = e;
            }
        }
        if (!ok && WinDebugTrace.TraceEvents)
        {
            WinDebugTrace.Tracef($"no trampoline slot for the svc at {WinNt.Hex(site)}: {err?.Message}");
        }
        return ok;
    }
}

[SupportedOSPlatform("windows")]
public sealed partial class WinPlatform
{
    /// <summary>Which bytes of the block at b the scan may rewrite (Go: scopeOf).</summary>
    internal CodeScope ScopeOf(TaskContext ctx, object? m, ulong b)
    {
        if (m is not IExecImageProvider im)
        {
            return new CodeScope(true, false, false, null);
        }
        ExecImage info = im.ExecImageAt(ctx, new Addr(b));
        if (info.Kind != MappingKind.MappingFile)
        {
            return new CodeScope(false, true, true, null);
        }
        if (!Images.Lookup(info.Device, info.Inode, out CodeImage? ci))
        {
            ci = ReadImage(info.File);
            Images.Store(info.Device, info.Inode, ci);
        }
        info.Release?.Invoke();
        if (ci is null || !ci.Bias(b, info.Offset, out ulong bias))
        {
            return new CodeScope(false, true, true, null);
        }
        List<Span64> spans = ci.CodeInRange(b, WinEngine.BlockSize, bias);
        return spans.Count == 0 ? new CodeScope(false, true, false, null) : new CodeScope(false, false, false, spans);
    }

    // readImage parses the headers of a file read through r (Go: parseCodeImage).
    private static CodeImage? ReadImage(Secio.IReaderAt? r)
    {
        if (r is null)
        {
            return null;
        }
        var ms = new MemoryStream();
        byte[] buf = new byte[1 << 16];
        long off = 0;
        while (true)
        {
            Errno e = r.ReadAt(buf, off, out int n);
            ms.Write(buf, 0, n);
            off += n;
            if (n == 0 || e != Errno.NOERRNO)
            {
                break;
            }
        }
        return CodeImage.Parse(ms.ToArray(), IsArm64, out _);
    }
}
