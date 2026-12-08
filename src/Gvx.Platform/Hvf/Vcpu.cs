// Port of pkg/sentry/platform/hvf/vcpu_darwin_arm64.go and the vcpuWorker
// type of worker_darwin.go: one vCPU, its dedicated thread, and the arm64
// run loop that moves state between arch.Context64, the CommPage, and the
// vCPU.
//
// Every user translation uses ASID 0, and a vCPU flushes its TLB through the
// stub when the address space or its generation changes. Pointer
// authentication stays off (SCTLR_EL1 leaves EnIA, EnIB, EnDA, and EnDB
// clear). TPIDRRO_EL0 stays zero.

using System.Runtime.Versioning;
using Gvx.Abi;
using Gvx.Interop;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sync;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using L = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Hvf;

/// <summary>The translation state a vCPU last flushed for (syncState).</summary>
internal record struct SyncState(ulong PT, ulong Tlb);

/// <summary>The state the current reload entry asked the stub to establish (entryState).</summary>
internal record struct EntryState(ulong PT, ulong Tlb, ulong IC, bool FlushedTLB, bool FlushedIC);

/// <summary>How the run loop re-enters hv_vcpu_run (runResumeKind).</summary>
internal enum RunResumeKind : byte
{
    /// <summary>Parked at reloadAddr; prepare the entry first.</summary>
    FromReload,

    /// <summary>Stopped mid-flight; resume without changing the CommPage.</summary>
    MidFlight,

    /// <summary>Stopped inside the spill routine; let it finish.</summary>
    FinishSpill,
}

/// <summary>One vCPU and its thread (vcpuWorker).</summary>
internal sealed partial class VcpuWorker
{
    internal readonly VmState? VM;
    internal readonly int Slot;
    internal readonly KernelComm? Comm;

    // Set by the worker thread before it reports ready.
    internal ulong ID;
    internal nint ExitPtr;

    private SwitchReq? _req;
    private int _asleep;
    private byte _burstStreak;
    private ulong _hotSince;
    private readonly Notification _wake = new();
    private int _quit;
    private int _exited;

    private Stage1Tables? _curPT;
    private int _inGuest;
    private long _exits;
    private long _enterTLB;
    private Exception? _cancelErr;
    private int _destroyed;
    private int _busy;
    private long _lastPT;
    private long _lastUse;

    // Fields that only the worker thread touches (archWorker).
    internal bool NeedsReset;
    internal SyncState Synced;
    internal EntryState Entry;
    internal RunResumeKind Resume;
    internal IDRegisters Ids;
    internal int UnknownExits;
    internal long ICFlushCount;
    internal long TLBFlushCount;
    internal ulong CheckedCounterGen;

    internal VcpuWorker(VmState? vm, int slot, KernelComm? comm)
    {
        VM = vm;
        Slot = slot;
        Comm = comm;
    }

    internal bool Busy => Volatile.Read(ref _busy) != 0;

    internal bool TryClaim() => Interlocked.CompareExchange(ref _busy, 1, 0) == 0;

    internal void Unclaim() => Interlocked.Exchange(ref _busy, 0);

    internal ulong LastPT
    {
        get => (ulong)Interlocked.Read(ref _lastPT);
        set => Interlocked.Exchange(ref _lastPT, (long)value);
    }

    internal ulong LastUse
    {
        get => (ulong)Interlocked.Read(ref _lastUse);
        set => Interlocked.Exchange(ref _lastUse, (long)value);
    }

    internal bool Quit
    {
        get => Volatile.Read(ref _quit) != 0;
        set => Volatile.Write(ref _quit, value ? 1 : 0);
    }

    internal bool InGuest => Volatile.Read(ref _inGuest) != 0;

    internal ulong Exits => (ulong)Interlocked.Read(ref _exits);

    internal bool Destroyed => Volatile.Read(ref _destroyed) != 0;

    /// <summary>Makes a running vCPU exit; when it does not run, the next run returns at once (cancel).</summary>
    internal void Cancel()
    {
        if (VM is null || !OperatingSystem.IsMacOS())
        {
            return;
        }
        if (HvCalls.VCPUsExit(ID) is { } err && !Destroyed)
        {
            Gvx.Log.Warningf($"hvf: cancel vCPU {ID}: {err.Message}");
            Interlocked.CompareExchange(ref _cancelErr, err, null);
        }
    }

    /// <summary>Returns when the vCPU no longer runs guest code entered before the generation reached target (quiesce).</summary>
    internal void Quiesce(Stage1Tables pt, ulong target)
    {
        bool cancelled = false;
        for (int i = 1; ; i++)
        {
            if (Volatile.Read(ref _curPT) != pt || !InGuest || (ulong)Interlocked.Read(ref _enterTLB) >= target)
            {
                return;
            }
            if (!cancelled || (i & 0x3ff) == 0)
            {
                Cancel();
                cancelled = true;
            }
            Thread.Yield();
        }
    }

    /// <summary>Returns when the vCPU leaves the guest, re-sending the cancel at intervals (awaitExit).</summary>
    internal void AwaitExit(ulong exits)
    {
        for (int i = 1; InGuest && Exits == exits; i++)
        {
            if ((i & 0x3ff) == 0)
            {
                Cancel();
            }
            Thread.Yield();
        }
    }

    /// <summary>Hands a request to an idle worker; reports whether it woke a parked thread (submit).</summary>
    internal bool Submit(SwitchReq r)
    {
        Volatile.Write(ref _req, r);
        if (Volatile.Read(ref _exited) != 0)
        {
            FailPending();
            return false;
        }
        if (Volatile.Read(ref _asleep) != 0)
        {
            Poke();
            return true;
        }
        return false;
    }

    /// <summary>Completes a request that no worker thread will run (failPending).</summary>
    internal void FailPending()
    {
        if (Interlocked.Exchange(ref _req, null) is { } r)
        {
            r.Err = Hvf.ErrPlatformClosed;
            r.Finish();
        }
    }

    internal void Poke() => _wake.Notify();

    private bool SpinWaitRequestFrom(ulong start, ulong budget)
    {
        if (budget == 0)
        {
            return Volatile.Read(ref _req) is not null || Quit;
        }
        for (int i = 1; ; i++)
        {
            if (Volatile.Read(ref _req) is not null || Quit)
            {
                return true;
            }
            HvCounters.Yield();
            if ((i & 63) == 0 && HvCounters.SystemCounter() - start >= budget)
            {
                return false;
            }
        }
    }

    /// <summary>Waits for a request; null when the worker must exit (nextRequest).</summary>
    internal SwitchReq? NextRequest() => NextRequestWith(Hvf.ActivePolicy());

    internal SwitchReq? NextRequestWith(HandoffPolicy p)
    {
        ulong waitStart = 0;
        while (true)
        {
            if (Interlocked.Exchange(ref _req, null) is { } r)
            {
                if (waitStart == 0 || HvCounters.SystemCounter() - waitStart <= p.BurstWindow)
                {
                    if (_burstStreak < Hvf.HandoffBurstThreshold)
                    {
                        _burstStreak++;
                    }
                }
                else
                {
                    _burstStreak = 0;
                }
                return r;
            }
            if (Quit)
            {
                return null;
            }
            ulong now = HvCounters.SystemCounter();
            if (waitStart == 0)
            {
                waitStart = now;
            }
            ulong budget = p.WorkerCold;
            if (_burstStreak >= Hvf.HandoffBurstThreshold)
            {
                budget = p.WorkerSpin;
                if (p.YieldInterval != 0 && now - _hotSince >= p.YieldInterval)
                {
                    _hotSince = now;
                    Thread.Yield();
                }
            }
            else
            {
                _hotSince = now;
            }
            if (SpinWaitRequestFrom(now, budget))
            {
                waitStart = 0;
                continue;
            }
            Volatile.Write(ref _asleep, 1);
            if (Volatile.Read(ref _req) is null && !Quit)
            {
                _wake.Receive();
            }
            Volatile.Write(ref _asleep, 0);
            _hotSince = HvCounters.SystemCounter();
        }
    }

    /// <summary>Starts the worker thread and waits until its vCPU exists.</summary>
    internal static Exception? StartThread(VcpuWorker w, WorkerPool pool)
    {
        if (!OperatingSystem.IsMacOS())
        {
            pool.WorkerDone();
            return Hvf.ErrUnsupportedOS;
        }
        Exception? initErr = null;
        using ManualResetEventSlim ready = new(false);
        Thread t = new(() => w.Run(pool, e =>
        {
            initErr = e;
            ready.Set();
        }))
        {
            IsBackground = true,
            Name = $"hvf-vcpu-{w.Slot}",
        };
        t.Start();
        ready.Wait();
        return initErr;
    }

    /// <summary>The worker thread (run).</summary>
    private void Run(WorkerPool pool, Action<Exception?> ready)
    {
        try
        {
            if (!OperatingSystem.IsMacOS())
            {
                ready(Hvf.ErrUnsupportedOS);
                return;
            }
            if (InitVCPU() is { } err)
            {
                ready(err);
                return;
            }
            ready(null);
            while (NextRequest() is { } r)
            {
                Exception? e = RunSwitch(r, out SignalInfo? info, out AccessType at);
                r.Info = info;
                r.At = at;
                r.Err = e;
                r.Finish();
            }
            Volatile.Write(ref _exited, 1);
            FailPending();
            Volatile.Write(ref _destroyed, 1);
            if (HvCalls.VCPUDestroy(ID) is { } derr)
            {
                pool.Record(new WrappedError($"hvf: destroy vCPU {ID}: {derr.Message}", derr));
            }
        }
        finally
        {
            pool.WorkerDone();
        }
    }

    /// <summary>Creates the vCPU on this thread and loads the fixed EL1 state (initVCPU).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? InitVCPU()
    {
        if (HvCalls.VCPUCreate(out ulong id, out nint exit) is { } err)
        {
            return err;
        }
        ID = id;
        ExitPtr = exit;
        if (Configure() is { } cerr)
        {
            Volatile.Write(ref _destroyed, 1);
            return ErrorChain.Join(cerr, HvCalls.VCPUDestroy(id));
        }
        VerifyCounter();
        return null;
    }

    [SupportedOSPlatform("macos")]
    private Exception? Configure()
    {
        if (HvCalls.GetSysReg(ID, Hvf.HvSysRegIDAA64MMFR0, out ulong mmfr0) is { } err)
        {
            return err;
        }
        // PARange bounds the output size; larger values are unused here.
        ulong ips = Math.Min(mmfr0 & 0xf, 5);
        foreach ((uint reg, ulong val) in (ReadOnlySpan<(uint, ulong)>)
            [
                (Hvf.HvSysRegMIDR, HV.HVFMIDREL1),
                (Hvf.HvSysRegMAIR, HV.MAIRNormalWB),
                (Hvf.HvSysRegTCR, HV.TCR(ips)),
                (Hvf.HvSysRegTTBR1, VM!.Kernel.Ttbr1()),
                (Hvf.HvSysRegCPACR, HV.CPACRNoTrap),
                (Hvf.HvSysRegCNTKCTL, HV.CNTKCTLEL0),
                (Hvf.HvSysRegCNTVCTL, Hvf.CntvCtlMasked),
                (Hvf.HvSysRegVBAR, Hvf.KernelVectorVA),
                (Hvf.HvSysRegSPEL1, Comm!.VA),
                (Hvf.HvSysRegTPIDRRO, 0),
                (Hvf.HvSysRegSCTLR, Hvf.SctlrEL1),
            ])
        {
            if (HvCalls.SetSysReg(ID, reg, val) is { } serr)
            {
                return serr;
            }
        }
        if (ReadIDRegisters() is { } rerr)
        {
            return rerr;
        }
        Ids.Counter = VM.GuestCounterValue;
        NeedsReset = true;
        return null;
    }

    /// <summary>Caches the ID registers that the EL0 allowlist masks expose (readIDRegisters).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? ReadIDRegisters()
    {
        foreach ((uint reg, int field) in (ReadOnlySpan<(uint, int)>)
            [(Hvf.HvSysRegMIDR, 0), (Hvf.HvSysRegIDAA64PFR0, 1), (Hvf.HvSysRegIDAA64ISAR0, 2), (Hvf.HvSysRegIDAA64ISAR1, 3), (Hvf.HvSysRegIDAA64MMFR2, 4)])
        {
            if (HvCalls.GetSysReg(ID, reg, out ulong v) is { } err)
            {
                return err;
            }
            switch (field)
            {
                case 0:
                    Ids.MIDR = v;
                    break;
                case 1:
                    Ids.PFR0 = v;
                    break;
                case 2:
                    Ids.ISAR0 = v;
                    break;
                case 3:
                    Ids.ISAR1 = v;
                    break;
                default:
                    Ids.MMFR2 = v;
                    break;
            }
        }
        return null;
    }

    /// <summary>Forgets what the host believes about the vCPU (invalidateState).</summary>
    internal void InvalidateState()
    {
        NeedsReset = true;
        Synced = default;
    }

    /// <summary>Copies the Sentry thread state into the CommPage; ac stays the source of truth (loadContext).</summary>
    internal static Exception? LoadContext(ref HvfCommPageData comm, Arm64Context ac)
    {
        Span<byte> fp = ac.FloatingPointData().Bytes;
        if (fp.Length < ArchKind.FPSIMDBodySize)
        {
            return new Exception($"hvf: floating point state has {fp.Length} bytes, want {ArchKind.FPSIMDBodySize}");
        }
        ref Gvx.Sentry.Arch.Arm64.Registers r = ref ac.Regs;
        comm.Regs = r.Regs;
        comm.SP = r.Sp;
        comm.PC = r.Pc;
        comm.Pstate = r.Pstate & Hvf.PstateUserMask;
        comm.TLS = r.TPIDR_EL0;
        fp.Slice(ArchKind.FPSIMDOffV, VRegsSize).CopyTo(VRegBytes(ref comm));
        comm.FPSR = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(fp[ArchKind.FPSIMDOffFPSR..]);
        comm.FPCR = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(fp[ArchKind.FPSIMDOffFPCR..]);
        return null;
    }

    /// <summary>Copies the CommPage state back into ac (storeContext).</summary>
    internal static void StoreContext(ref HvfCommPageData comm, Arm64Context ac)
    {
        ref Gvx.Sentry.Arch.Arm64.Registers r = ref ac.Regs;
        r.Regs = comm.Regs;
        r.Sp = comm.SP;
        r.Pc = comm.PC;
        r.Pstate = comm.Pstate & Hvf.PstateUserMask;
        r.TPIDR_EL0 = comm.TLS;
        Span<byte> fp = ac.FloatingPointData().Bytes;
        VRegBytes(ref comm).CopyTo(fp[ArchKind.FPSIMDOffV..]);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(fp[ArchKind.FPSIMDOffFPSR..], (uint)comm.FPSR);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(fp[ArchKind.FPSIMDOffFPCR..], (uint)comm.FPCR);
    }

    /// <summary>The size of V0 to V31 (vregsSize).</summary>
    internal const int VRegsSize = 32 * 16;

    private static Span<byte> VRegBytes(ref HvfCommPageData comm) =>
        System.Runtime.InteropServices.MemoryMarshal.AsBytes(new Span<HvfCommPageData>(ref comm)).Slice(Hvf.CommOffVRegs, VRegsSize);

    private ref HvfCommPageData View => ref Comm!.View;

    /// <summary>Executes one Switch request on the worker thread (runSwitch).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? RunSwitch(SwitchReq r, out SignalInfo? info, out AccessType at)
    {
        HvfContext c = r.C!;
        Stage1Tables pt = r.As!.PT;
        Arm64Context ac = r.AC!;
        // Publish the table before any test of its state.
        Volatile.Write(ref _curPT, pt);
        try
        {
            if (LoadContext(ref View, ac) is { } err)
            {
                info = null;
                at = default;
                return err;
            }
            Exception? rerr = RunLoop(c, pt, ac, out info, out at);
            StoreContext(ref View, ac);
            return rerr;
        }
        finally
        {
            Volatile.Write(ref _curPT, null);
        }
    }

    /// <summary>Enters the guest until an exit needs the Sentry (runLoop).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? RunLoop(HvfContext c, Stage1Tables pt, Arm64Context ac, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = default;
        if (c.ConsumeInterrupt())
        {
            return Platform.ErrContextInterrupt;
        }
        Resume = RunResumeKind.FromReload;
        while (true)
        {
            if (Quit && Resume != RunResumeKind.FinishSpill)
            {
                return Hvf.ErrPlatformClosed;
            }
            switch (Resume)
            {
                case RunResumeKind.FromReload:
                    if (PrepareEntry(pt) is { } perr)
                    {
                        return perr;
                    }
                    if (!BeginRun(pt))
                    {
                        continue;
                    }
                    break;
                case RunResumeKind.MidFlight:
                    if (!BeginRun(pt))
                    {
                        // The table went stale or dead before the entry.
                        Exception? cerr = OnCancel(c, pt, out bool d, out info, out at);
                        if (d || cerr is not null)
                        {
                            return cerr;
                        }
                        continue;
                    }
                    break;
                case RunResumeKind.FinishSpill:
                    // The stub spills through TTBR1; announce the entry only.
                    Interlocked.Exchange(ref _inGuest, 1);
                    break;
            }
            Exception? runErr = HvCalls.VCPURun(ID);
            Interlocked.Increment(ref _exits);
            Volatile.Write(ref _inGuest, 0);
            if (runErr is not null)
            {
                InvalidateState();
                return runErr;
            }
            if (Interlocked.Exchange(ref _cancelErr, null) is { } ce)
            {
                InvalidateState();
                return new WrappedError("hvf: a cancellation of the vCPU failed: " + ce.Message, ce);
            }
            Exception? derr = DispatchExit(c, pt, ac, out bool done, out info, out at);
            if (done || derr is not null)
            {
                // A failed exit that leaves the guest live must not enter again.
                return derr;
            }
            if (Resume != RunResumeKind.FinishSpill && c.InterruptPending)
            {
                if (Resume == RunResumeKind.FromReload)
                {
                    // Parked at reloadAddr with the full state in the CommPage.
                    if (Quit)
                    {
                        return Hvf.ErrPlatformClosed;
                    }
                    if (c.ConsumeInterrupt())
                    {
                        return Platform.ErrContextInterrupt;
                    }
                }
                else
                {
                    Exception? cerr2 = OnCancel(c, pt, out bool d2, out info, out at);
                    if (d2 || cerr2 is not null)
                    {
                        return cerr2;
                    }
                }
            }
        }
    }

    /// <summary>Readies PC, PSTATE, TTBR0, and the flush flags of one entry at reloadAddr (prepareEntry).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? PrepareEntry(Stage1Tables pt)
    {
        if (pt.Dead)
        {
            return Hvf.ErrPageTableReleased;
        }
        if (VM is not null && VM.CounterCheckGen != CheckedCounterGen)
        {
            CheckCounterAfterWake(VM.CounterCheckGen);
        }
        if (NeedsReset)
        {
            if (HvCalls.SetReg(ID, Hvf.HvRegCPSR, HV.PstateEL1h) is { } err)
            {
                InvalidateState();
                return err;
            }
            if (HvCalls.SetReg(ID, Hvf.HvRegPC, Hvf.ReloadAddr) is { } err2)
            {
                InvalidateState();
                return err2;
            }
            NeedsReset = false;
        }
        ComputeEntry(pt);
        return null;
    }

    /// <summary>The flush flags and entry state of prepareEntry, without the framework calls.</summary>
    internal void ComputeEntry(Stage1Tables pt)
    {
        ulong tlb = pt.TlbGen;
        ulong ic = VM!.ICGen;
        ulong flags = 0;
        bool flushedTLB = false;
        if (Synced.PT != pt.ID || Synced.Tlb != tlb)
        {
            View.Root = pt.RootIPA();
            flags |= Hvf.FlagFlushTLB;
            flushedTLB = true;
        }
        bool flushedIC = false;
        if (VM.ICFlushed < ic)
        {
            flags |= Hvf.FlagFlushICache;
            flushedIC = true;
        }
        View.Flags = flags;
        Entry = new EntryState(pt.ID, tlb, ic, flushedTLB, flushedIC);
    }

    /// <summary>Announces the entry to quiesce; false when the table changed since prepareEntry (beginRun).</summary>
    internal bool BeginRun(Stage1Tables pt)
    {
        Interlocked.Exchange(ref _enterTLB, (long)Entry.Tlb);
        // Exchange, not a store: memoryBarrier needs a full barrier first.
        Interlocked.Exchange(ref _inGuest, 1);
        if (pt.TlbGen != Entry.Tlb || pt.Dead)
        {
            Volatile.Write(ref _inGuest, 0);
            return false;
        }
        return true;
    }

    /// <summary>Records that the guest ran at EL0 after the entry: the stub completed its flush (guestRan).</summary>
    internal void GuestRan()
    {
        Synced = new SyncState(Entry.PT, Entry.Tlb);
        if (Entry.FlushedTLB)
        {
            Interlocked.Increment(ref TLBFlushCount);
            Entry.FlushedTLB = false;
        }
        if (Entry.FlushedIC)
        {
            VM?.NoteICFlushed(Entry.IC);
            Interlocked.Increment(ref ICFlushCount);
            Entry.FlushedIC = false;
        }
    }

    /// <summary>The consecutive unknown exits that dispatchExit resumes (maxUnknownExits).</summary>
    internal const int MaxUnknownExits = 4096;

    /// <summary>Decodes one exit; done=false means the loop enters the guest again (dispatchExit).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? DispatchExit(HvfContext c, Stage1Tables pt, Arm64Context ac, out bool done, out SignalInfo? info, out AccessType at)
    {
        HypervisorFramework.ReadExit(ExitPtr, out uint reason, out ulong syndrome, out ulong va, out ulong pa);
        if (reason != Hvf.HvExitReasonUnknown)
        {
            UnknownExits = 0;
        }
        switch (reason)
        {
            case Hvf.HvExitReasonCanceled:
                return OnCancel(c, pt, out done, out info, out at);
            case Hvf.HvExitReasonException:
                if (HV.ESREC(syndrome) == HV.ECHVC64)
                {
                    return OnStubExit(ac, out done, out info, out at);
                }
                return OnHypervisorException(pt, syndrome, va, pa, out done, out info, out at);
            case Hvf.HvExitReasonUnknown:
                // A host signal that interrupts hv_vcpu_run probably causes
                // these; the vCPU keeps its registers, so a resume is safe.
                UnknownExits++;
                if (UnknownExits > MaxUnknownExits)
                {
                    InvalidateState();
                    done = true;
                    info = null;
                    at = default;
                    return new Exception($"hvf: {UnknownExits} consecutive vCPU exits with an unknown reason");
                }
                return OnCancel(c, pt, out done, out info, out at);
            default:
                InvalidateState();
                done = true;
                info = null;
                at = default;
                return new Exception($"hvf: unexpected vCPU exit reason {reason} (syndrome=0x{syndrome:x})");
        }
    }

    /// <summary>Resumes after a cancellation unless the Sentry needs the vCPU (onCancel).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? OnCancel(HvfContext c, Stage1Tables pt, out bool done, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = default;
        done = false;
        bool pending = c.InterruptPending;
        bool stale = pt.TlbGen != Entry.Tlb || pt.Dead;
        bool quit = Quit;
        if (!quit && VM is not null && VM.CounterCheckGen != CheckedCounterGen)
        {
            CheckCounterAfterWake(VM.CounterCheckGen);
        }
        if (!pending && !stale && !quit)
        {
            // A stale cancel or a spurious unknown exit: resume where it stopped.
            Resume = RunResumeKind.MidFlight;
            return null;
        }
        if (HvCalls.GetReg(ID, Hvf.HvRegCPSR, out ulong cpsr) is { } err)
        {
            InvalidateState();
            done = true;
            return err;
        }
        if ((cpsr & Hvf.PstateModeMask) == 0)
        {
            // The guest runs at EL0: read its registers from the hardware.
            if (CaptureGuest() is { } cerr)
            {
                InvalidateState();
                done = true;
                return cerr;
            }
            NeedsReset = true;
            GuestRan();
        }
        else
        {
            if (HvCalls.GetReg(ID, Hvf.HvRegPC, out ulong pc) is { } perr)
            {
                InvalidateState();
                done = true;
                return perr;
            }
            if (Hvf.InSpillRoutine(pc))
            {
                // Let the stub spill and reach its HVC.
                Resume = RunResumeKind.FinishSpill;
                return null;
            }
            // The reload routine only reads the CommPage; restart it later.
            NeedsReset = true;
            Synced = default;
        }
        Resume = RunResumeKind.FromReload;
        if (quit)
        {
            done = true;
            return Hvf.ErrPlatformClosed;
        }
        if (pending && c.ConsumeInterrupt())
        {
            done = true;
            return Platform.ErrContextInterrupt;
        }
        return null;
    }

    /// <summary>Decodes an HVC from the EL1 stub; the CommPage holds the guest state (onStubExit).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? OnStubExit(Arm64Context ac, out bool done, out SignalInfo? info, out AccessType at)
    {
        ref HvfCommPageData comm = ref View;
        ExitAction act = Hvf.DecodeStubExit(comm.Vector, comm.ESR, comm.FaultAddr, comm.PC, comm.SP);
        if (comm.Vector == Hvf.VecLowerELSync)
        {
            GuestRan();
        }
        else
        {
            Synced = default;
        }
        Resume = RunResumeKind.FromReload;
        if (!Quit && VM is not null && VM.CounterCheckGen != CheckedCounterGen)
        {
            CheckCounterAfterWake(VM.CounterCheckGen);
        }
        info = null;
        at = default;
        done = true;
        switch (act.Kind)
        {
            case ExitKind.Syscall:
                ac.OrigR0 = comm.Regs[0];
                return null;
            case ExitKind.Signal:
                info = act.Info;
                at = act.At;
                return Platform.ErrContextSignal;
            case ExitKind.WFx:
                // A trapped WFI or WFE returns at once, a spurious wake-up.
                comm.PC += 4;
                Thread.Yield();
                done = false;
                return null;
            case ExitKind.SysReg:
            {
                SysRegISS iss = HV.DecodeSysRegISS(comm.ESR);
                if (!Ids.EmulateSysRegRead(iss, out ulong val))
                {
                    // Writes and unknown registers raise SIGILL, as Linux does.
                    ExitAction ill = Hvf.SignalAction((int)L.SIGILL, Hvf.SigIllIllOpc, comm.PC, AccessType.NoAccess);
                    info = ill.Info;
                    at = ill.At;
                    return Platform.ErrContextSignal;
                }
                if (iss.Rt != 31)
                {
                    comm.Regs[(int)iss.Rt] = val;
                }
                comm.PC += 4;
                done = false;
                return null;
            }
            default:
                InvalidateState();
                return act.Err;
        }
    }

    /// <summary>Decodes an exception that the framework reports directly (onHypervisorException).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? OnHypervisorException(Stage1Tables pt, ulong syndrome, ulong va, ulong pa, out bool done, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = default;
        done = true;
        ExitAction act = Hvf.DecodeHypervisorExit(syndrome, va, pa);
        if (HvCalls.GetReg(ID, Hvf.HvRegCPSR, out ulong cpsr) is { } err)
        {
            InvalidateState();
            return err;
        }
        if ((cpsr & Hvf.PstateModeMask) != 0)
        {
            // Only the stub runs EL1 code, and it uses no trapping instruction.
            InvalidateState();
            return new Exception($"hvf: exception in the EL1 stub (syndrome=0x{syndrome:x} va=0x{va:x} ipa=0x{pa:x} cpsr=0x{cpsr:x})");
        }
        if (act.Kind == ExitKind.WFx)
        {
            GuestRan();
            Thread.Yield();
            return ResumeEL0(pt, out done);
        }
        if (act.Kind == ExitKind.SysReg)
        {
            SysRegISS iss = HV.DecodeSysRegISS(syndrome);
            if (Ids.EmulateSysRegRead(iss, out ulong val))
            {
                GuestRan();
                if (iss.Rt != 31 && HvCalls.SetReg(ID, Hvf.HvRegX0 + iss.Rt, val) is { } serr)
                {
                    InvalidateState();
                    return serr;
                }
                return ResumeEL0(pt, out done);
            }
        }
        // A fault, an unsupported register access, or an unknown exception.
        if (CaptureGuest() is { } cerr)
        {
            InvalidateState();
            return cerr;
        }
        NeedsReset = true;
        GuestRan();
        switch (act.Kind)
        {
            case ExitKind.Signal:
                info = act.Info;
                at = act.At;
                return Platform.ErrContextSignal;
            case ExitKind.SysReg:
            {
                ExitAction ill = Hvf.SignalAction((int)L.SIGILL, Hvf.SigIllIllOpc, View.PC, AccessType.NoAccess);
                info = ill.Info;
                at = ill.At;
                return Platform.ErrContextSignal;
            }
            default:
                InvalidateState();
                return act.Err;
        }
    }

    [SupportedOSPlatform("macos")]
    private Exception? ResumeEL0(Stage1Tables pt, out bool done)
    {
        done = true;
        if (AdvancePC() is { } err)
        {
            return err;
        }
        // A concurrent table change or executable mapping routes the next
        // entry through reloadAddr, so the stub flushes first.
        bool needReload = pt.TlbGen != Entry.Tlb || pt.Dead || (VM is not null && VM.ICFlushed < VM.ICGen);
        if (needReload)
        {
            if (CaptureGuest() is { } cerr)
            {
                InvalidateState();
                return cerr;
            }
            NeedsReset = true;
            Resume = RunResumeKind.FromReload;
            done = false;
            return null;
        }
        Resume = RunResumeKind.MidFlight;
        done = false;
        return null;
    }

    /// <summary>Steps the guest over the trapped instruction (advancePC).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? AdvancePC()
    {
        if (HvCalls.GetReg(ID, Hvf.HvRegPC, out ulong pc) is { } err)
        {
            InvalidateState();
            return err;
        }
        if (HvCalls.SetReg(ID, Hvf.HvRegPC, pc + 4) is { } serr)
        {
            InvalidateState();
            return serr;
        }
        return null;
    }

    /// <summary>Reads the EL0 register state from the hardware into the CommPage (captureGuest).</summary>
    [SupportedOSPlatform("macos")]
    private Exception? CaptureGuest()
    {
        ref HvfCommPageData comm = ref View;
        for (int i = 0; i < 31; i++)
        {
            if (HvCalls.GetReg(ID, Hvf.HvRegX0 + (uint)i, out ulong v) is { } err)
            {
                return err;
            }
            comm.Regs[i] = v;
        }
        if (HvCalls.GetSysReg(ID, Hvf.HvSysRegSPEL0, out ulong sp) is { } e1)
        {
            return e1;
        }
        if (HvCalls.GetReg(ID, Hvf.HvRegPC, out ulong pc) is { } e2)
        {
            return e2;
        }
        if (HvCalls.GetReg(ID, Hvf.HvRegCPSR, out ulong cpsr) is { } e3)
        {
            return e3;
        }
        if (HvCalls.GetSysReg(ID, Hvf.HvSysRegTPIDREL0, out ulong tls) is { } e4)
        {
            return e4;
        }
        if (HvCalls.GetReg(ID, Hvf.HvRegFPCR, out ulong fpcr) is { } e5)
        {
            return e5;
        }
        if (HvCalls.GetReg(ID, Hvf.HvRegFPSR, out ulong fpsr) is { } e6)
        {
            return e6;
        }
        Span<ulong> vregs = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, ulong>(VRegBytes(ref comm));
        for (int i = 0; i < 32; i++)
        {
            if (HvCalls.GetSimdFPReg(ID, (uint)i, out ulong lo, out ulong hi) is { } e7)
            {
                return e7;
            }
            vregs[i * 2] = lo;
            vregs[i * 2 + 1] = hi;
        }
        comm.SP = sp;
        comm.PC = pc;
        comm.Pstate = cpsr & Hvf.PstateUserMask;
        comm.TLS = tls;
        comm.FPCR = fpcr;
        comm.FPSR = fpsr;
        return null;
    }
}
