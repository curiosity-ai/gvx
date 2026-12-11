// Port of pkg/sentry/platform/systrap/fastpath_windows.go: the fast path of
// the Windows engine. Each guest thread has a winSysmsg slot shared with the
// stub; a patched system call enters the spill routine, which hands the
// registers to the Sentry without a debug event.

using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Arch;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The event handles of one fast slot, in the stub and in the Sentry (Go: eventHandles).</summary>
public struct EventHandles
{
    /// <summary>The handles in the stub process.</summary>
    public nint StubGuest;
    public nint StubHost;

    /// <summary>The handles in the Sentry.</summary>
    public nint Guest;
    public nint Host;
}

/// <summary>One winSysmsg slot of a stub (Go: fastSlot).</summary>
[SupportedOSPlatform("windows")]
internal sealed class FastSlot : IWinSignaler
{
    public int Index;
    public ulong VA;
    public AnonSection Sec = null!;
    public WinSysmsgPage Sm;
    public EpochReader Reader = null!;
    public nint Guest;
    public nint Host;
    public long Sleeps;
    public long Wakes;

    /// <summary>The offset of SleepHint for the host architecture.</summary>
    public int SleepHintOffset => WinPlatform.IsArm64 ? WinLayoutArm64.OffSleepHint : WinLayoutAmd64.OffSleepHint;

    public void SignalHost()
    {
        Interlocked.Increment(ref Wakes);
        Interlocked.Increment(ref WinDebugTrace.FastStubWakes);
        int err = Nt.SetEvent(Host);
        if (err != 0)
        {
            throw new Win32Error(err);
        }
    }

    public void WaitGuest()
    {
        Interlocked.Increment(ref Sleeps);
        Interlocked.Increment(ref WinDebugTrace.FastSentrySleeps);
        WinNt.Wait(Guest, 0xFFFFFFFF);
    }

    public void WakeSentry() => Nt.SetEvent(Guest);

    public void Close()
    {
        Win32.Close(Guest);
        Win32.Close(Host);
        Sec.Close();
    }
}

/// <summary>The fast slots of a stub (Go: fastSlots).</summary>
[SupportedOSPlatform("windows")]
internal sealed class FastSlots
{
    public readonly Lock Mu = new();
    public List<FastSlot> All = [];
    public List<FastSlot> Free = [];
    public EventHandles InitEvents;
    public bool Closed;
}

/// <summary>The fast path state of one guest thread (Go: fastThread).</summary>
[SupportedOSPlatform("windows")]
internal sealed class FastThread(FastSlot slot)
{
    public readonly FastSlot Slot = slot;

    /// <summary>The thread waits in the spill routine.</summary>
    public bool InSpill;

    /// <summary>The thread came back to the pool in the spill routine.</summary>
    public bool Recycled;

    public WinTrap Trap;
    public ulong ColdTarget;
    public uint Resume;
    public WinHandoffState Handoff = new();
    public long Traps;
    public long Colds;
    public long Stops;
}

[SupportedOSPlatform("windows")]
public sealed partial class WinPlatform
{
    /// <summary>The bound of an ntdll stub that the spill routine calls (Go: ntStubSize).</summary>
    private const ulong NtStubSize = 0x40;

    // prepareFast builds the spill routine and the spin windows (Go: prepareFast).
    internal void PrepareFast()
    {
        WinSpillCode sc;
        try
        {
            sc = IsArm64 ? StubCodeArm64.BuildSpill() : StubCodeAmd64.BuildSpill();
        }
        catch (Exception e)
        {
            throw WinErrors.Wrap("generate the spill routine", e);
        }
        if (sc.Code.Length > WinLayout.SpillMaxSize)
        {
            throw new Exception($"the spill routine has {sc.Code.Length} bytes and the spill region leaves {WinLayout.SpillMaxSize}");
        }
        nint setEv = Nt.NtdllExport("NtSetEvent");
        nint wait = Nt.NtdllExport("NtWaitForSingleObject");
        if (setEv == 0 || wait == 0)
        {
            throw new Exception("Failed to find NtSetEvent or NtWaitForSingleObject in ntdll.dll");
        }
        if (!WinSpinWindows.New(WinSpinWindows.TicksPerUs, out SpinWindows spin, out string? err))
        {
            throw new Exception(err);
        }
        Spill = sc;
        Spin = spin;
        NtSetEvent = (ulong)setEv;
        NtWait = (ulong)wait;
        Fast = true;
    }

    /// <summary>The address of the spill routine in a stub (Go: spillVA).</summary>
    internal ulong SpillVA() => WinStubLayout.InternalBase + WinLayout.SpillOffset;

    /// <summary>The address of the trap of a cold resume (Go: coldExitVA).</summary>
    internal ulong ColdExitVA() => SpillVA() + (ulong)Spill.ColdExit;

    /// <summary>Whether pc lies in the spill routine or the ntdll stubs it calls (Go: inSpillCode).</summary>
    internal bool InSpillCode(ulong pc)
    {
        if (!Fast)
        {
            return false;
        }
        return (pc >= SpillVA() && pc < SpillVA() + (ulong)Spill.Code.Length) ||
            (pc >= NtSetEvent && pc < NtSetEvent + NtStubSize) ||
            (pc >= NtWait && pc < NtWait + NtStubSize);
    }
}

[SupportedOSPlatform("windows")]
public sealed partial class WinStubProc
{
    /// <summary>The error of a stub without a free slot (Go: errNoFastSlot).</summary>
    public static readonly Exception ErrNoFastSlot = new($"the stub process already has {WinLayout.MaxThreads} fast threads");

    internal FastSlot TakeSlot()
    {
        lock (Fast.Mu)
        {
            if (Fast.Closed)
            {
                throw WinStubLayout.ErrStubReleased;
            }
            if (Fast.Free.Count > 0)
            {
                FastSlot s = Fast.Free[^1];
                Fast.Free.RemoveAt(Fast.Free.Count - 1);
                return s;
            }
            int idx = Fast.All.Count;
            if (idx >= WinLayout.MaxThreads)
            {
                throw ErrNoFastSlot;
            }
            FastSlot n = NewSlot(idx);
            Fast.All.Add(n);
            return n;
        }
    }

    // newSlot maps the area of one slot and takes its events (Go: newSlot).
    private FastSlot NewSlot(int idx)
    {
        AnonSection sec = AnonSection.New(WinLayout.ThreadMapSize);
        EventHandles ev;
        if (Fast.InitEvents.Guest != 0)
        {
            ev = Fast.InitEvents;
            Fast.InitEvents = default;
        }
        else
        {
            try
            {
                ev = P.Host.NewEvents(Pid);
            }
            catch (Exception)
            {
                sec.Close();
                throw;
            }
        }
        void CloseEvents()
        {
            Win32.Close(ev.Guest);
            Win32.Close(ev.Host);
        }
        ulong va = WinStubLayout.InternalBase + WinLayout.EnginePagesSize + ((ulong)idx * WinLayout.ThreadAreaSize);
        try
        {
            if (Owner is { } a)
            {
                lock (a.Mu)
                {
                    if (a.Released)
                    {
                        throw WinPlatform.ErrAddressSpaceReleased;
                    }
                    try
                    {
                        a.Win.Map(va, WinLayout.ThreadMapSize, sec.Ref, 0, ViewProt.ReadWrite);
                    }
                    catch (Exception e)
                    {
                        throw a.MapErr(e);
                    }
                }
            }
            else
            {
                Win.Map(va, WinLayout.ThreadMapSize, sec.Ref, 0, ViewProt.ReadWrite);
            }
        }
        catch (Exception)
        {
            CloseEvents();
            sec.Close();
            throw;
        }
        var s = new FastSlot
        {
            Index = idx,
            VA = va,
            Sec = sec,
            Sm = new WinSysmsgPage(sec.Local),
            Reader = Epochs.NewReader(),
            Guest = ev.Guest,
            Host = ev.Host,
        };
        ref WinSysmsgHeader h = ref s.Sm.Header;
        h.GuestEvent = (ulong)ev.StubGuest;
        h.HostEvent = (ulong)ev.StubHost;
        h.NtSetEvent = P.NtSetEvent;
        h.NtWaitForSingleObject = P.NtWait;
        h.SpinTicks = P.Spin.Stub;
        return s;
    }

    /// <summary>Returns a slot to the free list with a clean page (Go: putSlot).</summary>
    internal void PutSlot(FastSlot s)
    {
        lock (Fast.Mu)
        {
            if (Fast.Closed)
            {
                s.Close();
                return;
            }
            s.Reader.GoOffline(0);
            WinSysmsgHeader hdr = s.Sm.Header;
            s.Sec.Bytes(0, WinLayout.SysmsgSize).Clear();
            ref WinSysmsgHeader h = ref s.Sm.Header;
            h.GuestEvent = hdr.GuestEvent;
            h.HostEvent = hdr.HostEvent;
            h.NtSetEvent = hdr.NtSetEvent;
            h.NtWaitForSingleObject = hdr.NtWaitForSingleObject;
            h.SpinTicks = hdr.SpinTicks;
            Nt.ResetEvent(s.Guest);
            Nt.ResetEvent(s.Host);
            Fast.Free.Add(s);
        }
    }

    /// <summary>Closes the free slots (Go: closeFast).</summary>
    internal void CloseFast()
    {
        lock (Fast.Mu)
        {
            if (Fast.Closed)
            {
                return;
            }
            Fast.Closed = true;
            if (Fast.InitEvents.Guest != 0)
            {
                Win32.Close(Fast.InitEvents.Guest);
                Win32.Close(Fast.InitEvents.Host);
                Fast.InitEvents = default;
            }
            foreach (FastSlot s in Fast.Free)
            {
                s.Close();
            }
            Fast.All = [];
            Fast.Free = [];
        }
    }

    /// <summary>Wakes every Sentry thread that waits on a fast slot (Go: wakeFastThreads).</summary>
    internal void WakeFastThreads()
    {
        lock (Mu)
        {
            foreach (WinThread th in Threads.Values)
            {
                th.Fast?.Slot.WakeSentry();
            }
        }
    }

    /// <summary>Gives th a fast slot (Go: attachFast).</summary>
    internal void AttachFast(WinThread th)
    {
        if (th.Fast is not null)
        {
            return;
        }
        FastSlot slot = TakeSlot();
        try
        {
            th.ArchAttachFast(slot);
        }
        catch (Exception)
        {
            PutSlot(slot);
            throw;
        }
        th.Fast = new FastThread(slot);
    }
}

internal sealed partial class WinThread
{
    /// <summary>The epoch reader of the thread's slot, or null (Go: slotReader).</summary>
    public EpochReader? SlotReader() => Fast?.Slot.Reader;

    /// <summary>Stores the address of the winSysmsg in the TEB of the thread (Go: writeTEBSysmsg).</summary>
    public void WriteTEBSysmsg(ulong va)
    {
        ulong teb = WinNt.ThreadTEB(H);
        Teb = teb;
        Span<byte> b = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(b, va);
        int err = Nt.WriteProcessMemory(Sp.Proc, teb + WinLayout.TEBSysmsg, b, out _);
        if (err != 0)
        {
            throw WinErrors.Wrap($"WriteProcessMemory(TEB of thread {Tid})", new Win32Error(err));
        }
    }

    /// <summary>Returns the slot of an exited thread to the stub (Go: releaseFast).</summary>
    public void ReleaseFast()
    {
        FastThread? f = Interlocked.Exchange(ref _fast, null);
        if (f is null)
        {
            return;
        }
        if (!Sp.Dead)
        {
            uint ev = Nt.WaitForSingleObject(H, 5000, out int err);
            if (err != 0 || ev != WinNt.WaitObject0)
            {
                return;
            }
        }
        Sp.PutSlot(f.Slot);
    }

    /// <summary>Waits for a trap of the fast path or a debug event (Go: waitNext).</summary>
    public bool WaitNext(out DebugEvent ev)
    {
        FastThread? f = Fast;
        if (f is null)
        {
            ev = WaitEvent(0);
            return false;
        }
        SpinWindows spin = Sp.P.Spin;
        WinAwait res;
        try
        {
            res = WinHandoff.Await(ref f.Slot.Sm.Header, new WinSpin
            {
                Ticks = spin.Sentry,
                YieldTicks = spin.Yield,
                Handoff = f.Handoff,
                Now = WinSpinWindows.Now,
            }, f.Slot, () => Volatile.Read(ref EvQueued) > 0 || Sp.Dead);
        }
        catch (Exception e)
        {
            if (Sp.Dead)
            {
                throw Sp.DeathError();
            }
            throw WinErrors.Wrap($"wait for the trap of thread {Tid}", e);
        }
        if (res == WinAwait.Trapped)
        {
            ev = default;
            return true;
        }
        ev = WaitEvent(0);
        return false;
    }

    /// <summary>Copies the registers of a fast trap into ac (Go: fastTrapLocked).</summary>
    public void FastTrapLocked(WinAddressSpace a, FastThread f, IArchContext ac)
    {
        WinSysmsgPage sm = f.Slot.Sm;
        ulong tail = Volatile.Read(ref sm.Header.Tail);
        if (!a.SlotAtTail(tail, out ulong site))
        {
            throw new Exception($"the stub trapped from unknown slot {WinNt.Hex(tail)}");
        }
        f.Slot.Reader.GoOffline(tail - WinArch.SlotTailOffset);
        if (WinPlatform.IsArm64)
        {
            WinRegsArm64 regs = WinSysmsgArm64.Snapshot(sm);
            f.Trap = WinSysmsgArm64.NewTrap(site, regs[WinRegsArm64.SP]);
            WinSysmsgArm64.StoreTo(sm, ac, f.Trap.Ret);
        }
        else
        {
            f.Trap = WinSysmsgAmd64.NewTrap(site);
            WinSysmsgAmd64.StoreTo(sm, ac, f.Trap.Ret);
        }
        ArchFastTrap(ac);
        f.InSpill = true;
        Interlocked.Increment(ref f.Traps);
        Interlocked.Increment(ref WinDebugTrace.FastTraps);
    }

    /// <summary>Loads ac into the slot of a thread that waits in the spill routine (Go: fastStart).</summary>
    public void FastStart(FastThread f, IArchContext ac, bool loadFP)
    {
        if (loadFP)
        {
            ArchFastSetFP(f, ac);
        }
        WinSysmsgPage sm = f.Slot.Sm;
        if (f.Recycled)
        {
            f.Resume = ArchFastRecycleStart(f, ac);
        }
        else
        {
            f.Resume = WinPlatform.IsArm64 ? WinSysmsgArm64.ResumeState(f.Trap, ac) : WinSysmsgAmd64.ResumeState(f.Trap, ac);
            if (f.Resume == WinLayout.StateRunHot && !ArchFastHot(ac))
            {
                f.Resume = WinLayout.StateRunCold;
            }
        }
        if (WinPlatform.IsArm64)
        {
            WinSysmsgArm64.LoadFrom(sm, ac);
        }
        else
        {
            WinSysmsgAmd64.LoadFrom(sm, ac);
        }
        ulong target = WinArch.ArchPC(ac);
        f.ColdTarget = target;
        Volatile.Write(ref sm.Header.Target, target);
        Stepping = false;
        LastExecPC = 0;
        ExecRepeats = 0;
    }

    /// <summary>Releases the slot to the stub (Go: fastRun).</summary>
    public void FastRun(FastThread f)
    {
        f.InSpill = false;
        if (f.Resume == WinLayout.StateRunCold)
        {
            f.Slot.Reader.ClearPin();
        }
        else
        {
            f.Recycled = false;
        }
        f.Slot.Reader.GoOnline();
        Volatile.Write(ref f.Slot.Sm.Word32(f.Slot.SleepHintOffset), 0);
        try
        {
            WinHandoff.Release(ref f.Slot.Sm.Header, f.Resume, f.Slot);
        }
        catch (Exception e)
        {
            throw CtxErr("SetEvent", e);
        }
    }

    /// <summary>Serves the trap of a cold resume: parks the thread and runs it from the target (Go: fastExit).</summary>
    public Outcome FastExit(IArchContext ac, in DebugEvent ev)
    {
        FastThread f = Fast!;
        if (f.Recycled)
        {
            f.Recycled = false;
        }
        else
        {
            Interlocked.Increment(ref f.Colds);
        }
        Ctx!.SetPC(f.ColdTarget);
        try
        {
            Park(ev);
            ArchStart(ac);
            ResumeParked();
        }
        catch (Exception e)
        {
            return Outcome.Fatal(e, Errno.EFAULT);
        }
        return Outcome.Running;
    }

    /// <summary>Whether ev is the trap of a cold resume (Go: isFastExit).</summary>
    public bool IsFastExit(in DebugEvent ev) => Fast is not null && ev.Addr == Sp.P.ColdExitVA();

    /// <summary>Whether pc lies in code of the fast path (Go: inFastCode).</summary>
    public bool InFastCode(ulong pc) => Fast is not null && (Sp.P.InSpillCode(pc) || InIslandPC(pc));

    /// <summary>Whether pc lies in a trampoline island (Go: inIslandPC).</summary>
    public bool InIslandPC(ulong pc) => Fast is not null && Sp.Owner is { } a && a.InIsland(pc);

    /// <summary>The slot that a stopped thread holds, or 0 (Go: stopPin).</summary>
    public ulong StopPin()
    {
        if (Sp.Owner is not { } a)
        {
            return 0;
        }
        return a.SlotContaining(Ctx!.PC(), out _, out ulong slotVA) ? slotVA : 0;
    }

    /// <summary>Moves a thread at the start of a slot back to the patched instruction (Go: rewindToSite).</summary>
    public bool RewindToSite()
    {
        if (Fast is null || Sp.Owner is not { } a)
        {
            return false;
        }
        if (!a.SlotStart(Ctx!.PC(), out IslandSlot slot))
        {
            return false;
        }
        Ctx.SetPC(slot.JmpVA);
        return true;
    }

    /// <summary>Wakes the Sentry side of the fast slot for a queued event (Go: wakeFast).</summary>
    public void WakeFast()
    {
        if (Fast is { } f && Volatile.Read(ref f.Slot.Sm.Header.SentryWaiter) != 0)
        {
            f.Slot.WakeSentry();
        }
    }
}
