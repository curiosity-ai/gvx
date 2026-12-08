// Port of pkg/sentry/platform/systrap/stubproc_windows.go: the guest window
// layout of a stub process, the bring-up of a stub through the stub host
// and the debug object, its guest threads, and its destruction.

using System.Runtime.Versioning;
using Gvx.Interop;
using static Gvx.Sentry.Platform.Systrap.Windows.WinStubLayout;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The guest window of a new stub is not free (Go: windowTakenError).</summary>
public sealed class WindowTakenError(string window, Exception err)
    : WinWrapError($"{WinStubLayout.ErrWindowTaken.Message}: {window} window: {err.Message}", WinStubLayout.ErrWindowTaken, err)
{
    /// <summary>The name of the window.</summary>
    public string Window { get; } = window;
}

/// <summary>The guest windows and limits of a stub process (Go: the constants of stubproc_windows.go).</summary>
public static class WinStubLayout
{
    /// <summary>The start of the high window: 4 TiB.</summary>
    public const ulong WinBase = 0x40000000000;

    /// <summary>The end of the high window.</summary>
    public const ulong WinLimit = 0x7EE000000000;

    /// <summary>The engine pages at the top of the high window.</summary>
    public const ulong InternalSize = WinLayout.ArenaSize;

    public const ulong InternalBase = WinLimit - InternalSize;

    public const ulong LowBase = 0x10000;
    public const ulong LowLimit = 0x7FFE0000;
    public const ulong MidBase = LowLimit + 0x10000;
    public const ulong MidLimit = 66UL << 30;
    public const ulong HotSpotSize = 2UL << 30;
    public const int WindowAttempts = 12;

    /// <summary>The size of the executable part of the engine pages (Go: codeSize).</summary>
    public const ulong CodeSize = WinLayout.CodeSize;

    /// <summary>The bound of the waits for a stub's start stops, in milliseconds.</summary>
    public const int StartTimeoutMs = 20_000;

    /// <summary>The parked threads that a stub keeps for reuse.</summary>
    public const int MaxFreeThreads = 4;

    public const string WindowLow = "low";
    public const string WindowMid = "middle";
    public const string WindowHotSpot = "hotspot";
    public const string WindowHigh = "high";

    public static readonly Exception ErrStubDead = new("the stub process died");
    public static readonly Exception ErrWindowTaken = new("the guest window is not free in the new stub process");
    public static readonly Exception ErrStubReleased = new("the stub process is released");

    /// <summary>The optional guest windows below the high window (Go: optionalWindows).</summary>
    public static readonly GuestRange[] OptionalWindows = BuildOptional();

    private static GuestRange[] BuildOptional()
    {
        var ws = new List<GuestRange> { new(WindowLow, LowBase, LowLimit), new(WindowMid, MidBase, MidLimit) };
        for (ulong a = 96UL << 30; a < 1UL << 40; a += 32UL << 30)
        {
            ws.Add(new GuestRange(WindowHotSpot, a, a + HotSpotSize));
        }
        return [.. ws];
    }
}

/// <summary>One stub process and its threads (Go: stubProc).</summary>
[SupportedOSPlatform("windows")]
public sealed partial class WinStubProc
{
    internal readonly WinPlatform P;
    internal readonly uint Pid;
    internal readonly nint Proc;
    internal readonly nint Main;
    internal readonly Confine Level;

    internal readonly Lock Mu = new();
    internal readonly Dictionary<uint, WinThread> Threads = [];
    internal List<WinThread> FreeThreads = [];
    internal bool Closed;

    private int _dead;
    internal readonly CancellationTokenSource DeadCh = new();
    private Exception? _deadErr;

    internal long UnknownThread;
    internal long DroppedEvents;

    internal GuestWindows Win = null!;
    internal SlotEpochs Epochs = null!;
    internal AnonSection? Internal;

    private WinAddressSpace? _owner;
    internal readonly FastSlots Fast = new();

    // archProc of the amd64 engine: the per-thread trampoline slots and the FS repairs.
    internal readonly bool[] TrampSlots = new bool[WinArch.MaxSlots];
    internal long FsRepairs;

    private WinStubProc(WinPlatform p, StubHandles sh)
    {
        P = p;
        Pid = sh.Pid;
        Proc = sh.Proc;
        Main = sh.Thread;
        Level = sh.Level;
    }

    /// <summary>Whether the stub died (Go: dead).</summary>
    public bool Dead => Volatile.Read(ref _dead) != 0;

    /// <summary>The address space that owns the stub.</summary>
    internal WinAddressSpace? Owner
    {
        get => Volatile.Read(ref _owner);
        set => Volatile.Write(ref _owner, value);
    }

    internal WinThread? Thread(uint tid)
    {
        lock (Mu)
        {
            return Threads.GetValueOrDefault(tid);
        }
    }

    /// <summary>Records the death of the stub once (Go: markDead).</summary>
    internal void MarkDead(Exception err)
    {
        if (Interlocked.Exchange(ref _dead, 1) != 0)
        {
            return;
        }
        Volatile.Write(ref _deadErr, err);
        DeadCh.Cancel();
        WakeFastThreads();
    }

    /// <summary>The error of a dead stub (Go: deathError).</summary>
    internal Exception DeathError()
    {
        Exception? e = Volatile.Read(ref _deadErr);
        return e is null ? ErrStubDead : new WinWrapError($"{ErrStubDead.Message}: {e.Message}", ErrStubDead);
    }

    /// <summary>Starts a stub, reserves its guest windows, and parks its first guest thread (Go: bringUpStub).</summary>
    internal static WinStubProc BringUp(WinPlatform p)
    {
        StubHandles sh = p.Host.NewStub();
        Interlocked.Increment(ref WinDebugTrace.BringUp.Attempts);
        var sp = new WinStubProc(p, sh);
        sp.Fast.InitEvents = sh.Events;
        try
        {
            var th0 = new WinThread(sp, sh.Thread, sh.Tid) { Ctx = null }; // The initial thread never runs guest code.
            sp.Threads[sh.Tid] = th0;
            p.Dbg.Register(sp);
            var wins = new List<WindowMap>(p.Layout.Windows.Count);
            foreach (GuestRange w in p.Layout.Windows)
            {
                try
                {
                    WinNt.VirtualAllocPlaceholder(sp.Proc, w.Base, w.Limit - w.Base);
                }
                catch (Exception e)
                {
                    Interlocked.Increment(ref WinDebugTrace.BringUp.Discarded);
                    throw new WindowTakenError(w.Name, e);
                }
                wins.Add(new WindowMap(new StubView(sp.Proc), w.Base, w.Limit));
            }
            sp.Win = new GuestWindows([.. wins]);
            sp.Epochs = new SlotEpochs();
            if (WinNt.ResumeThread(sp.Main) is { } rerr)
            {
                throw rerr;
            }
            sp.SetupInternal();
            if (p.Fast)
            {
                FastSlot s = sp.TakeSlot();
                sp.PutSlot(s);
            }
            CancellationToken abort = p.Pool?.Stop.Token ?? CancellationToken.None;
            DebugEvent ev;
            try
            {
                ev = th0.WaitEventUntil(StartTimeoutMs, abort);
            }
            catch (Exception e)
            {
                throw WinErrors.Wrap("wait for the loader of the stub", e);
            }
            if (WinNt.SuspendThread(sp.Main) is { } serr)
            {
                throw serr;
            }
            if (p.Dbg.Reply(ev) is { } cerr)
            {
                throw cerr;
            }
            WinThread th = sp.NewGuestThreadUntil(abort);
            if (p.Fast)
            {
                try
                {
                    sp.AttachFast(th);
                }
                catch (Exception)
                {
                    th.Destroy();
                    throw;
                }
            }
            lock (sp.Mu)
            {
                sp.FreeThreads.Add(th);
            }
            Interlocked.Increment(ref WinDebugTrace.BringUp.Stubs);
            return sp;
        }
        catch (Exception)
        {
            sp.Destroy();
            throw;
        }
    }

    /// <summary>Maps the engine pages (Go: stubProc.setupInternal).</summary>
    internal void SetupInternal()
    {
        if (Internal is not null)
        {
            return;
        }
        AnonSection sec = AnonSection.New(WinLayout.EnginePagesSize);
        try
        {
            WinArch.WriteInternalCode(sec.Bytes(0, (int)CodeSize));
            if (P.Fast)
            {
                P.Spill.Code.CopyTo(sec.Bytes(WinLayout.SpillOffset, P.Spill.Code.Length));
            }
            Win.Map(InternalBase, CodeSize, sec.Ref, 0, ViewProt.ReadExec);
            Win.Map(InternalBase + CodeSize, WinLayout.EnginePagesSize - CodeSize, sec.Ref, CodeSize, ViewProt.ReadWrite);
            WinNt.FlushInstructionCache(Proc, InternalBase, CodeSize);
        }
        catch (Exception)
        {
            sec.Close();
            throw;
        }
        Internal = sec;
    }

    /// <summary>Terminates the stub and hands its handles to the reaper (Go: destroy).</summary>
    internal void Destroy()
    {
        List<WinThread> freeThreads;
        List<WinThread> threads;
        lock (Mu)
        {
            if (Closed)
            {
                return;
            }
            Closed = true;
            freeThreads = FreeThreads;
            FreeThreads = [];
            threads = [.. Threads.Values];
        }
        WinNt.TerminateProcess(Proc);
        Nt.WaitForSingleObject(Proc, 10_000, out _);
        MarkDead(ErrStubReleased);
        P.Dbg.Unregister(Pid);
        foreach (WinThread th in freeThreads)
        {
            th.ReleaseFast();
        }
        if (P.EnqueueReap(this, threads))
        {
            return;
        }
        FinishDestroy(threads);
    }

    /// <summary>Closes the handles of a terminated stub (Go: finishDestroy).</summary>
    internal void FinishDestroy(List<WinThread> threads)
    {
        CloseFast();
        if (Internal is not null)
        {
            Internal.Close();
            Internal = null;
        }
        foreach (WinThread th in threads)
        {
            th.CloseHandle();
        }
        Win32.Close(Proc);
        P.Host.Release(Pid);
    }

    internal WinThread NewGuestThread() => NewGuestThreadUntil(CancellationToken.None);

    /// <summary>Creates a guest thread at DbgBreakPoint and parks it at its start stop (Go: newGuestThreadUntil).</summary>
    internal WinThread NewGuestThreadUntil(CancellationToken abort)
    {
        if (Dead)
        {
            throw DeathError();
        }
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            nint h = WinNt.CreateThreadEx(Proc, P.BreakAddr, true);
            uint tid;
            try
            {
                tid = WinNt.GetThreadID(h);
            }
            catch (Exception)
            {
                Win32.Close(h);
                throw;
            }
            var th = new WinThread(this, h, tid);
            th.Mu.Enter();
            lock (Mu)
            {
                if (Closed)
                {
                    th.Mu.Exit();
                    th.CloseHandle();
                    throw ErrStubReleased;
                }
                Threads[tid] = th;
            }
            try
            {
                if (WinNt.ResumeThread(h) is { } rerr)
                {
                    throw rerr;
                }
                DebugEvent ev;
                try
                {
                    ev = th.WaitEventUntil(StartTimeoutMs, abort);
                }
                catch (Exception e)
                {
                    throw WinErrors.Wrap("wait for the start stop of a guest thread", e);
                }
                if (WinNt.SuspendThread(h) is { } serr)
                {
                    throw serr;
                }
                if (P.Dbg.Reply(ev) is { } cerr)
                {
                    throw cerr;
                }
                th.Parked = true;
                th.Mu.Exit();
                return th;
            }
            catch (Exception)
            {
                th.Mu.Exit();
                th.Destroy();
                throw;
            }
        }
        finally
        {
            Interlocked.Add(ref WinDebugTrace.BringUp.ThreadNs, (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalNanoseconds);
        }
    }
}

/// <summary>The window map calls on one stub process (Go: stubView).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StubView(nint proc) : IViewHost
{
    /// <summary>The page protection of a view protection (Go: winProtect).</summary>
    public static uint WinProtect(ViewProt p) => p switch
    {
        ViewProt.Read => WinNt.PageReadOnly,
        ViewProt.ReadWrite => WinNt.PageReadWrite,
        ViewProt.ReadExec => WinNt.PageExecuteRead,
        ViewProt.ReadWriteExec => WinNt.PageExecuteReadWrite,
        _ => WinNt.PageNoAccess,
    };

    public void SplitPlaceholder(ulong addr, ulong size) => WinNt.SplitPlaceholder(proc, addr, size);

    public void CoalescePlaceholders(ulong addr, ulong size) => WinNt.CoalescePlaceholders(proc, addr, size);

    public void MapView(ulong addr, ulong size, object? backing, ulong off, ViewProt prot)
    {
        var r = (SectionRef)backing!;
        Exception err;
        try
        {
            WinNt.MapViewIntoPlaceholder(r.H, proc, addr, size, off, WinProtect(prot));
            return;
        }
        catch (Exception e) when (prot is ViewProt.ReadExec or ViewProt.ReadWriteExec)
        {
            err = e;
        }
        // A view that asks for execute directly can fail on some builds. Map
        // it read-write-execute and lower it.
        try
        {
            WinNt.MapViewIntoPlaceholder(r.H, proc, addr, size, off, WinNt.PageExecuteReadWrite);
        }
        catch (Exception err2)
        {
            throw new WinWrapError($"{err.Message} (second attempt: {err2.Message})", err);
        }
        if (prot == ViewProt.ReadExec)
        {
            ProtectView(addr, size, prot);
        }
    }

    public void UnmapView(ulong addr) => WinNt.UnmapViewToPlaceholder(proc, addr);

    public void ProtectView(ulong addr, ulong size, ViewProt prot)
    {
        int err = Nt.VirtualProtectEx(proc, addr, size, WinProtect(prot));
        if (err != 0)
        {
            throw WinErrors.Wrap($"VirtualProtectEx({WinNt.Hex(addr)}+{WinNt.Hex(size)})", new Win32Error(err));
        }
    }
}
