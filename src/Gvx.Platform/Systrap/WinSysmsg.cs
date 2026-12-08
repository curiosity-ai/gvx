// Port of pkg/sentry/platform/systrap/winsysmsg_xplat.go and the layout
// parts of winsysmsg_amd64_xplat.go and winsysmsg_arm64_xplat.go: the arena
// layout of the Windows fast path, the shared page of one guest thread, and
// the handoff between the Sentry and the stub. The register copies of the
// arch files need the Windows engine and stay with it.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The arena and shared page layout of the Windows fast path (Go: winsysmsg_xplat.go).</summary>
public static class WinLayout
{
    /// <summary>The size of the engine pages at the start of the arena.</summary>
    public const int EnginePagesSize = 0x10000;

    /// <summary>The size of the executable part of the engine pages.</summary>
    public const int CodeSize = 0x8000;

    /// <summary>The offset of the spill routine in the engine pages.</summary>
    public const int SpillOffset = 0x4000;

    /// <summary>The offset of the per-thread amd64 guarded-site scratch slots.</summary>
    public const int GuardCodeOffset = 0x4800;

    /// <summary>The bound of the spill routine.</summary>
    public const int SpillMaxSize = GuardCodeOffset - SpillOffset;

    /// <summary>The distance between the areas of two threads.</summary>
    public const int ThreadAreaSize = 0x10000;

    /// <summary>The size of the page that the Sentry and the stub share.</summary>
    public const int SysmsgSize = 0x1000;

    /// <summary>The size of the stack of the spill routine.</summary>
    public const int StubStackSize = 0x1000;

    /// <summary>The part of one thread area that both sides map.</summary>
    public const int ThreadMapSize = SysmsgSize + StubStackSize;

    /// <summary>The offset of the stack top of the spill routine from the start of the area.</summary>
    public const int StubStackTop = ThreadMapSize - 0x40;

    /// <summary>The number of guest threads with a fast slot in one stub.</summary>
    public const int MaxThreads = 512;

    /// <summary>The part of the guest window that the engine keeps for itself.</summary>
    public const int ArenaSize = EnginePagesSize + (MaxThreads * ThreadAreaSize);

    /// <summary>TEB scratch words of the amd64 slot and spill routine (SubSystemTib, FiberData).</summary>
    public const int TEBScratchA = 0x18;
    public const int TEBScratchB = 0x20;

    /// <summary>The TEB word that holds the address of the winSysmsg (ArbitraryUserPointer).</summary>
    public const int TEBSysmsg = 0x28;

    /// <summary>The thread runs guest code.</summary>
    public const uint StateIdle = 0;

    /// <summary>The stub saved the guest registers and waits for the Sentry.</summary>
    public const uint StateTrapped = 1;

    /// <summary>The Sentry changed only registers that the stub can reload.</summary>
    public const uint StateRunHot = 2;

    /// <summary>The Sentry changed the program counter or the stack.</summary>
    public const uint StateRunCold = 3;

    public const int OffState = 0x00;
    public const int OffSentryWaiter = 0x04;
    public const int OffStubWaiter = 0x08;
    public const int OffFPDirty = 0x0C;
    public const int OffGuestEvent = 0x10;
    public const int OffHostEvent = 0x18;
    public const int OffNtSetEvent = 0x20;
    public const int OffNtWait = 0x28;
    public const int OffTail = 0x30;
    public const int OffTarget = 0x38;
    public const int OffTLS = 0x40;
    public const int OffSpinTicks = 0x48;

    /// <summary>The offset of the register block.</summary>
    public const int OffRegs = 0x50;
}

/// <summary>The amd64 register block layout of the winSysmsg (Go: winsysmsg_amd64_xplat.go).</summary>
public static class WinLayoutAmd64
{
    public const int OffRegBase = WinLayout.OffRegs;
    public const int OffRflags = WinLayout.OffRegs + (16 * 8);
    public const int OffFsBase = OffRflags + 8;
    public const int OffGsBase = OffFsBase + 8;
    public const int OffGsMemBase = OffGsBase + 8;
    public const int OffSleepHint = OffGsMemBase + 8;

    /// <summary>Replaces a zero guest GS base in GsMemBase.</summary>
    public const ulong NonCanonGSBase = 1UL << 63;

    /// <summary>The offset of the XSAVE area, 64-byte aligned.</summary>
    public const int OffXsave = 0x100;

    /// <summary>The x87 and SSE components.</summary>
    public const uint XsaveLegacy = 0x3;

    /// <summary>The components that the spill routine saves: x87, SSE, AVX, and AVX-512.</summary>
    public const uint XsaveMask = XsaveLegacy | (1 << 2) | (1 << 5) | (1 << 6) | (1 << 7);

    /// <summary>The size of the standard XSAVE image of those components.</summary>
    public const int XsaveSize = 1664 + 1024;

    /// <summary>The length of the SYSCALL instruction.</summary>
    public const int SiteLen = 2;

    /// <summary>The size of one trampoline slot.</summary>
    public const int SlotSize = 64;

    /// <summary>The size of an RDFSBASE or RDGSBASE slot.</summary>
    public const int TLSSlotSize = 32;

    /// <summary>The size of a GS-segment MOV slot.</summary>
    public const int GSMovSlotSize = 48;

    /// <summary>The offset of general-purpose register n (Go: winRegOffset).</summary>
    public static int RegOffset(int n) => OffRegBase + (8 * n);

    /// <summary>The address where the guest continues after the site (Go: winSiteReturn).</summary>
    public static ulong SiteReturn(ulong site) => site + SiteLen;
}

/// <summary>The arm64 register block layout of the winSysmsg (Go: winsysmsg_arm64_xplat.go).</summary>
public static class WinLayoutArm64
{
    public const int OffX = WinLayout.OffRegs;
    public const int OffSP = WinLayout.OffRegs + (31 * 8);
    public const int OffNZCV = OffSP + 8;
    public const int OffScratch = OffNZCV + 8;
    public const int OffX18 = OffScratch + 16;
    public const int OffSleepHint = OffX18 + 8;

    /// <summary>The offset of V0 to V31, 16 bytes each.</summary>
    public const int OffVec = 0x200;
    public const int OffFpsr = OffVec + (32 * 16);
    public const int OffFpcr = OffFpsr + 8;

    /// <summary>The size of one trampoline slot.</summary>
    public const int SlotSize = 64;

    /// <summary>The offset of the slot tail.</summary>
    public const int SlotTailOffset = 36;

    /// <summary>The offset of the literal that holds the address of the spill routine.</summary>
    public const int SlotLitOffset = 56;

    /// <summary>The distance below the guest stack pointer where the slot stores x18.</summary>
    public const int SlotSpillOffset = 64;

    /// <summary>The length of the patched instruction.</summary>
    public const int SiteLen = 4;

    /// <summary>The address where the guest continues after the site (Go: winSiteReturn).</summary>
    public static ulong SiteReturn(ulong site) => site + SiteLen;
}

/// <summary>The architecture-independent part of a winSysmsg (Go: winSysmsgHeader).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct WinSysmsgHeader
{
    public uint State;
    public uint SentryWaiter;
    public uint StubWaiter;
    public uint FPDirty;
    public ulong GuestEvent;
    public ulong HostEvent;
    public ulong NtSetEvent;
    public ulong NtWaitForSingleObject;
    public ulong Tail;
    public ulong Target;
    public ulong TLS;
    public ulong SpinTicks;

    /// <summary>Reads the handoff word with acquire semantics (Go: loadState).</summary>
    public readonly uint LoadState() => Volatile.Read(in State);
}

/// <summary>The event pair behind one thread (Go: winSignaler).</summary>
public interface IWinSignaler
{
    /// <summary>Sets HostEvent, which wakes a stub that sleeps on it.</summary>
    void SignalHost();

    /// <summary>Blocks until the stub sets GuestEvent.</summary>
    void WaitGuest();
}

/// <summary>The result of waiting for a trap (Go: winAwait).</summary>
public enum WinAwait : byte
{
    /// <summary>The stub published Trapped.</summary>
    Trapped = 1,

    /// <summary>Another reason to wake came first.</summary>
    Pending,
}

/// <summary>How long one Sentry thread stayed on the spin path (Go: winHandoffState).</summary>
public sealed class WinHandoffState
{
    public ulong HotSince;
    public bool HotInit;
}

/// <summary>The spin window of the Sentry (Go: winSpin).</summary>
public sealed class WinSpin
{
    public long Polls;
    public ulong Ticks;
    public ulong YieldTicks;
    public WinHandoffState? Handoff;
    public Func<ulong>? Now;
}

/// <summary>The handoff operations on a shared winSysmsg header (Go: winSysmsgHeader methods).</summary>
public static class WinHandoff
{
    /// <summary>The CPU pause hint of the polling loop (Go: winSpinPause).</summary>
    public static Action SpinPause { get; set; } = static () => Thread.SpinWait(1);

    /// <summary>
    /// Waits until the stub publishes Trapped or pending reports true (Go:
    /// await). It polls for the window first, then sets SentryWaiter, tests
    /// both conditions again, and sleeps on GuestEvent.
    /// </summary>
    public static WinAwait Await(ref WinSysmsgHeader h, WinSpin spin, IWinSignaler sig, Func<bool> pending)
    {
        if (spin.Now is null)
        {
            for (long i = 0; i < spin.Polls; i++)
            {
                if (Poll(ref h, pending, out WinAwait res))
                {
                    return res;
                }
                SpinPause();
            }
        }
        else if (spin.Ticks > 0 || (spin.YieldTicks > 0 && spin.Handoff is not null))
        {
            ulong start = spin.Now();
            if (spin.YieldTicks > 0 && spin.Handoff is not null)
            {
                if (!spin.Handoff.HotInit || start < spin.Handoff.HotSince)
                {
                    spin.Handoff.HotSince = start;
                    spin.Handoff.HotInit = true;
                }
                else if (start - spin.Handoff.HotSince >= spin.YieldTicks)
                {
                    Thread.Yield();
                    spin.Handoff.HotSince = spin.Now();
                }
            }
            if (spin.Ticks > 0)
            {
                // The counter read costs more than a poll, so the loop reads it
                // once for each 16 polls.
                for (long i = 0; ; i++)
                {
                    if (Poll(ref h, pending, out WinAwait res))
                    {
                        return res;
                    }
                    SpinPause();
                    if ((i & 15) == 15 && spin.Now() - start >= spin.Ticks)
                    {
                        break;
                    }
                }
            }
        }
        while (true)
        {
            Volatile.Write(ref h.SentryWaiter, 1);
            if (h.LoadState() == WinLayout.StateTrapped)
            {
                Volatile.Write(ref h.SentryWaiter, 0);
                return WinAwait.Trapped;
            }
            if (pending())
            {
                Volatile.Write(ref h.SentryWaiter, 0);
                return WinAwait.Pending;
            }
            if (spin.Handoff is not null)
            {
                spin.Handoff.HotInit = false;
            }
            try
            {
                sig.WaitGuest();
            }
            finally
            {
                Volatile.Write(ref h.SentryWaiter, 0);
            }
            // The event is auto-reset and a stale signal is possible.
            if (h.LoadState() == WinLayout.StateTrapped)
            {
                return WinAwait.Trapped;
            }
            if (pending())
            {
                return WinAwait.Pending;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool Poll(ref WinSysmsgHeader h, Func<bool> pending, out WinAwait res)
    {
        if (h.LoadState() == WinLayout.StateTrapped)
        {
            res = WinAwait.Trapped;
            return true;
        }
        if (pending())
        {
            res = WinAwait.Pending;
            return true;
        }
        res = 0;
        return false;
    }

    /// <summary>
    /// Publishes state to a stub that waits in Trapped, and sets HostEvent
    /// only when the stub sleeps (Go: release). Returns whether it woke the stub.
    /// </summary>
    public static bool Release(ref WinSysmsgHeader h, uint state, IWinSignaler sig)
    {
        Interlocked.Exchange(ref h.State, state);
        if (Volatile.Read(ref h.StubWaiter) == 0)
        {
            return false;
        }
        sig.SignalHost();
        return true;
    }
}
