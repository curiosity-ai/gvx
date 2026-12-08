// Port of pkg/sentry/platform/systrap/storestep_windows.go: a store that a
// guest makes into a page it runs from, or into a lowered alias view of the
// frame it runs, runs as one single step through a writable window. The
// close of the window copies the changed bytes to the frame and drops the
// copies that the store made stale.

using System.Runtime.Versioning;
using Gvx.Errors;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>One page that a store step made writable (Go: storeWindow).</summary>
[SupportedOSPlatform("windows")]
internal readonly record struct StoreWindow(ExecBlock? Blk, ulong View, FrameKey Key);

/// <summary>The open store windows of one thread (Go: storeStep).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StoreStep(ulong pc)
{
    public readonly List<StoreWindow> Windows = [];
    public readonly ulong PC = pc;
    public int Steps;

    public bool Has(StoreWindow w) => Windows.Contains(w);
}

/// <summary>The result of openStoreWindow (Go: windowResult).</summary>
internal enum WindowResult : byte
{
    None,
    Retry,
    Open,
}

[SupportedOSPlatform("windows")]
public sealed partial class WinAddressSpace
{
    // fetchesFrameLocked reports whether the fetch window of pc holds a block that copies key.
    private bool FetchesFrameLocked(ulong pc, FrameKey key)
    {
        for (ulong b = WinEngine.BlockRound(pc); b < pc + WinArch.FetchWindow; b += WinEngine.BlockSize)
        {
            if (Blocks.TryGetValue(b, out ExecBlock? blk) && blk.FrameID(out FrameKey k) && k == key)
            {
                return true;
            }
        }
        return false;
    }

    // openStoreWindow makes the page at addr writable for one store of the instruction at pc (Go: openStoreWindow).
    internal WindowResult OpenStoreWindow(ulong addr, ulong pc, out StoreWindow w)
    {
        w = default;
        ulong page = WinEngine.BlockRound(addr);
        lock (Mu)
        {
            if (Released)
            {
                return WindowResult.None;
            }
            if (AliasProt is not null && AliasProt.TryGetValue(page, out FrameKey key) && FetchesFrameLocked(pc, key))
            {
                if (!AliasStillLoweredLocked(page, key))
                {
                    AliasProt.Remove(page);
                    return WindowResult.Retry;
                }
                try
                {
                    Win.Protect(page, WinEngine.BlockSize, ViewProt.ReadWrite);
                }
                catch (Exception e)
                {
                    throw MapErr(WinErrors.Wrap($"make the view at {WinNt.Hex(page)} writable", e));
                }
                AliasProt.Remove(page);
                w = new StoreWindow(null, page, key);
                return WindowResult.Open;
            }
            if (page < WinEngine.BlockRound(pc) || page >= pc + WinArch.FetchWindow)
            {
                return WindowResult.None;
            }
            if (!Blocks.TryGetValue(page, out ExecBlock? blk))
            {
                return WindowResult.None;
            }
            if (blk.State != BlockState.Exec)
            {
                return blk.At.Write ? WindowResult.Retry : WindowResult.None;
            }
            if (!blk.At.Write || !blk.HasPriv || blk.Src == 0)
            {
                return WindowResult.None;
            }
            if (blk.StepSnap is null)
            {
                byte[] snap = blk.Priv.Bytes().ToArray();
                try
                {
                    Win.Map(page, WinEngine.BlockSize, blk.Priv.Chunk.Ref, blk.Priv.Off, ViewProt.ReadWriteExec);
                }
                catch (Exception e)
                {
                    throw MapErr(WinErrors.Wrap($"make the copy at {WinNt.Hex(page)} writable", e));
                }
                blk.StepSnap = snap;
            }
            w = new StoreWindow(blk, 0, default);
            return WindowResult.Open;
        }
    }

    /// <summary>Whether the block at b has an open store window (Go: storeWindowOpen).</summary>
    internal bool StoreWindowOpen(ulong b)
    {
        lock (Mu)
        {
            return Blocks.TryGetValue(b, out ExecBlock? blk) && blk.StepSnap is not null;
        }
    }

    // closeStoreWindowLocked makes the copy read-execute again and copies the changed bytes to the frame (Go: closeStoreWindowLocked).
    private bool CloseStoreWindowLocked(ExecBlock blk, out FrameKey key)
    {
        key = default;
        if (Released || !Blocks.TryGetValue(blk.Base, out ExecBlock? cur) || cur != blk || blk.StepSnap is null || blk.State != BlockState.Exec)
        {
            return false;
        }
        byte[] snap = blk.StepSnap;
        bool stale = blk.Stale;
        blk.StepSnap = null;
        blk.Stale = false;
        try
        {
            Win.Map(blk.Base, WinEngine.BlockSize, blk.Priv.Chunk.Ref, blk.Priv.Off, ViewProt.ReadExec);
        }
        catch (Exception e)
        {
            throw MapErr(WinErrors.Wrap($"close the window at {WinNt.Hex(blk.Base)}", e));
        }
        Span<byte> c = blk.Priv.Bytes(), orig = blk.Frame();
        bool changed = false;
        for (int i = 0; i < c.Length; i++)
        {
            if (c[i] != snap[i])
            {
                orig[i] = c[i];
                changed = true;
            }
        }
        if (!changed && !stale)
        {
            return false;
        }
        blk.FrameID(out key);
        ReturnToDataLocked(blk);
        return true;
    }

    // closeStoreStep closes every window of a store step and drops the stale copies (Go: closeStoreStep).
    internal Exception? CloseStoreStep(StoreStep st)
    {
        var drops = new List<FrameKey>();
        Exception? first = null;
        void Keep(Exception? err)
        {
            if (err is not null && first is null)
            {
                first = err;
            }
        }
        lock (Mu)
        {
            foreach (StoreWindow w in st.Windows)
            {
                if (w.Blk is null)
                {
                    drops.Add(w.Key);
                    continue;
                }
                try
                {
                    if (CloseStoreWindowLocked(w.Blk, out FrameKey key))
                    {
                        drops.Add(key);
                    }
                }
                catch (Exception e)
                {
                    Keep(e);
                }
            }
        }
        foreach (FrameKey key in drops)
        {
            Keep(P.Alias.DropAll(key));
        }
        lock (Mu)
        {
            foreach (StoreWindow w in st.Windows)
            {
                if (w.Blk is null)
                {
                    try
                    {
                        RelowerLocked(w.View, w.Key);
                    }
                    catch (Exception e)
                    {
                        Keep(e);
                    }
                }
            }
        }
        return first;
    }
}

internal sealed partial class WinThread
{
    /// <summary>Closes the store step of the thread; callers hold Mu (Go: closeStoreStepLocked).</summary>
    public void CloseStoreStepLocked()
    {
        StoreStep? st = StoreStepState;
        if (st is null)
        {
            return;
        }
        StoreStepState = null;
        if (Sp.Owner is { } a && a.CloseStoreStep(st) is { } err)
        {
            throw err;
        }
    }

    /// <summary>Closes the store step of a thread that goes away (Go: abortStoreStep).</summary>
    public void AbortStoreStep()
    {
        lock (Mu)
        {
            try
            {
                CloseStoreStepLocked();
            }
            catch (Exception e)
            {
                WinDebugTrace.Tracef($"pid {Sp.Pid} thread {Tid}: close the store step: {e.Message}");
            }
        }
    }

    /// <summary>Serves a write fault with a store step when it can (Go: serveStoreFault).</summary>
    public bool ServeStoreFault(WinAddressSpace a, in DebugEvent ev, ulong addr, out Outcome o)
    {
        o = default;
        ulong pc = Ctx!.PC();
        if (InEngineCode(pc) || ArchNoStoreStep(a, pc) || StoreFaults >= WinEngine.StoreFaultLimit)
        {
            return false;
        }
        WindowResult res;
        StoreWindow w;
        try
        {
            res = a.OpenStoreWindow(addr, pc, out w);
        }
        catch (Exception e)
        {
            o = Outcome.Fatal(e, Errno.ENOMEM);
            return true;
        }
        switch (res)
        {
            case WindowResult.None:
                return false;
            case WindowResult.Retry:
                if (!StaleRetry(a, pc))
                {
                    return false;
                }
                try
                {
                    ContinueUnchanged(ev);
                    o = Outcome.Running;
                }
                catch (Exception e)
                {
                    o = Outcome.Fatal(e, Errno.EFAULT);
                }
                return true;
        }
        StoreFaults++;
        StoreStepState ??= new StoreStep(pc);
        if (!StoreStepState.Has(w))
        {
            StoreStepState.Windows.Add(w);
        }
        try
        {
            ContinueEvent(ev);
            o = Outcome.Running;
        }
        catch (Exception e)
        {
            o = Outcome.Fatal(e, Errno.EFAULT);
        }
        return true;
    }

    // windowCodeChanged reports whether the store changed the bytes of the fetch window of pc (Go: windowCodeChanged).
    private bool WindowCodeChanged(StoreStep st)
    {
        if (Sp.Owner is not { } a)
        {
            return false;
        }
        ulong pc = Ctx!.PC();
        lock (a.Mu)
        {
            foreach (StoreWindow w in st.Windows)
            {
                ExecBlock? blk = w.Blk;
                if (blk is null || blk.StepSnap is null || blk.State != BlockState.Exec)
                {
                    continue;
                }
                ulong lo = Math.Max(pc, blk.Base), hi = Math.Min(pc + WinArch.FetchWindow, blk.Base + WinEngine.BlockSize);
                if (lo >= hi)
                {
                    continue;
                }
                int s = (int)(lo - blk.Base), e = (int)(hi - blk.Base);
                if (!blk.Priv.Bytes()[s..e].SequenceEqual(blk.StepSnap.AsSpan(s, e - s)))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /// <summary>Serves the single-step stop of a store step (Go: storeStepStop).</summary>
    public bool StoreStepStop(in DebugEvent ev, out Outcome o)
    {
        o = default;
        StoreStep? st = StoreStepState;
        if (st is null)
        {
            return false;
        }
        st.Steps++;
        try
        {
            if (Ctx!.PC() == st.PC && st.Steps < WinEngine.StoreRepeatLimit && !WindowCodeChanged(st))
            {
                ContinueEvent(ev);
                o = Outcome.Running;
                return true;
            }
        }
        catch (Exception e)
        {
            o = Outcome.Fatal(e, Errno.EFAULT);
            return true;
        }
        StoreFaults = 0;
        try
        {
            CloseStoreStepLocked();
        }
        catch (Exception e)
        {
            o = Outcome.Fatal(e, Errno.ENOMEM);
            return true;
        }
        if (Stepping)
        {
            return false;
        }
        Ctx.SetSingleStep(false);
        try
        {
            ContinueEvent(ev);
            o = Outcome.Running;
        }
        catch (Exception e)
        {
            o = Outcome.Fatal(e, Errno.EFAULT);
        }
        return true;
    }
}
