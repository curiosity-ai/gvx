// Port of pkg/sentry/platform/whpx/vcpu.go and vcpu_fp.go: one virtual
// processor of the partition, its enter, leave, and kick protocol, the FIFO
// hand-off of processors between Switch calls, and the floating-point moves.

using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    /// <summary>How long kickAndWait waits before it sends the cancel again (rekickInterval).</summary>
    internal const int RekickIntervalMs = 10;

    /// <summary>The capacity of a register batch (regBatchCap); the same on both architectures.</summary>
    internal const int RegBatchCap = 48;

    /// <summary>The first size of the XSAVE state buffer (xsaveInitialSize).</summary>
    internal const int XsaveInitialSize = 3 * PageSize;

    /// <summary>The alignment of the XSAVE state buffer (xsaveAlign).</summary>
    internal const int XsaveAlign = PageSize;
}

/// <summary>The half-open range [Start, End) of guest addresses (addrRange).</summary>
internal readonly record struct AddrRange64(ulong Start, ulong End)
{
    internal bool Contains(ulong addr) => addr >= Start && addr < End;
}

/// <summary>What the holder of a processor knows about its guest state (vpState), for both architectures.</summary>
internal struct VpState
{
    /// <summary>True after the first completed run; a zero state forces the park state and a TLB flush.</summary>
    public bool Valid;

    /// <summary>The processor waits at a stub exit or at the start of the reload path.</summary>
    public bool Parked;

    /// <summary>The PC that the last stub exit reported.</summary>
    public ulong ExitPC;

    /// <summary>The translation state the TLB may hold.</summary>
    public ulong AsID;
    public ulong AsGen;

    // amd64: the values that the last full park or FSGSBASE reload wrote.
    public ulong FsBase;
    public ulong GsBase;
    public ushort Ds;
    public ushort Es;
    public ushort Fs;
    public ushort Gs;

    // arm64: the icGen that the in-flight run asked the stub to flush.
    public ulong PendingIC;

    /// <summary>Forgets everything about the processor.</summary>
    public void Invalidate() => this = default;
}

/// <summary>One virtual processor of the partition (vcpu).</summary>
internal sealed partial class Vcpu
{
    internal readonly WhpxPlatform P;
    internal readonly uint Index;
    internal readonly CommPage Comm;
    internal readonly ulong CommVA;

    // Scratch buffers for the holder of the processor.
    internal readonly RegBatch Regs = new(Whpx.RegBatchCap);
    internal readonly Memory<byte> Exit = Whpx.AlignedBuf(Whpx.ExitCtxBufSize, 16);
    internal Memory<byte> Xsave;
    internal int XsaveLen;
    internal bool XsaveCurrent;

    // Busy and FpOwner belong to WhpxPlatform.Mu.
    internal bool Busy;
    internal WhpxContext? FpOwner;

    internal VpState St;
    internal IDRegisters Ids = HV.DefaultIDRegisters();

    /// <summary>The address space running on this processor, or null outside Context.Run.</summary>
    internal WhpxAddressSpace? CurAS;

    // The lock-free enter and leave fast path.
    private int _inGuest;
    private long _epoch;
    private int _kickWaiters;

    // RunMu guards Alive and serializes CancelLocked; it is also the monitor
    // of the kick condition.
    internal readonly object RunMu = new();
    internal bool Alive = true;

    private Vcpu(WhpxPlatform p, uint index)
    {
        P = p;
        Index = index;
        Comm = p.Kernel!.CommPageOf((int)index);
        CommVA = p.Kernel.Layout.Comm((int)index);
    }

    internal bool InGuest => Volatile.Read(ref _inGuest) != 0;

    internal long Epoch => Interlocked.Read(ref _epoch);

    /// <summary>Creates processor index and prepares it to run the stub (newVP).</summary>
    internal static Exception? New(WhpxPlatform p, uint index, out Vcpu? vp)
    {
        vp = null;
        Vcpu v = new(p, index);
        if (p.Be.CreateVP(index) is { } err)
        {
            return new WrappedError($"whpx: create virtual processor {index}: {err.Message}", err);
        }
        if (v.ArchBringUp() is { } berr)
        {
            Exception e = berr;
            if (p.Be.DeleteVP(index) is { } derr)
            {
                e = new WrappedError($"{berr.Message} (delete failed: {derr.Message})", berr);
            }
            return new WrappedError($"whpx: bring up virtual processor {index}: {e.Message}", e);
        }
        if (index > 0)
        {
            p.VerifyNewVPCounter(v);
        }
        vp = v;
        return null;
    }

    /// <summary>Deletes the processor (destroy).</summary>
    internal Exception? Destroy()
    {
        lock (RunMu)
        {
            Alive = false;
        }
        if (P.Be.DeleteVP(Index) is { } err)
        {
            return new WrappedError($"whpx: delete virtual processor {Index}: {err.Message}", err);
        }
        return null;
    }

    /// <summary>Marks the processor as running guest code with a full barrier (enter).</summary>
    internal void Enter() => Interlocked.Exchange(ref _inGuest, 1);

    /// <summary>Marks the processor as outside the guest and wakes kickAndWait (leave).</summary>
    internal void Leave()
    {
        Volatile.Write(ref _inGuest, 0);
        Interlocked.Increment(ref _epoch);
        if (Volatile.Read(ref _kickWaiters) > 0)
        {
            lock (RunMu)
            {
                Monitor.PulseAll(RunMu);
            }
        }
    }

    /// <summary>Sends the cancel; the caller holds RunMu (cancelLocked).</summary>
    private void CancelLocked()
    {
        if (!Alive)
        {
            return;
        }
        if (P.Be.Cancel(Index) is { } err)
        {
            Log.Warningf($"whpx: cancel virtual processor {Index}: {err.Message}");
        }
    }

    /// <summary>Asks a processor that runs guest code to return (kickRunning).</summary>
    internal void KickRunning()
    {
        if (!InGuest)
        {
            return;
        }
        lock (RunMu)
        {
            if (InGuest)
            {
                CancelLocked();
            }
        }
    }

    /// <summary>Stops guest execution and returns after the run call returned (kickAndWait).</summary>
    internal void KickAndWait()
    {
        if (!InGuest)
        {
            return;
        }
        long epoch = Epoch;
        if (!InGuest)
        {
            return;
        }
        lock (RunMu)
        {
            Interlocked.Increment(ref _kickWaiters);
            try
            {
                while (InGuest && Epoch == epoch)
                {
                    CancelLocked();
                    Monitor.Exit(RunMu);
                    bool left = false;
                    try
                    {
                        for (int i = 0; i < 64; i++)
                        {
                            if (!InGuest || Epoch != epoch)
                            {
                                left = true;
                                break;
                            }
                            Thread.Yield();
                        }
                    }
                    finally
                    {
                        Monitor.Enter(RunMu);
                    }
                    if (left || !InGuest || Epoch != epoch)
                    {
                        return;
                    }
                    Monitor.Wait(RunMu, Whpx.RekickIntervalMs);
                }
            }
            finally
            {
                Interlocked.Decrement(ref _kickWaiters);
            }
        }
    }

    /// <summary>Reads the floating-point and vector registers into image; the processor must not run (readFP).</summary>
    internal Exception? ReadFP(Span<byte> image)
    {
        if (!P.Arm64)
        {
            if (XsaveState(out Memory<byte> state) is { } err)
            {
                return err;
            }
            return Whpx.X86StandardFromCompacted(image, state.Span, P.Vec.Xcr0, P.Vec.Layout!);
        }
        RegBatch b = Regs;
        b.Reset();
        Whpx.A64WantFP(b);
        if (P.Be.GetRegs(Index, b) is { } gerr)
        {
            return gerr;
        }
        return Whpx.A64FPFromRegs(image, b, 0);
    }

    /// <summary>Loads image into the floating-point and vector registers (writeFP).</summary>
    internal Exception? WriteFP(ReadOnlySpan<byte> image)
    {
        if (!P.Arm64)
        {
            if (XsaveState(out Memory<byte> state) is { } err)
            {
                return err;
            }
            if (Whpx.X86CompactedFromStandard(state.Span, image, P.Vec.Xcr0, P.Vec.Layout!) is { } cerr)
            {
                return cerr;
            }
            if (P.Be.SetXsave(Index, state.Span) is { } serr)
            {
                XsaveCurrent = false;
                return serr;
            }
            return null;
        }
        RegBatch b = Regs;
        b.Reset();
        if (Whpx.A64FPToRegs(b, image) is { } terr)
        {
            return terr;
        }
        return P.Be.SetRegs(Index, b);
    }

    /// <summary>The XSAVE state, read only when the processor ran since the last read or write (xsaveState).</summary>
    internal Exception? XsaveState(out Memory<byte> state)
    {
        if (XsaveCurrent)
        {
            state = Xsave[..XsaveLen];
            return null;
        }
        return FetchXsave(out state);
    }

    /// <summary>Reads the XSAVE state into the scratch buffer, growing it once (fetchXsave).</summary>
    internal Exception? FetchXsave(out Memory<byte> state)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            Exception? err = P.Be.GetXsave(Index, Xsave.Span, out int n);
            if (ErrorChain.Is(err, Whpx.ErrXsaveBufferSmall) && n > Xsave.Length)
            {
                Xsave = Whpx.AlignedBuf(n, Whpx.XsaveAlign);
                continue;
            }
            if (err is not null)
            {
                state = default;
                return new WrappedError($"whpx: read XSAVE state of virtual processor {Index}: {err.Message}", err);
            }
            XsaveLen = n;
            XsaveCurrent = true;
            state = Xsave[..n];
            return null;
        }
        state = default;
        return new Exception($"whpx: XSAVE state of virtual processor {Index} grew between two reads");
    }
}

/// <summary>A Context waiting for a processor in the platform's FIFO hand-off queue (acquireWaiter).</summary>
internal sealed class AcquireWaiter(WhpxContext c)
{
    internal readonly WhpxContext C = c;
    internal AcquireWaiter? Prev;
    internal AcquireWaiter? Next;
    internal bool Queued;
    internal Vcpu? V;
    internal Exception? Err;
    internal readonly SemaphoreSlim Ready = new(0, 1);
}

public sealed partial class WhpxPlatform
{
    private void PushWaiterLocked(AcquireWaiter w)
    {
        w.V = null;
        w.Err = null;
        w.Prev = _waitTail;
        w.Next = null;
        if (_waitTail is not null)
        {
            _waitTail.Next = w;
        }
        else
        {
            _waitHead = w;
        }
        _waitTail = w;
        w.Queued = true;
        _waiters++;
    }

    private void UnlinkWaiterLocked(AcquireWaiter w)
    {
        if (w.Prev is not null)
        {
            w.Prev.Next = w.Next;
        }
        else
        {
            _waitHead = w.Next;
        }
        if (w.Next is not null)
        {
            w.Next.Prev = w.Prev;
        }
        else
        {
            _waitTail = w.Prev;
        }
        w.Prev = null;
        w.Next = null;
        w.Queued = false;
        _waiters--;
    }

    private AcquireWaiter? PopWaiterLocked()
    {
        AcquireWaiter? w = _waitHead;
        if (w is not null)
        {
            UnlinkWaiterLocked(w);
        }
        return w;
    }

    internal void WakeWaiterLocked(AcquireWaiter w, Exception err)
    {
        if (!w.Queued)
        {
            return;
        }
        UnlinkWaiterLocked(w);
        w.V = null;
        w.Err = err;
        w.Ready.Release();
    }

    private void WakeCreatorLocked()
    {
        if (_closed || _creating || _freeIdx.Count == 0 || _waitHead is null)
        {
            return;
        }
        AcquireWaiter w = PopWaiterLocked()!;
        w.V = null;
        w.Err = null;
        w.Ready.Release();
    }

    private void WakeAllWaitersLocked(Exception err)
    {
        while (_waitHead is not null)
        {
            AcquireWaiter w = PopWaiterLocked()!;
            w.V = null;
            w.Err = err;
            w.Ready.Release();
        }
    }

    /// <summary>A processor that no other Switch uses, without an address-space preference (acquire).</summary>
    internal Exception? Acquire(WhpxContext c, out Vcpu? v) => AcquireForAS(c, 0, out v);

    /// <summary>
    /// Returns a processor that no other Switch uses (acquireForAS). It prefers
    /// the one with c's floating-point state, then an idle one without foreign
    /// state that ran asID, then any idle one. It creates processors up to the
    /// limit and queues in FIFO order when all are busy.
    /// </summary>
    internal Exception? AcquireForAS(WhpxContext c, ulong asID, out Vcpu? vOut)
    {
        vOut = null;
        Monitor.Enter(Mu);
        while (true)
        {
            if (_closed)
            {
                Monitor.Exit(Mu);
                return Whpx.ErrClosed;
            }
            if (_waitHead is null)
            {
                Vcpu? v = c.AffinityVP();
                if (v is null || v.Busy)
                {
                    v = PickIdle(c, asID);
                }
                if (v is not null)
                {
                    v.Busy = true;
                    WhpxContext? owner = v.FpOwner;
                    if (owner is not null && owner != c)
                    {
                        v.FpOwner = null;
                        // Take owner.FpMu before dropping Mu (lock order Mu
                        // then FpMu), so owner cannot load FP state elsewhere
                        // before the eviction completes.
                        owner.FpMu.Enter();
                        Monitor.Exit(Mu);
                        owner.EvictLocked(v);
                        owner.FpMu.Exit();
                        vOut = v;
                        return null;
                    }
                    Monitor.Exit(Mu);
                    vOut = v;
                    return null;
                }
            }
            if (c.Kicked.Swap(false))
            {
                WakeCreatorLocked();
                Monitor.Exit(Mu);
                return Platform.ErrContextInterrupt;
            }
            // Windows on arm64 bugchecks the host when two threads create
            // processors at once, so creation is serialized.
            if (!_creating && _freeIdx.Count > 0)
            {
                uint index = _freeIdx[^1];
                _freeIdx.RemoveAt(_freeIdx.Count - 1);
                _creating = true;
                Monitor.Exit(Mu);
                Exception? err = Vcpu.New(this, index, out Vcpu? nv);
                Monitor.Enter(Mu);
                if (err is not null)
                {
                    _creating = false;
                    _freeIdx.Add(index);
                    WakeCreatorLocked();
                    Monitor.PulseAll(Mu);
                    Monitor.Exit(Mu);
                    return err;
                }
                if (_closed)
                {
                    Monitor.Exit(Mu);
                    Exception? derr = nv!.Destroy();
                    Monitor.Enter(Mu);
                    _creating = false;
                    _freeIdx.Add(index);
                    Monitor.PulseAll(Mu);
                    Monitor.Exit(Mu);
                    return new WrappedError(Whpx.ErrClosed.Message + JoinErr(derr), Whpx.ErrClosed);
                }
                _creating = false;
                _vps.Add(nv!);
                nv!.Busy = true;
                WakeCreatorLocked();
                Monitor.PulseAll(Mu);
                Monitor.Exit(Mu);
                vOut = nv;
                return null;
            }
            AcquireWaiter w = c.Waiter;
            PushWaiterLocked(w);
            Monitor.Exit(Mu);
            w.Ready.Wait();
            Vcpu? got = w.V;
            Exception? werr = w.Err;
            w.V = null;
            w.Err = null;
            if (got is not null)
            {
                if (Closing)
                {
                    Release(got);
                    return Whpx.ErrClosed;
                }
                if (c.Kicked.Swap(false))
                {
                    Release(got);
                    return Platform.ErrContextInterrupt;
                }
                vOut = got;
                return null;
            }
            if (werr is not null)
            {
                if (werr == Platform.ErrContextInterrupt)
                {
                    c.Kicked.Value = false;
                }
                return werr;
            }
            Monitor.Enter(Mu);
        }
    }

    private static string JoinErr(Exception? err) => err is null ? "" : $" ({err.Message})";

    /// <summary>An idle processor, preferring one without foreign FP state that ran asID (pickIdle).</summary>
    private Vcpu? PickIdle(WhpxContext c, ulong asID)
    {
        Vcpu? cleanAny = null, dirtySameAS = null, fallback = null;
        foreach (Vcpu v in _vps)
        {
            if (v.Busy)
            {
                continue;
            }
            bool clean = v.FpOwner is null || v.FpOwner == c;
            bool sameAS = asID != 0 && v.St.Valid && v.St.AsID == asID;
            if (clean)
            {
                if (sameAS)
                {
                    return v;
                }
                cleanAny ??= v;
                continue;
            }
            if (sameAS && dirtySameAS is null)
            {
                dirtySameAS = v;
            }
            fallback ??= v;
        }
        return cleanAny ?? dirtySameAS ?? fallback;
    }

    /// <summary>Returns a processor after a Switch, handing it to the oldest waiter (release).</summary>
    internal void Release(Vcpu v)
    {
        Monitor.Enter(Mu);
        if (!_closed && _waitHead is not null)
        {
            AcquireWaiter w = PopWaiterLocked()!;
            WhpxContext? owner = v.FpOwner;
            if (owner is not null && owner != w.C)
            {
                v.FpOwner = null;
                owner.FpMu.Enter();
                Monitor.Exit(Mu);
                owner.EvictLocked(v);
                owner.FpMu.Exit();
            }
            else
            {
                Monitor.Exit(Mu);
            }
            w.V = v;
            w.Ready.Release();
            return;
        }
        v.Busy = false;
        if (_closed)
        {
            Monitor.PulseAll(Mu);
        }
        Monitor.Exit(Mu);
    }
}

/// <summary>An atomic bool with Go's Load, Store, and Swap.</summary>
internal sealed class AtomicFlag
{
    private int _v;

    internal bool Value
    {
        get => Volatile.Read(ref _v) != 0;
        set => Volatile.Write(ref _v, value ? 1 : 0);
    }

    internal bool Swap(bool v) => Interlocked.Exchange(ref _v, v ? 1 : 0) != 0;
}
