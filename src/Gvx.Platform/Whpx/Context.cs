// Port of pkg/sentry/platform/whpx/context.go: the platform.Context of one
// application thread, the run loop, and floating-point residency.

using Gvx.Abi;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Platform.Interrupt;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using L = Gvx.Abi.Linux;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Whpx;

/// <summary>Where the current floating-point state of a Context lives (fpWhere).</summary>
internal enum FpWhere
{
    /// <summary>The arch.Context64 holds it.</summary>
    InAC,

    /// <summary>The registers of a processor hold it.</summary>
    OnVP,

    /// <summary>The Context saved it in its own buffer.</summary>
    Saved,
}

/// <summary>What the run loop does after a cancelled run (cancelAction).</summary>
internal enum CancelAction : byte
{
    Continue,
    Interrupt,
}

/// <summary>The platform.Context of one application thread (Context).</summary>
internal sealed partial class WhpxContext : IContext, IReceiver
{
    internal readonly WhpxPlatform P;
    private readonly Forwarder _interrupt = new();

    private Vcpu? _vp;

    /// <summary>An interrupt that arrived while the Context prepared to enter the guest.</summary>
    internal readonly AtomicFlag Kicked = new();

    /// <summary>The processor of the last Switch; read by the task thread and by acquire under Mu.</summary>
    internal Vcpu? LastVP;

    /// <summary>The reusable FIFO queue node.</summary>
    internal readonly AcquireWaiter Waiter;

    /// <summary>The Sentry changed register state that lives inside the processor.</summary>
    internal bool ParkDirty;

    // Floating-point residency. FpMu may be taken while holding Platform.Mu,
    // never the reverse.
    internal readonly Lock FpMu = new();
    private int _fpWhere;
    private Vcpu? _fpVP;
    private byte[]? _fpSaved;
    private readonly AtomicFlag _fpACFresh = new();
    private readonly AtomicFlag _fpHasErr = new();
    private Exception? _fpErr;

    internal WhpxContext(WhpxPlatform p)
    {
        P = p;
        Waiter = new AcquireWaiter(this);
        _fpACFresh.Value = true;
        _interrupt.Dst = this;
    }

    private FpWhere Where
    {
        get => (FpWhere)Volatile.Read(ref _fpWhere);
        set => Volatile.Write(ref _fpWhere, (int)value);
    }

    private Vcpu? FpVP
    {
        get => Volatile.Read(ref _fpVP);
        set => Volatile.Write(ref _fpVP, value);
    }

    /// <summary>Stops the processor of a running Switch or wakes a Context waiting for one (NotifyInterrupt).</summary>
    public void NotifyInterrupt()
    {
        Kicked.Value = true;
        Vcpu? v = Volatile.Read(ref _vp);
        if (v is not null)
        {
            v.KickRunning();
            return;
        }
        lock (P.Mu)
        {
            P.WakeWaiterLocked(Waiter, Platform.ErrContextInterrupt);
        }
    }

    /// <summary>The processor that Switch must use or prefers; the caller holds Platform.Mu (affinityVP).</summary>
    internal Vcpu? AffinityVP()
    {
        if (Where == FpWhere.OnVP && FpVP is { } v)
        {
            return v;
        }
        return LastVP;
    }

    /// <summary>Moves the floating-point state of this Context out of v; the caller holds FpMu (evictLocked).</summary>
    internal void EvictLocked(Vcpu v)
    {
        if (Where == FpWhere.OnVP && FpVP == v)
        {
            _fpSaved ??= new byte[P.FpSize];
            if (v.ReadFP(_fpSaved) is { } err)
            {
                _fpErr = Platform.NewIOContextError(new WrappedError("whpx: save floating-point state: " + err.Message, err));
                _fpHasErr.Value = true;
            }
            else
            {
                Where = FpWhere.Saved;
            }
            FpVP = null;
        }
    }

    /// <summary>Rootstale: whether the processor may hold a root other than the current one of as.</summary>
    internal static bool RootStale(in VpState st, WhpxAddressSpace @as, ulong gen) =>
        !st.Valid || st.AsID != @as.ID || st.AsGen != gen;

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = AccessType.NoAccess;
        if (mm.AddressSpace() is not WhpxAddressSpace @as || @as.P != P)
        {
            return new Exception("whpx: address space does not belong to this platform");
        }
        if (@as.Dead)
        {
            return new Exception("whpx: address space is released");
        }
        // Clear the flag before Enable, so an interrupt after Enable keeps it.
        Kicked.Value = false;
        if (!_interrupt.Enable())
        {
            return Platform.ErrContextInterrupt;
        }
        RunResult r = default;
        try
        {
            // The hypervisor runs a processor on the calling thread, and the
            // restricted token binds to that thread.
            if (P.Opts.ThreadInit is { } init && init() is { } ierr)
            {
                r = RunResult.Error(new WrappedError("whpx: initialize vCPU thread: " + ierr.Message, ierr));
                return r.Err;
            }
            if (P.AcquireForAS(this, @as.ID, out Vcpu? v) is { } aerr)
            {
                r = RunResult.Error(aerr);
                return aerr;
            }
            try
            {
                LastVP = v;
                Volatile.Write(ref _vp, v);
                try
                {
                    r = Run(v!, @as, ac);
                }
                finally
                {
                    Volatile.Write(ref _vp, null);
                }
            }
            finally
            {
                P.Release(v!);
            }
            info = r.Sig;
            at = r.At;
            return r.Err;
        }
        finally
        {
            _interrupt.Disable();
            if (r.Err != Platform.ErrContextInterrupt && Kicked.Swap(false))
            {
                _interrupt.NotifyInterrupt();
            }
        }
    }

    /// <summary>Enters the guest on v and returns when the guest needs the Sentry (run).</summary>
    private RunResult Run(Vcpu v, WhpxAddressSpace @as, IArchContext ac)
    {
        // Register with the address space before reading its generation.
        @as.AddActive(v);
        v.Enter();
        try
        {
            if (v.P.Closing)
            {
                return RunResult.Error(Whpx.ErrClosed);
            }
            if (@as.Dead)
            {
                return RunResult.Error(new Exception("whpx: address space is released"));
            }
            RunResult pr = PrepareRun(v, @as, ac, out bool done);
            if (done)
            {
                return pr;
            }
            if (Kicked.Swap(false))
            {
                // The run did not happen, so the next entry writes the root again.
                v.St.Invalidate();
                return RunResult.Error(Platform.ErrContextInterrupt);
            }
            while (true)
            {
                // The guest changes its vector registers.
                v.XsaveCurrent = false;
                if (v.P.Be.Run(v.Index, v.Exit.Span) is { } rerr)
                {
                    v.St.Invalidate();
                    return RunResult.Error(new WrappedError($"whpx: run virtual processor {v.Index}: {rerr.Message}", rerr));
                }
                if (DecodeExit(v, out ExitInfo ex) is { } derr)
                {
                    v.St.Invalidate();
                    return RunResult.Error(derr);
                }
                switch (ex.Kind)
                {
                    case ExitKind.Stub:
                    {
                        RunResult sr = OnStubExit(v, ex, ac, out bool resume);
                        if (resume)
                        {
                            continue;
                        }
                        return sr;
                    }
                    case ExitKind.Canceled:
                    {
                        if (v.Comm.ExitReason != (uint)ExitReason.ExitNone)
                        {
                            // The stub finished its spill as the cancel stopped
                            // the processor at its exit instruction.
                            RunResult sr = OnStubExit(v, ex, ac, out bool resume);
                            if (resume)
                            {
                                continue;
                            }
                            return sr;
                        }
                        if (OnCancel(v, ex, ac, out CancelAction action) is { } cerr)
                        {
                            v.St.Invalidate();
                            return RunResult.Error(cerr);
                        }
                        if (action == CancelAction.Continue)
                        {
                            continue;
                        }
                        return RunResult.Error(Platform.ErrContextInterrupt);
                    }
                    case ExitKind.Memory:
                        return OnMemoryFault(v, ex, ac);
                    default:
                        v.St.Invalidate();
                        return RunResult.Error(new Exception($"whpx: virtual processor {v.Index} stopped unexpectedly: {ex}"));
                }
            }
        }
        finally
        {
            v.Leave();
            @as.RemoveActive(v);
        }
    }

    private RunResult PrepareRun(Vcpu v, WhpxAddressSpace @as, IArchContext ac, out bool done) =>
        v.P.Arm64 ? PrepareRunArm64(v, @as, (Arm64Context)ac, out done) : PrepareRunAmd64(v, @as, (Amd64Context)ac, out done);

    private RunResult OnStubExit(Vcpu v, in ExitInfo ex, IArchContext ac, out bool resume) =>
        v.P.Arm64 ? OnStubExitArm64(v, ex, (Arm64Context)ac, out resume) : OnStubExitAmd64(v, ex, (Amd64Context)ac, out resume);

    private Exception? SaveUserRegs(Vcpu v, IArchContext ac) =>
        v.P.Arm64 ? SaveUserRegsArm64(v, (Arm64Context)ac) : SaveUserRegsAmd64(v, (Amd64Context)ac);

    private Exception? OnCancel(Vcpu v, in ExitInfo ex, IArchContext ac, out CancelAction action) =>
        v.P.Arm64 ? OnCancelArm64(v, (Arm64Context)ac, out action) : OnCancelAmd64(v, ex, (Amd64Context)ac, out action);

    /// <summary>Decodes the exit context of the last run (decodeExit).</summary>
    private static Exception? DecodeExit(Vcpu v, out ExitInfo ex)
    {
        if (v.P.Arm64)
        {
            Exception? err = Whpx.DecodeExitA64(v.Exit.Span, out ex);
            if (err is null && ex.Kind == ExitKind.Memory && ex.Gpa == 0 && ex.InKernel(true) &&
                ex.PC == v.P.Kernel!.Layout.Code() + (ulong)v.P.Kernel.A64!.Exit &&
                v.Comm.ExitReason == (uint)ExitReason.ExitException)
            {
                ex.Kind = ExitKind.Stub;
            }
            return err;
        }
        return Whpx.DecodeExitX64(v.Exit.Span, out ex);
    }

    /// <summary>Converts a guest physical access fault into SIGBUS (onMemoryFault).</summary>
    private RunResult OnMemoryFault(Vcpu v, in ExitInfo ex, IArchContext ac)
    {
        if (ex.InKernel(v.P.Arm64))
        {
            v.St.Invalidate();
            return RunResult.Error(new Exception(
                $"whpx: virtual processor {v.Index} faulted on guest physical address 0x{ex.Gpa:x} in the stub at 0x{ex.PC:x}"));
        }
        if (SaveUserRegs(v, ac) is { } err)
        {
            return RunResult.Error(err);
        }
        v.St.Parked = false;
        Log.Warningf($"whpx: guest physical fault at gpa 0x{ex.Gpa:x}, gva 0x{ex.Gva:x}, pc 0x{ex.PC:x}");
        var t = new Trap(TrapKind.Signal, (int)L.SIGBUS, HV.BusAdrErr, ex.GvaValid ? ex.Gva : 0,
            new AccessType(!ex.Write && !ex.Execute, ex.Write, ex.Execute), true);
        return t.Result();
    }

    /// <summary>The floating-point image of ac (acImage).</summary>
    private static Span<byte> ACImage(IArchContext ac) => ac switch
    {
        Amd64Context a => a.FloatingPointData().Bytes,
        Arm64Context a => a.FloatingPointData().Bytes,
        _ => throw new ArgumentException("whpx: unknown arch context", nameof(ac)),
    };

    /// <summary>Copies the floating-point state out of the processor into ac (PullFullState).</summary>
    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac)
    {
        lock (FpMu)
        {
            if (_fpErr is not null)
            {
                return _fpErr;
            }
            FpWhere where = Where;
            if (where == FpWhere.InAC || _fpACFresh.Value)
            {
                return null;
            }
            Span<byte> image = ACImage(ac);
            switch (where)
            {
                case FpWhere.OnVP:
                    if (FpVP!.ReadFP(image) is { } err)
                    {
                        return Platform.NewIOContextError(new WrappedError("whpx: pull floating-point state: " + err.Message, err));
                    }
                    break;
                case FpWhere.Saved:
                    _fpSaved.AsSpan(0, Math.Min(_fpSaved!.Length, image.Length)).CopyTo(image);
                    break;
            }
            _fpACFresh.Value = true;
            return null;
        }
    }

    public void FullStateChanged()
    {
        lock (FpMu)
        {
            Where = FpWhere.InAC;
            FpVP = null;
            _fpACFresh.Value = true;
            _fpHasErr.Value = false;
            _fpErr = null;
        }
        ParkDirty = true;
    }

    /// <summary>Loads the floating-point state into v when v does not hold it (ensureFP).</summary>
    internal Exception? EnsureFP(Vcpu v, Span<byte> acImage)
    {
        if (!_fpHasErr.Value && Where == FpWhere.OnVP && FpVP == v && !_fpACFresh.Value)
        {
            return null;
        }
        Exception? err = LoadFP(v, acImage, out bool claimed);
        if (claimed)
        {
            // Platform.Mu guards FpOwner; v is busy, so no other Context takes it.
            lock (P.Mu)
            {
                v.FpOwner = this;
            }
        }
        return err;
    }

    /// <summary>The work of EnsureFP under FpMu; claimed reports whether the state moved onto v (loadFP).</summary>
    private Exception? LoadFP(Vcpu v, Span<byte> acImage, out bool claimed)
    {
        claimed = false;
        lock (FpMu)
        {
            if (_fpErr is not null)
            {
                return _fpErr;
            }
            FpWhere where = Where;
            if (where == FpWhere.OnVP && FpVP == v)
            {
                _fpACFresh.Value = false;
                return null;
            }
            if (where == FpWhere.OnVP)
            {
                return new Exception($"whpx: floating-point state is on virtual processor {FpVP!.Index}, not {v.Index}");
            }
            ReadOnlySpan<byte> image = where == FpWhere.Saved ? _fpSaved : acImage;
            if (v.WriteFP(image) is { } err)
            {
                return new WrappedError("whpx: load floating-point state: " + err.Message, err);
            }
            FpVP = v;
            Where = FpWhere.OnVP;
            _fpACFresh.Value = false;
            claimed = true;
            return null;
        }
    }

    public void Interrupt() => _interrupt.NotifyInterrupt();

    public void Preempt() => _interrupt.Preempt();

    public void Release()
    {
        Vcpu? v;
        lock (FpMu)
        {
            v = FpVP;
            Where = FpWhere.InAC;
            FpVP = null;
            _fpSaved = null;
            _fpErr = null;
            _fpHasErr.Value = false;
        }
        lock (P.Mu)
        {
            if (v is not null && v.FpOwner == this)
            {
                v.FpOwner = null;
            }
            LastVP = null;
        }
    }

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

    public int LastCPUNumber() => NoCPUNumbers.LastCPUNumber();
}
