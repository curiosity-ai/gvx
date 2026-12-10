// Port of pkg/sentry/platform/systrap: subprocess.go, subprocess_linux.go,
// subprocess_unsafe.go, subprocess_amd64.go (the subprocess parts),
// subprocess_pool.go, subprocess_refs.go, subprocess_destroy_xplat.go,
// ptrace_thread_xplat.go, idle_stubs_xplat.go, unmapRange of
// unmap_regions_xplat.go, and the subprocess glue of subblock_xplat.go and
// subblock_host_xplat.go.
//
// Go sends ptrace requests through a goroutine per subprocess to one locked
// OS thread; the port runs them directly on that thread (PtraceWorker). The
// worker serializes them as Go does.

using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using Gvx.Sentry.Usage;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using LinuxAbi = Gvx.Abi.Linux;
using SysmsgPkg = Gvx.Sentry.Platform.Systrap.Sysmsg.Sysmsg;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>
/// Runs every ptrace operation on one dedicated thread (Go: ptraceWorker).
/// Before Linux 6.17, Landlock rejects PTRACE_ATTACH between sibling threads,
/// and the parent death signal of the stubs follows the thread that forked
/// them, so the thread lives as long as the stubs it forked.
/// </summary>
internal sealed class PtraceWorker
{
    private static readonly Lock s_mu = new();
    private static PtraceWorker? s_active;

    private readonly BlockingCollection<Action> _work = [];
    private readonly Thread _thread;

    private PtraceWorker(Func<Exception?>? initFn)
    {
        Exception? initErr = null;
        using var ready = new ManualResetEventSlim();
        _thread = new Thread(() =>
        {
            if (initFn is not null)
            {
                initErr = initFn();
            }
            ready.Set();
            if (initErr is not null)
            {
                return;
            }
            foreach (Action a in _work.GetConsumingEnumerable())
            {
                a();
            }
        })
        {
            IsBackground = true,
            Name = "systrap-ptrace",
        };
        _thread.Start();
        ready.Wait();
        if (initErr is not null)
        {
            _thread.Join();
            throw new InvalidOperationException(initErr.Message, initErr);
        }
    }

    /// <summary>The active worker, started on first use (Go: currentPtraceWorker).</summary>
    public static PtraceWorker Current
    {
        get
        {
            PtraceWorker? w = Volatile.Read(ref s_active);
            if (w is not null)
            {
                return w;
            }
            lock (s_mu)
            {
                return s_active ??= new PtraceWorker(null);
            }
        }
    }

    /// <summary>Starts a worker whose thread runs initFn first (Go: startPtraceWorker).</summary>
    public static PtraceWorker Start(Func<Exception?>? initFn) => new(initFn);

    /// <summary>Makes w the active worker and returns the previous one.</summary>
    public static PtraceWorker? Swap(PtraceWorker? w)
    {
        lock (s_mu)
        {
            PtraceWorker? old = s_active;
            s_active = w;
            return old;
        }
    }

    /// <summary>Stops the worker after the queued work (Go: close).</summary>
    public void Close()
    {
        _work.CompleteAdding();
        _thread.Join();
    }

    /// <summary>Runs fn on the worker and waits for it (Go: runOnPtraceThread). fn must not reenter.</summary>
    public void Run(Action fn)
    {
        ExceptionDispatchInfo? error = null;
        using var done = new ManualResetEventSlim();
        _work.Add(() =>
        {
            try
            {
                fn();
            }
            catch (Exception e)
            {
                error = ExceptionDispatchInfo.Capture(e);
            }
            finally
            {
                done.Set();
            }
        });
        done.Wait();
        error?.Throw();
    }
}

/// <summary>Subprocesses available for reuse (Go: subprocessPool).</summary>
internal static class SubprocessPool
{
    private static readonly Lock s_mu = new();
    private static readonly List<Subprocess> s_available = [];

    /// <summary>The source process that every other stub forks from.</summary>
    public static Subprocess? Source;

    /// <summary>The number of pooled subprocesses.</summary>
    public static int Count
    {
        get
        {
            lock (s_mu)
            {
                return s_available.Count;
            }
        }
    }

    /// <summary>
    /// The largest number of idle stubs (Go: defaultIdleStubLimit): the base
    /// GOMAXPROCS clamped to [4, 32].
    /// </summary>
    public static Func<int> IdleStubLimit = () => (int)Math.Min(Math.Max(SystrapPlatform.MaxSysmsgThreads, 4), 32);

    /// <summary>Adds s unless the pool is full (Go: markAvailable).</summary>
    public static bool MarkAvailable(Subprocess s)
    {
        lock (s_mu)
        {
            if (s_available.Count >= IdleStubLimit())
            {
                return false;
            }
            s_available.Add(s);
            return true;
        }
    }

    /// <summary>Takes the most recent pooled subprocess (Go: fetchAvailable).</summary>
    public static Subprocess? FetchAvailable()
    {
        lock (s_mu)
        {
            if (s_available.Count == 0)
            {
                return null;
            }
            Subprocess s = s_available[^1];
            s_available.RemoveAt(s_available.Count - 1);
            return s;
        }
    }
}

/// <summary>A stub process and its threads (Go: subprocess).</summary>
internal sealed partial class Subprocess : IAddressSpace, IHostBlockOwner
{
    /// <summary>The largest number of task contexts of a subprocess (Go: maxGuestContexts).</summary>
    public const uint MaxGuestContexts = 4095;

    /// <summary>An invalid context ID (Go: invalidContextID).</summary>
    public const uint InvalidContextID = 0xfefefefe;

    /// <summary>No sysmsg thread works on a context (Go: invalidThreadID).</summary>
    public const uint InvalidThreadID = 0xfefefefe;

    // [32-bit speculative references]:[32-bit real references] (Go: subprocessRefs).
    private long _refCount;

    /// <summary>The registers that reset the segment registers of guest code (Go: sysmsgInitRegs).</summary>
    public HostRegs SysmsgInitRegs;

    /// <summary>Protects context allocation (Go: mu).</summary>
    public readonly Lock Mu = new();

    /// <summary>Available sysmsg stacks (Go: sysmsgStackPool).</summary>
    public readonly Pool SysmsgStackPool = new() { Start = 0, Limit = (ulong)SystrapPlatform.MaxChildThreads };

    /// <summary>Available ThreadContext IDs (Go: threadContextPool).</summary>
    public readonly Pool ThreadContextPool = new() { Start = 0, Limit = MaxGuestContexts };

    /// <summary>The Sentry address of the ThreadContext region (Go: threadContextRegion).</summary>
    public nint ThreadContextRegion;

    /// <summary>The memory file of the shared regions.</summary>
    public readonly MemoryFile MemoryFile;

    /// <summary>The trap table state.</summary>
    public IUsertrapState? Usertrap;

    /// <summary>The sub-block layer, or null where the host maps guest pages directly.</summary>
    public SubBlockLayer? SubBlocks;

    /// <summary>Protects SyscallThread.</summary>
    public readonly Lock SyscallThreadMu = new();

    /// <summary>The syscall thread.</summary>
    public SyscallThread? SyscallThread;

    /// <summary>Protects SysmsgThreads.</summary>
    public Sync.RWMutex SysmsgThreadsMu;

    /// <summary>The active sysmsg threads by ID.</summary>
    public readonly Dictionary<uint, SysmsgThread> SysmsgThreads = [];

    /// <summary>Protects the thread counts and Sentry writes of NumThreadsToWakeup.</summary>
    public readonly Lock KickSysmsgMu = new();

    /// <summary>The number of active sysmsg threads, counted before creation.</summary>
    public long NumSysmsgThreads;

    /// <summary>Stacks out of use because the stub may still map them.</summary>
    public long NumSysmsgStacksOutOfUse;

    /// <summary>The queue of contexts ready to run (Go: contextQueue).</summary>
    public ContextQueue? ContextQueue;

    /// <summary>The memory file ranges behind the shared regions.</summary>
    public FileRange ContextQueueRange;

    public FileRange ThreadContextRange;

    /// <summary>Synchronizes active operations with termination (Go: aliveMu).</summary>
    public Sync.RWMutex AliveMu;

    private int _dead;

    /// <summary>The release callback, cached so DecRef does not allocate.</summary>
    public readonly Action ReleaseAction;

    private Subprocess(MemoryFile memoryFile)
    {
        MemoryFile = memoryFile;
        ReleaseAction = ReleaseCallback;
    }

    /// <summary>Whether the subprocess is dead (Go: dead).</summary>
    public bool Dead => Volatile.Read(ref _dead) != 0;

    /// <summary>Marks the subprocess dead; returns whether it was alive.</summary>
    public bool MarkDead() => Interlocked.CompareExchange(ref _dead, 1, 0) == 0;

    /// <summary>The number of pooled subprocesses, for tests.</summary>
    public static int PoolLength => SubprocessPool.Count;

    // Reference counting (Go: subprocessRefs).

    public void InitRefs() => Volatile.Write(ref _refCount, 1);

    public long ReadRefs() => Volatile.Read(ref _refCount);

    public void IncRef()
    {
        long v = Interlocked.Increment(ref _refCount);
        if (v <= 1)
        {
            throw new InvalidOperationException("Incrementing non-positive count on systrap.subprocess");
        }
    }

    public void DecRef(Action? destroy)
    {
        long v = Interlocked.Decrement(ref _refCount);
        if (v < 0)
        {
            throw new InvalidOperationException("Decrementing non-positive ref count, owned by systrap.subprocess");
        }
        if (v == 0)
        {
            destroy?.Invoke();
        }
    }

    /// <summary>Returns a usable subprocess, from the pool or fresh (Go: newSubprocess).</summary>
    public static Errno New(bool createSource, MemoryFile memoryFile, bool seccompNotify, bool disablePatching, out Subprocess? sp)
    {
        sp = SubprocessPool.FetchAvailable();
        if (sp is not null)
        {
            sp.InitRefs();
            sp.Usertrap = SystrapPlatform.UsertrapFactory(disablePatching);
            sp.InitSubBlocks();
            return Errno.NOERRNO;
        }

        var s = new Subprocess(memoryFile);
        s.InitRefs();
        Errno e = s.InitPtraceSyscallThread(createSource, seccompNotify);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        s.Unmap();
        s.InitSubBlocks();
        s.Usertrap = SystrapPlatform.UsertrapFactory(disablePatching);
        s.MapSharedRegions();
        s.MapPrivateRegions();

        // The source stub needs no sysmsg threads.
        if (seccompNotify)
        {
            Interlocked.Increment(ref s.ContextQueue!.Data.NumThreadsToWakeup);
            e = s.CreateSysmsgThread();
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            s.NumSysmsgThreads++;
        }
        sp = s;
        return Errno.NOERRNO;
    }

    /// <summary>Creates the syscall thread on the ptrace worker (Go: initPtraceSyscallThread).</summary>
    private Errno InitPtraceSyscallThread(bool createSource, bool seccompNotify)
    {
        Errno initErr = Errno.NOERRNO;
        if (!createSource)
        {
            Errno e = SubprocessPool.Source!.RequestUntracedStub(out StubThread? childT);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            PtraceWorker.Current.Run(() =>
            {
                Errno ae = childT!.Attach();
                if (ae != Errno.NOERRNO)
                {
                    childT.Kill();
                    StubThread.ReapChild(childT.Tgid);
                    initErr = ae;
                    return;
                }
                childT.GrabInitRegs();
                SysmsgInitRegs = childT.InitRegs;
                Errno ie = InitSyscallThread(childT, true);
                if (ie != Errno.NOERRNO)
                {
                    childT.Kill();
                    StubThread.ReapChild(childT.Tgid);
                    initErr = ie;
                }
            });
            return initErr;
        }
        PtraceWorker.Current.Run(() =>
        {
            Errno fe = StubThread.ForkStub(out StubThread? t);
            if (fe != Errno.NOERRNO)
            {
                initErr = fe;
                return;
            }
            SysmsgInitRegs = t!.InitRegs;
            Errno ie = InitSyscallThread(t, false);
            if (ie != Errno.NOERRNO)
            {
                t.Kill();
                StubThread.ReapChild(t.Tgid);
                initErr = ie;
            }
        });
        return initErr;
    }

    /// <summary>Creates the syscall thread from a traced stub thread (Go: initSyscallThread).</summary>
    private Errno InitSyscallThread(StubThread ptraceThread, bool seccompNotify)
    {
        lock (SyscallThreadMu)
        {
            if (!SysmsgStackPool.TryGet(out ulong id))
            {
                Log.Warningf($"unable to allocate a sysmsg stub thread");
                return SystrapErr.Failed;
            }
            ptraceThread.SysmsgStackID = id;
            var t = new SyscallThread(this, ptraceThread);
            Errno e = t.Init(seccompNotify);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"failed to create a syscall thread: {SystrapErr.Text(e)}");
                return e;
            }
            SyscallThread = t;
            t.Detach();
            return Errno.NOERRNO;
        }
    }

    /// <summary>Asks this stub for an untraced child stub (Go: requestUntracedStub).</summary>
    private Errno RequestUntracedStub(out StubThread? child)
    {
        StubThread? c = null;
        PtraceWorker.Current.Run(() => c = HandleRequestStub());
        child = c;
        if (c is null)
        {
            Log.Warningf($"createStub: failed to get clone");
            return SystrapErr.Failed;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Attaches the syscall thread for a ptrace request (the common part of Go: handlePtraceSyscallRequest).</summary>
    private bool AttachForRequest()
    {
        if (Dead)
        {
            return false;
        }
        Errno e = SyscallThread!.Attach();
        if (e != Errno.NOERRNO)
        {
            Log.BugTracebackf($"handlePtraceSyscallRequest failed: {SystrapErr.Text(e)}");
            return false;
        }
        return true;
    }

    /// <summary>Clones a stub process (Go: handlePtraceSyscallRequest with requestStub).</summary>
    private StubThread? HandleRequestStub()
    {
        lock (SyscallThreadMu)
        {
            if (!AttachForRequest())
            {
                return null;
            }
            try
            {
                Errno e = SyscallThread!.Thread.CreateStub(out StubThread? t);
                if (e != Errno.NOERRNO)
                {
                    Log.BugTracebackf($"handlePtraceSyscallRequest failed: unable to create a stub process: {SystrapErr.Text(e)}");
                    return null;
                }
                return t;
            }
            finally
            {
                SyscallThread!.Detach();
            }
        }
    }

    /// <summary>Clones a sysmsg thread (Go: handlePtraceSyscallRequest with requestThread).</summary>
    private StubThread? HandleRequestThread()
    {
        lock (SyscallThreadMu)
        {
            if (!AttachForRequest())
            {
                return null;
            }
            try
            {
                StubThread ptraceThread = SyscallThread!.Thread;
                Errno e = ptraceThread.Clone(out StubThread? t);
                if (e != Errno.NOERRNO)
                {
                    Log.BugTracebackf($"handlePtraceSyscallRequest failed: error initializing thread: {SystrapErr.Text(e)}");
                    return null;
                }
                // The clone starts with SIGSTOP pending and this thread as its tracer.
                e = t!.Wait(StubWaitOutcome.Stopped, out int sig);
                if (e != Errno.NOERRNO || sig != StubThread.SIGSTOP)
                {
                    Log.BugTracebackf($"handlePtraceSyscallRequest failed: error waiting for new clone: expected SIGSTOP, got {sig} (err: {SystrapErr.Text(e)})");
                    return null;
                }
                t.InitRegs = ptraceThread.InitRegs;
                // The parent death signal is SIGKILL.
                e = t.SyscallIgnoreInterrupt(in t.InitRegs, Nr.Prctl, [LinuxAbi.PR_SET_PDEATHSIG, StubThread.SIGKILL, 0, 0, 0, 0], out _);
                if (e != Errno.NOERRNO)
                {
                    Log.BugTracebackf($"handlePtraceSyscallRequest failed: prctl: {SystrapErr.Text(e)}");
                    return null;
                }
                // Syscall user dispatch traps guest syscalls more cheaply
                // than seccomp; kernels before 5.11 fall back to seccomp.
                const ulong prSetSyscallUserDispatch = 59, prSysDispatchOn = 1;
                e = t.SyscallIgnoreInterrupt(in t.InitRegs, Nr.Prctl, [prSetSyscallUserDispatch, prSysDispatchOn, LinuxStub.Start, LinuxStub.ROMapEnd - LinuxStub.Start, 0], out _);
                if (e != Errno.NOERRNO)
                {
                    if (e == Errno.EINVAL)
                    {
                        t.Debugf($"PERF: PR_SET_SYSCALL_USER_DISPATCH isn't supported. User syscalls will be trapped by seccomp.");
                    }
                    else
                    {
                        Log.BugTracebackf($"handlePtraceSyscallRequest failed: prctl: {SystrapErr.Text(e)}");
                        return null;
                    }
                }
                if (!SysmsgStackPool.TryGet(out ulong id))
                {
                    Log.BugTracebackf($"handlePtraceSyscallRequest failed: unable to allocate a sysmsg stub thread");
                    return null;
                }
                t.SysmsgStackID = id;
                long r = PtraceHost.Tgkill(t.Tgid, t.Tid, StubThread.SIGSTOP);
                if (r != 0)
                {
                    Log.BugTracebackf($"handlePtraceSyscallRequest failed: tkill failed: {HostErrno.FromResult(r).Message()}");
                    return null;
                }
                t.Detach();
                return t;
            }
            finally
            {
                SyscallThread!.Detach();
            }
        }
    }

    /// <summary>Maps the context queue and the thread contexts into the Sentry and the stub (Go: mapSharedRegions).</summary>
    private void MapSharedRegions()
    {
        if (ContextQueue is not null || ThreadContextRegion != 0)
        {
            throw new InvalidOperationException("contextQueue or threadContextRegion was already initialized");
        }
        var opts = new AllocOpts { Kind = MemoryKind.System, Dir = Direction.TopDown };
        ulong fd = (ulong)MemoryFile.FD();
        ulong sharedFixed = (ulong)(LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED);

        // The context queue (Go: mmapContextQueueForSentry).
        if (MemoryFile.Allocate(LinuxStub.ContextQueueRegionLen, opts, out FileRange cqfr) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("failed to allocate a new subprocess context memory region");
        }
        long addr = Posix.RawSyscall6(Nr.Mmap, 0, cqfr.Length(), LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ, (ulong)(LinuxAbi.MAP_SHARED), fd, cqfr.Start);
        if (addr < 0)
        {
            throw new InvalidOperationException($"mmap failed for subprocess context memory region: {HostErrno.FromResult(addr).Message()}");
        }
        var cq = new ContextQueue((nint)addr);
        cq.Init();
        Errno e = SyscallThread!.Syscall(Nr.Mmap, [LinuxStub.ContextQueueRegion, cqfr.Length(), LinuxAbi.PROT_READ | LinuxAbi.PROT_WRITE, sharedFixed, fd, cqfr.Start], out _);
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to mmap context queue region into syscall thread: {SystrapErr.Text(e)}");
        }
        ContextQueue = cq;
        ContextQueueRange = cqfr;

        // The thread contexts.
        if (MemoryFile.Allocate(LinuxStub.ContextRegionLen, opts, out FileRange tcfr) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("failed to allocate a new subprocess context memory region");
        }
        addr = Posix.RawSyscall6(Nr.Mmap, 0, tcfr.Length(), LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ, (ulong)(LinuxAbi.MAP_SHARED), fd, tcfr.Start);
        if (addr < 0)
        {
            throw new InvalidOperationException($"mmap failed for subprocess context memory region: {HostErrno.FromResult(addr).Message()}");
        }
        e = SyscallThread.Syscall(Nr.Mmap, [LinuxStub.ContextRegion, tcfr.Length(), LinuxAbi.PROT_READ | LinuxAbi.PROT_WRITE, sharedFixed, fd, tcfr.Start], out _);
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to mmap context queue region into syscall thread: {SystrapErr.Text(e)}");
        }
        ThreadContextRegion = (nint)addr;
        ThreadContextRange = tcfr;
    }

    /// <summary>Maps the spinning queue into the stub (Go: mapPrivateRegions).</summary>
    private void MapPrivateRegions()
    {
        Errno e = SyscallThread!.Syscall(Nr.Mmap, [LinuxStub.SpinningThreadQueueAddr, SysmsgPkg.SpinningQueueMemSize, LinuxAbi.PROT_READ | LinuxAbi.PROT_WRITE,
            (ulong)(LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_ANONYMOUS | LinuxAbi.MAP_FIXED), 0, 0], out _);
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to mmap spinning queue region into syscall thread: {SystrapErr.Text(e)}");
        }
    }

    /// <summary>Unmaps the non-stub regions of the process (Go: unmap).</summary>
    private void Unmap()
    {
        UnmapRange(0, LinuxStub.Start);
        if (LinuxStub.MaximumUserAddress != LinuxStub.End)
        {
            UnmapRange(LinuxStub.End, LinuxStub.MaximumUserAddress - LinuxStub.End);
        }
    }

    /// <summary>Unmaps a range except the sealed holes of the host kernel (Go: unmapRange).</summary>
    private void UnmapRange(ulong addr, ulong length)
    {
        List<MapsRegion> holes = UnmapRegions.SealedHoles();
        foreach (MapsRegion r in UnmapRegions.SubtractRanges(new MapsRegion(addr, addr + length), holes))
        {
            UnmapRegions.UnmapSegmentWith(r, LinuxStub.HostPageSize,
                (start, len) => Syscall(Nr.Munmap, [start, len], out _),
                hole =>
                {
                    Log.Debugf($"The host kernel keeps the sealed page {hole.Start:x} in the stub process.");
                    UnmapRegions.RecordSealedHole(hole);
                });
        }
    }

    /// <summary>Makes the subprocess available for reuse, or cleans up a dead one (Go: Release).</summary>
    public void Release()
    {
        if (Alive())
        {
            Unmap();
        }
        SubBlocks?.Reset();
        DecRef(ReleaseAction);
    }

    private void ReleaseCallback()
    {
        if (Alive())
        {
            if (!SubprocessPool.MarkAvailable(this))
            {
                DestroyIdle();
            }
            return;
        }
        if (SyscallThread is not null)
        {
            SeccompNotifyFDs.Close(ref SyscallThread.SeccompNotify);
            Posix.Wait4(SyscallThread.Thread.Tid, out _, LinuxAbi.WNOHANG);
        }
    }

    /// <summary>
    /// Marks the subprocess dead, kills the stub, and unblocks the contexts
    /// that wait on it (Go: kill).
    /// </summary>
    public void Kill()
    {
        if (!MarkDead())
        {
            return;
        }
        // Wake the sleeping task threads.
        WakeAllContexts();
        // Wait for in-flight thread creations and syscalls.
        AliveMu.Lock();
        try
        {
            SyscallThread?.Thread.Kill();
        }
        finally
        {
            AliveMu.Unlock();
        }
    }

    // The siginfo of Alive, per thread, at a fixed address.
    [ThreadStatic]
    private static byte[]? t_siginfo;

    /// <summary>
    /// Whether the stub process is alive; reaps it when it died (Go: alive).
    /// waitid with WNOWAIT tells an exit from a ptrace stop.
    /// </summary>
    public bool Alive()
    {
        if (Dead)
        {
            return false;
        }
        byte[] si = t_siginfo ??= GC.AllocateArray<byte>(128, pinned: true);
        long r = Posix.Syscall6(Nr.Waitid, LinuxAbi.P_PID, (ulong)SyscallThread!.Thread.Tid, (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(si, 0),
            LinuxAbi.WEXITED | LinuxAbi.WNOHANG | LinuxAbi.WNOWAIT, 0, 0);
        SignalInfo info = MemoryMarshal.Read<SignalInfo>(si);
        if (r == 0 && info.PID() == 0)
        {
            return true;
        }
        if (r == 0 && info.Code != LinuxAbi.CLD_EXITED && info.Code != LinuxAbi.CLD_KILLED)
        {
            return true;
        }
        // The process is dead; collect its zombie.
        long pid = Posix.Wait4(SyscallThread.Thread.Tid, out int wstatus, LinuxAbi.WNOHANG);
        Log.Warningf($"the subprocess {pid} exited (status: {wstatus}, err {(pid < 0 ? HostErrno.FromResult(pid).Message() : "<nil>")})");
        Volatile.Write(ref _dead, 1);
        return false;
    }

    /// <summary>Returns the ThreadContext slot of cid (Go: getThreadContextFromID).</summary>
    public nint ThreadContextAddr(ulong cid) => ThreadContextRegion + (nint)(cid * SysmsgPkg.AllocatedSizeofThreadContextStruct);

    /// <summary>
    /// Moves every slot in ContextState.None to UnexpectedDeath and wakes
    /// its futex (Go: wakeAllContexts).
    /// </summary>
    public void WakeAllContexts()
    {
        if (ThreadContextRegion == 0)
        {
            return;
        }
        for (ulong i = 0; i < MaxGuestContexts; i++)
        {
            nint addr = ThreadContextAddr(i);
            ref ThreadContextTail tail = ref HostMemory.Ref<ThreadContextTail>(addr + SharedContext.TailOffset(LinuxArch.IsArm64));
            if (tail.CompareAndSwapState(ContextState.None, ContextState.UnexpectedDeath))
            {
                nint state = addr + (nint)Unsafe_StateOffset;
                FutexHost.Wake(state, 1);
            }
        }
    }

    private static readonly long Unsafe_StateOffset = StateOffset();

    private static long StateOffset()
    {
        var t = new ThreadContextTail[1];
        return SharedContext.TailOffset(LinuxArch.IsArm64) + System.Runtime.CompilerServices.Unsafe.ByteOffset(
            ref System.Runtime.CompilerServices.Unsafe.As<ThreadContextTail, byte>(ref t[0]),
            ref System.Runtime.CompilerServices.Unsafe.As<ContextState, byte>(ref t[0].State));
    }

    // Go: subprocess_destroy_xplat.go.

    /// <summary>Ends a live stub that the pool refused to keep (Go: destroyIdle).</summary>
    public void DestroyIdle()
    {
        if (this == SubprocessPool.Source)
        {
            throw new InvalidOperationException("systrap: destroyIdle called on the source stub");
        }
        // Go: killIdle. No context sleeps on an idle stub.
        Volatile.Write(ref _dead, 1);
        AliveMu.Lock();
        try
        {
            SyscallThread!.Thread.Kill();
        }
        finally
        {
            AliveMu.Unlock();
        }
        // Go stops the request goroutine here; the port has none.
        StubThread.ReapChild(SyscallThread.Thread.Tgid);
        FreeSyscallThread();
        FreeSysmsgThreads();
        FreeSharedRegions();
    }

    private void FreeSyscallThread()
    {
        SyscallThread t = SyscallThread!;
        SeccompNotifyFDs.Close(ref t.SeccompNotify);
        if (t.SentryAddr != 0)
        {
            UnmapFromSentry(t.SentryAddr, LinuxStub.SyscallThreadMessageLen);
            t.SentryAddr = 0;
        }
        MemoryFile.DecRef(t.StackRange);
    }

    private void FreeSysmsgThreads()
    {
        SysmsgThreadsMu.Lock();
        try
        {
            foreach (SysmsgThread t in SysmsgThreads.Values)
            {
                StubThread.ReapChild(t.Thread.Tid);
                t.UnmapStackFromSentry();
                MemoryFile.DecRef(t.StackRange);
            }
            SysmsgThreads.Clear();
        }
        finally
        {
            SysmsgThreadsMu.Unlock();
        }
    }

    private void FreeSharedRegions()
    {
        UnmapFromSentry(ContextQueue!.Addr, ContextQueueRange.Length());
        MemoryFile.DecRef(ContextQueueRange);
        ContextQueue = null;
        UnmapFromSentry(ThreadContextRegion, ThreadContextRange.Length());
        MemoryFile.DecRef(ThreadContextRange);
        ThreadContextRegion = 0;
    }

    private static void UnmapFromSentry(nint addr, ulong length)
    {
        long r = Posix.RawSyscall6(Nr.Munmap, (ulong)addr, length, 0, 0, 0, 0);
        if (r != 0)
        {
            throw new InvalidOperationException($"systrap: munmap({addr:x}, {length:x}) of a stub region failed: {HostErrno.FromResult(r).Message()}");
        }
    }

    /// <summary>Counts an awake context (Go: incAwakeContexts).</summary>
    public void IncAwakeContexts()
    {
        uint nr = Interlocked.Increment(ref ContextQueue!.Data.NumAwakeContexts);
        if (nr > (uint)SystrapPlatform.MaxSysmsgThreads)
        {
            return;
        }
        FastPath.State.AddMaxAwakeStubThreads(1);
    }

    /// <summary>Uncounts an awake context (Go: decAwakeContexts).</summary>
    public void DecAwakeContexts()
    {
        uint nr = Interlocked.Decrement(ref ContextQueue!.Data.NumAwakeContexts);
        if (nr >= (uint)SystrapPlatform.MaxSysmsgThreads)
        {
            return;
        }
        FastPath.State.AddMaxAwakeStubThreads(-1);
    }

    /// <summary>
    /// Runs the context in the stub until a syscall or a signal (Go:
    /// switchToApp). Returns true for a syscall; patch is true when the
    /// syscall instruction can become a function call.
    /// </summary>
    public bool SwitchToApp(SystrapContext c, IArchContext ac, out bool patch, out AccessType at, out ContextError? err)
    {
        patch = false;
        at = AccessType.NoAccess;
        err = null;
        SharedContext ctx = c.SharedContext!;
        PushRegs(ctx, ac);

        // Check for interrupts, and make future ones signal the context.
        if (!c.InterruptForwarder.Enable())
        {
            // A pending interrupt; simulate it.
            ctx.ClearInterrupt();
            c.SignalInfo = new SignalInfo { Signo = (int)Platform.SignalInterrupt.Value };
            return false;
        }
        try
        {
            RestoreFPState(ctx, c, ac);

            // Queue the context.
            if (ctx.Sleeping)
            {
                ctx.Sleeping = false;
                IncAwakeContexts();
            }
            ctx.SetState(ContextState.None);
            if (!ContextQueue!.Add(ctx))
            {
                err = SystrapPlatform.CorruptedSharedMemoryErr("context queue is full, indicates tampering with queue counters");
                return false;
            }

            Errno we = WaitOnState(ctx);
            if (we != Errno.NOERRNO)
            {
                err = we == SystrapErr.DeadSubprocess
                    ? SystrapPlatform.ErrDeadSubprocessContext
                    : SystrapPlatform.CorruptedSharedMemoryErr(SystrapErr.Text(we));
                return false;
            }

            ContextState ctxState = ctx.State();
            if (ctxState == ContextState.UnexpectedDeath)
            {
                err = UnexpectedDeathError(ctx);
                return false;
            }

            // Copy the register state locally.
            PullRegs(ctx, ac);
            c.NeedToPullFullState = true;
            // The signal came from the kernel or from this process.
            c.SignalInfo = ctx.Tail.SignalInfo;
            if (ctxState == ContextState.SyscallCanBePatched)
            {
                ctxState = ContextState.Syscall;
                patch = true;
            }
            if (ctxState == ContextState.Syscall || ctxState == ContextState.SyscallTrap)
            {
                c.FaultAccess.Reset();
                if (!LinuxArch.IsArm64)
                {
                    ref Abi.Amd64.PtraceRegs regs = ref ((Amd64Context)ac).Regs;
                    if (MaybePatchSignalInfo(ref regs, ref c.SignalInfo))
                    {
                        patch = false;
                        at = AccessType.ExecuteOnly;
                        return false;
                    }
                    // Ptrace puts -ENOSYS in rax on syscall-enter-stop.
                    regs.Rax = regs.Orig_rax;
                }
                else
                {
                    // arm64 has no vsyscall emulation (Go: maybePatchSignalInfo).
                    SystrapArm64.UpdateSyscallRegs(ref ((Arm64Context)ac).Regs, ctxState);
                }
                at = AccessType.NoAccess;
                return true;
            }
            if (ctxState != ContextState.Fault)
            {
                patch = false;
                err = SystrapPlatform.CorruptedSharedMemoryErr($"unknown context state: {(uint)ctxState}");
                return false;
            }
            patch = false;
            if (c.SignalInfo.Signo == LinuxAbi.SIGSEGV)
            {
                at = LinuxArch.SigErrorToAccessType(ctx.Tail.SigError);
                at = c.FaultAccess.Infer(at, ref ctx.Tail.SigError, ac.IP(), in c.SignalInfo);
            }
            return false;
        }
        finally
        {
            ctx.ClearInterrupt();
            c.InterruptForwarder.Disable();
        }
    }

    private ContextError UnexpectedDeathError(SharedContext ctx)
    {
        uint threadID = ctx.ThreadID();
        ContextError? sysmsgErr = null;
        SysmsgThreadsMu.RLock();
        try
        {
            if (SysmsgThreads.TryGetValue(threadID, out SysmsgThread? t) && t.Msg.Err != 0)
            {
                sysmsgErr = t.Msg.ConvertSysmsgErr();
            }
        }
        finally
        {
            SysmsgThreadsMu.RUnlock();
        }
        if (sysmsgErr is not null)
        {
            Log.BugTraceback(sysmsgErr);
            return sysmsgErr;
        }
        return new ContextError(new InvalidOperationException("systrap unexpected death"), Errno.ECHILD);
    }

    /// <summary>
    /// Copies the registers of the task into the shared context (Go: the
    /// start of switchToApp, with resetSysemuRegs and restoreArchSpecificState).
    /// </summary>
    private void PushRegs(SharedContext ctx, IArchContext ac)
    {
        if (LinuxArch.IsArm64)
        {
            var a = (Arm64Context)ac;
            ctx.SharedArm64.Regs = a.Regs.PtraceRegs;
            // Go: restoreArchSpecificState on arm64.
            ctx.Tail.TLS = a.TLS();
            return;
        }
        var x = (Amd64Context)ac;
        ref Abi.Amd64.PtraceRegs regs = ref x.Regs;
        ResetSysemuRegs(ref regs);
        ref ThreadContextAmd64 shared = ref ctx.SharedAmd64;
        shared.Regs = regs;
        RestoreArchSpecificState(ref shared, x);
    }

    /// <summary>Copies the registers of the shared context into the task (Go: the end of switchToApp, with retrieveArchSpecificState).</summary>
    private static void PullRegs(SharedContext ctx, IArchContext ac)
    {
        if (LinuxArch.IsArm64)
        {
            var a = (Arm64Context)ac;
            a.Regs.PtraceRegs = ctx.SharedArm64.Regs;
            ulong tls = ctx.Tail.TLS;
            if (!a.SetTLS(tls))
            {
                throw new InvalidOperationException($"ac.SetTLS({tls}) failed");
            }
            return;
        }
        ((Amd64Context)ac).Regs = ctx.SharedAmd64.Regs;
    }

    /// <summary>Copies the segment registers of the stub (Go: resetSysemuRegs).</summary>
    private void ResetSysemuRegs(ref Abi.Amd64.PtraceRegs regs)
    {
        ref readonly Abi.Amd64.PtraceRegs init = ref SysmsgInitRegs.Amd64R;
        regs.Cs = init.Cs;
        regs.Ss = init.Ss;
        regs.Ds = init.Ds;
        regs.Es = init.Es;
        regs.Fs = init.Fs;
        regs.Gs = init.Gs;
    }

    /// <summary>
    /// Sets GsUsedByApp, so the signal handler restores GS where the guest
    /// may use it (Go: restoreArchSpecificState).
    /// </summary>
    private void RestoreArchSpecificState(ref ThreadContextAmd64 tc, Amd64Context ac)
    {
        bool usertrapDisabled = Usertrap is null || Usertrap.Disabled();
        bool appUsesGS = ac.GS() != 0;
        if (SystrapPlatform.DisableSyscallPatching || usertrapDisabled || appUsesGS)
        {
            tc.Tail.GsUsedByApp = 1;
            if (!usertrapDisabled && appUsesGS)
            {
                Usertrap!.Disable();
            }
        }
        else
        {
            tc.Tail.GsUsedByApp = 0;
        }
    }

    /// <summary>
    /// Makes a SIGSYS of vsyscall emulation look like a SIGSEGV at the RIP
    /// (Go: maybePatchSignalInfo).
    /// </summary>
    private static bool MaybePatchSignalInfo(ref Abi.Amd64.PtraceRegs regs, ref SignalInfo si)
    {
        if (SystrapPlatform.DisableSyscallPatching ||
            si.Addr() < LinuxAbi.Amd64.VSyscallStartAddr ||
            si.Addr() >= LinuxAbi.Amd64.VSyscallEndAddr)
        {
            return false;
        }
        si.Signo = (int)LinuxAbi.SIGSEGV;
        // Unwind the kernel emulation: the RIP to the faulting value, and
        // "unpop" the stack.
        regs.Rip = si.Addr();
        regs.Rsp -= 8;
        return true;
    }

    /// <summary>The access of a fault from the page fault error code (Go: sigErrorToAccessType on amd64).</summary>
    internal static AccessType SigErrorToAccessTypeAmd64(ulong sigError)
    {
        if ((sigError & LinuxAbi.Amd64.X86_PF_WRITE) != 0)
        {
            return AccessType.WriteOnly;
        }
        if ((sigError & LinuxAbi.Amd64.X86_PF_INSTR) != 0)
        {
            return AccessType.ExecuteOnly;
        }
        if ((sigError & LinuxAbi.Amd64.X86_PF_USER) != 0)
        {
            return AccessType.ReadOnly;
        }
        return AccessType.NoAccess;
    }

    /// <summary>Copies the FP state from the shared slot (Go: saveFPState).</summary>
    public static void SaveFPState(SharedContext ctx, IArchContext ac)
    {
        int len = (int)SystrapPlatform.FpLen;
        Span<byte> dst = FPBytes(ac)[..len];
        ((ReadOnlySpan<byte>)ctx.FPState)[..len].CopyTo(dst);
    }

    /// <summary>The FP state buffer of a task context of the host architecture.</summary>
    private static Span<byte> FPBytes(IArchContext ac) =>
        LinuxArch.IsArm64 ? ((Arm64Context)ac).FloatingPointData().CapacityBytes : ((Amd64Context)ac).FloatingPointData().CapacityBytes;

    /// <summary>Copies the FP state into the shared slot when the Sentry changed it (Go: restoreFPState).</summary>
    private static void RestoreFPState(SharedContext ctx, SystrapContext c, IArchContext ac)
    {
        if (!c.NeedRestoreFPState)
        {
            return;
        }
        c.NeedRestoreFPState = false;
        ctx.SetFPStateChanged();
        int len = (int)SystrapPlatform.FpLen;
        ((ReadOnlySpan<byte>)FPBytes(ac)[..len]).CopyTo(ctx.FPState);
    }

    /// <summary>Waits until a stub thread hands the context back (Go: waitOnState).</summary>
    private Errno WaitOnState(SharedContext ctx)
    {
        if (Dead)
        {
            return SystrapErr.DeadSubprocess;
        }
        ctx.Kicked = false;
        bool slowPath = false;
        if (!ContextQueue!.FastPathEnabled() || Volatile.Read(ref ContextQueue.Data.NumActiveThreads) == 0)
        {
            ctx.Kicked = KickSysmsgThread();
        }
        for (ContextState cur = ctx.State(); cur == ContextState.None; cur = ctx.State())
        {
            if (!slowPath)
            {
                Syncevent.Set events = Dispatcher.WaitFor(ctx);
                if ((events & SharedContext.EvKicked) != 0)
                {
                    if (ctx.Kicked)
                    {
                        continue;
                    }
                    if (ctx.IsAcked())
                    {
                        ctx.Kicked = true;
                        continue;
                    }
                    KickSysmsgThread();
                    ctx.Kicked = true;
                    continue;
                }
                if ((events & SharedContext.EvSlowPath) != 0)
                {
                    ctx.DisableSentryFastPath();
                    slowPath = true;
                    continue;
                }
            }
            else
            {
                // A context that got a handshake knows a thread works on it.
                if (!ctx.Kicked && !ctx.IsAcked())
                {
                    ctx.Kicked = KickSysmsgThread();
                }
                Errno e = ctx.SleepOnState(cur);
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
            }
        }
        ctx.RecordLatency();
        ctx.ResetLatencyMeasures();
        ctx.EnableSentryFastPath();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Whether a new thread can be kicked, and the expected number of
    /// threads after the kick (Go: canKickSysmsgThread).
    /// </summary>
    private bool CanKickSysmsgThread(out uint nrThreads)
    {
        nrThreads = 0;
        if (Dead)
        {
            return false;
        }
        // Stub threads change these words without locks.
        ref ContextQueueData q = ref ContextQueue!.Data;
        uint nrActiveThreads = Volatile.Read(ref q.NumActiveThreads);
        uint nrThreadsToWakeup = Volatile.Read(ref q.NumThreadsToWakeup);
        uint nrActiveContexts = Volatile.Read(ref q.NumActiveContexts);
        nrActiveThreads += nrThreadsToWakeup + 1;
        nrThreads = nrActiveThreads;
        // More threads than contexts: threads wait for CPU time.
        return nrActiveThreads <= nrActiveContexts;
    }

    /// <summary>Wakes or creates a sysmsg thread; returns whether it did (Go: kickSysmsgThread).</summary>
    private bool KickSysmsgThread()
    {
        if (!CanKickSysmsgThread(out _))
        {
            return false;
        }
        bool create;
        lock (KickSysmsgMu)
        {
            if (!CanKickSysmsgThread(out uint nrThreads))
            {
                return false;
            }
            Interlocked.Increment(ref ContextQueue!.Data.NumThreadsToWakeup);
            create = SysmsgBudget.CanCreateSysmsgThread(NumSysmsgThreads, NumSysmsgStacksOutOfUse, nrThreads, SysmsgBudget.SysmsgThreadLimitLinux(SystrapPlatform.MaxSysmsgThreads));
            if (create)
            {
                NumSysmsgThreads++;
            }
        }
        if (create && !CreateSysmsgThreadOrUndo())
        {
            return false;
        }
        ContextQueue!.WakeupSysmsgThread();
        return true;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private bool CreateSysmsgThreadOrUndo()
    {
        Errno e = CreateSysmsgThread();
        if (e == Errno.NOERRNO)
        {
            return true;
        }
        Log.Warningf($"Unable to create a new stub thread: {SystrapErr.Text(e)}");
        Interlocked.Decrement(ref ContextQueue!.Data.NumThreadsToWakeup);
        lock (KickSysmsgMu)
        {
            NumSysmsgThreads--;
        }
        return false;
    }

    /// <summary>Runs a system call in the stub, unless it died (Go: syscall).</summary>
    public Errno Syscall(ulong sysno, ReadOnlySpan<ulong> args, out ulong rval)
    {
        rval = 0;
        if (Dead)
        {
            return SystrapErr.DeadSubprocess;
        }
        AliveMu.RLock();
        try
        {
            if (Dead)
            {
                return SystrapErr.DeadSubprocess;
            }
            lock (SyscallThreadMu)
            {
                return SyscallThread!.Syscall(sysno, args, out rval);
            }
        }
        finally
        {
            AliveMu.RUnlock();
        }
    }

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        if (SubBlocks is not null)
        {
            return SubBlocks.MapFile(addr, f, fr, at, precommit);
        }
        Errno e = f.DataFD(fr, out long fd);
        if (e != Errno.NOERRNO)
        {
            return new LinuxErrorException(e);
        }
        ulong flags = (ulong)(LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED);
        if (precommit)
        {
            flags |= LinuxAbi.MAP_POPULATE;
        }
        e = Syscall(Nr.Mmap, [addr.Value, fr.Length(), (ulong)at.Prot(), flags, (ulong)fd, fr.Start], out _);
        return e == Errno.NOERRNO ? null : SystrapPlatform.ErrorOf(e);
    }

    public void Unmap(Addr addr, ulong length)
    {
        if (SubBlocks is not null)
        {
            SubBlocks.Unmap(addr, length);
            return;
        }
        Errno e = Syscall(Nr.Munmap, [addr.Value, length], out _);
        if (e != Errno.NOERRNO && e != SystrapErr.DeadSubprocess)
        {
            // Never expected.
            throw new InvalidOperationException($"munmap({addr.Value:x}, {length:x})) failed: {SystrapErr.Text(e)}");
        }
    }

    /// <summary>Copies the FP state of the context (Go: subprocess.PullFullState).</summary>
    public void PullFullState(SystrapContext c, IArchContext ac)
    {
        SharedContext? sc = c.SharedContext;
        if (!SharedContext.IsActiveInSubprocess(sc, this))
        {
            throw new InvalidOperationException("Attempted to PullFullState for context that is not used in subprocess");
        }
        SaveFPState(sc!, ac);
    }

    /// <summary>Creates a sysmsg thread that starts serving the context queue (Go: createSysmsgThread).</summary>
    public Errno CreateSysmsgThread()
    {
        if (Dead)
        {
            return SystrapErr.DeadSubprocess;
        }
        AliveMu.RLock();
        try
        {
            if (Dead)
            {
                return SystrapErr.DeadSubprocess;
            }
            return CreateSysmsgThreadLocked();
        }
        finally
        {
            AliveMu.RUnlock();
        }
    }

    private Errno CreateSysmsgThreadLocked()
    {
        StubThread? p = null;
        PtraceWorker.Current.Run(() => p = HandleRequestThread());
        if (p is null)
        {
            Log.Warningf($"createSysmsgThread: failed to get clone");
            return SystrapErr.Failed;
        }
        bool stackMayBeMapped = false;
        Errno err = Errno.NOERRNO;
        PtraceWorker.Current.Run(() =>
        {
            err = InitSysmsgThread(p, out stackMayBeMapped);
            if (err != Errno.NOERRNO)
            {
                PtraceHost.Ptrace(LinuxAbi.PTRACE_DETACH, p.Tid, 0, StubThread.SIGSTOP);
            }
        });
        if (err != Errno.NOERRNO && !stackMayBeMapped)
        {
            SysmsgStackPool.Put(p.SysmsgStackID);
        }
        return err;
    }

    /// <summary>Sets up and starts a new sysmsg thread (Go: initSysmsgThread).</summary>
    private Errno InitSysmsgThread(StubThread p, out bool stackMayBeMapped)
    {
        stackMayBeMapped = false;
        Errno e = p.Attach();
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        // Skip SIGSTOP: an attach before the group-stop coalesced both
        // SIGSTOPs, and PTRACE_CONT resumes the clone at its trap.
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_CONT, p.Tid, 0, 0);
        if (r != 0)
        {
            Log.Warningf($"ptrace cont failed: {HostErrno.FromResult(r).Message()}");
            return HostErrno.FromResult(r);
        }
        e = p.Wait(StubWaitOutcome.Stopped, out int sig);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"error waiting for new clone: {SystrapErr.Text(e)}");
            return e;
        }
        if (sig != StubThread.SIGSTOP && sig != StubThread.SIGTRAP)
        {
            Log.Warningf($"error waiting for new clone: expected SIGSTOP or SIGTRAP, got {sig}");
            return SystrapErr.Failed;
        }

        // A new stack for the thread.
        var opts = new AllocOpts { Kind = MemoryKind.System, Dir = Direction.TopDown };
        e = MemoryFile.Allocate(SysmsgPkg.PerThreadSharedStackSize, opts, out FileRange fr);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"failed to allocate a new stack: {e.Message()}");
            return e;
        }
        bool success = false;
        nint sentryStackAddr = 0;
        try
        {
            var sysThread = new SysmsgThread(this, p, fr);
            // The stack ID names the thread, so invalidThreadID stays reliable.
            uint threadID = (uint)p.SysmsgStackID;

            long a = Posix.RawSyscall6(Nr.Mmap, 0, SysmsgPkg.PerThreadSharedStackSize, LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ,
                (ulong)(LinuxAbi.MAP_SHARED), (ulong)MemoryFile.FD(), fr.Start);
            if (a < 0)
            {
                Log.Warningf($"mmap failed: {HostErrno.FromResult(a).Message()}");
                return HostErrno.FromResult(a);
            }
            sentryStackAddr = (nint)a;

            // Some syscalls (sigaltstack, sigaction) take memory arguments
            // before the filters are in place. Map the future stack
            // read-only, so other stub threads cannot change them.
            ulong sysmsgStackAddr = sysThread.SysmsgPerThreadMemAddr() + SysmsgPkg.PerThreadSharedStackOffset;
            stackMayBeMapped = true;
            e = sysThread.MapStack(sysmsgStackAddr, true);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"mmap failed: {SystrapErr.Text(e)}");
                return e;
            }
            e = sysThread.Init(sentryStackAddr, sysmsgStackAddr);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            e = sysThread.MapStack(sysmsgStackAddr, false);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"mmap failed: {SystrapErr.Text(e)}");
                return e;
            }
            ulong privateStackAddr = sysThread.SysmsgPerThreadMemAddr() + SysmsgPkg.PerThreadPrivateStackOffset;
            e = sysThread.MapHostPrivateStack(privateStackAddr, SysmsgPkg.PerThreadPrivateStackSize);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"mmap failed: {SystrapErr.Text(e)}");
                return e;
            }

            ulong msgSelf = sysmsgStackAddr + SysmsgPkg.MsgOffsetFromSharedStack;
            sysThread.SetMsg(SysmsgPkg.StackAddrToMsg((ulong)sentryStackAddr));
            ref Msg msg = ref sysThread.Msg;
            msg.Init(threadID);
            msg.Self = msgSelf;
            msg.SyshandlerStack = SysmsgPkg.StackAddrToSyshandlerStack(sysThread.SysmsgPerThreadMemAddr());
            msg.Syshandler = LinuxStub.SysmsgStart + SysmsgPkg.Offsets.Syshandler;
            msg.SetState(Sysmsg.ThreadState.Initializing);

            r = Posix.RawSyscall6(Nr.Setpriority, LinuxAbi.PRIO_PROCESS, (ulong)p.Tid, (ulong)SystrapPlatform.SysmsgThreadPriority, 0, 0, 0);
            if (r != 0)
            {
                Log.Warningf($"Unable to change priority of a stub thread: {HostErrno.FromResult(r).Message()}");
            }

            // The precompiled seccomp rules of the thread.
            e = p.SyscallIgnoreInterrupt(in p.InitRegs, Nr.Seccomp, [LinuxAbi.SECCOMP_SET_MODE_FILTER, 0, LinuxStub.SysmsgRules], out _);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"seccomp failed: {SystrapErr.Text(e)}");
                return e;
            }

            // Start the thread.
            // The GS base on amd64 is set only here and never changes.
            HostRegs tregs = LinuxArch.SysmsgThreadRegs(in SysmsgInitRegs, msgSelf);
            e = p.SetRegs(in tregs);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"ptrace set regs failed: {e.Message()}");
                return e;
            }
            // A fake event stops the thread in the sighandler.
            r = PtraceHost.Tgkill(p.Tgid, p.Tid, StubThread.SIGSEGV);
            if (r != 0)
            {
                Log.Warningf($"tkill failed: {HostErrno.FromResult(r).Message()}");
                return HostErrno.FromResult(r);
            }
            // Skip SIGSTOP.
            r = PtraceHost.Tgkill(p.Tgid, p.Tid, StubThread.SIGCONT);
            if (r != 0)
            {
                Log.Warningf($"tkill failed: {HostErrno.FromResult(r).Message()}");
                return HostErrno.FromResult(r);
            }
            SysmsgThreadsMu.Lock();
            SysmsgThreads[threadID] = sysThread;
            SysmsgThreadsMu.Unlock();

            r = PtraceHost.Ptrace(LinuxAbi.PTRACE_DETACH, p.Tid, 0, 0);
            if (r != 0)
            {
                SysmsgThreadsMu.Lock();
                SysmsgThreads.Remove(threadID);
                SysmsgThreadsMu.Unlock();
                Log.Warningf($"can't detach new clone: {HostErrno.FromResult(r).Message()}");
                return HostErrno.FromResult(r);
            }
            success = true;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!success)
            {
                if (sentryStackAddr != 0)
                {
                    Posix.RawSyscall6(Nr.Munmap, (ulong)sentryStackAddr, SysmsgPkg.PerThreadSharedStackSize, 0, 0, 0, 0);
                }
                if (stackMayBeMapped)
                {
                    p.Warningf($"The stub may still map the sysmsg stack, keeping {fr} and stack ID {p.SysmsgStackID} out of use");
                    lock (KickSysmsgMu)
                    {
                        NumSysmsgStacksOutOfUse++;
                    }
                }
                else
                {
                    MemoryFile.DecRef(fr);
                }
            }
        }
    }

    public void PreFork() => Usertrap!.PreFork();

    public void PostFork() => Usertrap!.PostFork();

    public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm)
    {
        Exception? err = Usertrap!.UnpatchSyscalls(ctx, mm);
        if (err is not null)
        {
            Log.Warningf($"Killing subprocess after failing to unpatch syscalls for ptrace: {err.Message}");
            Kill();
            return err;
        }
        return null;
    }

    public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm)
    {
        if (Usertrap is null || Usertrap.Disabled())
        {
            return null;
        }
        Exception? err = Usertrap.UnpatchSyscalls(ctx, mm);
        if (err is not null)
        {
            Log.Warningf($"Killing subprocess after failing to unpatch syscalls after GS modification: {err.Message}");
            Kill();
            return err;
        }
        return null;
    }

    /// <summary>Activates the context in this subprocess (Go: activateContext).</summary>
    public Errno ActivateContext(SystrapContext c)
    {
        if (!SharedContext.IsActiveInSubprocess(c.SharedContext, this))
        {
            Interlocked.Exchange(ref c.SharedContextField, null)?.Release();
            Errno e = GetSharedContext(out SharedContext? shared);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            c.SharedContext = shared;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Allocates a ThreadContext slot (Go: getSharedContext).</summary>
    private Errno GetSharedContext(out SharedContext? sc)
    {
        sc = null;
        lock (Mu)
        {
            if (Dead)
            {
                return SystrapErr.DeadSubprocess;
            }
            if (!ThreadContextPool.TryGet(out ulong id))
            {
                Log.Warningf($"subprocess has too many active tasks ({MaxGuestContexts}); failed to create a new one");
                return Errno.EAGAIN;
            }
            IncRef();
            sc = new SharedContext(this, (uint)id, ThreadContextAddr(id));
            sc.InitShared(InvalidThreadID);
            sc.Sleeping = true;
            return Errno.NOERRNO;
        }
    }

    // Go: subblock_host_xplat.go.

    /// <summary>Creates or drops the sub-block layer (Go: initSubBlocks).</summary>
    public void InitSubBlocks()
    {
        if (!SubBlockLayer.Enabled())
        {
            SubBlocks = null;
        }
        else
        {
            SubBlocks ??= new SubBlockLayer(new SubprocessBlockHost(this));
        }
    }

    public void AdoptHostBlock(Addr addr, IFile f, FileRange fr, byte spare)
    {
        if (SubBlocks is null)
        {
            new OwnedBlock(f, fr, spare).Release();
            return;
        }
        SubBlocks.Adopt(addr.Value, f, fr, spare);
    }

    public void ReleaseHostBlocks(AddrRange ar) => SubBlocks?.Release(ar);

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

    public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

    public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
}
