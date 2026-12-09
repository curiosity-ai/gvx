// Port of pkg/sentry/platform/ptrace: subprocess.go, subprocess_linux.go,
// subprocess_amd64.go (the host parts), ptrace_unsafe.go, and
// stub_unsafe.go. The engine runs on linux/amd64 hosts; the arm64 host
// parts (the fork trampoline, the TLS register set, and the syscall
// workaround) are not ported.
//
// Go errors are Exception values; panics throw InvalidOperationException
// with Go's message. Go's goroutines that own a traced thread become
// dedicated background threads. ptrace ties a tracee to the tracer thread,
// and PTRACE_O_EXITKILL kills the tracee when that thread exits, which takes
// the whole stub tree and then this process down. Go's runtime threads never
// exit; callers of Switch, MapFile, and Unmap must use threads that live as
// long as the address space (see docs/port/divergences.md).

using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Sync;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using FpuState = Gvx.Sentry.Arch.Fpu.Amd64.State;
using LinuxAbi = Gvx.Abi.Linux;
using Registers = Gvx.Abi.Amd64.PtraceRegs;
using Sysno = Gvx.Host.Sysno;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Ptrace;

/// <summary>What a wait expects (Go: waitOutcome).</summary>
internal enum WaitOutcome
{
    /// <summary>The process was stopped.</summary>
    Stopped,

    /// <summary>The process was killed.</summary>
    Killed,
}

/// <summary>A traced thread (Go: thread).</summary>
internal sealed class TracedThread : Interrupt.IReceiver
{
    /// <summary>The syscall-stop signal with PTRACE_O_TRACESYSGOOD (Go: syscallEvent | SIGTRAP).</summary>
    internal const int SyscallEventTrap = 0x80 | SIGTRAP;

    internal const int SIGTRAP = 5;
    internal const int SIGSTOP = 19;
    internal const int SIGCHLD = 17;
    internal const int SIGKILL = 9;

    private const long EINTR = 4;
    private const long EAGAIN = 11;

    public int Tgid;
    public int Tid;
    public uint Cpu = uint.MaxValue;

    /// <summary>The initial registers of the first thread, used for injected system calls.</summary>
    public Registers InitRegs;

    /// <summary>The Go text of a negated errno.</summary>
    internal static string ErrText(long negErrno) => ((Errno)(uint)-negErrno).Message();

    internal static Exception ErrnoError(ulong errno) => new LinuxErrorException((Errno)(uint)errno);

    /// <summary>Gets the general purpose registers. Returns 0 or the negated errno.</summary>
    public long GetRegs(ref Registers regs) =>
        PtraceHost.GetRegSet(Tid, LinuxAbi.NT_PRSTATUS, MemoryMarshal.AsBytes(new Span<Registers>(ref regs)));

    /// <summary>Sets the general purpose registers. Returns 0 or the negated errno.</summary>
    public long SetRegs(in Registers regs) =>
        PtraceHost.SetRegSet(Tid, LinuxAbi.NT_PRSTATUS, MemoryMarshal.AsBytes(new ReadOnlySpan<Registers>(in regs)));

    // The floating point state the thread holds, as the last successful
    // PTRACE_GETREGSET returned it or the last successful PTRACE_SETREGSET
    // gave it, in register set _fpShadowSet; valid only while
    // _fpShadowValid. Only the tracer thread that owns this thread uses it.
    private byte[]? _fpShadow;
    private ulong _fpShadowSet;
    private bool _fpShadowValid;

    /// <summary>
    /// Gets the floating point state and remembers it. Returns 0 or the
    /// negated errno.
    /// </summary>
    public long GetFPRegs(FpuState fpState, ArchContext ac)
    {
        _fpShadowValid = false;
        Span<byte> b = ac.FloatingPointBytes(fpState);
        long r = PtraceHost.GetRegSet(Tid, ac.FloatingPointRegSet(), b);
        if (r == 0)
        {
            RememberFP(b, ac.FloatingPointRegSet());
        }
        return r;
    }

    /// <summary>
    /// Sets the floating point state, unless the thread already holds these
    /// bytes. Returns 0 or the negated errno.
    /// </summary>
    /// <remarks>
    /// Go sets the state before every resume. PTRACE_SETREGSET of
    /// NT_X86_XSTATE copies the buffer through a vmalloc'ed kernel buffer,
    /// and its vfree costs TLB flushes, about an eighth of a ptrace system
    /// call. The bytes the thread holds are those of the last get or set, so
    /// skipping a set of equal bytes leaves the guest state unchanged.
    /// </remarks>
    public long SetFPRegs(FpuState fpState, ArchContext ac)
    {
        Span<byte> b = ac.FloatingPointBytes(fpState);
        ulong set = ac.FloatingPointRegSet();
        if (_fpShadowValid && _fpShadowSet == set && b.SequenceEqual(_fpShadow.AsSpan(0, b.Length)))
        {
            return 0;
        }
        _fpShadowValid = false;
        long r = PtraceHost.SetRegSet(Tid, set, b);
        if (r == 0)
        {
            RememberFP(b, set);
        }
        return r;
    }

    /// <summary>Forgets the remembered floating point state, so the next set happens.</summary>
    public void ForgetFPRegs() => _fpShadowValid = false;

    private void RememberFP(ReadOnlySpan<byte> b, ulong set)
    {
        if (_fpShadow is null || _fpShadow.Length != b.Length)
        {
            _fpShadow = new byte[b.Length];
        }
        b.CopyTo(_fpShadow);
        _fpShadowSet = set;
        _fpShadowValid = true;
    }

    /// <summary>Gets the information of the signal that caused the stop. Returns 0 or the negated errno.</summary>
    public long GetSignalInfo(ref SignalInfo si) =>
        PtraceHost.GetSigInfo(Tid, MemoryMarshal.AsBytes(new Span<SignalInfo>(ref si)));

    /// <summary>
    /// Creates a new stopped thread in this thread group, which any thread
    /// may then attach. Precondition: the caller owns t.
    /// </summary>
    public Exception? Clone(out TracedThread? thread)
    {
        thread = null;
        Addr r = new Addr(Amd64.StackPointer(in InitRegs)).RoundUp(out bool ok);
        if (!ok)
        {
            return ErrnoError((ulong)Errno.EINVAL);
        }
        ReadOnlySpan<SyscallArgument> args =
        [
            new(LinuxAbi.CLONE_FILES | LinuxAbi.CLONE_FS | LinuxAbi.CLONE_SIGHAND |
                LinuxAbi.CLONE_THREAD | LinuxAbi.CLONE_PTRACE | LinuxAbi.CLONE_VM),
            // The stack pointer is made up, but sensible.
            new(r.Value),
            default,
            default,
            // Go passes the address of its initRegs here; without
            // CLONE_SETTLS the kernel ignores the argument.
            default,
        ];
        ulong rval = SyscallIgnoreInterrupt(in InitRegs, (ulong)Sysno.Clone, args, out ulong errno);
        if (errno != 0)
        {
            return ErrnoError(errno);
        }
        thread = new TracedThread { Tgid = Tgid, Tid = (int)rval };
        return null;
    }

    /// <summary>Returns the message of the ptrace event that just happened. Returns 0 or the negated errno.</summary>
    public long GetEventMessage(out ulong msg) => PtraceHost.GetEventMsg(Tid, out msg);

    /// <summary>Attaches to the thread and sets the trace options.</summary>
    public void Attach()
    {
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_ATTACH, Tid, 0, 0);
        if (r != 0)
        {
            throw new InvalidOperationException($"unable to attach: {ErrText(r)}");
        }
        // PTRACE_ATTACH sends SIGSTOP, and wakes the tracee if it was
        // already stopped by the SIGSTOP of CLONE_PTRACE, so expect
        // signal-delivery-stop with SIGSTOP.
        int sig = Wait(WaitOutcome.Stopped);
        if (sig != SIGSTOP)
        {
            throw new InvalidOperationException($"wait failed: expected SIGSTOP, got {sig}");
        }
        Init();
    }

    /// <summary>Reads the registers into InitRegs, with the IP on the stub's syscall instruction.</summary>
    public void GrabInitRegs()
    {
        long r = GetRegs(ref InitRegs);
        if (r != 0)
        {
            throw new InvalidOperationException($"ptrace get regs failed: {ErrText(r)}");
        }
        Amd64.AdjustInitRegsRip(ref InitRegs);
    }

    /// <summary>Detaches from the thread, which enters group-stop.</summary>
    public void Detach()
    {
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_DETACH, Tid, 0, SIGSTOP);
        if (r != 0)
        {
            throw new InvalidOperationException($"can't detach new clone: {ErrText(r)}");
        }
    }

    /// <summary>Throws with message, the registers, and the stub address.</summary>
    public void DumpAndPanic(string message)
    {
        var regs = default(Registers);
        message += "\n";
        long r = GetRegs(ref regs);
        if (r == 0)
        {
            message += Amd64.DumpRegs(in regs);
        }
        else
        {
            Log.Warningf($"unable to get registers: {ErrText(r)}");
        }
        message += $"stubStart\t = {Stub.Start:x16}\n";
        throw new InvalidOperationException(message);
    }

    private void UnexpectedStubExit()
    {
        long r = GetEventMessage(out ulong msg);
        var status = new HostWaitStatus((uint)msg);
        if (status.Signaled() && status.Signal() == SIGKILL)
        {
            // Only a user or the OOM killer sends SIGKILL; nothing is wrong in the Sentry.
            Log.Warningf($"The ptrace stub process {Tgid} has been killed by SIGKILL.");
            Gvx.Sighandling.Sighandling.KillItself();
        }
        string err = r == 0 ? "<nil>" : ErrText(r);
        DumpAndPanic($"wait failed: the process {Tgid}:{Tid} exited: {msg:x} (err {err})");
    }

    /// <summary>
    /// Waits for a stop or an exit. For a stop it returns the stop signal,
    /// with the trap cause in bits 8 and up for SIGTRAP; for an exit it
    /// returns the exit status.
    /// </summary>
    public int Wait(WaitOutcome outcome)
    {
        while (true)
        {
            long r = Posix.Wait4(Tid, out int raw, LinuxAbi.WALL | LinuxAbi.WUNTRACED);
            if (r == -EINTR || r == -EAGAIN)
            {
                // Wait was interrupted; wait again.
                continue;
            }
            if (r < 0)
            {
                throw new InvalidOperationException($"ptrace wait failed: {ErrText(r)}");
            }
            if (r != Tid)
            {
                throw new InvalidOperationException($"ptrace wait returned {r}, expected {Tid}");
            }
            var status = new HostWaitStatus((uint)raw);
            if (outcome == WaitOutcome.Stopped)
            {
                if (!status.Stopped())
                {
                    DumpAndPanic($"ptrace status unexpected: got {status}, wanted stopped");
                }
                int stopSig = status.StopSignal();
                if (stopSig == 0)
                {
                    continue; // Spurious stop.
                }
                if (stopSig == SIGTRAP)
                {
                    if (status.TrapCause() == LinuxAbi.PTRACE_EVENT_EXIT)
                    {
                        UnexpectedStubExit();
                    }
                    // Re-encode the trap cause the way it's expected.
                    return stopSig | (status.TrapCause() << 8);
                }
                // Not a trap signal.
                return stopSig;
            }
            if (!status.Exited() && !status.Signaled())
            {
                DumpAndPanic($"ptrace status unexpected: got {status}, wanted exited");
            }
            return status.ExitStatus();
        }
    }

    /// <summary>Kills a manually created thread and reaps it.</summary>
    public void Destroy()
    {
        Detach();
        PtraceHost.Tgkill(Tgid, Tid, SIGKILL);
        Wait(WaitOutcome.Killed);
    }

    /// <summary>Sets TRACESYSGOOD, TRACEEXIT, and EXITKILL.</summary>
    private void Init()
    {
        long r = PtraceHost.Ptrace(LinuxAbi.PTRACE_SETOPTIONS, Tid, 0,
            LinuxAbi.PTRACE_O_TRACESYSGOOD | LinuxAbi.PTRACE_O_TRACEEXIT | LinuxAbi.PTRACE_O_EXITKILL);
        if (r != 0)
        {
            throw new InvalidOperationException($"ptrace set options failed: {ErrText(r)}");
        }
    }

    /// <summary>
    /// Runs one injected system call: sets regs, continues to the stub's
    /// trap after the syscall instruction, and reads regs back. Returns the
    /// result; errno is the negated result if it was negative, else 0.
    /// </summary>
    public ulong Syscall(ref Registers regs, out ulong errno)
    {
        long r = SetRegs(in regs);
        if (r != 0)
        {
            throw new InvalidOperationException($"ptrace set regs failed: {ErrText(r)}");
        }
        while (true)
        {
            // The task stops on the trap instruction after the syscall instruction.
            r = PtraceHost.Ptrace(LinuxAbi.PTRACE_CONT, Tid, 0, 0);
            if (r != 0)
            {
                throw new InvalidOperationException($"ptrace syscall-enter failed: {ErrText(r)}");
            }
            // The thread runs: its floating point state is no longer known.
            ForgetFPRegs();
            int sig = Wait(WaitOutcome.Stopped);
            if (sig == SIGTRAP)
            {
                // Reached syscall-enter-stop.
                break;
            }
            // Some other signal caused a thread stop; ignore.
            if (sig != SIGSTOP && sig != SIGCHLD)
            {
                Log.Warningf($"The thread {Tgid}:{Tid} has been interrupted by {sig}");
            }
        }
        r = GetRegs(ref regs);
        if (r != 0)
        {
            throw new InvalidOperationException($"ptrace get regs failed: {ErrText(r)}");
        }
        return Amd64.SyscallReturnValue(in regs, out errno);
    }

    /// <summary>Runs an injected system call and restarts it while the kernel asks for a restart.</summary>
    public ulong SyscallIgnoreInterrupt(in Registers initRegs, ulong sysno, ReadOnlySpan<SyscallArgument> args, out ulong errno)
    {
        while (true)
        {
            Registers regs = Amd64.CreateSyscallRegs(in initRegs, sysno, args);
            ulong rval = Syscall(ref regs, out errno);
            switch (errno)
            {
                case RestartErrno.ERESTARTSYS:
                case RestartErrno.ERESTARTNOINTR:
                case RestartErrno.ERESTARTNOHAND:
                    continue;
                default:
                    return rval;
            }
        }
    }

    /// <summary>Sends the interrupt signal to the thread.</summary>
    public void NotifyInterrupt() => PtraceHost.Tgkill(Tgid, Tid, (int)Platform.SignalInterrupt.Value);
}

/// <summary>Traced threads by the host thread that traces them (Go: threadPool).</summary>
internal sealed class TracedThreadPool
{
    private RWMutex _mu;
    private readonly Dictionary<int, TracedThread> _threads = [];

    /// <summary>The number of threads, for tests.</summary>
    internal int Count
    {
        get
        {
            _mu.RLock();
            try
            {
                return _threads.Count;
            }
            finally
            {
                _mu.RUnlock();
            }
        }
    }

    /// <summary>
    /// Returns the thread that currentTID traces, reusing the thread of a
    /// host thread that no longer exists, or creating one with newThread.
    /// </summary>
    /// <remarks>
    /// Go reuses the first abandoned thread in map order; the port takes the
    /// first in insertion order, one of Go's possible outcomes.
    /// </remarks>
    public TracedThread LookupOrCreate(int currentTID, Func<TracedThread> newThread)
    {
        // The common case is that the thread already exists.
        _mu.RLock();
        bool ok = _threads.TryGetValue(currentTID, out TracedThread? t);
        _mu.RUnlock();
        if (ok)
        {
            return t!;
        }

        _mu.Lock();
        try
        {
            // Another thread may have created it in between.
            if (_threads.TryGetValue(currentTID, out t))
            {
                return t;
            }
            // Before creating a thread, look for one whose host thread is gone.
            foreach ((int origTID, TracedThread old) in _threads)
            {
                // Signal zero is an easy existence check.
                if (PtraceHost.Tgkill(Environment.ProcessId, origTID, 0) != 0)
                {
                    // This thread has been abandoned; reuse it.
                    _threads.Remove(origTID);
                    _threads[currentTID] = old;
                    return old;
                }
            }
            t = newThread();
            _threads[currentTID] = t;
            return t;
        }
        finally
        {
            _mu.Unlock();
        }
    }
}

/// <summary>The architecture part of a context (Go: archContext, amd64).</summary>
internal struct ArchContext
{
    /// <summary>The size of the floating point state.</summary>
    public long FpLen;

    /// <summary>Whether xsave is in use.</summary>
    public bool UseXsave;

    /// <summary>Reads the floating point parameters from the feature set of ctx.</summary>
    public void Init(TaskContext ctx)
    {
        var fs = Gvx.Cpuid.Amd64.Cpuid.FromContext(ctx);
        FpLen = (long)fs.ExtendedStateSize().Size;
        UseXsave = fs.UseXsave();
    }

    /// <summary>The length of the floating point state.</summary>
    public readonly ulong FloatingPointLength() => (ulong)FpLen;

    /// <summary>The register set to fetch.</summary>
    public readonly ulong FloatingPointRegSet() => UseXsave ? LinuxAbi.NT_X86_XSTATE : (ulong)LinuxAbi.NT_PRFPREG;

    /// <summary>The first FloatingPointLength bytes of the state buffer, as Go's BytePointer and length give the kernel.</summary>
    public readonly Span<byte> FloatingPointBytes(FpuState fpState)
    {
        Span<byte> b = fpState.CapacityBytes;
        if ((ulong)b.Length < FloatingPointLength())
        {
            throw new InvalidOperationException($"floating point state of {b.Length} bytes is shorter than {FpLen}");
        }
        return b[..(int)FpLen];
    }
}

/// <summary>The stub mapping (Go: stubStart, stubEnd, and stubInit).</summary>
internal static class Stub
{
    private static ulong s_start;
    private static ulong s_end;

    /// <summary>The link address of the stub, and the maximum user address. Valid after Init.</summary>
    public static ulong Start => Volatile.Read(ref s_start);

    /// <summary>The first byte past the stub mapping. Valid after Init.</summary>
    public static ulong End => Volatile.Read(ref s_end);

    /// <summary>The address of the fork trampoline. Valid after Init.</summary>
    public static ulong Trampoline => Start + StubCode.TrampolineOffset;

    /// <summary>The largest possible user address (Go: maximumUserAddress).</summary>
    public static ulong MaximumUserAddress => TaskSize.Value;

    /// <summary>
    /// Maps the stub at the highest free page at or below the task size
    /// (Go: stubInitAddress), without MAP_FIXED, walking down.
    /// </summary>
    public static void Init()
    {
        ReadOnlySpan<byte> stub = StubCode.StubAmd64;
        ReadOnlySpan<byte> tramp = StubCode.ForkTrampolineAmd64;
        int stubLen = StubCode.TrampolineOffset + tramp.Length;
        ulong pageSize = HostArch.PageSize;
        ulong mapLen = (ulong)stubLen;
        if (mapLen % pageSize is var offset && offset != 0)
        {
            mapLen += pageSize - offset;
        }
        ulong start = TaskSize.Value;
        while (start > 0)
        {
            // Without MAP_FIXED, so nothing that is mapped there goes away.
            long r = Posix.RawSyscall6(Sysno.Mmap, start, mapLen,
                LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ, LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_ANONYMOUS, 0, 0);
            ulong addr = r < 0 ? ulong.MaxValue : (ulong)r;
            if (addr != start)
            {
                if (addr != 0)
                {
                    // Unmap the region mapped accidentally.
                    Posix.RawSyscall6(Sysno.Munmap, addr, mapLen, 0, 0, 0, 0);
                }
                // Attempt to begin at a lower address.
                start -= pageSize;
                continue;
            }

            Span<byte> target = Posix.SpanAt((nint)addr, stubLen);
            target.Clear();
            stub.CopyTo(target);
            tramp.CopyTo(target[StubCode.TrampolineOffset..]);

            // Make the stub executable.
            long e = Posix.RawSyscall6(Sysno.Mprotect, start, mapLen, LinuxAbi.PROT_EXEC | LinuxAbi.PROT_READ, 0, 0, 0);
            if (e != 0)
            {
                throw new InvalidOperationException("mprotect failed: " + TracedThread.ErrText(e));
            }
            Volatile.Write(ref s_start, start);
            Volatile.Write(ref s_end, start + mapLen);
            return;
        }
        // Only after exhausting the entire address space.
        throw new InvalidOperationException("failed to map stub");
    }
}

/// <summary>A collection of traced threads in one address space (Go: subprocess).</summary>
internal sealed class Subprocess : IAddressSpace
{
    // globalPool: subprocesses can't always be killed properly (see
    // Release), and seccomp filters installed later apply to subprocesses
    // created after them, so new ones fork from the master.
    private static readonly Lock s_poolMu = new();
    private static Subprocess? s_master;
    private static readonly List<Subprocess> s_available = [];

    // Release runs on this thread, which lives as long as the process, as
    // Go's goroutine threads do; see the file header.
    private static readonly Lazy<BlockingCollection<Subprocess>> s_releases = new(StartReleaser);

    /// <summary>Signals the creation of new threads.</summary>
    private readonly BlockingCollection<TaskCompletionSource<TracedThread>> _requests;

    /// <summary>Threads reserved for emulation.</summary>
    internal readonly TracedThreadPool SysemuThreads = new();

    /// <summary>Threads reserved for injected system calls, except clone.</summary>
    internal readonly TracedThreadPool SyscallThreads = new();

    /// <summary>Protects Contexts.</summary>
    internal readonly Lock Mu = new();

    /// <summary>The contexts whose last fault may have come from this subprocess.</summary>
    internal readonly HashSet<PtraceContext> Contexts = [];

    /// <summary>NewThread as a delegate, created once so lookups do not allocate.</summary>
    private readonly Func<TracedThread> _newThread;

    private Subprocess(BlockingCollection<TaskCompletionSource<TracedThread>> requests)
    {
        _requests = requests;
        _newThread = NewThread;
    }

    /// <summary>The master subprocess, from which new ones fork.</summary>
    internal static Subprocess? Master
    {
        get
        {
            lock (s_poolMu)
            {
                return s_master;
            }
        }
        set
        {
            lock (s_poolMu)
            {
                s_master = value;
            }
        }
    }

    /// <summary>The number of released subprocesses in the pool.</summary>
    internal static int PoolLength
    {
        get
        {
            lock (s_poolMu)
            {
                return s_available.Count;
            }
        }
    }

    /// <summary>
    /// Returns a pooled subprocess, or creates one whose first thread comes
    /// from create on a dedicated thread. Returns the error of create.
    /// </summary>
    public static Exception? New(Func<(TracedThread? Thread, Exception? Err)> create, out Subprocess? sp)
    {
        lock (s_poolMu)
        {
            if (s_available.Count > 0)
            {
                sp = s_available[^1];
                s_available.RemoveAt(s_available.Count - 1);
                return null;
            }
        }

        // The thread creates the first traced thread and then clones more
        // on request. It never exits: the traced threads depend on it.
        var ready = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requests = new BlockingCollection<TaskCompletionSource<TracedThread>>();
        var th = new System.Threading.Thread(() =>
        {
            TracedThread? firstThread;
            Exception? err;
            try
            {
                (firstThread, err) = create();
            }
            catch (Exception e)
            {
                // Go panics on this goroutine and crashes; the port hands the
                // panic to the caller, which throws it.
                (firstThread, err) = (null, e);
            }
            if (err is not null)
            {
                ready.SetResult(err);
                return;
            }
            firstThread!.GrabInitRegs();
            ready.SetResult(null);

            foreach (TaskCompletionSource<TracedThread> r in requests.GetConsumingEnumerable())
            {
                Exception? cerr = firstThread.Clone(out TracedThread? t);
                if (cerr is not null)
                {
                    // Not recoverable.
                    throw new InvalidOperationException($"error initializing first thread: {cerr.Message}");
                }
                // The clone starts with SIGSTOP pending and this thread as its tracer.
                int sig = t!.Wait(WaitOutcome.Stopped);
                if (sig != TracedThread.SIGSTOP)
                {
                    throw new InvalidOperationException($"error waiting for new clone: expected SIGSTOP, got {sig}");
                }
                t.Detach();
                t.InitRegs = firstThread.InitRegs;
                r.SetResult(t);
            }
            throw new InvalidOperationException("unreachable");
        })
        {
            IsBackground = true,
            Name = "ptrace-subprocess",
        };
        th.Start();

        Exception? e = ready.Task.GetAwaiter().GetResult();
        if (e is not null)
        {
            sp = null;
            return e;
        }
        sp = new Subprocess(requests);
        sp.UnmapAll();
        return null;
    }

    /// <summary>Unmaps everything but the stub (Go: unmap). Throws on failure.</summary>
    internal void UnmapAll()
    {
        Unmap(new Addr(0), Stub.Start);
        if (Stub.MaximumUserAddress != Stub.End)
        {
            Unmap(new Addr(Stub.End), Stub.MaximumUserAddress - Stub.End);
        }
    }

    private static BlockingCollection<Subprocess> StartReleaser()
    {
        var q = new BlockingCollection<Subprocess>();
        var th = new System.Threading.Thread(() =>
        {
            foreach (Subprocess s in q.GetConsumingEnumerable())
            {
                s.UnmapAll();
                lock (s_poolMu)
                {
                    s_available.Add(s);
                }
            }
        })
        {
            IsBackground = true,
            Name = "ptrace-release",
        };
        th.Start();
        return q;
    }

    /// <summary>
    /// Returns the subprocess to the pool after unmapping it, in the
    /// background. Tracers are arbitrary threads that cannot detach in
    /// order, so subprocesses are never killed.
    /// </summary>
    public void Release() => s_releases.Value.Add(this);

    /// <summary>Asks the first thread for a new thread and attaches it to the caller.</summary>
    private TracedThread NewThread()
    {
        var r = new TaskCompletionSource<TracedThread>();
        _requests.Add(r);
        TracedThread t = r.Task.GetAwaiter().GetResult();
        t.Attach();
        return t;
    }

    /// <summary>Creates a stub process as a child of this subprocess (Go: subprocess.createStub).</summary>
    internal (TracedThread? Thread, Exception? Err) CreateStub()
    {
        int currentTID = (int)HostThread.Current();
        TracedThread t = SyscallThreads.LookupOrCreate(currentTID, _newThread);

        // Pass the expected PPID to the child via R15.
        Registers regs = t.InitRegs;
        Amd64.InitChildProcessPPID(ref regs, t.Tgid);

        // The child sets up PDEATHSIG untraced, then stops itself for the attach below.
        ReadOnlySpan<SyscallArgument> cloneArgs = [new(LinuxAbi.CLONE_FILES | (ulong)LinuxAbi.SIGKILL), default, default, default, default, default];
        ulong pid = t.SyscallIgnoreInterrupt(in regs, (ulong)Sysno.Clone, cloneArgs, out ulong errno);
        if (errno != 0)
        {
            return (null, new InvalidOperationException($"creating stub process: {TracedThread.ErrnoError(errno).Message}"));
        }

        // Wait for the child to enter group-stop. If it exited instead, the attach fails.
        ReadOnlySpan<SyscallArgument> waitArgs = [new(pid), default, new(LinuxAbi.WALL | LinuxAbi.WUNTRACED), default, default, default];
        t.SyscallIgnoreInterrupt(in t.InitRegs, (ulong)Sysno.Wait4, waitArgs, out errno);
        if (errno != 0)
        {
            return (null, new InvalidOperationException($"waiting on stub process: {TracedThread.ErrnoError(errno).Message}"));
        }

        var childT = new TracedThread { Tgid = (int)pid, Tid = (int)pid };
        childT.Attach();
        return (childT, null);
    }

    /// <summary>Runs ac until a system call (true) or a signal (false). Errors come back in err.</summary>
    internal bool SwitchToApp(PtraceContext c, Amd64Context ac, out Exception? err)
    {
        err = null;
        FpuState fpState = ac.FloatingPointData();

        // Grab this host thread's traced thread.
        int currentTID = (int)HostThread.Current();
        TracedThread t = SysemuThreads.LookupOrCreate(currentTID, _newThread);

        // Reset necessary registers.
        ref Registers regs = ref ac.Regs;
        Amd64.ResetSysemuRegs(ref regs, in t.InitRegs);

        // The TLS register; amd64 keeps it in the general registers.
        ulong tls = ac.TLS();

        // Check for interrupts, and make future ones signal t.
        if (c.Thread != t)
        {
            c.Thread = t;
        }
        if (!c.InterruptForwarder.Enable())
        {
            // Pending interrupt; simulate.
            c.SignalInfo = new SignalInfo { Signo = (int)Platform.SignalInterrupt.Value };
            return false;
        }
        try
        {
            long r = t.SetRegs(in regs);
            if (r != 0)
            {
                err = new InvalidOperationException($"ptrace set regs ({GoFormat.RegsPlusV(in regs)}) failed: {TracedThread.ErrText(r)}");
                return false;
            }
            r = t.SetFPRegs(fpState, c.Arch);
            if (r != 0)
            {
                err = new InvalidOperationException($"ptrace set fpregs ({GoFormat.BytesPlusV(fpState.Bytes)}) failed: {TracedThread.ErrText(r)}");
                return false;
            }

            while (true)
            {
                // Run until the next system call.
                long req = Amd64.IsSingleStepping(in regs) ? LinuxAbi.PTRACE_SYSEMU_SINGLESTEP : LinuxAbi.PTRACE_SYSEMU;
                r = PtraceHost.Ptrace(req, t.Tid, 0, 0);
                if (r != 0)
                {
                    err = new InvalidOperationException($"ptrace sysemu failed: {TracedThread.ErrText(r)}");
                    return false;
                }
                // The guest runs: its floating point state is unknown until
                // the get below.
                t.ForgetFPRegs();

                // Wait for the syscall-enter stop.
                int sig = t.Wait(WaitOutcome.Stopped);
                if (sig == TracedThread.SIGSTOP)
                {
                    // A group stop started by another thread of the group; ignore it.
                    continue;
                }

                // Refresh all registers.
                r = t.GetRegs(ref regs);
                if (r != 0)
                {
                    err = new InvalidOperationException($"ptrace get regs failed: {TracedThread.ErrText(r)}");
                    return false;
                }
                r = t.GetFPRegs(fpState, c.Arch);
                if (r != 0)
                {
                    err = new InvalidOperationException($"ptrace get fpregs failed: {TracedThread.ErrText(r)}");
                    return false;
                }
                if (!ac.SetTLS(tls))
                {
                    err = new InvalidOperationException($"tls value {tls} is invalid");
                    return false;
                }

                // Is it a system call?
                if (sig == TracedThread.SyscallEventTrap)
                {
                    Amd64.UpdateSyscallRegs(ref regs);
                    return true;
                }

                // Grab signal information.
                r = t.GetSignalInfo(ref c.SignalInfo);
                if (r != 0)
                {
                    err = new InvalidOperationException($"ptrace get signal info failed: {TracedThread.ErrText(r)}");
                    return false;
                }

                // Respect only signals from the kernel or from this process.
                if (c.SignalInfo.Code > 0)
                {
                    // From the kernel; patch it for vsyscall emulation.
                    Amd64.PatchSignalInfo(ref regs, ref c.SignalInfo);
                    return false;
                }
                if (c.SignalInfo.Code <= 0 && c.SignalInfo.PID() == Environment.ProcessId)
                {
                    // From this process: an interrupt or similar.
                    return false;
                }
            }
        }
        finally
        {
            c.InterruptForwarder.Disable();
        }
    }

    /// <summary>Runs an injected system call on this host thread's syscall thread.</summary>
    private ulong Syscall(ulong sysno, ReadOnlySpan<SyscallArgument> args, out ulong errno)
    {
        int currentTID = (int)HostThread.Current();
        TracedThread t = SyscallThreads.LookupOrCreate(currentTID, _newThread);
        return t.SyscallIgnoreInterrupt(in t.InitRegs, sysno, args, out errno);
    }

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        Errno e = f.DataFD(fr, out long fd);
        if (e != Errno.NOERRNO)
        {
            return new LinuxErrorException(e);
        }
        ulong flags = precommit ? LinuxAbi.MAP_POPULATE : 0UL;
        ReadOnlySpan<SyscallArgument> args =
        [
            new(addr.Value),
            new(fr.Length()),
            new((ulong)at.Prot()),
            new(flags | LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED),
            new((ulong)fd),
            new(fr.Start),
        ];
        Syscall((ulong)Sysno.Mmap, args, out ulong errno);
        return errno == 0 ? null : TracedThread.ErrnoError(errno);
    }

    public void Unmap(Addr addr, ulong length)
    {
        AddrRange ar = addr.ToRange(length, out bool ok);
        if (!ok)
        {
            throw new InvalidOperationException($"addr 0x{addr.Value:x} + length 0x{length:x} overflows");
        }
        lock (Mu)
        {
            foreach (PtraceContext c in Contexts.Count == 0 ? [] : Contexts.ToArray())
            {
                lock (c.Mu)
                {
                    if (c.LastFaultSP == this && ar.Contains(c.LastFaultAddr))
                    {
                        // Forget the last fault, so a new fault there is not
                        // taken for a write fault.
                        c.LastFaultSP = null;
                        Contexts.Remove(c);
                    }
                }
            }
        }
        ReadOnlySpan<SyscallArgument> args = [new(addr.Value), new(length)];
        Syscall((ulong)Sysno.Munmap, args, out ulong errno);
        if (errno != 0)
        {
            // Never expected.
            throw new InvalidOperationException($"munmap({addr.Value:x}, {length:x})) failed: {TracedThread.ErrnoError(errno).Message}");
        }
    }

    public void PreFork()
    {
    }

    public void PostFork()
    {
    }

    public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

    public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

    public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
}
