// Port of pkg/sentry/platform/systrap: syscall_thread.go,
// syscall_thread_defs.go, syscall_thread_amd64.go,
// syscall_thread_amd64_xplat.go, syscall_thread_arm64.go,
// syscall_thread_noarch_xplat.go, syscall_thread_unsafe.go, and
// seccomp_notify_xplat.go.
//
// The syscall thread of a stub process runs system calls for the Sentry,
// such as mmap and munmap, without ptrace. It waits for requests in a futex
// loop or, where the host supports it, on a seccomp user notification.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using LinuxAbi = Gvx.Abi.Linux;
using SysmsgPkg = Gvx.Sentry.Platform.Systrap.Sysmsg.Sysmsg;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>
/// The message that only the Sentry changes and the stub reads (Go:
/// syscallSentryMessage).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct SyscallSentryMessage
{
    public uint State;
    public uint Unused;
    public ulong Sysno;
    public Array6<ulong> Args;
}

/// <summary>Six values inline.</summary>
[System.Runtime.CompilerServices.InlineArray(6)]
internal struct Array6<T>
{
    private T _e0;
}

/// <summary>The seccomp listener descriptors with an owner (Go: seccompNotifyFDs).</summary>
internal static class SeccompNotifyFDs
{
    private static readonly Lock s_mu = new();
    private static readonly HashSet<int> s_owned = [];

    /// <summary>Whether the kernel refused a listener with EBUSY (Go: seccompNotifyBusy).</summary>
    public static int Busy;

    /// <summary>Checks that fd is a listener and marks it owned (Go: ownSeccompNotifyFD).</summary>
    public static Errno Own(ulong fd, out int owned)
    {
        owned = -1;
        lock (s_mu)
        {
            // System calls use only the low 32 bits of fd.
            if (s_owned.Contains((int)fd))
            {
                Log.Warningf($"seccomp listener FD {fd} has an owner already");
                return SystrapErr.Failed;
            }
            Errno e = Verify(fd);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            s_owned.Add((int)fd);
            owned = (int)fd;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Closes *fd if it is an owned listener, and sets it to -1 (Go: closeSeccompNotifyFD).</summary>
    public static void Close(ref int fd)
    {
        lock (s_mu)
        {
            int prev = Interlocked.Exchange(ref fd, -1);
            if (!s_owned.Remove(prev))
            {
                return;
            }
            Posix.Close(prev);
        }
    }

    /// <summary>
    /// Reports an error unless fd is a listener: one answers ENOENT to a
    /// send without pending notifications (Go: verifySeccompNotifyFD).
    /// </summary>
    private static Errno Verify(ulong fd)
    {
        if (fd > int.MaxValue)
        {
            Log.Warningf($"invalid seccomp listener FD {fd}");
            return SystrapErr.Failed;
        }
        var resp = default(SeccompNotifResp);
        int r = Posix.Ioctl((int)fd, LinuxAbi.SECCOMP_IOCTL_NOTIF_SEND, MemoryMarshal.AsBytes(new Span<SeccompNotifResp>(ref resp)));
        Errno e = r < 0 ? (Errno)(uint)-r : Errno.NOERRNO;
        if (e != Errno.ENOENT)
        {
            Log.Warningf($"FD {fd} is not a seccomp listener: SECCOMP_IOCTL_NOTIF_SEND returned {e.Message()} instead of ENOENT");
            return SystrapErr.Failed;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Runs system calls in a stub process (Go: syscallThread).</summary>
internal sealed class SyscallThread
{
    private const ulong MaxErrno = 4095;

    private static readonly ILogger s_errorLogger = Log.BasicRateLimitedLogger(60_000_000_000);

    /// <summary>The subprocess of the thread.</summary>
    public readonly Subprocess Subproc;

    /// <summary>The traced thread.</summary>
    public readonly StubThread Thread;

    /// <summary>The range of the message in the memory file.</summary>
    public FileRange StackRange;

    /// <summary>The Sentry address of the message.</summary>
    public nint SentryAddr;

    /// <summary>The stub address of the message.</summary>
    public ulong StubAddr;

    /// <summary>The seccomp listener owned by the thread, or -1.</summary>
    public int SeccompNotify = -1;

    // The response and request of the seccomp listener at fixed addresses.
    private readonly byte[] _notif = GC.AllocateArray<byte>(128, pinned: true);

    public SyscallThread(Subprocess subproc, StubThread thread)
    {
        Subproc = subproc;
        Thread = thread;
    }

    private ref SyscallSentryMessage SentryMessage => ref HostMemory.Ref<SyscallSentryMessage>(SentryAddr);

    private ref ulong StubRet => ref HostMemory.Ref<ulong>(SentryAddr + (nint)LinuxStub.SyscallStubMessageOff);

    private ref SeccompNotifResp Resp => ref MemoryMarshal.AsRef<SeccompNotifResp>(_notif.AsSpan(0, 24));

    private nint RespAddr => Marshal.UnsafeAddrOfPinnedArrayElement(_notif, 0);

    private nint ReqAddr => Marshal.UnsafeAddrOfPinnedArrayElement(_notif, 32);

    /// <summary>Maps the message and installs the listener (Go: init).</summary>
    public Errno Init(bool seccompNotify)
    {
        var opts = new AllocOpts { Kind = MemoryKind.System, Dir = Direction.TopDown };
        Errno e = Subproc.MemoryFile.Allocate(LinuxStub.SyscallThreadMessageLen, opts, out FileRange fr);
        if (e != Errno.NOERRNO)
        {
            Subproc.SysmsgStackPool.Put(Thread.SysmsgStackID);
            return e;
        }
        StackRange = fr;
        StubAddr = LinuxStub.SysmsgStack + (SysmsgPkg.PerThreadMemSize * Thread.SysmsgStackID);
        e = MapMessageIntoStub();
        if (e != Errno.NOERRNO)
        {
            Destroy();
            return e;
        }
        e = SetStubGSBase();
        if (e != Errno.NOERRNO)
        {
            Destroy();
            return e;
        }
        if (seccompNotify && SystrapPlatform.SeccompNotifyIsSupported)
        {
            e = InstallSeccompNotifyIfFree();
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"failed to install seccomp notify rules: {SystrapErr.Text(e)}");
                Destroy();
                return e;
            }
        }
        // Map the message into the Sentry.
        long addr = Posix.RawSyscall6(Nr.Mmap, 0, LinuxStub.SyscallThreadMessageLen, LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ,
            (ulong)(LinuxAbi.MAP_SHARED), (ulong)Subproc.MemoryFile.FD(), fr.Start);
        if (addr < 0)
        {
            Destroy();
            Log.Warningf($"mmap failed: {HostErrno.FromResult(addr).Message()}");
            return HostErrno.FromResult(addr);
        }
        SentryAddr = (nint)addr;
        Volatile.Write(ref SentryMessage.State, 0);
        return Errno.NOERRNO;
    }

    /// <summary>Releases the message (Go: destroy).</summary>
    public void Destroy()
    {
        SeccompNotifyFDs.Close(ref SeccompNotify);
        if (SentryAddr != 0)
        {
            long r = Posix.RawSyscall6(Nr.Munmap, (ulong)SentryAddr, LinuxStub.SyscallThreadMessageLen, 0, 0, 0, 0);
            if (r != 0)
            {
                throw new InvalidOperationException($"mumap failed: {HostErrno.FromResult(r).Message()}");
            }
        }
        if (StubAddr != 0)
        {
            Errno e = Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Munmap, [StubAddr, LinuxStub.SyscallThreadMessageLen], out _);
            if (e != Errno.NOERRNO)
            {
                Thread.Warningf($"Cannot unmap the syscall thread message from the stub, keeping {StackRange} and stack ID {Thread.SysmsgStackID} out of use: {SystrapErr.Text(e)}");
                return;
            }
        }
        Subproc.MemoryFile.DecRef(StackRange);
        Subproc.SysmsgStackPool.Put(Thread.SysmsgStackID);
    }

    /// <summary>Installs the listener unless the host chain has one (Go: installSeccompNotifyIfFree).</summary>
    private Errno InstallSeccompNotifyIfFree()
    {
        if (Volatile.Read(ref SeccompNotifyFDs.Busy) != 0)
        {
            return Errno.NOERRNO;
        }
        Errno e = InstallSeccompNotify();
        if (e == Errno.EBUSY)
        {
            if (Interlocked.CompareExchange(ref SeccompNotifyFDs.Busy, 1, 0) == 0)
            {
                Log.Warningf($"Another seccomp listener exists in the filter chain of the host process. The stub threads use the slower futex loop instead of seccomp-unotify.");
            }
            return Errno.NOERRNO;
        }
        return e;
    }

    /// <summary>Go: installSeccompNotify.</summary>
    private Errno InstallSeccompNotify()
    {
        Errno e = Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Seccomp,
            [LinuxAbi.SECCOMP_SET_MODE_FILTER, LinuxAbi.SECCOMP_FILTER_FLAG_NEW_LISTENER, LinuxStub.SyscallRules], out ulong fd);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        e = SeccompNotifyFDs.Own(fd, out int owned);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        Volatile.Write(ref SeccompNotify, owned);
        long r = Posix.RawSyscall6(Nr.Ioctl, (ulong)owned, LinuxAbi.SECCOMP_IOCTL_NOTIF_SET_FLAGS, LinuxAbi.SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP, 0, 0, 0);
        if (r != 0)
        {
            Thread.Debugf($"PERF: failed to set SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP: {HostErrno.FromResult(r).Message()}");
        }
        return Errno.NOERRNO;
    }

    /// <summary>Maps the message into the stub (Go: mapMessageIntoStub).</summary>
    private Errno MapMessageIntoStub()
    {
        ulong fd = (ulong)Subproc.MemoryFile.FD();
        ulong flags = (ulong)(LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED);
        // The sentry message is read-only in the stub.
        Errno e = Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Mmap,
            [StubAddr, LinuxStub.SyscallStubMessageOff, LinuxAbi.PROT_READ, flags, fd, StackRange.Start], out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        // The stub message is read-write.
        return Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Mmap,
            [StubAddr + LinuxStub.SyscallStubMessageOff, LinuxStub.SyscallStubMessageOff, LinuxAbi.PROT_READ | LinuxAbi.PROT_WRITE, flags, fd, StackRange.Start + LinuxStub.SyscallStubMessageOff], out _);
    }

    /// <summary>
    /// Makes the stub thread call arch_prctl(ARCH_SET_GS) with the message
    /// address (Go: setStubGSBase). A Sentry that hosts this stub stops
    /// patching on that call, which protects the stub code from its patches.
    /// </summary>
    private Errno SetStubGSBase()
    {
        if (LinuxArch.IsArm64)
        {
            // Go: setStubGSBase of syscall_thread_noarch_xplat.go. Only a
            // Sentry on amd64 patches the syscall instructions of the stub.
            return Errno.NOERRNO;
        }
        Errno e = Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.ArchPrctl, [LinuxAbi.ARCH_SET_GS, StubAddr], out _);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"arch_prctl(ARCH_SET_GS) failed: {SystrapErr.Text(e)}");
            return e;
        }
        // Later ptrace register writes must keep the GS base.
        Thread.InitRegs.Amd64.Gs_base = StubAddr;
        return Errno.NOERRNO;
    }

    /// <summary>Attaches with ptrace and unmasks signals (Go: attach).</summary>
    public Errno Attach()
    {
        Errno e = Thread.Attach();
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        // Unblock signals: injected syscalls stop on SIGTRAP.
        e = Thread.SetSigMask(0);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"unable to setmask: {e.Message()}");
        }
        return e;
    }

    /// <summary>Starts the request loop of the thread and detaches (Go: detach).</summary>
    public void Detach()
    {
        StubThread p = Thread;
        // The syscall thread handles no signals.
        Errno e = p.SetSigMask(ulong.MaxValue);
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"unable to setmask: {e.Message()}");
        }
        HostRegs regs = LinuxArch.DetachRegs(in p.InitRegs, StubAddr, SentryMessage.State, Volatile.Read(ref SeccompNotify) >= 0);
        e = p.SetRegs(in regs);
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"ptrace set regs failed: {e.Message()}");
        }
        long r = PtraceHost.Tgkill(p.Tgid, p.Tid, StubThread.SIGCONT);
        if (r != 0)
        {
            throw new InvalidOperationException($"tkill failed: {HostErrno.FromResult(r).Message()}");
        }
        r = PtraceHost.Ptrace(LinuxAbi.PTRACE_DETACH, p.Tid, 0, 0);
        if (r != 0)
        {
            throw new InvalidOperationException($"can't detach syscall thread: {HostErrno.FromResult(r).Message()}");
        }
        if (Volatile.Read(ref SeccompNotify) >= 0)
        {
            e = WaitForSeccompNotify();
            if (e != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"failed getting response from syscall thread : {e.Message()}");
            }
        }
    }

    /// <summary>Runs a system call in the stub (Go: syscall).</summary>
    public Errno Syscall(ulong sysno, ReadOnlySpan<ulong> args, out ulong rval)
    {
        rval = 0;
        if (Subproc.Dead)
        {
            return SystrapErr.DeadSubprocess;
        }
        ref SyscallSentryMessage msg = ref SentryMessage;
        msg.Sysno = sysno;
        for (int i = 0; i < 6; i++)
        {
            msg.Args[i] = i < args.Length ? args[i] : 0;
        }

        if (Volatile.Read(ref SeccompNotify) >= 0)
        {
            Errno e = NotifySeccompThread();
            if (e != Errno.NOERRNO)
            {
                Thread.Warningf($"failed sending request to syscall thread: {SystrapErr.Text(e)}");
                return SystrapErr.DeadSubprocess;
            }
            e = WaitForSeccompNotify();
            if (e != Errno.NOERRNO)
            {
                Thread.Warningf($"failed waiting for seccomp notify: failed getting response from syscall thread : {e.Message()}");
                return SystrapErr.DeadSubprocess;
            }
        }
        else
        {
            // Notify the thread about a new request.
            Interlocked.Increment(ref msg.State);
            nint stateAddr = SentryAddr;
            FutexHost.Wake(stateAddr, 1);
            // Wait for the reply: the state does not change, so the wait
            // ends only on the FUTEX_WAKE of the other side.
            FutexWaitWake(stateAddr, Volatile.Read(ref msg.State));
        }

        ulong ret = Volatile.Read(ref StubRet);
        ulong errno = (ulong)-(long)ret;
        if (errno > 0 && errno < MaxErrno)
        {
            var err = (Errno)(uint)errno;
            s_errorLogger.Infof($"stub syscall ({sysno:x}, {ArgsText(args)}) failed with {err.Message()}");
            return err;
        }
        rval = ret;
        return Errno.NOERRNO;
    }

    private static string ArgsText(ReadOnlySpan<ulong> args)
    {
        var parts = new string[args.Length];
        for (int i = 0; i < args.Length; i++)
        {
            parts[i] = $"arch.SyscallArgument{{Value:0x{args[i]:x}}}";
        }
        return "[]arch.SyscallArgument{" + string.Join(", ", parts) + "}";
    }

    /// <summary>
    /// Marks the subprocess dead, wakes sleeping contexts, and kills the
    /// thread without aliveMu (Go: syscallThread.kill).
    /// </summary>
    public void Kill()
    {
        if (Subproc.MarkDead())
        {
            Subproc.WakeAllContexts();
        }
        Thread.Kill();
    }

    /// <summary>Go: notifySeccompThread.</summary>
    private Errno NotifySeccompThread()
    {
        while (true)
        {
            Errno e = KickSeccompNotify();
            if (e == Errno.NOERRNO)
            {
                return e;
            }
            if (e == Errno.ENOENT)
            {
                // The notification was interrupted before the response; the
                // kernel issues a new one for the same syscall.
                Errno we = WaitForSeccompNotify();
                if (we != Errno.NOERRNO)
                {
                    Log.Warningf($"failed resynchronizing seccomp notify: {we.Message()}");
                    return we;
                }
                continue;
            }
            Kill();
            return e;
        }
    }

    private Errno KickSeccompNotify() =>
        HostErrno.FromResult(Posix.Syscall6(Nr.Ioctl, (ulong)Volatile.Read(ref SeccompNotify), LinuxAbi.SECCOMP_IOCTL_NOTIF_SEND, (ulong)RespAddr, 0, 0, 0));

    /// <summary>Waits for the next notification and records its ID (Go: waitForSeccompNotify).</summary>
    private Errno WaitForSeccompNotify()
    {
        while (true)
        {
            _notif.AsSpan(32, 80).Clear();
            Errno e = HostErrno.FromResult(Posix.Syscall6(Nr.Ioctl, (ulong)Volatile.Read(ref SeccompNotify), LinuxAbi.SECCOMP_IOCTL_NOTIF_RECV, (ulong)ReqAddr, 0, 0, 0));
            if (e == Errno.NOERRNO)
            {
                Resp.ID = MemoryMarshal.Read<ulong>(_notif.AsSpan(32));
                return e;
            }
            // ENOENT: the notifying syscall was interrupted, and the kernel
            // issues a new notification for it.
            if ((e == Errno.EINTR || e == Errno.ENOENT) && Subproc.Alive())
            {
                continue;
            }
            Kill();
            return e;
        }
    }

    /// <summary>Waits until the other side calls FUTEX_WAKE (Go: futexWaitWake).</summary>
    private static void FutexWaitWake(nint addr, uint value)
    {
        while (true)
        {
            int e = FutexHost.Wait(addr, value);
            if (e == 0)
            {
                return;
            }
            if (e != (int)Errno.EAGAIN && e != (int)Errno.EINTR)
            {
                return;
            }
        }
    }
}
