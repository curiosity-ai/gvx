// Port of pkg/sentry/syscalls/linux/sys_timer.go, sys_seccomp.go, and
// sys_rseq.go, plus the setns, unshare, ptrace, and pidfd entry points of
// sys_thread.go and pidfd_send_signal of sys_signal.go.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using static Gvx.Abi.Linux;
using BpfInstruction = Gvx.Bpf.Instruction;
using BpfPkg = Gvx.Bpf.Bpf;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // sys_timer.go.

    private const long NsecPerSec = 1_000_000_000L;

    /// <summary>getitimer(2).</summary>
    public static Errno Getitimer(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (t.Arch().Width() != 8)
        {
            // ItimerVal assumes a 64-bit architecture.
            return Errno.ENOSYS;
        }
        var err = t.Getitimer(args[0].Int(), out var olditv);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // A NULL address is allowed, and nothing is copied out.
        var addr = args[1].Pointer();
        return addr.Value == 0 ? Errno.NOERRNO : t.CopyOut(addr, olditv);
    }

    /// <summary>setitimer(2).</summary>
    public static Errno Setitimer(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        var newAddr = args[1].Pointer();
        var oldAddr = args[2].Pointer();
        // Linux allows setitimer(which, NULL, &old_value), which disables the
        // timer.
        var newitv = default(ItimerVal);
        if (newAddr.Value != 0)
        {
            var cerr = t.CopyIn(newAddr, out newitv);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        var err = t.Setitimer(args[0].Int(), newitv, out var olditv);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return oldAddr.Value == 0 ? Errno.NOERRNO : t.CopyOut(oldAddr, olditv);
    }

    /// <summary>alarm(2).</summary>
    public static Errno Alarm(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        long duration = (long)args[0].Uint() * NsecPerSec;
        var err = t.Setitimer(ITIMER_REAL, new ItimerVal { Value = DurationToTimeval(duration) }, out var olditv);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        long olddur = olditv.Value.ToDuration();
        // time.Duration.Round(time.Second) rounds halfway values away from zero.
        long secs = (olddur + (NsecPerSec / 2)) / NsecPerSec;
        if (secs == 0 && olddur != 0)
        {
            // A previously scheduled alarm cannot report 0.
            secs = 1;
        }
        rval = (ulong)secs;
        return Errno.NOERRNO;
    }

    /// <summary>timer_create(2).</summary>
    public static Errno TimerCreate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int clockID = args[0].Int();
        var sevp = args[1].Pointer();
        var timerIDp = args[2].Pointer();
        // Linux's CLOCK_MONOTONIC_RAW defines no timers.
        if (clockID == CLOCK_MONOTONIC_RAW)
        {
            return Errno.EOPNOTSUPP;
        }
        var err = GetClock(t, clockID, out var c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Sigevent? sev = null;
        if (sevp.Value != 0)
        {
            err = t.CopyIn(sevp, out Sigevent s);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            sev = s;
        }
        err = t.IntervalTimerCreate(c, sev, out var id);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = t.CopyOut(timerIDp, id);
        if (err != Errno.NOERRNO)
        {
            t.IntervalTimerDelete(id);
            return err;
        }
        return Errno.NOERRNO;
    }

    /// <summary>timer_settime(2).</summary>
    public static Errno TimerSettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var timerID = new TimerID((int)args[0].Value);
        int flags = args[1].Int();
        var oldValAddr = args[3].Pointer();
        var err = t.CopyIn(args[2].Pointer(), out Itimerspec newVal);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!newVal.Valid())
        {
            return Errno.EINVAL;
        }
        err = t.IntervalTimerSettime(timerID, newVal, (flags & TIMER_ABSTIME) != 0, out var oldVal);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return oldValAddr.Value != 0 ? t.CopyOut(oldValAddr, oldVal) : Errno.NOERRNO;
    }

    /// <summary>timer_gettime(2).</summary>
    public static Errno TimerGettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = t.IntervalTimerGettime(new TimerID((int)args[0].Value), out var curVal);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return t.CopyOut(args[1].Pointer(), curVal);
    }

    /// <summary>timer_getoverrun(2).</summary>
    public static Errno TimerGetoverrun(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = t.IntervalTimerGetoverrun(new TimerID((int)args[0].Value), out int o);
        if (err == Errno.NOERRNO)
        {
            rval = (ulong)(long)o;
        }
        return err;
    }

    /// <summary>timer_delete(2).</summary>
    public static Errno TimerDelete(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        return t.IntervalTimerDelete(new TimerID((int)args[0].Value));
    }

    // sys_seccomp.go.

    // struct sock_fprog on amd64 (Go: userSockFprog).
    [StructLayout(LayoutKind.Sequential, Size = 16)]
    private struct UserSockFprog
    {
        public ushort Len;
        private readonly ushort _pad0;
        private readonly uint _pad1;
        public ulong Filter;
    }

    // Applies a seccomp policy to the task (Go: seccomp).
    private static Errno SeccompImpl(KTask t, ulong mode, ulong flags, Addr addr, out SyscallControl? ctrl)
    {
        ctrl = null;
        // Only SECCOMP_SET_MODE_FILTER is supported.
        if (mode != SECCOMP_SET_MODE_FILTER)
        {
            return Errno.EINVAL;
        }
        bool tsync = (flags & SECCOMP_FILTER_FLAG_TSYNC) != 0;
        // SECCOMP_FILTER_FLAG_TSYNC is the only supported flag.
        if ((flags & ~(ulong)SECCOMP_FILTER_FLAG_TSYNC) != 0)
        {
            return Errno.EINVAL;
        }
        var err = t.CopyIn(addr, out UserSockFprog fprog);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (fprog.Len == 0 || fprog.Len > BpfPkg.MaxInstructions)
        {
            return Errno.EINVAL;
        }
        var filter = new BpfInstruction[fprog.Len];
        err = t.CopyInBytes(new Addr(fprog.Filter), MemoryMarshal.AsBytes(filter.AsSpan()), out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!BpfPkg.TryCompile(filter, true, out var compiled, out var cerr))
        {
            Log.Debugf($"Invalid seccomp-bpf filter: {cerr}");
            return Errno.EINVAL;
        }
        // Unprivileged parents must not affect privileged children.
        if (!t.GetNoNewPrivs() && !t.Credentials().HasSelfCapability(new Capability(CAP_SYS_ADMIN)))
        {
            return Errno.EACCES;
        }
        if (!tsync)
        {
            return t.AppendSyscallFilter(SyscallFilter.NewSyscallFilter(compiled), false);
        }
        ctrl = t.AppendSyscallFilterAndTsync(compiled);
        return Errno.NOERRNO;
    }

    /// <summary>seccomp(2).</summary>
    public static Errno Seccomp(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        return SeccompImpl(t, args[0].Uint64(), args[1].Uint64(), args[2].Pointer(), out ctrl);
    }

    // sys_rseq.go.

    /// <summary>rseq(2).</summary>
    public static Errno RSeq(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = args[0].Pointer();
        uint length = args[1].Uint();
        int flags = args[2].Int();
        uint signature = args[3].Uint();
        if (!t.RSeqAvailable())
        {
            // An event for applications that want rseq where it is missing.
            UnimplementedCounter.EmitEvent(t, sysno);
            return Errno.ENOSYS;
        }
        return flags switch
        {
            0 => t.SetRSeq(addr, length, signature),
            RSEQ_FLAG_UNREGISTER => t.ClearRSeq(addr, length, signature),
            _ => Errno.EINVAL,
        };
    }

    // sys_thread.go.

    /// <summary>setns(2).</summary>
    public static Errno Setns(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            return t.Setns(file, args[1].Int());
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>unshare(2).</summary>
    public static Errno Unshare(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flags = args[0].Int();
        // "CLONE_NEWPID automatically implies CLONE_THREAD as well." - unshare(2)
        if ((flags & CLONE_NEWPID) != 0)
        {
            flags |= CLONE_THREAD;
        }
        // "... specifying CLONE_NEWUSER automatically implies CLONE_THREAD.
        // Since Linux 3.9, CLONE_NEWUSER also automatically implies CLONE_FS."
        if ((flags & CLONE_NEWUSER) != 0)
        {
            flags |= CLONE_THREAD | CLONE_FS;
        }
        return t.Unshare(flags);
    }

    /// <summary>ptrace(2).</summary>
    public static Errno Ptrace(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        long req = args[0].Int64();
        var pid = new ThreadID(args[1].Int());
        var addr = args[2].Pointer();
        var data = args[3].Pointer();
        if (req == PTRACE_ATTACH || req == PTRACE_SEIZE)
        {
            return t.PtraceAttach(req, pid, addr, data, out ctrl);
        }
        return t.Ptrace(req, pid, addr, data);
    }

    /// <summary>pidfd_open(2).</summary>
    public static Errno PIDFDOpen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int pid = args[0].Int();
        uint flags = args[1].Uint();
        if ((flags & ~(uint)(PIDFD_NONBLOCK | PIDFD_THREAD)) != 0)
        {
            return Errno.EINVAL;
        }
        if (pid <= 0)
        {
            return Errno.EINVAL;
        }
        bool isThread = (flags & (uint)PIDFD_THREAD) != 0;
        bool nonblock = (flags & (uint)PIDFD_NONBLOCK) != 0;
        var err = t.PIDFDOpen(new ThreadID(pid), isThread, nonblock, out var vfsfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // A pidfd is always O_CLOEXEC.
            err = t.NewFDFrom(0, vfsfd!, new FDFlags(true), out int fd);
            if (err == Errno.NOERRNO)
            {
                rval = (ulong)(long)fd;
            }
            return err;
        }
        finally
        {
            vfsfd!.DecRef(t);
        }
    }

    /// <summary>pidfd_getfd(2).</summary>
    public static Errno PIDFDGetFD(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        uint flags = args[2].Uint();
        if (flags != 0)
        {
            return Errno.EINVAL;
        }
        return t.PIDFDGetFD(args[0].Int(), args[1].Int(), flags, out rval);
    }

    // sys_signal.go.

    /// <summary>pidfd_send_signal(2).</summary>
    public static Errno PIDFDSendSignal(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var sig = new Signal(args[1].Int());
        var infoAddr = args[2].Pointer();
        uint flags = args[3].Uint();
        switch (flags)
        {
            case 0:
            case (uint)PIDFD_SIGNAL_THREAD:
            case (uint)PIDFD_SIGNAL_THREAD_GROUP:
            case (uint)PIDFD_SIGNAL_PROCESS_GROUP:
                break;
            default:
                return Errno.EINVAL;
        }
        if (!sig.IsValid() && sig.Value != 0)
        {
            return Errno.EINVAL;
        }
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            SignalInfo? info = null;
            if (infoAddr.Value != 0)
            {
                var err = t.CopyIn(infoAddr, out SignalInfo si);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                info = si;
            }
            return t.PIDFDSendSignal(file, sig, info, flags);
        }
        finally
        {
            file.DecRef(t);
        }
    }
}
