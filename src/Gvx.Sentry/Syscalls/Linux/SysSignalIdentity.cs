// Port of pkg/sentry/syscalls/linux/sys_signal.go, sys_identity.go, and
// sys_sched.go. signalfd and pidfd_send_signal need fsimpl/signalfd and
// pidfds, which are not ported; they stay ENOSYS stubs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private const int MaxNGroups = 65536;

    private static SignalInfo UserSignalInfo(Signal sig, int pid, int uid)
    {
        var info = new SignalInfo { Signo = (int)sig.Value, Code = SI_USER };
        info.SetPID(pid);
        info.SetUID(uid);
        return info;
    }

    /// <summary>kill(2).</summary>
    public static Errno Kill(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int pid = args[0].Int();
        var sig = new Signal(args[1].Int());
        if (pid > 0)
        {
            while (true)
            {
                var target = t.PIDNamespace().TaskWithID(pid);
                if (target is null)
                {
                    return Errno.ESRCH;
                }
                if (!t.MayKill(target, sig))
                {
                    return Errno.EPERM;
                }
                var info = UserSignalInfo(sig, target.PIDNamespace().IDOfTask(t).Value,
                    (int)t.Credentials().RealKUID.In(target.UserNamespace()).OrOverflow().Value);
                var err = target.SendGroupSignalFrom(t, info);
                if (err != Errno.ESRCH)
                {
                    return err;
                }
            }
        }
        if (pid == -1)
        {
            var lastErr = Errno.NOERRNO;
            int delivered = 0;
            foreach (var tg in t.PIDNamespace().ThreadGroups())
            {
                if (tg == t.ThreadGroup() || tg.IsInitIn(t.PIDNamespace()))
                {
                    continue;
                }
                var leader = tg.Leader();
                if (leader is null || !t.MayKill(leader, sig))
                {
                    continue;
                }
                var info = UserSignalInfo(sig, tg.PIDNamespace().IDOfTask(t).Value,
                    (int)t.Credentials().RealKUID.In(leader.UserNamespace()).OrOverflow().Value);
                var err = tg.SendSignalFrom(t, info);
                if (err == Errno.ESRCH)
                {
                    continue;
                }
                delivered++;
                if (err != Errno.NOERRNO)
                {
                    lastErr = err;
                }
            }
            return delivered > 0 ? lastErr : Errno.ESRCH;
        }
        var pgid = new ProcessGroupID(-pid);
        if (pgid.Value == 0)
        {
            pgid = t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup()!);
        }
        var last = Errno.ESRCH;
        foreach (var tg in t.PIDNamespace().ThreadGroups())
        {
            if (tg.ProcessGroup() is not { } pg || t.PIDNamespace().IDOfProcessGroup(pg) != pgid)
            {
                continue;
            }
            var leader = tg.Leader();
            if (leader is null || !t.MayKill(leader, sig))
            {
                last = Errno.EPERM;
                continue;
            }
            var info = UserSignalInfo(sig, tg.PIDNamespace().IDOfTask(t).Value,
                (int)t.Credentials().RealKUID.In(leader.UserNamespace()).OrOverflow().Value);
            var err = tg.SendSignalFrom(t, info);
            if (err != Errno.ESRCH)
            {
                last = err;
            }
        }
        return last;
    }

    private static SignalInfo TkillSigInfo(KTask sender, KTask receiver, Signal sig)
    {
        var info = new SignalInfo { Signo = (int)sig.Value, Code = SI_TKILL };
        info.SetPID(receiver.PIDNamespace().IDOfThreadGroup(sender.ThreadGroup()).Value);
        info.SetUID((int)sender.Credentials().RealKUID.In(receiver.UserNamespace()).OrOverflow().Value);
        return info;
    }

    /// <summary>tkill(2).</summary>
    public static Errno Tkill(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        var sig = new Signal(args[1].Int());
        if (tid <= 0)
        {
            return Errno.EINVAL;
        }
        var target = t.PIDNamespace().TaskWithID(tid);
        if (target is null)
        {
            return Errno.ESRCH;
        }
        if (!t.MayKill(target, sig))
        {
            return Errno.EPERM;
        }
        return target.SendSignalFrom(t, TkillSigInfo(t, target, sig));
    }

    /// <summary>tgkill(2).</summary>
    public static Errno Tgkill(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tgid = args[0].Int();
        int tid = args[1].Int();
        var sig = new Signal(args[2].Int());
        if (tgid <= 0 || tid <= 0)
        {
            return Errno.EINVAL;
        }
        var targetTG = t.PIDNamespace().ThreadGroupWithID(tgid);
        var target = t.PIDNamespace().TaskWithID(tid);
        if (targetTG is null || target is null || target.ThreadGroup() != targetTG)
        {
            return Errno.ESRCH;
        }
        if (!t.MayKill(target, sig))
        {
            return Errno.EPERM;
        }
        return target.SendSignalFrom(t, TkillSigInfo(t, target, sig));
    }

    /// <summary>rt_sigaction(2).</summary>
    public static Errno RtSigaction(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var sig = new Signal(args[0].Int());
        var newactarg = args[1].Pointer();
        var oldactarg = args[2].Pointer();
        if (args[3].SizeT() != SignalSetSize)
        {
            return Errno.EINVAL;
        }
        SigAction? newact = null;
        if (newactarg.Value != 0)
        {
            var e = t.CopyIn(newactarg, out SigAction na);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            newact = na;
        }
        var err = t.ThreadGroup().SetSigAction(sig, newact, out var oldact);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (oldactarg.Value != 0)
        {
            return t.CopyOut(oldactarg, oldact);
        }
        return Errno.NOERRNO;
    }

    /// <summary>sigreturn(2).</summary>
    public static Errno Sigreturn(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        return t.SignalReturn(false, out ctrl);
    }

    /// <summary>rt_sigreturn(2).</summary>
    public static Errno RtSigreturn(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        return t.SignalReturn(true, out ctrl);
    }

    /// <summary>rt_sigprocmask(2).</summary>
    public static Errno RtSigprocmask(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int how = args[0].Int();
        var setaddr = args[1].Pointer();
        var oldaddr = args[2].Pointer();
        ulong sigsetsize = args[3].SizeT();
        if (sigsetsize != SignalSetSize)
        {
            return Errno.EINVAL;
        }
        var oldmask = t.SignalMask();
        if (setaddr.Value != 0)
        {
            var err = CopyInSigSet(t, setaddr, sigsetsize, out var mask);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            switch (how)
            {
                case SIG_BLOCK:
                    t.SetSignalMask(new SignalSet(oldmask.Value | mask.Value));
                    break;
                case SIG_UNBLOCK:
                    t.SetSignalMask(new SignalSet(oldmask.Value & ~mask.Value));
                    break;
                case SIG_SETMASK:
                    t.SetSignalMask(mask);
                    break;
                default:
                    return Errno.EINVAL;
            }
        }
        if (oldaddr.Value != 0)
        {
            return CopyOutSigSet(t, oldaddr, oldmask);
        }
        return Errno.NOERRNO;
    }

    /// <summary>sigaltstack(2) (Go: Sigaltstack and Task.SigaltStack).</summary>
    public static Errno Sigaltstack(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var setaddr = args[0].Pointer();
        var oldaddr = args[1].Pointer();
        if (t.P.PullFullState(t.MemoryManager()!.AddressSpace()!, t.Arch()) is not null)
        {
            t.PrepareGroupExit(WaitStatusTerminationSignal(new Signal(SIGILL)));
            ctrl = SyscallControl.CtrlDoExit;
            return Errno.EFAULT;
        }
        var alt = t.SignalStack();
        if (oldaddr.Value != 0)
        {
            var err = t.CopyOut(oldaddr, alt);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (setaddr.Value != 0)
        {
            var err = t.CopyIn(setaddr, ref alt, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!t.SetSignalStack(alt))
            {
                return Errno.EPERM;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>pause(2).</summary>
    public static Errno Pause(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = t.Block(null!);
        return err == Errno.EINTR ? Errno.ERESTARTNOHAND : err;
    }

    /// <summary>rt_sigpending(2).</summary>
    public static Errno RtSigpending(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.CopyOut(args[0].Pointer(), t.PendingSignals().Value));

    /// <summary>rt_sigtimedwait(2).</summary>
    public static Errno RtSigtimedwait(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var siginfo = args[1].Pointer();
        var timespec = args[2].Pointer();
        var err = CopyInSigSet(t, args[0].Pointer(), args[3].SizeT(), out var mask);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        long timeout;
        if (timespec.Value != 0)
        {
            err = CopyTimespecIn(t, timespec, out var d);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!d.Valid())
            {
                return Errno.EINVAL;
            }
            timeout = d.ToNsecCapped();
        }
        else
        {
            timeout = long.MaxValue;
        }
        err = t.Sigtimedwait(mask, timeout, out var si);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (siginfo.Value != 0)
        {
            si.FixSignalCodeForUser();
            err = t.CopyOut(siginfo, si);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        rval = (ulong)(long)si.Signo;
        return Errno.NOERRNO;
    }

    /// <summary>rt_sigqueueinfo(2).</summary>
    public static Errno RtSigqueueinfo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int pid = args[0].Int();
        var sig = new Signal(args[1].Int());
        var err = t.CopyIn(args[2].Pointer(), out SignalInfo info);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        info.Signo = (int)sig.Value;
        while (true)
        {
            var target = t.PIDNamespace().TaskWithID(pid);
            if (target is null)
            {
                return Errno.ESRCH;
            }
            if ((info.Code >= 0 || info.Code == SI_TKILL) && target != t)
            {
                return Errno.EPERM;
            }
            if (!t.MayKill(target, sig))
            {
                return Errno.EPERM;
            }
            err = target.SendGroupSignalFrom(t, info);
            if (err != Errno.ESRCH)
            {
                return err;
            }
        }
    }

    /// <summary>rt_tgsigqueueinfo(2).</summary>
    public static Errno RtTgsigqueueinfo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tgid = args[0].Int();
        int tid = args[1].Int();
        var sig = new Signal(args[2].Int());
        if (tgid <= 0 || tid <= 0)
        {
            return Errno.EINVAL;
        }
        var err = t.CopyIn(args[3].Pointer(), out SignalInfo info);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        info.Signo = (int)sig.Value;
        var targetTG = t.PIDNamespace().ThreadGroupWithID(tgid);
        var target = t.PIDNamespace().TaskWithID(tid);
        if (targetTG is null || target is null || target.ThreadGroup() != targetTG)
        {
            return Errno.ESRCH;
        }
        if ((info.Code >= 0 || info.Code == SI_TKILL) && target != t)
        {
            return Errno.EPERM;
        }
        if (!t.MayKill(target, sig))
        {
            return Errno.EPERM;
        }
        return target.SendSignalFrom(t, info);
    }

    /// <summary>rt_sigsuspend(2).</summary>
    public static Errno RtSigsuspend(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = t.CopyIn(args[0].Pointer(), out ulong m);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var mask = new SignalSet(m & ~KernelConsts.UnblockableSignals.Value);
        var oldmask = t.SignalMask();
        t.SetSignalMask(mask);
        t.SetSavedSignalMask(oldmask);
        err = t.Block(null!);
        return err == Errno.EINTR ? Errno.ERESTARTNOHAND : err;
    }

    /// <summary>restart_syscall(2).</summary>
    public static Errno RestartSyscall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        if (t.SyscallRestartBlock() is { } r)
        {
            return r.Restart(t, out rval);
        }
        Log.Debugf($"Restart block missing in restart_syscall(2). Did ptrace inject a return value of ERESTART_RESTARTBLOCK?");
        rval = 0;
        return Errno.EINTR;
    }

    // sys_identity.go.

    /// <summary>getuid(2).</summary>
    public static Errno Getuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var c = t.Credentials();
        return Ok(out rval, out ctrl, c.RealKUID.In(c.UserNamespace).OrOverflow().Value);
    }

    /// <summary>geteuid(2).</summary>
    public static Errno Geteuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var c = t.Credentials();
        return Ok(out rval, out ctrl, c.EffectiveKUID.In(c.UserNamespace).OrOverflow().Value);
    }

    /// <summary>getresuid(2).</summary>
    public static Errno Getresuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var c = t.Credentials();
        return Result(out rval, out ctrl, CopyOutIDs(t, args,
            c.RealKUID.In(c.UserNamespace).OrOverflow().Value,
            c.EffectiveKUID.In(c.UserNamespace).OrOverflow().Value,
            c.SavedKUID.In(c.UserNamespace).OrOverflow().Value));
    }

    /// <summary>getgid(2).</summary>
    public static Errno Getgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var c = t.Credentials();
        return Ok(out rval, out ctrl, c.RealKGID.In(c.UserNamespace).OrOverflow().Value);
    }

    /// <summary>getegid(2).</summary>
    public static Errno Getegid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var c = t.Credentials();
        return Ok(out rval, out ctrl, c.EffectiveKGID.In(c.UserNamespace).OrOverflow().Value);
    }

    /// <summary>getresgid(2).</summary>
    public static Errno Getresgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var c = t.Credentials();
        return Result(out rval, out ctrl, CopyOutIDs(t, args,
            c.RealKGID.In(c.UserNamespace).OrOverflow().Value,
            c.EffectiveKGID.In(c.UserNamespace).OrOverflow().Value,
            c.SavedKGID.In(c.UserNamespace).OrOverflow().Value));
    }

    private static Errno CopyOutIDs(KTask t, in SyscallArguments args, uint r, uint e, uint s)
    {
        var err = t.CopyOut(args[0].Pointer(), r);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = t.CopyOut(args[1].Pointer(), e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return t.CopyOut(args[2].Pointer(), s);
    }

    /// <summary>setuid(2).</summary>
    public static Errno Setuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.SetUID(new UID(args[0].Uint())));

    /// <summary>setreuid(2).</summary>
    public static Errno Setreuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.SetREUID(new UID(args[0].Uint()), new UID(args[1].Uint())));

    /// <summary>setresuid(2).</summary>
    public static Errno Setresuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.SetRESUID(new UID(args[0].Uint()), new UID(args[1].Uint()), new UID(args[2].Uint())));

    /// <summary>setgid(2).</summary>
    public static Errno Setgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.SetGID(new GID(args[0].Uint())));

    /// <summary>setregid(2).</summary>
    public static Errno Setregid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.SetREGID(new GID(args[0].Uint()), new GID(args[1].Uint())));

    /// <summary>setresgid(2).</summary>
    public static Errno Setresgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.SetRESGID(new GID(args[0].Uint()), new GID(args[1].Uint()), new GID(args[2].Uint())));

    /// <summary>setfsuid(2).</summary>
    public static Errno Setfsuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, t.SetFSUID(new UID(args[0].Uint())).Value);

    /// <summary>setfsgid(2).</summary>
    public static Errno Setfsgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, t.SetFSGID(new GID(args[0].Uint())).Value);

    /// <summary>getgroups(2).</summary>
    public static Errno Getgroups(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int size = args[0].Int();
        if (size < 0)
        {
            return Errno.EINVAL;
        }
        var kgids = t.Credentials().ExtraKGIDs;
        if (size == 0)
        {
            rval = (ulong)kgids.Length;
            return Errno.NOERRNO;
        }
        if (size < kgids.Length)
        {
            return Errno.EINVAL;
        }
        var gids = new uint[kgids.Length];
        for (int i = 0; i < kgids.Length; i++)
        {
            gids[i] = kgids[i].In(t.UserNamespace()).OrOverflow().Value;
        }
        var err = t.CopyOutSpan<uint>(args[1].Pointer(), gids, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)gids.Length;
        return Errno.NOERRNO;
    }

    /// <summary>setgroups(2).</summary>
    public static Errno Setgroups(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.UserNamespace().MaySetgroups())
        {
            return Errno.EPERM;
        }
        int size = args[0].Int();
        if (size < 0 || size > MaxNGroups)
        {
            return Errno.EINVAL;
        }
        if (size == 0)
        {
            return t.SetExtraGIDs([]);
        }
        var raw = new uint[size];
        var err = t.CopyInSpan<uint>(args[1].Pointer(), raw, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var gids = new GID[size];
        for (int i = 0; i < size; i++)
        {
            gids[i] = new GID(raw[i]);
        }
        return t.SetExtraGIDs(gids);
    }

    // sys_sched.go.

    private const int OnlyPriority = 0;

    private static bool IsSchedulerSupported(ulong policy) => policy == SCHED_NORMAL || policy == SCHED_BATCH || policy == SCHED_IDLE;

    /// <summary>sched_getparam(2).</summary>
    public static Errno SchedGetparam(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int pid = args[0].Int();
        var param = args[1].Pointer();
        if (param.Value == 0 || pid < 0)
        {
            return Errno.EINVAL;
        }
        if (pid != 0 && t.PIDNamespace().TaskWithID(pid) is null)
        {
            return Errno.ESRCH;
        }
        return t.CopyOut(param, OnlyPriority);
    }

    /// <summary>sched_getscheduler(2).</summary>
    public static Errno SchedGetscheduler(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int pid = args[0].Int();
        if (pid < 0)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        var task = pid == 0 ? t : t.PIDNamespace().TaskWithID(pid);
        if (task is null)
        {
            return Fail(out rval, out ctrl, Errno.ESRCH);
        }
        return Ok(out rval, out ctrl, task.GetScheduler());
    }

    /// <summary>sched_setscheduler(2).</summary>
    public static Errno SchedSetscheduler(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int pid = args[0].Int();
        int uPolicy = args[1].Int();
        if (pid < 0 || uPolicy < 0)
        {
            return Errno.EINVAL;
        }
        uint policy = (uint)uPolicy;
        if (!IsSchedulerSupported(policy))
        {
            return Errno.EINVAL;
        }
        var task = t;
        if (pid != 0)
        {
            task = t.PIDNamespace().TaskWithID(pid);
            if (task is null)
            {
                return Errno.ESRCH;
            }
            if (!CanSetTaskNice(t, task))
            {
                return Errno.EPERM;
            }
        }
        if (t.CopyIn(args[2].Pointer(), out int priority) != Errno.NOERRNO)
        {
            return Errno.EINVAL;
        }
        if (priority != OnlyPriority)
        {
            return Errno.EINVAL;
        }
        task.SetScheduler(policy);
        return Errno.NOERRNO;
    }

    /// <summary>sched_get_priority_max(2).</summary>
    public static Errno SchedGetPriorityMax(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, OnlyPriority);

    /// <summary>sched_get_priority_min(2).</summary>
    public static Errno SchedGetPriorityMin(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, OnlyPriority);
}
