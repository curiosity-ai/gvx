// Port of pkg/sentry/syscalls/linux/sys_futex.go. The robust list walk on
// task exit lives in Gvx.Sentry.Kernel.Task (task_futex.go).

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using Timespec = Gvx.Abi.Timespec;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // Go: futexWaitRestartBlock. LinuxStateSave.cs saves and restores it.
    internal sealed class FutexWaitRestartBlock(long duration, ulong addr, bool priv, uint val, uint mask) : ISyscallRestartBlock
    {
        internal long Duration => duration;

        internal ulong FutexAddr => addr;

        internal bool Private => priv;

        internal uint Val => val;

        internal uint Mask => mask;

        public Errno Restart(KTask t, out ulong rval)
        {
            rval = 0;
            return FutexWaitDuration(t, duration, false, new Addr(addr), priv, val, mask);
        }
    }

    // Go: futexWaitAbsolute.
    private static Errno FutexWaitAbsolute(KTask t, bool clockRealtime, Timespec ts, bool forever, Addr addr, bool priv, uint val, uint mask)
    {
        var w = t.FutexWaiter();
        var err = t.Futex()!.WaitPrepare(w, t, addr, priv, val, mask);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (forever)
        {
            err = t.Block(w.C);
        }
        else if (clockRealtime)
        {
            err = t.BlockWithDeadlineFrom(w.C, t.Kernel().RealtimeClock(), KtimePkg.FromTimespec(ts));
        }
        else
        {
            err = t.BlockWithDeadline(w.C, true, KtimePkg.FromTimespec(ts));
        }
        t.Futex()!.WaitComplete(w, t);
        return err == Errno.EINTR ? Errno.ERESTARTSYS : err;
    }

    // Go: futexWaitDuration.
    private static Errno FutexWaitDuration(KTask t, long duration, bool forever, Addr addr, bool priv, uint val, uint mask)
    {
        var w = t.FutexWaiter();
        var err = t.Futex()!.WaitPrepare(w, t, addr, priv, val, mask);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = t.BlockWithTimeout(w.C, !forever, duration, out long remaining);
        t.Futex()!.WaitComplete(w, t);
        if (err == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        if (err != Errno.EINTR)
        {
            return err;
        }
        if (forever)
        {
            return Errno.ERESTARTSYS;
        }
        t.SetSyscallRestartBlock(new FutexWaitRestartBlock(remaining, addr.Value, priv, val, mask));
        return Errno.ERESTART_RESTARTBLOCK;
    }

    // Go: futexLockPI.
    private static Errno FutexLockPI(KTask t, Timespec ts, bool forever, Addr addr, bool priv)
    {
        var w = t.FutexWaiter();
        var err = t.Futex()!.LockPI(w, t, addr, (uint)t.ThreadID().Value, priv, false, out bool locked);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (locked)
        {
            return Errno.NOERRNO;
        }
        err = forever
            ? t.Block(w.C)
            : t.BlockWithDeadlineFrom(w.C, t.Kernel().RealtimeClock(), KtimePkg.FromTimespec(ts));
        t.Futex()!.WaitComplete(w, t);
        return err == Errno.EINTR ? Errno.ERESTARTSYS : err;
    }

    // Go: tryLockPI.
    private static Errno TryLockPI(KTask t, Addr addr, bool priv)
    {
        var w = t.FutexWaiter();
        var err = t.Futex()!.LockPI(w, t, addr, (uint)t.ThreadID().Value, priv, true, out bool locked);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return locked ? Errno.NOERRNO : Errno.EWOULDBLOCK;
    }

    /// <summary>futex(2).</summary>
    public static Errno Futex(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = args[0].Pointer();
        int futexOp = args[1].Int();
        long val = args[2].Int();
        long nreq = args[3].Int();
        var timeout = args[3].Pointer();
        var naddr = args[4].Pointer();
        int val3 = args[5].Int();

        int cmd = futexOp & ~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
        bool priv = (futexOp & FUTEX_PRIVATE_FLAG) != 0;
        bool clockRealtime = (futexOp & FUTEX_CLOCK_REALTIME) == FUTEX_CLOCK_REALTIME;
        uint mask = (uint)val3;

        Errno err;
        long n;
        switch (cmd)
        {
            case FUTEX_WAIT:
            case FUTEX_WAIT_BITSET:
                {
                    bool forever = timeout.Value == 0;
                    Timespec ts = default;
                    if (!forever)
                    {
                        err = CopyTimespecIn(t, timeout, out ts);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    if (cmd == FUTEX_WAIT)
                    {
                        mask = FUTEX_BITSET_MATCH_ANY;
                        long timeoutDur = forever ? 0 : ts.ToNsecCapped();
                        return FutexWaitDuration(t, timeoutDur, forever, addr, priv, (uint)val, mask);
                    }
                    if (mask == 0)
                    {
                        return Errno.EINVAL;
                    }
                    return FutexWaitAbsolute(t, clockRealtime, ts, forever, addr, priv, (uint)val, mask);
                }
            case FUTEX_WAKE:
            case FUTEX_WAKE_BITSET:
                if (cmd == FUTEX_WAKE)
                {
                    mask = ~0u;
                }
                if (mask == 0)
                {
                    return Errno.EINVAL;
                }
                if (val <= 0)
                {
                    // The Linux kernel wakes one waiter even if val is non-positive.
                    val = 1;
                }
                err = t.Futex()!.Wake(t, addr, priv, mask, val, out n);
                rval = (ulong)n;
                return err;
            case FUTEX_REQUEUE:
                err = t.Futex()!.Requeue(t, addr, naddr, priv, val, nreq, out n);
                rval = (ulong)n;
                return err;
            case FUTEX_CMP_REQUEUE:
                err = t.Futex()!.RequeueCmp(t, addr, naddr, priv, (uint)val3, val, nreq, out n);
                rval = (ulong)n;
                return err;
            case FUTEX_WAKE_OP:
                if (val <= 0)
                {
                    val = 1;
                }
                err = t.Futex()!.WakeOp(t, addr, naddr, priv, val, nreq, (uint)val3, out n);
                rval = (ulong)n;
                return err;
            case FUTEX_LOCK_PI:
                {
                    bool forever = timeout.Value == 0;
                    Timespec ts = default;
                    if (!forever)
                    {
                        err = CopyTimespecIn(t, timeout, out ts);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    return FutexLockPI(t, ts, forever, addr, priv);
                }
            case FUTEX_TRYLOCK_PI:
                return TryLockPI(t, addr, priv);
            case FUTEX_UNLOCK_PI:
                return t.Futex()!.UnlockPI(t, addr, (uint)t.ThreadID().Value, priv);
            case FUTEX_WAIT_REQUEUE_PI:
            case FUTEX_CMP_REQUEUE_PI:
                UnimplementedCounter.EmitEvent(t, sysno);
                return Errno.ENOSYS;
            default:
                return Errno.ENOSYS;
        }
    }

    /// <summary>set_robust_list(2).</summary>
    public static Errno SetRobustList(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (args[1].SizeT() != (ulong)SizeOfRobustListHead)
        {
            return Errno.EINVAL;
        }
        t.SetRobustList(args[0].Pointer());
        return Errno.NOERRNO;
    }

    /// <summary>get_robust_list(2).</summary>
    public static Errno GetRobustList(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        var headAddr = args[1].Pointer();
        var sizeAddr = args[2].Pointer();
        if (tid < 0)
        {
            return Errno.EINVAL;
        }
        var ot = t;
        if (tid != 0)
        {
            ot = t.PIDNamespace().TaskWithID(tid);
            if (ot is null)
            {
                return Errno.ESRCH;
            }
        }
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, ot.GetRobustList().Value);
        var err = t.CopyOutBytes(headAddr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        BinaryPrimitives.WriteUInt64LittleEndian(b, (ulong)SizeOfRobustListHead);
        return t.CopyOutBytes(sizeAddr, b, out _);
    }
}
