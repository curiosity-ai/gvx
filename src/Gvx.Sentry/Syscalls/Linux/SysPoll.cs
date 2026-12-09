// Port of pkg/sentry/syscalls/linux/sys_poll.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using Notification = Gvx.Sync.Notification;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private const int FileCap = 1024 * 1024;
    private const int SizeofPollFD = 8;
    private const short SelectReadEvents = POLLIN | POLLHUP | POLLERR;
    private const short SelectWriteEvents = POLLOUT | POLLERR;
    private const short SelectExceptEvents = POLLPRI;

    private struct PollState
    {
        public FileDescription? File;
        public Entry? Waiter;
    }

    // Go: initReadiness. ch is null for a non-blocking pass.
    private static Errno InitReadiness(KTask t, ref PollFD pfd, ref PollState state, Notification? ch)
    {
        if (pfd.FD < 0)
        {
            pfd.REvents = 0;
            return Errno.NOERRNO;
        }
        var file = t.GetFile(pfd.FD);
        if (file is null)
        {
            pfd.REvents = POLLNVAL;
            return Errno.NOERRNO;
        }
        var mask = EventMasks.FromLinux((uint)(ushort)pfd.Events);
        if (ch is null)
        {
            try
            {
                pfd.REvents = (short)((short)file.Readiness(mask).ToLinux() & pfd.Events);
                return Errno.NOERRNO;
            }
            finally
            {
                file.DecRef(t);
            }
        }
        state.File = file;
        state.Waiter = new Entry(new ChannelNotifier(ch), mask);
        var err = file.EventRegister(state.Waiter);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        pfd.REvents = (short)((short)file.Readiness(mask).ToLinux() & pfd.Events);
        return Errno.NOERRNO;
    }

    private static void ReleaseState(KTask t, PollState[] state)
    {
        for (int i = 0; i < state.Length; i++)
        {
            if (state[i].File is { } f)
            {
                if (state[i].Waiter is { } w)
                {
                    f.EventUnregister(w);
                }
                f.DecRef(t);
            }
        }
    }

    // Go: pollBlock. timeout is in nanoseconds; negative means none.
    private static Errno PollBlock(KTask t, PollFD[] pfd, long timeout, out long remaining, out ulong n)
    {
        remaining = timeout;
        n = 0;
        if (timeout == 0)
        {
            PollState dummy = default;
            for (int i = 0; i < pfd.Length; i++)
            {
                var err = InitReadiness(t, ref pfd[i], ref dummy, null);
                if (err != Errno.NOERRNO)
                {
                    n = 0;
                    return err;
                }
                if (pfd[i].REvents != 0)
                {
                    n++;
                }
            }
            return Errno.NOERRNO;
        }
        Notification? ch = new();
        var state = new PollState[pfd.Length];
        try
        {
            for (int i = 0; i < pfd.Length; i++)
            {
                var err = InitReadiness(t, ref pfd[i], ref state[i], ch);
                if (err != Errno.NOERRNO)
                {
                    n = 0;
                    return err;
                }
                if (pfd[i].REvents != 0)
                {
                    n++;
                    ch = null;
                }
            }
            bool haveTimeout = timeout >= 0;
            while (n == 0)
            {
                var err = t.BlockWithTimeout(ch, haveTimeout, remaining, out remaining);
                if (err != Errno.NOERRNO)
                {
                    return err == Errno.ETIMEDOUT ? Errno.NOERRNO : err;
                }
                for (int i = 0; i < state.Length; i++)
                {
                    if (state[i].File is not { } f)
                    {
                        continue;
                    }
                    short rl = (short)((short)f.Readiness(EventMasks.FromLinux((uint)(ushort)pfd[i].Events)).ToLinux() & pfd[i].Events);
                    if (rl != 0)
                    {
                        pfd[i].REvents = rl;
                        n++;
                    }
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            ReleaseState(t, state);
        }
    }

    /// <summary>Copies in nfds struct pollfd (Go: CopyInPollFDs).</summary>
    public static Errno CopyInPollFDs(KTask t, Addr addr, ulong nfds, out PollFD[] pfd)
    {
        pfd = [];
        if (nfds > t.ThreadGroup().Limits().GetCapped(LimitType.NumberOfFiles, FileCap))
        {
            return Errno.EINVAL;
        }
        pfd = new PollFD[nfds];
        if (nfds > 0)
        {
            var err = t.CopyInSpan<PollFD>(addr, pfd, out _);
            if (err != Errno.NOERRNO)
            {
                pfd = [];
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    private static Errno DoPoll(KTask t, Addr addr, ulong nfds, long timeout, out long remainingTimeout, out ulong n)
    {
        remainingTimeout = timeout;
        n = 0;
        var err = CopyInPollFDs(t, addr, nfds, out var pfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        for (int i = 0; i < pfd.Length; i++)
        {
            pfd[i].Events |= POLLHUP | POLLERR;
        }
        err = PollBlock(t, pfd, timeout, out remainingTimeout, out n);
        if (nfds > 0 && err == Errno.NOERRNO)
        {
            for (int i = 0; i < pfd.Length; i++)
            {
                var off = (ulong)(i * SizeofPollFD + ReventsOffsetInPollFD);
                var copyErr = t.CopyOut(addr + off, pfd[i].REvents);
                if (copyErr != Errno.NOERRNO)
                {
                    n = 0;
                    return copyErr;
                }
            }
        }
        return err;
    }

    /// <summary>Copies in an fd_set (Go: CopyInFDSet).</summary>
    public static Errno CopyInFDSet(KTask t, Addr addr, int nBytes, int nBitsInLastPartialByte, out byte[] set)
    {
        set = new byte[nBytes];
        if (addr.Value != 0)
        {
            var err = t.CopyInBytes(addr, set, out _);
            if (err != Errno.NOERRNO)
            {
                set = [];
                return err;
            }
            if (nBitsInLastPartialByte != 0)
            {
                set[nBytes - 1] &= (byte)~(0xff << nBitsInLastPartialByte);
            }
        }
        return Errno.NOERRNO;
    }

    private static Errno DoSelect(KTask t, int nfds, Addr readFDs, Addr writeFDs, Addr exceptFDs, long timeout, out ulong bitSetCount)
    {
        bitSetCount = 0;
        if (nfds < 0 || nfds > FileCap)
        {
            return Errno.EINVAL;
        }
        int nBytes = (nfds + 7) / 8;
        int nBitsInLastPartialByte = nfds % 8;
        var err = CopyInFDSet(t, readFDs, nBytes, nBitsInLastPartialByte, out var r);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CopyInFDSet(t, writeFDs, nBytes, nBitsInLastPartialByte, out var w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CopyInFDSet(t, exceptFDs, nBytes, nBitsInLastPartialByte, out var e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int fdCount = 0;
        for (int i = 0; i < nBytes; i++)
        {
            fdCount += System.Numerics.BitOperations.PopCount((uint)(r[i] | w[i] | e[i]));
        }
        var pfd = new PollFD[fdCount];
        int k = 0;
        int fd = 0;
        for (int i = 0; i < nBytes; i++)
        {
            byte rV = r[i], wV = w[i], eV = e[i];
            byte v = (byte)(rV | wV | eV);
            byte m = 1;
            for (int j = 0; j < 8; j++)
            {
                if ((v & m) != 0)
                {
                    var file = t.GetFile(fd);
                    if (file is null)
                    {
                        return Errno.EBADF;
                    }
                    file.DecRef(t);
                    short mask = 0;
                    if ((rV & m) != 0)
                    {
                        mask |= SelectReadEvents;
                    }
                    if ((wV & m) != 0)
                    {
                        mask |= SelectWriteEvents;
                    }
                    if ((eV & m) != 0)
                    {
                        mask |= SelectExceptEvents;
                    }
                    pfd[k++] = new PollFD { FD = fd, Events = mask };
                }
                fd++;
                m <<= 1;
            }
        }
        err = PollBlock(t, pfd, timeout, out _, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        for (int idx = 0; idx < pfd.Length; idx++)
        {
            short events = pfd[idx].REvents;
            int i = pfd[idx].FD / 8;
            byte m = (byte)(1 << (pfd[idx].FD % 8));
            if ((r[i] & m) != 0)
            {
                if ((events & SelectReadEvents) != 0)
                {
                    bitSetCount++;
                }
                else
                {
                    r[i] &= (byte)~m;
                }
            }
            if ((w[i] & m) != 0)
            {
                if ((events & SelectWriteEvents) != 0)
                {
                    bitSetCount++;
                }
                else
                {
                    w[i] &= (byte)~m;
                }
            }
            if ((e[i] & m) != 0)
            {
                if ((events & SelectExceptEvents) != 0)
                {
                    bitSetCount++;
                }
                else
                {
                    e[i] &= (byte)~m;
                }
            }
        }
        if (readFDs.Value != 0)
        {
            err = t.CopyOutBytes(readFDs, r, out _);
            if (err != Errno.NOERRNO)
            {
                bitSetCount = 0;
                return err;
            }
        }
        if (writeFDs.Value != 0)
        {
            err = t.CopyOutBytes(writeFDs, w, out _);
            if (err != Errno.NOERRNO)
            {
                bitSetCount = 0;
                return err;
            }
        }
        if (exceptFDs.Value != 0)
        {
            err = t.CopyOutBytes(exceptFDs, e, out _);
            if (err != Errno.NOERRNO)
            {
                bitSetCount = 0;
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    private static long TimeoutRemaining(KTask t, Ktime.Time startNs, long timeout)
    {
        var now = t.Kernel().MonotonicClock().Now();
        long remaining = timeout - now.Sub(startNs);
        return remaining < 0 ? 0 : remaining;
    }

    private static Errno CopyOutTimespecRemaining(KTask t, Ktime.Time startNs, long timeout, Addr timespecAddr)
    {
        if (timeout <= 0)
        {
            return Errno.NOERRNO;
        }
        return t.CopyOut(timespecAddr, NsecToTimespec(TimeoutRemaining(t, startNs, timeout)));
    }

    private static Errno CopyOutTimevalRemaining(KTask t, Ktime.Time startNs, long timeout, Addr timevalAddr)
    {
        if (timeout <= 0)
        {
            return Errno.NOERRNO;
        }
        return t.CopyOut(timevalAddr, NsecToTimeval(TimeoutRemaining(t, startNs, timeout)));
    }

    // Go: pollRestartBlock. LinuxStateSave.cs saves and restores it.
    internal sealed class PollRestartBlock(Addr pfdAddr, ulong nfds, long timeout) : ISyscallRestartBlock
    {
        internal Addr PfdAddr => pfdAddr;

        internal ulong Nfds => nfds;

        internal long Timeout => timeout;

        public Errno Restart(KTask t, out ulong rval) => PollImpl(t, pfdAddr, nfds, timeout, out rval);
    }

    private static Errno PollImpl(KTask t, Addr pfdAddr, ulong nfds, long timeout, out ulong rval)
    {
        var err = DoPoll(t, pfdAddr, nfds, timeout, out long remainingTimeout, out rval);
        if (err == Errno.EINTR)
        {
            t.SetSyscallRestartBlock(new PollRestartBlock(pfdAddr, nfds, remainingTimeout));
            rval = 0;
            return Errno.ERESTART_RESTARTBLOCK;
        }
        return err;
    }

    /// <summary>poll(2).</summary>
    public static Errno Poll(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return PollImpl(t, args[0].Pointer(), args[1].Uint(), (long)args[2].Int() * 1_000_000, out rval);
    }

    /// <summary>ppoll(2).</summary>
    public static Errno Ppoll(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var timespecAddr = args[2].Pointer();
        var err = CopyTimespecInToDuration(t, timespecAddr, out long timeout);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ktime.Time startNs = default;
        if (timeout > 0)
        {
            startNs = t.Kernel().MonotonicClock().Now();
        }
        err = SetTempSignalSet(t, args[3].Pointer(), args[4].Uint());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = DoPoll(t, args[0].Pointer(), args[1].Uint(), timeout, out _, out rval);
        var copyErr = CopyOutTimespecRemaining(t, startNs, timeout, timespecAddr);
        if (err == Errno.EINTR && copyErr == Errno.NOERRNO)
        {
            err = Errno.ERESTARTNOHAND;
        }
        return err;
    }

    /// <summary>select(2).</summary>
    public static Errno Select(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var timevalAddr = args[4].Pointer();
        long timeout = -1;
        if (timevalAddr.Value != 0)
        {
            var err = t.CopyIn(timevalAddr, out Timeval timeval);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (timeval.Sec < 0 || timeval.Usec < 0)
            {
                return Errno.EINVAL;
            }
            timeout = timeval.ToNsecCapped();
        }
        var startNs = t.Kernel().MonotonicClock().Now();
        var e2 = DoSelect(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), args[3].Pointer(), timeout, out rval);
        var copyErr = CopyOutTimevalRemaining(t, startNs, timeout, timevalAddr);
        if (e2 == Errno.EINTR && copyErr == Errno.NOERRNO)
        {
            e2 = Errno.ERESTARTNOHAND;
        }
        return e2;
    }

    /// <summary>pselect6(2).</summary>
    public static Errno Pselect6(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var timespecAddr = args[4].Pointer();
        var maskWithSizeAddr = args[5].Pointer();
        var err = CopyTimespecInToDuration(t, timespecAddr, out long timeout);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ktime.Time startNs = default;
        if (timeout > 0)
        {
            startNs = t.Kernel().MonotonicClock().Now();
        }
        if (maskWithSizeAddr.Value != 0)
        {
            if (t.Arch().Width() != 8)
            {
                throw new InvalidOperationException($"unsupported sizeof(void*): {t.Arch().Width()}");
            }
            err = CopyInSigSetWithSize(t, maskWithSizeAddr, out var sigsetAddr, out ulong sizeofSigset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = SetTempSignalSet(t, sigsetAddr, sizeofSigset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        err = DoSelect(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), args[3].Pointer(), timeout, out rval);
        var copyErr = CopyOutTimespecRemaining(t, startNs, timeout, timespecAddr);
        if (err == Errno.EINTR && copyErr == Errno.NOERRNO)
        {
            err = Errno.ERESTARTNOHAND;
        }
        return err;
    }

    // Go: setTempSignalSet.
    private static Errno SetTempSignalSet(KTask t, Addr maskAddr, ulong maskSize)
    {
        if (maskAddr.Value == 0)
        {
            return Errno.NOERRNO;
        }
        if (maskSize != SignalSetSize)
        {
            return Errno.EINVAL;
        }
        var err = t.CopyIn(maskAddr, out ulong mask);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        mask &= ~KernelConsts.UnblockableSignals.Value;
        var oldmask = t.SignalMask();
        t.SetSignalMask(new SignalSet(mask));
        t.SetSavedSignalMask(oldmask);
        return Errno.NOERRNO;
    }
}
