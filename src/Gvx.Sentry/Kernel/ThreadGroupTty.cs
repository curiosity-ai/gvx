// Port of the controlling terminal part of pkg/sentry/kernel/thread_group.go
// (TTY, ControllingTTYStat, GetTTY, SetControllingTTY,
// ReleaseControllingTTY, ForegroundProcessGroup, ForegroundProcessGroupID,
// SessionID, SetForegroundProcessGroupID) and the terminal release in
// CreateSession and Release. Kernel stage 2 owns the ioctl surface; these are
// the hooks devpts and host TTYs need.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Kernel;

public sealed partial class ThreadGroup
{
    // The controlling terminal, or null. Protected by the signal mutex.
    internal TTY? TtyField;

    /// <summary>
    /// The controlling terminal, or null. No reference is taken; callers that
    /// open the TTY use GetTTY.
    /// </summary>
    public TTY? TTY()
    {
        var sh = SignalLock();
        try
        {
            return TtyField;
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    /// <summary>
    /// The device number of the controlling terminal and the foreground
    /// process group ID in pidns, as /proc/[pid]/stat reports them (Go
    /// ControllingTTYStat).
    /// </summary>
    public (uint TtyNr, ProcessGroupID Tpgid) ControllingTTYStat(PIDNamespace pidns)
    {
        Pidns.Owner.Mu.RLock();
        try
        {
            var sh = SignalLock();
            try
            {
                if (TtyField is null)
                {
                    return (0, new ProcessGroupID(-1));
                }
                ProcessGroupID tpgid = default;
                if (ProcessGroupField is { } pg && pg.SessionField.Foreground is { } fg)
                {
                    pidns.Pgids.TryGetValue(fg, out tpgid);
                }
                return (TtyField.DeviceID(), tpgid);
            }
            finally
            {
                sh.Mu.Exit();
            }
        }
        finally
        {
            Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The controlling terminal with a reference, or null. The caller drops it.</summary>
    public TTY? GetTTY()
    {
        var sh = SignalLock();
        try
        {
            if (TtyField is null)
            {
                return null;
            }
            TtyField.IncRef();
            return TtyField;
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    /// <summary>Sets tty as the controlling terminal of the group (Go SetControllingTTY).</summary>
    public Errno SetControllingTTY(IContext ctx, TTY tty, bool steal, bool isReadable)
    {
        var toDecRef = new List<TTY>();
        try
        {
            lock (tty.Mu)
            {
                Pidns.Owner.Mu.Lock();
                try
                {
                    lock (SignalHandlersField.Mu)
                    {
                        return SetControllingTTYLocked(ctx, tty, steal, isReadable, toDecRef);
                    }
                }
                finally
                {
                    Pidns.Owner.Mu.Unlock();
                }
            }
        }
        finally
        {
            foreach (var t in toDecRef)
            {
                t.DecRef(ctx);
            }
        }
    }

    private Errno SetControllingTTYLocked(IContext ctx, TTY tty, bool steal, bool isReadable, List<TTY> toDecRef)
    {
        // "The calling process must be a session leader and not have a
        // controlling terminal already." - tty_ioctl(4)
        if (ProcessGroupField!.SessionField.Leader != this)
        {
            return Errno.EINVAL;
        }
        if (TtyField == tty)
        {
            return Errno.NOERRNO;
        }
        var creds = Auth.Auth.CredentialsFromContext(ctx);
        bool hasAdmin = creds.HasRootCapability(new Capability(Linux.CAP_SYS_ADMIN));

        // A terminal that controls another session may only be stolen.
        if (tty.Tg is not null && ProcessGroupField.SessionField != tty.Tg.ProcessGroupField!.SessionField)
        {
            if (!hasAdmin || !steal)
            {
                return Errno.EPERM;
            }
            // Steal the TTY. Unlike TIOCNOTTY, send no signals.
            var stolen = tty.Tg.ProcessGroupField.SessionField;
            foreach (var other in Pidns.Owner.Root.Tgids.Keys)
            {
                if (other.ProcessGroupField!.SessionField == stolen)
                {
                    lock (other.SignalHandlersField.Mu)
                    {
                        if (other.TtyField is not null)
                        {
                            toDecRef.Add(other.TtyField);
                        }
                        other.TtyField = null;
                    }
                }
            }
        }

        if (!isReadable && !hasAdmin)
        {
            return Errno.EPERM;
        }

        if (TtyField is not null)
        {
            toDecRef.Add(TtyField);
        }
        tty.IncRef();
        TtyField = tty;
        ProcessGroupField.SessionField.Foreground = ProcessGroupField;
        tty.Tg = this;
        return Errno.NOERRNO;
    }

    /// <summary>Gives up tty as the controlling terminal of the group (Go ReleaseControllingTTY).</summary>
    public Errno ReleaseControllingTTY(IContext ctx, TTY tty)
    {
        var toDecRef = new List<TTY>();
        try
        {
            lock (tty.Mu)
            {
                Pidns.Owner.Mu.RLock();
                try
                {
                    return ReleaseControllingTTYLocked(tty, toDecRef);
                }
                finally
                {
                    Pidns.Owner.Mu.RUnlock();
                }
            }
        }
        finally
        {
            foreach (var t in toDecRef)
            {
                t.DecRef(ctx);
            }
        }
    }

    private Errno ReleaseControllingTTYLocked(TTY tty, List<TTY> toDecRef)
    {
        lock (SignalHandlersField.Mu)
        {
            if (TtyField is null || TtyField != tty)
            {
                return Errno.ENOTTY;
            }
            // A process that is not the session leader only loses the terminal.
            if (tty.Tg != this)
            {
                toDecRef.Add(TtyField);
                TtyField = null;
                return Errno.NOERRNO;
            }
        }

        // The session leader sends SIGHUP and SIGCONT to the foreground
        // process group, and every process of the session loses the terminal.
        tty.Tg = null;
        Errno lastErr = Errno.NOERRNO;
        var session = ProcessGroupField!.SessionField;
        foreach (var other in Pidns.Owner.Root.Tgids.Keys)
        {
            if (other.ProcessGroupField!.SessionField != session)
            {
                continue;
            }
            lock (other.SignalHandlersField.Mu)
            {
                if (other.TtyField is not null)
                {
                    toDecRef.Add(other.TtyField);
                }
                other.TtyField = null;
                if (other.ProcessGroupField == session.Foreground)
                {
                    var hup = new SignalInfo { Signo = (int)Linux.SIGHUP };
                    Errno err = other.LeaderLocked!.SendSignalLocked(in hup, true);
                    if (err != Errno.NOERRNO)
                    {
                        lastErr = err;
                    }
                    var cont = new SignalInfo { Signo = (int)Linux.SIGCONT };
                    err = other.LeaderLocked!.SendSignalLocked(in cont, true);
                    if (err != Errno.NOERRNO)
                    {
                        lastErr = err;
                    }
                }
            }
        }
        return lastErr;
    }

    /// <summary>The foreground process group of tty, which must be the controlling terminal (Go ForegroundProcessGroup).</summary>
    public Errno ForegroundProcessGroup(TTY tty, out ProcessGroup? pg)
    {
        lock (tty.Mu)
        {
            Pidns.Owner.Mu.RLock();
            try
            {
                lock (SignalHandlersField.Mu)
                {
                    // See tcgetpgrp(3).
                    if (TtyField != tty)
                    {
                        pg = null;
                        return Errno.ENOTTY;
                    }
                    pg = ProcessGroupField!.SessionField.Foreground;
                    return Errno.NOERRNO;
                }
            }
            finally
            {
                Pidns.Owner.Mu.RUnlock();
            }
        }
    }

    /// <summary>The ID of the foreground process group of tty (Go ForegroundProcessGroupID).</summary>
    public Errno ForegroundProcessGroupID(TTY tty, out ProcessGroupID id)
    {
        Errno err = ForegroundProcessGroup(tty, out var pg);
        if (err != Errno.NOERRNO)
        {
            id = default;
            return err;
        }
        // Go dereferences pg.id; a session without a foreground group panics there.
        id = pg!.Id;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// The session of tty as seen from the group's PID namespace (Go
    /// SessionID; Linux tiocgsid). requireCtty says whether tty must be the
    /// controlling terminal.
    /// </summary>
    public Errno SessionID(TTY tty, bool requireCtty, out SessionID sid)
    {
        sid = default;
        lock (tty.Mu)
        {
            Pidns.Owner.Mu.RLock();
            try
            {
                lock (SignalHandlersField.Mu)
                {
                    if (requireCtty && TtyField != tty)
                    {
                        return Errno.ENOTTY;
                    }
                    if (tty.Tg is null)
                    {
                        return Errno.ENOTTY;
                    }
                    Pidns.Sids.TryGetValue(tty.Tg.ProcessGroupField!.SessionField, out sid);
                    return Errno.NOERRNO;
                }
            }
            finally
            {
                Pidns.Owner.Mu.RUnlock();
            }
        }
    }

    /// <summary>Sets the foreground process group of tty (Go SetForegroundProcessGroupID; Linux tiocspgrp).</summary>
    public Errno SetForegroundProcessGroupID(IContext ctx, TTY tty, ProcessGroupID pgid)
    {
        Errno err = tty.CheckChange(ctx, new Signal(Linux.SIGTTOU));
        if (err != Errno.NOERRNO)
        {
            // tiocspgrp() converts -EIO from tty_check_change() to -ENOTTY.
            return err == Errno.EIO ? Errno.ENOTTY : err;
        }
        lock (tty.Mu)
        {
            Pidns.Owner.Mu.Lock();
            try
            {
                lock (SignalHandlersField.Mu)
                {
                    if (TtyField != tty)
                    {
                        return Errno.ENOTTY;
                    }
                    var session = ProcessGroupField!.SessionField;
                    if (tty.Tg is null || tty.Tg.ProcessGroupField!.SessionField != session)
                    {
                        return Errno.ENOTTY;
                    }
                    if (pgid.Value < 0)
                    {
                        return Errno.EINVAL;
                    }
                    if (!Pidns.ProcessGroups.TryGetValue(pgid, out var pg))
                    {
                        return Errno.ESRCH;
                    }
                    if (session != pg.SessionField)
                    {
                        return Errno.EPERM;
                    }
                    session.Foreground = pg;
                    return Errno.NOERRNO;
                }
            }
            finally
            {
                Pidns.Owner.Mu.Unlock();
            }
        }
    }

    // Drops the controlling terminal after CreateSession moved tg into a new
    // session. Called with TaskSet.Mu held; returns the TTY to DecRef after
    // the caller unlocks it.
    internal TTY? TakeTTYForNewSessionLocked()
    {
        lock (SignalHandlersField.Mu)
        {
            var old = TtyField;
            TtyField = null;
            return old;
        }
    }

    // Disassociates the group from its terminal on Release.
    internal void ReleaseTTY(IContext ctx)
    {
        TTY? tty;
        var sh = SignalLock();
        try
        {
            // Lock ordering forbids taking tty.Mu here.
            tty = TtyField;
        }
        finally
        {
            sh.Mu.Exit();
        }
        if (tty is null)
        {
            return;
        }
        lock (tty.Mu)
        {
            lock (SignalHandlersField.Mu)
            {
                TtyField = null;
                if (tty.Tg == this)
                {
                    tty.Tg = null;
                }
            }
        }
        tty.DecRef(ctx);
    }
}
