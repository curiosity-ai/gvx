// Port of pkg/sentry/kernel/sessions.go, session_refs.go, and
// process_group_refs.go. Reference counts are plain fields, since every
// change happens under TaskSet.Mu.

using Gvx.Abi;
using Gvx.Errors;

namespace Gvx.Sentry.Kernel;

/// <summary>A session (Go: Session).</summary>
public sealed partial class Session
{
    private long _refs = 1;
    internal readonly ThreadGroup Leader;
    internal readonly SessionID Id;
    internal ProcessGroup? Foreground;
    internal readonly LinkedList<ProcessGroup> ProcessGroups = new();
    internal LinkedListNode<Session>? Entry;

    internal Session(SessionID id, ThreadGroup leader)
    {
        Id = id;
        Leader = leader;
    }

    internal void IncRef() => _refs++;

    internal void DecRef()
    {
        if (--_refs != 0)
        {
            return;
        }
        for (var ns = Leader.Pidns; ns is not null; ns = ns.Parent)
        {
            if (ns.Sids.Remove(this, out var id))
            {
                ns.SessionsByID.Remove(id);
            }
            else
            {
                ns.SessionsByID.Remove(default);
            }
        }
        Leader.Pidns.Owner.Sessions.Remove(Entry!);
    }
}

/// <summary>A process group (Go: ProcessGroup).</summary>
public sealed partial class ProcessGroup
{
    private long _refs = 1;
    internal readonly ThreadGroup OriginatorField;
    internal readonly ProcessGroupID Id;
    internal readonly Session SessionField;

    // The number of parents in the same session but another process group; 0 means orphaned.
    internal uint Ancestors;
    internal LinkedListNode<ProcessGroup>? Entry;

    internal ProcessGroup(ProcessGroupID id, ThreadGroup originator, Session session)
    {
        Id = id;
        OriginatorField = originator;
        SessionField = session;
    }

    /// <summary>The thread group that created the process group.</summary>
    public ThreadGroup Originator() => OriginatorField;

    /// <summary>The session of the process group.</summary>
    public Session Session() => SessionField;

    /// <summary>Whether the group is orphaned (Go: IsOrphan).</summary>
    public bool IsOrphan()
    {
        var ts = OriginatorField.TaskSet();
        ts.Mu.RLock();
        try
        {
            return Ancestors == 0;
        }
        finally
        {
            ts.Mu.RUnlock();
        }
    }

    internal void IncRefWithParent(ProcessGroup? parentPG)
    {
        if (this != parentPG && (parentPG is null || SessionField == parentPG.SessionField))
        {
            Ancestors++;
        }
        _refs++;
    }

    internal void DecRefWithParent(ProcessGroup? parentPG)
    {
        bool newlyOrphaned = false;
        if (this != parentPG && (parentPG is null || SessionField == parentPG.SessionField))
        {
            Ancestors--;
            newlyOrphaned = Ancestors == 0;
        }
        if (--_refs == 0)
        {
            for (var ns = OriginatorField.Pidns; ns is not null; ns = ns.Parent)
            {
                if (ns.Pgids.Remove(this, out var id))
                {
                    ns.ProcessGroups.Remove(id);
                }
                else
                {
                    ns.ProcessGroups.Remove(default);
                }
            }
            SessionField.ProcessGroups.Remove(Entry!);
            SessionField.DecRef();
            return;
        }
        if (newlyOrphaned)
        {
            HandleOrphan();
        }
    }

    private void HandleOrphan()
    {
        if (Ancestors != 0)
        {
            return;
        }
        bool hasStopped = false;
        var root = OriginatorField.Pidns.Owner.Root;
        foreach (var tg in root.Tgids.Keys)
        {
            if (tg.ProcessGroupField != this)
            {
                continue;
            }
            lock (tg.SignalHandlersField.Mu)
            {
                if (tg.GroupStopComplete)
                {
                    hasStopped = true;
                }
            }
        }
        if (!hasStopped)
        {
            return;
        }
        foreach (var tg in root.Tgids.Keys)
        {
            if (tg.ProcessGroupField != this)
            {
                continue;
            }
            lock (tg.SignalHandlersField.Mu)
            {
                var leader = tg.LeaderLocked!;
                var hup = Signals.SignalInfoPriv(new Signal(Linux.SIGHUP));
                leader.SendSignalLocked(in hup, true);
                var cont = Signals.SignalInfoPriv(new Signal(Linux.SIGCONT));
                leader.SendSignalLocked(in cont, true);
            }
        }
    }

    /// <summary>Sends info to every thread group of the process group (Go: SendSignal).</summary>
    public Errno SendSignal(in SignalInfo info) => SendSignalFrom(null, info);

    /// <summary>Sends info from sender to every thread group of the process group (Go: SendSignalFrom).</summary>
    public Errno SendSignalFrom(Task? sender, in SignalInfo info)
    {
        var tasks = OriginatorField.TaskSet();
        tasks.Mu.RLock();
        try
        {
            Errno lastErr = Errno.NOERRNO;
            foreach (var tg in tasks.Root.Tgids.Keys)
            {
                if (tg.ProcessGroupField == this)
                {
                    bool forced = tg.SignalForcedFrom(sender);
                    lock (tg.SignalHandlersField.Mu)
                    {
                        var infoCopy = info;
                        var err = tg.LeaderLocked!.SendSignalTimerLocked(in infoCopy, true, forced, null);
                        if (err != Errno.NOERRNO)
                        {
                            lastErr = err;
                        }
                    }
                }
            }
            return lastErr;
        }
        finally
        {
            tasks.Mu.RUnlock();
        }
    }
}

/// <summary>Session and process group operations of ThreadGroup (Go: sessions.go).</summary>
public static class SessionOps
{
    /// <summary>Makes tg the leader of a new session (Go: CreateSession).</summary>
    public static Errno CreateSession(this ThreadGroup tg, out SessionID sid) =>
        tg.CreateSession(Gvx.Context.Background(), out sid);

    /// <summary>Makes tg the leader of a new session and drops its controlling terminal (Go: CreateSession).</summary>
    public static Errno CreateSession(this ThreadGroup tg, IContext ctx, out SessionID sid)
    {
        TTY? oldTTY = null;
        tg.Pidns.Owner.Mu.Lock();
        try
        {
            Errno err = tg.CreateSessionLocked(out sid);
            if (err == Errno.NOERRNO)
            {
                oldTTY = tg.TakeTTYForNewSessionLocked();
            }
            return err;
        }
        finally
        {
            tg.Pidns.Owner.Mu.Unlock();
            oldTTY?.DecRef(ctx);
        }
    }

    internal static Errno CreateSessionLocked(this ThreadGroup tg, out SessionID sid)
    {
        sid = new SessionID(-1);
        tg.Pidns.Tgids.TryGetValue(tg, out var id);
        foreach (var s in tg.Pidns.Owner.Sessions)
        {
            if (s.Leader.Pidns != tg.Pidns)
            {
                continue;
            }
            if (s.Leader == tg || s.Id.Value == id.Value)
            {
                return Errno.EPERM;
            }
            foreach (var pg1 in s.ProcessGroups)
            {
                if (pg1.Id.Value == id.Value)
                {
                    return Errno.EPERM;
                }
            }
        }
        sid = new SessionID(id.Value);
        var sess = new Session(sid, tg);
        var pg = new ProcessGroup(new ProcessGroupID(id.Value), tg, sess);
        pg.Entry = sess.ProcessGroups.AddLast(pg);
        sess.Entry = tg.Pidns.Owner.Sessions.AddLast(sess);
        if (tg.ProcessGroupField is not null)
        {
            var oldParentPG = tg.ParentPG();
            tg.ForEachChildThreadGroupLocked(childTG =>
            {
                childTG.ProcessGroupField!.IncRefWithParent(pg);
                childTG.ProcessGroupField.DecRefWithParent(oldParentPG);
            });
            var oldPG = tg.ProcessGroupField;
            tg.ProcessGroupField = pg;
            oldPG.DecRefWithParent(oldParentPG);
        }
        else
        {
            tg.ProcessGroupField = pg;
            pg.Ancestors++;
        }
        for (var ns = tg.Pidns; ns is not null; ns = ns.Parent)
        {
            ns.Tgids.TryGetValue(tg, out var local);
            ns.Sids[sess] = new SessionID(local.Value);
            ns.SessionsByID[new SessionID(local.Value)] = sess;
            ns.Pgids[pg] = new ProcessGroupID(local.Value);
            ns.ProcessGroups[new ProcessGroupID(local.Value)] = pg;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Makes tg the leader of a new process group (Go: CreateProcessGroup).</summary>
    public static Errno CreateProcessGroup(this ThreadGroup tg)
    {
        tg.Pidns.Owner.Mu.Lock();
        try
        {
            tg.Pidns.Tgids.TryGetValue(tg, out var id);
            if (id.Value == 0)
            {
                return Errno.ESRCH;
            }
            foreach (var s in tg.Pidns.Owner.Sessions)
            {
                if (s.Leader.Pidns != tg.Pidns)
                {
                    continue;
                }
                if (s.Leader == tg)
                {
                    return Errno.EPERM;
                }
                foreach (var pg1 in s.ProcessGroups)
                {
                    if (pg1.Id.Value == id.Value)
                    {
                        return Errno.EPERM;
                    }
                }
            }
            var session = tg.ProcessGroupField!.SessionField;
            session.IncRef();
            var pg = new ProcessGroup(new ProcessGroupID(id.Value), tg, session);
            var parent = tg.LeaderLocked!.ParentField;
            if (parent is not null && parent.Tg.ProcessGroupField!.SessionField == session)
            {
                pg.Ancestors++;
            }
            var oldParentPG = tg.ParentPG();
            tg.ForEachChildThreadGroupLocked(childTG =>
            {
                childTG.ProcessGroupField!.IncRefWithParent(pg);
                childTG.ProcessGroupField.DecRefWithParent(oldParentPG);
            });
            tg.ProcessGroupField.DecRefWithParent(oldParentPG);
            tg.ProcessGroupField = pg;
            pg.Entry = session.ProcessGroups.AddLast(pg);
            for (var ns = tg.Pidns; ns is not null; ns = ns.Parent)
            {
                ns.Tgids.TryGetValue(tg, out var local);
                ns.Pgids[pg] = new ProcessGroupID(local.Value);
                ns.ProcessGroups[new ProcessGroupID(local.Value)] = pg;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            tg.Pidns.Owner.Mu.Unlock();
        }
    }

    /// <summary>Moves tg into the process group pgid of pidns (Go: JoinProcessGroup).</summary>
    public static Errno JoinProcessGroup(this ThreadGroup tg, PIDNamespace pidns, ProcessGroupID pgid)
    {
        pidns.Owner.Mu.Lock();
        try
        {
            if (!pidns.Tgids.ContainsKey(tg))
            {
                return Errno.ESRCH;
            }
            if (tg.ProcessGroupField!.SessionField.Leader == tg)
            {
                return Errno.EPERM;
            }
            if (!pidns.ProcessGroups.TryGetValue(pgid, out var pg))
            {
                return Errno.EPERM;
            }
            if (pg.SessionField != tg.ProcessGroupField.SessionField)
            {
                return Errno.EPERM;
            }
            var parentPG = tg.ParentPG();
            pg.IncRefWithParent(parentPG);
            tg.ForEachChildThreadGroupLocked(childTG =>
            {
                childTG.ProcessGroupField!.IncRefWithParent(pg);
                childTG.ProcessGroupField.DecRefWithParent(tg.ProcessGroupField);
            });
            tg.ProcessGroupField.DecRefWithParent(parentPG);
            tg.ProcessGroupField = pg;
            return Errno.NOERRNO;
        }
        finally
        {
            pidns.Owner.Mu.Unlock();
        }
    }

    /// <summary>The session of tg (Go: Session).</summary>
    public static Session Session(this ThreadGroup tg)
    {
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            return tg.ProcessGroupField!.SessionField;
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The process group of tg (Go: ProcessGroup).</summary>
    public static ProcessGroup? ProcessGroup(this ThreadGroup tg)
    {
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            return tg.ProcessGroupField;
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }
}
