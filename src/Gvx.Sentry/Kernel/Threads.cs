// Port of pkg/sentry/kernel/threads.go and threads_impl.go: the TaskSet,
// PID namespaces, and the thread group and task tree accessors.
//
// Go maps keyed by pointers become Dictionary values; Go iterates them in a
// random order, the port in insertion order. docs/port/divergences.md lists
// the callers whose result depends on that order.

using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Nsfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;
using NsfsPkg = Gvx.Sentry.Fsimpl.Nsfs.Nsfs;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// A condition variable over an external lock (Go: sync.Cond). Signal and
/// Broadcast run with the lock held; Wait releases it while it sleeps.
/// </summary>
internal sealed class GoCond
{
    private readonly object _mu = new();
    private long _gen;

    public void Wait(Lock l)
    {
        long gen = Volatile.Read(ref _gen);
        l.Exit();
        lock (_mu)
        {
            while (_gen == gen)
            {
                Monitor.Wait(_mu);
            }
        }
        l.Enter();
    }

    public void Wait(ref RWMutex l)
    {
        long gen = Volatile.Read(ref _gen);
        l.Unlock();
        lock (_mu)
        {
            while (_gen == gen)
            {
                Monitor.Wait(_mu);
            }
        }
        l.Lock();
    }

    // Go's Signal wakes one waiter; every waiter rechecks its condition, so waking all is safe.
    public void Signal() => Broadcast();

    public void Broadcast()
    {
        lock (_mu)
        {
            _gen++;
            Monitor.PulseAll(_mu);
        }
    }
}

/// <summary>A counter that waiters can wait to reach zero (Go: sync.WaitGroup).</summary>
internal sealed class WaitGroup
{
    private readonly object _mu = new();
    private long _n;

    public void Add(long d)
    {
        lock (_mu)
        {
            _n += d;
            if (_n < 0)
            {
                throw new InvalidOperationException("sync: negative WaitGroup counter");
            }
            if (_n == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    public void Done() => Add(-1);

    /// <summary>The counter, for tests.</summary>
    public long Count
    {
        get
        {
            lock (_mu)
            {
                return _n;
            }
        }
    }

    public void Wait()
    {
        lock (_mu)
        {
            while (_n != 0)
            {
                Monitor.Wait(_mu);
            }
        }
    }
}

/// <summary>The set of all tasks of a kernel (Go: TaskSet).</summary>
public sealed partial class TaskSet
{
    /// <summary>Protects the task tree, every PID namespace, and sessions (Go: mu).</summary>
    internal RWMutex Mu;

    /// <summary>The root PID namespace.</summary>
    public PIDNamespace Root = null!;

    // Sessions in creation order (Go: sessionList).
    internal readonly LinkedList<Session> Sessions = new();

    // The external stop count (Go: stopCount).
    internal int StopCount;

    // Tasks whose goroutine has not exited (Go: liveTasks).
    internal uint LiveTasks;

    internal bool NoNewTasksIfZeroLive;

    internal readonly GoCond ZeroLiveTasksCond = new();

    internal readonly WaitGroup RunningGoroutines = new();

    internal readonly WaitGroup AioGoroutines = new();

    internal TaskSet(PIDNamespace pidns)
    {
        Root = pidns;
        pidns.Owner = this;
    }

    /// <summary>Calls f for each thread group (Go: ForEachThreadGroup).</summary>
    public void ForEachThreadGroup(Action<ThreadGroup, Task?> f)
    {
        Mu.RLock();
        try
        {
            foreach (var tg in Root.Tgids.Keys)
            {
                f(tg, tg.LeaderLocked);
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }
}

/// <summary>A PID namespace (Go: PIDNamespace).</summary>
public sealed partial class PIDNamespace : INamespace
{
    private static AtomicUint64 s_lastPIDNSID;

    internal TaskSet Owner = null!;
    internal PIDNamespace? Parent;
    private UserNamespace _userns = null!;
    private ulong _id;

    // The last allocated TID (Go: last).
    internal ThreadID Last;

    // Whether init is reserved for an external process (Go: noInit).
    internal bool NoInit;

    internal readonly Dictionary<ThreadID, Task> Tasks = [];
    internal readonly Dictionary<Task, ThreadID> Tids = new(ReferenceEqualityComparer.Instance);
    internal readonly Dictionary<ThreadGroup, ThreadID> Tgids = new(ReferenceEqualityComparer.Instance);
    internal readonly Dictionary<SessionID, Session> SessionsByID = [];
    internal readonly Dictionary<Session, SessionID> Sids = new(ReferenceEqualityComparer.Instance);
    internal readonly Dictionary<ProcessGroupID, ProcessGroup> ProcessGroups = [];
    internal readonly Dictionary<ProcessGroup, ProcessGroupID> Pgids = new(ReferenceEqualityComparer.Instance);

    // Whether the namespace is exiting; it then admits no new tasks (Go: exiting).
    internal bool Exiting;

    private NsfsInode? _inode;

    private PIDNamespace(TaskSet? ts, PIDNamespace? parent, UserNamespace userns)
    {
        Owner = ts!;
        Parent = parent;
        _userns = userns;
        _id = s_lastPIDNSID.Add(1);
    }

    /// <summary>Returns a root PID namespace (Go: NewRootPIDNamespace).</summary>
    public static PIDNamespace NewRoot(UserNamespace userns) => new(null, null, userns);

    /// <summary>Creates the nsfs inode (Go: InitInode).</summary>
    public void InitInode(IContext ctx, Kernel k) => _inode = NsfsPkg.NewInode(ctx, k.NsfsMount, this);

    /// <summary>The nsfs inode.</summary>
    public NsfsInode? GetInode() => _inode;

    public void IncRef() => _inode!.IncRef();

    public void DecRef(IContext ctx) => _inode!.DecRef(ctx);

    public void Destroy(IContext ctx)
    {
    }

    public string Type() => "pid";

    /// <summary>Returns a child namespace (Go: NewChild).</summary>
    public PIDNamespace NewChild(IContext ctx, Kernel k, UserNamespace userns)
    {
        var ns = new PIDNamespace(Owner, this, userns);
        ns.InitInode(ctx, k);
        return ns;
    }

    /// <summary>Reserves TID 1 for an external process (Go: ReserveInitTID).</summary>
    public void ReserveInitTID()
    {
        Owner.Mu.Lock();
        try
        {
            if (Last.Value >= KernelConsts.InitTID)
            {
                throw new InvalidOperationException("ReserveInitTID called after a task was added to the PID namespace");
            }
            Last = KernelConsts.InitTID;
            NoInit = true;
        }
        finally
        {
            Owner.Mu.Unlock();
        }
    }

    /// <summary>The task with the given TID, or null (Go: TaskWithID).</summary>
    public Task? TaskWithID(ThreadID tid)
    {
        Owner.Mu.RLock();
        Tasks.TryGetValue(tid, out var t);
        Owner.Mu.RUnlock();
        return t;
    }

    /// <summary>The namespace's unique ID.</summary>
    public ulong ID() => _id;

    internal ThreadGroup? ThreadGroupWithIDLocked(ThreadID tid)
    {
        if (!Tasks.TryGetValue(tid, out var t) || t != t.Tg.LeaderLocked)
        {
            return null;
        }
        return t.Tg;
    }

    /// <summary>The thread group whose leader has the given TID, or null (Go: ThreadGroupWithID).</summary>
    public ThreadGroup? ThreadGroupWithID(ThreadID tid)
    {
        Owner.Mu.RLock();
        try
        {
            return ThreadGroupWithIDLocked(tid);
        }
        finally
        {
            Owner.Mu.RUnlock();
        }
    }

    /// <summary>The TID of t in this namespace, or 0 (Go: IDOfTask).</summary>
    public ThreadID IDOfTask(Task t)
    {
        Owner.Mu.RLock();
        Tids.TryGetValue(t, out var id);
        Owner.Mu.RUnlock();
        return id;
    }

    /// <summary>The TGID of tg in this namespace, or 0 (Go: IDOfThreadGroup).</summary>
    public ThreadID IDOfThreadGroup(ThreadGroup tg)
    {
        Owner.Mu.RLock();
        Tgids.TryGetValue(tg, out var id);
        Owner.Mu.RUnlock();
        return id;
    }

    /// <summary>The live tasks of the namespace (Go: Tasks).</summary>
    public List<Task> TasksList()
    {
        Owner.Mu.RLock();
        try
        {
            return [.. Tids.Keys];
        }
        finally
        {
            Owner.Mu.RUnlock();
        }
    }

    /// <summary>The number of tasks (Go: NumTasks).</summary>
    public int NumTasks()
    {
        Owner.Mu.RLock();
        try
        {
            return Tids.Count;
        }
        finally
        {
            Owner.Mu.RUnlock();
        }
    }

    /// <summary>The last allocated TID (Go: LastTID).</summary>
    public ThreadID LastTID()
    {
        Owner.Mu.RLock();
        try
        {
            return Last;
        }
        finally
        {
            Owner.Mu.RUnlock();
        }
    }

    /// <summary>The thread groups of the namespace (Go: ThreadGroups).</summary>
    public List<ThreadGroup> ThreadGroups()
    {
        Owner.Mu.RLock();
        try
        {
            return [.. Tgids.Keys];
        }
        finally
        {
            Owner.Mu.RUnlock();
        }
    }

    /// <summary>The owning user namespace.</summary>
    public UserNamespace UserNamespace() => _userns;

    /// <summary>The root namespace of the TaskSet.</summary>
    public PIDNamespace Root() => Owner.Root;

    /// <summary>The parent namespace, or null.</summary>
    public PIDNamespace? ParentNamespace() => Parent;

    /// <summary>The session with the given ID, or null (Go: SessionWithID).</summary>
    public Session? SessionWithID(SessionID id)
    {
        Owner.Mu.RLock();
        SessionsByID.TryGetValue(id, out var s);
        Owner.Mu.RUnlock();
        return s;
    }

    /// <summary>The ID of s in this namespace, or 0 (Go: IDOfSession).</summary>
    public SessionID IDOfSession(Session s)
    {
        Owner.Mu.RLock();
        Sids.TryGetValue(s, out var id);
        Owner.Mu.RUnlock();
        return id;
    }

    /// <summary>The process group with the given ID, or null (Go: ProcessGroupWithID).</summary>
    public ProcessGroup? ProcessGroupWithID(ProcessGroupID id)
    {
        Owner.Mu.RLock();
        ProcessGroups.TryGetValue(id, out var pg);
        Owner.Mu.RUnlock();
        return pg;
    }

    /// <summary>The ID of pg in this namespace, or 0 (Go: IDOfProcessGroup).</summary>
    public ProcessGroupID IDOfProcessGroup(ProcessGroup pg)
    {
        Owner.Mu.RLock();
        Pgids.TryGetValue(pg, out var id);
        Owner.Mu.RUnlock();
        return id;
    }

    internal void AddTask(Task t, ThreadID tid)
    {
        Tasks[tid] = t;
        Tids[t] = tid;
        if (t.Tg.LeaderLocked is null)
        {
            Tgids[t.Tg] = tid;
        }
    }

    internal void DeleteTask(Task t)
    {
        if (Tids.TryGetValue(t, out var tid))
        {
            Tasks.Remove(tid);
        }
        else
        {
            Tasks.Remove(default);
        }
        Tids.Remove(t);
        if (t == t.Tg.LeaderLocked || t.Tg.LeaderLocked is null)
        {
            Tgids.Remove(t.Tg);
        }
    }

    internal Errno AllocateTID(out ThreadID result)
    {
        result = default;
        if (Exiting)
        {
            return Errno.ENOMEM;
        }
        int tid = Last.Value;
        while (true)
        {
            tid++;
            if (tid > KernelConsts.TasksLimit)
            {
                tid = KernelConsts.InitTID + 1;
            }
            bool inUse = Tasks.ContainsKey(tid) || ProcessGroups.ContainsKey(new ProcessGroupID(tid)) ||
                SessionsByID.ContainsKey(new SessionID(tid));
            if (!inUse)
            {
                Last = tid;
                result = tid;
                return Errno.NOERRNO;
            }
            if (tid == Last.Value)
            {
                return Errno.EAGAIN;
            }
        }
    }
}
