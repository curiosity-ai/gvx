// Port of pkg/sentry/kernel/semaphore/semaphore.go and waiter_list.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using IpcObject = Gvx.Sentry.Kernel.Ipc.Object;
using IpcRegistry = Gvx.Sentry.Kernel.Ipc.Registry;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using KTime = Gvx.Sentry.Ktime.Time;
using Lock = System.Threading.Lock;
using SemidDS = Gvx.Abi.Amd64.SemidDS;

namespace Gvx.Sentry.Kernel.Semaphore;

/// <summary>The semaphore sets of one IPC namespace (Go semaphore.Registry).</summary>
public sealed partial class Registry
{
    private const short ValueMax = (short)Linux.SEMVMX;
    private const int SetsMax = (int)Linux.SEMMNI;
    private const int SemsMax = (int)Linux.SEMMSL;
    private const int SemsTotalMax = (int)Linux.SEMMNS;

    internal readonly IpcRegistry Reg;

    // Maps the index used by SEM_STAT to an ID. Guarded by Reg.Mu.
    private readonly Dictionary<int, int> _indexes = [];

    /// <summary>Returns an empty registry.</summary>
    public Registry(UserNamespace userNS) => Reg = new IpcRegistry(userNS);

    /// <summary>The value limit of a semaphore.</summary>
    internal static short MaxValue => ValueMax;

    /// <summary>Returns the set for key, creating it if allowed (semget).</summary>
    public Errno FindOrCreate(IContext ctx, int key, int nsems, FileMode mode, bool @private, bool create, bool exclusive, out Set? set)
    {
        set = null;
        if (nsems < 0 || nsems > SemsMax)
        {
            return Errno.EINVAL;
        }
        lock (Reg.Mu)
        {
            if (!@private)
            {
                Errno err = Reg.Find(ctx, key, mode, create, exclusive, out Ipc.IMechanism? m);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (m is not null)
                {
                    var s = (Set)m;
                    if (nsems > s.Size())
                    {
                        return Errno.EINVAL;
                    }
                    set = s;
                    return Errno.NOERRNO;
                }
            }

            if (nsems == 0)
            {
                return Errno.EINVAL;
            }
            if (Reg.ObjectCount() >= SetsMax)
            {
                return Errno.ENOSPC;
            }
            if (TotalSems() > SemsTotalMax - nsems)
            {
                return Errno.ENOSPC;
            }
            return NewSetLocked(ctx, key, AuthPkg.CredentialsFromContext(ctx), mode, nsems, out set);
        }
    }

    /// <summary>Returns the limits for IPC_INFO.</summary>
    public SemInfo IPCInfo() => new()
    {
        SemMap = (uint)Linux.SEMMAP,
        SemMni = (uint)Linux.SEMMNI,
        SemMns = (uint)Linux.SEMMNS,
        SemMnu = (uint)Linux.SEMMNU,
        SemMsl = (uint)Linux.SEMMSL,
        SemOpm = (uint)Linux.SEMOPM,
        SemUme = (uint)Linux.SEMUME,
        SemUsz = (uint)Linux.SEMUSZ,
        SemVmx = (uint)Linux.SEMVMX,
        SemAem = (uint)Linux.SEMAEM,
    };

    /// <summary>Returns the limits and usage for SEM_INFO.</summary>
    public SemInfo SemInfo()
    {
        lock (Reg.Mu)
        {
            SemInfo info = IPCInfo();
            info.SemUsz = (uint)Reg.ObjectCount();
            info.SemAem = (uint)TotalSems();
            return info;
        }
    }

    /// <summary>Returns the highest index in use.</summary>
    public int HighestIndex()
    {
        lock (Reg.Mu)
        {
            int highest = 0;
            foreach (int index in _indexes.Keys)
            {
                if (index > highest)
                {
                    highest = index;
                }
            }
            return highest;
        }
    }

    /// <summary>Removes the set with id (IPC_RMID).</summary>
    public Errno Remove(int id, Credentials creds)
    {
        lock (Reg.Mu)
        {
            if (!FindIndexByID(id, out int index))
            {
                return Errno.EINVAL;
            }
            Errno err = Reg.Remove(id, creds);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _indexes.Remove(index);
            return Errno.NOERRNO;
        }
    }

    private Errno NewSetLocked(IContext ctx, int key, Credentials creator, FileMode mode, int nsems, out Set? set)
    {
        set = null;
        var s = new Set(this, new IpcObject(Reg.UserNS, key, creator, creator, mode), KtimePkg.NowFromContext(ctx), nsems);
        Errno err = Reg.Register(s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!FindFirstAvailableIndex(out int index))
        {
            return Errno.ENOSPC;
        }
        _indexes[index] = s.Obj.ID;
        set = s;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the set with id, or null.</summary>
    public Set? FindByID(int id)
    {
        lock (Reg.Mu)
        {
            return (Set?)Reg.FindByID(id);
        }
    }

    /// <summary>Returns the set at index, or null.</summary>
    public Set? FindByIndex(int index)
    {
        lock (Reg.Mu)
        {
            if (!_indexes.TryGetValue(index, out int id))
            {
                return null;
            }
            return (Set)Reg.FindByID(id)!;
        }
    }

    private bool FindIndexByID(int id, out int index)
    {
        foreach (KeyValuePair<int, int> kv in _indexes)
        {
            if (kv.Value == id)
            {
                index = kv.Key;
                return true;
            }
        }
        index = 0;
        return false;
    }

    private bool FindFirstAvailableIndex(out int index)
    {
        for (index = 0; index < SetsMax; index++)
        {
            if (!_indexes.ContainsKey(index))
            {
                return true;
            }
        }
        index = 0;
        return false;
    }

    private int TotalSems()
    {
        int total = 0;
        foreach (Ipc.IMechanism o in Reg.Objects)
        {
            total += ((Set)o).Size();
        }
        return total;
    }
}

/// <summary>A task waiting on a semaphore (Go semaphore.waiter).</summary>
internal sealed class SemWaiter : ILinked<SemWaiter>
{
    private Entry<SemWaiter> _entry;

    public ref Entry<SemWaiter> Entry => ref _entry;

    /// <summary>The operation the waiter wants to apply.</summary>
    public readonly short Value;

    /// <summary>Signalled when the waiter should retry (Go: a chan struct{} of capacity one).</summary>
    public readonly Notification Ch = new();

    public SemWaiter(short value) => Value = value;
}

/// <summary>A semaphore set (Go semaphore.Set).</summary>
public sealed partial class Set : Ipc.IMechanism
{
    private readonly Registry _registry;
    private readonly Lock _mu = new();
    internal readonly IpcObject Obj;
    private KTime _opTime;
    private KTime _changeTime;
    private readonly Sem[] _sems;
    private bool _dead;

    private struct Sem
    {
        public short Value;
        public List<SemWaiter, DefaultLinker<SemWaiter>> Waiters;
        public int Pid;

        public void WakeWaiters()
        {
            for (SemWaiter? w = Waiters.Front(); w is not null;)
            {
                if (Value + w.Value < 0)
                {
                    w = w.Entry.Next;
                    continue;
                }
                w.Ch.Notify();
                SemWaiter old = w;
                w = w.Entry.Next;
                Waiters.Remove(old);
            }
        }
    }

    internal Set(Registry registry, IpcObject obj, KTime changeTime, int nsems)
    {
        _registry = registry;
        Obj = obj;
        _changeTime = changeTime;
        _sems = new Sem[nsems];
    }

    /// <summary>The set's ID.</summary>
    public int ID() => Obj.ID;

    /// <inheritdoc/>
    public IpcObject Object() => Obj;

    /// <inheritdoc/>
    public void Lock() => _mu.Enter();

    /// <inheritdoc/>
    public void Unlock() => _mu.Exit();

    /// <summary>The number of semaphores in the set.</summary>
    public int Size() => _sems.Length;

    private bool ValidNum(int num) => num >= 0 && num < _sems.Length;

    /// <summary>Applies IPC_SET.</summary>
    public Errno Set_(IContext ctx, in SemidDS ds)
    {
        lock (_mu)
        {
            Errno err = Obj.Set(ctx, ds.SemPerm);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _changeTime = KtimePkg.NowFromContext(ctx);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns IPC_STAT data; needs read permission.</summary>
    public Errno GetStat(Credentials creds, out SemidDS ds) => SemStat(creds, AccessTypes.MayRead, out ds);

    /// <summary>Returns SEM_STAT_ANY data; needs no permission.</summary>
    public Errno GetStatAny(Credentials creds, out SemidDS ds) => SemStat(creds, 0, out ds);

    private Errno SemStat(Credentials creds, AccessTypes ats, out SemidDS ds)
    {
        lock (_mu)
        {
            ds = default;
            if (!Obj.CheckPermissions(creds, ats))
            {
                return Errno.EACCES;
            }
            ds.SemPerm = new IPCPerm
            {
                Key = (uint)Obj.Key,
                UID = creds.UserNamespace.MapFromKUID(Obj.OwnerUID).Value,
                GID = creds.UserNamespace.MapFromKGID(Obj.OwnerGID).Value,
                CUID = creds.UserNamespace.MapFromKUID(Obj.CreatorUID).Value,
                CGID = creds.UserNamespace.MapFromKGID(Obj.CreatorGID).Value,
                Mode = (ushort)Obj.Mode,
                Seq = 0,
            };
            ds.SemOTime = _opTime.TimeT();
            ds.SemCTime = _changeTime.TimeT();
            ds.SemNSems = (ulong)Size();
            return Errno.NOERRNO;
        }
    }

    /// <summary>Sets semaphore num to val (SETVAL).</summary>
    public Errno SetVal(IContext ctx, int num, short val, Credentials creds, int pid)
    {
        if (val < 0 || val > Registry.MaxValue)
        {
            return Errno.ERANGE;
        }
        lock (_mu)
        {
            if (!Obj.CheckPermissions(creds, AccessTypes.MayWrite))
            {
                return Errno.EACCES;
            }
            if (!ValidNum(num))
            {
                return Errno.ERANGE;
            }
            ref Sem sem = ref _sems[num];
            sem.Value = val;
            sem.Pid = pid;
            _changeTime = KtimePkg.NowFromContext(ctx);
            sem.WakeWaiters();
            return Errno.NOERRNO;
        }
    }

    /// <summary>Sets every semaphore (SETALL). vals must have Size() entries.</summary>
    public Errno SetValAll(IContext ctx, ReadOnlySpan<ushort> vals, Credentials creds, int pid)
    {
        if (vals.Length != Size())
        {
            throw new InvalidOperationException($"vals length ({vals.Length}) different that Set.Size() ({Size()})");
        }
        foreach (ushort val in vals)
        {
            if (val > Registry.MaxValue)
            {
                return Errno.ERANGE;
            }
        }
        lock (_mu)
        {
            if (!Obj.CheckPermissions(creds, AccessTypes.MayWrite))
            {
                return Errno.EACCES;
            }
            for (int i = 0; i < vals.Length; i++)
            {
                ref Sem sem = ref _sems[i];
                sem.Value = (short)vals[i];
                sem.Pid = pid;
                sem.WakeWaiters();
            }
            _changeTime = KtimePkg.NowFromContext(ctx);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the value of semaphore num (GETVAL).</summary>
    public Errno GetVal(int num, Credentials creds, out short val)
    {
        lock (_mu)
        {
            val = 0;
            if (!Obj.CheckPermissions(creds, AccessTypes.MayRead))
            {
                return Errno.EACCES;
            }
            if (!ValidNum(num))
            {
                return Errno.ERANGE;
            }
            val = _sems[num].Value;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns every value (GETALL).</summary>
    public Errno GetValAll(Credentials creds, out ushort[]? vals)
    {
        lock (_mu)
        {
            vals = null;
            if (!Obj.CheckPermissions(creds, AccessTypes.MayRead))
            {
                return Errno.EACCES;
            }
            vals = new ushort[_sems.Length];
            for (int i = 0; i < _sems.Length; i++)
            {
                vals[i] = (ushort)_sems[i].Value;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the PID of the last operation on semaphore num (GETPID).</summary>
    public Errno GetPID(int num, Credentials creds, out int pid)
    {
        lock (_mu)
        {
            pid = 0;
            if (!Obj.CheckPermissions(creds, AccessTypes.MayRead))
            {
                return Errno.EACCES;
            }
            if (!ValidNum(num))
            {
                return Errno.ERANGE;
            }
            pid = _sems[num].Pid;
            return Errno.NOERRNO;
        }
    }

    private Errno CountWaiters(int num, Credentials creds, bool zero, out ushort cnt)
    {
        lock (_mu)
        {
            cnt = 0;
            if (!Obj.CheckPermissions(creds, AccessTypes.MayRead))
            {
                return Errno.EACCES;
            }
            if (!ValidNum(num))
            {
                return Errno.ERANGE;
            }
            for (SemWaiter? w = _sems[num].Waiters.Front(); w is not null; w = w.Entry.Next)
            {
                if (zero ? w.Value == 0 : w.Value < 0)
                {
                    cnt++;
                }
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Counts waiters for zero on semaphore num (GETZCNT).</summary>
    public Errno CountZeroWaiters(int num, Credentials creds, out ushort cnt) => CountWaiters(num, creds, true, out cnt);

    /// <summary>Counts waiters to decrement semaphore num (GETNCNT).</summary>
    public Errno CountNegativeWaiters(int num, Credentials creds, out ushort cnt) => CountWaiters(num, creds, false, out cnt);

    /// <summary>
    /// Runs ops atomically (semop). When an operation must wait, returns a
    /// notification to wait on and the semaphore it waits for; the caller
    /// retries after it fires and calls <see cref="AbortWait"/> if it gives up.
    /// </summary>
    public Errno ExecuteOps(IContext ctx, ReadOnlySpan<Sembuf> ops, Credentials creds, int pid, out Notification? ch, out int num)
    {
        lock (_mu)
        {
            ch = null;
            num = 0;
            if (_dead)
            {
                return Errno.EIDRM;
            }
            bool readOnly = true;
            foreach (Sembuf op in ops)
            {
                if (!ValidNum(op.SemNum))
                {
                    return Errno.EFBIG;
                }
                if (op.SemOp != 0)
                {
                    readOnly = false;
                }
            }
            AccessTypes ats = readOnly ? AccessTypes.MayRead : AccessTypes.MayWrite;
            if (!Obj.CheckPermissions(creds, ats))
            {
                return Errno.EACCES;
            }
            return ExecuteOpsLocked(ctx, ops, pid, out ch, out num);
        }
    }

    private Errno ExecuteOpsLocked(IContext ctx, ReadOnlySpan<Sembuf> ops, int pid, out Notification? ch, out int num)
    {
        ch = null;
        num = 0;
        Span<short> tmpVals = _sems.Length <= 64 ? stackalloc short[_sems.Length] : new short[_sems.Length];
        for (int i = 0; i < _sems.Length; i++)
        {
            tmpVals[i] = _sems[i].Value;
        }

        foreach (Sembuf op in ops)
        {
            if (op.SemOp == 0)
            {
                if (tmpVals[op.SemNum] != 0)
                {
                    return Wait(op, out ch, out num);
                }
            }
            else
            {
                if (op.SemOp < 0)
                {
                    if (tmpVals[op.SemNum] + op.SemOp < 0)
                    {
                        return Wait(op, out ch, out num);
                    }
                }
                else if (tmpVals[op.SemNum] > Registry.MaxValue - op.SemOp)
                {
                    return Errno.ERANGE;
                }
                tmpVals[op.SemNum] += op.SemOp;
            }
        }

        foreach (Sembuf op in ops)
        {
            ref Sem sem = ref _sems[op.SemNum];
            sem.Value = tmpVals[op.SemNum];
            sem.Pid = pid;
        }
        for (int i = 0; i < _sems.Length; i++)
        {
            _sems[i].WakeWaiters();
        }
        _opTime = KtimePkg.NowFromContext(ctx);
        return Errno.NOERRNO;
    }

    private Errno Wait(Sembuf op, out Notification? ch, out int num)
    {
        if ((op.SemFlg & Linux.IPC_NOWAIT) != 0)
        {
            ch = null;
            num = 0;
            return Errno.EAGAIN;
        }
        var w = new SemWaiter(op.SemOp);
        _sems[op.SemNum].Waiters.PushBack(w);
        ch = w.Ch;
        num = op.SemNum;
        return Errno.NOERRNO;
    }

    /// <summary>Removes the waiter that owns ch from semaphore num.</summary>
    public void AbortWait(int num, Notification ch)
    {
        lock (_mu)
        {
            ref Sem sem = ref _sems[num];
            for (SemWaiter? w = sem.Waiters.Front(); w is not null; w = w.Entry.Next)
            {
                if (w.Ch == ch)
                {
                    sem.Waiters.Remove(w);
                    return;
                }
            }
        }
    }

    /// <inheritdoc/>
    public void Destroy()
    {
        _dead = true;
        for (int i = 0; i < _sems.Length; i++)
        {
            // Go ranges over a copy of each sem, then resets the copy's list.
            for (SemWaiter? w = _sems[i].Waiters.Front(); w is not null; w = w.Entry.Next)
            {
                w.Ch.Notify();
            }
        }
    }
}
