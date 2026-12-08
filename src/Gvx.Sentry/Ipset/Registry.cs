// Port of pkg/ipset/registry.go, kadt.go (Test, Add, Del), dump.go, and
// stack.go: the table of sets, the kernel interface, listings, and the
// per-stack registry.

using System.Runtime.CompilerServices;
using Gvx.Sync;
using NetStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Ipset;

/// <summary>The module parameters of ip_set (ipset.Module).</summary>
public sealed class Module
{
    private int _maxSets = Ipset.DefaultMaxSets;

    /// <summary>Returns the parameters with the defaults of Linux (NewModule).</summary>
    public static Module NewModule() => new();

    /// <summary>The parameter max_sets (MaxSets).</summary>
    public int MaxSets() => Volatile.Read(ref _maxSets);

    /// <summary>Sets max_sets; negative values store zero (SetMaxSets).</summary>
    public void SetMaxSets(int n) => Volatile.Write(ref _maxSets, Math.Max(n, 0));
}

/// <summary>An owner that keeps extension values (ipset.extensionOwner).</summary>
public interface IExtensionOwner
{
    object LoadOrStoreExtensionState(string key, Func<object> init);
}

/// <summary>The sets of one network namespace (ipset.Registry).</summary>
public sealed class Registry
{
    private const string StackRegistryKey = "ipset.registry";
    private const string KernelModuleKey = "ipset.module";

    private readonly Func<long>? _clock;
    private NetStack? _stk;
    private RWMutex _mu;
    private Set?[] _sets;

    private Registry(Func<long>? clock, int maxSets)
    {
        _clock = clock;
        _sets = new Set?[maxSets];
    }

    /// <summary>Returns a registry with maxSets slots; clock returns a monotonic time in nanoseconds (NewRegistry).</summary>
    public static Registry NewRegistry(int maxSets, Func<long>? clock)
    {
        if (maxSets <= 0)
        {
            maxSets = Ipset.DefaultMaxSets;
        }
        maxSets = Math.Min(maxSets, Ipset.InvalidID - 1);
        if (clock is null)
        {
            long start = System.Diagnostics.Stopwatch.GetTimestamp();
            clock = () => (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalNanoseconds + Ipset.Second;
        }
        return new Registry(clock, maxSets);
    }

    internal long Now()
    {
        // Go falls back to the time saved at checkpoint; checkpoints are not ported.
        return _clock is not null ? _clock() : Ipset.Second;
    }

    private (ushort Id, Set? Set) Find(string name)
    {
        for (int i = 0; i < _sets.Length; i++)
        {
            Set? s = _sets[i];
            if (s is not null && s.NameValue == name)
            {
                return ((ushort)i, s);
            }
        }
        return (Ipset.InvalidID, null);
    }

    /// <summary>Creates a set (Create, ip_set_create).</summary>
    public IpsetError? Create(CreateParams p)
    {
        Set? s = Set.NewSet(this, p, out int ret);
        if (ret != 0)
        {
            return Ipset.ErrCode(ret);
        }
        _mu.Lock();
        int free = -1;
        Set? clash = null;
        for (int i = 0; i < _sets.Length; i++)
        {
            Set? o = _sets[i];
            if (o is null)
            {
                if (free < 0)
                {
                    free = i;
                }
            }
            else if (o.NameValue == p.Name)
            {
                clash = o;
            }
            if (clash is not null)
            {
                break;
            }
        }
        if (clash is not null)
        {
            _mu.Unlock();
            return p.Exist && clash.SameSet(s!) ? null : new IpsetError(Ipset.ErrnoEEXIST);
        }
        if (free < 0)
        {
            ushort next = (ushort)(_sets.Length + Ipset.SetIncrement);
            if (next < (ushort)_sets.Length || next == Ipset.InvalidID)
            {
                _mu.Unlock();
                return new IpsetError(Ipset.ErrMaxSets);
            }
            var grown = new Set?[next];
            Array.Copy(_sets, grown, _sets.Length);
            free = _sets.Length;
            _sets = grown;
        }
        _sets[free] = s;
        _mu.Unlock();
        return null;
    }

    /// <summary>Destroys a set or every set (Destroy).</summary>
    public IpsetError? Destroy(string name, bool all, bool exist)
    {
        _mu.Lock();
        var doomed = new List<Set>();
        if (all)
        {
            foreach (Set? s in _sets)
            {
                if (s is not null && (s.Ref != 0 || s.RefNetlink != 0))
                {
                    _mu.Unlock();
                    return new IpsetError(Ipset.ErrBusy);
                }
            }
            for (int i = 0; i < _sets.Length; i++)
            {
                if (_sets[i] is { } s)
                {
                    doomed.Add(s);
                    _sets[i] = null;
                }
            }
        }
        else
        {
            (ushort id, Set? s) = Find(name);
            if (s is null)
            {
                _mu.Unlock();
                return exist ? null : new IpsetError(Ipset.ErrnoENOENT);
            }
            if (s.Ref != 0 || s.RefNetlink != 0)
            {
                _mu.Unlock();
                return new IpsetError(Ipset.ErrBusy);
            }
            doomed.Add(s);
            _sets[id] = null;
        }
        _mu.Unlock();
        foreach (Set s in doomed)
        {
            s.Flush();
        }
        return null;
    }

    /// <summary>Removes the elements of a set or of every set (Flush).</summary>
    public IpsetError? Flush(string name, bool all)
    {
        _mu.RLock();
        var targets = new List<Set>();
        if (all)
        {
            foreach (Set? s in _sets)
            {
                if (s is not null)
                {
                    targets.Add(s);
                }
            }
        }
        else
        {
            (_, Set? s) = Find(name);
            if (s is null)
            {
                _mu.RUnlock();
                return new IpsetError(Ipset.ErrnoENOENT);
            }
            targets.Add(s);
        }
        _mu.RUnlock();
        foreach (Set s in targets)
        {
            s.Flush();
        }
        return null;
    }

    /// <summary>Renames a set (Rename).</summary>
    public IpsetError? Rename(string from, string to)
    {
        _mu.Lock();
        try
        {
            (_, Set? s) = Find(from);
            if (s is null)
            {
                return new IpsetError(Ipset.ErrnoENOENT);
            }
            if (s.Ref != 0 || s.RefNetlink != 0)
            {
                return new IpsetError(Ipset.ErrReferenced);
            }
            if (Find(to).Set is not null)
            {
                return new IpsetError(Ipset.ErrExistSetname2);
            }
            s.NameValue = to;
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Exchanges two sets with their names and references (Swap).</summary>
    public IpsetError? Swap(string a, string b)
    {
        _mu.Lock();
        try
        {
            (ushort fromID, Set? from) = Find(a);
            if (from is null)
            {
                return new IpsetError(Ipset.ErrnoENOENT);
            }
            (ushort toID, Set? to) = Find(b);
            if (to is null)
            {
                return new IpsetError(Ipset.ErrExistSetname2);
            }
            if (from.Spec.Features != to.Spec.Features || from.Family != to.Family)
            {
                return new IpsetError(Ipset.ErrTypeMismatch);
            }
            if (from.RefNetlink != 0 || to.RefNetlink != 0)
            {
                return new IpsetError(Ipset.ErrnoEBUSY);
            }
            (from.NameValue, to.NameValue) = (to.NameValue, from.NameValue);
            (from.Ref, to.Ref) = (to.Ref, from.Ref);
            (_sets[fromID], _sets[toID]) = (to, from);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>The index and family of the set (Lookup).</summary>
    public bool Lookup(string name, out ushort id, out byte family)
    {
        _mu.RLock();
        try
        {
            (id, Set? s) = Find(name);
            family = s?.Family ?? 0;
            return s is not null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The identity of the set (Info).</summary>
    public IpsetError? Info(string name, out SetInfo info)
    {
        _mu.RLock();
        try
        {
            (ushort id, Set? s) = Find(name);
            info = s?.Info(id) ?? default;
            return s is null ? new IpsetError(Ipset.ErrnoENOENT) : null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The name of the set at the index (NameByIndex).</summary>
    public bool NameByIndex(ushort id, out string name)
    {
        _mu.RLock();
        try
        {
            Set? s = id < _sets.Length ? _sets[id] : null;
            name = s?.NameValue ?? "";
            return s is not null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The size of the table of sets (Len).</summary>
    public int Len()
    {
        _mu.RLock();
        int n = _sets.Length;
        _mu.RUnlock();
        return n;
    }

    private Set? SetByID(ushort id)
    {
        _mu.RLock();
        Set? s = id < _sets.Length ? _sets[id] : null;
        _mu.RUnlock();
        return s;
    }

    internal (ushort Id, Set? Set) GetByName(string name)
    {
        _mu.Lock();
        try
        {
            (ushort id, Set? s) = Find(name);
            if (s is not null)
            {
                s.Ref++;
            }
            return (id, s);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    internal void Put(ushort id)
    {
        _mu.Lock();
        if (id < _sets.Length && _sets[id] is { Ref: > 0 } s)
        {
            s.Ref--;
        }
        _mu.Unlock();
    }

    /// <summary>Counts a reference for a rule that names the set (GetRef, ip_set_nfnl_get_byindex).</summary>
    public bool GetRef(ushort id)
    {
        _mu.Lock();
        try
        {
            if (id >= _sets.Length || _sets[id] is null)
            {
                return false;
            }
            _sets[id]!.Ref++;
            return true;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Drops a reference that GetRef took (PutRef).</summary>
    public void PutRef(ushort id) => Put(id);

    /// <summary>Runs a request operation on the set (Uadt).</summary>
    public int Uadt(string name, Adt adt, in Element e, uint flags)
    {
        _mu.RLock();
        (_, Set? s) = Find(name);
        _mu.RUnlock();
        return s is null ? -Ipset.ErrnoENOENT : s.Uadt(adt, e, flags);
    }

    /// <summary>The family of the set (Family).</summary>
    public bool Family(string name, out byte family)
    {
        _mu.RLock();
        (_, Set? s) = Find(name);
        _mu.RUnlock();
        family = s?.Family ?? 0;
        return s is not null;
    }

    /// <summary>Tests the packet against the set; positive for a match (Test, ip_set_test).</summary>
    public int Test(ushort id, in Packet pkt, ref KOpt o)
    {
        Set? s = SetByID(id);
        if (s is null || !s.Usable(pkt, o))
        {
            return 0;
        }
        int ret = s.Kadt(Adt.AdtTest, pkt, ref o);
        if ((o.CmdFlags & Ipset.FlagReturnNomatch) != 0 && (s.Spec.Features & TypeSpec.FeatureNomatch) != 0 &&
            (ret > 0 || ret == -Ipset.ErrnoENOTEMPTY))
        {
            ret = -ret;
        }
        return Math.Max(ret, 0);
    }

    /// <summary>Adds the element of the packet (Add, ip_set_add).</summary>
    public int Add(ushort id, in Packet pkt, ref KOpt o)
    {
        Set? s = SetByID(id);
        return s is null || !s.Usable(pkt, o) ? -Ipset.ErrTypeMismatch : s.Kadt(Adt.AdtAdd, pkt, ref o);
    }

    /// <summary>Removes the element of the packet (Del, ip_set_del).</summary>
    public int Del(ushort id, in Packet pkt, ref KOpt o)
    {
        Set? s = SetByID(id);
        return s is null || !s.Usable(pkt, o) ? -Ipset.ErrTypeMismatch : s.Kadt(Adt.AdtDel, pkt, ref o);
    }

    /// <summary>Starts a listing of one set or of every set (NewDump).</summary>
    public IpsetError? NewDump(string name, bool one, out Dump? dump)
    {
        dump = null;
        var d = new Dump(this, one);
        if (one)
        {
            _mu.RLock();
            (ushort id, Set? s) = Find(name);
            _mu.RUnlock();
            if (s is null)
            {
                return new IpsetError(Ipset.ErrnoENOENT);
            }
            d.OneID = id;
        }
        dump = d;
        return null;
    }

    internal void LockWrite() => _mu.Lock();

    internal void UnlockWrite() => _mu.Unlock();

    internal int SetCount => _sets.Length;

    internal Set? SetAt(int id) => id < _sets.Length ? _sets[id] : null;

    /// <summary>The sets of the stack, made at the first call (ForStack).</summary>
    public static Registry ForStack(NetStack? stk, Module? mod)
    {
        if (stk is null)
        {
            return NewRegistry(mod?.MaxSets() ?? Ipset.DefaultMaxSets, null);
        }
        return (Registry)stk.LoadOrStoreExtensionState(StackRegistryKey, () =>
        {
            int maxSets = mod?.MaxSets() ?? Ipset.DefaultMaxSets;
            Gvx.Tcpip.IClock clock = stk.Clock();
            Gvx.Tcpip.MonotonicTime epoch = clock.NowMonotonic();
            Registry r = NewRegistry(maxSets, () => clock.NowMonotonic().Sub(epoch).Nanoseconds() + Ipset.Second);
            r._stk = stk;
            return r;
        });
    }

    /// <summary>The sets of the stack, or null when it never had one (ExistingForStack).</summary>
    public static Registry? ExistingForStack(NetStack? stk) =>
        stk is not null && stk.ExtensionState(StackRegistryKey, out object? v) ? (Registry)v! : null;

    private static readonly ConditionalWeakTable<object, Module> s_fallbackModules = [];

    /// <summary>The module parameters of the owner, made at the first call (ModuleFor).</summary>
    public static Module ModuleFor(object? owner)
    {
        if (owner is null)
        {
            return Module.NewModule();
        }
        if (owner is IExtensionOwner ext)
        {
            return (Module)ext.LoadOrStoreExtensionState(KernelModuleKey, () => Module.NewModule());
        }
        return s_fallbackModules.GetValue(owner, _ => Module.NewModule());
    }
}

/// <summary>Reads the elements of one set in order (ipset.Cursor).</summary>
public sealed class Cursor
{
    private readonly Set _set;
    private int _pos;
    private readonly int _end;
    private int _next;
    private bool _open;

    internal Cursor(Set s)
    {
        _set = s;
        _open = true;
        lock (s.Mu)
        {
            if (s.Spec.Kind == Kind.ListSet)
            {
                _end = s.List.Count;
            }
            else
            {
                _end = s.Store.Count;
                s.Store.Listings++;
            }
        }
    }

    /// <summary>The element at the position; false at the end (Peek).</summary>
    public bool Peek(out Element e)
    {
        Set s = _set;
        lock (s.Mu)
        {
            long now = s.Now();
            if (s.Spec.Kind == Kind.ListSet)
            {
                for (int i = _pos; i < Math.Min(_end, s.List.Count); i++)
                {
                    Member m = s.List[i];
                    if (s.Expired(m.Ext, now))
                    {
                        continue;
                    }
                    _next = i + 1;
                    e = s.ListElement(m, now);
                    return true;
                }
                e = default;
                return false;
            }
            for (int i = _pos; i < Math.Min(_end, s.Store.Count); i++)
            {
                ref Entry en = ref s.Store[i];
                if (!en.Live || s.Expired(en.Ext, now))
                {
                    continue;
                }
                _next = i + 1;
                e = s.Spec.Kind == Kind.BitmapPort ? s.BitmapElement(ref en, now) : s.HashElement(ref en, now);
                return true;
            }
            e = default;
            return false;
        }
    }

    /// <summary>Moves past the element that Peek returned (Advance).</summary>
    public void Advance() => _pos = _next;

    /// <summary>Ends the listing (Close).</summary>
    public void Close()
    {
        if (!_open)
        {
            return;
        }
        _open = false;
        Set s = _set;
        if (s.Spec.Kind == Kind.ListSet)
        {
            return;
        }
        lock (s.Mu)
        {
            s.Store.Listings--;
            if (s.Store.Listings == 0)
            {
                s.Store.Compact();
            }
        }
    }
}

/// <summary>Lists the sets in the order of Linux, list:set sets last (ipset.Dump).</summary>
public sealed class Dump
{
    private readonly Registry _reg;
    private readonly bool _one;
    internal ushort OneID;
    private bool _last;
    private int _index;
    private bool _done;
    private Set? _cur;
    private Cursor? _cursor;

    internal Dump(Registry reg, bool one)
    {
        _reg = reg;
        _one = one;
    }

    /// <summary>Pins the next set and returns its identity and header; false after the last (Next).</summary>
    public IpsetError? Next(out SetInfo info, out Head head, out bool ok)
    {
        if (_cur is not null)
        {
            Release();
        }
        info = default;
        head = default;
        ok = false;
        Registry r = _reg;
        r.LockWrite();
        while (!_done)
        {
            if (_one)
            {
                _done = true;
                Set? s = r.SetAt(OneID);
                if (s is null)
                {
                    r.UnlockWrite();
                    return new IpsetError(Ipset.ErrnoENOENT);
                }
                (info, head) = Pin(s, OneID);
                ok = true;
                return null;
            }
            if (_index >= r.SetCount)
            {
                if (_last)
                {
                    _done = true;
                    break;
                }
                _last = true;
                _index = 0;
                continue;
            }
            int i = _index++;
            Set? set = r.SetAt(i);
            if (set is null || ((set.Spec.Features & TypeSpec.FeatureDumpLast) != 0) != _last)
            {
                continue;
            }
            (info, head) = Pin(set, (ushort)i);
            ok = true;
            return null;
        }
        r.UnlockWrite();
        return null;
    }

    private (SetInfo, Head) Pin(Set s, ushort id)
    {
        s.RefNetlink++;
        int references = s.Ref;
        SetInfo info = s.Info(id);
        _reg.UnlockWrite();
        _cur = s;
        Head head = s.HeadOf(references);
        _cursor = new Cursor(s);
        return (info, head);
    }

    /// <summary>The cursor over the elements of the set that Next returned (Cursor).</summary>
    public Cursor? Cursor() => _cursor;

    /// <summary>Unpins the set that Next returned (Release).</summary>
    public void Release()
    {
        if (_cur is null)
        {
            return;
        }
        _cursor!.Close();
        _reg.LockWrite();
        if (_cur.RefNetlink > 0)
        {
            _cur.RefNetlink--;
        }
        _reg.UnlockWrite();
        _cur = null;
        _cursor = null;
    }

    /// <summary>Ends the listing (Close).</summary>
    public void Close()
    {
        Release();
        _done = true;
    }
}
