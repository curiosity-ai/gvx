// Port of pkg/sentry/kernel/auth/user_namespace.go, id_map.go,
// id_map_functions.go, id_map_range.go, and id_map_set.go. The ID map set is
// Gvx.Segment.SegmentSet instantiated with IdMapFunctions.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Segment;
using AtomicInt32 = Gvx.AtomicBitops.Int32;

namespace Gvx.Sentry.Kernel.Auth;

/// <summary>The segment set parameters of an ID map (Go: idMapFunctions).</summary>
public readonly struct IdMapFunctions : ISetFunctions<uint, uint>
{
    public static uint MinKey => 0;

    public static uint MaxKey => Auth.NoID;

    public static void ClearValue(ref uint value) => value = 0;

    public static bool Merge(Range<uint> r1, uint val1, Range<uint> r2, uint val2, out uint merged)
    {
        // Mapped ranges merge only when the parent IDs are contiguous too.
        if (val1 + r1.Length() != val2)
        {
            merged = 0;
            return false;
        }
        merged = val1;
        return true;
    }

    public static void Split(Range<uint> r, uint val, uint split, out uint val1, out uint val2)
    {
        val1 = val;
        val2 = val + (split - r.Start);
    }
}

/// <summary>One line of /proc/[pid]/uid_map or gid_map (Go: auth.IDMapEntry).</summary>
public readonly record struct IDMapEntry(uint FirstID, uint FirstParentID, uint Length);

/// <summary>A Linux user namespace (Go: auth.UserNamespace).</summary>
public sealed partial class UserNamespace
{
    private const int MaxUserNamespaceDepth = 32;
    private const int DefaultMaxUserNamespaces = int.MaxValue;

    private readonly UserNamespace? _parent;
    private readonly KUID _owner;

    /// <summary>The keys owned by this namespace.</summary>
    public readonly KeySet Keys = new();

    private AtomicInt32 _maxUserNamespaces;
    private AtomicInt32 _numUserNamespaces;

    private readonly Lock _mu = new();

    // The maps translate between IDs in this namespace and its parent.
    private readonly SegmentSet<uint, uint, IdMapFunctions> _uidMapFromParent = new();
    private readonly SegmentSet<uint, uint, IdMapFunctions> _uidMapToParent = new();
    private readonly SegmentSet<uint, uint, IdMapFunctions> _gidMapFromParent = new();
    private readonly SegmentSet<uint, uint, IdMapFunctions> _gidMapToParent = new();

    private readonly bool _parentHadSetfcap;
    private bool _setgroupsAllowed;
    private ITryRefCounter? _inode;

    private UserNamespace(UserNamespace? parent, KUID owner, bool parentHadSetfcap, bool setgroupsAllowed)
    {
        _parent = parent;
        _owner = owner;
        _parentHadSetfcap = parentHadSetfcap;
        _setgroupsAllowed = setgroupsAllowed;
        _maxUserNamespaces.Store(DefaultMaxUserNamespaces);
    }

    /// <summary>The parent namespace, or null for a root namespace.</summary>
    public UserNamespace? Parent => _parent;

    /// <summary>The KUID of the namespace's creator.</summary>
    public KUID Owner => _owner;

    /// <summary>Returns a new root namespace that maps every ID to itself.</summary>
    public static UserNamespace NewRootUserNamespace()
    {
        var ns = new UserNamespace(null, default, false, true);
        foreach (SegmentSet<uint, uint, IdMapFunctions> m in (ReadOnlySpan<SegmentSet<uint, uint, IdMapFunctions>>)
            [ns._uidMapFromParent, ns._uidMapToParent, ns._gidMapFromParent, ns._gidMapToParent])
        {
            m.InsertRange(new Range<uint>(0, uint.MaxValue), 0);
        }
        return ns;
    }

    /// <summary>Returns the root of this namespace's tree.</summary>
    public UserNamespace Root()
    {
        UserNamespace ns = this;
        while (ns._parent is not null)
        {
            ns = ns._parent;
        }
        return ns;
    }

    /// <summary>Returns the closest ancestor (or this) in which kuid and kgid are both mapped, or the root.</summary>
    public UserNamespace AncestorPrivilegedWrtIDs(KUID kuid, KGID kgid)
    {
        UserNamespace ns = this;
        while (ns._parent is not null && (!kuid.In(ns).Ok() || !kgid.In(ns).Ok()))
        {
            ns = ns._parent;
        }
        return ns;
    }

    /// <summary>Returns "user" (the nsfs type).</summary>
    public string Type() => "user";

    /// <summary>Releases this namespace's charge on its ancestors.</summary>
    public void Destroy(IContext ctx) => Uncharge(_parent, null);

    public int MaxUserNamespaces() => _maxUserNamespaces.Load();

    public void SetMaxUserNamespaces(int max) => _maxUserNamespaces.Store(max);

    /// <summary>Returns this namespace (the nsfs interface).</summary>
    public UserNamespace UserNamespaceOf() => this;

    public void SetInode(ITryRefCounter inode)
    {
        lock (_mu)
        {
            _inode = inode;
        }
    }

    public void IncRef()
    {
        lock (_mu)
        {
            _inode?.IncRef();
        }
    }

    public ITryRefCounter? TryGetInode()
    {
        lock (_mu)
        {
            if (_inode is null || !_inode.TryIncRef())
            {
                return null;
            }
            return _inode;
        }
    }

    public void DecRef(IContext ctx)
    {
        lock (_mu)
        {
            _inode?.DecRef(ctx);
        }
    }

    private int Depth()
    {
        int i = 0;
        for (UserNamespace? ns = this; ns is not null; ns = ns._parent)
        {
            i++;
        }
        return i;
    }

    /// <summary>Creates a child namespace owned by c (Go: Credentials.NewChildUserNamespace).</summary>
    internal static Errno NewChild(Credentials c, out UserNamespace? child)
    {
        child = null;
        UserNamespace parent = c.UserNamespace;
        if (parent.Depth() >= MaxUserNamespaceDepth)
        {
            return Errno.EUSERS;
        }
        // "EPERM: The caller's effective user or group ID is not mapped in the parent namespace."
        if (!c.EffectiveKUID.In(parent).Ok() || !c.EffectiveKGID.In(parent).Ok())
        {
            return Errno.EPERM;
        }
        bool parentSetgroupsAllowed;
        lock (parent._mu)
        {
            parentSetgroupsAllowed = parent._setgroupsAllowed;
        }
        Errno err = parent.ChargeChild();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        child = new UserNamespace(parent, c.EffectiveKUID, c.HasSelfCapability(Linux.CAP_SETFCAP), parentSetgroupsAllowed);
        return Errno.NOERRNO;
    }

    private Errno ChargeChild()
    {
        for (UserNamespace? cur = this; cur is not null; cur = cur._parent)
        {
            if (!cur.TryCharge())
            {
                Uncharge(this, cur);
                return Errno.ENOSPC;
            }
        }
        return Errno.NOERRNO;
    }

    private bool TryCharge()
    {
        while (true)
        {
            int n = _numUserNamespaces.Load();
            if (n >= _maxUserNamespaces.Load())
            {
                return false;
            }
            if (_numUserNamespaces.CompareAndSwap(n, n + 1))
            {
                return true;
            }
        }
    }

    private static void Uncharge(UserNamespace? from, UserNamespace? end)
    {
        for (UserNamespace? cur = from; cur != end; cur = cur!._parent)
        {
            cur!._numUserNamespaces.Add(-1);
        }
    }

    /// <summary>Reports whether setgroups(2) is allowed in this namespace.</summary>
    public bool SetgroupsAllowed()
    {
        lock (_mu)
        {
            return _setgroupsAllowed;
        }
    }

    /// <summary>Reports whether a GID map is set and setgroups(2) is allowed.</summary>
    public bool MaySetgroups()
    {
        lock (_mu)
        {
            return !_gidMapFromParent.IsEmpty() && _setgroupsAllowed;
        }
    }

    /// <summary>Writes /proc/[pid]/setgroups.</summary>
    public Errno SetSetgroupsAllowed(IContext ctx, bool allow)
    {
        Credentials c = Auth.CredentialsFromContext(ctx);
        if (!c.HasCapabilityIn(Linux.CAP_SYS_ADMIN, this))
        {
            return Errno.EPERM;
        }
        lock (_mu)
        {
            if (allow)
            {
                // Writing "allow" after "deny" is not permitted.
                return _setgroupsAllowed ? Errno.NOERRNO : Errno.EPERM;
            }
            // "deny" is not permitted once a GID map is set.
            if (!_gidMapFromParent.IsEmpty())
            {
                return Errno.EPERM;
            }
            _setgroupsAllowed = false;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Translates kuid to a UID in this namespace, or NoID.</summary>
    public UID MapFromKUID(KUID kuid) =>
        _parent is null ? new UID(kuid.Value) : new UID(MapID(_uidMapFromParent, _parent.MapFromKUID(kuid).Value));

    /// <summary>Translates kgid to a GID in this namespace, or NoID.</summary>
    public GID MapFromKGID(KGID kgid) =>
        _parent is null ? new GID(kgid.Value) : new GID(MapID(_gidMapFromParent, _parent.MapFromKGID(kgid).Value));

    /// <summary>Translates uid in this namespace to a KUID, or NoID.</summary>
    public KUID MapToKUID(UID uid) =>
        _parent is null ? new KUID(uid.Value) : _parent.MapToKUID(new UID(MapID(_uidMapToParent, uid.Value)));

    /// <summary>Translates gid in this namespace to a KGID, or NoID.</summary>
    public KGID MapToKGID(GID gid) =>
        _parent is null ? new KGID(gid.Value) : _parent.MapToKGID(new GID(MapID(_gidMapToParent, gid.Value)));

    private uint MapID(SegmentSet<uint, uint, IdMapFunctions> m, uint id)
    {
        if (id == Auth.NoID)
        {
            return Auth.NoID;
        }
        lock (_mu)
        {
            SegmentSet<uint, uint, IdMapFunctions>.Iterator it = m.FindSegment(id);
            return it.Ok ? it.Value + (id - it.Start) : Auth.NoID;
        }
    }

    private bool AllIDsMapped(SegmentSet<uint, uint, IdMapFunctions> m, uint start, uint end)
    {
        lock (_mu)
        {
            return m.SpanRange(new Range<uint>(start, end)) == end - start;
        }
    }

    /// <summary>Writes /proc/[pid]/uid_map (kernel/user_namespace.c:map_write).</summary>
    public Errno SetUIDMap(IContext ctx, ReadOnlySpan<IDMapEntry> entries)
    {
        if (_parent is null)
        {
            return Errno.EPERM;
        }
        Credentials c = Auth.CredentialsFromContext(ctx);
        bool hasParentCap = c.HasCapabilityIn(Linux.CAP_SETUID, _parent);
        bool isSingleIDEntry = entries.Length == 1 && entries[0].Length == 1;
        var parentKUID = new KUID(Auth.NoID);
        if (!hasParentCap && isSingleIDEntry)
        {
            parentKUID = _parent.MapToKUID(new UID(entries[0].FirstParentID));
        }
        lock (_mu)
        {
            // "Only one write ... is permitted."
            if (!_uidMapFromParent.IsEmpty())
            {
                return Errno.EPERM;
            }
            if (entries.Length == 0)
            {
                return Errno.EINVAL;
            }
            if (!c.HasCapabilityIn(Linux.CAP_SETUID, this))
            {
                return Errno.EPERM;
            }
            if (c.UserNamespace != this && c.UserNamespace != _parent)
            {
                return Errno.EPERM;
            }
            if (!hasParentCap)
            {
                if (!isSingleIDEntry || parentKUID != c.EffectiveKUID)
                {
                    return Errno.EPERM;
                }
                if (c.EffectiveKUID != _owner)
                {
                    return Errno.EPERM;
                }
            }
            if (!VerifyRootUserMapping(c, entries))
            {
                return Errno.EPERM;
            }
            Errno err = TrySetMap(entries, _parent._uidMapToParent, _uidMapFromParent, _uidMapToParent);
            if (err != Errno.NOERRNO)
            {
                _uidMapFromParent.RemoveAll();
                _uidMapToParent.RemoveAll();
            }
            return err;
        }
    }

    private bool VerifyRootUserMapping(Credentials c, ReadOnlySpan<IDMapEntry> entries)
    {
        bool foundRoot = false;
        foreach (IDMapEntry e in entries)
        {
            if (e.FirstParentID == 0)
            {
                foundRoot = true;
                break;
            }
        }
        if (!foundRoot)
        {
            return true;
        }
        if (c.UserNamespace == this)
        {
            return _parentHadSetfcap;
        }
        return c.HasCapabilityIn(Linux.CAP_SETFCAP, _parent!);
    }

    // trySetUIDMap and trySetGIDMap, which differ only in their sets.
    private Errno TrySetMap(ReadOnlySpan<IDMapEntry> entries, SegmentSet<uint, uint, IdMapFunctions> parentToParent,
        SegmentSet<uint, uint, IdMapFunctions> fromParent, SegmentSet<uint, uint, IdMapFunctions> toParent)
    {
        foreach (IDMapEntry e in entries)
        {
            // Empty and wrapping ranges are invalid.
            uint lastID = e.FirstID + e.Length;
            if (lastID <= e.FirstID)
            {
                return Errno.EINVAL;
            }
            uint lastParentID = e.FirstParentID + e.Length;
            if (lastParentID <= e.FirstParentID)
            {
                return Errno.EINVAL;
            }
            // Every parent ID must be mapped in the parent.
            if (!_parent!.AllIDsMapped(parentToParent, e.FirstParentID, lastParentID))
            {
                return Errno.EPERM;
            }
            // Overlapping ranges are invalid.
            if (!fromParent.TryInsertRange(new Range<uint>(e.FirstParentID, lastParentID), e.FirstID).Ok)
            {
                return Errno.EINVAL;
            }
            if (!toParent.TryInsertRange(new Range<uint>(e.FirstID, lastID), e.FirstParentID).Ok)
            {
                return Errno.EINVAL;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Writes /proc/[pid]/gid_map.</summary>
    public Errno SetGIDMap(IContext ctx, ReadOnlySpan<IDMapEntry> entries)
    {
        if (_parent is null)
        {
            return Errno.EPERM;
        }
        Credentials c = Auth.CredentialsFromContext(ctx);
        bool hasParentCap = c.HasCapabilityIn(Linux.CAP_SETGID, _parent);
        bool isSingleIDEntry = entries.Length == 1 && entries[0].Length == 1;
        var parentKGID = new KGID(Auth.NoID);
        if (!hasParentCap && isSingleIDEntry)
        {
            parentKGID = _parent.MapToKGID(new GID(entries[0].FirstParentID));
        }
        lock (_mu)
        {
            if (!_gidMapFromParent.IsEmpty())
            {
                return Errno.EPERM;
            }
            if (entries.Length == 0)
            {
                return Errno.EINVAL;
            }
            if (!c.HasCapabilityIn(Linux.CAP_SETGID, this))
            {
                return Errno.EPERM;
            }
            if (c.UserNamespace != this && c.UserNamespace != _parent)
            {
                return Errno.EPERM;
            }
            if (!hasParentCap)
            {
                if (!isSingleIDEntry || parentKGID != c.EffectiveKGID)
                {
                    return Errno.EPERM;
                }
                if (c.EffectiveKUID != _owner)
                {
                    return Errno.EPERM;
                }
                // An unprivileged writer must have denied setgroups first.
                if (_setgroupsAllowed)
                {
                    return Errno.EPERM;
                }
            }
            Errno err = TrySetMap(entries, _parent._gidMapToParent, _gidMapFromParent, _gidMapToParent);
            if (err != Errno.NOERRNO)
            {
                _gidMapFromParent.RemoveAll();
                _gidMapToParent.RemoveAll();
            }
            return err;
        }
    }

    /// <summary>Returns the UID map (/proc/[pid]/uid_map).</summary>
    public IDMapEntry[] UIDMap() => GetIDMap(_uidMapToParent);

    /// <summary>Returns the GID map (/proc/[pid]/gid_map).</summary>
    public IDMapEntry[] GIDMap() => GetIDMap(_gidMapToParent);

    private IDMapEntry[] GetIDMap(SegmentSet<uint, uint, IdMapFunctions> m)
    {
        lock (_mu)
        {
            var entries = new List<IDMapEntry>();
            for (SegmentSet<uint, uint, IdMapFunctions>.Iterator it = m.FirstSegment(); it.Ok; it = it.NextSegment())
            {
                entries.Add(new IDMapEntry(it.Start, it.Value, it.Range.Length()));
            }
            return [.. entries];
        }
    }
}
