// Port of pkg/sentry/vfs/landlock_ruleset.go, landlock_domain.go, and
// landlock_object.go: Landlock rulesets, domains, and the objects that rules
// attach to files.
//
// Go's LandlockDomain.CheckAccessFS, CheckParentlessFileAccessFS,
// ResolvingPath.CheckLandlock, and walkLandlockMounts have no callers in the
// Go tree (path operations go through the gate in ResolvingPath), so they are
// not ported. Neither is LandlockKeyMap, which only fuse and overlay use.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// Holds the Landlock object of a file (Go: vfs.LandlockSlot). File systems
/// implement it on the inode that Go embeds a LandlockFileSlot in.
/// </summary>
public interface ILandlockSlot
{
    /// <summary>The object in the slot, or null.</summary>
    LandlockObject? LandlockLookup();

    /// <summary>Stores obj in the slot. The filesystem's Landlock mutex is held.</summary>
    void LandlockStoreLocked(LandlockObject obj);

    /// <summary>Clears the slot if it holds obj. The filesystem's Landlock mutex is held.</summary>
    void LandlockRemoveLocked(LandlockObject obj);
}

/// <summary>A slot for one object (Go: LandlockFileSlot), for inodes to embed.</summary>
public struct LandlockFileSlot
{
    private LandlockObject? _ptr;

    public LandlockObject? Lookup() => Volatile.Read(ref _ptr);

    public void Store(LandlockObject obj) => Volatile.Write(ref _ptr, obj);

    public void Remove(LandlockObject obj) => Interlocked.CompareExchange(ref _ptr, null, obj);
}

/// <summary>
/// The identity of a file that Landlock rules name (Go: vfs.LandlockObject).
/// It holds a reference on the dentry it was made for while attached.
/// </summary>
public sealed class LandlockObject
{
    private long _refs = 1;
    private Attachment? _att;

    private sealed class Attachment(Filesystem fs, Dentry dentry)
    {
        public readonly Filesystem Fs = fs;
        public readonly Dentry Dentry = dentry;
        public List<ILandlockSlot>? Slots;

        public void RemoveFromSlotsLocked(LandlockObject o)
        {
            if (Slots is not null)
            {
                foreach (var slot in Slots)
                {
                    slot.LandlockRemoveLocked(o);
                }
            }
            Slots = null;
        }
    }

    public void IncRef()
    {
        if (Interlocked.Increment(ref _refs) <= 1)
        {
            throw new InvalidOperationException("vfs.LandlockObject.IncRef called without holding a reference");
        }
    }

    public void DecRef(IContext ctx)
    {
        long r = Interlocked.Decrement(ref _refs);
        if (r < 0)
        {
            throw new InvalidOperationException("vfs.LandlockObject.DecRef called without holding a reference");
        }
        if (r == 0)
        {
            Release(ctx);
        }
    }

    internal bool TryIncRef()
    {
        while (true)
        {
            long r = Volatile.Read(ref _refs);
            if (r <= 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _refs, r + 1, r) == r)
            {
                return true;
            }
        }
    }

    // Detaches the object from its file (Go: release).
    private void Release(IContext ctx)
    {
        var att = Volatile.Read(ref _att);
        if (att is null)
        {
            return;
        }
        var fs = att.Fs;
        lock (fs.LandlockMu)
        {
            if (!fs.TryIncRef())
            {
                // The filesystem is being released; its detach drops the dentry.
                return;
            }
            att = Interlocked.Exchange(ref _att, null);
            if (att is not null)
            {
                fs.LandlockObjects!.Remove(this);
                att.RemoveFromSlotsLocked(this);
            }
        }
        att?.Dentry.DecRef(ctx);
        fs.DecRef(ctx);
    }

    internal static LandlockObject NewLocked(Filesystem fs, Dentry d, ILandlockSlot slot)
    {
        d.IncRef();
        var obj = new LandlockObject();
        obj._att = new Attachment(fs, d);
        fs.LandlockObjects ??= [];
        fs.LandlockObjects.Add(obj);
        obj.InstallLocked(slot);
        return obj;
    }

    internal void InstallLocked(ILandlockSlot slot)
    {
        var att = Volatile.Read(ref _att)!;
        (att.Slots ??= []).Add(slot);
        slot.LandlockStoreLocked(this);
    }

    // Detaches the object for the filesystem's release; returns its dentry.
    internal Dentry? DetachLocked()
    {
        var att = Interlocked.Exchange(ref _att, null);
        if (att is null)
        {
            return null;
        }
        att.RemoveFromSlotsLocked(this);
        return att.Dentry;
    }
}

public sealed partial class Filesystem
{
    // Serializes creating, releasing, and detaching Landlock objects.
    internal readonly SyncLock LandlockMu = new();

    // Every live object of a file on this filesystem. Protected by LandlockMu.
    internal HashSet<LandlockObject>? LandlockObjects;

    // Set once DetachLandlockObjects has run. Protected by LandlockMu.
    private bool _landlockDetached;

    /// <summary>
    /// Makes to hold the live object that from holds, then calls publish,
    /// atomically with object release (Go: ShareLandlockObject).
    /// </summary>
    public void ShareLandlockObject(ILandlockSlot? from, ILandlockSlot? to, Action publish)
    {
        lock (LandlockMu)
        {
            if (from is not null && to is not null && from.LandlockLookup() is { } obj)
            {
                obj.InstallLocked(to);
            }
            publish();
        }
    }

    // Detaches every object when the filesystem is released (Go: detachLandlockObjects).
    private void DetachLandlockObjects(IContext ctx)
    {
        List<Dentry>? dentries = null;
        lock (LandlockMu)
        {
            _landlockDetached = true;
            if (LandlockObjects is not null)
            {
                foreach (var obj in LandlockObjects)
                {
                    if (obj.DetachLocked() is { } d)
                    {
                        (dentries ??= []).Add(d);
                    }
                }
            }
            LandlockObjects = null;
        }
        if (dentries is not null)
        {
            foreach (var d in dentries)
            {
                d.DecRef(ctx);
            }
        }
    }

    /// <summary>
    /// Returns a reference on the object of d's file, creating it if needed,
    /// or EBADFD if Landlock rules cannot name the file (Go: LandlockObject).
    /// </summary>
    public Errno LandlockObject(Dentry d, out LandlockObject? obj)
    {
        lock (LandlockMu)
        {
            var slot = d.Impl().LandlockSlot();
            if (slot is null || _landlockDetached)
            {
                obj = null;
                return Errno.EBADFD;
            }
            if (slot.LandlockLookup() is { } cur && cur.TryIncRef())
            {
                obj = cur;
                return Errno.NOERRNO;
            }
            obj = global::Gvx.Sentry.Vfs.LandlockObject.NewLocked(this, d, slot);
            return Errno.NOERRNO;
        }
    }
}

public sealed partial class Dentry
{
    /// <summary>The Landlock object of the dentry's file, or null (Go: LookupLandlockObject).</summary>
    public LandlockObject? LookupLandlockObject() => Impl().LandlockSlot()?.LandlockLookup();
}

/// <summary>A Landlock ruleset under construction (Go: vfs.LandlockRuleset).</summary>
public sealed class LandlockRuleset
{
    internal readonly VirtualFilesystem Vfs;
    private readonly ulong _handledAccessFS;
    internal readonly SyncLock Mu = new();

    // The accesses that rules grant to each object, in insertion order.
    // Each key holds a reference. Protected by Mu.
    internal Dictionary<LandlockObject, ulong>? Rules = [];

    internal LandlockRuleset(VirtualFilesystem vfs, ulong handledAccessFS)
    {
        Vfs = vfs;
        _handledAccessFS = handledAccessFS;
    }

    /// <summary>The filesystem accesses the ruleset handles.</summary>
    public ulong HandledAccessFS() => _handledAccessFS;

    /// <summary>Grants allowedAccessFS on obj, consuming the caller's reference on obj (Go: AddRule).</summary>
    public void AddRule(IContext ctx, LandlockObject obj, ulong allowedAccessFS)
    {
        bool had;
        lock (Mu)
        {
            had = Rules!.TryGetValue(obj, out ulong prev);
            Rules[obj] = prev | allowedAccessFS;
        }
        if (had)
        {
            obj.DecRef(ctx);
        }
    }

    /// <summary>Drops the ruleset's references (Go: Release).</summary>
    public void Release(IContext ctx)
    {
        Dictionary<LandlockObject, ulong>? rules;
        lock (Mu)
        {
            rules = Rules;
            Rules = null;
        }
        if (rules is not null)
        {
            foreach (var obj in rules.Keys)
            {
                obj.DecRef(ctx);
            }
        }
        Interlocked.Decrement(ref Vfs.LandlockLive);
    }
}

/// <summary>The file description of a Landlock ruleset (Go: LandlockRulesetFD).</summary>
public sealed class LandlockRulesetFD : FileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();
    private readonly LandlockRuleset _ruleset;

    private LandlockRulesetFD(LandlockRuleset ruleset) => _ruleset = ruleset;

    public override void Release(IContext ctx) => _ruleset.Release(ctx);

    /// <summary>The ruleset.</summary>
    public LandlockRuleset Ruleset() => _ruleset;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    internal static Errno New(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, LandlockRuleset ruleset, out FileDescription? file)
    {
        file = null;
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[landlock-ruleset]");
        try
        {
            var fd = new LandlockRulesetFD(ruleset);
            var err = fd._vfsfd.Init(fd, (uint)Linux.O_RDWR, creds, vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
                DenySpliceIn = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            file = fd._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    /// <summary>
    /// Returns the ruleset of fd, which must be open for the required
    /// accesses (Go: LandlockRulesetFromFD).
    /// </summary>
    public static Errno FromFD(FileDescription? fd, AccessTypes required, out LandlockRuleset? ruleset)
    {
        ruleset = null;
        if (fd is null || (fd.StatusFlags() & Linux.O_PATH) != 0)
        {
            return Errno.EBADF;
        }
        if (fd.Impl() is not LandlockRulesetFD rfd)
        {
            return Errno.EBADFD;
        }
        if ((required.MayRead() && !fd.IsReadable()) || (required.MayWrite() && !fd.IsWritable()))
        {
            return Errno.EPERM;
        }
        ruleset = rfd._ruleset;
        return Errno.NOERRNO;
    }
}

/// <summary>An enforced stack of Landlock rulesets (Go: vfs.LandlockDomain).</summary>
public sealed class LandlockDomain : ILandlockDomain
{
    private long _refs = 1;
    private readonly VirtualFilesystem _vfs;
    private readonly LandlockDomain? _parent;

    // The handled accesses of each layer, bottom first.
    private readonly ulong[] _handledAccessFS;

    // The grants of each object, by layer. Each key holds a reference.
    private readonly Dictionary<LandlockObject, LayerAccess[]> _rules;

    private readonly record struct LayerAccess(byte Layer, ulong AccessFS);

    private LandlockDomain(VirtualFilesystem vfs, LandlockDomain? parent, ulong[] handled, Dictionary<LandlockObject, LayerAccess[]> rules)
    {
        _vfs = vfs;
        _parent = parent;
        _handledAccessFS = handled;
        _rules = rules;
    }

    /// <summary>The Landlock domain of creds, or null (Go: LandlockDomainOf).</summary>
    public static LandlockDomain? Of(Credentials? creds) => creds?.LandlockDomain as LandlockDomain;

    /// <summary>
    /// Returns a new domain that enforces ruleset on top of parent, which
    /// may be null; E2BIG if parent has the maximum number of layers (Go:
    /// StackLandlockDomain).
    /// </summary>
    public static Errno Stack(LandlockDomain? parent, LandlockRuleset ruleset, out LandlockDomain? dom)
    {
        dom = null;
        ulong[] parentHandled = [];
        Dictionary<LandlockObject, LayerAccess[]>? parentRules = null;
        if (parent is not null)
        {
            if (parent._handledAccessFS.Length >= Linux.LANDLOCK_MAX_NUM_LAYERS)
            {
                return Errno.E2BIG;
            }
            parentHandled = parent._handledAccessFS;
            parentRules = parent._rules;
        }
        lock (ruleset.Mu)
        {
            byte layer = (byte)parentHandled.Length;
            ulong[] handled = [.. parentHandled, ruleset.HandledAccessFS()];
            var rules = new Dictionary<LandlockObject, LayerAccess[]>((parentRules?.Count ?? 0) + (ruleset.Rules?.Count ?? 0));
            if (parentRules is not null)
            {
                foreach (var (obj, grants) in parentRules)
                {
                    obj.IncRef();
                    rules[obj] = grants;
                }
            }
            if (ruleset.Rules is not null)
            {
                foreach (var (obj, access) in ruleset.Rules)
                {
                    if (!rules.TryGetValue(obj, out var grants))
                    {
                        obj.IncRef();
                        grants = [];
                    }
                    rules[obj] = [.. grants, new LayerAccess(layer, access)];
                }
            }
            Interlocked.Increment(ref ruleset.Vfs.LandlockLive);
            dom = new LandlockDomain(ruleset.Vfs, parent, handled, rules);
            return Errno.NOERRNO;
        }
    }

    /// <summary>The number of rulesets in the domain.</summary>
    public int NumLayers() => _handledAccessFS.Length;

    /// <summary>The union of the filesystem accesses that any layer handles.</summary>
    public ulong HandledAccessFS()
    {
        ulong access = 0;
        foreach (ulong h in _handledAccessFS)
        {
            access |= h;
        }
        return access;
    }

    public bool CanPtrace(ILandlockDomain tracee)
    {
        for (var cur = tracee as LandlockDomain; cur is not null; cur = cur._parent)
        {
            if (cur == this)
            {
                return true;
            }
        }
        return false;
    }

    internal void IncRefImpl()
    {
        if (Interlocked.Increment(ref _refs) <= 1)
        {
            throw new InvalidOperationException("vfs.LandlockDomain.IncRef called without holding a reference");
        }
    }

    internal void DecRefImpl(IContext ctx)
    {
        long r = Interlocked.Decrement(ref _refs);
        if (r < 0)
        {
            throw new InvalidOperationException("vfs.LandlockDomain.DecRef called without holding a reference");
        }
        if (r != 0)
        {
            return;
        }
        foreach (var obj in _rules.Keys)
        {
            obj.DecRef(ctx);
        }
        Interlocked.Decrement(ref _vfs.LandlockLive);
    }
}

/// <summary>Nil-receiver methods of LandlockDomain.</summary>
public static class LandlockDomainExtensions
{
    /// <summary>Takes a reference; a no-op on null (Go: IncRef).</summary>
    public static void IncRef(this LandlockDomain? d) => d?.IncRefImpl();

    /// <summary>Drops a reference; a no-op on null (Go: DecRef).</summary>
    public static void DecRef(this LandlockDomain? d, IContext ctx) => d?.DecRefImpl(ctx);

    /// <summary>
    /// EPERM if the domain forbids changes to the mount topology, that is,
    /// if there is a domain (Go: CheckMountChange).
    /// </summary>
    public static Errno CheckMountChange(this LandlockDomain? d) => d is not null ? Errno.EPERM : Errno.NOERRNO;
}

public sealed partial class VirtualFilesystem
{
    // The number of live Landlock rulesets and domains, which saving refuses.
    internal long LandlockLive;

    /// <summary>
    /// Prepares the filesystems for a save (Go: PrepareSave). Go cannot save
    /// Landlock rulesets and domains yet, so the save fails while any is live.
    /// </summary>
    public void PrepareSave(IContext ctx)
    {
        long n = Interlocked.Read(ref LandlockLive);
        if (n != 0)
        {
            throw new Gvx.State.StateException($"cannot save {n} Landlock rulesets and domains");
        }
        List<Filesystem> fss = GetFilesystems();
        try
        {
            foreach (Filesystem fs in fss)
            {
                if (fs.Impl() is IFilesystemImplPrepareSave ext)
                {
                    ext.PrepareSave(ctx);
                }
            }
        }
        finally
        {
            foreach (Filesystem fs in fss)
            {
                fs.DecRef(ctx);
            }
        }
    }

    /// <summary>Returns a new ruleset (Go: NewLandlockRuleset).</summary>
    public LandlockRuleset NewLandlockRuleset(ulong handledAccessFS)
    {
        Interlocked.Increment(ref LandlockLive);
        return new LandlockRuleset(this, handledAccessFS);
    }

    /// <summary>Returns a file description for ruleset (Go: NewLandlockRulesetFD).</summary>
    public Errno NewLandlockRulesetFD(IContext ctx, Credentials creds, LandlockRuleset ruleset, out FileDescription? file) =>
        LandlockRulesetFD.New(ctx, this, creds, ruleset, out file);
}
