// Port of pkg/sentry/mm/special_mappable.go and special_mappable_refs.go.

using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;

namespace Gvx.Sentry.Mm;

/// <summary>
/// A Mappable and MappingIdentity over a fixed range of a MemoryFile,
/// such as the vDSO. Private mappings of it are copy-on-write; shared
/// mappings write the file directly (Go: mm.SpecialMappable).
/// </summary>
public sealed partial class SpecialMappable : IMappable, IMappingIdentity, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly MemoryFile _mf;
    private readonly FileRange _fr;
    private readonly string _name;

    /// <summary>
    /// Returns a SpecialMappable over fr of mf with one reference, which owns
    /// a reference on fr (Go: NewSpecialMappable).
    /// </summary>
    public SpecialMappable(string name, MemoryFile mf, FileRange fr)
    {
        _mf = mf;
        _fr = fr;
        _name = name;
        _refs.InitRefs(this);
    }

    /// <summary>The reference count.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    /// <inheritdoc/>
    public void IncRef() => _refs.IncRef(this);

    /// <inheritdoc/>
    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            _mf.DecRef(_fr);
        }
    }

    /// <inheritdoc/>
    public string RefType() => "mm.SpecialMappable";

    /// <inheritdoc/>
    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    /// <inheritdoc/>
    public bool LogRefs() => false;

    /// <inheritdoc/>
    public string MappedName(IContext ctx) => _name;

    /// <inheritdoc/>
    public ulong DeviceID() => 0;

    /// <inheritdoc/>
    public ulong InodeID() => 0;

    /// <inheritdoc/>
    public Errno Msync(IContext ctx, MappableRange mr) => Errno.NOERRNO;

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) => Errno.NOERRNO;

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError) =>
        TranslateRange(_mf, _fr, required, optional, out ts, out busError);

    /// <summary>Translates within [0, fr.Length()) of mf, as SpecialMappable and aioMappable do.</summary>
    internal static Errno TranslateRange(MemoryFile mf, FileRange fr, MappableRange required, MappableRange optional, out Translation[] ts, out bool busError)
    {
        Errno err = Errno.NOERRNO;
        busError = false;
        if (required.End > fr.Length())
        {
            err = Errno.EFAULT;
            busError = true;
        }
        MappableRange source = optional.Intersect(new MappableRange(0, fr.Length()));
        if (source.Length() != 0)
        {
            ts = [new Translation(source, mf, fr.Start + source.Start, AccessType.AnyAccess)];
            return err;
        }
        ts = [];
        return err;
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;

    /// <summary>The range of the MemoryFile backing the mappable.</summary>
    public FileRange FileRange() => _fr;

    /// <summary>The length of the mappable in bytes.</summary>
    public ulong Length() => _fr.Length();
}
