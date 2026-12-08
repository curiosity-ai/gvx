// Port of pkg/sentry/memmap/memmap.go.
//
// memmap_state_autogen.go is not ported; see docs/port/divergences.md.

using System.Globalization;
using Gvx.Errors;
using Gvx.Safemem;

namespace Gvx.Sentry.Memmap;

/// <summary>A memory-mappable object, such as a file (Go: memmap.Mappable).</summary>
public interface IMappable
{
    /// <summary>Notifies the Mappable of a mapping of [offset, offset+ar.Length()) at ar in ms.</summary>
    Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable);

    /// <summary>Notifies the Mappable that a mapping added by AddMapping is gone.</summary>
    void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable);

    /// <summary>Notifies the Mappable of a mapping copied from srcAR to dstAR (mremap).</summary>
    Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable);

    /// <summary>
    /// Returns translations for at least required and at most optional.
    /// busError reports a Go *BusError, which delivers SIGBUS.
    /// </summary>
    Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError);

    /// <summary>Reports whether the Mappable may back mappings with huge pages.</summary>
    bool MayUseHugepages();

    /// <summary>Invalidates mappings that cannot be saved.</summary>
    Errno InvalidateUnsavable(IContext ctx);
}

/// <summary>A translation from a Mappable range to a File range (Go: memmap.Translation).</summary>
public record struct Translation(MappableRange Source, IFile? File, ulong Offset, AccessType Perms)
{
    /// <summary>Returns the File range the translation covers.</summary>
    public readonly FileRange FileRange() => new(Offset, Offset + Source.Length());

    /// <summary>Formats as Go's %+v: {Source:[0x0, 0x1000) File:f Offset:0 Perms:rw-}.</summary>
    public override readonly string ToString() =>
        $"{{Source:{Source} File:{(File is null ? "<nil>" : File.ToString())} Offset:{Offset.ToString(CultureInfo.InvariantCulture)} Perms:{Perms}}}";
}

/// <summary>A space that can map Mappables (Go: memmap.MappingSpace).</summary>
public interface IMappingSpace
{
    /// <summary>Invalidates translations of ar.</summary>
    void Invalidate(AddrRange ar, InvalidateOpts opts);
}

/// <summary>Options for Invalidate (Go: memmap.InvalidateOpts).</summary>
public record struct InvalidateOpts(bool InvalidatePrivate);

/// <summary>The identity of a mapped object for /proc/[pid]/maps (Go: memmap.MappingIdentity).</summary>
public interface IMappingIdentity
{
    void IncRef();

    void DecRef(IContext ctx);

    string MappedName(IContext ctx);

    ulong DeviceID();

    ulong InodeID();

    Errno Msync(IContext ctx, MappableRange mr);
}

/// <summary>The mlock mode of a mapping (Go: memmap.MLockMode).</summary>
public enum MLockMode : long
{
    MLockNone,
    MLockEager,
    MLockLazy,
}

/// <summary>Whether a mapping's name may change (Go: memmap.NameMut).</summary>
public enum NameMut : byte
{
    NameMutDisallowed,
    NameMutAnon,
    NameMutAnonShmem,
}

/// <summary>How eagerly the platform maps a new mapping (Go: memmap.MMapPlatformEffect).</summary>
public enum MMapPlatformEffect : byte
{
    PlatformEffectDefault,
    PlatformEffectPopulate,
    PlatformEffectCommit,
}

/// <summary>Options for mmap (Go: memmap.MMapOpts).</summary>
public sealed class MMapOpts
{
    public ulong Length;
    public IMappingIdentity? MappingIdentity;
    public IMappable? Mappable;
    public ulong Offset;
    public Addr Addr;
    public bool Fixed;
    public bool Unmap;
    public bool NoReplace;
    public bool Map32Bit;
    public AccessType Perms;
    public AccessType MaxPerms;
    public bool Private;
    public bool GrowsDown;
    public bool Stack;
    public MMapPlatformEffect PlatformEffect;
    public MLockMode MLockMode;
    public string Name = "";
    public NameMut NameMut;
    public bool Force;
    public bool RequirePlatformEffect;
    public bool SentryOwnedContent;
    public bool EagerForkCopy;
    public bool Sealed;

    /// <summary>Returns a copy (Go copies MMapOpts by value).</summary>
    public MMapOpts Clone() => (MMapOpts)MemberwiseClone();

    /// <summary>Copies every field of o into this, as a Go struct assignment does.</summary>
    public void CopyFrom(MMapOpts o)
    {
        Length = o.Length;
        MappingIdentity = o.MappingIdentity;
        Mappable = o.Mappable;
        Offset = o.Offset;
        Addr = o.Addr;
        Fixed = o.Fixed;
        Unmap = o.Unmap;
        NoReplace = o.NoReplace;
        Map32Bit = o.Map32Bit;
        Perms = o.Perms;
        MaxPerms = o.MaxPerms;
        Private = o.Private;
        GrowsDown = o.GrowsDown;
        Stack = o.Stack;
        PlatformEffect = o.PlatformEffect;
        MLockMode = o.MLockMode;
        Name = o.Name;
        NameMut = o.NameMut;
        Force = o.Force;
        RequirePlatformEffect = o.RequirePlatformEffect;
        SentryOwnedContent = o.SentryOwnedContent;
        EagerForkCopy = o.EagerForkCopy;
        Sealed = o.Sealed;
    }
}

/// <summary>Memory that backs translations (Go: memmap.File).</summary>
public interface IFile
{
    void IncRef(FileRange fr, uint memCgID);

    void DecRef(FileRange fr);

    /// <summary>Returns internal mappings of fr, or <see cref="Memmap.BufferedIOFallback"/>.</summary>
    Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs);

    MemoryType MemoryType();

    Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n);

    Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n);

    Errno DataFD(FileRange fr, out long fd);

    long FD();
}

/// <summary>Package-level declarations of pkg/sentry/memmap.</summary>
public static class Memmap
{
    /// <summary>
    /// The BufferedIOFallbackErr sentinel: MapInternal is unsupported, so use
    /// BufferReadAt and BufferWriteAt.
    /// </summary>
    public const Errno BufferedIOFallback = GoErr.BufferedIOFallback;

    internal static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>The DefaultMemoryType mixin: write-back memory.</summary>
    public static MemoryType DefaultMemoryType() => Gvx.MemoryType.WriteBack;

    /// <summary>The NoBufferedIOFallback mixin for BufferReadAt and BufferWriteAt.</summary>
    public static Errno NoBufferedIOFallback(out ulong n)
    {
        n = 0;
        throw new InvalidOperationException("unimplemented: memmap.File.MapInternal() should not have returned BufferedIOFallbackErr");
    }

    /// <summary>The NoMapInternal mixin for MapInternal: logs a traceback and returns ENODEV.</summary>
    public static Errno NoMapInternal(out BlockSeq bs)
    {
        Log.Traceback("no memmap.File.MapInternal implementation available, returning ENODEV");
        bs = default;
        return Errno.ENODEV;
    }

    /// <summary>The NoMapInternal mixin for MemoryType.</summary>
    public static MemoryType NoMapInternalMemoryType() =>
        throw new InvalidOperationException("memmap.File.MemoryType called without MapInternal support");

    /// <summary>Formats a Go *BusError.</summary>
    public static string BusErrorText(Errno err) => "BusError: " + err.Message();

    /// <summary>
    /// The bit that marks an errno wrapped in a Go *BusError when it travels
    /// as a plain <see cref="Errno"/> (memory manager fault paths).
    /// </summary>
    public const uint BusErrorFlag = 0x4000_0000;

    /// <summary>Wraps err in a BusError (Go: &amp;memmap.BusError{err}).</summary>
    public static Errno WrapBusError(Errno err) => (Errno)((uint)err | BusErrorFlag);

    /// <summary>Reports whether err is a wrapped BusError.</summary>
    public static bool IsBusError(Errno err) => ((uint)err & BusErrorFlag) != 0;

    /// <summary>Returns the errno inside a BusError, or err itself.</summary>
    public static Errno UnwrapBusError(Errno err) => (Errno)((uint)err & ~BusErrorFlag);

    /// <summary>
    /// Checks that Translate's results satisfy its contract. Throws
    /// InvalidOperationException with Go's panic text for invalid arguments.
    /// Returns null if the results are valid, else Go's error text.
    /// </summary>
    public static string? CheckTranslateResult(MappableRange required, MappableRange optional, AccessType at, ReadOnlySpan<Translation> ts, Errno terr)
    {
        // Validate inputs.
        if (!required.WellFormed() || required.Length() == 0)
        {
            Panic($"invalid required range: {required}");
        }
        if (!HostArch.IsPageAligned(required.Start) || !HostArch.IsPageAligned(required.End))
        {
            Panic($"unaligned required range: {required}");
        }
        if (!optional.IsSupersetOf(required))
        {
            Panic($"optional range {optional} is not a superset of required range {required}");
        }
        if (!HostArch.IsPageAligned(optional.Start) || !HostArch.IsPageAligned(optional.End))
        {
            Panic($"unaligned optional range: {optional}");
        }

        // The first Translation must include required.Start.
        if (ts.Length != 0 && !ts[0].Source.Contains(required.Start))
        {
            return $"first Translation {ts[0]} does not cover start of required range {required}";
        }
        for (int i = 0; i < ts.Length; i++)
        {
            Translation t = ts[i];
            if (!t.Source.WellFormed() || t.Source.Length() == 0)
            {
                return $"Translation {t} has invalid Source";
            }
            if (!HostArch.IsPageAligned(t.Source.Start) || !HostArch.IsPageAligned(t.Source.End))
            {
                return $"Translation {t} has unaligned Source";
            }
            if (t.File is null)
            {
                return $"Translation {t} has nil File";
            }
            if (!HostArch.IsPageAligned(t.Offset))
            {
                return $"Translation {t} has unaligned Offset";
            }
            // Translations must be contiguous and in increasing order of Source.Start.
            if (i > 0 && ts[i - 1].Source.End != t.Source.Start)
            {
                return $"Translation {ts[i - 1]} and Translation {t} are not contiguous";
            }
            // At least part of each Translation must be required.
            if (t.Source.Intersect(required).Length() == 0)
            {
                return $"Translation {t} lies entirely outside required range {required}";
            }
            // No part of a Translation may be outside optional.
            if (!optional.IsSupersetOf(t.Source))
            {
                return $"Translation {t} lies outside optional range {optional}";
            }
            if (!t.Perms.SupersetOf(at))
            {
                return $"Translation {t} does not permit all requested access types {at}";
            }
        }
        // If the set of Translations does not cover the entire required range,
        // Translate must return a non-nil error explaining why.
        if (terr == Errno.NOERRNO)
        {
            if (ts.Length == 0)
            {
                return "no Translations and no error";
            }
            Translation t = ts[^1];
            if (!t.Source.Contains(required.End - 1))
            {
                return $"last Translation {t} does not reach end of required range {required}, but Translate returned no error";
            }
        }
        return null;
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void Panic(string message) => throw new InvalidOperationException(message);
}
