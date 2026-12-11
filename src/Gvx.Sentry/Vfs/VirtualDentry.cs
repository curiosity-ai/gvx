// Port of the VirtualDentry, PathOperation, and DeferredDecRefs parts of
// pkg/sentry/vfs/vfs.go, the error types of filesystem.go and
// resolving_path.go, and pathname iteration for resolving_path.go.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Refs;

namespace Gvx.Sentry.Vfs;

public static partial class Vfs
{
    // Go's resolve*Error types are internal error values that tell VFS
    // methods to restart resolution. They are Errno sentinels above 0xFFFF.
    internal const Errno ErrResolveMountRootOrJump = (Errno)(GoErr.Base + 0x200);
    internal const Errno ErrResolveMountPoint = (Errno)(GoErr.Base + 0x201);
    internal const Errno ErrResolveAbsSymlink = (Errno)(GoErr.Base + 0x202);

    /// <summary>Go PrependPathAtVFSRootError: PrependPath reached the VFS root.</summary>
    public const Errno PrependPathAtVFSRootError = (Errno)(GoErr.Base + 0x203);

    /// <summary>Go PrependPathAtNonMountRootError: PrependPath reached a root other than the Mount root.</summary>
    public const Errno PrependPathAtNonMountRootError = (Errno)(GoErr.Base + 0x204);

    /// <summary>Go PrependPathSyntheticError: PrependPath prepended a synthetic name.</summary>
    public const Errno PrependPathSyntheticError = (Errno)(GoErr.Base + 0x205);

    /// <summary>Go checkInvariants (debug builds of Go enable extra panics; the port keeps them off).</summary>
    internal const bool CheckInvariants = false;
}

/// <summary>
/// A node in a VFS tree: a Dentry plus the Mount that places its filesystem
/// in the tree (Go vfs.VirtualDentry). The default value is empty.
/// </summary>
public readonly record struct VirtualDentry : IRefCounter
{
    private readonly Mount? _mount;
    private readonly Dentry? _dentry;

    /// <summary>Creates a VirtualDentry (Go MakeVirtualDentry).</summary>
    public VirtualDentry(Mount? mount, Dentry? dentry)
    {
        _mount = mount;
        _dentry = dentry;
    }

    /// <summary>Reports whether vd is not empty. Needs no reference.</summary>
    public bool Ok() => _mount is not null;

    /// <summary>Takes a reference on the Mount and the Dentry.</summary>
    public void IncRef()
    {
        _mount!.IncRef();
        _dentry!.IncRef();
    }

    /// <summary>Drops a reference on the Dentry and the Mount.</summary>
    public void DecRef(IContext ctx)
    {
        _dentry!.DecRef(ctx);
        _mount!.DecRef(ctx);
    }

    /// <summary>The Mount, without a new reference.</summary>
    public Mount Mount => _mount!;

    /// <summary>The Dentry, without a new reference.</summary>
    public Dentry Dentry => _dentry!;

    internal Mount? MountOrNull => _mount;

    internal Dentry? DentryOrNull => _dentry;

    public bool Equals(VirtualDentry other) => ReferenceEquals(_mount, other._mount) && ReferenceEquals(_dentry, other._dentry);

    public override int GetHashCode() => HashCode.Combine(RuntimeHelpers.GetHashCode(_mount), RuntimeHelpers.GetHashCode(_dentry));
}

/// <summary>
/// The path operated on by a VFS method (Go vfs.PathOperation). It borrows
/// references on Root and Start and the bytes behind Path.
/// </summary>
public ref struct PathOperation
{
    /// <summary>The VFS root.</summary>
    public VirtualDentry Root;

    /// <summary>The starting point of the traversal.</summary>
    public VirtualDentry Start;

    /// <summary>The pathname traversed.</summary>
    public Fspath.Path Path;

    /// <summary>Whether a final symlink is followed.</summary>
    public bool FollowFinalSymlink;

    /// <summary>Extra RESOLVE_* flags.</summary>
    public ulong ResolveFlags;

    internal readonly bool Scoped() => (ResolveFlags & (Abi.Linux.RESOLVE_BENEATH | Abi.Linux.RESOLVE_IN_ROOT)) != 0;
}

/// <summary>
/// References that the holder drops after it releases its filesystem locks
/// (Go vfs.DeferredDecRefs). The default value is empty.
/// </summary>
public sealed class DeferredDecRefs
{
    private readonly List<IRefCounter> _refs = [];

    internal void Add(IRefCounter rc) => _refs.Add(rc);

    /// <summary>Drops all references held.</summary>
    public void Release(IContext ctx)
    {
        for (int i = 0; i < _refs.Count; i++)
        {
            _refs[i].DecRef(ctx);
        }
        _refs.Clear();
    }

    internal static void DecRef(DeferredDecRefs? d, IContext ctx, IRefCounter rc)
    {
        if (d is null)
        {
            rc.DecRef(ctx);
            return;
        }
        d.Add(rc);
    }
}

/// <summary>
/// An iterator over the components of a pathname held in a byte array
/// (Go fspath.Iterator, which keeps substrings). Buf is null at the end.
/// </summary>
internal struct PathIt
{
    public byte[]? Buf;
    public int Start; // start of this component
    public int End;   // first byte after this component
    public int Limit; // end of the last component

    public readonly bool Ok() => Buf is not null;

    public readonly ReadOnlySpan<byte> Component => Buf.AsSpan(Start, End - Start);

    public readonly bool NextOk() => End != Limit;

    public readonly PathIt Next()
    {
        if (End == Limit)
        {
            return default;
        }
        byte[] b = Buf!;
        int i = End + 1;
        while (b[i] == (byte)'/')
        {
            i++;
        }
        int e = i + 1;
        while (e < Limit && b[e] != (byte)'/')
        {
            e++;
        }
        return new PathIt { Buf = b, Start = i, End = e, Limit = Limit };
    }

    /// <summary>Returns an iterator over buf[start..limit], which has no leading or trailing separators.</summary>
    public static PathIt First(byte[] buf, int start, int limit)
    {
        if (start == limit)
        {
            return default;
        }
        int e = start + 1;
        while (e < limit && buf[e] != (byte)'/')
        {
            e++;
        }
        return new PathIt { Buf = buf, Start = start, End = e, Limit = limit };
    }
}

/// <summary>A parsed pathname over owned bytes (Go fspath.Path).</summary>
internal struct ParsedPath
{
    public PathIt Begin;
    public bool Absolute;
    public bool Dir;

    public readonly bool HasComponents() => Begin.Ok();

    /// <summary>Parses buf[start..end] as fspath.Parse does.</summary>
    public static ParsedPath Parse(byte[] buf, int start, int end)
    {
        if (start == end)
        {
            return default;
        }
        int i = start;
        while (buf[i] == (byte)'/')
        {
            i++;
            if (i == end)
            {
                return new ParsedPath { Absolute = true, Dir = true };
            }
        }
        int j = end - 1;
        while (buf[j] == (byte)'/')
        {
            j--;
        }
        return new ParsedPath { Begin = PathIt.First(buf, i, j + 1), Absolute = i != start, Dir = j != end - 1 };
    }
}
