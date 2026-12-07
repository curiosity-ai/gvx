// Port of pkg/abi/linux/fuse.go (methods and +marshal dynamic types).
//
// Request types that Go only marshals are structs: building one costs no
// allocation, and their UnmarshalBytes throws as Go panics. FUSEDirent and
// FUSEDirents unmarshal in place, so they are classes.

using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Marshalling;

namespace Gvx.Abi;

public partial struct FUSEAttr
{
    /// <summary>Returns the last access time in nanoseconds since the Unix epoch.</summary>
    public readonly long ATimeNsec() => (long)Atime * 1_000_000_000L + AtimeNsec;

    /// <summary>Returns the last modification time in nanoseconds since the Unix epoch.</summary>
    public readonly long MTimeNsec() => (long)Mtime * 1_000_000_000L + MtimeNsec;

    /// <summary>Returns the last status change time in nanoseconds since the Unix epoch.</summary>
    public readonly long CTimeNsec() => (long)Ctime * 1_000_000_000L + CtimeNsec;
}

public static partial class Linux
{
    /// <summary>
    /// Writes value to dst and returns the rest, like Marshaller.MarshalBytes.
    /// The scoped parameter lets struct members pass their own fields.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Span<byte> Put<T>(scoped in T value, Span<byte> dst) where T : unmanaged
    {
        MemoryMarshal.Write(dst, in value);
        return dst[Unsafe.SizeOf<T>()..];
    }
}

/// <summary>Throw helpers for the FUSE marshal directions Go leaves unimplemented.</summary>
internal static class FuseThrow
{
    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void NeverUnmarshalled(string type) =>
        throw new NotSupportedException($"Unimplemented, {type} is never unmarshalled");

    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void NeverMarshalled(string type) =>
        throw new NotSupportedException($"Unimplemented, {type} is never marshalled");
}

/// <summary>A NUL-terminated string. The value holds guest bytes without the NUL.</summary>
public readonly struct CString(ByteString value) : IMarshallable
{
    /// <summary>The string bytes, without the terminating NUL.</summary>
    public ByteString Value { get; } = value;

    /// <summary>Wraps a byte string.</summary>
    public static implicit operator CString(ByteString value) => new(value);

    /// <summary>Returns the size including the terminating NUL.</summary>
    public int SizeBytes() => Value.Length + 1;

    /// <summary>
    /// Writes the bytes and a NUL. As in Go, a short dst receives the bytes that
    /// fit and then the NUL store throws <see cref="IndexOutOfRangeException"/>.
    /// </summary>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        ReadOnlySpan<byte> s = Value.Span;
        int n = Math.Min(s.Length, dst.Length);
        s[..n].CopyTo(dst);
        dst[s.Length] = 0;
        return dst[(s.Length + 1)..];
    }

    /// <summary>Throws: Go never unmarshals a CString.</summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("CString");
        return src;
    }

    /// <summary>Decodes the bytes as UTF-8 for display.</summary>
    public override string ToString() => Value.ToString();
}

/// <summary>The FUSE_LOOKUP request: a file name to look up.</summary>
public struct FUSELookupIn : IMarshallable
{
    /// <summary>The file name to look up.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => Name.MarshalBytes(dst);

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSELookupIn");
        return src;
    }
}

/// <summary>A FUSE_WRITE request: the FUSEWriteIn header followed by the payload.</summary>
public struct FUSEWritePayloadIn : IMarshallable
{
    /// <summary>The write header.</summary>
    public FUSEWriteIn Header;

    /// <summary>The data to write. Null means empty.</summary>
    public byte[]? Payload;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Marshaller.SizeBytes<FUSEWriteIn>() + (Payload?.Length ?? 0);

    /// <summary>Writes the header, then as much of the payload as fits (primitive.ByteSlice).</summary>
    public readonly Span<byte> MarshalBytes(Span<byte> dst)
    {
        dst = Linux.Put(in Header, dst);
        return Linux.CopyByteSlice(Payload, dst);
    }

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEWritePayloadIn");
        return src;
    }
}

/// <summary>The FUSE_RENAME request.</summary>
public struct FUSERenameIn : IMarshallable
{
    /// <summary>The node ID of the new parent directory.</summary>
    public ulong Newdir;

    /// <summary>The old name.</summary>
    public CString Oldname;

    /// <summary>The new name.</summary>
    public CString Newname;

    /// <inheritdoc/>
    public readonly int SizeBytes() => 8 + Oldname.SizeBytes() + Newname.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst)
    {
        dst = Linux.Put(in Newdir, dst);
        dst = Oldname.MarshalBytes(dst);
        return Newname.MarshalBytes(dst);
    }

    /// <summary>Throws: Go never unmarshals this type. The message names FUSERmDirIn, as in Go.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSERmDirIn");
        return src;
    }
}

/// <summary>The FUSE_CREATE request: create and open a regular file.</summary>
public struct FUSECreateIn : IMarshallable
{
    /// <summary>The fixed fields.</summary>
    public FUSECreateMeta CreateMeta;

    /// <summary>The name of the file to create.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Marshaller.SizeBytes<FUSECreateMeta>() + Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) =>
        Name.MarshalBytes(Linux.Put(in CreateMeta, dst));

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSECreateIn");
        return src;
    }
}

/// <summary>The FUSE_MKNOD request.</summary>
public struct FUSEMknodIn : IMarshallable
{
    /// <summary>The fixed fields.</summary>
    public FUSEMknodMeta MknodMeta;

    /// <summary>The name of the node to create.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Marshaller.SizeBytes<FUSEMknodMeta>() + Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) =>
        Name.MarshalBytes(Linux.Put(in MknodMeta, dst));

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEMknodIn");
        return src;
    }
}

/// <summary>The FUSE_SYMLINK request.</summary>
public struct FUSESymlinkIn : IMarshallable
{
    /// <summary>The name of the symlink to create.</summary>
    public CString Name;

    /// <summary>The symlink target.</summary>
    public CString Target;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Name.SizeBytes() + Target.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => Target.MarshalBytes(Name.MarshalBytes(dst));

    /// <summary>Throws: Go never unmarshals this type. The message names FUSEMknodIn, as in Go.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEMknodIn");
        return src;
    }
}

/// <summary>The FUSE_LINK request: create a hard link.</summary>
public struct FUSELinkIn : IMarshallable
{
    /// <summary>The node ID of the inode being linked to.</summary>
    public ulong OldNodeID;

    /// <summary>The name of the new link.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => 8 + Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) =>
        Name.MarshalBytes(Linux.Put(in OldNodeID, dst));

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSELinkIn");
        return src;
    }
}

/// <summary>The body of requests that carry none. Its size is zero.</summary>
public readonly struct FUSEEmptyIn : IMarshallable
{
    /// <inheritdoc/>
    public int SizeBytes() => 0;

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst) => dst;

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEEmptyIn");
        return src;
    }
}

/// <summary>The FUSE_MKDIR request.</summary>
public struct FUSEMkdirIn : IMarshallable
{
    /// <summary>The mode and umask of the new directory.</summary>
    public FUSEMkdirMeta MkdirMeta;

    /// <summary>The name of the directory to create.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Marshaller.SizeBytes<FUSEMkdirMeta>() + Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) =>
        Name.MarshalBytes(Linux.Put(in MkdirMeta, dst));

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEMkdirIn");
        return src;
    }
}

/// <summary>The FUSE_RMDIR request.</summary>
public struct FUSERmDirIn : IMarshallable
{
    /// <summary>The name of the directory to remove.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => Name.MarshalBytes(dst);

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSERmDirIn");
        return src;
    }
}

/// <summary>The FUSE_GETXATTR request.</summary>
public struct FUSEGetXattrIn : IMarshallable
{
    /// <summary>The fixed fields.</summary>
    public FUSEGetXattrHdr Hdr;

    /// <summary>The attribute name.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Marshaller.SizeBytes<FUSEGetXattrHdr>() + Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) =>
        Name.MarshalBytes(Linux.Put(in Hdr, dst));

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEGetXattrIn");
        return src;
    }
}

/// <summary>The FUSE_SETXATTR request.</summary>
public struct FUSESetXattrIn : IMarshallable
{
    /// <summary>The fixed fields.</summary>
    public FUSESetXattrHdr Hdr;

    /// <summary>The attribute name.</summary>
    public CString Name;

    /// <summary>The attribute value. Null means empty.</summary>
    public byte[]? Value;

    /// <inheritdoc/>
    public readonly int SizeBytes() =>
        Marshaller.SizeBytes<FUSESetXattrHdr>() + Name.SizeBytes() + (Value?.Length ?? 0);

    /// <summary>
    /// Writes the header, name, and value. As in Go, a short dst receives the
    /// value bytes that fit and then the call throws.
    /// </summary>
    public readonly Span<byte> MarshalBytes(Span<byte> dst)
    {
        dst = Name.MarshalBytes(Linux.Put(in Hdr, dst));
        ReadOnlySpan<byte> v = Value;
        int n = Math.Min(v.Length, dst.Length);
        v[..n].CopyTo(dst);
        return dst[v.Length..];
    }

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSESetXattrIn");
        return src;
    }
}

/// <summary>The FUSE_UNLINK request.</summary>
public struct FUSEUnlinkIn : IMarshallable
{
    /// <summary>The name of the node to unlink.</summary>
    public CString Name;

    /// <inheritdoc/>
    public readonly int SizeBytes() => Name.SizeBytes();

    /// <inheritdoc/>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) => Name.MarshalBytes(dst);

    /// <summary>Throws: Go never unmarshals this type.</summary>
    public readonly ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        FuseThrow.NeverUnmarshalled("FUSEUnlinkIn");
        return src;
    }
}

/// <summary>A list of dirents from a FUSE_READDIR reply.</summary>
public sealed class FUSEDirents : IMarshallable
{
    /// <summary>The dirents, in reply order.</summary>
    public List<FUSEDirent> Dirents = [];

    /// <inheritdoc/>
    public int SizeBytes()
    {
        int size = 0;
        foreach (var d in Dirents)
        {
            size += d.SizeBytes();
        }
        return size;
    }

    /// <summary>Throws: Go never marshals this type.</summary>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        FuseThrow.NeverMarshalled("FUSEDirents");
        return dst;
    }

    /// <summary>
    /// Appends complete dirents from src. Stops at the first dirent that is
    /// truncated or has an invalid name length, and returns the rest from there.
    /// </summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        while (src.Length >= Marshaller.SizeBytes<FUSEDirentMeta>())
        {
            var d = new FUSEDirent();
            var rem = d.UnmarshalBytes(src);
            if (rem.Length == src.Length || d.Name.Length == 0)
            {
                break;
            }
            Dirents.Add(d);
            src = rem;
        }
        return src;
    }
}

/// <summary>One dirent from a FUSE_READDIR reply.</summary>
public sealed class FUSEDirent : IMarshallable
{
    /// <summary>The fixed fields.</summary>
    public FUSEDirentMeta Meta;

    /// <summary>The file name (guest bytes).</summary>
    public ByteString Name;

    /// <summary>Returns the record size: the fixed fields and name, padded to FUSE_DIRENT_ALIGN.</summary>
    public int SizeBytes()
    {
        int dataSize = Marshaller.SizeBytes<FUSEDirentMeta>() + Name.Length;
        return (dataSize + (Linux.FUSE_DIRENT_ALIGN - 1)) & ~(Linux.FUSE_DIRENT_ALIGN - 1);
    }

    /// <summary>Throws: Go never marshals this type.</summary>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        FuseThrow.NeverMarshalled("FUSEDirent");
        return dst;
    }

    /// <summary>
    /// Reads one dirent and returns src past its padded record. If src is
    /// shorter than the fixed fields, nothing changes and src is returned. If
    /// the name length is invalid or the record is truncated, Meta is updated
    /// but Name is not, and src is returned unconsumed.
    /// </summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        int metaSize = Marshaller.SizeBytes<FUSEDirentMeta>();
        if (src.Length < metaSize)
        {
            return src;
        }
        var srcP = Marshaller.UnmarshalBytes(out Meta, src);

        // The 8-byte aligned record size, in 64 bits as in Go.
        long recLen = (metaSize + (long)Meta.NameLen + (Linux.FUSE_DIRENT_ALIGN - 1)) & ~(long)(Linux.FUSE_DIRENT_ALIGN - 1);
        if (Meta.NameLen == 0 || Meta.NameLen > Linux.FUSE_NAME_MAX || recLen > src.Length)
        {
            return src;
        }
        Name = new ByteString(srcP[..(int)Meta.NameLen]);
        int nextOff = SizeBytes();
        return nextOff > src.Length ? src[src.Length..] : src[nextOff..];
    }
}
