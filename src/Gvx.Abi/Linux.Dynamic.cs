// Port of the dynamic marshal types in pkg/abi/linux/{xattr,msgqueue}.go.

using System.Buffers.Binary;
using Gvx.Marshalling;

namespace Gvx.Abi;

/// <summary>A POSIX ACL extended attribute: a version and a list of entries.</summary>
public sealed class PosixACLXattr : IMarshallable
{
    private const int HeaderSize = 4;

    /// <summary>The ACL version, stored little-endian.</summary>
    public uint Version;

    /// <summary>The ACL entries.</summary>
    public List<PosixACLXattrEntry> Entries = [];

    /// <inheritdoc/>
    public int SizeBytes() => HeaderSize + Entries.Count * PosixACLXattrEntry.Size;

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(dst, Version);
        dst = dst[HeaderSize..];
        foreach (var e in Entries)
        {
            dst = e.MarshalBytes(dst);
        }
        return dst;
    }

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        Version = BinaryPrimitives.ReadUInt32LittleEndian(src);
        src = src[HeaderSize..];
        while (src.Length >= PosixACLXattrEntry.Size)
        {
            var e = new PosixACLXattrEntry();
            src = e.UnmarshalBytes(src);
            Entries.Add(e);
        }
        return src;
    }
}

public partial struct PosixACLXattrEntry
{
    /// <summary>The marshalled size.</summary>
    public const int Size = 8;

    /// <summary>Writes the entry little-endian and returns the remainder.</summary>
    public readonly Span<byte> MarshalBytes(Span<byte> dst)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(dst, Tag);
        BinaryPrimitives.WriteUInt16LittleEndian(dst[2..], Perm);
        BinaryPrimitives.WriteUInt32LittleEndian(dst[4..], ID);
        return dst[Size..];
    }

    /// <summary>Reads the entry little-endian and returns the remainder.</summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        Tag = BinaryPrimitives.ReadUInt16LittleEndian(src);
        Perm = BinaryPrimitives.ReadUInt16LittleEndian(src[2..]);
        ID = BinaryPrimitives.ReadUInt32LittleEndian(src[4..]);
        return src[Size..];
    }
}

/// <summary>struct msgbuf from include/uapi/linux/msg.h: a type and a text of fixed length.</summary>
public sealed class MsgBuf(byte[] text) : IMarshallable
{
    /// <summary>The message type.</summary>
    public long Type;

    /// <summary>The message text. Its length sets the marshalled size.</summary>
    public byte[] Text = text;

    /// <inheritdoc/>
    public int SizeBytes() => 8 + Text.Length;

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        BinaryPrimitives.WriteInt64LittleEndian(dst, Type);
        dst = dst[8..];
        int n = Math.Min(Text.Length, dst.Length);
        Text.AsSpan(0, n).CopyTo(dst);
        return dst[n..];
    }

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        Type = BinaryPrimitives.ReadInt64LittleEndian(src);
        src = src[8..];
        int n = Math.Min(Text.Length, src.Length);
        src[..n].CopyTo(Text);
        return src[n..];
    }
}
