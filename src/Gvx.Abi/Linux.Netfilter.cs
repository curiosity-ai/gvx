// Port of pkg/abi/linux/{netfilter,netfilter_ipv6}.go (String methods and
// +marshal dynamic types).
//
// ExtensionName, TableName, and ErrorName are generated as inline byte
// arrays, so their String methods are static helpers here. They return the
// guest bytes before the first NUL.

using Gvx.Marshalling;

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>Returns cstring up to its first NUL, or all of it (goString).</summary>
    public static ReadOnlySpan<byte> GoString(ReadOnlySpan<byte> cstring)
    {
        int i = cstring.IndexOf((byte)0);
        return i < 0 ? cstring : cstring[..i];
    }

    /// <summary>Returns the name of a netfilter extension (ExtensionName.String).</summary>
    public static ByteString ExtensionNameString(in Array29<byte> en) => new(GoString(en));

    /// <summary>Returns the name of a netfilter table (TableName.String).</summary>
    public static ByteString TableNameString(in Array32<byte> tn) => new(GoString(tn));

    /// <summary>Returns the name of a netfilter error or user chain (ErrorName.String).</summary>
    public static ByteString ErrorNameString(in Array30<byte> en) => new(GoString(en));

    /// <summary>Copies as much of b as fits into dst and returns the rest (primitive.ByteSlice.MarshalBytes).</summary>
    internal static Span<byte> CopyByteSlice(ReadOnlySpan<byte> b, Span<byte> dst)
    {
        int n = Math.Min(b.Length, dst.Length);
        b[..n].CopyTo(dst);
        return dst[n..];
    }

    /// <summary>Fills as much of b as src covers and returns the rest (primitive.ByteSlice.UnmarshalBytes).</summary>
    internal static ReadOnlySpan<byte> FillByteSlice(Span<byte> b, ReadOnlySpan<byte> src)
    {
        int n = Math.Min(b.Length, src.Length);
        src[..n].CopyTo(b);
        return src[n..];
    }
}

/// <summary>An IPv4 iptables rule with its matches and target (KernelIPTEntry).</summary>
public sealed class KernelIPTEntry : IMarshallable
{
    /// <summary>The fixed rule fields.</summary>
    public IPTEntry Entry;

    /// <summary>
    /// The matches followed by the target. Its length sets the marshalled size;
    /// unmarshalling fills it without resizing.
    /// </summary>
    public byte[] Elems = [];

    /// <inheritdoc/>
    public int SizeBytes() => Marshaller.SizeBytes<IPTEntry>() + Elems.Length;

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst) =>
        Linux.CopyByteSlice(Elems, Marshaller.MarshalBytes(in Entry, dst));

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) =>
        Linux.FillByteSlice(Elems, Marshaller.UnmarshalBytes(out Entry, src));
}

/// <summary>An IPv6 ip6tables rule with its matches and target (KernelIP6TEntry).</summary>
public sealed class KernelIP6TEntry : IMarshallable
{
    /// <summary>The fixed rule fields.</summary>
    public IP6TEntry Entry;

    /// <summary>
    /// The matches followed by the target. Its length sets the marshalled size;
    /// unmarshalling fills it without resizing.
    /// </summary>
    public byte[] Elems = [];

    /// <inheritdoc/>
    public int SizeBytes() => Marshaller.SizeBytes<IP6TEntry>() + Elems.Length;

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst) =>
        Linux.CopyByteSlice(Elems, Marshaller.MarshalBytes(in Entry, dst));

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) =>
        Linux.FillByteSlice(Elems, Marshaller.UnmarshalBytes(out Entry, src));
}

/// <summary>The IPT_SO_GET_ENTRIES argument with its entry table (KernelIPTGetEntries).</summary>
public sealed class KernelIPTGetEntries : IMarshallable
{
    /// <summary>The fixed fields (embedded in Go).</summary>
    public IPTGetEntries IPTGetEntries;

    /// <summary>The entries. Unmarshalling fills the existing entries in order.</summary>
    public List<KernelIPTEntry> Entrytable = [];

    /// <inheritdoc/>
    public int SizeBytes()
    {
        int size = Marshaller.SizeBytes<IPTGetEntries>();
        foreach (var e in Entrytable)
        {
            size += e.SizeBytes();
        }
        return size;
    }

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        dst = Marshaller.MarshalBytes(in IPTGetEntries, dst);
        foreach (var e in Entrytable)
        {
            dst = e.MarshalBytes(dst);
        }
        return dst;
    }

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        src = Marshaller.UnmarshalBytes(out IPTGetEntries, src);
        foreach (var e in Entrytable)
        {
            src = e.UnmarshalBytes(src);
        }
        return src;
    }
}

/// <summary>The IP6T_SO_GET_ENTRIES argument with its entry table (KernelIP6TGetEntries).</summary>
public sealed class KernelIP6TGetEntries : IMarshallable
{
    /// <summary>The fixed fields (embedded in Go).</summary>
    public IPTGetEntries IPTGetEntries;

    /// <summary>The entries. Unmarshalling fills the existing entries in order.</summary>
    public List<KernelIP6TEntry> Entrytable = [];

    /// <inheritdoc/>
    public int SizeBytes()
    {
        int size = Marshaller.SizeBytes<IPTGetEntries>();
        foreach (var e in Entrytable)
        {
            size += e.SizeBytes();
        }
        return size;
    }

    /// <inheritdoc/>
    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        dst = Marshaller.MarshalBytes(in IPTGetEntries, dst);
        foreach (var e in Entrytable)
        {
            dst = e.MarshalBytes(dst);
        }
        return dst;
    }

    /// <inheritdoc/>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        src = Marshaller.UnmarshalBytes(out IPTGetEntries, src);
        foreach (var e in Entrytable)
        {
            src = e.UnmarshalBytes(src);
        }
        return src;
    }
}
