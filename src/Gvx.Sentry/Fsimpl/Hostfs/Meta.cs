// Port of pkg/sentry/fsimpl/hostfs meta_rec.go (records and keys),
// meta_table.go (the in-memory table), and the POSIXAttr and entry types of
// hostfs.go. MetaStore.cs persists the table.

using Gvx.Abi;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>
/// The virtual POSIX attributes of one host file or virtual symlink (Go:
/// POSIXAttr). Times are Unix nanoseconds. Xattrs is shared like a Go map:
/// a copy of the struct aliases it.
/// </summary>
public struct POSIXAttr
{
    public uint Mode;
    public uint UID;
    public uint GID;

    /// <summary>The link target, one char per byte.</summary>
    public string Symlink;

    public Dictionary<string, byte[]>? Xattrs;
    public long Atime;
    public long Mtime;
    public long Ctime;
    public ulong Rdev;

    public POSIXAttr()
    {
        Symlink = "";
    }
}

/// <summary>The effective state of a workspace path (Go: entry).</summary>
internal struct Entry
{
    public POSIXAttr Attr;
    public HostInfo Info;
    public bool Virtual;
    public RecKey Key;

    public Entry()
    {
        Attr = new POSIXAttr();
    }

    public readonly bool IsDir() => (Attr.Mode & Linux.S_IFMT) == Linux.S_IFDIR;

    public readonly bool IsSymlink() => (Attr.Mode & Linux.S_IFMT) == Linux.S_IFLNK;
}

/// <summary>The kind of a record key (Go: recKind).</summary>
internal enum RecKind : byte
{
    None = 0,
    Inode = 1,
    Name,
    Path,
    PathName,
}

/// <summary>A record key (Go: recKey).</summary>
internal readonly record struct RecKey(RecKind Kind, FileKey Id, string? Path, string? Name)
{
    public bool IsName => Kind is RecKind.Name or RecKind.PathName;

    public bool IsPath => Kind is RecKind.Path or RecKind.PathName;

    public static RecKey OfPath(string path) => new(RecKind.Path, default, path, null);

    public static RecKey OfInode(FileKey id) => new(RecKind.Inode, id, null, null);

    public RecKey Dir() => Kind == RecKind.PathName ? new RecKey(RecKind.Path, default, Path, null) : new RecKey(RecKind.Inode, Id, null, null);

    public RecKey WithName(string name) =>
        Kind == RecKind.Path ? new RecKey(RecKind.PathName, default, Path, name) : new RecKey(RecKind.Name, Id, null, name);
}

/// <summary>One record of .gvx_meta (Go: rec). Records are replaced, never changed in place.</summary>
internal sealed class Rec
{
    public POSIXAttr Attr = new();
    public string Hint = "";
    public FileKey Parent;
    public string Leaf = "";

    public Rec WithHint(string hint) => new() { Attr = Attr, Hint = hint, Parent = Parent, Leaf = Leaf };

    public Rec WithLoc(string hint, FileKey parent, string leaf) => new() { Attr = Attr, Hint = hint, Parent = parent, Leaf = leaf };

    /// <summary>recOverhead approximates the memory of one record.</summary>
    public const int Overhead = 320;

    public static long Size(RecKey k, Rec r)
    {
        long n = Overhead + (k.Path?.Length ?? 0) + (k.Name?.Length ?? 0) + r.Hint.Length + r.Leaf.Length + r.Attr.Symlink.Length;
        if (r.Attr.Xattrs is { } x)
        {
            foreach (KeyValuePair<string, byte[]> kv in x)
            {
                n += kv.Key.Length + kv.Value.Length + 64;
            }
        }
        return n;
    }
}

