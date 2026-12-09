// Port of pkg/sentry/fsimpl/ext4lite/xattr.go.
//
// Extended attributes live in two places. The system.data attribute of an
// inline file, and other attributes that a Linux kernel stored there, live in
// the inode behind the extra fields. Every other attribute lives in one xattr
// block named by i_file_acl. Linux can share one block between inodes; the
// engine reads a shared block in place but never changes it: before an inode
// changes its attributes, it moves to a private block.

using System.Text;
using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>One extended attribute (Go: xattrEntry). InBody reports that it lives in the inode.</summary>
internal record struct XattrEntry(byte Index, ByteString Name, byte[] Value, bool InBody);

/// <summary>The attributes of a node other than system.data (Go: xattrData).</summary>
internal sealed class XattrData
{
    public List<XattrEntry> Entries = [];
    public bool BlockLoaded;

    /// <summary>The node names a xattr block that the volume tracks as a share.</summary>
    public bool Shared;
}

/// <summary>A xattr block that more than one inode names (Go: xattrShare).</summary>
internal sealed class XattrShare
{
    public uint Refs;

    /// <summary>The block as the disk held it when the share began.</summary>
    public byte[] Block = [];
}

/// <summary>The refcount write that a node owes the disk after it gave up a shared block (Go: xattrRelease).</summary>
internal sealed record XattrRelease(ulong Blk, XattrShare Share);

public static partial class Ext4lite
{
    internal const byte XattrIndexUser = 1;
    internal const byte XattrIndexPosixAcc = 2;
    internal const byte XattrIndexPosixDef = 3;
    internal const byte XattrIndexTrusted = 4;
    internal const byte XattrIndexSecurity = 6;
    internal const byte XattrIndexSystem = 7;
    internal const int XattrHeaderSize = 32;
    internal const int XattrEntryHeader = 16;
    internal const int MaxXattrValue = BlockSize;
    internal const int XattrBlockTerminate = 4;

    internal static readonly ByteString DataName = new("data"u8);

    /// <summary>The size of an entry with a name of nameLen bytes.</summary>
    internal static int XattrEntryLen(int nameLen) => RoundUp4(XattrEntryHeader + nameLen);

    /// <summary>The hash that ext4 stores in an entry. The name is processed as unsigned bytes.</summary>
    internal static uint XattrHash(ReadOnlySpan<byte> name, ReadOnlySpan<byte> value)
    {
        uint h = 0;
        foreach (byte c in name)
        {
            h = h << 5 ^ h >> 27 ^ c;
        }
        int padded = RoundUp4(value.Length);
        for (int i = 0; i < padded; i += 4)
        {
            uint w = 0;
            for (int k = 0; k < 4 && i + k < value.Length; k++)
            {
                w |= (uint)value[i + k] << (8 * k);
            }
            h = h << 16 ^ h >> 16 ^ w;
        }
        return h;
    }

    /// <summary>Orders entries as the kernel does: by index, name length, name (stable).</summary>
    internal static void SortXattrs(List<XattrEntry> es)
    {
        XattrEntry[] arr = [.. es];
        int[] order = new int[arr.Length];
        for (int i = 0; i < order.Length; i++)
        {
            order[i] = i;
        }
        Array.Sort(order, (x, y) =>
        {
            XattrEntry a = arr[x];
            XattrEntry b = arr[y];
            if (a.Index != b.Index)
            {
                return a.Index.CompareTo(b.Index);
            }
            if (a.Name.Length != b.Name.Length)
            {
                return a.Name.Length.CompareTo(b.Name.Length);
            }
            int c = a.Name.Span.SequenceCompareTo(b.Name.Span);
            return c != 0 ? c : x.CompareTo(y);
        });
        for (int i = 0; i < order.Length; i++)
        {
            es[i] = arr[order[i]];
        }
    }

    /// <summary>A bad-extended-attributes error (Go: xattrCorrupt).</summary>
    internal static Ext4Error XattrCorrupt(string s) => Ext4Error.New("bad extended attributes: " + s);

    /// <summary>Decodes the entries that start at region[start]. Value offsets are relative to valueBase.</summary>
    internal static Ext4Error? ParseXattrEntries(ReadOnlySpan<byte> region, int start, int valueBase, out List<XattrEntry>? result)
    {
        result = null;
        var output = new List<XattrEntry>();
        int off = start;
        while (true)
        {
            if (off + 4 > region.Length)
            {
                return XattrCorrupt("entry list runs past the region");
            }
            if (U32(region, off) == 0)
            {
                result = output;
                return null;
            }
            if (off + XattrEntryHeader > region.Length)
            {
                return XattrCorrupt("entry header runs past the region");
            }
            int nameLen = region[off];
            byte index = region[off + 1];
            int voff = U16(region, off + 2);
            uint inum = U32(region, off + 4);
            long vsize = U32(region, off + 8);
            if (inum != 0)
            {
                return XattrCorrupt("value in an inode is not supported");
            }
            int end = off + XattrEntryLen(nameLen);
            if (end > region.Length)
            {
                return XattrCorrupt("entry name runs past the region");
            }
            if (vsize > MaxXattrValue || valueBase + voff < 0 || valueBase + voff + vsize > region.Length)
            {
                return XattrCorrupt("value runs past the region");
            }
            byte[] val = region.Slice(valueBase + voff, (int)vsize).ToArray();
            output.Add(new XattrEntry(index, new ByteString(region.Slice(off + XattrEntryHeader, nameLen)), val, false));
            off = end;
        }
    }

    /// <summary>Decodes the attributes behind the extra inode fields.</summary>
    internal static Ext4Error? ParseIbodyXattrs(ReadOnlySpan<byte> area, out List<XattrEntry>? result)
    {
        result = null;
        if (area.Length < 4 || U32(area, 0) != XattrMagic)
        {
            return null;
        }
        return ParseXattrEntries(area, 4, 4, out result);
    }

    /// <summary>Writes the entries into area. The entries must fit.</summary>
    internal static void EncodeIbodyXattrs(Span<byte> area, List<XattrEntry> es)
    {
        area.Clear();
        Put32(area, 0, XattrMagic);
        int off = 4;
        int valPos = area.Length;
        foreach (XattrEntry e in es)
        {
            int vlen = RoundUp4(e.Value.Length);
            valPos -= vlen;
            area[off] = (byte)e.Name.Length;
            area[off + 1] = e.Index;
            if (e.Value.Length > 0)
            {
                Put16(area, off + 2, (ushort)(valPos - 4));
                e.Value.CopyTo(area[valPos..]);
            }
            Put32(area, off + 8, (uint)e.Value.Length);
            Put32(area, off + 12, XattrHash(e.Name.Span, e.Value));
            e.Name.Span.CopyTo(area[(off + XattrEntryHeader)..]);
            off += XattrEntryLen(e.Name.Length);
        }
    }

    /// <summary>The encoded size of the entries in a block.</summary>
    internal static int XattrBlockSize(List<XattrEntry> es)
    {
        int total = XattrHeaderSize + XattrBlockTerminate;
        foreach (XattrEntry e in es)
        {
            total += XattrEntryLen(e.Name.Length) + RoundUp4(e.Value.Length);
        }
        return total;
    }

    /// <summary>The image of an xattr block.</summary>
    internal static byte[] EncodeXattrBlock(List<XattrEntry> es)
    {
        byte[] buf = new byte[BlockSize];
        Put32(buf, 0, XattrMagic);
        Put32(buf, 4, 1);
        Put32(buf, 8, 1);
        var sorted = new List<XattrEntry>(es);
        SortXattrs(sorted);
        int off = XattrHeaderSize;
        int valPos = BlockSize;
        uint blockHash = 0;
        foreach (XattrEntry e in sorted)
        {
            int vlen = RoundUp4(e.Value.Length);
            valPos -= vlen;
            buf[off] = (byte)e.Name.Length;
            buf[off + 1] = e.Index;
            if (e.Value.Length > 0)
            {
                Put16(buf, off + 2, (ushort)valPos);
                e.Value.CopyTo(buf.AsSpan(valPos));
            }
            Put32(buf, off + 8, (uint)e.Value.Length);
            uint h = XattrHash(e.Name.Span, e.Value);
            Put32(buf, off + 12, h);
            e.Name.Span.CopyTo(buf.AsSpan(off + XattrEntryHeader));
            off += XattrEntryLen(e.Name.Length);
            blockHash = blockHash << 16 ^ blockHash >> 16 ^ h;
        }
        Put32(buf, 12, blockHash);
        return buf;
    }

    /// <summary>The entries that live in the xattr block.</summary>
    internal static List<XattrEntry> BlockEntries(List<XattrEntry> es)
    {
        var output = new List<XattrEntry>();
        foreach (XattrEntry e in es)
        {
            if (!e.InBody)
            {
                output.Add(e);
            }
        }
        return output;
    }

    /// <summary>The bytes that the entries need in the inode, with the magic and the terminator.</summary>
    internal static int IbodySpace(List<XattrEntry> es)
    {
        int total = 4 + 4;
        foreach (XattrEntry e in es)
        {
            total += XattrEntryLen(e.Name.Length) + RoundUp4(e.Value.Length);
        }
        return total;
    }

    private static readonly (string Prefix, byte Index)[] s_prefixes =
    [
        ("user.", XattrIndexUser), ("trusted.", XattrIndexTrusted), ("security.", XattrIndexSecurity), ("system.", XattrIndexSystem),
    ];

    /// <summary>Maps a name such as user.foo to its index and its suffix.</summary>
    internal static bool SplitXattrName(string full, out byte index, out ByteString name)
    {
        index = 0;
        name = default;
        switch (full)
        {
            case "system.posix_acl_access":
                index = XattrIndexPosixAcc;
                return true;
            case "system.posix_acl_default":
                index = XattrIndexPosixDef;
                return true;
        }
        byte[] b = Encoding.UTF8.GetBytes(full);
        foreach ((string prefix, byte idx) in s_prefixes)
        {
            if (full.StartsWith(prefix, StringComparison.Ordinal) && b.Length > prefix.Length)
            {
                index = idx;
                name = new ByteString(b.AsSpan(prefix.Length));
                return true;
            }
        }
        return false;
    }

    /// <summary>The inverse of SplitXattrName.</summary>
    internal static string JoinXattrName(byte index, ByteString name) => index switch
    {
        XattrIndexUser => "user." + name,
        XattrIndexPosixAcc => "system.posix_acl_access",
        XattrIndexPosixDef => "system.posix_acl_default",
        XattrIndexTrusted => "trusted." + name,
        XattrIndexSecurity => "security." + name,
        XattrIndexSystem => "system." + name,
        _ => "",
    };
}

internal sealed partial class Node
{
    /// <summary>The image of the xattr block, when the node has a loaded private one.</summary>
    public bool XattrBlockImageLocked(out BlockWrite w)
    {
        if (FileACL == 0 || Xa is null || !Xa.BlockLoaded || Xa.Shared)
        {
            w = default;
            return false;
        }
        w = new BlockWrite(FileACL, Ext4lite.EncodeXattrBlock(Ext4lite.BlockEntries(Xa.Entries)));
        return true;
    }

    /// <summary>Records whether the node names a shared xattr block.</summary>
    public Ext4Error? ReadXattrRef()
    {
        VolumeEngine v = V;
        if (FileACL == 0 || !Ext4lite.IsValidDataBlock(FileACL, v.BlocksCountSnapshot()))
        {
            return null;
        }
        v.Mu.Lock();
        bool known = v.XattrShares is not null && v.XattrShares.ContainsKey(FileACL);
        v.Mu.Unlock();
        if (!known)
        {
            byte[] buf = new byte[Ext4lite.BlockSize];
            Ext4Error? err = v.Hf.ReadAt(buf, (long)FileACL * Ext4lite.BlockSize, out _);
            if (err is not null)
            {
                return Ext4Error.HostError(err);
            }
            if (Ext4lite.U32(buf, 0) != Ext4lite.XattrMagic)
            {
                return null;
            }
            uint refs = Ext4lite.U32(buf, 4);
            if (refs == 0)
            {
                return Ext4lite.Corrupt($"inode {Ino} xattr block {FileACL} has no reference");
            }
            if (refs == 1)
            {
                return null;
            }
            v.Mu.Lock();
            v.XattrShares ??= [];
            if (!v.XattrShares.ContainsKey(FileACL))
            {
                v.XattrShares[FileACL] = new XattrShare { Refs = refs, Block = buf };
            }
            v.Mu.Unlock();
        }
        Xa ??= new XattrData();
        Xa.Shared = true;
        return null;
    }

    /// <summary>Writes the attributes that live in the inode. The caller holds Mu.</summary>
    public void EncodeBodyXattrsLocked(Span<byte> raw)
    {
        if (Xa is null)
        {
            return;
        }
        List<XattrEntry>? es = null;
        foreach (XattrEntry e in Xa.Entries)
        {
            if (e.InBody)
            {
                (es ??= []).Add(e);
            }
        }
        if (es is null)
        {
            return;
        }
        Ext4lite.EncodeIbodyXattrs(raw[Ext4lite.IbodyOffset..], es);
    }

    /// <summary>The attributes of the node; it reads the block once.</summary>
    public Ext4Error? XattrsLocked(out XattrData? xa)
    {
        xa = null;
        Xa ??= new XattrData();
        if (FileACL == 0)
        {
            Xa.BlockLoaded = true;
        }
        if (Xa.BlockLoaded)
        {
            xa = Xa;
            return null;
        }
        if (!Ext4lite.IsValidDataBlock(FileACL, V.BlocksCountSnapshot()))
        {
            return Ext4lite.Corrupt($"inode {Ino} xattr block {FileACL} is not valid");
        }
        byte[] buf = new byte[Ext4lite.BlockSize];
        Ext4Error? err = V.Hf.ReadAt(buf, (long)FileACL * Ext4lite.BlockSize, out _);
        if (err is not null)
        {
            return Ext4Error.HostError(err);
        }
        if (Ext4lite.U32(buf, 0) != Ext4lite.XattrMagic || Ext4lite.U32(buf, 4) == 0)
        {
            return Ext4lite.Corrupt($"inode {Ino} xattr block {FileACL} has a bad header");
        }
        Ext4Error? perr = Ext4lite.ParseXattrEntries(buf, Ext4lite.XattrHeaderSize, 0, out List<XattrEntry>? es);
        if (perr is not null)
        {
            return Ext4lite.Corrupt($"inode {Ino}: {perr.Message}");
        }
        if (Ext4lite.XattrBlockSize(es!) > Ext4lite.BlockSize)
        {
            return Ext4lite.Corrupt($"inode {Ino}: the attributes in xattr block {FileACL} do not fit");
        }
        Xa.Entries.AddRange(es!);
        Xa.BlockLoaded = true;
        xa = Xa;
        return null;
    }

    /// <summary>The value of the attribute full.</summary>
    public Ext4Error? GetXattr(string full, out byte[]? value)
    {
        value = null;
        if (!Ext4lite.SplitXattrName(full, out byte idx, out ByteString name))
        {
            return Ext4lite.L(Errno.EOPNOTSUPP);
        }
        Mu.Lock();
        try
        {
            Ext4Error? err = XattrsLocked(out XattrData? xa);
            if (err is not null)
            {
                return err;
            }
            foreach (XattrEntry e in xa!.Entries)
            {
                if (e.Index == idx && e.Name == name)
                {
                    value = (byte[])e.Value.Clone();
                    return null;
                }
            }
            return Ext4lite.L(Errno.ENODATA);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public Ext4Error? ListXattr(out List<string>? names)
    {
        names = null;
        Mu.Lock();
        try
        {
            Ext4Error? err = XattrsLocked(out XattrData? xa);
            if (err is not null)
            {
                return err;
            }
            var output = new List<string>();
            foreach (XattrEntry e in xa!.Entries)
            {
                string n = Ext4lite.JoinXattrName(e.Index, e.Name);
                if (n.Length != 0)
                {
                    output.Add(n);
                }
            }
            names = output;
            return null;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Stores the attribute. With create it fails with EEXIST; with replace, ENODATA.</summary>
    public Ext4Error? SetXattr(string full, ReadOnlySpan<byte> value, bool create, bool replace) =>
        SetXattrPolicy(full, value, create, replace, AllocPolicy.ReuseHeld);

    public Ext4Error? SetXattrPolicy(string full, ReadOnlySpan<byte> value, bool create, bool replace, AllocPolicy policy)
    {
        V.Gate.EnterInner();
        try
        {
            if (!Ext4lite.SplitXattrName(full, out byte idx, out ByteString name) || (idx == Ext4lite.XattrIndexSystem && name == Ext4lite.DataName))
            {
                return Ext4lite.L(Errno.EOPNOTSUPP);
            }
            if (name.Length > 255)
            {
                return Ext4lite.L(Errno.ERANGE);
            }
            Mu.Lock();
            try
            {
                Ext4Error? err = XattrsLocked(out XattrData? xa);
                if (err is not null)
                {
                    return err;
                }
                int pos = -1;
                for (int i = 0; i < xa!.Entries.Count; i++)
                {
                    if (xa.Entries[i].Index == idx && xa.Entries[i].Name == name)
                    {
                        pos = i;
                    }
                }
                if (pos >= 0 && create)
                {
                    return Ext4lite.L(Errno.EEXIST);
                }
                if (pos < 0 && replace)
                {
                    return Ext4lite.L(Errno.ENODATA);
                }
                var next = new List<XattrEntry>(xa.Entries);
                var ent = new XattrEntry(idx, name, value.ToArray(), false);
                if (pos >= 0)
                {
                    next[pos] = ent;
                }
                else
                {
                    next.Add(ent);
                }
                if (Ext4lite.XattrBlockSize(Ext4lite.BlockEntries(next)) > Ext4lite.BlockSize)
                {
                    return Ext4lite.L(Errno.ENOSPC);
                }
                return InstallXattrsLocked(next, policy);
            }
            finally
            {
                Mu.Unlock();
            }
        }
        finally
        {
            V.Gate.Exit();
        }
    }

    public Ext4Error? RemoveXattr(string full) => RemoveXattrPolicy(full, AllocPolicy.ReuseHeld);

    public Ext4Error? RemoveXattrPolicy(string full, AllocPolicy policy)
    {
        V.Gate.EnterInner();
        try
        {
            if (!Ext4lite.SplitXattrName(full, out byte idx, out ByteString name))
            {
                return Ext4lite.L(Errno.EOPNOTSUPP);
            }
            Mu.Lock();
            try
            {
                Ext4Error? err = XattrsLocked(out XattrData? xa);
                if (err is not null)
                {
                    return err;
                }
                for (int i = 0; i < xa!.Entries.Count; i++)
                {
                    XattrEntry e = xa.Entries[i];
                    if (e.Index == idx && e.Name == name)
                    {
                        var next = new List<XattrEntry>(xa.Entries);
                        next.RemoveAt(i);
                        return InstallXattrsLocked(next, policy);
                    }
                }
                return Ext4lite.L(Errno.ENODATA);
            }
            finally
            {
                Mu.Unlock();
            }
        }
        finally
        {
            V.Gate.Exit();
        }
    }

    /// <summary>
    /// Replaces the attribute list and adjusts the block. A shared block is
    /// never changed in place. A failure leaves the node as it was.
    /// </summary>
    private Ext4Error? InstallXattrsLocked(List<XattrEntry> next, AllocPolicy policy)
    {
        bool inBlock = Ext4lite.BlockEntries(next).Count > 0;
        Ext4Error? err;
        if (Xa!.Shared)
        {
            ulong blk = 0;
            if (inBlock)
            {
                err = V.AllocBlocksPolicy(0, 1, policy, out blk, out _);
                if (err is not null)
                {
                    return err;
                }
            }
            err = ReleaseShareLocked();
            if (err is not null)
            {
                if (inBlock)
                {
                    _ = V.FreeBlocks(blk, 1);
                }
                return err;
            }
            FileACL = blk;
            if (!inBlock)
            {
                Nblocks--;
            }
            Xa.Shared = false;
        }
        else if (inBlock && FileACL == 0)
        {
            err = V.AllocBlocksPolicy(0, 1, policy, out ulong blk, out _);
            if (err is not null)
            {
                return err;
            }
            FileACL = blk;
            Nblocks++;
        }
        else if (!inBlock && FileACL != 0)
        {
            err = V.FreeBlocks(FileACL, 1);
            if (err is not null)
            {
                return err;
            }
            FileACL = 0;
            Nblocks--;
        }
        Xa.Entries = next;
        DirtyXattr = true;
        MarkDirtyLocked();
        return null;
    }

    /// <summary>
    /// Gives up the name that the node holds of its shared xattr block. The
    /// last name frees the block. The caller holds Mu.
    /// </summary>
    public Ext4Error? ReleaseShareLocked()
    {
        VolumeEngine v = V;
        v.Mu.Lock();
        try
        {
            XattrShare? share = null;
            if (v.XattrShares is null || !v.XattrShares.TryGetValue(FileACL, out share))
            {
                return Ext4lite.Corrupt($"inode {Ino} gives up xattr block {FileACL}, which is not shared");
            }
            if (share.Refs > 1)
            {
                share.Refs--;
                XattrRelease = new XattrRelease(FileACL, share);
                return null;
            }
            Ext4Error? err = v.FreeBlocksLocked(FileACL, 1);
            if (err is not null)
            {
                return err;
            }
            v.XattrShares.Remove(FileACL);
            return null;
        }
        finally
        {
            v.Mu.Unlock();
        }
    }

    /// <summary>Gives up the xattr block of a node that is destroyed.</summary>
    public Ext4Error? DropXattrBlockLocked()
    {
        if (Xa is not null && Xa.Shared)
        {
            return ReleaseShareLocked();
        }
        return V.FreeBlocks(FileACL, 1);
    }

    /// <summary>Adds the refcount write that a released share owes the disk to the flush plan.</summary>
    public void EmitReleasedBlockLocked(FlushPlan p)
    {
        XattrRelease? r = XattrRelease;
        if (r is null)
        {
            return;
        }
        VolumeEngine v = V;
        v.Mu.Lock();
        bool live = v.XattrShares is not null && v.XattrShares.TryGetValue(r.Blk, out XattrShare? cur) && cur == r.Share;
        uint refs = r.Share.Refs;
        v.Mu.Unlock();
        if (!live)
        {
            return;
        }
        byte[] img = (byte[])r.Share.Block.Clone();
        Ext4lite.Put32(img, 4, refs);
        for (int i = 0; i < p.Leaves.Count; i++)
        {
            if (p.Leaves[i].Blk == r.Blk)
            {
                p.Leaves[i] = p.Leaves[i] with { Data = img };
                return;
            }
        }
        p.Leaves.Add(new BlockWrite(r.Blk, img));
    }
}
