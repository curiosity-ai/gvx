// Port of the tar reader of pkg/sentry/fsimpl/tmpfs/tar.go (tarRead,
// readFromTar, the *FromTar helpers, setXattrsFromPAXRecords,
// aclFromHeader, and the default reader callbacks).
//
// Go walks its header maps in random order when it re-creates
// directories, files, symbolic links, and hard links; the port walks them
// in archive order, one of Go's orders.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Oci;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

/// <summary>Reads the contents of regular files from a tar archive (Go tarReaderCallbacks).</summary>
internal interface ITarReaderCallbacks
{
    /// <summary>Reads the regular file with header hdr from tr and sets the contents and size of rf.</summary>
    void RegularFileRead(IContext ctx, TarHeader hdr, TarReader tr, RegularFile rf);
}

/// <summary>Reads regular file contents from the archive (Go tarDefaultReaderCallbacks).</summary>
internal sealed class TarDefaultReaderCallbacks : ITarReaderCallbacks
{
    public static readonly TarDefaultReaderCallbacks Instance = new();

    public void RegularFileRead(IContext ctx, TarHeader hdr, TarReader tr, RegularFile rf)
    {
        lock (rf.Mu)
        {
            RegularFileReadWriter rw = RegularFileReadWriter.Get(rf, 0, 0);
            byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(32 * 1024);
            try
            {
                while (true)
                {
                    int n = tr.Read(buf.AsSpan(0, 32 * 1024), out Exception? err);
                    if (n > 0)
                    {
                        Errno werr = rw.WriteFromBlocks(BlockSeq.Of(Block.FromSafeSlice(buf, 0, n)), out ulong done);
                        if (werr != Errno.NOERRNO || done != (ulong)n)
                        {
                            throw new IOException($"failed to write file content: {(werr != Errno.NOERRNO ? werr.Message() : "short write")}");
                        }
                    }
                    if (err is not null)
                    {
                        if (ReferenceEquals(err, GoIO.EOF))
                        {
                            return;
                        }
                        throw new IOException($"failed to write file content: {err.Message}", err);
                    }
                }
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(buf);
                RegularFileReadWriter.Put(rw);
            }
        }
    }
}

internal abstract partial class Inode
{
    // Setters for the tar reader, which restores owners, modes, and times.
    internal void StoreUid(uint v) => Volatile.Write(ref _uid, v);

    internal void StoreGid(uint v) => Volatile.Write(ref _gid, v);

    internal void StoreMode(uint v) => Volatile.Write(ref _mode, v);

    internal void StoreMtime(long v) => Volatile.Write(ref _mtime, v);

    /// <summary>Sets xattrs from the SCHILY.xattr. PAX records of hdr (Go setXattrsFromPAXRecords).</summary>
    internal void SetXattrsFromPAXRecords(TarHeader hdr)
    {
        Dictionary<string, ByteString>? xattrs = null;
        if (hdr.PAXRecords is null)
        {
            return;
        }
        foreach ((ByteString k, ByteString v) in hdr.PAXRecords)
        {
            if (k.Span.StartsWith(TarArchive.PaxXattrPrefix))
            {
                xattrs ??= new Dictionary<string, ByteString>(StringComparer.Ordinal);
                xattrs[Encoding.UTF8.GetString(k.Span[TarArchive.PaxXattrPrefix.Length..])] = v;
            }
        }
        if (xattrs is { Count: > 0 })
        {
            Xattrs.SetRawXattrs(xattrs);
        }
    }

    // The header's mode, owner, ACLs, modification time, and xattrs.
    internal void ApplyTarHeader(TarHeader hdr, bool setOwnerAndMode)
    {
        if (setOwnerAndMode)
        {
            StoreUid((uint)hdr.Uid);
            StoreGid((uint)hdr.Gid);
        }
        (PosixACL? acl, PosixACL? dacl) = TarArchive.GetACLsFromHeader(hdr);
        AccessACL = acl;
        DefaultACL = dacl;
        if (setOwnerAndMode)
        {
            StoreMode((uint)hdr.Mode | Linux.S_IFDIR);
        }
        StoreMtime((hdr.ModSec * 1_000_000_000) + hdr.ModNsec);
        SetXattrsFromPAXRecords(hdr);
    }
}

internal static class TarArchive
{
    internal static ReadOnlySpan<byte> PaxXattrPrefix => "SCHILY.xattr."u8;

    internal static string Latin1(byte[] b) => Encoding.Latin1.GetString(b);

    /// <summary>The ACLs in the PAX records of hdr (Go getACLsFromHeader).</summary>
    internal static (PosixACL? Access, PosixACL? Default) GetACLsFromHeader(TarHeader hdr) =>
        (AclFromHeader(hdr, Linux.XATTR_NAME_POSIX_ACL_ACCESS), AclFromHeader(hdr, Linux.XATTR_NAME_POSIX_ACL_DEFAULT));

    // Go: aclFromHeader. Errors are those of base64 and ParsePosixACL.
    private static PosixACL? AclFromHeader(TarHeader hdr, string aclName)
    {
        if (hdr.PAXRecords is null || !hdr.PAXRecords.TryGetValue(ByteString.FromString("SCHILY.xattr." + aclName), out ByteString record))
        {
            return null;
        }
        byte[] data;
        try
        {
            string s = Encoding.Latin1.GetString(record.Span);
            int pad = (4 - (s.Length % 4)) % 4;
            if (s.Contains('=') || pad == 3)
            {
                throw new FormatException();
            }
            data = Convert.FromBase64String(s + new string('=', pad));
        }
        catch (FormatException)
        {
            throw new IOException("illegal base64 data in ACL record");
        }
        Errno err = PosixACL.Parse(data, UserNamespace.NewRootUserNamespace(), out PosixACL? acl);
        if (err != Errno.NOERRNO)
        {
            throw new IOException(err.Message());
        }
        return acl;
    }

    // filepath.Split.
    internal static (string Dir, string File) Split(string path)
    {
        int i = path.LastIndexOf('/');
        return (path[..(i + 1)], path[(i + 1)..]);
    }
}

internal sealed partial class Filesystem
{
    /// <summary>
    /// Creates the tree of a tar archive under the root (Go tarRead). On
    /// success it also reads the rest of src, so a pipe writer does not get
    /// EPIPE. Errors throw IOException with Go's text.
    /// </summary>
    internal void TarRead(IContext ctx, Stream src, ITarReaderCallbacks cb)
    {
        var gr = new StreamGoReader(src);
        var tr = new TarReader(gr);
        Mu.Lock();
        try
        {
            ReadFromTar(ctx, tr, cb);
        }
        finally
        {
            Mu.Unlock();
        }
        // Discard record padding or other data after the end-of-archive marker.
        try
        {
            src.CopyTo(Stream.Null);
        }
        catch (IOException e)
        {
            throw new IOException($"failed to read past the end of the tar archive: {e.Message}", e);
        }
    }

    // Go: readFromTar. Precondition: Mu is locked.
    private void ReadFromTar(IContext ctx, TarReader tr, ITarReaderCallbacks cb)
    {
        var pathToInode = new Dictionary<string, Inode>(StringComparer.Ordinal);
        var directoryToHeader = new Dictionary<string, TarHeader>(StringComparer.Ordinal);
        var fileToHeader = new Dictionary<string, TarHeader>(StringComparer.Ordinal);
        var symlinkToHeader = new Dictionary<string, TarHeader>(StringComparer.Ordinal);
        var linkToHeader = new Dictionary<string, TarHeader>(StringComparer.Ordinal);
        var headerToRegularFile = new Dictionary<TarHeader, Inode>(ReferenceEqualityComparer.Instance);
        try
        {
            while (true)
            {
                TarHeader? header = tr.Next(out Exception? err);
                if (header is null)
                {
                    if (ReferenceEquals(err, GoIO.EOF))
                    {
                        break;
                    }
                    throw new IOException($"failed to read tar header: {err!.Message}", err);
                }
                string name = TarArchive.Latin1(header.Name);
                switch (header.Typeflag)
                {
                    case TarHeader.TypeDir:
                        directoryToHeader[name] = header;
                        break;
                    case TarHeader.TypeReg:
                    {
                        Errno nerr = NewRegularFile(new KUID((uint)header.Uid), new KGID((uint)header.Gid), new FileMode((ushort)header.Mode), null, out Inode? ino);
                        if (nerr != Errno.NOERRNO)
                        {
                            throw new IOException(nerr.Message());
                        }
                        headerToRegularFile[header] = ino!;
                        try
                        {
                            cb.RegularFileRead(ctx, header, tr, (RegularFile)ino!);
                        }
                        catch (IOException e)
                        {
                            throw new IOException($"failed to read file {name}: {e.Message}", e);
                        }
                        fileToHeader[name] = header;
                        break;
                    }
                    case TarHeader.TypeFifo or TarHeader.TypeBlock or TarHeader.TypeChar:
                        fileToHeader[name] = header;
                        break;
                    case TarHeader.TypeSymlink:
                        symlinkToHeader[name] = header;
                        break;
                    case TarHeader.TypeLink:
                        linkToHeader[name] = header;
                        break;
                    default:
                        throw new IOException($"readfrom unsupported file type {header.Typeflag} for {name}");
                }
            }
            foreach ((string path, TarHeader hdr) in directoryToHeader)
            {
                try
                {
                    MkdirFromTar(hdr, pathToInode, directoryToHeader);
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to make directory {path}: {e.Message}", e);
                }
            }
            foreach ((string path, TarHeader hdr) in fileToHeader)
            {
                try
                {
                    MknodFromTar(hdr, pathToInode, headerToRegularFile);
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to make file {path}: {e.Message}", e);
                }
                headerToRegularFile.Remove(hdr);
            }
            foreach ((string path, TarHeader hdr) in symlinkToHeader)
            {
                try
                {
                    SymlinkFromTar(hdr, pathToInode);
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to make symlink {path}: {e.Message}", e);
                }
            }
            foreach ((string path, TarHeader hdr) in linkToHeader)
            {
                try
                {
                    LinkFromTar(hdr, pathToInode);
                }
                catch (IOException e)
                {
                    throw new IOException($"failed to make hard link {path}: {e.Message}", e);
                }
            }
        }
        finally
        {
            // Release regular files that were never attached, due to an
            // error or a later entry with the same name.
            foreach (Inode ino in headerToRegularFile.Values)
            {
                ino.DecRef(ctx);
            }
        }
    }

    private Directory ParentDirectory(string dir, Dictionary<string, Inode> pathToInode)
    {
        if (!pathToInode.TryGetValue(dir, out Inode? parentInode))
        {
            throw new IOException($"parent directory {dir} does not exist");
        }
        return parentInode as Directory ?? throw new IOException($"{dir} is not a directory");
    }

    // Go: mkdirFromTar.
    private Inode MkdirFromTar(TarHeader hdr, Dictionary<string, Inode> pathToInode, Dictionary<string, TarHeader> pathToHeader)
    {
        string path = TarArchive.Latin1(hdr.Name);
        if (pathToInode.TryGetValue(path, out Inode? existing))
        {
            return existing;
        }
        if (path == "./")
        {
            Inode root = Root.Inode!;
            root.ApplyTarHeader(hdr, setOwnerAndMode: true);
            pathToInode[path] = root;
            return root;
        }
        (string dir, string name) = TarArchive.Split(path.EndsWith('/') ? path[..^1] : path);
        if (!pathToInode.TryGetValue(dir, out Inode? parentInode))
        {
            if (!pathToHeader.TryGetValue(dir, out TarHeader? parentHdr))
            {
                throw new IOException($"failed to find header for {dir}");
            }
            parentInode = MkdirFromTar(parentHdr, pathToInode, pathToHeader);
        }
        if (parentInode.Nlink == Tmpfs.MaxLinks)
        {
            throw new IOException($"maximum number of links reached for {dir}");
        }
        if (parentInode is not Directory parentDir)
        {
            throw new IOException($"parent inode at {dir} is not a directory");
        }
        Errno err = NewDirectory(new KUID((uint)hdr.Uid), new KGID((uint)hdr.Gid), new FileMode((ushort)hdr.Mode), null, out Directory? childDir);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"failed to create new directory inode: {err.Message()}");
        }
        (PosixACL? acl, PosixACL? dacl) = TarArchive.GetACLsFromHeader(hdr);
        childDir!.AccessACL = acl;
        childDir.DefaultACL = dacl;
        parentDir.IncLinksLocked(); // from child's ".."
        parentDir.IncRef(); // child directory holds a reference to parent
        childDir.StoreMtime((hdr.ModSec * 1_000_000_000) + hdr.ModNsec);
        childDir.SetXattrsFromPAXRecords(hdr);
        parentDir.InsertChildLocked(childDir.Dentry, ByteString.FromString(name));
        pathToInode[path] = childDir;
        return childDir;
    }

    // Go: mknodFromTar.
    private void MknodFromTar(TarHeader hdr, Dictionary<string, Inode> pathToInode, Dictionary<TarHeader, Inode> headerToRegularFile)
    {
        string path = TarArchive.Latin1(hdr.Name);
        (string dir, string name) = TarArchive.Split(path);
        Directory parentDir = ParentDirectory(dir, pathToInode);
        Inode? childInode;
        Errno err = Errno.NOERRNO;
        var kuid = new KUID((uint)hdr.Uid);
        var kgid = new KGID((uint)hdr.Gid);
        switch (hdr.Typeflag)
        {
            case TarHeader.TypeReg:
                childInode = headerToRegularFile[hdr];
                break;
            case TarHeader.TypeFifo:
                err = NewNamedPipe(kuid, kgid, new FileMode((ushort)hdr.Mode), null, out childInode);
                break;
            case TarHeader.TypeBlock:
                err = NewDeviceFileLocked(kuid, kgid, new FileMode((ushort)(hdr.Mode | Linux.S_IFBLK)), (uint)hdr.Devmajor, (uint)hdr.Devminor, null, out childInode);
                break;
            case TarHeader.TypeChar:
                err = NewDeviceFileLocked(kuid, kgid, new FileMode((ushort)(hdr.Mode | Linux.S_IFCHR)), (uint)hdr.Devmajor, (uint)hdr.Devminor, null, out childInode);
                break;
            default:
                throw new IOException($"mknod unsupported file type {hdr.Typeflag} for {path}");
        }
        if (err != Errno.NOERRNO)
        {
            throw new IOException(err.Message());
        }
        childInode!.ApplyTarHeader(hdr, setOwnerAndMode: false);
        Dentry child = NewDentry(childInode);
        parentDir.InsertChildLocked(child, ByteString.FromString(name));
        pathToInode[path] = childInode;
    }

    // Go: linkFromTar.
    private void LinkFromTar(TarHeader hdr, Dictionary<string, Inode> pathToInode)
    {
        string path = TarArchive.Latin1(hdr.Name);
        (string dir, string name) = TarArchive.Split(path);
        Directory parentDir = ParentDirectory(dir, pathToInode);
        string linkname = TarArchive.Latin1(hdr.Linkname);
        if (!pathToInode.TryGetValue(linkname, out Inode? childInode))
        {
            throw new IOException($"child inode {linkname} does not exist");
        }
        if (childInode.Nlink == Tmpfs.MaxLinks)
        {
            throw new IOException($"maximum number of links reached for {linkname}");
        }
        childInode.IncLinksLocked();
        Dentry child = NewDentry(childInode);
        parentDir.InsertChildLocked(child, ByteString.FromString(name));
        pathToInode[path] = childInode;
    }

    // Go: symlinkFromTar.
    private void SymlinkFromTar(TarHeader hdr, Dictionary<string, Inode> pathToInode)
    {
        string path = TarArchive.Latin1(hdr.Name);
        (string dir, string name) = TarArchive.Split(path);
        Directory parentDir = ParentDirectory(dir, pathToInode);
        // Mirror SymlinkAt's accounting of long targets, so teardown stays
        // balanced (mm/shmem.c:shmem_symlink()).
        if (hdr.Linkname.Length >= Tmpfs.ShortSymlinkLen && !AccountPages(1))
        {
            throw new IOException($"tmpfs: insufficient space to account for symlink target {GoText.Quote(hdr.Name)}");
        }
        Errno err = NewSymlink(new KUID((uint)hdr.Uid), new KGID((uint)hdr.Gid), new FileMode(0x1FF /* 0777 */), new ByteString(hdr.Linkname), null, out Inode? childInode);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"failed to create inode from tar: {err.Message()}");
        }
        Dentry child = NewDentry(childInode!);
        childInode!.ApplyTarHeader(hdr, setOwnerAndMode: false);
        parentDir.InsertChildLocked(child, ByteString.FromString(name));
        pathToInode[path] = childInode;
    }
}
