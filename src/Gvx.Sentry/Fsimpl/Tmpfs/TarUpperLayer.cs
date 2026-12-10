// Port of the tar writer of pkg/sentry/fsimpl/tmpfs/tar.go (TarUpperLayer,
// tarWrite, writeToTar, createTarHeader, the default writer callbacks, and
// aclToPAXRecord). The tar reader is in TarRead.cs; the filesystem
// checkpoint callbacks are in FSCheckpoint.cs.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

internal sealed partial class Filesystem : ITarSerializer
{
    /// <summary>Writes the filesystem as a tar archive to outFD (Go: TarUpperLayer).</summary>
    public void TarUpperLayer(IContext ctx, SafeFileHandle outFD)
    {
        using var w = new FdWriteStream(outFD);
        TarWrite(ctx, w);
    }

    /// <summary>Writes the filesystem as a tar archive to dst (Go: tarWrite with the default callbacks).</summary>
    internal void TarWrite(IContext ctx, Stream dst) => TarWrite(ctx, dst, TarDefaultWriterCallbacks.Instance);

    /// <summary>Writes the filesystem as a tar archive to dst (Go: tarWrite).</summary>
    internal void TarWrite(IContext ctx, Stream dst, ITarWriterCallbacks cb)
    {
        var tw = new GoTarWriter(dst);
        Mu.RLock();
        try
        {
            try
            {
                Root.WriteToTar(ctx, tw, ".", [], cb);
            }
            catch (IOException e)
            {
                throw new IOException($"failed to write dentry to tar: {e.Message}", e);
            }
            try
            {
                tw.Close();
            }
            catch (IOException e)
            {
                throw new IOException($"failed to close tar writer: {e.Message}", e);
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    // A write-only stream over a host descriptor; each write is write(2) at
    // the descriptor's offset, as Go's os.File.Write.
    private sealed class FdWriteStream(SafeFileHandle fd) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            int hostFD = (int)fd.DangerousGetHandle();
            while (!buffer.IsEmpty)
            {
                long n = Posix.Write(hostFD, buffer);
                if (n == -(long)Errno.EINTR || n == -(long)Errno.EAGAIN)
                {
                    continue;
                }
                if (n < 0)
                {
                    throw new IOException($"write {hostFD}: {Gvx.Host.HostErrno.FromResult(n).HostMessage()}");
                }
                buffer = buffer[(int)n..];
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}

internal sealed partial class Dentry
{
    // Go's %q of a tar path held one char per byte.
    private static string QuotePath(string path) => GoText.Quote(Encoding.Latin1.GetBytes(path));

    /// <summary>
    /// Writes this dentry and its children to tw (Go: dentry.writeToTar).
    /// Directories are walked in ChildMap order. Filesystem.Mu must be held
    /// for reading.
    /// </summary>
    internal void WriteToTar(IContext ctx, GoTarWriter tw, string baseDir, Dictionary<ulong, string> inoToPath, ITarWriterCallbacks cb)
    {
        string path = baseDir;
        if (Name.Length != 0)
        {
            path = path + "/" + Encoding.Latin1.GetString(Name.Span);
        }
        Inode inode = Inode!;
        // A regular file's header records its size before its contents are
        // copied; hold inode.Mu across both. A hard link entry needs no lock.
        bool locked = inode is RegularFile && !inoToPath.ContainsKey(inode.Ino);
        if (locked)
        {
            inode.Mu.Enter();
        }
        try
        {
            GoTarHeader? header;
            try
            {
                header = CreateTarHeader(path, inoToPath, cb);
            }
            catch (IOException e)
            {
                throw new IOException($"failed to create tar header for {QuotePath(path)}: {e.Message}", e);
            }
            if (header is null)
            {
                return;
            }
            try
            {
                tw.WriteHeader(header);
            }
            catch (IOException e)
            {
                throw new IOException($"failed to write tar header for {QuotePath(path)}: {e.Message}", e);
            }
            if (header.Typeflag == GoTarHeader.TypeLink)
            {
                return;
            }
            switch (inode)
            {
                case Directory dir:
                    if (dir.ChildMap is { } m)
                    {
                        foreach (Dentry child in m.Values)
                        {
                            child.WriteToTar(ctx, tw, path, inoToPath, cb);
                        }
                    }
                    break;
                case RegularFile rf:
                    try
                    {
                        cb.RegularFileWrite(ctx, rf, tw);
                    }
                    catch (IOException e)
                    {
                        throw new IOException($"failed to write file content for {QuotePath(path)}: {e.Message}", e);
                    }
                    break;
            }
        }
        finally
        {
            if (locked)
            {
                inode.Mu.Exit();
            }
        }
    }

    // Go: tarDefaultWriterCallbacks.regularFileWrite. io.Copy reads 32 KiB
    // at a time.
    internal static void RegularFileWrite(RegularFile rf, GoTarWriter tw)
    {
        byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(32 * 1024);
        RegularFileReadWriter rw = RegularFileReadWriter.Get(rf, 0, 0);
        try
        {
            while (true)
            {
                Errno err = rw.ReadToBlocks(BlockSeq.Of(Block.FromSafeSlice(buf, 0, 32 * 1024)), out ulong n);
                if (n > 0)
                {
                    try
                    {
                        tw.Write(buf.AsSpan(0, (int)n));
                    }
                    catch (IOException e)
                    {
                        throw new IOException($"failed to write file content to tar: {e.Message}", e);
                    }
                }
                if (err == GoErr.EOF || (err == Errno.NOERRNO && n == 0))
                {
                    return;
                }
                if (err != Errno.NOERRNO)
                {
                    throw new IOException($"failed to write file content to tar: {err.Message()}");
                }
            }
        }
        finally
        {
            RegularFileReadWriter.Put(rw);
            System.Buffers.ArrayPool<byte>.Shared.Return(buf);
        }
    }

    // Go: dentry.isSelfFilestoreWhiteout.
    private bool IsSelfFilestoreWhiteout() =>
        Name.Span.StartsWith(Encoding.ASCII.GetBytes(Gvx.Fsutil.Fsutil.SelfFilestorePrefix)) &&
        Inode is DeviceFile dev && ReferenceEquals(Inode.Fs.OvlWhiteout, dev);

    // Go: dentry.createTarHeader. Returns null for entries the archive skips.
    private GoTarHeader? CreateTarHeader(string path, Dictionary<ulong, string> inoToPath, ITarWriterCallbacks cb)
    {
        if (IsSelfFilestoreWhiteout())
        {
            return null;
        }
        Inode inode = Inode!;
        var header = new GoTarHeader
        {
            Name = path,
            Mode = inode.Mode & ~Linux.S_IFMT,
            Uid = inode.Uid,
            Gid = inode.Gid,
        };
        header.SetModTimeUnixNano(inode.Mtime);
        if (inode.Fs.TarNanosecondTimestamps && header.Mode < TarOctalFieldLimit)
        {
            header.Format = GoTarFormat.PAX;
        }
        if (inoToPath.TryGetValue(inode.Ino, out string? existingPath))
        {
            header.Typeflag = GoTarHeader.TypeLink;
            header.Linkname = existingPath;
            return header;
        }

        switch (inode)
        {
            case Directory:
                header.Typeflag = GoTarHeader.TypeDir;
                header.Name += "/";
                break;
            case RegularFile rf:
                header.Typeflag = GoTarHeader.TypeReg;
                header.Size = cb.RegularFileSize(rf);
                break;
            case Symlink sl:
                header.Typeflag = GoTarHeader.TypeSymlink;
                header.Linkname = Encoding.Latin1.GetString(sl.Target.Span);
                break;
            case NamedPipe:
                header.Typeflag = GoTarHeader.TypeFifo;
                break;
            case DeviceFile dev:
                header.Typeflag = dev.Kind == DeviceKind.BlockDevice ? GoTarHeader.TypeBlock : GoTarHeader.TypeChar;
                header.Devmajor = dev.Major;
                header.Devminor = dev.Minor;
                if (header.Devmajor >= TarOctalFieldLimit || header.Devminor >= TarOctalFieldLimit)
                {
                    header.Format = GoTarFormat.Unknown;
                }
                break;
            case SocketFile:
                // This is consistent with the behavior of tar(1).
                Log.Warningf($"Skipping socket file {QuotePath(path)} while generating tar archive");
                return null;
            default:
                throw new IOException($"unsupported file type for {QuotePath(path)}");
        }

        // Serialize xattrs to PAX records.
        if (inode.Xattrs.RawXattrs() is { Count: > 0 } xattrs)
        {
            header.PAXRecords = new Dictionary<string, string>(xattrs.Count, StringComparer.Ordinal);
            foreach ((string name, ByteString value) in xattrs)
            {
                string k = Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(name));
                // archive/tar preserves arbitrary bytes in SCHILY.xattr
                // records, so only the name has to be representable.
                if (k.Length == 0 || k.AsSpan().IndexOfAny('=', '\0') >= 0)
                {
                    Log.Warningf($"Skipping xattr (k={QuotePath(k)}) for file {QuotePath(path)} while generating tar archive because the name cannot be represented in a PAX record");
                    continue;
                }
                header.PAXRecords[PaxXattrPrefix + k] = Encoding.Latin1.GetString(value.Span);
            }
        }

        // Serialize POSIX ACLs to PAX records.
        if (inode.AccessACL is { } acl)
        {
            header.PAXRecords ??= new Dictionary<string, string>(StringComparer.Ordinal);
            header.PAXRecords[PaxXattrPrefix + Linux.XATTR_NAME_POSIX_ACL_ACCESS] = AclToPAXRecord(acl);
        }
        if (inode.DefaultACL is { } dacl)
        {
            header.PAXRecords ??= new Dictionary<string, string>(StringComparer.Ordinal);
            header.PAXRecords[PaxXattrPrefix + Linux.XATTR_NAME_POSIX_ACL_DEFAULT] = AclToPAXRecord(dacl);
        }

        inoToPath[inode.Ino] = path;
        return header;
    }

    // Tar archives store xattrs with this prefix in PAX records (Go: paxXattrPrefix).
    private const string PaxXattrPrefix = "SCHILY.xattr.";

    // The bound on mode and device numbers that a PAX header can hold
    // (Go: tarOctalFieldLimit).
    private const long TarOctalFieldLimit = 1 << 21;

    // Go: aclToPAXRecord. The values are KUIDs, so a root user namespace
    // serializes them; base64 without padding avoids '=' in the record.
    private static string AclToPAXRecord(PosixACL acl) =>
        Convert.ToBase64String(acl.Serialize(UserNamespace.NewRootUserNamespace())).TrimEnd('=');
}

/// <summary>
/// Writes regular files to a tar archive (Go tarWriterCallbacks). Callers
/// hold the file's Inode.Mu across both calls.
/// </summary>
internal interface ITarWriterCallbacks
{
    /// <summary>The size of rf as written to the archive.</summary>
    long RegularFileSize(RegularFile rf);

    /// <summary>Writes the contents of rf to tw.</summary>
    void RegularFileWrite(IContext ctx, RegularFile rf, GoTarWriter tw);
}

/// <summary>Writes regular file contents to the archive (Go tarDefaultWriterCallbacks).</summary>
internal sealed class TarDefaultWriterCallbacks : ITarWriterCallbacks
{
    public static readonly TarDefaultWriterCallbacks Instance = new();

    public long RegularFileSize(RegularFile rf) => (long)rf.Size;

    public void RegularFileWrite(IContext ctx, RegularFile rf, GoTarWriter tw) => Dentry.RegularFileWrite(rf, tw);
}
