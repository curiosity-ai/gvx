// Port of the file descriptions of pkg/sentry/fsimpl/rpcfs/rpcfs.go
// (fileDescription, regularFD, dirFD). Go embeds fileDescription in both;
// the port shares its methods through FdCommon.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Rpcfs;

// The methods of Go's fileDescription.
internal static class FdCommon
{
    public static Errno Stat(IContext ctx, RpcfsDentry d, out Statx stat)
    {
        stat = default;
        string rel = d.Path();
        Entry r = default;
        Errno err = d.Fs.DoRPC(ctx, (ct, cli) => cli.Stat(ct, rel, out r));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.UpdateAttr(r);
        stat = d.Fs.StatxFor(r, rel);
        return Errno.NOERRNO;
    }

    public static Errno SetStat(IContext ctx, RpcfsDentry d, FileDescription vfsfd, SetStatOptions opts) =>
        d.Fs.SetStatDentry(ctx, AuthPkg.CredentialsFromContext(ctx), d, vfsfd.Mount(), opts);
}

/// <summary>A regular file description (Go: regularFD).</summary>
internal sealed partial class RegularFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly RpcfsDentry _d;
    private readonly SyncLock _mu = new();
    private long _off;

    public RegularFD(RpcfsDentry d)
    {
        _d = d;
        InitLocks(d.Locks);
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) => FdCommon.Stat(ctx, _d, out stat);

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => FdCommon.SetStat(ctx, _d, Vfsfd, opts);

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = RpcfsFilesystem.StatFS();
        return Errno.NOERRNO;
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        long want = dst.NumBytes;
        if (want == 0)
        {
            return Errno.NOERRNO;
        }
        RpcfsFilesystem fs = _d.Fs;
        string rel = _d.Path();
        long maxChunk = fs.MaxChunkSize();
        long total = 0;
        while (total < want)
        {
            long chunkLen = Math.Min(want - total, maxChunk);
            long off = offset + total;
            byte[]? data = null;
            Errno err = fs.DoRPC(ctx, (ct, cli) => cli.Read(ct, rel, off, chunkLen, out data));
            int dataLen = data?.Length ?? 0;
            if (dataLen > 0)
            {
                if (dataLen > chunkLen)
                {
                    dataLen = (int)chunkLen;
                }
                Errno copyErr = dst.DropFirst(total).CopyOut(ctx, data.AsSpan(0, dataLen), out int copied);
                total += copied;
                if (copyErr != Errno.NOERRNO)
                {
                    n = total;
                    return copyErr;
                }
            }
            if (err != Errno.NOERRNO)
            {
                if (total > 0)
                {
                    n = total;
                    return Errno.NOERRNO;
                }
                return err == GoErr.EOF ? GoErr.EOF : err;
            }
            if (dataLen == 0)
            {
                if (total > 0)
                {
                    n = total;
                    return Errno.NOERRNO;
                }
                return GoErr.EOF;
            }
            if (dataLen < chunkLen)
            {
                n = total;
                return Errno.NOERRNO;
            }
        }
        n = total;
        return Errno.NOERRNO;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        RpcfsFilesystem fs = _d.Fs;
        if (fs.IsReadOnly(Vfsfd.Mount()))
        {
            return Errno.EROFS;
        }
        long want = src.NumBytes;
        if (want == 0)
        {
            return Errno.NOERRNO;
        }
        string rel = _d.Path();
        long maxChunk = fs.MaxChunkSize();
        long total = 0;
        byte[] buf = new byte[Math.Min(want, maxChunk)];
        while (total < want)
        {
            int step = (int)Math.Min(want - total, buf.Length);
            Errno copyErr = src.DropFirst(total).CopyIn(ctx, buf.AsSpan(0, step), out int copied);
            if (copied == 0)
            {
                n = total;
                return copyErr;
            }
            long off = offset + total;
            var chunk = new ReadOnlyMemory<byte>(buf, 0, copied);
            long written = 0;
            Errno wErr = fs.DoRPC(ctx, (ct, cli) => cli.Write(ct, rel, off, chunk, out written));
            if (written < 0 || written > copied)
            {
                if (total > 0)
                {
                    n = total;
                    return Errno.NOERRNO;
                }
                return Errno.EIO;
            }
            total += written;
            if (wErr != Errno.NOERRNO)
            {
                if (total > 0)
                {
                    n = total;
                    return Errno.NOERRNO;
                }
                return wErr;
            }
            if (copyErr != Errno.NOERRNO)
            {
                n = total;
                return copyErr;
            }
            if (written < copied)
            {
                break;
            }
        }
        n = total;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            long off = _off;
            if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
            {
                string rel = _d.Path();
                Entry e = default;
                Errno serr = _d.Fs.DoRPC(ctx, (ct, cli) => cli.Stat(ct, rel, out e));
                if (serr != Errno.NOERRNO)
                {
                    n = 0;
                    return serr;
                }
                off = e.Size;
            }
            Errno err = PWrite(ctx, src, off, opts, out n);
            _off = off + n;
            return err;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_mu)
        {
            long next;
            switch (whence)
            {
                case Linux.SEEK_SET:
                    next = offset;
                    break;
                case Linux.SEEK_CUR:
                    next = _off + offset;
                    break;
                case Linux.SEEK_END:
                {
                    string rel = _d.Path();
                    Entry e = default;
                    Errno err = _d.Fs.DoRPC(ctx, (ct, cli) => cli.Stat(ct, rel, out e));
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    next = e.Size + offset;
                    break;
                }
                default:
                    return Errno.EINVAL;
            }
            if (next < 0)
            {
                return Errno.EINVAL;
            }
            _off = next;
            result = next;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>A directory file description (Go: dirFD).</summary>
internal sealed partial class DirFD : DirectoryFileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly RpcfsDentry _d;
    private readonly SyncLock _mu = new();
    private long _off;
    private List<Dirent>? _entries;
    private bool _loaded;

    public DirFD(RpcfsDentry d)
    {
        _d = d;
        InitLocks(d.Locks);
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) => FdCommon.Stat(ctx, _d, out stat);

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => FdCommon.SetStat(ctx, _d, Vfsfd, opts);

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = RpcfsFilesystem.StatFS();
        return Errno.NOERRNO;
    }

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        lock (_mu)
        {
            if (!_loaded)
            {
                string rel = _d.Path();
                List<Entry>? raw = null;
                Errno err = _d.Fs.DoRPC(ctx, (ct, cli) => cli.Readdir(ct, rel, out raw));
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                ulong parentIno = _d.Ino;
                _d.Fs.AncestryMu.RLock();
                if (_d.Parent is not null)
                {
                    parentIno = _d.Parent.Ino;
                }
                _d.Fs.AncestryMu.RUnlock();
                var list = new List<Dirent>((raw?.Count ?? 0) + 2)
                {
                    new() { Name = new ByteString("."u8), Type = Linux.DT_DIR, Ino = _d.Ino, NextOff = 1 },
                    new() { Name = new ByteString(".."u8), Type = Linux.DT_DIR, Ino = parentIno, NextOff = 2 },
                };
                foreach (Entry e in raw ?? [])
                {
                    string? name = e.Name;
                    if (string.IsNullOrEmpty(name) || name == "." || name == ".." || name.Contains('/'))
                    {
                        continue;
                    }
                    ulong ino = e.Ino;
                    if (ino == 0)
                    {
                        ino = Rpcfs.SynthIno(Rpcfs.JoinRel(rel, name));
                    }
                    list.Add(new Dirent
                    {
                        Name = new ByteString(Rpcfs.ToBytes(name)),
                        Type = Rpcfs.DirentTypeFromMode(e.Mode),
                        Ino = ino,
                        NextOff = list.Count + 1,
                    });
                }
                _entries = list;
                _loaded = true;
            }
            while (_off < _entries!.Count)
            {
                Errno err = cb.Handle(_entries[(int)_off]);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _off++;
            }
            return Errno.NOERRNO;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    if (offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    _off = offset;
                    if (offset == 0)
                    {
                        _loaded = false;
                        _entries = null;
                    }
                    result = _off;
                    return Errno.NOERRNO;
                case Linux.SEEK_CUR:
                {
                    long next = _off + offset;
                    if (next < 0)
                    {
                        return Errno.EINVAL;
                    }
                    _off = next;
                    result = _off;
                    return Errno.NOERRNO;
                }
                default:
                    return Errno.EINVAL;
            }
        }
    }
}
