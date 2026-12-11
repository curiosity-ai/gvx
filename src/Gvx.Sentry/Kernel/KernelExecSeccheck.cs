// Port of the seccheck parts of pkg/sentry/kernel/task_exec.go
// (execveSeccheckInfo, execveFdInfo, pipeProcInfo, sockAddrToProto) and
// file_hash.go (resolveBinaryHashes, computeBinaryHashes).

using System.Security.Cryptography;
using Google.Protobuf;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using OverlayPkg = Gvx.Sentry.Fsimpl.Overlay.Overlay;
using PbTimespec = Gvx.Sentry.Seccheck.Points.Proto.Timespec;
using SeccheckPkg = Gvx.Sentry.Seccheck.Seccheck;
using SocketPkg = Gvx.Sentry.Socket;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;
using VFSPipeFD = Gvx.Sentry.Kernel.Pipe.VFSPipeFD;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    private readonly struct ExecveVisitor(Task t, FieldSet fields, ExecveInfo info) : ISinkVisitor
    {
        public GoError? Visit(ISink sink) => sink.Execve(t, fields, info);
    }

    // The seccheck part of Go's execveWithImage. Returns the errno of the
    // first sink that fails.
    internal Errno SendExecveSeccheck(ByteString[] argv, ByteString[] envv, FileDescription? executable, string pathname, string execfn)
    {
        var (fields, info) = ExecveSeccheckInfo(argv, envv, executable, pathname, execfn);
        var v = new ExecveVisitor(this, fields, info);
        var err = SeccheckPkg.Global.SentToSinks(ref v);
        return err is null ? Errno.NOERRNO : SinkErrno(err);
    }

    // Go: execveSeccheckInfo.
    private (FieldSet, ExecveInfo) ExecveSeccheckInfo(ByteString[] argv, ByteString[] envv, FileDescription? executable, string pathname, string execfn)
    {
        var fields = SeccheckPkg.Global.GetFieldSet(Point.Execve);
        var info = new ExecveInfo { Execfn = execfn };
        foreach (var a in argv)
        {
            info.Argv.Add(a.ToString());
        }
        foreach (var e in envv)
        {
            info.Env.Add(e.ToString());
        }

        // executable is null if opening the binary failed early or if the
        // point was checked before opening. File metadata needs an open file.
        if (executable is not null)
        {
            info.BinaryPath = pathname;
            if (fields.Local.Contains(Field.SentryExecveBinaryInfo))
            {
                // IsCopiedUp is true for any file on the upper layer,
                // including files created there.
                info.BinaryOverlayfsUpper = OverlayPkg.IsCopiedUp(executable.Dentry());
                info.BinaryOverlayfsLower = OverlayPkg.IsOnLower(executable.Dentry());
                info.BinaryInMemfd = TmpfsPkg.IsMemfd(executable);
                var statOpts = new StatOptions
                {
                    Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_INO | Linux.STATX_CTIME | Linux.STATX_SIZE | Linux.STATX_NLINK,
                };
                if (executable.Stat(this, statOpts, out var stat) == Errno.NOERRNO)
                {
                    if ((stat.Mask & (Linux.STATX_TYPE | Linux.STATX_MODE)) == (Linux.STATX_TYPE | Linux.STATX_MODE))
                    {
                        info.BinaryMode = stat.Mode;
                    }
                    if ((stat.Mask & Linux.STATX_UID) != 0)
                    {
                        info.BinaryUid = stat.UID;
                    }
                    if ((stat.Mask & Linux.STATX_GID) != 0)
                    {
                        info.BinaryGid = stat.GID;
                    }
                    if ((stat.Mask & Linux.STATX_INO) != 0)
                    {
                        info.BinaryIno = stat.Ino;
                    }
                    if ((stat.Mask & Linux.STATX_CTIME) != 0)
                    {
                        info.BinaryCtime = new PbTimespec { Sec = stat.Ctime.Sec, Nsec = stat.Ctime.Nsec };
                    }
                    if ((stat.Mask & Linux.STATX_SIZE) != 0)
                    {
                        info.BinarySize = (long)stat.Size;
                    }
                    if ((stat.Mask & Linux.STATX_NLINK) != 0)
                    {
                        info.BinaryNlink = stat.Nlink;
                    }
                }
            }

            if (fields.Local.Contains(Field.SentryExecveBinarySHA256) || fields.Local.Contains(Field.SentryExecveBinarySHA1))
            {
                // Only one global seccheck session exists, so the cache
                // comes from Global.
                if (SeccheckPkg.Global.ExecveHashCache() is { } cache)
                {
                    var opts = cache.Opts();
                    if (opts.SHA256 || opts.SHA1)
                    {
                        var hashes = ResolveBinaryHashes(executable, cache);
                        if (opts.SHA256 && hashes.SHA256 is not null)
                        {
                            info.BinarySha256 = Google.Protobuf.ByteString.CopyFrom(hashes.SHA256);
                        }
                        if (opts.SHA1 && hashes.SHA1 is not null)
                        {
                            info.BinarySha1 = Google.Protobuf.ByteString.CopyFrom(hashes.SHA1);
                        }
                    }
                }
            }
        }

        if (fields.Local.Contains(Field.SentryExecveFdInfo))
        {
            info.Stdin = ExecveFdInfo(0);
            info.Stdout = ExecveFdInfo(1);
            info.Stderr = ExecveFdInfo(2);
        }

        if (fields.Local.Contains(Field.SentryExecvePipeProcInfo))
        {
            FillPipeProcInfo(fields, info);
        }

        if (!fields.Context.Empty())
        {
            info.ContextData = new ContextData();
            LoadSeccheckData(this, fields.Context, info.ContextData);
        }
        return (fields, info);
    }

    // Finds the siblings at the other ends of the stdin and stdout pipes.
    private void FillPipeProcInfo(FieldSet fields, ExecveInfo info)
    {
        Pipe.Pipe? pipeIn = null, pipeOut = null;
        if (GetFile(0) is { } fileIn)
        {
            if (fileIn.Impl() is VFSPipeFD pfd)
            {
                pipeIn = pfd.Pipe();
            }
            fileIn.DecRef(this);
        }
        if (GetFile(1) is { } fileOut)
        {
            if (fileOut.Impl() is VFSPipeFD pfd)
            {
                pipeOut = pfd.Pipe();
            }
            fileOut.DecRef(this);
        }
        if (pipeIn is null && pipeOut is null)
        {
            return;
        }
        // Only now look at the parent: Parent takes the PID namespace lock.
        if (Parent() is not { } parent)
        {
            return;
        }
        foreach (var child in parent.Children())
        {
            if (child == this)
            {
                continue;
            }
            // Stop once every applicable peer is found.
            if ((pipeIn is null || info.PipeInputProc is not null) && (pipeOut is null || info.PipeOutputProc is not null))
            {
                break;
            }
            FileDescription? childIn = null, childOut = null;
            child.WithMuLocked(c =>
            {
                if (c.FDTable() is { } fdt)
                {
                    if (pipeIn is not null && info.PipeInputProc is null)
                    {
                        childOut = fdt.Get(1, out _);
                    }
                    if (pipeOut is not null && info.PipeOutputProc is null)
                    {
                        childIn = fdt.Get(0, out _);
                    }
                }
            });
            // A sibling that writes t's stdin pipe through its stdout.
            if (childOut is not null)
            {
                if (childOut.Impl() is VFSPipeFD pfd && pfd.Pipe() == pipeIn)
                {
                    info.PipeInputProc = PipeProcInfo(child, fields.Context);
                }
                childOut.DecRef(this);
            }
            // A sibling that reads t's stdout pipe through its stdin.
            if (childIn is not null)
            {
                if (childIn.Impl() is VFSPipeFD pfd && pfd.Pipe() == pipeOut)
                {
                    info.PipeOutputProc = PipeProcInfo(child, fields.Context);
                }
                childIn.DecRef(this);
            }
        }
    }

    // Go: pipeProcInfo.
    private static PipeProcInfo PipeProcInfo(Task t, FieldMask mask)
    {
        var p = new PipeProcInfo();
        string cwd = "";
        if (mask.Contains(Field.CtxtCwd))
        {
            cwd = GetTaskCurrentWorkingDirectory(t);
        }
        t.K.Tasks!.Mu.RLock();
        try
        {
            var ctx = new ContextData();
            LoadSeccheckDataLocked(t, mask, ctx, cwd);
            p.ContextData = ctx;
        }
        finally
        {
            t.K.Tasks!.Mu.RUnlock();
        }
        return p;
    }

    // Go: sockAddrToProto.
    private static (SocketIp? Ip, uint Family) SockAddrToProto(ISockAddr? sa) => sa switch
    {
        SockAddrInet a => (new SocketIp { Family = a.Family, Ip = Google.Protobuf.ByteString.CopyFrom(a.Addr), Port = a.Port }, a.Family),
        SockAddrInet6 a => (new SocketIp { Family = a.Family, Ip = Google.Protobuf.ByteString.CopyFrom(a.Addr), Port = a.Port }, a.Family),
        SockAddrUnix a => (new SocketIp { Family = a.Family }, a.Family),
        _ => (null, 0),
    };

    // Go: execveFdInfo.
    private FdInfo? ExecveFdInfo(int fd)
    {
        var file = GetFile(fd);
        if (file is null)
        {
            return null;
        }
        try
        {
            var pbfd = new FdInfo { Path = file.MappedName(this) };
            var statOpts = new StatOptions { Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_INO };
            if (file.Stat(this, statOpts, out var stat) == Errno.NOERRNO)
            {
                if ((stat.Mask & (Linux.STATX_TYPE | Linux.STATX_MODE)) == (Linux.STATX_TYPE | Linux.STATX_MODE))
                {
                    pbfd.Mode = stat.Mode;
                }
                if ((stat.Mask & Linux.STATX_INO) != 0)
                {
                    pbfd.Ino = stat.Ino;
                }
            }
            if (file.Impl() is SocketPkg.ISocket sops)
            {
                pbfd.Socket = new SocketInfo();
                if (sops.GetSockName(this, out var local, out _) is null)
                {
                    (pbfd.Socket.Local, pbfd.Socket.Family) = SockAddrToProto(local);
                }
                if (sops.GetPeerName(this, out var remote, out _) is null)
                {
                    (pbfd.Socket.Remote, pbfd.Socket.Family) = SockAddrToProto(remote);
                }
            }
            return pbfd;
        }
        finally
        {
            file.DecRef(this);
        }
    }

    // Go: resolveBinaryHashes.
    private ExecveHashes ResolveBinaryHashes(FileDescription executable, ExecveHashCache cache)
    {
        var opts = cache.Opts();
        var statOpts = new StatOptions { Mask = Linux.STATX_TYPE | Linux.STATX_INO | Linux.STATX_SIZE | Linux.STATX_MTIME };
        Errno err = executable.Stat(this, statOpts, out var stat);

        // Only hash files reported as regular, never devices, FIFOs, or
        // directories.
        if (err != Errno.NOERRNO || (stat.Mask & Linux.STATX_TYPE) == 0 || (stat.Mode & Linux.S_IFMT) != Linux.S_IFREG)
        {
            return default;
        }

        // Use the cache only when the filesystem reports inode, size, and
        // mtime.
        const uint need = Linux.STATX_INO | Linux.STATX_SIZE | Linux.STATX_MTIME;
        if (cache.Capacity() > 0 && (stat.Mask & need) == need)
        {
            var key = new ExecveKey(executable.Mount().ID, stat.Ino, stat.Size, stat.Mtime.Sec, stat.Mtime.Nsec);
            bool ok = cache.Lookup(key, out var hit);
            var got256 = hit.SHA256;
            var got1 = hit.SHA1;
            bool compute256 = opts.SHA256 && (got256?.Length ?? 0) == 0;
            bool compute1 = opts.SHA1 && (got1?.Length ?? 0) == 0;
            if (!compute256 && !compute1 && ok)
            {
                return new ExecveHashes { SHA256 = got256, SHA1 = got1 };
            }
            if (compute256 || compute1)
            {
                var newHashes = ComputeBinaryHashes(executable, new ExecveHashOptions { SHA256 = compute256, SHA1 = compute1 });
                if (compute256 && newHashes.SHA256 is not null)
                {
                    got256 = newHashes.SHA256;
                }
                if (compute1 && newHashes.SHA1 is not null)
                {
                    got1 = newHashes.SHA1;
                }
                if ((got256?.Length ?? 0) > 0 || (got1?.Length ?? 0) > 0)
                {
                    cache.Add(key, new ExecveHashes { SHA256 = got256, SHA1 = got1 });
                }
            }
            return new ExecveHashes { SHA256 = got256, SHA1 = got1 };
        }
        // Without the attributes, hash directly and skip the cache.
        return ComputeBinaryHashes(executable, opts);
    }

    // Go: computeBinaryHashes. Reads 1 MiB at a time and hashes in one pass.
    private ExecveHashes ComputeBinaryHashes(FileDescription executable, ExecveHashOptions opts)
    {
        using var h256 = opts.SHA256 ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256) : null;
        using var h1 = opts.SHA1 ? IncrementalHash.CreateHash(HashAlgorithmName.SHA1) : null;
        var buf = new byte[1024 * 1024];
        var dest = IOSequence.OfBytes(buf);
        long offset = 0;
        while (true)
        {
            Errno err = executable.PRead(this, dest, offset, default, out long read);
            if (err == Errno.NOERRNO)
            {
                h256?.AppendData(buf, 0, (int)read);
                h1?.AppendData(buf, 0, (int)read);
                offset += read;
            }
            else if (err == GoErr.EOF)
            {
                if (read > 0)
                {
                    h256?.AppendData(buf, 0, (int)read);
                    h1?.AppendData(buf, 0, (int)read);
                }
                return new ExecveHashes { SHA256 = h256?.GetHashAndReset(), SHA1 = h1?.GetHashAndReset() };
            }
            else
            {
                Log.Warningf($"Failed to read executable for binary hash computation: {err.Message()}");
                return default;
            }
        }
    }
}
