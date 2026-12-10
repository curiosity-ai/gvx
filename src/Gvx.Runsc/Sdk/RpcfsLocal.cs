// Port of pkg/gvx/rpcfs_local.go (openLocalRPCFSClient, localRPCFSClient,
// localStableIno, validateLocalSymlinkTarget) and the serve mount half of
// mounts.go (openServeMountsForRestore, closeServeMounts): a ServeMount
// that names a host path reattaches its restored rpcfs mount to a client
// backed by a hostfs.Workspace that Restore opens before the host lockdown.
// ServeMount and ParseServeMount are in Config.cs and Mounts.cs.

using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;
using Linux = Gvx.Abi.Linux;
using RpcfsClient = Gvx.Sentry.Fsimpl.Rpcfs.IClient;
using RpcfsEntry = Gvx.Sentry.Fsimpl.Rpcfs.Entry;

namespace Gvx.Sdk;

// Go: sandboxServeMount.
internal sealed class SandboxServeMount
{
    public required ServeMount Mount;

    /// <summary>The host path Restore opened; empty for a ServeMount with a Client.</summary>
    public string HostPath = "";

    public bool SingleFile;

    public RpcfsClient? Client;

    /// <summary>The client Restore opened and closes with the sandbox.</summary>
    public RpcfsClient? LocalClient;
}

public sealed partial class Sandbox
{
    private List<SandboxServeMount> _serveMounts = [];

    // Go: openServeMountsForRestore.
    private void OpenServeMountsForRestore()
    {
        foreach (ServeMount sm in _cfg.ServeMounts ?? [])
        {
            var entry = new SandboxServeMount { Mount = sm, SingleFile = sm.SingleFile, Client = sm.Client };
            if (sm.Client is null)
            {
                string absHost = HostFiles.Abs(sm.HostPath);
                foreach (SandboxMount m in _mounts)
                {
                    if (m.Workspace is null)
                    {
                        continue;
                    }
                    string metaDir = m.Workspace.MetaDir();
                    if (metaDir.Length == 0)
                    {
                        continue;
                    }
                    if (GvxSdk.SameHostPath(absHost, metaDir) || GvxSdk.HostPathContainsStrict(absHost, metaDir) || GvxSdk.HostPathContainsStrict(metaDir, absHost))
                    {
                        throw GvxErrors.Errorf($"gvx: serve mount {sm.GuestPath} host path {GoText.Quote(sm.HostPath)} overlaps mount {m.Mount.GuestPath} MetaDir: {GvxErrors.ErrInvalidConfig.Message}", GvxErrors.ErrInvalidConfig);
                    }
                }
                LocalRPCFSClient cli = LocalRPCFSClient.Open(sm.HostPath, sm.ReadOnly);
                entry.HostPath = cli.HostPath;
                entry.SingleFile = cli.SingleFile;
                entry.LocalClient = cli;
                entry.Client = cli;
            }
            _serveMounts.Add(entry);
        }
    }

    // Go: closeServeMounts.
    private void CloseServeMounts()
    {
        foreach (SandboxServeMount sm in _serveMounts)
        {
            _ = sm.LocalClient?.Close();
        }
        _serveMounts = [];
    }

    // The serve mounts as validateCheckpointManifest sees them: the
    // single-file mode of an opened host path replaces the configured one.
    private List<ServeMount> EffectiveServeMounts()
    {
        var out_ = new List<ServeMount>(_serveMounts.Count);
        foreach (SandboxServeMount sm in _serveMounts)
        {
            out_.Add(sm.Mount with { SingleFile = sm.SingleFile, Client = sm.Client });
        }
        return out_;
    }
}

/// <summary>An rpcfs client backed by a pre-opened hostfs Workspace (Go: localRPCFSClient).</summary>
internal sealed class LocalRPCFSClient : RpcfsClient, Gvx.Sentry.Fsimpl.Rpcfs.IChunkSizer
{
    private readonly Workspace _ws;
    private readonly Lock _mu = new();
    private bool _closed;

    private LocalRPCFSClient(Workspace ws)
    {
        _ws = ws;
        SingleFile = ws.SingleFile();
        ReadOnly = ws.ReadOnly();
        HostPath = ws.HostPath();
    }

    public bool SingleFile { get; }

    public bool ReadOnly { get; }

    public string HostPath { get; }

    // Go: openLocalRPCFSClient. Opens hostPath through hostfs.Workspace
    // before the host lockdown, so every operation goes through the
    // lockdown's containment layer.
    internal static LocalRPCFSClient Open(string hostPath, bool readOnly)
    {
        string abs = HostFiles.Abs(hostPath);
        HostPathType kind;
        try
        {
            kind = GvxSdk.ClassifyHostPath(abs);
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: serve mount {GoText.Quote(abs)}: {e.Message}", GvxErrors.ErrInvalidConfig);
        }
        if (kind == HostPathType.Missing)
        {
            throw new GvxException($"gvx: serve mount {GoText.Quote(abs)} does not exist");
        }
        if (kind == HostPathType.File)
        {
            if (!HostFiles.EvalSymlinks(abs, out string resolved))
            {
                throw new GvxException($"gvx: resolve serve file {GoText.Quote(abs)}: lstat {abs}: no such file or directory");
            }
            abs = resolved;
        }
        string? err = Workspace.TryOpenWorkspace(abs, new WorkspaceOpenOptions { ReadOnly = readOnly }, out Workspace? ws);
        if (err is not null)
        {
            throw new GvxException($"gvx: open serve mount {GoText.Quote(abs)}: {err}");
        }
        return new LocalRPCFSClient(ws!);
    }

    public long MaxChunkBytes() => 256 << 10;

    public Errno Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return Errno.NOERRNO;
            }
            _closed = true;
        }
        return _ws.Close();
    }

    // Go: resolveRel.
    private Errno ResolveRel(string raw, string op, out string rel)
    {
        rel = "";
        if (raw.Contains('\0', StringComparison.Ordinal))
        {
            return Errno.EINVAL;
        }
        string norm = raw.Replace('\\', '/');
        foreach (string seg in norm.Split('/'))
        {
            if (seg == "..")
            {
                return Errno.EINVAL;
            }
        }
        string cleaned = GoPath.Clean("/" + norm)[1..];
        if (cleaned.Length == 0)
        {
            cleaned = ".";
        }
        if (!SingleFile)
        {
            rel = cleaned;
            return Errno.NOERRNO;
        }
        if (cleaned != ".")
        {
            return Errno.ENOTDIR;
        }
        switch (op)
        {
            case "readdir" or "create" or "mkdir" or "symlink":
                return Errno.ENOTDIR;
            case "unlink" or "rmdir" or "rename":
                return Errno.EBUSY;
            case "readlink":
                return Errno.EINVAL;
        }
        rel = ".";
        return Errno.NOERRNO;
    }

    // Go: localStableIno. rel holds one char per byte.
    internal static ulong LocalStableIno(string rel)
    {
        if (rel is "." or "")
        {
            return 1;
        }
        // FNV-1a, 64 bits (hash/fnv New64a).
        ulong h = 14695981039346656037UL;
        foreach (char c in rel)
        {
            h ^= (byte)c;
            h *= 1099511628211UL;
        }
        return h <= 1 ? 2 : h;
    }

    // Go: entryFromAttr.
    private RpcfsEntry EntryFromAttr(string rel, string name, in POSIXAttr attr, long size)
    {
        uint nlink = (attr.Mode & Linux.S_IFMT) == Linux.S_IFDIR ? 2u : 1u;
        ulong ino = LocalStableIno(rel);
        if (SingleFile)
        {
            ino = 1;
            name = "";
        }
        return new RpcfsEntry
        {
            Name = name,
            Ino = ino,
            Mode = attr.Mode,
            Size = size,
            Nlink = nlink,
            UID = attr.UID,
            GID = attr.GID,
            AtimeNS = attr.Atime,
            MtimeNS = attr.Mtime,
            CtimeNS = attr.Ctime,
            LinkTarget = attr.Symlink,
        };
    }

    private static Errno Tr(Errno err) => HostfsErrors.TranslateError(err);

    public Errno Stat(CancellationToken ct, string relPath, out RpcfsEntry e)
    {
        e = default;
        Errno err = ResolveRel(relPath, "stat", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = _ws.Stat(rel, out POSIXAttr attr, out long size);
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        e = EntryFromAttr(rel, GoPath.Base(rel), attr, size);
        return Errno.NOERRNO;
    }

    public Errno Readdir(CancellationToken ct, string relPath, out List<RpcfsEntry>? entries)
    {
        entries = null;
        Errno err = ResolveRel(relPath, "readdir", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = _ws.ReadDirChildren(rel, out List<DirChild> children);
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        var out_ = new List<RpcfsEntry>(children.Count);
        foreach (DirChild ch in children)
        {
            string childRel = rel != "." ? rel + "/" + ch.Name : ch.Name;
            out_.Add(EntryFromAttr(childRel, ch.Name, ch.Attr, ch.Size));
        }
        entries = out_;
        return Errno.NOERRNO;
    }

    public Errno Read(CancellationToken ct, string relPath, long offset, long length, out byte[]? data)
    {
        data = null;
        Errno err = ResolveRel(relPath, "read", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (offset < 0 || length < 0)
        {
            return Errno.EINVAL;
        }
        if (length == 0)
        {
            return Errno.NOERRNO;
        }
        err = _ws.OpenFile(rel, Workspace.OpenReadOnly, 0, out int fd);
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        try
        {
            byte[] buf = new byte[Math.Min(length, MaxChunkBytes())];
            err = Workspace.ReadFileAt(fd, buf, offset, out int n);
            if (err != Errno.NOERRNO && err != GoErr.EOF)
            {
                return Tr(err);
            }
            if (n == 0 && err == GoErr.EOF)
            {
                return GoErr.EOF;
            }
            data = n == buf.Length ? buf : buf[..n];
            return Errno.NOERRNO;
        }
        finally
        {
            _ = Workspace.CloseFile(fd);
        }
    }

    public Errno Write(CancellationToken ct, string relPath, long offset, ReadOnlyMemory<byte> data, out long written)
    {
        written = 0;
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "write", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        err = _ws.OpenFile(rel, Workspace.OpenWriteOnly, 0, out int fd);
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        err = Workspace.WriteFileAt(fd, data.Span, offset, out int n);
        Errno closeErr = Workspace.CloseFile(fd);
        written = n;
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        return closeErr != Errno.NOERRNO ? Tr(closeErr) : Errno.NOERRNO;
    }

    public Errno Create(CancellationToken ct, string relPath, uint mode, uint flags, out RpcfsEntry e)
    {
        e = default;
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "create", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int osFlags = Workspace.OpenReadWrite | Workspace.OpenCreate;
        if ((flags & Linux.O_EXCL) != 0)
        {
            osFlags |= Workspace.OpenExclusive;
        }
        if ((flags & Linux.O_TRUNC) != 0)
        {
            osFlags |= Workspace.OpenTruncate;
        }
        uint perm = mode & 0x1FF /* 0777 */;
        if (perm == 0)
        {
            perm = 0x1A4 /* 0644 */;
        }
        err = _ws.OpenFile(rel, osFlags, perm, out int fd);
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        _ = Workspace.CloseFile(fd);
        err = _ws.Stat(rel, out POSIXAttr attr, out long size);
        if (err != Errno.NOERRNO)
        {
            return Tr(err);
        }
        e = EntryFromAttr(rel, GoPath.Base(rel), attr, size);
        return Errno.NOERRNO;
    }

    public Errno Mkdir(CancellationToken ct, string relPath, uint mode)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "mkdir", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint perm = mode & 0x1FF /* 0777 */;
        if (perm == 0)
        {
            perm = 0x1ED /* 0755 */;
        }
        return Tr(_ws.Mkdir(rel, perm));
    }

    public Errno Unlink(CancellationToken ct, string relPath)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "unlink", out string rel);
        return err != Errno.NOERRNO ? err : Tr(_ws.Unlink(rel));
    }

    public Errno Rmdir(CancellationToken ct, string relPath)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "rmdir", out string rel);
        return err != Errno.NOERRNO ? err : Tr(_ws.Rmdir(rel));
    }

    public Errno Rename(CancellationToken ct, string oldRel, string newRel)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(oldRel, "rename", out string oldClean);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ResolveRel(newRel, "rename", out string newClean);
        return err != Errno.NOERRNO ? err : Tr(_ws.Rename(oldClean, newClean));
    }

    public Errno Truncate(CancellationToken ct, string relPath, long size)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "truncate", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return size < 0 ? Errno.EINVAL : Tr(_ws.Truncate(rel, size));
    }

    public Errno Chmod(CancellationToken ct, string relPath, uint mode)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "chmod", out string rel);
        return err != Errno.NOERRNO ? err : Tr(_ws.Chmod(rel, mode & 0xFFF /* 07777 */));
    }

    public Errno Utimens(CancellationToken ct, string relPath, long atimeNS, long mtimeNS, bool setAtime, bool setMtime)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(relPath, "utimens", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Tr(_ws.Chtimes(rel, setAtime ? atimeNS : null, setMtime ? mtimeNS : null));
    }

    public Errno Readlink(CancellationToken ct, string relPath, out string target)
    {
        target = "";
        Errno err = ResolveRel(relPath, "readlink", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = _ws.Readlink(rel, out target);
        return Tr(err);
    }

    public Errno Symlink(CancellationToken ct, string target, string linkRel)
    {
        if (ReadOnly)
        {
            return Errno.EROFS;
        }
        Errno err = ResolveRel(linkRel, "symlink", out string rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ValidateLocalSymlinkTarget(rel, target);
        return err != Errno.NOERRNO ? err : Tr(_ws.Symlink(target, rel));
    }

    // Go: validateLocalSymlinkTarget.
    internal static Errno ValidateLocalSymlinkTarget(string linkRel, string target)
    {
        if (target.Length == 0 || target.Contains('\0', StringComparison.Ordinal) || target.StartsWith('/') || target.Contains('\\', StringComparison.Ordinal))
        {
            return Errno.EACCES;
        }
        string parent = GoPath.Dir(linkRel);
        if (parent == ".")
        {
            parent = "";
        }
        int depth = parent.Length == 0 ? 0 : parent.Split('/').Length;
        foreach (string seg in target.Split('/'))
        {
            switch (seg)
            {
                case "" or ".":
                    break;
                case "..":
                    depth--;
                    if (depth < 0)
                    {
                        return Errno.EACCES;
                    }
                    break;
                default:
                    depth++;
                    break;
            }
        }
        return Errno.NOERRNO;
    }
}
