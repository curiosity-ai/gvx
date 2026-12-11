// Port of pkg/gvx/image_volumes.go: a tmpfs for each OCI Config.Volumes path
// that no user mount covers, seeded with the lower-layer contents.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using Linux = Gvx.Abi.Linux;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    private const int ImageVolumeMaxDepth = 64;
    private const long ImageVolumeMinBudgetBytes = 16 << 20;
    private const int ImageVolumeCopyBufSize = 64 << 10;

    // Go: vfsInoKey.
    private readonly record struct VfsInoKey(uint DevMajor, uint DevMinor, ulong Ino);

    // Go: imageVolumeCopyBudget.
    private sealed class ImageVolumeCopyBudget
    {
        public long Entries;
        public long MaxEntries;
        public long Bytes;
        public long MaxBytes;
        public bool CappedByMemory;

        public void TakeEntry()
        {
            Entries++;
            if (Entries > MaxEntries)
            {
                throw new GuestVfsException($"image volume entry count exceeds limit ({MaxEntries}; raise fs.image_volume.max_copy_entries): {Errno.ENOSPC.Message()}", Errno.ENOSPC);
            }
        }

        public void TakeBytes(long n)
        {
            Bytes += n;
            if (Bytes > MaxBytes)
            {
                if (CappedByMemory)
                {
                    throw new GuestVfsException($"image volume copied size exceeds limit ({MaxBytes} bytes, capped by --memory; raise --memory): {Errno.ENOSPC.Message()}", Errno.ENOSPC);
                }
                throw new GuestVfsException($"image volume copied size exceeds limit ({MaxBytes} bytes; raise fs.image_volume.max_copy_bytes): {Errno.ENOSPC.Message()}", Errno.ENOSPC);
            }
        }
    }

    private readonly record struct PlannedImageVolume(string Canonical, bool Exists, Statx RootStat);

    private readonly record struct PreparedImageVolume(string Canonical, bool Exists, VirtualDentry DstVD);

    /// <summary>
    /// A clean, non-root guest path outside every kernel-owned tree and
    /// /dev/shm (Go: validateImageVolumePath).
    /// </summary>
    internal static bool ValidateImageVolumePath(string p)
    {
        if (p.Contains('\0'))
        {
            return false;
        }
        try
        {
            GvxSdk.ValidateGuestPath(p);
        }
        catch (GvxException)
        {
            return false;
        }
        return p != "/dev/shm" && !p.StartsWith("/dev/shm/", StringComparison.Ordinal);
    }

    /// <summary>
    /// Mounts an ephemeral tmpfs for each image volume that no user mount
    /// covers, copying the lower-layer directory first (Go: mountImageVolumes).
    /// </summary>
    private void MountImageVolumes(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        if (_resolvedImg is null || _resolvedImg.Config.Volumes is not { Count: > 0 })
        {
            return;
        }
        List<string>? rawVols = _resolvedImg.Config.VolumeList();
        if (rawVols is null || rawVols.Count == 0)
        {
            return;
        }
        long maxVolumes = _cfg.Tuning.Int(TuningKeys.FSImageVolumeMaxCount);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var planned = new List<PlannedImageVolume>();
        foreach (string volPath in rawVols)
        {
            if (!ValidateImageVolumePath(volPath))
            {
                continue;
            }
            PlannedImageVolume? target;
            try
            {
                target = ResolveImageVolumeTarget(sctx, vfsObj, creds, root, volPath);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: resolve image volume {volPath}: {e.Message}", e);
            }
            if (target is not { } t || !seen.Add(t.Canonical))
            {
                continue;
            }
            planned.Add(t);
            if (planned.Count > maxVolumes)
            {
                throw new GuestVfsException($"gvx: image declares more than {maxVolumes} volumes (raise fs.image_volume.max_count): {Errno.ENOSPC.Message()}", Errno.ENOSPC);
            }
        }
        if (planned.Count == 0)
        {
            return;
        }
        planned = [.. planned.OrderBy(static p => p.Canonical.Count(static c => c == '/')).ThenBy(static p => p.Canonical, StringComparer.Ordinal)];

        var childMounts = new HashSet<string>(StringComparer.Ordinal);
        foreach (PlannedImageVolume p in planned)
        {
            childMounts.Add(p.Canonical);
        }
        foreach (SandboxMount m in _mounts)
        {
            childMounts.Add(m.Mount.GuestPath);
        }
        ImageVolumeCopyBudget budget = NewImageVolumeCopyBudget();
        byte[] buf = new byte[ImageVolumeCopyBufSize];

        var prepared = new List<PreparedImageVolume>(planned.Count);
        try
        {
            foreach (PlannedImageVolume target in planned)
            {
                VirtualDentry dstVD;
                try
                {
                    dstVD = PrepareImageVolumeTmpfs(sctx, vfsObj, creds, root, target, childMounts, budget, buf);
                }
                catch (GvxException e)
                {
                    throw GvxErrors.Errorf($"gvx: prepare image volume {target.Canonical}: {e.Message}", e);
                }
                prepared.Add(new PreparedImageVolume(target.Canonical, target.Exists, dstVD));
            }
            foreach (PreparedImageVolume p in prepared)
            {
                if (!p.Exists)
                {
                    try
                    {
                        GvxSdk.VfsEnsureDirAll(sctx, vfsObj, creds, root, p.Canonical, 0x1ED);
                    }
                    catch (GvxException e)
                    {
                        throw GvxErrors.Errorf($"gvx: create image volume mountpoint {p.Canonical}: {e.Message}", e);
                    }
                }
                PathOperation pop = GvxSdk.Pop(root, p.Canonical);
                Errno err = vfsObj.ConnectMountAt(sctx, creds, p.DstVD.Mount, ref pop);
                if (err != Errno.NOERRNO)
                {
                    throw new GuestVfsException($"gvx: connect image volume {p.Canonical}: {err.Message()}", err);
                }
            }
        }
        finally
        {
            foreach (PreparedImageVolume p in prepared)
            {
                p.DstVD.DecRef(sctx);
            }
        }
    }

    // Go: newImageVolumeCopyBudget.
    private ImageVolumeCopyBudget NewImageVolumeCopyBudget()
    {
        long maxBytes = _cfg.Tuning.Size(TuningKeys.FSImageVolumeMaxCopyBytes);
        bool cappedByMemory = false;
        long mem = _cfg.Resources.MemoryBytes;
        if (mem > 0)
        {
            long half = Math.Max(mem / 2, ImageVolumeMinBudgetBytes);
            if (half < maxBytes)
            {
                maxBytes = half;
                cappedByMemory = true;
            }
        }
        return new ImageVolumeCopyBudget
        {
            MaxEntries = _cfg.Tuning.Int(TuningKeys.FSImageVolumeMaxCopyEntries),
            MaxBytes = maxBytes,
            CappedByMemory = cappedByMemory,
        };
    }

    // Go: isCoveredByUserMount.
    private bool IsCoveredByUserMount(string volPath)
    {
        foreach (SandboxMount m in _mounts)
        {
            if (m.Mount.GuestPath == volPath || volPath.StartsWith(m.Mount.GuestPath + "/", StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Walks volPath within root, resolving symbolic links only while they
    /// stay on the root mount, and rejects unmountable targets (Go:
    /// resolveImageVolumeTarget). Null means skip the volume.
    /// </summary>
    private PlannedImageVolume? ResolveImageVolumeTarget(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string volPath)
    {
        string[] parts = (volPath.StartsWith('/') ? volPath[1..] : volPath).Split('/');
        VirtualDentry cur = root;
        cur.IncRef();
        try
        {
            const uint dirStatMask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MTIME;
            Statx lastStat = default;
            for (int idx = 0; idx < parts.Length; idx++)
            {
                byte[] comp = Encoding.UTF8.GetBytes(parts[idx]);
                var lstatPop = new PathOperation { Root = root, Start = cur, Path = Gvx.Fspath.Path.Parse(comp) };
                Errno lerr = vfsObj.StatAt(sctx, creds, ref lstatPop, new StatOptions { Mask = Linux.STATX_TYPE }, out _);
                if (lerr == Errno.ENOENT)
                {
                    if (cur.Mount != root.Mount)
                    {
                        return null;
                    }
                    Errno perr = vfsObj.PathnameReachable(sctx, root, cur, out ByteString anc);
                    if (perr != Errno.NOERRNO)
                    {
                        throw new GuestVfsException(perr.Message(), perr);
                    }
                    var tail = new List<string> { anc.ToString() };
                    tail.AddRange(parts[idx..]);
                    string canonical = Gvx.GoPath.Join([.. tail]);
                    if (!ValidateImageVolumePath(canonical) || IsCoveredByUserMount(canonical))
                    {
                        return null;
                    }
                    return new PlannedImageVolume(canonical, false, default);
                }
                if (lerr is Errno.ENOTDIR or Errno.ELOOP)
                {
                    return null;
                }
                if (lerr != Errno.NOERRNO)
                {
                    throw new GuestVfsException(lerr.Message(), lerr);
                }
                var followPop = new PathOperation { Root = root, Start = cur, Path = Gvx.Fspath.Path.Parse(comp), FollowFinalSymlink = true };
                Errno err = vfsObj.GetDentryAt(sctx, creds, ref followPop, new GetDentryOptions(), out VirtualDentry next);
                if (err != Errno.NOERRNO)
                {
                    if (err is Errno.ENOENT or Errno.ELOOP or Errno.ENOTDIR)
                    {
                        return null;
                    }
                    throw new GuestVfsException(err.Message(), err);
                }
                // Never cross onto /proc, /sys, /dev, or another submount.
                if (next.Mount != root.Mount)
                {
                    next.DecRef(sctx);
                    return null;
                }
                var stPop = new PathOperation { Root = root, Start = next };
                err = vfsObj.StatAt(sctx, creds, ref stPop, new StatOptions { Mask = dirStatMask }, out Statx st);
                if (err != Errno.NOERRNO)
                {
                    next.DecRef(sctx);
                    throw new GuestVfsException(err.Message(), err);
                }
                if ((st.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
                {
                    next.DecRef(sctx);
                    return null;
                }
                cur.DecRef(sctx);
                cur = next;
                lastStat = st;
            }
            if (cur.Mount != root.Mount || cur.Dentry == root.Dentry)
            {
                return null;
            }
            Errno rerr = vfsObj.PathnameReachable(sctx, root, cur, out ByteString canon);
            if (rerr != Errno.NOERRNO)
            {
                throw new GuestVfsException(rerr.Message(), rerr);
            }
            string c = canon.ToString();
            if (!ValidateImageVolumePath(c) || IsCoveredByUserMount(c))
            {
                return null;
            }
            return new PlannedImageVolume(c, true, lastStat);
        }
        finally
        {
            if (cur.Ok())
            {
                cur.DecRef(sctx);
            }
        }
    }

    // Go: prepareImageVolumeTmpfs.
    private static VirtualDentry PrepareImageVolumeTmpfs(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, PlannedImageVolume target, HashSet<string> childMounts, ImageVolumeCopyBudget budget, byte[] buf)
    {
        Errno err = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType().GetFilesystem(sctx, vfsObj, creds, "", new GetFilesystemOptions
        {
            InternalMount = true,
            Data = "",
            InternalData = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts { DisableDefaultSizeLimit = true },
        }, out Filesystem? dstFS, out Dentry? dstRoot);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException($"create tmpfs: {err.Message()}", err);
        }
        Gvx.Sentry.Vfs.Mount dstMnt = vfsObj.NewDisconnectedMount(dstFS!, dstRoot, default);
        dstFS!.DecRef(sctx);
        var dstVD = new VirtualDentry(dstMnt, dstRoot);
        bool ok = false;
        try
        {
            if (target.Exists)
            {
                PathOperation srcPop = GvxSdk.Pop(root, target.Canonical);
                err = vfsObj.GetDentryAt(sctx, creds, ref srcPop, new GetDentryOptions(), out VirtualDentry srcVD);
                if (err != Errno.NOERRNO)
                {
                    throw new GuestVfsException(err.Message(), err);
                }
                try
                {
                    var hardlinks = new Dictionary<VfsInoKey, string>();
                    try
                    {
                        CopyVFSDirTree(sctx, vfsObj, creds, srcVD, dstVD, target.Canonical, "/", 0, childMounts, hardlinks, budget, buf);
                    }
                    catch (GvxException e)
                    {
                        throw GvxErrors.Errorf($"populate volume contents: {e.Message}", e);
                    }
                    err = ApplyVFSStat(sctx, vfsObj, creds, dstVD, "/", target.RootStat);
                    if (err != Errno.NOERRNO)
                    {
                        throw new GuestVfsException($"apply volume root metadata: {err.Message()}", err);
                    }
                }
                finally
                {
                    srcVD.DecRef(sctx);
                }
            }
            else
            {
                PathOperation rootPop = GvxSdk.Pop(dstVD, "/");
                err = vfsObj.SetStatAt(sctx, creds, ref rootPop, new SetStatOptions
                {
                    Stat = new Statx { Mask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID, Mode = 0x1ED },
                });
                if (err != Errno.NOERRNO)
                {
                    throw new GuestVfsException($"set volume root mode: {err.Message()}", err);
                }
            }
            ok = true;
            return dstVD;
        }
        finally
        {
            if (!ok)
            {
                dstVD.DecRef(sctx);
            }
        }
    }

    // Go: copyVFSDirTree.
    private static void CopyVFSDirTree(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry srcRoot, VirtualDentry dstRoot, string volCanonical, string relDir, int depth, HashSet<string> childMounts, Dictionary<VfsInoKey, string> hardlinks, ImageVolumeCopyBudget budget, byte[] buf)
    {
        if (depth > ImageVolumeMaxDepth)
        {
            throw new GvxException($"directory nesting exceeds {ImageVolumeMaxDepth} levels at {relDir}");
        }
        PathOperation srcDirPop = GvxSdk.Pop(srcRoot, relDir);
        var dopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        Errno err = vfsObj.OpenAt(sctx, creds, ref srcDirPop, ref dopts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException(err.Message(), err);
        }
        var names = new List<string>();
        Errno iterErr = fd!.IterDirents(sctx, new IterDirentsCallbackFunc(d =>
        {
            string name = d.Name.ToString();
            if (name is not "." and not "..")
            {
                names.Add(name);
            }
            return Errno.NOERRNO;
        }));
        fd.DecRef(sctx);
        if (iterErr != Errno.NOERRNO)
        {
            throw new GuestVfsException(iterErr.Message(), iterErr);
        }
        const uint statMask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MTIME | Linux.STATX_INO | Linux.STATX_NLINK | Linux.STATX_SIZE;
        foreach (string name in names)
        {
            budget.TakeEntry();
            string rel = Gvx.GoPath.Join(relDir, name);
            string absChild = Gvx.GoPath.Join(volCanonical, rel);
            PathOperation srcPop = GvxSdk.Pop(srcRoot, rel);
            err = vfsObj.StatAt(sctx, creds, ref srcPop, new StatOptions { Mask = statMask }, out Statx st);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException($"stat {rel}: {err.Message()}", err);
            }
            PathOperation dstPop = GvxSdk.Pop(dstRoot, rel);
            switch (st.Mode & Linux.S_IFMT)
            {
                case Linux.S_IFDIR:
                    {
                        var mopts = new MkdirOptions { Mode = new FileMode((ushort)(st.Mode & 0xFFF)) };
                        err = vfsObj.MkdirAt(sctx, creds, ref dstPop, ref mopts);
                        if (err != Errno.NOERRNO)
                        {
                            throw new GuestVfsException($"mkdir {rel}: {err.Message()}", err);
                        }
                        // A descendant mount point populates or replaces its own tree.
                        if (!childMounts.Contains(absChild))
                        {
                            CopyVFSDirTree(sctx, vfsObj, creds, srcRoot, dstRoot, volCanonical, rel, depth + 1, childMounts, hardlinks, budget, buf);
                        }
                        err = ApplyVFSStat(sctx, vfsObj, creds, dstRoot, rel, st);
                        if (err != Errno.NOERRNO)
                        {
                            throw new GuestVfsException($"setstat {rel}: {err.Message()}", err);
                        }
                        break;
                    }
                case Linux.S_IFREG:
                    {
                        var key = new VfsInoKey(st.DevMajor, st.DevMinor, st.Ino);
                        if (st.Nlink > 1 && hardlinks.TryGetValue(key, out string? existing))
                        {
                            PathOperation oldPop = GvxSdk.Pop(dstRoot, existing);
                            err = vfsObj.LinkAt(sctx, creds, ref oldPop, ref dstPop);
                            if (err != Errno.NOERRNO)
                            {
                                throw new GuestVfsException($"link {rel} -> {existing}: {err.Message()}", err);
                            }
                            continue;
                        }
                        try
                        {
                            CopyVFSRegularFile(sctx, vfsObj, creds, srcRoot, dstRoot, rel, st, budget, buf);
                        }
                        catch (GvxException e)
                        {
                            throw GvxErrors.Errorf($"copy file {rel}: {e.Message}", e);
                        }
                        err = ApplyVFSStat(sctx, vfsObj, creds, dstRoot, rel, st);
                        if (err != Errno.NOERRNO)
                        {
                            throw new GuestVfsException($"setstat {rel}: {err.Message()}", err);
                        }
                        if (st.Nlink > 1)
                        {
                            hardlinks[key] = rel;
                        }
                        break;
                    }
                case Linux.S_IFLNK:
                    {
                        PathOperation rlPop = GvxSdk.Pop(srcRoot, rel);
                        err = vfsObj.ReadlinkAt(sctx, creds, ref rlPop, out ByteString target);
                        if (err != Errno.NOERRNO)
                        {
                            throw new GuestVfsException($"readlink {rel}: {err.Message()}", err);
                        }
                        err = vfsObj.SymlinkAt(sctx, creds, ref dstPop, target);
                        if (err != Errno.NOERRNO)
                        {
                            throw new GuestVfsException($"symlink {rel}: {err.Message()}", err);
                        }
                        // Preserve ownership and the timestamp; chmod does not apply to symbolic links.
                        PathOperation sPop = GvxSdk.Pop(dstRoot, rel);
                        _ = vfsObj.SetStatAt(sctx, creds, ref sPop, new SetStatOptions
                        {
                            Stat = new Statx { Mask = Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MTIME, UID = st.UID, GID = st.GID, Mtime = st.Mtime },
                        });
                        break;
                    }
                case Linux.S_IFIFO or Linux.S_IFCHR or Linux.S_IFBLK:
                    err = vfsObj.MknodAt(sctx, creds, ref dstPop, new MknodOptions { Mode = new FileMode(st.Mode), DevMajor = st.RdevMajor, DevMinor = st.RdevMinor });
                    if (err != Errno.NOERRNO)
                    {
                        throw new GuestVfsException($"mknod {rel}: {err.Message()}", err);
                    }
                    err = ApplyVFSStat(sctx, vfsObj, creds, dstRoot, rel, st);
                    if (err != Errno.NOERRNO)
                    {
                        throw new GuestVfsException($"setstat {rel}: {err.Message()}", err);
                    }
                    break;
                default:
                    // Stale Unix socket entries in a layer have no listener and are skipped.
                    break;
            }
        }
    }

    // Go: copyVFSRegularFile.
    private static void CopyVFSRegularFile(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry srcRoot, VirtualDentry dstRoot, string rel, Statx st, ImageVolumeCopyBudget budget, byte[] buf)
    {
        PathOperation srcPop = GvxSdk.Pop(srcRoot, rel);
        var ropts = new OpenOptions { Flags = Linux.O_RDONLY };
        Errno err = vfsObj.OpenAt(sctx, creds, ref srcPop, ref ropts, out FileDescription? srcFD);
        if (err != Errno.NOERRNO)
        {
            throw new GuestVfsException(err.Message(), err);
        }
        try
        {
            PathOperation dstPop = GvxSdk.Pop(dstRoot, rel);
            var wopts = new OpenOptions { Flags = Linux.O_WRONLY | Linux.O_CREAT | Linux.O_EXCL, Mode = new FileMode((ushort)(st.Mode & 0xFFF)) };
            err = vfsObj.OpenAt(sctx, creds, ref dstPop, ref wopts, out FileDescription? dstFD);
            if (err != Errno.NOERRNO)
            {
                throw new GuestVfsException(err.Message(), err);
            }
            try
            {
                while (true)
                {
                    Errno rerr = srcFD!.Read(sctx, IOSequence.OfBytes(buf), default, out long n);
                    if (n > 0)
                    {
                        budget.TakeBytes(n);
                        long written = 0;
                        while (written < n)
                        {
                            Errno werr = dstFD!.Write(sctx, IOSequence.OfBytes(buf[(int)written..(int)n]), default, out long w);
                            if (werr != Errno.NOERRNO)
                            {
                                throw new GuestVfsException(werr.Message(), werr);
                            }
                            if (w <= 0)
                            {
                                throw new GvxException("short write");
                            }
                            written += w;
                        }
                    }
                    if (rerr == GoErr.EOF)
                    {
                        break;
                    }
                    if (rerr != Errno.NOERRNO)
                    {
                        throw new GuestVfsException(rerr.Message(), rerr);
                    }
                    if (n == 0)
                    {
                        break;
                    }
                }
            }
            finally
            {
                dstFD!.DecRef(sctx);
            }
        }
        finally
        {
            srcFD!.DecRef(sctx);
        }
    }

    // Go: applyVFSStat.
    private static Errno ApplyVFSStat(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string rel, Statx st)
    {
        PathOperation pop = GvxSdk.Pop(root, rel);
        return vfsObj.SetStatAt(sctx, creds, ref pop, new SetStatOptions
        {
            Stat = new Statx
            {
                Mask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MTIME,
                Mode = (ushort)(st.Mode & 0xFFF),
                UID = st.UID,
                GID = st.GID,
                Mtime = st.Mtime,
            },
        });
    }
}
