// Port of pkg/gvx/control_fs.go: fs.stat, fs.export (a tar stream of guest
// files), and fs.import (a tar stream unpacked into the guest).
//
// Go strings are bytes. Guest paths here are .NET strings with one char per
// byte (Latin-1), so tar names and path arithmetic match Go for any name;
// B and U convert from and to the UTF-16 strings of the JSON messages.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.GvxControl;
using GoIO = Gvx.Oci.GoIO;
using IGoReader = Gvx.Oci.IGoReader;
using TarHeader = Gvx.Oci.TarHeader;
using TarReader = Gvx.Oci.TarReader;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using GoErrorT = Gvx.Errors.GoError;
using GvxStream = Gvx.GvxControl.Stream;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    private const int FsCopyBuf = 64 << 10;

    // A failure inside the export or import walk, with Go's %v text.
    private sealed class FsWalkException(string message) : Exception(message);

    // UTF-16 text to a byte string.
    private static string B(string s) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(s));

    // A byte string to UTF-16 text, as encoding/json writes it.
    private static string U(string s) => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(s));

    private static PathOperation PopB(VirtualDentry root, VirtualDentry start, string p, bool follow) =>
        new() { Root = root, Start = start, Path = Gvx.Fspath.Path.Parse(Encoding.Latin1.GetBytes(p)), FollowFinalSymlink = follow };

    // Go: classifyStatMode.
    private static string ClassifyStatMode(ushort mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFREG => "file",
        Linux.S_IFDIR => "dir",
        Linux.S_IFLNK => "symlink",
        _ => "other",
    };

    // Go: path.Clean("/" + strings.TrimPrefix(p, "/")) over a byte string.
    private static string CleanAbs(string p) => Gvx.GoPath.Clean("/" + (p.StartsWith('/') ? p[1..] : p));

    // Go: statGuestPath. guestPath is a byte string; so is the Path of the result.
    private static (FSStatResponse? Resp, Errno Err) StatGuestPath(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, bool follow)
    {
        string cleaned = CleanAbs(guestPath);
        PathOperation pop = PopB(root, root, cleaned, follow);
        Errno err = vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st);
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.ENOENT || err == Errno.ENOTDIR)
            {
                return (new FSStatResponse { Path = cleaned, Exists = false }, Errno.NOERRNO);
            }
            return (null, err);
        }
        var resp = new FSStatResponse
        {
            Path = cleaned,
            Exists = true,
            Type = ClassifyStatMode(st.Mode),
            Size = (long)st.Size,
            Mode = st.Mode,
            UID = st.UID,
            GID = st.GID,
            MtimeNanos = st.Mtime.ToNsec(),
        };
        if ((st.Mode & Linux.S_IFMT) == Linux.S_IFLNK)
        {
            PathOperation rpop = PopB(root, root, cleaned, follow);
            if (vfsObj.ReadlinkAt(sctx, creds, ref rpop, out ByteString target) == Errno.NOERRNO)
            {
                resp.LinkTarget = Encoding.Latin1.GetString(target.Span);
            }
        }
        return (resp, Errno.NOERRNO);
    }

    // The JSON form of a stat result whose strings are byte strings.
    private static FSStatResponse ToWire(FSStatResponse r)
    {
        r.Path = U(r.Path);
        r.LinkTarget = U(r.LinkTarget);
        return r;
    }

    // Go: handleFSStat.
    private void HandleFSStat(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        FSStatRequest req = DecodeParams<FSStatRequest>(raw);
        if (GoText.TrimSpace(req.Path).Length == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "path is required");
        }
        (KernelT k, _) = ActiveKernelChecked(ctx);
        IContext sctx = k.SupervisorContext();
        (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            (FSStatResponse? st, Errno err) = StatGuestPath(sctxWithRoot, k.VFS(), creds, root, B(req.Path), req.FollowLink);
            if (err != Errno.NOERRNO)
            {
                throw ControlErrors.New(ErrorCode.Internal, $"stat {GoText.Quote(req.Path)}: {err.Message()}");
            }
            stream.Reply(ToWire(st!));
        }
        finally
        {
            root.DecRef(sctx);
            mntns.DecRef(sctx);
        }
    }

    // Go: handleFSExport.
    private void HandleFSExport(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        FSExportRequest req = DecodeParams<FSExportRequest>(raw);
        string target = GoText.TrimSpace(B(req.Path));
        if (target.Length == 0)
        {
            target = "/";
        }
        target = CleanAbs(target);

        (KernelT k, _) = ActiveKernelChecked(ctx);
        IContext sctx = k.SupervisorContext();
        (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
        VirtualDentry upperRelease = default;
        bool hasUpper = false;
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            VirtualFilesystem vfsObj = k.VFS();

            VirtualDentry exportRoot = root;
            bool skipPseudo = target == "/";
            if (req.UpperOnly)
            {
                if (!Gvx.Sentry.Fsimpl.Overlay.Overlay.UpperRoot(root.Mount!.Filesystem(), out VirtualDentry upperVD))
                {
                    throw ControlErrors.New(ErrorCode.Unsupported, "root filesystem is not an overlay with a writable upper layer");
                }
                upperRelease = upperVD;
                hasUpper = true;
                exportRoot = upperVD;
                sctxWithRoot = WithGuestVFS(sctx, exportRoot, mntns);
                skipPseudo = false;
            }

            (FSStatResponse? st, Errno serr) = StatGuestPath(sctxWithRoot, vfsObj, creds, exportRoot, target, req.FollowLink);
            if (serr != Errno.NOERRNO)
            {
                throw ControlErrors.New(ErrorCode.Internal, $"stat {GoText.Quote(U(target))}: {serr.Message()}");
            }
            if (!st!.Exists)
            {
                throw ControlErrors.New(ErrorCode.NotFound, $"guest path {GoText.Quote(U(target))} does not exist");
            }

            stream.SendResponse(new FSExportResponse { Stat = ToWire(st) });

            System.IO.Stream cw = stream.ChannelWriter(ctx, Channel.Generic, req.Compress);
            var tw = new GoTarWriter(cw);
            try
            {
                if (st.Type == "dir")
                {
                    string baseName = target == "/" ? "" : Gvx.GoPath.Base(target);
                    HashSet<(uint, uint, ulong)>? activeDirs = req.FollowLink ? [] : null;
                    ExportDirToTar(ctx, sctxWithRoot, vfsObj, creds, exportRoot, target, baseName, req.FollowLink, skipPseudo, req.UpperOnly, activeDirs, tw);
                }
                else
                {
                    ExportEntryToTar(ctx, sctxWithRoot, vfsObj, creds, exportRoot, target, Gvx.GoPath.Base(target), req.FollowLink, req.UpperOnly, tw);
                }
            }
            catch (Exception e) when (e is FsWalkException or OperationCanceledException or IOException or Gvx.Runsc.RunscException or InvalidOperationException)
            {
                // Leave the archive unterminated so the client never sees a
                // valid tar EOF on a truncated archive.
                string msg = e is OperationCanceledException ? "context canceled" : e.Message;
                throw ControlErrors.New(ErrorCode.Internal, $"export {GoText.Quote(U(target))}: {msg}");
            }
            tw.Close();
            try
            {
                cw.Close();
            }
            finally
            {
                TryCloseEvents(stream);
            }
        }
        finally
        {
            if (hasUpper)
            {
                upperRelease.DecRef(sctx);
            }
            root.DecRef(sctx);
            mntns.DecRef(sctx);
        }
    }

    // Go: isPseudoRootSubdir.
    private static bool IsPseudoRootSubdir(string guestPath) => guestPath is "/proc" or "/sys" or "/dev";

    private static void Check(Errno e)
    {
        if (e != Errno.NOERRNO)
        {
            throw new FsWalkException(e.Message());
        }
    }

    private static GoTarHeader MkTarHeader(byte type, string name, long mode, Statx st)
    {
        var h = new GoTarHeader { Typeflag = type, Name = name, Mode = mode };
        h.SetModTimeUnixNano(st.Mtime.ToNsec());
        return h;
    }

    // Go: exportDirToTar.
    private static void ExportDirToTar(CancellationToken ctx, IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestDir, string tarPrefix, bool followLink, bool skipPseudo, bool upperOnly, HashSet<(uint, uint, ulong)>? activeDirs, GoTarWriter tw)
    {
        ctx.ThrowIfCancellationRequested();
        PathOperation dirPop = PopB(root, root, guestDir, followLink);
        Check(vfsObj.StatAt(sctx, creds, ref dirPop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st));
        (uint, uint, ulong) key = (st.DevMajor, st.DevMinor, st.Ino);
        if (activeDirs is not null)
        {
            if (!activeDirs.Add(key))
            {
                return;
            }
        }
        try
        {
            if (tarPrefix.Length != 0)
            {
                GoTarHeader hdr = MkTarHeader(GoTarHeader.TypeDir, tarPrefix.TrimEnd('/') + "/", st.Mode & 0xFFF, st);
                hdr.Uid = st.UID;
                hdr.Gid = st.GID;
                tw.WriteHeader(hdr);
            }
            if (upperOnly)
            {
                PathOperation xpop = PopB(root, root, guestDir, followLink);
                if (vfsObj.GetXattrAt(sctx, creds, ref xpop, new GetXattrOptions { Name = "trusted.overlay.opaque", Size = 16 }, out ByteString val) == Errno.NOERRNO && val.Span.SequenceEqual("y"u8))
                {
                    string opqName = ".wh..wh..opq";
                    if (tarPrefix.Length != 0)
                    {
                        opqName = Gvx.GoPath.Join(tarPrefix, opqName);
                    }
                    tw.WriteHeader(MkTarHeader(GoTarHeader.TypeReg, opqName, 0x1A4 /* 0644 */, st));
                }
            }

            PathOperation opop = PopB(root, root, guestDir, followLink);
            var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
            Check(vfsObj.OpenAt(sctx, creds, ref opop, ref oopts, out FileDescription? fd));
            var names = new List<string>();
            Errno iterErr = fd!.IterDirents(sctx, new IterDirentsCallbackFunc(d =>
            {
                string name = Encoding.Latin1.GetString(d.Name.Span);
                if (name is not ("." or ".."))
                {
                    names.Add(name);
                }
                return Errno.NOERRNO;
            }));
            fd.DecRef(sctx);
            Check(iterErr);

            foreach (string name in names)
            {
                ctx.ThrowIfCancellationRequested();
                string childGuest = Gvx.GoPath.Join(guestDir, name);
                if (skipPseudo && IsPseudoRootSubdir(childGuest))
                {
                    continue;
                }
                string childTar = tarPrefix.Length != 0 ? Gvx.GoPath.Join(tarPrefix, name) : name;
                PathOperation cPop = PopB(root, root, childGuest, followLink);
                Errno cerr = vfsObj.StatAt(sctx, creds, ref cPop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx cst);
                if (cerr != Errno.NOERRNO)
                {
                    if (cerr == Errno.ENOENT)
                    {
                        continue;
                    }
                    Check(cerr);
                }
                if ((cst.Mode & Linux.S_IFMT) == Linux.S_IFDIR)
                {
                    ExportDirToTar(ctx, sctx, vfsObj, creds, root, childGuest, childTar, followLink, false, upperOnly, activeDirs, tw);
                    continue;
                }
                ExportEntryToTar(ctx, sctx, vfsObj, creds, root, childGuest, childTar, followLink, upperOnly, tw);
            }
        }
        finally
        {
            activeDirs?.Remove(key);
        }
    }

    // Go: exportEntryToTar.
    private static void ExportEntryToTar(CancellationToken ctx, IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string guestPath, string tarName, bool followLink, bool upperOnly, GoTarWriter tw)
    {
        PathOperation pop = PopB(root, root, guestPath, followLink);
        Check(vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st));
        // Translate overlay whiteouts (char device 0:0) into OCI .wh.<name> entries.
        if (upperOnly && (st.Mode & Linux.S_IFMT) == Linux.S_IFCHR && st.RdevMajor == 0 && st.RdevMinor == 0)
        {
            int slash = tarName.LastIndexOf('/');
            string dir = tarName[..(slash + 1)];
            string base_ = tarName[(slash + 1)..];
            tw.WriteHeader(MkTarHeader(GoTarHeader.TypeReg, dir + ".wh." + base_, 0x1A4 /* 0644 */, st));
            return;
        }
        switch (st.Mode & Linux.S_IFMT)
        {
            case Linux.S_IFLNK:
                {
                    PathOperation rpop = PopB(root, root, guestPath, followLink);
                    Check(vfsObj.ReadlinkAt(sctx, creds, ref rpop, out ByteString target));
                    GoTarHeader hdr = MkTarHeader(GoTarHeader.TypeSymlink, tarName, st.Mode & 0xFFF, st);
                    hdr.Linkname = Encoding.Latin1.GetString(target.Span);
                    hdr.Uid = st.UID;
                    hdr.Gid = st.GID;
                    tw.WriteHeader(hdr);
                    return;
                }
            case Linux.S_IFREG:
                {
                    PathOperation opop = PopB(root, root, guestPath, followLink);
                    var oopts = new OpenOptions { Flags = Linux.O_RDONLY };
                    Check(vfsObj.OpenAt(sctx, creds, ref opop, ref oopts, out FileDescription? fd));
                    try
                    {
                        GoTarHeader hdr = MkTarHeader(GoTarHeader.TypeReg, tarName, st.Mode & 0xFFF, st);
                        hdr.Size = (long)st.Size;
                        hdr.Uid = st.UID;
                        hdr.Gid = st.GID;
                        tw.WriteHeader(hdr);
                        long remaining = (long)st.Size;
                        byte[] buf = new byte[FsCopyBuf];
                        while (remaining > 0)
                        {
                            ctx.ThrowIfCancellationRequested();
                            int want = (int)Math.Min(remaining, buf.Length);
                            byte[] dst = want == buf.Length ? buf : new byte[want];
                            Errno rerr = fd!.Read(sctx, IOSequence.OfBytes(dst), default, out long n);
                            if (n > 0)
                            {
                                tw.Write(dst.AsSpan(0, (int)n));
                                remaining -= n;
                            }
                            if (rerr != Errno.NOERRNO)
                            {
                                if (rerr == GoErr.EOF)
                                {
                                    break;
                                }
                                Check(rerr);
                            }
                            if (n == 0)
                            {
                                break;
                            }
                        }
                        // Pad with zeros if the file shrank while reading.
                        while (remaining > 0)
                        {
                            int step = (int)Math.Min(remaining, buf.Length);
                            Array.Clear(buf, 0, step);
                            tw.Write(buf.AsSpan(0, step));
                            remaining -= step;
                        }
                    }
                    finally
                    {
                        fd!.DecRef(sctx);
                    }
                    return;
                }
            default:
                // Skip sockets, FIFOs, and device nodes.
                return;
        }
    }

    /// <summary>
    /// Cleans a tar entry name to a relative path; false for names with ".."
    /// segments or names that clean to nothing (Go: cleanRelativeTarName).
    /// </summary>
    internal static bool CleanRelativeTarName(string raw, out string cleaned)
    {
        cleaned = "";
        string norm = raw.Replace('\\', '/');
        foreach (string seg in norm.Split('/'))
        {
            if (seg == "..")
            {
                return false;
            }
        }
        string c = Gvx.GoPath.Clean("/" + (norm.StartsWith('/') ? norm[1..] : norm));
        c = c.StartsWith('/') ? c[1..] : c;
        if (c.Length == 0 || c == ".")
        {
            return false;
        }
        cleaned = c;
        return true;
    }

    // Go: resolveImportDirUnder. Returns a reference the caller owns.
    private static VirtualDentry ResolveImportDirUnder(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry destVD, string relDir, bool create)
    {
        VirtualDentry cur = destVD;
        cur.IncRef();
        if (relDir.Length == 0 || relDir == ".")
        {
            return cur;
        }
        foreach (string seg in relDir.Split('/'))
        {
            if (seg.Length == 0 || seg == ".")
            {
                continue;
            }
            PathOperation pop = PopB(destVD, cur, seg, false);
            Errno err = vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx st);
            if (err != Errno.NOERRNO)
            {
                if (!create || err != Errno.ENOENT)
                {
                    cur.DecRef(sctx);
                    throw new FsWalkException(err.Message());
                }
                var mopts = new MkdirOptions { Mode = new FileMode(0x1ED /* 0755 */) };
                Errno mkErr = vfsObj.MkdirAt(sctx, creds, ref pop, ref mopts);
                if (mkErr != Errno.NOERRNO && mkErr != Errno.EEXIST)
                {
                    cur.DecRef(sctx);
                    throw new FsWalkException(mkErr.Message());
                }
                err = vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out st);
                if (err != Errno.NOERRNO)
                {
                    cur.DecRef(sctx);
                    throw new FsWalkException(err.Message());
                }
            }
            if ((st.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
            {
                cur.DecRef(sctx);
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"tar import refuses traversing non-directory component {GoText.Quote(U(seg))}");
            }
            Errno gerr = vfsObj.GetDentryAt(sctx, creds, ref pop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry next);
            cur.DecRef(sctx);
            if (gerr != Errno.NOERRNO)
            {
                throw new FsWalkException(gerr.Message());
            }
            cur = next;
        }
        return cur;
    }

    // An IGoReader over a stream channel.
    private sealed class ChannelGoReader(System.IO.Stream s) : IGoReader
    {
        public int Read(Span<byte> p, out Exception? err)
        {
            err = null;
            if (p.IsEmpty)
            {
                return 0;
            }
            int n;
            try
            {
                n = s.Read(p);
            }
            catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
            {
                err = e is OperationCanceledException ? new Exception("context canceled") : e;
                return 0;
            }
            if (n == 0)
            {
                err = GoIO.EOF;
            }
            return n;
        }
    }

    // Go: handleFSImport.
    private void HandleFSImport(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        FSImportRequest req = DecodeParams<FSImportRequest>(raw);
        string dest = GoText.TrimSpace(B(req.DestPath));
        if (dest.Length == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "dest_path is required");
        }
        dest = CleanAbs(dest);

        (KernelT k, _) = ActiveKernelChecked(ctx);
        IContext sctx = k.SupervisorContext();
        (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials rootCreds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            VirtualFilesystem vfsObj = k.VFS();

            (uint? overrideUID, uint? overrideGID) = ResolveFSImportOwner(sctxWithRoot, vfsObj, rootCreds, root, req.User);

            PathOperation destPop = PopB(root, root, dest, true);
            Errno derr = vfsObj.StatAt(sctxWithRoot, rootCreds, ref destPop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx destSt);
            if (derr != Errno.NOERRNO)
            {
                if (derr == Errno.ENOENT || derr == Errno.ENOTDIR)
                {
                    throw ControlErrors.New(ErrorCode.NotFound, $"destination directory {GoText.Quote(U(dest))} does not exist");
                }
                throw ControlErrors.New(ErrorCode.Internal, $"stat destination {GoText.Quote(U(dest))}: {derr.Message()}");
            }
            if ((destSt.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"destination {GoText.Quote(U(dest))} is not a directory");
            }
            Errno gerr = vfsObj.GetDentryAt(sctxWithRoot, rootCreds, ref destPop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry destVD);
            if (gerr != Errno.NOERRNO)
            {
                throw ControlErrors.New(ErrorCode.Internal, $"resolve destination {GoText.Quote(U(dest))}: {gerr.Message()}");
            }
            try
            {
                (long files, long bytes) = ImportTar(ctx, stream, req, sctxWithRoot, vfsObj, rootCreds, dest, destVD, overrideUID, overrideGID);
                stream.Reply(new FSImportResponse { FilesWritten = files, BytesWritten = bytes });
            }
            finally
            {
                destVD.DecRef(sctxWithRoot);
            }
        }
        finally
        {
            root.DecRef(sctx);
            mntns.DecRef(sctx);
        }
    }

    // The entry loop of handleFSImport.
    private static (long Files, long Bytes) ImportTar(CancellationToken ctx, GvxStream stream, FSImportRequest req, IContext sctx, VirtualFilesystem vfsObj, Credentials rootCreds, string dest, VirtualDentry destVD, uint? overrideUID, uint? overrideGID)
    {
        var tr = new TarReader(new ChannelGoReader(stream.ChannelReader(ctx, Channel.Generic)));
        long filesWritten = 0;
        long bytesWritten = 0;
        byte[] buf = new byte[FsCopyBuf];
        while (true)
        {
            TarHeader? hdr = tr.Next(out Exception? nerr);
            if (hdr is null)
            {
                if (ReferenceEquals(nerr, GoIO.EOF))
                {
                    break;
                }
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"read tar stream: {nerr?.Message}");
            }
            string name = Encoding.Latin1.GetString(hdr.Name);
            if (!CleanRelativeTarName(name, out string rel))
            {
                if (name.Contains("..", StringComparison.Ordinal))
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"unsafe tar path {GoText.Quote(U(name))} escapes destination");
                }
                continue;
            }
            string parentRel = Gvx.GoPath.Dir(rel);
            string baseName = Gvx.GoPath.Base(rel);
            string fullPath = Gvx.GoPath.Join(dest, rel);

            VirtualDentry parentVD;
            try
            {
                parentVD = ResolveImportDirUnder(sctx, vfsObj, rootCreds, destVD, parentRel, true);
            }
            catch (FsWalkException e)
            {
                throw ControlErrors.New(ErrorCode.Internal, $"create parent dir {GoText.Quote(U(Gvx.GoPath.Join(dest, parentRel)))}: {e.Message}");
            }

            PathOperation P() => PopB(destVD, parentVD, baseName, false);
            void ApplyOwnerAndTime(bool isSymlink)
            {
                var stat = default(Statx);
                if (overrideUID is not null)
                {
                    stat.Mask |= Linux.STATX_UID | Linux.STATX_GID;
                    stat.UID = overrideUID.Value;
                    stat.GID = overrideGID!.Value;
                }
                else if (req.Archive)
                {
                    stat.Mask |= Linux.STATX_UID | Linux.STATX_GID;
                    stat.UID = (uint)Math.Max(hdr.Uid, 0);
                    stat.GID = (uint)Math.Max(hdr.Gid, 0);
                }
                // A tar header always carries a modification time, so Go's
                // ModTime.IsZero check never fails here.
                if (!isSymlink)
                {
                    stat.Mask |= Linux.STATX_MTIME;
                    stat.Mtime = Linux.NsecToStatxTimestamp((hdr.ModSec * 1_000_000_000) + hdr.ModNsec);
                }
                if (!isSymlink && hdr.Mode != 0)
                {
                    stat.Mask |= Linux.STATX_MODE;
                    stat.Mode = (ushort)(hdr.Mode & 0xFFF);
                }
                if (stat.Mask == 0)
                {
                    return;
                }
                PathOperation pop = P();
                _ = vfsObj.SetStatAt(sctx, rootCreds, ref pop, new SetStatOptions { Stat = stat });
            }

            Exception? entryErr = null;
            switch (hdr.Typeflag)
            {
                case TarHeader.TypeDir:
                    {
                        PathOperation pop = P();
                        ushort mode = (ushort)(hdr.Mode & 0xFFF);
                        if (mode == 0)
                        {
                            mode = 0x1ED;
                        }
                        if (vfsObj.StatAt(sctx, rootCreds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx existing) == Errno.NOERRNO)
                        {
                            if ((existing.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
                            {
                                if (req.NoOverwriteDir)
                                {
                                    entryErr = ControlErrors.New(ErrorCode.AlreadyExists, $"cannot overwrite non-directory {GoText.Quote(U(fullPath))} with directory");
                                    break;
                                }
                                pop = P();
                                _ = vfsObj.UnlinkAt(sctx, rootCreds, ref pop);
                                pop = P();
                                var mopts = new MkdirOptions { Mode = new FileMode(mode) };
                                Errno merr = vfsObj.MkdirAt(sctx, rootCreds, ref pop, ref mopts);
                                if (merr != Errno.NOERRNO)
                                {
                                    entryErr = ControlErrors.New(ErrorCode.Internal, $"mkdir {GoText.Quote(U(fullPath))}: {merr.Message()}");
                                    break;
                                }
                            }
                        }
                        else
                        {
                            pop = P();
                            var mopts = new MkdirOptions { Mode = new FileMode(mode) };
                            Errno merr = vfsObj.MkdirAt(sctx, rootCreds, ref pop, ref mopts);
                            if (merr != Errno.NOERRNO && merr != Errno.EEXIST)
                            {
                                entryErr = ControlErrors.New(ErrorCode.Internal, $"mkdir {GoText.Quote(U(fullPath))}: {merr.Message()}");
                                break;
                            }
                        }
                        ApplyOwnerAndTime(false);
                        filesWritten++;
                        break;
                    }
                case TarHeader.TypeSymlink:
                    {
                        PathOperation pop = P();
                        _ = vfsObj.UnlinkAt(sctx, rootCreds, ref pop);
                        pop = P();
                        Errno serr = vfsObj.SymlinkAt(sctx, rootCreds, ref pop, new ByteString(hdr.Linkname));
                        if (serr != Errno.NOERRNO)
                        {
                            entryErr = ControlErrors.New(ErrorCode.Internal, $"symlink {GoText.Quote(U(fullPath))}: {serr.Message()}");
                            break;
                        }
                        ApplyOwnerAndTime(true);
                        filesWritten++;
                        break;
                    }
                case TarHeader.TypeLink:
                    {
                        string linkname = Encoding.Latin1.GetString(hdr.Linkname);
                        if (!CleanRelativeTarName(linkname, out string linkRel))
                        {
                            entryErr = ControlErrors.New(ErrorCode.InvalidArgument, $"unsafe hard link target {GoText.Quote(U(linkname))}");
                            break;
                        }
                        VirtualDentry targetParentVD;
                        try
                        {
                            targetParentVD = ResolveImportDirUnder(sctx, vfsObj, rootCreds, destVD, Gvx.GoPath.Dir(linkRel), false);
                        }
                        catch (FsWalkException e)
                        {
                            entryErr = ControlErrors.New(ErrorCode.InvalidArgument, $"resolve hard link target {GoText.Quote(U(linkRel))}: {e.Message}");
                            break;
                        }
                        catch (ProtoException e)
                        {
                            entryErr = e;
                            break;
                        }
                        PathOperation targetPop = PopB(destVD, targetParentVD, Gvx.GoPath.Base(linkRel), false);
                        PathOperation pop = P();
                        _ = vfsObj.UnlinkAt(sctx, rootCreds, ref pop);
                        pop = P();
                        Errno lerr = vfsObj.LinkAt(sctx, rootCreds, ref targetPop, ref pop);
                        targetParentVD.DecRef(sctx);
                        if (lerr != Errno.NOERRNO)
                        {
                            entryErr = ControlErrors.New(ErrorCode.Internal, $"link {GoText.Quote(U(fullPath))} -> {GoText.Quote(U(linkRel))}: {lerr.Message()}");
                            break;
                        }
                        filesWritten++;
                        break;
                    }
                case TarHeader.TypeReg:
                case TarHeader.TypeRegA:
                    {
                        PathOperation pop = P();
                        if (vfsObj.StatAt(sctx, rootCreds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Statx existing) == Errno.NOERRNO)
                        {
                            switch (existing.Mode & Linux.S_IFMT)
                            {
                                case Linux.S_IFDIR:
                                    entryErr = req.NoOverwriteDir
                                        ? ControlErrors.New(ErrorCode.AlreadyExists, $"cannot overwrite directory {GoText.Quote(U(fullPath))} with file")
                                        : ControlErrors.New(ErrorCode.InvalidArgument, $"cannot overwrite directory {GoText.Quote(U(fullPath))} with regular file");
                                    break;
                                case Linux.S_IFREG:
                                    break;
                                default:
                                    // Replace symlinks, FIFOs, sockets, and device
                                    // nodes rather than following or blocking on them.
                                    pop = P();
                                    _ = vfsObj.UnlinkAt(sctx, rootCreds, ref pop);
                                    break;
                            }
                            if (entryErr is not null)
                            {
                                break;
                            }
                        }
                        ushort mode = (ushort)(hdr.Mode & 0xFFF);
                        if (mode == 0)
                        {
                            mode = 0x1A4;
                        }
                        pop = P();
                        var oopts = new OpenOptions { Flags = (uint)(Linux.O_WRONLY | Linux.O_CREAT | Linux.O_TRUNC | Linux.O_NOFOLLOW), Mode = new FileMode(mode) };
                        Errno oerr = vfsObj.OpenAt(sctx, rootCreds, ref pop, ref oopts, out FileDescription? fd);
                        if (oerr != Errno.NOERRNO)
                        {
                            entryErr = ControlErrors.New(ErrorCode.Internal, $"open {GoText.Quote(U(fullPath))}: {oerr.Message()}");
                            break;
                        }
                        while (true)
                        {
                            int n = tr.Read(buf, out Exception? rErr);
                            if (n > 0)
                            {
                                Errno wErr = fd!.Write(sctx, IOSequence.OfBytes(n == buf.Length ? buf : buf[..n]), default, out long w);
                                bytesWritten += w;
                                if (wErr != Errno.NOERRNO)
                                {
                                    entryErr = ControlErrors.New(ErrorCode.Internal, $"write {GoText.Quote(U(fullPath))}: {wErr.Message()}");
                                    break;
                                }
                            }
                            if (ReferenceEquals(rErr, GoIO.EOF))
                            {
                                break;
                            }
                            if (rErr is not null)
                            {
                                entryErr = ControlErrors.New(ErrorCode.InvalidArgument, $"read tar entry {GoText.Quote(U(fullPath))}: {rErr.Message}");
                                break;
                            }
                        }
                        fd!.DecRef(sctx);
                        if (entryErr is null)
                        {
                            ApplyOwnerAndTime(false);
                            filesWritten++;
                        }
                        break;
                    }
            }
            parentVD.DecRef(sctx);
            if (entryErr is not null)
            {
                throw entryErr;
            }
        }
        return (filesWritten, bytesWritten);
    }

    // Go: resolveFSImportOwner.
    private (uint? UID, uint? GID) ResolveFSImportOwner(IContext sctx, VirtualFilesystem vfsObj, Credentials rootCreds, VirtualDentry root, string rawUser)
    {
        string reqUser = GoText.TrimSpace(rawUser);
        if (reqUser.Length == 0)
        {
            return (null, null);
        }
        (ExecUser u, _) = ResolveExecCredentials(sctx, vfsObj, rootCreds, root, reqUser, null);
        return (u.UID, u.GID);
    }
}
