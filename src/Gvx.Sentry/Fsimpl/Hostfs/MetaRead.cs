// Port of pkg/sentry/fsimpl/hostfs meta_read.go: ReadMeta and ReadMetaAt,
// which name the records of a .gvx_meta file by workspace path.

using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Sentry.Fsimpl.Hostfs;

public sealed partial class Workspace
{
    /// <summary>
    /// Reads the .gvx_meta file at path and returns its records by the
    /// workspace path of their entries (Go: ReadMeta). It returns null or
    /// Go's error message.
    /// </summary>
    public static string? ReadMeta(string path, out Dictionary<string, POSIXAttr>? result) =>
        ReadMetaAt(path, HostPaths.Dir(path), out result);

    /// <summary>ReadMetaAt: resolves identity records against workspaceDir (Go: ReadMetaAt).</summary>
    public static string? ReadMetaAt(string metaPath, string workspaceDir, out Dictionary<string, POSIXAttr>? result)
    {
        result = null;
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(metaPath);
        }
        catch (FileNotFoundException)
        {
            return $"hostfs: read {metaPath}: open {metaPath}: no such file or directory";
        }
        catch (DirectoryNotFoundException)
        {
            return $"hostfs: read {metaPath}: open {metaPath}: no such file or directory";
        }
        catch (UnauthorizedAccessException)
        {
            return $"hostfs: read {metaPath}: open {metaPath}: permission denied";
        }
        string? err = MetaCodec.ParseMeta(raw, out MetaImage img);
        if (err is not null)
        {
            return err;
        }
        if (img.Paths is not null)
        {
            result = img.Paths;
            return null;
        }
        var output = new Dictionary<string, POSIXAttr>(StringComparer.Ordinal);
        var byID = new Dictionary<FileKey, Rec>();
        var kids = new Dictionary<FileKey, List<(string Name, Rec R)>>();
        foreach (KeyValuePair<RecKey, Rec> kv in img.Recs!)
        {
            RecKey k = kv.Key;
            switch (k.Kind)
            {
                case RecKind.Path:
                    output[k.Path!] = kv.Value.Attr;
                    break;
                case RecKind.PathName:
                    output[JoinRelPath(k.Path!, k.Name!)] = kv.Value.Attr;
                    break;
                case RecKind.Inode:
                    byID[k.Id] = kv.Value;
                    break;
                case RecKind.Name:
                    if (!kids.TryGetValue(k.Id, out List<(string, Rec)>? list))
                    {
                        list = [];
                        kids[k.Id] = list;
                    }
                    list.Add((k.Name!, kv.Value));
                    break;
            }
        }
        if (byID.Count == 0 && kids.Count == 0)
        {
            result = output;
            return null;
        }
        bool externalMeta = !HostPaths.SameHostPath(HostPaths.Dir(metaPath), workspaceDir);
        int fd = Posix.Openat(HostRoot.AT_FDCWD, HostPaths.CPath(workspaceDir), HostRoot.O_RDONLY | HostRoot.O_DIRECTORY | HostRoot.O_CLOEXEC, 0);
        if (fd < 0)
        {
            return $"hostfs: resolve the records of {metaPath}: open {workspaceDir}: {GoErrText(HostSys.Err(fd))}";
        }
        var host = new HostRoot(fd, "");
        if (host.ProbeVolume() is { } perr)
        {
            host.Close();
            return $"hostfs: resolve the records of {metaPath}: {perr}";
        }
        try
        {
            Errno serr = host.Lstat(".", out HostInfo info);
            if (serr != Errno.NOERRNO)
            {
                return $"hostfs: resolve the records of {metaPath}: {GoErrText(serr)}";
            }
            var t = new TreeReader(host, externalMeta, output, byID, kids, info.Fid.Dev);
            t.PlaceKids(info, ".");
            Errno werr = t.Walk(host.RootFD, ".");
            if (werr != Errno.NOERRNO)
            {
                return $"hostfs: resolve the records of {metaPath}: {GoErrText(werr)}";
            }
        }
        finally
        {
            host.Close();
        }
        result = output;
        return null;
    }

    /// <summary>treeReader: names identity records by a walk of the host directory.</summary>
    private sealed class TreeReader(HostRoot host, bool externalMeta, Dictionary<string, POSIXAttr> output,
        Dictionary<FileKey, Rec> byID, Dictionary<FileKey, List<(string Name, Rec R)>> kids, ulong rootDev)
    {
        private readonly NameCodec _codec = new(PlatformCaps(host, true));

        private FileKey Stored(FileKey k) => k.Dev == rootDev ? k with { Dev = 0 } : k;

        public void PlaceKids(in HostInfo info, string guest)
        {
            if (!kids.TryGetValue(Stored(info.Fid), out List<(string Name, Rec R)>? list))
            {
                return;
            }
            foreach ((string name, Rec r) in list)
            {
                output[JoinRelPath(guest, name)] = r.Attr;
            }
        }

        public Errno Walk(int dirFd, string guestDir)
        {
            Errno err = host.ReadDirAt(dirFd, out List<HostDirEntry> entries);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            foreach (HostDirEntry e in entries)
            {
                if ((guestDir == "." && !externalMeta && IsReservedName(e.Name)) || IsEphemeralName(e.Name))
                {
                    continue;
                }
                if (_codec.Active && e.Name.StartsWith(CodecPrefix, StringComparison.Ordinal) && !_codec.CanonicalGuest(e.Name, out _))
                {
                    continue;
                }
                if (e.Kind != HostKind.Regular && e.Kind != HostKind.Dir && e.Kind != HostKind.Symlink)
                {
                    continue;
                }
                string guest = JoinRelPath(guestDir, _codec.ToGuest(e.Name));
                if (host.LstatAt(dirFd, e.Name, out HostInfo info) != Errno.NOERRNO)
                {
                    continue;
                }
                if (byID.TryGetValue(Stored(info.Fid), out Rec? r))
                {
                    if (!output.TryGetValue(guest, out POSIXAttr existing) || existing.Symlink.Length == 0)
                    {
                        output[guest] = r.Attr;
                    }
                }
                if (info.Kind != HostKind.Dir)
                {
                    continue;
                }
                PlaceKids(info, guest);
                err = host.OpenDirAt(dirFd, e.Name, out int sub, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    err = Walk(sub, guest);
                }
                finally
                {
                    HostRoot.Ignore(host.CloseDir(sub));
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        }
    }
}
