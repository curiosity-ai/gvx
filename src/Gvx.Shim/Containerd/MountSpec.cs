// The mount half of containerd/v2 core/mount (mount.go, mount_linux.go).
// Mount supports plain, bind, propagation, and overlay mounts (with the
// lowerdir compaction). FUSE helpers, loop devices, and ID-mapped mounts
// throw not-implemented errors, and the target is joined without
// continuity's symlink scoping (fs.RootPath).

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>A mount description (Go: mount.Mount).</summary>
public sealed record MountSpec(string Type, string Source, string Target, IReadOnlyList<string>? Options)
{
    private const ulong MS_RDONLY = 0x1, MS_NOSUID = 0x2, MS_NODEV = 0x4, MS_NOEXEC = 0x8, MS_SYNCHRONOUS = 0x10, MS_REMOUNT = 0x20,
        MS_MANDLOCK = 0x40, MS_DIRSYNC = 0x80, MS_NOATIME = 0x400, MS_NODIRATIME = 0x800, MS_BIND = 0x1000, MS_REC = 0x4000,
        MS_SILENT = 0x8000, MS_UNBINDABLE = 0x20000, MS_PRIVATE = 0x40000, MS_SLAVE = 0x80000, MS_SHARED = 0x100000,
        MS_RELATIME = 0x200000, MS_STRICTATIME = 0x1000000;

    private const int PageSize = 4096;

    private static readonly Dictionary<string, (bool Clear, ulong Flag)> s_flags = new(StringComparer.Ordinal)
    {
        ["async"] = (true, MS_SYNCHRONOUS),
        ["atime"] = (true, MS_NOATIME),
        ["bind"] = (false, MS_BIND),
        ["defaults"] = (false, 0),
        ["dev"] = (true, MS_NODEV),
        ["diratime"] = (true, MS_NODIRATIME),
        ["dirsync"] = (false, MS_DIRSYNC),
        ["exec"] = (true, MS_NOEXEC),
        ["mand"] = (false, MS_MANDLOCK),
        ["noatime"] = (false, MS_NOATIME),
        ["nodev"] = (false, MS_NODEV),
        ["nodiratime"] = (false, MS_NODIRATIME),
        ["noexec"] = (false, MS_NOEXEC),
        ["nomand"] = (true, MS_MANDLOCK),
        ["norelatime"] = (true, MS_RELATIME),
        ["nostrictatime"] = (true, MS_STRICTATIME),
        ["nosuid"] = (false, MS_NOSUID),
        ["rbind"] = (false, MS_BIND | MS_REC),
        ["relatime"] = (false, MS_RELATIME),
        ["remount"] = (false, MS_REMOUNT),
        ["ro"] = (false, MS_RDONLY),
        ["rw"] = (true, MS_RDONLY),
        ["strictatime"] = (false, MS_STRICTATIME),
        ["suid"] = (true, MS_NOSUID),
        ["sync"] = (false, MS_SYNCHRONOUS),
    };

    /// <summary>Go's %v of a *Mount, as the shim prints it in errors.</summary>
    public override string ToString() => $"&{{{Type} {Source} {Target} [{string.Join(' ', Options ?? [])}]}}";

    // Go: parseMountOptions.
    internal static (ulong Flags, List<string> Data, bool Loop, string Uidmap, string Gidmap) ParseOptions(IReadOnlyList<string>? options)
    {
        ulong flags = 0;
        var data = new List<string>();
        bool loop = false;
        string uidmap = "", gidmap = "";
        foreach (string o in options ?? [])
        {
            if (s_flags.TryGetValue(o, out var f) && f.Flag != 0)
            {
                flags = f.Clear ? flags & ~f.Flag : flags | f.Flag;
            }
            else if (o == "loop")
            {
                loop = true;
            }
            else if (o.StartsWith("uidmap=", StringComparison.Ordinal))
            {
                uidmap = o["uidmap=".Length..];
            }
            else if (o.StartsWith("gidmap=", StringComparison.Ordinal))
            {
                gidmap = o["gidmap=".Length..];
            }
            else
            {
                data.Add(o);
            }
        }
        return (flags, data, loop, uidmap, gidmap);
    }

    // Go: compactLowerdirOption.
    internal static (string Chdir, List<string> Options) CompactLowerdir(List<string> opts)
    {
        int idx = opts.FindIndex(o => o.StartsWith("lowerdir=", StringComparison.Ordinal));
        if (idx == -1)
        {
            return ("", opts);
        }
        string[] dirs = opts[idx]["lowerdir=".Length..].Split(':');
        if (dirs.Length == 1)
        {
            return ("", opts);
        }
        string min = dirs[0], max = dirs[0];
        foreach (string d in dirs.AsSpan(1))
        {
            if (string.CompareOrdinal(min, d) > 0)
            {
                min = d;
            }
            if (string.CompareOrdinal(max, d) < 0)
            {
                max = d;
            }
        }
        int n = 0;
        while (n < min.Length && n < max.Length && min[n] == max[n])
        {
            n++;
        }
        string common = min[..n];
        if (common.Length == 0)
        {
            return ("", opts);
        }
        common = GoPath.Dir(common);
        if (common is "/" or ".")
        {
            return ("", opts);
        }
        common += "/";
        var newdirs = new List<string>(dirs.Length);
        foreach (string d in dirs)
        {
            if (d.Length <= common.Length)
            {
                return ("", opts);
            }
            newdirs.Add(d[common.Length..]);
        }
        var newopts = new List<string>(opts);
        newopts.RemoveAt(idx);
        newopts.Add("lowerdir=" + string.Join(':', newdirs));
        return (common, newopts);
    }

    /// <summary>Mounts at target joined with Target (Go: Mount.Mount). Throws Go's errors.</summary>
    public void Mount(string target)
    {
        target = Target.Length == 0 ? target : GoPath.Join(target, Target);
        foreach (string helper in (ReadOnlySpan<string>)["fuse.", "fuse3."])
        {
            if (Type.StartsWith(helper, StringComparison.Ordinal))
            {
                throw Errdefs.Wrap("mount helpers", Errdefs.ErrNotImplemented);
            }
        }
        var (flags, data, loop, uidmap, gidmap) = ParseOptions(Options);
        if (uidmap.Length != 0 && gidmap.Length != 0)
        {
            throw Errdefs.Wrap("ID-mapped mounts", Errdefs.ErrNotImplemented);
        }
        if (loop)
        {
            throw Errdefs.Wrap("loop mounts", Errdefs.ErrNotImplemented);
        }
        List<string> options = [.. Options ?? []];
        string chdir = "";
        if (Type == "overlay" && options.Sum(o => o.Length) >= PageSize - 512)
        {
            (chdir, options) = CompactLowerdir(options);
            (flags, data, _, _, _) = ParseOptions(options);
        }
        const ulong ptypes = MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE;
        ulong oflags = flags & ~ptypes;
        string dataStr = string.Join(',', data);
        if (dataStr.Length > PageSize)
        {
            throw new RunscException("mount options is too long");
        }
        if ((flags & MS_REMOUNT) == 0 || dataStr.Length != 0)
        {
            MountAt(chdir, Source, target, Type, oflags, dataStr);
        }
        if ((flags & ptypes) != 0)
        {
            const ulong pflags = ptypes | MS_REC | MS_SILENT;
            Check(Posix.Mount([], GoOs.CString(target), [], flags & pflags, []));
        }
        const ulong broflags = MS_BIND | MS_RDONLY;
        if ((oflags & broflags) == broflags)
        {
            Check(Posix.Mount([], GoOs.CString(target), [], oflags | MS_REMOUNT, []));
        }
    }

    private static void Check(int r)
    {
        if (r < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(r));
        }
    }

    // Go: mountAt. A chdir runs the mount on a thread with its own fs state.
    private static void MountAt(string chdir, string source, string target, string fstype, ulong flags, string data)
    {
        Exception? err = null;
        void Do()
        {
            int r = Posix.Mount(GoOs.CString(source), GoOs.CString(target), GoOs.CString(fstype), flags, data.Length == 0 ? [] : GoOs.CString(data));
            if (r < 0)
            {
                Errno e = HostErrno.FromResult(r);
                err = new RunscException($"mount source: {GoText.Quote(source)}, target: {GoText.Quote(target)}, fstype: {fstype}, flags: {flags}, data: {GoText.Quote(data)}, err: {e.HostMessage()}", new GoSyscallError(e));
            }
        }
        if (chdir.Length == 0)
        {
            Do();
        }
        else
        {
            var t = new Thread(() =>
            {
                long nrUnshare = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 272 : 97;
                long r = Posix.Syscall6(nrUnshare, 0x200 /* CLONE_FS */, 0, 0, 0, 0, 0);
                if (r < 0)
                {
                    err = new GoSyscallError(HostErrno.FromResult(r));
                    return;
                }
                int c = Posix.Chdir(GoOs.CString(chdir));
                if (c < 0)
                {
                    err = new GoSyscallError(HostErrno.FromResult(c));
                    return;
                }
                Do();
            })
            { IsBackground = true, Name = "mount-chdir" };
            t.Start();
            t.Join();
        }
        if (err is not null)
        {
            throw err;
        }
    }
}
