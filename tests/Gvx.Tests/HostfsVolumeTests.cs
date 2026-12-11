// Replays tests/golden/hostfsshadow/volume.txt, which
// oracle/hostfsshadow/emit_volume.go writes: workspaces over modeled APFS and
// NTFS volumes, which pin the name codec at every host boundary of
// pkg/sentry/fsimpl/hostfs (names.go and its call sites).

using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;
using Workspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;

namespace Gvx.Tests;

[SupportedOSPlatform("linux")]
public class HostfsVolumeTests
{
    private static readonly string[] s_tree = ["a.txt", "Readme.MD", "sub/", "sub/x", "sub/Deep/", "sub/Deep/y"];

    private sealed class VolumeState
    {
        private string _base = "";
        private Workspace? _w;
        private readonly Dictionary<string, HostHandle> _fds = [];

        private static int Flags(string s) => s switch { "r" => HostRoot.O_RDONLY, "w" => HostRoot.O_WRONLY, _ => HostRoot.O_RDWR };

        // The handle commands of the registry script; null when the command is not one.
        private string? RunHandle(Workspace w, string[] f)
        {
            if (f[0] is "fwrite" or "fread" or "fsize" or "fsync" or "fclose" or "freg" && !_fds.ContainsKey(f[1]))
            {
                return "nofd";
            }
            switch (f[0])
            {
                case "fopen":
                {
                    Errno err = w.OpenHandle(f[2], Flags(f[3]), out HostHandle? h);
                    if (err != Errno.NOERRNO)
                    {
                        return ErrText(err);
                    }
                    _fds[f[1]] = h!;
                    return "ok";
                }
                case "fcreate":
                {
                    Errno err = w.CreateHandle(f[2], 0x1A4, 0, 0, out HostHandle? h, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return ErrText(err);
                    }
                    _fds[f[1]] = h!;
                    return "ok";
                }
                case "fwrite":
                {
                    Errno err = _fds[f[1]].WriteAt(Encoding.Latin1.GetBytes(f[3]), long.Parse(f[2], CultureInfo.InvariantCulture), out int n);
                    return $"n={n} {ErrText(err)}";
                }
                case "fread":
                {
                    byte[] b = new byte[int.Parse(f[3], CultureInfo.InvariantCulture)];
                    Errno err = _fds[f[1]].ReadAt(b, long.Parse(f[2], CultureInfo.InvariantCulture), out int n);
                    if (err == GoErr.EOF)
                    {
                        err = Errno.NOERRNO;
                    }
                    return $"{GoText.Quote(b.AsSpan(0, n))} {ErrText(err)}";
                }
                case "fsize":
                {
                    Errno err = _fds[f[1]].Fstat(out HostInfo info);
                    return err != Errno.NOERRNO ? ErrText(err) : info.Size.ToString(CultureInfo.InvariantCulture);
                }
                case "fsync":
                    return ErrText(_fds[f[1]].Sync());
                case "fclose":
                {
                    HostHandle h = _fds[f[1]];
                    _fds.Remove(f[1]);
                    return ErrText(h.DecRef());
                }
                case "freg":
                {
                    if (w.Handles is not { } r)
                    {
                        return "none";
                    }
                    HostHandle h = _fds[f[1]];
                    return $"{Q(r.PathOf(h))} {(r.Contains(h) ? "true" : "false")}";
                }
                case "nreg":
                    return w.Handles is { } reg ? reg.Count.ToString(CultureInfo.InvariantCulture) : "none";
            }
            return null;
        }

        private static string ErrText(Errno err) =>
            err == Errno.NOERRNO ? "ok" : "e" + ((uint)HostfsErrors.TranslateError(err)).ToString(CultureInfo.InvariantCulture);

        // volArg: the bytes of a script argument with its \xHH escapes decoded.
        private static byte[] Arg(string s)
        {
            var b = new List<byte>();
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] == '\\' && i + 3 < s.Length && s[i + 1] == 'x')
                {
                    b.Add(byte.Parse(s.AsSpan(i + 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 3;
                    continue;
                }
                b.Add((byte)s[i]);
            }
            return [.. b];
        }

        private static string Q(string latin1) => GoText.Quote(Encoding.Latin1.GetBytes(latin1));

        private string HostPath(string guestBytes) =>
            Path.Combine(_base, "ws", Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(guestBytes)));

        private string Open(string[] f)
        {
            (WorkspaceCaps caps, bool fold, bool verified, bool win, string hostOS) = f[1] switch
            {
                "apfs" => (new WorkspaceCaps { UnicodeNormalized = true }, true, false, false, "darwin"),
                "apfscs" => (new WorkspaceCaps { CaseSensitive = true, UnicodeNormalized = true }, false, false, false, "darwin"),
                "ntfs" => (new WorkspaceCaps { RestrictsWinNames = true }, true, true, true, "windows"),
                "ntfscs" => (new WorkspaceCaps { CaseSensitive = true, RestrictsWinNames = true }, false, false, true, "windows"),
                "plain" => (new WorkspaceCaps { CaseSensitive = true }, false, false, false, "linux"),
                _ => throw new InvalidOperationException(f[1]),
            };
            var opts = new WorkspaceOptions
            {
                Coalesce = 0,
                NoOrphanGC = true,
                HostOS = hostOS,
                WrapHost = h => new HostfsVolumeHost(h, fold, verified, win),
            };
            foreach (string o in f.Skip(2))
            {
                if (o == "ids")
                {
                    caps.StableIDs = true;
                }
                else if (o == "pathkeys")
                {
                    opts.PathKeys = true;
                }
                else if (o == "lock")
                {
                    caps.LocksOpenDirMove = true;
                }
            }
            opts.Caps = caps;
            _w?.Close();
            string? err = Workspace.OpenWorkspaceInternal(Path.Combine(_base, "ws"), false, opts, out _w);
            return err is null ? "ok" : "error " + err;
        }

        public string Run(string line)
        {
            string[] raw = line.Split(' ');
            string[] f = [raw[0], .. raw.Skip(1).Select(a => Encoding.Latin1.GetString(Arg(a)))];
            Workspace w = _w!;
            if (_w is not null && RunHandle(w, f) is { } hr)
            {
                return hr;
            }
            switch (f[0])
            {
                case "open":
                    _base = Directory.CreateTempSubdirectory("hostfs-volume-").FullName;
                    Directory.CreateDirectory(Path.Combine(_base, "ws"));
                    foreach (string e in s_tree)
                    {
                        string p = Path.Combine(_base, "ws", e.TrimEnd('/'));
                        if (e.EndsWith('/'))
                        {
                            Directory.CreateDirectory(p);
                        }
                        else
                        {
                            File.WriteAllText(p, e);
                        }
                    }
                    return Open(f);
                case "reopen":
                    return Open(f);
                case "close":
                {
                    Errno err = w.Close();
                    _w = null;
                    Directory.Delete(_base, true);
                    return ErrText(err);
                }
                case "create":
                {
                    Errno err = w.CreateFile(f[1], 0x1A4, 0, 0, out int fd, out _);
                    if (err == Errno.NOERRNO)
                    {
                        Gvx.Interop.Posix.Close(fd);
                    }
                    return ErrText(err);
                }
                case "mkdir":
                    return ErrText(w.Mkdir(f[1], 0x1E8 /* 0750 */, 0, 0));
                case "mknod":
                    return ErrText(w.Mknod(f[1], 0x11A4 /* 010644 */, 0, 0, 0));
                case "chmod":
                    return ErrText(w.SetAttr(f[1], Convert.ToUInt32(f[2], 8) & 0xFFF, null, null));
                case "symlink":
                    return ErrText(w.Symlink(f[1], f[2], 0, 0));
                case "readlink":
                {
                    Errno err = w.Lookup(f[1], out Entry e);
                    if (err == Errno.NOERRNO && !e.IsSymlink())
                    {
                        err = HostfsErrors.ErrInvalid;
                    }
                    return err != Errno.NOERRNO ? ErrText(err) : Q(e.Attr.Symlink);
                }
                case "link":
                    return ErrText(w.Link(f[1], f[2]));
                case "unlink":
                    return ErrText(w.UnlinkLast(f[1], out _));
                case "rmdir":
                    return ErrText(w.Rmdir(f[1]));
                case "rename":
                    return ErrText(w.Rename(f[1], f[2], out _));
                case "stat":
                {
                    Errno err = w.Lookup(f[1], out Entry e);
                    return err != Errno.NOERRNO
                        ? ErrText(err)
                        : string.Create(CultureInfo.InvariantCulture, $"mode={Convert.ToString(e.Attr.Mode, 8)} size={e.Info.Size}");
                }
                case "ls":
                {
                    Errno err = w.ListDir(f[1], out List<DirListing> ls);
                    if (err != Errno.NOERRNO)
                    {
                        return ErrText(err);
                    }
                    return "[" + string.Join(' ', ls.Select(l => string.Create(CultureInfo.InvariantCulture, $"{Q(l.Name)}:{(int)l.Kind}:{(l.Virtual ? "true" : "false")}"))) + "]";
                }
                case "hostls":
                {
                    var output = new List<string>();
                    foreach (string p in Directory.EnumerateFileSystemEntries(HostPath(f[1])))
                    {
                        string name = Path.GetFileName(p);
                        if (name is Workspace.MetaFileName or Workspace.MetaLockFileName)
                        {
                            continue;
                        }
                        output.Add(GoText.Quote(Encoding.UTF8.GetBytes(name)));
                    }
                    output.Sort(string.CompareOrdinal);
                    return "[" + string.Join(' ', output) + "]";
                }
                case "hostcreate":
                    File.WriteAllBytes(HostPath(f[1]), Encoding.Latin1.GetBytes(f[1]));
                    return "ok";
                case "hostwrite":
                    File.WriteAllBytes(HostPath(f[1]), Encoding.Latin1.GetBytes(f[2]));
                    return "ok";
                case "hostmkdir":
                    Directory.CreateDirectory(HostPath(f[1]));
                    return "ok";
                case "hostrm":
                    File.Delete(HostPath(f[1]));
                    return "ok";
                case "hostmv":
                    File.Move(HostPath(f[1]), HostPath(f[2]));
                    return "ok";
                case "paths":
                {
                    List<string> p = [.. w.Meta.Paths().Select(Q)];
                    p.Sort(string.CompareOrdinal);
                    return "[" + string.Join(' ', p) + "]";
                }
                case "count":
                    return w.Meta.Count().ToString(CultureInfo.InvariantCulture);
                case "alts":
                {
                    List<string> p = [.. w.AltNamesForTest().Select(a => $"{Q(a.Dir)}/{Q(a.Name)}={Q(a.Leaf)}")];
                    p.Sort(string.CompareOrdinal);
                    return "[" + string.Join(' ', p) + "]";
                }
                case "orphanpass":
                    w.OrphanPass();
                    return "ok";
                case "flush":
                    return w.FlushMeta() is null ? "ok" : "error";
            }
            throw new InvalidOperationException("unknown command " + f[0]);
        }
    }

    [Fact]
    public void VolumeScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the volume fixture models host volumes on top of the Linux backend, as the golden does");
        string[] want = Golden.Lines("hostfsshadow", "volume.txt");
        var got = new List<string>();
        VolumeState? s = null;
        foreach (string line in want)
        {
            string cmd = line[..line.IndexOf(" => ", StringComparison.Ordinal)];
            if (cmd.StartsWith("open", StringComparison.Ordinal))
            {
                s = new VolumeState();
            }
            got.Add($"{cmd} => {s!.Run(cmd)}");
        }
        var mismatches = new List<string>();
        for (int i = 0; i < Math.Max(want.Length, got.Count); i++)
        {
            string w = i < want.Length ? want[i] : "<none>";
            string g = i < got.Count ? got[i] : "<none>";
            if (w != g)
            {
                mismatches.Add($"line {i}\n  want: {w}\n  got:  {g}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(20)) + $"\n({mismatches.Count} mismatches)");
    }

    // Opens a workspace over a fresh tree with the given capabilities.
    private static Workspace OpenCaps(string dir, WorkspaceCaps caps)
    {
        Directory.CreateDirectory(Path.Combine(dir, "sub", "Deep"));
        File.WriteAllText(Path.Combine(dir, "sub", "x"), "x");
        var opts = new WorkspaceOptions { Coalesce = 0, NoOrphanGC = true, Caps = caps, WrapHost = h => new HostfsVolumeHost(h, !caps.CaseSensitive, true, caps.RestrictsWinNames) };
        string? err = Workspace.OpenWorkspaceInternal(dir, false, opts, out Workspace? w);
        Assert.True(err is null, err);
        return w!;
    }

    [Fact]
    public void NameTranslationDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the volume fixture models host volumes on top of the Linux backend");
        string dir = Directory.CreateTempSubdirectory("hostfs-volalloc-").FullName;
        try
        {
            Workspace linux = OpenCaps(Path.Combine(dir, "l"), new WorkspaceCaps { CaseSensitive = true });
            Workspace ntfs = OpenCaps(Path.Combine(dir, "n"), new WorkspaceCaps { RestrictsWinNames = true });
            try
            {
                // An alternate name, as a listing records it.
                ntfs.SetAlt("sub", "Y", "~gvx~%59");
                Errno last = Errno.NOERRNO;
                long bytes = Alloc.Min(() =>
                {
                    for (int i = 0; i < 100; i++)
                    {
                        last |= linux.HostPath("sub/Deep/y", out _);
                        last |= linux.HostLeaf("sub", "x", out _);
                        last |= ntfs.HostLeaf("sub", "x", out _);
                        last |= ntfs.HostLeaf("sub", "Y", out _);
                        last |= ntfs.HostLeaf("sub", "caf\u00c3\u00a9", out _);
                    }
                });
                Assert.True(last == Errno.NOERRNO, last.ToString());
                Assert.True(bytes == 0, $"{bytes} bytes");
            }
            finally
            {
                linux.Close();
                ntfs.Close();
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
