// Replays the host golden step hostfs (oracle/hostgolden/hostfs.go, which
// runs oracle/hostfsnativeshadow/driver.go over the real Go hostfs on this
// machine): a workspace over the host's own backend and probed capabilities.
// On macOS it pins the darwin HostRoot (stat layout, open flags, readdir,
// renameatx_np, the fpathconf case probe, volume trust); on Linux the Linux
// backend.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;
using Workspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;

namespace Gvx.Tests;

public class HostfsNativeTests
{
    private static readonly string[] s_tree = ["a.txt", "Readme.MD", "sub/", "sub/x", "sub/Deep/", "sub/Deep/y"];

    internal sealed class NativeState
    {
        private string _base = "";
        private Workspace? _w;

        private static string ErrText(Errno err) =>
            err == Errno.NOERRNO ? "ok" : "e" + ((uint)HostfsErrors.TranslateError(err)).ToString(CultureInfo.InvariantCulture);

        private static string HostErrText(Action a)
        {
            try
            {
                a();
                return "ok";
            }
            catch (FileNotFoundException)
            {
                return "e2";
            }
            catch (DirectoryNotFoundException)
            {
                return "e2";
            }
        }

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

        private static string B(bool v) => v ? "true" : "false";

        private string HostPath(string guestBytes) =>
            Path.Combine(_base, "ws", Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(guestBytes)).Replace('/', Path.DirectorySeparatorChar));

        private string Open()
        {
            _w?.Close();
            var opts = new WorkspaceOptions { Coalesce = 0, NoOrphanGC = true };
            string? err = Workspace.OpenWorkspaceInternal(Path.Combine(_base, "ws"), false, opts, out _w);
            return err is null ? "ok" : "error " + err;
        }

        private static Errno ReadAll(HostHandle h, out byte[] data)
        {
            var all = new List<byte>();
            byte[] buf = new byte[4096];
            long off = 0;
            while (true)
            {
                Errno err = h.ReadAt(buf, off, out int n);
                all.AddRange(buf.AsSpan(0, n));
                off += n;
                if (err == GoErr.EOF)
                {
                    data = [.. all];
                    return Errno.NOERRNO;
                }
                if (err != Errno.NOERRNO)
                {
                    data = [];
                    return err;
                }
            }
        }

        public string Run(string line)
        {
            string[] raw = line.Split(' ');
            string[] f = [raw[0], .. raw.Skip(1).Select(a => Encoding.Latin1.GetString(Arg(a)))];
            Workspace w = _w!;
            switch (f[0])
            {
                case "open":
                    _base = Directory.CreateTempSubdirectory("hostfs-native-").FullName;
                    Directory.CreateDirectory(Path.Combine(_base, "ws"));
                    foreach (string e in s_tree)
                    {
                        string p = HostPath(e.TrimEnd('/'));
                        if (e.EndsWith('/'))
                        {
                            Directory.CreateDirectory(p);
                        }
                        else
                        {
                            File.WriteAllText(p, e);
                        }
                    }
                    return Open();
                case "reopen":
                    return Open();
                case "close":
                {
                    Errno err = w.Close();
                    _w = null;
                    Directory.Delete(_base, true);
                    return ErrText(err);
                }
                case "caps":
                {
                    WorkspaceCaps c = w.GetCaps();
                    return $"cs={B(c.CaseSensitive)} norm={B(c.UnicodeNormalized)} win={B(c.RestrictsWinNames)} lockdir={B(c.LocksOpenDirMove)} " +
                        $"xattr={B(c.NativeXattr)} swap={B(c.NativeRenameSwap)} falloc={B(c.NativeFallocate)} ids={B(c.StableIDs)} byid={B(c.ExistsByID)}";
                }
                case "create":
                {
                    Errno err = w.CreateHandle(f[1], 0x1A4, 0, 0, out HostHandle? h, out _);
                    h?.DecRef();
                    return ErrText(err);
                }
                case "write":
                {
                    Errno err = w.OpenHandle(f[1], HostRoot.O_WRONLY | HostRoot.O_TRUNC, out HostHandle? h);
                    if (err != Errno.NOERRNO)
                    {
                        return ErrText(err);
                    }
                    err = h!.WriteAt(Encoding.Latin1.GetBytes(f[2]), 0, out _);
                    Errno cerr = h.DecRef();
                    return ErrText(err != Errno.NOERRNO ? err : cerr);
                }
                case "read":
                {
                    Errno err = w.OpenHandle(f[1], HostRoot.O_RDONLY, out HostHandle? h);
                    if (err != Errno.NOERRNO)
                    {
                        return ErrText(err);
                    }
                    err = ReadAll(h!, out byte[] data);
                    h!.DecRef();
                    return err != Errno.NOERRNO ? ErrText(err) : GoText.Quote(data);
                }
                case "truncate":
                {
                    Errno err = w.OpenHandle(f[1], HostRoot.O_WRONLY, out HostHandle? h);
                    if (err != Errno.NOERRNO)
                    {
                        return ErrText(err);
                    }
                    err = HostRoot.Ftruncate(h!.FD, long.Parse(f[2], CultureInfo.InvariantCulture));
                    Errno cerr = h.DecRef();
                    return ErrText(err != Errno.NOERRNO ? err : cerr);
                }
                case "mkdir":
                    return ErrText(w.Mkdir(f[1], 0x1E8 /* 0750 */, 0, 0));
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
                    return "[" + string.Join(' ', ls.Select(l => string.Create(CultureInfo.InvariantCulture, $"{Q(l.Name)}:{(int)l.Kind}:{B(l.Virtual)}"))) + "]";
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
                    return HostErrText(() => File.WriteAllBytes(HostPath(f[1]), Encoding.Latin1.GetBytes(f[1])));
                case "hostwrite":
                    return HostErrText(() => File.WriteAllBytes(HostPath(f[1]), Encoding.Latin1.GetBytes(f[2])));
                case "hostmkdir":
                    return HostErrText(() => Directory.CreateDirectory(HostPath(f[1])));
                case "hostrm":
                    return HostErrText(() => File.Delete(HostPath(f[1])));
                case "hostmv":
                    return HostErrText(() => File.Move(HostPath(f[1]), HostPath(f[2])));
                case "paths":
                {
                    List<string> p = [.. w.Meta.Paths().Select(Q)];
                    p.Sort(string.CompareOrdinal);
                    return "[" + string.Join(' ', p) + "]";
                }
                case "flush":
                    return w.FlushMeta() is null ? "ok" : "error";
            }
            throw new InvalidOperationException("unknown command " + f[0]);
        }
    }

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void NativeScriptsMatchGo()
    {
        string[] want = HostGolden.Lines("hostfs");
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("The Windows backend of hostfs is not ported yet.");
        }
        var got = new List<string>();
        NativeState? s = null;
        foreach (string line in want)
        {
            string cmd = line[..line.IndexOf(" => ", StringComparison.Ordinal)];
            if (cmd == "open")
            {
                s = new NativeState();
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
}
