// Script state for the hostfs differential tests (oracle/golden_hostfs.go).
// HostfsTestState mirrors hostfsState.run: it builds the same host tree in
// a temporary directory, mounts it with Gvx.Sentry.Fsimpl.Hostfs, and runs
// the commands the vfs interpreter (VfsTestState.cs) does not have.
//
// The commands of the host watcher script (porttree, hostmount, hevents,
// hostcreate, hostmv, hostrm, newvfs, end, and the vfs commands) also run on
// macOS and Windows, for the host golden of
// oracle/hostfswatchshadow/driver.go (HostfsWatchHostTests.cs). The other
// commands need Linux.

using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Fsutil;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Fsimpl.Hostfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.UniqueId;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using HostfsType = Gvx.Sentry.Fsimpl.Hostfs.FilesystemType;
using IEndpoint = Gvx.Sentry.Socket.Unix.Transport.IEndpoint;
using InteropTimespec = Gvx.Interop.Timespec;
using Workspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;

namespace Gvx.Tests;

internal sealed class HostfsTestState
{
    private const long FixedTime = 1_000_000_000;

    private readonly VtState _vt = new();

    /// <summary>The vfs interpreter state under the hostfs commands.</summary>
    public VtState Vt => _vt;
    private string _base = "";
    private readonly List<Workspace> _wss = [];
    private Dictionary<ulong, int> _inos = [];
    private Dictionary<string, IEndpoint> _eps = [];
    private Dictionary<string, Mapping> _maps = [];
    private readonly List<string> _inval = [];

    private sealed class Ids : IProvider
    {
        private ulong _next;

        public ulong UniqueID() => ++_next;
    }

    private sealed record Mapping(FileDescription Fd, MMapOpts Opts, Space Ms, AddrRange Ar, ulong Off, bool Write);

    private sealed class Space(List<string> log, string name) : IMappingSpace
    {
        public void Invalidate(AddrRange ar, InvalidateOpts opts) => log.Add($"{name}:{(ulong)ar.Start:x}-{(ulong)ar.End:x}");
    }

    private readonly record struct TreeFile(string Path, string Kind, string Data, uint Mode);

    private static readonly TreeFile[] s_tree =
    [
        new("a.txt", "file", "hello world\n", 0x1A4),
        new("big.bin", "file", BigData(), 0x180),
        new("sub", "dir", "", 0x1ED),
        new("sub/b.txt", "file", "bee", 0x1A0),
        new("sub/deep", "dir", "", 0x1C0),
        new("sub/deep/c.txt", "file", "sea", 0x124),
        new("sub/up", "link", "../a.txt", 0),
        new("empty", "dir", "", 0x1ED),
        new("link-in", "link", "a.txt", 0),
        new("link-out", "link", "../outside", 0),
        new("link-abs", "link", "/etc/passwd", 0),
        new("~gvx~tmp.stale", "file", "stale", 0x180),
        new("hostfifo", "fifo", "", 0x1A4),
        new("exec.sh", "file", "#!/bin/sh\n", 0x1ED),
    ];

    private static string BigData()
    {
        var b = new char[200000];
        for (int i = 0; i < b.Length; i++)
        {
            b[i] = (char)(byte)(i * 7 % 251);
        }
        return new string(b);
    }

    private static byte[] L1(string s) => Encoding.Latin1.GetBytes(s);

    private static byte[] Z(string s) => Encoding.UTF8.GetBytes(s + "\0");

    private static void Check(long r)
    {
        if (r < 0)
        {
            throw new InvalidOperationException($"host call failed: errno {-r}");
        }
    }

    private static void SetTimes(string p, long atime, long mtime, bool nofollow)
    {
        InteropTimespec[] ts = [new() { Sec = atime }, new() { Sec = mtime }];
        Check(Posix.Utimensat(-100, Z(p), ts, nofollow ? 0x100 : 0));
    }

    [SupportedOSPlatform("linux")]
    private static void MakeTree(string dir)
    {
        for (int i = 0; i < s_tree.Length; i++)
        {
            TreeFile e = s_tree[i];
            string p = Path.Combine(dir, e.Path);
            switch (e.Kind)
            {
                case "file":
                    File.WriteAllBytes(p, L1(e.Data));
                    File.SetUnixFileMode(p, (UnixFileMode)e.Mode);
                    break;
                case "dir":
                    Directory.CreateDirectory(p);
                    File.SetUnixFileMode(p, (UnixFileMode)0x1C0);
                    break;
                case "link":
                    File.CreateSymbolicLink(p, e.Data);
                    break;
                case "fifo":
                    MakeFifo(p, e.Mode);
                    break;
            }
            SetTimes(p, FixedTime + i, FixedTime + 100 + i, true);
        }
        for (int i = s_tree.Length - 1; i >= 0; i--)
        {
            TreeFile e = s_tree[i];
            if (e.Kind != "dir")
            {
                continue;
            }
            string p = Path.Combine(dir, e.Path);
            File.SetUnixFileMode(p, (UnixFileMode)e.Mode);
            SetTimes(p, FixedTime + i, FixedTime + 100 + i, true);
        }
        File.SetUnixFileMode(dir, (UnixFileMode)0x1ED);
        SetTimes(dir, FixedTime - 1, FixedTime + 99, false);
    }

    private static void MakeFifo(string p, uint mode)
    {
        // mknodat(AT_FDCWD, p, S_IFIFO|mode, 0).
        byte[] z = Z(p);
        Check(Posix.SyscallPtr2(Workspace.IsX64 ? 259 : 33, unchecked((ulong)-100L), z, 0x1000 | mode));
    }

    private static string TimeStr(StatxTimestamp ts)
    {
        if (ts.Sec >= FixedTime - 10 && ts.Sec < FixedTime + 1000 && ts.Nsec == 0)
        {
            return (ts.Sec - FixedTime).ToString(CultureInfo.InvariantCulture);
        }
        if (ts.Sec >= 1_600_000_000)
        {
            return "new";
        }
        return $"odd{ts.Sec}.{ts.Nsec}";
    }

    private string Ino(ulong n)
    {
        if (!_inos.TryGetValue(n, out int id))
        {
            id = _inos.Count + 1;
            _inos[n] = id;
        }
        return "i" + id.ToString(CultureInfo.InvariantCulture);
    }

    private string StatString(in Statx s) => string.Create(CultureInfo.InvariantCulture,
        $"mask={s.Mask:x} ino={Ino(s.Ino)} mode={Convert.ToString(s.Mode, 8)} nlink={s.Nlink} uid={s.UID} gid={s.GID} size={s.Size} rdev={s.RdevMajor}:{s.RdevMinor} mtime={TimeStr(s.Mtime)} ctime={TimeStr(s.Ctime)} btime={TimeStr(s.Btime)} blksize={s.Blksize}");

    private static string Hash(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b).AsSpan(0, 6));

    private static string Quote(ReadOnlySpan<byte> b) => GoText.Quote(b);

    // The exported path API of the last opened Workspace (Go: hostfsState.ws
    // in oracle/golden_hostfs.go). Errors print as TranslateError's errno.
    private string Ws(string[] f)
    {
        Workspace w = _wss[^1];
        static string WErr(Errno e) => VtState.Err(HostfsErrors.TranslateError(e));
        static string AttrText(in POSIXAttr a, long size)
        {
            var sb = new StringBuilder();
            sb.Append(CultureInfo.InvariantCulture, $"mode={Convert.ToString(a.Mode, 8)} uid={a.UID} gid={a.GID}");
            if ((a.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
            {
                sb.Append(CultureInfo.InvariantCulture, $" size={size}");
            }
            if (!string.IsNullOrEmpty(a.Symlink))
            {
                sb.Append(" link=").Append(GoText.Quote(Encoding.Latin1.GetBytes(a.Symlink)));
            }
            return sb.ToString();
        }
        static long? Tm(string s) => s == "-" ? null : (FixedTime + VtState.Int(s)) * 1_000_000_000L;
        static uint Oct(string s) => Convert.ToUInt32(s, 8);
        Errno err;
        switch (f[1])
        {
            case "stat":
                err = w.Stat(f[2], out POSIXAttr attr, out long size);
                return err != Errno.NOERRNO ? WErr(err) : "ok " + AttrText(attr, size);
            case "readlink":
                err = w.Readlink(f[2], out string target);
                return err != Errno.NOERRNO ? WErr(err) : GoText.Quote(Encoding.Latin1.GetBytes(target));
            case "ls":
            {
                err = w.ReadDirChildren(f[2], out List<DirChild> ch);
                if (err != Errno.NOERRNO)
                {
                    return WErr(err);
                }
                return "ok " + string.Join(" ", ch.Select(c => c.Name + "{" + AttrText(c.Attr, c.Size) + "}"));
            }
            case "entries":
                err = w.ListEntries(out List<string> ents);
                return err != Errno.NOERRNO ? WErr(err) : "ok " + string.Join(",", ents);
            case "read":
                err = w.ReadFile(f[2], out byte[] data);
                return err != Errno.NOERRNO ? WErr(err) : Quote(data);
            case "write":
                return WErr(w.WriteFile(f[2], Encoding.Latin1.GetBytes(f[3]), Oct(f[4])));
            case "open":
            {
                int flags = 0;
                foreach (string fl in f[3].Split(','))
                {
                    flags |= fl switch
                    {
                        "rdonly" => Workspace.OpenReadOnly,
                        "wronly" => Workspace.OpenWriteOnly,
                        "rdwr" => Workspace.OpenReadWrite,
                        "creat" => Workspace.OpenCreate,
                        "excl" => Workspace.OpenExclusive,
                        "trunc" => Workspace.OpenTruncate,
                        "append" => 0x400, // os.O_APPEND on Linux
                        _ => 0,
                    };
                }
                err = w.OpenFile(f[2], flags, Oct(f[4]), out int fd);
                return err != Errno.NOERRNO ? WErr(err) : WErr(Workspace.CloseFile(fd));
            }
            case "mkdir":
                return WErr(w.Mkdir(f[2], Oct(f[3])));
            case "mkdirall":
                return WErr(w.MkdirAll(f[2], Oct(f[3])));
            case "chmod":
                return WErr(w.Chmod(f[2], Oct(f[3])));
            case "chown":
                return WErr(w.Chown(f[2], (uint)VtState.Int(f[3]), (uint)VtState.Int(f[4])));
            case "symlink":
                return WErr(w.Symlink(f[2], f[3]));
            case "rename":
                return WErr(w.Rename(f[2], f[3]));
            case "unlink":
                return WErr(w.Unlink(f[2]));
            case "rmdir":
                return WErr(w.Rmdir(f[2]));
            case "truncate":
                return WErr(w.Truncate(f[2], VtState.Int(f[3])));
            case "chtimes":
                return WErr(w.Chtimes(f[2], Tm(f[3]), Tm(f[4])));
        }
        throw new InvalidOperationException("unknown ws op " + f[1]);
    }

    private string HostLs()
    {
        string root = Path.Combine(_base, "ws");
        var lines = new List<string>();
        Walk(root, ".", lines);
        return string.Join("; ", lines);
    }

    private static void Walk(string root, string rel, List<string> lines)
    {
        string p = rel == "." ? root : Path.Combine(root, rel);
        if (rel.StartsWith(".gvx_meta", StringComparison.Ordinal))
        {
            return;
        }
        Errno err = Fsutil.Fsutil.StatAt(-100, p, out Stat st);
        if (err != Errno.NOERRNO)
        {
            lines.Add("err");
            return;
        }
        uint fmt = st.Mode & 0xF000;
        string desc;
        switch (fmt)
        {
            case 0xA000:
            {
                byte[] buf = new byte[4096];
                long n = Posix.Readlink(Z(p), buf);
                desc = "link " + Quote(buf.AsSpan(0, (int)Math.Max(n, 0)));
                break;
            }
            case 0x4000:
                desc = "dir " + Convert.ToString(st.Mode & 0x1FF, 8);
                break;
            case 0x1000:
                desc = "fifo";
                break;
            default:
            {
                byte[] data = File.ReadAllBytes(p);
                desc = $"file {Convert.ToString(st.Mode & 0xFFF, 8)} size={st.Size.ToString(CultureInfo.InvariantCulture)} sha={Hash(data)}";
                break;
            }
        }
        if (fmt != 0xA000 && fmt != 0x1000)
        {
            desc += Xattrs(p);
        }
        lines.Add(rel + " " + desc);
        if (fmt == 0x4000)
        {
            var names = Directory.EnumerateFileSystemEntries(p).Select(Path.GetFileName).ToList();
            names.Sort(string.CompareOrdinal);
            foreach (string? name in names)
            {
                Walk(root, rel == "." ? name! : rel + "/" + name, lines);
            }
        }
    }

    private static string Xattrs(string p)
    {
        int fd = Posix.Openat(-100, Z(p), 0x80000, 0);
        if (fd < 0)
        {
            return "";
        }
        try
        {
            byte[] list = new byte[4096];
            long n = Posix.Flistxattr(fd, list);
            if (n <= 0)
            {
                return "";
            }
            var names = new List<string>();
            foreach (string name in Encoding.UTF8.GetString(list, 0, (int)n).Split('\0'))
            {
                if (!name.StartsWith("user.", StringComparison.Ordinal))
                {
                    continue;
                }
                byte[] v = new byte[256];
                long vn = Posix.Fgetxattr(fd, Z(name), v);
                names.Add(name + "=" + Quote(v.AsSpan(0, (int)Math.Max(vn, 0))));
            }
            names.Sort(string.CompareOrdinal);
            return names.Count > 0 ? " x[" + string.Join(',', names) + "]" : "";
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    public void Close()
    {
        foreach (Workspace ws in _wss)
        {
            ws.Close();
        }
        _wss.Clear();
        if (_base.Length != 0)
        {
            // Go ignores the error of os.RemoveAll; a Windows watcher may
            // still hold a handle below the tree.
            try
            {
                Directory.Delete(_base, true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
            _base = "";
        }
    }

    private FileDescription Fd(string name) => _vt._fds.TryGetValue(name, out FileDescription? fd) ? fd : throw new KeyNotFoundException();

    private PathOperation Pop(string p, bool follow) => _vt.Pop(VtState.Bytes(p), follow, []);

    private static string Err(Errno e) => VtState.Err(e);

    private static string CErr(Errno e, bool bus)
    {
        string s = e switch
        {
            Errno.NOERRNO => "0",
            GoErr.EOF => "EOF",
            _ => ((uint)e).ToString(CultureInfo.InvariantCulture),
        };
        return bus ? "bus:" + s : s;
    }

    private readonly Dictionary<uint, int> _cookies = [];

    // events: inotify events; cookies of host moves print as h1, h2, and so on.
    private string Events(ReadOnlySpan<byte> b)
    {
        var output = new List<string>();
        while (b.Length >= 16)
        {
            int wd = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(b);
            uint mask = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b[4..]);
            uint cookie = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b[8..]);
            int nl = (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b[12..]);
            ReadOnlySpan<byte> name = b.Slice(16, nl);
            int z = name.IndexOf((byte)0);
            if (z >= 0)
            {
                name = name[..z];
            }
            string q = Quote(name);
            b = b[(16 + nl)..];
            string c = cookie.ToString(CultureInfo.InvariantCulture);
            if (cookie >= 1u << 31)
            {
                if (!_cookies.TryGetValue(cookie, out int id))
                {
                    id = _cookies.Count + 1;
                    _cookies[cookie] = id;
                }
                c = "h" + id.ToString(CultureInfo.InvariantCulture);
            }
            output.Add(string.Create(CultureInfo.InvariantCulture, $"wd={wd} mask={mask:x} cookie={c} name={q}"));
        }
        return output.Count == 0 ? "-" : string.Join("; ", output);
    }

    private static string B(bool b) => b ? "true" : "false";

    private static string OwnId(uint v, uint own) => v == own ? "me" : v.ToString(CultureInfo.InvariantCulture);

    // statPString: statString with the owner ids of the process as "me".
    private string StatPString(in Statx s) => string.Create(CultureInfo.InvariantCulture,
        $"mask={s.Mask:x} ino={Ino(s.Ino)} mode={Convert.ToString(s.Mode, 8)} nlink={s.Nlink} uid={OwnId(s.UID, (uint)Posix.Syscall6(Workspace.IsX64 ? 107 : 175, 0, 0, 0, 0, 0, 0))} gid={OwnId(s.GID, (uint)Posix.Syscall6(Workspace.IsX64 ? 108 : 177, 0, 0, 0, 0, 0, 0))} size={s.Size} mtime={TimeStr(s.Mtime)}");

    /// <summary>filepath.Join of a base and a relative path.</summary>
    private static string GoJoin(string a, string b) => GoPath.Clean(a + "/" + b);

    private string Msg(string? err) => err is null ? "ok" : "error " + err.Replace(_base, "$B", StringComparison.Ordinal);

    private static string MetaTime(long ns)
    {
        if (ns == 0)
        {
            return "0";
        }
        long sec = Math.DivRem(ns, 1_000_000_000L, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += 1_000_000_000L;
        }
        return TimeStr(new StatxTimestamp { Sec = sec, Nsec = (uint)rem });
    }

    private static string MetaString(Dictionary<string, POSIXAttr> m)
    {
        var paths = m.Keys.ToList();
        paths.Sort(string.CompareOrdinal);
        var parts = new List<string>();
        foreach (string p in paths)
        {
            POSIXAttr a = m[p];
            var xs = new List<string>();
            if (a.Xattrs is not null)
            {
                foreach (KeyValuePair<string, byte[]> kv in a.Xattrs)
                {
                    xs.Add(kv.Key + "=" + Quote(kv.Value));
                }
            }
            xs.Sort(string.CompareOrdinal);
            parts.Add(string.Create(CultureInfo.InvariantCulture,
                $"{Quote(L1(p))}{{mode={Convert.ToString(a.Mode, 8)} uid={a.UID} gid={a.GID} sym={Quote(L1(a.Symlink))} x=[{string.Join(',', xs)}] a={MetaTime(a.Atime)} m={MetaTime(a.Mtime)} c={MetaTime(a.Ctime)} rdev={a.Rdev}}}"));
        }
        return string.Create(CultureInfo.InvariantCulture, $"{m.Count} [{string.Join(' ', parts)}]");
    }

    private static string MetaLs(string dir)
    {
        var output = new List<string>();
        string meta = Path.Combine(dir, Workspace.MetaFileName);
        if (File.Exists(meta))
        {
            byte[] b = File.ReadAllBytes(meta);
            output.Add("meta=" + Quote(b.AsSpan(0, Math.Min(b.Length, 8))));
        }
        else
        {
            output.Add("meta=-");
        }
        string lockPath = Path.Combine(dir, Workspace.MetaLockFileName);
        output.Add(File.Exists(lockPath) ? "lock=" + new FileInfo(lockPath).Length.ToString(CultureInfo.InvariantCulture) : "lock=-");
        int tmps = Directory.Exists(dir) ? Directory.EnumerateFileSystemEntries(dir).Count(e => Path.GetFileName(e).StartsWith(".gvx_meta.tmp", StringComparison.Ordinal)) : 0;
        output.Add("tmp=" + tmps.ToString(CultureInfo.InvariantCulture));
        return string.Join(' ', output);
    }

    public string Run(string line)
    {
        try
        {
            if (TryRunPortable(line, out string res))
            {
                return res;
            }
            return OperatingSystem.IsLinux() ? RunInner(line) : _vt.Run(line);
        }
        catch (KeyNotFoundException)
        {
            return "nofd";
        }
    }

    /// <summary>
    /// Runs the commands that every host supports. False leaves the line to
    /// RunInner on Linux and to the vfs interpreter elsewhere.
    /// </summary>
    private bool TryRunPortable(string line, out string res)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        IContext ctx = _vt.Ctx;
        Credentials creds = _vt.Creds;
        res = "";
        switch (f[0])
        {
            case "porttree":
            {
                // The tree of oracle/hostfswatchshadow/driver.go: no special
                // modes, no links, and no fixed times.
                _base = Directory.CreateTempSubdirectory("hostfs-watch-").FullName;
                Directory.CreateDirectory(Path.Combine(_base, "ws"));
                foreach (string e in s_portTree)
                {
                    if (e.EndsWith('/'))
                    {
                        Directory.CreateDirectory(Path.Combine(_base, "ws", e.TrimEnd('/')));
                        continue;
                    }
                    int eq = e.IndexOf('=');
                    WritePortable(Path.Combine(_base, "ws", e[..eq]), L1(e[(eq + 1)..]));
                }
                res = "ok";
                return true;
            }
            case "hostcreate" when !OperatingSystem.IsLinux():
            {
                // As on Linux (RunInner): a new file is renamed into place.
                string p = Path.Combine(_base, "ws", f[1]);
                if (File.Exists(p))
                {
                    WritePortable(p, L1(f[2]));
                    res = "ok";
                    return true;
                }
                string tmp = Path.Combine(Path.GetDirectoryName(p)!, "~gvx~tmp.replay-create");
                WritePortable(tmp, L1(f[2]));
                File.Move(tmp, p);
                res = "ok";
                return true;
            }
            case "newvfs":
            {
                Close();
                _inos = [];
                _eps = [];
                _maps = [];
                string r = _vt.Run(line);
                _vt.VfsObj.MustRegisterFilesystemType("hostfs", new HostfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                res = r;
                return true;
            }
            case "hostmount":
            {
                bool ro = f.AsSpan(2).Contains("ro");
                string? merr = Workspace.TryOpenWorkspace(Path.Combine(_base, "ws"), new WorkspaceOpenOptions { ReadOnly = ro }, out Workspace? ws);
                if (merr is not null)
                {
                    res = Msg(merr);
                    return true;
                }
                _wss.Add(ws!);
                var opts = new MountOptions { ReadOnly = ro };
                opts.GetFilesystemOptions.InternalData = new InternalFilesystemOptions { Workspace = ws };
                PathOperation pop = Pop(f[1], true);
                res = Err(_vt.VfsObj.MountAt(ctx, creds, "none", ref pop, "hostfs", opts, out _));
                return true;
            }
            case "hostmv":
                File.Move(Path.Combine(_base, "ws", f[1]), Path.Combine(_base, "ws", f[2]));
                res = "ok";
                return true;
            case "hevents":
            {
                // The poll backend scans every 200 ms; three intervals let every pending scan run.
                List<(PollBackend Be, long Passes)> polls = PollPasses();
                Thread.Sleep(700);
                WaitForPolls(polls);
                byte[] buf = new byte[4096];
                Errno err = Fd(f[1]).Read(ctx, IOSequence.OfBytes(buf), default, out long n);
                res = err != Errno.NOERRNO ? Err(err) : Events(buf.AsSpan(0, (int)n));
                return true;
            }
            case "hostrm":
                File.Delete(Path.Combine(_base, "ws", f[1]));
                res = "ok";
                return true;
            case "ws":
                res = Ws(f);
                return true;
            case "end":
            {
                foreach (FileDescription fd in _vt._fds.Values)
                {
                    fd.DecRef(ctx);
                }
                _vt._fds.Clear();
                Close();
                res = "ok";
                return true;
            }
        }
        return false;
    }

    private static readonly string[] s_portTree = ["a.txt=hello world\n", "sub/", "sub/b.txt=bee", "empty/"];

    // The poll backends of the open workspaces with their completed passes.
    private List<(PollBackend Be, long Passes)> PollPasses()
    {
        var list = new List<(PollBackend, long)>();
        foreach (Workspace ws in _wss)
        {
            if (Volatile.Read(ref ws.Watch.Backend) is PollBackend be)
            {
                list.Add((be, be.PassesForTest));
            }
        }
        return list;
    }

    // Waits until each poll backend in polls has completed two more passes,
    // so one whole pass began after every earlier host change. A pass that a
    // loaded host stretches (a GC pause, a descheduled thread) delays the
    // next one by three times its length, past the fixed sleep of hevents.
    // A backend that stopped, or that a new one replaced, has no pass left.
    private void WaitForPolls(List<(PollBackend Be, long Passes)> polls)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        foreach ((PollBackend be, long passes) in polls)
        {
            while (be.PassesForTest < passes + 2 && DateTime.UtcNow < deadline && _wss.Any(ws => ReferenceEquals(Volatile.Read(ref ws.Watch.Backend), be)))
            {
                Thread.Sleep(5);
            }
        }
    }

    // os.WriteFile(p, data, 0o644).
    private static void WritePortable(string p, byte[] data)
    {
        if (File.Exists(p))
        {
            RewriteExisting(p, data);
            return;
        }
        File.WriteAllBytes(p, data);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(p, (UnixFileMode)0x1A4);
        }
    }

    // os.WriteFile(p, data, perm) on an existing file: one open with O_TRUNC
    // and one write. Go applies perm only when it creates the file, so this
    // must not chmod: a chmod changes the ctime, and a watcher scan that runs
    // between the write and the chmod reports an IN_ATTRIB after the
    // IN_MODIFY, which the Go run never records. File.WriteAllBytes is not
    // used either, because it adds a preallocation call.
    private static void RewriteExisting(string p, byte[] data)
    {
        using var fs = new FileStream(p, new FileStreamOptions { Mode = System.IO.FileMode.Truncate, Access = System.IO.FileAccess.Write, Share = System.IO.FileShare.ReadWrite | System.IO.FileShare.Delete, BufferSize = 0 });
        fs.Write(data);
    }

    [SupportedOSPlatform("linux")]
    private string RunInner(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        IContext ctx = _vt.Ctx;
        Credentials creds = _vt.Creds;
        switch (f[0])
        {
            case "tree":
            {
                _base = Directory.CreateTempSubdirectory("hostfs-golden-").FullName;
                string ws = Path.Combine(_base, "ws");
                Directory.CreateDirectory(ws);
                File.SetUnixFileMode(ws, (UnixFileMode)0x1C0);
                MakeTree(ws);
                return "ok";
            }
            case "hstat":
            {
                PathOperation pop = Pop(f[1], !f.AsSpan(2).Contains("nofollow"));
                Errno err = _vt.VfsObj.StatAt(ctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_BTIME }, out Statx stat);
                return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(stat);
            }
            case "linkfd":
            {
                VirtualDentry vd = Fd(f[1]).VirtualDentry();
                var oldPop = new PathOperation { Root = vd, Start = vd };
                PathOperation newPop = Pop(f[2], false);
                return Err(_vt.VfsObj.LinkAt(ctx, creds, ref oldPop, ref newPop));
            }
            case "hosttmps":
                return Directory.EnumerateFileSystemEntries(Path.Combine(_base, "ws"), "*", SearchOption.AllDirectories)
                    .Count(e => Path.GetFileName(e) is { } n && n.StartsWith("~gvx~tmp.", StringComparison.Ordinal) && n != "~gvx~tmp.stale")
                    .ToString(CultureInfo.InvariantCulture);
            case "hstatp":
            {
                PathOperation pop = Pop(f[1], !f.AsSpan(2).Contains("nofollow"));
                Errno err = _vt.VfsObj.StatAt(ctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_BTIME }, out Statx stat);
                return err != Errno.NOERRNO ? Err(err) : "ok " + StatPString(stat);
            }
            case "hfstat":
            {
                Errno err = Fd(f[1]).Stat(ctx, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_BTIME }, out Statx stat);
                return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(stat);
            }
            case "hdents":
            {
                var cb = new Dents(this);
                Errno err = Fd(f[1]).IterDirents(ctx, cb);
                return $"{Err(err)} {string.Join(',', cb.Ents)}";
            }
            case "hostls":
                return HostLs();
            case "hostcreate":
            {
                // Go runs os.WriteFile: one open with O_CREAT and one write.
                // File.WriteAllBytes adds a preallocation and the replay a
                // chmod, which widen the window in which a watcher scan sees
                // the empty new file and later reports an IN_MODIFY that the
                // Go run did not record. A new file is therefore written under
                // a hidden internal name and renamed into place, so a scan
                // sees it only complete. An existing file is rewritten in
                // place, as Go does, so its identity stays, and without a
                // chmod (RewriteExisting).
                string p = Path.Combine(_base, "ws", f[1]);
                if (File.Exists(p))
                {
                    RewriteExisting(p, L1(f[2]));
                    return "ok";
                }
                string tmp = Path.Combine(Path.GetDirectoryName(p)!, "~gvx~tmp.replay-create");
                File.WriteAllBytes(tmp, L1(f[2]));
                File.SetUnixFileMode(tmp, (UnixFileMode)0x1A4);
                File.Move(tmp, p);
                return "ok";
            }
            case "hostread":
            {
                string p = Path.Combine(_base, "ws", f[1]);
                if (!File.Exists(p))
                {
                    return "error";
                }
                byte[] data = File.ReadAllBytes(p);
                return data.Length > 64 ? $"len={data.Length.ToString(CultureInfo.InvariantCulture)} sha={Hash(data)}" : Quote(data);
            }
            case "truncate":
            {
                PathOperation pop = Pop(f[1], true);
                return Err(_vt.VfsObj.SetStatAt(ctx, creds, ref pop, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_SIZE, Size = (ulong)VtState.Int(f[2]) } }));
            }
            case "ftruncate":
                return Err(Fd(f[1]).SetStat(ctx, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_SIZE, Size = (ulong)VtState.Int(f[2]) } }));
            case "utimes":
            {
                StatxTimestamp at = f[2] == "now" ? new StatxTimestamp { Nsec = Linux.UTIME_NOW } : new StatxTimestamp { Sec = FixedTime + VtState.Int(f[2]) };
                var mt = new StatxTimestamp { Sec = FixedTime + VtState.Int(f[3]) };
                PathOperation pop = Pop(f[1], !f.AsSpan(4).Contains("nofollow"));
                return Err(_vt.VfsObj.SetStatAt(ctx, creds, ref pop, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_ATIME | Linux.STATX_MTIME, Atime = at, Mtime = mt } }));
            }
            case "xset":
            {
                uint flags = 0;
                if (f.AsSpan(4).Contains("create"))
                {
                    flags = Linux.XATTR_CREATE;
                }
                if (f.AsSpan(4).Contains("replace"))
                {
                    flags = Linux.XATTR_REPLACE;
                }
                PathOperation pop = Pop(f[1], true);
                return Err(_vt.VfsObj.SetXattrAt(ctx, creds, ref pop, new SetXattrOptions { Name = f[2], Value = L1(f[3]), Flags = flags }));
            }
            case "xget":
            {
                PathOperation pop = Pop(f[1], true);
                Errno err = _vt.VfsObj.GetXattrAt(ctx, creds, ref pop, new GetXattrOptions { Name = f[2], Size = 256 }, out ByteString v);
                return err != Errno.NOERRNO ? Err(err) : "ok " + Quote(v.Span);
            }
            case "xlist":
            {
                PathOperation pop = Pop(f[1], true);
                Errno err = _vt.VfsObj.ListXattrAt(ctx, creds, ref pop, 4096, out List<string>? names);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                List<string> sorted = [.. names ?? []];
                sorted.Sort(string.CompareOrdinal);
                return "ok [" + string.Join(',', sorted) + "]";
            }
            case "xrm":
            {
                PathOperation pop = Pop(f[1], true);
                return Err(_vt.VfsObj.RemoveXattrAt(ctx, creds, ref pop, f[2]));
            }
            case "fxset":
                return Err(Fd(f[1]).SetXattr(ctx, new SetXattrOptions { Name = f[2], Value = L1(f[3]) }));
            case "fxget":
            {
                Errno err = Fd(f[1]).GetXattr(ctx, new GetXattrOptions { Name = f[2], Size = 256 }, out ByteString v);
                return err != Errno.NOERRNO ? Err(err) : "ok " + Quote(v.Span);
            }
            case "sockbind":
            {
                IEndpoint ep = Transport.NewConnectioned(ctx, new SockType(Linux.SOCK_STREAM), new Ids());
                _eps[f[1]] = ep;
                PathOperation pop = Pop(f[1], false);
                return Err(_vt.VfsObj.MknodAt(ctx, creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(Linux.ModeSocket | 0x1ED)), Endpoint = (IBoundEndpoint)ep }));
            }
            case "bep":
            {
                PathOperation pop = Pop(f[1], true);
                Errno err = _vt.VfsObj.BoundEndpointAt(ctx, creds, ref pop, new BoundEndpointOptions(), out IBoundEndpoint? bep);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                foreach ((string name, IEndpoint ep) in _eps)
                {
                    if (ReferenceEquals(ep, bep))
                    {
                        return "ok " + name;
                    }
                }
                return "ok other";
            }
            case "fdops2":
            {
                FileDescription file = Fd(f[1]);
                Errno e1 = file.Sync(ctx);
                Errno e2 = file.StatFS(ctx, out Statfs s);
                return $"sync={Err(e1)} statfs={Err(e2)} type={s.Type:x} namelen={s.NameLength}";
            }
            case "falloc":
                return Err(Fd(f[1]).Allocate(ctx, (ulong)VtState.Int(f[2]), (ulong)VtState.Int(f[3]), (ulong)VtState.Int(f[4])));
            case "mmap":
            {
                FileDescription file = Fd(f[2]);
                ulong off = (ulong)VtState.Int(f[3]);
                ulong length = (ulong)VtState.Int(f[4]);
                bool write = f[5] == "w";
                var opts = new MMapOpts { Length = length, Offset = off, Perms = write ? AccessType.ReadWrite : AccessType.ReadOnly, MaxPerms = AccessType.AnyAccess, Private = f.AsSpan(6).Contains("private") };
                Errno err = file.ConfigureMMap(ctx, opts);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                var ms = new Space(_inval, f[1]);
                var ar = new AddrRange(0x100000, 0x100000 + length);
                bool w = write && !opts.Private;
                err = opts.Mappable!.AddMapping(ctx, ms, ar, off, w);
                if (err != Errno.NOERRNO)
                {
                    opts.MappingIdentity!.DecRef(ctx);
                    return Err(err);
                }
                _maps[f[1]] = new Mapping(file, opts, ms, ar, off, w);
                return "ok sentryowned=" + (opts.SentryOwnedContent ? "true" : "false");
            }
            case "mtrans":
            {
                if (!_maps.TryGetValue(f[1], out Mapping? m))
                {
                    return "nomap";
                }
                ulong start = (ulong)VtState.Int(f[2]);
                ulong end = start + (ulong)VtState.Int(f[3]);
                AccessType at = f[4] == "w" ? AccessType.ReadWrite : AccessType.ReadOnly;
                Errno err = m.Opts.Mappable!.Translate(ctx, new MappableRange(start, end), new MappableRange(start, end), at, out Translation[] ts, out bool bus);
                var parts = new List<string>();
                foreach (Translation t in ts ?? [])
                {
                    Errno merr = t.File!.MapInternal(t.FileRange(), AccessType.ReadOnly, out BlockSeq bs);
                    var hb = new List<byte>();
                    foreach (Block b in bs)
                    {
                        hb.AddRange(b.ToSpan());
                    }
                    parts.Add(string.Create(CultureInfo.InvariantCulture, $"{t.Source.Start}-{t.Source.End}:{t.Offset}:{t.Perms}:{Err(merr)}:{Hash([.. hb])}"));
                }
                return $"{CErr(err, bus)} [{string.Join(' ', parts)}]";
            }
            case "mpoke":
            {
                if (!_maps.TryGetValue(f[1], out Mapping? m))
                {
                    return "nomap";
                }
                ulong off = (ulong)VtState.Int(f[2]);
                byte[] data = L1(f[3]);
                ulong page = off & ~0xFFFUL;
                Errno err = m.Opts.Mappable!.Translate(ctx, new MappableRange(page, page + 4096), new MappableRange(page, page + 4096), AccessType.ReadWrite, out Translation[] ts, out bool bus);
                if (err != Errno.NOERRNO)
                {
                    return CErr(err, bus);
                }
                Translation t = ts[0];
                ulong fs = t.Offset + (off - t.Source.Start);
                err = t.File!.MapInternal(new FileRange(fs, fs + (ulong)data.Length), AccessType.WriteOnly, out BlockSeq bs);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                int n = 0;
                foreach (Block b in bs)
                {
                    int c = Math.Min(b.Len, data.Length - n);
                    data.AsSpan(n, c).CopyTo(b.ToSpan());
                    n += c;
                }
                return $"{n} ok";
            }
            case "munmap":
            {
                if (!_maps.TryGetValue(f[1], out Mapping? m))
                {
                    return "nomap";
                }
                m.Opts.Mappable!.RemoveMapping(ctx, m.Ms, m.Ar, m.Off, m.Write);
                m.Opts.MappingIdentity!.DecRef(ctx);
                _maps.Remove(f[1]);
                return "ok";
            }
            case "inval":
            {
                string s = string.Join(',', _inval);
                _inval.Clear();
                return s.Length == 0 ? "-" : s;
            }
            case "hsync":
            {
                var outs = new List<string>();
                for (int i = 0; i < _wss.Count; i++)
                {
                    if (f.Length > 1 && i.ToString(CultureInfo.InvariantCulture) != f[1])
                    {
                        continue;
                    }
                    outs.Add(Msg(_wss[i].SyncMessage()));
                }
                return string.Join(',', outs);
            }
            case "readmeta":
            case "readmetaat":
            {
                string metaPath = Path.Combine(_base, "ws", Workspace.MetaFileName);
                string? merr;
                Dictionary<string, POSIXAttr>? m;
                if (f[0] == "readmetaat")
                {
                    metaPath = Path.Combine(_base, f[1], Workspace.MetaFileName);
                    merr = Workspace.ReadMetaAt(metaPath, Path.Combine(_base, "ws"), out m);
                }
                else
                {
                    merr = Workspace.ReadMeta(metaPath, out m);
                }
                return merr is not null ? Msg(merr) : MetaString(m!);
            }
            case "hostmetals":
                return MetaLs(Path.Combine(_base, "ws"));
            case "basels":
                return MetaLs(Path.Combine(_base, f[1]));
            case "basemkdir":
                Directory.CreateDirectory(Path.Combine(_base, f[1]));
                File.SetUnixFileMode(Path.Combine(_base, f[1]), (UnixFileMode)0x1ED);
                return "ok";
            case "remount":
            {
                foreach (FileDescription fd in _vt._fds.Values)
                {
                    fd.DecRef(ctx);
                }
                _vt._fds.Clear();
                foreach (Workspace w in _wss)
                {
                    w.Close();
                }
                _wss.Clear();
                _maps = [];
                string r = _vt.Run("newvfs");
                _vt.VfsObj.MustRegisterFilesystemType("hostfs", new HostfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                return r;
            }
            case "hostwritestr":
            {
                string p = Path.Combine(_base, "ws", f[1]);
                File.WriteAllBytes(p, Encoding.UTF8.GetBytes(string.Join(' ', f.Skip(2))));
                return "ok";
            }
            case "hostappend":
            {
                using var fs = new FileStream(Path.Combine(_base, "ws", f[1]), System.IO.FileMode.Append, FileAccess.Write);
                fs.Write(Encoding.UTF8.GetBytes(f[2]));
                return "ok";
            }
            case "hostmountopt":
            {
                var opts = new WorkspaceOpenOptions();
                string target = Path.Combine(_base, "ws");
                foreach (string o in f[2].Split(','))
                {
                    int eq = o.IndexOf('=');
                    string k = eq < 0 ? o : o[..eq];
                    string v = eq < 0 ? "" : o[(eq + 1)..];
                    switch (k)
                    {
                        case "ro":
                            opts.ReadOnly = true;
                            break;
                        case "ignoremeta":
                            opts.IgnoreMeta = true;
                            break;
                        case "metadir":
                            opts.MetaDir = GoJoin(_base, v);
                            break;
                        case "perm":
                            opts.PermMode = v;
                            break;
                        case "symlink":
                            opts.SymlinkMode = v;
                            break;
                        case "file":
                            target = GoJoin(Path.Combine(_base, "ws"), v);
                            break;
                        case "path":
                            target = GoJoin(_base, v);
                            break;
                    }
                }
                string? merr = Workspace.TryOpenWorkspace(target, opts, out Workspace? ws);
                if (merr is not null)
                {
                    return Msg(merr);
                }
                _wss.Add(ws!);
                var mopts = new MountOptions { ReadOnly = opts.ReadOnly };
                mopts.GetFilesystemOptions.InternalData = new InternalFilesystemOptions { Workspace = ws };
                PathOperation pop = Pop(f[1], true);
                Errno err = _vt.VfsObj.MountAt(ctx, creds, "none", ref pop, "hostfs", mopts, out _);
                return string.Create(CultureInfo.InvariantCulture,
                    $"mode={ws!.PermMode()}/{ws.SymlinkMode()} ro={B(ws.ReadOnly())} ignore={B(ws.IgnoreMeta())} single={B(ws.SingleFile())} metadir={B(ws.MetaDir().Length != 0)} {Err(err)}");
            }
        }
        return _vt.Run(line);
    }

    private sealed class Dents(HostfsTestState st) : IIterDirentsCallback
    {
        public readonly List<string> Ents = [];

        public Errno Handle(Dirent d)
        {
            Ents.Add(string.Create(CultureInfo.InvariantCulture, $"{Encoding.Latin1.GetString(d.Name.Span)}:{d.Type}:{st.Ino(d.Ino)}:{d.NextOff}"));
            return Errno.NOERRNO;
        }
    }
}
