// The rpcfs commands of the VFS script interpreter and the scripted peer
// (twins of rpcState and rpcMemTree in oracle/golden_rpcfs.go; keep them
// identical).

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Rpcfs;
using Gvx.Sentry.Vfs;
using RpcfsPkg = Gvx.Sentry.Fsimpl.Rpcfs.Rpcfs;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Tests;

internal sealed class RpcMemNode
{
    public uint Mode;
    public uint Uid;
    public uint Gid;
    public ulong Ino;
    public byte[] Data = [];
    public string Target = "";
    public Dictionary<string, RpcMemNode>? Kids;
    public long Atime;
    public long Mtime;
    public long Ctime;

    public bool IsDir => (Mode & Linux.S_IFMT) == Linux.S_IFDIR;
}

/// <summary>The file tree of a scripted peer (twin of rpcMemTree).</summary>
internal sealed class RpcMemTree
{
    public readonly Lock Mu = new();
    public RpcMemNode Root;
    private ulong _ino = 100;
    private long _clock = 1700000000000000000;
    public List<string> Log = [];
    public HashSet<string> Watches = [];
    public int WatchErr;
    public Dictionary<string, int> Fails = [];
    public long ShortRead;
    public long ShortWrite;
    public Action<NotifyEvent>? Notify;

    public RpcMemTree(bool single)
    {
        if (single)
        {
            Root = NewNode(Linux.S_IFREG | 0x1A0 /* 0640 */);
            Root.Data = "single file\n"u8.ToArray();
        }
        else
        {
            Root = NewNode(Linux.S_IFDIR | 0x1ED /* 0755 */);
        }
    }

    public RpcMemNode NewNode(uint mode)
    {
        _ino++;
        _clock += 1000;
        var n = new RpcMemNode { Mode = mode, Ino = _ino, Atime = _clock, Mtime = _clock, Ctime = _clock };
        if ((mode & Linux.S_IFMT) == Linux.S_IFDIR)
        {
            n.Kids = [];
        }
        return n;
    }

    public void Touch(RpcMemNode n)
    {
        _clock += 1000;
        n.Mtime = _clock;
        n.Ctime = _clock;
    }

    public void TouchCtime(RpcMemNode n)
    {
        _clock += 1000;
        n.Ctime = _clock;
    }

    private static string[] Split(string rel) => rel is "." or "" ? [] : rel.Split('/');

    public Errno Walk(string rel, out RpcMemNode? n)
    {
        n = Root;
        foreach (string c in Split(rel))
        {
            if (!n.IsDir)
            {
                n = null;
                return Errno.ENOTDIR;
            }
            if (!n.Kids!.TryGetValue(c, out RpcMemNode? k))
            {
                n = null;
                return Errno.ENOENT;
            }
            n = k;
        }
        return Errno.NOERRNO;
    }

    public Errno ParentOf(string rel, out RpcMemNode? dir, out string name)
    {
        dir = null;
        name = "";
        string[] parts = Split(rel);
        if (parts.Length == 0)
        {
            return Errno.EBUSY;
        }
        Errno err = Walk(string.Join('/', parts[..^1]), out RpcMemNode? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!d!.IsDir)
        {
            return Errno.ENOTDIR;
        }
        dir = d;
        name = parts[^1];
        return Errno.NOERRNO;
    }

    public static Entry EntryOf(string name, RpcMemNode n)
    {
        var e = new Entry
        {
            Name = name, Ino = n.Ino, Mode = n.Mode, Size = n.Data.Length, UID = n.Uid, GID = n.Gid,
            AtimeNS = n.Atime, MtimeNS = n.Mtime, CtimeNS = n.Ctime, Nlink = 1,
        };
        switch (n.Mode & Linux.S_IFMT)
        {
            case Linux.S_IFDIR:
                e.Size = 4096;
                e.Nlink = 2;
                break;
            case Linux.S_IFLNK:
                e.Size = n.Target.Length;
                if (name.StartsWith('e'))
                {
                    e.LinkTarget = n.Target;
                }
                break;
        }
        if (name.StartsWith('z'))
        {
            e.Ino = 0;
            e.Nlink = 0;
        }
        return e;
    }

    public static string Base(string rel)
    {
        string[] parts = Split(rel);
        return parts.Length == 0 ? "" : parts[^1];
    }

    public Errno Begin(string op)
    {
        if (Fails.Remove(op, out int e))
        {
            return (Errno)e;
        }
        return Errno.NOERRNO;
    }

    public void Record(string call, Errno err) => Log.Add(call + " = " + VtState.Err(err));
}

/// <summary>A client of a scripted peer (twin of rpcMemClient and rpcMemFull).</summary>
internal class RpcMemClient(RpcMemTree t, string name) : IClient
{
    protected readonly RpcMemTree T = t;
    protected readonly string ClientName = name;

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string Oct(uint v) => Convert.ToString(v, 8);

    private static string Q(string s) => GoText.Quote(s);

    public Errno Stat(CancellationToken ct, string rel, out Entry e)
    {
        e = default;
        lock (T.Mu)
        {
            Errno err = T.Begin("stat");
            if (err == Errno.NOERRNO)
            {
                err = T.Walk(rel, out RpcMemNode? n);
                if (err == Errno.NOERRNO)
                {
                    e = RpcMemTree.EntryOf(RpcMemTree.Base(rel), n!);
                }
            }
            string r = err == Errno.NOERRNO ? Inv($"ok ino={e.Ino} mode={Oct(e.Mode)} size={e.Size} link={Q(e.LinkTarget ?? "")}") : VtState.Err(err);
            T.Log.Add("stat " + rel + " = " + r);
            return err;
        }
    }

    public Errno Readdir(CancellationToken ct, string rel, out List<Entry>? entries)
    {
        entries = null;
        lock (T.Mu)
        {
            Errno err = T.Begin("readdir");
            if (err == Errno.NOERRNO)
            {
                err = T.Walk(rel, out RpcMemNode? n);
                if (err == Errno.NOERRNO && !n!.IsDir)
                {
                    err = Errno.ENOTDIR;
                }
                if (err == Errno.NOERRNO)
                {
                    var names = n!.Kids!.Keys.ToList();
                    names.Sort(string.CompareOrdinal);
                    entries = [];
                    foreach (string k in names)
                    {
                        entries.Add(RpcMemTree.EntryOf(k, n.Kids[k]));
                    }
                }
            }
            string r = err == Errno.NOERRNO ? Inv($"ok {entries!.Count}") : VtState.Err(err);
            T.Log.Add("readdir " + rel + " = " + r);
            return err;
        }
    }

    public Errno Read(CancellationToken ct, string rel, long offset, long length, out byte[]? data)
    {
        data = null;
        lock (T.Mu)
        {
            Errno err = ReadLocked(rel, offset, length, out data);
            T.Log.Add(Inv($"read {rel} {offset} {length} = {VtState.Err(err)} n={data?.Length ?? 0}"));
            return err;
        }
    }

    private Errno ReadLocked(string rel, long offset, long length, out byte[]? data)
    {
        data = null;
        Errno err = T.Begin("read");
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = T.Walk(rel, out RpcMemNode? n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (n!.IsDir)
        {
            return Errno.EISDIR;
        }
        if (offset >= n.Data.Length)
        {
            return GoErr.EOF;
        }
        long end = Math.Min(offset + length, n.Data.Length);
        if (T.ShortRead > 0)
        {
            end = Math.Min(end, offset + T.ShortRead);
            T.ShortRead = 0;
        }
        data = n.Data.AsSpan((int)offset, (int)(end - offset)).ToArray();
        return Errno.NOERRNO;
    }

    public Errno Write(CancellationToken ct, string rel, long offset, ReadOnlyMemory<byte> data, out long written)
    {
        written = 0;
        lock (T.Mu)
        {
            Errno err = WriteLocked(rel, offset, data.Span, out written);
            T.Log.Add(Inv($"write {rel} {offset} {Q(Encoding.Latin1.GetString(data.Span))} = {VtState.Err(err)} n={written}"));
            return err;
        }
    }

    private Errno WriteLocked(string rel, long offset, ReadOnlySpan<byte> data, out long written)
    {
        written = 0;
        Errno err = T.Begin("write");
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = T.Walk(rel, out RpcMemNode? n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (n!.IsDir)
        {
            return Errno.EISDIR;
        }
        long w = data.Length;
        if (T.ShortWrite > 0)
        {
            w = Math.Min(w, T.ShortWrite);
            T.ShortWrite = 0;
        }
        long end = offset + w;
        if (end > n.Data.Length)
        {
            byte[] nd = new byte[end];
            n.Data.CopyTo(nd, 0);
            n.Data = nd;
        }
        data[..(int)w].CopyTo(n.Data.AsSpan((int)offset));
        T.Touch(n);
        written = w;
        return Errno.NOERRNO;
    }

    public Errno Create(CancellationToken ct, string rel, uint mode, uint flags, out Entry e)
    {
        e = default;
        lock (T.Mu)
        {
            Errno err = CreateLocked(rel, mode, flags, out e);
            string r = err == Errno.NOERRNO ? Inv($"ok ino={e.Ino} mode={Oct(e.Mode)}") : VtState.Err(err);
            T.Log.Add(Inv($"create {rel} {Oct(mode)} 0x{flags:x} = {r}"));
            return err;
        }
    }

    private Errno CreateLocked(string rel, uint mode, uint flags, out Entry e)
    {
        e = default;
        Errno err = T.Begin("create");
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = T.ParentOf(rel, out RpcMemNode? dir, out string name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (dir!.Kids!.TryGetValue(name, out RpcMemNode? old))
        {
            if ((flags & Linux.O_EXCL) != 0)
            {
                return Errno.EEXIST;
            }
            if (old.IsDir)
            {
                return Errno.EISDIR;
            }
            e = RpcMemTree.EntryOf(name, old);
            return Errno.NOERRNO;
        }
        RpcMemNode n = T.NewNode(Linux.S_IFREG | (mode & 0xFFF));
        dir.Kids[name] = n;
        T.Touch(dir);
        e = RpcMemTree.EntryOf(name, n);
        // Names starting with "m" answer without a file type, as some peers do.
        if (name.StartsWith('m'))
        {
            e.Mode = 0;
        }
        return Errno.NOERRNO;
    }

    public Errno Mkdir(CancellationToken ct, string rel, uint mode)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("mkdir");
            if (err == Errno.NOERRNO)
            {
                err = T.ParentOf(rel, out RpcMemNode? dir, out string name);
                if (err == Errno.NOERRNO)
                {
                    if (dir!.Kids!.ContainsKey(name))
                    {
                        err = Errno.EEXIST;
                    }
                    else
                    {
                        dir.Kids[name] = T.NewNode(Linux.S_IFDIR | (mode & 0xFFF));
                        T.Touch(dir);
                    }
                }
            }
            T.Record(Inv($"mkdir {rel} {Oct(mode)}"), err);
            return err;
        }
    }

    public Errno Unlink(CancellationToken ct, string rel)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("unlink");
            if (err == Errno.NOERRNO)
            {
                err = T.ParentOf(rel, out RpcMemNode? dir, out string name);
                if (err == Errno.NOERRNO)
                {
                    if (!dir!.Kids!.TryGetValue(name, out RpcMemNode? n))
                    {
                        err = Errno.ENOENT;
                    }
                    else if (n.IsDir)
                    {
                        err = Errno.EISDIR;
                    }
                    else
                    {
                        dir.Kids.Remove(name);
                        T.Touch(dir);
                    }
                }
            }
            T.Record("unlink " + rel, err);
            return err;
        }
    }

    public Errno Rmdir(CancellationToken ct, string rel)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("rmdir");
            if (err == Errno.NOERRNO)
            {
                err = T.ParentOf(rel, out RpcMemNode? dir, out string name);
                if (err == Errno.NOERRNO)
                {
                    if (!dir!.Kids!.TryGetValue(name, out RpcMemNode? n))
                    {
                        err = Errno.ENOENT;
                    }
                    else if (!n.IsDir)
                    {
                        err = Errno.ENOTDIR;
                    }
                    else if (n.Kids!.Count != 0)
                    {
                        err = Errno.ENOTEMPTY;
                    }
                    else
                    {
                        dir.Kids.Remove(name);
                        T.Touch(dir);
                    }
                }
            }
            T.Record("rmdir " + rel, err);
            return err;
        }
    }

    public Errno Rename(CancellationToken ct, string oldRel, string newRel)
    {
        lock (T.Mu)
        {
            Errno err = RenameLocked(oldRel, newRel);
            T.Record("rename " + oldRel + " " + newRel, err);
            return err;
        }
    }

    private Errno RenameLocked(string oldRel, string newRel)
    {
        Errno err = T.Begin("rename");
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = T.ParentOf(oldRel, out RpcMemNode? odir, out string oname);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!odir!.Kids!.TryGetValue(oname, out RpcMemNode? n))
        {
            return Errno.ENOENT;
        }
        err = T.ParentOf(newRel, out RpcMemNode? ndir, out string nname);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ndir!.Kids!.TryGetValue(nname, out RpcMemNode? old))
        {
            if (old.IsDir && !n.IsDir)
            {
                return Errno.EISDIR;
            }
            if (!old.IsDir && n.IsDir)
            {
                return Errno.ENOTDIR;
            }
            if (old.IsDir && old.Kids!.Count != 0)
            {
                return Errno.ENOTEMPTY;
            }
        }
        odir.Kids.Remove(oname);
        ndir.Kids[nname] = n;
        T.Touch(odir);
        T.Touch(ndir);
        return Errno.NOERRNO;
    }

    public Errno Truncate(CancellationToken ct, string rel, long size)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("truncate");
            if (err == Errno.NOERRNO)
            {
                err = T.Walk(rel, out RpcMemNode? n);
                if (err == Errno.NOERRNO)
                {
                    if (n!.IsDir)
                    {
                        err = Errno.EISDIR;
                    }
                    else
                    {
                        byte[] nd = new byte[size];
                        n.Data.AsSpan(0, (int)Math.Min(size, n.Data.Length)).CopyTo(nd);
                        n.Data = nd;
                        T.Touch(n);
                    }
                }
            }
            T.Record(Inv($"truncate {rel} {size}"), err);
            return err;
        }
    }

    public Errno Chmod(CancellationToken ct, string rel, uint mode)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("chmod");
            if (err == Errno.NOERRNO)
            {
                err = T.Walk(rel, out RpcMemNode? n);
                if (err == Errno.NOERRNO)
                {
                    n!.Mode = (n.Mode & Linux.S_IFMT) | (mode & 0xFFF);
                    T.TouchCtime(n);
                }
            }
            T.Record(Inv($"chmod {rel} {Oct(mode)}"), err);
            return err;
        }
    }

    public Errno Utimens(CancellationToken ct, string rel, long atimeNS, long mtimeNS, bool setAtime, bool setMtime)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("utimens");
            if (err == Errno.NOERRNO)
            {
                err = T.Walk(rel, out RpcMemNode? n);
                if (err == Errno.NOERRNO)
                {
                    if (setAtime)
                    {
                        n!.Atime = atimeNS;
                    }
                    if (setMtime)
                    {
                        n!.Mtime = mtimeNS;
                    }
                }
            }
            T.Record(Inv($"utimens {rel} {atimeNS} {mtimeNS} {(setAtime ? "true" : "false")} {(setMtime ? "true" : "false")}"), err);
            return err;
        }
    }

    public Errno Readlink(CancellationToken ct, string rel, out string target)
    {
        target = "";
        lock (T.Mu)
        {
            Errno err = T.Begin("readlink");
            if (err == Errno.NOERRNO)
            {
                err = T.Walk(rel, out RpcMemNode? n);
                if (err == Errno.NOERRNO)
                {
                    if ((n!.Mode & Linux.S_IFMT) != Linux.S_IFLNK)
                    {
                        err = Errno.EINVAL;
                    }
                    else
                    {
                        target = n.Target;
                    }
                }
            }
            T.Log.Add("readlink " + rel + " = " + (err == Errno.NOERRNO ? "ok " + target : VtState.Err(err)));
            return err;
        }
    }

    public Errno Symlink(CancellationToken ct, string target, string linkRel)
    {
        lock (T.Mu)
        {
            Errno err = T.Begin("symlink");
            if (err == Errno.NOERRNO)
            {
                err = T.ParentOf(linkRel, out RpcMemNode? dir, out string name);
                if (err == Errno.NOERRNO)
                {
                    if (dir!.Kids!.ContainsKey(name))
                    {
                        err = Errno.EEXIST;
                    }
                    else
                    {
                        RpcMemNode n = T.NewNode(Linux.S_IFLNK | 0x1FF /* 0777 */);
                        n.Target = target;
                        dir.Kids[name] = n;
                        T.Touch(dir);
                    }
                }
            }
            T.Record("symlink " + target + " " + linkRel, err);
            return err;
        }
    }

    public Errno Close()
    {
        lock (T.Mu)
        {
            T.Log.Add("close " + ClientName);
            return Errno.NOERRNO;
        }
    }
}

/// <summary>A client with the optional IChunkSizer and IWatchClient interfaces (twin of rpcMemFull).</summary>
internal sealed class RpcMemFull(RpcMemTree t, string name, long chunk) : RpcMemClient(t, name), IChunkSizer, IWatchClient
{
    public long MaxChunkBytes() => chunk;

    public Errno Watch(CancellationToken ct, string rel)
    {
        lock (T.Mu)
        {
            if (T.WatchErr != 0)
            {
                return (Errno)T.WatchErr;
            }
            Errno err = T.Walk(rel, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            T.Watches.Add(rel);
            return Errno.NOERRNO;
        }
    }

    public Errno Unwatch(CancellationToken ct, string rel)
    {
        lock (T.Mu)
        {
            T.Watches.Remove(rel);
            return Errno.NOERRNO;
        }
    }

    public void SetNotifyHandler(Action<NotifyEvent>? fn)
    {
        lock (T.Mu)
        {
            T.Notify = fn;
            T.Log.Add("notifyhandler " + ClientName + " " + (fn is null ? "nil" : "set"));
        }
    }
}

/// <summary>The rpcfs commands of the VFS scripts (twin of rpcState).</summary>
internal sealed class RpcfsState
{
    private sealed class RpcMount(RpcMemTree tree)
    {
        public readonly RpcMemTree Tree = tree;
        public Handle Handle = null!;
        public VfsFilesystem Fs = null!;
        public int N;
    }

    public readonly VtState Vt = new();
    private Dictionary<string, RpcMount> _mounts = [];

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static bool Has(ReadOnlySpan<string> toks, string t) => toks.Contains(t);

    private static string Tok(ReadOnlySpan<string> toks, string key)
    {
        foreach (string t in toks)
        {
            if (t.StartsWith(key + "=", StringComparison.Ordinal))
            {
                return t[(key.Length + 1)..];
            }
        }
        return "";
    }

    private static string B(bool b) => b ? "true" : "false";

    private static IClient NewClient(RpcMount m, string name, ReadOnlySpan<string> toks)
    {
        m.N++;
        string cname = Inv($"{name}#{m.N}");
        if (Has(toks, "plain"))
        {
            return new RpcMemClient(m.Tree, cname);
        }
        long chunk = 0;
        foreach (string t in toks)
        {
            if (t.StartsWith("chunk=", StringComparison.Ordinal))
            {
                chunk = VtState.Int(t[6..]);
            }
        }
        return new RpcMemFull(m.Tree, cname, chunk);
    }

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        VtState st = Vt;
        switch (f[0])
        {
            case "newvfs":
                _mounts = [];
                return st.Run(line);
            case "rpcmount":
            {
                bool single = Has(f.AsSpan(3), "single");
                bool ro = Has(f.AsSpan(3), "ro");
                var m = new RpcMount(new RpcMemTree(single));
                IClient client = NewClient(m, f[2], f.AsSpan(3));
                Errno err = RpcfsPkg.NewFilesystemWithOptions(st.Ctx, st.VfsObj, client, new Options
                {
                    Target = f[1], Label = Tok(f.AsSpan(3), "label"), ReadOnly = ro, SingleFile = single,
                }, out VfsFilesystem? fs, out Dentry? root);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                m.Handle = Handle.Of(fs)!;
                m.Fs = fs!;
                _mounts[f[2]] = m;
                Mount mnt = st.VfsObj.NewDisconnectedMount(fs!, root, new MountOptions { ReadOnly = ro });
                fs!.DecRef(st.Ctx);
                root!.DecRef(st.Ctx);
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                err = st.VfsObj.ConnectMountAt(st.Ctx, st.Creds, mnt, ref pop);
                mnt.DecRef(st.Ctx);
                return VtState.Err(err);
            }
            case "rpclog":
            {
                RpcMount m = _mounts[f[1]];
                List<string> l;
                lock (m.Tree.Mu)
                {
                    l = m.Tree.Log;
                    m.Tree.Log = [];
                }
                return l.Count == 0 ? "ok -" : "ok " + string.Join("; ", l);
            }
            case "rpcfail":
            {
                RpcMount m = _mounts[f[1]];
                lock (m.Tree.Mu)
                {
                    m.Tree.Fails[f[2]] = (int)VtState.Int(f[3]);
                }
                return "ok";
            }
            case "rpcshort":
            {
                RpcMount m = _mounts[f[1]];
                lock (m.Tree.Mu)
                {
                    if (f[2] == "read")
                    {
                        m.Tree.ShortRead = VtState.Int(f[3]);
                    }
                    else
                    {
                        m.Tree.ShortWrite = VtState.Int(f[3]);
                    }
                }
                return "ok";
            }
            case "rpchost":
                return Host(_mounts[f[1]].Tree, f.AsSpan(2));
            case "rpcnotify":
            {
                RpcMount m = _mounts[f[1]];
                Action<NotifyEvent>? fn;
                lock (m.Tree.Mu)
                {
                    fn = m.Tree.Notify;
                }
                if (fn is null)
                {
                    return "nohandler";
                }
                fn(new NotifyEvent { Path = f[2], Name = f[3] == "-" ? "" : f[3], Mask = (uint)VtState.Hex(f[4]), Cookie = (uint)VtState.Int(f[5]) });
                return "ok";
            }
            case "rpcwatches":
            {
                RpcMount m = _mounts[f[1]];
                string Snap()
                {
                    lock (m.Tree.Mu)
                    {
                        var w = m.Tree.Watches.ToList();
                        w.Sort(string.CompareOrdinal);
                        return string.Join(',', w);
                    }
                }
                string last = Snap();
                int same = 0;
                for (int i = 0; i < 500 && same < 10; i++)
                {
                    Thread.Sleep(2);
                    string cur = Snap();
                    if (cur == last)
                    {
                        same++;
                    }
                    else
                    {
                        last = cur;
                        same = 0;
                    }
                }
                return "ok " + (last.Length == 0 ? "-" : last);
            }
            case "rpcwatchfail":
            {
                RpcMount m = _mounts[f[1]];
                lock (m.Tree.Mu)
                {
                    m.Tree.WatchErr = (int)VtState.Int(f[2]);
                }
                return "ok";
            }
            case "rpcadmit":
            {
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                Errno err = st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                try
                {
                    return vd.Dentry.Impl() is IInotifyWatchAdmitter a ? VtState.Err(a.AdmitInotifyWatch()) : "noadmit";
                }
                finally
                {
                    vd.DecRef(st.Ctx);
                }
            }
            case "rpcdetach":
                _mounts[f[1]].Handle.DetachClient();
                return "ok";
            case "rpcattach":
            {
                RpcMount m = _mounts[f[1]];
                IClient? client = Has(f.AsSpan(2), "nil") ? null : NewClient(m, f[1], f.AsSpan(2));
                return VtState.Err(m.Handle.AttachClient(client, Has(f.AsSpan(2), "ro"), Tok(f.AsSpan(2), "label")));
            }
            case "rpcquiesce":
                _mounts[f[1]].Handle.QuiesceForSave();
                return "ok";
            case "rpcresume":
                return VtState.Err(_mounts[f[1]].Handle.ResumeAfterSave());
            case "rpcmarkun":
                _mounts[f[1]].Handle.MarkUnmounted();
                return "ok";
            case "rpchandle":
            {
                RpcMount m = _mounts[f[1]];
                Handle h = m.Handle;
                return $"ok target={GoText.Quote(h.Target())} label={GoText.Quote(h.Label())} ro={B(h.ReadOnly())} backing_ro={B(h.BackingReadOnly())} single={B(h.SingleFile())} detached={B(h.Detached())} source={((IMountSourceProvider)m.Fs.Impl()).MountSource()}";
            }
            case "rpccomplete":
                return Complete(f);
            case "rpcstat":
            {
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, f.AsSpan(2));
                Errno err = st.VfsObj.StatAt(st.Ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx s);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                return Inv($"ok {VtState.StatString(s)} blocks={s.Blocks} blksize={s.Blksize} atime={s.Atime.Sec}.{s.Atime.Nsec} mtime={s.Mtime.Sec}.{s.Mtime.Nsec} ctime={s.Ctime.Sec}.{s.Ctime.Nsec}");
            }
            case "rpcfstat":
            {
                if (!st._fds.TryGetValue(f[1], out FileDescription? fd))
                {
                    return "nofd";
                }
                Errno err = fd.Stat(st.Ctx, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx s);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                return Inv($"ok {VtState.StatString(s)} blocks={s.Blocks}");
            }
            case "rpcstatfs":
            {
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                Errno err = st.VfsObj.StatFSAt(st.Ctx, st.Creds, ref pop, out Statfs sf);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                return Inv($"ok type={sf.Type:x} bsize={sf.BlockSize} frsize={sf.FragmentSize} blocks={sf.Blocks} bfree={sf.BlocksFree} bavail={sf.BlocksAvailable} namelen={sf.NameLength}");
            }
            case "rpcutimes":
            {
                var stat = new Statx();
                if (f[2] != "-")
                {
                    stat.Mask |= Linux.STATX_ATIME;
                    stat.Atime = Linux.NsecToStatxTimestamp(VtState.Int(f[2]));
                }
                if (f[3] != "-")
                {
                    stat.Mask |= Linux.STATX_MTIME;
                    stat.Mtime = Linux.NsecToStatxTimestamp(VtState.Int(f[3]));
                }
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, f.AsSpan(4));
                return VtState.Err(st.VfsObj.SetStatAt(st.Ctx, st.Creds, ref pop, new SetStatOptions { Stat = stat }));
            }
            case "rpctrunc":
            {
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, f.AsSpan(3));
                return VtState.Err(st.VfsObj.SetStatAt(st.Ctx, st.Creds, ref pop, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_SIZE, Size = (ulong)VtState.Int(f[2]) } }));
            }
            case "rpcftrunc":
            {
                if (!st._fds.TryGetValue(f[1], out FileDescription? fd))
                {
                    return "nofd";
                }
                return VtState.Err(fd.SetStat(st.Ctx, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_SIZE, Size = (ulong)VtState.Int(f[2]) } }));
            }
            case "rpcpath":
            {
                PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                Errno err = st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                try
                {
                    err = st.VfsObj.PathnameWithDeleted(st.Ctx, st.Roots[st.Cur], vd, out ByteString p);
                    return VtState.Err(err) + " " + Encoding.UTF8.GetString(p.Span);
                }
                finally
                {
                    vd.DecRef(st.Ctx);
                }
            }
            case "rpcmkfile":
            {
                var pop = new PathOperation { Root = st.Roots[st.Cur], Start = st.Roots[st.Cur], Path = Fspath.Path.Parse(VtState.Bytes(f[1])) };
                var opts = new OpenOptions { Flags = Linux.O_CREAT | Linux.O_WRONLY, Mode = new Gvx.Abi.FileMode(0x1A4) };
                Errno err = st.VfsObj.OpenAt(st.Ctx, st.Creds, ref pop, ref opts, out FileDescription? fd);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                fd!.DecRef(st.Ctx);
                return "ok";
            }
        }
        return st.Run(line);
    }

    // rpccomplete <name> none|empty|client [ro] [single] [plain] [label=L] [target=T] [dup]
    private string Complete(string[] f)
    {
        RpcMount m = _mounts[f[1]];
        IContext ctx = Vt.Ctx;
        int restored = 0;
        var ext = (IFilesystemImplSaveRestoreExtension)m.Fs.Impl();
        string? dupErr = null;
        if (f[2] != "none")
        {
            var cfg = new RestoreConfig { OnRestored = _ => restored++ };
            if (f[2] == "client")
            {
                string target = Tok(f.AsSpan(3), "target");
                if (target.Length == 0)
                {
                    target = m.Handle.Target();
                }
                cfg.Clients[target] = new RestoreClient
                {
                    Client = NewClient(m, f[1], f.AsSpan(3)), Label = Tok(f.AsSpan(3), "label"),
                    ReadOnly = Has(f.AsSpan(3), "ro"), SingleFile = Has(f.AsSpan(3), "single"),
                };
            }
            ctx = RestoreConfig.WithRestoreConfig(ctx, cfg);
            if (Has(f.AsSpan(3), "dup"))
            {
                try
                {
                    _ = ext.CompleteRestore(ctx);
                }
                catch (CompleteRestoreException e)
                {
                    dupErr = e.Message;
                }
            }
        }
        _ = dupErr;
        string res;
        try
        {
            res = VtState.Err(ext.CompleteRestore(ctx));
        }
        catch (CompleteRestoreException e)
        {
            res = "error: " + e.Message;
        }
        return Inv($"{res} restored={restored}");
    }

    // Changes the peer's tree behind the filesystem's back (twin of host).
    private static string Host(RpcMemTree t, ReadOnlySpan<string> f)
    {
        lock (t.Mu)
        {
            Errno err;
            switch (f[0])
            {
                case "write":
                {
                    err = t.Walk(f[1], out RpcMemNode? n);
                    if (err == Errno.ENOENT)
                    {
                        Errno perr = t.ParentOf(f[1], out RpcMemNode? dir, out string name);
                        if (perr != Errno.NOERRNO)
                        {
                            return VtState.Err(perr);
                        }
                        n = t.NewNode(Linux.S_IFREG | 0x1A4);
                        dir!.Kids![name] = n;
                    }
                    else if (err != Errno.NOERRNO)
                    {
                        return VtState.Err(err);
                    }
                    n!.Data = Encoding.UTF8.GetBytes(string.Join(' ', f[2..].ToArray()));
                    t.Touch(n);
                    return "ok";
                }
                case "mkdir":
                case "symlink":
                {
                    err = t.ParentOf(f[1], out RpcMemNode? dir, out string name);
                    if (err != Errno.NOERRNO)
                    {
                        return VtState.Err(err);
                    }
                    if (f[0] == "mkdir")
                    {
                        dir!.Kids![name] = t.NewNode(Linux.S_IFDIR | 0x1ED);
                    }
                    else
                    {
                        RpcMemNode n = t.NewNode(Linux.S_IFLNK | 0x1FF);
                        n.Target = f[2];
                        dir!.Kids![name] = n;
                    }
                    return "ok";
                }
                case "rm":
                {
                    err = t.ParentOf(f[1], out RpcMemNode? dir, out string name);
                    if (err != Errno.NOERRNO)
                    {
                        return VtState.Err(err);
                    }
                    dir!.Kids!.Remove(name);
                    return "ok";
                }
                case "owner":
                {
                    err = t.Walk(f[1], out RpcMemNode? n);
                    if (err != Errno.NOERRNO)
                    {
                        return VtState.Err(err);
                    }
                    n!.Uid = (uint)VtState.Int(f[2]);
                    n.Gid = (uint)VtState.Int(f[3]);
                    n.Mode = (n.Mode & Linux.S_IFMT) | Convert.ToUInt32(f[4], 8);
                    return "ok";
                }
                case "rawname":
                {
                    err = t.Walk(f[1], out RpcMemNode? dir);
                    if (err != Errno.NOERRNO)
                    {
                        return VtState.Err(err);
                    }
                    dir!.Kids![f[2]] = t.NewNode(Linux.S_IFREG | 0x1A4);
                    return "ok";
                }
                case "fifo":
                {
                    err = t.ParentOf(f[1], out RpcMemNode? dir, out string name);
                    if (err != Errno.NOERRNO)
                    {
                        return VtState.Err(err);
                    }
                    dir!.Kids![name] = t.NewNode(Linux.S_IFIFO | 0x1A4);
                    return "ok";
                }
            }
            return "badhost";
        }
    }
}

/// <summary>Replays tests/golden/rpcfs/scripts.txt (oracle/golden_rpcfs.go).</summary>
public sealed class RpcfsGoldenTests
{
    [Fact]
    public void ScriptsMatchGo()
    {
        var mismatches = new List<string>();
        RpcfsState? st = null;
        int n = 0;
        foreach (string line in Golden.Lines("rpcfs", "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            if (cmd == "newvfs")
            {
                st = new RpcfsState();
            }
            string got = st!.Run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
            n++;
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
        Assert.True(n > 300);
    }
}
