// The C# twin of oracle/gvxbootdriver/rpcfs.go: the rpcfs steps of the
// scripted control client and the in-memory peer that answers a
// mount.serve stream.

using System.Globalization;
using System.Text;
using Gvx;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Runsc;
using CtlStream = Gvx.GvxControl.Stream;

/// <summary>Serves the rpcfs requests of one mount.serve stream (Go: rpcfsPeer).</summary>
internal sealed class RpcfsPeer
{
    private sealed class Node
    {
        public uint Mode;
        public ulong Ino;
        public byte[] Data = [];
        public string Target = "";
    }

    public readonly string Target;
    public readonly CtlStream St;
    public readonly ManualResetEventSlim Done = new();
    private readonly Dictionary<string, Node> _nodes = [];
    private ulong _ino = 1000;

    public RpcfsPeer(string target, CtlStream st, bool single)
    {
        Target = target;
        St = st;
        if (single)
        {
            Add(".", 0x81A4 /* 0100644 */, "single rpcfs file\n", "");
            return;
        }
        Add(".", 0x41ED /* 040755 */, "", "");
        Add("hello.txt", 0x81A4, "hello from rpcfs\n", "");
        Add("sub", 0x41ED, "", "");
        Add("sub/a.txt", 0x8180 /* 0100600 */, "a\n", "");
        Add("link", 0xA1FF /* 0120777 */, "", "hello.txt");
    }

    private Node Add(string rel, uint mode, string data, string target)
    {
        _ino++;
        var n = new Node { Mode = mode, Ino = _ino, Data = Encoding.UTF8.GetBytes(data), Target = target };
        _nodes[rel] = n;
        return n;
    }

    private static string Parent(string rel)
    {
        int i = rel.LastIndexOf('/');
        return i >= 0 ? rel[..i] : ".";
    }

    private static RPCFSEntry EntryOf(string rel, Node n)
    {
        int i = rel.LastIndexOf('/');
        string name = rel == "." ? "" : i >= 0 ? rel[(i + 1)..] : rel;
        long size = (n.Mode & 0xF000) == 0xA000 ? Encoding.UTF8.GetByteCount(n.Target) : n.Data.Length;
        const long t = 1700000000000000000;
        return new RPCFSEntry { Name = name, Ino = n.Ino, Mode = n.Mode, Size = size, Nlink = 1, AtimeNS = t, MtimeNS = t, CtimeNS = t };
    }

    private int DirOK(string rel)
    {
        if (!_nodes.TryGetValue(Parent(rel), out Node? d))
        {
            return LinuxWire.ENOENT;
        }
        return (d.Mode & 0xF000) != 0x4000 ? LinuxWire.ENOTDIR : 0;
    }

    private bool HasKids(string rel)
    {
        foreach (string k in _nodes.Keys)
        {
            if (k != "." && Parent(k) == rel)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Answers one request (Go: handle).</summary>
    public RPCFSResponse Handle(RPCFSRequest req)
    {
        var resp = new RPCFSResponse { ID = req.ID };
        bool ok = _nodes.TryGetValue(req.Path, out Node? n);
        bool isDir = ok && (n!.Mode & 0xF000) == 0x4000;
        RPCFSResponse Fail(int errno)
        {
            resp.Errno = errno;
            return resp;
        }
        switch (req.Op)
        {
            case "stat":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                resp.Entry = EntryOf(req.Path, n!);
                break;
            case "readdir":
            {
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                if (!isDir)
                {
                    return Fail(LinuxWire.ENOTDIR);
                }
                var names = new List<string>();
                foreach (string rel in _nodes.Keys)
                {
                    if (rel != "." && Parent(rel) == req.Path)
                    {
                        names.Add(rel);
                    }
                }
                names.Sort(string.CompareOrdinal);
                if (names.Count > 0)
                {
                    resp.Entries = [];
                    foreach (string rel in names)
                    {
                        resp.Entries.Add(EntryOf(rel, _nodes[rel]));
                    }
                }
                break;
            }
            case "read":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                if (isDir)
                {
                    return Fail(LinuxWire.EISDIR);
                }
                if (req.Offset < n!.Data.Length)
                {
                    long end = Math.Min(req.Offset + req.Length, n.Data.Length);
                    resp.Data = n.Data.AsSpan((int)req.Offset, (int)(end - req.Offset)).ToArray();
                }
                break;
            case "write":
            {
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                byte[] data = req.Data ?? [];
                long end = req.Offset + data.Length;
                if (end > n!.Data.Length)
                {
                    byte[] nd = new byte[end];
                    n.Data.CopyTo(nd, 0);
                    n.Data = nd;
                }
                data.CopyTo(n.Data, (int)req.Offset);
                resp.Written = data.Length;
                break;
            }
            case "create":
            {
                int e = DirOK(req.Path);
                if (e != 0)
                {
                    return Fail(e);
                }
                if (ok)
                {
                    if ((req.Flags & LinuxWire.OExcl) != 0)
                    {
                        return Fail(LinuxWire.EEXIST);
                    }
                }
                else
                {
                    n = Add(req.Path, 0x8000 | (req.Mode & 0xFFF), "", "");
                }
                resp.Entry = EntryOf(req.Path, n!);
                break;
            }
            case "mkdir":
            case "symlink":
            {
                int e = DirOK(req.Path);
                if (e != 0)
                {
                    return Fail(e);
                }
                if (ok)
                {
                    return Fail(LinuxWire.EEXIST);
                }
                if (req.Op == "mkdir")
                {
                    Add(req.Path, 0x4000 | (req.Mode & 0xFFF), "", "");
                }
                else
                {
                    Add(req.Path, 0xA1FF, "", req.Target);
                }
                break;
            }
            case "unlink":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                if (isDir)
                {
                    return Fail(LinuxWire.EISDIR);
                }
                _nodes.Remove(req.Path);
                break;
            case "rmdir":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                if (!isDir)
                {
                    return Fail(LinuxWire.ENOTDIR);
                }
                if (HasKids(req.Path))
                {
                    return Fail(LinuxWire.ENOTEMPTY);
                }
                _nodes.Remove(req.Path);
                break;
            case "rename":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                if (isDir && HasKids(req.Path))
                {
                    return Fail(LinuxWire.EXDEV);
                }
                _nodes.Remove(req.Path);
                _nodes[req.NewPath] = n!;
                break;
            case "truncate":
            {
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                byte[] nd = new byte[req.Size];
                n!.Data.AsSpan(0, (int)Math.Min(req.Size, n.Data.Length)).CopyTo(nd);
                n.Data = nd;
                break;
            }
            case "chmod":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                n!.Mode = (n.Mode & 0xF000) | (req.Mode & 0xFFF);
                break;
            case "utimens":
            case "watch":
            case "unwatch":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                break;
            case "readlink":
                if (!ok)
                {
                    return Fail(LinuxWire.ENOENT);
                }
                if ((n!.Mode & 0xF000) != 0xA000)
                {
                    return Fail(LinuxWire.EINVAL);
                }
                resp.Entry = new RPCFSEntry { LinkTarget = n.Target };
                break;
            default:
                return Fail(LinuxWire.EOPNOTSUPP);
        }
        return resp;
    }
}

internal sealed partial class CtlScript
{
    private readonly Lock _rpcMu = new();
    private readonly List<RpcfsPeer> _rpcPeers = [];
    private List<string> _rpcLog = [];

    // Go: rpcfsServe.
    private void RpcfsServe(CancellationToken ctx, RpcfsPeer p)
    {
        try
        {
            while (p.St.RecvEvent(ctx) is { } ev)
            {
                if (ev.Type != "rpcfs.req")
                {
                    continue;
                }
                var req = new RPCFSRequest();
                _ = ControlJson.Unmarshal(ev.Data ?? [], req);
                RPCFSResponse resp = p.Handle(req);
                lock (_rpcMu)
                {
                    _rpcLog.Add(string.Create(CultureInfo.InvariantCulture, $"{p.Target} req {Encoding.UTF8.GetString(ev.Data ?? [])} errno={resp.Errno}"));
                }
                p.St.SendEvent(ctx, "rpcfs.resp", resp);
            }
        }
        catch (Exception e) when (e is RunscException or IOException or OperationCanceledException)
        {
        }
        finally
        {
            p.Done.Set();
        }
    }

    private void MountServe(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        var req = new MountServeRequest();
        _ = ControlJson.Unmarshal(@params ?? [], req);
        CtlStream st;
        try
        {
            st = c.OpenStream(ctx, Method.MountServe, @params);
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl mount.serve: {ErrText(e)}\n");
            return;
        }
        byte[]? resp;
        try
        {
            resp = st.WaitResponse(ctx);
        }
        catch (RunscException e)
        {
            st.Close();
            _out.Append(CultureInfo.InvariantCulture, $"ctl mount.serve: {ErrText(e)}\n");
            return;
        }
        _out.Append(CultureInfo.InvariantCulture, $"ctl mount.serve: ok {NormJSON(resp)}\n");
        var p = new RpcfsPeer(req.Target, st, req.SingleFile);
        lock (_rpcMu)
        {
            _rpcPeers.Add(p);
        }
        new Thread(() => RpcfsServe(ctx, p)) { IsBackground = true }.Start();
    }

    // Go: rpcfsLog.
    private void RpcfsLog()
    {
        List<string> l;
        lock (_rpcMu)
        {
            l = _rpcLog;
            _rpcLog = [];
        }
        _out.Append(CultureInfo.InvariantCulture, $"ctl rpcfs.log: {l.Count}\n");
        foreach (string line in l)
        {
            _out.Append(CultureInfo.InvariantCulture, $"  {line}\n");
        }
    }

    // Go: mountUnserve.
    private void MountUnserve(CancellationToken ctx, ControlClient c, string target)
    {
        RpcfsPeer? p = null;
        lock (_rpcMu)
        {
            foreach (RpcfsPeer q in _rpcPeers)
            {
                if (q.Target == target)
                {
                    p = q;
                }
            }
        }
        if (p is null)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl mount.unserve: no stream for {target}\n");
            return;
        }
        p.St.Cancel(null);
        p.Done.Wait();
        for (int i = 0; i < 500; i++)
        {
            var list = new MountListResponse();
            try
            {
                byte[]? raw = CallRaw(ctx, c, Method.MountList, null);
                _ = ControlJson.Unmarshal(raw ?? [], list);
            }
            catch (RunscException e)
            {
                _out.Append(CultureInfo.InvariantCulture, $"ctl mount.unserve: {ErrText(e)}\n");
                return;
            }
            bool found = false;
            foreach (MountInfo m in list.Mounts ?? [])
            {
                found = found || m.Target == target;
            }
            if (!found)
            {
                _out.Append(CultureInfo.InvariantCulture, $"ctl mount.unserve: ok {target} gone\n");
                return;
            }
            Thread.Sleep(10);
        }
        _out.Append(CultureInfo.InvariantCulture, $"ctl mount.unserve: {target} still mounted\n");
    }

    // Go: mountAttach.
    private void MountAttach(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        var req = new MountAddRequest();
        _ = ControlJson.Unmarshal(@params ?? [], req);
        int fd = Gvx.Interop.Posix.Openat(-100 /* AT_FDCWD */, Encoding.UTF8.GetBytes(req.Source + "\0"), 0x90000 /* O_RDONLY|O_DIRECTORY|O_CLOEXEC */, 0);
        if (fd < 0)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl mount.attach: open: {LinuxErr.HostMessage((Errno)(-fd))}\n");
            return;
        }
        try
        {
            CtlStream st = c.OpenStream(ctx, Method.MountAdd, @params, fd);
            byte[]? resp;
            try
            {
                resp = st.WaitResponse(ctx);
            }
            finally
            {
                st.Close();
            }
            _out.Append(CultureInfo.InvariantCulture, $"ctl mount.attach: ok {NormJSON(resp)}\n");
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl mount.attach: {ErrText(e)}\n");
        }
        finally
        {
            _ = Gvx.Interop.Posix.Close(fd);
        }
    }

    // Go: netDial.
    private void NetDial(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        CtlStream? st = null;
        byte[]? resp = null;
        RunscException? err = null;
        bool retry = Encoding.UTF8.GetString(@params ?? []).Contains("retry", StringComparison.Ordinal);
        for (int i = 0; i < 100; i++)
        {
            err = null;
            try
            {
                st = c.OpenStream(ctx, Method.NetDial, @params);
                try
                {
                    resp = st.WaitResponse(ctx);
                }
                catch (RunscException)
                {
                    st.Close();
                    throw;
                }
            }
            catch (RunscException e)
            {
                err = e;
            }
            if (err is null || !err.Message.Contains("refused", StringComparison.Ordinal) || !retry)
            {
                break;
            }
            Thread.Sleep(50);
        }
        if (err is not null)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl net.dial: {ErrText(err)}\n");
            return;
        }
        try
        {
            bool readOK = true;
            byte[] got;
            try
            {
                st!.WriteData(ctx, Channel.Generic, "host dial\n"u8.ToArray(), false);
                st.CloseChannel(Channel.Generic);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
            }
            var ms = new MemoryStream();
            try
            {
                st!.ChannelReader(ctx, Channel.Generic).CopyTo(ms);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                readOK = false;
            }
            got = ms.ToArray();
            _out.Append(CultureInfo.InvariantCulture, $"ctl net.dial: ok {NormJSON(resp)} got={GoText.Quote(got)} read={(readOK ? "true" : "false")}\n");
        }
        finally
        {
            st!.Close();
        }
    }
}
