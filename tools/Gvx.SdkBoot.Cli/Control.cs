// The C# twin of oracle/gvxbootdriver/control.go: the scripted control
// client of the driver. It prints the same text as the Go client. The rpcfs
// steps are in Rpcfs.cs.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Gvx;
using Gvx.GvxControl;
using Gvx.Runsc;
using CtlStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;

/// <summary>Runs the -ctl steps against the sandbox control socket (Go: ctlScript).</summary>
internal sealed partial class CtlScript(NetConn conn, List<string> calls)
{
    private readonly StringBuilder _out = new();
    private readonly List<string> _fwdLog = [];
    private readonly Lock _fwdMu = new();
    private readonly CountdownEvent _fwdWG = new(1);
    private readonly Lock _evMu = new();
    private List<string> _events = [];

    [GeneratedRegex("\"(uptime_ns|started_at|timestamp|memory_used_bytes|cpu_ns|rss_bytes|threads|pid|ppid|pgid|sid|user_ns|sys_ns|total_bytes|anon_bytes|file_bytes|tmpfs_bytes|limit_bytes|usec|guest_cpus|rx_bytes|tx_bytes|rx_packets|tx_packets|read_ops|write_ops|read_sectors|write_sectors|periods|throttled|throttled_ns|pids)\":(\"[^\"]*\"|-?[0-9.eE+]+)")]
    private static partial Regex VolatileRE();

    private static string NormJSON(byte[]? b) => VolatileRE().Replace(Encoding.UTF8.GetString(b ?? []), "\"$1\":N");

    private static string ErrText(Exception err) =>
        ControlErrors.As(err) is { } pe ? $"error {pe.Code}: {pe.Message}" : "error " + err.Message;

    /// <summary>
    /// Completes the handshake on the connection that the driver opened
    /// before New, waits until the guest runs, runs the script, and returns
    /// the text to print.
    /// </summary>
    public string Run(CancellationToken ctx)
    {
        ControlClient c;
        try
        {
            c = ControlClient.DialConn(ctx, conn, new DialOptions { ClientName = "gvxbootdriver" });
        }
        catch (RunscException e)
        {
            return $"ctl: handshake failed: {e.Message}\n";
        }
        try
        {
            for (int i = 0; i < 600; i++)
            {
                try
                {
                    byte[]? ping = CallRaw(ctx, c, Method.Ping, null);
                    if (Encoding.UTF8.GetString(ping ?? []).Contains("\"state\":\"running\"", StringComparison.Ordinal))
                    {
                        break;
                    }
                }
                catch (RunscException)
                {
                }
                Thread.Sleep(50);
            }
            foreach (string call in calls)
            {
                int sp = call.IndexOf(' ', StringComparison.Ordinal);
                string method = sp < 0 ? call : call[..sp];
                byte[]? raw = sp < 0 || sp == call.Length - 1 ? null : Encoding.UTF8.GetBytes(call[(sp + 1)..]);
                Step(ctx, c, method, raw);
            }
            _fwdWG.Signal();
            _fwdWG.Wait();
            _fwdLog.Sort(StringComparer.Ordinal);
            foreach (string l in _fwdLog)
            {
                _out.Append(l);
            }
            return _out.ToString();
        }
        finally
        {
            c.Close();
        }
    }

    private static byte[]? CallRaw(CancellationToken ctx, ControlClient c, string method, byte[]? @params)
    {
        CtlStream st = c.OpenStream(ctx, method, @params);
        try
        {
            return st.WaitResponse(ctx);
        }
        finally
        {
            st.Close();
        }
    }

    // init.wait: waits until the guest init has more than one thread, so its
    // Go runtime has read /proc/self/mountinfo (schedinit runs before
    // runtime.main starts sysmon) before a later mount.serve.
    private void InitWait(CancellationToken ctx, ControlClient c)
    {
        long deadline = Environment.TickCount64 + 30_000;
        while (true)
        {
            try
            {
                byte[]? resp = CallRaw(ctx, c, Method.ProcList, null);
                using var doc = System.Text.Json.JsonDocument.Parse(resp ?? "{}"u8.ToArray());
                if (doc.RootElement.TryGetProperty("processes", out var procs) && procs.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var p in procs.EnumerateArray())
                    {
                        if (p.TryGetProperty("pid", out var pid) && pid.GetInt32() == 1 &&
                            p.TryGetProperty("threads", out var threads) && threads.GetInt64() > 1)
                        {
                            _out.Append("ctl init.wait: ok\n");
                            return;
                        }
                    }
                }
            }
            catch (RunscException)
            {
            }
            if (Environment.TickCount64 > deadline)
            {
                _out.Append("ctl init.wait: timeout\n");
                return;
            }
            Thread.Sleep(10);
        }
    }

    private void Step(CancellationToken ctx, ControlClient c, string method, byte[]? @params)
    {
        switch (method)
        {
            case "sleep":
                Thread.Sleep(int.Parse(Encoding.UTF8.GetString(@params ?? []).Trim(), CultureInfo.InvariantCulture));
                return;
            case "events.wait":
                {
                    int n = int.Parse(Encoding.UTF8.GetString(@params ?? []).Trim(), CultureInfo.InvariantCulture);
                    long deadline = Environment.TickCount64 + 30_000;
                    List<string> evs;
                    while (true)
                    {
                        lock (_evMu)
                        {
                            if (_events.Count >= n || Environment.TickCount64 >= deadline)
                            {
                                evs = _events;
                                _events = [];
                                break;
                            }
                        }
                        Thread.Sleep(10);
                    }
                    _out.Append(CultureInfo.InvariantCulture, $"ctl events.wait: {evs.Count}\n");
                    foreach (string e in evs)
                    {
                        _out.Append(CultureInfo.InvariantCulture, $"  event {e}\n");
                    }
                    return;
                }
            case "init.wait":
                InitWait(ctx, c);
                return;
            case Method.Events:
                try
                {
                    CtlStream st = c.OpenStream(ctx, method, @params);
                    byte[]? resp = st.WaitResponse(ctx);
                    _out.Append(CultureInfo.InvariantCulture, $"ctl {method}: ok {NormJSON(resp)}\n");
                    new Thread(() =>
                    {
                        try
                        {
                            while (st.RecvEvent(ctx) is { } ev)
                            {
                                lock (_evMu)
                                {
                                    _events.Add(NormJSON(ev.Data));
                                }
                            }
                        }
                        catch (RunscException)
                        {
                        }
                    })
                    { IsBackground = true }.Start();
                }
                catch (RunscException e)
                {
                    _out.Append(CultureInfo.InvariantCulture, $"ctl {method}: {ErrText(e)}\n");
                }
                return;
            case Method.ExecStart:
                ExecStart(ctx, c, @params);
                return;
            case Method.FSExport:
                FsExport(ctx, c, @params);
                return;
            case Method.FSImport:
                FsImport(ctx, c, @params);
                return;
            case Method.UnixForward:
                UnixForward(ctx, c, @params);
                return;
            case Method.MountServe:
                MountServe(ctx, c, @params);
                return;
            case "rpcfs.log":
                RpcfsLog();
                return;
            case Method.NetDial:
                NetDial(ctx, c, @params);
                return;
            case "mount.attach":
                MountAttach(ctx, c, @params);
                return;
            case "mount.unserve":
                MountUnserve(ctx, c, Encoding.UTF8.GetString(@params ?? []));
                return;
        }
        try
        {
            byte[]? resp = CallRaw(ctx, c, method, @params);
            _out.Append(CultureInfo.InvariantCulture, $"ctl {method}: ok {NormJSON(resp)}\n");
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl {method}: {ErrText(e)}\n");
        }
    }

    private static byte[] ReadAll(IoStream r)
    {
        var ms = new MemoryStream();
        try
        {
            r.CopyTo(ms);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
        }
        return ms.ToArray();
    }

    private void ExecStart(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        var req = new ExecStartRequest();
        _ = ControlJson.Unmarshal(@params ?? [], req);
        CtlStream st;
        byte[]? resp;
        try
        {
            st = c.OpenStream(ctx, Method.ExecStart, @params);
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl exec.start: {ErrText(e)}\n");
            return;
        }
        try
        {
            try
            {
                resp = st.WaitResponse(ctx);
            }
            catch (RunscException e)
            {
                _out.Append(CultureInfo.InvariantCulture, $"ctl exec.start: {ErrText(e)}\n");
                return;
            }
            if (req.Stdin)
            {
                try
                {
                    st.WriteData(ctx, Channel.Stdin, "exec stdin\n"u8.ToArray(), false);
                    st.CloseChannel(Channel.Stdin);
                }
                catch (RunscException)
                {
                }
            }
            byte[] stdout = [], stderr = [];
            var t1 = new Thread(() => stdout = ReadAll(st.ChannelReader(ctx, Channel.Stdout)));
            var t2 = new Thread(() =>
            {
                if (!req.TTY)
                {
                    stderr = ReadAll(st.ChannelReader(ctx, Channel.Stderr));
                }
            });
            t1.Start();
            t2.Start();
            t1.Join();
            t2.Join();
            string exit = "no exit event";
            try
            {
                while (st.RecvEvent(ctx) is { } ev)
                {
                    if (ev.Type == "exec.exit")
                    {
                        exit = NormJSON(ev.Data);
                        break;
                    }
                }
            }
            catch (RunscException)
            {
            }
            _out.Append(CultureInfo.InvariantCulture, $"ctl exec.start: ok {NormJSON(resp)} stdout={GoText.Quote(stdout)} stderr={GoText.Quote(stderr)} exit={exit}\n");
        }
        finally
        {
            st.Close();
        }
    }

    private void FsExport(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        CtlStream st;
        try
        {
            st = c.OpenStream(ctx, Method.FSExport, @params);
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl fs.export: {ErrText(e)}\n");
            return;
        }
        try
        {
            byte[]? resp;
            try
            {
                resp = st.WaitResponse(ctx);
            }
            catch (RunscException e)
            {
                _out.Append(CultureInfo.InvariantCulture, $"ctl fs.export: {ErrText(e)}\n");
                return;
            }
            var ms = new MemoryStream();
            bool readOK = true;
            try
            {
                st.ChannelReader(ctx, Channel.Generic).CopyTo(ms);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                readOK = false;
            }
            byte[] data = ms.ToArray();
            string sum = Convert.ToHexStringLower(SHA256.HashData(data))[..16];
            _out.Append(CultureInfo.InvariantCulture, $"ctl fs.export: ok {NormJSON(resp)} bytes={data.Length} sha256={sum} read={(readOK ? "true" : "false")}\n");
            ListTar(data);
        }
        finally
        {
            st.Close();
        }
    }

    // Lists the USTAR entries of data as the Go driver prints tar.Reader
    // headers. The archives hold short names, so no PAX or GNU records.
    private void ListTar(byte[] data)
    {
        int off = 0;
        while (off + 512 <= data.Length)
        {
            ReadOnlySpan<byte> h = data.AsSpan(off, 512);
            if (!h.ContainsAnyExcept((byte)0))
            {
                break;
            }
            string name = Str(h[..100]);
            string prefix = Str(h[345..500]);
            if (prefix.Length != 0)
            {
                name = prefix + "/" + name;
            }
            long mode = Oct(h[100..108]);
            long size = Oct(h[124..136]);
            long mtime = Oct(h[136..148]);
            char type = (char)h[156];
            string link = Str(h[157..257]);
            _out.Append(CultureInfo.InvariantCulture, $"  tar {type} {GoText.Quote(name)} mode={Convert.ToString(mode, 8)} size={size} link={GoText.Quote(link)} mtime={mtime}\n");
            off += 512 + (int)((size + 511) / 512 * 512);
        }

        static string Str(ReadOnlySpan<byte> b)
        {
            int z = b.IndexOf((byte)0);
            return Encoding.Latin1.GetString(z < 0 ? b : b[..z]);
        }

        static long Oct(ReadOnlySpan<byte> b)
        {
            string s = Str(b).Trim(' ');
            return s.Length == 0 ? 0 : Convert.ToInt64(s, 8);
        }
    }

    // The fixed archive that fs.import sends (Go: importTar).
    private static byte[] ImportTar()
    {
        var ms = new MemoryStream();
        var tw = new GoTarWriter(ms);
        void Add(byte type, string name, long mode, string link, long uid, byte[] body)
        {
            var h = new GoTarHeader { Typeflag = type, Name = name, Mode = mode, Linkname = link, Size = body.Length, Uid = uid, Gid = uid };
            h.SetModTimeUnixNano(1700000100L * 1_000_000_000);
            tw.WriteHeader(h);
            if (body.Length > 0)
            {
                tw.Write(body);
            }
        }
        Add(GoTarHeader.TypeDir, "imp/", 0x1E8 /* 0750 */, "", 0, []);
        Add(GoTarHeader.TypeReg, "imp/a.txt", 0x1A0 /* 0640 */, "", 1000, "imported\n"u8.ToArray());
        Add(GoTarHeader.TypeSymlink, "imp/l", 0x1FF /* 0777 */, "a.txt", 0, []);
        Add(GoTarHeader.TypeLink, "imp/h", 0, "imp/a.txt", 0, []);
        Add(GoTarHeader.TypeReg, "imp/sub/b.txt", 0x180 /* 0600 */, "", 0, "b\n"u8.ToArray());
        tw.Close();
        return ms.ToArray();
    }

    private void FsImport(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        CtlStream st;
        try
        {
            st = c.OpenStream(ctx, Method.FSImport, @params);
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl fs.import: {ErrText(e)}\n");
            return;
        }
        try
        {
            try
            {
                st.WriteData(ctx, Channel.Generic, ImportTar(), false);
                st.CloseChannel(Channel.Generic);
            }
            catch (RunscException)
            {
            }
            byte[]? resp = st.WaitResponse(ctx);
            _out.Append(CultureInfo.InvariantCulture, $"ctl fs.import: ok {NormJSON(resp)}\n");
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl fs.import: {ErrText(e)}\n");
        }
        finally
        {
            st.Close();
        }
    }

    private void UnixForward(CancellationToken ctx, ControlClient c, byte[]? @params)
    {
        CtlStream st;
        try
        {
            st = c.OpenStream(ctx, Method.UnixForward, @params);
        }
        catch (RunscException e)
        {
            _out.Append(CultureInfo.InvariantCulture, $"ctl net.unix_forward: {ErrText(e)}\n");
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
            _out.Append(CultureInfo.InvariantCulture, $"ctl net.unix_forward: {ErrText(e)}\n");
            return;
        }
        _out.Append(CultureInfo.InvariantCulture, $"ctl net.unix_forward: ok {NormJSON(resp)}\n");
        _fwdWG.AddCount();
        new Thread(() =>
        {
            try
            {
                while (st.RecvEvent(ctx) is { } ev)
                {
                    if (ev.Type != "unix.accept")
                    {
                        continue;
                    }
                    var acc = new UnixAcceptEvent();
                    _ = ControlJson.Unmarshal(ev.Data ?? [], acc);
                    _fwdWG.AddCount();
                    new Thread(() =>
                    {
                        try
                        {
                            Relay(ctx, c, acc.ConnID);
                        }
                        finally
                        {
                            _fwdWG.Signal();
                        }
                    })
                    { IsBackground = true }.Start();
                }
            }
            catch (RunscException)
            {
            }
            finally
            {
                st.Close();
                _fwdWG.Signal();
            }
        })
        { IsBackground = true }.Start();
    }

    private void Relay(CancellationToken ctx, ControlClient c, ulong connID)
    {
        string line;
        try
        {
            CtlStream st = c.OpenStream(ctx, Method.UnixAccept, new UnixAcceptRequest { ConnID = connID });
            try
            {
                byte[]? resp = st.WaitResponse(ctx);
                var ms = new MemoryStream();
                st.ChannelReader(ctx, Channel.Generic).CopyTo(ms);
                byte[] got = ms.ToArray();
                st.WriteData(ctx, Channel.Generic, (byte[])[.. "fwd echo: "u8, .. got], false);
                st.CloseChannel(Channel.Generic);
                line = $"ctl unix.accept {connID}: ok {NormJSON(resp)} got={GoText.Quote(got)}\n";
            }
            finally
            {
                st.Close();
            }
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            line = $"ctl unix.accept {connID}: {ErrText(e)}\n";
        }
        lock (_fwdMu)
        {
            _fwdLog.Add(line);
        }
    }
}
