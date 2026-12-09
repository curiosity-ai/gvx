// Port of pkg/rungvx/exec.go and unix_forward.go.

using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Sdk;
using ControlStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;

namespace Gvx.Rungvx;

public static partial class Rungvx
{
    // -------------------------------------------------------------- exec.go

    private static Command ExecCommand() => new(
        "exec",
        [],
        "Execute a command inside a running sandbox (Docker style: stdin closed unless -i).",
        ["rungvx exec -S <socket>|-n <name> [-i] [-t] [-d] [-e KEY=VAL] [-w DIR] [-u USER] [--] COMMAND [ARG...]"],
        ExecSubcommand);

    private static int ExecSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        const string cmdName = "exec";
        var fs = new FlagSet("rungvx exec", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextOut(streams.Stderr));
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var interactive = new BoolValue();
        var tty = new BoolValue();
        var detach = new BoolValue();
        var envFlags = new ListFlag();
        var envFileFlags = new ListFlag();
        var workDir = new StringValue();
        var user = new StringValue();
        foreach (string n in (string[])["i", "interactive"])
        {
            fs.BoolVar(interactive, n, false, "Keep STDIN open and forward host stdin to the guest process");
        }
        foreach (string n in (string[])["t", "tty"])
        {
            fs.BoolVar(tty, n, false, "Allocate a pseudo-TTY for the guest process");
        }
        BoolValue it = fs.Bool("it", false, "Shorthand for -i -t");
        foreach (string n in (string[])["d", "detach"])
        {
            fs.BoolVar(detach, n, false, "Run the command in the background and print its guest PID");
        }
        foreach (string n in (string[])["e", "env"])
        {
            fs.Var(envFlags, n, "Set environment variable: KEY=VALUE or KEY from host (repeatable)");
        }
        fs.Var(envFileFlags, "env-file", "Read environment variables from a file (repeatable)");
        foreach (string n in (string[])["w", "workdir"])
        {
            fs.StringVar(workDir, n, "", "Working directory inside the sandbox");
        }
        foreach (string n in (string[])["u", "user"])
        {
            fs.StringVar(user, n, "", "Guest user[:group] by name or ID, or \"host\" on Unix sandboxes started with --user=host or perms=host");
        }
        BoolValue privileged = fs.Bool("privileged", true, "Pass --privileged=false to drop root capabilities");
        StringValue detachKeys = fs.String("detach-keys", "ctrl-p,ctrl-q", "Key sequence for detaching a TTY session (empty disables)");
        StringValue pidFile = fs.String("pid-file", "", "Write the spawned guest PID to a host file");
        Exception? perr = fs.Parse(NormalizeRunArgs(fs, args));
        if (perr is not null)
        {
            return ReferenceEquals(perr, Gvx.Runsc.Flag.ErrHelp) ? 0 : 2;
        }
        bool isInteractive = interactive.Value, isTty = tty.Value;
        if (it.Value)
        {
            isInteractive = true;
            isTty = true;
        }
        if (detach.Value && (isInteractive || isTty))
        {
            return ControlUsageError(streams.Stderr, cmdName, "-d/--detach cannot be combined with -i or -t");
        }
        List<string> guestArgv = [.. fs.Args()];
        if (guestArgv.Count > 0 && guestArgv[0] == "--")
        {
            guestArgv.RemoveAt(0);
        }
        if (guestArgv.Count == 0)
        {
            return ControlUsageError(streams.Stderr, cmdName, "specify a command to execute");
        }
        byte[]? detachSeq = null;
        if (isTty && isInteractive && GoText.TrimSpace(detachKeys.Value).Length != 0)
        {
            try
            {
                detachSeq = ParseDetachKeys(detachKeys.Value);
            }
            catch (RungvxException e)
            {
                return ControlUsageError(streams.Stderr, cmdName, "--detach-keys: " + e.Message);
            }
        }
        List<string> envv;
        try
        {
            envv = BuildEnvv(envFileFlags.Items, envFlags.Items);
        }
        catch (RungvxException e)
        {
            return ControlUsageError(streams.Stderr, cmdName, e.Message);
        }
        ushort rows = 0, cols = 0;
        if (isTty)
        {
            (ushort r, ushort c, bool ok) = GvxSdk.HostTerminalSize(streams.Stdin, streams.Stdout);
            (rows, cols) = ok ? (r, c) : ((ushort)24, (ushort)80);
        }
        bool? privPtr = FlagVisited(fs, "privileged") ? privileged.Value : null;
        ControlClient client;
        try
        {
            client = target.Dial(ctx, "");
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        try
        {
            return RunExec(ctx, streams, client, new ExecStartRequest
            {
                Argv = guestArgv,
                Env = envv.Count == 0 ? null : envv,
                WorkDir = GoText.TrimSpace(workDir.Value),
                User = GoText.TrimSpace(user.Value),
                Stdin = isInteractive,
                TTY = isTty,
                Rows = rows,
                Cols = cols,
                Detach = detach.Value,
                Privileged = privPtr,
            }, pidFile.Value, detachSeq);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        finally
        {
            client.Close();
        }
    }

    private static int RunExec(CancellationToken ctx, CliIO streams, ControlClient client, ExecStartRequest req, string pidFile, byte[]? detachSeq)
    {
        const string cmdName = "exec";
        ControlStream stream = client.OpenStream(ctx, Method.ExecStart, req);
        try
        {
            var startResp = new ExecStartResponse();
            stream.WaitResponse(ctx, startResp);
            string pf = GoText.TrimSpace(pidFile);
            if (pf.Length != 0)
            {
                try
                {
                    File.WriteAllText(pf, startResp.PID.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\n");
                    if (!OperatingSystem.IsWindows())
                    {
                        File.SetUnixFileMode(pf, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    return ControlFail(streams.Stderr, cmdName, new RungvxException("write --pid-file: " + Gvx.Oci.OciErrors.PathError("open", pf, e).Message, e));
                }
            }
            if (req.Detach)
            {
                Fprintln(streams.Stdout, startResp.PID.ToString(System.Globalization.CultureInfo.InvariantCulture));
                return 0;
            }
            Action? restore = null;
            if (req.TTY && req.Stdin && GvxSdk.IsHostTerminal(streams.Stdin))
            {
                (Action r, bool active) = GvxSdk.EnterHostRawMode(streams.Stdin, streams.Stdout);
                if (active)
                {
                    restore = r;
                }
            }
            using var execCts = new CancellationTokenSource();
            CancellationToken execCtx = execCts.Token;
            Action? stopWinch = null;
            try
            {
                if (req.TTY)
                {
                    stopWinch = GvxSdk.WatchHostWinch(streams.Stdin, streams.Stdout, (r, c) =>
                    {
                        try
                        {
                            stream.SendEvent(execCtx, "exec.resize", new ExecResizeEvent { Rows = r, Cols = c });
                        }
                        catch (Exception e) when (IsCliError(e))
                        {
                        }
                    });
                }
                var outThreads = new List<Thread>();
                outThreads.Add(StartCopy(streams.Stdout, stream.ChannelReader(execCtx, Channel.Stdout)));
                if (!req.TTY)
                {
                    outThreads.Add(StartCopy(streams.Stderr, stream.ChannelReader(execCtx, Channel.Stderr)));
                }
                var detached = new ManualResetEventSlim();
                if (req.Stdin)
                {
                    var t = new Thread(() =>
                    {
                        IoStream w = stream.ChannelWriter(execCtx, Channel.Stdin, false);
                        try
                        {
                            if (streams.Stdin is null)
                            {
                                return;
                            }
                            if (detachSeq is { Length: > 0 })
                            {
                                if (CopyWithDetach(w, streams.Stdin, detachSeq))
                                {
                                    detached.Set();
                                }
                                return;
                            }
                            streams.Stdin.CopyTo(w);
                        }
                        catch (Exception e) when (IsCliError(e))
                        {
                        }
                        finally
                        {
                            try
                            {
                                w.Close();
                            }
                            catch (Exception e) when (IsCliError(e))
                            {
                            }
                        }
                    })
                    { IsBackground = true, Name = "rungvx-exec-stdin" };
                    t.Start();
                }
                ExecExitEvent? exitEv = null;
                Exception? exitErr = null;
                var exited = new ManualResetEventSlim();
                var waiter = new Thread(() =>
                {
                    try
                    {
                        while (true)
                        {
                            EventEnvelope? ev = stream.RecvEvent(execCtx);
                            if (ev is null)
                            {
                                exitErr = ControlErrors.EOF;
                                return;
                            }
                            if (ev.Type != "exec.exit")
                            {
                                continue;
                            }
                            var e = new ExecExitEvent();
                            string? jerr = ControlJson.Unmarshal(ev.Data ?? [], e);
                            if (jerr is not null)
                            {
                                exitErr = new RungvxException(jerr);
                                return;
                            }
                            exitEv = e;
                            return;
                        }
                    }
                    catch (Exception e) when (IsCliError(e))
                    {
                        exitErr = e;
                    }
                    finally
                    {
                        exited.Set();
                    }
                })
                { IsBackground = true, Name = "rungvx-exec-exit" };
                waiter.Start();
                int which = WaitHandle.WaitAny([detached.WaitHandle, exited.WaitHandle, ctx.WaitHandle]);
                if (which == 0)
                {
                    execCts.Cancel();
                    stream.Close();
                    JoinAll(outThreads);
                    return 0;
                }
                if (which == 1)
                {
                    JoinAll(outThreads);
                    if (exitErr is not null)
                    {
                        return ControlFail(streams.Stderr, cmdName, exitErr);
                    }
                    return (int)exitEv!.ExitCode;
                }
                using (var sigCts = new CancellationTokenSource(TimeSpan.FromSeconds(1)))
                {
                    try
                    {
                        stream.SendEvent(sigCts.Token, "exec.signal", new ExecSignalEvent { Signal = "SIGINT" });
                    }
                    catch (Exception e) when (IsCliError(e))
                    {
                    }
                }
                if (exited.Wait(150))
                {
                    execCts.Cancel();
                    stream.Close();
                    JoinAll(outThreads);
                    if (exitErr is null)
                    {
                        return (int)exitEv!.ExitCode;
                    }
                }
                else
                {
                    execCts.Cancel();
                    stream.Close();
                    JoinAll(outThreads);
                }
                return 130;
            }
            finally
            {
                stopWinch?.Invoke();
                restore?.Invoke();
            }
        }
        finally
        {
            stream.Close();
        }
    }

    private static Thread StartCopy(IoStream dst, IoStream src)
    {
        var t = new Thread(() =>
        {
            try
            {
                src.CopyTo(dst);
            }
            catch (Exception e) when (IsCliError(e))
            {
            }
        })
        { IsBackground = true, Name = "rungvx-exec-out" };
        t.Start();
        return t;
    }

    private static void JoinAll(List<Thread> threads)
    {
        foreach (Thread t in threads)
        {
            t.Join();
        }
    }

    internal static byte[] ParseDetachKeys(string spec)
    {
        var seq = new List<byte>();
        foreach (string raw in spec.Split(','))
        {
            string trimmed = GoText.TrimSpace(raw);
            if (trimmed.Length == 0)
            {
                continue;
            }
            string lower = trimmed.ToLowerInvariant();
            if (lower.StartsWith("ctrl-", StringComparison.Ordinal) && Encoding.UTF8.GetByteCount(lower) == "ctrl-".Length + 1)
            {
                char ch = lower[^1];
                byte? b = ch switch
                {
                    >= 'a' and <= 'z' => (byte)(ch - 'a' + 1),
                    '@' => 0x00,
                    '[' => 0x1b,
                    '\\' => 0x1c,
                    ']' => 0x1d,
                    '^' => 0x1e,
                    '_' => 0x1f,
                    _ => null,
                };
                if (b is null)
                {
                    throw new RungvxException($"unsupported detach key {GoText.Quote(raw)}");
                }
                seq.Add(b.Value);
                continue;
            }
            byte[] tb = Encoding.UTF8.GetBytes(trimmed);
            if (tb.Length == 1)
            {
                seq.Add(tb[0]);
                continue;
            }
            throw new RungvxException($"unsupported detach key {GoText.Quote(raw)}");
        }
        return [.. seq];
    }

    /// <summary>copyWithDetach: copies r to w until the detach sequence; returns true when it saw it.</summary>
    internal static bool CopyWithDetach(IoStream w, IoStream r, byte[] detachSeq)
    {
        int[] lps = new int[detachSeq.Length];
        for (int i = 1, k = 0; i < detachSeq.Length;)
        {
            if (detachSeq[i] == detachSeq[k])
            {
                k++;
                lps[i] = k;
                i++;
            }
            else if (k > 0)
            {
                k = lps[k - 1];
            }
            else
            {
                lps[i] = 0;
                i++;
            }
        }
        byte[] buf = new byte[4096];
        int matched = 0;
        while (true)
        {
            int n;
            try
            {
                n = r.Read(buf, 0, buf.Length);
            }
            catch (IOException)
            {
                n = 0;
            }
            if (n > 0)
            {
                var outv = new List<byte>(n + detachSeq.Length);
                foreach (byte b in buf.AsSpan(0, n))
                {
                    while (matched > 0 && b != detachSeq[matched])
                    {
                        int next = lps[matched - 1];
                        outv.AddRange(detachSeq.AsSpan(0, matched - next).ToArray());
                        matched = next;
                    }
                    if (b == detachSeq[matched])
                    {
                        matched++;
                        if (matched == detachSeq.Length)
                        {
                            if (outv.Count > 0)
                            {
                                TryWrite(w, [.. outv]);
                            }
                            return true;
                        }
                        continue;
                    }
                    outv.Add(b);
                }
                if (outv.Count > 0 && !TryWrite(w, [.. outv]))
                {
                    return false;
                }
                continue;
            }
            if (matched > 0)
            {
                TryWrite(w, detachSeq[..matched]);
            }
            return false;
        }
    }

    private static bool TryWrite(IoStream w, byte[] b)
    {
        try
        {
            w.Write(b);
            return true;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return false;
        }
    }

    // ------------------------------------------------------ unix_forward.go

    internal const string UnixForwardHelperSubcmd = "__unix-forward-helper";

    private static Command UnixForwardCommand() => new(
        "unix-forward",
        ["uf"],
        "Forward guest Unix sockets to host Unix sockets over the control socket (alias: uf).",
        ["rungvx unix-forward -S <socket>|-n <name> [--replace] GUEST_PATH=HOST_SOCKET[,uid=N,gid=N,mode=0600] ..."],
        UnixForwardSubcommand);

    private static int UnixForwardSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        const string cmdName = "unix-forward";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        BoolValue replace = fs.Bool("replace", false, "Replace an existing socket file at GUEST_PATH");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ControlUsageError(streams.Stderr, cmdName, "specify at least one GUEST_PATH=HOST_SOCKET[,uid=N,gid=N,mode=0600]");
        }
        var specs = new List<UnixForward>();
        foreach (string raw in fs.Args())
        {
            try
            {
                specs.Add(GvxSdk.ParseUnixForward(raw));
            }
            catch (Exception e) when (IsCliError(e))
            {
                return ControlUsageError(streams.Stderr, cmdName, e.Message);
            }
        }
        ControlClient client;
        try
        {
            client = target.Dial(ctx, "");
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        CancellationToken runCtx = runCts.Token;
        Exception? firstErr = null;
        var errMu = new Lock();
        void RecordErr(Exception? e)
        {
            if (e is null || RunscException.Is(e, ControlErrors.Canceled) || RunscException.Is(e, ControlErrors.EOF))
            {
                return;
            }
            lock (errMu)
            {
                firstErr ??= e;
            }
            runCts.Cancel();
        }
        var opened = new List<ControlStream>();
        try
        {
            foreach (UnixForward spec in specs)
            {
                ControlStream st;
                try
                {
                    st = client.OpenStream(runCtx, Method.UnixForward, new UnixForwardRequest
                    {
                        GuestPath = spec.GuestPath,
                        UID = spec.UID,
                        GID = spec.GID,
                        Mode = spec.Mode,
                        Replace = replace.Value,
                    });
                }
                catch (Exception e) when (IsCliError(e))
                {
                    foreach (ControlStream prev in opened)
                    {
                        prev.Cancel(null);
                    }
                    return ControlFail(streams.Stderr, cmdName, e);
                }
                var resp = new UnixForwardResponse();
                try
                {
                    st.WaitResponse(runCtx, resp);
                }
                catch (Exception e) when (IsCliError(e))
                {
                    st.Cancel(null);
                    foreach (ControlStream prev in opened)
                    {
                        prev.Cancel(null);
                    }
                    return ControlFail(streams.Stderr, cmdName, e);
                }
                opened.Add(st);
                Fprintf(streams.Stdout, $"forwarding guest {resp.GuestPath} -> host {spec.HostSocket}\n");
            }
            var workers = new List<Thread>();
            for (int i = 0; i < opened.Count; i++)
            {
                ControlStream st = opened[i];
                UnixForward uf = specs[i];
                var t = new Thread(() =>
                {
                    var conns = new List<Thread>();
                    try
                    {
                        while (true)
                        {
                            EventEnvelope? ev;
                            try
                            {
                                ev = st.RecvEvent(runCtx);
                            }
                            catch (Exception e) when (IsCliError(e))
                            {
                                RecordErr(e);
                                break;
                            }
                            if (ev is null)
                            {
                                break;
                            }
                            if (ev.Type != "unix.accept")
                            {
                                continue;
                            }
                            var acc = new UnixAcceptEvent();
                            if (ControlJson.Unmarshal(ev.Data ?? [], acc) is not null || acc.ConnID == 0)
                            {
                                continue;
                            }
                            ulong connID = acc.ConnID;
                            var ct = new Thread(() => RelayClientUnixAccept(runCtx, client, st, connID, uf.HostSocket)) { IsBackground = true };
                            ct.Start();
                            conns.Add(ct);
                        }
                    }
                    finally
                    {
                        JoinAll(conns);
                        st.Close();
                    }
                })
                { IsBackground = true, Name = "rungvx-uf" };
                t.Start();
                workers.Add(t);
            }
            WaitHandle.WaitAny([runCtx.WaitHandle, client.Done.WaitHandle]);
            runCts.Cancel();
            foreach (ControlStream st in opened)
            {
                st.Cancel(null);
            }
            JoinAll(workers);
            if (firstErr is not null)
            {
                return ControlFail(streams.Stderr, cmdName, firstErr);
            }
            return 0;
        }
        finally
        {
            client.Close();
        }
    }

    private static Socket DialUnix(string path, CancellationToken ctx)
    {
        var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
            dialCts.CancelAfter(TimeSpan.FromSeconds(10));
            s.ConnectAsync(new UnixDomainSocketEndPoint(path), dialCts.Token).AsTask().GetAwaiter().GetResult();
            return s;
        }
        catch
        {
            s.Dispose();
            throw;
        }
    }

    private static string DialErrorText(string path, Exception e) =>
        e is SocketException se ? $"dial unix {path}: {SocketErrorText(se)}" : $"dial unix {path}: {e.Message}";

    private static string SocketErrorText(SocketException se) => se.SocketErrorCode switch
    {
        SocketError.ConnectionRefused => "connect: connection refused",
        SocketError.AddressNotAvailable or SocketError.HostNotFound => "connect: no such file or directory",
        _ => "connect: " + se.Message,
    };

    private static void RelayClientUnixAccept(CancellationToken ctx, ControlClient client, ControlStream ctrlStream, ulong connID, string hostSocket)
    {
        void SendReject(string err)
        {
            try
            {
                ctrlStream.SendEvent(ctx, "unix.reject", new UnixRejectEvent { ConnID = connID, Error = err });
            }
            catch (Exception e) when (IsCliError(e))
            {
            }
        }
        Socket hostConn;
        try
        {
            hostConn = DialUnix(hostSocket, ctx);
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException or IOException)
        {
            SendReject(DialErrorText(hostSocket, e));
            return;
        }
        using (hostConn)
        {
            ControlStream dataStream;
            try
            {
                dataStream = client.OpenStream(ctx, Method.UnixAccept, new UnixAcceptRequest { ConnID = connID });
            }
            catch (Exception e) when (IsCliError(e))
            {
                SendReject(e.Message);
                return;
            }
            try
            {
                try
                {
                    dataStream.WaitResponse(ctx, null);
                }
                catch (Exception e) when (IsCliError(e))
                {
                    SendReject(e.Message);
                    return;
                }
                RelaySocket(ctx, hostConn, dataStream);
            }
            finally
            {
                dataStream.Close();
            }
        }
    }

    // Copies both directions between a host socket and a control stream's generic channel.
    private static void RelaySocket(CancellationToken ctx, Socket hostConn, ControlStream dataStream)
    {
        using CancellationTokenRegistration reg = ctx.Register(() => hostConn.Dispose());
        using var ns = new NetworkStream(hostConn, ownsSocket: false);
        var up = new Thread(() =>
        {
            IoStream w = dataStream.ChannelWriter(ctx, Channel.Generic, false);
            try
            {
                ns.CopyTo(w);
            }
            catch (Exception e) when (IsCliError(e) || e is SocketException or ObjectDisposedException)
            {
            }
            try
            {
                w.Close();
            }
            catch (Exception e) when (IsCliError(e))
            {
            }
        })
        { IsBackground = true };
        var down = new Thread(() =>
        {
            try
            {
                dataStream.ChannelReader(ctx, Channel.Generic).CopyTo(ns);
            }
            catch (Exception e) when (IsCliError(e) || e is SocketException or ObjectDisposedException)
            {
            }
            try
            {
                hostConn.Shutdown(SocketShutdown.Send);
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
            }
        })
        { IsBackground = true };
        up.Start();
        down.Start();
        up.Join();
        down.Join();
    }

    /// <summary>A duplex stream over a read pipe and a write pipe (Go: pipeConn).</summary>
    private sealed class PipeConn(IoStream r, IoStream w) : IoStream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => w.Flush();

        public override int Read(byte[] buffer, int offset, int count) => r.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) => r.Read(buffer);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            w.Write(buffer, offset, count);
            w.Flush();
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            w.Write(buffer);
            w.Flush();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try
                {
                    w.Dispose();
                }
                catch (IOException)
                {
                }
                r.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>streamNetConn: a control stream's generic channel as a connection.</summary>
    private sealed class StreamNetConn : IoStream
    {
        private readonly CancellationTokenSource _cts;
        private readonly ControlStream _stream;
        private readonly IoStream _r;
        private readonly IoStream _w;
        private int _closed;

        public StreamNetConn(ControlStream st)
        {
            _cts = new CancellationTokenSource();
            _stream = st;
            _r = st.ChannelReader(_cts.Token, Channel.Generic);
            _w = st.ChannelWriter(_cts.Token, Channel.Generic, false);
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => _r.Read(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => _w.Write(buffer, offset, count);

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _closed, 1) == 0)
            {
                try
                {
                    _w.Close();
                }
                catch (Exception e) when (IsCliError(e))
                {
                }
                _cts.Cancel();
                _stream.Close();
                _cts.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// startBootUnixForwardHelper: starts `rungvx __unix-forward-helper` and
    /// points each forward's Dial at it, so the locked-down process never
    /// connects to host sockets itself.
    /// </summary>
    private static Action StartBootUnixForwardHelper(CancellationToken ctx, List<UnixForward> forwards)
    {
        string exe = Environment.ProcessPath ?? throw new RungvxException("locate rungvx executable for unix-forward helper: unknown executable path");
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(UnixForwardHelperSubcmd);
        foreach (UnixForward uf in forwards)
        {
            psi.ArgumentList.Add(uf.HostSocket);
        }
        Process cmd;
        try
        {
            cmd = Process.Start(psi) ?? throw new RungvxException("start unix-forward helper: no process");
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            throw new RungvxException("start unix-forward helper: " + e.Message, e);
        }
        var pc = new PipeConn(cmd.StandardOutput.BaseStream, cmd.StandardInput.BaseStream);
        ControlClient client;
        try
        {
            using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
            dialCts.CancelAfter(TimeSpan.FromSeconds(10));
            client = ControlClient.DialConn(dialCts.Token, NetConn.FromStream(pc), new DialOptions
            {
                ClientName = "rungvx-boot-unix-forward",
                HandshakeTimeout = 10_000_000_000,
            });
        }
        catch (Exception e) when (IsCliError(e))
        {
            pc.Dispose();
            try
            {
                cmd.Kill();
            }
            catch (InvalidOperationException)
            {
            }
            cmd.WaitForExit();
            throw new RungvxException("handshake with unix-forward helper: " + e.Message, e);
        }
        for (int i = 0; i < forwards.Count; i++)
        {
            ulong idx = (ulong)(i + 1);
            forwards[i].Dial = dctx =>
            {
                ControlStream st = client.OpenStream(dctx, Method.UnixAccept, new UnixAcceptRequest { ConnID = idx });
                try
                {
                    st.WaitResponse(dctx, null);
                }
                catch
                {
                    st.Close();
                    throw;
                }
                return new StreamNetConn(st);
            };
        }
        int once = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref once, 1) != 0)
            {
                return;
            }
            client.Close();
            pc.Dispose();
            if (!cmd.WaitForExit(3000))
            {
                try
                {
                    cmd.Kill();
                }
                catch (InvalidOperationException)
                {
                }
                cmd.WaitForExit();
            }
        };
    }

    /// <summary>unixForwardHelperHandler: dials the host sockets on behalf of a locked-down rungvx.</summary>
    private sealed class UnixForwardHelperHandler(List<string> sockets) : IHandler
    {
        public void HandleLegacyCheckpoint(CancellationToken ctx, LegacyCheckpointRequest req) =>
            throw ProtoException.New(ErrorCode.Unsupported, "legacy checkpoint unsupported on helper");

        public void HandleStream(CancellationToken ctx, ControlStream stream, RequestEnvelope req, int[]? fds)
        {
            if (req.Method != Method.UnixAccept)
            {
                throw ProtoException.New(ErrorCode.Unsupported, $"unsupported helper method {GoText.Quote(req.Method)}");
            }
            var p = new UnixAcceptRequest();
            string? jerr = ControlJson.Unmarshal(req.Params ?? [], p);
            if (jerr is not null)
            {
                throw ProtoException.New(ErrorCode.InvalidArgument, "decode params: " + jerr);
            }
            if (p.ConnID == 0 || p.ConnID > (ulong)sockets.Count)
            {
                throw ProtoException.New(ErrorCode.InvalidArgument, $"invalid socket index {p.ConnID}");
            }
            string hostSocket = sockets[(int)p.ConnID - 1];
            Socket hostConn;
            try
            {
                hostConn = DialUnix(hostSocket, ctx);
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException or IOException)
            {
                throw ProtoException.New(ErrorCode.NotFound, $"dial host unix socket {GoText.Quote(hostSocket)}: {DialErrorText(hostSocket, e)}");
            }
            using (hostConn)
            {
                stream.SendResponse(new Dictionary<string, object?>());
                RelaySocket(ctx, hostConn, stream);
            }
        }
    }

    private static int RunUnixForwardHelper(CancellationToken ctx, string[] sockets, IoStream? stdin, IoStream stdout)
    {
        var pc = new PipeConn(stdin ?? new MemoryStream(), stdout);
        var srv = new Server(new ServerConfig
        {
            SandboxID = "unix-forward-helper",
            Capabilities = [Cap.UnixForward],
            MaxConnections = 1,
            Handler = new UnixForwardHelperHandler([.. sockets]),
        });
        try
        {
            srv.ServeConnection(ctx, NetConn.FromStream(pc));
        }
        catch (Exception e) when (IsCliError(e))
        {
        }
        return 0;
    }
}
