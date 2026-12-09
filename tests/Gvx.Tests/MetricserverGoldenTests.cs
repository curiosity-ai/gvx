// Replays tests/golden/metricserver, produced by oracle/golden_metricserver.go:
// the metric server (runsc/metricserver, containermetrics, and
// runsc/cmd/metricserver) serves a root directory of fake sandboxes. This
// test runs the C# runsc-metric-server executable (tools/Gvx.MetricServer.Cli)
// on the same files, sends the same HTTP requests, and compares the
// canonical responses, the urpc calls to the fake sandbox, and the exit.

using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Interop;

namespace Gvx.Tests;

public sealed partial class MetricserverGoldenTests
{
    private static string Binary()
    {
        string dir = AppContext.BaseDirectory.TrimEnd('/');
        string tfm = Path.GetFileName(dir);
        string cfg = Path.GetFileName(Path.GetDirectoryName(dir))!;
        string root = Path.GetFullPath(Golden.PathOf("..", ".."));
        return Path.Combine(root, "tools", "Gvx.MetricServer.Cli", "bin", cfg, tfm, "runsc-metric-server");
    }

    private const int Live = 999999001;
    private const int Dead = 999999002;

    [GeneratedRegex(@" taken at [^:]*(:[0-9]{2}){2}[^:]*:")]
    private static partial Regex TakenAt();

    [GeneratedRegex(@" taken at .*\.$")]
    private static partial Regex TakenAt1();

    [GeneratedRegex(@" [0-9]+$")]
    private static partial Regex TrailingTS();

    // Go: msCanonicalBody.
    internal static string CanonicalBody(string s)
    {
        var output = new List<string>();
        var run = new List<string>();
        int runKind = 0;
        void Flush()
        {
            run.Sort(StringComparer.Ordinal);
            output.AddRange(run);
            run.Clear();
        }
        foreach (string line in s.Split('\n'))
        {
            string l = line;
            int kind = 0;
            if (l.StartsWith("#   - Snapshot with ", StringComparison.Ordinal))
            {
                l = TakenAt().Replace(l, " taken at T:");
                kind = 1;
            }
            else if (l.StartsWith("# Writing data from snapshot containing ", StringComparison.Ordinal))
            {
                l = TakenAt1().Replace(l, " taken at T.");
            }
            else if (l.Length != 0 && !l.StartsWith('#') && l.Contains(' '))
            {
                l = TrailingTS().Replace(l, " TS");
                if (l.StartsWith("process_start_time_seconds ", StringComparison.Ordinal))
                {
                    l = "process_start_time_seconds X TS";
                }
                kind = 2;
            }
            if (kind != runKind)
            {
                Flush();
                runKind = kind;
            }
            if (kind == 0)
            {
                output.Add(l);
            }
            else
            {
                run.Add(l);
            }
        }
        Flush();
        return string.Join('\n', output);
    }

    // Go: msCanonical.
    internal static string Canonical(byte[] raw, string tmp, int pid, bool hideLen)
    {
        var sb = new StringBuilder();
        int pos = 0;
        string? ReadLine()
        {
            int i = Array.IndexOf(raw, (byte)'\n', pos);
            if (i < 0)
            {
                return null;
            }
            string l = Encoding.UTF8.GetString(raw, pos, i - pos + 1);
            pos = i + 1;
            return l;
        }
        while (true)
        {
            if (pos >= raw.Length)
            {
                return sb.ToString();
            }
            string? status = ReadLine();
            if (status is null)
            {
                sb.Append("TRUNCATED ").Append(Encoding.UTF8.GetString(raw, pos, raw.Length - pos));
                return sb.ToString();
            }
            sb.Append(status.TrimEnd('\r', '\n')).Append('\n');
            int length = -1;
            bool chunked = false;
            while (true)
            {
                string h = (ReadLine() ?? throw new InvalidDataException("truncated headers")).TrimEnd('\r', '\n');
                if (h.Length == 0)
                {
                    break;
                }
                if (h.StartsWith("Date: ", StringComparison.Ordinal))
                {
                    continue;
                }
                if (h.StartsWith("Content-Length: ", StringComparison.Ordinal))
                {
                    length = int.Parse(h["Content-Length: ".Length..], CultureInfo.InvariantCulture);
                    if (pid != 0 || hideLen)
                    {
                        h = "Content-Length: LEN";
                    }
                }
                if (h == "Transfer-Encoding: chunked")
                {
                    chunked = true;
                }
                sb.Append(h).Append('\n');
            }
            var body = new List<byte>();
            if (chunked)
            {
                while (true)
                {
                    string size = (ReadLine() ?? throw new InvalidDataException("truncated chunk size")).TrimEnd('\r', '\n');
                    int n = int.Parse(size, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    if (n == 0)
                    {
                        ReadLine();
                        break;
                    }
                    body.AddRange(raw.AsSpan(pos, n));
                    pos += n + 2;
                }
            }
            else if (length >= 0)
            {
                body.AddRange(raw.AsSpan(pos, length));
                pos += length;
            }
            else
            {
                body.AddRange(raw.AsSpan(pos));
                pos = raw.Length;
            }
            string s = Encoding.UTF8.GetString([.. body]).Replace(tmp, "$TMP", StringComparison.Ordinal);
            if (pid != 0)
            {
                s = s.Replace(pid.ToString(CultureInfo.InvariantCulture), "$PID", StringComparison.Ordinal);
            }
            sb.Append('\n').Append(CanonicalBody(s)).Append('\n');
        }
    }

    /// <summary>A urpc server that records requests and answers with scripted replies, filling in $NOW.</summary>
    private sealed class FakeServer
    {
        private readonly Socket _l;
        private readonly Thread _acceptor;
        private readonly List<Thread> _handlers = [];
        private readonly Lock _mu = new();
        private readonly List<string> _calls = [];

        public readonly Dictionary<string, Queue<string>> Replies = [];

        public FakeServer(string path)
        {
            _l = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            _l.Bind(new UnixDomainSocketEndPoint(path));
            _l.Listen(16);
            _acceptor = new Thread(Accept) { IsBackground = true };
            _acceptor.Start();
        }

        private void Accept()
        {
            while (true)
            {
                Socket c;
                try
                {
                    c = _l.Accept();
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException)
                {
                    return;
                }
                var t = new Thread(() => Serve(c)) { IsBackground = true };
                lock (_mu)
                {
                    _handlers.Add(t);
                }
                t.Start();
            }
        }

        private void Serve(Socket c)
        {
            using (c)
            {
                while (true)
                {
                    var msg = new List<byte>();
                    byte[] buf = new byte[1 << 16];
                    while (true)
                    {
                        int n;
                        try
                        {
                            n = c.Receive(buf);
                        }
                        catch (SocketException)
                        {
                            return;
                        }
                        if (n == 0)
                        {
                            return;
                        }
                        msg.AddRange(buf.AsSpan(0, n));
                        if (Valid(msg))
                        {
                            break;
                        }
                    }
                    using JsonDocument req = JsonDocument.Parse(msg.ToArray());
                    string method = req.RootElement.GetProperty("method").GetString()!;
                    string arg = req.RootElement.TryGetProperty("arg", out JsonElement a) ? a.GetRawText() : "null";
                    string reply = "{\"success\":false,\"err\":\"no scripted reply\",\"result\":null}";
                    lock (_mu)
                    {
                        _calls.Add(method + " " + arg);
                        if (Replies.TryGetValue(method, out Queue<string>? q) && q.Count > 0)
                        {
                            reply = q.Dequeue();
                        }
                    }
                    reply = reply.Replace("$NOW", Gvx.Time.GoTime.Now().UTC().FormatRfc3339Nano(), StringComparison.Ordinal);
                    try
                    {
                        c.Send(Encoding.UTF8.GetBytes(reply));
                    }
                    catch (SocketException)
                    {
                        return;
                    }
                }
            }
        }

        private static bool Valid(List<byte> msg)
        {
            try
            {
                using JsonDocument d = JsonDocument.Parse(msg.ToArray());
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        public List<string> Done()
        {
            _l.Dispose();
            _acceptor.Join();
            Thread[] hs;
            lock (_mu)
            {
                hs = [.. _handlers];
            }
            foreach (Thread t in hs)
            {
                t.Join();
            }
            return [.. _calls.Order(StringComparer.Ordinal)];
        }
    }

    private static string TmpDir()
    {
        while (true)
        {
            string d = $"/tmp/gvx-ms-{Random.Shared.Next():x8}";
            if (!Directory.Exists(d))
            {
                Directory.CreateDirectory(d);
                return d;
            }
        }
    }

    /// <summary>The C# metric server answers every request as the Go one does.</summary>
    [Fact]
    public void ServerMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the metric server golden runs on Linux");
        string binary = Binary();
        Assert.True(File.Exists(binary), $"build tools/Gvx.MetricServer.Cli first: {binary}");
        string tmp = TmpDir();
        Directory.CreateDirectory(Path.Combine(tmp, "root"));
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(Path.Combine(tmp, "root"), (UnixFileMode)0x1C9 /* 0711 */);
        }
        using Process live = Process.Start(new ProcessStartInfo("sleep", "1000") { UseShellExecute = false })!;
        using Process dead = Process.Start(new ProcessStartInfo("true") { UseShellExecute = false })!;
        dead.WaitForExit();
        int livePid = live.Id;
        int deadPid = dead.Id;
        string Expand(string s) =>
            s.Replace(Live.ToString(CultureInfo.InvariantCulture), livePid.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
             .Replace(Dead.ToString(CultureInfo.InvariantCulture), deadPid.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
             .Replace("$ROOT", tmp + "/root", StringComparison.Ordinal)
             .Replace("$TMP", tmp, StringComparison.Ordinal);
        var fakes = new SortedDictionary<string, FakeServer>(StringComparer.Ordinal);
        Process? srv = null;
        string srvErr = Path.Combine(tmp, "stderr");
        string[] args = [];
        var got = new List<string>();
        var want = new List<string>();
        try
        {
            foreach (string line in Golden.Lines("metricserver", "metricserver.jsonl"))
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                JsonElement a = doc.RootElement;
                string kind = a.GetProperty("kind").GetString()!;
                switch (kind)
                {
                    case "setup":
                        foreach (JsonProperty f in a.GetProperty("files").EnumerateObject())
                        {
                            File.WriteAllText(Path.Combine(tmp, f.Name), Expand(f.Value.GetString()!));
                        }
                        args = [.. a.GetProperty("args").EnumerateArray().Select(x => Expand(x.GetString()!))];
                        break;
                    case "reply":
                    {
                        string sock = a.GetProperty("sock").GetString()!;
                        if (!fakes.TryGetValue(sock, out FakeServer? fs))
                        {
                            fakes[sock] = fs = new FakeServer(Path.Combine(tmp, sock));
                        }
                        string method = a.GetProperty("method").GetString()!;
                        if (!fs.Replies.TryGetValue(method, out Queue<string>? q))
                        {
                            fs.Replies[method] = q = new Queue<string>();
                        }
                        q.Enqueue(a.GetProperty("json").GetString()!);
                        break;
                    }
                    case "request":
                    {
                        if (srv is null)
                        {
                            // The shell sends stderr to a file and execs the server in place.
                            var psi = new ProcessStartInfo("/bin/sh") { UseShellExecute = false };
                            psi.ArgumentList.Add("-c");
                            psi.ArgumentList.Add("exec \"$0\" \"$@\" 2>" + srvErr);
                            psi.ArgumentList.Add(binary);
                            foreach (string x in args)
                            {
                                psi.ArgumentList.Add(x);
                            }
                            psi.Environment.Clear();
                            psi.Environment["PATH"] = "/usr/bin:/bin";
                            // The framework-dependent app host must find this runtime.
                            psi.Environment["DOTNET_ROOT"] = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(typeof(object).Assembly.Location)!, "..", "..", ".."));
                            srv = Process.Start(psi)!;
                            var sw = Stopwatch.StartNew();
                            while (!File.Exists(Path.Combine(tmp, "ms.pid")))
                            {
                                Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30) && !srv.HasExited, $"metric server did not start: {(File.Exists(srvErr) ? File.ReadAllText(srvErr) : "")}");
                                Thread.Sleep(10);
                            }
                        }
                        string name = a.GetProperty("name").GetString()!;
                        bool isPid = a.TryGetProperty("pid", out JsonElement p) && p.GetBoolean();
                        bool hideLen = a.TryGetProperty("len", out JsonElement l) && l.GetBoolean();
                        using var c = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                        c.Connect(new UnixDomainSocketEndPoint(Path.Combine(tmp, "root", "ms.sock")));
                        c.ReceiveTimeout = 60000;
                        c.Send(Encoding.UTF8.GetBytes(Expand(a.GetProperty("raw").GetString()!)));
                        var raw = new MemoryStream();
                        byte[] buf = new byte[65536];
                        while (true)
                        {
                            int n = c.Receive(buf);
                            if (n == 0)
                            {
                                break;
                            }
                            raw.Write(buf, 0, n);
                        }
                        want.Add($"{name}:\n{a.GetProperty("resp").GetString()}");
                        got.Add($"{name}:\n{Canonical(raw.ToArray(), tmp, isPid ? srv.Id : 0, hideLen)}");
                        break;
                    }
                    case "remove":
                        foreach (JsonElement f in a.GetProperty("remove").EnumerateArray())
                        {
                            File.Delete(Path.Combine(tmp, f.GetString()!));
                        }
                        break;
                    case "signal":
                        Assert.Equal(0, Posix.Kill(srv!.Id, 15 /* SIGTERM */));
                        Assert.True(srv.WaitForExit(TimeSpan.FromSeconds(60)), "the metric server did not exit after SIGTERM");
                        got.Add($"exit {srv.ExitCode} sock {File.Exists(Path.Combine(tmp, "root", "ms.sock"))} pid {File.Exists(Path.Combine(tmp, "ms.pid"))}");
                        break;
                    case "exit":
                        want.Add($"exit {(a.TryGetProperty("exit", out JsonElement e) ? e.GetInt32() : 0)} sock {a.TryGetProperty("sockExists", out JsonElement se) && se.GetBoolean()} pid {a.TryGetProperty("pidExists", out JsonElement pe) && pe.GetBoolean()}");
                        break;
                    case "calls":
                    {
                        string sock = a.GetProperty("sock").GetString()!;
                        want.Add($"calls {sock}: {string.Join(" | ", a.GetProperty("calls").EnumerateArray().Select(x => x.GetString()))}");
                        got.Add($"calls {sock}: {string.Join(" | ", fakes[sock].Done().Select(x => x.Replace(tmp, "$TMP", StringComparison.Ordinal)))}");
                        break;
                    }
                }
            }
            for (int i = 0; i < Math.Max(want.Count, got.Count); i++)
            {
                string w = i < want.Count ? want[i] : "";
                string g = i < got.Count ? got[i] : "";
                Assert.True(w == g, $"want:\n{w}\ngot:\n{g}\nserver stderr:\n{(File.Exists(srvErr) ? File.ReadAllText(srvErr) : "")}");
            }
        }
        finally
        {
            if (srv is { HasExited: false })
            {
                srv.Kill();
                srv.WaitForExit();
            }
            srv?.Dispose();
            live.Kill();
            live.WaitForExit();
            foreach (FakeServer f in fakes.Values)
            {
                f.Done();
            }
            Directory.Delete(tmp, recursive: true);
        }
    }
}
