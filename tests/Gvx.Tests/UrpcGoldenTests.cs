// Differential and live tests for pkg/unet and pkg/urpc against
// tests/golden/urpc (oracle/golden_urpc.go).

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Unet;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Tests;

/// <summary>Mirror of UrpcInner in oracle/golden_urpc.go.</summary>
public sealed class UrpcInner
{
    public long A;
    public string B = "";
}

/// <summary>Mirror of UrpcArg in oracle/golden_urpc.go.</summary>
public sealed class UrpcArg : FilePayload
{
    public string Name = "";
    public long Count;
    public byte[]? Data;
    public string[]? Tags;
    public double Ratio;
    public float Small;
    public UrpcInner? Inner;
    public ulong Big;
    public long Neg;
    public bool Flag;

    [JsonPropertyName("tagged_name")]
    public string Tagged = "";

    // Go: omitempty. The tests only use null and non-empty values.
    [JsonPropertyName("omit")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Omit;

    public UrpcArg CopyFields() => new()
    {
        Name = Name, Count = Count, Data = Data, Tags = Tags, Ratio = Ratio, Small = Small, Inner = Inner,
        Big = Big, Neg = Neg, Flag = Flag, Tagged = Tagged, Omit = Omit,
    };
}

/// <summary>Source-generated contracts with Go's decoding rules (fields, case-insensitive names).</summary>
[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(UrpcArg))]
public sealed partial class UrpcTestJson : JsonSerializerContext;

/// <summary>Mirror of UrpcSvc in oracle/golden_urpc.go.</summary>
public sealed class UrpcSvc : IStopper
{
    public int Stops;

    public void Echo(UrpcArg arg, UrpcArg res)
    {
        UrpcArg c = arg.CopyFields();
        res.Name = c.Name;
        res.Count = c.Count + 1000 * (arg.Files?.Length ?? 0);
        res.Data = c.Data;
        res.Tags = c.Tags;
        res.Ratio = c.Ratio;
        res.Small = c.Small;
        res.Inner = c.Inner;
        res.Big = c.Big;
        res.Neg = c.Neg;
        res.Flag = c.Flag;
        res.Tagged = c.Tagged;
        res.Omit = c.Omit;
    }

    public void Fail(UrpcArg arg, UrpcArg res) => throw new InvalidOperationException("fail: " + arg.Name);

    public void Files(UrpcArg arg, UrpcArg res)
    {
        res.Name = "files";
        var fs = new SafeFileHandle[arg.Count];
        for (int i = 0; i < fs.Length; i++)
        {
            fs[i] = File.OpenHandle("/dev/null");
        }
        res.Files = fs.Length == 0 ? null : fs;
    }

    public void Stop() => Stops++;
}

public class UrpcGoldenTests
{
    private static readonly JsonTypeInfo<UrpcArg> s_arg = (JsonTypeInfo<UrpcArg>)Urpc.Urpc.DefaultOptions.GetTypeInfo(typeof(UrpcArg));

    private static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string Text(string hex) => Encoding.UTF8.GetString(Hex(hex));

    private static IEnumerable<string[]> Lines(string file, string kind) =>
        Golden.Lines("urpc", file).Select(l => l.Split(' ')).Where(f => f[0] == kind);

    private static bool Linux => OperatingSystem.IsLinux();

    // Go writes invalid UTF-8 as a \ufffd escape; a .NET string cannot hold it.
    private static bool HasReplacementEscape(byte[] json) => Encoding.ASCII.GetString(json).Contains("\\" + "ufffd", StringComparison.Ordinal);

    [Fact]
    public void CmsgLayout()
    {
        if (!Linux)
        {
            Assert.Skip("the golden layout is linux/amd64");
        }
        int n = 0;
        foreach (string[] f in Lines("cmsg.txt", "space"))
        {
            var cm = default(ControlMessage);
            cm.EnableFDs(int.Parse(f[1]) / 4);
            Assert.Equal(long.Parse(f[2]), cm.Length);
            Assert.Equal(long.Parse(f[2]), UnixSocket.CmsgSpace(long.Parse(f[1])));
            n++;
        }
        foreach (string[] f in Lines("cmsg.txt", "rights"))
        {
            int[] fds = f[1] == "-" ? [] : f[1].Split(',').Select(int.Parse).ToArray();
            var cm = default(ControlMessage);
            cm.PackFDs(fds);
            Assert.Equal(Hex(f[2]), cm.Span.ToArray());
            n++;
        }
        foreach (string[] f in Lines("cmsg.txt", "extract"))
        {
            byte[] c = Hex(f[1]);
            var cm = new ControlMessage { Buffer = c, Length = c.Length };
            string want = Text(f[3]);
            if (want == "panic")
            {
                Assert.Throws<IndexOutOfRangeException>(() => cm.ExtractFDs(out _));
                continue;
            }
            Errno err = cm.ExtractFDs(out int[] fds);
            Assert.Equal(want, err == Errno.NOERRNO ? "" : Unet.Unet.Message(err));
            Assert.Equal(f[2] == "-" ? "" : f[2], string.Join(",", fds));
            n++;
        }
        Assert.True(n >= 30);
    }

    [Fact]
    public void EncodeCallMatchesGo()
    {
        var buf = new GoJsonBuffer();
        int n = 0;
        foreach (string[] f in Lines("calls.txt", "call"))
        {
            byte[] req = Hex(f[2]);
            if (HasReplacementEscape(req))
            {
                continue;
            }
            Urpc.Urpc.DecodeCall(req, out string method, out ReadOnlySpan<byte> argJson, out bool hasArg);
            Assert.True(hasArg);
            Assert.Equal(f[1], method);
            UrpcArg arg = JsonSerializer.Deserialize(argJson, s_arg)!;
            buf.Clear();
            Urpc.Urpc.EncodeCall(buf, method, arg, s_arg);
            Assert.True(req.AsSpan().SequenceEqual(buf.WrittenSpan), $"want {Encoding.UTF8.GetString(req)}\ngot  {Encoding.UTF8.GetString(buf.WrittenSpan)}");
            // The source-generated contract must produce the same bytes.
            buf.Clear();
            Urpc.Urpc.EncodeCall(buf, method, JsonSerializer.Deserialize(argJson, UrpcTestJson.Default.UrpcArg)!, UrpcTestJson.Default.UrpcArg);
            Assert.True(req.AsSpan().SequenceEqual(buf.WrittenSpan), $"source-gen: {Encoding.UTF8.GetString(buf.WrittenSpan)}");
            n++;
        }
        Assert.True(n > 40);
    }

    [Fact]
    public void EncodeBuiltArgs()
    {
        // Values built in C#, not decoded from Go, for the escaping and float rules.
        var buf = new GoJsonBuffer();
        string Enc(UrpcArg a)
        {
            buf.Clear();
            Urpc.Urpc.WriteValue(buf, a, s_arg);
            return Encoding.UTF8.GetString(buf.WrittenSpan);
        }
        string ctl = new string([(char)0, (char)1, (char)0x1f, (char)0x7f]);
        string seps = new string([(char)0x2028, (char)0x2029]);
        Assert.Contains("\"Name\":\"\\u003ca\\u0026b\\u003e\"", Enc(new UrpcArg { Name = "<a&b>" }));
        Assert.Contains("\"Name\":\"\\u0000\\u0001\\u001f" + (char)0x7f + "\"", Enc(new UrpcArg { Name = ctl }));
        Assert.Contains("\"Name\":\"\\u2028\\u2029\"", Enc(new UrpcArg { Name = seps }));
        Assert.Contains("\"Name\":\"\\b\\f\\n\\r\\t\\\"\\\\/\"", Enc(new UrpcArg { Name = "\b\f\n\r\t\"\\/" }));
        var lone = new GoJsonBuffer();
        GoJson.WriteString(new string([(char)0xd800, (char)0x41]), lone);
        Assert.Equal("\"\\ufffdA\"", Encoding.UTF8.GetString(lone.WrittenSpan));
        Assert.Contains("\"Ratio\":1e+21,\"Small\":1e-7", Enc(new UrpcArg { Ratio = 1e21, Small = 1e-7f }));
        Assert.Contains("\"Ratio\":100000000000000000000,", Enc(new UrpcArg { Ratio = 1e20 }));
        Assert.Contains("\"Ratio\":0.000001,", Enc(new UrpcArg { Ratio = 1e-6 }));
        Assert.Contains("\"Ratio\":-1.234e-7,", Enc(new UrpcArg { Ratio = -1.234e-7 }));
        Assert.Contains("\"Ratio\":5e-324,", Enc(new UrpcArg { Ratio = double.Epsilon }));
        Assert.Contains("\"Ratio\":1.7976931348623157e+308,", Enc(new UrpcArg { Ratio = double.MaxValue }));
        Assert.Contains("\"Ratio\":12345678901234567000,", Enc(new UrpcArg { Ratio = 12345678901234567890.0 }));
        Assert.Contains("\"Ratio\":-0,", Enc(new UrpcArg { Ratio = -0.0 }));
        Assert.Contains("\"omit\":\"kept\"", Enc(new UrpcArg { Omit = "kept" }));
    }

    private static SafeFileHandle[] DevNulls(int n)
    {
        var fs = new SafeFileHandle[n];
        for (int i = 0; i < n; i++)
        {
            fs[i] = File.OpenHandle("/dev/null");
        }
        return fs;
    }

    // Reads one JSON message from s, returning its bytes and fd count; null on EOF.
    private static (byte[]? Data, int Fds) ReadMessage(UnetSocket s)
    {
        var all = new List<byte>();
        int fds = 0;
        byte[] buf = new byte[1 << 16];
        while (true)
        {
            var r = s.Reader(true);
            r.EnableFDs(128);
            Errno err = r.Read(buf, out long n);
            if (err == GoErr.EOF)
            {
                return (all.Count == 0 ? null : all.ToArray(), fds);
            }
            Assert.Equal(Errno.NOERRNO, err);
            Assert.Equal(Errno.NOERRNO, r.ExtractFDs(out int[] got));
            foreach (int fd in got)
            {
                UnixSocket.Close(fd);
            }
            fds += got.Length;
            all.AddRange(buf.AsSpan(0, (int)n));
            if (GoJson.TryFrame(all.ToArray(), final: false, out int end) && end == all.Count)
            {
                return (all.ToArray(), fds);
            }
        }
    }

    private static void WriteMessage(UnetSocket s, byte[] data, int fds)
    {
        SafeFileHandle[] fs = DevNulls(fds);
        try
        {
            var w = s.Writer(true);
            if (fds > 0)
            {
                w.PackFDs(fs.Select(h => (int)h.DangerousGetHandle()).ToArray());
            }
            for (long off = 0; off < data.Length;)
            {
                Assert.Equal(Errno.NOERRNO, w.Write(data.AsSpan((int)off), out long n));
                w.UnpackFDs();
                off += n;
            }
        }
        finally
        {
            Urpc.Urpc.CloseAll(fs);
        }
    }

    private static string ErrText(Exception? e) => e switch
    {
        null => "-",
        UrpcRemoteException r => "R" + r.Message,
        _ => "E" + e.Message,
    };

    [Fact]
    public void ServerRepliesMatchGo()
    {
        if (!Linux)
        {
            Assert.Skip("needs AF_UNIX fd passing on Linux");
        }
        var svc = new UrpcSvc();
        var srv = new Server();
        srv.Register(svc);
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? c, out UnetSocket? s));
        srv.StartHandling(s!);
        int n = 0;
        foreach (string[] f in Lines("calls.txt", "call"))
        {
            WriteMessage(c!, Hex(f[2]), int.Parse(f[3]));
            (byte[]? got, int fds) = ReadMessage(c!);
            Assert.NotNull(got);
            byte[] want = Hex(f[4]);
            Assert.True(want.AsSpan().SequenceEqual(got), $"{f[1]}: want {Encoding.UTF8.GetString(want)}\ngot  {Encoding.UTF8.GetString(got!)}");
            Assert.Equal(int.Parse(f[5]), fds);
            n++;
        }
        Assert.True(n > 40);
        c!.Close();
        srv.Stop(0);
        Assert.Equal(1, svc.Stops);
    }

    [Fact]
    public void ServerRawRequests()
    {
        if (!Linux)
        {
            Assert.Skip("needs AF_UNIX on Linux");
        }
        foreach (string[] f in Lines("calls.txt", "raw"))
        {
            Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? c, out UnetSocket? s));
            var srv = new Server();
            srv.Register(new UrpcSvc());
            var handler = new Thread(() => srv.Handle(s!));
            handler.Start();
            WriteMessage(c!, Hex(f[1]), 0);
            string req = Text(f[1]);
            if (f[2] == "-")
            {
                // The server hangs up. As in the oracle, read only once it has
                // closed its end: unread request bytes then reset the
                // connection, and a fully consumed request gives EOF.
                Assert.True(handler.Join(TimeSpan.FromSeconds(10)), $"{req}: server should hang up");
                Errno err = c!.Read(new byte[64], out _);
                Errno want = Text(f[3]) switch
                {
                    "EOF" => GoErr.EOF,
                    "connection reset by peer" => Errno.ECONNRESET,
                    var other => throw new InvalidOperationException("unexpected golden error " + other),
                };
                Assert.True(want == err, $"{req}: want {want}, got {err}");
            }
            else
            {
                (byte[]? got, _) = ReadMessage(c!);
                Assert.Equal("-", f[3]);
                string want = Text(f[2]);
                Assert.NotNull(got);
                if (want.Contains("\"err\":\"json: cannot unmarshal", StringComparison.Ordinal))
                {
                    // Go names Go types in decode errors; .NET names .NET types.
                    Assert.StartsWith("{\"success\":false,\"err\":\"", Encoding.UTF8.GetString(got!));
                    Assert.EndsWith("\",\"result\":null}", Encoding.UTF8.GetString(got!));
                }
                else
                {
                    Assert.True(Hex(f[2]).AsSpan().SequenceEqual(got), $"{req}: want {want}\ngot  {Encoding.UTF8.GetString(got!)}");
                }
            }
            c!.Close();
            Assert.True(handler.Join(TimeSpan.FromSeconds(10)));
        }
    }

    [Fact]
    public void ClientDecodesGoReplies()
    {
        if (!Linux)
        {
            Assert.Skip("needs AF_UNIX on Linux");
        }
        var buf = new GoJsonBuffer();
        foreach (string[] f in Lines("calls.txt", "client"))
        {
            Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? a, out UnetSocket? b));
            byte[] reply = Hex(f[1]);
            var t = new Thread(() =>
            {
                ReadMessage(b!);
                if (reply.Length > 0)
                {
                    WriteMessage(b!, reply, 0);
                }
                b!.Close();
            });
            t.Start();
            var client = new Client(a!);
            var res = new UrpcArg { Name = "init", Count = 1 };
            Exception? err = Record.Exception(() => client.Call("UrpcSvc.Echo", new UrpcArg(), ref res, s_arg, s_arg));
            t.Join();
            client.Close();
            string want = Text(f[2] == "-" ? "-" : f[2]);
            if (f[2] == "-")
            {
                want = "-";
            }
            Assert.Equal(want, ErrText(err));
            buf.Clear();
            Urpc.Urpc.WriteValue(buf, res, s_arg);
            Assert.Equal(Text(f[3]), Encoding.UTF8.GetString(buf.WrittenSpan));
        }
    }

    [Fact]
    public void ClientTalksToRecordedGoServer()
    {
        // The C# client sends each recorded call to a fake peer that checks
        // the bytes against Go's request and answers with Go's reply.
        if (!Linux)
        {
            Assert.Skip("needs AF_UNIX fd passing on Linux");
        }
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? a, out UnetSocket? b));
        string[][] calls = Lines("calls.txt", "call").Where(f => !HasReplacementEscape(Hex(f[2]))).ToArray();
        var mismatches = new List<string>();
        var peer = new Thread(() =>
        {
            foreach (string[] f in calls)
            {
                (byte[]? got, int fds) = ReadMessage(b!);
                if (got is null || !Hex(f[2]).AsSpan().SequenceEqual(got) || fds != int.Parse(f[3]))
                {
                    mismatches.Add(f[1] + ": " + (got is null ? "EOF" : Encoding.UTF8.GetString(got)));
                }
                WriteMessage(b!, Hex(f[4]), int.Parse(f[5]));
            }
        });
        peer.Start();
        var client = new Client(a!);
        foreach (string[] f in calls)
        {
            Urpc.Urpc.DecodeCall(Hex(f[2]), out string method, out ReadOnlySpan<byte> argJson, out _);
            UrpcArg arg = JsonSerializer.Deserialize(argJson, s_arg)!;
            int nfds = int.Parse(f[3]);
            if (nfds > 0)
            {
                arg.Files = DevNulls(nfds);
            }
            var res = new UrpcArg();
            Exception? err = Record.Exception(() => client.Call(method, arg, ref res, s_arg, s_arg));
            arg.Close();
            Assert.Equal(f[6] == "-" ? "-" : Text(f[6]), ErrText(err));
            Assert.Equal(err is null ? int.Parse(f[5]) : 0, res.Files?.Length ?? 0);
            res.Close();
        }
        peer.Join();
        client.Close();
        Assert.Empty(mismatches);
    }

    [Fact]
    public void LiveRoundTripWithFiles()
    {
        if (!Linux)
        {
            Assert.Skip("needs AF_UNIX fd passing on Linux");
        }
        var srv = new Server();
        srv.Register(new UrpcSvc());
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? a, out UnetSocket? b));
        srv.StartHandling(b!);
        var client = new Client(a!);
        var res = new UrpcArg();
        client.Call("UrpcSvc.Files", new UrpcArg { Count = 3 }, ref res, s_arg, s_arg);
        Assert.Equal(3, res.Files!.Length);
        Assert.All(res.Files, h => Assert.False(h.IsInvalid));
        res.Close();
        var arg = new UrpcArg { Name = "f", Files = DevNulls(2) };
        res = new UrpcArg();
        client.Call("UrpcSvc.Echo", arg, ref res);
        arg.Close();
        Assert.Equal(2000, res.Count);
        var e = Assert.Throws<UrpcRemoteException>(() => client.Call("UrpcSvc.Files", new UrpcArg { Count = 129 }, ref res, s_arg, s_arg));
        Assert.Equal("too many files", e.Message);
        var tooMany = new UrpcArg { Files = new SafeFileHandle[129] };
        Assert.Equal("too many files", Assert.Throws<UrpcException>(() => client.Call("UrpcSvc.Echo", tooMany, ref res, s_arg, s_arg)).Message);
        var checking = new Client(a!) { CheckFiles = fs => throw new UrpcException("rejected " + fs.Length) };
        Assert.Equal("rejected 0", Assert.Throws<UrpcException>(() => checking.Call("UrpcSvc.Echo", new UrpcArg(), ref res, s_arg, s_arg)).Message);
        client.Close();
        srv.Stop(1_000_000_000);
        var after = Assert.Throws<UrpcException>(() => client.Call("UrpcSvc.Echo", new UrpcArg(), ref res, s_arg, s_arg));
        Assert.Equal(Errno.EBADF, after.Errno);
    }

    [Fact]
    public void PopulateMergesIntoExistingResult()
    {
        var res = new UrpcArg { Name = "init", Count = 1, Inner = new UrpcInner { A = 5, B = "keep" } };
        Urpc.Urpc.DecodeResult("{\"success\":true,\"result\":{\"Count\":7,\"INNER\":{\"A\":9},\"Tags\":null}}"u8, s_arg, out bool ok, out string err, ref res);
        Assert.True(ok);
        Assert.Equal("", err);
        Assert.Equal("init", res.Name);
        Assert.Equal(7, res.Count);
        Assert.Equal(9, res.Inner!.A);
        Assert.Equal("keep", res.Inner.B);
    }

    [Fact]
    public void RegisterRejectsBadMethods()
    {
        Assert.Equal("method BadArgs.M has wrong number of arguments.", Assert.Throws<InvalidOperationException>(() => new Server().Register(new BadArgs())).Message);
        Assert.Equal("method BadValue.M has non-pointer first argument.", Assert.Throws<InvalidOperationException>(() => new Server().Register(new BadValue())).Message);
        Assert.Equal("method BadReturn.M has non-error return value.", Assert.Throws<InvalidOperationException>(() => new Server().Register(new BadReturn())).Message);
        var s = new Server();
        s.Register(new UrpcSvc());
        Assert.Equal("method UrpcSvc.Echo is duplicated.", Assert.Throws<InvalidOperationException>(() => s.Register(new UrpcSvc())).Message);
    }

    public sealed class BadArgs
    {
        public void M(UrpcArg a) { }
    }

    public sealed class BadValue
    {
        public void M(long a, UrpcArg b) { }
    }

    public sealed class BadReturn
    {
        public int M(UrpcArg a, UrpcArg b) => 0;
    }

    [Fact]
    public void UnetBasics()
    {
        if (!Linux)
        {
            Assert.Skip("Linux socket semantics");
        }
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(true, out UnetSocket? a, out UnetSocket? b));
        Assert.Equal(Errno.NOERRNO, a!.Write("hello"u8, out long n));
        Assert.Equal(5, n);
        byte[] small = new byte[3];
        Assert.Equal(Unet.Unet.ErrMessageTruncated, b!.Read(small, out n));
        Assert.Equal(3, n);
        Assert.Equal("message truncated", Unet.Unet.Message(Unet.Unet.ErrMessageTruncated));
        var r = b.Reader(false);
        Assert.Equal(Errno.EAGAIN, r.Read(small, out _));
        Assert.Equal(Errno.NOERRNO, a.GetSockName(out byte[] name));
        Assert.Equal(2, name.Length);
        Assert.Equal(Errno.NOERRNO, a.Close());
        Assert.Equal(Errno.EBADF, a.Close());
        Assert.Equal(GoErr.EOF, b.Read(small, out _));
        Assert.Equal(Errno.NOERRNO, b.Release(out int fd));
        Assert.True(fd >= 0);
        Assert.Equal(-1, b.FD());
        Assert.Equal(Errno.EBADF, b.Read(small, out _));
        UnixSocket.Close(fd);

        // A blocked reader wakes with EBADF when the socket closes.
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out a, out b));
        Errno blocked = Errno.NOERRNO;
        var t = new Thread(() => blocked = b!.Read(new byte[8], out _));
        t.Start();
        Thread.Sleep(50);
        b!.Close();
        t.Join();
        // Close shuts the socket down before signaling, so Go and C# both may see EOF first.
        Assert.True(blocked is Errno.EBADF or GoErr.EOF, blocked.ToString());
        a!.Close();

        // Bind, listen, connect, accept, and close an accepting server.
        string dir = Directory.CreateTempSubdirectory("gvx-unet").FullName;
        try
        {
            string path = Path.Combine(dir, "s");
            Assert.Equal(Errno.NOERRNO, ServerSocket.BindAndListen(path, false, out ServerSocket? ss));
            Assert.Equal(Errno.NOERRNO, UnetSocket.Connect(path, false, out UnetSocket? cc));
            Assert.Equal(Errno.NOERRNO, ss!.Accept(out UnetSocket? sc));
            Assert.Equal(Errno.NOERRNO, cc!.Write("x"u8, out _));
            Assert.Equal(Errno.NOERRNO, sc!.Read(small, out n));
            Assert.Equal(1, n);
            Errno acc = Errno.NOERRNO;
            var at = new Thread(() => acc = ss.Accept(out _));
            at.Start();
            Thread.Sleep(50);
            ss.Close();
            at.Join();
            Assert.Equal(Errno.EBADF, acc);
            Assert.Equal(Errno.ENOENT, UnetSocket.Connect(Path.Combine(dir, "none"), false, out _));
            cc.Close();
            sc.Close();
            Assert.Equal(Errno.EINVAL, UnetSocket.Connect(new string('a', 200), false, out _));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void EncodeDoesNotAllocate()
    {
        var buf = new GoJsonBuffer(4096);
        var arg = new UrpcArg { Name = "plain", Count = 3, Tags = ["a", "b"], Ratio = 1.5, Inner = new UrpcInner { A = 1, B = "x" } };
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                buf.Clear();
                Urpc.Urpc.EncodeCall(buf, "UrpcSvc.Echo", arg, UrpcTestJson.Default.UrpcArg);
            }
        });
        Assert.Equal(0, bytes);
    }
}
