// Differential tests for pkg/shim/v1/runtimeoptions and pkg/shim/v1/taskserver
// against tests/golden/shim (oracle/golden_shim.go).

using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;
using Grpc.Core;
using Gvx.Errors;
using Gvx.Shim.Ttrpc;
using Gvx.Shim.V1.Runtimeoptions;
using Gvx.Shim.V1.Taskserver;
using Gvx.Shim.V1.Taskserver.Proto;

namespace Gvx.Tests;

public class ShimGoldenTests
{
    internal static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    [Fact]
    public void RuntimeOptionsMarshal()
    {
        int n = 0;
        foreach (string line in Golden.Lines("shim", "runtimeoptions.txt"))
        {
            string[] f = line.Split(' ');
            if (f[0] == "m")
            {
                var o = new Options { TypeUrl = new ByteString(Hex(f[1])), ConfigPath = new ByteString(Hex(f[2])) };
                Assert.Equal(long.Parse(f[3]), o.Size());
                Assert.Equal(Hex(f[4]), o.Marshal());
                Assert.Equal(Hex(f[5]), Options.GoString(o).Span.ToArray());
                n++;
            }
            else if (f[0] == "n")
            {
                Assert.Equal(long.Parse(f[1]), Options.SizeOf(null));
                Assert.Equal(Hex(f[2]), Options.GoString(null).Span.ToArray());
            }
        }
        Assert.True(n > 5);
    }

    [Fact]
    public void RuntimeOptionsUnmarshal()
    {
        int n = 0;
        foreach (string line in Golden.Lines("shim", "runtimeoptions.txt"))
        {
            string[] f = line.Split(' ');
            if (f[0] != "u")
            {
                continue;
            }
            var o = new Options();
            GoError? err = o.Unmarshal(Hex(f[1]));
            string want = f[2] == "-" ? "" : Encoding.UTF8.GetString(Hex(f[2]));
            Assert.True(want == (err?.Message ?? ""), $"input {f[1]}: got {err?.Message}, want {want}");
            Assert.Equal(Hex(f[3]), o.TypeUrl.Span.ToArray());
            Assert.Equal(Hex(f[4]), o.ConfigPath.Span.ToArray());
            n++;
        }
        Assert.True(n > 600);
    }

    [Fact]
    public void RuntimeOptionsSentinels()
    {
        var o = new Options();
        Assert.Same(GoError.ErrUnexpectedEOF, o.Unmarshal([0x0a]));
        Assert.Same(Options.ErrIntOverflow, o.Unmarshal([0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]));
    }

    /// <summary>The C# twin of shimTaskService in oracle/golden_shim.go.</summary>
    internal sealed class FakeTaskService : IGvisorTaskServiceExt
    {
        public CheckpointResponse? Checkpoint(CheckpointRequest req, CancellationToken ct) => req.Id switch
        {
            "" => throw new InvalidOperationException("checkpoint: empty id"),
            "missing" => throw new FileNotFoundException($"open {req.ImagePath}: no such file or directory"),
            "denied" => throw new UnauthorizedAccessException($"open {req.ImagePath}: permission denied"),
            "exists" => throw new IOException($"mkdir {req.ImagePath}: file exists", (int)Errno.EEXIST),
            "eof" => throw new GoErrorException(GoError.EOF),
            "short" => throw new GoErrorException(GoError.ErrUnexpectedEOF),
            "canceled" => throw new OperationCanceledException("context canceled"),
            "deadline" => throw new TimeoutException("context deadline exceeded"),
            _ => new CheckpointResponse(),
        };

        public WaitResponse? Wait(WaitRequest req, CancellationToken ct) =>
            req.Id == "nil" ? null : new WaitResponse { ExitStatus = req.Pid * 2 + (int)req.WaitType + req.RootPid };

        public StateResponse? State(StateRequest req, CancellationToken ct)
        {
            if (req.Id == "gone")
            {
                throw new RpcException(new Status(StatusCode.NotFound, $"container {req.Id} not found"));
            }
            string st = "running";
            if (req.Debug is not null)
            {
                st += ":" + req.Debug.DebugLog;
            }
            return new StateResponse { Id = req.Id, State = st, Pid = 42 };
        }

        public VersionResponse? Version(VersionRequest req, CancellationToken ct) => new() { Version = "gvx-oracle 1.0" };
    }

    private static byte[] ReadFrame(Socket s)
    {
        byte[] h = new byte[10];
        ReadFull(s, h);
        byte[] f = new byte[10 + BinaryPrimitives.ReadUInt32BigEndian(h)];
        h.CopyTo(f, 0);
        ReadFull(s, f.AsSpan(10));
        return f;
    }

    private static void ReadFull(Socket s, Span<byte> p)
    {
        while (!p.IsEmpty)
        {
            int n = s.Receive(p);
            Assert.True(n > 0, "connection closed");
            p = p[n..];
        }
    }

    [Fact]
    public void TaskServerReplaysGoExchanges()
    {
        if (!Socket.OSSupportsUnixDomainSockets)
        {
            Assert.Skip("no AF_UNIX support");
        }
        string root = Directory.CreateTempSubdirectory("gvx-shim").FullName;
        try
        {
            // A stale socket file must be replaced.
            File.WriteAllText(GvisorTaskServiceEndpoint.AddrFromID(root, "sbx"), "stale");
            using var ep = GvisorTaskServiceEndpoint.NewServer(root, "sbx");
            ep.RegisterService(new FakeTaskService());
            var serve = new Thread(() =>
            {
                try
                {
                    ep.Serve();
                }
                catch (ObjectDisposedException)
                {
                }
            }) { IsBackground = true };
            serve.Start();

            string[] lines = Golden.Lines("shim", "taskserver.txt");
            Assert.Equal($"addr {Path.GetFileName(ep.Address)}", lines[0]);
            Socket? conn = null;
            string mode = "";
            int checkedFrames = 0;
            foreach (string line in lines[1..])
            {
                string[] f = line.Split(' ');
                if (f[0] != mode)
                {
                    conn?.Dispose();
                    conn = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    conn.Connect(new UnixDomainSocketEndPoint(ep.Address));
                    mode = f[0];
                }
                byte[] req = Hex(f[2]);
                byte[] want;
                bool codeOnly = false;
                if (f[0] == "call")
                {
                    want = Hex(f[3]);
                    conn!.Send(req);
                }
                else
                {
                    int pad = int.Parse(f[3]);
                    want = Hex(f[4]);
                    codeOnly = f[1] is "bad-request" or "bad-payload";
                    conn!.Send(req);
                    if (pad > 0)
                    {
                        conn.Send(new byte[pad]);
                    }
                }
                byte[] got = ReadFrame(conn);
                if (codeOnly)
                {
                    // protobuf-go and Google.Protobuf word parse errors differently.
                    Assert.Equal(want.AsSpan(4, 6).ToArray(), got.AsSpan(4, 6).ToArray());
                    var ws = ParseStatus(want.AsSpan(10));
                    var gs = ParseStatus(got.AsSpan(10));
                    Assert.Equal(ws.Code, gs.Code);
                    Assert.StartsWith(ws.Message.Split(':')[0], gs.Message);
                }
                else
                {
                    Assert.True(want.AsSpan().SequenceEqual(got), $"{line[..Math.Min(60, line.Length)]}: got {Convert.ToHexString(got)}");
                }
                checkedFrames++;
            }
            conn?.Dispose();
            Assert.True(checkedFrames > 25);
            ep.Shutdown();
            Assert.True(serve.Join(TimeSpan.FromSeconds(10)));
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }

    private static (int Code, string Message) ParseStatus(ReadOnlySpan<byte> resp)
    {
        var o = new Google.Protobuf.CodedInputStream(resp.ToArray());
        int code = 0;
        string msg = "";
        uint tag;
        while ((tag = o.ReadTag()) != 0)
        {
            if (tag == 10)
            {
                var st = new Google.Protobuf.CodedInputStream(o.ReadBytes().ToByteArray());
                uint t;
                while ((t = st.ReadTag()) != 0)
                {
                    if (t == 8)
                    {
                        code = st.ReadInt32();
                    }
                    else if (t == 18)
                    {
                        msg = st.ReadString();
                    }
                    else
                    {
                        st.SkipLastField();
                    }
                }
            }
            else
            {
                o.SkipLastField();
            }
        }
        return (code, msg);
    }

    [Fact]
    public void StatusOfMapsGoErrorClasses()
    {
        Assert.Equal(StatusCode.Unknown, Server.StatusOf(new LinuxErrorException(Errno.EINVAL)).Code);
        Assert.Equal(StatusCode.AlreadyExists, Server.StatusOf(new LinuxErrorException(Errno.ENOTEMPTY)).Code);
        Assert.Equal(StatusCode.PermissionDenied, Server.StatusOf(new LinuxErrorException(Errno.EPERM)).Code);
        Assert.Equal(StatusCode.NotFound, Server.StatusOf(new DirectoryNotFoundException("x")).Code);
        Assert.Equal(StatusCode.FailedPrecondition, Server.StatusOf(new GoErrorException(GoError.ErrShortWrite)).Code);
    }

    [Fact]
    public void DuplicateServiceThrows()
    {
        var s = new Server();
        s.RegisterService("a", new Dictionary<string, Method>());
        var e = Assert.Throws<InvalidOperationException>(() => s.RegisterService("a", new Dictionary<string, Method>()));
        Assert.Equal("duplicate service a registered", e.Message);
    }
}
