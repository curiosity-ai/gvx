// C# twin of oracle/bench_seccheck_test.go: enabled-point checks and the
// remote sink framing points onto a full SOCK_SEQPACKET socket.
using System.Net.Sockets;
using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using Gvx.Sentry.Seccheck.Sinks.Null;
using Gvx.Sentry.Seccheck.Sinks.Remote;
using NetSocket = System.Net.Sockets.Socket;
using Sc = Gvx.Sentry.Seccheck.Seccheck;
using ScState = Gvx.Sentry.Seccheck.State;

namespace Gvx.Benchmarks;

/// <summary>An endpoint over a connected socket whose peer never reads.</summary>
internal sealed class FullSocketEndpoint : ISinkEndpoint
{
    private readonly string _dir = Directory.CreateTempSubdirectory("seccheck-bench").FullName;
    private readonly NetSocket _listener;
    private readonly NetSocket _client;
    private readonly NetSocket _peer;

    public FullSocketEndpoint()
    {
        string path = Path.Combine(_dir, "s");
        _listener = new NetSocket(AddressFamily.Unix, SocketType.Seqpacket, ProtocolType.Unspecified);
        _listener.Bind(new UnixDomainSocketEndPoint(path));
        _listener.Listen(1);
        _client = new NetSocket(AddressFamily.Unix, SocketType.Seqpacket, ProtocolType.Unspecified);
        _client.Connect(new UnixDomainSocketEndPoint(path));
        _peer = _listener.Accept();
        _client.Blocking = false;
        byte[] one = [0];
        while (true)
        {
            _client.Send(one, SocketFlags.None, out SocketError err);
            if (err != SocketError.Success)
            {
                break;
            }
        }
    }

    public Gvx.Errors.Errno Send(ReadOnlySpan<byte> message)
    {
        _client.Send(message, SocketFlags.None, out SocketError err);
        return UnixSeqpacketEndpoint.ToErrno(err);
    }

    public void Dispose()
    {
        _client.Dispose();
        _peer.Dispose();
        _listener.Dispose();
        Directory.Delete(_dir, true);
    }
}

[Config(typeof(PortConfig))]
public class SeccheckBench
{
    private ScState _state = null!;
    private ISink _remote = null!;
    private FullSocketEndpoint _endpoint = null!;
    private CloneInfo _clone = null!;
    private Open _open = null!;

    /// <summary>seccheckBenchState in the Go benchmark.</summary>
    internal static ScState State()
    {
        var s = new ScState();
        s.AppendSink(new NullSink(),
        [
            new PointReq(Point.Execve, default),
            new PointReq(Point.Clone, default),
            new PointReq(Sc.GetPointForSyscall(SyscallType.Enter, 257), default),
            new PointReq(Sc.GetPointForSyscall(SyscallType.RawEnter, 0), default),
        ]);
        return s;
    }

    [GlobalSetup]
    public void Setup()
    {
        _state = State();
        _endpoint = new FullSocketEndpoint();
        if (RemoteSink.Create([], _endpoint, out ISink? sink) is not null)
        {
            throw new InvalidOperationException("remote sink");
        }
        _remote = sink!;
        _clone = new CloneInfo
        {
            ContextData = new ContextData { TimeNs = 1700000000123456789, ThreadId = 42, ThreadGroupId = 40, ContainerId = "abcdef0123456789", Cwd = "/home/user", ProcessName = "bash" },
            CreatedThreadId = 43,
            CreatedThreadGroupId = 40,
            CreatedThreadStartTimeNs = 1700000000223456789,
        };
        _open = new Open
        {
            ContextData = new ContextData { TimeNs = 1700000000123456789, ThreadId = 42 },
            Sysno = 257, Fd = -100, FdPath = "/proc/self/fd", Pathname = "/etc/ld.so.cache", Flags = 0x80000, Mode = 0,
        };
    }

    [GlobalCleanup]
    public void Cleanup() => _remote.Stop();

    [Benchmark(Description = "SeccheckEnabled")]
    public int Enabled()
    {
        ScState state = _state;
        int n = 0;
        for (ulong p = 0; p < 64; p++)
        {
            if (state.Enabled((Point)p))
            {
                n++;
            }
        }
        return n;
    }

    [Benchmark(Description = "SeccheckSyscallEnabled")]
    public int SyscallEnabled()
    {
        ScState state = _state;
        int n = 0;
        for (ulong sysno = 0; sysno < 64; sysno++)
        {
            if (state.SyscallEnabled(SyscallType.Enter, sysno))
            {
                n++;
            }
        }
        if (state.SyscallEnabled(SyscallType.Enter, 5000))
        {
            n++;
        }
        return n;
    }

    [Benchmark(Description = "SeccheckRemoteClone")]
    public void RemoteClone() => _remote.Clone(null, default, _clone);

    [Benchmark(Description = "SeccheckRemoteOpen")]
    public void RemoteOpen() => _remote.Syscall(null, default, null, MessageType.MessageSyscallOpen, _open);
}
