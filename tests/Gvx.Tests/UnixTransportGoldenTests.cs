using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.UniqueId;
using Gvx.Tcpip;
using Address = Gvx.Sentry.Socket.Unix.Transport.Address;
using IEndpoint = Gvx.Sentry.Socket.Unix.Transport.IEndpoint;
using Gvx.Waiter;
using SysErr = Gvx.Syserr.Error;
using TcpipError = Gvx.Tcpip.Error;

namespace Gvx.Tests;

/// <summary>Differential tests for pkg/sentry/socket/unix/transport (oracle/golden_unixtransport.go).</summary>
public class UnixTransportGoldenTests
{
    private sealed class Ids : IProvider
    {
        private ulong _next;

        public ulong UniqueID() => ++_next;
    }

    private sealed class Rights(int id, List<string> log) : IRightsControlMessage
    {
        public int Id => id;

        public IRightsControlMessage Clone()
        {
            log.Add($"clone{id}");
            return new Rights(id, log);
        }

        public IRightsControlMessage TransferRights()
        {
            log.Add($"transfer{id}");
            return new Rights(id, log);
        }

        public void Release(IContext ctx) => log.Add($"release{id}");
    }

    private sealed class Creds(int id) : ICredentialsControlMessage
    {
        public int Id => id;

        public bool Equals(ICredentialsControlMessage other) => other is Creds c && c.Id == id;
    }

    private static string I(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Err(SysErr? e) => e is null ? "ok" : $"{e.Message}({I((long)e.ToLinux())})";

    private static string TErr(TcpipError? e) => e is null ? "ok" : e.ToString();

    private static byte[] Data(string s)
    {
        if (s == "-")
        {
            return [];
        }
        int i = s.LastIndexOf('*');
        if (i > 0)
        {
            int n = int.Parse(s[(i + 1)..], CultureInfo.InvariantCulture);
            return Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(s[..i], n)));
        }
        return Encoding.UTF8.GetBytes(s);
    }

    private static string Summary(byte[] b)
    {
        if (b.Length <= 40)
        {
            return GoText.Quote(b);
        }
        long sum = 0;
        foreach (byte c in b)
        {
            sum = unchecked((sum * 31) + c);
        }
        return $"len{I(b.Length)}/sum{I(sum & 0xffffffff)}";
    }

    private static string Control(ControlMessages c)
    {
        var parts = new List<string>();
        if (c.Rights is Rights r)
        {
            parts.Add($"rights{r.Id}");
        }
        if (c.Rights is SCMRights hr)
        {
            parts.Add($"hostrights{I(hr.FDs?.Length ?? 0)}");
        }
        if (c.Credentials is Creds cr)
        {
            parts.Add($"creds{cr.Id}");
        }
        return parts.Count == 0 ? "-" : string.Join('+', parts);
    }

    // A host bound socket whose Accept hands out queued host sockets. Its
    // notification fd is a pipe holding one byte while a connection is queued.
    private sealed class BoundFD(string name, List<string> log, int notifyR, int notifyW) : IBoundSocketFD
    {
        public readonly List<int> Pending = [];

        public int NotifyW => notifyW;

        public void Close(IContext ctx)
        {
            log.Add("bsclose-" + name);
            foreach (int fd in Pending)
            {
                Interop.Posix.Close(fd);
            }
            Pending.Clear();
            Interop.Posix.Close(notifyR);
            Interop.Posix.Close(notifyW);
        }

        public int NotificationFD() => notifyR;

        public Errno Listen(IContext ctx, int backlog)
        {
            log.Add($"bslisten-{name}-{I(backlog)}");
            return Errno.NOERRNO;
        }

        public Errno Accept(IContext ctx, out int fd)
        {
            if (Pending.Count == 0)
            {
                fd = -1;
                return Errno.EWOULDBLOCK;
            }
            fd = Pending[0];
            Pending.RemoveAt(0);
            if (Pending.Count == 0)
            {
                Span<byte> one = stackalloc byte[1];
                Interop.Posix.Read(notifyR, one);
            }
            return Errno.NOERRNO;
        }
    }

    private static (int Fd, int Peer) HostPair(int stype)
    {
        const int SOCK_CLOEXEC = 0x80000;
        Assert.Equal(0, Interop.Posix.Socketpair(1, stype | SOCK_CLOEXEC, 0, out int a, out int b));
        Interop.UnixSocket.SetNonblock(b);
        return (a, b);
    }

    private static string ErrnoStr(long r) => r < 0 ? $"errno={I(-r)}" : "ok";

    private sealed class Script
    {
        public readonly Dictionary<string, int> Raw = [];
        public readonly Dictionary<string, BoundFD> Bsfd = [];

        public readonly IContext Ctx = Context.Background();
        public readonly Ids Ids = new();
        public readonly Dictionary<string, IEndpoint> Eps = [];
        public readonly List<string> Log = [];

        private IBoundEndpoint? Bound(string? name) => string.IsNullOrEmpty(name) ? null : (IBoundEndpoint)Eps[name];

        public string Run(string cmd)
        {
            string[] f = cmd.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var kv = new Dictionary<string, string>();
            foreach (string a in f.Skip(1))
            {
                int eq = a.IndexOf('=');
                if (eq >= 0)
                {
                    kv[a[..eq]] = a[(eq + 1)..];
                }
            }
            int Atoi(string? s) => string.IsNullOrEmpty(s) ? 0 : int.Parse(s, CultureInfo.InvariantCulture);
            switch (f[0])
            {
                case "pair":
                {
                    (IEndpoint a, IEndpoint b) = Transport.NewPair(Ctx, new SockType(Atoi(f[3])), Ids);
                    Eps[f[1]] = a;
                    Eps[f[2]] = b;
                    return "ok";
                }
                case "connless":
                    Eps[f[1]] = Transport.NewConnectionless(Ctx);
                    return "ok";
                case "conn":
                    Eps[f[1]] = Transport.NewConnectioned(Ctx, new SockType(Atoi(f[2])), Ids);
                    return "ok";
                case "bind":
                    return Err(Eps[f[1]].Bind(new Address(ByteString.FromString(f[2] == "-" ? "" : f[2]))));
                case "listen":
                    return Err(Eps[f[1]].Listen(Ctx, Atoi(f[2])));
                case "connect":
                    return Err(Eps[f[1]].Connect(Ctx, Bound(f[2])!));
                case "accept":
                {
                    var addr = new StrongBox<Address>();
                    if (Eps[f[1]].Accept(Ctx, addr, out IEndpoint? ne) is { } err)
                    {
                        return Err(err);
                    }
                    Eps[f[2]] = ne!;
                    return "ok " + GoText.Quote(addr.Value.Addr.Span);
                }
                case "send":
                {
                    var c = default(ControlMessages);
                    if (kv.TryGetValue("rights", out string? rv))
                    {
                        c.Rights = new Rights(Atoi(rv), Log);
                    }
                    if (kv.TryGetValue("creds", out string? cv))
                    {
                        c.Credentials = new Creds(Atoi(cv));
                    }
                    ReadOnlyMemory<byte>[] data = [.. f[2].Split(',').Select(d => new ReadOnlyMemory<byte>(Data(d)))];
                    SysErr? err = Eps[f[1]].SendMsg(Ctx, data, c, Bound(kv.GetValueOrDefault("to")), out long n, out Action? notify);
                    return $"{I(n)} notify={B(notify is not null)} {Err(err)}";
                }
                case "recv":
                {
                    byte[][] bufs = [.. f[2].Split(',').Select(d => new byte[Atoi(d)])];
                    Memory<byte>[] data = [.. bufs.Select(b => new Memory<byte>(b))];
                    var args = new RecvArgs { Creds = kv.GetValueOrDefault("creds") == "1", NumRights = Atoi(kv.GetValueOrDefault("rights")), Peek = kv.GetValueOrDefault("peek") == "1" };
                    if (Eps[f[1]].RecvMsg(Ctx, data, args, out RecvOutput o, out Action? notify) is { } err)
                    {
                        return Err(err);
                    }
                    var got = new List<byte>();
                    long left = o.RecvLen;
                    foreach (byte[] b in bufs)
                    {
                        long n = Math.Min(b.Length, left);
                        got.AddRange(b.AsSpan(0, (int)n));
                        left -= n;
                    }
                    string unused = string.Join(',', (o.UnusedRights ?? []).Select(r => $"rights{((Rights)r).Id}"));
                    return $"recv={I(o.RecvLen)} msg={I(o.MsgLen)} src={GoText.Quote(o.Source.Addr.Span)} data={Summary([.. got])} ctl={Control(o.Control)} trunc={B(o.ControlTrunc)} unused={unused} notify={B(notify is not null)}";
                }
                case "shutdown":
                {
                    ShutdownFlags fl = 0;
                    if (f[2].Contains('r'))
                    {
                        fl |= ShutdownFlags.ShutdownRead;
                    }
                    if (f[2].Contains('w'))
                    {
                        fl |= ShutdownFlags.ShutdownWrite;
                    }
                    return Err(Eps[f[1]].Shutdown(fl));
                }
                case "ready":
                    return "0x" + ((ulong)Eps[f[1]].Readiness((EventMask)0xffffffff)).ToString("x", CultureInfo.InvariantCulture);
                case "state":
                    return I(Eps[f[1]].State());
                case "qsize":
                {
                    TcpipError? rerr = Eps[f[1]].GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long r);
                    TcpipError? werr = Eps[f[1]].GetSockOptInt(SockOptInt.SendQueueSizeOption, out long w);
                    return $"recv={I(r)} {TErr(rerr)} send={I(w)} {TErr(werr)}";
                }
                case "sndbuf":
                {
                    SocketOptions ops = Eps[f[1]].SocketOptions();
                    ops.SetSendBufferSize(Atoi(f[2]), notify: true);
                    return $"snd={I(ops.GetSendBufferSize())} rcv={I(ops.GetReceiveBufferSize())}";
                }
                case "passcred":
                    Eps[f[1]].SocketOptions().SetPassCred(f[2] == "1");
                    return "ok";
                case "creds":
                    return $"passcred={B(Eps[f[1]].Passcred())} connected={B(Eps[f[1]].ConnectedPasscred())}";
                case "addr":
                {
                    TcpipError? lerr = Eps[f[1]].GetLocalAddress(out Address l);
                    TcpipError? rerr = Eps[f[1]].GetRemoteAddress(out Address r);
                    return $"local={GoText.Quote(l.Addr.Span)} {TErr(lerr)} remote={GoText.Quote(r.Addr.Span)} {TErr(rerr)}";
                }
                case "lasterr":
                    return TErr(Eps[f[1]].LastError());
                case "close":
                    Eps[f[1]].Close(Ctx);
                    return "ok";
                case "hostpair":
                {
                    int st = Atoi(f[3]);
                    (int fd, int peer) = HostPair(st);
                    var q = new Queue();
                    if (SCMSender.NewSCMSender(fd, q, ByteString.FromString("/host/" + f[1]), out SCMSender? scme) is { } serr)
                    {
                        return Err(serr);
                    }
                    scme!.Init();
                    Eps[f[1]] = Transport.NewExternal(new SockType(st), Ids, q, scme, scme);
                    Raw[f[2]] = peer;
                    return "ok";
                }
                case "hostwrite":
                {
                    long n = Interop.Posix.Write(Raw[f[1]], Data(f[2]));
                    return n < 0 ? ErrnoStr(n) : I(n);
                }
                case "hostread":
                {
                    byte[] b = new byte[Atoi(f[2])];
                    long n = Interop.Posix.Read(Raw[f[1]], b);
                    return n < 0 ? ErrnoStr(n) : $"{I(n)} {Summary(b[..(int)n])}";
                }
                case "hostsendfd":
                {
                    var fds = new List<int>();
                    for (int i = 0; i < Atoi(f[3]); i++)
                    {
                        Assert.True(Interop.Posix.Pipe2(0x80000, out int r, out int w) >= 0);
                        Interop.Posix.Close(w);
                        fds.Add(r);
                    }
                    int e = Interop.UnixSocket.SendMsg(Raw[f[1]], Data(f[2]), Interop.UnixSocket.UnixRights([.. fds]), out _);
                    foreach (int fd in fds)
                    {
                        Interop.Posix.Close(fd);
                    }
                    return ErrnoStr(-e);
                }
                case "hostclose":
                    return ErrnoStr(Interop.Posix.Close(Raw[f[1]]));
                case "hostbound":
                {
                    Assert.True(Interop.Posix.Pipe2(0x80000 | 0x800, out int r, out int w) >= 0);
                    var b = new BoundFD(f[1], Log, r, w);
                    Errno err = ((IHostBoundEndpoint)Eps[f[1]]).SetBoundSocketFD(Ctx, b);
                    if (err == Errno.NOERRNO)
                    {
                        Bsfd[f[1]] = b;
                    }
                    return ErrnoStr(-(long)err);
                }
                case "hostpending":
                {
                    (int fd, int peer) = HostPair(Atoi(f[3]));
                    BoundFD b = Bsfd[f[1]];
                    if (b.Pending.Count == 0)
                    {
                        Interop.Posix.Write(b.NotifyW, [1]);
                    }
                    b.Pending.Add(fd);
                    Raw[f[2]] = peer;
                    return "ok";
                }
                case "log":
                {
                    string s = string.Join(',', Log);
                    Log.Clear();
                    return s.Length == 0 ? "-" : s;
                }
                default:
                    throw new InvalidOperationException(cmd);
            }
        }
    }

    [Fact]
    public void ScriptsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "host Unix socket pairs use Linux SOCK_SEQPACKET, SOCK_CLOEXEC, and credentials");
        Script? s = null;
        int n = 0;
        foreach (string line in Golden.Lines("unixtransport", "scripts.txt"))
        {
            if (line.StartsWith("script ", StringComparison.Ordinal))
            {
                s = new Script();
                continue;
            }
            if (line.StartsWith("endpoints ", StringComparison.Ordinal))
            {
                Assert.Equal(line["endpoints ".Length..], string.Join(',', s!.Eps.Keys.Order(StringComparer.Ordinal)));
                continue;
            }
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string got = s!.Run(line[..arrow]);
            Assert.True(line[(arrow + 4)..] == got, $"{line}\n  got: {got}");
            n++;
        }
        Assert.True(n > 200);
    }

    [Fact]
    public void SendAndReceiveDoNotAllocateBeyondTheMessage()
    {
        IContext ctx = Context.Background();
        (IEndpoint a, IEndpoint b) = Transport.NewPair(ctx, new SockType(Linux.SOCK_SEQPACKET), new Ids());
        ReadOnlyMemory<byte>[] send = [new byte[64]];
        Memory<byte>[] recv = [new byte[64]];
        for (int i = 0; i < 100; i++)
        {
            a.SendMsg(ctx, send, default, null, out _, out _);
            b.RecvMsg(ctx, recv, default, out _, out _);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            a.SendMsg(ctx, send, default, null, out _, out _);
            b.RecvMsg(ctx, recv, default, out _, out _);
        }
        long perOp = (GC.GetAllocatedBytesForCurrentThread() - before) / 1000;
        // Go allocates the message and its data too; the port must not add more.
        Assert.True(perOp <= 64 + 160, $"{perOp} bytes per op");
    }

    [Fact]
    public void HostSenderPassesSentryCredentials()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "host Unix socket pairs use Linux SOCK_SEQPACKET, SOCK_CLOEXEC, and credentials");
        IContext ctx = Context.Background();
        (int fd, int peer) = HostPair((int)Linux.SOCK_STREAM);
        var q = new Queue();
        Assert.Null(SCMSender.NewSCMSender(fd, q, ByteString.FromString("/c"), out SCMSender? scme));
        scme!.Init();
        IEndpoint ep = Transport.NewExternal(new SockType(Linux.SOCK_STREAM), new Ids(), q, scme, scme);
        Assert.Equal(Errno.NOERRNO, Gvx.Fsutil.Fsutil.Fstat(fd, out Gvx.Fsutil.Stat st));
        SysErr? err = ep.SendMsg(ctx, [new byte[] { 7 }], new ControlMessages { Credentials = new Creds(1) }, null, out long n, out _);
        if (st.Uid == 0 || st.Gid == 0)
        {
            // Go's fdWriteVec refuses root credentials with EINVAL.
            Assert.NotNull(err);
            Assert.Equal(Errno.EINVAL, err!.ToLinux());
        }
        else
        {
            Assert.Null(err);
            Assert.Equal(1, n);
        }
        ep.Close(ctx);
        Interop.Posix.Close(peer);
    }
}
