using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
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
        if (c.Credentials is Creds cr)
        {
            parts.Add($"creds{cr.Id}");
        }
        return parts.Count == 0 ? "-" : string.Join('+', parts);
    }

    private sealed class Script
    {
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
}
