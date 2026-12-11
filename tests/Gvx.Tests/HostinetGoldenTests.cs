// Replays oracle/golden_hostinet.go (tests/golden/hostinet/sockopt.txt): the
// real GetSockOpt and SetSockOpt of pkg/sentry/socket/hostinet on sockets
// whose descriptor is /dev/null (options that pass the checks fail on the
// host with ENOTSOCK) or absent, and isOversizedPing. parse.txt pins the
// parsers of the host Stack (readTCPBufferSizeFile, readPortRangeFile,
// Statistics, extractRoutes) and parseUnixControlMessages.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Marshalling;
using Gvx.Sentry.Inet;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Socket.Hostinet;

namespace Gvx.Tests;

public sealed class HostinetGoldenTests
{
    private static string ErrText(Syserr.Error? e) => e is null ? "0" : $"-{(int)e.ToLinux()}";

    // GetSockOpt after the checks: the host call on fd, or ECONNRESET for
    // SO_ERROR of a closed socket.
    private static string Get(int fd, long level, long name, long optLen)
    {
        Syserr.Error? e = Hostinet.CheckGetSockOpt(level, name, optLen, fd >= 0, out int bufLen, out int outLen, out bool reset);
        if (e is not null)
        {
            return ErrText(e);
        }
        if (reset)
        {
            Span<byte> v = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(v, (int)Errno.ECONNRESET);
            return "ok " + Convert.ToHexStringLower(v);
        }
        byte[] buf = new byte[bufLen];
        int r = Posix.Getsockopt(fd, (int)level, (int)name, buf, out int got);
        if (r < 0)
        {
            return $"{r}";
        }
        return "ok " + Convert.ToHexStringLower(buf.AsSpan(0, Math.Min(got, outLen)));
    }

    private static string Set(int fd, long level, long name, int optLen)
    {
        Syserr.Error? e = Hostinet.CheckSetSockOpt(level, name, optLen, fd >= 0, hasNetAdmin: false, out bool pass, out int len);
        if (e is not null || !pass)
        {
            return ErrText(e);
        }
        int r = Posix.Setsockopt(fd, (int)level, (int)name, new byte[len]);
        return r < 0 ? $"{r}" : "0";
    }

    [Fact]
    public void SockOptMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string[] golden = Golden.Lines("hostinet", "sockopt.txt");
        Assert.True(golden.Length > 2000);
        int nul = Posix.Open("/dev/null\0"u8, 0x2 | 0x80000 /* O_RDWR|O_CLOEXEC */, 0);
        Assert.True(nul >= 0);
        try
        {
            foreach (string line in golden)
            {
                string[] f = line.Split(' ');
                string got;
                switch (f[0])
                {
                    case "get":
                    case "set":
                    {
                        long level = long.Parse(f[1]);
                        long name = long.Parse(f[2]);
                        long len = long.Parse(f[3]);
                        int fd = f[4] == "true" ? nul : -1;
                        string res = f[0] == "get" ? Get(fd, level, name, len) : Set(fd, level, name, (int)len);
                        got = $"{f[0]} {f[1]} {f[2]} {f[3]} {f[4]} {res}";
                        break;
                    }
                    case "ping":
                    {
                        bool b = Hostinet.IsOversizedPing(long.Parse(f[1]), long.Parse(f[2]), long.Parse(f[3]), long.Parse(f[4]));
                        got = $"ping {f[1]} {f[2]} {f[3]} {f[4]} {(b ? "true" : "false")}";
                        break;
                    }
                    default:
                        throw new InvalidOperationException(line);
                }
                Assert.Equal(line, got);
            }
        }
        finally
        {
            Posix.Close(nul);
        }
    }

    [Fact]
    public void LookupAllocatesNothing()
    {
        Hostinet.LookupSockOpt(Linux.SOL_SOCKET, Linux.SO_ERROR, out _);
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                Hostinet.CheckGetSockOpt(Linux.SOL_SOCKET, Linux.SO_ERROR, 4, true, out _, out _, out _);
                Hostinet.CheckSetSockOpt(Linux.SOL_IP, Linux.IP_TOS, 4, true, false, out _, out _);
            }
        });
        Assert.Equal(0, bytes);
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static string Hex(IMarshallable m)
    {
        var b = new byte[m.SizeBytes()];
        m.MarshalBytes(b);
        return Hex(b);
    }

    private static string List(ReadOnlySpan<ulong> v)
    {
        var parts = new string[v.Length];
        for (int i = 0; i < v.Length; i++)
        {
            parts[i] = v[i].ToString(CultureInfo.InvariantCulture);
        }
        return "[" + string.Join(' ', parts) + "]";
    }

    private static string Stat(string kind, string arg, string devFile, string snmpFile)
    {
        bool dev = kind == "dev";
        using var fh = File.OpenHandle(dev ? devFile : snmpFile);
        string raw = Stack.GetLine(fh, arg, !dev);
        string? err;
        string ok;
        switch (kind)
        {
            case "dev":
                {
                    var v = new StatDev();
                    err = Stack.StatisticsError(v, raw, false);
                    ok = List(v);
                    break;
                }
            case "ip":
                {
                    var v = new StatSNMPIP();
                    err = Stack.StatisticsError(v, raw, false);
                    ok = List(v);
                    break;
                }
            case "icmp":
                {
                    var v = new StatSNMPICMP();
                    err = Stack.StatisticsError(v, raw, false);
                    ok = List(v);
                    break;
                }
            case "tcp":
                {
                    var v = new StatSNMPTCP();
                    err = Stack.StatisticsError(v, raw, true);
                    ok = List(v);
                    break;
                }
            case "udp":
                {
                    var v = new StatSNMPUDP();
                    err = Stack.StatisticsError(v, raw, false);
                    ok = List(v);
                    break;
                }
            default:
                {
                    var v = new StatSNMPUDPLite();
                    err = Stack.StatisticsError(v, raw, false);
                    ok = List(v);
                    break;
                }
        }
        return err is null ? "ok " + ok : "err " + err;
    }

    [Fact]
    public void ParsersMatchGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string[] golden = Golden.Lines("hostinet", "parse.txt");
        string dir = Directory.CreateTempSubdirectory("sock-hostinet-").FullName;
        try
        {
            string file = Path.Combine(dir, "f");
            string devFile = Path.Combine(dir, "dev"), snmpFile = Path.Combine(dir, "snmp");
            var got = new List<string>();
            foreach (string line in golden)
            {
                string[] f = line.Split(' ');
                switch (f[0])
                {
                    case "tcpbuf":
                        {
                            File.WriteAllBytes(file, Convert.FromHexString(f[1]));
                            string? err = Stack.ReadTCPBufferSizeFile(file, out TCPBufferSize v);
                            got.Add(err is null ? $"tcpbuf {f[1]} ok {v.Min} {v.Default} {v.Max}" : $"tcpbuf {f[1]} err {err.Replace(file, "FILE", StringComparison.Ordinal)}");
                            break;
                        }
                    case "ports" when f[1] == "missing":
                        {
                            string? err = Stack.ReadPortRangeFile(Path.Combine(dir, "missing"), out _);
                            got.Add($"ports missing err {err!.Replace(dir, "DIR", StringComparison.Ordinal)}");
                            break;
                        }
                    case "ports":
                        {
                            File.WriteAllBytes(file, Convert.FromHexString(f[1]));
                            string? err = Stack.ReadPortRangeFile(file, out var v);
                            got.Add(err is null ? $"ports {f[1]} ok {v.Start} {v.End}" : $"ports {f[1]} err {err.Replace(file, "FILE", StringComparison.Ordinal)}");
                            break;
                        }
                    case "statfile":
                        File.WriteAllBytes(f[1] == "dev" ? devFile : snmpFile, Convert.FromHexString(f[2]));
                        got.Add(line);
                        break;
                    case "stat":
                        got.Add($"stat {f[1]} {f[2]} {Stat(f[1], f[2], devFile, snmpFile)}");
                        break;
                    case "routes":
                        Routes(f[1], got);
                        break;
                    case "route":
                        // Printed by the routes line before it.
                        break;
                    case "cmsg":
                        got.Add(Cmsg(f[1]));
                        break;
                    default:
                        throw new InvalidOperationException(line);
                }
            }
            Assert.Equal(golden, got);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void Routes(string hex, List<string> got)
    {
        string line = "routes " + hex;
        if (HostNetlink.ParseNetlinkMessage(Convert.FromHexString(hex), out List<NetlinkMessage> msgs) is var perr && perr != Errno.NOERRNO)
        {
            got.Add($"{line} perr {perr.Message()}");
            return;
        }
        Route[]? routes = HostNetlink.ExtractRoutes(msgs, out string? err);
        if (routes is null)
        {
            got.Add($"{line} err {err}");
            return;
        }
        got.Add($"{line} ok {routes.Length}");
        foreach (Route r in routes)
        {
            got.Add($"route {r.Family} {r.DstLen} {r.SrcLen} {r.TOS} {r.Table} {r.Protocol} {r.Scope} {r.Type} 0x{r.Flags:x} dst={Hex(r.DstAddr)} src={Hex(r.SrcAddr)} gw={Hex(r.GatewayAddr)} oif={r.OutputInterface}");
        }
    }

    private static string Cmsg(string hex)
    {
        if (!Hostinet.ParseControlMessages(Convert.FromHexString(hex), out Sentry.Socket.IPControlMessages c))
        {
            return $"cmsg {hex} err {(int)Errno.EINVAL}";
        }
        var o = new List<string>();
        if (c.HasTimestamp)
        {
            o.Add($"ts={(c.Timestamp - DateTime.UnixEpoch).Ticks * 100}");
        }
        if (c.HasInq)
        {
            o.Add($"inq={c.Inq}");
        }
        if (c.HasTOS)
        {
            o.Add($"tos={c.TOS}");
        }
        if (c.HasTTL)
        {
            o.Add($"ttl={c.TTL}");
        }
        if (c.HasHopLimit)
        {
            o.Add($"hop={c.HopLimit}");
        }
        if (c.HasTClass)
        {
            o.Add($"tclass={c.TClass}");
        }
        if (c.HasIPPacketInfo)
        {
            o.Add($"pktinfo={Hex(Marshaller.Marshal(c.PacketInfo))}");
        }
        if (c.HasIPv6PacketInfo)
        {
            o.Add($"pktinfo6={Hex(Marshaller.Marshal(c.IPv6PacketInfo))}");
        }
        if (c.OriginalDstAddress is { } a)
        {
            o.Add($"origdst={Hex(a)}");
        }
        if (c.SockErr is { } e)
        {
            o.Add($"sockerr={Hex(e)}");
        }
        return $"cmsg {hex} ok {string.Join(' ', o)}";
    }
}
