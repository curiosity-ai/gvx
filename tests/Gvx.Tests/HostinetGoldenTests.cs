// Replays oracle/golden_hostinet.go (tests/golden/hostinet/sockopt.txt): the
// real GetSockOpt and SetSockOpt of pkg/sentry/socket/hostinet on sockets
// whose descriptor is /dev/null (options that pass the checks fail on the
// host with ENOTSOCK) or absent, and isOversizedPing.

using System.Buffers.Binary;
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
}
