// Port of runsc/console/console.go and runsc/console/pty_linux.go: creates a
// pty and sends its master end over a Unix socket (the OCI console socket).

using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Microsoft.Win32.SafeHandles;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Console;

/// <summary>Console helpers (Go: package console).</summary>
public static class Console
{
    /// <summary>
    /// Creates a pty, sends its master end to the Unix socket at
    /// socketPath, and returns the replica end. The master is closed here.
    /// </summary>
    public static FileStream NewWithSocket(string socketPath)
    {
        (int master, int replica, string name) = OpenPtyNamed();
        try
        {
            int sock;
            int r = UnixSocket.Socket(packet: false, out sock);
            if (r != 0)
            {
                throw new RunscException($"dialing socket {GoText.Quote(socketPath)}: dial unix {socketPath}: socket: {((Errno)r).HostMessage()}");
            }
            try
            {
                r = UnixSocket.Connect(sock, socketPath);
                if (r != 0)
                {
                    throw new RunscException($"dialing socket {GoText.Quote(socketPath)}: dial unix {socketPath}: connect: {((Errno)r).HostMessage()}");
                }
                byte[] msg = UnixSocket.UnixRights([master]);
                r = UnixSocket.SendMsg(sock, "pty-master"u8, msg, out _);
                if (r != 0)
                {
                    throw new RunscException($"sending console over unix socket {GoText.Quote(socketPath)}: {((Errno)r).HostMessage()}");
                }
            }
            finally
            {
                UnixSocket.Close(sock);
            }
        }
        catch
        {
            Posix.Close(replica);
            throw;
        }
        finally
        {
            Posix.Close(master);
        }
        return new GoFile(replica, name);
    }

    /// <summary>Opens a new pty pair (Go: github.com/creack/pty.Open). Returns the master and replica.</summary>
    public static (int Master, int Replica) OpenPty()
    {
        (int m, int r, _) = OpenPtyNamed();
        return (m, r);
    }

    private static (int Master, int Replica, string Name) OpenPtyNamed()
    {
        int master = GoOs.Open("/dev/ptmx", LinuxAbi.O_RDWR, 0);
        try
        {
            Span<byte> n = stackalloc byte[4];
            int r = Posix.Ioctl(master, LinuxAbi.TIOCGPTN, n);
            if (r < 0)
            {
                throw new RunscException($"opening pty: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            uint ptn = BitConverter.ToUInt32(n);
            Span<byte> zero = stackalloc byte[4];
            zero.Clear();
            r = Posix.Ioctl(master, LinuxAbi.TIOCSPTLCK, zero);
            if (r < 0)
            {
                throw new RunscException($"opening pty: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            string name = "/dev/pts/" + ptn.ToString(CultureInfo.InvariantCulture);
            int replica = GoOs.Open(name, LinuxAbi.O_RDWR | LinuxAbi.O_NOCTTY, 0);
            return (master, replica, name);
        }
        catch
        {
            Posix.Close(master);
            throw;
        }
    }

    /// <summary>Reports whether stdin, stdout, and stderr are all terminals.</summary>
    public static bool StdioIsPty()
    {
        Span<byte> termios = stackalloc byte[64];
        for (int fd = 0; fd < 3; fd++)
        {
            if (Posix.Ioctl(fd, LinuxAbi.TCGETS, termios) < 0)
            {
                return false;
            }
        }
        return true;
    }
}
