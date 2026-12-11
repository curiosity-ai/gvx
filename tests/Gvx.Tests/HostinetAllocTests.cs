// Allocation tests of the hot paths of pkg/sentry/socket/hostinet: sendto,
// recvfrom, sendmsg, recvmsg, write, and read on UDP sockets over the host's
// loopback, through the syscall handlers.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Socket.Hostinet;
using HostinetStack = Gvx.Sentry.Socket.Hostinet.Stack;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallsLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Tests;

public sealed class HostinetAllocTests
{
    private static SyscallArguments Args(params ulong[] vals)
    {
        var a = default(SyscallArguments);
        for (int i = 0; i < vals.Length; i++)
        {
            a[i] = new SyscallArgument(vals[i]);
        }
        return a;
    }

    // Two UDP sockets on 127.0.0.1, each connected to the other (the twin of
    // HostinetBench.Pair).
    private static (ulong A, ulong B) Pair(KTask t, ulong addr)
    {
        ulong lenAddr = addr + 64;
        var fds = new ulong[2];
        var names = new byte[2][];
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal(Errno.NOERRNO, SyscallsLinux.Socket(t, 41, Args((ulong)Linux.AF_INET, (ulong)Linux.SOCK_DGRAM, 0), out ulong fd, out _));
            fds[i] = fd;
            t.CopyOutBytes(new Addr(addr), [2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], out _);
            Assert.Equal(Errno.NOERRNO, SyscallsLinux.Bind(t, 49, Args(fd, addr, 16), out _, out _));
            t.CopyOutBytes(new Addr(lenAddr), [16, 0, 0, 0], out _);
            Assert.Equal(Errno.NOERRNO, SyscallsLinux.GetSockName(t, 51, Args(fd, addr, lenAddr), out _, out _));
            names[i] = new byte[16];
            t.CopyInBytes(new Addr(addr), names[i], out _);
        }
        for (int i = 0; i < 2; i++)
        {
            t.CopyOutBytes(new Addr(addr), names[1 - i], out _);
            Assert.Equal(Errno.NOERRNO, SyscallsLinux.Connect(t, 42, Args(fds[i], addr, 16), out _, out _));
        }
        return (fds[0], fds[1]);
    }

    [Fact]
    public void SendRecvDoNotAllocate()
    {
        if (!OperatingSystem.IsLinux() || System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture != System.Runtime.InteropServices.Architecture.X64)
        {
            return;
        }
        Hostinet.Register();
        HostinetStack stack = HostinetStack.NewStack();
        Assert.Equal(Errno.NOERRNO, stack.Configure(false));
        var f = new SyscallsTestFixture { NetStack = stack };
        f.Init();
        try
        {
            long sendRecv = -1, msg = -1, rw = -1;
            bool ok = true;
            f.Run(1, t =>
            {
                const ulong scratch = SyscallsTestFixture.ScratchAddr;
                var (a, b) = Pair(t, scratch + 12 * 4096);
                ulong buf = scratch + 4 * 4096;
                var send = Args(a, buf, 64, 0, 0, 0);
                var recv = Args(b, buf + 4096, 64, (ulong)Linux.MSG_DONTWAIT, 0, 0);
                sendRecv = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        ok &= SyscallsLinux.SendTo(t, 44, send, out ulong n, out _) == Errno.NOERRNO && n == 64;
                        ok &= SyscallsLinux.RecvFrom(t, 45, recv, out n, out _) == Errno.NOERRNO && n == 64;
                    }
                });
                // sendmsg and recvmsg with one iovec each. Several iovecs
                // allocate their address ranges in the syscall layer, as in Go.
                ulong iov = scratch + 6 * 4096, hdr = scratch + 7 * 4096;
                t.CopyOutBytes(new Addr(iov), Le(buf, 64), out _);
                t.CopyOutBytes(new Addr(iov + 64), Le(buf + 4096, 80), out _);
                t.CopyOutBytes(new Addr(hdr), Le(0, 0, iov, 1, 0, 0, 0), out _);
                t.CopyOutBytes(new Addr(hdr + 64), Le(0, 0, iov + 64, 1, 0, 0, 0), out _);
                var sm = Args(a, hdr, 0);
                var rm = Args(b, hdr + 64, (ulong)Linux.MSG_DONTWAIT);
                msg = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        ok &= SyscallsLinux.SendMsg(t, 46, sm, out ulong n, out _) == Errno.NOERRNO && n == 64;
                        ok &= SyscallsLinux.RecvMsg(t, 47, rm, out n, out _) == Errno.NOERRNO && n == 64;
                    }
                });
                var w = Args(a, buf, 64);
                var r = Args(b, buf + 4096, 64);
                rw = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        ok &= SyscallsLinux.Write(t, 1, w, out ulong n, out _) == Errno.NOERRNO && n == 64;
                        ok &= SyscallsLinux.Read(t, 0, r, out n, out _) == Errno.NOERRNO && n == 64;
                    }
                });
            });
            Assert.True(ok);
            Assert.Equal(0, sendRecv);
            Assert.Equal(0, msg);
            Assert.Equal(0, rw);
        }
        finally
        {
            f.Close();
            stack.Destroy();
        }
    }

    private static byte[] Le(params ulong[] vals)
    {
        var b = new byte[vals.Length * 8];
        for (int i = 0; i < vals.Length; i++)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(i * 8), vals[i]);
        }
        return b;
    }
}
