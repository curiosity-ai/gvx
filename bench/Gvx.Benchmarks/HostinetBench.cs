// Twin of BenchmarkHostinet in oracle/syscallsgolden/hostinet_bench_test.go:
// hostinet sockets over the host's loopback, driven through the syscall
// handlers on the created init task of KernelBench.Setup.

using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Socket.Hostinet;
using HostinetStack = Gvx.Sentry.Socket.Hostinet.Stack;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallsLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class HostinetBench
{
    private const ulong ScratchAddr = 0x10000000;
    private const ulong ScratchPages = 64;
    private const ulong PageSize = 4096;

    private KTask _t = null!;
    private SyscallArguments _send;
    private SyscallArguments _recv;

    private static SyscallArguments Args(params ulong[] vals)
    {
        var a = default(SyscallArguments);
        for (int i = 0; i < vals.Length; i++)
        {
            a[i] = new SyscallArgument(vals[i]);
        }
        return a;
    }

    /// <summary>
    /// Creates two UDP sockets on 127.0.0.1 of the host network, each
    /// connected to the other (Go: hostinetBenchPair). addr is scratch memory.
    /// </summary>
    internal static (ulong A, ulong B) Pair(KTask t, ulong addr)
    {
        ulong lenAddr = addr + 64;
        var fds = new ulong[2];
        var names = new byte[2][];
        for (int i = 0; i < 2; i++)
        {
            if (SyscallsLinux.Socket(t, 41, Args((ulong)Linux.AF_INET, (ulong)Linux.SOCK_DGRAM, 0), out ulong fd, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("socket");
            }
            fds[i] = fd;
            t.CopyOutBytes(new Addr(addr), [2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], out _);
            if (SyscallsLinux.Bind(t, 49, Args(fd, addr, 16), out _, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("bind");
            }
            t.CopyOutBytes(new Addr(lenAddr), [16, 0, 0, 0], out _);
            if (SyscallsLinux.GetSockName(t, 51, Args(fd, addr, lenAddr), out _, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("getsockname");
            }
            names[i] = new byte[16];
            t.CopyInBytes(new Addr(addr), names[i], out _);
        }
        for (int i = 0; i < 2; i++)
        {
            t.CopyOutBytes(new Addr(addr), names[1 - i], out _);
            if (SyscallsLinux.Connect(t, 42, Args(fds[i], addr, 16), out _, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("connect");
            }
        }
        return (fds[0], fds[1]);
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        SyscallsLinux.Register();
        Hostinet.Register();
        HostinetStack stack = HostinetStack.NewStack();
        stack.Configure(false);
        (_, _t) = KernelBench.Setup(userNS => Gvx.Sentry.Inet.Namespace.NewRootNamespace(stack, null, userNS));
        var t = _t;
        var mm = t.MemoryManager()!;
        if (mm.MMap(t, new MMapOpts
        {
            Length = ScratchPages * PageSize,
            Addr = new Addr(ScratchAddr),
            Fixed = true,
            Private = true,
            Perms = AccessType.ReadWrite,
            MaxPerms = AccessType.AnyAccess,
        }, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mmap");
        }
        mm.ZeroOut(t, new Addr(ScratchAddr), (long)(ScratchPages * PageSize), default, out _);
        var (a, b) = Pair(t, ScratchAddr + 12 * PageSize);
        ulong buf = ScratchAddr + 4 * PageSize;
        _send = Args(a, buf, 64, 0, 0, 0);
        _recv = Args(b, buf + 4096, 64, (ulong)Linux.MSG_DONTWAIT, 0, 0);
    }

    [Benchmark(Description = "Hostinet/UDPSendRecv64")]
    public void UDPSendRecv64()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (SyscallsLinux.SendTo(_t, 44, _send, out ulong n, out _) != Errno.NOERRNO || n != 64)
            {
                throw new InvalidOperationException("sendto");
            }
            if (SyscallsLinux.RecvFrom(_t, 45, _recv, out n, out _) != Errno.NOERRNO || n != 64)
            {
                throw new InvalidOperationException("recvfrom");
            }
        }
    }
}
