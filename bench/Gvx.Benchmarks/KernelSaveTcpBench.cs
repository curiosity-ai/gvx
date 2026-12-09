// C# twin of oracle/bench_kernelsavetcp_test.go: Kernel.SaveTo with the wire
// engine over a kernel whose loopback netstack holds 64 connected TCP
// endpoints (32 connections over lo) and a listener.

using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Sentry.Socket;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class KernelSaveTcpBench
{
    private KernelT _k = null!;
    private KTask _t = null!;
    private MemoryStream _buf = null!;
    private readonly List<FileDescription> _files = [];

    private static void Check(SysErr? err, string what)
    {
        if (err is not null)
        {
            throw new InvalidOperationException($"{what}: {err}");
        }
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        Gvx.Sentry.Socket.Unix.Unix.Register();
        Gvx.Sentry.Socket.Netstack.Netstack.Register();
        (_k, _t) = KernelBench.Setup(SockBench.NetNS);
        // 127.0.0.1:8081
        byte[] addr = [2, 0, 0x1f, 0x91, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        Check(SocketPkg.New(_t, Linux.AF_INET, Linux.SOCK_STREAM, 0, out var fl), "socket");
        _files.Add(fl!);
        var l = (ISocket)fl!.Impl();
        Check(l.Bind(_t, addr), "Bind");
        Check(l.Listen(_t, 64), "Listen");
        for (int i = 0; i < 32; i++)
        {
            Check(SocketPkg.New(_t, Linux.AF_INET, Linux.SOCK_STREAM, 0, out var fa), "socket");
            _files.Add(fa!);
            SysErr? cerr = ((ISocket)fa!.Impl()).Connect(_t, addr, false);
            if (cerr is not null && cerr != SyserrNetstack.ErrConnectStarted)
            {
                throw new InvalidOperationException($"Connect: {cerr}");
            }
            while (true)
            {
                SysErr? aerr = l.Accept(_t, false, 0, false, out int fd, out _, out _);
                if (aerr is null)
                {
                    _files.Add(_t.FDTable()!.Remove(_t, fd)!);
                    break;
                }
                if (aerr != Syserr.ErrWouldBlock && aerr != Syserr.ErrTryAgain)
                {
                    throw new InvalidOperationException($"Accept: {aerr}");
                }
            }
        }
        _k.Pause();
        _buf = new MemoryStream();
    }

    [GlobalCleanup]
    public void GlobalCleanup()
    {
        _k.Unpause();
        foreach (FileDescription f in _files)
        {
            f.DecRef(_t);
        }
    }

    [Benchmark(Description = "KernelSaveTCP/Wire64")]
    public void Wire64()
    {
        _buf.SetLength(0);
        _k.SaveTo(_k.SupervisorContext(), _buf, graphEngine: false);
    }
}
