using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Eventfd;
using Gvx.Sentry.Fsimpl.Timerfd;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using Gvx.Tests;
using Gvx.Usermem;
using Gvx.Waiter;
using ITimer = Gvx.Sentry.Ktime.ITimer;
using KTime = Gvx.Sentry.Ktime.Time;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_sentryfs_test.go. Both sides build their state with
// the golden interpreter (SentryFsTestState.cs).

[Config(typeof(PortConfig))]
public class SentryFsBench
{
    private SfState _eventfd = null!;
    private FileDescription _efd = null!;
    private SfState _sem = null!;
    private FileDescription _semfd = null!;
    private EventFileDescription _semImpl = null!;
    private SfState _timer = null!;
    private FileDescription _tfd = null!;
    private TimerFileDescription _tfdImpl = null!;
    private SfState _nsfs = null!;
    private FileDescription _nsfd = null!;
    private SyscallArguments _nsArgs;
    private readonly BytesIO _io = new(new byte[8]);
    private SfState _inet = null!;
    private McastTable _table = null!;
    private Interface _iface = new() { Name = "eth0" };
    private IOSequence _src;
    private IOSequence _dst;

    /// <summary>A SampledClock that never moves (Go sfBenchClock).</summary>
    private sealed class BenchClock : ISampledClock
    {
        private readonly ClockEventsQueue _events = new();

        public KTime Now() => KTime.FromNanoseconds(1000);

        public long WallTimeUntil(KTime t, KTime now) => t.Sub(now);

        public ITimer NewTimer(IListener listener) => new SampledTimer(this, listener);

        public EventMask Readiness(EventMask mask) => _events.Readiness(mask);

        public Errno EventRegister(Entry e) => _events.EventRegister(e);

        public void EventUnregister(Entry e) => _events.EventUnregister(e);
    }

    private static SfState NewState(params string[] cmds)
    {
        var sf = new SfState();
        foreach (string cmd in (string[])["newsf", .. cmds])
        {
            string r = sf.Run(cmd);
            if (!r.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(cmd + " " + r);
            }
        }
        return sf;
    }

    [GlobalSetup]
    public void Setup()
    {
        _src = IOSequence.OfBytes([3, 0, 0, 0, 0, 0, 0, 0]);
        _dst = IOSequence.OfBytes(new byte[8]);
        _eventfd = NewState("efd e 0");
        _efd = _eventfd.Vt._fds["e"];
        _sem = NewState("efd e 0 sem");
        _semfd = _sem.Vt._fds["e"];
        _semImpl = (EventFileDescription)_semfd.Impl();
        _timer = NewState();
        Errno err = Timerfd.New(_timer.Vt.Ctx, _timer.Vt.VfsObj, new BenchClock(), (uint)Linux.O_RDWR, out FileDescription? tfd);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
        _tfd = tfd!;
        _tfdImpl = (TimerFileDescription)_tfd.Impl();
        _nsfs = NewState("nsfs", "nsnew n net", "nsopen f n rdonly");
        _nsfd = _nsfs.Vt._fds["f"];
        _nsArgs[1] = new SyscallArgument((ulong)Linux.NS_GET_NSTYPE);
        _inet = NewState("inetroot r none none", "nlsock a 0 0", "nlsock b 0 4", "nlsock c 15 ffffffff", "nlsock d 0 10",
            "mcadd r a", "mcadd r b", "mcadd r c", "mcadd r d");
        _table = _inet.InetNs("r").NetlinkMcastTable();
    }

    [GlobalCleanup]
    public void Cleanup() => _tfd.DecRef(_timer.Vt.Ctx);

    private static void Fail(Errno err) => throw new InvalidOperationException(err.ToString());

    [Benchmark(Description = "Eventfd/WriteRead")]
    public void WriteRead()
    {
        IContext ctx = _eventfd.Vt.Ctx;
        Errno err = _efd.Write(ctx, _src, default, out _);
        if (err == Errno.NOERRNO)
        {
            err = _efd.Read(ctx, _dst, default, out _);
        }
        if (err != Errno.NOERRNO)
        {
            Fail(err);
        }
    }

    [Benchmark(Description = "Eventfd/SignalReadiness")]
    public void SignalReadiness()
    {
        Errno err = _semImpl.Signal(1);
        if (err == Errno.NOERRNO && _semfd.Readiness(EventMask.ReadableEvents) == 0)
        {
            err = Errno.EAGAIN;
        }
        if (err == Errno.NOERRNO)
        {
            err = _semfd.Read(_sem.Vt.Ctx, _dst, default, out _);
        }
        if (err != Errno.NOERRNO)
        {
            Fail(err);
        }
    }

    [Benchmark(Description = "Timerfd/ExpireRead")]
    public void ExpireRead()
    {
        _tfdImpl.NotifyTimer(2);
        Errno err = _tfd.Readiness(EventMask.ReadableEvents) == 0 ? Errno.EAGAIN : _tfd.Read(_timer.Vt.Ctx, _dst, default, out _);
        if (err != Errno.NOERRNO)
        {
            Fail(err);
        }
    }

    [Benchmark(Description = "Nsfs/GetNsType")]
    public ulong GetNsType()
    {
        Errno err = _nsfd.Ioctl(_nsfs.Vt.Ctx, _io, 16, _nsArgs, out ulong r);
        if (err != Errno.NOERRNO || r != Linux.CLONE_NEWNET)
        {
            Fail(err);
        }
        return r;
    }

    [Benchmark(Description = "Inet/McastLinkEvent")]
    public void McastLinkEvent() => _table.OnInterfaceChangeEvent(_inet.Vt.Ctx, 2, _iface);
}
