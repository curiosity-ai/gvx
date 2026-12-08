using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sync;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using Message = Gvx.Sentry.Kernel.Msgqueue.Message;
using MsgQueue = Gvx.Sentry.Kernel.Msgqueue.Queue;
using MsgRegistry = Gvx.Sentry.Kernel.Msgqueue.Registry;
using SemRegistry = Gvx.Sentry.Kernel.Semaphore.Registry;
using SemSet = Gvx.Sentry.Kernel.Semaphore.Set;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_sysvipc_test.go. Each op runs 1024 times per
// invocation, as in Go.

[Config(typeof(PortConfig))]
public class SysvIpcBench
{
    private static readonly Sembuf[] s_inc = [new Sembuf { SemNum = 0, SemOp = 1 }, new Sembuf { SemNum = 1, SemOp = 1 }];
    private static readonly Sembuf[] s_dec = [new Sembuf { SemNum = 0, SemOp = -1 }, new Sembuf { SemNum = 1, SemOp = -1 }];

    private BenchCtx _ctx = null!;
    private SemSet _set = null!;
    private MsgQueue _q = null!;
    private readonly byte[] _text = new byte[64];

    /// <summary>A context with root credentials and a synthetic realtime clock.</summary>
    internal sealed class BenchCtx : IContext
    {
        public Credentials Creds = null!;
        public readonly SyntheticClock Clock = new();

        private static readonly object s_credsKey = AuthPkg.CtxCredentials;
        private static readonly object s_clockKey = KtimePkg.CtxRealtimeClock;

        public object? Value(object key) =>
            key.Equals(s_credsKey) ? Creds : key.Equals(s_clockKey) ? Clock : null;

        public void Interrupt()
        {
        }

        public bool Interrupted() => false;

        public bool Killed() => false;

        public bool BlockOn(IWaitable w, EventMask mask) => false;

        public Errno Block(Notification c) => Errno.EINTR;

        public Errno BlockWithTimeout(Notification c, bool haveTimeout, long timeoutNs, out long remainingNs)
        {
            remainingNs = 0;
            return Errno.EINTR;
        }

        public bool BlockWithTimeoutOn(IWaitable w, EventMask mask, long timeoutNs, out long remainingNs)
        {
            remainingNs = 0;
            return false;
        }

        public void UninterruptibleSleepStart()
        {
        }

        public void UninterruptibleSleepFinish()
        {
        }

        public static BenchCtx New()
        {
            var c = new BenchCtx { Creds = Credentials.NewRootCredentials(UserNamespace.NewRootUserNamespace()) };
            c.Clock.Store(KtimePkg.FromNanoseconds(1_700_000_000_000_000_000));
            return c;
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        _ctx = BenchCtx.New();
        var sem = new SemRegistry(_ctx.Creds.UserNamespace);
        if (sem.FindOrCreate(_ctx, Linux.IPC_PRIVATE, 4, (FileMode)0x180, true, true, false, out SemSet? set) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("semget");
        }
        _set = set!;
        var msg = new MsgRegistry(_ctx.Creds.UserNamespace);
        if (msg.FindOrCreate(_ctx, Linux.IPC_PRIVATE, (FileMode)0x180, true, true, false, out MsgQueue? q) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("msgget");
        }
        _q = q!;
    }

    [Benchmark(Description = "SysvIpc/SemopIncDec")]
    public void SemopIncDec()
    {
        for (int i = 0; i < 512; i++)
        {
            if (_set.ExecuteOps(_ctx, s_inc, _ctx.Creds, 1, out _, out _) != Errno.NOERRNO ||
                _set.ExecuteOps(_ctx, s_dec, _ctx.Creds, 1, out _, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("semop");
            }
        }
    }

    [Benchmark(Description = "SysvIpc/MsgSendReceive")]
    public long MsgSendReceive()
    {
        long n = 0;
        for (int i = 0; i < 512; i++)
        {
            if (_q.Send(_ctx, new Message(1, _text), false, 1) != Errno.NOERRNO ||
                _q.Receive(_ctx, 0, 1024, 0, 1, out Message? m) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("msg");
            }
            n += m!.Text.Length;
        }
        return n;
    }
}
