using System.Globalization;
using Gvx.Sync;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/sync (pkg/sync) and tests blocking behavior with
/// threads. The golden sequences run on one thread, as in Go.
/// </summary>
public sealed class SyncGoldenTests
{
    private sealed class Box
    {
        public SeqCount Seq;
        public Gate Gate;
        public CrossGoroutineRWMutex RW;
        public RWMutex RW2;
        public CrossGoroutineMutex M;
        public long A, B; // SeqAtomic payload halves.
        public (long A, long B) Pair;
    }

    private static string Catch(Action f)
    {
        try
        {
            f();
            return "-";
        }
        catch (Exception e) when (e is InvalidOperationException or SynchronizationLockException)
        {
            return "panic " + e.Message;
        }
    }

    private static string Go(bool b) => b ? "true" : "false";

    private static uint U(string s) => uint.Parse(s, CultureInfo.InvariantCulture);

    [Fact]
    public void SeqCountMatchesGoVectors()
    {
        var b = new Box();
        int n = 0;
        foreach (string line in Golden.Lines("sync", "seqcount.txt"))
        {
            string[] f = line.Split(' ', 4);
            var arg = new SeqCountEpoch(f[0] == "new" ? 0 : U(f[1]));
            string ret;
            switch (f[0])
            {
                case "new":
                    b.Seq = new SeqCount(U(f[1]));
                    ret = "-";
                    arg = new SeqCountEpoch(U(f[1]));
                    break;
                case "br":
                    ret = b.Seq.BeginRead().ToString();
                    break;
                case "ro":
                    ret = Go(b.Seq.ReadOk(arg));
                    break;
                case "bw":
                    ret = Catch(() => b.Seq.BeginWrite());
                    break;
                case "bwo":
                    ret = Go(b.Seq.BeginWriteOk(arg));
                    break;
                case "ew":
                    ret = Catch(() => b.Seq.EndWrite());
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            string got = $"{f[0]} {arg} {b.Seq.Epoch} {ret}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.True(n > 1000, $"only {n} vectors");
    }

    [Fact]
    public void GateMatchesGoVectors()
    {
        var b = new Box();
        int n = 0;
        foreach (string line in Golden.Lines("sync", "gate.txt"))
        {
            string[] f = line.Split(' ', 4);
            string ret;
            switch (f[0])
            {
                case "new":
                    b.Gate = new Gate(int.Parse(f[1], CultureInfo.InvariantCulture), f[2] == "1");
                    ret = "-";
                    break;
                case "en":
                    ret = Go(b.Gate.Enter());
                    break;
                case "lv":
                    ret = Catch(() => b.Gate.Leave());
                    break;
                case "cl":
                    ret = Catch(() => b.Gate.Close());
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            string got = $"{f[0]} {b.Gate.UserCount} {b.Gate.ClosingG} {ret}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.True(n > 1000, $"only {n} vectors");
    }

    [Fact]
    public void RWMutexMatchesGoVectors()
    {
        var b = new Box();
        int n = 0;
        foreach (string line in Golden.Lines("sync", "rwmutex.txt"))
        {
            string[] f = line.Split(' ', 5);
            string ret = "-";
            switch (f[0])
            {
                case "new": b.RW = default; break;
                case "trl": ret = Go(b.RW.TryRLock()); break;
                case "tl": ret = Go(b.RW.TryLock()); break;
                case "rl": ret = Catch(() => b.RW.RLock()); break;
                case "ru": ret = Catch(() => b.RW.RUnlock()); break;
                case "l": ret = Catch(() => b.RW.Lock()); break;
                case "u": ret = Catch(() => b.RW.Unlock()); break;
                case "dl": ret = Catch(() => b.RW.DowngradeLock()); break;
                default: throw new InvalidDataException(line);
            }
            string got = $"{f[0]} {b.RW.ReaderCount} {b.RW.ReaderWait} {Go(b.RW.WriterLocked)} {ret}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.True(n > 500, $"only {n} vectors");
    }

    [Fact]
    public void MutexMatchesGoVectors()
    {
        var b = new Box();
        int n = 0;
        foreach (string line in Golden.Lines("sync", "mutex.txt"))
        {
            string[] f = line.Split(' ');
            string ret = "-";
            switch (f[0])
            {
                case "tl": ret = Go(b.M.TryLock()); break;
                case "l": b.M.Lock(); break;
                case "u": b.M.Unlock(); break;
                default: throw new InvalidDataException(line);
            }
            string got = $"{f[0]} {Go(b.M.IsLocked)} {ret}";
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.True(n > 100, $"only {n} vectors");
    }

    [Fact]
    public void MutexUnlockOfUnlockedThrows()
    {
        var b = new Box();
        var e = Assert.Throws<SynchronizationLockException>(() => b.M.Unlock());
        Assert.Equal("sync: unlock of unlocked mutex", e.Message);
    }

    [Fact]
    public void MutexMayBeUnlockedByAnotherThread()
    {
        var b = new Box();
        b.M.Lock();
        var t = new Thread(() => b.M.Unlock());
        t.Start();
        t.Join();
        Assert.True(b.M.TryLock());
        b.M.Unlock();
    }

    [Fact]
    public void MutexExcludesUnderContention()
    {
        var b = new Box();
        long counter = 0;
        RunThreads(4, _ =>
        {
            for (int i = 0; i < 20_000; i++)
            {
                b.M.Lock();
                counter++;
                b.M.Unlock();
            }
        });
        Assert.Equal(80_000, counter);
        Assert.False(b.M.IsLocked);
    }

    [Fact]
    public void GateCloseWaitsForUsersToLeave()
    {
        var b = new Box();
        Assert.True(b.Gate.Enter());
        Assert.True(b.Gate.Enter());
        var closed = new ManualResetEventSlim();
        var closer = new Thread(() =>
        {
            b.Gate.Close();
            closed.Set();
        });
        closer.Start();
        // New users are turned away while the closer waits.
        SpinWait.SpinUntil(() => b.Gate.UserCount < 0);
        Assert.False(b.Gate.Enter());
        b.Gate.Leave();
        Assert.False(closed.Wait(50, TestContext.Current.CancellationToken));
        b.Gate.Leave();
        Assert.True(closed.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        closer.Join();
        Assert.Equal(int.MinValue, b.Gate.UserCount);
        Assert.Equal(0, b.Gate.ClosingG);
        // Close again on a closed, empty gate returns at once.
        b.Gate.Close();
    }

    [Fact]
    public void GateStress()
    {
        for (int round = 0; round < 50; round++)
        {
            var b = new Box();
            long inside = 0;
            bool closedSeen = false;
            var users = StartThreads(3, _ =>
            {
                while (b.Gate.Enter())
                {
                    Interlocked.Increment(ref inside);
                    Thread.SpinWait(20);
                    Interlocked.Decrement(ref inside);
                    b.Gate.Leave();
                }
            });
            Thread.Sleep(1);
            b.Gate.Close();
            // Nobody may be inside once Close returns.
            closedSeen = Interlocked.Read(ref inside) == 0;
            foreach (var t in users)
            {
                t.Join();
            }
            Assert.True(closedSeen);
            Assert.Equal(int.MinValue, b.Gate.UserCount);
        }
    }

    [Fact]
    public void RWMutexWriterWaitsForReadersAndBlocksNewReaders()
    {
        var b = new Box();
        b.RW.RLock();
        var locked = new ManualResetEventSlim();
        var writer = new Thread(() =>
        {
            b.RW.Lock();
            locked.Set();
        });
        writer.Start();
        SpinWait.SpinUntil(() => b.RW.ReaderCount < 0);
        Assert.False(b.RW.TryRLock());
        Assert.False(locked.Wait(50, TestContext.Current.CancellationToken));
        b.RW.RUnlock();
        Assert.True(locked.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        writer.Join();
        // The writer locked on its thread; this thread unlocks it.
        Assert.False(b.RW.TryLock());
        var reader = new Thread(() => b.RW.RLock());
        reader.Start();
        SpinWait.SpinUntil(() => b.RW.ReaderCount == -(1 << 30) + 1);
        b.RW.Unlock();
        reader.Join();
        Assert.Equal(1, b.RW.ReaderCount);
        b.RW.RUnlock();
        Assert.True(b.RW.TryLock());
        b.RW.Unlock();
    }

    [Fact]
    public void RWMutexDowngradeAdmitsReadersButNotWriters()
    {
        var b = new Box();
        b.RW2.Lock();
        var readerIn = new ManualResetEventSlim();
        var reader = new Thread(() =>
        {
            b.RW2.RLock();
            readerIn.Set();
            b.RW2.RUnlock();
        });
        reader.Start();
        Assert.False(readerIn.Wait(50, TestContext.Current.CancellationToken));
        b.RW2.DowngradeLock();
        Assert.True(readerIn.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        reader.Join();
        Assert.False(b.RW2.TryLock());
        Assert.True(b.RW2.TryRLock());
        b.RW2.RUnlock();
        b.RW2.RUnlock();
        Assert.True(b.RW2.TryLock());
        b.RW2.Unlock();
    }

    [Fact]
    public void RWMutexStressKeepsInvariant()
    {
        var b = new Box();
        long torn = 0;
        RunThreads(4, t =>
        {
            for (int i = 0; i < 20_000; i++)
            {
                if (i % 4 == t % 4)
                {
                    b.RW.Lock();
                    b.A++;
                    b.B--;
                    if (i % 8 == 0)
                    {
                        b.RW.DowngradeLock();
                        if (b.A + b.B != 0)
                        {
                            Interlocked.Increment(ref torn);
                        }
                        b.RW.RUnlock();
                    }
                    else
                    {
                        b.RW.Unlock();
                    }
                }
                else
                {
                    b.RW.RLock();
                    if (b.A + b.B != 0)
                    {
                        Interlocked.Increment(ref torn);
                    }
                    b.RW.RUnlock();
                }
            }
        });
        Assert.Equal(0, torn);
        Assert.Equal(20_000, b.A);
        Assert.Equal(0, b.RW.ReaderCount);
        Assert.False(b.RW.WriterLocked);
    }

    [Fact]
    public void SeqAtomicLoadNeverTears()
    {
        var b = new Box();
        bool stop = false;
        long torn = 0, reads = 0;
        var readers = StartThreads(2, _ =>
        {
            while (!Volatile.Read(ref stop))
            {
                var p = SeqAtomic.Load(ref b.Seq, ref b.Pair);
                if (p.A != -p.B)
                {
                    Interlocked.Increment(ref torn);
                }
                Interlocked.Increment(ref reads);
            }
        });
        for (long i = 1; i <= 200_000; i++)
        {
            SeqAtomic.Store(ref b.Seq, ref b.Pair, (i, -i));
        }
        Volatile.Write(ref stop, true);
        foreach (var t in readers)
        {
            t.Join();
        }
        Assert.Equal(0, torn);
        Assert.True(reads > 0);
        Assert.Equal(400_000u, b.Seq.Epoch);
    }

    [Fact]
    public void SeqCountBeginReadWaitsForWriter()
    {
        var b = new Box();
        b.Seq.BeginWrite();
        var got = new ManualResetEventSlim();
        uint epoch = 0;
        var reader = new Thread(() =>
        {
            epoch = b.Seq.BeginRead().Value;
            got.Set();
        });
        reader.Start();
        Assert.False(got.Wait(50, TestContext.Current.CancellationToken));
        b.Seq.EndWrite();
        Assert.True(got.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        reader.Join();
        Assert.Equal(2u, epoch);
    }

    [Fact]
    public void UncontendedPathsDoNotAllocate()
    {
        var b = new Box();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                SeqCountEpoch e = b.Seq.BeginRead();
                _ = b.Seq.ReadOk(e);
                b.Seq.BeginWrite();
                b.Seq.EndWrite();
                SeqAtomic.Store(ref b.Seq, ref b.Pair, (i, -i));
                _ = SeqAtomic.Load(ref b.Seq, ref b.Pair);
                if (b.Gate.Enter())
                {
                    b.Gate.Leave();
                }
                b.RW.RLock();
                b.RW.RUnlock();
                b.RW.Lock();
                b.RW.Unlock();
                b.M.Lock();
                b.M.Unlock();
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void RandomHelpersCoverTheirRange()
    {
        ulong or = 0;
        uint or32 = 0;
        for (int i = 0; i < 256; i++)
        {
            or |= Sync.Sync.Rand64();
            or32 |= Sync.Sync.Rand32();
            _ = Sync.Sync.RandUintptr();
        }
        Assert.Equal(ulong.MaxValue, or);
        Assert.Equal(uint.MaxValue, or32);
        Sync.Sync.MemoryFenceReads();
        Sync.Sync.Goyield();
    }

    private static Thread[] StartThreads(int n, Action<int> body)
    {
        var ts = new Thread[n];
        for (int i = 0; i < n; i++)
        {
            int id = i;
            ts[i] = new Thread(() => body(id)) { IsBackground = true };
            ts[i].Start();
        }
        return ts;
    }

    internal static void RunThreads(int n, Action<int> body)
    {
        foreach (var t in StartThreads(n, body))
        {
            t.Join();
        }
    }
}
