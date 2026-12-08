// Behavioral tests of pkg/netbackend/bandwidth.go's port. The shaper's
// worker threads pace against an injectable clock; these tests use a manual
// clock, so pacing is exact and independent of the host's load.

using Gvx.Errors;
using Gvx.Netbackend;

namespace Gvx.Tests;

/// <summary>A bandwidth clock that moves only when the test advances it.</summary>
internal sealed class ManualBandwidthClock : IBandwidthClock
{
    private readonly object _mu = new();
    private long _now = 1_000_000_000;

    public long Now()
    {
        lock (_mu)
        {
            return _now;
        }
    }

    public void Advance(long ns)
    {
        lock (_mu)
        {
            _now += ns;
            Monitor.PulseAll(_mu);
        }
    }

    public void Wait(AutoResetEvent wake, long ns)
    {
        long deadline;
        lock (_mu)
        {
            deadline = _now + ns;
        }
        while (true)
        {
            if (wake.WaitOne(5))
            {
                return;
            }
            if (ns > 0)
            {
                lock (_mu)
                {
                    if (_now >= deadline)
                    {
                        return;
                    }
                }
            }
        }
    }
}

public sealed class NetbackendBandwidthTests
{
    private const long Sec = 1_000_000_000;

    [Fact]
    public void ValidateRates()
    {
        Assert.Null(new BandwidthRates(0, Bandwidth.MaxBandwidthBPS).Validate());
        Assert.Equal("TX bandwidth 1000000000001 exceeds 1000000000000 bits per second", new BandwidthRates(Bandwidth.MaxBandwidthBPS + 1, 0).Validate()!.Message);
        Assert.Equal("RX bandwidth 1000000000001 exceeds 1000000000000 bits per second", new BandwidthRates(0, Bandwidth.MaxBandwidthBPS + 1).Validate()!.Message);
    }

    [Fact]
    public void NilAndUnlimitedPassThrough()
    {
        BandwidthShaper? nil = null;
        Assert.False(nil.Enabled(BandwidthDirection.TX));
        Assert.Equal((5, (GoError?)null), nil.Shape(GoContext.Background, BandwidthDirection.TX, 5, () => (5, null)));
        var s = new BandwidthShaper(default, new ManualBandwidthClock());
        Assert.False(s.Enabled(BandwidthDirection.RX));
        int sent = 0, released = 0;
        Assert.True(s.Enqueue(GoContext.Background, BandwidthDirection.RX, 10, () => { sent++; return (10, null); }, () => released++));
        Assert.Equal((1, 1), (sent, released));
        Assert.Equal(Bandwidth.ErrUnit, s.Shape(GoContext.Background, BandwidthDirection.TX, -1, () => (0, null)).Err);
        Assert.False(s.Enqueue(GoContext.Background, BandwidthDirection.RX, (256 << 10) + 1, () => (0, null), () => released++));
        Assert.Equal(2, released);
        s.Close();
    }

    [Fact]
    public void ShapePacesByRate()
    {
        var clock = new ManualBandwidthClock();
        // 8000 bits per second: one byte per millisecond.
        var s = new BandwidthShaper(new BandwidthRates(8000, 0), clock);
        Assert.True(s.Enabled(BandwidthDirection.TX));
        Assert.Equal(new BandwidthRates(8000, 0), s.Rates());
        var done = new ManualResetEventSlim();
        int n = 0;
        var t = new Thread(() =>
        {
            n = s.Shape(GoContext.Background, BandwidthDirection.TX, 100, () => (100, null)).N;
            done.Set();
        });
        t.Start();
        // The bucket starts empty: 100 bytes need 100 ms of credit.
        Assert.False(done.Wait(100, TestContext.Current.CancellationToken));
        clock.Advance(99 * 1_000_000);
        Assert.False(done.Wait(100, TestContext.Current.CancellationToken));
        clock.Advance(1_000_000);
        Assert.True(done.Wait(5000, TestContext.Current.CancellationToken));
        t.Join();
        Assert.Equal(100, n);
        s.Close();
    }

    [Fact]
    public void EnqueueOrderedKeepsOrderAndCloseReleases()
    {
        var clock = new ManualBandwidthClock();
        var s = new BandwidthShaper(new BandwidthRates(0, 8000), clock);
        var flow = new BandwidthFlow();
        var order = new List<int>();
        int released = 0;
        var hold = new BandwidthIdleHold();
        for (int i = 0; i < 3; i++)
        {
            int k = i;
            Assert.True(s.EnqueueOrdered(GoContext.Background, BandwidthDirection.RX, flow, 10, () =>
            {
                lock (order)
                {
                    order.Add(k);
                }
                return (10, null);
            }, () => Interlocked.Increment(ref released), hold));
        }
        Assert.True(flow.Pending());
        Assert.True(hold.Pending());
        clock.Advance(10 * 1_000_000);
        SpinWait.SpinUntil(() => Volatile.Read(ref released) >= 1, 30_000);
        clock.Advance(20 * 1_000_000);
        // The worker runs release before it drops the hold and the flow's
        // pending count (finishAsync), so wait for all three.
        SpinWait.SpinUntil(() => Volatile.Read(ref released) >= 3 && !flow.Pending() && !hold.Pending(), 30_000);
        Assert.Equal([0, 1, 2], order);
        Assert.False(flow.Pending());
        Assert.False(hold.Pending());

        // Queued work that Close abandons is released without sending.
        int sent = 0;
        Assert.True(s.Enqueue(GoContext.Background, BandwidthDirection.RX, 100, () => { sent++; return (100, null); }, () => Interlocked.Increment(ref released)));
        s.Close();
        Assert.Equal(0, sent);
        Assert.Equal(4, released);
        Assert.False(s.Enqueue(GoContext.Background, BandwidthDirection.RX, 1, () => (1, null), () => Interlocked.Increment(ref released)));
        Assert.Equal(5, released);
        Assert.Equal(Bandwidth.ErrClosed, s.Shape(GoContext.Background, BandwidthDirection.RX, 1, () => (1, null)).Err);
    }

    [Fact]
    public void CanceledContextRejects()
    {
        var s = new BandwidthShaper(new BandwidthRates(8000, 8000), new ManualBandwidthClock());
        GoContext ctx = GoContext.WithCancel(GoContext.Background, out Action cancel);
        cancel();
        int released = 0;
        Assert.False(s.Enqueue(ctx, BandwidthDirection.TX, 1, () => (1, null), () => released++));
        Assert.Equal(1, released);
        Assert.Equal(GoContext.Canceled, s.Shape(ctx, BandwidthDirection.TX, 1, () => (1, null)).Err);
        s.Close();
    }

    [Fact]
    public void CopyMovesTheStream()
    {
        var src = new MemoryStream(new byte[40_000]);
        var dst = new MemoryStream();
        (long n, GoError? err) = ((BandwidthShaper?)null).Copy(GoContext.Background, BandwidthDirection.TX, dst, src);
        Assert.Null(err);
        Assert.Equal(40_000, n);
        Assert.Equal(40_000, dst.Length);
    }

    [Fact]
    public void QueueArithmetic()
    {
        var q = new BandwidthShaper.Queue();
        q.SetRate(8 * 1_000_000_000UL, 0); // one byte per nanosecond
        Assert.Equal(1UL, q.Epoch);
        // Empty bucket: 1000 bytes wait 1000 ns.
        Assert.Equal(1000, q.Take(1000, 0, out _));
        Assert.Equal(0, q.Take(1000, 1000, out BandwidthShaper.Reservation r));
        Assert.Equal(1UL, r.Epoch);
        // A refund within the headroom adds back the unused credit.
        q.Refund(r, Bandwidth.Cost(500), 1000);
        Assert.Equal(Bandwidth.Cost(500), q.Credit);
        // A long idle interval fills the bucket to its burst.
        q.Refill(Sec * 1000);
        Assert.Equal(Bandwidth.BurstCredit, q.Credit);
        // Clearing the rate empties the bucket.
        q.SetRate(0, Sec * 1000);
        Assert.Equal(0UL, q.Credit);
    }
}
