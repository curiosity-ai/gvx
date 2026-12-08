using System.Globalization;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl;
using Gvx.Segment;
using FileLock = Gvx.Sentry.Fsimpl.Lock;

namespace Gvx.Tests;

/// <summary>Differential tests for pkg/sentry/fsimpl/lock (oracle/golden_lock.go).</summary>
public class LockGoldenTests
{
    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static string Dump(Locks l)
    {
        if (l.Set is null)
        {
            return "empty";
        }
        var parts = new List<string>();
        for (var seg = l.Set.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            FileLock v = seg.Value;
            string s;
            if (v.Writer is not null)
            {
                s = $"W{v.Writer}/{v.WriterInfo.PID}";
            }
            else
            {
                var rs = (v.Readers ?? []).OrderBy(kv => (int)kv.Key).Select(kv => $"{kv.Key}/{kv.Value.PID}");
                s = "R" + string.Join(',', rs);
            }
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"{seg.Start}-{seg.End}:{s}"));
        }
        return parts.Count == 0 ? "empty" : string.Join(' ', parts);
    }

    private static string ErrText(Errno e) => e switch
    {
        Errno.NOERRNO => "ok",
        Errno.EAGAIN => "request would block",
        _ => e.Message(),
    };

    [Fact]
    public void OperationsMatchGo()
    {
        Locks? l = null;
        IBlockerStub ctx = new();
        int n = 0;
        foreach (string line in Golden.Lines("lock", "ops.txt"))
        {
            if (line.StartsWith("seq ", StringComparison.Ordinal))
            {
                l = new Locks();
                continue;
            }
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            int bar = line.LastIndexOf(" | ", StringComparison.Ordinal);
            string[] f = line[..arrow].Split(' ');
            string want = line[(arrow + 4)..bar];
            string wantDump = line[(bar + 3)..];
            string got;
            switch (f[0])
            {
                case "lock":
                    got = ErrText(l!.LockRegion(ctx, int.Parse(f[1], CultureInfo.InvariantCulture), int.Parse(f[2], CultureInfo.InvariantCulture),
                        (LockType)L(f[3]), new Range<ulong>(U(f[4]), U(f[5])), block: false));
                    break;
                case "unlock":
                    l!.UnlockRegion(int.Parse(f[1], CultureInfo.InvariantCulture), new Range<ulong>(U(f[2]), U(f[3])));
                    got = "ok";
                    break;
                default:
                {
                    var fl = l!.TestRegion(int.Parse(f[1], CultureInfo.InvariantCulture), (LockType)L(f[2]), new Range<ulong>(U(f[3]), U(f[4])));
                    got = string.Create(CultureInfo.InvariantCulture, $"{fl.Type} {fl.PID} {fl.Start} {fl.Len}");
                    int alt = want.IndexOf(" alt ", StringComparison.Ordinal);
                    if (alt >= 0)
                    {
                        // Go picks one of several conflicting readers in map
                        // order; accept any of them.
                        string[] pids = want[(alt + 5)..].Split(',');
                        string[] w = want[..alt].Split(' ');
                        string[] g = got.Split(' ');
                        Assert.True(w[0] == g[0] && w[2] == g[2] && w[3] == g[3] && pids.Contains(g[1]), line);
                        got = want;
                    }
                    break;
                }
            }
            Assert.True(want == got, $"{line}: got {got}");
            Assert.True(wantDump == Dump(l!), $"{line}: got {Dump(l!)}");
            n++;
        }
        Assert.True(n > 2000);
    }

    [Fact]
    public void ComputeRangeMatchesGo()
    {
        foreach (string line in Golden.Lines("lock", "compute_range.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = line[..arrow].Split(' ');
            Errno err = FileLock.ComputeRange(L(f[0]), L(f[1]), L(f[2]), out Range<ulong> r);
            string got = err == Errno.NOERRNO ? string.Create(CultureInfo.InvariantCulture, $"{r.Start} {r.End}") : err.Message();
            Assert.True(line[(arrow + 4)..] == got, $"{line}: got {got}");
        }
    }

    [Fact]
    public void BlockingLockWaitsForUnlock()
    {
        var l = new Locks();
        var ctx = new IBlockerStub();
        var r = new Range<ulong>(0, 10);
        Assert.Equal(Errno.NOERRNO, l.LockRegion(ctx, 1, 1, LockType.WriteLock, r, block: false));
        Errno result = Errno.EBADF;
        var t = new Thread(() => result = l.LockRegion(ctx, 2, 2, LockType.WriteLock, r, block: true));
        t.Start();
        Thread.Sleep(50);
        Assert.True(t.IsAlive);
        l.UnlockRegion(1, r);
        Assert.True(t.Join(5000));
        Assert.Equal(Errno.NOERRNO, result);
        Assert.Equal(2, l.TestRegion(1, LockType.ReadLock, r).PID);
    }

    [Fact]
    public void InterruptedBlockingLockReturnsEintr()
    {
        var l = new Locks();
        var ctx = new IBlockerStub();
        var r = new Range<ulong>(0, 10);
        Assert.Equal(Errno.NOERRNO, l.LockRegion(ctx, 1, 1, LockType.ReadLock, r, block: false));
        ctx.Interrupt();
        Assert.Equal(Errno.EINTR, l.LockRegion(ctx, 2, 2, LockType.WriteLock, r, block: true));
    }

    private sealed class IBlockerStub : NoTask;
}
