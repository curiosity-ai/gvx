// Tests of pgalloc evictions (pkg/sentry/pgalloc MarkEvictable,
// StartEvictions, and WaitForEvictions): queued users are evicted by a
// thread pool work item or by the waiter itself.

using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;

namespace Gvx.Tests;

public sealed class PgallocEvictionTests
{
    private sealed class User : IEvictableMemoryUser
    {
        public long N;
        public ulong Bytes;

        public void Evict(IContext ctx, EvictableRange er)
        {
            Interlocked.Increment(ref N);
            Interlocked.Add(ref Bytes, er.End - er.Start);
        }
    }

    [Fact]
    public void EvictionsRunAndWaitReturns()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        MemoryFile f = PgallocGoldenTests.NewFile(false, MemoryLocked.NewMemoryLocked());
        try
        {
            var users = new User[8];
            for (int round = 0; round < 50; round++)
            {
                for (int i = 0; i < users.Length; i++)
                {
                    users[i] ??= new User();
                    // Two disjoint ranges per user: Evict runs once for each.
                    f.MarkEvictable(users[i], new EvictableRange(0, 4096));
                    f.MarkEvictable(users[i], new EvictableRange(8192, 16384));
                }
                f.StartEvictions();
                f.WaitForEvictions();
                foreach (User u in users)
                {
                    Assert.Equal(2 * (round + 1), Interlocked.Read(ref u.N));
                    Assert.Equal((ulong)(12288 * (round + 1)), Interlocked.Read(ref u.Bytes));
                }
            }
        }
        finally
        {
            f.Destroy();
        }
    }

    [Fact]
    public void EvictionRoundDoesNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        MemoryFile f = PgallocGoldenTests.NewFile(false, MemoryLocked.NewMemoryLocked());
        try
        {
            var u = new User();
            // MarkEvictable creates the user's record and its range set, as
            // Go does; marking and unmarking costs the same.
            long marking = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    f.MarkEvictable(u, new EvictableRange(0, 4096));
                    f.MarkAllUnevictable(u);
                }
            });
            long evicting = Alloc.Min(() =>
            {
                for (int i = 0; i < 100; i++)
                {
                    f.MarkEvictable(u, new EvictableRange(0, 4096));
                    f.StartEvictions();
                    f.WaitForEvictions();
                }
            });
            Assert.True(Interlocked.Read(ref u.N) >= 100);
            // Starting, running, and waiting for the eviction add nothing.
            Assert.Equal(marking, evicting);
        }
        finally
        {
            f.Destroy();
        }
    }
}
