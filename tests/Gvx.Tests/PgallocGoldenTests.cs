using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using MemutilPkg = Gvx.Memutil.Memutil;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/pgalloc/scripts.txt (oracle/golden_pgalloc.go). Linux only.</summary>
public sealed class PgallocGoldenTests
{
    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    internal static string Acct(MemoryLocked m)
    {
        var parts = new List<string>();
        for (uint cg = 0; cg < 3; cg++)
        {
            (MemoryStats s, ulong t) = m.CopyPerCg(cg);
            parts.Add($"{{{s.System} {s.Anonymous} {s.PageCache} {s.Tmpfs} {s.Mapped} {s.Ramdiskfs}}} {t}");
        }
        return string.Join(" | ", parts);
    }

    internal static MemoryFile NewFile(bool huge, MemoryLocked acct)
    {
        MemutilPkg.CreateMemFD("pgalloc-test", 0, out long fd);
        Errno err = MemoryFile.NewMemoryFile(fd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            ExpectHugepages = huge,
            Accounting = acct,
        }, out MemoryFile? f);
        Assert.Equal(Errno.NOERRNO, err);
        return f!;
    }

    [Fact]
    public void ScriptsMatchGo()
    {
        if (!OperatingSystem.IsLinux() || Environment.SystemPageSize != 4096)
        {
            return;
        }
        string[] lines = Golden.Lines("pgalloc", "scripts.txt");
        MemoryFile? f = null;
        MemoryLocked? acct = null;
        int n = 0;
        try
        {
            for (int li = 0; li < lines.Length; li++)
            {
                string line = lines[li];
                if (line.StartsWith("new ", StringComparison.Ordinal))
                {
                    f?.Destroy();
                    acct = MemoryLocked.NewMemoryLocked();
                    f = NewFile(line == "new true", acct);
                    continue;
                }
                int sep = line.IndexOf(" => ", StringComparison.Ordinal);
                string want = line[(sep + 4)..];
                string[] a = line[..sep].Split(' ');
                string res;
                switch (a[0])
                {
                    case "alloc":
                    {
                        var opts = new AllocOpts
                        {
                            Kind = (MemoryKind)U(a[2]),
                            MemCgID = (uint)U(a[3]),
                            Mode = (AllocationMode)U(a[4]),
                            Huge = a[5] == "true",
                            Dir = (Direction)U(a[6]),
                        };
                        Errno e = f!.Allocate(U(a[1]), opts, out FileRange fr);
                        res = e == Errno.NOERRNO ? fr.ToString() : "err " + e.Message();
                        break;
                    }
                    case "incref":
                        f!.IncRef(new FileRange(U(a[1]), U(a[2])), 0);
                        res = "ok";
                        break;
                    case "decref":
                        f!.DecRef(new FileRange(U(a[1]), U(a[2])));
                        Assert.Equal(Errno.NOERRNO, f.WaitReleaserIdle(TestContext.Current.CancellationToken));
                        res = "ok";
                        break;
                    case "decommit":
                        f!.Decommit(new FileRange(U(a[1]), U(a[2])));
                        res = "ok";
                        break;
                    case "refs":
                    {
                        var fr = new FileRange(U(a[1]), U(a[2]));
                        bool ok = f!.FirstSharedRange(fr, out FileRange sr);
                        res = $"{(f.HasUniqueRef(fr) ? "true" : "false")} {sr} {(ok ? "true" : "false")}";
                        break;
                    }
                    case "scan":
                    {
                        Errno e = f!.UpdateUsage([0, 1, 2]);
                        if (e != Errno.NOERRNO)
                        {
                            res = "err " + e.Message();
                            break;
                        }
                        f.TotalUsage(out ulong total);
                        f.UnaccountedUsage(out ulong unacct);
                        res = $"{total} {unacct}";
                        break;
                    }
                    case "dump":
                        res = "ok";
                        break;
                    default:
                        throw new FormatException(a[0]);
                }
                AllocationStats st = f!.AllocationStats();
                string got = $"{res} ; {Acct(acct!)} ; {st.AllocatedBytes} {st.PendingReleaseBytes} {f.TotalSize()}";
                if (got != want)
                {
                    Assert.Fail($"line {li + 1}: {line[..sep]}\n got: {got}\nwant: {want}");
                }
                if (a[0] == "dump")
                {
                    var sb = new StringBuilder();
                    while (lines[++li] != "end")
                    {
                        sb.Append(lines[li]).Append('\n');
                    }
                    Assert.Equal(sb.ToString(), f.ToString());
                }
                n++;
            }
        }
        finally
        {
            f?.Destroy();
        }
        Assert.True(n > 1000);
    }

    [Fact]
    public void AllocateAndDecRefStayCheap()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var acct = MemoryLocked.NewMemoryLocked();
        MemoryFile f = NewFile(false, acct);
        try
        {
            var opts = new AllocOpts { Kind = MemoryKind.Anonymous };
            // Warm up chunk creation.
            Assert.Equal(Errno.NOERRNO, f.Allocate(4096, opts, out FileRange warm));
            f.IncRef(warm, 0);
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 1000; i++)
            {
                f.IncRef(warm, 0);
                f.DecRef(warm);
            }
            Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
            f.DecRef(warm);
            f.DecRef(warm);
            Assert.Equal(Errno.NOERRNO, f.WaitReleaserIdle(TestContext.Current.CancellationToken));
            Assert.Equal(new AllocationStats(0, 0), f.AllocationStats());
        }
        finally
        {
            f.Destroy();
        }
    }
}
