using System.Globalization;
using System.Text;
using Gvx.Sentry.Usage;
using HostmmPkg = Gvx.Sentry.Hostmm.Hostmm;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/usage (oracle/golden_usage.go) and checks hostmm helpers.</summary>
[Collection("UsageGlobals")]
public sealed class UsageGoldenTests
{
    private static ulong U(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static string Stats(MemoryStats s) => $"{{{s.System} {s.Anonymous} {s.PageCache} {s.Tmpfs} {s.Mapped} {s.Ramdiskfs}}}";

    [Fact]
    public void MemoryAccountingMatchesGo()
    {
        MemoryLocked? m = null;
        int n = 0;
        foreach (string line in Golden.Lines("usage", "memory.txt"))
        {
            if (line == "new")
            {
                m = MemoryLocked.NewMemoryLocked();
                continue;
            }
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = line[..sep].Split(' ');
            switch (f[0])
            {
                case "inc": m!.Inc(U(f[1]), (MemoryKind)U(f[2]), (uint)U(f[3])); break;
                case "dec": m!.Dec(U(f[1]), (MemoryKind)U(f[2]), (uint)U(f[3])); break;
                default: m!.Move(U(f[1]), (MemoryKind)U(f[2]), (MemoryKind)U(f[3]), (uint)U(f[4])); break;
            }
            var sb = new StringBuilder();
            (MemoryStats s, ulong t) = m.Copy();
            sb.Append(CultureInfo.InvariantCulture, $"{Stats(s)} {t}");
            for (uint c = 0; c < 3; c++)
            {
                (MemoryStats cs, ulong ct) = m.CopyPerCg(c);
                sb.Append(CultureInfo.InvariantCulture, $" | {Stats(cs)} {ct} {m.TotalPerCg(c)}");
            }
            sb.Append(CultureInfo.InvariantCulture, $" | {m.RTMemoryStats.LoadRTMapped()}");
            Assert.Equal(line[(sep + 4)..], sb.ToString());
            n++;
        }
        Assert.True(n > 2000);
    }

    [Fact]
    public void TotalMemoryMatchesGo()
    {
        try
        {
            foreach (string line in Golden.Lines("usage", "total.txt"))
            {
                int sep = line.IndexOf(" => ", StringComparison.Ordinal);
                string[] f = line[..sep].Split(' ');
                UsagePkg.MinimumTotalMemoryBytes = U(f[1]);
                UsagePkg.MaximumTotalMemoryBytes = U(f[2]);
                Assert.Equal(line[(sep + 4)..], UsagePkg.TotalMemory(U(f[3]), U(f[4])).ToString(CultureInfo.InvariantCulture));
            }
        }
        finally
        {
            UsagePkg.MinimumTotalMemoryBytes = 2UL << 30;
            UsagePkg.MaximumTotalMemoryBytes = 0;
        }
    }

    // Unquotes a Go strconv.Quote of ASCII text.
    private static string Unquote(string q)
    {
        var sb = new StringBuilder();
        for (int i = 1; i < q.Length - 1; i++)
        {
            if (q[i] != '\\')
            {
                sb.Append(q[i]);
                continue;
            }
            char c = q[++i];
            switch (c)
            {
                case 'n': sb.Append('\n'); break;
                case 't': sb.Append('\t'); break;
                case 'x': sb.Append((char)Convert.ToInt32(q.Substring(i + 1, 2), 16)); i += 2; break;
                default: sb.Append(c); break;
            }
        }
        return sb.ToString();
    }

    [Fact]
    public void TransparentHugepageEnumMatchesGo()
    {
        foreach (string line in Golden.Lines("usage", "thp.txt"))
        {
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string input = Unquote(line[..sep]);
            string got;
            try
            {
                got = HostmmPkg.Quote(HostmmPkg.GetTransparentHugepageEnum(input));
            }
            catch (FormatException e)
            {
                got = "err " + e.Message;
            }
            Assert.Equal(line[(sep + 4)..], got);
        }
    }

    [Fact]
    public void CgroupParsing()
    {
        string[] mounts =
        [
            "proc /proc proc rw,nosuid 0 0",
            "cgroup /sys/fs/cgroup/memory cgroup rw,nosuid,memory 0 0",
        ];
        Assert.Equal("/sys/fs/cgroup/memory", HostmmPkg.CgroupRootDirectory("memory", mounts));
        Assert.Equal("no cgroup hierarchy mounted for controller cpu", Assert.Throws<FormatException>(() => HostmmPkg.CgroupRootDirectory("cpu", mounts)).Message);
        Assert.Equal("failed to parse /proc/self/mounts: unexpected EOF", Assert.Throws<FormatException>(() => HostmmPkg.CgroupRootDirectory("memory", ["a b c"])).Message);
        string[] cgroups = ["12:cpu,cpuacct:/a", "4:memory:/docker/x"];
        Assert.Equal("/docker/x", HostmmPkg.CurrentCgroup("memory", cgroups));
        Assert.Equal("failed to parse /proc/self/cgroup: line \"0::/:x\": got 4 fields, wanted 3", Assert.Throws<FormatException>(() => HostmmPkg.CurrentCgroup("memory", ["0::/:x"])).Message);
    }

    [Fact]
    public void CPUAndIOCounters()
    {
        var a = new CPUStats { UserTime = 5, SysTime = 7, VoluntarySwitches = 2 };
        a.Accumulate(new CPUStats { UserTime = 1, SysTime = 1, VoluntarySwitches = 1 });
        CPUStats d = a.DifferenceSince(new CPUStats { UserTime = 10 });
        Assert.Equal((-4L, 8L, 3UL), (d.UserTime, d.SysTime, d.VoluntarySwitches));
        var io = new IO();
        io.AccountReadSyscall(10);
        io.AccountReadSyscall(-1);
        io.AccountWriteIO(4);
        var sum = new IO();
        sum.Accumulate(io);
        sum.Accumulate(io);
        var copy = new IO();
        sum.Clone(copy);
        Assert.Equal((20UL, 4UL, 8UL), (copy.CharsRead.Load(), copy.ReadSyscalls.Load(), copy.BytesWritten.Load()));
    }

    [Fact]
    public void InitMapsSharedStats()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        UsagePkg.Init();
        MemoryLocked m = UsagePkg.MemoryAccounting!;
        ulong before = m.RTMemoryStats.LoadRTMapped();
        m.Inc(4096, MemoryKind.Mapped, 0);
        Assert.Equal(before + 4096, m.RTMemoryStats.LoadRTMapped());
        m.Dec(4096, MemoryKind.Mapped, 0);
        Assert.True(m.File >= 0);
    }
}
