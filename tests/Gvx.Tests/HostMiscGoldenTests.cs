// Differential tests for Gvx.Hostsyscall, Gvx.Runsc.Coretagprime, and
// Gvx.Sentry.Hostmm (Go: pkg/hostsyscall, runsc/coretagprime,
// pkg/sentry/hostmm) against tests/golden/{hostsyscall,coretagprime,hostmm}.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Hostmm;
using HS = Gvx.Hostsyscall.Hostsyscall;
using HM = Gvx.Sentry.Hostmm.Hostmm;

namespace Gvx.Tests;

public sealed class HostMiscGoldenTests
{
    [Fact]
    public void HostsyscallVectors()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "raw Linux system calls");
        int n = 0;
        foreach (string line in Golden.Lines("hostsyscall", "vectors.txt"))
        {
            int bar = line.IndexOf(" | ", StringComparison.Ordinal);
            string[] f = line[..bar].Split(' ');
            ulong nr = f[1] == "BOGUS" ? 100000 : (ulong)Sysno.ByName(f[1]);
            ulong[] a = [.. f[2..].Select(x => ulong.Parse(x, CultureInfo.InvariantCulture))];
            ulong r1 = 0;
            Errno e = f[0] switch
            {
                "RawSyscall" => HS.RawSyscall(nr, a[0], a[1], a[2], out r1),
                "RawSyscall6" => HS.RawSyscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5], out r1),
                "RawSyscallErrno" => HS.RawSyscallErrno(nr, a[0], a[1], a[2]),
                _ => HS.RawSyscallErrno6(nr, a[0], a[1], a[2], a[3], a[4], a[5]),
            };
            string r = f[1] == "GETPID" && r1 == (ulong)Environment.ProcessId ? "pid" : r1.ToString(CultureInfo.InvariantCulture);
            Assert.Equal(line[(bar + 3)..], $"{r} {(uint)e}");
            n++;
        }
        Assert.True(n > 10);
    }

    [Fact]
    public void HostsyscallDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "raw Linux system calls");
        ulong nr = (ulong)Sysno.Getpid;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                HS.RawSyscall(nr, 0, 0, 0, out _);
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void CoretagprimeArgs()
    {
        int n = 0;
        foreach (string line in Golden.Lines("coretagprime", "args.txt"))
        {
            int bar = line.LastIndexOf(" | ", StringComparison.Ordinal);
            string joined = line[..bar];
            string[] args = joined.Length == 0 ? [] : joined.Split('|');
            Assert.Equal(line[(bar + 3)..], Runsc.Coretagprime.Coretagprime.IsCoreTagsCreate(args) ? "true" : "false");
            n++;
        }
        Assert.True(n > 10);
    }

    [Fact]
    public void TransparentHugepageEnum()
    {
        foreach (string line in Golden.Lines("hostmm", "thp.txt"))
        {
            int bar = line.IndexOf(" | ", StringComparison.Ordinal);
            string data = Encoding.Latin1.GetString(Convert.FromHexString(line[..bar]));
            string want = line[(bar + 3)..];
            string got;
            try
            {
                got = "ok " + Convert.ToHexStringLower(Encoding.Latin1.GetBytes(HM.GetTransparentHugepageEnum(data)));
            }
            catch (HostmmException e)
            {
                got = "err " + e.Message;
            }
            Assert.Equal(want, got);
        }
    }

    [Fact]
    public void LiveTransparentHugepage()
    {
        const string path = "/sys/kernel/mm/transparent_hugepage/enabled";
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists(path), "needs THP");
        string opt = HM.ReadTransparentHugepageEnum("enabled");
        Assert.Contains($"[{opt}]", File.ReadAllText(path), StringComparison.Ordinal);
    }

    [Fact]
    public void CgroupParsing()
    {
        const string mounts = "proc /proc proc rw 0 0\ncgroup /sys/fs/cgroup/cpu cgroup rw,cpu,cpuacct 0 0\ncgroup /sys/fs/cgroup/memory cgroup rw,nosuid,memory 0 0\n";
        Assert.Equal("/sys/fs/cgroup/memory", HM.CgroupRootDirectory("memory", mounts));
        Assert.Equal("no cgroup hierarchy mounted for controller pids", Assert.Throws<HostmmException>(() => HM.CgroupRootDirectory("pids", mounts)).Message);
        Assert.Equal("failed to parse /proc/self/mounts: unexpected EOF", Assert.Throws<HostmmException>(() => HM.CgroupRootDirectory("memory", "a b c\n")).Message);
        const string cgroups = "12:cpu,cpuacct:/a\n4:memory:/user.slice/x\n0::/init.scope\n";
        Assert.Equal("/user.slice/x", HM.CurrentCgroup("memory", cgroups));
        Assert.Equal("/init.scope", HM.CurrentCgroup("", cgroups));
        Assert.Equal("failed to parse /proc/self/cgroup: line \"1:a:b:c\": got 4 fields, wanted 3",
            Assert.Throws<HostmmException>(() => HM.CurrentCgroup("x", "1:a:b:c\n")).Message);
        Assert.Equal("not a member of a cgroup hierarchy for controller pids", Assert.Throws<HostmmException>(() => HM.CurrentCgroup("pids", cgroups)).Message);
    }

    [Fact]
    public async Task MembarrierProbeAgreesWithQuery()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "membarrier");
        long supported = Posix.RawSyscall6(Sysno.Membarrier, 0, 0, 0, 0, 0, 0);
        HostMemBarrier mb = await HM.Probe(false);
        Assert.Equal(supported > 0 && (supported & 1) != 0, mb.HaveGlobalMemoryBarrier());
        Assert.False(mb.HaveProcessMemoryBarrier());
        Assert.Throws<InvalidOperationException>(() => mb.ProcessMemoryBarrier());
        if (mb.HaveGlobalMemoryBarrier())
        {
            Assert.Equal(Errno.NOERRNO, mb.GlobalMemoryBarrier());
        }
        HostMemBarrier pe = HM.ProbeNow(true);
        if (pe.HaveProcessMemoryBarrier())
        {
            Assert.Equal(Errno.NOERRNO, pe.ProcessMemoryBarrier());
        }
    }

    [Fact]
    public void IMAWorkAround()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "memfd");
        Assert.Equal(Errno.NOERRNO, Memutil.Memutil.CreateMemFD("ima", 1, out long fd));
        try
        {
            Assert.Equal(0, Posix.Ftruncate((int)fd, 1 << 20));
            HM.IMAWorkAroundForMemFile((ulong)fd);
            // A bad descriptor only logs.
            HM.IMAWorkAroundForMemFile(ulong.MaxValue >> 1);
        }
        finally
        {
            Posix.Close((int)fd);
        }
    }
}
