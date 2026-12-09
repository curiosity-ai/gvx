// Tests for Gvx.Sighandling, Gvx.Coretag, and Gvx.Eventfd (Go: pkg/sighandling,
// pkg/coretag, pkg/eventfd). These act on the test process, so they check
// that the port agrees with the kernel's own view rather than golden data.

using System.Collections.Concurrent;
using Gvx.Coretag;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Hostsyscall;
using Gvx.Interop;
using SH = Gvx.Sighandling.Sighandling;

namespace Gvx.Tests;

[Collection("fdnotifier")]
public sealed class HostSignalTests
{
    private const int SIGSEGV = 11, SIGUSR1 = 10, SIGUSR2 = 12, SIGCHLD = 17;

    private static Errno Kill(int sig) =>
        Hostsyscall.Hostsyscall.RawSyscallErrno(Sysno.Kill < 0 ? 0 : (ulong)Sysno.Kill, (ulong)Environment.ProcessId, (ulong)sig, 0);

    [Fact]
    public void ForwardedSignals()
    {
        int[] forwarded = [.. Enumerable.Range(0, 40).Where(SH.IsForwarded)];
        Assert.Equal([1, 2, 3, 10, 12, 14, 15, 16, 18, 20, 21, 22, 24, 25, 26, 27, 28, 29, 30, 31], forwarded);
    }

    [Fact]
    public void StartSignalForwardingDeliversSignals()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "raw signal numbers are Linux numbers");
        var got = new ConcurrentQueue<int>();
        using var seen = new SemaphoreSlim(0);
        Action stop = SH.StartSignalForwarding(sig =>
        {
            got.Enqueue(sig);
            seen.Release();
        });
        try
        {
            Assert.Equal(Errno.NOERRNO, Kill(SIGUSR1));
            Assert.True(seen.Wait(10_000, TestContext.Current.CancellationToken));
            Assert.Equal(Errno.NOERRNO, Kill(SIGUSR2));
            Assert.True(seen.Wait(10_000, TestContext.Current.CancellationToken));
        }
        finally
        {
            stop();
        }
        Assert.Equal([SIGUSR1, SIGUSR2], got.ToArray());
    }

    [Fact]
    public void IgnoreChildStopSetsTheFlag()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "rt_sigaction");
        Assert.Equal(Errno.NOERRNO, SH.IgnoreChildStop());
        Assert.Equal(Errno.NOERRNO, Gvx.Sighandling.Sighandling.GetAction(SIGCHLD, out _, out ulong flags));
        Assert.Equal(1UL, flags & 1);
    }

    [Fact]
    public void ReplaceSignalHandler()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "rt_sigaction");
        // SIGUSR2 has no handler while nothing forwards it.
        Assert.Equal(Errno.NOERRNO, Gvx.Sighandling.Sighandling.GetAction(SIGUSR2, out ulong h2, out _));
        if (h2 == 0)
        {
            var e = Assert.Throws<Gvx.Sighandling.SighandlingException>(() => SH.ReplaceSignalHandler(SIGUSR2, 1, out _));
            Assert.Equal("previous handler for signal c isn't set", e.Message);
        }
        // The .NET runtime handles SIGSEGV for NullReferenceException; swap its handler with itself.
        Assert.Equal(Errno.NOERRNO, Gvx.Sighandling.Sighandling.GetAction(SIGSEGV, out ulong h, out _));
        Assert.NotEqual(0UL, h);
        Assert.Equal(Errno.NOERRNO, SH.ReplaceSignalHandler(SIGSEGV, h, out ulong previous));
        Assert.Equal(h, previous);
        Assert.Equal(Errno.EINVAL, SH.ReplaceSignalHandler(0, 1, out _));
    }

    [Fact]
    public void CoretagAgreesAcrossThreads()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "PR_SCHED_CORE");
        try
        {
            Coretag.Coretag.Get();
        }
        catch (CoretagException e)
        {
            // Kernels without CONFIG_SCHED_CORE, or older than 5.14, reject PR_SCHED_CORE.
            Assert.Contains(e.Errno, new[] { Errno.EINVAL, Errno.ENODEV, Errno.EPERM, Errno.ENOSYS });
            Assert.StartsWith("prctl(PR_SCHED_CORE, PR_SCHED_CORE_GET, 0, PR_SCHED_CORE_SCOPE_THREAD): ", e.Message, StringComparison.Ordinal);
            Assert.Skip($"host has no core scheduling: {e.Errno}");
        }
        // A thread that exists before Enable must receive the tag too.
        using var go = new ManualResetEventSlim();
        ulong before = 1;
        var early = new Thread(() =>
        {
            go.Wait();
            before = Coretag.Coretag.Get();
        });
        early.Start();
        ulong tag = Coretag.Coretag.Enable();
        Assert.NotEqual(0UL, tag);
        Assert.Equal(tag, Coretag.Coretag.Get());
        go.Set();
        early.Join();
        Assert.Equal(tag, before);
        ulong later = 0;
        var t = new Thread(() => later = Coretag.Coretag.Get());
        t.Start();
        t.Join();
        Assert.Equal(tag, later);
    }

    private sealed class Ctrl(bool enabled) : IMMIOController
    {
        public int Closed;

        public bool Enabled() => enabled;

        public void Close(Eventfd ev) => Closed++;
    }

    [Fact]
    public void EventfdReadWrite()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "eventfd");
        Assert.Equal(Errno.NOERRNO, Eventfd.Create(out Eventfd ev));
        Assert.Equal(Errno.NOERRNO, ev.Notify());
        Assert.Equal(Errno.NOERRNO, ev.Write(5));
        Assert.Equal(Errno.NOERRNO, ev.Read(out ulong v));
        Assert.Equal(6UL, v);
        Eventfd d = ev.Dup();
        Assert.Equal(Errno.NOERRNO, d.Write(7));
        Assert.Equal(Errno.NOERRNO, ev.Read(out v));
        Assert.Equal(7UL, v);
        Assert.Equal(Errno.NOERRNO, d.Close());
        Assert.Equal("no MMIO address set", Assert.Throws<EventfdException>(() => ev.MMIOWrite(1)).Message);
        byte[] page = GC.AllocateArray<byte>(8, pinned: true);
        var ctrl = new Ctrl(false);
        ev.EnableMMIO(System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(page, 0), ctrl);
        Assert.Equal("MMIO is temporarily disabled", Assert.Throws<EventfdException>(() => ev.MMIOWrite(1)).Message);
        // A disabled controller falls back to the system call.
        Assert.Equal(Errno.NOERRNO, ev.Write(3));
        Assert.Equal(Errno.NOERRNO, ev.Read(out v));
        Assert.Equal(3UL, v);
        Assert.Equal(Errno.NOERRNO, ev.Close());
        Assert.Equal(1, ctrl.Closed);
        // A closed descriptor reports EBADF. Close -1 rather than ev.FD: another
        // test may have reused that number, and closing it would close theirs.
        Assert.Equal(Errno.EBADF, Eventfd.Wrap(-1).Close());
        var on = new Ctrl(true);
        Eventfd m = Eventfd.Wrap(-1);
        m.EnableMMIO(System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(page, 0), on);
        Assert.Equal(Errno.NOERRNO, m.Write(0x0102030405060708));
        Assert.Equal(0x0102030405060708UL, BitConverter.ToUInt64(page));
        m.DisableMMIO();
        Assert.Equal(0, m.MMIOAddr);
    }
}
