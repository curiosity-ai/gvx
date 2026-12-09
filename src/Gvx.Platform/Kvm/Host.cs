// The host seam of the KVM engine. Go issues raw system calls from the
// package (hostsyscall, unix, hosttid, ktime.Rdtsc) and enters the guest
// through assembly (bluepill, ring0 SwitchToUser, the debug registers). The
// port routes each of them through IKvmHost, in the order Go makes them, so
// that a scripted host replays oracle/kvmshadow and LinuxKvmHost runs them
// on /dev/kvm.

using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Ring0.Amd64;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>The host operations of the KVM engine.</summary>
public interface IKvmHost
{
    /// <summary>ioctl(fd, request, arg) with an integer argument; returns the result.</summary>
    ulong Ioctl(int fd, ulong request, ulong arg, out Errno errno);

    /// <summary>ioctl(fd, request, buf) with a pointer to buf, which the call may change.</summary>
    Errno IoctlBuf(int fd, ulong request, Span<byte> buf);

    /// <summary>mmap(2); returns the address.</summary>
    ulong Mmap(ulong addr, ulong length, int prot, int flags, int fd, ulong offset, out Errno errno);

    /// <summary>munmap(2).</summary>
    Errno Munmap(ulong addr, ulong length);

    /// <summary>close(2).</summary>
    Errno Close(int fd);

    /// <summary>FUTEX_WAKE on the state word of c, waking every waiter.</summary>
    Errno FutexWake(Vcpu c);

    /// <summary>FUTEX_WAIT on the state word of c while it holds state.</summary>
    Errno FutexWait(Vcpu c, uint state);

    /// <summary>tgkill(2).</summary>
    Errno Tgkill(int pid, int tid, int sig);

    /// <summary>sigaltstack(NULL, &amp;c.signalStack): records the alternate stack of this thread.</summary>
    Errno Sigaltstack(Vcpu c);

    /// <summary>arch_prctl(code, &amp;value) for ARCH_GET_FS and ARCH_GET_GS.</summary>
    ulong ArchPrctlGet(int code, out Errno errno);

    /// <summary>rt_sigprocmask(how, &amp;mask, NULL, 8) on this thread.</summary>
    Errno Sigprocmask(int how, ulong mask);

    /// <summary>sched_yield(2).</summary>
    void SchedYield();

    /// <summary>rt_sigtimedwait(&amp;mask, NULL, &amp;zero, 8); returns the signal.</summary>
    ulong SigTimedWait(ulong mask, out Errno errno);

    /// <summary>write(2, b).</summary>
    void WriteStderr(ReadOnlySpan<byte> b);

    /// <summary>exit_group(2).</summary>
    void ExitGroup(int code);

    /// <summary>lseek(2) and read(2) on the /proc/self/maps descriptor of SealWithMmapTrap.</summary>
    long Seek(int fd, long offset, int whence, out Errno errno);

    int Read(int fd, Span<byte> buf, out Errno errno);

    /// <summary>The contents of /proc/self/maps (Go opens the file each time).</summary>
    byte[] ReadMaps();

    int Getpid();

    /// <summary>The host thread id (hosttid.Current).</summary>
    ulong Tid();

    /// <summary>The time stamp counter (ktime.Rdtsc).</summary>
    ulong Rdtsc();

    /// <summary>gomaxprocs.Base.</summary>
    int Gomaxprocs();

    /// <summary>cpuid.HostFeatureSet.</summary>
    FeatureSet HostFeatureSet();

    /// <summary>rdfsbase and rdgsbase.</summary>
    ulong RdFsBase();

    ulong RdGsBase();

    /// <summary>The code segment selector of the caller (getcs).</summary>
    ushort GetCS();

    /// <summary>The guest entry point (ring0.AddrOfStart).</summary>
    ulong AddrOfStart();

    /// <summary>Puts c in guest mode (bluepill).</summary>
    void Bluepill(Vcpu c);

    /// <summary>Runs user code on c until an exit (ring0 CPU.SwitchToUser).</summary>
    Vector SwitchToUser(Vcpu c, in SwitchOpts opts);

    /// <summary>CR2 of the last fault (ring0.ReadCR2).</summary>
    ulong ReadCR2();

    /// <summary>The error code of the last exception (ring0 CPU.ErrorCode).</summary>
    (ulong Code, bool User) ErrorCode(Vcpu c);

    /// <summary>The debug status register (rdDR6, wrDR6).</summary>
    ulong ReadDR6();

    void WriteDR6(ulong v);

    /// <summary>Installs the SIGSYS handler of the mmap trap.</summary>
    Exception? ReplaceSigsys();

    /// <summary>Installs the mmap trap filter (the body of seccompMmapRules' once).</summary>
    void InstallMmapTrap();

    /// <summary>Reports the machine pool slot that seccompMmapRules took; a trace for scripted hosts.</summary>
    void TraceMachinePool(uint index);
}

/// <summary>A Go runtime.throw: an unrecoverable engine failure.</summary>
public sealed class KvmThrowException(string message) : Exception(message);

/// <summary>A host errno returned as a Go error (unix.Errno); its text is the host's.</summary>
public sealed class KvmErrnoException(Errno errno) : Exception(errno.HostMessage())
{
    /// <summary>The errno.</summary>
    public Errno Errno { get; } = errno;
}
