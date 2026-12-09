// The host seam of the SlimVM engine. Go issues raw system calls from the
// package (hostsyscall, syscall, hosttid) and enters the guest through
// assembly (bluepill, ring0 SwitchToUser, MSR writes, halt). The port routes
// each of them through ISlimvmHost, in the order Go makes them, so that a
// scripted host replays oracle/slimvmshadow and LinuxSlimvmHost runs them on
// /dev/slimvm.

using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Ring0.Amd64;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>The host operations of the SlimVM engine.</summary>
public interface ISlimvmHost
{
    /// <summary>ioctl(fd, request, arg); arg is an integer or the address of a pinned structure.</summary>
    ulong Ioctl(int fd, ulong request, ulong arg, out Errno errno);

    /// <summary>mmap(2); returns the address.</summary>
    ulong Mmap(ulong addr, ulong length, int prot, int flags, int fd, ulong offset, out Errno errno);

    /// <summary>madvise(2).</summary>
    Errno Madvise(ulong addr, ulong length, int advice);

    /// <summary>gettimeofday(2); returns the seconds.</summary>
    long Gettimeofday(out Errno errno);

    /// <summary>FUTEX_WAKE on the word at addr, waking every waiter.</summary>
    Errno FutexWake(ulong addr);

    /// <summary>FUTEX_WAIT on the word at addr while it holds val, for at most timeoutSec seconds.</summary>
    Errno FutexWait(ulong addr, uint val, long timeoutSec);

    /// <summary>tgkill(2).</summary>
    Errno Tgkill(int pid, int tid, int sig);

    /// <summary>arch_prctl(code, &amp;value) for ARCH_GET_FS and ARCH_GET_GS.</summary>
    ulong ArchPrctlGet(int code, out Errno errno);

    /// <summary>write(2, b).</summary>
    void WriteStderr(ReadOnlySpan<byte> b);

    /// <summary>exit_group(2).</summary>
    void ExitGroup(int code);

    int Getpid();

    /// <summary>The host thread id (hosttid.Current).</summary>
    ulong Tid();

    /// <summary>gomaxprocs.Base.</summary>
    int Gomaxprocs();

    /// <summary>cpuid.HostFeatureSet.</summary>
    FeatureSet HostFeatureSet();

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

    /// <summary>Turns CPUID faulting on or off in the guest (ring0.SetCPUIDFaulting).</summary>
    bool SetCPUIDFaulting(bool on);

    /// <summary>Halts the guest and reloads the host segment (ring0.HaltAndWriteFSBase).</summary>
    void HaltAndWriteFSBase(ref PtraceRegs regs);

    /// <summary>Installs the bluepill signal handler (sighandling.ReplaceSignalHandler).</summary>
    Exception? ReplaceSignalHandler(int sig);
}

/// <summary>A Go runtime.throw: an unrecoverable engine failure.</summary>
public sealed class SlimvmThrowException(string message) : Exception(message);

/// <summary>A host errno returned as a Go error (unix.Errno); its text is the host's.</summary>
public sealed class SlimvmErrnoException(Errno errno) : Exception(errno.HostMessage())
{
    /// <summary>The errno.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>A general protection fault that may be a CPUID instruction (tryCPUIDError).</summary>
public sealed class SlimvmTryCPUIDError() : Exception("cpuid emulation failed");
