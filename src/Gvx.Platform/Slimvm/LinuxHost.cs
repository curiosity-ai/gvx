// The real host of the SlimVM engine: system calls on Linux through
// Gvx.Interop (the calls the KVM engine already uses). Guest entry
// (bluepill, ring0 SwitchToUser, MSR writes, halt) is Go assembly that the
// port does not have, so SwitchToUser fails; everything up to it (machine
// setup, vCPU creation, and page tables) runs on /dev/slimvm.

using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Ring0.Amd64;
using CpuidPkg = Gvx.Cpuid.Amd64.Cpuid;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>The SlimVM host operations on Linux.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
internal sealed class LinuxSlimvmHost : ISlimvmHost
{
    private static Errno E(long r) => r < 0 ? (Errno)(int)-r : Errno.NOERRNO;

    public ulong Ioctl(int fd, ulong request, ulong arg, out Errno errno)
    {
        long r = KvmHost.Ioctl(fd, request, arg);
        errno = E(r);
        return r < 0 ? 0 : (ulong)r;
    }

    public ulong Mmap(ulong addr, ulong length, int prot, int flags, int fd, ulong offset, out Errno errno)
    {
        long r = Posix.Mmap((nint)addr, length, prot, flags, fd, (long)offset);
        errno = E(r);
        return r < 0 ? 0 : (ulong)r;
    }

    public Errno Madvise(ulong addr, ulong length, int advice) => E(Posix.Madvise((nint)addr, length, advice));

    // gettimeofday(2) cannot fail with a valid buffer; the wall clock gives
    // the same seconds.
    public long Gettimeofday(out Errno errno)
    {
        errno = Errno.NOERRNO;
        return DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    }

    public Errno FutexWake(ulong addr) => E(FutexHost.WakePrivate((nint)addr, int.MaxValue));

    public Errno FutexWait(ulong addr, uint val, long timeoutSec) => (Errno)FutexHost.WaitPrivate((nint)addr, val, timeoutSec * 1_000_000_000);

    public Errno Tgkill(int pid, int tid, int sig) => E(KvmHost.Tgkill(pid, tid, sig));

    public ulong ArchPrctlGet(int code, out Errno errno)
    {
        errno = E(KvmHost.ArchPrctlGet(code, out ulong v));
        return v;
    }

    public void WriteStderr(ReadOnlySpan<byte> b) => _ = Posix.Write(2, b);

    public void ExitGroup(int code) => KvmHost.ExitGroup(code);

    public int Getpid() => Environment.ProcessId;

    public ulong Tid() => HostThread.Current();

    public int Gomaxprocs() => (int)Gvx.Gomaxprocs.Gomaxprocs.Base();

    public FeatureSet HostFeatureSet() => CpuidPkg.HostFeatureSet();

    public ulong AddrOfStart() => 0;

    public void Bluepill(Vcpu c)
    {
        // The guest entry is not ported.
    }

    public Vector SwitchToUser(Vcpu c, in SwitchOpts opts) =>
        throw new PlatformNotSupportedException("slimvm: guest entry (bluepill and ring0 SwitchToUser) is not ported");

    public ulong ReadCR2() => 0;

    public (ulong Code, bool User) ErrorCode(Vcpu c) => (0, false);

    public bool SetCPUIDFaulting(bool on) => false;

    public void HaltAndWriteFSBase(ref PtraceRegs regs) =>
        throw new PlatformNotSupportedException("slimvm: guest halt is not ported");

    // The handler enters the bluepill from a guest fault, which needs the
    // guest entry; with none, no such signal arises, so nothing is installed.
    public Exception? ReplaceSignalHandler(int sig) => null;
}
