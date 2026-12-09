// The real host of the KVM engine: system calls on Linux through
// Gvx.Interop. Guest entry (bluepill, ring0 SwitchToUser) is Go assembly
// that the port does not have, so SwitchToUser fails; everything up to it
// (VM and vCPU creation, memory slots, page tables, and register setup)
// runs on /dev/kvm.

using System.Runtime.InteropServices;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Ring0.Amd64;
using CpuidPkg = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>The KVM host operations on Linux.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("linux")]
internal sealed class LinuxKvmHost : IKvmHost
{
    private static Errno E(long r) => r < 0 ? (Errno)(int)-r : Errno.NOERRNO;

    /// <summary>
    /// Answers ring0's xgetbv(0) with arch_prctl(ARCH_GET_XCOMP_SUPP): the
    /// user state components the kernel enabled in XCR0. .NET cannot run
    /// xgetbv itself.
    /// </summary>
    internal static void InstallXGetBv()
    {
        const int archGetXcompSupp = 0x1021;
        if (KvmHost.ArchPrctlGet(archGetXcompSupp, out ulong mask) >= 0)
        {
            Gvx.Ring0.Amd64.Ring0.XGetBv = _ => mask;
        }
    }

    public ulong Ioctl(int fd, ulong request, ulong arg, out Errno errno)
    {
        long r = KvmHost.Ioctl(fd, request, arg);
        errno = E(r);
        return r < 0 ? 0 : (ulong)r;
    }

    public Errno IoctlBuf(int fd, ulong request, Span<byte> buf) => E(KvmHost.IoctlBuf(fd, request, buf));

    public ulong Mmap(ulong addr, ulong length, int prot, int flags, int fd, ulong offset, out Errno errno)
    {
        long r = Posix.Mmap((nint)addr, length, prot, flags, fd, (long)offset);
        errno = E(r);
        return r < 0 ? 0 : (ulong)r;
    }

    public Errno Munmap(ulong addr, ulong length) => E(Posix.Munmap((nint)addr, length));

    public Errno Close(int fd) => E(Posix.Close(fd));

    public Errno FutexWake(Vcpu c) => E(FutexHost.WakePrivate((nint)c.StateAddress, int.MaxValue));

    public Errno FutexWait(Vcpu c, uint state) => (Errno)FutexHost.WaitPrivate((nint)c.StateAddress, state, -1);

    public Errno Tgkill(int pid, int tid, int sig) => E(KvmHost.Tgkill(pid, tid, sig));

    public Errno Sigaltstack(Vcpu c) => E(KvmHost.Sigaltstack(KvmBytes.Of(ref c.SignalStack)));

    public ulong ArchPrctlGet(int code, out Errno errno)
    {
        errno = E(KvmHost.ArchPrctlGet(code, out ulong v));
        return v;
    }

    public Errno Sigprocmask(int how, ulong mask) => E(KvmHost.Sigprocmask(how, mask));

    public void SchedYield() => KvmHost.SchedYield();

    public ulong SigTimedWait(ulong mask, out Errno errno)
    {
        long r = KvmHost.SigTimedWait(mask);
        errno = E(r);
        return r < 0 ? 0 : (ulong)r;
    }

    public void WriteStderr(ReadOnlySpan<byte> b) => _ = Posix.Write(2, b);

    public void ExitGroup(int code) => KvmHost.ExitGroup(code);

    public long Seek(int fd, long offset, int whence, out Errno errno)
    {
        long r = Posix.Lseek(fd, offset, whence);
        errno = E(r);
        return r;
    }

    public int Read(int fd, Span<byte> buf, out Errno errno)
    {
        long r = Posix.Read(fd, buf);
        errno = E(r);
        return r < 0 ? 0 : (int)r;
    }

    public byte[] ReadMaps() => File.ReadAllBytes("/proc/self/maps");

    public int Getpid() => Environment.ProcessId;

    public ulong Tid() => HostThread.Current();

    public ulong Rdtsc() => CycleCounter.Read();

    public int Gomaxprocs() => (int)Gvx.Gomaxprocs.Gomaxprocs.Base();

    public FeatureSet HostFeatureSet() => CpuidPkg.HostFeatureSet();

    public ulong RdFsBase() => ArchPrctlGet(Abi.Linux.ARCH_GET_FS, out _);

    public ulong RdGsBase() => ArchPrctlGet(Abi.Linux.ARCH_GET_GS, out _);

    public ushort GetCS() => 0x33;

    public ulong AddrOfStart() => 0;

    public void Bluepill(Vcpu c)
    {
        // The guest entry is not ported; host page table changes need no
        // guest mode here.
    }

    public Vector SwitchToUser(Vcpu c, in SwitchOpts opts) =>
        throw new PlatformNotSupportedException("kvm: guest entry (bluepill and ring0 SwitchToUser) is not ported");

    public ulong ReadCR2() => 0;

    public (ulong Code, bool User) ErrorCode(Vcpu c) => (0, false);

    public ulong ReadDR6() => 0;

    public void WriteDR6(ulong v)
    {
    }

    public Exception? ReplaceSigsys() => new PlatformNotSupportedException("kvm: the mmap trap handler is not ported");

    public void TraceMachinePool(uint index)
    {
    }

    public void InstallMmapTrap() =>
        throw new PlatformNotSupportedException("kvm: the mmap trap handler is not ported");
}
