// Stubs for syscalls of pkg/sentry/syscalls/linux whose implementation is
// not ported yet. Each returns ENOSYS and counts as unimplemented. Remove a
// stub when its port lands.

using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private static Errno NotPorted(KTask t, ulong sysno, out ulong rval, out SyscallControl? ctrl)
    {
        UnimplementedCounter.EmitEvent(t, sysno);
        rval = 0;
        ctrl = null;
        return Errno.ENOSYS;
    }

    internal static Errno AFSSyscall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Accept(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Accept4(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Alarm(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ArchPrctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Bind(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Bpf(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Brk(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Capget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Capset(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ClockGetres(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ClockGettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ClockNanosleep(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ClockSettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Clone(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Clone3(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Connect(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno CopyFileRange(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Execve(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Execveat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Exit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ExitGroup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno FSConfig(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno FSMount(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno FSOpen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Fork(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Futex(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno GetMempolicy(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno GetPeerName(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno GetRandom(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno GetRobustList(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno GetSockName(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno GetSockOpt(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getcpu(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getegid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Geteuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getgroups(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getitimer(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getpgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getpgrp(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getpid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getppid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getpriority(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getresgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getresuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getrlimit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getrusage(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getsid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Gettid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Gettimeofday(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Getuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IOPrioget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IOPrioset(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IOUringEnter(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IOUringSetup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IoCancel(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IoDestroy(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IoGetevents(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IoSetup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno IoSubmit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Keyctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Kill(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno LandlockAddRule(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno LandlockCreateRuleset(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno LandlockRestrictSelf(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Listen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Madvise(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mbind(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Membarrier(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mincore(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mlock(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mlock2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mlockall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mmap(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno MoveMount(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mprotect(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno MqOpen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno MqUnlink(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Mremap(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Msgctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Msgget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Msgrcv(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Msgsnd(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Msync(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Munlock(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Munlockall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Munmap(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Nanosleep(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno OpenTree(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno PIDFDGetFD(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno PIDFDOpen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno PIDFDSendSignal(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Pause(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Personality(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Prctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Prlimit64(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ProcessVMReadv(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno ProcessVMWritev(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Ptrace(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RSeq(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RecvFrom(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RecvMMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RecvMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RestartSyscall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigaction(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigpending(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigprocmask(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigqueueinfo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigreturn(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigsuspend(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtSigtimedwait(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno RtTgsigqueueinfo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedGetPriorityMax(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedGetPriorityMin(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedGetaffinity(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedGetattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedGetparam(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedGetscheduler(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedSetaffinity(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedSetattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedSetscheduler(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SchedYield(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Seccomp(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Semctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Semget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Semop(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Semtimedop(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SendMMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SendMsg(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SendTo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Sendfile(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SetMempolicy(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SetRobustList(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SetSockOpt(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SetTidAddress(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setdomainname(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setfsgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setfsuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setgroups(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Sethostname(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setitimer(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setns(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setpgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setpriority(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setregid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setresgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setresuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setreuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setrlimit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setsid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Setuid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Shmat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Shmctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Shmdt(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Shmget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Shutdown(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Sigaltstack(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Signalfd(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Signalfd4(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Socket(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SocketPair(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Splice(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Sysinfo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Syslog(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Tee(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Tgkill(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Time(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno TimerCreate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno TimerDelete(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno TimerGetoverrun(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno TimerGettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno TimerSettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Times(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Tkill(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Uname(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Unshare(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Vfork(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Wait4(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno Waitid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SyslogXplat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

    internal static Errno SysinfoXplat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) => NotPorted(t, sysno, out rval, out ctrl);

}
