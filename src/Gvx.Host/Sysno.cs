// Linux system call numbers that the host packages pass to syscall(2)
// (Go: unix.SYS_* for linux/amd64 and linux/arm64).

using System.Runtime.InteropServices;

namespace Gvx.Host;

/// <summary>Host system call numbers for the running architecture.</summary>
public static class Sysno
{
    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;

    public static readonly long Read = s_x64 ? 0 : 63;
    public static readonly long Write = s_x64 ? 1 : 64;
    public static readonly long Close = s_x64 ? 3 : 57;
    public static readonly long Mmap = s_x64 ? 9 : 222;
    public static readonly long Munmap = s_x64 ? 11 : 215;
    public static readonly long RtSigaction = s_x64 ? 13 : 134;
    public static readonly long SchedYield = s_x64 ? 24 : 124;
    public static readonly long Dup = s_x64 ? 32 : 23;
    public static readonly long Getpid = s_x64 ? 39 : 172;
    public static readonly long Kill = s_x64 ? 62 : 129;
    public static readonly long Uname = s_x64 ? 63 : 160;
    public static readonly long Getppid = s_x64 ? 110 : 173;
    public static readonly long Prctl = s_x64 ? 157 : 167;
    public static readonly long Gettid = s_x64 ? 186 : 178;
    public static readonly long Eventfd2 = s_x64 ? 290 : 19;
    public static readonly long RtTgsigqueueinfo = s_x64 ? 297 : 240;
    public static readonly long Getrandom = s_x64 ? 318 : 278;
    public static readonly long Membarrier = s_x64 ? 324 : 283;
    public static readonly long Flock = s_x64 ? 73 : 32;
    public static readonly long Setns = s_x64 ? 308 : 268;
    public static readonly long Mprotect = s_x64 ? 10 : 226;
    public static readonly long RtSigprocmask = s_x64 ? 14 : 135;
    public static readonly long Clone = s_x64 ? 56 : 220;
    public static readonly long Execve = s_x64 ? 59 : 221;
    public static readonly long Execveat = s_x64 ? 322 : 281;
    public static readonly long Exit = s_x64 ? 60 : 93;
    public static readonly long Wait4 = s_x64 ? 61 : 260;
    public static readonly long Gettimeofday = s_x64 ? 96 : 169;
    public static readonly long Ptrace = s_x64 ? 101 : 117;
    public static readonly long Setsid = s_x64 ? 112 : 157;
    public static readonly long Tgkill = s_x64 ? 234 : 131;
    public static readonly long Getcpu = s_x64 ? 309 : 168;
    public static readonly long RtSigreturn = s_x64 ? 15 : 139;
    public static readonly long Futex = s_x64 ? 202 : 98;
    public static readonly long Sigaltstack = s_x64 ? 131 : 132;
    public static readonly long ExitGroup = s_x64 ? 231 : 94;

    /// <summary>time(2); arm64 has none, so -1 there.</summary>
    public static readonly long Time = s_x64 ? 201 : -1;

    /// <summary>arch_prctl(2); arm64 has none, so -1 there.</summary>
    public static readonly long ArchPrctl = s_x64 ? 158 : -1;
    public static readonly long PidfdSendSignal = 424;
    public static readonly long PidfdOpen = 434;
    public static readonly long Pread64 = s_x64 ? 17 : 67;
    public static readonly long Pwrite64 = s_x64 ? 18 : 68;
    public static readonly long Preadv2 = s_x64 ? 327 : 286;
    public static readonly long Pwritev2 = s_x64 ? 328 : 287;
    public static readonly long IoSetup = s_x64 ? 206 : 0;
    public static readonly long IoDestroy = s_x64 ? 207 : 1;
    public static readonly long IoGetevents = s_x64 ? 208 : 4;
    public static readonly long IoSubmit = s_x64 ? 209 : 2;

    /// <summary>Looks up a number by its Go name without the SYS_ prefix, or returns -1.</summary>
    public static long ByName(string name) => name switch
    {
        "READ" => Read,
        "WRITE" => Write,
        "CLOSE" => Close,
        "MMAP" => Mmap,
        "MUNMAP" => Munmap,
        "RT_SIGACTION" => RtSigaction,
        "SCHED_YIELD" => SchedYield,
        "DUP" => Dup,
        "GETPID" => Getpid,
        "KILL" => Kill,
        "UNAME" => Uname,
        "GETPPID" => Getppid,
        "PRCTL" => Prctl,
        "GETTID" => Gettid,
        "EVENTFD2" => Eventfd2,
        "RT_TGSIGQUEUEINFO" => RtTgsigqueueinfo,
        "GETRANDOM" => Getrandom,
        "MEMBARRIER" => Membarrier,
        "PREAD64" => Pread64,
        "PWRITE64" => Pwrite64,
        "PREADV2" => Preadv2,
        "PWRITEV2" => Pwritev2,
        "IO_SETUP" => IoSetup,
        "IO_DESTROY" => IoDestroy,
        "IO_GETEVENTS" => IoGetevents,
        "IO_SUBMIT" => IoSubmit,
        "MPROTECT" => Mprotect,
        "RT_SIGPROCMASK" => RtSigprocmask,
        "CLONE" => Clone,
        "EXECVE" => Execve,
        "EXECVEAT" => Execveat,
        "EXIT" => Exit,
        "WAIT4" => Wait4,
        "GETTIMEOFDAY" => Gettimeofday,
        "PTRACE" => Ptrace,
        "SETSID" => Setsid,
        "TGKILL" => Tgkill,
        "GETCPU" => Getcpu,
        "RT_SIGRETURN" => RtSigreturn,
        "FUTEX" => Futex,
        "SIGALTSTACK" => Sigaltstack,
        "EXIT_GROUP" => ExitGroup,
        "TIME" => Time,
        "ARCH_PRCTL" => ArchPrctl,
        _ => -1,
    };
}
