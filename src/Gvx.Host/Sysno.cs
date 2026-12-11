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
    public static readonly long InotifyInit1 = s_x64 ? 294 : 26;
    public static readonly long InotifyAddWatch = s_x64 ? 254 : 27;
    public static readonly long RtTgsigqueueinfo = s_x64 ? 297 : 240;
    public static readonly long Getrandom = s_x64 ? 318 : 278;
    public static readonly long Membarrier = s_x64 ? 324 : 283;
    public static readonly long Flock = s_x64 ? 73 : 32;
    public static readonly long Setns = s_x64 ? 308 : 268;
    public static readonly long Unshare = s_x64 ? 272 : 97;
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

    // Numbers the gofer and its seccomp filters use (runsc/gofer).
    public static readonly long Accept4 = s_x64 ? 288 : 242;
    public static readonly long Bind = s_x64 ? 49 : 200;
    public static readonly long Brk = s_x64 ? 12 : 214;
    public static readonly long ClockGettime = s_x64 ? 228 : 113;
    public static readonly long ClockNanosleep = s_x64 ? 230 : 115;
    public static readonly long Clone3 = s_x64 ? 435 : 435;
    public static readonly long Connect = s_x64 ? 42 : 203;
    public static readonly long EpollCtl = s_x64 ? 233 : 21;
    public static readonly long EpollPwait = s_x64 ? 281 : 22;
    public static readonly long Fallocate = s_x64 ? 285 : 47;
    public static readonly long Fchmod = s_x64 ? 91 : 52;
    public static readonly long Fchmodat = s_x64 ? 268 : 53;
    public static readonly long Fchownat = s_x64 ? 260 : 54;
    public static readonly long Fcntl = s_x64 ? 72 : 25;
    public static readonly long Fgetxattr = s_x64 ? 193 : 10;
    public static readonly long Flistxattr = s_x64 ? 196 : 13;
    public static readonly long Fremovexattr = s_x64 ? 199 : 16;
    public static readonly long Fsetxattr = s_x64 ? 190 : 7;
    public static readonly long Fstatfs = s_x64 ? 138 : 44;
    public static readonly long Fsync = s_x64 ? 74 : 82;
    public static readonly long Ftruncate = s_x64 ? 77 : 46;
    public static readonly long Getdents64 = s_x64 ? 217 : 61;
    public static readonly long Geteuid = s_x64 ? 107 : 175;
    public static readonly long Getegid = s_x64 ? 108 : 177;
    public static readonly long Lgetxattr = s_x64 ? 192 : 9;
    public static readonly long Linkat = s_x64 ? 265 : 37;
    public static readonly long Listen = s_x64 ? 50 : 201;
    public static readonly long Llistxattr = s_x64 ? 195 : 12;
    public static readonly long Lremovexattr = s_x64 ? 198 : 15;
    public static readonly long Lseek = s_x64 ? 8 : 62;
    public static readonly long Lsetxattr = s_x64 ? 189 : 6;
    public static readonly long Madvise = s_x64 ? 28 : 233;
    public static readonly long MemfdCreate = s_x64 ? 319 : 279;
    public static readonly long Mkdirat = s_x64 ? 258 : 34;
    public static readonly long Mknodat = s_x64 ? 259 : 33;
    public static readonly long Munlock = s_x64 ? 150 : 229;
    public static readonly long Nanosleep = s_x64 ? 35 : 101;
    public static readonly long Newfstatat = s_x64 ? 262 : 79;
    public static readonly long Openat = s_x64 ? 257 : 56;
    public static readonly long Openat2 = s_x64 ? 437 : 437;
    public static readonly long Ppoll = s_x64 ? 271 : 73;
    public static readonly long Readlinkat = s_x64 ? 267 : 78;
    public static readonly long Recvmsg = s_x64 ? 47 : 212;
    public static readonly long Renameat2 = s_x64 ? 316 : 276;
    public static readonly long RestartSyscall = s_x64 ? 219 : 128;
    public static readonly long Rseq = s_x64 ? 334 : 293;
    public static readonly long SchedGetaffinity = s_x64 ? 204 : 123;
    public static readonly long Sendmsg = s_x64 ? 46 : 211;
    public static readonly long Setgroups = s_x64 ? 116 : 159;
    public static readonly long Setitimer = s_x64 ? 38 : 103;
    public static readonly long Setregid = s_x64 ? 114 : 143;
    public static readonly long Setreuid = s_x64 ? 113 : 145;
    public static readonly long SetRobustList = s_x64 ? 273 : 99;
    public static readonly long Shutdown = s_x64 ? 48 : 210;
    public static readonly long Socket = s_x64 ? 41 : 198;
    public static readonly long Socketpair = s_x64 ? 53 : 199;
    public static readonly long Statx = s_x64 ? 332 : 291;
    public static readonly long Symlinkat = s_x64 ? 266 : 36;
    public static readonly long TimerCreate = s_x64 ? 222 : 107;
    public static readonly long TimerDelete = s_x64 ? 226 : 111;
    public static readonly long TimerSettime = s_x64 ? 223 : 110;
    public static readonly long Umask = s_x64 ? 95 : 166;
    public static readonly long Unlinkat = s_x64 ? 263 : 35;
    public static readonly long Utimensat = s_x64 ? 280 : 88;

    // The syscalls of the Sentry filters of runsc/boot/filter/config.
    public static readonly long Dup3 = s_x64 ? 292 : 24;
    public static readonly long EpollCreate1 = s_x64 ? 291 : 20;
    public static readonly long Fstat = s_x64 ? 5 : 80;
    public static readonly long Fdatasync = s_x64 ? 75 : 83;
    public static readonly long Getsockopt = s_x64 ? 55 : 209;
    public static readonly long Setsockopt = s_x64 ? 54 : 208;
    public static readonly long Ioctl = s_x64 ? 16 : 29;
    public static readonly long Mincore = s_x64 ? 27 : 232;
    public static readonly long Mlock = s_x64 ? 149 : 228;
    public static readonly long Readv = s_x64 ? 19 : 65;
    public static readonly long Writev = s_x64 ? 20 : 66;
    public static readonly long Recvmmsg = s_x64 ? 299 : 243;
    public static readonly long Sendmmsg = s_x64 ? 307 : 269;
    public static readonly long Tee = s_x64 ? 276 : 77;
    public static readonly long Getpeername = s_x64 ? 52 : 205;
    public static readonly long Getsockname = s_x64 ? 51 : 204;
    public static readonly long Recvfrom = s_x64 ? 45 : 207;
    public static readonly long Sendto = s_x64 ? 44 : 206;
    public static readonly long Mremap = s_x64 ? 25 : 216;
    public static readonly long RtSigsuspend = s_x64 ? 130 : 133;
    public static readonly long RtSigtimedwait = s_x64 ? 128 : 137;

    /// <summary>epoll_wait(2); arm64 has none, so -1 there.</summary>
    public static readonly long EpollWait = s_x64 ? 232 : -1;
}
