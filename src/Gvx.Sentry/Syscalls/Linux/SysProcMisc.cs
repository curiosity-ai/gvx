// Port of pkg/sentry/syscalls/linux/sys_rlimit.go, sys_utsname.go,
// sys_random.go, sys_time.go, and sys_prctl.go. Stage 1 has no CPU-time
// clock timers, seccomp, or RLIMIT_CPU timers: clock_nanosleep on a CPU
// clock and PR_SET_SECCOMP return ENOSYS, and PR_GET_SECCOMP reports no
// filter.

using System.Security.Cryptography;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using ArchKind = Gvx.Sentry.Arch.Arch;
using Dumpability = Gvx.Sentry.Mm.Dumpability;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using ThreadGroup = Gvx.Sentry.Kernel.ThreadGroup;
using VersionPkg = Gvx.Sentry.Kernel.Version;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // sys_rlimit.go.

    private static readonly HashSet<LimitType> s_setableLimits =
    [
        LimitType.NumberOfFiles, LimitType.AS, LimitType.CPU, LimitType.Data, LimitType.FileSize,
        LimitType.MemoryLocked, LimitType.Stack, LimitType.Rss, LimitType.Core, LimitType.ProcessCount,
        LimitType.RealTimePriority, LimitType.MessageQueueBytes,
    ];

    private static Errno Prlimit64Impl(KTask t, LimitType resource, Limit? newLim, out Limit oldLim)
    {
        oldLim = default;
        if (newLim is not { } nl)
        {
            oldLim = t.ThreadGroup().Limits().Get(resource);
            return Errno.NOERRNO;
        }
        if (!s_setableLimits.Contains(resource))
        {
            return Errno.EPERM;
        }
        if (resource == LimitType.NumberOfFiles && nl.Max > (ulong)t.Kernel().MaxFDLimit.Load())
        {
            return Errno.EPERM;
        }
        bool privileged = t.HasRootCapability(new Capability(CAP_SYS_RESOURCE));
        // Go notifies RLIMIT_CPU timers after a CPU change; stage 1 has none.
        return t.ThreadGroup().Limits().Set(resource, nl, privileged, out oldLim);
    }

    private static Limit RlimitToLimit(ulong cur, ulong max) => new(LimitsPkg.FromLinux(cur), LimitsPkg.FromLinux(max));

    /// <summary>getrlimit(2).</summary>
    public static Errno Getrlimit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!LimitsPkg.FromLinuxResource.TryGetValue(args[0].Int(), out var resource))
        {
            return Errno.EINVAL;
        }
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Prlimit64Impl(t, resource, null, out var lim);
        Span<ulong> r = [LimitsPkg.ToLinux(lim.Cur), LimitsPkg.ToLinux(lim.Max)];
        return t.CopyOutSpan<ulong>(args[1].Pointer(), r, out _);
    }

    /// <summary>setrlimit(2).</summary>
    public static Errno Setrlimit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!LimitsPkg.FromLinuxResource.TryGetValue(args[0].Int(), out var resource))
        {
            return Errno.EINVAL;
        }
        if (t.Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        Span<ulong> r = stackalloc ulong[2];
        if (t.CopyInSpan(args[1].Pointer(), r, out _) != Errno.NOERRNO)
        {
            return Errno.EFAULT;
        }
        return Prlimit64Impl(t, resource, RlimitToLimit(r[0], r[1]), out _);
    }

    /// <summary>prlimit64(2).</summary>
    public static Errno Prlimit64(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        if (!LimitsPkg.FromLinuxResource.TryGetValue(args[1].Int(), out var resource))
        {
            return Errno.EINVAL;
        }
        var newRlimAddr = args[2].Pointer();
        var oldRlimAddr = args[3].Pointer();
        Limit? newLim = null;
        if (newRlimAddr.Value != 0)
        {
            Span<ulong> r = stackalloc ulong[2];
            if (t.CopyInSpan(newRlimAddr, r, out _) != Errno.NOERRNO)
            {
                return Errno.EFAULT;
            }
            newLim = RlimitToLimit(r[0], r[1]);
        }
        if (tid < 0)
        {
            return Errno.EINVAL;
        }
        var ot = t;
        if (tid > 0)
        {
            ot = t.PIDNamespace().TaskWithID(tid);
            if (ot is null)
            {
                return Errno.ESRCH;
            }
        }
        if (ot != t && !t.HasCapabilityIn(new Capability(CAP_SYS_RESOURCE), t.PIDNamespace().UserNamespace()))
        {
            var cred = t.Credentials();
            var tcred = ot.Credentials();
            if (cred.RealKUID != tcred.RealKUID || cred.RealKUID != tcred.EffectiveKUID || cred.RealKUID != tcred.SavedKUID ||
                cred.RealKGID != tcred.RealKGID || cred.RealKGID != tcred.EffectiveKGID || cred.RealKGID != tcred.SavedKGID)
            {
                return Errno.EPERM;
            }
        }
        var err = Prlimit64Impl(ot, resource, newLim, out var oldLim);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (oldRlimAddr.Value != 0)
        {
            Span<ulong> o = [oldLim.Cur, oldLim.Max];
            if (t.CopyOutSpan<ulong>(oldRlimAddr, o, out _) != Errno.NOERRNO)
            {
                return Errno.EFAULT;
            }
        }
        return Errno.NOERRNO;
    }

    // sys_utsname.go.

    /// <summary>uname(2).</summary>
    public static Errno Uname(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var uts = t.UTSNamespace()!;
        var u = default(UtsName);
        CopyUtsField(u.Sysname, VersionPkg.LinuxSysname);
        CopyUtsField(u.Nodename, uts.HostName());
        CopyUtsField(u.Release, VersionPkg.LinuxRelease());
        CopyUtsField(u.Version, VersionPkg.LinuxVersion);
        var a = t.SyscallTable()!.Arch;
        CopyUtsField(u.Machine, a == ArchKind.AMD64 ? "x86_64" : a == ArchKind.ARM64 ? "aarch64" : "unknown");
        CopyUtsField(u.Domainname, uts.DomainName());
        return t.CopyOut(args[0].Pointer(), u);

        void CopyUtsField(Span<byte> dst, string s)
        {
            byte[] b = Encoding.UTF8.GetBytes(s);
            b.AsSpan(0, Math.Min(b.Length, dst.Length)).CopyTo(dst);
        }
    }

    /// <summary>setdomainname(2).</summary>
    public static Errno Setdomainname(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, SetUTSName(t, args, domain: true));

    /// <summary>sethostname(2).</summary>
    public static Errno Sethostname(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, SetUTSName(t, args, domain: false));

    private static Errno SetUTSName(KTask t, in SyscallArguments args, bool domain)
    {
        int size = args[1].Int();
        var utsns = t.UTSNamespace()!;
        if (!t.HasCapabilityIn(new Capability(CAP_SYS_ADMIN), utsns.UserNamespace()))
        {
            return Errno.EPERM;
        }
        if (size < 0 || size > UTSLen)
        {
            return Errno.EINVAL;
        }
        var name = new byte[size];
        var err = t.CopyInBytes(args[0].Pointer(), name, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        string s = Encoding.UTF8.GetString(name);
        if (domain)
        {
            utsns.SetDomainName(s);
        }
        else
        {
            utsns.SetHostName(s);
        }
        return Errno.NOERRNO;
    }

    // sys_random.go.

    private const int GrndNonblock = 0x1;
    private const int GrndRandom = 0x2;
    private const int GrndInsecure = 0x4;

    /// <summary>getrandom(2).</summary>
    public static Errno GetRandom(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = args[0].Pointer();
        ulong length = args[1].SizeT();
        int flags = args[2].Int();
        if ((flags & ~(GrndNonblock | GrndRandom | GrndInsecure)) != 0)
        {
            return Errno.EINVAL;
        }
        if (length > int.MaxValue)
        {
            length = int.MaxValue;
        }
        var mm = t.MemoryManager()!;
        if (!mm.CheckIORange(addr, (long)length, out var ar))
        {
            return Errno.EFAULT;
        }
        // Go copies from crypto/rand.Reader through safemem; the port fills
        // chunks from the OS random source.
        var buf = new byte[Math.Min(length, 64 * 1024UL)];
        ulong done = 0;
        var err = Errno.NOERRNO;
        while (done < length)
        {
            int chunk = (int)Math.Min((ulong)buf.Length, length - done);
            RandomNumberGenerator.Fill(buf.AsSpan(0, chunk));
            err = mm.CopyOut(t, ar.Start + done, buf.AsSpan(0, chunk), default, out int n);
            done += (ulong)n;
            if (err != Errno.NOERRNO)
            {
                break;
            }
        }
        if (done > 0)
        {
            rval = done;
            return Errno.NOERRNO;
        }
        return err;
    }

    // sys_time.go.

    // A clock that getClock returns: a sampled kernel clock, or a CPU-time
    // clock of a task or thread group (Go: ktime.Clock).
    private readonly struct ClockRef
    {
        public readonly ISampledClock? Sampled;
        public readonly KTask? Task;
        public readonly ThreadGroup? Tg;
        public readonly bool IncludeSys;

        public ClockRef(ISampledClock c) => Sampled = c;

        public ClockRef(KTask? task, ThreadGroup? tg, bool includeSys)
        {
            Task = task;
            Tg = tg;
            IncludeSys = includeSys;
        }

        public KTime Now()
        {
            if (Sampled is not null)
            {
                return Sampled.Now();
            }
            var stats = Task is not null ? Task.CPUStats() : Tg!.CPUStats();
            return KTime.FromNanoseconds(IncludeSys ? stats.UserTime + stats.SysTime : stats.UserTime);
        }
    }

    private static KTask? TargetTask(KTask t, int c)
    {
        int pid = ~(c >> 3);
        return pid == 0 ? t : t.PIDNamespace().TaskWithID(pid);
    }

    private static Errno GetClock(KTask t, int clockID, out ClockRef c)
    {
        c = default;
        if (clockID < 0)
        {
            if ((clockID & 7) == 7 || (clockID & CPUCLOCK_CLOCK_MASK) >= CPUCLOCK_MAX)
            {
                return Errno.EINVAL;
            }
            var target = TargetTask(t, clockID);
            if (target is null)
            {
                return Errno.EINVAL;
            }
            bool perThread = (clockID & CPUCLOCK_PERTHREAD_MASK) != 0;
            switch (clockID & CPUCLOCK_CLOCK_MASK)
            {
                case CPUCLOCK_VIRT:
                    c = perThread ? new ClockRef(target, null, false) : new ClockRef(null, target.ThreadGroup(), false);
                    return Errno.NOERRNO;
                case CPUCLOCK_PROF:
                case CPUCLOCK_SCHED:
                    c = perThread ? new ClockRef(target, null, true) : new ClockRef(null, target.ThreadGroup(), true);
                    return Errno.NOERRNO;
                default:
                    return Errno.EINVAL;
            }
        }
        switch (clockID)
        {
            case CLOCK_REALTIME:
            case CLOCK_REALTIME_COARSE:
                c = new ClockRef(t.Kernel().RealtimeClock());
                return Errno.NOERRNO;
            case CLOCK_MONOTONIC_RAW:
                c = new ClockRef(t.Kernel().MonotonicRawClock());
                return Errno.NOERRNO;
            case CLOCK_MONOTONIC:
            case CLOCK_MONOTONIC_COARSE:
                c = new ClockRef(t.Kernel().MonotonicClock());
                return Errno.NOERRNO;
            case CLOCK_BOOTTIME:
                c = new ClockRef(t.Kernel().BoottimeClock());
                return Errno.NOERRNO;
            case CLOCK_PROCESS_CPUTIME_ID:
                c = new ClockRef(null, t.ThreadGroup(), true);
                return Errno.NOERRNO;
            case CLOCK_THREAD_CPUTIME_ID:
                c = new ClockRef(t, null, true);
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>clock_getres(2).</summary>
    public static Errno ClockGetres(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (GetClock(t, args[0].Int(), out _) != Errno.NOERRNO)
        {
            return Errno.EINVAL;
        }
        var addr = args[1].Pointer();
        if (addr.Value == 0)
        {
            return Errno.NOERRNO;
        }
        return CopyTimespecOut(t, addr, new Timespec { Sec = 0, Nsec = 1 });
    }

    /// <summary>clock_gettime(2).</summary>
    public static Errno ClockGettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = GetClock(t, args[0].Int(), out var c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyTimespecOut(t, args[1].Pointer(), c.Now().Timespec());
    }

    /// <summary>clock_settime(2).</summary>
    public static Errno ClockSettime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Fail(out rval, out ctrl, Errno.EPERM);

    /// <summary>time(2).</summary>
    public static Errno Time(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        var addr = args[0].Pointer();
        long r = t.Kernel().RealtimeClock().Now().TimeT().Value;
        rval = (ulong)r;
        if (addr.Value == 0)
        {
            return Errno.NOERRNO;
        }
        var err = t.CopyOut(addr, r);
        if (err != Errno.NOERRNO)
        {
            rval = 0;
        }
        return err;
    }

    /// <summary>nanosleep(2).</summary>
    public static Errno Nanosleep(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = CopyTimespecIn(t, args[0].Pointer(), out var ts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!ts.Valid())
        {
            return Errno.EINVAL;
        }
        var c = t.Kernel().MonotonicClock();
        return ClockNanosleepUntil(t, c, c.Now().Add(ts.ToNsecCapped()), args[1].Pointer(), true);
    }

    /// <summary>clock_nanosleep(2).</summary>
    public static Errno ClockNanosleep(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int clockID = args[0].Int();
        int flags = args[1].Int();
        var err = CopyTimespecIn(t, args[2].Pointer(), out var req);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!req.Valid())
        {
            return Errno.EINVAL;
        }
        if (clockID > 0 && clockID != CLOCK_REALTIME && clockID != CLOCK_MONOTONIC && clockID != CLOCK_BOOTTIME && clockID != CLOCK_PROCESS_CPUTIME_ID)
        {
            return Errno.EINVAL;
        }
        err = GetClock(t, clockID, out var c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (c.Sampled is not { } sc)
        {
            // Go sleeps on the CPU clock's timer; stage 1 has no CPU timers.
            return Errno.ENOSYS;
        }
        if ((flags & TIMER_ABSTIME) != 0)
        {
            return ClockNanosleepUntil(t, sc, KtimePkgFromTimespec(req), default, false);
        }
        if (clockID == CLOCK_REALTIME)
        {
            sc = t.Kernel().MonotonicClock();
        }
        return ClockNanosleepUntil(t, sc, sc.Now().Add(req.ToNsecCapped()), args[3].Pointer(), true);
    }

    private static KTime KtimePkgFromTimespec(Timespec ts) => KTime.FromNanoseconds(ts.ToNsecCapped());

    // Go: clockNanosleepUntil.
    private static Errno ClockNanosleepUntil(KTask t, ISampledClock c, KTime end, Addr rem, bool needRestartBlock)
    {
        var err = t.BlockWithDeadlineFrom(null, c, end);
        if (err == Errno.ETIMEDOUT)
        {
            return Errno.NOERRNO;
        }
        if (err != Errno.EINTR)
        {
            throw new InvalidOperationException($"Impossible BlockWithTimer error {err}");
        }
        long remaining = end.Sub(c.Now());
        if (remaining <= 0)
        {
            return Errno.NOERRNO;
        }
        if (rem.Value != 0)
        {
            err = CopyTimespecOut(t, rem, NsecToTimespec(remaining));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (needRestartBlock)
        {
            t.SetSyscallRestartBlock(new ClockNanosleepRestartBlock(c, end, rem));
            return Errno.ERESTART_RESTARTBLOCK;
        }
        return Errno.ERESTARTNOHAND;
    }

    private sealed class ClockNanosleepRestartBlock(ISampledClock c, KTime end, Addr rem) : ISyscallRestartBlock
    {
        public Errno Restart(KTask t, out ulong rval)
        {
            rval = 0;
            return ClockNanosleepUntil(t, c, end, rem, true);
        }
    }

    /// <summary>gettimeofday(2).</summary>
    public static Errno Gettimeofday(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var tv = args[0].Pointer();
        var tz = args[1].Pointer();
        if (tv.Value != 0)
        {
            var err = CopyTimevalOut(t, tv, t.Kernel().RealtimeClock().Now().Timeval());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (tz.Value != 0)
        {
            int offset = (int)TimeZoneInfo.Local.GetUtcOffset(DateTime.Now).TotalSeconds;
            Span<int> timezone = [-offset / 60, 0];
            return t.CopyOutSpan<int>(tz, timezone, out _);
        }
        return Errno.NOERRNO;
    }

    // sys_prctl.go.

    /// <summary>prctl(2).</summary>
    public static Errno Prctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int option = args[0].Int();
        switch (option)
        {
            case PR_SET_PDEATHSIG:
                {
                    var sig = new Signal(args[1].Int());
                    if (sig.Value != 0 && !sig.IsValid())
                    {
                        return Errno.EINVAL;
                    }
                    t.SetParentDeathSignal(sig);
                    return Errno.NOERRNO;
                }
            case PR_GET_PDEATHSIG:
                return t.CopyOut(args[1].Pointer(), (int)t.ParentDeathSignal().Value);
            case PR_GET_DUMPABLE:
                rval = t.MemoryManager()!.Dumpability() switch
                {
                    Dumpability.NotDumpable => SUID_DUMP_DISABLE,
                    Dumpability.UserDumpable => SUID_DUMP_USER,
                    Dumpability.RootDumpable => SUID_DUMP_ROOT,
                    var d => throw new InvalidOperationException($"Unknown dumpability {d}"),
                };
                return Errno.NOERRNO;
            case PR_SET_DUMPABLE:
                {
                    Dumpability d;
                    switch (args[1].Int())
                    {
                        case SUID_DUMP_DISABLE:
                            d = Dumpability.NotDumpable;
                            break;
                        case SUID_DUMP_USER:
                            d = Dumpability.UserDumpable;
                            break;
                        default:
                            return Errno.EINVAL;
                    }
                    t.MemoryManager()!.SetDumpability(d);
                    return Errno.NOERRNO;
                }
            case PR_GET_KEEPCAPS:
                rval = t.Credentials().KeepCaps ? 1UL : 0;
                return Errno.NOERRNO;
            case PR_SET_KEEPCAPS:
                switch (args[1].Int())
                {
                    case 0:
                        t.SetKeepCaps(false);
                        return Errno.NOERRNO;
                    case 1:
                        t.SetKeepCaps(true);
                        return Errno.NOERRNO;
                    default:
                        return Errno.EINVAL;
                }
            case PR_GET_SECUREBITS:
                {
                    var creds = t.Credentials();
                    if (creds.KeepCaps)
                    {
                        rval |= SECBIT_KEEP_CAPS;
                    }
                    if (creds.NoSetUIDFixup)
                    {
                        rval |= SECBIT_NO_SETUID_FIXUP;
                    }
                    return Errno.NOERRNO;
                }
            case PR_SET_SECUREBITS:
                return t.SetSecurebits(args[1].Uint64());
            case PR_SET_NAME:
                {
                    var err = t.CopyInString(args[1].Pointer(), TASK_COMM_LEN - 1, out var name);
                    if (err != Errno.NOERRNO && err != Errno.ENAMETOOLONG)
                    {
                        return err;
                    }
                    t.SetName(name.ToString());
                    return Errno.NOERRNO;
                }
            case PR_GET_NAME:
                {
                    var buf = t.CopyScratchBuffer(TASK_COMM_LEN);
                    byte[] name = Encoding.UTF8.GetBytes(t.Name());
                    int len = Math.Min(name.Length, TASK_COMM_LEN);
                    name.AsSpan(0, len).CopyTo(buf);
                    if (len < TASK_COMM_LEN)
                    {
                        buf[len] = 0;
                        len++;
                    }
                    return t.CopyOutBytes(args[1].Pointer(), buf[..len], out _);
                }
            case PR_SET_MM:
                {
                    if (!t.HasRootCapability(new Capability(CAP_SYS_RESOURCE)))
                    {
                        return Errno.EPERM;
                    }
                    switch (args[1].Int())
                    {
                        case PR_SET_MM_EXE_FILE:
                            {
                                var file = t.GetFile(args[2].Int());
                                if (file is null)
                                {
                                    return Errno.EBADF;
                                }
                                try
                                {
                                    var err = file.Stat(t, new StatOptions { Mask = STATX_TYPE }, out var stat);
                                    if (err != Errno.NOERRNO)
                                    {
                                        return err;
                                    }
                                    if ((stat.Mask & STATX_TYPE) == 0 || (stat.Mode & FileTypeMask) != ModeRegular)
                                    {
                                        return Errno.EBADF;
                                    }
                                    t.MemoryManager()!.SetExecutable(t, file);
                                    return Errno.NOERRNO;
                                }
                                finally
                                {
                                    file.DecRef(t);
                                }
                            }
                        case PR_SET_MM_AUXV:
                        case PR_SET_MM_START_CODE:
                        case PR_SET_MM_END_CODE:
                        case PR_SET_MM_START_DATA:
                        case PR_SET_MM_END_DATA:
                        case PR_SET_MM_START_STACK:
                        case PR_SET_MM_START_BRK:
                        case PR_SET_MM_BRK:
                        case PR_SET_MM_ARG_START:
                        case PR_SET_MM_ARG_END:
                        case PR_SET_MM_ENV_START:
                        case PR_SET_MM_ENV_END:
                            UnimplementedCounter.EmitEvent(t, sysno);
                            return Errno.EINVAL;
                        default:
                            return Errno.EINVAL;
                    }
                }
            case PR_SET_NO_NEW_PRIVS:
                if (args[1].Int() != 1 || args[2].Int() != 0 || args[3].Int() != 0 || args[4].Int() != 0)
                {
                    return Errno.EINVAL;
                }
                t.SetNoNewPrivs();
                return Errno.NOERRNO;
            case PR_GET_NO_NEW_PRIVS:
                if (args[1].Int() != 0 || args[2].Int() != 0 || args[3].Int() != 0 || args[4].Int() != 0)
                {
                    return Errno.EINVAL;
                }
                rval = t.GetNoNewPrivs() ? 1UL : 0;
                return Errno.NOERRNO;
            case PR_SET_PTRACER:
                {
                    int pid = args[1].Int();
                    if (pid == 0)
                    {
                        t.ClearYAMAException();
                        return Errno.NOERRNO;
                    }
                    if (pid == PR_SET_PTRACER_ANY)
                    {
                        t.SetYAMAException(null);
                        return Errno.NOERRNO;
                    }
                    var tracer = t.PIDNamespace().TaskWithID(pid);
                    if (tracer is null)
                    {
                        return Errno.EINVAL;
                    }
                    t.SetYAMAException(tracer);
                    return Errno.NOERRNO;
                }
            case PR_SET_SECCOMP:
                if (args[1].Int() != SECCOMP_MODE_FILTER)
                {
                    return Errno.EINVAL;
                }
                // Go installs a seccomp filter; stage 1 has no seccomp.
                UnimplementedCounter.EmitEvent(t, sysno);
                return Errno.ENOSYS;
            case PR_GET_SECCOMP:
                // No filter can be installed, so the mode is always disabled.
                return Errno.NOERRNO;
            case PR_CAPBSET_READ:
                {
                    var cp = new Capability((long)args[1].Uint64());
                    if (!cp.Ok())
                    {
                        return Errno.EINVAL;
                    }
                    rval = (CapabilitySet.Of(cp) & t.Credentials().BoundingCaps).Value != 0 ? 1UL : 0;
                    return Errno.NOERRNO;
                }
            case PR_CAPBSET_DROP:
                {
                    var cp = new Capability((long)args[1].Uint64());
                    if (!cp.Ok())
                    {
                        return Errno.EINVAL;
                    }
                    return t.DropBoundingCapability(cp);
                }
            case PR_CAP_AMBIENT:
                return PrctlCapAmbient(t, args, out rval);
            case PR_SET_CHILD_SUBREAPER:
                t.ThreadGroup().SetChildSubreaper(args[1].Int() != 0);
                return Errno.NOERRNO;
            case PR_GET_CHILD_SUBREAPER:
                return t.CopyOut(args[1].Pointer(), t.ThreadGroup().IsChildSubreaper() ? 1 : 0);
            case PR_SET_VMA:
                {
                    if (args[1].Int() != PR_SET_VMA_ANON_NAME)
                    {
                        return Errno.EINVAL;
                    }
                    string name = "";
                    bool nameIsNil = false;
                    var nameAddr = args[4].Pointer();
                    if (nameAddr.Value == 0)
                    {
                        nameIsNil = true;
                    }
                    else
                    {
                        var err = t.CopyInString(nameAddr, ANON_VMA_NAME_MAX_LEN, out var n);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        name = n.ToString();
                    }
                    return t.MemoryManager()!.SetVMAAnonName(args[2].Pointer(), args[3].Uint64(), name, nameIsNil);
                }
            case PR_SET_TAGGED_ADDR_CTRL:
                if (t.Arch().Arch() != ArchKind.ARM64 || args[1].Uint64() != PR_TAGGED_ADDR_ENABLE || args[2].Uint64() != 0 || args[3].Uint64() != 0 || args[4].Uint64() != 0)
                {
                    return Errno.EINVAL;
                }
                return Errno.NOERRNO;
            case PR_GET_TAGGED_ADDR_CTRL:
                if (t.Arch().Arch() != ArchKind.ARM64 || args[1].Uint64() != 0 || args[2].Uint64() != 0 || args[3].Uint64() != 0 || args[4].Uint64() != 0)
                {
                    return Errno.EINVAL;
                }
                rval = PR_TAGGED_ADDR_ENABLE;
                return Errno.NOERRNO;
            case PR_GET_TIMING:
            case PR_SET_TIMING:
            case PR_GET_TSC:
            case PR_SET_TSC:
            case PR_TASK_PERF_EVENTS_DISABLE:
            case PR_TASK_PERF_EVENTS_ENABLE:
            case PR_GET_TIMERSLACK:
            case PR_SET_TIMERSLACK:
            case PR_MCE_KILL:
            case PR_MCE_KILL_GET:
            case PR_GET_TID_ADDRESS:
            case PR_GET_THP_DISABLE:
            case PR_SET_THP_DISABLE:
            case PR_MPX_ENABLE_MANAGEMENT:
            case PR_MPX_DISABLE_MANAGEMENT:
                UnimplementedCounter.EmitEvent(t, sysno);
                return Errno.EINVAL;
            default:
                return Errno.EINVAL;
        }
    }

    private static Errno PrctlCapAmbient(KTask t, in SyscallArguments args, out ulong rval)
    {
        rval = 0;
        int suboption = args[1].Int();
        if (suboption == PR_CAP_AMBIENT_CLEAR_ALL)
        {
            if (args[2].Int() != 0 || args[3].Int() != 0 || args[4].Int() != 0)
            {
                return Errno.EINVAL;
            }
            t.ClearAmbientCapabilities();
            return Errno.NOERRNO;
        }
        if (suboption != PR_CAP_AMBIENT_IS_SET && suboption != PR_CAP_AMBIENT_RAISE && suboption != PR_CAP_AMBIENT_LOWER)
        {
            return Errno.EINVAL;
        }
        if (args[3].Int() != 0 || args[4].Int() != 0)
        {
            return Errno.EINVAL;
        }
        var cp = new Capability((long)args[2].Uint64());
        if (!cp.Ok())
        {
            return Errno.EINVAL;
        }
        switch (suboption)
        {
            case PR_CAP_AMBIENT_IS_SET:
                {
                    var err = t.AmbientCapability(cp, out bool exist);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rval = exist ? 1UL : 0;
                    return Errno.NOERRNO;
                }
            case PR_CAP_AMBIENT_RAISE:
                return t.RaiseAmbientCapability(cp);
            default:
                return t.LowerAmbientCapability(cp);
        }
    }
}
