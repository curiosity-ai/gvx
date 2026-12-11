// The seccomp rules that the .NET runtime needs in the gofer and the Sentry
// on top of Go's allowlists. Go has no counterpart: its runtime creates
// threads with clone(2), parks them with private futexes, and sleeps with
// nanosleep(2), which Go's rules already allow. The .NET runtime starts
// threads through glibc's pthread_create (clone3, set_robust_list, rseq, a
// MAP_STACK mapping), reads each new thread's affinity with
// sched_getaffinity(tid), names threads with prctl(PR_SET_NAME), waits on
// condition variables with FUTEX_WAIT_BITSET, sleeps with clock_nanosleep,
// stats descriptors with fstat and newfstatat, flushes write buffers with
// membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED), reads memory load with
// sysinfo, getrusage, and getrlimit, decommits memory with PROT_NONE
// fixed mappings, grows the glibc heap with brk, and makes wakeup pipes with
// pipe2 and polls them. The GC's opens of cgroup and /proc files fail with
// EACCES instead of killing the process where openat is restricted. Where a
// filter allows openat (the gofer), the GC reads /proc/meminfo with getline,
// and glibc's stdio sizes its buffer with fstat(2) on the stream.
// glibc leaves the unused futex argument registers unset, so only the
// operation is checked. The calls were found by running the sandbox e2e
// cases with the filters in SECCOMP_RET_LOG mode. See
// docs/port/divergences.md.

using System.Runtime.InteropServices;
using Gvx.Seccomp;
using AbiLinux = Gvx.Abi.Linux;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Runsc;

/// <summary>Seccomp rules for the .NET runtime's own system calls.</summary>
public static class DotnetFilters
{
    private static bool IsX64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;

    private static readonly ulong[] s_futexOps =
    [
        (ulong)AbiLinux.FUTEX_WAIT,
        (ulong)AbiLinux.FUTEX_WAKE,
        (ulong)(AbiLinux.FUTEX_WAIT | AbiLinux.FUTEX_PRIVATE_FLAG),
        (ulong)(AbiLinux.FUTEX_WAKE | AbiLinux.FUTEX_PRIVATE_FLAG),
        (ulong)(AbiLinux.FUTEX_WAIT_BITSET | AbiLinux.FUTEX_PRIVATE_FLAG),
        (ulong)(AbiLinux.FUTEX_WAIT_BITSET | AbiLinux.FUTEX_PRIVATE_FLAG | AbiLinux.FUTEX_CLOCK_REALTIME),
    ];

    /// <summary>The rules, as a fresh set the caller may merge.</summary>
    public static SyscallRules Rules()
    {
        var futex = new Or([.. s_futexOps.Select(op => (ISyscallRule)new PerArg(new AnyValue(), new EqualTo(op)))]);
        var rules = new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.Clone3] = new MatchAll(),
            [(ulong)Sysno.SetRobustList] = new MatchAll(),
            [(ulong)Sysno.Rseq] = new MatchAll(),
            [(ulong)Sysno.SchedGetaffinity] = new MatchAll(),
            [(ulong)Sysno.Prctl] = new PerArg(new EqualTo((ulong)AbiLinux.PR_SET_NAME)),
            [(ulong)Sysno.Futex] = futex,
            // glibc 2.39 on a 64-bit kernel ABI makes fstat(fd) the fstat(2)
            // call itself, and stdio calls it to size a stream's buffer: the
            // GC reads /proc/meminfo with getline on whichever thread starts
            // a collection. Without this rule the gofer dies with SIGSYS.
            [(ulong)Sysno.Fstat] = new PerArg(new NonNegativeFD()),
            // Older glibc makes fstat(fd) newfstatat(fd, "", buf,
            // AT_EMPTY_PATH). The path pointer is not checked.
            [(ulong)Sysno.Newfstatat] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new EqualTo((ulong)AbiLinux.AT_EMPTY_PATH)),
            // glibc thread stacks, and the GC's decommit of a range.
            [(ulong)Sysno.Mmap] = new Or(
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo((ulong)(AbiLinux.MAP_PRIVATE | AbiLinux.MAP_ANONYMOUS | AbiLinux.MAP_STACK))),
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo((ulong)AbiLinux.PROT_NONE),
                    new EqualTo((ulong)(AbiLinux.MAP_PRIVATE | AbiLinux.MAP_ANONYMOUS | AbiLinux.MAP_FIXED)))),
            // glibc's malloc grows its main arena with brk.
            [IsX64 ? 12UL : 214UL /* brk */] = new MatchAll(),
            // getrlimit(2) through glibc: prlimit64(0, resource, NULL, old).
            [IsX64 ? 302UL : 261UL /* prlimit64 */] = new PerArg(new EqualTo(0), new AnyValue(), new EqualTo(0)),
            [(ulong)Sysno.ClockNanosleep] = new Or(
                new PerArg(new EqualTo((ulong)AbiLinux.CLOCK_REALTIME), new EqualTo(0)),
                new PerArg(new EqualTo((ulong)AbiLinux.CLOCK_MONOTONIC), new EqualTo(0))),
            [(ulong)Sysno.Membarrier] = new PerArg(new EqualTo((ulong)AbiLinux.MEMBARRIER_CMD_PRIVATE_EXPEDITED), new EqualTo(0)),
            [IsX64 ? 293UL : 59UL /* pipe2 */] = new PerArg(new AnyValue(), new EqualTo((ulong)AbiLinux.O_CLOEXEC)),
            [IsX64 ? 99UL : 179UL /* sysinfo */] = new MatchAll(),
            [IsX64 ? 98UL : 165UL /* getrusage */] = new MatchAll(),
            // GoFile is a FileStream, which writes a seekable log file with
            // pwrite64 where Go's os.File uses write(2). The Sentry and gofer
            // rules allow it already; the netgofer's do not.
            [(ulong)Sysno.Pwrite64] = new MatchAll(),
        };
        if (IsX64)
        {
            rules[7 /* poll */] = new MatchAll();
        }
        return new SyscallRules(rules);
    }

    /// <summary>
    /// The action of <see cref="ErrnoRules"/>: the call fails with EACCES
    /// instead of killing the process.
    /// </summary>
    public static SeccompAction ErrnoAction => SeccompAction.ReturnError.Code((ushort)Gvx.Errors.Errno.EACCES);

    /// <summary>
    /// Calls that the runtime may make but that the filters must not allow,
    /// to be failed with <see cref="ErrnoAction"/> after the allow rules. The
    /// GC opens cgroup and /proc files by absolute path to measure memory
    /// load; it copes with a failed open.
    /// </summary>
    public static SyscallRules ErrnoRules() => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Openat] = new MatchAll(),
    });

    /// <summary>The rule set of <see cref="ErrnoRules"/> with its action.</summary>
    public static RuleSet ErrnoRuleSet() => new() { Rules = ErrnoRules(), Action = ErrnoAction };

    /// <summary>
    /// The program that the gofer and the Sentry install when no precompiled
    /// one matches: the deny rules, then Go's allow rules merged with
    /// <see cref="Rules"/>, then <see cref="ErrnoRuleSet"/>. Merges into rules.
    /// </summary>
    public static Gvx.Seccomp.Program Program(SyscallRules rules, SyscallRules denyRules, ProgramOptions options)
    {
        rules.Merge(Rules());
        return new Gvx.Seccomp.Program
        {
            RuleSets =
            [
                new RuleSet { Rules = denyRules },
                new RuleSet { Rules = rules, Action = SeccompAction.Allow },
                ErrnoRuleSet(),
            ],
            Options = options,
        };
    }
}
