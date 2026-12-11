// Port of pkg/gvx/syscallfilter_linux.go (applyHostLockdown and the seccomp
// program of the embedding process), lockdown_bridge_other.go, and
// seccomp_enforce_linux.go.
//
// The C# process runs the .NET runtime instead of the Go runtime, so the
// allow list adds the runtime rules that the C# runsc Sentry uses
// (DotnetFilters.Rules) and drops the cgo and Go-runtime-only rules. The
// kvm deferred mmap trap is absent because the kvm backend is not part of
// the port. Extension and helper process rules are absent because
// extensions are not ported.

using Gvx.Runsc;
using Gvx.Runsc.Boot.Filter.Config;
using Gvx.Seccomp;
using Gvx.Sentry.Platform.Systrap;
using FilterConfig = Gvx.Runsc.Boot.Filter.Config.Config;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;
using Linux = Gvx.Abi.Linux;
using LockdownStatus = Gvx.Hostlockdown.Status;
using SeccompProgram = Gvx.Seccomp.Program;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    // Go: procLockdownMu. It serializes hostlockdown.Apply across sandboxes.
    private static readonly Lock s_procLockdownMu = new();

    /// <summary>Applies Landlock and seccomp containment (Go: applyHostLockdown).</summary>
    private LockdownStatus ApplyHostLockdown()
    {
        lock (s_procLockdownMu)
        {
            return HostlockdownPkg.Apply(LockdownOptions(SyscallFilter()));
        }
    }

    /// <summary>
    /// The function that installs the seccomp program of the Sentry on every
    /// thread: the runsc Sentry allow list, where every other call kills the
    /// process, plus the host calls of the embedding process (Go: syscallFilter).
    /// </summary>
    private Action SyscallFilter() => () =>
    {
        // Landlock is active when the filter installs; refresh the source
        // stub before seccomp blocks clone, so PTRACE_SEIZE shares the domain.
        if (_plat is SystrapPlatform sp && sp.RefreshSourceForLockdown() is { } rerr)
        {
            throw rerr;
        }
        bool hostDirs = UsesHostDirs() || _cfg.AllowBindAttach;
        var opt = new Options
        {
            Platform = _plat!.SeccompInfo(),
            HostNetwork = _cfg.NetworkMode == NetworkMode.NAT,
            HostFS = hostDirs ? HostFSAccess.ReadWrite : HostFSAccess.None,
            // gvx has no control server and no /proc/self/fd directory.
            ControllerFD = uint.MaxValue,
            ProcSelfFD = uint.MaxValue,
        };
        (SyscallRules rules, SyscallRules denyRules) = FilterConfig.Rules(opt);
        rules.Merge(GvxSdk.EmbedderRules(_cfg, hostDirs, _volumes.Count > 0 || _rootVolume is not null));
        rules.Merge(DotnetFilters.Rules());
        if (_httpProxy is not null)
        {
            rules.Merge(GvxSdk.HttpProxySeccompRules());
        }
        if (_extRecvMsgFDs.Count > 0)
        {
            rules.Merge(GvxSdk.ExtensionSeccompRules(_extRecvMsgFDs));
        }
        if (ExtensionHelperPIDs() is { Count: > 0 } helperPIDs)
        {
            rules.Merge(GvxSdk.HelperChildSeccompRules(helperPIDs));
        }
        if (ControlListenerOf() is not null)
        {
            rules.Merge(GvxSdk.DotnetControlSocketRules());
        }
        // .NET takes an advisory lock on every FileStream it opens and drops
        // it with flock(LOCK_UN) on close; the layer handles close after the
        // lockdown. The rule allows no other operation.
        rules.Add(GvxSdk.SysFlockNr, new PerArg(new NonNegativeFD(), new EqualTo(GvxSdk.LockUNOp)));
        GvxSdk.BuildSyscallFilterProgram(rules, denyRules, FilterConfig.SeccompOptions(opt)).Install();
    };
}

public static partial class GvxSdk
{
    // Go: seccompLogOnly; a diagnostic build sets it to log instead of kill.
    private const bool SeccompLogOnly = false;

    private static bool IsX64 => System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64;

    // The system call numbers of linux/amd64 and linux/arm64 (Go: unix.SYS_*).
    private static ulong Nr(ulong x64, ulong arm64) => IsX64 ? x64 : arm64;

    private static ulong SysExecve => Nr(59, 221);
    private static ulong SysExecveat => Nr(322, 281);
    private static ulong SysClone => Nr(56, 220);
    private static ulong SysOpenat => Nr(257, 56);
    private static ulong SysSocket => Nr(41, 198);
    private static ulong SysFcntl => Nr(72, 25);
    private static ulong SysSchedGetaffinity => Nr(204, 123);
    private static ulong SysRenameat => Nr(264, 38);
    private static ulong SysOpenat2 => Nr(437, 437);
    private static ulong SysLinkat => Nr(265, 37);
    private static ulong SysFlock => Nr(73, 32);

    internal static ulong SysFlockNr => SysFlock;

    internal const ulong LockUNOp = LockUN;
    private static ulong SysFallocate => Nr(285, 47);
    private static ulong SysUtimensat => Nr(280, 88);
    private static ulong SysFchmodat2 => Nr(452, 452);
    private static ulong SysStatx => Nr(332, 291);
    private static ulong SysAccept4 => Nr(288, 242);
    private static ulong SysGetsockname => Nr(51, 204);
    private static ulong SysGetpeername => Nr(52, 205);
    private static ulong SysSetsockopt => Nr(54, 208);
    private static ulong SysGetsockopt => Nr(55, 209);
    private static ulong SysGeteuid => Nr(107, 175);
    private static ulong SysRecvmsg => Nr(47, 212);

    // Go: unix.SizeofOpenHow, LOCK_*, FALLOC_FL_KEEP_SIZE, AT_* and STATX_* values.
    private const ulong SizeofOpenHow = 24;
    private const ulong LockSH = 1, LockEX = 2, LockNB = 4, LockUN = 8;
    private const ulong FallocFlKeepSize = 1;
    private const ulong AtSymlinkNofollow = 0x100;
    private const ulong AtNoAutomount = 0x800;
    private const ulong AtStatxDontSync = 0x4000;
    private const ulong StatxBasicStatsBtime = 0x7ff | 0x800;
    private const ulong SIsuid = 0x800;
    private const ulong FSetfd = 2, FdCloexec = 1, FDupfdCloexec = 1030;
    private const ulong SolSocket = 1, SoKeepalive = 9, SoPeercred = 17;
    private const ulong IpprotoTCP = 6, TcpNodelay = 1, TcpKeepidle = 4, TcpKeepintvl = 5, TcpKeepcnt = 6;
    private const ulong SockStream = 1, SockDgram = 2, SockNonblock = 0x800, SockCloexec = 0x80000;
    private const ulong AfInet = 2, AfInet6 = 10;

    /// <summary>
    /// The single seccomp program of a Sandbox: deny rules, the allow list,
    /// then EPERM for the calls that embedders probe (Go: buildSyscallFilterProgram).
    /// </summary>
    internal static SeccompProgram BuildSyscallFilterProgram(SyscallRules rules, SyscallRules denyRules, ProgramOptions seccompOpts)
    {
        var sets = new List<RuleSet>
        {
            new() { Rules = denyRules },
            new() { Rules = rules, Action = SeccompAction.Allow },
            // The calls that hostlockdown probes, and those that code in the
            // embedding process may try, return EPERM.
            new() { Rules = RejectedRules(), Action = SeccompAction.ReturnError.Code((ushort)Gvx.Errors.Errno.EPERM) },
        };
#pragma warning disable CS0162 // Go's seccompLogOnly diagnostic build.
        if (SeccompLogOnly)
        {
            seccompOpts.DefaultAction = SeccompAction.Log;
        }
#pragma warning restore CS0162
        return new SeccompProgram { RuleSets = sets, Options = seccompOpts };
    }

    /// <summary>The calls that return EPERM when no allow rule matches (Go: rejectedRules).</summary>
    internal static SyscallRules RejectedRules() => new(new Dictionary<ulong, ISyscallRule>
    {
        [SysExecve] = new MatchAll(),
        [SysExecveat] = new MatchAll(),
        [SysClone] = new MatchAll(),
        [SysOpenat] = new MatchAll(),
        [SysSocket] = new MatchAll(),
    });

    /// <summary>The host calls that gvx makes beyond the runsc Sentry (Go: embedderRules).</summary>
    internal static SyscallRules EmbedderRules(Config cfg, bool hostDirs, bool volumes = false)
    {
        var rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            // pkg/fd marks a duplicated descriptor close-on-exec.
            [SysFcntl] = new Or(
                new PerArg(new AnyValue(), new EqualTo(FSetfd), new EqualTo(FdCloexec)),
                new PerArg(new AnyValue(), new EqualTo(FDupfdCloexec))),
        });
        rules.Add(SysSchedGetaffinity, new MatchAll());
        if (hostDirs)
        {
            rules.Add(SysRenameat, new PerArg(new NonNegativeFD(), new AnyValue(), new NonNegativeFD(), new AnyValue()));
            rules.Add(SysOpenat2, new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new EqualTo(SizeofOpenHow)));
            rules.Add(SysLinkat, new PerArg(new NonNegativeFD(), new AnyValue(), new NonNegativeFD(), new AnyValue(), new EqualTo(0)));
            foreach (ulong op in (ulong[])[LockSH, LockEX, LockSH | LockNB, LockEX | LockNB, LockUN])
            {
                rules.Add(SysFlock, new PerArg(new NonNegativeFD(), new EqualTo(op)));
            }
            rules.Add(SysFallocate, new PerArg(new NonNegativeFD(), new EqualTo(FallocFlKeepSize)));
            rules.Add(SysUtimensat, new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new EqualTo(AtSymlinkNofollow)));
            rules.Add(SysFchmodat2, new PerArg(new NonNegativeFD(), new AnyValue(), new MaskedEqualMatcher(SIsuid, 0), new EqualTo(AtSymlinkNofollow)));
            rules.Add(SysStatx, new PerArg(new NonNegativeFD(), new AnyValue(), new EqualTo(AtSymlinkNofollow | AtNoAutomount | AtStatxDontSync), new EqualTo(StatxBasicStatsBtime)));
        }
        if (volumes && !hostDirs)
        {
            // An ext4lite volume holds a lock on its image file. Its close
            // releases the lock with flock(LOCK_UN) before it closes the
            // descriptor.
            rules.Add(SysFlock, new PerArg(new NonNegativeFD(), new EqualTo(LockUN)));
        }
        bool hasStreamForwards = cfg.CheckpointListener is not null || cfg.ControlListener is not null;
        foreach (PortForward pf in hasStreamForwards ? [] : cfg.PortForwards ?? [])
        {
            if (pf.GuestSocket.Length != 0 || pf.HostSocket.Length != 0 || pf.Protocol is "" or "tcp" or "unix")
            {
                hasStreamForwards = true;
                break;
            }
        }
        if (hasStreamForwards)
        {
            rules.Add(SysAccept4, new MatchAll());
            rules.Add(SysGetsockname, new MatchAll());
            rules.Add(SysGetpeername, new MatchAll());
            rules.Add(SysSetsockopt, new Or(
                new PerArg(new NonNegativeFD(), new EqualTo(SolSocket), new EqualTo(SoKeepalive)),
                new PerArg(new NonNegativeFD(), new EqualTo(IpprotoTCP), new EqualTo(TcpNodelay)),
                new PerArg(new NonNegativeFD(), new EqualTo(IpprotoTCP), new EqualTo(TcpKeepidle)),
                new PerArg(new NonNegativeFD(), new EqualTo(IpprotoTCP), new EqualTo(TcpKeepintvl)),
                new PerArg(new NonNegativeFD(), new EqualTo(IpprotoTCP), new EqualTo(TcpKeepcnt))));
        }
        if (cfg.CheckpointListener is not null || cfg.ControlListener is not null)
        {
            // Control and checkpoint listeners verify the Unix peer UID with SO_PEERCRED.
            rules.Add(SysGeteuid, new MatchAll());
            rules.Add(SysGetsockopt, new PerArg(new NonNegativeFD(), new EqualTo(SolSocket), new EqualTo(SoPeercred)));
            if (cfg.AllowVolumeAttach || cfg.AllowBindAttach)
            {
                // SCM_RIGHTS attachment receives pre-opened descriptors over
                // the control socket and takes non-blocking flock locks on them.
                rules.Add(SysRecvmsg, new PerArg(new NonNegativeFD()));
                foreach (ulong op in (ulong[])[LockSH | LockNB, LockEX | LockNB, LockUN])
                {
                    rules.Add(SysFlock, new PerArg(new NonNegativeFD(), new EqualTo(op)));
                }
            }
        }
        if (cfg.NetworkMode == NetworkMode.NAT)
        {
            // The host socket rules of hostinet allow only sockets with an
            // explicit protocol; the managed socket layer opens protocol 0.
            foreach (ulong family in (ulong[])[AfInet, AfInet6])
            {
                foreach (ulong typ in (ulong[])[SockStream, SockDgram])
                {
                    rules.Add(SysSocket, new PerArg(new EqualTo(family), new EqualTo(typ | SockNonblock | SockCloexec), new EqualTo(0)));
                }
            }
        }
        else if (cfg.NetworkMode == NetworkMode.WireGuard)
        {
            // The pre-bound UDP socket of the WireGuard device sends and
            // receives datagrams. Seccomp cannot read the peer address, so
            // the filter cannot pin the peer port.
            rules.Add(Nr(44, 206), new MatchAll());
            rules.Add(Nr(45, 207), new MatchAll());
        }
        if (cfg.UnixForwards is { Count: > 0 })
        {
            // Boot-time Unix forward helpers start before the lockdown and are
            // reaped or killed after it.
            rules.Merge(HelperChildSeccompRules(null));
        }
        return rules;
    }

    /// <summary>
    /// The calls of the .NET socket layer on control connections: Socket.Send
    /// and Socket.Receive call sendto and recvfrom without an address, where
    /// Go's net.Conn calls write and read, and the control connection reads
    /// frames with recvmsg so it can take descriptors. See
    /// docs/port/divergences.md.
    /// </summary>
    internal static SyscallRules DotnetControlSocketRules() => new(new Dictionary<ulong, ISyscallRule>
    {
        [Nr(44, 206)] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(0), new EqualTo(0)),
        [Nr(45, 207)] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(0), new EqualTo(0)),
        [Nr(47, 212)] = new PerArg(new NonNegativeFD()),
    });

    /// <summary>
    /// recvmsg pinned to each pre-opened extension socketpair descriptor
    /// (Go: extensionSeccompRules); never sendmsg, because seccomp cannot
    /// inspect SCM_RIGHTS payloads.
    /// </summary>
    internal static SyscallRules ExtensionSeccompRules(IReadOnlyList<long> recvMsgFDs)
    {
        var rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>());
        foreach (long fd in recvMsgFDs)
        {
            if (fd < 0)
            {
                continue;
            }
            rules.Add(Nr(47, 212), new PerArg(new EqualTo((ulong)fd)));
        }
        return rules;
    }

    /// <summary>
    /// The child reaping and forced-kill calls of helper processes that
    /// start before the lockdown (Go: helperChildSeccompRules).
    /// </summary>
    internal static SyscallRules HelperChildSeccompRules(IReadOnlyList<long>? helperPIDs)
    {
        const ulong PPid = 1, PPidfd = 3, WExited = 4, WNowait = 0x1000000, SigKill = 9;
        var rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [Nr(247, 95)] = new Or(
                new PerArg(new EqualTo(PPidfd), new NonNegativeFD(), new AnyValue(), new EqualTo(WExited)),
                new And(
                    new PerArg(new EqualTo(PPid), new NonNegativeFD(), new AnyValue(), new EqualTo(WExited | WNowait), new EqualTo(0)),
                    new PerArg(new AnyValue(), new GreaterThan(0)))),
            [Nr(61, 260)] = new And(
                new PerArg(new NonNegativeFD(), new AnyValue(), new EqualTo(0)),
                new PerArg(new GreaterThan(0))),
            [Nr(424, 424)] = new PerArg(new NonNegativeFD(), new EqualTo(SigKill), new EqualTo(0), new EqualTo(0)),
        });
        foreach (long pid in helperPIDs ?? [])
        {
            if (pid <= 0)
            {
                continue;
            }
            rules.Add(Nr(62, 129), new PerArg(new EqualTo((ulong)pid), new EqualTo(SigKill)));
        }
        return rules;
    }
}
