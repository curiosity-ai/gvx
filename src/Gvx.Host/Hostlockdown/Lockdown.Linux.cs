// Port of pkg/hostlockdown/lockdown_linux.go, landlock_linux.go,
// landlock_nocgo_linux.go, and landlock_cgo_linux.go.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Hostlockdown;

public static partial class Hostlockdown
{
    // LANDLOCK_ACCESS_FS_* (linux/landlock.h).
    private const ulong LandlockAccessFsExecute = 1 << 0;
    private const ulong LandlockAccessFsWriteFile = 1 << 1;
    private const ulong LandlockAccessFsReadFile = 1 << 2;
    private const ulong LandlockAccessFsReadDir = 1 << 3;
    private const ulong LandlockAccessFsRemoveDir = 1 << 4;
    private const ulong LandlockAccessFsRemoveFile = 1 << 5;
    private const ulong LandlockAccessFsMakeChar = 1 << 6;
    private const ulong LandlockAccessFsMakeDir = 1 << 7;
    private const ulong LandlockAccessFsMakeReg = 1 << 8;
    private const ulong LandlockAccessFsMakeSock = 1 << 9;
    private const ulong LandlockAccessFsMakeFifo = 1 << 10;
    private const ulong LandlockAccessFsMakeBlock = 1 << 11;
    private const ulong LandlockAccessFsMakeSym = 1 << 12;
    private const ulong LandlockAccessFsRefer = 1 << 13;
    private const ulong LandlockAccessFsTruncate = 1 << 14;
    private const ulong LandlockAccessFsIoctlDev = 1 << 15;
    private const ulong LandlockCreateRulesetVersion = 1;
    private const ulong LandlockRulePathBeneath = 1;
    private const ulong LandlockRestrictSelfTsync = 0x8;
    private const long NrLandlockCreateRuleset = 444;
    private const long NrLandlockAddRule = 445;
    private const long NrLandlockRestrictSelf = 446;

    internal const ulong LandlockABIV1AccessFS = LandlockAccessFsExecute | LandlockAccessFsWriteFile | LandlockAccessFsReadFile |
        LandlockAccessFsReadDir | LandlockAccessFsRemoveDir | LandlockAccessFsRemoveFile | LandlockAccessFsMakeChar |
        LandlockAccessFsMakeDir | LandlockAccessFsMakeReg | LandlockAccessFsMakeSock | LandlockAccessFsMakeFifo |
        LandlockAccessFsMakeBlock | LandlockAccessFsMakeSym;

    internal const ulong LandlockDirReadAccessFS = LandlockAccessFsExecute | LandlockAccessFsReadFile | LandlockAccessFsReadDir;

    internal const ulong LandlockDirWriteAccessFS = LandlockDirReadAccessFS | LandlockAccessFsWriteFile | LandlockAccessFsRemoveDir |
        LandlockAccessFsRemoveFile | LandlockAccessFsMakeChar | LandlockAccessFsMakeDir | LandlockAccessFsMakeReg |
        LandlockAccessFsMakeSock | LandlockAccessFsMakeFifo | LandlockAccessFsMakeBlock | LandlockAccessFsMakeSym |
        LandlockAccessFsRefer | LandlockAccessFsTruncate;

    internal const ulong LandlockFileReadAccessFS = LandlockAccessFsExecute | LandlockAccessFsReadFile;

    internal const ulong LandlockFileWriteAccessFS = LandlockFileReadAccessFS | LandlockAccessFsWriteFile | LandlockAccessFsTruncate;

    // probeExecPath names a file that does not exist. A filter that rejects
    // execve returns EPERM before the kernel looks at the path.
    private static ReadOnlySpan<byte> ProbeExecPath => "/gvx-lockdown-probe/does-not-exist\0"u8;

    private const int ORdonly = 0;
    // O_DIRECTORY and O_NOFOLLOW differ between amd64 and arm64.
    private static readonly int ODirectory = Gvx.Abi.Linux.O_DIRECTORY;
    private static readonly int ONofollow = Gvx.Abi.Linux.O_NOFOLLOW;
    private const int OCloexec = 0x80000;
    private const int OPath = 0x200000;
    private const int AtFdcwd = -100;
    private const int PrSetNoNewPrivs = 38;
    private const ulong CloneThread = 0x10000;

    private static bool IsAndroid => OperatingSystem.IsAndroid();

    /// <summary>
    /// Applies Landlock path containment, installs the seccomp filter of the
    /// embedder, and observes that both boundaries hold. Landlock runs before
    /// InstallSyscallFilter so its system calls stay outside the allowlist.
    /// </summary>
    [SupportedOSPlatform("linux")]
    private static Status ApplyLinux(Options opts)
    {
        if (opts.InstallSyscallFilter is null)
        {
            throw new LockdownException("hostlockdown: the Linux lockdown needs Options.InstallSyscallFilter");
        }
        IReadOnlyList<HostMount> mounts = opts.Mounts ?? [];
        // The root descriptor lets the open probe walk paths below "/" through
        // a directory descriptor. Open it before Landlock and seccomp restrict opens.
        int root = Posix.Open("/\0"u8, OPath | ODirectory | OCloexec, 0);
        if (root < 0)
        {
            throw new LockdownException($"hostlockdown: open the root directory for the probes: {ErrText(root)}");
        }
        try
        {
            List<string> mountsReal;
            if (opts.AllowBindAttach)
            {
                // Landlock rulesets cannot grow after landlock_restrict_self, so
                // live bind-mount attach skips Landlock while seccomp still
                // enforces descriptor-relative opens.
                mountsReal = new List<string>(mounts.Count);
                foreach (HostMount m in mounts)
                {
                    mountsReal.Add(ResolveMountPath(m.Path).Real);
                }
            }
            else
            {
                mountsReal = ApplyLandlock(mounts);
            }

            try
            {
                opts.InstallSyscallFilter();
            }
            catch (Exception e)
            {
                throw new LockdownException($"hostlockdown: install the syscall filter: {e.Message}", inner: e);
            }

            ProbeExecBlocked();
            ProbeForkBlocked();
            bool subprocessBlocked = true;

            bool cwdBlocked = ProbeOpen(AtFdcwd, "/\0"u8, "/");
            if (!cwdBlocked)
            {
                throw new LockdownException("hostlockdown: the filter allows an open relative to the working directory");
            }
            bool unboundBlocked = false;
            if (!opts.AllowBindAttach)
            {
                bool dirfdBlocked = ProbeRootOpenBlocked(root, mountsReal);
                if (!dirfdBlocked && (!IsAndroid || mounts.Count == 0))
                {
                    throw new LockdownException("hostlockdown: descriptor-relative open outside Options.Mounts succeeded after lockdown");
                }
                unboundBlocked = dirfdBlocked;
            }
            bool netBlocked = false;
            if (!opts.AllowOutboundNet)
            {
                ProbeSocketBlocked();
                netBlocked = true;
            }
            return new Status
            {
                SubprocessBlocked = subprocessBlocked,
                UnboundFileOpenBlocked = unboundBlocked,
                NetworkOutboundBlocked = netBlocked,
            };
        }
        finally
        {
            Posix.Close(root);
        }
    }

    private static string ErrText(long negErrno) => HostErrno.FromHost((int)-negErrno).HostMessage();

    private static string ErrnoOrNone(long r) => r >= 0 ? "success" : ErrText(r);

    private const int Eperm = 1;
    private const int Enoent = 2;
    private const int Eacces = 13;

    /// <summary>Proves that execve and execveat fail with EPERM.</summary>
    private static void ProbeExecBlocked()
    {
        long r = Posix.SyscallPtr1(Sysno.Execve, ProbeExecPath, 0, 0);
        if (r != -Eperm)
        {
            throw new LockdownException($"hostlockdown: the execve probe returned {ErrnoOrNone(r)}, want EPERM");
        }
        r = Posix.SyscallPtr2(Sysno.Execveat, unchecked((ulong)AtFdcwd), ProbeExecPathMutable(), 0);
        if (r != -Eperm)
        {
            throw new LockdownException($"hostlockdown: the execveat probe returned {ErrnoOrNone(r)}, want EPERM");
        }
    }

    private static Span<byte> ProbeExecPathMutable() => ProbeExecPath.ToArray();

    /// <summary>
    /// Proves that clone fails with EPERM for flags other than thread
    /// creation. CLONE_THREAD without CLONE_SIGHAND makes the kernel answer
    /// EINVAL, so a missing filter creates nothing.
    /// </summary>
    private static void ProbeForkBlocked()
    {
        long r = Posix.RawSyscall6(Sysno.Clone, CloneThread, 0, 0, 0, 0, 0);
        if (r != -Eperm)
        {
            throw new LockdownException($"hostlockdown: the clone probe returned {ErrnoOrNone(r)}, want EPERM");
        }
    }

    /// <summary>Verifies that descriptor-relative opens outside mountsReal fail with EPERM or EACCES.</summary>
    private static bool ProbeRootOpenBlocked(int root, List<string> mountsReal)
    {
        if (!ProbeOpenFlags(root, ".\0"u8, ".", ORdonly | ODirectory | ONofollow | OCloexec))
        {
            return false;
        }
        if (OutsideAll("/etc/passwd", mountsReal))
        {
            int fd = Posix.Openat(root, "etc/passwd\0"u8, ORdonly | ONofollow | OCloexec, 0);
            if (fd >= 0)
            {
                Posix.Close(fd);
                return false;
            }
            int e = (int)HostErrno.FromHost(-fd);
            if (e is not (Eperm or Eacces or Enoent))
            {
                throw new LockdownException(
                    $"hostlockdown: root openat probe for etc/passwd returned {ErrText(fd)}, want EPERM or EACCES");
            }
        }
        return true;
    }

    private static bool ProbeOpen(int dirfd, ReadOnlySpan<byte> path, string name) =>
        ProbeOpenFlags(dirfd, path, name, ORdonly | ONofollow | OCloexec);

    private static bool ProbeOpenFlags(int dirfd, ReadOnlySpan<byte> path, string name, int flags)
    {
        int fd = Posix.Openat(dirfd, path, flags, 0);
        if (fd >= 0)
        {
            Posix.Close(fd);
            return false;
        }
        int e = (int)HostErrno.FromHost(-fd);
        if (e is Eperm or Eacces)
        {
            return true;
        }
        throw new LockdownException($"hostlockdown: openat probe for {GoText.Quote(name)} returned {ErrText(fd)}, want EPERM or EACCES");
    }

    /// <summary>Proves that a new TCP socket fails with EPERM.</summary>
    private static void ProbeSocketBlocked()
    {
        const int afInet = 2, sockStream = 1, sockCloexec = 0x80000;
        int fd = Posix.Socket(afInet, sockStream | sockCloexec, 0);
        if (fd >= 0)
        {
            Posix.Close(fd);
            throw new LockdownException("hostlockdown: the socket probe created a TCP socket");
        }
        if ((int)HostErrno.FromHost(-fd) != Eperm)
        {
            throw new LockdownException($"hostlockdown: the socket probe returned {ErrText(fd)}, want EPERM");
        }
    }

    /// <summary>The file system access mask that the running Landlock ABI supports.</summary>
    internal static ulong LandlockHandledAccessFS(long abi)
    {
        if (abi < 1)
        {
            return 0;
        }
        ulong access = LandlockABIV1AccessFS;
        if (abi >= 2)
        {
            access |= LandlockAccessFsRefer;
        }
        if (abi >= 3)
        {
            access |= LandlockAccessFsTruncate;
        }
        if (abi >= 5)
        {
            access |= LandlockAccessFsIoctlDev;
        }
        return access;
    }

    /// <summary>
    /// The Landlock access rights for one host mount, masked to handled. A
    /// file mount receives only file-applicable bits.
    /// </summary>
    internal static ulong LandlockMountAccessFS(ulong handled, bool readOnly, bool isFile)
    {
        if (isFile)
        {
            return (readOnly ? LandlockFileReadAccessFS : LandlockFileWriteAccessFS) & handled;
        }
        return (readOnly ? LandlockDirReadAccessFS : LandlockDirWriteAccessFS) & handled;
    }

    /// <summary>
    /// Confines file system path lookups to mounts before seccomp blocks the
    /// Landlock system calls. Returns the symlink-resolved mount paths in order.
    /// </summary>
    [SupportedOSPlatform("linux")]
    private static List<string> ApplyLandlock(IReadOnlyList<HostMount> mounts)
    {
        var mountsReal = new List<string>(mounts.Count);
        foreach (HostMount m in mounts)
        {
            mountsReal.Add(ResolveMountPath(m.Path).Real);
        }
        // The untrusted_app seccomp policy of Android Zygote sends SIGSYS on
        // Landlock calls. Android confines the app with SELinux instead.
        if (IsAndroid)
        {
            return mountsReal;
        }
        long abi = Posix.Syscall6(NrLandlockCreateRuleset, 0, 0, LandlockCreateRulesetVersion, 0, 0, 0);
        const int enosys = 38, eopnotsupp = 95;
        if (abi == -enosys || abi == -eopnotsupp)
        {
            if (mounts.Count == 0)
            {
                return mountsReal;
            }
            throw new LockdownException(
                $"hostlockdown: unsupported host OS: Linux host mounts require Landlock LSM (use a named ext4lite volume or pass -lockdown=false): {ErrText(abi)}",
                LockdownErrorKind.Unsupported);
        }
        if (abi < 0)
        {
            throw new LockdownException($"hostlockdown: query Landlock ABI version: {ErrText(abi)}");
        }
        ulong handled = LandlockHandledAccessFS(abi);
        if (handled == 0)
        {
            throw new LockdownException($"hostlockdown: unsupported Landlock ABI version {(int)abi}");
        }
        Span<byte> attr = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(attr, handled);
        long rulesetFd = Posix.SyscallPtr1(NrLandlockCreateRuleset, attr, 8, 0);
        if (rulesetFd < 0)
        {
            throw new LockdownException($"hostlockdown: create Landlock ruleset: {ErrText(rulesetFd)}");
        }
        try
        {
            for (int i = 0; i < mounts.Count; i++)
            {
                AddLandlockMountRule((int)rulesetFd, mountsReal[i], handled, mounts[i].ReadOnly, mounts[i].File);
            }
            RestrictProcessLandlock((int)rulesetFd);
        }
        finally
        {
            Posix.Close((int)rulesetFd);
        }
        return mountsReal;
    }

    private static void AddLandlockMountRule(int rulesetFd, string realPath, ulong handled, bool readOnly, bool isFile)
    {
        int flags = OPath | OCloexec;
        if (!isFile)
        {
            flags |= ODirectory;
        }
        int pathFd = Posix.Open(HostFilepath.CString(realPath), flags, 0);
        if (pathFd < 0)
        {
            throw new LockdownException($"hostlockdown: open mount {GoText.Quote(realPath)} for Landlock: {ErrText(pathFd)}");
        }
        try
        {
            // struct landlock_path_beneath_attr is packed: u64 allowed_access, s32 parent_fd.
            Span<byte> rule = stackalloc byte[12];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(rule, LandlockMountAccessFS(handled, readOnly, isFile));
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(rule[8..], pathFd);
            long r = Posix.SyscallPtr3(NrLandlockAddRule, (ulong)rulesetFd, LandlockRulePathBeneath, rule, 0);
            if (r < 0)
            {
                throw new LockdownException($"hostlockdown: add Landlock rule for {GoText.Quote(realPath)}: {ErrText(r)}");
            }
        }
        finally
        {
            Posix.Close(pathFd);
        }
    }

    /// <summary>
    /// Applies rulesetFd to every OS thread of the process. It tries
    /// LANDLOCK_RESTRICT_SELF_TSYNC first. .NET has no AllThreadsSyscall, so
    /// the fallback is the per-task signal walk of the cgo build.
    /// </summary>
    private static void RestrictProcessLandlock(int rulesetFd)
    {
        long r = Posix.Syscall6(Sysno.Prctl, PrSetNoNewPrivs, 1, 0, 0, 0, 0);
        if (r < 0)
        {
            throw new LockdownException($"hostlockdown: set PR_SET_NO_NEW_PRIVS: {ErrText(r)}");
        }
        r = Posix.Syscall6(NrLandlockRestrictSelf, (ulong)rulesetFd, LandlockRestrictSelfTsync, 0, 0, 0, 0);
        if (r == 0)
        {
            return;
        }
        const int einval = 22;
        if (r != -einval)
        {
            throw new LockdownException($"hostlockdown: restrict process with Landlock TSYNC: {ErrText(r)}");
        }
        RestrictAllThreadsLandlock(rulesetFd);
    }

    private static readonly Lock s_landlockMu = new();

    // Go: restrictCgoThreadsLandlock.
    private static void RestrictAllThreadsLandlock(int rulesetFd)
    {
        lock (s_landlockMu)
        {
            const int ebusy = 16;
            int sig = LandlockHost.PickSignal();
            if (sig < 0)
            {
                throw new LockdownException($"hostlockdown: restrict cgo threads with Landlock: {((Errno)ebusy).HostMessage()}");
            }
            int rc = LandlockHost.RestrictAll(rulesetFd, sig);
            if (rc != 0)
            {
                throw new LockdownException($"hostlockdown: restrict cgo threads with Landlock: {HostErrno.FromHost(rc).HostMessage()}");
            }
        }
    }
}
