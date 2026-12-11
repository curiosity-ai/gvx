// Host half of pkg/hostlockdown/landlock_cgo_linux.go: applies a Landlock
// ruleset to every task of the process on kernels without
// LANDLOCK_RESTRICT_SELF_TSYNC. Go uses a C signal handler for that. .NET
// cannot run managed code in an asynchronous signal handler on foreign
// threads, so this class installs a small machine-code handler that makes the
// same three system calls (prctl, landlock_restrict_self, futex wake).
//
// Why unsafe: the handler lives in an executable page this class maps, and
// it shares a 16-byte state block with the controller through raw pointers.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Landlock enforcement on every thread through a real-time signal (Linux only).</summary>
public static unsafe partial class LandlockHost
{
    private const int SigDfl = 0;
    private const int SigIgn = 1;
    private const int SaSiginfo = 4;
    private const int SaOnstack = 0x08000000;
    private const int SaRestart = 0x10000000;
    private const int PrSetNoNewPrivs = 38;
    private const int Esrch = 3;
    private const int Etimedout = 110;
    private const int Ebusy = 16;
    private const int Einval = 22;
    private const int Enoent = 2;

    // struct sigaction of glibc and musl on x86-64 and arm64: the handler, a
    // 128-byte mask, int flags, padding, and the restorer.
    private const int SigactionSize = 152;
    private const int SigactionMask = 8;
    private const int SigactionFlags = 136;

    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
    private static readonly long s_nrGettid = s_x64 ? 186 : 178;
    private static readonly long s_nrPrctl = s_x64 ? 157 : 167;
    private static readonly long s_nrTgkill = s_x64 ? 234 : 131;
    private static readonly long s_nrFutex = s_x64 ? 202 : 98;
    private static readonly long s_nrGetpid = s_x64 ? 39 : 172;
    private static readonly long s_nrGetdents64 = s_x64 ? 217 : 61;
    private static readonly long s_nrLseek = s_x64 ? 8 : 62;
    private const long NrLandlockRestrictSelf = 446;
    // O_DIRECTORY | O_CLOEXEC; O_DIRECTORY is 0x4000 on arm64, where 0x10000
    // is O_DIRECT, which /proc rejects with EINVAL.
    private static readonly int s_openDirFlags = OpenDirFlags(s_x64);

    internal static int OpenDirFlags(bool x64) => (x64 ? 0x10000 : 0x4000) | 0x80000;

    // The handler, assembled from this source with llvm-mc. The state block
    // sits one page after the code: +0 ruleset fd, +4 target tid, +8 done
    // (the futex word), +12 errno.
    //
    //   lea r9, [rip+state]; mov eax, SYS_gettid; syscall
    //   cmp eax, [r9+4]; jne ret
    //   prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); if rax != 0 goto fail
    //   landlock_restrict_self([r9], 0); if rax != 0 goto fail
    //   eax = 0; goto store
    //   fail: neg eax
    //   store: [r9+12] = eax; [r9+8] = 1
    //   futex(r9+8, FUTEX_WAKE|FUTEX_PRIVATE_FLAG, 1, 0, 0)
    //   ret
    private static ReadOnlySpan<byte> HandlerX64 =>
    [
        0x4c, 0x8d, 0x0d, 0xf9, 0x0f, 0x00, 0x00, 0xb8, 0xba, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x41, 0x3b,
        0x41, 0x04, 0x75, 0x5c, 0xb8, 0x9d, 0x00, 0x00, 0x00, 0xbf, 0x26, 0x00, 0x00, 0x00, 0xbe, 0x01,
        0x00, 0x00, 0x00, 0x31, 0xd2, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x0f, 0x05, 0x48, 0x85, 0xc0,
        0x75, 0x15, 0xb8, 0xbe, 0x01, 0x00, 0x00, 0x41, 0x8b, 0x39, 0x31, 0xf6, 0x0f, 0x05, 0x48, 0x85,
        0xc0, 0x75, 0x04, 0x31, 0xc0, 0xeb, 0x02, 0xf7, 0xd8, 0x41, 0x89, 0x41, 0x0c, 0x41, 0xc7, 0x41,
        0x08, 0x01, 0x00, 0x00, 0x00, 0xb8, 0xca, 0x00, 0x00, 0x00, 0x49, 0x8d, 0x79, 0x08, 0xbe, 0x81,
        0x00, 0x00, 0x00, 0xba, 0x01, 0x00, 0x00, 0x00, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x0f, 0x05,
        0xc3,
    ];

    // The same handler for arm64 (stlr publishes done after errno).
    private static ReadOnlySpan<uint> HandlerArm64 =>
    [
        0x10008009, 0xd2801648, 0xd4000001, 0xb940052a, 0x6b0a001f, 0x540003a1, 0xd28014e8, 0xd28004c0,
        0xd2800021, 0xd2800002, 0xd2800003, 0xd2800004, 0xd4000001, 0xb5000100, 0xd28037c8, 0xb9400120,
        0xd2800001, 0xd4000001, 0xb5000060, 0x5280000b, 0x14000002, 0x4b0003eb, 0xb9000d2b, 0x5280002c,
        0x9100212d, 0x889ffdac, 0xd2800c48, 0xaa0d03e0, 0xd2801021, 0xd2800022, 0xd2800003, 0xd2800004,
        0xd2800005, 0xd4000001, 0xd65f03c0,
    ];

    private static readonly Lock s_mu = new();
    private static nint s_page;

    /// <summary>
    /// Picks the lowest real-time signal whose disposition is SIG_DFL without
    /// SA_SIGINFO, or else the lowest one that is not ignored. Returns -1 when
    /// none is free (Go: gvx_landlock_pick_signal).
    /// </summary>
    public static int PickSignal()
    {
        int rtmin = __libc_current_sigrtmin();
        int rtmax = __libc_current_sigrtmax();
        byte* old = stackalloc byte[SigactionSize];
        for (int s = rtmin; s <= rtmax; s++)
        {
            new Span<byte>(old, SigactionSize).Clear();
            if (sigaction(s, null, old) != 0)
            {
                continue;
            }
            if (*(nint*)old == SigDfl && (*(int*)(old + SigactionFlags) & SaSiginfo) == 0)
            {
                return s;
            }
        }
        for (int s = rtmin; s <= rtmax; s++)
        {
            new Span<byte>(old, SigactionSize).Clear();
            if (sigaction(s, null, old) != 0)
            {
                continue;
            }
            if (*(nint*)old != SigIgn)
            {
                return s;
            }
        }
        return -1;
    }

    /// <summary>
    /// Restricts the calling thread and then every other task in
    /// /proc/self/task with rulesetFd, signaling each with sig. Returns 0 or
    /// an errno (Go: gvx_landlock_restrict_all).
    /// </summary>
    public static int RestrictAll(int rulesetFd, int sig)
    {
        if (!ThisHost.IsLinux)
        {
            return LinuxSys.Enosys;
        }
        if (sig < __libc_current_sigrtmin() || sig > __libc_current_sigrtmax())
        {
            return Ebusy;
        }
        lock (s_mu)
        {
            int err = MapHandler();
            if (err != 0)
            {
                return err;
            }
            // Open the task directory before Landlock restricts this thread;
            // getdents64 and lseek then work on the open descriptor.
            int dir;
            fixed (byte* p = "/proc/self/task\0"u8)
            {
                dir = open(p, s_openDirFlags, 0);
            }
            if (dir < 0)
            {
                int e = Marshal.GetLastPInvokeError();
                return e != 0 ? e : Enoent;
            }
            try
            {
                return RestrictAllLocked(dir, rulesetFd, sig);
            }
            finally
            {
                close(dir);
            }
        }
    }

    private static int MapHandler()
    {
        if (s_page != 0)
        {
            return 0;
        }
        const int pageSize = 4096;
        const int protRead = 1, protWrite = 2, protExec = 4;
        nint p = mmap(0, 2 * pageSize, protRead | protWrite, 0x22, -1, 0); // MAP_PRIVATE | MAP_ANONYMOUS
        if (p == -1)
        {
            return Marshal.GetLastPInvokeError();
        }
        if (s_x64)
        {
            HandlerX64.CopyTo(new Span<byte>((void*)p, pageSize));
        }
        else
        {
            MemoryMarshal.AsBytes(HandlerArm64).CopyTo(new Span<byte>((void*)p, pageSize));
        }
        // On arm64 the kernel cleans the data cache and invalidates the
        // instruction cache when it installs an executable user mapping.
        if (mprotect(p, pageSize, protRead | protExec) != 0)
        {
            int e = Marshal.GetLastPInvokeError();
            munmap(p, 2 * pageSize);
            return e;
        }
        s_page = p;
        return 0;
    }

    private static int* State => (int*)(s_page + 4096);

    private static int RestrictAllLocked(int dir, int rulesetFd, int sig)
    {
        byte* oldSa = stackalloc byte[SigactionSize];
        byte* sa = stackalloc byte[SigactionSize];
        new Span<byte>(oldSa, SigactionSize).Clear();
        new Span<byte>(sa, SigactionSize).Clear();
        *(nint*)sa = s_page;
        *(int*)(sa + SigactionFlags) = SaOnstack | SaRestart;
        sigfillset(sa + SigactionMask);
        if (sigaction(sig, sa, oldSa) != 0)
        {
            int e = Marshal.GetLastPInvokeError();
            return e != 0 ? e : Einval;
        }

        int* st = State;
        Volatile.Write(ref st[0], rulesetFd);
        Volatile.Write(ref st[1], 0);
        Volatile.Write(ref st[2], 0);
        Volatile.Write(ref st[3], 0);

        var seen = new HashSet<int>();
        int pid = (int)syscall(s_nrGetpid, 0, 0, 0, 0, 0, 0);
        int selfTid = (int)syscall(s_nrGettid, 0, 0, 0, 0, 0, 0);
        int result;
        if (syscall(s_nrPrctl, PrSetNoNewPrivs, 1, 0, 0, 0, 0) != 0)
        {
            result = LastErrno();
        }
        else if (syscall(NrLandlockRestrictSelf, rulesetFd, 0, 0, 0, 0, 0) != 0)
        {
            result = LastErrno();
        }
        else
        {
            seen.Add(selfTid);
            result = 0;
        }

        byte[] buf = new byte[8192];
        int cleanPasses = 0;
        while (result == 0 && cleanPasses < 2)
        {
            int newInPass = 0;
            result = ScanTasks(dir, buf, seen, pid, sig, ref newInPass);
            if (result != 0)
            {
                break;
            }
            cleanPasses = newInPass == 0 ? cleanPasses + 1 : 0;
        }

        if (result == Etimedout && *(nint*)oldSa == SigDfl && (*(int*)(oldSa + SigactionFlags) & SaSiginfo) == 0)
        {
            byte* ign = stackalloc byte[SigactionSize];
            new Span<byte>(ign, SigactionSize).Clear();
            *(nint*)ign = SigIgn;
            sigaction(sig, ign, null);
        }
        else
        {
            sigaction(sig, oldSa, null);
        }
        return result;
    }

    private static int ScanTasks(int dir, byte[] buf, HashSet<int> seen, int pid, int sig, ref int newInPass)
    {
        if (syscall(s_nrLseek, dir, 0, 0, 0, 0, 0) < 0)
        {
            return LastErrno();
        }
        while (true)
        {
            long n;
            fixed (byte* b = buf)
            {
                n = syscall(s_nrGetdents64, dir, (nint)b, buf.Length, 0, 0, 0);
            }
            if (n < 0)
            {
                return LastErrno();
            }
            if (n == 0)
            {
                return 0;
            }
            for (int off = 0; off < n;)
            {
                // struct linux_dirent64: ino (8), off (8), reclen (2), type (1), name.
                int reclen = buf[off + 16] | (buf[off + 17] << 8);
                ReadOnlySpan<byte> name = buf.AsSpan(off + 19, reclen - 19);
                name = name[..name.IndexOf((byte)0)];
                off += reclen;
                if (name.Length == 0 || name[0] < '1' || name[0] > '9')
                {
                    continue;
                }
                long parsed = 0;
                bool ok = true;
                foreach (byte c in name)
                {
                    if (c < '0' || c > '9' || parsed > 0x7fffffffL)
                    {
                        ok = false;
                        break;
                    }
                    parsed = parsed * 10 + (c - '0');
                }
                if (!ok || parsed <= 0 || parsed > 0x7fffffffL)
                {
                    continue;
                }
                int tid = (int)parsed;
                if (seen.Contains(tid))
                {
                    continue;
                }
                int err = RestrictTid(pid, tid, sig);
                if (err != 0)
                {
                    return err;
                }
                seen.Add(tid);
                newInPass++;
            }
        }
    }

    private static int RestrictTid(int pid, int tid, int sig)
    {
        int* st = State;
        Volatile.Write(ref st[3], 0);
        Volatile.Write(ref st[2], 0);
        Interlocked.Exchange(ref st[1], tid);
        if (syscall(s_nrTgkill, pid, tid, sig, 0, 0, 0) != 0)
        {
            int err = LastErrno();
            Volatile.Write(ref st[1], 0);
            return err == Esrch ? 0 : err != 0 ? err : Einval;
        }
        long* ts = stackalloc long[2];
        ts[0] = 0;
        ts[1] = 10 * 1000 * 1000;
        for (int i = 0; i < 500; i++)
        {
            if (Volatile.Read(ref st[2]) != 0)
            {
                Volatile.Write(ref st[1], 0);
                return Volatile.Read(ref st[3]);
            }
            syscall(s_nrFutex, (nint)(st + 2), 0 | 128, 0, (nint)ts, 0, 0); // FUTEX_WAIT | FUTEX_PRIVATE_FLAG
            if (Volatile.Read(ref st[2]) != 0)
            {
                Volatile.Write(ref st[1], 0);
                return Volatile.Read(ref st[3]);
            }
            if (syscall(s_nrTgkill, pid, tid, 0, 0, 0, 0) != 0 && LastErrno() == Esrch)
            {
                Volatile.Write(ref st[1], 0);
                return 0;
            }
        }
        Volatile.Write(ref st[1], 0);
        return Etimedout;
    }

    private static int LastErrno() => Marshal.GetLastPInvokeError();

    // syscall(3) with Linux numbers, through the LinuxSys guard.
    private static long syscall(long nr, nint a1, nint a2, nint a3, nint a4, nint a5, nint a6) =>
        LinuxSys.Syscall(nr, (ulong)a1, (ulong)a2, (ulong)a3, (ulong)a4, (ulong)a5, (ulong)a6);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int sigaction(int sig, byte* act, byte* oldact);

    [LibraryImport("libc")]
    private static partial int sigfillset(byte* set);

    [LibraryImport("libc")]
    private static partial int __libc_current_sigrtmin();

    [LibraryImport("libc")]
    private static partial int __libc_current_sigrtmax();

    [LibraryImport("libc", SetLastError = true)]
    private static partial int open(byte* path, int flags, uint mode);

    [LibraryImport("libc")]
    private static partial int close(int fd);

    [LibraryImport("libc", SetLastError = true)]
    private static partial nint mmap(nint addr, nuint length, int prot, int flags, int fd, long offset);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int mprotect(nint addr, nuint length, int prot);

    [LibraryImport("libc")]
    private static partial int munmap(nint addr, nuint length);
}
