// fork and exec for runsc on Linux: a port of the child side of Go's
// syscall.forkAndExecInChild1 (syscall/exec_linux.go) and the parent side of
// syscall.forkExec. runsc starts the sandbox, gofer, and sidecar processes
// with namespaces, ID mappings, credentials, and a descriptor layout that
// .NET's Process class cannot express.
//
// Why unsafe: the child runs between clone3(2) and execve(2) in a copy of the
// runtime that has a single thread. It must not allocate, take runtime locks,
// or run class constructors. So the parent lays out every string, array, and
// system call number in native memory, pre-binds the P/Invoke stubs, and
// compiles the child routine before the clone. The child reads only that
// block and calls libc syscall(2) without a GC transition.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Gvx.Interop;

/// <summary>A user or group ID mapping for a new user namespace (Go: syscall.SysProcIDMap).</summary>
public readonly record struct IdMap(long ContainerID, long HostID, long Size);

/// <summary>The inputs of <see cref="ForkExec.Start"/> (Go: syscall.ProcAttr and SysProcAttr).</summary>
public sealed class ForkExecArgs
{
    /// <summary>The program to execute.</summary>
    public string Path { get; set; } = "";

    /// <summary>The argument vector, including argv[0].</summary>
    public IReadOnlyList<string> Argv { get; set; } = [];

    /// <summary>The environment, as KEY=VALUE strings.</summary>
    public IReadOnlyList<string> Env { get; set; } = [];

    /// <summary>Host descriptors; entry i becomes descriptor i in the child, and -1 closes it.</summary>
    public IReadOnlyList<int> Files { get; set; } = [];

    /// <summary>The working directory, or null to inherit it.</summary>
    public string? Dir { get; set; }

    /// <summary>clone(2) namespace flags.</summary>
    public ulong Cloneflags { get; set; }

    /// <summary>Calls setsid(2) in the child.</summary>
    public bool Setsid { get; set; }

    /// <summary>Calls setpgid(0, Pgid) in the child after setsid (Go: SysProcAttr.Setpgid).</summary>
    public bool Setpgid { get; set; }

    /// <summary>The process group for Setpgid; 0 makes the child a group leader.</summary>
    public int Pgid { get; set; }

    /// <summary>Makes Ctty the controlling terminal.</summary>
    public bool Setctty { get; set; }

    /// <summary>The child descriptor of the controlling terminal.</summary>
    public int Ctty { get; set; }

    /// <summary>The signal the child gets when its parent thread dies, or 0.</summary>
    public int Pdeathsig { get; set; }

    /// <summary>Places the child in the cgroup of CgroupFD (CLONE_INTO_CGROUP).</summary>
    public bool UseCgroupFD { get; set; }

    /// <summary>A descriptor of the target cgroup directory.</summary>
    public int CgroupFD { get; set; }

    /// <summary>User ID mappings written to /proc/pid/uid_map, or null.</summary>
    public IReadOnlyList<IdMap>? UidMappings { get; set; }

    /// <summary>Group ID mappings written to /proc/pid/gid_map, or null.</summary>
    public IReadOnlyList<IdMap>? GidMappings { get; set; }

    /// <summary>Writes "allow" rather than "deny" to /proc/pid/setgroups.</summary>
    public bool GidMappingsEnableSetgroups { get; set; }

    /// <summary>Whether the child changes its credentials.</summary>
    public bool HasCredential { get; set; }

    /// <summary>The user ID to set.</summary>
    public uint Uid { get; set; }

    /// <summary>The group ID to set.</summary>
    public uint Gid { get; set; }

    /// <summary>The supplementary groups to set.</summary>
    public IReadOnlyList<uint> Groups { get; set; } = [];

    /// <summary>Skips setgroups(2).</summary>
    public bool NoSetGroups { get; set; }

    /// <summary>Capabilities to raise in the ambient set.</summary>
    public IReadOnlyList<ulong> AmbientCaps { get; set; } = [];

    /// <summary>Calls ptrace(PTRACE_TRACEME) right before execve, so the child stops at exec.</summary>
    public bool Ptrace { get; set; }
}

/// <summary>Starts processes the way Go's syscall.ForkExec does on Linux.</summary>
public static unsafe partial class ForkExec
{
    private static readonly bool s_x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;

    [StructLayout(LayoutKind.Sequential)]
    private struct ChildArgs
    {
        public byte* Path;
        public byte** Argv;
        public byte** Envp;
        public int* Fds;
        public int NFds;
        public int Pipe;
        public int NextFd;
        public int MapPipeR;
        public int MapPipeW;
        public int Setsid;
        public int Setpgid;
        public int Pgid;
        public int Setctty;
        public int Ctty;
        public int Pdeathsig;
        public int HasCred;
        public int SetGroups;
        public uint Uid;
        public uint Gid;
        public int NGroups;
        public uint* Groups;
        public ulong* Ambient;
        public int NAmbient;
        public byte* Dir;
        public long Ppid;
        public ulong OldMask;
        public int Ptrace;

        // System call numbers, so the child reads no managed statics.
        public long NrRtSigaction, NrRtSigprocmask, NrPrctl, NrClose, NrRead, NrWrite, NrSetsid;
        public long NrSetgroups, NrSetgid, NrSetuid, NrCapget, NrCapset, NrChdir, NrGetppid, NrGetpid;
        public long NrKill, NrDup3, NrFcntl, NrIoctl, NrExecve, NrExitGroup, NrSetpgid, NrPtrace;
    }

    private const long NrClone3 = 435;
    private const ulong CloneIntoCgroup = 0x200000000;
    private const int Sigchld = 17;
    private const int OCloexec = 0x80000;

    static ForkExec()
    {
        if (!ThisHost.IsLinux)
        {
            return;
        }
        // Bind the P/Invoke stubs and compile the child routine now: the
        // child cannot run the binder or the JIT.
        _ = syscall_raw(s_x64 ? 39 : 172, 0, 0, 0, 0, 0, 0);
        _ = errno_location();
        RuntimeHelpers.PrepareMethod(typeof(ForkExec).GetMethod(nameof(Child), System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.MethodHandle);
        RuntimeHelpers.PrepareMethod(typeof(ForkExec).GetMethod(nameof(Sys), System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.MethodHandle);
    }

    private static readonly Lock s_forkLock = new();

    /// <summary>
    /// Forks and executes a.Path. Returns the child's pid, or the negated
    /// errno of the failed step (including a failure in the child before
    /// execve, as Go reports it).
    /// </summary>
    public static int Start(ForkExecArgs a)
    {
        // Linux numbers only; the child cannot use the LinuxSys guard.
        if (!ThisHost.IsLinux)
        {
            return -LinuxSys.Enosys;
        }
        var strings = new List<byte[]>();
        byte[] Z(string s)
        {
            byte[] b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
            Encoding.UTF8.GetBytes(s, b);
            strings.Add(b);
            return b;
        }

        Z(a.Path);
        foreach (string s in a.Argv)
        {
            Z(s);
        }
        foreach (string s in a.Env)
        {
            Z(s);
        }
        if (a.Dir is not null)
        {
            Z(a.Dir);
        }

        // Lay out one native block: the struct, pointer arrays, integer
        // arrays, then the strings.
        int nArgv = a.Argv.Count, nEnv = a.Env.Count, nFds = a.Files.Count;
        nuint size = (nuint)(sizeof(ChildArgs) + (nArgv + 1 + nEnv + 1) * sizeof(nint) + nFds * sizeof(int) + a.Groups.Count * sizeof(uint) + a.AmbientCaps.Count * sizeof(ulong) + 64);
        foreach (byte[] s in strings)
        {
            size += (nuint)s.Length;
        }
        byte* block = (byte*)NativeMemory.AllocZeroed(size);
        int errPipeR = -1, errPipeW = -1, mapR = -1, mapW = -1;
        try
        {
            var c = (ChildArgs*)block;
            byte* cur = block + sizeof(ChildArgs);
            byte** argv = (byte**)cur;
            cur += (nArgv + 1) * sizeof(nint);
            byte** envp = (byte**)cur;
            cur += (nEnv + 1) * sizeof(nint);
            int* fds = (int*)cur;
            cur += nFds * sizeof(int);
            uint* groups = (uint*)cur;
            cur += a.Groups.Count * sizeof(uint);
            cur = (byte*)(((nuint)cur + 7) & ~(nuint)7);
            ulong* ambient = (ulong*)cur;
            cur += a.AmbientCaps.Count * sizeof(ulong);
            int si = 0;
            byte* Put()
            {
                byte[] s = strings[si++];
                byte* p = cur;
                s.CopyTo(new Span<byte>(p, s.Length));
                cur += s.Length;
                return p;
            }

            c->Path = Put();
            for (int i = 0; i < nArgv; i++)
            {
                argv[i] = Put();
            }
            for (int i = 0; i < nEnv; i++)
            {
                envp[i] = Put();
            }
            c->Dir = a.Dir is null ? null : Put();
            c->Argv = argv;
            c->Envp = envp;
            int nextfd = nFds;
            for (int i = 0; i < nFds; i++)
            {
                fds[i] = a.Files[i];
                nextfd = Math.Max(nextfd, a.Files[i]);
            }
            nextfd++;
            c->Fds = fds;
            c->NFds = nFds;
            c->NextFd = nextfd;
            for (int i = 0; i < a.Groups.Count; i++)
            {
                groups[i] = a.Groups[i];
            }
            c->Groups = groups;
            c->NGroups = a.Groups.Count;
            for (int i = 0; i < a.AmbientCaps.Count; i++)
            {
                ambient[i] = a.AmbientCaps[i];
            }
            c->Ambient = ambient;
            c->NAmbient = a.AmbientCaps.Count;
            c->Setsid = a.Setsid ? 1 : 0;
            c->Setpgid = a.Setpgid ? 1 : 0;
            c->Pgid = a.Pgid;
            c->Setctty = a.Setctty ? 1 : 0;
            c->Ctty = a.Ctty;
            c->Pdeathsig = a.Pdeathsig;
            c->Ptrace = a.Ptrace ? 1 : 0;
            c->HasCred = a.HasCredential ? 1 : 0;
            c->Uid = a.Uid;
            c->Gid = a.Gid;
            c->SetGroups = a.HasCredential && !(a.GidMappings is not null && !a.GidMappingsEnableSetgroups && a.Groups.Count == 0) && !a.NoSetGroups ? 1 : 0;
            FillNumbers(c);
            c->Ppid = syscall_raw(c->NrGetpid, 0, 0, 0, 0, 0, 0);

            bool mapped = a.UidMappings is not null || a.GidMappings is not null;
            lock (s_forkLock)
            {
                int r = Posix.Pipe2(OCloexec, out errPipeR, out errPipeW);
                if (r < 0)
                {
                    return r;
                }
                if (mapped)
                {
                    r = Posix.Pipe2(OCloexec, out mapR, out mapW);
                    if (r < 0)
                    {
                        return r;
                    }
                }
                c->Pipe = errPipeW;
                c->MapPipeR = mapped ? mapR : -1;
                c->MapPipeW = mapped ? mapW : -1;

                Span<byte> cloneArgs = stackalloc byte[88];
                cloneArgs.Clear();
                ulong flags = a.Cloneflags;
                if (a.UseCgroupFD)
                {
                    flags |= CloneIntoCgroup;
                    MemoryMarshal.Write(cloneArgs[80..], (ulong)a.CgroupFD);
                }
                MemoryMarshal.Write(cloneArgs, flags);
                MemoryMarshal.Write(cloneArgs[32..], (ulong)Sigchld);

                // Block every signal over the clone, so no runtime handler
                // runs in the child.
                ulong all = ~0UL, old = 0;
                syscall_raw(c->NrRtSigprocmask, 2 /* SIG_SETMASK */, (ulong)&all, (ulong)&old, 8, 0, 0);
                c->OldMask = old;
                long pid;
                fixed (byte* ca = cloneArgs)
                {
                    pid = syscall_raw(NrClone3, (ulong)ca, 88, 0, 0, 0, 0);
                    if (pid == 0)
                    {
                        Child(c);
                    }
                    int cloneErr = pid < 0 ? *errno_location() : 0;
                    syscall_raw(c->NrRtSigprocmask, 2, (ulong)&old, 0, 8, 0, 0);
                    if (pid < 0)
                    {
                        return -cloneErr;
                    }
                }
                Posix.Close(errPipeW);
                errPipeW = -1;
                if (mapped)
                {
                    Posix.Close(mapR);
                    mapR = -1;
                    int werr = WriteIdMappings((int)pid, a);
                    int msg = -werr;
                    Posix.Write(mapW, new ReadOnlySpan<byte>(&msg, sizeof(int)));
                    Posix.Close(mapW);
                    mapW = -1;
                }

                // A clean EOF means execve succeeded.
                int childErr = 0;
                long n;
                do
                {
                    n = Posix.Read(errPipeR, new Span<byte>(&childErr, sizeof(int)));
                }
                while (n == -4 /* EINTR */);
                if (n != 0)
                {
                    Posix.Wait4((int)pid, out _, 0);
                    return n == sizeof(int) ? -childErr : -22 /* EINVAL */;
                }
                return (int)pid;
            }
        }
        finally
        {
            foreach (int fd in (ReadOnlySpan<int>)[errPipeR, errPipeW, mapR, mapW])
            {
                if (fd >= 0)
                {
                    Posix.Close(fd);
                }
            }
            NativeMemory.Free(block);
        }
    }

    /// <summary>execve(2): replaces the process image. Returns the negated errno on failure.</summary>
    public static long Execve(string path, IReadOnlyList<string> argv, IReadOnlyList<string> env)
    {
        if (!ThisHost.IsLinux)
        {
            return -LinuxSys.Enosys;
        }
        byte[] p = Encoding.UTF8.GetBytes(path + "\0");
        var handles = new List<nint>();
        try
        {
            nint Str(string s)
            {
                byte[] b = Encoding.UTF8.GetBytes(s + "\0");
                nint m = (nint)NativeMemory.Alloc((nuint)b.Length);
                b.CopyTo(new Span<byte>((void*)m, b.Length));
                handles.Add(m);
                return m;
            }

            nint* av = stackalloc nint[argv.Count + 1];
            nint* ev = stackalloc nint[env.Count + 1];
            for (int i = 0; i < argv.Count; i++)
            {
                av[i] = Str(argv[i]);
            }
            av[argv.Count] = 0;
            for (int i = 0; i < env.Count; i++)
            {
                ev[i] = Str(env[i]);
            }
            ev[env.Count] = 0;
            fixed (byte* pp = p)
            {
                long r = syscall_raw(s_x64 ? 59 : 221, (ulong)pp, (ulong)av, (ulong)ev, 0, 0, 0);
                return r == -1 ? -*errno_location() : r;
            }
        }
        finally
        {
            foreach (nint m in handles)
            {
                NativeMemory.Free((void*)m);
            }
        }
    }

    /// <summary>Formats mappings as uid_map lines.</summary>
    public static string FormatIdMappings(IReadOnlyList<IdMap> maps)
    {
        var sb = new StringBuilder();
        foreach (IdMap m in maps)
        {
            sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"{m.ContainerID} {m.HostID} {m.Size}\n");
        }
        return sb.ToString();
    }

    // writeUidGidMappings in Go's exec_linux.go. Returns 0 or the negated errno.
    private static int WriteIdMappings(int pid, ForkExecArgs a)
    {
        string dir = $"/proc/{pid}/";
        if (a.UidMappings is not null)
        {
            int r = WriteProcFile(dir + "uid_map", FormatIdMappings(a.UidMappings));
            if (r < 0)
            {
                return r;
            }
        }
        if (a.GidMappings is not null)
        {
            int r = WriteProcFile(dir + "setgroups", a.GidMappingsEnableSetgroups ? "allow" : "deny");
            // setgroups may be missing on old kernels.
            if (r < 0 && r != -2 /* ENOENT */)
            {
                return r;
            }
            r = WriteProcFile(dir + "gid_map", FormatIdMappings(a.GidMappings));
            if (r < 0)
            {
                return r;
            }
        }
        return 0;
    }

    private static int WriteProcFile(string path, string data)
    {
        byte[] p = Encoding.UTF8.GetBytes(path + "\0");
        int fd = Posix.Open(p, 1 /* O_WRONLY */ | OCloexec, 0);
        if (fd < 0)
        {
            return fd;
        }
        byte[] d = Encoding.UTF8.GetBytes(data);
        long n = Posix.Write(fd, d);
        Posix.Close(fd);
        return n < 0 ? (int)n : n != d.Length ? -22 : 0;
    }

    private static void FillNumbers(ChildArgs* c)
    {
        bool x = s_x64;
        c->NrRtSigaction = x ? 13 : 134;
        c->NrRtSigprocmask = x ? 14 : 135;
        c->NrPrctl = x ? 157 : 167;
        c->NrClose = x ? 3 : 57;
        c->NrRead = x ? 0 : 63;
        c->NrWrite = x ? 1 : 64;
        c->NrSetsid = x ? 112 : 157;
        c->NrSetgroups = x ? 116 : 159;
        c->NrSetgid = x ? 106 : 144;
        c->NrSetuid = x ? 105 : 146;
        c->NrCapget = x ? 125 : 90;
        c->NrCapset = x ? 126 : 91;
        c->NrChdir = x ? 80 : 49;
        c->NrGetppid = x ? 110 : 173;
        c->NrGetpid = x ? 39 : 172;
        c->NrKill = x ? 62 : 129;
        c->NrDup3 = x ? 292 : 24;
        c->NrFcntl = x ? 72 : 25;
        c->NrIoctl = x ? 16 : 29;
        c->NrExecve = x ? 59 : 221;
        c->NrExitGroup = x ? 231 : 94;
        c->NrSetpgid = x ? 109 : 154;
        c->NrPtrace = x ? 101 : 117;
    }

    // Sys returns the result or the negated errno.
    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static long Sys(long nr, ulong a1, ulong a2, ulong a3, ulong a4 = 0, ulong a5 = 0)
    {
        long r = syscall_raw(nr, a1, a2, a3, a4, a5, 0);
        return r == -1 ? -*errno_location() : r;
    }

    // Child runs in the cloned process. It never returns.
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private static void Child(ChildArgs* a)
    {
        long r = 0;
        byte* act = stackalloc byte[32];
        byte* dfl = stackalloc byte[32];
        for (int i = 0; i < 32; i++)
        {
            dfl[i] = 0;
        }
        // Reset caught signals (and SIGPIPE, which the runtime ignores)
        // to their defaults; keep other ignored signals ignored.
        for (ulong sig = 1; sig <= 64; sig++)
        {
            if (sig is 9 or 19)
            {
                continue;
            }
            if (Sys(a->NrRtSigaction, sig, 0, (ulong)act, 8) < 0)
            {
                continue;
            }
            ulong handler = *(ulong*)act;
            if (handler != 0 && (handler != 1 || sig == 13))
            {
                Sys(a->NrRtSigaction, sig, (ulong)dfl, 0, 8);
            }
        }

        if (a->NAmbient > 0)
        {
            r = Sys(a->NrPrctl, 8 /* PR_SET_KEEPCAPS */, 1, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }

        if (a->MapPipeR >= 0)
        {
            Sys(a->NrClose, (ulong)a->MapPipeW, 0, 0);
            int err2 = 0;
            r = Sys(a->NrRead, (ulong)a->MapPipeR, (ulong)&err2, sizeof(int));
            if (r < 0)
            {
                goto childerror;
            }
            if (r != sizeof(int))
            {
                r = -22;
                goto childerror;
            }
            if (err2 != 0)
            {
                r = -err2;
                goto childerror;
            }
        }

        if (a->Setsid != 0)
        {
            r = Sys(a->NrSetsid, 0, 0, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }

        if (a->Setpgid != 0)
        {
            r = Sys(a->NrSetpgid, 0, (ulong)a->Pgid, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }

        if (a->HasCred != 0)
        {
            if (a->SetGroups != 0)
            {
                r = Sys(a->NrSetgroups, (ulong)a->NGroups, a->NGroups > 0 ? (ulong)a->Groups : 0, 0);
                if (r < 0)
                {
                    goto childerror;
                }
            }
            r = Sys(a->NrSetgid, a->Gid, 0, 0);
            if (r < 0)
            {
                goto childerror;
            }
            r = Sys(a->NrSetuid, a->Uid, 0, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }

        if (a->NAmbient > 0)
        {
            // struct __user_cap_header_struct and two __user_cap_data_struct.
            uint* hdr = stackalloc uint[2];
            uint* data = stackalloc uint[6];
            hdr[0] = 0x20080522;
            hdr[1] = 0;
            r = Sys(a->NrCapget, (ulong)hdr, (ulong)data, 0);
            if (r < 0)
            {
                goto childerror;
            }
            for (int i = 0; i < a->NAmbient; i++)
            {
                ulong cap = a->Ambient[i];
                int idx = (int)(cap >> 5);
                uint bit = 1u << (int)(cap & 31);
                data[(idx * 3) + 1] |= bit;
                data[(idx * 3) + 2] |= bit;
            }
            r = Sys(a->NrCapset, (ulong)hdr, (ulong)data, 0);
            if (r < 0)
            {
                goto childerror;
            }
            for (int i = 0; i < a->NAmbient; i++)
            {
                r = Sys(a->NrPrctl, 0x2f /* PR_CAP_AMBIENT */, 2 /* RAISE */, a->Ambient[i]);
                if (r < 0)
                {
                    goto childerror;
                }
            }
        }

        if (a->Dir is not null)
        {
            r = Sys(a->NrChdir, (ulong)a->Dir, 0, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }

        if (a->Pdeathsig != 0)
        {
            r = Sys(a->NrPrctl, 1 /* PR_SET_PDEATHSIG */, (ulong)a->Pdeathsig, 0);
            if (r < 0)
            {
                goto childerror;
            }
            // The parent may have died before the prctl.
            if (Sys(a->NrGetppid, 0, 0, 0) != a->Ppid)
            {
                r = Sys(a->NrKill, (ulong)Sys(a->NrGetpid, 0, 0, 0), (ulong)a->Pdeathsig, 0);
                if (r < 0)
                {
                    goto childerror;
                }
            }
        }

        // Pass 1: move the error pipe and descriptors that a lower child
        // descriptor would overwrite above every target number.
        int nextfd = a->NextFd;
        int* fd = a->Fds;
        if (a->Pipe < nextfd)
        {
            r = Sys(a->NrDup3, (ulong)a->Pipe, (ulong)nextfd, OCloexec);
            if (r < 0)
            {
                goto childerror;
            }
            a->Pipe = nextfd;
            nextfd++;
        }
        for (int i = 0; i < a->NFds; i++)
        {
            if (fd[i] >= 0 && fd[i] < i)
            {
                if (nextfd == a->Pipe)
                {
                    nextfd++;
                }
                r = Sys(a->NrDup3, (ulong)fd[i], (ulong)nextfd, OCloexec);
                if (r < 0)
                {
                    goto childerror;
                }
                fd[i] = nextfd;
                nextfd++;
            }
        }

        // Pass 2: put each descriptor at its number.
        for (int i = 0; i < a->NFds; i++)
        {
            if (fd[i] == -1)
            {
                Sys(a->NrClose, (ulong)i, 0, 0);
                continue;
            }
            if (fd[i] == i)
            {
                r = Sys(a->NrFcntl, (ulong)fd[i], 2 /* F_SETFD */, 0);
                if (r < 0)
                {
                    goto childerror;
                }
                continue;
            }
            r = Sys(a->NrDup3, (ulong)fd[i], (ulong)i, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }
        for (int i = a->NFds; i < 3; i++)
        {
            Sys(a->NrClose, (ulong)i, 0, 0);
        }

        if (a->Setctty != 0)
        {
            r = Sys(a->NrIoctl, (ulong)a->Ctty, 0x540E /* TIOCSCTTY */, 1);
            if (r < 0)
            {
                goto childerror;
            }
        }

        ulong mask = a->OldMask;
        Sys(a->NrRtSigprocmask, 2, (ulong)&mask, 0, 8);

        // Trace right before exec, as Go does, so the child stops at exec.
        if (a->Ptrace != 0)
        {
            r = Sys(a->NrPtrace, 0 /* PTRACE_TRACEME */, 0, 0);
            if (r < 0)
            {
                goto childerror;
            }
        }
        r = Sys(a->NrExecve, (ulong)a->Path, (ulong)a->Argv, (ulong)a->Envp);

    childerror:
        int e = (int)-r;
        Sys(a->NrWrite, (ulong)a->Pipe, (ulong)&e, sizeof(int));
        while (true)
        {
            Sys(a->NrExitGroup, 253, 0, 0);
        }
    }

    [LibraryImport("libc", EntryPoint = "syscall")]
    [SuppressGCTransition]
    private static partial long syscall_raw(long nr, ulong a1, ulong a2, ulong a3, ulong a4, ulong a5, ulong a6);

    [LibraryImport("libc", EntryPoint = "__errno_location")]
    [SuppressGCTransition]
    private static partial int* errno_location();
}
