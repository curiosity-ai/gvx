// The host calls of the boot command's sandbox setup (chroot.go and the
// re-exec part of boot.go). The boot command and the chroot setup make them
// through IBootHost, so tests can record the syscall plan, as
// oracle/golden_sentrycmd.go records Go's by rewriting the same calls.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using TimingTimer = Gvx.Timing.Timer;

namespace Gvx.Runsc.Cmd.Sentry.Sentrycmd;

/// <summary>
/// The host operations of the boot command's sandbox setup. Each member
/// mirrors one Go call; errors are exceptions with Go's message text.
/// </summary>
internal interface IBootHost
{
    /// <summary>specutils.SafeMount.</summary>
    void SafeMount(string src, string dst, string fstype, ulong flags, string data, string procPath);

    /// <summary>specutils.SafeSetupAndMount.</summary>
    void SafeSetupAndMount(string src, string dst, string typ, uint flags, string procPath);

    /// <summary>os.Mkdir.</summary>
    void Mkdir(string path, uint mode);

    /// <summary>os.Symlink.</summary>
    void Symlink(string oldname, string newname);

    /// <summary>os.Chmod.</summary>
    void Chmod(string path, uint mode);

    /// <summary>sandboxsetup.CopyFile.</summary>
    void CopyFile(string dst, string src);

    /// <summary>sandboxsetup.PivotRoot.</summary>
    void PivotRoot(string root);

    /// <summary>os.TempDir.</summary>
    string TempDir();

    /// <summary>The host root that the TPU steps search ("/" on a real host).</summary>
    string TPUHostRoot { get; }

    /// <summary>
    /// Directories outside the chroot that this process needs after the
    /// pivot: the .NET runtime, the application, and the native libraries
    /// it maps. Go needs none; see docs/port/divergences.md.
    /// </summary>
    IReadOnlyList<RuntimeEntry> RuntimeDirs();

    /// <summary>sandboxsetup.SyncUsernsForRootless.</summary>
    void SyncUsernsForRootless(int fd, uint uid, uint gid);

    /// <summary>sandboxsetup.ExecProcUmounter.</summary>
    (ExecCmd? Cmd, GoFile W) ExecProcUmounter(GoFile umounter);

    /// <summary>Clears FD_CLOEXEC on fd; returns 0 or a negated errno.</summary>
    int ClearCloexec(int fd);

    /// <summary>sandboxsetup.CallSelfAsNobody. Returns only by throwing.</summary>
    void CallSelfAsNobody(List<string> args);

    /// <summary>sandboxsetup.SetCapsAndCallSelf. Returns only by throwing.</summary>
    void SetCapsAndCallSelf(List<string> args, LinuxCapabilities caps);

    /// <summary>Reports whether the calling thread has capability c in its permitted set.</summary>
    bool PermittedCap(int c);

    /// <summary>prctl(PR_SET_PDEATHSIG, SIGKILL). Throws with Go's error text.</summary>
    void SetPdeathsig();

    /// <summary>setrlimit(RLIMIT_NOFILE); returns 0 or a negated errno.</summary>
    int SetrlimitNofile(ulong cur, ulong max);

    /// <summary>umask(2).</summary>
    uint Umask(uint mask);

    /// <summary>open(2); returns the descriptor. Throws with Go's error text.</summary>
    int Open(string path, int flags);

    /// <summary>boot.New.</summary>
    Loader NewLoader(LoaderArgs args);
}

/// <summary>The real host.</summary>
internal sealed class HostBootHost : IBootHost
{
    public static readonly HostBootHost Instance = new();

    private static Errno ErrOf(long r) => Gvx.Host.HostErrno.FromResult(r);

    public void SafeMount(string src, string dst, string fstype, ulong flags, string data, string procPath) =>
        SpecUtil.SafeMount(src, dst, fstype, flags, data, procPath);

    public void SafeSetupAndMount(string src, string dst, string typ, uint flags, string procPath) =>
        SpecUtil.SafeSetupAndMount(src, dst, typ, flags, procPath);

    public void Mkdir(string path, uint mode) => GoOs.Mkdir(path, mode);

    public void Symlink(string oldname, string newname)
    {
        int r = Posix.Symlinkat(GoOs.CString(oldname), LinuxAbi.AT_FDCWD, GoOs.CString(newname));
        if (r < 0)
        {
            // Go: *os.LinkError.
            throw new RunscException($"symlink {oldname} {newname}: {ErrOf(r).HostMessage()}", new GoSyscallError(ErrOf(r)));
        }
    }

    public void Chmod(string path, uint mode)
    {
        int r = Posix.ChmodPath(GoOs.CString(path), mode);
        if (r < 0)
        {
            throw new GoPathError("chmod", path, ErrOf(r));
        }
    }

    public void CopyFile(string dst, string src) => Sandboxsetup.Sandboxsetup.CopyFile(dst, src);

    public void PivotRoot(string root) => Sandboxsetup.Sandboxsetup.PivotRoot(root);

    public string TempDir() => Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } d ? d : "/tmp";

    public string TPUHostRoot => "/";

    public IReadOnlyList<RuntimeEntry> RuntimeDirs() => Chroot.HostRuntimeDirs();

    public void SyncUsernsForRootless(int fd, uint uid, uint gid) => Sandboxsetup.Sandboxsetup.SyncUsernsForRootless(fd, uid, gid);

    public (ExecCmd? Cmd, GoFile W) ExecProcUmounter(GoFile umounter) => Sandboxsetup.Sandboxsetup.ExecProcUmounter(umounter);

    public int ClearCloexec(int fd) => Posix.Fcntl(fd, LinuxAbi.F_SETFD, 0);

    public void CallSelfAsNobody(List<string> args) => Sandboxsetup.Sandboxsetup.CallSelfAsNobody(args);

    public void SetCapsAndCallSelf(List<string> args, LinuxCapabilities caps) => Sandboxsetup.Sandboxsetup.SetCapsAndCallSelf(args, caps);

    public bool PermittedCap(int c)
    {
        var cur = new Capabilities();
        cur.Load();
        return cur.Get(CapType.Permitted, c);
    }

    public void SetPdeathsig()
    {
        long r = Posix.Prctl(LinuxAbi.PR_SET_PDEATHSIG, (ulong)LinuxAbi.SIGKILL, 0, 0, 0);
        if (r < 0)
        {
            throw new RunscException(ErrOf(r).HostMessage(), new GoSyscallError(ErrOf(r)));
        }
    }

    public int SetrlimitNofile(ulong cur, ulong max) => Posix.Setrlimit(LinuxAbi.RLIMIT_NOFILE, cur, max);

    public uint Umask(uint mask) => Posix.Umask(mask);

    public int Open(string path, int flags)
    {
        int r = Posix.Open(GoOs.CString(path), flags, 0);
        if (r < 0)
        {
            throw new RunscException(ErrOf(r).HostMessage(), new GoSyscallError(ErrOf(r)));
        }
        return r;
    }

    public Loader NewLoader(LoaderArgs args) => Loader.New(args);
}
