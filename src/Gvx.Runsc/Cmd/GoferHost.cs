// The host calls of the gofer command (runsc/cmd/gofer.go). Gofer.Execute
// makes them through IGoferHost, so tests can record the syscall plan, as
// oracle/golden_gofercmd.go records Go's by rewriting the same calls.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Cmd.Sentry.Sentrycmd;
using SentryChroot = Gvx.Runsc.Cmd.Sentry.Sentrycmd.Chroot;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Gofer.Fs.Filter.Config;
using Gvx.Runsc.Specutils;
using Gvx.Specs;
using Gvx.Urpc;
using Server = Gvx.Lisafs.Server;
using FsConfig = Gvx.Runsc.Gofer.Fs.Config;
using FsPkg = Gvx.Runsc.Gofer.Fs.Fs;
using LinuxAbi = Gvx.Abi.Linux;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SandboxsetupPkg = Gvx.Runsc.Cmd.Sandboxsetup.Sandboxsetup;
using SU = Gvx.Runsc.Specutils.Specutils;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;

namespace Gvx.Runsc.Cmd;

/// <summary>
/// The host operations of the gofer command. Each member mirrors one Go
/// call; errors are exceptions with Go's message text, unless the member
/// returns a negated errno.
/// </summary>
internal interface IGoferHost
{
    /// <summary>sandboxsetup.SyncUsernsForRootless.</summary>
    void SyncUsernsForRootless(int fd, uint uid, uint gid);

    /// <summary>
    /// unet.NewSocket and urpc.NewClient on fd, then makeRPCMountOpener.
    /// Returns the client to close after the root setup.
    /// </summary>
    IDisposable NewRPCMountOpener(int fd, out MountOpener opener);

    /// <summary>openProcUmounter.</summary>
    GoFile OpenProcUmounter();

    /// <summary>sandboxsetup.SetupRootFS.</summary>
    void SetupRootFS(Spec spec, Config conf, GoferMountConfFlags mountConfs, int devIoFD, MountOpener? mountOpener, Func<bool, Exception?> syncChroot, string containerID, string bundleDir);

    /// <summary>sandboxsetup.ExecProcUmounter.</summary>
    (ExecCmd? Cmd, GoFile W) ExecProcUmounter(GoFile umounter);

    /// <summary>Clears FD_CLOEXEC on fd; returns 0 or a negated errno.</summary>
    int ClearCloexec(int fd);

    /// <summary>sandboxsetup.SetCapsAndCallSelf. Returns only by throwing.</summary>
    void SetCapsAndCallSelf(List<string> args, LinuxCapabilities caps);

    /// <summary>sandboxsetup.ResolveMounts.</summary>
    List<ResolvedMount> ResolveMounts(Config conf, IReadOnlyList<Mount>? mounts, string root, GoferMountConfFlags mountConfs);

    /// <summary>The goroutine that runs sandboxsetup.WriteMounts.</summary>
    void StartWriteMounts(int mountsFD, List<ResolvedMount> resolved);

    /// <summary>umask(2).</summary>
    uint Umask(uint mask);

    /// <summary>fsgofer.OpenProcSelfFD.</summary>
    void OpenProcSelfFD(string path);

    /// <summary>fsgofer.ProcSelfFD.</summary>
    int ProcSelfFD();

    /// <summary>specutils.SetgroupsAllowed.</summary>
    bool SetgroupsAllowed();

    /// <summary>sandboxsetup.ResolveThreadCaps.</summary>
    ResolvedThreadCaps ResolveThreadCaps(LinuxCapabilities caps);

    /// <summary>ResolvedThreadCaps.Apply.</summary>
    void ApplyCaps(ResolvedThreadCaps caps);

    /// <summary>sandboxsetup.UmountProcInProcess.</summary>
    void UmountProcInProcess();

    /// <summary>sandboxsetup.UmountProc.</summary>
    void UmountProc(int fd);

    /// <summary>setrlimit(RLIMIT_NOFILE); returns 0 or a negated errno.</summary>
    int SetrlimitNofile(ulong cur, ulong max);

    /// <summary>chroot(2); returns 0 or a negated errno.</summary>
    int Chroot(string path);

    /// <summary>chdir(2); returns 0 or a negated errno.</summary>
    int Chdir(string path);

    /// <summary>syscall.Setgroups(nil); returns 0 or a negated errno.</summary>
    int SetgroupsNone();

    /// <summary>getuid, geteuid, getgid, getegid, and getgroups. Throws on a getgroups failure, with the errno text.</summary>
    (long Ruid, long Euid, long Rgid, long Egid, long[] Groups) Ids();

    /// <summary>filter.Install.</summary>
    void InstallFilter(Options opts);

    /// <summary>fsgofer.NewConnectionImpl.</summary>
    IConnectionImpl NewConnectionImpl(FsConfig conf);

    /// <summary>sandboxsetup.NewSocket.</summary>
    UnetSocket? NewSocket(int ioFD);

    /// <summary>Server.CreateConnection. Throws with the error text on failure.</summary>
    Connection? CreateConnection(Server server, UnetSocket? sock, string mountPath, ConnectionOpts opts, IConnectionImpl impl);

    /// <summary>Server.StartConnection.</summary>
    void StartConnection(Server server, Connection? conn);
}

/// <summary>The real host.</summary>
internal sealed class HostGoferHost : IGoferHost
{
    public static readonly HostGoferHost Instance = new();

    private static Errno ErrOf(long r) => Gvx.Host.HostErrno.FromResult(r);

    public void SyncUsernsForRootless(int fd, uint uid, uint gid) => SandboxsetupPkg.SyncUsernsForRootless(fd, uid, gid);

    public IDisposable NewRPCMountOpener(int fd, out MountOpener opener)
    {
        Errno e = UnetSocket.NewSocket(fd, out UnetSocket? sock);
        if (e != Errno.NOERRNO)
        {
            RunscUtil.Fatalf($"creating rpc socket: {e.HostMessage()}");
        }
        var client = new UrpcClient(sock!);
        opener = (m, flags) =>
        {
            var req = new Container.Container.OpenMountArgs { Mount = m, Flags = flags };
            var res = new Container.Container.OpenMountResult();
            try
            {
                client.Call("goferToHostRPC.OpenMount", req, ref res, Container.ContainerJson.Default.OpenMountArgs, Container.ContainerJson.Default.OpenMountResult);
            }
            catch (UrpcException ex)
            {
                throw new RunscException($"opening {m.Source}: {ex.Message}", ex);
            }
            Microsoft.Win32.SafeHandles.SafeFileHandle h = res.Files![0];
            int hfd = (int)h.DangerousGetHandle();
            h.SetHandleAsInvalid();
            return new GoFile(hfd, $"{m.Source}");
        };
        return new ClientCloser(client);
    }

    private sealed class ClientCloser(UrpcClient client) : IDisposable
    {
        public void Dispose() => client.Close();
    }

    public GoFile OpenProcUmounter()
    {
        Gvisorbinaries.Binary b = Gvisorbinaries.Gvisorbinaries.ProcUmounter;
        string p = "";
        try
        {
            p = b.Path();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"sidecar {GoText.Quote(b.Name)} not usable: {e.Message}");
        }
        int fd = -1;
        try
        {
            fd = GoOs.Open(p, LinuxAbi.O_PATH, 0);
        }
        catch (GoPathError e)
        {
            RunscUtil.Fatalf($"cannot open {GoText.Quote(p)}: {e.Message}");
        }
        return new GoFile(fd, p, FileAccess.Read);
    }

    public void SetupRootFS(Spec spec, Config conf, GoferMountConfFlags mountConfs, int devIoFD, MountOpener? mountOpener, Func<bool, Exception?> syncChroot, string containerID, string bundleDir) =>
        SandboxsetupPkg.SetupRootFS(spec, conf, mountConfs, devIoFD, mountOpener, syncChroot, containerID, bundleDir, BindRuntime);

    /// <summary>
    /// Binds the directories the re-executed .NET process needs into the
    /// staging root. Go's static binary needs none. Entries under the
    /// staging root's own directories (proc, root, etc) are left out.
    /// </summary>
    private static void BindRuntime(string root)
    {
        List<RuntimeEntry> entries = [.. SentryChroot.HostRuntimeDirs().Where(e => !IsStagingDir(e.Path))];
        SentryChroot.BindRuntime(HostBootHost.Instance, root, entries);
    }

    private static bool IsStagingDir(string path)
    {
        foreach (string d in (ReadOnlySpan<string>)["/proc", "/root", "/etc"])
        {
            if (path == d || path.StartsWith(d + "/", StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    public (ExecCmd? Cmd, GoFile W) ExecProcUmounter(GoFile umounter) => SandboxsetupPkg.ExecProcUmounter(umounter);

    public int ClearCloexec(int fd) => Posix.Fcntl(fd, LinuxAbi.F_SETFD, 0);

    public void SetCapsAndCallSelf(List<string> args, LinuxCapabilities caps) => SandboxsetupPkg.SetCapsAndCallSelf(args, caps);

    public List<ResolvedMount> ResolveMounts(Config conf, IReadOnlyList<Mount>? mounts, string root, GoferMountConfFlags mountConfs) =>
        SandboxsetupPkg.ResolveMounts(conf, mounts, root, mountConfs);

    public void StartWriteMounts(int mountsFD, List<ResolvedMount> resolved)
    {
        var t = new Thread(() =>
        {
            try
            {
                SandboxsetupPkg.WriteMounts(mountsFD, resolved);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                // Go panics on the goroutine, which ends the process.
                Environment.FailFast($"Failed to write mounts: {e.Message}");
            }
        })
        { IsBackground = true, Name = "gofer-write-mounts" };
        t.Start();
    }

    public uint Umask(uint mask) => Posix.Umask(mask);

    public void OpenProcSelfFD(string path) => FsPkg.OpenProcSelfFD(path);

    public int ProcSelfFD() => FsPkg.ProcSelfFD();

    public bool SetgroupsAllowed() => SU.SetgroupsAllowed();

    public ResolvedThreadCaps ResolveThreadCaps(LinuxCapabilities caps) => SandboxsetupPkg.ResolveThreadCaps(caps, null);

    public void ApplyCaps(ResolvedThreadCaps caps) => caps.Apply(null);

    public void UmountProcInProcess() => SandboxsetupPkg.UmountProcInProcess();

    public void UmountProc(int fd) => SandboxsetupPkg.UmountProc(fd);

    public int SetrlimitNofile(ulong cur, ulong max) => Posix.Setrlimit(LinuxAbi.RLIMIT_NOFILE, cur, max);

    public int Chroot(string path) => Posix.Chroot(GoOs.CString(path));

    public int Chdir(string path) => Posix.Chdir(GoOs.CString(path));

    public int SetgroupsNone() => Posix.SetgroupsAllThreads([]);

    public (long Ruid, long Euid, long Rgid, long Egid, long[] Groups) Ids()
    {
        Span<uint> buf = stackalloc uint[65536 / 4];
        int n = Posix.Getgroups(buf);
        if (n < 0)
        {
            throw new RunscException(ErrOf(n).HostMessage());
        }
        long[] groups = new long[n];
        for (int i = 0; i < n; i++)
        {
            groups[i] = buf[i];
        }
        return (Posix.Getuid(), Posix.Geteuid(), Posix.Getgid(), Posix.Getegid(), groups);
    }

    public void InstallFilter(Options opts) => Gvx.Runsc.Gofer.Fs.Filter.Filter.Install(opts);

    public IConnectionImpl NewConnectionImpl(FsConfig conf) => FsPkg.NewConnectionImpl(conf);

    public UnetSocket? NewSocket(int ioFD) => SandboxsetupPkg.NewSocket(ioFD);

    public Connection? CreateConnection(Server server, UnetSocket? sock, string mountPath, ConnectionOpts opts, IConnectionImpl impl)
    {
        Errno err = server.CreateConnection(sock!, mountPath, opts, impl, out Connection? conn);
        if (err != Errno.NOERRNO)
        {
            throw new RunscException(err.HostMessage());
        }
        return conn;
    }

    public void StartConnection(Server server, Connection? conn) => server.StartConnection(conn!);
}
