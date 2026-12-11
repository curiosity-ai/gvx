// Port of runsc/cmd/sandboxsetup/process.go: re-executing runsc with fewer
// privileges, argument forwarding, and the /proc unmount helpers.

using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using StartTime = Gvx.Runsc.Starttime.Starttime;

namespace Gvx.Runsc.Cmd.Sandboxsetup;

public static partial class Sandboxsetup
{
    private const uint Nobody = 65534;

    /// <summary>
    /// The process arguments as Go's os.Args sees them. The entry point sets
    /// it; it defaults to the .NET command line.
    /// </summary>
    public static IReadOnlyList<string> OsArgs { get; set; } = Environment.GetCommandLineArgs();

    /// <summary>Applies caps and re-executes runsc with args. Returns only by throwing.</summary>
    public static void SetCapsAndCallSelf(IReadOnlyList<string> args, LinuxCapabilities caps)
    {
        try
        {
            ApplyCaps(caps);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"ApplyCaps() failed: {e.Message}", e);
        }
        ExecSelf(args);
    }

    /// <summary>Becomes user and group nobody, drops all capabilities, and re-executes runsc.</summary>
    public static void CallSelfAsNobody(IReadOnlyList<string> args)
    {
        int r = Posix.SetgidThread(Nobody);
        if (r < 0)
        {
            throw new RunscException($"error setting gid: {ErrOf(r).HostMessage()}");
        }
        r = Posix.SetuidThread(Nobody);
        if (r < 0)
        {
            throw new RunscException($"error setting uid: {ErrOf(r).HostMessage()}");
        }
        try
        {
            ApplyCaps(new LinuxCapabilities());
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"error dropping capabilities: {e.Message}", e);
        }
        ExecSelf(args);
    }

    private static void ExecSelf(IReadOnlyList<string> args)
    {
        string binPath = Specutils.Specutils.ExePath;
        Log.Infof($"Execve {GoText.Quote(binPath)} again, bye!");
        // Carry the start time over and record when the re-exec happened.
        long r = Interop.ForkExec.Execve(binPath, args, StartTime.ReexecEnviron(GoOs.Environ()));
        throw new RunscException($"error executing {binPath}: {ErrOf(r).HostMessage()}");
    }

    /// <summary>
    /// Builds the arguments to re-execute subcommand subCmdName: OsArgs up to
    /// it, the flags set in fSet (override wins), the remaining override
    /// flags, then fSet's positional arguments. Remaining overrides follow
    /// the dictionary's order (Go: map order).
    /// </summary>
    public static List<string> PrepareArgs(string subCmdName, FlagSet fSet, Dictionary<string, string> @override)
    {
        var args = new List<string>();
        foreach (string arg in OsArgs)
        {
            args.Add(arg);
            if (arg == subCmdName)
            {
                break;
            }
        }
        fSet.Visit(gf =>
        {
            if (@override.Remove(gf.Name, out string? ov))
            {
                args.Add($"--{gf.Name}={ov}");
                return;
            }
            args.Add($"--{gf.Name}={gf.Value.String()}");
        });
        foreach ((string of, string ov) in @override)
        {
            args.Add($"--{of}={ov}");
        }
        args.AddRange(fSet.Args());
        return args;
    }

    /// <summary>Waits for the parent to set up user namespace mappings, then sets the thread's uid and gid.</summary>
    public static void SyncUsernsForRootless(int fd, uint uid, uint gid)
    {
        try
        {
            WaitForFD(fd, "userns sync FD");
        }
        catch (RunscException e)
        {
            RunscUtil.Fatalf($"failed to sync on userns FD: {e.Message}");
        }
        // setuid(2) changes only the calling thread; the caller re-executes.
        int r = Posix.SetuidThread(uid);
        if (r < 0)
        {
            RunscUtil.Fatalf($"failed to set UID: {ErrOf(r).HostMessage()}");
        }
        r = Posix.SetgidThread(gid);
        if (r < 0)
        {
            RunscUtil.Fatalf($"failed to set GID: {ErrOf(r).HostMessage()}");
        }
    }

    /// <summary>
    /// Starts the proc umounter on umounter (an executable file) with a sync
    /// pipe at descriptor 3 and umounter at 4. Returns the command and the
    /// write end of the pipe.
    /// </summary>
    public static (ExecCmd Cmd, GoFile W) ExecProcUmounter(GoFile umounter)
    {
        int r = Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out int rfd, out int wfd);
        if (r < 0)
        {
            RunscUtil.Fatalf($"error creating a pipe: {ErrOf(r).HostMessage()}");
        }
        using var rf = new GoFile(rfd, "|0", FileAccess.Read);
        var w = new GoFile(wfd, "|1", FileAccess.Write);
        var cmd = ExecCmd.Command("/proc/self/fd/4", "/proc");
        cmd.ExtraFiles.Add(rf);
        cmd.ExtraFiles.Add(umounter);
        cmd.Args[0] = Gvisorbinaries.Gvisorbinaries.ProcUmounter.Name;
        cmd.Stdin = StdFile(0);
        cmd.Stdout = StdFile(1);
        cmd.Stderr = StdFile(2);
        try
        {
            cmd.Start();
        }
        catch (ExecException e)
        {
            RunscUtil.Fatalf($"error executing umounter: {e.Message}");
        }
        return (cmd, w);
    }

    // A non-owning stream over a standard descriptor.
    private static FileStream StdFile(int fd) =>
        new(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: false), FileAccess.ReadWrite, 0);

    /// <summary>Signals the proc umounter on syncFD and waits for /proc to disappear.</summary>
    public static void UmountProc(int syncFD) => UmountProcFile(new GoFile(syncFD, "procfs umount sync FD", FileAccess.Write), WaitForProcUmounter);

    /// <summary>Writes one byte to syncFile, closes it, waits, and checks that /proc is gone.</summary>
    public static void UmountProcFile(GoFile syncFile, Func<Exception?> wait)
    {
        long w = Posix.Write(syncFile.Fd, [0]);
        if (w != 1)
        {
            RunscUtil.Fatalf($"unable to write into the proc umounter descriptor: {(w < 0 ? "write " + syncFile.Name + ": " + ErrOf(w).HostMessage() : "<nil>")}");
        }
        syncFile.Dispose();
        if (wait() is { } err)
        {
            RunscUtil.Fatalf($"waiting for the proc umounter: {err.Message}");
        }
        if (Posix.Access("/proc/self\0"u8, 0) != -(int)Errno.ENOENT)
        {
            RunscUtil.Fatalf("/proc is still accessible");
        }
    }

    private static Exception? WaitForProcUmounter()
    {
        long r;
        int status;
        do
        {
            r = Posix.Wait4(0, out status, 0);
        }
        while (r == -(long)Errno.EINTR);
        if (r < 0)
        {
            return new GoSyscallError(ErrOf(r));
        }
        if ((status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0)
        {
            return new RunscException($"proc umounter exited with {WaitStatusString(status)}");
        }
        return null;
    }

    /// <summary>Formats a wait status as Go's %v of syscall.WaitStatus prints it (a number).</summary>
    internal static string WaitStatusString(int status) => ((uint)status).ToString(CultureInfo.InvariantCulture);

    /// <summary>Unmounts /proc in this process and checks that it is gone.</summary>
    public static void UmountProcInProcess()
    {
        int r = Posix.Umount2("/proc\0"u8, Gvx.Abi.Linux.MNT_DETACH);
        if (r < 0)
        {
            RunscUtil.Fatalf($"error umounting /proc: {ErrOf(r).HostMessage()}");
        }
        if (Posix.Access("/proc/self\0"u8, 0) != -(int)Errno.ENOENT)
        {
            RunscUtil.Fatalf("/proc is still accessible");
        }
    }
}
