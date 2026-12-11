// Port of MaybeRunAsRoot of runsc/specutils/namespace.go: re-execute the
// current command as root in a new user namespace.

using Gvx.Interop;
using Gvx.Runsc.Donation;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    /// <summary>
    /// Ensures the process runs with the capabilities runsc needs. If it
    /// lacks them, re-executes itself as root in a new user namespace,
    /// forwards every signal to the child, and exits with the child's
    /// status. Returns only when no re-execution was needed.
    /// </summary>
    public static void MaybeRunAsRoot()
    {
        if (HasCapabilities(21 /* CAP_SYS_ADMIN */, 18 /* CAP_SYS_CHROOT */, 7 /* CAP_SETUID */, 6 /* CAP_SETGID */))
        {
            return;
        }

        // Current process doesn't have required capabilities, create user
        // namespace and run as root inside the namespace to acquire capabilities.
        Log.Infof($"*** Re-running as root in new user namespace ***");

        string[] args = GoProcess.Args;
        ExecCmd cmd = ExecCmd.Command("/proc/self/exe", args.Skip(1));
        cmd.SysProcAttr = new SysProcAttr
        {
            Cloneflags = 0x10000000 /* CLONE_NEWUSER */ | 0x00020000 /* CLONE_NEWNS */,
            // Set current user/group as root inside the namespace. Since we may
            // not have CAP_SETUID/CAP_SETGID, just map root to the current
            // user/group.
            UidMappings = [new IdMap(0, Posix.Getuid(), 1)],
            GidMappings = [new IdMap(0, Posix.Getgid(), 1)],
            Credential = new Credential { Uid = 0, Gid = 0 },
            GidMappingsEnableSetgroups = false,
            // Make sure child is killed when the parent terminates.
            Pdeathsig = 9 /* SIGKILL */,
            // Detach from session. Otherwise, signals sent to the foreground
            // process will also be forwarded by this process, resulting in
            // duplicate signals.
            Setsid = true,
        };
        cmd.Env = GoOs.Environ();
        cmd.Stdin = GoFile.Stdio(0);
        cmd.Stdout = GoFile.Stdio(1);
        cmd.Stderr = GoFile.Stdio(2);
        try
        {
            cmd.Start();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"re-executing self: {e.Message}", e);
        }
        int pid = cmd.Pid;
        // Forward all signals to child process.
        Gvx.Sighandling.Sighandling.StartSignalForwarding(sig =>
        {
            if (Posix.Kill(pid, sig) < 0)
            {
                Log.Warningf($"Error forwarding signal {sig} to child (PID {pid})");
            }
        });
        int ws = cmd.Wait();
        if (ws != 0)
        {
            // Go: syscall.WaitStatus.ExitStatus, -1 when a signal ended the child.
            GoProcess.Exit((ws & 0x7f) == 0 ? (ws >> 8) & 0xff : -1);
        }
        // Child completed with success.
        GoProcess.Exit(0);
        throw new InvalidOperationException("unreachable");
    }
}
