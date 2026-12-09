// The unmount half of containerd/v2 core/mount (mount_unix.go,
// fuse_linux.go) that the shim uses. Linux only.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;

namespace Gvx.Containerd;

/// <summary>Go: package mount.</summary>
public static class Mount
{
    private const long FuseSuperMagic = 0x65735546;

    /// <summary>
    /// Unmounts target until it is no longer a mount point (Go: UnmountAll).
    /// An empty or missing target is a no-op. Throws the unmount error.
    /// </summary>
    public static void UnmountAll(string mount, int flags)
    {
        if (mount.Length == 0)
        {
            return;
        }
        if (GoOs.TryStat(mount, out _) == Errno.ENOENT)
        {
            return;
        }
        while (true)
        {
            Errno e = Unmount1(mount, flags);
            if (e == Errno.NOERRNO)
            {
                continue;
            }
            if (e == Errno.EINVAL)
            {
                return;
            }
            throw e == Errno.EBUSY
                ? new RunscException($"failed to unmount target {mount}: {e.HostMessage()}", new GoSyscallError(e))
                : new GoSyscallError(e);
        }
    }

    /// <summary>Unmounts target once, ignoring EINVAL (Go: Unmount). Throws other errors.</summary>
    public static void Unmount(string target, int flags)
    {
        Errno e = Unmount1(target, flags);
        if (e is not Errno.NOERRNO and not Errno.EINVAL)
        {
            throw e == Errno.EBUSY
                ? new RunscException($"failed to unmount target {target}: {e.HostMessage()}", new GoSyscallError(e))
                : new GoSyscallError(e);
        }
    }

    // Go: unmount. EBUSY after 50 tries is reported as EBUSY.
    private static Errno Unmount1(string target, int flags)
    {
        if (IsFUSE(target) && UnmountFUSE(target))
        {
            return Errno.NOERRNO;
        }
        byte[] t = GoOs.CString(target);
        for (int i = 0; i < 50; i++)
        {
            int r = Posix.Umount2(t, flags);
            if (r == 0)
            {
                return Errno.NOERRNO;
            }
            Errno e = HostErrno.FromResult(r);
            if (e != Errno.EBUSY)
            {
                return e;
            }
            Thread.Sleep(50);
        }
        return Errno.EBUSY;
    }

    private static bool IsFUSE(string dir)
    {
        Span<byte> buf = stackalloc byte[128];
        if (Posix.Statfs(GoOs.CString(dir), buf) < 0)
        {
            return false;
        }
        return BitConverter.ToInt64(buf) == FuseSuperMagic;
    }

    private static bool UnmountFUSE(string target)
    {
        foreach (string helper in (ReadOnlySpan<string>)["fusermount3", "fusermount"])
        {
            ExecCommand cmd = ExecCommand.CommandContext(CancellationToken.None, helper, ["-u", target]);
            try
            {
                cmd.Start();
                if (cmd.Wait(out _) == ExecWaitResult.Ok)
                {
                    return true;
                }
            }
            catch (RunscException)
            {
            }
        }
        return false;
    }
}
