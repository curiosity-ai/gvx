// Port of runsc/cmd/sandboxsetup/fs.go and cpu_dma_latency*.go: root pivots,
// symlink resolution inside a root, mount option adjustment, and the host
// CPU idle state cap.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Runsc.Cmd.Sandboxsetup;

public static partial class Sandboxsetup
{
    private const long OverlayfsSuperMagic = 0x794c7630;
    private const long NfsSuperMagic = 0x6969;
    private const long FuseSuperMagic = 0x65735546;

    private static Errno ErrOf(long r) => Gvx.Host.HostErrno.FromResult(r);

    /// <summary>Makes root the root filesystem with pivot_root(".", ".") and detaches the old root.</summary>
    public static void PivotRoot(string root)
    {
        int r = Posix.Chdir(GoOs.CString(root));
        if (r < 0)
        {
            throw new RunscException($"error changing working directory: chdir {root}: {ErrOf(r).HostMessage()}");
        }
        // pivot_root(".", ".") stacks the old root on the new one, so
        // unmounting "." leaves only the new root at "/".
        r = Posix.PivotRoot(".\0"u8, ".\0"u8);
        if (r < 0)
        {
            throw new RunscException($"pivot_root failed, make sure that the root mount has a parent: {ErrOf(r).HostMessage()}");
        }
        r = Posix.Umount2(".\0"u8, LinuxAbi.MNT_DETACH);
        if (r < 0)
        {
            throw new RunscException($"error umounting the old root file system: {ErrOf(r).HostMessage()}");
        }
    }

    /// <summary>Copies the file src to dst, creating or truncating dst.</summary>
    public static void CopyFile(string dst, string src)
    {
        using GoFile input = GoOs.OpenFile(src, LinuxAbi.O_RDONLY, 0);
        using GoFile output = GoOs.OpenFile(dst, LinuxAbi.O_RDWR | LinuxAbi.O_CREAT | LinuxAbi.O_TRUNC, 0x1b6 /* 0o666 */);
        byte[] buf = new byte[32 * 1024];
        while (true)
        {
            long n = Posix.Read(input.Fd, buf);
            if (n == -(long)Errno.EINTR)
            {
                continue;
            }
            if (n < 0)
            {
                throw new GoPathError("read", src, ErrOf(n));
            }
            if (n == 0)
            {
                return;
            }
            GoOs.WriteAll(output.Fd, dst, buf.AsSpan(0, (int)n));
        }
    }

    /// <summary>
    /// Resolves the symlinks of rel inside root, never leaving root.
    /// Components that do not exist are kept as they are.
    /// </summary>
    public static string ResolveSymlinks(string root, string rel) => ResolveSymlinksImpl(root, root, rel, 255, out _);

    internal static string ResolveSymlinksImpl(string root, string @base, string rel, uint followCount, out GoFileInfo? lastFI)
    {
        if (followCount == 0)
        {
            throw new RunscException($"too many symlinks to follow, path: {GoText.Quote(GoPath.Join(@base, rel))}");
        }
        lastFI = null;
        rel = GoPath.Clean(rel);
        foreach (string name in rel.Split('/'))
        {
            if (name.Length == 0)
            {
                continue;
            }
            // Join resolves ".." and cleans the path.
            string path = GoPath.Join(@base, name);
            if (!path.StartsWith(root, StringComparison.Ordinal))
            {
                // One cannot ".." their way out of root.
                @base = root;
                lastFI = null;
                continue;
            }
            Errno e = GoOs.TryStat(path, out GoFileInfo fi, follow: false);
            if (e != Errno.NOERRNO)
            {
                if (e != Errno.ENOENT)
                {
                    throw new GoPathError("lstat", path, e);
                }
                // No symlink to check: keep walking.
                @base = path;
                lastFI = null;
                continue;
            }
            if (fi.IsSymlink)
            {
                string link = GoOs.Readlink(path);
                if (link.StartsWith('/'))
                {
                    @base = root;
                }
                @base = ResolveSymlinksImpl(root, @base, link, followCount - 1, out lastFI);
                continue;
            }
            @base = path;
            lastFI = fi;
        }
        return @base;
    }

    /// <summary>
    /// Adds mount options that the filesystem type at path needs: overlay
    /// gets overlayfs_stale_read, and NFS and FUSE get
    /// disable_file_handle_sharing.
    /// </summary>
    public static List<string> AdjustMountOptions(Config conf, string path, IReadOnlyList<string>? opts)
    {
        var rv = new List<string>(opts ?? []);
        Span<byte> st = stackalloc byte[120];
        int r = Posix.Statfs(GoOs.CString(path), st);
        if (r < 0)
        {
            throw new GoSyscallError(ErrOf(r));
        }
        long type = MemoryMarshal.Read<long>(st);
        Log.Debugf($"Mount {GoText.Quote(path)} is on filesystem type {"0x" + type.ToString("x", System.Globalization.CultureInfo.InvariantCulture)}");
        switch (type)
        {
            case OverlayfsSuperMagic:
                rv = AppendMountOption(rv, "overlayfs_stale_read");
                break;
            case NfsSuperMagic or FuseSuperMagic:
                // Remote filesystems flush on close(2), which handle sharing
                // would hide from the host.
                rv = AppendMountOption(rv, "disable_file_handle_sharing");
                break;
        }
        return rv;
    }

    private static List<string> AppendMountOption(List<string> opts, string opt)
    {
        if (!opts.Contains(opt))
        {
            opts.Add(opt);
        }
        return opts;
    }

    /// <summary>Waits until the other end of descriptor fd closes, then closes fd.</summary>
    public static void WaitForFD(int fd, string fdName)
    {
        Log.Debugf($"Waiting on {fdName} {fd}...");
        byte[] b = new byte[1];
        long n;
        try
        {
            do
            {
                n = Posix.Read(fd, b);
            }
            while (n == -(long)Errno.EINTR);
        }
        finally
        {
            Posix.Close(fd);
        }
        if (n != 0)
        {
            string err = n < 0 ? $"read {fdName}: {ErrOf(n).HostMessage()}" : "<nil>";
            throw new RunscException($"failed to sync on {fdName}: {(n < 0 ? 0 : n)}: {err}");
        }
        Log.Debugf($"Synced on {fdName} {fd}.");
    }

    private const string CpuDMALatencyPath = "/dev/cpu_dma_latency";

    // Bounds the exit latency of host CPU idle states while the device stays
    // open: shallow states (about 1-4us) stay allowed, deep C6 does not. It
    // must not be 0, which makes idle CPUs spin.
    private const uint CpuDMALatencyUsec = 10;

    /// <summary>
    /// On CPUs with slow deep idle states, caps the idle state exit latency
    /// and returns the descriptor that holds the cap; otherwise returns -1.
    /// </summary>
    public static int MaybeCapCPUIdleStates()
    {
        if (!SlowDeepIdleCPU())
        {
            return -1;
        }
        int fd = Posix.Open(GoOs.CString(CpuDMALatencyPath), LinuxAbi.O_WRONLY | LinuxAbi.O_CLOEXEC, 0);
        if (fd < 0)
        {
            Log.Infof($"PERF: Not capping host CPU idle states: open({CpuDMALatencyPath}): {ErrOf(fd).HostMessage()}");
            return -1;
        }
        // The kernel expects a raw native-endian integer, not ASCII.
        Span<byte> buf = stackalloc byte[4];
        MemoryMarshal.Write(buf, CpuDMALatencyUsec);
        long w = Posix.Write(fd, buf);
        if (w < 0)
        {
            Log.Infof($"PERF: Not capping host CPU idle states: write({CpuDMALatencyPath}): {ErrOf(w).HostMessage()}");
            Posix.Close(fd);
            return -1;
        }
        Log.Infof($"Capped host CPU idle state exit latency to {CpuDMALatencyUsec}us");
        return fd;
    }

    private static bool SlowDeepIdleCPU()
    {
        // No known arm64 CPUs have very high idle state exit latencies.
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
        {
            return false;
        }
        X86.Initialize();
        var fs = X86.HostFeatureSet();
        if (!fs.Intel() || fs.Family() != 6)
        {
            return false;
        }
        // Sapphire, Emerald, and Granite Rapids take 150-230us to leave C6.
        return SlowDeepIdleModel((ushort)((fs.ExtendedModel() << 4) | fs.Model()));
    }

    internal static bool SlowDeepIdleModel(ushort model) => model is 0x8f or 0xcf or 0xad or 0xae;
}
