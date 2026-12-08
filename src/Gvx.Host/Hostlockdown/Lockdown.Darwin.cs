// Port of pkg/hostlockdown/lockdown_darwin.go, probe_darwin.go, and
// extension_darwin.go. The assembly trampolines of lockdown_darwin_*.s
// become LibraryImport calls in Gvx.Interop.DarwinSandbox.

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Hostlockdown;

public static partial class Hostlockdown
{
    private const string AllowOutboundIP = "(allow network-outbound (remote ip))\n";
    private const string DenyNewBind = "(deny network-bind)\n";
    private const string AllowLoopbackBindRule = "(allow network-bind (local ip \"localhost:*\"))\n";
    private const string AllowAnyIPBind = "(allow network-bind (local ip \"*:*\"))\n";
    private const string SandboxExtClassRead = "com.apple.app-sandbox.read";
    private const string SandboxExtClassReadWrite = "com.apple.app-sandbox.read-write";

    // Existing, world-readable host files that no profile rule allows.
    private static readonly string[] s_unlistedProbePaths = ["/private/etc/passwd", "/usr/bin/true", "/bin/sh"];

    /// <summary>
    /// The Seatbelt parameter names of mount i: the path as given and the
    /// path after symlink resolution.
    /// </summary>
    internal static (string Given, string Real) MountParam(int i) => ($"MOUNT_{i}", $"MOUNT_{i}_REAL");

    /// <summary>
    /// Returns the macOS Seatbelt SBPL policy for opts. It starts from (deny
    /// default) and adds only the paths and sockets that the configuration
    /// names. The process denies come last, since SBPL applies the last
    /// matching rule.
    /// </summary>
    public static string BuildSeatbeltProfile(Options opts)
    {
        var b = new StringBuilder();
        b.Append("(version 1)\n");
        b.Append("(deny default)\n");
        b.Append("(allow signal (target children))\n");
        IReadOnlyList<HostMount> mounts = opts.Mounts ?? [];
        for (int i = 0; i < mounts.Count; i++)
        {
            HostMount m = mounts[i];
            string ops = m.ReadOnly ? "file-read*" : "file-read* file-write*";
            string filter = m.File ? "literal" : "subpath";
            (string given, string real) = MountParam(i);
            b.Append($"(allow {ops} ({filter} (param {GoText.Quote(given)})))\n");
            b.Append($"(allow {ops} ({filter} (param {GoText.Quote(real)})))\n");
        }
        if (opts.AllowBindAttach)
        {
            b.Append("(allow file-read* (extension \"com.apple.app-sandbox.read\"))\n");
            b.Append("(allow file-read* file-write* (extension \"com.apple.app-sandbox.read-write\"))\n");
        }
        if (opts.TTYPath.Length != 0)
        {
            b.Append($"(allow file-ioctl (literal (param {GoText.Quote("TTY_0")})))\n");
        }
        IReadOnlyList<string> bindAddrs = opts.AllowedBindAddrs ?? [];
        IReadOnlyList<ushort> udpPorts = opts.OutboundUDPPorts ?? [];
        if (opts.AllowOutboundNet)
        {
            b.Append(AllowOutboundIP);
            b.Append("(allow network-inbound)\n");
            b.Append(DenyNewBind);
            if (HasNonLoopbackBindAddr(bindAddrs))
            {
                b.Append(AllowAnyIPBind);
            }
            else if (opts.AllowLoopbackBind || bindAddrs.Count > 0)
            {
                b.Append(AllowLoopbackBindRule);
            }
        }
        else if (udpPorts.Count > 0)
        {
            foreach (ushort port in udpPorts)
            {
                b.Append($"(allow network-outbound (remote udp \"*:{port}\"))\n");
            }
            b.Append(opts.PreboundListeners > 0 ? "(allow network-inbound)\n" : "(allow network-inbound (local udp \"*:*\"))\n");
            b.Append(DenyNewBind);
        }
        else if (opts.PreboundListeners > 0)
        {
            b.Append("(allow network-inbound)\n");
            b.Append(DenyNewBind);
        }
        b.Append("(deny process-fork)\n");
        b.Append("(deny process-exec*)\n");
        return b.ToString();
    }

    internal static bool HasNonLoopbackBindAddr(IEnumerable<string>? addrs)
    {
        foreach (string raw in addrs ?? [])
        {
            if (NetipAddr.TryParse(GoText.TrimSpace(raw), out NetipAddr addr) && !addr.Unmap().IsLoopback)
            {
                return true;
            }
        }
        return false;
    }

    [SupportedOSPlatform("macos")]
    private static Status ApplyDarwin(Options opts)
    {
        IReadOnlyList<HostMount> mounts = opts.Mounts ?? [];
        var absPaths = new List<string>(mounts.Count);
        var realPaths = new List<string>(mounts.Count);
        foreach (HostMount m in mounts)
        {
            (string a, string r) = ResolveMountPath(m.Path);
            absPaths.Add(a);
            realPaths.Add(r);
        }
        var parameters = new List<string>();
        for (int i = 0; i < mounts.Count; i++)
        {
            (string given, string real) = MountParam(i);
            parameters.Add(given);
            parameters.Add(absPaths[i]);
            parameters.Add(real);
            parameters.Add(realPaths[i]);
        }
        if (opts.TTYPath.Length != 0)
        {
            parameters.Add("TTY_0");
            parameters.Add(opts.TTYPath);
        }
        string profile = BuildSeatbeltProfile(opts);

        using var desc = DescriptorProbe.Create();

        // 1. RLIMIT_NPROC = 0 blocks fork() at the XNU kernel boundary.
        const int rlimitNproc = 7;
        int rc = Posix.Setrlimit(rlimitNproc, 0, 0);
        if (rc != 0)
        {
            throw new LockdownException($"hostlockdown: setrlimit RLIMIT_NPROC: {DarwinErr(rc)}");
        }

        // 2. Compile and apply the Seatbelt profile.
        SandboxInit(profile, parameters);

        // 3. Verify in the locked process that the kernel enforces each property.
        ProbeSubprocessBlocked();
        ProbeUnlistedOpenBlocked(realPaths);
        ProbeMountsReachable(mounts, realPaths);
        desc.Verify();
        bool netBlocked = false;
        if (!opts.AllowOutboundNet)
        {
            ProbeOutboundBlocked();
            netBlocked = true;
        }
        return new Status
        {
            SubprocessBlocked = true,
            UnboundFileOpenBlocked = true,
            SeatbeltProfile = profile,
            NetworkOutboundBlocked = netBlocked,
        };
    }

    private static string DarwinErr(long negErrno) => HostErrno.FromHost((int)-negErrno).HostMessage();

    private static readonly Lock s_sandboxInitMu = new();

    /// <summary>Compiles profile and applies it to the calling process; kv alternates parameter names and values.</summary>
    [SupportedOSPlatform("macos")]
    internal static void SandboxInit(string profile, IReadOnlyList<string> kv)
    {
        lock (s_sandboxInitMu)
        {
            int r = DarwinSandbox.InitWithParameters(profile, kv, out int errno, out string? detail);
            if (r == 0)
            {
                return;
            }
            throw new LockdownException(
                $"hostlockdown: sandbox_init_with_parameters rc={r} errno={HostErrno.FromHost(errno).HostMessage()}: {detail ?? "no error text"}");
        }
    }

    private static bool IsDenied(int negErrno)
    {
        int e = (int)HostErrno.FromHost(-negErrno);
        return e is 1 or 13; // EPERM, EACCES
    }

    /// <summary>Holds a pipe opened before the profile takes effect, to prove that held descriptors stay usable.</summary>
    private sealed class DescriptorProbe : IDisposable
    {
        private const byte ProbeByte = 0x5a;
        private int _r;
        private int _w;
        private bool _closed;

        public static DescriptorProbe Create()
        {
            int e = Posix.Pipe2(0, out int r, out int w);
            if (e != 0)
            {
                throw new LockdownException($"hostlockdown: create descriptor probe pipe: {DarwinErr(e)}");
            }
            var p = new DescriptorProbe { _r = r, _w = w };
            const int fSetfd = 2, fdCloexec = 1;
            Posix.Fcntl(r, fSetfd, fdCloexec);
            Posix.Fcntl(w, fSetfd, fdCloexec);
            long n = Posix.Write(w, [ProbeByte]);
            if (n < 0)
            {
                p.Dispose();
                throw new LockdownException($"hostlockdown: seed descriptor probe pipe: {DarwinErr(n)}");
            }
            return p;
        }

        public void Verify()
        {
            if (_closed)
            {
                throw new LockdownException("hostlockdown: descriptor probe already closed");
            }
            try
            {
                Span<byte> buf = stackalloc byte[1];
                long n = Posix.Read(_r, buf);
                if (n < 0)
                {
                    throw new LockdownException($"hostlockdown: read pre-opened descriptor after lockdown: {DarwinErr(n)}");
                }
                if (n != 1 || buf[0] != ProbeByte)
                {
                    throw new LockdownException(
                        $"hostlockdown: pre-opened descriptor returned {n} bytes ({GoText.Hx(buf[0])}), want 1 byte {GoText.Hx(ProbeByte)}");
                }
            }
            finally
            {
                Dispose();
            }
        }

        public void Dispose()
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            Posix.Close(_r);
            Posix.Close(_w);
        }
    }

    /// <summary>Starts /usr/bin/true; the lockdown works when the kernel rejects the fork.</summary>
    private static void ProbeSubprocessBlocked()
    {
        try
        {
            using Process? p = Process.Start(new ProcessStartInfo("/usr/bin/true") { UseShellExecute = false });
            p?.WaitForExit();
        }
        catch (Win32Exception e)
        {
            int errno = e.NativeErrorCode;
            int lin = (int)HostErrno.FromHost(errno);
            if (lin is 1 or 13 or 11) // EPERM, EACCES, EAGAIN
            {
                return;
            }
            throw new LockdownException($"hostlockdown: subprocess probe failed for an unrelated reason: {e.Message}", inner: e);
        }
        throw new LockdownException("hostlockdown: subprocess spawn succeeded after lockdown");
    }

    /// <summary>Opens host paths outside every mount and expects EPERM or EACCES.</summary>
    private static void ProbeUnlistedOpenBlocked(List<string> mountsReal)
    {
        var candidates = new List<string>();
        foreach (string real in mountsReal)
        {
            candidates.Add(HostFilepath.Dir(real));
        }
        candidates.AddRange(s_unlistedProbePaths);
        int blocked = 0;
        foreach (string path in candidates)
        {
            if (!OutsideAll(path, mountsReal))
            {
                continue;
            }
            const int oCloexecDarwin = 0x1000000;
            int fd = Posix.Open(HostFilepath.CString(path), oCloexecDarwin, 0);
            if (fd >= 0)
            {
                Posix.Close(fd);
                throw new LockdownException($"hostlockdown: open of unlisted path {GoText.Quote(path)} succeeded after lockdown");
            }
            if (IsDenied(fd))
            {
                blocked++;
                continue;
            }
            if ((int)HostErrno.FromHost(-fd) != 2)
            {
                throw new LockdownException(
                    $"hostlockdown: unlisted-open probe of {GoText.Quote(path)} failed for an unrelated reason: {DarwinErr(fd)}");
            }
        }
        if (blocked == 0)
        {
            throw new LockdownException("hostlockdown: no probe path exists to verify the file-open lockdown");
        }
    }

    /// <summary>Opens every mount: a directory mount as a directory, a file mount as a file.</summary>
    private static void ProbeMountsReachable(IReadOnlyList<HostMount> mounts, List<string> mountsReal)
    {
        const int oDirectoryDarwin = 0x100000, oCloexecDarwin = 0x1000000;
        for (int i = 0; i < mountsReal.Count; i++)
        {
            int flags = mounts[i].File ? oCloexecDarwin : oDirectoryDarwin | oCloexecDarwin;
            int fd = Posix.Open(HostFilepath.CString(mountsReal[i]), flags, 0);
            if (fd < 0)
            {
                throw new LockdownException($"hostlockdown: open mount {GoText.Quote(mountsReal[i])} after lockdown: {DarwinErr(fd)}");
            }
            int c = Posix.Close(fd);
            if (c != 0)
            {
                throw new LockdownException(DarwinErr(c));
            }
        }
    }

    /// <summary>
    /// Connects a TCP socket to a closed loopback port. A working lockdown
    /// rejects the connect before the stack answers ECONNREFUSED.
    /// </summary>
    private static void ProbeOutboundBlocked()
    {
        System.Net.Sockets.Socket s;
        try
        {
            s = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
        }
        catch (System.Net.Sockets.SocketException e)
        {
            if (IsDeniedSocket(e))
            {
                return;
            }
            throw new LockdownException($"hostlockdown: outbound probe socket: {e.Message}", inner: e);
        }
        using (s)
        {
            try
            {
                s.Connect(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 1));
            }
            catch (System.Net.Sockets.SocketException e)
            {
                if (IsDeniedSocket(e))
                {
                    return;
                }
                if (e.SocketErrorCode is System.Net.Sockets.SocketError.ConnectionRefused or System.Net.Sockets.SocketError.InProgress)
                {
                    throw new LockdownException("hostlockdown: outbound TCP connect reached the network stack after lockdown");
                }
                throw new LockdownException($"hostlockdown: outbound probe failed for an unrelated reason: {e.Message}", inner: e);
            }
            throw new LockdownException("hostlockdown: outbound TCP connect reached the network stack after lockdown");
        }
    }

    private static bool IsDeniedSocket(System.Net.Sockets.SocketException e) =>
        e.SocketErrorCode == System.Net.Sockets.SocketError.AccessDenied || (int)HostErrno.FromHost(e.NativeErrorCode) is 1 or 13;

    [SupportedOSPlatform("macos")]
    private static string IssueFileExtensionDarwin(string path, bool readOnly)
    {
        if (path.Length == 0)
        {
            throw new LockdownException("hostlockdown: empty path for sandbox file extension");
        }
        if (!HostFilepath.TryAbs(path, out string abs, out string? err))
        {
            throw new LockdownException($"hostlockdown: resolve extension path {GoText.Quote(path)}: {err}");
        }
        if (!HostFilepath.TryEvalSymlinks(abs, out string realPath, out err))
        {
            throw new LockdownException($"hostlockdown: eval symlinks {GoText.Quote(abs)}: {err}");
        }
        if (HostFilepath.Dir(realPath) == realPath)
        {
            throw new LockdownException($"hostlockdown: refusing sandbox file extension on filesystem root {GoText.Quote(realPath)}");
        }
        string extClass = readOnly ? SandboxExtClassRead : SandboxExtClassReadWrite;
        byte[]? token = DarwinSandbox.IssueFile(extClass, realPath, out int errno);
        if (token is null)
        {
            if (errno != 0)
            {
                throw new LockdownException(
                    $"hostlockdown: sandbox_extension_issue_file({GoText.Quote(realPath)}): {HostErrno.FromHost(errno).HostMessage()}");
            }
            throw new LockdownException($"hostlockdown: sandbox_extension_issue_file({GoText.Quote(realPath)}) failed");
        }
        if (token.Length == 0)
        {
            throw new LockdownException($"hostlockdown: sandbox_extension_issue_file({GoText.Quote(realPath)}) returned empty token");
        }
        return Encoding.UTF8.GetString(token);
    }

    [SupportedOSPlatform("macos")]
    private static long ConsumeFileExtensionDarwin(string token)
    {
        if (token.Length == 0)
        {
            throw new LockdownException("hostlockdown: empty sandbox file extension token");
        }
        long handle = DarwinSandbox.Consume(Encoding.UTF8.GetBytes(token), out int errno);
        if (handle < 0)
        {
            throw new LockdownException($"hostlockdown: sandbox_extension_consume: {HostErrno.FromHost(errno).HostMessage()}");
        }
        return handle;
    }

    [SupportedOSPlatform("macos")]
    private static void ReleaseFileExtensionDarwin(long handle)
    {
        if (handle < 0)
        {
            return;
        }
        int r = DarwinSandbox.Release(handle, out int errno);
        if (r != 0)
        {
            throw new LockdownException($"hostlockdown: sandbox_extension_release({handle}): {HostErrno.FromHost(errno).HostMessage()}");
        }
    }
}
