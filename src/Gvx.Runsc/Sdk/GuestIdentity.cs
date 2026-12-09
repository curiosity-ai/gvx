// Port of the boot parts of pkg/gvx/identity.go (guestUser, the host
// identity capture, the perms=host warning, and the guest /etc/hostname and
// /etc/hosts), hostcacerts.go, the nonPIEHintForGuestFile of nonpie.go, and
// populateDefaultEtcFiles of boot_net.go.

using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Linux = Gvx.Abi.Linux;
using NB = Gvx.Netbackend.Netbackend;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    // Go: maxGuestIdentityFile.
    private const int MaxGuestIdentityFile = 1 << 20;

    // Go: maxGuestCABundle.
    private const int MaxGuestCABundle = 16 << 20;

    /// <summary>
    /// Resolves the user of the guest process: Config.User, then the User of
    /// the image, then root, against the guest /etc/passwd and /etc/group (Go:
    /// guestUser). The kernel root credentials serve root with group 0.
    /// </summary>
    private (ExecUser User, Credentials Creds) GuestUser(IContext sctx, VirtualFilesystem vfsObj, Credentials root, VirtualDentry rootDentry)
    {
        string spec = _cfg.User;
        if (spec.Length == 0 && _resolvedImg is not null)
        {
            spec = _resolvedImg.Config.User;
        }
        byte[]? passwd = GvxSdk.ReadGuestFile(sctx, vfsObj, root, rootDentry, "/etc/passwd", MaxGuestIdentityFile);
        ExecUser user;
        if (_cfg.HostIdentity)
        {
            if (_hostIdent is null)
            {
                throw new GvxException("gvx: the host identity was not captured");
            }
            user = GvxSdk.HostExecUser(_hostIdent, passwd);
        }
        else
        {
            byte[]? group = GvxSdk.ReadGuestFile(sctx, vfsObj, root, rootDentry, "/etc/group", MaxGuestIdentityFile);
            try
            {
                user = GvxSdk.ResolveExecUser(spec, passwd, group);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: resolve user {GoText.Quote(spec)}: {e.Message}", e);
            }
        }
        if (user.UID == 0 && user.GID == 0 && (user.ExtraGIDs is null || user.ExtraGIDs.Count == 0))
        {
            return (user, root);
        }
        var extra = new KGID[user.ExtraGIDs?.Count ?? 0];
        for (int i = 0; i < extra.Length; i++)
        {
            extra[i] = new KGID(user.ExtraGIDs![i]);
        }
        return (user, Credentials.NewUserCredentials(new KUID(user.UID), new KGID(user.GID), extra, null, root.UserNamespace));
    }

    /// <summary>
    /// Reads the host identity when the sandbox needs it, before the host
    /// lockdown (Go: captureHostIdentity).
    /// </summary>
    private void CaptureHostIdentity()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        if (!_cfg.HostIdentity && HostPermMount().Length == 0)
        {
            return;
        }
        try
        {
            _hostIdent = CurrentHostIdentity();
        }
        catch (GvxException e)
        {
            if (_cfg.HostIdentity)
            {
                throw GvxErrors.Errorf($"gvx: capture host identity: {e.Message}", e);
            }
        }
    }

    // Go: currentHostIdentity.
    private static HostIdentity CurrentHostIdentity()
    {
        Span<uint> buf = stackalloc uint[65536];
        int n = Gvx.Interop.Posix.Getgroups(buf);
        Exception? groupsErr = n < 0 ? new LinuxErrorException(Gvx.Host.HostErrno.FromResult(n)) : null;
        var groups = new List<long>();
        for (int i = 0; i < n; i++)
        {
            groups.Add(buf[i]);
        }
        return GvxSdk.BuildHostIdentity(Gvx.Interop.Posix.Geteuid(), Gvx.Interop.Posix.Getegid(), groups, groupsErr);
    }

    /// <summary>The guest path of the first mount with perms=host, or "" (Go: hostPermMount).</summary>
    private string HostPermMount()
    {
        foreach (Mount m in _cfg.MountList())
        {
            if (m.PermMode == HostPermMode.Host)
            {
                return m.GuestPath;
            }
        }
        return "";
    }

    /// <summary>
    /// Writes one warning when a perms=host mount meets a guest user that
    /// differs from the host user (Go: warnHostPermUser).
    /// </summary>
    private void WarnHostPermUser(uint uid)
    {
        string mount = HostPermMount();
        if (mount.Length == 0 || _hostIdent is null || _cfg.Warnings is null || uid == 0 || uid == _hostIdent.UID)
        {
            return;
        }
        byte[] line = Encoding.UTF8.GetBytes($"gvx: mount {mount} uses perms=host but the guest runs as uid {uid}; files owned by uid {_hostIdent.UID} will be treated as another user's. Use --user=host (Config.HostIdentity).\n");
        try
        {
            _cfg.Warnings.Write(line);
            _cfg.Warnings.Flush();
        }
        catch (IOException)
        {
        }
    }

    /// <summary>The hostname of the guest (Go: hostname).</summary>
    private string Hostname() => _cfg.Hostname.Length != 0 ? _cfg.Hostname : GvxSdk.DefaultHostname;

    /// <summary>
    /// Makes /etc/hostname and /etc/hosts agree with the guest hostname (Go:
    /// writeGuestHostFiles).
    /// </summary>
    private void WriteGuestHostFiles(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        string hostname = Hostname();
        byte[] wantHostname = Encoding.UTF8.GetBytes(hostname + "\n");
        byte[]? existing = GvxSdk.ReadGuestFile(sctx, vfsObj, creds, root, "/etc/hostname", MaxGuestIdentityFile);
        if (existing is null || !existing.AsSpan().SequenceEqual(wantHostname))
        {
            try
            {
                GvxSdk.VfsWriteFile(sctx, vfsObj, creds, root, "/etc/hostname", wantHostname, 0x1A4);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: write /etc/hostname: {e.Message}", e);
            }
        }
        byte[] hosts = GvxSdk.ReadGuestFile(sctx, vfsObj, creds, root, "/etc/hosts", MaxGuestIdentityFile) ?? [];
        byte[] updated = GvxSdk.HostsWithEntries(hosts, hostname);
        if (updated.AsSpan().SequenceEqual(hosts))
        {
            return;
        }
        try
        {
            GvxSdk.VfsWriteFile(sctx, vfsObj, creds, root, "/etc/hosts", updated, 0x1A4);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: write /etc/hosts: {e.Message}", e);
        }
    }

    /// <summary>
    /// Creates default /etc/passwd, /etc/group, /etc/hosts, and
    /// /etc/resolv.conf files when the guest root lacks them (Go:
    /// populateDefaultEtcFiles).
    /// </summary>
    private static void PopulateDefaultEtcFiles(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string resolvConf)
    {
        if (resolvConf.Length == 0)
        {
            resolvConf = "nameserver " + NB.HostDNSIPv4 + "\n";
        }
        (string Path, string Data)[] files =
        [
            ("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"),
            ("/etc/group", "root:x:0:root\nnogroup:x:65534:\n"),
            ("/etc/hosts", "127.0.0.1\tlocalhost\n::1\tlocalhost\n" + NB.HostGatewayIPv4 + "\thost.docker.internal\n" + NB.DefaultGuestIPv4 + "\tgvx\n"),
            ("/etc/resolv.conf", resolvConf),
        ];
        foreach (var (path, data) in files)
        {
            try
            {
                GvxSdk.EnsureGuestFileIfAbsent(sctx, vfsObj, creds, root, path, Encoding.UTF8.GetBytes(data), 0x1A4);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: create guest file {path}: {e.Message}", e);
            }
        }
    }

    /// <summary>
    /// Copies the host roots into the layer above the image, skipping every
    /// path below a mount point (Go: installHostCACerts).
    /// </summary>
    private void InstallHostCACerts(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        if (_hostCARoots is null || _hostCARoots.Count == 0)
        {
            return;
        }
        var guest = new VfsGuestFS(sctx, vfsObj, creds, root);
        if (Gvx.Hostcerts.Hostcerts.Install(guest, _hostCARoots, GvxSdk.CoveredByMount(_cfg.MountList())) is { } err)
        {
            throw GvxErrors.Errorf($"gvx: copy the host root certificates into the guest: {err.Message}", err);
        }
    }

    /// <summary>
    /// The hint of nonPIEHint for the guest executable, or "" when the file
    /// cannot explain the failure (Go: nonPIEHintForGuestFile).
    /// </summary>
    private string NonPIEHintForGuestFile(Func<string, int, byte[]?> read, string execPath)
    {
        byte[]? header;
        try
        {
            header = read(execPath, GvxSdk.ElfProbeBytes);
        }
        catch (GvxException)
        {
            return "";
        }
        if (header is null)
        {
            return "";
        }
        return GvxSdk.NonPIEHint(header, _plat!.MinUserAddress().Value, HostFiles.Goos);
    }

    /// <summary>The hostcerts.GuestFS of the guest root (Go: vfsGuestFS).</summary>
    private sealed class VfsGuestFS(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root) : Gvx.Hostcerts.IGuestFS
    {
        public Exception? ReadFile(string path, out byte[]? data, out bool found)
        {
            data = null;
            found = false;
            byte[]? b;
            try
            {
                b = GvxSdk.ReadGuestFile(sctx, vfsObj, creds, root, path, MaxGuestCABundle + 1);
            }
            catch (GvxException e)
            {
                return e;
            }
            if (b is not null && b.Length > MaxGuestCABundle)
            {
                return new GvxException($"{path} is larger than {MaxGuestCABundle} bytes");
            }
            data = b;
            found = b is not null;
            return null;
        }

        public Exception? DirExists(string path, out bool exists)
        {
            exists = false;
            PathOperation pop = GvxSdk.Pop(root, path, true);
            Errno err = vfsObj.StatAt(sctx, creds, ref pop, new StatOptions { Mask = Linux.STATX_TYPE }, out Gvx.Abi.Statx st);
            if (err != Errno.NOERRNO)
            {
                if (err is Errno.ENOENT or Errno.ENOTDIR)
                {
                    return null;
                }
                return new LinuxErrorException(err);
            }
            exists = (st.Mode & Linux.S_IFMT) == Linux.S_IFDIR;
            return null;
        }

        public Exception? WriteFile(string path, byte[] data)
        {
            try
            {
                GvxSdk.VfsWriteFileLinks(sctx, vfsObj, creds, root, path, data, 0x1A4, true);
                return null;
            }
            catch (GvxException e)
            {
                return e;
            }
        }
    }
}

public static partial class GvxSdk
{
    /// <summary>A function that reports whether a guest path is a mount point or below one (Go: coveredByMount).</summary>
    internal static Func<string, bool> CoveredByMount(List<Mount> mounts)
    {
        var points = new List<string>(mounts.Count);
        foreach (Mount m in mounts)
        {
            points.Add(Gvx.GoPath.Clean("/" + m.GuestPath));
        }
        return p =>
        {
            p = Gvx.GoPath.Clean(p);
            foreach (string point in points)
            {
                if (p == point || p.StartsWith((point.EndsWith('/') ? point[..^1] : point) + "/", StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        };
    }
}
