// Port of pkg/gvx/hostcerts/collect.go, install.go, pem.go, unix.go,
// system_linux.go, system_darwin.go, and system_windows.go.

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Gvx.Hostcerts;

/// <summary>The part of the guest file system that Install uses (Go <c>hostcerts.GuestFS</c>).</summary>
public interface IGuestFS
{
    /// <summary>Returns the content of a file, following symbolic links; found is false, without an error, when it does not exist.</summary>
    Exception? ReadFile(string path, out byte[]? data, out bool found);

    /// <summary>Reports whether the path is a directory.</summary>
    Exception? DirExists(string path, out bool exists);

    /// <summary>Replaces or creates a file with mode 0644, creating missing directories and following symbolic links.</summary>
    Exception? WriteFile(string path, byte[] data);
}

/// <summary>
/// Reads the root certificates that the host trusts and installs them into a
/// guest file system (Go package <c>hostcerts</c>).
/// </summary>
public static class Hostcerts
{
    private const string CertBlockType = "CERTIFICATE";

    /// <summary>The trust bundles that guest programs read, in the layouts of common distributions.</summary>
    public static readonly string[] BundlePaths =
    [
        "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine
        "/etc/ssl/cert.pem", // Alpine, OpenSSL default
        "/etc/pki/tls/certs/ca-bundle.crt", // RHEL, Fedora
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // RHEL, Fedora
        "/etc/ssl/ca-bundle.pem", // SUSE
    ];

    /// <summary>The source directory of update-ca-certificates, which reads only *.crt files.</summary>
    public const string DebianAnchorDir = "/usr/local/share/ca-certificates";

    /// <summary>The source directory of update-ca-trust.</summary>
    public const string RedHatAnchorDir = "/etc/pki/ca-trust/source/anchors";

    private const string AnchorPrefix = "gvx-host-";

    /// <summary>The bundle that Install creates in an image without one.</summary>
    public const string DefaultBundlePath = "/etc/ssl/certs/ca-certificates.crt";

    /// <summary>The system locations that crypto/x509 reads on Linux, in its order.</summary>
    internal static readonly string[] UnixCertFiles =
    [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];

    internal static readonly string[] UnixCertDirs = ["/etc/ssl/certs", "/etc/pki/tls/certs"];

    /// <summary>
    /// Returns the root certificates the host trusts, as DER, without
    /// repeats. A failing source adds a line to warnings when it is not
    /// null. Throws when no source gives a certificate.
    /// </summary>
    public static List<byte[]> Collect(TextWriter? warnings)
    {
        (List<byte[]> ders, Exception? err) = CollectSystem();
        List<byte[]> roots = Dedupe(ders);
        if (roots.Count == 0)
        {
            string msg = "hostcerts: the host has no root certificate to copy";
            throw new InvalidOperationException(err is null ? msg : msg + "\n" + err.Message);
        }
        if (err is not null && warnings is not null)
        {
            warnings.Write($"gvx: warning: a source of host root certificates failed: {err.Message}\n");
        }
        return roots;
    }

    private static (List<byte[]>, Exception?) CollectSystem()
    {
        if (OperatingSystem.IsWindows())
        {
            return CollectWindows();
        }
        if (OperatingSystem.IsMacOS())
        {
            return CollectDarwin();
        }
        return CollectUnix(Environment.GetEnvironmentVariable, UnixCertFiles, UnixCertDirs);
    }

    /// <summary>
    /// Returns the DER of each certificate in data. Skips blocks of other
    /// types, blocks with headers, and certificates that do not parse, as
    /// x509.CertPool.AppendCertsFromPEM does.
    /// </summary>
    public static List<byte[]> ParsePEM(ReadOnlySpan<byte> data)
    {
        var o = new List<byte[]>();
        while (true)
        {
            PemBlock? block = GoPem.Decode(data, out data);
            if (block is null)
            {
                return o;
            }
            if (block.Type != CertBlockType || block.Headers.Count != 0 || !ValidDER(block.Bytes))
            {
                continue;
            }
            o.Add(block.Bytes);
        }
    }

    /// <summary>Reports whether der parses as a certificate.</summary>
    internal static bool ValidDER(byte[] der)
    {
        try
        {
            using X509Certificate2 c = X509CertificateLoader.LoadCertificate(der);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>The PEM text of a certificate, ending in a newline.</summary>
    internal static byte[] EncodePEM(byte[] der) => GoPem.Encode(CertBlockType, der);

    private static string Fingerprint(byte[] der) => Convert.ToHexString(SHA256.HashData(der));

    /// <summary>Returns the certificates of ders that set lacks, in order and without repeats.</summary>
    internal static List<byte[]> MissingFrom(HashSet<string>? set, IEnumerable<byte[]> ders)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var o = new List<byte[]>();
        foreach (byte[] der in ders)
        {
            string fp = Fingerprint(der);
            if ((set is not null && set.Contains(fp)) || !seen.Add(fp))
            {
                continue;
            }
            o.Add(der);
        }
        return o;
    }

    internal static HashSet<string> NewDERSet(IEnumerable<byte[]> ders) => new(ders.Select(Fingerprint), StringComparer.Ordinal);

    /// <summary>Returns ders without repeats, in first-seen order.</summary>
    internal static List<byte[]> Dedupe(IEnumerable<byte[]> ders) => MissingFrom(null, ders);

    /// <summary>Go's os error text for a failed file operation.</summary>
    internal static Exception OsError(string op, string path, Exception e)
    {
        // Go prints the Win32 message on Windows. .NET keeps the Win32 code
        // in the HRESULT (0x8007xxxx).
        string why = OperatingSystem.IsWindows() && (e.HResult & 0xFFFF0000) == 0x80070000
            ? Interop.Win32.ErrorText((uint)e.HResult & 0xFFFF)
            : e switch
        {
            FileNotFoundException or DirectoryNotFoundException => "no such file or directory",
            UnauthorizedAccessException => "permission denied",
            _ => e.Message,
        };
        return new IOException($"{op} {path}: {why}", e);
    }

    /// <summary>Reads the certificates of one PEM file; the error carries Go's os text.</summary>
    internal static (List<byte[]>, Exception?) ReadCertFile(string path)
    {
        if (Directory.Exists(path))
        {
            // Go opens a directory and fails the read: EISDIR on Unix,
            // ERROR_INVALID_FUNCTION on Windows.
            return ([], new IOException($"read {path}: {(OperatingSystem.IsWindows() ? "Incorrect function." : "is a directory")}"));
        }
        try
        {
            return (ParsePEM(File.ReadAllBytes(path)), null);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return ([], OsError("open", path, e));
        }
    }

    internal static bool IsNotExist(Exception e) => e.InnerException is FileNotFoundException or DirectoryNotFoundException;

    /// <summary>
    /// Reads every file of a directory in name order, skipping subdirectories
    /// and broken links. A missing directory gives nothing and no error.
    /// </summary>
    internal static (List<byte[]>, Exception?) ReadCertDir(string dir)
    {
        if (File.Exists(dir))
        {
            // Go opens with O_DIRECTORY. On Windows its ENOTDIR is
            // ERROR_PATH_NOT_FOUND, which errors.Is treats as not existing.
            return OperatingSystem.IsWindows() ? ([], null) : ([], new IOException($"open {dir}: not a directory"));
        }
        string[] names;
        try
        {
            names = [.. Directory.EnumerateFileSystemEntries(dir).Select(Path.GetFileName).OrderBy(n => Encoding.UTF8.GetBytes(n!), ByteOrder.Instance)!];
        }
        catch (DirectoryNotFoundException)
        {
            return ([], null);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return ([], OsError("open", dir, e));
        }
        var o = new List<byte[]>();
        var errs = new List<string>();
        foreach (string name in names)
        {
            string path = Path.Join(dir, name);
            // os.Stat follows links: skip directories and broken links.
            if (Directory.Exists(path) || !StatsAsFile(path))
            {
                continue;
            }
            (List<byte[]> ders, Exception? err) = ReadCertFile(path);
            if (err is not null)
            {
                errs.Add(err.Message);
                continue;
            }
            o.AddRange(ders);
        }
        return (o, Join(errs));
    }

    /// <summary>Reports whether os.Stat, which follows links, finds path. File.Exists is true for a broken link.</summary>
    private static bool StatsAsFile(string path)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists)
        {
            return false;
        }
        if (fi.LinkTarget is null)
        {
            return true;
        }
        try
        {
            return fi.ResolveLinkTarget(true) is { Exists: true };
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>Go errors.Join of messages: null when empty, else one per line.</summary>
    internal static Exception? Join(List<string> errs) => errs.Count == 0 ? null : new IOException(string.Join("\n", errs));

    /// <summary>The certificates that SSL_CERT_FILE and SSL_CERT_DIR name; dirSep separates directories.</summary>
    internal static (List<byte[]>, Exception?) EnvRoots(Func<string, string?> getenv, string dirSep)
    {
        var o = new List<byte[]>();
        var errs = new List<string>();
        if (getenv("SSL_CERT_FILE") is { Length: > 0 } file)
        {
            (List<byte[]> ders, Exception? err) = ReadCertFile(file);
            if (err is not null)
            {
                errs.Add(err.Message);
            }
            o.AddRange(ders);
        }
        if (getenv("SSL_CERT_DIR") is { Length: > 0 } dirs)
        {
            foreach (string dir in dirs.Split(dirSep))
            {
                if (dir.Length == 0)
                {
                    continue;
                }
                (List<byte[]> ders, Exception? err) = ReadCertDir(dir);
                if (err is not null)
                {
                    errs.Add(err.Message);
                }
                o.AddRange(ders);
            }
        }
        return (o, Join(errs));
    }

    /// <summary>
    /// The crypto/x509 rule on Linux: SSL_CERT_FILE replaces files and
    /// SSL_CERT_DIR replaces dirs. Reads the first file that exists and every
    /// directory.
    /// </summary>
    internal static (List<byte[]>, Exception?) CollectUnix(Func<string, string?> getenv, string[] files, string[] dirs)
    {
        string explicitFile = getenv("SSL_CERT_FILE") ?? "";
        if (explicitFile.Length > 0)
        {
            files = [explicitFile];
        }
        if (getenv("SSL_CERT_DIR") is { Length: > 0 } explicitDirs)
        {
            dirs = explicitDirs.Split(':');
        }
        var o = new List<byte[]>();
        var errs = new List<string>();
        foreach (string file in files)
        {
            (List<byte[]> ders, Exception? err) = ReadCertFile(file);
            if (err is null)
            {
                o.AddRange(ders);
                break;
            }
            if (explicitFile.Length > 0 || !IsNotExist(err))
            {
                errs.Add(err.Message);
            }
        }
        foreach (string dir in dirs)
        {
            if (dir.Length == 0)
            {
                continue;
            }
            (List<byte[]> ders, Exception? err) = ReadCertDir(dir);
            if (err is not null)
            {
                errs.Add(err.Message);
            }
            o.AddRange(ders);
        }
        return (o, Join(errs));
    }

    /// <summary>
    /// Makes the guest trust roots, given as DER. Adds the roots each existing
    /// bundle lacks, or creates DefaultBundlePath when there is none, and
    /// writes roots that no bundle holds into the anchor directory of the
    /// distribution. Paths for which covered returns true are left alone.
    /// </summary>
    public static Exception? Install(IGuestFS guest, IEnumerable<byte[]>? roots, Func<string, bool>? covered)
    {
        List<byte[]> r = Dedupe(roots ?? []);
        if (r.Count == 0)
        {
            return null;
        }
        covered ??= static _ => false;

        // The first pass finds the bundles and the roots of the image. The
        // second reads each bundle again, as two paths can name one file.
        var present = new List<string>();
        var imageRoots = new HashSet<string>(StringComparer.Ordinal);
        foreach (string bundle in BundlePaths)
        {
            if (covered(bundle))
            {
                continue;
            }
            if (guest.ReadFile(bundle, out byte[]? data, out bool found) is { } err)
            {
                return new IOException($"hostcerts: read {bundle}: {err.Message}", err);
            }
            if (!found)
            {
                continue;
            }
            present.Add(bundle);
            foreach (byte[] der in ParsePEM(data))
            {
                imageRoots.Add(Fingerprint(der));
            }
        }

        foreach (string bundle in present)
        {
            if (guest.ReadFile(bundle, out byte[]? data, out _) is { } err)
            {
                return new IOException($"hostcerts: read {bundle}: {err.Message}", err);
            }
            if (WriteMissing(guest, bundle, data, r) is { } werr)
            {
                return werr;
            }
        }
        if (present.Count == 0 && !covered(DefaultBundlePath) && WriteMissing(guest, DefaultBundlePath, null, r) is { } derr)
        {
            return derr;
        }

        List<byte[]> extra = MissingFrom(imageRoots, r);
        if (extra.Count == 0)
        {
            return null;
        }
        if (AnchorDirs(guest, out List<string> dirs) is { } aerr)
        {
            return aerr;
        }
        foreach (string dir in dirs)
        {
            foreach (byte[] der in extra)
            {
                string file = dir + "/" + AnchorName(der);
                if (covered(file))
                {
                    continue;
                }
                if (guest.WriteFile(file, EncodePEM(der)) is { } err)
                {
                    return new IOException($"hostcerts: write {file}: {err.Message}", err);
                }
            }
        }
        return null;
    }

    private static Exception? WriteMissing(IGuestFS guest, string bundle, byte[]? data, List<byte[]> roots)
    {
        List<byte[]> missing = MissingFrom(NewDERSet(ParsePEM(data)), roots);
        if (missing.Count == 0)
        {
            return null;
        }
        var merged = new List<byte>(data ?? []);
        if (merged.Count > 0 && merged[^1] != '\n')
        {
            merged.Add((byte)'\n');
        }
        foreach (byte[] der in missing)
        {
            merged.AddRange(EncodePEM(der));
        }
        if (guest.WriteFile(bundle, [.. merged]) is { } err)
        {
            return new IOException($"hostcerts: write {bundle}: {err.Message}", err);
        }
        return null;
    }

    /// <summary>The anchor directories that Install fills.</summary>
    internal static Exception? AnchorDirs(IGuestFS guest, out List<string> dirs)
    {
        dirs = [];
        if (guest.DirExists(RedHatAnchorDir, out bool redHat) is { } err)
        {
            return new IOException($"hostcerts: look up {RedHatAnchorDir}: {err.Message}", err);
        }
        if (redHat)
        {
            dirs.Add(RedHatAnchorDir);
        }
        if (guest.DirExists(DebianAnchorDir, out bool debian) is { } derr)
        {
            dirs = [];
            return new IOException($"hostcerts: look up {DebianAnchorDir}: {derr.Message}", derr);
        }
        if (debian || !redHat)
        {
            dirs.Add(DebianAnchorDir);
        }
        return null;
    }

    /// <summary>The anchor file name, from the fingerprint, so reruns write the same file.</summary>
    internal static string AnchorName(byte[] der) => AnchorPrefix + Convert.ToHexStringLower(SHA256.HashData(der).AsSpan(0, 8)) + ".crt";

    /// <summary>Windows: the ROOT system store plus SSL_CERT_FILE and SSL_CERT_DIR.</summary>
    private static (List<byte[]>, Exception?) CollectWindows()
    {
        var o = new List<byte[]>();
        var errs = new List<string>();
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (X509Certificate2 c in store.Certificates)
            {
                byte[] der = c.RawData;
                if (ValidDER(der))
                {
                    o.Add(der);
                }
                c.Dispose();
            }
        }
        catch (CryptographicException e)
        {
            errs.Add($"hostcerts: open the ROOT system store: {e.Message}");
        }
        (List<byte[]> extra, Exception? err) = EnvRoots(Environment.GetEnvironmentVariable, ";");
        if (err is not null)
        {
            errs.Add(err.Message);
        }
        o.AddRange(extra);
        return (o, Join(errs));
    }

    private const string SecurityTool = "/usr/bin/security";

    /// <summary>
    /// macOS: certificates of the System, SystemRootCertificates, and login
    /// keychains that the trust settings accept for TLS servers, plus
    /// SSL_CERT_FILE and SSL_CERT_DIR.
    /// </summary>
    private static (List<byte[]>, Exception?) CollectDarwin()
    {
        var errs = new List<string>();
        var keychains = new List<string> { "/Library/Keychains/System.keychain", "/System/Library/Keychains/SystemRootCertificates.keychain" };
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (home.Length > 0 && File.Exists(Path.Join(home, "Library", "Keychains", "login.keychain-db")))
        {
            keychains.Add(Path.Join(home, "Library", "Keychains", "login.keychain-db"));
        }
        var candidates = new List<byte[]>();
        foreach (string keychain in keychains)
        {
            if (RunSecurity(out byte[] output, "find-certificate", "-a", "-p", keychain) is { } err)
            {
                errs.Add(err);
                continue;
            }
            candidates.AddRange(ParsePEM(output));
        }
        (List<TrustList?> lists, string? lerr) = ExportTrustLists();
        if (lerr is not null)
        {
            errs.Add(lerr);
        }
        var trusted = Dedupe(candidates).Where(der => MacTrust.TrustedForSSL(lists, der)).ToList();
        (List<byte[]> extra, Exception? eerr) = EnvRoots(Environment.GetEnvironmentVariable, ":");
        if (eerr is not null)
        {
            errs.Add(eerr.Message);
        }
        trusted.AddRange(extra);
        return (trusted, Join(errs));
    }

    private static (List<TrustList?>, string?) ExportTrustLists()
    {
        string dir = Directory.CreateTempSubdirectory("gvx-trust-").FullName;
        var lists = new List<TrustList?>();
        var errs = new List<string>();
        try
        {
            foreach ((string name, string[] flag) in new[] { ("user", Array.Empty<string>()), ("admin", ["-d"]), ("system", ["-s"]) })
            {
                string file = Path.Join(dir, name + ".plist");
                if (RunSecurity(out _, ["trust-settings-export", .. flag, file]) is { } err)
                {
                    // A domain without settings makes the command fail.
                    if (!err.Contains("No Trust Settings", StringComparison.Ordinal))
                    {
                        errs.Add($"export the {name} trust settings: {err}");
                    }
                    lists.Add(null);
                    continue;
                }
                byte[] data;
                try
                {
                    data = File.ReadAllBytes(file);
                }
                catch (IOException e)
                {
                    errs.Add(OsError("open", file, e).Message);
                    lists.Add(null);
                    continue;
                }
                TrustList? list = MacTrust.ParseTrustList(data, out string? perr);
                if (perr is not null)
                {
                    errs.Add($"{name} trust settings: {perr}");
                }
                lists.Add(list);
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
        return (lists, errs.Count == 0 ? null : string.Join("\n", errs));
    }

    /// <summary>Runs the macOS security tool; the error holds its standard error text.</summary>
    private static string? RunSecurity(out byte[] output, params string[] args)
    {
        output = [];
        var psi = new ProcessStartInfo(SecurityTool) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        try
        {
            using Process p = Process.Start(psi)!;
            using var ms = new MemoryStream();
            Task copy = p.StandardOutput.BaseStream.CopyToAsync(ms);
            string stderr = p.StandardError.ReadToEnd();
            if (!p.WaitForExit(60_000))
            {
                p.Kill();
                return $"hostcerts: security {args[0]}: signal: killed: {stderr.Trim()}";
            }
            copy.Wait();
            output = ms.ToArray();
            return p.ExitCode == 0 ? null : $"hostcerts: security {args[0]}: exit status {p.ExitCode}: {stderr.Trim()}";
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            return $"hostcerts: security {args[0]}: {e.Message}: ";
        }
    }

    private sealed class ByteOrder : IComparer<byte[]>
    {
        public static readonly ByteOrder Instance = new();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }
}
