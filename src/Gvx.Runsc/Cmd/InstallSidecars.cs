// Port of runsc/cmd/install_sidecars.go: "runsc install" downloads missing
// sidecar binaries from a release tarball with curl or wget, checks its
// SHA-512, and unpacks its gvisor-bin/ members next to runsc.

using System.Formats.Tar;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Compress;
using Gvx.Errors;
using Gvx.Interop;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;

namespace Gvx.Runsc.Cmd;

/// <summary>Package-level helpers of install_sidecars.go.</summary>
internal static class InstallSidecarsFuncs
{
    // Go: releaseArches.
    private static readonly Dictionary<string, string> s_releaseArches = new(StringComparer.Ordinal)
    {
        ["amd64"] = "x86_64",
        ["arm64"] = "aarch64",
    };

    /// <summary>The release download URL of the sidecars of version ver (Go: releaseTarballURL).</summary>
    internal static string ReleaseTarballURL(string ver, string goarch)
    {
        if (!Config.IsReleaseVersion(ver))
        {
            throw new RunscException($"cannot map version {GoText.Quote(ver)} to a release download URL; please download sidecar binaries manually");
        }
        if (!s_releaseArches.TryGetValue(goarch, out string? arch))
        {
            throw new RunscException($"unknown architecture {GoText.Quote(goarch)}");
        }
        // The release date follows the first dash, whichever the prefix.
        string date = ver[(ver.IndexOf('-') + 1)..];
        return $"https://storage.googleapis.com/gvisor/releases/release/{date}/{arch}/gvisor.tar.bz2";
    }

    /// <summary>The GOARCH of this process.</summary>
    internal static string GoArch => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        Architecture.X86 => "386",
        Architecture.Arm => "arm",
        _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
    };

    /// <summary>Downloads url to dest with curl or wget (Go: fetch).</summary>
    internal static void Fetch(string url, string dest)
    {
        const int timeoutSec = 300;
        string tool;
        List<string> args;
        if (Gvx.Runsc.Donation.ExecCmd.LookPath("curl") is { } curl)
        {
            tool = curl;
            args = [curl, "-fsSL", "--max-time", timeoutSec.ToString(System.Globalization.CultureInfo.InvariantCulture), "-o", dest, url];
        }
        else if (Gvx.Runsc.Donation.ExecCmd.LookPath("wget") is { } wget)
        {
            tool = wget;
            args = [wget, "-q", "--timeout", timeoutSec.ToString(System.Globalization.CultureInfo.InvariantCulture), "-O", dest, url];
        }
        else
        {
            throw new RunscException("cannot download sidecar binaries: neither curl nor wget found in $PATH");
        }
        // Go: exec.Cmd.CombinedOutput. The tools write their errors to stderr.
        var psi = new System.Diagnostics.ProcessStartInfo(tool) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string a in args.Skip(1))
        {
            psi.ArgumentList.Add(a);
        }
        using var p = System.Diagnostics.Process.Start(psi)!;
        Task<string> stdout = p.StandardOutput.ReadToEndAsync();
        string stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        string output = stdout.Result + stderr;
        if (p.ExitCode != 0)
        {
            string err = p.ExitCode > 128 && p.ExitCode < 160 ? $"signal: {p.ExitCode - 128}" : $"exit status {p.ExitCode}";
            throw new RunscException($"cannot download ({string.Join(' ', args)}): {err}: {output}");
        }
    }

    /// <summary>Checks file against the first field of sumFile (Go: verifySHA512).</summary>
    internal static void VerifySHA512(string file, string sumFile)
    {
        byte[] sum;
        try
        {
            sum = GoOs.ReadFile(sumFile);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"cannot read checksum file: {e.Message}", e);
        }
        string[] fields = System.Text.Encoding.UTF8.GetString(sum).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length == 0)
        {
            throw new RunscException($"checksum file {GoText.Quote(sumFile)} is empty");
        }
        byte[] h;
        try
        {
            using FileStream f = OpenRead(file);
            h = SHA512.HashData(f);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"cannot open tarball: {e.Message}", e);
        }
        string got = Convert.ToHexStringLower(h);
        string want = fields[0];
        if (!got.Equals(want, StringComparison.OrdinalIgnoreCase))
        {
            throw new RunscException($"SHA-512 mismatch for {GoText.Quote(file)}: got {got}, expected {want}");
        }
    }

    /// <summary>
    /// Unpacks the gvisor-bin/ members of tarball into a fresh directory and
    /// swaps it in for dir (Go: extractSidecars).
    /// </summary>
    internal static void ExtractSidecars(string tarball, string dir)
    {
        string parent = GoPath.Dir(dir);
        string tmpDir = GoPath.Join(parent, ".gvisor-bin.tmp");
        string oldDir = GoPath.Join(parent, ".gvisor-bin.old");
        RemoveAll(tmpDir, "cannot remove stale directory");
        RemoveAll(oldDir, "cannot remove stale directory");
        if (Posix.MkdirPath(GoOs.CString(tmpDir), 0x1ED /* 0755 */) is var mr && mr < 0)
        {
            throw new RunscException($"cannot create extraction directory: mkdir {tmpDir}: {Gvx.Host.HostErrno.FromResult(mr).HostMessage()}");
        }
        try
        {
            FileStream f;
            try
            {
                f = OpenRead(tarball);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"cannot open tarball: {e.Message}", e);
            }
            int extracted = 0;
            using (f)
            {
                using var bz = new Bzip2Reader(f);
                using var tr = new TarReader(bz);
                while (true)
                {
                    TarEntry? hdr;
                    try
                    {
                        hdr = tr.GetNextEntry(copyData: false);
                    }
                    catch (Exception e) when (e is InvalidDataException or EndOfStreamException or FormatException)
                    {
                        string msg = bz.Error?.Message ?? (e is EndOfStreamException ? "unexpected EOF" : e.Message);
                        throw new RunscException($"reading {GoText.Quote(tarball)}: {msg}", e);
                    }
                    if (hdr is null)
                    {
                        break;
                    }
                    if (hdr.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
                    {
                        continue;
                    }
                    string cleaned = GoPath.Clean(hdr.Name).TrimStart('/');
                    if (!cleaned.StartsWith("gvisor-bin/", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    string name = cleaned["gvisor-bin/".Length..];
                    if (name.Length == 0 || name.Contains('/'))
                    {
                        continue;
                    }
                    string dstPath = GoPath.Join(tmpDir, name);
                    int fd = Posix.Open(GoOs.CString(dstPath), Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_EXCL | Gvx.Abi.Linux.O_CLOEXEC, 0x1ED /* 0755 */);
                    if (fd < 0)
                    {
                        throw new RunscException($"extracting {GoText.Quote(hdr.Name)}: open {dstPath}: {Gvx.Host.HostErrno.FromResult(fd).HostMessage()}");
                    }
                    using var dst = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true), FileAccess.Write, bufferSize: 0);
                    try
                    {
                        hdr.DataStream?.CopyTo(dst);
                    }
                    catch (Exception e) when (e is InvalidDataException or EndOfStreamException or IOException)
                    {
                        string msg = bz.Error?.Message ?? (e is EndOfStreamException ? "unexpected EOF" : e.Message);
                        throw new RunscException($"extracting {GoText.Quote(hdr.Name)}: {msg}", e);
                    }
                    extracted++;
                }
            }
            if (extracted == 0)
            {
                throw new RunscException($"{GoText.Quote(tarball)} contains no gvisor-bin/ members");
            }
            // Swap the new directory into place.
            if (Directory.Exists(dir) || File.Exists(dir))
            {
                Rename(dir, oldDir, "cannot move old sidecar directory aside");
            }
            Rename(tmpDir, dir, "cannot move new sidecar directory into place");
            RemoveAll(oldDir, "cannot remove old sidecar directory");
        }
        finally
        {
            try
            {
                if (Directory.Exists(tmpDir))
                {
                    Directory.Delete(tmpDir, recursive: true);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    private static FileStream OpenRead(string path) =>
        new(new Microsoft.Win32.SafeHandles.SafeFileHandle(GoOs.Open(path, Gvx.Abi.Linux.O_RDONLY, 0), ownsHandle: true), FileAccess.Read, bufferSize: 0);

    // os.MkdirTemp(dir, pattern): the "*" becomes random digits.
    private static string MkdirTemp(string dir, string pattern)
    {
        int star = pattern.LastIndexOf('*');
        for (int i = 0; i < 10000; i++)
        {
            string name = pattern[..star] + ((uint)Random.Shared.Next()).ToString(System.Globalization.CultureInfo.InvariantCulture) + pattern[(star + 1)..];
            string p = GoPath.Join(dir, name);
            int r = Posix.MkdirPath(GoOs.CString(p), 0x1C0 /* 0700 */);
            if (r == 0)
            {
                return p;
            }
            if (r != -(int)Errno.EEXIST)
            {
                throw new RunscException($"mkdir {p}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }
        throw new RunscException($"mkdir {GoPath.Join(dir, pattern)}: file exists");
    }

    private static void Rename(string from, string to, string what)
    {
        int r = Posix.Rename(GoOs.CString(from), GoOs.CString(to));
        if (r < 0)
        {
            throw new RunscException($"{what}: rename {from} {to}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
    }

    // os.RemoveAll.
    private static void RemoveAll(string path, string what)
    {
        try
        {
            if (Directory.Exists(path) && !File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            {
                Directory.Delete(path, recursive: true);
            }
            else if (File.Exists(path) || Directory.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RunscException($"{what}: {e.Message}", e);
        }
    }

    /// <summary>
    /// Downloads and unpacks the sidecars named missing into dir (the part
    /// of Go's installSidecars after the checks).
    /// </summary>
    internal static void Download(string url, string dir)
    {
        // Download next to the final location to be on the same filesystem.
        string parent = GoPath.Dir(dir);
        foreach (string d in Directory.Exists(parent) ? Directory.GetFileSystemEntries(parent, ".runsc-sidecars.*") : [])
        {
            try
            {
                if (Directory.Exists(d))
                {
                    Directory.Delete(d, recursive: true);
                }
                else
                {
                    File.Delete(d);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
        }
        string tmp;
        try
        {
            tmp = MkdirTemp(parent, ".runsc-sidecars.*");
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"cannot create download directory: {e.Message}", e);
        }
        try
        {
            string tarball = GoPath.Join(tmp, "gvisor.tar.bz2");
            Fetch(url, tarball);
            string sumFile = tarball + ".sha512";
            Fetch(url + ".sha512", sumFile);
            VerifySHA512(tarball, sumFile);
            ExtractSidecars(tarball, dir);
        }
        finally
        {
            try
            {
                Directory.Delete(tmp, recursive: true);
            }
            catch (IOException)
            {
            }
        }
        GoStdLog.Printf($"Installed sidecar binaries from {url} to {GoText.Quote(dir)}. This is BEST-EFFORT FUNCTIONALITY which will STOP WORKING in a few weeks. Please see gvisor.dev/issue/13718");
    }
}
