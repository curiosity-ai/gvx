// Port of pkg/rungvx/cp.go, checkpoint.go, and restore.go: file copies
// between the host and a sandbox, filesystem export, checkpoints, and
// restore. Go confines tar extraction with os.Root; the port checks every
// path component with lstat before it creates or follows it (see
// docs/port/divergences.md).

using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Sdk;
using ControlStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;
using SdkConfig = Gvx.Sdk.Config;

namespace Gvx.Rungvx;

/// <summary>cpEndpoint: one side of a copy.</summary>
internal sealed record CpEndpoint(bool IsGuest, bool IsPipe, string SandboxName, string Path);

/// <summary>hostExtractOptions.</summary>
internal sealed record HostExtractOptions(string RenameSingleTo = "", bool StripTopDir = false);

public static partial class Rungvx
{
    // ---------------------------------------------------------------- cp.go

    private static IEnumerable<Command> CpCommands()
    {
        yield return new Command("cp", [], "Copy files or directories between the host and a running sandbox.",
            [
                "rungvx cp [-S <socket>|-n <name>] [-a] [-L] [-z] [--no-overwrite-dir] [--user USER] SRC_HOST :DST_GUEST",
                "rungvx cp [-S <socket>|-n <name>] [-a] [-L] [-z] :SRC_GUEST DST_HOST",
            ],
            CpSubcommand);
        yield return new Command("export", [], "Export a sandbox filesystem or overlay upper layer as a tar archive.",
            ["rungvx export -S <socket>|-n <name> [--upper-only] [-z] [-o FILE|-] [GUEST_PATH]"],
            ExportSubcommand);
    }

    /// <summary>filepath.Base under Windows rules.</summary>
    private static string WinBase(string p)
    {
        if (p.Length == 0)
        {
            return ".";
        }
        string vol = GoPathWindows.VolumeName(p);
        p = p[vol.Length..].TrimEnd('\\', '/');
        int i = p.LastIndexOfAny(['\\', '/']);
        p = p[(i + 1)..];
        return p.Length == 0 ? "\\" : p;
    }

    private static bool IsASCIIAlpha(char b) => (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');

    internal static bool HasWindowsDrivePrefix(string s) => s.Length >= 2 && IsASCIIAlpha(s[0]) && s[1] == ':' && (s.Length == 2 || s[2] == '\\' || s[2] == '/');

    internal static bool HasWindowsDriveDesignator(string s) => s.Length >= 2 && IsASCIIAlpha(s[0]) && s[1] == ':';

    internal static CpEndpoint ParseCPEndpoint(string raw)
    {
        if (raw == "-")
        {
            return new CpEndpoint(false, true, "", "-");
        }
        if (raw.StartsWith(':'))
        {
            return new CpEndpoint(true, false, "", raw[1..]);
        }
        if (!HasWindowsDrivePrefix(raw))
        {
            int idx = raw.IndexOf(':');
            if (idx > 0)
            {
                string prefix = raw[..idx];
                if (prefix.IndexOfAny(['/', '\\']) < 0)
                {
                    return new CpEndpoint(true, false, prefix, raw[(idx + 1)..]);
                }
            }
        }
        return new CpEndpoint(false, false, "", raw);
    }

    private static int CpSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        const string cmdName = "cp";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var archive = new BoolValue();
        var followLink = new BoolValue();
        var compress = new BoolValue();
        var quiet = new BoolValue();
        foreach (string n in (string[])["a", "archive"])
        {
            fs.BoolVar(archive, n, false, "Preserve mode, ownership, and timestamps");
        }
        foreach (string n in (string[])["L", "follow-link"])
        {
            fs.BoolVar(followLink, n, false, "Always follow symbol link in SRC_PATH");
        }
        foreach (string n in (string[])["z", "compress"])
        {
            fs.BoolVar(compress, n, false, "Compress transfer frames with zstd");
        }
        BoolValue noOverwriteDir = fs.Bool("no-overwrite-dir", false, "Do not overwrite an existing non-directory with a directory");
        StringValue user = fs.String("user", "", "Default owner user[:group] by name or ID for host-to-guest copy without -a, or \"host\" on Unix sandboxes started with --user=host or perms=host");
        foreach (string n in (string[])["q", "quiet"])
        {
            fs.BoolVar(quiet, n, false, "Suppress non-fatal copy warnings");
        }
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 2)
        {
            return ControlUsageError(streams.Stderr, cmdName, "want exactly 2 arguments: SRC DST");
        }
        CpEndpoint src = ParseCPEndpoint(fs.Arg(0));
        CpEndpoint dst = ParseCPEndpoint(fs.Arg(1));
        if (src.IsGuest == dst.IsGuest)
        {
            return ControlUsageError(streams.Stderr, cmdName, "exactly one of SRC or DST must be a guest path (:PATH or NAME:PATH)");
        }
        string inlineName = src.SandboxName.Length != 0 ? src.SandboxName : dst.SandboxName;
        ControlClient client;
        try
        {
            client = target.Dial(ctx, inlineName);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        try
        {
            if (src.IsGuest)
            {
                return CpGuestToHost(ctx, client, src.Path, dst, followLink.Value, compress.Value, quiet.Value, streams);
            }
            return CpHostToGuest(ctx, client, src, dst.Path, archive.Value, followLink.Value, compress.Value, noOverwriteDir.Value, GoText.TrimSpace(user.Value), streams);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        finally
        {
            client.Close();
        }
    }

    private static int CpGuestToHost(CancellationToken ctx, ControlClient client, string guestSrc, CpEndpoint dst, bool followLink, bool compress, bool quiet, CliIO streams)
    {
        const string cmdName = "cp";
        ControlStream stream = client.OpenStream(ctx, Method.FSExport, new FSExportRequest { Path = guestSrc, FollowLink = followLink, Compress = compress });
        try
        {
            var resp = new FSExportResponse();
            stream.WaitResponse(ctx, resp);
            using var warnCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
            var warn = new Thread(() =>
            {
                while (true)
                {
                    EventEnvelope? ev;
                    try
                    {
                        ev = stream.RecvEvent(warnCts.Token);
                    }
                    catch (Exception e) when (IsCliError(e))
                    {
                        return;
                    }
                    if (ev is null)
                    {
                        return;
                    }
                    if (ev.Type == "warning" && !quiet)
                    {
                        string? msg = WarningMessage(ev.Data);
                        if (!string.IsNullOrEmpty(msg))
                        {
                            Fprintf(streams.Stderr, $"rungvx cp: warning: {msg}\n");
                        }
                    }
                }
            })
            { IsBackground = true };
            warn.Start();
            try
            {
                IoStream tarReader = stream.ChannelReader(ctx, Channel.Generic);
                if (dst.IsPipe)
                {
                    tarReader.CopyTo(streams.Stdout);
                    return 0;
                }
                var opts = new HostExtractOptions();
                bool dstIsDir = Directory.Exists(dst.Path);
                if (resp.Stat.Type is "file" or "symlink")
                {
                    if (dstIsDir)
                    {
                        ExtractTarToHostDir(tarReader, dst.Path, opts);
                    }
                    else
                    {
                        string parent = GoPathDir(dst.Path);
                        ExtractTarToHostDir(tarReader, parent, opts with { RenameSingleTo = OperatingSystem.IsWindows() ? WinBase(dst.Path) : GoPath.Base(dst.Path) });
                    }
                }
                else if (dstIsDir)
                {
                    ExtractTarToHostDir(tarReader, dst.Path, opts);
                }
                else
                {
                    if (GoPath.Clean("/" + guestSrc.TrimStart('/')) != "/")
                    {
                        opts = opts with { StripTopDir = true };
                    }
                    ExtractTarToHostDir(tarReader, dst.Path, opts);
                }
                return 0;
            }
            finally
            {
                warnCts.Cancel();
                warn.Join();
            }
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(streams.Stderr, cmdName, e);
        }
        finally
        {
            stream.Close();
        }
    }

    private static string? WarningMessage(byte[]? data)
    {
        if (data is null)
        {
            return null;
        }
        try
        {
            var doc = System.Text.Json.JsonDocument.Parse(data);
            if (doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("message", out System.Text.Json.JsonElement m) &&
                m.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                return m.GetString();
            }
        }
        catch (System.Text.Json.JsonException)
        {
        }
        return null;
    }

    private static int CpHostToGuest(CancellationToken ctx, ControlClient client, CpEndpoint src, string guestDst, bool archive, bool followLink, bool compress, bool noOverwriteDir, string user, CliIO streams)
    {
        const string cmdName = "cp";
        if (guestDst.Length == 0)
        {
            return ControlUsageError(streams.Stderr, cmdName, "destination guest path must not be empty");
        }
        string destDir = guestDst;
        string renameSingle = "";
        if (!src.IsPipe)
        {
            HostEntry info = StatHostSource(src.Path, followLink);
            var dstStat = new FSStatResponse();
            client.Call(ctx, Method.FSStat, new FSStatRequest { Path = guestDst, FollowLink = true }, dstStat);
            if (!info.IsDir)
            {
                if (!dstStat.Exists || dstStat.Type != "dir")
                {
                    destDir = GoPath.Dir(GoPath.Clean(guestDst));
                    renameSingle = GoPath.Base(GoPath.Clean(guestDst));
                }
            }
            else if (!dstStat.Exists)
            {
                destDir = GoPath.Dir(GoPath.Clean(guestDst));
                renameSingle = GoPath.Base(GoPath.Clean(guestDst));
            }
        }
        ControlStream stream = client.OpenStream(ctx, Method.FSImport, new FSImportRequest
        {
            DestPath = destDir,
            Archive = archive,
            NoOverwriteDir = noOverwriteDir,
            User = user,
            Compress = compress,
        });
        try
        {
            using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
            Exception? sendErr = null;
            var writer = new Thread(() =>
            {
                IoStream w = stream.ChannelWriter(writeCts.Token, Channel.Generic, compress);
                try
                {
                    if (src.IsPipe)
                    {
                        streams.Stdin?.CopyTo(w);
                    }
                    else
                    {
                        PackHostToTar(w, src.Path, renameSingle, followLink);
                    }
                }
                catch (Exception e) when (IsCliError(e))
                {
                    sendErr = e;
                }
                try
                {
                    w.Close();
                }
                catch (Exception e) when (IsCliError(e))
                {
                    sendErr ??= e;
                }
            })
            { IsBackground = true };
            writer.Start();
            var resp = new FSImportResponse();
            try
            {
                stream.WaitResponse(ctx, resp);
            }
            catch (Exception e) when (IsCliError(e))
            {
                writeCts.Cancel();
                stream.Close();
                if (!src.IsPipe)
                {
                    writer.Join();
                }
                return ControlFail(streams.Stderr, cmdName, e);
            }
            writer.Join();
            if (sendErr is not null)
            {
                return ControlFail(streams.Stderr, cmdName, sendErr);
            }
            return 0;
        }
        finally
        {
            stream.Close();
        }
    }

    // ------------------------------------------------------- host file tree

    /// <summary>The lstat (or stat) facts of a host file that a tar header needs.</summary>
    internal sealed record HostEntry(bool IsDir, bool IsSymlink, bool IsRegular, uint Mode, uint Uid, uint Gid, long Size, long MtimeSec, string Path);

    /// <summary>statHostSource: os.Stat with followLink, os.Lstat otherwise; Go's error text.</summary>
    internal static HostEntry StatHostSource(string p, bool followLink)
    {
        if (OperatingSystem.IsWindows())
        {
            FileSystemInfo fi = Directory.Exists(p) ? new DirectoryInfo(p) : new FileInfo(p);
            if (!fi.Exists)
            {
                throw new RungvxException($"{(followLink ? "stat" : "lstat")} {p}: The system cannot find the file specified.");
            }
            if (followLink && fi.LinkTarget is not null && fi.ResolveLinkTarget(true) is { } t)
            {
                fi = t;
            }
            bool dir = (fi.Attributes & FileAttributes.Directory) != 0;
            bool link = !followLink && fi.LinkTarget is not null;
            long mt = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeSeconds();
            uint mode = (uint)(dir ? 0x41ED /* dir 0755 */ : link ? 0xA1FF : (fi.Attributes & FileAttributes.ReadOnly) != 0 ? 0x816D /* 0555 */ : 0x81B6 /* 0666 */);
            return new HostEntry(dir && !link, link, !dir && !link, mode, 0, 0, fi is FileInfo f && !link ? f.Length : 0, mt, p);
        }
        UnixHostAbi abi = UnixHostAbi.Host;
        Span<byte> st = stackalloc byte[UnixHostAbi.StatBufferSize];
        byte[] name = Encoding.UTF8.GetBytes(p + "\0");
        int r = abi.Fstatat(abi.AtFdcwd, name, st, followLink ? 0 : abi.AtSymlinkNofollow);
        if (r < 0)
        {
            throw new RungvxException($"{(followLink ? "stat" : "lstat")} {p}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        uint m = abi.Mode(st);
        uint fmt = m & 0xF000;
        long size = MemoryMarshal.Read<long>(st[abi.SizeOffset..]);
        // tar.Writer rounds ModTime to the nearest second for an unspecified format.
        long mtime = MemoryMarshal.Read<long>(st[abi.MtimOffset..]) + (MemoryMarshal.Read<long>(st[(abi.MtimOffset + 8)..]) >= 500_000_000 ? 1 : 0);
        return new HostEntry(fmt == 0x4000, fmt == 0xA000, fmt == 0x8000, m, abi.Uid(st), MemoryMarshal.Read<uint>(st[(abi.UidOffset + 4)..]), size, mtime, p);
    }

    /// <summary>packHostToTar: writes the host tree under srcPath as a tar stream.</summary>
    internal static void PackHostToTar(IoStream w, string srcPath, string renameTop, bool followLink)
    {
        string clean = OperatingSystem.IsWindows() ? GoPathWindows.Clean(srcPath) : GoPath.Clean(srcPath);
        bool contentsOnly = srcPath.EndsWith("/.", StringComparison.Ordinal) || srcPath.EndsWith("\\.", StringComparison.Ordinal);
        HostEntry info = StatHostSource(clean, followLink);
        var tw = new GoTarWriter(w);
        string Base(string p) => OperatingSystem.IsWindows() ? WinBase(p) : GoPath.Base(p);
        string Join(string a, string b) => OperatingSystem.IsWindows() ? GoPathWindows.Join(a, b) : GoPath.Join(a, b);
        if (!info.IsDir)
        {
            WriteHostEntryToTar(tw, clean, renameTop.Length != 0 ? renameTop : Base(clean), info, followLink);
            tw.Close();
            return;
        }
        string topPrefix = renameTop.Length != 0 ? renameTop : contentsOnly ? "" : Base(clean);
        var activeDirs = new HashSet<string>();
        void WalkDir(string cur, string rel)
        {
            HostEntry fi = StatHostSource(cur, followLink);
            string tarName = rel == "." ? topPrefix : topPrefix.Length == 0 ? rel : GoPath.Join(topPrefix, rel);
            if (tarName.Length != 0)
            {
                WriteHostEntryToTar(tw, cur, tarName, fi, followLink);
            }
            if (!fi.IsDir)
            {
                return;
            }
            string? realDir = null;
            if (followLink)
            {
                try
                {
                    realDir = Path.GetFullPath(new DirectoryInfo(cur).ResolveLinkTarget(true)?.FullName ?? cur);
                }
                catch (IOException)
                {
                }
                if (realDir is not null && !activeDirs.Add(realDir))
                {
                    return;
                }
            }
            try
            {
                var names = new List<string>();
                foreach (string e in Directory.EnumerateFileSystemEntries(cur))
                {
                    names.Add(Path.GetFileName(e));
                }
                names.Sort(string.CompareOrdinal);
                foreach (string n in names)
                {
                    WalkDir(Join(cur, n), rel == "." ? n : rel + "/" + n);
                }
            }
            finally
            {
                if (realDir is not null)
                {
                    activeDirs.Remove(realDir);
                }
            }
        }
        WalkDir(clean, ".");
        tw.Close();
    }

    private static void WriteHostEntryToTar(GoTarWriter tw, string hostPath, string tarName, HostEntry info, bool followLink)
    {
        string linkTarget = "";
        if (info.IsSymlink && !followLink)
        {
            linkTarget = new FileInfo(hostPath).LinkTarget ?? "";
        }
        var hdr = new GoTarHeader
        {
            Name = tarName,
            Mode = info.Mode & 0xFFF,
            Uid = info.Uid,
            Gid = info.Gid,
            Uname = OperatingSystem.IsWindows() ? "" : HostAccountName("/etc/passwd", info.Uid),
            Gname = OperatingSystem.IsWindows() ? "" : HostAccountName("/etc/group", info.Gid),
            ModSec = info.MtimeSec,
            Typeflag = info.IsDir ? GoTarHeader.TypeDir : info.IsSymlink ? GoTarHeader.TypeSymlink : info.IsRegular ? GoTarHeader.TypeReg : GoTarHeader.TypeFifo,
            Linkname = linkTarget,
            Size = info.IsRegular ? info.Size : 0,
        };
        if (info.IsDir && !hdr.Name.EndsWith('/'))
        {
            hdr.Name += "/";
        }
        tw.WriteHeader(hdr);
        if (hdr.Typeflag == GoTarHeader.TypeReg)
        {
            using var f = new FileStream(hostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 16);
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = f.Read(buf, 0, buf.Length)) > 0)
            {
                tw.Write(buf.AsSpan(0, n));
            }
        }
    }

    private static readonly Dictionary<(string, uint), string> s_accountNames = [];

    /// <summary>
    /// The name of a host user or group id from /etc/passwd or /etc/group,
    /// as the pure-Go os/user lookup that tar.FileInfoHeader calls reads it;
    /// empty when the id is missing.
    /// </summary>
    internal static string HostAccountName(string file, uint id)
    {
        lock (s_accountNames)
        {
            if (s_accountNames.TryGetValue((file, id), out string? cached))
            {
                return cached;
            }
        }
        string name = "";
        try
        {
            string want = id.ToString(System.Globalization.CultureInfo.InvariantCulture);
            foreach (string raw in File.ReadLines(file))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line[0] is '#' or '+' or '-')
                {
                    continue;
                }
                string[] parts = line.Split(':');
                if (parts.Length >= 3 && parts[2] == want)
                {
                    name = parts[0];
                    break;
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        if (name.Length != 0)
        {
            lock (s_accountNames)
            {
                s_accountNames[(file, id)] = name;
            }
        }
        return name;
    }

    internal static void ValidateSafeSymlinkTarget(string rel, string linkTarget)
    {
        if (linkTarget.Length == 0 || linkTarget.Contains('\0'))
        {
            throw new RungvxException($"refuse invalid symlink target {GoText.Quote(rel)} -> {GoText.Quote(linkTarget)}");
        }
        if (linkTarget.Contains('\\'))
        {
            throw new RungvxException($"refuse symlink target with backslash {GoText.Quote(rel)} -> {GoText.Quote(linkTarget)}");
        }
        if (linkTarget.StartsWith('/') || HasWindowsDriveDesignator(linkTarget))
        {
            throw new RungvxException($"refuse absolute or drive-prefixed symlink target {GoText.Quote(rel)} -> {GoText.Quote(linkTarget)}");
        }
        int leadingUp = 0;
        bool seenNonUp = false;
        foreach (string seg in linkTarget.Split('/'))
        {
            switch (seg)
            {
                case "" or ".":
                    continue;
                case "..":
                    if (seenNonUp)
                    {
                        throw new RungvxException($"refuse symlink with non-leading '..' component: {GoText.Quote(rel)} -> {GoText.Quote(linkTarget)}");
                    }
                    leadingUp++;
                    break;
                default:
                    seenNonUp = true;
                    break;
            }
        }
        string parentDir = GoPath.Dir(rel);
        int depth = parentDir is not "." and not "" ? parentDir.Split('/').Length : 0;
        if (leadingUp > depth)
        {
            throw new RungvxException($"refuse symlink escaping destination root: {GoText.Quote(rel)} -> {GoText.Quote(linkTarget)}");
        }
    }

    internal static void ValidateRenameSingleSegment(string name)
    {
        if (name is "" or "." or ".." || name.IndexOfAny(['/', '\\', '\0']) >= 0 || HasWindowsDriveDesignator(name))
        {
            throw new RungvxException($"invalid destination filename {GoText.Quote(name)}");
        }
        ValidateHostFilename(name);
    }

    private static readonly HashSet<string> s_windowsReservedNames =
    [
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];

    internal static void ValidateHostFilename(string rel) => ValidateHostFilename(rel, HostGoos());

    internal static void ValidateHostFilename(string rel, string goos)
    {
        if (goos != "windows")
        {
            return;
        }
        foreach (string seg in rel.Split('/'))
        {
            if (seg.IndexOfAny(['<', '>', ':', '"', '|', '?', '*']) >= 0)
            {
                throw new RungvxException($"tar entry {GoText.Quote(rel)} contains a character forbidden on Windows (use '-' stdout tar for lossless export)");
            }
            string b = seg;
            int dot = b.IndexOf('.');
            if (dot >= 0)
            {
                b = b[..dot];
            }
            if (s_windowsReservedNames.Contains(b.ToUpperInvariant()))
            {
                throw new RungvxException($"tar entry {GoText.Quote(rel)} uses a Windows reserved device name (use '-' stdout tar for lossless export)");
            }
        }
    }

    /// <summary>sanitizeHostTarPath: the clean relative path, or skip; throws for unsafe names.</summary>
    internal static (string Rel, bool Skip) SanitizeHostTarPath(string raw, HostExtractOptions opts)
    {
        if (raw.Contains('\0'))
        {
            throw new RungvxException($"unsafe tar path {GoText.Quote(raw)} contains NUL");
        }
        string norm = raw.Replace('\\', '/');
        if (HasWindowsDriveDesignator(norm))
        {
            throw new RungvxException($"unsafe tar path {GoText.Quote(raw)} contains drive prefix");
        }
        foreach (string seg in norm.Split('/'))
        {
            if (seg == "..")
            {
                throw new RungvxException($"unsafe tar path {GoText.Quote(raw)} escapes destination");
            }
        }
        string p = GoPath.Clean(norm.StartsWith('/') ? norm[1..] : norm);
        if (p is "." or "")
        {
            return ("", true);
        }
        if (p == ".." || p.StartsWith("../", StringComparison.Ordinal))
        {
            throw new RungvxException($"unsafe tar path {GoText.Quote(raw)} escapes destination");
        }
        if (opts.RenameSingleTo.Length != 0)
        {
            return (opts.RenameSingleTo, false);
        }
        if (opts.StripTopDir)
        {
            int idx = p.IndexOf('/');
            if (idx < 0)
            {
                return ("", true);
            }
            p = p[(idx + 1)..];
            if (p is "" or ".")
            {
                return ("", true);
            }
        }
        return (p, false);
    }

    private static void MkdirAllInRoot(HostRoot root, string rel)
    {
        string cur = "";
        foreach (string part in rel.Split('/'))
        {
            if (part is "" or ".")
            {
                continue;
            }
            cur = cur.Length == 0 ? part : cur + "/" + part;
            try
            {
                root.Mkdir(cur, 0x1ED);
            }
            catch (IOException e)
            {
                if (HostErrors.HostErrorToLinuxErrno(e) != LinuxWire.EEXIST)
                {
                    throw new RungvxException($"mkdir {GoText.Quote(cur)}: {e.Message}", e);
                }
                HostStat fi;
                try
                {
                    fi = root.Lstat(cur);
                }
                catch (IOException se)
                {
                    throw new RungvxException($"stat {GoText.Quote(cur)}: {se.Message}", se);
                }
                if (fi.IsSymlink || !fi.IsDir)
                {
                    throw new RungvxException($"refuse traversing non-directory component {GoText.Quote(cur)}");
                }
            }
        }
    }

    /// <summary>extractTarToHostDir: unpacks a guest tar stream under destDir without leaving it.</summary>
    internal static void ExtractTarToHostDir(IoStream r, string destDir, HostExtractOptions opts)
    {
        if (opts.RenameSingleTo.Length != 0)
        {
            ValidateRenameSingleSegment(opts.RenameSingleTo);
        }
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(destDir);
            }
            else
            {
                Directory.CreateDirectory(destDir, (UnixFileMode)0x1ED);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RungvxException($"create destination directory {GoText.Quote(destDir)}: {e.Message}", e);
        }
        HostRoot root;
        try
        {
            root = HostRoot.Open(destDir);
        }
        catch (IOException e)
        {
            throw new RungvxException($"open destination root {GoText.Quote(destDir)}: {e.Message}", e);
        }
        using (root)
        {
            var tr = new Gvx.Oci.TarReader(new Gvx.Oci.StreamGoReader(r));
            int extracted = 0;
            while (true)
            {
                Gvx.Oci.TarHeader? th = tr.Next(out Exception? terr);
                if (th is null)
                {
                    if (ReferenceEquals(terr, Gvx.Oci.GoIO.EOF))
                    {
                        return;
                    }
                    throw new RungvxException("read tar entry: " + terr?.Message, terr);
                }
                var hdr = new TarEntryView(Encoding.UTF8.GetString(th.Name), Encoding.UTF8.GetString(th.Linkname), th.Typeflag, th.Mode, th.ModSec, th.ModNsec);
                (string rel, bool skip) = SanitizeHostTarPath(hdr.Name, opts);
                if (skip)
                {
                    continue;
                }
                if (opts.RenameSingleTo.Length != 0 && extracted >= 1)
                {
                    throw new RungvxException($"single-file copy received multiple tar entries (extra {GoText.Quote(hdr.Name)})");
                }
                ValidateHostFilename(rel);
                string parent = GoPath.Dir(rel);
                switch (hdr.Typeflag)
                {
                    case Gvx.Oci.TarHeader.TypeDir:
                        if (opts.RenameSingleTo.Length != 0)
                        {
                            throw new RungvxException($"single-file copy refuses directory tar entry {GoText.Quote(hdr.Name)}");
                        }
                        MkdirAllInRoot(root, rel);
                        extracted++;
                        break;
                    case Gvx.Oci.TarHeader.TypeReg or Gvx.Oci.TarHeader.TypeRegA:
                    {
                        if (parent is not "." and not "")
                        {
                            MkdirAllInRoot(root, parent);
                        }
                        bool isLink;
                        try
                        {
                            isLink = root.Lstat(rel).IsSymlink;
                        }
                        catch (IOException)
                        {
                            isLink = false;
                        }
                        if (isLink)
                        {
                            try
                            {
                                root.Remove(rel);
                            }
                            catch (IOException e)
                            {
                                throw new RungvxException($"replace symlink {GoText.Quote(rel)}: {e.Message}", e);
                            }
                        }
                        uint perm = (uint)hdr.Mode & 0x1FF;
                        if (perm == 0)
                        {
                            perm = 0x1A4;
                        }
                        FileStream f;
                        try
                        {
                            f = root.OpenTruncWrite(rel, perm);
                        }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                        {
                            throw new RungvxException($"create {GoText.Quote(rel)}: {e.Message}", e);
                        }
                        try
                        {
                            using (f)
                            {
                                byte[] buf = new byte[1 << 16];
                                while (true)
                                {
                                    int n = tr.Read(buf, out Exception? rerr);
                                    f.Write(buf, 0, n);
                                    if (rerr is not null)
                                    {
                                        if (ReferenceEquals(rerr, Gvx.Oci.GoIO.EOF))
                                        {
                                            break;
                                        }
                                        throw new RungvxException(rerr.Message, rerr);
                                    }
                                }
                            }
                        }
                        catch (Exception e) when (e is IOException or RungvxException)
                        {
                            throw new RungvxException($"write {GoText.Quote(rel)}: {e.Message}", e);
                        }
                        if (hdr.ModSec != 0 || hdr.ModNsec != 0)
                        {
                            try
                            {
                                root.Chtimes(rel, Gvx.Time.GoTime.Now().UnixNano(), (hdr.ModSec * 1_000_000_000) + hdr.ModNsec);
                            }
                            catch (IOException)
                            {
                            }
                        }
                        extracted++;
                        break;
                    }
                    case Gvx.Oci.TarHeader.TypeSymlink:
                        ValidateSafeSymlinkTarget(rel, hdr.Linkname);
                        if (parent is not "." and not "")
                        {
                            MkdirAllInRoot(root, parent);
                        }
                        try
                        {
                            root.Remove(rel);
                        }
                        catch (IOException)
                        {
                        }
                        try
                        {
                            root.Symlink(hdr.Linkname, rel);
                        }
                        catch (IOException e)
                        {
                            throw new RungvxException($"symlink {GoText.Quote(rel)}: {e.Message}", e);
                        }
                        extracted++;
                        break;
                    case Gvx.Oci.TarHeader.TypeLink:
                    {
                        if (opts.RenameSingleTo.Length != 0)
                        {
                            throw new RungvxException($"single-file copy refuses hard link tar entry {GoText.Quote(hdr.Name)}");
                        }
                        string linkRel;
                        bool linkSkip;
                        try
                        {
                            (linkRel, linkSkip) = SanitizeHostTarPath(hdr.Linkname, new HostExtractOptions(StripTopDir: opts.StripTopDir));
                        }
                        catch (RungvxException)
                        {
                            linkRel = "";
                            linkSkip = true;
                        }
                        if (linkSkip)
                        {
                            throw new RungvxException($"invalid hard link target {GoText.Quote(hdr.Linkname)}");
                        }
                        VerifyExistingAncestorsInRoot(root, GoPath.Dir(linkRel));
                        HostStat linkFi;
                        try
                        {
                            linkFi = root.Lstat(linkRel);
                        }
                        catch (IOException e)
                        {
                            throw new RungvxException($"hardlink target {GoText.Quote(linkRel)}: {e.Message}", e);
                        }
                        if (!linkFi.IsRegular)
                        {
                            throw new RungvxException($"refuse hardlink to non-regular target {GoText.Quote(linkRel)}");
                        }
                        if (parent is not "." and not "")
                        {
                            MkdirAllInRoot(root, parent);
                        }
                        try
                        {
                            root.Remove(rel);
                        }
                        catch (IOException)
                        {
                        }
                        try
                        {
                            root.Link(linkRel, rel);
                        }
                        catch (IOException e)
                        {
                            throw new RungvxException($"hardlink {GoText.Quote(rel)} -> {GoText.Quote(linkRel)}: {e.Message}", e);
                        }
                        extracted++;
                        break;
                    }
                }
            }
        }
    }

    private sealed record TarEntryView(string Name, string Linkname, byte Typeflag, long Mode, long ModSec, long ModNsec);

    private static int ExportSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        const string cmdName = "export";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var outPath = new StringValue();
        fs.StringVar(outPath, "o", "-", "Output tar file path (default '-' stdout)");
        fs.StringVar(outPath, "output", "-", "Output tar file path (default '-' stdout)");
        BoolValue upperOnly = fs.Bool("upper-only", false, "Export only modified files from the root overlay upper layer");
        var compress = new BoolValue();
        fs.BoolVar(compress, "z", false, "Compress transfer frames with zstd");
        fs.BoolVar(compress, "compress", false, "Compress transfer frames with zstd");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        string guestPath = "/";
        if (fs.NArg() == 1)
        {
            guestPath = fs.Arg(0);
        }
        else if (fs.NArg() > 1)
        {
            return ControlUsageError(streams.Stderr, cmdName, "at most one GUEST_PATH argument");
        }
        return WithClient(ctx, target, streams.Stderr, cmdName, client =>
        {
            ControlStream stream = client.OpenStream(ctx, Method.FSExport, new FSExportRequest { Path = guestPath, UpperOnly = upperOnly.Value, Compress = compress.Value });
            try
            {
                stream.WaitResponse(ctx, null);
                IoStream dst = streams.Stdout;
                FileStream? outFile = null;
                if (outPath.Value is not "" and not "-")
                {
                    try
                    {
                        outFile = new FileStream(outPath.Value, FileMode.Create, FileAccess.Write);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        return ControlFail(streams.Stderr, cmdName, Gvx.Oci.OciErrors.PathError("open", outPath.Value, e));
                    }
                    dst = outFile;
                }
                using (outFile)
                {
                    stream.ChannelReader(ctx, Channel.Generic).CopyTo(dst);
                }
                return 0;
            }
            finally
            {
                stream.Close();
            }
        });
    }

    // ------------------------------------------------------- checkpoint.go

    private sealed record CheckpointArgs(ControlTargetFlags Target, string ControlSocket, string CheckpointDir, string Output, bool LeaveRunning, bool Compress, bool Force);

    private static Command CheckpointCommand() => new(
        "checkpoint",
        ["snapshot"],
        "Checkpoint a running sandbox over its control socket (alias: snapshot).",
        ["rungvx checkpoint -S <socket>|-n <name> [-checkpoint-dir=<dir>|-o <dir|file.tar|->] [-leave-running] [-z] [--force]"],
        (ctx, args, s) => CheckpointSubcommand(ctx, args, s.Stdout, s.Stderr));

    private static CheckpointArgs? ParseCheckpointArgs(string[] args, IoStream stderr, out int exitCode)
    {
        var fs = new FlagSet("rungvx checkpoint", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextOut(stderr));
        CheckpointArgs? UsageError(string msg, out int code)
        {
            Fprintf(stderr, "rungvx checkpoint: " + msg + "\n");
            code = 2;
            return null;
        }
        ControlTargetFlags target = AddControlFlags(fs, 0);
        StringValue checkpointDir = fs.String("checkpoint-dir", "", "Checkpoint bundle directory (validated against pre-opened -checkpoint-dir)");
        var output = new StringValue();
        fs.StringVar(output, "o", "", "Stream checkpoint bundle to host directory, .tar archive, or '-' stdout");
        fs.StringVar(output, "output", "", "Stream checkpoint bundle to host directory, .tar archive, or '-' stdout");
        BoolValue leaveRunning = fs.Bool("leave-running", false, "Keep the sandbox running after the checkpoint completes");
        var compress = new BoolValue();
        fs.BoolVar(compress, "z", false, "Compress streamed checkpoint frames with zstd");
        fs.BoolVar(compress, "compress", false, "Compress streamed checkpoint frames with zstd");
        BoolValue force = fs.Bool("force", false, "Force checkpoint even while exec sessions are active");
        Exception? perr = fs.Parse(NormalizeCommandArgs(fs, args));
        if (perr is not null)
        {
            exitCode = ReferenceEquals(perr, Gvx.Runsc.Flag.ErrHelp) ? 0 : 2;
            return null;
        }
        if (fs.NArg() > 0)
        {
            return UsageError("unexpected positional arguments: " + string.Join(" ", fs.Args()), out exitCode);
        }
        string sock;
        try
        {
            sock = target.ResolveEndpoint("");
        }
        catch (Exception e) when (IsCliError(e))
        {
            return UsageError(e.Message, out exitCode);
        }
        string ckptDir = GoText.TrimSpace(checkpointDir.Value);
        string outSpec = GoText.TrimSpace(output.Value);
        if (ckptDir.Length != 0 && outSpec.Length != 0)
        {
            return UsageError("-checkpoint-dir and -o/--output are mutually exclusive", out exitCode);
        }
        if (compress.Value && outSpec.Length == 0)
        {
            return UsageError("-z/--compress requires -o/--output", out exitCode);
        }
        exitCode = 0;
        return new CheckpointArgs(target, sock, ckptDir, outSpec, leaveRunning.Value, compress.Value, force.Value);
    }

    private static bool IsV2HandshakeWireError(Exception? err)
    {
        if (err is null)
        {
            return false;
        }
        string msg = err.Message;
        return msg.Contains("write control hello", StringComparison.Ordinal) ||
            msg.Contains("read control hello response", StringComparison.Ordinal) ||
            msg.Contains("unexpected control hello frame", StringComparison.Ordinal) ||
            msg.Contains("decode control hello response", StringComparison.Ordinal);
    }

    private static int CheckpointSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        CheckpointArgs? ca = ParseCheckpointArgs(args, stderr, out int exitCode);
        if (ca is null)
        {
            return exitCode;
        }
        if (ca.Output.Length != 0)
        {
            return CheckpointStreamCLI(ctx, ca, stdout, stderr);
        }
        string reqDir = ca.CheckpointDir;
        if (reqDir.Length != 0)
        {
            try
            {
                reqDir = Path.GetFullPath(reqDir);
            }
            catch (Exception e) when (e is ArgumentException or IOException)
            {
            }
        }
        ControlClient client;
        try
        {
            client = ca.Target.Dial(ctx, "");
        }
        catch (Exception e) when (IsCliError(e))
        {
            if (IsProtoError(e) || ca.Force || !IsV2HandshakeWireError(e))
            {
                return ControlFail(stderr, "checkpoint", e);
            }
            return CheckpointLegacyV1(ctx, ca, reqDir, stderr);
        }
        try
        {
            Call(ca.Target, ctx, client, Method.Checkpoint, new CheckpointRequest { Dir = reqDir, LeaveRunning = ca.LeaveRunning, Force = ca.Force }, null);
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, "checkpoint", e);
        }
        finally
        {
            client.Close();
        }
    }

    private static int CheckpointStreamCLI(CancellationToken ctx, CheckpointArgs ca, IoStream stdout, IoStream stderr)
    {
        return WithClient(ctx, ca.Target, stderr, "checkpoint", client =>
        {
            using CancellationTokenSource cts = ca.Target.CallContext(ctx);
            ControlStream stream = client.OpenStream(cts.Token, Method.CheckpointStream, new CheckpointStreamRequest { LeaveRunning = ca.LeaveRunning, Force = ca.Force, Compress = ca.Compress });
            try
            {
                stream.WaitResponse(cts.Token, new CheckpointStreamResponse());
                IoStream tarReader = stream.ChannelReader(cts.Token, Channel.Generic);
                if (ca.Output == "-")
                {
                    tarReader.CopyTo(stdout);
                    return 0;
                }
                if (ca.Output.EndsWith(".tar", StringComparison.OrdinalIgnoreCase))
                {
                    var fso = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
                    if (!OperatingSystem.IsWindows())
                    {
                        fso.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                    }
                    FileStream f;
                    try
                    {
                        f = new FileStream(ca.Output, fso);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        return ControlFail(stderr, "checkpoint", Gvx.Oci.OciErrors.PathError("open", ca.Output, e));
                    }
                    using (f)
                    {
                        tarReader.CopyTo(f);
                    }
                    return 0;
                }
                ExtractTarToHostDir(tarReader, ca.Output, new HostExtractOptions());
                return 0;
            }
            finally
            {
                stream.Close();
            }
        });
    }

    private static int CheckpointLegacyV1(CancellationToken ctx, CheckpointArgs ca, string reqDir, IoStream stderr)
    {
        using CancellationTokenSource cts = ca.Target.CallContext(ctx);
        string network, address, token;
        try
        {
            (network, address) = Endpoint.ParseEndpoint(ca.ControlSocket);
            token = ca.Target.ResolveToken();
            if (token.Length == 0)
            {
                token = Endpoint.ReadToken(network, address, GoText.TrimSpace(ca.Target.TokenFile.Value));
            }
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, "checkpoint", e);
        }
        NetConn conn;
        try
        {
            conn = Endpoint.DialSocket(network, address, cts.Token);
        }
        catch (Exception e) when (IsCliError(e))
        {
            Fprintf(stderr, $"rungvx checkpoint: connect control socket: {e.Message}\n");
            return 1;
        }
        using CancellationTokenRegistration reg = cts.Token.Register(() => conn.Close());
        try
        {
            byte[] req = ControlJson.Marshal(new LegacyCheckpointRequest { Dir = reqDir, LeaveRunning = ca.LeaveRunning, Token = token });
            try
            {
                conn.Write([.. req, (byte)'\n']);
            }
            catch (Exception e) when (IsCliError(e) || e is SocketException)
            {
                Fprintf(stderr, $"rungvx checkpoint: send request: {e.Message}\n");
                return 1;
            }
            var resp = new LegacyCheckpointResponse();
            try
            {
                byte[] line = ReadJsonValue(conn);
                string? jerr = ControlJson.Unmarshal(line, resp);
                if (jerr is not null)
                {
                    throw new RungvxException(jerr);
                }
            }
            catch (Exception e) when (IsCliError(e) || e is SocketException)
            {
                Fprintf(stderr, $"rungvx checkpoint: read response: {e.Message}\n");
                return 1;
            }
            if (!resp.OK)
            {
                Fprintf(stderr, $"rungvx checkpoint: {(resp.Error.Length == 0 ? "checkpoint failed" : resp.Error)}\n");
                return 1;
            }
            return 0;
        }
        finally
        {
            conn.Close();
        }
    }

    // json.Decoder reads one value; the v1 server answers with one line.
    private static byte[] ReadJsonValue(IoStream r)
    {
        var buf = new List<byte>();
        Span<byte> b = stackalloc byte[1];
        while (r.Read(b) == 1)
        {
            if (b[0] == '\n' && buf.Count > 0)
            {
                break;
            }
            buf.Add(b[0]);
        }
        if (buf.Count == 0)
        {
            throw new RungvxException("EOF");
        }
        return [.. buf];
    }

    // ---------------------------------------------------------- restore.go

    private sealed record RestoreConfig(string Dir, SdkConfig Cfg, bool AutoPlatform, string ControlSocket, string ControlTokenFile);

    private static Command RestoreCommand() => new(
        "restore",
        ["resume"],
        "Restore and run a sandbox from a checkpoint bundle directory (alias: resume).",
        ["rungvx restore -checkpoint-dir=<dir> [flags]"],
        (ctx, args, s) => RestoreSubcommandWithPlugins(ctx, args, s.Stdin, s.Stdout, s.Stderr, s.Plugins));

    private static RestoreConfig? ParseRestoreArgsWithPlugins(string[] args, IoStream? stdin, IoStream stdout, IoStream stderr, List<ICLIPlugin> plugins, out int exitCode)
    {
        var fs = new FlagSet("rungvx restore", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextOut(stderr));
        RestoreConfig? UsageError(string msg, out int code)
        {
            Fprintf(stderr, "rungvx restore: " + msg + "\n");
            code = 2;
            return null;
        }
        SandboxFlagValues flags = RegisterSandboxFlags(fs, new FlagDefaults());
        var serveFlags = new ListFlag();
        var attachBindFlags = new ListFlag();
        fs.Var(serveFlags, "serve", "Reattach a checkpointed rpcfs proxy mount: HOST_PATH:GUEST_PATH[:ro|rw]");
        fs.Var(attachBindFlags, "attach-bind", "Reattach a checkpointed host bind mount: HOST_PATH:GUEST_PATH[:ro|rw]");
        foreach (ICLIPlugin p in plugins)
        {
            p.RegisterFlags(fs);
        }
        Exception? perr = fs.Parse(NormalizeCommandArgs(fs, args));
        if (perr is not null)
        {
            exitCode = ReferenceEquals(perr, Gvx.Runsc.Flag.ErrHelp) ? 0 : 2;
            return null;
        }
        if (flags.Detach.Value)
        {
            return UsageError("-d is not supported: rungvx runs in the foreground and keeps no container after the guest exits", out exitCode);
        }
        if (fs.NArg() > 0)
        {
            return UsageError("unexpected positional arguments: " + string.Join(" ", fs.Args()), out exitCode);
        }
        string dir = GoText.TrimSpace(flags.CheckpointDir.Value);
        if (dir.Length == 0)
        {
            return UsageError("specify -checkpoint-dir=<path>", out exitCode);
        }
        SdkConfig cfg;
        bool autoPlatform;
        try
        {
            (cfg, autoPlatform) = BuildBaseConfig(flags, fs, stdin, stdout, stderr, true);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return UsageError(e.Message, out exitCode);
        }
        foreach (string spec in attachBindFlags.Items)
        {
            try
            {
                ServeMount sm = GvxSdk.ParseServeMount(spec);
                (cfg.Mounts ??= []).Add(new Mount { Kind = MountKind.Bind, HostPath = sm.HostPath, GuestPath = sm.GuestPath, ReadOnly = sm.ReadOnly });
            }
            catch (GvxException)
            {
                return UsageError($"--attach-bind: invalid bind mount {GoText.Quote(spec)} (want HOST_PATH:GUEST_PATH[:ro|rw])", out exitCode);
            }
        }
        foreach (string spec in serveFlags.Items)
        {
            try
            {
                (cfg.ServeMounts ??= []).Add(GvxSdk.ParseServeMount(spec));
            }
            catch (GvxException e)
            {
                return UsageError("--serve: " + e.Message, out exitCode);
            }
        }
        foreach (ICLIPlugin p in plugins)
        {
            try
            {
                p.ApplyConfig(cfg);
            }
            catch (Exception e) when (IsCliError(e))
            {
                return UsageError(e.Message, out exitCode);
            }
        }
        string ctrlSock;
        try
        {
            ctrlSock = ResolveControlSocket(flags);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return UsageError(e.Message, out exitCode);
        }
        if (ctrlSock.Length == 0)
        {
            cfg.CheckpointDir = "";
        }
        exitCode = 0;
        return new RestoreConfig(dir, cfg, autoPlatform, ctrlSock, GoText.TrimSpace(flags.ControlTokenFile.Value));
    }

    private static int RestoreSubcommandWithPlugins(CancellationToken ctx, string[] args, IoStream? stdin, IoStream stdout, IoStream stderr, List<ICLIPlugin> plugins)
    {
        RestoreConfig? rc = ParseRestoreArgsWithPlugins(args, stdin, stdout, stderr, plugins, out int exitCode);
        if (rc is null)
        {
            return exitCode;
        }
        Endpoint? ctrlEp = BindControlSocket(rc.Cfg, rc.ControlSocket, rc.ControlTokenFile, "rungvx restore", stderr, out bool ok);
        if (!ok)
        {
            return 1;
        }
        Sandbox? sb = null;
        Action? stopHelper = null;
        try
        {
            if (rc.Cfg.UnixForwards is { Count: > 0 } && !rc.Cfg.DisableHostLockdown)
            {
                try
                {
                    stopHelper = StartBootUnixForwardHelper(ctx, rc.Cfg.UnixForwards);
                }
                catch (Exception e) when (IsCliError(e) || e is System.ComponentModel.Win32Exception)
                {
                    rc.Cfg.ControlListener?.Close();
                    Fprintf(stderr, $"rungvx restore: {e.Message}\n");
                    return 1;
                }
            }
            try
            {
                sb = Sandbox.Restore(ctx, rc.Cfg, new RestoreOptions { Dir = rc.Dir });
            }
            catch (Exception e) when (IsCliError(e))
            {
                rc.Cfg.ControlListener?.Close();
                Fprintf(stderr, $"rungvx restore: {e.Message}\n");
                return GvxErrors.Is(e, GvxErrors.ErrInvalidConfig) ? 2 : 1;
            }
            try
            {
                IoStream errOut = rc.Cfg.Stderr ?? stderr;
                return ExecuteSandboxWithControl(ctx, sb, rc.Cfg, rc.AutoPlatform, "rungvx restore", errOut);
            }
            finally
            {
                sb.Close();
            }
        }
        finally
        {
            stopHelper?.Invoke();
            if (ctrlEp is not null && (sb is null || !sb.LockdownStatus().Applied))
            {
                ctrlEp.Cleanup();
            }
        }
    }
}
