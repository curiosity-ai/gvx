// Port of pkg/rungvx/mount_cmd.go: runtime mounts of a running sandbox and
// the host side of rpcfs proxy mounts (mount serve).

using System.Text;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Sdk;
using ControlStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;

namespace Gvx.Rungvx;

/// <summary>rpcfsServeConfig.</summary>
internal sealed record RpcfsServeConfig(HostRoot Root, bool SingleFile, string LeafName, bool ReadOnly, long MaxReadBytes, int MaxEventBytes, RpcfsHostWatcher? Watcher);

public static partial class Rungvx
{
    private const string MountUsage = "rungvx mount <ls|add|remount|rm|serve> -S <socket>|-n <name> [flags] [args...]";

    private static Command MountCommand() => new(
        "mount",
        [],
        "Manage runtime mounts of a running sandbox (ls, add, remount, rm, serve).",
        [MountUsage],
        MountGroupSubcommand);

    private static int MountGroupSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Fprintf(args.Length == 0 ? streams.Stderr : streams.Stdout, "Usage: " + MountUsage + "\n");
            return args.Length == 0 ? 2 : 0;
        }
        string[] rest = args[1..];
        return args[0] switch
        {
            "ls" or "list" => MountListSubcommand(ctx, rest, streams.Stdout, streams.Stderr),
            "add" => MountAddSubcommand(ctx, rest, streams.Stdout, streams.Stderr),
            "remount" => MountRemountSubcommand(ctx, rest, streams.Stdout, streams.Stderr),
            "rm" or "remove" => MountRemoveSubcommand(ctx, rest, streams.Stdout, streams.Stderr),
            "serve" => MountServeSubcommand(ctx, rest, streams.Stdout, streams.Stderr),
            _ => ControlUsageError(streams.Stderr, "mount", $"unknown subcommand {GoText.Quote(args[0])} (want ls, add, remount, rm, or serve)"),
        };
    }

    private static int MountListSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "mount ls";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        var quiet = new BoolValue();
        var format = new StringValue();
        foreach (string n in (string[])["q", "quiet"])
        {
            fs.BoolVar(quiet, n, false, "Print only mount target paths");
        }
        foreach (string n in (string[])["f", "format"])
        {
            fs.StringVar(format, n, "", "Format output using table (default), json, or a Go template");
        }
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var resp = new MountListResponse();
            Call(target, ctx, client, Method.MountList, null, resp);
            List<MountInfo> mounts = resp.Mounts ?? [];
            if (quiet.Value)
            {
                foreach (MountInfo m in mounts)
                {
                    Fprintln(stdout, m.Target);
                }
                return 0;
            }
            string? usageErr = RenderListFormat(stdout, format.Value, mounts, w =>
            {
                var tw = new Gvx.Sentry.Control.Controlapi.TabWriter(10, 2, (byte)' ');
                tw.Write("TARGET\tTYPE\tMODE\tSOURCE\n");
                foreach (MountInfo m in mounts)
                {
                    tw.Write($"{m.Target}\t{m.Type}\t{(m.ReadOnly ? "ro" : "rw")}\t{m.Source}\n");
                }
                Fprintf(w, tw.Flush());
            });
            if (usageErr is not null)
            {
                return ControlUsageError(stderr, cmdName, usageErr);
            }
            return 0;
        });
    }

    private static int MountAddSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "mount add";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        StringValue mountType = fs.String("type", "", "Mount type: tmpfs, volume, or bind");
        var src = new StringValue();
        var dst = new StringValue();
        var readOnly = new BoolValue();
        var sizeStr = new StringValue();
        foreach (string n in (string[])["src", "source"])
        {
            fs.StringVar(src, n, "", "Source host directory, named volume, or .ext4 image path");
        }
        foreach (string n in (string[])["dst", "target"])
        {
            fs.StringVar(dst, n, "", "Guest mount destination path");
        }
        foreach (string n in (string[])["ro", "readonly"])
        {
            fs.BoolVar(readOnly, n, false, "Mount read-only");
        }
        foreach (string n in (string[])["size", "tmpfs-size"])
        {
            fs.StringVar(sizeStr, n, "", "Maximum tmpfs size (e.g. 64m)");
        }
        StringValue cacheDir = fs.String("cache-dir", "", "Override cache parent directory (uses DIR/volumes; otherwise GVX_VOLUME_DIR or platform data dir)");
        StringValue volumeDir = fs.String("volume-dir", "", VolumeDirFlagUsage);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        string kind = GoText.TrimSpace(mountType.Value).ToLowerInvariant();
        string dstPath = GoText.TrimSpace(dst.Value);
        string srcPath = GoText.TrimSpace(src.Value);
        if (kind.Length == 0 || dstPath.Length == 0)
        {
            return ControlUsageError(stderr, cmdName, "specify --type=<tmpfs|volume|bind> and --dst=<guest-path>");
        }
        var req = new MountAddRequest { Type = kind, Source = srcPath, Target = dstPath, ReadOnly = readOnly.Value };
        if (GoText.TrimSpace(sizeStr.Value).Length != 0)
        {
            try
            {
                req.TmpfsSizeBytes = GvxSdk.ParseTmpfs("/x:size=" + GoText.TrimSpace(sizeStr.Value)).TmpfsSizeBytes;
            }
            catch (GvxException e)
            {
                return ControlUsageError(stderr, cmdName, "--size: " + e.Message);
            }
        }
        ControlClient client;
        try
        {
            client = target.Dial(ctx, "");
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, cmdName, e);
        }
        SafeHandleBox? attach = null;
        try
        {
            int[] sendFDs = [];
            switch (kind)
            {
                case "volume":
                {
                    if (srcPath.Length == 0)
                    {
                        return ControlUsageError(stderr, cmdName, "--type=volume requires --src=<volume-name-or-.ext4-path>");
                    }
                    if (OperatingSystem.IsWindows())
                    {
                        return ControlFail(stderr, cmdName, ProtoException.New(ErrorCode.Unsupported, "volume FD attach via SCM_RIGHTS is unsupported on Windows; use `rungvx mount serve` instead"));
                    }
                    string volPath = srcPath;
                    if (srcPath.IndexOfAny(['/', '\\']) < 0 && !srcPath.ToLowerInvariant().EndsWith(".ext4", StringComparison.Ordinal))
                    {
                        string volDir;
                        try
                        {
                            volDir = new VolumeStore(cacheDir.Value, volumeDir.Value).Dir();
                        }
                        catch (Exception e) when (IsCliError(e))
                        {
                            return ControlFail(stderr, cmdName, e);
                        }
                        volPath = GoPath.Join(volDir, srcPath + ".ext4");
                    }
                    UnixHostAbi abi = UnixHostAbi.Host;
                    int fd = Gvx.Interop.Posix.Openat(abi.AtFdcwd, Encoding.UTF8.GetBytes(volPath + "\0"), (readOnly.Value ? abi.ORdonly : abi.ORdwr) | abi.OCloexec, 0);
                    if (fd < 0)
                    {
                        return ControlFail(stderr, cmdName, new RungvxException($"open volume {GoText.Quote(volPath)}: {new GoPathError("open", volPath, Gvx.Host.HostErrno.FromResult(fd)).Message}"));
                    }
                    attach = new SafeHandleBox(fd);
                    sendFDs = [fd];
                    break;
                }
                case "bind":
                    if (srcPath.Length == 0)
                    {
                        return ControlUsageError(stderr, cmdName, "--type=bind requires --src=<host-path>");
                    }
                    if (!OperatingSystem.IsWindows() && client.Network == "unix" && client.HasCapability(Cap.MountBindAttach))
                    {
                        (int dirFd, string leafName, string realPath) = OpenBindAttachFD(srcPath);
                        attach = new SafeHandleBox(dirFd);
                        req.Source = realPath;
                        req.SingleFileName = leafName;
                        req.SandboxToken = Gvx.Hostlockdown.Hostlockdown.IssueFileExtension(realPath, readOnly.Value);
                        sendFDs = [dirFd];
                    }
                    break;
            }
            var info = new MountInfo();
            using (CancellationTokenSource cts = target.CallContext(ctx))
            {
                client.Call(cts.Token, Method.MountAdd, req, info, sendFDs);
            }
            Fprintf(stdout, $"mounted {info.Target} ({info.Type}, {(info.ReadOnly ? "ro" : "rw")})\n");
            return 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, cmdName, e);
        }
        finally
        {
            attach?.Dispose();
            client.Close();
        }
    }

    private sealed class SafeHandleBox(int fd) : IDisposable
    {
        public void Dispose() => Gvx.Interop.Posix.Close(fd);
    }

    /// <summary>openBindAttachFD: a pinned directory descriptor, the single-file leaf name, and the resolved path.</summary>
    private static (int DirFd, string LeafName, string RealPath) OpenBindAttachFD(string hostPath)
    {
        string abs = Path.GetFullPath(hostPath);
        string realPath;
        try
        {
            realPath = EvalSymlinks(abs);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new RungvxException($"resolve bind source {GoText.Quote(abs)}: {e.Message}", e);
        }
        if (GoPath.Dir(realPath) == realPath)
        {
            throw new RungvxException($"refusing to bind-mount filesystem root {GoText.Quote(realPath)}");
        }
        string pinDir = realPath;
        string leafName = "";
        if (File.Exists(realPath))
        {
            pinDir = GoPath.Dir(realPath);
            leafName = GoPath.Base(realPath);
            try
            {
                var names = Directory.EnumerateFileSystemEntries(pinDir).Select(Path.GetFileName).ToList();
                names.Sort(string.CompareOrdinal);
                string fold = "";
                foreach (string? n in names)
                {
                    if (n == leafName)
                    {
                        fold = n;
                        break;
                    }
                    if (fold.Length == 0 && GoText.EqualFold(n!, leafName))
                    {
                        fold = n!;
                    }
                }
                if (fold.Length != 0)
                {
                    leafName = fold;
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
            realPath = GoPath.Join(pinDir, leafName);
        }
        else if (!Directory.Exists(realPath))
        {
            throw new RungvxException($"bind source {GoText.Quote(realPath)} must be a directory or regular file");
        }
        UnixHostAbi abi = UnixHostAbi.Host;
        int fd = Gvx.Interop.Posix.Openat(abi.AtFdcwd, Encoding.UTF8.GetBytes(pinDir + "\0"), abi.ORdonly | abi.ODirectory | abi.OCloexec, 0);
        if (fd < 0)
        {
            throw new RungvxException($"open bind root {GoText.Quote(pinDir)}: {new GoPathError("openat", pinDir, Gvx.Host.HostErrno.FromResult(fd)).Message}");
        }
        return (fd, leafName, realPath);
    }

    /// <summary>filepath.EvalSymlinks of an absolute path.</summary>
    private static string EvalSymlinks(string abs)
    {
        FileSystemInfo fi = Directory.Exists(abs) ? new DirectoryInfo(abs) : new FileInfo(abs);
        if (!fi.Exists)
        {
            throw new FileNotFoundException($"lstat {abs}: no such file or directory");
        }
        string? dir = Path.GetDirectoryName(abs);
        string resolvedDir = dir is null ? abs : EvalDir(dir);
        string joined = dir is null ? abs : Path.Join(resolvedDir, Path.GetFileName(abs));
        FileSystemInfo? t = new FileInfo(joined).LinkTarget is not null ? new FileInfo(joined).ResolveLinkTarget(true) : null;
        return t is null ? joined : EvalSymlinks(t.FullName);
    }

    private static string EvalDir(string dir)
    {
        string? parent = Path.GetDirectoryName(dir);
        if (parent is null)
        {
            return dir;
        }
        string joined = Path.Join(EvalDir(parent), Path.GetFileName(dir));
        var di = new DirectoryInfo(joined);
        return di.LinkTarget is not null && di.ResolveLinkTarget(true) is { } t ? EvalDir(t.FullName) : joined;
    }

    private static int MountRemountSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "mount remount";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        var ro = new BoolValue();
        foreach (string n in (string[])["ro", "readonly"])
        {
            fs.BoolVar(ro, n, false, "Remount read-only");
        }
        BoolValue rw = fs.Bool("rw", false, "Remount read-write");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (ro.Value == rw.Value)
        {
            return ControlUsageError(stderr, cmdName, "specify exactly one of --ro or --rw");
        }
        if (fs.NArg() != 1)
        {
            return ControlUsageError(stderr, cmdName, "specify exactly one TARGET mount path");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var info = new MountInfo();
            Call(target, ctx, client, Method.MountRemount, new MountRemountRequest { Target = fs.Arg(0), ReadOnly = ro.Value }, info);
            Fprintf(stdout, $"remounted {info.Target} ({(info.ReadOnly ? "ro" : "rw")})\n");
            return 0;
        });
    }

    private static int MountRemoveSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "mount rm";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        var detach = new BoolValue();
        foreach (string n in (string[])["l", "detach"])
        {
            fs.BoolVar(detach, n, false, "Lazy unmount (MNT_DETACH)");
        }
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ControlUsageError(stderr, cmdName, "specify at least one TARGET mount path");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            using CancellationTokenSource cts = target.CallContext(ctx);
            foreach (string dst in fs.Args())
            {
                client.Call(cts.Token, Method.MountRemove, new MountRemoveRequest { Target = dst, Detach = detach.Value }, null);
                Fprintf(stdout, $"unmounted {dst}\n");
            }
            return 0;
        });
    }

    /// <summary>parseServeMountSpec.</summary>
    internal static (string HostDir, string GuestTarget) ParseServeMountSpec(string raw)
    {
        string s = GoText.TrimSpace(raw);
        if (s.Length == 0)
        {
            throw new RungvxException("empty mount specification (want HOST_PATH:GUEST_PATH)");
        }
        int searchStart = HasWindowsDrivePrefix(s) ? 2 : 0;
        int idx = s.IndexOf(':', searchStart);
        if (idx < 0)
        {
            throw new RungvxException($"invalid mount spec {GoText.Quote(raw)} (want HOST_PATH:GUEST_PATH)");
        }
        string hostDir = GoText.TrimSpace(s[..idx]);
        string guest = GoText.TrimSpace(s[(idx + 1)..]);
        if (hostDir.Length == 0 || guest.Length == 0)
        {
            throw new RungvxException($"invalid mount spec {GoText.Quote(raw)} (want HOST_PATH:GUEST_PATH)");
        }
        return (hostDir, guest);
    }

    /// <summary>openRPCFSServeRoot.</summary>
    internal static (HostRoot Root, bool SingleFile, string LeafName) OpenRPCFSServeRoot(string absHost)
    {
        bool isDir = Directory.Exists(absHost);
        if (!isDir && !File.Exists(absHost))
        {
            throw new RungvxException($"open host path {GoText.Quote(absHost)}: stat {absHost}: no such file or directory");
        }
        if (isDir)
        {
            try
            {
                return (HostRoot.Open(absHost), false, "");
            }
            catch (IOException e)
            {
                throw new RungvxException($"open host directory {GoText.Quote(absHost)}: {e.Message}", e);
            }
        }
        string resolved = EvalSymlinks(absHost);
        string parentDir = OperatingSystem.IsWindows() ? GoPathWindows.Dir(resolved) : GoPath.Dir(resolved);
        string leaf = OperatingSystem.IsWindows() ? WinBase(resolved) : GoPath.Base(resolved);
        try
        {
            return (HostRoot.Open(parentDir), true, leaf);
        }
        catch (IOException e)
        {
            throw new RungvxException($"open host parent directory {GoText.Quote(parentDir)}: {e.Message}", e);
        }
    }

    private static void SendRPCFSResponse(CancellationToken ctx, ControlStream stream, RPCFSResponse resp)
    {
        try
        {
            stream.SendEvent(ctx, "rpcfs.resp", resp);
        }
        catch (Exception e) when (ControlErrors.Is(e, ControlErrors.FrameTooLarge))
        {
            stream.SendEvent(ctx, "rpcfs.resp", new RPCFSResponse { ID = resp.ID, Errno = LinuxWire.EIO, Error = "response exceeds max_frame_bytes" });
        }
    }

    private static int MountServeSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "mount serve";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var readOnly = new BoolValue();
        foreach (string n in (string[])["ro", "readonly"])
        {
            fs.BoolVar(readOnly, n, false, "Serve the host path read-only");
        }
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() != 1)
        {
            return ControlUsageError(stderr, cmdName, "specify HOST_PATH:GUEST_PATH");
        }
        string hostPath, guestTarget;
        try
        {
            (hostPath, guestTarget) = ParseServeMountSpec(fs.Arg(0));
        }
        catch (RungvxException e)
        {
            return ControlUsageError(stderr, cmdName, e.Message);
        }
        string absHost = Path.GetFullPath(hostPath);
        HostRoot root;
        bool singleFile;
        string leafName;
        try
        {
            (root, singleFile, leafName) = OpenRPCFSServeRoot(absHost);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, cmdName, e);
        }
        using (root)
        {
            return WithClient(ctx, target, stderr, cmdName, client =>
            {
                ControlStream stream = client.OpenStream(ctx, Method.MountServe, new MountServeRequest
                {
                    Target = guestTarget,
                    ReadOnly = readOnly.Value,
                    Label = absHost,
                    SingleFile = singleFile,
                });
                try
                {
                    return ServeRPCFS(ctx, client, stream, root, singleFile, leafName, readOnly.Value, absHost, stdout, stderr);
                }
                finally
                {
                    stream.Close();
                }
            });
        }
    }

    private static int ServeRPCFS(CancellationToken ctx, ControlClient client, ControlStream stream, HostRoot root, bool singleFile, string leafName, bool readOnly, string absHost, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "mount serve";
        var resp = new MountServeResponse();
        stream.WaitResponse(ctx, resp);
        Fprintf(stdout, $"Serving {absHost} at {resp.Target} ({(readOnly ? "ro" : "rw")})\n");
        int maxFrameBytes = client.MaxFrameBytes;
        if (maxFrameBytes <= 0)
        {
            maxFrameBytes = ControlProtocol.DefaultMaxFrameBytes;
        }
        int overhead = Math.Min(4096, maxFrameBytes / 4);
        long maxReadBytes = Math.Max(512, (maxFrameBytes - overhead) * 3 / 4);
        int maxEventBytes = Math.Max(512, maxFrameBytes - overhead);
        using var serveCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
        CancellationToken serveCtx = serveCts.Token;
        using var watcher = new RpcfsHostWatcher(root, singleFile, leafName, RpcfsHostWatcher.DefaultInterval, RpcfsHostWatcher.DefaultMaxWatches, ev =>
        {
            try
            {
                stream.SendEvent(serveCtx, "rpcfs.notify", ev);
            }
            catch (Exception e) when (IsCliError(e))
            {
            }
        });
        var cfg = new RpcfsServeConfig(root, singleFile, leafName, readOnly, maxReadBytes, maxEventBytes, watcher);
        int workerLimit = Math.Min(Math.Max(Environment.ProcessorCount, 4), 16);
        using var sem = new SemaphoreSlim(workerLimit, workerLimit);
        var sendLock = new object();
        Exception? sendErr = null;
        var pending = new CountdownEvent(1);
        Exception? recvErr = null;
        while (true)
        {
            EventEnvelope? ev;
            try
            {
                ev = stream.RecvEvent(serveCtx);
            }
            catch (Exception e) when (IsCliError(e) || e is OperationCanceledException)
            {
                if (!ControlErrors.Is(e, ControlErrors.EOF) && e is not OperationCanceledException && !ControlErrors.Is(e, ControlErrors.Canceled) && !ctx.IsCancellationRequested)
                {
                    recvErr = e;
                }
                break;
            }
            if (ev is null)
            {
                break;
            }
            if (ev.Type == "rpcfs.detached")
            {
                Fprintf(stdout, $"Detached {resp.Target} (sandbox checkpointed)\n");
                break;
            }
            if (ev.Type != "rpcfs.req")
            {
                continue;
            }
            var req = new RPCFSRequest();
            if (ev.Data is null || ControlJson.Unmarshal(ev.Data, req) is not null)
            {
                continue;
            }
            try
            {
                sem.Wait(serveCtx);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            pending.AddCount();
            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                try
                {
                    RPCFSResponse r = ServeRPCFSRequestWithConfig(cfg, req);
                    SendRPCFSResponse(serveCtx, stream, r);
                }
                catch (Exception e) when (IsCliError(e) || e is OperationCanceledException)
                {
                    if (!serveCtx.IsCancellationRequested)
                    {
                        lock (sendLock)
                        {
                            sendErr ??= e;
                        }
                        serveCts.Cancel();
                    }
                }
                finally
                {
                    sem.Release();
                    pending.Signal();
                }
            }, null);
        }
        serveCts.Cancel();
        pending.Signal();
        pending.Wait();
        watcher.Close();
        lock (sendLock)
        {
            if (sendErr is not null)
            {
                return ControlFail(stderr, cmdName, sendErr);
            }
        }
        if (recvErr is not null)
        {
            return ControlFail(stderr, cmdName, recvErr);
        }
        return 0;
    }

    /// <summary>cleanRPCFSRelPath.</summary>
    internal static string? CleanRPCFSRelPath(string raw)
    {
        if (raw.Contains('\0'))
        {
            return null;
        }
        string norm = raw.Replace('\\', '/');
        if (HasWindowsDriveDesignator(norm))
        {
            return null;
        }
        foreach (string seg in norm.Split('/'))
        {
            if (seg == "..")
            {
                return null;
            }
        }
        string rel = GoPath.Clean("/" + norm)[1..];
        return rel.Length == 0 ? "." : rel;
    }

    private static int LstatRegularInRoot(HostRoot root, string rel)
    {
        HostStat fi;
        try
        {
            fi = root.Lstat(rel);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return HostErrors.HostErrorToLinuxErrno(e);
        }
        return fi.IsSymlink ? LinuxWire.ELOOP : fi.IsDir ? LinuxWire.EISDIR : !fi.IsRegular ? LinuxWire.EOPNOTSUPP : 0;
    }

    private static int RpcfsRelDepth(string rel) => rel is "." or "" ? 0 : rel.Split('/').Length;

    private static void VerifySubtreeSymlinksAtDest(HostRoot root, string srcRel, string dstRel)
    {
        HostStat fi = root.Lstat(srcRel);
        if (fi.IsSymlink)
        {
            ValidateSafeSymlinkTarget(dstRel, root.Readlink(srcRel));
            return;
        }
        if (!fi.IsDir)
        {
            return;
        }
        foreach (string name in root.ReadDirNames(srcRel))
        {
            VerifySubtreeSymlinksAtDest(root, GoPath.Join(srcRel, name), GoPath.Join(dstRel, name));
        }
    }

    // verifyExistingAncestorsInRoot over an os.Root.
    private static void VerifyExistingAncestorsInRoot(HostRoot root, string rel)
    {
        if (rel is "" or ".")
        {
            return;
        }
        string cur = "";
        foreach (string part in rel.Split('/'))
        {
            if (part is "" or ".")
            {
                continue;
            }
            cur = cur.Length == 0 ? part : cur + "/" + part;
            HostStat fi;
            try
            {
                fi = root.Lstat(cur);
            }
            catch (IOException e)
            {
                throw new RungvxException($"stat parent {GoText.Quote(cur)}: {e.Message}", e);
            }
            if (fi.IsSymlink || !fi.IsDir)
            {
                throw new RungvxException($"refuse traversing non-directory component {GoText.Quote(cur)}");
            }
        }
    }

    /// <summary>stablePathIno: FNV-64a of the relative path, never 0 or 1 except for the root.</summary>
    internal static ulong StablePathIno(string rel)
    {
        if (rel is "." or "")
        {
            return 1;
        }
        ulong h = 14695981039346656037UL;
        foreach (byte b in Encoding.UTF8.GetBytes(rel))
        {
            h ^= b;
            h *= 1099511628211UL;
        }
        return h <= 1 ? 2 : h;
    }

    /// <summary>osModeToLinuxModeForOS.</summary>
    internal static uint OsModeToLinuxMode(string goos, HostStat m)
    {
        uint perm = m.Perm;
        if (goos == "windows" && !m.IsSymlink)
        {
            perm = (perm & 0x80) != 0 ? 0x1EDu : 0x16Du;
        }
        if (m.Setuid)
        {
            perm |= 0x800;
        }
        if (m.Setgid)
        {
            perm |= 0x400;
        }
        if (m.Sticky)
        {
            perm |= 0x200;
        }
        return m.IsDir ? LinuxWire.SIFDIR | perm : m.IsSymlink ? LinuxWire.SIFLNK | perm : LinuxWire.SIFREG | perm;
    }

    private static RPCFSEntry EntryFromFileInfo(string rel, string name, HostStat fi, HostRoot? root)
    {
        string linkTarget = "";
        if (fi.IsSymlink && root is not null)
        {
            try
            {
                linkTarget = root.Readlink(rel);
            }
            catch (IOException)
            {
            }
        }
        return new RPCFSEntry
        {
            Name = name,
            Ino = StablePathIno(rel),
            Mode = OsModeToLinuxMode(HostGoos(), fi),
            Size = fi.Size,
            Nlink = fi.IsDir ? 2u : 1u,
            AtimeNS = fi.MtimeNs,
            MtimeNS = fi.MtimeNs,
            CtimeNS = fi.MtimeNs,
            LinkTarget = linkTarget,
        };
    }

    /// <summary>serveRPCFSRequestWithConfig: one rpcfs operation on the served host tree.</summary>
    internal static RPCFSResponse ServeRPCFSRequestWithConfig(RpcfsServeConfig cfg, RPCFSRequest req)
    {
        var resp = new RPCFSResponse { ID = req.ID };
        string? cleaned = CleanRPCFSRelPath(req.Path);
        if (cleaned is null)
        {
            resp.Errno = LinuxWire.EINVAL;
            return resp;
        }
        string rel = cleaned;
        HostRoot root = cfg.Root;
        bool readOnly = cfg.ReadOnly;
        long maxReadBytes = cfg.MaxReadBytes <= 0 ? 128 << 10 : cfg.MaxReadBytes;
        int maxEventBytes = cfg.MaxEventBytes <= 0 ? ControlProtocol.DefaultMaxFrameBytes - 4096 : cfg.MaxEventBytes;
        string hostRel = rel;
        if (cfg.SingleFile)
        {
            if (rel != ".")
            {
                resp.Errno = LinuxWire.ENOTDIR;
                return resp;
            }
            switch (req.Op)
            {
                case "readdir" or "create" or "mkdir" or "symlink":
                    resp.Errno = LinuxWire.ENOTDIR;
                    return resp;
                case "unlink" or "rmdir" or "rename":
                    resp.Errno = LinuxWire.EBUSY;
                    return resp;
                case "readlink":
                    resp.Errno = LinuxWire.EINVAL;
                    return resp;
            }
            hostRel = cfg.LeafName;
        }
        try
        {
            return ServeOp(cfg, req, resp, rel, hostRel, root, readOnly, maxReadBytes, maxEventBytes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            resp.Errno = HostErrors.HostErrorToLinuxErrno(e);
            return resp;
        }
    }

    private static RPCFSResponse ServeOp(RpcfsServeConfig cfg, RPCFSRequest req, RPCFSResponse resp, string rel, string hostRel, HostRoot root, bool readOnly, long maxReadBytes, int maxEventBytes)
    {
        List<HostWatchTarget>? BeginMut(params string[] paths) => cfg.Watcher?.BeginMutation(paths);
        void EndMut(List<HostWatchTarget>? t) => cfg.Watcher?.EndMutation(t);
        bool IsDenied(out RPCFSResponse r)
        {
            r = resp;
            if (readOnly)
            {
                resp.Errno = LinuxWire.EROFS;
                return true;
            }
            return false;
        }
        switch (req.Op)
        {
            case "stat":
            {
                HostStat fi = root.Lstat(hostRel);
                RPCFSEntry entry = EntryFromFileInfo(hostRel, cfg.SingleFile ? "" : GoPath.Base(rel), fi, cfg.SingleFile ? null : root);
                entry.Ino = cfg.SingleFile ? 1 : StablePathIno(rel);
                resp.Entry = entry;
                return resp;
            }
            case "readdir":
            {
                if (req.Offset < 0)
                {
                    resp.Errno = LinuxWire.EINVAL;
                    return resp;
                }
                List<string> des = root.ReadDirNames(hostRel);
                des.Sort(string.CompareOrdinal);
                if (req.Offset >= des.Count)
                {
                    return resp;
                }
                int budget = Math.Max(maxEventBytes - 256, 1024);
                var entries = new List<RPCFSEntry>();
                int used = 0;
                for (int i = (int)req.Offset; i < des.Count; i++)
                {
                    string childRel = rel != "." ? rel + "/" + des[i] : des[i];
                    HostStat fi;
                    try
                    {
                        fi = root.Lstat(childRel);
                    }
                    catch (IOException)
                    {
                        continue;
                    }
                    RPCFSEntry entry = EntryFromFileInfo(childRel, des[i], fi, root);
                    int entrySize = ControlJson.Marshal(entry).Length + 1;
                    if (used + entrySize > budget)
                    {
                        if (entries.Count == 0)
                        {
                            resp.Errno = LinuxWire.EIO;
                            resp.Error = "directory entry exceeds max_frame_bytes";
                            return resp;
                        }
                        resp.HasMore = true;
                        resp.NextOffset = i;
                        break;
                    }
                    entries.Add(entry);
                    used += entrySize;
                }
                resp.Entries = entries.Count == 0 ? null : entries;
                return resp;
            }
            case "read":
            {
                if (req.Offset < 0)
                {
                    resp.Errno = LinuxWire.EINVAL;
                    return resp;
                }
                int errno = LstatRegularInRoot(root, hostRel);
                if (errno != 0)
                {
                    resp.Errno = errno;
                    return resp;
                }
                long length = Math.Min(req.Length, maxReadBytes);
                if (length <= 0)
                {
                    return resp;
                }
                byte[] buf = new byte[length];
                int n = root.ReadAt(hostRel, buf, req.Offset, out bool eof);
                resp.Data = buf[..n];
                resp.EOF = eof;
                return resp;
            }
            case "write":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                if (req.Offset < 0)
                {
                    resp.Errno = LinuxWire.EINVAL;
                    return resp;
                }
                int errno = LstatRegularInRoot(root, hostRel);
                if (errno != 0)
                {
                    resp.Errno = errno;
                    return resp;
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    resp.Written = root.WriteAt(hostRel, req.Data ?? [], req.Offset);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "create":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    root.Create(rel, (req.Flags & LinuxWire.OExcl) != 0, req.Mode & 0x1FF);
                    resp.Entry = EntryFromFileInfo(rel, GoPath.Base(rel), root.Lstat(rel), root);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "mkdir":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    root.Mkdir(rel, req.Mode & 0x1FF);
                    resp.Entry = EntryFromFileInfo(rel, GoPath.Base(rel), root.Lstat(rel), root);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "unlink" or "rmdir":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                HostStat fi = root.Lstat(rel);
                if (req.Op == "unlink" && fi.IsDir)
                {
                    resp.Errno = LinuxWire.EISDIR;
                    return resp;
                }
                if (req.Op == "rmdir" && !fi.IsDir)
                {
                    resp.Errno = LinuxWire.ENOTDIR;
                    return resp;
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    root.Remove(rel);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "rename":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                string? newRel = CleanRPCFSRelPath(req.NewPath);
                if (newRel is null)
                {
                    resp.Errno = LinuxWire.EINVAL;
                    return resp;
                }
                try
                {
                    VerifyExistingAncestorsInRoot(root, GoPath.Dir(rel));
                    VerifyExistingAncestorsInRoot(root, GoPath.Dir(newRel));
                }
                catch (RungvxException)
                {
                    resp.Errno = LinuxWire.EPERM;
                    return resp;
                }
                if (RpcfsRelDepth(newRel) < RpcfsRelDepth(rel))
                {
                    try
                    {
                        VerifySubtreeSymlinksAtDest(root, rel, newRel);
                    }
                    catch (Exception e) when (e is IOException or RungvxException)
                    {
                        resp.Errno = e is GoPathError { Err: Errno.ENOENT } ? LinuxWire.ENOENT : LinuxWire.EPERM;
                        return resp;
                    }
                }
                List<HostWatchTarget>? t = BeginMut(rel, newRel);
                try
                {
                    root.Rename(rel, newRel);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "truncate":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                int errno = LstatRegularInRoot(root, hostRel);
                if (errno != 0)
                {
                    resp.Errno = errno;
                    return resp;
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    root.Truncate(hostRel, req.Size);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "chmod" or "utimens":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                if (cfg.SingleFile)
                {
                    int errno = LstatRegularInRoot(root, hostRel);
                    if (errno != 0)
                    {
                        resp.Errno = errno;
                        return resp;
                    }
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    if (req.Op == "chmod")
                    {
                        root.Chmod(hostRel, req.Mode & 0x1FF);
                    }
                    else
                    {
                        root.Chtimes(hostRel, req.SetAtime ? req.AtimeNS : null, req.SetMtime ? req.MtimeNS : null);
                    }
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "readlink":
                resp.Entry = new RPCFSEntry { LinkTarget = root.Readlink(rel) };
                return resp;
            case "symlink":
            {
                if (IsDenied(out RPCFSResponse r))
                {
                    return r;
                }
                try
                {
                    ValidateSafeSymlinkTarget(rel, req.Target);
                }
                catch (RungvxException)
                {
                    resp.Errno = LinuxWire.EPERM;
                    return resp;
                }
                if (req.Target.Split('/').Contains(".."))
                {
                    resp.Errno = LinuxWire.EPERM;
                    return resp;
                }
                try
                {
                    VerifyExistingAncestorsInRoot(root, GoPath.Dir(rel));
                }
                catch (RungvxException)
                {
                    resp.Errno = LinuxWire.EPERM;
                    return resp;
                }
                List<HostWatchTarget>? t = BeginMut(rel);
                try
                {
                    root.Symlink(req.Target, rel);
                }
                finally
                {
                    EndMut(t);
                }
                return resp;
            }
            case "watch":
                resp.Errno = cfg.Watcher is null ? LinuxWire.EOPNOTSUPP : cfg.Watcher.Add(rel);
                return resp;
            case "unwatch":
                cfg.Watcher?.Remove(rel);
                return resp;
            default:
                resp.Errno = LinuxWire.EOPNOTSUPP;
                return resp;
        }
    }
}
