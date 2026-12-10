// Port of pkg/gvx/control_mount.go: mount.list, mount.add (tmpfs, an
// ext4lite volume passed by descriptor, and a host bind mount by path),
// mount.remount, and mount.remove. The rpcfs half (mount.serve and the
// stream rpcfs client) is in ControlRpcfs.cs.
// A bind of a directory descriptor opens a hostfs workspace over it
// (Workspace.TryOpenWorkspaceFromDirFD); under macOS Seatbelt lockdown it
// first consumes the sandbox file extension of the request's sandbox_token.

using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Ext4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
using GvxStream = Gvx.GvxControl.Stream;
using HostfsWorkspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    // Go: listMountInfos.
    private List<MountInfo> ListMountInfos()
    {
        List<SandboxMount> mounts;
        bool roRoot;
        bool hasImage;
        lock (_mu)
        {
            mounts = [.. _mounts];
            roRoot = _cfg.ReadOnlyRoot;
            hasImage = _layerDigests.Count > 0;
        }
        var out_ = new List<MountInfo>
        {
            new() { Target = "/", Type = hasImage ? "overlay" : "tmpfs", Source = "rootfs", ReadOnly = roRoot, Mutable = true },
        };
        foreach (SandboxMount sm in mounts)
        {
            var info = new MountInfo { Target = sm.Mount.GuestPath, ReadOnly = sm.Mount.ReadOnly };
            switch (sm.Mount.Kind)
            {
                case MountKind.Tmpfs:
                    info.Type = "tmpfs";
                    info.Source = "tmpfs";
                    info.Mutable = true;
                    break;
                case MountKind.Overlay:
                    info.Type = "overlay";
                    info.Source = sm.Workspace is not null ? Or(sm.HostPath, sm.Mount.HostPath) : sm.Mount.VolumeLabel();
                    info.Mutable = !sm.BackingReadOnly;
                    break;
                case MountKind.Volume:
                    if (sm.Volume is not null)
                    {
                        info.Type = "ext4lite";
                        info.Source = Or(sm.Mount.VolumeName, Or(sm.Mount.ImagePath, "volume"));
                        info.Mutable = !sm.BackingReadOnly;
                    }
                    else
                    {
                        info.Type = "hostfs";
                        info.Source = Or(sm.Mount.VolumeName, sm.HostPath);
                        info.Mutable = !sm.BackingReadOnly && sm.Workspace is not null && !sm.Workspace.ReadOnly();
                    }
                    break;
                default:
                    info.Type = "hostfs";
                    info.Source = Or(sm.HostPath, sm.Mount.HostPath);
                    info.Mutable = !sm.BackingReadOnly && sm.Workspace is not null && !sm.Workspace.ReadOnly();
                    break;
            }
            out_.Add(info);
        }
        AppendRPCMountInfos(out_);
        return out_;

        static string Or(string a, string b) => a.Length != 0 ? a : b;
    }

    // Go: handleMountList.
    private void HandleMountList(GvxStream stream) => stream.Reply(new MountListResponse { Mounts = ListMountInfos() });

    // Go: mountTargetExistsLocked.
    private bool MountTargetExistsLocked(string target) => _mounts.Exists(m => m.Mount.GuestPath == target);

    // Go: handleMountAdd. It owns fds and closes every one it does not keep.
    private void HandleMountAdd(CancellationToken ctx, GvxStream stream, byte[]? raw, int[]? fds)
    {
        try
        {
            MountAddRequest req = DecodeParams<MountAddRequest>(raw);
            string target = GoText.TrimSpace(req.Target);
            try
            {
                GvxSdk.ValidateGuestPath(target);
            }
            catch (GvxException e)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, e.Message);
            }
            string kind = GoText.TrimSpace(req.Type).ToLowerInvariant();
            if (kind.Length == 0)
            {
                kind = "tmpfs";
            }

            _ = ActiveKernelChecked(ctx);
            _opMu.RLock();
            try
            {
                lock (_mountOpMu)
                {
                    MountAddLocked(stream, req, target, kind, ref fds);
                }
            }
            finally
            {
                _opMu.RUnlock();
            }
        }
        finally
        {
            CloseUnusedFDs(fds);
        }
    }

    private void MountAddLocked(GvxStream stream, MountAddRequest req, string target, string kind, ref int[]? fds)
    {
        (KernelT k, _) = ActiveKernelNowChecked();
        bool locked;
        Gvx.Sentry.Pgalloc.MemoryFile? mf;
        lock (_mu)
        {
            locked = _lockdown.Applied;
            mf = _runMemFile;
            if (MountTargetExistsLocked(target))
            {
                throw ControlErrors.New(ErrorCode.AlreadyExists, $"mount target {GoText.Quote(target)} already exists");
            }
        }

        IContext sctx = k.SupervisorContext();
        (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            VirtualFilesystem vfsObj = k.VFS();
            List<string> caps = ControlCapabilities();

            switch (kind)
            {
                case "tmpfs":
                    {
                        if (!caps.Contains(Cap.MountTmpfs))
                        {
                            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "tmpfs mounts are disabled by policy");
                        }
                        if (req.TmpfsSizeBytes < 0)
                        {
                            throw ControlErrors.New(ErrorCode.InvalidArgument, "tmpfs_size_bytes must be non-negative");
                        }
                        EnsureDirOrThrow(sctxWithRoot, vfsObj, creds, root, target, 0x3FF /* 01777 */, "prepare mount point");
                        MountOrThrow(sctxWithRoot, vfsObj, creds, root, target, "tmpfs", new MountOptions
                        {
                            ReadOnly = req.ReadOnly,
                            GetFilesystemOptions = new GetFilesystemOptions { InternalMount = true, Data = GvxSdk.TmpfsMountData(req.TmpfsSizeBytes) },
                        }, $"mount tmpfs at {GoText.Quote(target)}");
                        AddDynamicMount(new SandboxMount(new Mount { Kind = MountKind.Tmpfs, GuestPath = target, ReadOnly = req.ReadOnly, TmpfsSizeBytes = req.TmpfsSizeBytes }) { Dynamic = true });
                        EmitEvent("mount", "add", new Dictionary<string, string> { ["type"] = "tmpfs", ["target"] = target });
                        stream.Reply(new MountInfo { Target = target, Type = "tmpfs", Source = "tmpfs", ReadOnly = req.ReadOnly, Mutable = true });
                        return;
                    }
                case "volume":
                    {
                        if (!caps.Contains(Cap.MountVolumeAttach))
                        {
                            if (HostFiles.Goos is "linux" or "android" && locked && !_cfg.AllowVolumeAttach)
                            {
                                throw ControlErrors.New(ErrorCode.LockdownDenied, "live ext4lite volume attachment on Linux/Android requires --allow-volume-attach");
                            }
                            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "volume attachment is disabled by policy");
                        }
                        if (fds is null || fds.Length != 1)
                        {
                            throw ControlErrors.New(ErrorCode.InvalidArgument, "volume attach requires exactly one SCM_RIGHTS file descriptor");
                        }
                        int fd = fds[0];
                        fds = null;
                        var f = new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true);
                        if (!IsRegularFD(fd))
                        {
                            f.Dispose();
                            throw ControlErrors.New(ErrorCode.InvalidArgument, "attached volume file descriptor must refer to a regular file");
                        }
                        Gvx.Sentry.Fsimpl.Ext4lite.Ext4Error? verr = Ext4Volume.Open(f, new Gvx.Sentry.Fsimpl.Ext4lite.VolumeOptions { ReadOnly = req.ReadOnly }, out Ext4Volume? vol);
                        if (verr is not null)
                        {
                            if (verr.Is(Ext4.ErrVolumeInUse))
                            {
                                throw ControlErrors.New(ErrorCode.Busy, "volume image is already in use by another sandbox");
                            }
                            throw ControlErrors.New(ErrorCode.Internal, $"open attached ext4lite volume: {verr.Message}");
                        }
                        if (mf is not null)
                        {
                            vol!.SetChunkMemory(new MemoryFileChunks(mf));
                        }
                        try
                        {
                            EnsureDirOrThrow(sctxWithRoot, vfsObj, creds, root, target, 0x1ED, "prepare mount point");
                            MountOrThrow(sctxWithRoot, vfsObj, creds, root, target, Ext4.Name, new MountOptions
                            {
                                ReadOnly = req.ReadOnly,
                                GetFilesystemOptions = new GetFilesystemOptions
                                {
                                    InternalMount = true,
                                    Data = "",
                                    InternalData = new Gvx.Sentry.Fsimpl.Ext4lite.InternalFilesystemOptions { Volume = vol, UniqueID = target },
                                },
                            }, $"mount ext4lite volume at {GoText.Quote(target)}");
                        }
                        catch
                        {
                            _ = vol!.Close();
                            throw;
                        }
                        lock (_mu)
                        {
                            _volumes.Add(vol!);
                        }
                        AddDynamicMount(new SandboxMount(new Mount { Kind = MountKind.Volume, Driver = MountDriver.Ext4lite, ImagePath = req.Source, GuestPath = target, ReadOnly = req.ReadOnly })
                        {
                            BackingReadOnly = req.ReadOnly,
                            Dynamic = true,
                            Volume = vol,
                        });
                        EmitEvent("mount", "add", new Dictionary<string, string> { ["type"] = "ext4lite", ["target"] = target });
                        stream.Reply(new MountInfo { Target = target, Type = "ext4lite", Source = req.Source.Length != 0 ? req.Source : "volume", ReadOnly = req.ReadOnly, Mutable = !req.ReadOnly });
                        return;
                    }
                case "bind":
                    {
                        if (fds is { Length: > 0 })
                        {
                            if (!caps.Contains(Cap.MountBindAttach))
                            {
                                if (HostFiles.Goos == "windows")
                                {
                                    throw ControlErrors.New(ErrorCode.Unsupported, "live hostfs bind attachment via SCM_RIGHTS is POSIX-only; use rungvx mount serve or -lockdown=false");
                                }
                                if (locked && !_cfg.AllowBindAttach)
                                {
                                    throw ControlErrors.New(ErrorCode.LockdownDenied, "live hostfs bind attachment under host lockdown requires --allow-bind-attach; or use rungvx mount serve");
                                }
                                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "bind attachment is disabled by policy");
                            }
                            if (fds.Length != 1)
                            {
                                throw ControlErrors.New(ErrorCode.InvalidArgument, "bind attach requires exactly one SCM_RIGHTS directory file descriptor");
                            }
                            long extHandle = -1;
                            bool hasExt = false;
                            if (HostFiles.Goos == "darwin" && locked)
                            {
                                if (req.SandboxToken.Length == 0)
                                {
                                    throw ControlErrors.New(ErrorCode.InvalidArgument, "bind attach under macOS Seatbelt lockdown requires sandbox_token");
                                }
                                try
                                {
                                    extHandle = Gvx.Hostlockdown.Hostlockdown.ConsumeFileExtension(req.SandboxToken);
                                }
                                catch (Gvx.Hostlockdown.LockdownException e)
                                {
                                    throw ControlErrors.New(ErrorCode.LockdownDenied, $"consume sandbox file extension: {e.Message}");
                                }
                                hasExt = true;
                            }
                            void ReleaseExt()
                            {
                                if (hasExt)
                                {
                                    ReleaseSandboxExt(extHandle);
                                    hasExt = false;
                                }
                            }
                            int dirFD = fds[0];
                            fds = null; // TryOpenWorkspaceFromDirFD owns it now.
                            string label = GoText.TrimSpace(req.Source);
                            if (label.Length == 0)
                            {
                                label = target;
                            }
                            string? werr = HostfsWorkspace.TryOpenWorkspaceFromDirFD(dirFD, label, req.SingleFileName, req.ReadOnly, out HostfsWorkspace? aws);
                            if (werr is not null)
                            {
                                ReleaseExt();
                                throw ControlErrors.New(ErrorCode.InvalidArgument, $"open attached hostfs bind {GoText.Quote(label)}: {werr}");
                            }
                            if (mf is not null)
                            {
                                aws!.SetChunkMemory(new MemoryFileChunks(mf));
                            }
                            bool aIsFile = aws!.SingleFile();
                            try
                            {
                                if (aIsFile)
                                {
                                    EnsureFileOrThrow(sctxWithRoot, vfsObj, creds, root, target, "create guest file");
                                }
                                else
                                {
                                    EnsureDirOrThrow(sctxWithRoot, vfsObj, creds, root, target, 0x1ED, "create guest dir");
                                }
                                MountOrThrow(sctxWithRoot, vfsObj, creds, root, target, HostfsWorkspace.Name, new MountOptions
                                {
                                    ReadOnly = aws.ReadOnly(),
                                    GetFilesystemOptions = new GetFilesystemOptions
                                    {
                                        InternalMount = true,
                                        Data = "",
                                        InternalData = new Gvx.Sentry.Fsimpl.Hostfs.InternalFilesystemOptions { Workspace = aws, UniqueID = HostfsUniqueID(target) },
                                    },
                                }, $"mount hostfs at {GoText.Quote(target)}");
                            }
                            catch
                            {
                                _ = aws.Close();
                                ReleaseExt();
                                throw;
                            }
                            lock (_mu)
                            {
                                _workspaces.Add(aws);
                                if (hasExt)
                                {
                                    _sandboxExtHandles.Add(extHandle);
                                }
                            }
                            AddDynamicMount(new SandboxMount(new Mount { Kind = MountKind.Bind, HostPath = label, GuestPath = target, ReadOnly = req.ReadOnly })
                            {
                                HostPath = label,
                                HostFile = aIsFile,
                                BackingReadOnly = aws.ReadOnly(),
                                Dynamic = true,
                                Workspace = aws,
                                HasSandboxExt = hasExt,
                                SandboxExtHandle = extHandle,
                            });
                            EmitEvent("mount", "add", new Dictionary<string, string> { ["type"] = "hostfs", ["target"] = target });
                            stream.Reply(new MountInfo { Target = target, Type = "hostfs", Source = label, ReadOnly = req.ReadOnly, Mutable = !req.ReadOnly });
                            return;
                        }
                        if (locked)
                        {
                            if (!_cfg.AllowBindAttach)
                            {
                                throw ControlErrors.New(ErrorCode.LockdownDenied, "dynamic host bind mounts are denied under host lockdown; start with --allow-bind-attach, use rungvx mount serve, or start with -lockdown=false");
                            }
                            if (HostFiles.Goos == "windows")
                            {
                                throw ControlErrors.New(ErrorCode.Unsupported, "live hostfs bind attach under lockdown is POSIX-only; use rungvx mount serve or start with -lockdown=false");
                            }
                            throw ControlErrors.New(ErrorCode.InvalidArgument, "bind attach under host lockdown requires one SCM_RIGHTS directory file descriptor over a Unix control socket");
                        }
                        if (!caps.Contains(Cap.MountBind))
                        {
                            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "bind mounts are disabled by policy");
                        }
                        string src = GoText.TrimSpace(req.Source);
                        if (src.Length == 0)
                        {
                            throw ControlErrors.New(ErrorCode.InvalidArgument, "bind mount requires source host path");
                        }
                        var m = new Mount { Kind = MountKind.Bind, HostPath = src, GuestPath = target, ReadOnly = req.ReadOnly };
                        string hostPath;
                        bool isFile;
                        try
                        {
                            Config.ValidateMount(m, HostFiles.Goos);
                            (hostPath, isFile) = PrepareHostPath(m);
                        }
                        catch (GvxException e)
                        {
                            throw ControlErrors.New(ErrorCode.InvalidArgument, e.Message);
                        }
                        Errno oerr = HostfsWorkspace.OpenWorkspace(hostPath, req.ReadOnly, out HostfsWorkspace? ws);
                        if (oerr != Errno.NOERRNO)
                        {
                            throw ControlErrors.New(ErrorCode.Internal, $"open bind mount {GoText.Quote(hostPath)}: {oerr.Message()}");
                        }
                        if (mf is not null)
                        {
                            ws!.SetChunkMemory(new MemoryFileChunks(mf));
                        }
                        try
                        {
                            if (isFile)
                            {
                                EnsureFileOrThrow(sctxWithRoot, vfsObj, creds, root, target, "create guest file");
                            }
                            else
                            {
                                EnsureDirOrThrow(sctxWithRoot, vfsObj, creds, root, target, 0x1ED, "create guest dir");
                            }
                            MountOrThrow(sctxWithRoot, vfsObj, creds, root, target, HostfsWorkspace.Name, new MountOptions
                            {
                                ReadOnly = ws!.ReadOnly(),
                                GetFilesystemOptions = new GetFilesystemOptions
                                {
                                    InternalMount = true,
                                    Data = "",
                                    InternalData = new Gvx.Sentry.Fsimpl.Hostfs.InternalFilesystemOptions { Workspace = ws, UniqueID = HostfsUniqueID(target) },
                                },
                            }, $"mount hostfs at {GoText.Quote(target)}");
                        }
                        catch
                        {
                            _ = ws!.Close();
                            throw;
                        }
                        lock (_mu)
                        {
                            _workspaces.Add(ws);
                        }
                        AddDynamicMount(new SandboxMount(m)
                        {
                            HostPath = hostPath,
                            HostFile = isFile,
                            BackingReadOnly = ws.ReadOnly(),
                            Dynamic = true,
                            Workspace = ws,
                        });
                        EmitEvent("mount", "add", new Dictionary<string, string> { ["type"] = "hostfs", ["target"] = target });
                        stream.Reply(new MountInfo { Target = target, Type = "hostfs", Source = hostPath, ReadOnly = req.ReadOnly, Mutable = !req.ReadOnly });
                        return;
                    }
                default:
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"unsupported dynamic mount type {GoText.Quote(kind)} (want tmpfs, volume, or bind)");
            }
        }
        finally
        {
            root.DecRef(sctx);
            mntns.DecRef(sctx);
        }
    }

    private void AddDynamicMount(SandboxMount sm)
    {
        lock (_mu)
        {
            _mounts.Add(sm);
            SortMountsByDepth(_mounts);
        }
    }

    // Reports whether fd is a regular file (Go: f.Stat().Mode().IsRegular()).
    private static bool IsRegularFD(int fd)
    {
        Span<byte> st = stackalloc byte[256];
        if (Gvx.Interop.Posix.Fstatat(fd, ""u8, st, 0x1000 /* AT_EMPTY_PATH */) < 0)
        {
            return false;
        }
        // st_mode is at offset 24 in the linux/amd64 struct stat and 16 in the arm64 one.
        int off = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 24 : 16;
        uint mode = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(st[off..]);
        return (mode & 0xF000) == 0x8000;
    }

    private static void EnsureDirOrThrow(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string target, ushort mode, string what)
    {
        try
        {
            GvxSdk.VfsEnsureDirAll(sctx, vfsObj, creds, root, target, mode);
        }
        catch (GvxException e)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"{what} {GoText.Quote(target)}: {VfsErrText(e)}");
        }
    }

    private static void EnsureFileOrThrow(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string target, string what)
    {
        try
        {
            GvxSdk.VfsEnsureEmptyFile(sctx, vfsObj, creds, root, target, 0x1A4);
        }
        catch (GvxException e)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"{what} {GoText.Quote(target)}: {VfsErrText(e)}");
        }
    }

    // The %v text of a vfsEnsure* error: Go returns the errno itself.
    private static string VfsErrText(GvxException e) => e is GuestVfsException ge ? ge.Errno.Message() : e.Message;

    private static void MountOrThrow(IContext sctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, string target, string fsName, MountOptions opts, string what)
    {
        PathOperation pop = GvxSdk.Pop(root, target);
        Errno err = vfsObj.MountAt(sctx, creds, "", ref pop, fsName, opts, out _);
        if (err != Errno.NOERRNO)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"{what}: {err.Message()}");
        }
    }

    // Go: handleMountRemount.
    private void HandleMountRemount(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        MountRemountRequest req = DecodeParams<MountRemountRequest>(raw);
        string t = GoText.TrimSpace(req.Target);
        string target = Gvx.GoPath.Clean("/" + (t.StartsWith('/') ? t[1..] : t));
        _ = ActiveKernelChecked(ctx);
        _opMu.RLock();
        try
        {
            lock (_mountOpMu)
            {
                (KernelT k, _) = ActiveKernelNowChecked();
                MountInfo? matched = ListMountInfos().Find(i => i.Target == target)
                    ?? throw ControlErrors.New(ErrorCode.NotFound, $"mount target {GoText.Quote(target)} is not a managed mount point");
                if (!req.ReadOnly && !matched.Mutable)
                {
                    throw ControlErrors.New(ErrorCode.LockdownDenied, $"mount {GoText.Quote(target)} was opened read-only on the host and cannot be remounted read-write");
                }
                IContext sctx = k.SupervisorContext();
                (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
                try
                {
                    IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
                    Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
                    VirtualFilesystem vfsObj = k.VFS();
                    PathOperation pop = GvxSdk.Pop(root, target);
                    Errno gerr = vfsObj.GetDentryAt(sctxWithRoot, creds, ref pop, default, out VirtualDentry vd);
                    if (gerr != Errno.NOERRNO)
                    {
                        throw ControlErrors.New(ErrorCode.NotFound, $"mount target {GoText.Quote(target)} not found: {gerr.Message()}");
                    }
                    try
                    {
                        if (!ReferenceEquals(vd.Dentry, vd.Mount!.Root()))
                        {
                            throw ControlErrors.New(ErrorCode.InvalidArgument, $"path {GoText.Quote(target)} is not a mount root");
                        }
                        Errno rerr = vfsObj.SetMountReadOnly(vd.Mount!, req.ReadOnly);
                        if (rerr != Errno.NOERRNO)
                        {
                            throw ControlErrors.New(ErrorCode.Busy, $"remount {GoText.Quote(target)} (ro={(req.ReadOnly ? "true" : "false")}): {rerr.Message()}");
                        }
                    }
                    finally
                    {
                        vd.DecRef(sctxWithRoot);
                    }
                }
                finally
                {
                    root.DecRef(sctx);
                    mntns.DecRef(sctx);
                }
                lock (_mu)
                {
                    if (target == "/")
                    {
                        _cfg.ReadOnlyRoot = req.ReadOnly;
                    }
                    else
                    {
                        foreach (SandboxMount m in _mounts)
                        {
                            if (m.Mount.GuestPath == target)
                            {
                                m.Mount = m.Mount with { ReadOnly = req.ReadOnly };
                            }
                        }
                    }
                }
                SetRPCMountReadOnly(target, req.ReadOnly);
                string ro = req.ReadOnly ? "true" : "false";
                EmitEvent("mount", "remount", new Dictionary<string, string> { ["target"] = target, ["read_only"] = ro });
                stream.Reply(new Dictionary<string, object?> { ["target"] = target, ["read_only"] = req.ReadOnly });
            }
        }
        finally
        {
            _opMu.RUnlock();
        }
    }

    // Go: handleMountRemove.
    private void HandleMountRemove(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        MountRemoveRequest req = DecodeParams<MountRemoveRequest>(raw);
        string target = GoText.TrimSpace(req.Target);
        try
        {
            GvxSdk.ValidateGuestPath(target);
        }
        catch (GvxException e)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, e.Message);
        }
        _ = ActiveKernelChecked(ctx);
        _opMu.RLock();
        try
        {
            lock (_mountOpMu)
            {
                (KernelT k, _) = ActiveKernelNowChecked();
                IContext sctx = k.SupervisorContext();
                (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
                try
                {
                    IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
                    Credentials creds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
                    PathOperation pop = GvxSdk.Pop(root, target);
                    Errno err = k.VFS().UmountAt(sctxWithRoot, creds, ref pop, new UmountOptions { Flags = req.Detach ? (uint)Linux.MNT_DETACH : 0 });
                    if (err != Errno.NOERRNO)
                    {
                        if (err == Errno.EBUSY)
                        {
                            throw ControlErrors.New(ErrorCode.Busy, $"mount {GoText.Quote(target)} is busy (pass --detach for lazy unmount)");
                        }
                        throw ControlErrors.New(ErrorCode.NotFound, $"unmount {GoText.Quote(target)}: {err.Message()}");
                    }
                }
                finally
                {
                    root.DecRef(sctx);
                    mntns.DecRef(sctx);
                }

                Ext4Volume? closeVol = null;
                HostfsWorkspace? closeWS = null;
                long releaseExtHandle = -1;
                bool hasReleaseExt = false;
                lock (_mu)
                {
                    var kept = new List<SandboxMount>(_mounts.Count);
                    foreach (SandboxMount m in _mounts)
                    {
                        if (m.Mount.GuestPath == target)
                        {
                            if (m.Dynamic && !req.Detach)
                            {
                                if (m.Volume is not null)
                                {
                                    closeVol = m.Volume;
                                    _volumes.RemoveAll(v => ReferenceEquals(v, closeVol));
                                }
                                if (m.Workspace is not null)
                                {
                                    closeWS = m.Workspace;
                                    _workspaces.RemoveAll(w => ReferenceEquals(w, closeWS));
                                }
                                if (m.HasSandboxExt)
                                {
                                    releaseExtHandle = m.SandboxExtHandle;
                                    hasReleaseExt = true;
                                    _sandboxExtHandles.Remove(releaseExtHandle);
                                }
                            }
                            continue;
                        }
                        kept.Add(m);
                    }
                    _mounts = kept;
                }
                _ = closeVol?.Close();
                _ = closeWS?.Close();
                if (hasReleaseExt)
                {
                    ReleaseSandboxExt(releaseExtHandle);
                }
                RemoveRPCMount(target);

                EmitEvent("mount", "remove", new Dictionary<string, string> { ["target"] = target });
                stream.Reply(new Dictionary<string, object?> { ["removed"] = target });
            }
        }
        finally
        {
            _opMu.RUnlock();
        }
    }
}
