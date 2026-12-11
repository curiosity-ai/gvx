// Port of pkg/sentry/fsimpl/proc/filesystem.go and save_restore.go (the
// save hooks are not ported).

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>Package constants and helpers of procfs.</summary>
public static class Proc
{
    /// <summary>The default filesystem name.</summary>
    public const string Name = "proc";

    internal const ulong DefaultMaxCachedDentries = 1000;

    /// <summary>
    /// Parses a task or file descriptor name. Linux exposes each ID under a
    /// single decimal spelling (fs/proc/util.c:name_to_int).
    /// </summary>
    internal static bool ParseIDName(ReadOnlySpan<byte> name, out int id)
    {
        id = 0;
        if (name.Length > 1 && name[0] == '0')
        {
            return false;
        }
        if (!GoText.TryParseUint(name, 10, out ulong v, 31))
        {
            return false;
        }
        id = (int)v;
        return true;
    }
}

/// <summary>The factory class for procfs (Go FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Proc.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        KernelT k = KernelT.KernelFromContext(ctx) ?? throw new VfsException("procfs requires a kernel", Errno.EINVAL);
        Kernel.PIDNamespace pidns = KernelT.PIDNamespaceFromContext(ctx) ?? throw new VfsException("procfs requires a PID namespace", Errno.EINVAL);
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        Dictionary<string, string> mopts = VfsFns.GenericParseMountOptions(opts.Data ?? "");
        ulong maxCachedDentries = Proc.DefaultMaxCachedDentries;
        if (mopts.Remove("dentry_cache_limit", out string? str))
        {
            if (!GoText.TryParseUint(str, 10, 64, out maxCachedDentries, out _))
            {
                Log.Warningf($"proc.FilesystemType.GetFilesystem: invalid dentry cache limit: dentry_cache_limit={str}");
                return Errno.EINVAL;
            }
        }

        var procfs = new ProcFilesystem(devMinor)
        {
            MaxCachedDentries = maxCachedDentries,
            NoNegativeDentries = true,
        };
        // Go passes &ft, a pointer to a copy of the value receiver.
        procfs.VFSFilesystem().Init(vfsObj, new FilesystemType(), procfs);

        InternalData internalData = opts.InternalData as InternalData ?? new InternalData();
        TasksInode inode;
        try
        {
            inode = TasksInode.New(ctx, procfs, k, pidns, internalData);
        }
        catch
        {
            procfs.VFSFilesystem().DecRef(ctx);
            throw;
        }
        var dentry = new KDentry();
        dentry.InitRoot(procfs, inode);
        fs = procfs.VFSFilesystem();
        root = dentry.VFSDentry();
        return Errno.NOERRNO;
    }
}

/// <summary>
/// Internal data passed to the procfs mount through
/// GetFilesystemOptions.InternalData (Go InternalData).
/// </summary>
public sealed class InternalData
{
    /// <summary>Whether the application can trigger a checkpoint through /proc/gvisor/checkpoint.</summary>
    public bool SaveTriggerEnabled;

    /// <summary>Whether the application can trigger a filesystem checkpoint through /proc/gvisor/fscheckpoint.</summary>
    public bool FSCheckpointEnabled;

    /// <summary>Whether gvisor/kernel_is_gvisor exists.</summary>
    public bool GVisorMarkerFile;

    /// <summary>The container this procfs belongs to.</summary>
    public string ContainerName = "";

    /// <summary>The user ID of the initial process of the container.</summary>
    public KUID ContainerUID;

    /// <summary>The group ID of the initial process of the container.</summary>
    public KGID ContainerGID;

    /// <summary>Proc files to replace with empty stubs, without the /proc/ prefix.</summary>
    public string[] OverrideProcs = [];

    /// <summary>Fake cgroup controllers, by name, with their directories.</summary>
    public Dictionary<string, string>? Cgroups;
}

/// <summary>The procfs filesystem (Go filesystem).</summary>
internal sealed partial class ProcFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    /// <inheritdoc/>
    public override Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = default;
        Errno err = GetDentryAt(ctx, rp, default, out VfsDentry? d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d!.DecRef(ctx);
        statfs = VfsFns.GenericStatFS(Linux.PROC_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    /// <inheritdoc/>
    public override string MountOptions() => $"dentry_cache_limit={MaxCachedDentries}";

    /// <summary>Initializes a dynamic inode with a new inode number (Go newInode).</summary>
    public T NewInode<T>(IContext ctx, Credentials creds, uint perm, T inode)
        where T : DynamicInode
    {
        inode.InitDynamic(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode((ushort)perm));
        return inode;
    }

    /// <summary>Returns a static directory (Go newStaticDir).</summary>
    public KInode NewStaticDir(IContext ctx, Credentials creds, IReadOnlyCollection<KeyValuePair<string, KInode>>? children) =>
        StaticDirectory.NewStaticDir(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode(0x16D /* 0555 */), children,
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero });
}

/// <summary>
/// A DynamicBytesFile that is its own data source, the common procfs inode
/// (Go dynamicInode).
/// </summary>
public abstract class DynamicInode : DynamicBytesFile, IDynamicBytesSource
{
    /// <summary>Initializes the inode (Go dynamicInode.Init).</summary>
    public virtual void InitDynamic(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, FileMode perm) =>
        Init(ctx, creds, devMajor, devMinor, ino, this, perm);

    /// <inheritdoc/>
    public abstract Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf);
}

/// <summary>
/// A read-only file whose attributes may be set (Go
/// dynamicBytesFileSetAttr).
/// </summary>
public abstract class DynamicInodeSetAttr : DynamicInode
{
    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);
}

/// <summary>A file with fixed content (Go staticFile).</summary>
public sealed partial class StaticFile(ByteString data) : DynamicInode
{
    internal ByteString SavedData => data;

    /// <summary>Returns a static file holding data.</summary>
    public static StaticFile New(string data) => new(ByteString.FromString(data));

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        buf.Write(data.Span);
        return Errno.NOERRNO;
    }
}
