// Port of pkg/sentry/fsimpl/sys/blockclass_xplat.go and bpffs_xplat.go.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using BlockdevPkg = Gvx.Sentry.Blockdev.Blockdev;
using BlockRegistry = Gvx.Sentry.Blockdev.Registry;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using ProcText = Gvx.Sentry.Fsimpl.Proc.ProcText;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Sys;

/// <summary>How a block list directory names its disks (Go blockDirKey).</summary>
internal enum BlockDirKey
{
    ByDiskName,
    ByDiskNumber,
}

/// <summary>/sys/block, /sys/class/block, and /sys/dev/block (Go blockListDir).</summary>
internal sealed partial class BlockListDir : SysDir
{
    private SysFilesystem _fs = null!;
    private Credentials _creds = null!;
    private BlockDirKey _key;

    public static KInode New(IContext ctx, SysFilesystem fs, Credentials creds, BlockDirKey key) =>
        fs.InitDir(ctx, creds, new BlockListDir { _fs = fs, _creds = creds, _key = key }, null);

    private static string Format(BlockDirKey key, Device d) => key switch
    {
        BlockDirKey.ByDiskName => d.Name,
        BlockDirKey.ByDiskNumber => $"{d.Major}:{d.Minor}",
        _ => "",
    };

    internal static BlockRegistry BlockDisks(IContext ctx) => BlockdevPkg.Of(KernelT.KernelFromContext(ctx)!.VFS());

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        inode = null;
        BlockRegistry registry = BlockDisks(ctx);
        string n = System.Text.Encoding.UTF8.GetString(name);
        foreach (Device disk in registry.Devices())
        {
            if (Format(_key, disk) == n)
            {
                inode = DiskDir.New(ctx, _fs, _creds, registry, disk);
                return Errno.NOERRNO;
            }
        }
        return Errno.ENOENT;
    }

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        Device[] disks = BlockDisks(ctx).Devices();
        long @base = offset - relOffset;
        for (int i = (int)relOffset; i < disks.Length; i++)
        {
            var dirent = new Dirent
            {
                Name = ByteString.FromString(Format(_key, disks[i])),
                Type = Linux.DT_DIR,
                Ino = _fs.NextIno(),
                NextOff = @base + i + 1,
            };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                newOffset = @base + i;
                return err;
            }
        }
        newOffset = @base + disks.Length;
        return Errno.NOERRNO;
    }
}

/// <summary>The directory of one disk (Go diskDir).</summary>
internal sealed partial class DiskDir : SysDir
{
    private string _diskName = "";
    private uint _major;
    private uint _minor;
    private BlockRegistry? _registry;
    private Device? _disk;

    public static KInode New(IContext ctx, SysFilesystem fs, Credentials creds, BlockRegistry registry, Device disk)
    {
        string readOnly = disk.ReadOnly ? "1" : "0";
        string sectorSize = BlockdevPkg.SectorSize.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var contents = new Dictionary<string, KInode>
        {
            ["dev"] = DiskFile.Constant(ctx, fs, creds, $"{disk.Major}:{disk.Minor}"),
            ["size"] = DiskFile.New(ctx, fs, creds, DiskFileKind.Size, disk.Name, ""),
            ["stat"] = DiskFile.New(ctx, fs, creds, DiskFileKind.Stat, disk.Name, ""),
            ["ro"] = DiskFile.Constant(ctx, fs, creds, readOnly),
            ["removable"] = DiskFile.Constant(ctx, fs, creds, "0"),
            ["hidden"] = DiskFile.Constant(ctx, fs, creds, "0"),
            ["alignment_offset"] = DiskFile.Constant(ctx, fs, creds, "0"),
            ["queue"] = fs.NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["scheduler"] = DiskFile.Constant(ctx, fs, creds, "[none]"),
                ["rotational"] = DiskFile.Constant(ctx, fs, creds, "0"),
                ["logical_block_size"] = DiskFile.Constant(ctx, fs, creds, sectorSize),
                ["physical_block_size"] = DiskFile.Constant(ctx, fs, creds, sectorSize),
                ["hw_sector_size"] = DiskFile.Constant(ctx, fs, creds, sectorSize),
            }),
        };
        var d = new DiskDir
        {
            _diskName = disk.Name,
            _major = disk.Major,
            _minor = disk.Minor,
            _registry = registry,
            _disk = disk,
        };
        return fs.InitDir(ctx, creds, d, contents);
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name)
    {
        if (_registry is not null && _disk is not null)
        {
            return _registry.Find(_disk.Name) == _disk;
        }
        Device? got = BlockListDir.BlockDisks(ctx).Find(_diskName);
        return got is not null && got.Major == _major && got.Minor == _minor;
    }
}

internal enum DiskFileKind
{
    Constant,
    Size,
    Stat,
}

/// <summary>A file of a disk directory (Go diskFile).</summary>
internal sealed partial class DiskFile : DynamicBytesFile, IDynamicBytesSource
{
    private DiskFileKind _kind;
    private string _diskName = "";
    private string _constant = "";

    public static KInode New(IContext ctx, SysFilesystem fs, Credentials creds, DiskFileKind kind, string diskName, string constant)
    {
        var f = new DiskFile { _kind = kind, _diskName = diskName, _constant = constant };
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), f, new FileMode(0x124 /* 0444 */));
        return f;
    }

    public static KInode Constant(IContext ctx, SysFilesystem fs, Credentials creds, string value) =>
        New(ctx, fs, creds, DiskFileKind.Constant, "", value);

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        switch (_kind)
        {
            case DiskFileKind.Constant:
                ProcText.WriteString(buf, _constant);
                ProcText.WriteByte(buf, (byte)'\n');
                return Errno.NOERRNO;
            case DiskFileKind.Size:
            {
                Device? disk = BlockListDir.BlockDisks(ctx).Find(_diskName);
                if (disk is null)
                {
                    return Errno.ENOENT;
                }
                ProcText.WriteUint(buf, disk.Sectors());
                ProcText.WriteByte(buf, (byte)'\n');
                return Errno.NOERRNO;
            }
            case DiskFileKind.Stat:
            {
                Device? disk = BlockListDir.BlockDisks(ctx).Find(_diskName);
                if (disk is null)
                {
                    return Errno.ENOENT;
                }
                ulong[] fields = (disk.Stats?.Snapshot() ?? default).Fields();
                for (int i = 0; i < fields.Length; i++)
                {
                    if (i > 0)
                    {
                        ProcText.WriteByte(buf, (byte)' ');
                    }
                    ProcText.WriteUintPadded(buf, fields[i], 8);
                }
                ProcText.WriteByte(buf, (byte)'\n');
                return Errno.NOERRNO;
            }
            default:
                return Errno.EINVAL;
        }
    }
}

/// <summary>/sys/fs/bpf, the bpffs mount point (Go bpfMountDir).</summary>
internal sealed partial class BPFMountDir : SysDir, IEmptyDirInode
{
    /// <inheritdoc/>
    public bool IsEmptyDir() => true;
}

/// <summary>The bpf filesystem type (Go BPFFilesystemType).</summary>
public sealed partial class BPFFilesystemType : IFilesystemType
{
    /// <summary>The name of the bpf filesystem.</summary>
    public const string BPFName = "bpf";

    internal const ulong BpfFSMagic = 0xcafe4a11;

    /// <inheritdoc/>
    public string Name() => BPFName;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var bfs = new BPFFilesystem(devMinor) { MaxCachedDentries = Sys.DefaultMaxCachedDentries };
        bfs.VFSFilesystem().Init(vfsObj, this, bfs);
        BPFDir rootDir = bfs.NewBPFDir(ctx, creds, Linux.ModeSticky | 0x1FF /* 0777 */);
        bfs.Root = rootDir;
        var rootD = new KDentry();
        rootD.InitRoot(bfs, rootDir);
        fs = bfs.VFSFilesystem();
        root = rootD.VFSDentry();
        return Errno.NOERRNO;
    }
}

/// <summary>A bpf filesystem (Go bpfFilesystem).</summary>
internal sealed partial class BPFFilesystem(uint devMinor) : SysFilesystem(devMinor)
{
    /// <inheritdoc/>
    public override string MountOptions() => "";

    /// <summary>Returns a directory (Go bpfFilesystem.newBPFDir).</summary>
    public BPFDir NewBPFDir(IContext ctx, Credentials creds, uint mode)
    {
        var d = new BPFDir(this);
        d.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode((ushort)(Linux.ModeDirectory | mode)));
        d.Children.Init(new OrderedChildrenOptions { Writable = true });
        d.InitRefs();
        return d;
    }
}

/// <summary>A writable bpffs directory (Go bpfDir). Only directories can be created.</summary>
internal sealed partial class BPFDir(BPFFilesystem fs) : SysDir
{
    internal BPFFilesystem SavedFs => fs;

    /// <inheritdoc/>
    public override bool Keep() => true;

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem vfs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(BPFFilesystemType.BpfFSMagic);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem vfs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, vfs, creds, opts);

    /// <inheritdoc/>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out KInode? inode)
    {
        uint mode = (uint)(opts.Mode.Value & Linux.PermissionsMask);
        Errno err = Children.Inserter(name, () =>
        {
            IncLinks(1);
            return fs.NewBPFDir(ctx, AuthPkg.CredentialsFromContext(ctx), mode);
        }, out inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        TouchCMtime(ctx);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno RmDir(IContext ctx, ByteString name, KInode child)
    {
        Errno err = Children.RmDir(ctx, name, child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        DecLinks();
        TouchCMtime(ctx);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Unlink(IContext ctx, ByteString name, KInode child) => Errno.EISDIR;
}
