// The stateify code of pkg/sentry/fsimpl/sys (sys_state_autogen.go,
// sys_xplat_state_autogen.go, and save_restore.go).

using Gvx.Sentry.StateModel;
using Gvx.State;
using KCreds = Gvx.Sentry.Kernel.Auth.Credentials;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Sys;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Sys;

public sealed partial class FilesystemType
{
    internal M.FilesystemType ToModel(ModelSaver s) =>
        s.TryGet(this, out M.FilesystemType m) ? m : s.Add(this, new M.FilesystemType());

    internal static FilesystemType? Load(ModelLoader l, M.FilesystemType? m) => l.Obj(m, _ => new FilesystemType(), static (_, _) => { });
}

internal partial class SysFilesystem : Vfs.IFilesystemImplPrepareSave
{
    /// <summary>Cached dentries are recreated on demand after a restore, so a save drops them (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx) => EvictCachedDentries(ctx);

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (this is BPFFilesystem b)
        {
            return b.ToBpfModel(s).filesystem;
        }
        if (GetType() != typeof(SysFilesystem))
        {
            throw new StateException($"{GetType().FullName} is not saved by the port");
        }
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        FillSysModel(s, m);
        m.root = Root?.DirModel(s);
        return m;
    }

    /// <summary>Fills the fields of m but the root.</summary>
    internal void FillSysModel(ModelSaver s, M.Filesystem m)
    {
        FillKernfsModel(s, m.Filesystem_);
        m.devMinor = DevMinor;
        m.productName = S.S(ProductName);
    }

    internal static SysFilesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        if (m.enableTPUProxyPaths)
        {
            throw new StateException("sysfs TPU proxy paths are not restored by the port");
        }
        var fs = new SysFilesystem(m.devMinor);
        fs.AddKernfsModel(l, m.Filesystem_);
        return fs;
    }, (fs, m) =>
    {
        fs.FillKernfsFromModel(l, m.Filesystem_);
        fs.ProductName = L.Str(m.productName);
        fs.Root = SysDir.LoadDir(l, m.root);
    });
}

internal partial class SysDir
{
    /// <summary>Fills m, the sys.dir that the model of this directory (or of a derived one) holds.</summary>
    internal void FillDirModel(ModelSaver s, M.Dir m)
    {
        m.dirRefs = new M.DirRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.InodeAttrs = AttrsModel();
        m.InodeWatches = WatchesModel(s);
        m.OrderedChildren = ChildrenModel(s);
        m.locks = _locks.ToModel(s);
    }

    /// <summary>Registers the inline models of m that file descriptions point to.</summary>
    internal void AddDirModel(ModelLoader l, M.Dir m) => global::Gvx.Sentry.Vfs.FileLocks.AddInline(l, m.locks, _locks);

    /// <summary>Loads m, the sys.dir of this directory's model.</summary>
    internal void FillDirFromModel(ModelLoader l, M.Dir m)
    {
        _refs.LoadRefs(this, m.dirRefs.refCount.value);
        AttrsFromModel(m.InodeAttrs);
        WatchesFromModel(l, m.InodeWatches);
        ChildrenFromModel(l, m.OrderedChildren);
    }

    /// <summary>The model of a plain directory (Go *dir).</summary>
    internal M.Dir DirModel(ModelSaver s)
    {
        if (GetType() != typeof(SysDir))
        {
            throw new StateException($"sysfs {GetType().Name} is not a plain directory");
        }
        if (s.TryGet(this, out M.Dir m))
        {
            return m;
        }
        m = s.Add(this, new M.Dir());
        FillDirModel(s, m);
        return m;
    }

    internal static SysDir? LoadDir(ModelLoader l, M.Dir? m) => l.Obj(m, m =>
    {
        var d = new SysDir();
        d.AddDirModel(l, m);
        return d;
    }, (d, m) => d.FillDirFromModel(l, m));
}

internal sealed partial class LazyDir
{
    internal M.LazyDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.LazyDir m))
        {
            return m;
        }
        m = s.Add(this, new M.LazyDir());
        FillDirModel(s, m.dir);
        m.fs = Fs.ToModel(s);
        m.creds = Creds.ToModel(s);
        m.cores = Cores;
        m.cpu = Cpu;
        m.populated = S.B(Populated);
        return m;
    }

    internal static LazyDir? Load(ModelLoader l, M.LazyDir? m) => l.Obj(m, m =>
    {
        var d = new LazyDir(SysFilesystem.Load(l, m.fs)!, KCreds.Load(l, m.creds)!, (uint)m.cores, (int)m.cpu);
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) =>
    {
        d.FillDirFromModel(l, m.dir);
        d.Populated = L.B(m.populated);
    });
}

internal sealed partial class CgroupDir
{
    internal M.CgroupDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupDir m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupDir());
        FillDirModel(s, m.dir);
        return m;
    }

    internal static CgroupDir? Load(ModelLoader l, M.CgroupDir? m) => l.Obj(m, m =>
    {
        var d = new CgroupDir();
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) => d.FillDirFromModel(l, m.dir));
}

internal sealed partial class BPFMountDir
{
    internal M.BpfMountDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.BpfMountDir m))
        {
            return m;
        }
        m = s.Add(this, new M.BpfMountDir());
        FillDirModel(s, m.dir);
        return m;
    }

    internal static BPFMountDir? Load(ModelLoader l, M.BpfMountDir? m) => l.Obj(m, m =>
    {
        var d = new BPFMountDir();
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) => d.FillDirFromModel(l, m.dir));
}

internal sealed partial class BlockListDir
{
    internal M.BlockListDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.BlockListDir m))
        {
            return m;
        }
        m = s.Add(this, new M.BlockListDir());
        FillDirModel(s, m.dir);
        m.fs = _fs.ToModel(s);
        m.creds = _creds.ToModel(s);
        m.key = (long)_key;
        return m;
    }

    internal static BlockListDir? Load(ModelLoader l, M.BlockListDir? m) => l.Obj(m, m =>
    {
        var d = new BlockListDir();
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) =>
    {
        d.FillDirFromModel(l, m.dir);
        d._fs = SysFilesystem.Load(l, m.fs)!;
        d._creds = KCreds.Load(l, m.creds)!;
        d._key = (BlockDirKey)m.key;
    });
}

internal sealed partial class NetClassDir
{
    internal M.NetClassDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NetClassDir m))
        {
            return m;
        }
        m = s.Add(this, new M.NetClassDir());
        FillDirModel(s, m.dir);
        m.fs = _fs.ToModel(s);
        m.creds = _creds.ToModel(s);
        return m;
    }

    internal static NetClassDir? Load(ModelLoader l, M.NetClassDir? m) => l.Obj(m, m =>
    {
        var d = new NetClassDir();
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) =>
    {
        d.FillDirFromModel(l, m.dir);
        d._fs = SysFilesystem.Load(l, m.fs)!;
        d._creds = KCreds.Load(l, m.creds)!;
    });
}

internal sealed partial class CpuFile
{
    internal M.CpuFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CpuFile m))
        {
            return m;
        }
        m = s.Add(this, new M.CpuFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.maxCores = MaxCores;
        return m;
    }

    internal static CpuFile? Load(ModelLoader l, M.CpuFile? m) => l.Obj(m, m =>
    {
        var f = new CpuFile((uint)m.maxCores);
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class SysStaticFile
{
    internal M.StaticFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.StaticFile m))
        {
            return m;
        }
        m = s.Add(this, new M.StaticFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.StaticData = new StateModel.Sentry.Vfs.StaticData { Data = StaticData };
        return m;
    }

    internal static SysStaticFile? Load(ModelLoader l, M.StaticFile? m) => l.Obj(m, m =>
    {
        var f = new SysStaticFile(m.StaticData.Data);
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class HashsizeFile
{
    internal M.HashsizeFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.HashsizeFile m))
        {
            return m;
        }
        m = s.Add(this, new M.HashsizeFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.size = S.U32(Volatile.Read(ref _size));
        return m;
    }

    internal static HashsizeFile? Load(ModelLoader l, M.HashsizeFile? m) => l.Obj(m, m =>
    {
        var f = new HashsizeFile();
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) =>
    {
        f.DynamicBytesFileFromModel(l, m.DynamicBytesFile);
        Volatile.Write(ref f._size, m.size.value);
    });
}

internal sealed partial class MaxSetsFile
{
    internal M.MaxSetsFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.MaxSetsFile m))
        {
            return m;
        }
        m = s.Add(this, new M.MaxSetsFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        return m;
    }

    internal static MaxSetsFile? Load(ModelLoader l, M.MaxSetsFile? m) => l.Obj(m, m =>
    {
        var f = new MaxSetsFile();
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class XtRecentParam
{
    internal M.XtRecentParam ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.XtRecentParam m))
        {
            return m;
        }
        m = s.Add(this, new M.XtRecentParam());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.kind = (long)Kind;
        return m;
    }

    internal static XtRecentParam? Load(ModelLoader l, M.XtRecentParam? m) => l.Obj(m, m =>
    {
        var f = new XtRecentParam((XtRecentParamKind)m.kind);
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

/// <summary>Interface dispatch of the sysfs models.</summary>
internal static class SysModels
{
    /// <summary>The model of a sysfs object, or null if live is not one.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        FilesystemType t => t.ToModel(s),
        BPFFilesystem f => f.ToBpfModel(s),
        SysFilesystem f => f.ToModel(s),
        LazyDir d => d.ToModel(s),
        CgroupDir d => d.ToModel(s),
        BPFMountDir d => d.ToModel(s),
        BlockListDir d => d.ToModel(s),
        NetClassDir d => d.ToModel(s),
        NetLinkDir d => d.ToModel(s),
        DiskDir d => d.ToModel(s),
        BPFDir d => d.ToModel(s),
        BPFFilesystemType t => t.ToModel(s),
        NetLinkFile f => f.ToModel(s),
        DiskFile f => f.ToModel(s),
        ErrorFile f => f.ToModel(s),
        SysDir d => d.DirModel(s),
        CpuFile f => f.ToModel(s),
        SysStaticFile f => f.ToModel(s),
        HashsizeFile f => f.ToModel(s),
        MaxSetsFile f => f.ToModel(s),
        XtRecentParam f => f.ToModel(s),
        _ => null,
    };

    /// <summary>The live object of a sysfs model, or null if m is not one.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.FilesystemType t => FilesystemType.Load(l, t),
        M.Filesystem f => SysFilesystem.Load(l, f),
        M.LazyDir d => LazyDir.Load(l, d),
        M.CgroupDir d => CgroupDir.Load(l, d),
        M.BpfMountDir d => BPFMountDir.Load(l, d),
        M.BlockListDir d => BlockListDir.Load(l, d),
        M.NetClassDir d => NetClassDir.Load(l, d),
        M.NetLinkDir d => NetLinkDir.Load(l, d),
        M.DiskDir d => DiskDir.Load(l, d),
        M.BpfDir d => BPFDir.Load(l, d),
        M.BpfFilesystem f => BPFFilesystem.Load(l, f),
        M.BPFFilesystemType => l.Obj((M.BPFFilesystemType)m, _ => new BPFFilesystemType(), static (_, _) => { }),
        M.NetLinkFile f => NetLinkFile.Load(l, f),
        M.DiskFile f => DiskFile.Load(l, f),
        M.ErrorFile f => ErrorFile.Load(l, f),
        M.Dir d => SysDir.LoadDir(l, d),
        M.CpuFile f => CpuFile.Load(l, f),
        M.StaticFile f => SysStaticFile.Load(l, f),
        M.HashsizeFile f => HashsizeFile.Load(l, f),
        M.MaxSetsFile f => MaxSetsFile.Load(l, f),
        M.XtRecentParam f => XtRecentParam.Load(l, f),
        _ => null,
    };
}
