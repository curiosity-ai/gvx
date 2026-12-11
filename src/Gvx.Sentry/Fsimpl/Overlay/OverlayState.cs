// The stateify code of pkg/sentry/fsimpl/overlay (overlay_state_autogen.go,
// overlay_xplat_state_autogen.go, save_restore.go, and PrepareSave of
// dentry_cache_xplat.go): the filesystem, its dentries, and its file
// descriptions convert to the generated state model and back.
//
// Go backs a dentry's lowerVDs with its inline one-element array until a
// second lower layer is appended; the model does the same, so the saved
// slice points into the dentry as Go's does. The unused dentry cache is not
// saved (Go: state:"nosave"); PrepareSave drains it first.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.StateModel;
using Gvx.Sentry.Vfs;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Overlay;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Overlay;

/// <summary>The interface dispatch of the overlay models (ModelDispatch and ModelLoad).</summary>
internal static class OverlayModels
{
    /// <summary>The model of a live overlay object that a Go interface holds, or null.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        Filesystem f => f.ToModel(s),
        Dentry d => d.ToModel(s),
        IORegularFileFD fd => fd.ToModel(s),
        RegularFileFD fd => fd.ToModel(s),
        DirectoryFD fd => fd.ToModel(s),
        FilesystemType => s.TryGet(live, out M.FilesystemType t) ? t : s.Add(live, new M.FilesystemType()),
        _ => null,
    };

    /// <summary>The live object of an overlay model that a Go interface holds, or null.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.Filesystem f => Filesystem.Load(l, f),
        M.Dentry d => Dentry.Load(l, d),
        M.IoRegularFileFD fd => IORegularFileFD.Load(l, fd),
        M.RegularFileFD fd => RegularFileFD.Load(l, fd),
        M.DirectoryFD fd => DirectoryFD.Load(l, fd),
        M.FilesystemType t => l.Obj(t, _ => new FilesystemType(), static (_, _) => { }),
        _ => null,
    };

    /// <summary>The model of a vfs.FileDescription that an overlay FD holds, if any.</summary>
    internal static MV.FileDescription? FileDescriptionModel(ModelSaver s, FileDescriptionImpl impl) => impl switch
    {
        IORegularFileFD f => f.ToModel(s).regularFileFD.fileDescription.vfsfd,
        RegularFileFD f => f.ToModel(s).fileDescription.vfsfd,
        DirectoryFD f => f.ToModel(s).fileDescription.vfsfd,
        _ => null,
    };

    // Go's directoryFD.dirents shares the dentry's dirents slice, so the
    // saved arrays and the loaded lists are shared the same way.
    internal static MV.Dirent[] DirentsModel(ModelSaver s, List<Dirent> ds)
    {
        if (s.TryGet(ds, out MV.Dirent[] a))
        {
            return a;
        }
        // Go appends to a two-element literal (getDirentsLocked).
        a = s.Add(ds, new MV.Dirent[GrowCap(2, ds.Count, 40)]);
        for (int i = 0; i < ds.Count; i++)
        {
            Dirent d = ds[i];
            a[i] = new MV.Dirent { Name = d.Name, Type = d.Type, Ino = d.Ino, NextOff = d.NextOff };
        }
        return a;
    }

    internal static List<Dirent>? DirentsLive(ModelLoader l, GoSlice<MV.Dirent> m)
    {
        if (m.Array is null)
        {
            return null;
        }
        if (l.TryGet(m.Array, out List<Dirent> ds))
        {
            return ds;
        }
        ds = l.Add(m.Array, new List<Dirent>(m.Length));
        foreach (MV.Dirent d in m.Span)
        {
            ds.Add(new Dirent { Name = d.Name, Type = d.Type, Ino = d.Ino, NextOff = d.NextOff });
        }
        return ds;
    }

    internal static MV.VirtualDentry[] VDs(ModelSaver s, VirtualDentry[] vds)
    {
        var a = new MV.VirtualDentry[vds.Length];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = vds[i].ToModel(s);
        }
        return a;
    }

    internal static VirtualDentry[] VDsLive(ModelLoader l, ReadOnlySpan<MV.VirtualDentry> m)
    {
        var a = new VirtualDentry[m.Length];
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = m[i].FromModel(l);
        }
        return a;
    }

    // The capacity of a slice of elemSize-byte elements with pointers after
    // appending one element at a time from capacity start to n elements.
    internal static int GrowCap(int start, int n, long elemSize)
    {
        long c = start;
        for (long len = start + 1; len <= n; len++)
        {
            if (len > c)
            {
                c = GoSliceGrowth.Cap(c, len, elemSize, noscan: false);
            }
        }
        return (int)c;
    }
}

public sealed partial class FilesystemType;

internal sealed partial class Filesystem : IFilesystemImplPrepareSave
{
    /// <summary>Drains the unused dentry cache, which is not saved (Go: PrepareSave).</summary>
    public void PrepareSave(IContext ctx) => DrainUnusedDentries(ctx, false);

    internal M.Filesystem ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Filesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.Filesystem());
        Vfsfs.FillModel(s, m.vfsfs);
        m.opts = new M.FilesystemOptions
        {
            UpperRoot = Opts.UpperRoot.ToModel(s),
            LowerRoots = Opts.LowerRoots is null ? default : OverlayModels.VDs(s, Opts.LowerRoots),
            DirDevMajor = Opts.DirDevMajor,
            DirDevMinor = Opts.DirDevMinor,
            Scratch = Opts.Scratch,
        };
        m.creds = Creds.ToModel(s);
        m.xattrPrefix = S.S(XattrPrefix);
        m.xattrOpaque = S.S(XattrOpaque);
        lock (_createCredsMu)
        {
            if (_createCreds is not null)
            {
                m.createCreds = [];
                foreach ((CreateCredsKey k, Credentials c) in _createCreds)
                {
                    m.createCreds[new M.CreateCredsKey { uid = k.Uid.Value, gid = k.Gid.Value }] = c.ToModel(s);
                }
            }
        }
        m.dirDevMinor = DirDevMinor;
        m.dirDevMajor = DirDevMajor;
        DevMu.RLock();
        m.lowerDevMinors = [];
        foreach ((LayerDevNumber k, uint v) in _lowerDevMinors)
        {
            m.lowerDevMinors[new M.LayerDevNumber { major = k.Major, minor = k.Minor }] = v;
        }
        DevMu.RUnlock();
        lock (_dirInoCacheMu)
        {
            m.dirInoCache = [];
            foreach ((LayerDevNoAndIno k, ulong v) in _dirInoCache)
            {
                m.dirInoCache[DirInoModel(k)] = v;
            }
            m.lastDirIno = _lastDirIno;
        }
        m.noxattr = Noxattr;
        m.noxattrInconclusive = NoxattrInconclusive;
        m.maxFilenameLen = MaxFilenameLen;
        m.stackDepth = StackDepth;
        return m;
    }

    internal static M.LayerDevNoAndIno DirInoModel(LayerDevNoAndIno k) =>
        new() { layerDevNumber = new M.LayerDevNumber { major = k.Major, minor = k.Minor }, ino = k.Ino };

    internal static LayerDevNoAndIno DirInoLive(M.LayerDevNoAndIno m) => new(m.layerDevNumber.major, m.layerDevNumber.minor, m.ino);

    internal static Filesystem? Load(ModelLoader l, M.Filesystem? m) => l.Obj(m, m =>
    {
        var opts = new FilesystemOptions
        {
            UpperRoot = m.opts.UpperRoot.FromModel(l),
            LowerRoots = m.opts.LowerRoots.Array is null ? null : OverlayModels.VDsLive(l, m.opts.LowerRoots.Span),
            DirDevMajor = m.opts.DirDevMajor,
            DirDevMinor = m.opts.DirDevMinor,
            Scratch = m.opts.Scratch,
        };
        var fs = new Filesystem(opts, Credentials.Load(l, m.creds)!, L.Str(m.xattrPrefix), m.dirDevMajor, m.dirDevMinor, (int)m.stackDepth);
        l.Add(m.vfsfs, fs.Vfsfs);
        return fs;
    }, (fs, m) =>
    {
        fs.Vfsfs.FromModel(l, m.vfsfs);
        if (m.createCreds is not null)
        {
            fs._createCreds = [];
            foreach ((M.CreateCredsKey k, StateModel.Sentry.Kernel.Auth.Credentials? c) in m.createCreds)
            {
                fs._createCreds[new CreateCredsKey(new KUID(k.uid), new KGID(k.gid))] = Credentials.Load(l, c)!;
            }
        }
        if (m.lowerDevMinors is not null)
        {
            foreach ((M.LayerDevNumber k, uint v) in m.lowerDevMinors)
            {
                fs._lowerDevMinors[new LayerDevNumber(k.major, k.minor)] = v;
            }
        }
        if (m.dirInoCache is not null)
        {
            foreach ((M.LayerDevNoAndIno k, ulong v) in m.dirInoCache)
            {
                fs._dirInoCache[DirInoLive(k)] = v;
            }
        }
        fs._lastDirIno = m.lastDirIno;
        fs.Noxattr = m.noxattr;
        fs.NoxattrInconclusive = m.noxattrInconclusive;
        fs.MaxFilenameLen = m.maxFilenameLen;
    });
}

internal sealed partial class Dentry
{
    internal M.Dentry ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Dentry m))
        {
            return m;
        }
        m = s.Add(this, new M.Dentry());
        Vfsd.FillModel(s, m.vfsd);
        m.refs = S.I64(Volatile.Read(ref Refs));
        m.fs = Fs.ToModel(s);
        m.mode = S.U32(Mode);
        m.accessACL = Vfs.PosixACLModels.ToModel(AccessACL, s);
        m.defaultACL = Vfs.PosixACLModels.ToModel(DefaultACL, s);
        m.uid = S.U32(Uid);
        m.gid = S.U32(Gid);
        m.copiedUp = S.U32((uint)Volatile.Read(ref CopiedUp));
        m.parent = Parent?.ToModel(s);
        m.name = Name;
        DirMu.RLock();
        try
        {
            if (Children is not null)
            {
                m.children = [];
                foreach ((ByteString name, Dentry child) in Children)
                {
                    m.children[name] = child.ToModel(s);
                }
            }
            if (Dirents is not null)
            {
                m.dirents = new GoSlice<MV.Dirent>(OverlayModels.DirentsModel(s, Dirents), Dirents.Count);
            }
        }
        finally
        {
            DirMu.RUnlock();
        }
        m.upperVD = UpperVD.ToModel(s);
        VirtualDentry[] lower = LowerVDs;
        if (lower.Length <= 1)
        {
            // Go: lowerVDs = inlineLowerVDs[:0], then one append.
            if (lower.Length == 1)
            {
                m.inlineLowerVDs[0] = lower[0].ToModel(s);
            }
            m.lowerVDs = new GoSlice<MV.VirtualDentry>(m.inlineLowerVDs, lower.Length);
        }
        else
        {
            // Appends past the inline array: the first one copied it.
            m.inlineLowerVDs[0] = lower[0].ToModel(s);
            var a = new MV.VirtualDentry[OverlayModels.GrowCap(1, lower.Length, 16)];
            for (int i = 0; i < lower.Length; i++)
            {
                a[i] = lower[i].ToModel(s);
            }
            m.lowerVDs = new GoSlice<MV.VirtualDentry>(a, lower.Length);
        }
        m.devMajor = S.U32(DevMajor);
        m.devMinor = S.U32(DevMinor);
        m.ino = S.U64(Ino);
        lock (MapsMu)
        {
            m.lowerMappings = LowerMappings.ToModel(s);
        }
        m.wrappedMappable = s.Iface(Volatile.Read(ref WrappedMappable));
        m.isMappable = S.U32((uint)Volatile.Read(ref IsMappableFlag));
        m.locks = Locks.ToModel(s);
        m.writeCount = WriteCountObj.ToModel();
        m.watches = WatchesOrNull?.ToModel(s) ?? default;
        m.dirInoHash = Filesystem.DirInoModel(DirInoHash);
        m.landlockLinked = LandlockLinked;
        return m;
    }

    internal static Dentry? Load(ModelLoader l, M.Dentry? m) => l.Obj(m, m =>
    {
        var d = new Dentry(Filesystem.Load(l, m.fs)!);
        l.Add(m.vfsd, d.Vfsd);
        FileLocks.AddInline(l, m.locks, d.Locks);
        return d;
    }, (d, m) =>
    {
        d.Vfsd.FromModel(l, m.vfsd);
        Volatile.Write(ref d.Refs, m.refs.value);
        d.Mode = m.mode.value;
        d.Uid = m.uid.value;
        d.Gid = m.gid.value;
        d.AccessACL = Vfs.PosixACLModels.Load(l, m.accessACL);
        d.DefaultACL = Vfs.PosixACLModels.Load(l, m.defaultACL);
        d.CopiedUp = (int)m.copiedUp.value;
        d.Parent = Load(l, m.parent);
        d.Name = m.name;
        if (m.children is not null)
        {
            d.Children = new Dictionary<ByteString, Dentry>(Kernfs.NameComparer.Instance);
            foreach ((ByteString name, M.Dentry? child) in m.children)
            {
                d.Children[name] = Load(l, child)!;
            }
        }
        d.Dirents = OverlayModels.DirentsLive(l, m.dirents);
        d.UpperVD = m.upperVD.FromModel(l);
        d.LowerVDs = OverlayModels.VDsLive(l, m.lowerVDs.Span);
        d.DevMajor = m.devMajor.value;
        d.DevMinor = m.devMinor.value;
        d.Ino = m.ino.value;
        d.LowerMappings.FromModel(l, m.lowerMappings);
        d.WrappedMappable = (Memmap.IMappable?)ModelLoad.Iface(l, m.wrappedMappable);
        d.IsMappableFlag = (int)m.isMappable.value;
        d.WriteCountObj.FromModel(m.writeCount);
        d._watches = Vfs.Watches.Load(l, m.watches);
        d.DirInoHash = Filesystem.DirInoLive(m.dirInoHash);
        d.LandlockLinked = m.landlockLinked;
    });
}

internal abstract partial class OverlayFD
{
    // Fills m, the overlay.fileDescription that the model of the
    // implementation holds inline.
    internal void FillFdModel(ModelSaver s, M.FileDescription m)
    {
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new MV.LockFD { locks = Locks()?.ToModel(s) };
    }

    // The dentry of a saved overlay FD: Go finds it through the file
    // description's.
    internal static Dentry FdDentry(ModelLoader l, M.FileDescription m) =>
        (Dentry)ModelLoad.Iface(l, m.vfsfd.vd.dentry!.impl)!;
}

internal sealed partial class DirectoryFD
{
    internal M.DirectoryFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DirectoryFD m))
        {
            return m;
        }
        m = s.Add(this, new M.DirectoryFD());
        FillFdModel(s, m.fileDescription);
        lock (_mu)
        {
            m.off = _off;
            if (_dirents is not null)
            {
                m.dirents = new GoSlice<MV.Dirent>(OverlayModels.DirentsModel(s, _dirents), _dirents.Count);
            }
        }
        return m;
    }

    internal static DirectoryFD? Load(ModelLoader l, M.DirectoryFD? m) => l.Obj(m, m =>
    {
        var fd = new DirectoryFD(FdDentry(l, m.fileDescription));
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) =>
    {
        fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd);
        fd._off = m.off;
        fd._dirents = OverlayModels.DirentsLive(l, m.dirents);
    });
}

internal partial class RegularFileFD
{
    internal M.RegularFileFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.RegularFileFD m))
        {
            return m;
        }
        return FillModel(s, s.Add(this, new M.RegularFileFD()));
    }

    internal M.RegularFileFD FillModel(ModelSaver s, M.RegularFileFD m)
    {
        FillFdModel(s, m.fileDescription);
        lock (Mu)
        {
            m.copiedUp = CopiedUpFD;
            m.cachedFD = CachedFD?.ToModel(s);
            m.cachedFlags = _cachedFlags;
        }
        return m;
    }

    internal static RegularFileFD? Load(ModelLoader l, M.RegularFileFD? m) => l.Obj(m, m =>
    {
        var fd = new RegularFileFD(FdDentry(l, m.fileDescription), m.copiedUp, FileDescription.Load(l, m.cachedFD)!, m.cachedFlags);
        l.Add(m.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.fileDescription.vfsfd));
}

internal sealed partial class IORegularFileFD
{
    internal new M.IoRegularFileFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.IoRegularFileFD m))
        {
            return m;
        }
        m = s.Add(this, new M.IoRegularFileFD());
        FillModel(s, m.regularFileFD);
        return m;
    }

    internal static IORegularFileFD? Load(ModelLoader l, M.IoRegularFileFD? m) => l.Obj(m, m =>
    {
        M.RegularFileFD r = m.regularFileFD;
        var fd = new IORegularFileFD(FdDentry(l, r.fileDescription), r.copiedUp, FileDescription.Load(l, r.cachedFD)!, r.cachedFlags);
        l.Add(r.fileDescription.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.regularFileFD.fileDescription.vfsfd));
}
