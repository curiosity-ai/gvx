// The stateify code of the sysfs link and disk directories and of bpffs
// (pkg/sentry/fsimpl/sys sys_xplat_state_autogen.go: netLinkDir,
// netLinkFile, diskDir, diskFile, bpfFilesystem, bpfDir, and errorFile).

using Gvx.Errors;
using Gvx.Sentry.StateModel;
using Gvx.State;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Sys;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Fsimpl.Sys;

internal sealed partial class NetLinkDir
{
    internal M.NetLinkDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NetLinkDir m))
        {
            return m;
        }
        m = s.Add(this, new M.NetLinkDir());
        FillDirModel(s, m.dir);
        m.link = S.S(_link);
        return m;
    }

    internal static NetLinkDir? Load(ModelLoader l, M.NetLinkDir? m) => l.Obj(m, m =>
    {
        var d = new NetLinkDir { _link = L.Str(m.link) };
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) => d.FillDirFromModel(l, m.dir));
}

internal sealed partial class NetLinkFile
{
    internal M.NetLinkFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.NetLinkFile m))
        {
            return m;
        }
        m = s.Add(this, new M.NetLinkFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.link = S.S(_link);
        m.kind = (long)_kind;
        m.statIndex = _statIndex;
        return m;
    }

    internal static NetLinkFile? Load(ModelLoader l, M.NetLinkFile? m) => l.Obj(m, m =>
    {
        var f = new NetLinkFile { _link = L.Str(m.link), _kind = (NetLinkFileKind)m.kind, _statIndex = (int)m.statIndex };
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class DiskDir
{
    internal M.DiskDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DiskDir m))
        {
            return m;
        }
        m = s.Add(this, new M.DiskDir());
        FillDirModel(s, m.dir);
        m.diskName = S.S(_diskName);
        m.major = _major;
        m.minor = _minor;
        return m;
    }

    // A loaded directory finds its disk by name, as Go's does.
    internal static DiskDir? Load(ModelLoader l, M.DiskDir? m) => l.Obj(m, m =>
    {
        var d = new DiskDir { _diskName = L.Str(m.diskName), _major = m.major, _minor = m.minor };
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) => d.FillDirFromModel(l, m.dir));
}

internal sealed partial class DiskFile
{
    internal M.DiskFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.DiskFile m))
        {
            return m;
        }
        m = s.Add(this, new M.DiskFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.kind = (long)_kind;
        m.diskName = S.S(_diskName);
        m.constant = S.S(_constant);
        return m;
    }

    internal static DiskFile? Load(ModelLoader l, M.DiskFile? m) => l.Obj(m, m =>
    {
        var f = new DiskFile { _kind = (DiskFileKind)m.kind, _diskName = L.Str(m.diskName), _constant = L.Str(m.constant) };
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

internal sealed partial class BPFFilesystem
{
    // Go's filesystem.root points into the root bpfDir (fs.root = &root.dir).
    internal M.BpfFilesystem ToBpfModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.BpfFilesystem m))
        {
            return m;
        }
        m = s.Add(this, new M.BpfFilesystem());
        FillSysModel(s, m.filesystem);
        if (Root is BPFDir root)
        {
            m.filesystem.root = root.ToModel(s).dir;
        }
        return m;
    }

    internal static BPFFilesystem? Load(ModelLoader l, M.BpfFilesystem? m) => l.Obj(m, m =>
    {
        var fs = new BPFFilesystem(m.filesystem.devMinor);
        l.Add(m.filesystem, fs);
        fs.AddKernfsModel(l, m.filesystem.Filesystem_);
        return fs;
    }, (fs, m) =>
    {
        fs.FillKernfsFromModel(l, m.filesystem.Filesystem_);
        fs.ProductName = L.Str(m.filesystem.productName);
        // The root is the bpfDir that holds m.filesystem.root inline.
        l.Late(() => fs.Root = l.TryGet(m.filesystem.root!, out SysDir root) ? root : throw new StateException("the bpffs root is not a bpfDir"));
    });
}

internal sealed partial class BPFDir
{
    internal M.BpfDir ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.BpfDir m))
        {
            return m;
        }
        m = s.Add(this, new M.BpfDir());
        FillDirModel(s, m.dir);
        m.fs = SavedFs.ToBpfModel(s);
        return m;
    }

    internal static BPFDir? Load(ModelLoader l, M.BpfDir? m) => l.Obj(m, m =>
    {
        var d = new BPFDir(BPFFilesystem.Load(l, m.fs)!);
        l.Add(m.dir, d);
        d.AddDirModel(l, m.dir);
        return d;
    }, (d, m) => d.FillDirFromModel(l, m.dir));
}

internal sealed partial class ErrorFile
{
    internal M.ErrorFile ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ErrorFile m))
        {
            return m;
        }
        m = s.Add(this, new M.ErrorFile());
        DynamicBytesFileModel(s, m.DynamicBytesFile);
        m.errno = (int)SavedErrno;
        return m;
    }

    internal static ErrorFile? Load(ModelLoader l, M.ErrorFile? m) => l.Obj(m, m =>
    {
        var f = new ErrorFile((Errno)(uint)m.errno);
        f.AddDynamicBytesFileModel(l, m.DynamicBytesFile);
        return f;
    }, (f, m) => f.DynamicBytesFileFromModel(l, m.DynamicBytesFile));
}

/// <summary>A bpffs mount names its type by a pointer to a copy (Go: GetFilesystem passes &amp;t).</summary>
public sealed partial class BPFFilesystemType
{
    internal M.BPFFilesystemType ToModel(ModelSaver s) =>
        s.TryGet(this, out M.BPFFilesystemType m) ? m : s.Add(this, new M.BPFFilesystemType());
}
