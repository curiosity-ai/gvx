// The stateify code of the file descriptions of pkg/sentry/devices/memdev
// (memdev_state_autogen.go): /dev/null, /dev/zero, /dev/full, and
// /dev/random and /dev/urandom.

using Gvx.Sentry.StateModel;
using M = Gvx.Sentry.StateModel.Sentry.Devices.Memdev;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Devices.Memdev;

/// <summary>Converts memdev file descriptions to their models and back.</summary>
internal static class MemdevModels
{
    /// <summary>The vfsfd model of a memdev file description, or null if impl is not one.</summary>
    internal static MV.FileDescription? VfsfdModel(ModelSaver s, Vfs.FileDescriptionImpl impl) => impl switch
    {
        NullFD f => Model<M.NullFD>(s, f, m => m.vfsfd).vfsfd,
        ZeroFD f => Model<M.ZeroFD>(s, f, m => m.vfsfd).vfsfd,
        FullFD f => Model<M.FullFD>(s, f, m => m.vfsfd).vfsfd,
        RandomFD f => Model<M.RandomFD>(s, f, m => m.vfsfd, m => m.off = S.I64(f.Off)).vfsfd,
        _ => null,
    };

    /// <summary>The model of a memdev file description, or null if live is not one.</summary>
    internal static object? Model(ModelSaver s, object live) => live switch
    {
        NullFD f => Model<M.NullFD>(s, f, m => m.vfsfd),
        ZeroFD f => Model<M.ZeroFD>(s, f, m => m.vfsfd),
        FullFD f => Model<M.FullFD>(s, f, m => m.vfsfd),
        RandomFD f => Model<M.RandomFD>(s, f, m => m.vfsfd, m => m.off = S.I64(f.Off)),
        _ => null,
    };

    /// <summary>The live file description of a memdev model, or null if m is not one.</summary>
    internal static object? Live(ModelLoader l, object m) => m switch
    {
        M.NullFD n => Load(l, n, _ => new NullFD(), n => n.vfsfd),
        M.ZeroFD z => Load(l, z, _ => new ZeroFD(), z => z.vfsfd),
        M.FullFD f => Load(l, f, _ => new FullFD(), f => f.vfsfd),
        M.RandomFD r => Load(l, r, r =>
        {
            var fd = new RandomFD();
            fd.Off = r.off.value;
            return fd;
        }, r => r.vfsfd),
        _ => null,
    };

    private static TM Model<TM>(ModelSaver s, MemFD f, Func<TM, MV.FileDescription> vfsfd, Action<TM>? fill = null)
        where TM : class, new()
    {
        if (s.TryGet(f, out TM m))
        {
            return m;
        }
        m = s.Add(f, new TM());
        f.Vfsfd.FillModel(s, vfsfd(m));
        fill?.Invoke(m);
        return m;
    }

    private static MemFD? Load<TM>(ModelLoader l, TM m, Func<TM, MemFD> create, Func<TM, MV.FileDescription> vfsfd)
        where TM : class => l.Obj(m, m =>
        {
            MemFD fd = create(m);
            l.Add(vfsfd(m), fd.Vfsfd);
            return fd;
        }, (fd, m) => fd.Vfsfd.FromModel(l, vfsfd(m)));
}
