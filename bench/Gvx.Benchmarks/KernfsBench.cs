using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Tests;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_kernfs_test.go. Both sides drive ktfs through the
// script interpreter's state.

[Config(typeof(PortConfig))]
public class KernfsBench
{
    private static readonly byte[] s_path = "/k/static/sub/deep"u8.ToArray();

    private VtState _st = null!;
    private FileDescription _dir = null!;
    private readonly CountingCallback _cb = new();

    private sealed class CountingCallback : IIterDirentsCallback
    {
        public long N;

        public Errno Handle(Dirent dirent)
        {
            N++;
            return Errno.NOERRNO;
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        var kt = new KtState();
        foreach (string cmd in new[] { "newkt", "mkdir /k 0755", "mount kt0 /k type=ktfs data=cache=16", "stat /k/static/sub/deep", "open d /k rdonly|directory 0" })
        {
            string r = kt.Run(cmd);
            if (!r.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(cmd + " " + r);
            }
        }
        _st = kt.Vt;
        _dir = _st.FdOf("d");
    }

    [Benchmark(Description = "Kernfs/Lookup")]
    public void Lookup()
    {
        VirtualDentry root = _st.Roots[0];
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(s_path), FollowFinalSymlink = true };
        Errno err = _st.VfsObj.GetDentryAt(_st.Ctx, _st.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
        vd.DecRef(_st.Ctx);
    }

    [Benchmark(Description = "Kernfs/Readdir")]
    public long Readdir()
    {
        Errno err = _dir.Seek(_st.Ctx, 0, Linux.SEEK_SET, out _);
        if (err == Errno.NOERRNO)
        {
            err = _dir.IterDirents(_st.Ctx, _cb);
        }
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
        return _cb.N;
    }
}
