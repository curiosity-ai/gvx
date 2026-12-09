using System.Runtime.Versioning;
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Tests;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_hostfs_test.go. Both sides mount the fixed tree of
// the hostfs golden scripts through the script interpreter's state.

[Config(typeof(PortConfig))]
[SupportedOSPlatform("linux")]
public class HostfsBench
{
    private static readonly byte[] s_path = "/h/sub/b.txt"u8.ToArray();
    private static readonly byte[] s_missing = "/h/sub/missing.txt"u8.ToArray();

    private HostfsTestState _hs = null!;
    private VtState _st = null!;
    private FileDescription _file = null!;
    private readonly byte[] _buf = new byte[4096];
    private IOSequence _dst;

    [GlobalSetup]
    public void Setup()
    {
        _hs = new HostfsTestState();
        foreach (string cmd in new[] { "newvfs", "tree", "mkdir /h 755", "hostmount /h", "hstat /h/sub/b.txt", "open f /h/big.bin rdonly 0" })
        {
            string r = _hs.Run(cmd);
            if (!r.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(cmd + " " + r);
            }
        }
        _st = _hs.Vt;
        _file = _st.FdOf("f");
        _dst = IOSequence.OfBytes(_buf);
    }

    [GlobalCleanup]
    public void Cleanup() => _hs.Run("end");

    [Benchmark(Description = "Hostfs/Lookup")]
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

    // LookupMiss resolves a missing name: each lookup asks the host through
    // locateIn, the boundary of the name codec.
    [Benchmark(Description = "Hostfs/LookupMiss")]
    public void LookupMiss()
    {
        VirtualDentry root = _st.Roots[0];
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(s_missing), FollowFinalSymlink = true };
        if (_st.VfsObj.GetDentryAt(_st.Ctx, _st.Creds, ref pop, default, out _) == Errno.NOERRNO)
        {
            throw new InvalidOperationException("found");
        }
    }

    [Benchmark(Description = "Hostfs/Read4K")]
    public long Read4K()
    {
        Errno err = _file.PRead(_st.Ctx, _dst, 4096, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            throw new InvalidOperationException(err.ToString());
        }
        return n;
    }
}

// Twin of BenchmarkHostfsWorkspace: Workspace.Lookup (Go: Workspace.Stat)
// through the name codec and the host backend, without the VFS.
[Config(typeof(PortConfig))]
public class HostfsWorkspaceBench
{
    private string _dir = "";
    private Gvx.Sentry.Fsimpl.Hostfs.Workspace _w = null!;

    [GlobalSetup]
    public void Setup()
    {
        _dir = Directory.CreateTempSubdirectory("hostfs-wsbench-").FullName;
        Directory.CreateDirectory(Path.Combine(_dir, "sub", "Deep"));
        File.WriteAllText(Path.Combine(_dir, "sub", "Deep", "y"), "y");
        Errno err = Gvx.Sentry.Fsimpl.Hostfs.Workspace.OpenWorkspace(_dir, false, out Gvx.Sentry.Fsimpl.Hostfs.Workspace? w);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
        _w = w!;
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _w.Close();
        Directory.Delete(_dir, true);
    }

    [Benchmark(Description = "HostfsWorkspace/StatDeep")]
    public void StatDeep()
    {
        Gvx.Sentry.Fsimpl.Hostfs.Workspace.CleanRelativePath("sub/Deep/y", out string rel);
        if (_w.Lookup(rel, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("missing");
        }
    }

    [Benchmark(Description = "HostfsWorkspace/StatMiss")]
    public void StatMiss()
    {
        Gvx.Sentry.Fsimpl.Hostfs.Workspace.CleanRelativePath("sub/Deep/missing", out string rel);
        if (_w.Lookup(rel, out _) == Errno.NOERRNO)
        {
            throw new InvalidOperationException("found");
        }
    }
}
