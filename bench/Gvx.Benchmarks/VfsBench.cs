using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Tests;
using Gvx.Usermem;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_vfs_test.go. Both sides drive vtfs through the
// script interpreter's state.

[Config(typeof(PortConfig))]
public class VfsBench
{
    private const string Deep = "/d0/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13/d14/d15/f";

    private static readonly byte[] s_short = "/a/b/f"u8.ToArray();
    private static readonly byte[] s_deep = System.Text.Encoding.ASCII.GetBytes(Deep);

    private VtState _st = null!;
    private EpollInstance _ep = null!;
    private readonly EpollEvent[] _events = new EpollEvent[16];
    private VirtualDentry _watched;
    private FileDescription _ifd = null!;
    private IOSequence _dst;

    private static VtState NewState()
    {
        var st = new VtState();
        st.Run("newvfs");
        foreach (string cmd in new[] { "mkdir /a 0755", "mkdir /a/b 0755", "mknod /a/b/f 0100644" })
        {
            Check(st.Run(cmd));
        }
        string p = "";
        string[] parts = Deep.TrimStart('/').Split('/');
        foreach (string c in parts[..^1])
        {
            p += "/" + c;
            Check(st.Run("mkdir " + p + " 0755"));
        }
        Check(st.Run("mknod " + Deep + " 0100644"));
        return st;
    }

    private static void Check(string r)
    {
        if (!r.StartsWith("ok", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(r);
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        _st = NewState();
        Check(_st.Run("epoll e"));
        for (int i = 0; i < 8; i++)
        {
            string n = "f" + i;
            Check(_st.Run("evfd " + n));
            Check(_st.Run("ectl e add " + n + " 1 0x1 0"));
            Check(_st.Run("ready " + n + " 0x1"));
        }
        Check(_st.Run("inotify i"));
        Check(_st.Run("iwatch i /a 0xfff"));
        _ep = (EpollInstance)_st.FdOf("e").Impl();
        _ifd = _st.FdOf("i");
        VirtualDentry root = _st.Roots[0];
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/a/b"u8), FollowFinalSymlink = true };
        _st.VfsObj.GetDentryAt(_st.Ctx, _st.Creds, ref pop, default, out _watched);
        _dst = IOSequence.OfBytes(new byte[64]);
        _epMax = EpollWithReady(8);
        _epGrow = EpollWithReady(40);
    }

    private void Resolve(byte[] path)
    {
        VirtualDentry root = _st.Roots[0];
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
        Errno err = _st.VfsObj.GetDentryAt(_st.Ctx, _st.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
        vd.DecRef(_st.Ctx);
    }

    [Benchmark(Description = "Vfs/ResolveShort")]
    public void ResolveShort() => Resolve(s_short);

    [Benchmark(Description = "Vfs/ResolveDeep")]
    public void ResolveDeep() => Resolve(s_deep);

    [Benchmark(Description = "Vfs/EpollWait")]
    public int EpollWait()
    {
        int n = _ep.ReadEvents(_events, 16);
        if (n != 8)
        {
            throw new InvalidOperationException(n.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return n;
    }

    private EpollInstance _epMax = null!;
    private EpollInstance _epGrow = null!;

    private static EpollInstance EpollWithReady(int ready)
    {
        var st = NewState();
        Check(st.Run("epoll e"));
        for (int i = 0; i < ready; i++)
        {
            string n = "f" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Check(st.Run("evfd " + n));
            Check(st.Run("ectl e add " + n + " 1 0x1 0"));
            Check(st.Run("ready " + n + " 0x1"));
        }
        return (EpollInstance)st.FdOf("e").Impl();
    }

    // epoll_wait with redis's maxevents: a 16-event stack buffer that grows
    // from the array pool, as waitEpoll appends past its stack array.
    private static int ReadMax(EpollInstance ep, int want)
    {
        Span<EpollEvent> arr = stackalloc EpollEvent[16];
        var buf = new EpollEventBuffer(arr);
        try
        {
            int n = ep.ReadEvents(ref buf, 10128);
            if (n != want)
            {
                throw new InvalidOperationException(n.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            return n;
        }
        finally
        {
            buf.Dispose();
        }
    }

    [Benchmark(Description = "Vfs/EpollWaitMax")]
    public int EpollWaitMax() => ReadMax(_epMax, 8);

    [Benchmark(Description = "Vfs/EpollWaitGrow")]
    public int EpollWaitGrow() => ReadMax(_epGrow, 40);

    [Benchmark(Description = "Vfs/InotifyDeliver")]
    public long InotifyDeliver()
    {
        _watched.Dentry.InotifyWithParent(_st.Ctx, Linux.IN_MODIFY, 0, EventType.PathEvent);
        Errno err = _ifd.Read(_st.Ctx, _dst, default, out long n);
        if (err != Errno.NOERRNO || n != 32)
        {
            throw new InvalidOperationException(err.ToString());
        }
        return n;
    }
}
