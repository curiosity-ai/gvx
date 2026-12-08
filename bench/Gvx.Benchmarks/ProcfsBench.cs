using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using ProcFilesystemType = Gvx.Sentry.Fsimpl.Proc.FilesystemType;
using ProcPkg = Gvx.Sentry.Fsimpl.Proc.Proc;
using TaskContext = Gvx.IContext;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_procfs_test.go: the kernel of KernelBench.Setup with
// proc mounted at /proc. Each invocation reads a whole file with pread at
// offset 0, which generates its contents again.

[Config(typeof(PortConfig))]
public class ProcfsBench
{
    private TaskContext _ctx = null!;
    private FileDescription _stat = null!;
    private FileDescription _maps = null!;
    private FileDescription _meminfo = null!;
    private IOSequence _dst;

    [GlobalSetup]
    public void GlobalSetup()
    {
        (var k, var t) = KernelBench.Setup();
        _ctx = k.SupervisorContext();
        var creds = AuthPkg.CredentialsFromContext(_ctx);
        var vfsObj = k.VFS();
        vfsObj.MustRegisterFilesystemType(ProcPkg.Name, new ProcFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        var root = t.MountNamespace()!.Root(_ctx);
        try
        {
            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/proc"u8) };
            var mopts = new MkdirOptions { Mode = (FileMode)493 };
            if (vfsObj.MkdirAt(_ctx, creds, ref pop, ref mopts) != Errno.NOERRNO ||
                vfsObj.MountAt(_ctx, creds, "none", ref pop, ProcPkg.Name, new MountOptions(), out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("mount");
            }
            _stat = Open(vfsObj, creds, root, "/proc/1/stat"u8);
            _maps = Open(vfsObj, creds, root, "/proc/1/maps"u8);
            _meminfo = Open(vfsObj, creds, root, "/proc/meminfo"u8);
        }
        finally
        {
            root.DecRef(_ctx);
        }
        _dst = IOSequence.OfBytes(new byte[4096]);
    }

    private FileDescription Open(VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, ReadOnlySpan<byte> path)
    {
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(path), FollowFinalSymlink = true };
        var oopts = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
        if (vfsObj.OpenAt(_ctx, creds, ref pop, ref oopts, out var fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("open");
        }
        return fd!;
    }

    private void Read(FileDescription fd)
    {
        if (fd.PRead(_ctx, _dst, 0, default, out long n) != Errno.NOERRNO || n == 0)
        {
            throw new InvalidOperationException("pread");
        }
    }

    [Benchmark(Description = "Procfs/TaskStat")]
    public void TaskStat() => Read(_stat);

    [Benchmark(Description = "Procfs/TaskMaps")]
    public void TaskMaps() => Read(_maps);

    [Benchmark(Description = "Procfs/Meminfo")]
    public void Meminfo() => Read(_meminfo);
}
