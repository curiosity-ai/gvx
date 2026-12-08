// Twins of BenchmarkCgroupfs in oracle/bench_cgroupfs_test.go: the pids
// charge of task creation on a v1 hierarchy, a cgroup.procs read on the
// cgroup2fs root, and /proc/[pid]/cgroup generation, on the kernel of
// KernelBench. Each invocation repeats the operation 1024 times.

using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Cgroup2fsPkg = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs;
using CgroupfsPkg = Gvx.Sentry.Fsimpl.Cgroupfs.Cgroupfs;
using CgroupfsType = Gvx.Sentry.Fsimpl.Cgroupfs.FilesystemType;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using TaskContext = Gvx.IContext;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class CgroupfsBench
{
    private KernelT _k = null!;
    private KTask _t = null!;
    private TaskContext _sctx = null!;
    private FileDescription _procs = null!;
    private IOSequence _dst;
    private readonly StringBuilder _out = new();

    private static Errno Check(Errno err, string what) =>
        err == Errno.NOERRNO ? err : throw new InvalidOperationException($"{what}: {err}");

    [GlobalSetup]
    public void GlobalSetup()
    {
        (_k, _t) = KernelBench.Setup();
        _sctx = _k.SupervisorContext();
        var creds = _t.Credentials();
        VirtualFilesystem vfsObj = _k.VFS();
        vfsObj.MustRegisterFilesystemType(CgroupfsPkg.Name, new CgroupfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        // The init task joins the root of the new pids hierarchy.
        Check(vfsObj.MountDisconnected(_sctx, creds, "", CgroupfsPkg.Name,
            new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = "pids" } }, out _), "mount");
        Mount cg2 = Cgroup2fsPkg.NewInternalMount(_k);
        var root = new VirtualDentry(cg2, cg2.Root());
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("cgroup.procs"u8) };
        var opts = new OpenOptions();
        Check(vfsObj.OpenAt(_sctx, creds, ref pop, ref opts, out var procs), "cgroup.procs");
        _procs = procs!;
        _dst = IOSequence.OfBytes(new byte[64]);
    }

    [Benchmark(Description = "Cgroupfs/ChargeFor")]
    public void ChargeFor()
    {
        for (int j = 0; j < 1024; j++)
        {
            Errno err = _t.ChargeFor(_t, CgroupControllerType.PIDs, CgroupResourceType.PID, 1, out bool charged, out Cgroup cg);
            if (err != Errno.NOERRNO || !charged)
            {
                throw new InvalidOperationException("ChargeFor");
            }
            Check(cg.Charge(_t, CgroupControllerType.PIDs, CgroupResourceType.PID, -1), "Charge");
            cg.DecRef(_sctx);
        }
    }

    [Benchmark(Description = "Cgroupfs/ReadProcs")]
    public void ReadProcs()
    {
        for (int j = 0; j < 1024; j++)
        {
            Errno err = _procs.PRead(_sctx, _dst, 0, default, out long n);
            if (err != Errno.NOERRNO || n != 2)
            {
                throw new InvalidOperationException("PRead");
            }
        }
    }

    [Benchmark(Description = "Cgroupfs/ProcCgroup")]
    public void ProcCgroup()
    {
        for (int j = 0; j < 1024; j++)
        {
            _out.Clear();
            _t.GenerateProcTaskCgroup(_out);
        }
    }
}
