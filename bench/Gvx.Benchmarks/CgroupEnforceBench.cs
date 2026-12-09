// Twin of BenchmarkCgroupEnforce in oracle/syscallsgolden/
// cgroup_enforce_bench_test.go: reads of cpu.stat and memory.current of a
// cgroup with cpu.max and memory.max set and the init task in it. The
// memory.current read scans the memory file for the committed pages of the
// cgroup, as each check of the memory.max enforcer does. Each invocation
// repeats its read 1024 times, as in Go.

using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Cgroup2fs;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class CgroupEnforceBench
{
    private const ulong PageSize = 4096;
    private const ulong TouchAddr = 0x20000000;

    private KTask _t = null!;
    private FileDescription _cpuStat = null!;
    private FileDescription _memCurrent = null!;
    private readonly byte[] _buf = new byte[512];

    private static FileDescription Open(KTask t, VirtualDentry root, string path, uint flags)
    {
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)) };
        var o = new OpenOptions { Flags = flags };
        if (t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref o, out var fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"open {path}");
        }
        return fd!;
    }

    private static void Write(KTask t, VirtualDentry root, string path, string text)
    {
        var fd = Open(t, root, path, (uint)Linux.O_WRONLY);
        if (fd.Write(t, IOSequence.OfBytes(Encoding.UTF8.GetBytes(text)), default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"write {path}");
        }
        fd.DecRef(t);
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        var sb = new SyscallsBench();
        sb.GlobalSetup();
        var t = _t = sb.Task;
        var k = t.Kernel();
        var mnt = Cgroup2fs.NewInternalMount(k);
        var root = new VirtualDentry(mnt, mnt.Root());
        Write(t, root, "cgroup.subtree_control", "+cpu +memory");
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("lim"u8) };
        var mo = new MkdirOptions { Mode = (FileMode)0x1ED };
        if (k.VFS().MkdirAt(t, t.Credentials(), ref pop, ref mo) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mkdir");
        }
        Write(t, root, "lim/cpu.max", "50000 100000");
        Write(t, root, "lim/memory.max", "1073741824");
        Write(t, root, "lim/cgroup.procs", "1");
        var mm = t.MemoryManager()!;
        if (mm.MMap(t, new MMapOpts
        {
            Length = 256 * PageSize,
            Addr = new Addr(TouchAddr),
            Fixed = true,
            Private = true,
            Perms = AccessType.ReadWrite,
            MaxPerms = AccessType.AnyAccess,
        }, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mmap");
        }
        mm.ZeroOut(t, new Addr(TouchAddr), (long)(256 * PageSize), default, out _);
        _cpuStat = Open(t, root, "lim/cpu.stat", (uint)Linux.O_RDONLY);
        _memCurrent = Open(t, root, "lim/memory.current", (uint)Linux.O_RDONLY);
    }

    private void ReadLoop(FileDescription fd)
    {
        var dst = IOSequence.OfBytes(_buf);
        for (int j = 0; j < 1024; j++)
        {
            if (fd.PRead(_t, dst, 0, default, out long n) != Errno.NOERRNO || n == 0)
            {
                throw new InvalidOperationException("read");
            }
        }
    }

    [Benchmark(Description = "CgroupEnforce/CPUStatRead")]
    public void CPUStatRead() => ReadLoop(_cpuStat);

    [Benchmark(Description = "CgroupEnforce/MemoryCurrentRead")]
    public void MemoryCurrentRead() => ReadLoop(_memCurrent);
}
