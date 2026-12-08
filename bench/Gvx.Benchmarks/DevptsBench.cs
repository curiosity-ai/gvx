// Twins of BenchmarkDevpts in oracle/bench_devpts_test.go: a pty in raw mode,
// /dev/zero, and an imported host pipe on the kernel of KernelBench. Each
// invocation moves 4 KiB. Linux only.

using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Fsimpl.Host;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using DevptsPkg = Gvx.Sentry.Fsimpl.Devpts.Devpts;
using DevptsType = Gvx.Sentry.Fsimpl.Devpts.FilesystemType;
using FileMode = Gvx.Abi.FileMode;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using MemdevPkg = Gvx.Sentry.Devices.Memdev.Memdev;
using SyscallArgument = Gvx.Sentry.Arch.SyscallArgument;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using TaskContext = Gvx.IContext;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class DevptsBench
{
    private KernelT _k = null!;
    private KTask _t = null!;
    private TaskContext _sctx = null!;
    private FileDescription _master = null!;
    private FileDescription _replica = null!;
    private FileDescription _zero = null!;
    private FileDescription _hr = null!;
    private FileDescription _hw = null!;
    private IOSequence _src;
    private IOSequence _dst;

    private static Errno Check(Errno err, string what) =>
        err == Errno.NOERRNO ? err : throw new InvalidOperationException($"{what}: {err}");

    [GlobalSetup]
    public void GlobalSetup()
    {
        (_k, _t) = KernelBench.Setup();
        _sctx = _k.SupervisorContext();
        var creds = _t.Credentials();
        var vfsObj = _k.VFS();
        vfsObj.MustRegisterFilesystemType(DevptsPkg.Name, new DevptsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        MemdevPkg.Register(vfsObj);
        Check(vfsObj.MountDisconnected(_sctx, creds, "", DevptsPkg.Name, new MountOptions(), out Mount? mnt), "mount");
        var pts = new VirtualDentry(mnt!, mnt!.Root());
        var pop = new PathOperation { Root = pts, Start = pts, Path = Fspath.Path.Parse("ptmx"u8) };
        var opts = new OpenOptions { Flags = (uint)(Linux.O_RDWR | Linux.O_NONBLOCK) };
        Check(vfsObj.OpenAt(_sctx, creds, ref pop, ref opts, out var master), "ptmx");
        _master = master!;
        // Opening the replica needs a task.
        pop = new PathOperation { Root = pts, Start = pts, Path = Fspath.Path.Parse("0"u8) };
        opts = new OpenOptions { Flags = (uint)(Linux.O_RDWR | Linux.O_NONBLOCK | Linux.O_NOCTTY) };
        Check(vfsObj.OpenAt(_t, creds, ref pop, ref opts, out var replica), "replica");
        _replica = replica!;
        // Raw mode: TCSETS reads the termios from task memory.
        var mm = _t.MemoryManager()!;
        Check(mm.MMap(_t, new MMapOpts { Length = 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out Addr addr), "mmap");
        Termios term = Linux.DefaultReplicaTermios.ToTermios();
        term.InputFlags = 0;
        term.OutputFlags = 0;
        term.LocalFlags = 0;
        Check(_t.CopyOutBytes(addr, Marshalling.Marshaller.Marshal(term), out _), "copyout");
        var args = default(SyscallArguments);
        args[1] = new SyscallArgument(Linux.TCSETS);
        args[2] = new SyscallArgument(addr.Value);
        Check(_replica.Ioctl(_t, mm, 16, in args, out _), "TCSETS");

        var root = _t.FSContext().RootDirectory();
        pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/zero"u8) };
        Check(vfsObj.MknodAt(_sctx, creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)), DevMajor = Linux.MEM_MAJOR, DevMinor = 5 }), "mknod");
        pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/zero"u8) };
        opts = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
        Check(vfsObj.OpenAt(_sctx, creds, ref pop, ref opts, out var zero), "zero");
        _zero = zero!;
        root.DecRef(_sctx);

        Check(HostPkg.NewFilesystem(vfsObj, out var hostFS), "hostfs");
        _k.SetHostMount(vfsObj.NewDisconnectedMount(hostFS!, null, new MountOptions()));
        hostFS!.DecRef(_sctx);
        if (Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int r, out int w) < 0)
        {
            throw new InvalidOperationException("pipe2");
        }
        Check(HostPkg.NewFD(_sctx, _k.HostMount()!, r, default, out var hr), "import r");
        Check(HostPkg.NewFD(_sctx, _k.HostMount()!, w, default, out var hw), "import w");
        _hr = hr!;
        _hw = hw!;

        _src = IOSequence.OfBytes(new byte[4096]);
        _dst = IOSequence.OfBytes(new byte[4096]);
    }

    [GlobalCleanup]
    public void GlobalCleanup()
    {
        _hr.DecRef(_sctx);
        _hw.DecRef(_sctx);
        _zero.DecRef(_sctx);
        _replica.DecRef(_t);
        _master.DecRef(_sctx);
    }

    [Benchmark(Description = "Devpts/PtyWriteRead4K")]
    public void PtyWriteRead4K()
    {
        if (_master.Write(_sctx, _src, default, out long n) != Errno.NOERRNO || n != 4096)
        {
            throw new InvalidOperationException("write");
        }
        for (long got = 0; got < 4096;)
        {
            if (_replica.Read(_sctx, _dst.DropFirst(got), default, out long m) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("read");
            }
            got += m;
        }
    }

    [Benchmark(Description = "Devpts/ZeroRead4K")]
    public void ZeroRead4K()
    {
        if (_zero.Read(_sctx, _dst, default, out long n) != Errno.NOERRNO || n != 4096)
        {
            throw new InvalidOperationException("read");
        }
    }

    [Benchmark(Description = "Devpts/HostPipeWriteRead4K")]
    public void HostPipeWriteRead4K()
    {
        if (_hw.Write(_sctx, _src, default, out long n) != Errno.NOERRNO || n != 4096)
        {
            throw new InvalidOperationException("write");
        }
        if (_hr.Read(_sctx, _dst, default, out n) != Errno.NOERRNO || n != 4096)
        {
            throw new InvalidOperationException("read");
        }
    }
}
