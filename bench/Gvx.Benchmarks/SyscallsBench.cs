// Twins of oracle/syscallsgolden/bench_test.go: syscall handlers of
// Gvx.Sentry.Syscalls.Linux called directly on the created (not started)
// init task of KernelBench.Setup. Each invocation repeats its operation
// 1024 times, as in Go.

using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallsLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class SyscallsBench
{
    private const ulong ScratchAddr = 0x10000000;
    private const ulong ScratchPages = 64;
    private const ulong PageSize = 4096;

    private KTask _t = null!;

    /// <summary>The init task, for benchmarks that share this setup (StraceBench).</summary>
    internal KTask Task => _t;
    private SyscallArguments _lseek;
    private SyscallArguments _rw;
    private SyscallArguments _pipeW;
    private SyscallArguments _pipeR;
    private SyscallArguments _open;
    private SyscallArguments _futexWake;
    private SyscallArguments _futexWait;
    private SyscallArguments _spliceThere;
    private SyscallArguments _spliceBack;
    private SyscallArguments _sendfile;
    private SyscallArguments _pipe2R;

    private static SyscallArguments Args(params ulong[] vals)
    {
        var a = default(SyscallArguments);
        for (int i = 0; i < vals.Length; i++)
        {
            a[i] = new SyscallArgument(vals[i]);
        }
        return a;
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        SyscallsLinux.Register();
        (var k, _t) = KernelBench.Setup();
        var t = _t;
        var mm = t.MemoryManager()!;
        if (mm.MMap(t, new MMapOpts
        {
            Length = ScratchPages * PageSize,
            Addr = new Addr(ScratchAddr),
            Fixed = true,
            Private = true,
            Perms = AccessType.ReadWrite,
            MaxPerms = AccessType.AnyAccess,
        }, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mmap");
        }
        mm.ZeroOut(t, new Addr(ScratchAddr), (long)(ScratchPages * PageSize), default, out _);
        mm.CopyOut(t, new Addr(ScratchAddr), "/bench\0"u8, default, out _);
        var vfsObj = k.VFS();
        var creds = t.Credentials();
        var root = t.FSContext().RootDirectory();
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/"u8) };
        var o = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
        if (vfsObj.OpenAt(t, creds, ref pop, ref o, out var dir) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("open /");
        }
        var fdt = t.FDTable()!;
        fdt.NewFDs(t, 0, [dir!, dir!, dir!], default, out _);
        dir!.DecRef(t);
        pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/bench"u8) };
        o = new OpenOptions { Flags = (uint)(Linux.O_CREAT | Linux.O_RDWR), Mode = (FileMode)0x1a4 };
        if (vfsObj.OpenAt(t, creds, ref pop, ref o, out var file) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("open /bench");
        }
        root.DecRef(t);
        file!.Write(t, IOSequence.OfBytes(new byte[4096]), default, out _);
        if (Pipefs.NewConnectedPipeFDs(t, k.PipeMount()!, 0, out var r, out var w) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("pipe");
        }
        if (fdt.NewFDs(t, 3, [file, r!, w!], default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("fds");
        }
        file.DecRef(t);
        r!.DecRef(t);
        w!.DecRef(t);
        // A second pipe at fds 6 (read) and 7 (write).
        if (Pipefs.NewConnectedPipeFDs(t, k.PipeMount()!, 0, out r, out w) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("pipe");
        }
        if (fdt.NewFDs(t, 6, [r!, w!], default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("fds");
        }
        r!.DecRef(t);
        w!.DecRef(t);
        ulong buf = ScratchAddr + 4 * PageSize;
        _lseek = Args(3, 0, (ulong)Linux.SEEK_SET);
        _rw = Args(3, buf, 4096);
        _pipeW = Args(5, buf, 4096);
        _pipeR = Args(4, buf, 4096);
        _open = Args(unchecked((ulong)(long)Linux.AT_FDCWD), ScratchAddr, (ulong)Linux.O_RDONLY, 0);
        ulong futexWord = ScratchAddr + 8 * PageSize;
        _futexWake = Args(futexWord, (ulong)(Linux.FUTEX_WAKE | Linux.FUTEX_PRIVATE_FLAG), 1);
        _futexWait = Args(futexWord, (ulong)(Linux.FUTEX_WAIT | Linux.FUTEX_PRIVATE_FLAG), 1);
        _spliceThere = Args(4, 0, 7, 0, 4096, 0);
        _spliceBack = Args(6, 0, 5, 0, 4096, 0);
        _sendfile = Args(7, 3, 0, 4096);
        _pipe2R = Args(6, buf, 4096);
    }

    [Benchmark(Description = "Syscalls/Getpid")]
    public void Getpid()
    {
        var args = default(SyscallArguments);
        for (int j = 0; j < 1024; j++)
        {
            SyscallsLinux.Getpid(_t, 39, args, out _, out _);
        }
    }

    [Benchmark(Description = "Syscalls/ReadTmpfs4K")]
    public void ReadTmpfs4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            SyscallsLinux.Lseek(_t, 8, _lseek, out _, out _);
            if (SyscallsLinux.Read(_t, 0, _rw, out ulong n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("read");
            }
        }
    }

    [Benchmark(Description = "Syscalls/WriteTmpfs4K")]
    public void WriteTmpfs4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            SyscallsLinux.Lseek(_t, 8, _lseek, out _, out _);
            if (SyscallsLinux.Write(_t, 1, _rw, out ulong n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("write");
            }
        }
    }

    [Benchmark(Description = "Syscalls/Pipe4K")]
    public void Pipe4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (SyscallsLinux.Write(_t, 1, _pipeW, out ulong n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("write");
            }
            if (SyscallsLinux.Read(_t, 0, _pipeR, out n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("read");
            }
        }
    }

    [Benchmark(Description = "Syscalls/OpenatClose")]
    public void OpenatClose()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (SyscallsLinux.Openat(_t, 257, _open, out ulong fd, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("openat");
            }
            var close = default(SyscallArguments);
            close[0] = new SyscallArgument(fd);
            if (SyscallsLinux.Close(_t, 3, close, out _, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("close");
            }
        }
    }

    /// <summary>
    /// The non-blocking futex paths: a wake with no waiters, then a wait whose
    /// value differs (EAGAIN). The created task cannot block.
    /// </summary>
    [Benchmark(Description = "Syscalls/FutexWakeWait")]
    public void FutexWakeWait()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (SyscallsLinux.Futex(_t, 202, _futexWake, out ulong n, out _) != Errno.NOERRNO || n != 0)
            {
                throw new InvalidOperationException("wake");
            }
            if (SyscallsLinux.Futex(_t, 202, _futexWait, out _, out _) != Errno.EAGAIN)
            {
                throw new InvalidOperationException("wait");
            }
        }
    }

    /// <summary>GlobalSetup plus 4 KiB queued in the pipe at 4 and 5, which the splices move back and forth.</summary>
    [GlobalSetup(Target = nameof(SplicePipe4K))]
    public void SpliceGlobalSetup()
    {
        GlobalSetup();
        if (SyscallsLinux.Write(_t, 1, _pipeW, out ulong n, out _) != Errno.NOERRNO || n != 4096)
        {
            throw new InvalidOperationException("write");
        }
    }

    /// <summary>Moves 4 KiB from the pipe at 4 and 5 to the pipe at 6 and 7 and back.</summary>
    [Benchmark(Description = "Syscalls/SplicePipe4K")]
    public void SplicePipe4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (SyscallsLinux.Splice(_t, 275, _spliceThere, out ulong n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("splice");
            }
            if (SyscallsLinux.Splice(_t, 275, _spliceBack, out n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("splice");
            }
        }
    }

    /// <summary>Sends 4 KiB of /bench into the pipe at 6 and 7, then reads it back.</summary>
    [Benchmark(Description = "Syscalls/SendfileTmpfsToPipe4K")]
    public void SendfileTmpfsToPipe4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            SyscallsLinux.Lseek(_t, 8, _lseek, out _, out _);
            if (SyscallsLinux.Sendfile(_t, 40, _sendfile, out ulong n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("sendfile");
            }
            if (SyscallsLinux.Read(_t, 0, _pipe2R, out n, out _) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("read");
            }
        }
    }
}
