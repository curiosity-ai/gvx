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

    private SyscallArguments _aioSubmit;
    private SyscallArguments _aioGet;
    private ulong _aioID;

    /// <summary>GlobalSetup plus an AIO context and an IOCB_CMD_PREAD of 4 KiB of /bench.</summary>
    [GlobalSetup(Target = nameof(AioPread4K))]
    public void AioGlobalSetup()
    {
        GlobalSetup();
        var t = _t;
        var mm = t.MemoryManager()!;
        ulong ctxAddr = ScratchAddr + 12 * PageSize;
        ulong iocb = ctxAddr + 64, iocbp = ctxAddr + 128, events = ctxAddr + 256;
        ulong buf = ScratchAddr + 4 * PageSize;
        if (SyscallsLinux.IoSetup(t, 206, Args(128, ctxAddr), out _, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("io_setup");
        }
        var idb = new byte[8];
        mm.CopyIn(t, new Addr(ctxAddr), idb, default, out _);
        _aioID = BitConverter.ToUInt64(idb);
        var cb = new byte[64];
        ulong[] words = [1, 0, (ulong)Linux.IOCB_CMD_PREAD | 3UL << 32, buf, 4096, 0, 0, 0];
        for (int k = 0; k < words.Length; k++)
        {
            BitConverter.TryWriteBytes(cb.AsSpan(8 * k), words[k]);
        }
        mm.CopyOut(t, new Addr(iocb), cb, default, out _);
        mm.CopyOut(t, new Addr(iocbp), BitConverter.GetBytes(iocb), default, out _);
        _aioSubmit = Args(_aioID, 1, iocbp);
        _aioGet = Args(_aioID, 0, 1, events, 0);
    }

    [GlobalCleanup(Target = nameof(AioPread4K))]
    public void AioGlobalCleanup() => SyscallsLinux.IoDestroy(_t, 207, Args(_aioID), out _, out _);

    /// <summary>
    /// Submits an IOCB_CMD_PREAD of 4 KiB with io_submit and polls
    /// io_getevents (min_nr 0), yielding the processor, until it completes.
    /// </summary>
    [Benchmark(Description = "Syscalls/AioPread4K")]
    public void AioPread4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (SyscallsLinux.IoSubmit(_t, 209, _aioSubmit, out ulong n, out _) != Errno.NOERRNO || n != 1)
            {
                throw new InvalidOperationException("io_submit");
            }
            while (true)
            {
                if (SyscallsLinux.IoGetevents(_t, 208, _aioGet, out n, out _) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("io_getevents");
                }
                if (n == 1)
                {
                    break;
                }
                Thread.Yield();
            }
        }
    }

    private const ulong Rings = 0x30000000;
    private const ulong Sqes = 0x30100000;
    private SyscallArguments _uringEnter;
    private ulong _uringFD;
    private uint _uringTail;

    /// <summary>GlobalSetup plus an io_uring whose four SQEs read 4 KiB of /bench.</summary>
    [GlobalSetup(Target = nameof(IOUringReadv4K))]
    public void IOUringGlobalSetup()
    {
        GlobalSetup();
        _uringFD = IOUringSetup(_t);
        _uringEnter = Args(_uringFD, 1, 0, 0, 0);
        _uringTail = 0;
    }

    /// <summary>
    /// Creates an io_uring with four entries, maps its rings at Rings and
    /// its SQEs at Sqes, and fills every SQE with an IORING_OP_READV of
    /// 4 KiB of fd 3 (Go: BenchmarkSyscalls/IOUringReadv4K).
    /// </summary>
    internal static ulong IOUringSetup(KTask t)
    {
        var mm = t.MemoryManager()!;
        t.Kernel().IOUringEnabled = true;
        ulong p = ScratchAddr + 16 * PageSize;
        ulong iov = p + 256;
        ulong buf = ScratchAddr + 4 * PageSize;
        mm.CopyOut(t, new Addr(p), new byte[120], default, out _);
        if (SyscallsLinux.IOUringSetup(t, 425, Args(4, p), out ulong fd, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("io_uring_setup");
        }
        ulong rw = (ulong)(Linux.PROT_READ | Linux.PROT_WRITE), flags = (ulong)(Linux.MAP_SHARED | Linux.MAP_FIXED);
        if (SyscallsLinux.Mmap(t, 9, Args(Rings, 0x1000, rw, flags, fd, 0), out _, out _) != Errno.NOERRNO ||
            SyscallsLinux.Mmap(t, 9, Args(Sqes, 0x1000, rw, flags, fd, (ulong)Linux.IORING_OFF_SQES), out _, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mmap");
        }
        var b = new byte[64];
        BitConverter.TryWriteBytes(b, buf);
        BitConverter.TryWriteBytes(b.AsSpan(8), 4096UL);
        mm.CopyOut(t, new Addr(iov), b.AsSpan(0, 16), default, out _);
        ulong[] words = [(ulong)Linux.IORING_OP_READV | 3UL << 32, 0, iov, 1, 7, 0, 0, 0];
        for (int k = 0; k < words.Length; k++)
        {
            BitConverter.TryWriteBytes(b.AsSpan(8 * k), words[k]);
        }
        for (ulong k = 0; k < 4; k++)
        {
            mm.CopyOut(t, new Addr(Sqes + 64 * k), b, default, out _);
        }
        return fd;
    }

    /// <summary>Advances the CQ head and the SQ tail, then submits one SQE.</summary>
    internal static bool IOUringRoundTrip(KTask t, in SyscallArguments enter, ref uint tail)
    {
        var mm = t.MemoryManager()!;
        Span<byte> word = stackalloc byte[4];
        BitConverter.TryWriteBytes(word, tail);
        mm.CopyOut(t, new Addr(Rings + 0x80), word, default, out _);
        tail++;
        BitConverter.TryWriteBytes(word, tail);
        mm.CopyOut(t, new Addr(Rings + 0x40), word, default, out _);
        return SyscallsLinux.IOUringEnter(t, 426, enter, out ulong n, out _) == Errno.NOERRNO && n == 1;
    }

    [GlobalCleanup(Target = nameof(IOUringReadv4K))]
    public void IOUringGlobalCleanup()
    {
        SyscallsLinux.Munmap(_t, 11, Args(Rings, 0x1000), out _, out _);
        SyscallsLinux.Munmap(_t, 11, Args(Sqes, 0x1000), out _, out _);
        SyscallsLinux.Close(_t, 3, Args(_uringFD), out _, out _);
    }

    /// <summary>Submits an IORING_OP_READV of 4 KiB through io_uring_enter.</summary>
    [Benchmark(Description = "Syscalls/IOUringReadv4K")]
    public void IOUringReadv4K()
    {
        for (int j = 0; j < 1024; j++)
        {
            if (!IOUringRoundTrip(_t, _uringEnter, ref _uringTail))
            {
                throw new InvalidOperationException("io_uring_enter");
            }
        }
    }
}
