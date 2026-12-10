// Port of pkg/sentry/kernel/kcov.go and kcov_unsafe.go, with the kcov hooks
// of task.go (SetKcov, ResetKcov).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Pgalloc;
using Gvx.Safemem;
using Gvx.Sentry.Usage;
using HostArchPkg = Gvx.HostArch;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;
using ModelLoader = Gvx.Sentry.StateModel.ModelLoader;
using ModelSaver = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// Provides kernel coverage data to userspace through a memory-mapped
/// region, as kcov does in Linux (Go: Kcov). The data is updated before
/// every return to userspace, to give the illusion that it is always up to
/// date.
/// </summary>
public sealed partial class Kcov : ITaskWorker
{
    // The maximum number of uint64 entries allowed in the kcov area. On
    // Linux, the maximum is INT_MAX / 8.
    private const ulong KcovAreaSizeMax = 10 * 1024 * 1024;

    // Stores application memory. It is immutable after creation.
    private MemoryFile _mf;

    private readonly System.Threading.Lock _mu = new();

    // The current kcov mode. Guarded by _mu.
    private byte _mode;

    // The size, in uint64 entries, of the mapping through which the kernel
    // conveys coverage information to userspace. Guarded by _mu.
    private ulong _size;

    // The task that currently owns coverage data on the system. Guarded by _mu.
    private Task? _owningTask;

    // A cached copy of the first uint64 of the kcov data, the number of
    // entries that follow. Guarded by _mu.
    private ulong _count;

    // Guarded by _mu.
    private SpecialMappable? _mappable;

    internal Kcov(MemoryFile mf)
    {
        _mf = mf;
    }

    /// <summary>Implements ITaskWorker.TaskWork (Go: TaskWork).</summary>
    public void TaskWork(Task t)
    {
        lock (_mu)
        {
            if (_mode != Linux.KCOV_MODE_TRACE_PC)
            {
                return;
            }
            var rw = new KcovReadWriter(_mf, _mappable!.FileRange());

            // Read in the PC count.
            Span<byte> countBuf = stackalloc byte[8];
            if (rw.ReadFull(countBuf) is { } rerr)
            {
                throw new InvalidOperationException($"Internal error reading count from kcov area: {rerr}");
            }
            _count = BitConverter.ToUInt64(countBuf);

            rw.Off = 8 * (1 + _count);
            long n = Coverage.ConsumeCoverageData(new KcovIOWriter(rw));

            // Update the pc count, based on the number of entries written. Note that if
            // we reached the end of the kcov area, we may not have written everything in
            // output.
            _count += (ulong)(n / 8);
            rw.Off = 0;
            BitConverter.TryWriteBytes(countBuf, _count);
            if (rw.WriteFull(countBuf) is { } werr)
            {
                throw new InvalidOperationException($"Internal error writing count to kcov area: {werr}");
            }

            // Re-register for future work.
            t.RegisterWork(this);
        }
    }

    /// <summary>Performs the KCOV_INIT_TRACE ioctl (Go: InitTrace).</summary>
    public Errno InitTrace(ulong size)
    {
        lock (_mu)
        {
            if (_mode != Linux.KCOV_MODE_DISABLED)
            {
                return Errno.EBUSY;
            }

            // We need space for at least two uint64s to hold current position and a
            // single PC.
            if (size < 2 || size > KcovAreaSizeMax)
            {
                return Errno.EINVAL;
            }

            _size = size;
            _mode = Linux.KCOV_MODE_INIT;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Performs the KCOV_ENABLE ioctl (Go: EnableTrace).</summary>
    public Errno EnableTrace(IContext ctx, byte traceKind)
    {
        Task t = Kernel.TaskFromContext(ctx) ?? throw new InvalidOperationException("kcovInode.EnableTrace() cannot be used outside of a task goroutine");

        lock (_mu)
        {
            // KCOV_ENABLE must be preceded by KCOV_INIT_TRACE and an mmap call.
            if (_mode != Linux.KCOV_MODE_INIT || _mappable is null)
            {
                return Errno.EINVAL;
            }

            switch (traceKind)
            {
                case Linux.KCOV_TRACE_PC:
                    _mode = Linux.KCOV_MODE_TRACE_PC;
                    break;
                case Linux.KCOV_TRACE_CMP:
                    // We do not support KCOV_MODE_TRACE_CMP.
                    return Errno.EOPNOTSUPP;
                default:
                    return Errno.EINVAL;
            }

            if (_owningTask is not null && _owningTask != t)
            {
                return Errno.EBUSY;
            }

            _owningTask = t;
            t.SetKcov(this);
            t.RegisterWork(this);

            // Clear existing coverage data; the task expects to read only coverage data
            // from the time it is activated.
            Coverage.ClearCoverageData();
            return Errno.NOERRNO;
        }
    }

    /// <summary>Performs the KCOV_DISABLE ioctl (Go: DisableTrace).</summary>
    public Errno DisableTrace(IContext ctx)
    {
        lock (_mu)
        {
            Task t = Kernel.TaskFromContext(ctx) ?? throw new InvalidOperationException("kcovInode.EnableTrace() cannot be used outside of a task goroutine");
            if (t != _owningTask)
            {
                return Errno.EINVAL;
            }
            _mode = Linux.KCOV_MODE_INIT;
            _owningTask = null;
            if (_mappable is not null)
            {
                _mappable.DecRef(ctx);
                _mappable = null;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// Resets the mode and clears the owning task and memory mapping. It runs
    /// when the kcov file is closed (Go: Clear).
    /// </summary>
    public void Clear(IContext ctx)
    {
        lock (_mu)
        {
            _mode = Linux.KCOV_MODE_INIT;
            _owningTask = null;
            if (_mappable is not null)
            {
                _mappable.DecRef(ctx);
                _mappable = null;
            }
        }
    }

    /// <summary>
    /// Runs when the owning task exits. Unlike Clear, it keeps the mapping, so
    /// that another task can enable kcov on it again (Go: OnTaskExit).
    /// </summary>
    public void OnTaskExit()
    {
        lock (_mu)
        {
            _mode = Linux.KCOV_MODE_INIT;
            _owningTask = null;
        }
    }

    /// <summary>Implements the kcov file's ConfigureMMap (Go: ConfigureMMap).</summary>
    public Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        lock (_mu)
        {
            if (_mode != Linux.KCOV_MODE_INIT)
            {
                return Errno.EINVAL;
            }

            // Linux accepts unaligned sizes in KCOV_INIT_TRACE, but requires mmap's
            // page-rounded length to match the entire buffer, starting at offset zero.
            ulong length = HostArchPkg.PageRoundUp(opts.Length, out bool ok);
            if (!ok || opts.Offset != 0 || length != _size * 8)
            {
                return Errno.EINVAL;
            }

            if (_mappable is null)
            {
                // Set up the kcov area.
                var aopts = new AllocOpts
                {
                    Kind = MemoryKind.Anonymous,
                    MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx),
                };
                Errno err = _mf.Allocate(_size * 8, aopts, out FileRange fr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }

                // Get the thread id for the mmap name.
                Task t = Kernel.TaskFromContext(ctx) ?? throw new InvalidOperationException("ThreadFromContext returned nil");
                // For convenience, a special mappable is used here. Note that these mappings
                // will look different under /proc/[pid]/maps than they do on Linux.
                _mappable = new SpecialMappable($"[kcov:{t.ThreadID().Value}]", _mf, fr);
            }
            _mappable.IncRef();
            opts.Mappable = _mappable;
            opts.MappingIdentity = _mappable;
            return Errno.NOERRNO;
        }
    }

    // Reads and writes the kcov area (Go: kcovReadWriter).
    private sealed class KcovReadWriter(MemoryFile mf, FileRange fr)
    {
        public ulong Off;

        // Reads dst.Length bytes at Off (Go: safemem.ReadFullToBlocks over
        // ReadToBlocks). Returns null, Go's nil error, or the error.
        public string? ReadFull(Span<byte> dst)
        {
            int done = 0;
            while (done < dst.Length)
            {
                // Limit the read to the kcov range and check for overflow.
                if (fr.Length() <= Off)
                {
                    return "EOF";
                }
                ulong start = fr.Start + Off;
                ulong end = fr.Start + fr.Length();
                ulong rend = start + (ulong)(dst.Length - done);
                if (rend < end)
                {
                    end = rend;
                }
                Errno err = mf.MapInternal(new FileRange(start, end), AccessType.ReadOnly, out BlockSeq bs);
                if (err != Errno.NOERRNO)
                {
                    return err.ToString();
                }
                int n = 0;
                for (BlockSeq s = bs; !s.IsEmpty; s = s.Tail())
                {
                    Block b = s.Head();
                    int len = b.Len;
                    Errno cerr = Block.CopyToSpan(dst.Slice(done + n, len), b, out _);
                    if (cerr != Errno.NOERRNO)
                    {
                        return cerr.ToString();
                    }
                    n += len;
                }
                Off += (ulong)n;
                done += n;
            }
            return null;
        }

        // Writes src at Off (Go: safemem.WriteFullFromBlocks over
        // WriteFromBlocks). Returns the bytes written and null, Go's nil
        // error, or the error.
        public string? WriteFull(ReadOnlySpan<byte> src) => WriteFull(src, out _);

        public string? WriteFull(ReadOnlySpan<byte> src, out int written)
        {
            written = 0;
            while (written < src.Length)
            {
                // Limit the write to the kcov area and check for overflow.
                if (fr.Length() <= Off)
                {
                    return "EOF";
                }
                ulong start = fr.Start + Off;
                ulong end = fr.Start + fr.Length();
                ulong wend = start + (ulong)(src.Length - written);
                if (wend < end)
                {
                    end = wend;
                }
                Errno err = mf.MapInternal(new FileRange(start, end), AccessType.WriteOnly, out BlockSeq bs);
                if (err != Errno.NOERRNO)
                {
                    return err.ToString();
                }
                int n = 0;
                for (BlockSeq s = bs; !s.IsEmpty; s = s.Tail())
                {
                    Block b = s.Head();
                    int len = b.Len;
                    Errno cerr = Block.CopyFromSpan(b, src.Slice(written + n, len), out _);
                    if (cerr != Errno.NOERRNO)
                    {
                        return cerr.ToString();
                    }
                    n += len;
                }
                Off += (ulong)n;
                written += n;
            }
            return null;
        }
    }

    // An io.Writer over a KcovReadWriter (Go: kcovIOWriter). Coverage data
    // that does not fit the area is dropped, as Go ignores the error.
    private sealed class KcovIOWriter(KcovReadWriter rw) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => rw.WriteFull(buffer.AsSpan(offset, count), out _);
    }
}

public sealed partial class Kcov
{
    // Converts the kcov for a checkpoint (Go: Kcov.StateSave).
    internal M.Kcov ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Kcov m))
        {
            return m;
        }
        m = s.Add(this, new M.Kcov());
        lock (_mu)
        {
            m.mode = _mode;
            m.size = _size;
            m.owningTask = _owningTask?.ToModel(s);
            m.count = _count;
            m.mappable = _mappable?.ToModel(s);
        }
        return m;
    }

    // Restores a kcov (Go: Kcov.StateLoad and afterLoad).
    internal static Kcov? Load(ModelLoader l, M.Kcov? m) => l.Obj(m, _ => new Kcov(MemoryFile.MemoryFileFromContext(l.Ctx)!), (k, m) =>
    {
        k._mode = m.mode;
        k._size = m.size;
        k._owningTask = Task.Load(l, m.owningTask);
        k._count = m.count;
        k._mappable = SpecialMappable.Load(l, m.mappable);
    });
}

public sealed partial class Kernel
{
    /// <summary>Creates a Kcov instance (Go: NewKcov).</summary>
    public Kcov NewKcov() => new(_mf!);
}

public sealed partial class Task
{
    // The kcov instance providing code coverage owned by this task. It is
    // exclusive to the task goroutine.
    private Kcov? _kcov;

    /// <summary>Sets the kcov instance associated with this task (Go: SetKcov).</summary>
    public void SetKcov(Kcov k) => _kcov = k;

    /// <summary>Clears the kcov instance associated with this task (Go: ResetKcov).</summary>
    public void ResetKcov()
    {
        if (_kcov is not null)
        {
            _kcov.OnTaskExit();
            _kcov = null;
        }
    }
}
