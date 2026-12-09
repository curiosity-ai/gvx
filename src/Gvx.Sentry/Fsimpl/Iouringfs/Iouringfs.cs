// Port of pkg/sentry/fsimpl/iouringfs/iouringfs.go, buffer.go, and
// iouringfs_unsafe.go: the io_uring file description. Submissions run
// synchronously in io_uring_enter, as in Go; only IORING_OP_NOP and
// IORING_OP_READV are supported.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using VfsFileDescription = Gvx.Sentry.Vfs.FileDescription;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Iouringfs;

/// <summary>An io_uring file description (Go: iouringfs.FileDescription).</summary>
public sealed class FileDescription : FileDescriptionImpl
{
    private const int IORingsSize = 320;
    private const int SqeSize = 64;
    private const int CqeSize = 16;

    private readonly VfsFileDescription _vfsfd = new();
    private readonly MemoryFile _mf;

    // The mappables of the rings buffer and of the submission entries.
    private readonly RingFile _rbmf;
    private readonly RingFile _sqemf;

    // 1 while a task processes submissions; others wait on _runC.
    private uint _running;
    private readonly Notification _runC = new();

    // The sentry's copy of the IORings header.
    private IORings _ioRings;

    private SharedBuffer _ioRingsBuf;
    private SharedBuffer _sqesBuf;
    private SharedBuffer _cqesBuf;

    // Set after restore so that the next submission remaps the buffers.
    private bool _remap;

    private FileDescription(MemoryFile mf, FileRange rbfr, FileRange sqefr)
    {
        _mf = mf;
        _rbmf = new RingFile(rbfr);
        _sqemf = new RingFile(sqefr);
    }

    private static bool RoundUpPowerOfTwo(uint n, out uint result)
    {
        if (n > (1u << 31))
        {
            result = 0;
            return false;
        }
        result = 1;
        while (result < n)
        {
            result <<= 1;
        }
        return true;
    }

    /// <summary>Creates an io_uring file description and fills params (Go: New).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, uint entries, ref IOUringParams p, out VfsFileDescription? file)
    {
        file = null;
        if (entries > IORING_MAX_ENTRIES)
        {
            return Errno.EINVAL;
        }
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry("[io_uring]");
        try
        {
            var mf = MemoryFile.MemoryFileFromContext(ctx)
                ?? throw new InvalidOperationException("context.Context lacks non-nil value for key pgalloc.CtxMemoryFile");
            if (!RoundUpPowerOfTwo(entries, out uint numSqEntries))
            {
                return Errno.EOVERFLOW;
            }
            uint numCqEntries;
            if ((p.Flags & IORING_SETUP_CQSIZE) != 0)
            {
                if (!RoundUpPowerOfTwo(p.CqEntries, out numCqEntries) || numCqEntries < numSqEntries || numCqEntries > IORING_MAX_CQ_ENTRIES)
                {
                    return Errno.EINVAL;
                }
            }
            else
            {
                numCqEntries = 2 * numSqEntries;
            }
            uint ioRingsWithCqesSize = IORingsSize + numCqEntries * CqeSize;
            ulong ringsBufferSize = ioRingsWithCqesSize + numSqEntries * 4u;
            ringsBufferSize = new Addr(ringsBufferSize).MustRoundUp().Value;
            uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);
            if (mf.Allocate(ringsBufferSize, new AllocOpts { Kind = MemoryKind.Anonymous, MemCgID = memCgID }, out FileRange rbfr) != Errno.NOERRNO)
            {
                return Errno.ENOMEM;
            }
            ulong sqEntriesSize = numSqEntries * (uint)SqeSize;
            sqEntriesSize = new Addr(sqEntriesSize).MustRoundUp().Value;
            if (mf.Allocate(sqEntriesSize, new AllocOpts { Kind = MemoryKind.Anonymous, MemCgID = memCgID }, out FileRange sqefr) != Errno.NOERRNO)
            {
                return Errno.ENOMEM;
            }
            var fd = new FileDescription(mf, rbfr, sqefr);
            Errno err = fd._vfsfd.Init(fd, (uint)O_RDWR, Auth.CredentialsFromContext(ctx), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
                DenySpliceIn = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            p.SqEntries = numSqEntries;
            p.CqEntries = numCqEntries;
            ulong arrayOffset = HostArch.CacheLineRoundUp((ulong)ioRingsWithCqesSize, out bool ok);
            if (!ok)
            {
                return Errno.EOVERFLOW;
            }
            p.SqOff = PreComputedIOSqRingOffsets();
            p.SqOff.Array = (uint)arrayOffset;
            ulong cqesOffset = HostArch.CacheLineRoundUp((ulong)IORingsSize, out ok);
            if (!ok)
            {
                return Errno.EOVERFLOW;
            }
            p.CqOff = PreComputedIOCqRingOffsets();
            p.CqOff.Cqes = (uint)cqesOffset;
            p.Features = IORING_FEAT_SINGLE_MMAP;

            err = fd.MapSharedBuffers();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd._ioRings.SqRingMask = p.SqEntries - 1;
            fd._ioRings.CqRingMask = p.CqEntries - 1;
            fd._ioRings.SqRingEntries = p.SqEntries;
            fd._ioRings.CqRingEntries = p.CqEntries;

            // Write the header to the shared buffer.
            err = fd._ioRingsBuf.View(IORingsSize, out Span<byte> view);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            MemoryMarshal.Write(view, in fd._ioRings);
            err = fd._ioRingsBuf.Writeback(IORingsSize, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            file = fd._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    public override void Release(IContext ctx)
    {
        _mf.DecRef(_rbmf.Fr);
        _mf.DecRef(_sqemf.Fr);
    }

    // Maps the rings buffer and the submission entries (Go: mapSharedBuffers).
    private Errno MapSharedBuffers()
    {
        Errno err = _mf.MapInternal(_rbmf.Fr, AccessType.ReadWrite, out BlockSeq rb);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _ioRingsBuf.Init(rb);
        ulong cqesOffset = HostArch.CacheLineRoundUp((ulong)IORingsSize, out bool ok);
        if (!ok)
        {
            return Errno.EOVERFLOW;
        }
        _cqesBuf.Init(rb.DropFirst((int)cqesOffset));
        err = _mf.MapInternal(_sqemf.Fr, AccessType.ReadWrite, out BlockSeq sqes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _sqesBuf.Init(sqes);
        return Errno.NOERRNO;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        IMappable mf;
        switch (opts.Offset)
        {
            case (ulong)IORING_OFF_SQ_RING:
            case (ulong)IORING_OFF_CQ_RING:
                mf = _rbmf;
                break;
            case (ulong)IORING_OFF_SQES:
                mf = _sqemf;
                break;
            default:
                return Errno.EINVAL;
        }
        opts.Offset = 0;
        return VfsFns.GenericConfigureMMap(_vfsfd, mf, opts);
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    /// <summary>
    /// Processes up to toSubmit submission entries and returns how many it
    /// consumed (Go: ProcessSubmissions).
    /// </summary>
    public Errno ProcessSubmissions(KTask t, uint toSubmit, uint minComplete, uint flags, out long ret)
    {
        while (Interlocked.CompareExchange(ref _running, 1, 0) != 0)
        {
            t.Block(_runC);
        }
        try
        {
            return ProcessSubmissionsLocked(t, toSubmit, flags, out ret);
        }
        finally
        {
            if (Interlocked.CompareExchange(ref _running, 0, 1) != 1)
            {
                throw new InvalidOperationException($"iouringfs.FileDescription.ProcessSubmissions: active task encountered invalid fd.running state {Volatile.Read(ref _running)}");
            }
            _runC.Notify();
        }
    }

    private Errno ProcessSubmissionsLocked(KTask t, uint toSubmit, uint flags, out long ret)
    {
        ret = -1;
        if (_remap)
        {
            MapSharedBuffers();
            _remap = false;
        }
        IOSqRingOffsets sqOff = PreComputedIOSqRingOffsets();
        IOCqRingOffsets cqOff = PreComputedIOCqRingOffsets();
        int sqArraySize = SqeSize * (int)_ioRings.SqRingEntries;
        int cqArraySize = CqeSize * (int)_ioRings.CqRingEntries;

        bool fetchRB = true;
        bool fetchSQA = true;
        bool fetchCQA = true;
        Span<byte> view = default;
        Span<byte> sqaView = default;
        Span<byte> cqaView = default;
        uint submitted = 0;
        Errno err;
        while (toSubmit > submitted)
        {
            if (t.Interrupted())
            {
                return Errno.EINTR;
            }
            if (fetchRB)
            {
                err = _ioRingsBuf.View(IORingsSize, out view);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            ref uint sqHeadPtr = ref AtomicUint32AtOffset(view, (int)sqOff.Head);
            ref uint sqTailPtr = ref AtomicUint32AtOffset(view, (int)sqOff.Tail);
            ref uint cqHeadPtr = ref AtomicUint32AtOffset(view, (int)cqOff.Head);
            ref uint cqTailPtr = ref AtomicUint32AtOffset(view, (int)cqOff.Tail);
            ref uint overflowPtr = ref AtomicUint32AtOffset(view, (int)cqOff.Overflow);

            uint sqHead = Volatile.Read(ref sqHeadPtr);
            uint sqTail = Volatile.Read(ref sqTailPtr);
            if (sqHead == sqTail)
            {
                // Nothing to process.
                ret = submitted;
                return Errno.NOERRNO;
            }

            if (fetchSQA)
            {
                err = _sqesBuf.View(sqArraySize, out sqaView);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            int sqaOff = (int)(sqHead & _ioRings.SqRingMask) * SqeSize;
            IOUringSqe sqe = MemoryMarshal.Read<IOUringSqe>(sqaView.Slice(sqaOff, SqeSize));
            fetchSQA = _sqesBuf.Drop();

            IOUringCqe cqe = ProcessSubmission(t, in sqe, flags);

            Interlocked.Increment(ref sqHeadPtr);

            uint cqHead = Volatile.Read(ref cqHeadPtr);
            uint cqTail = Volatile.Read(ref cqTailPtr);
            if (cqTail - cqHead >= _ioRings.CqRingEntries)
            {
                _ioRings.CqOverflow++;
                Volatile.Write(ref overflowPtr, _ioRings.CqOverflow);
            }
            else
            {
                if (fetchCQA)
                {
                    err = _cqesBuf.View(cqArraySize, out cqaView);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                int cqaOff = (int)(cqTail & _ioRings.CqRingMask) * CqeSize;
                MemoryMarshal.Write(cqaView.Slice(cqaOff, CqeSize), in cqe);
                err = _cqesBuf.WritebackWindow(cqaOff, CqeSize, out fetchCQA);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                Interlocked.Increment(ref cqTailPtr);
            }

            err = _ioRingsBuf.Writeback(IORingsSize, out fetchRB);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            submitted++;
        }
        ret = submitted;
        return Errno.NOERRNO;
    }

    /// <summary>Processes one submission entry and returns its completion (Go: ProcessSubmission).</summary>
    public IOUringCqe ProcessSubmission(KTask t, in IOUringSqe sqe, uint flags)
    {
        Errno cqeErr = Errno.NOERRNO;
        int retValue = 0;
        switch (sqe.Opcode)
        {
            case IORING_OP_NOP:
                // For the NOP operation, nothing is done.
                break;
            case IORING_OP_READV:
                cqeErr = HandleReadv(t, in sqe, out retValue);
                if (cqeErr == GoErr.EOF)
                {
                    // Not an error, just an end of file.
                    cqeErr = Errno.NOERRNO;
                }
                break;
            default:
                // Unsupported operation.
                retValue = -(int)Errno.EINVAL;
                break;
        }
        if (cqeErr != Errno.NOERRNO)
        {
            retValue = -KTask.ExtractErrno(cqeErr);
        }
        return new IOUringCqe { UserData = sqe.UserData, Res = retValue, Flags = 0 };
    }

    // Go: handleReadv.
    private static Errno HandleReadv(KTask t, in IOUringSqe sqe, out int ret)
    {
        ret = 0;
        // Check that a file descriptor is valid.
        if (sqe.Fd < 0)
        {
            return Errno.EBADF;
        }
        // Currently no flags are allowed.
        if (sqe.Flags != 0)
        {
            return Errno.EINVAL;
        }
        // Reading from a pipe or socket with an offset is not allowed; the
        // port supports only offset 0, as Go does.
        if (sqe.OffOrAddrOrCmdOp != 0)
        {
            return Errno.EINVAL;
        }
        // Check that no I/O priority is set.
        if (sqe.IoPrio != 0)
        {
            return Errno.EINVAL;
        }
        Errno err = t.IovecsIOSequence(new Addr(sqe.AddrOrSpliceOff), (int)sqe.Len, default, out var dst);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var file = t.GetFile(sqe.Fd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            err = file.PRead(t, dst, 0, default, out long n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ret = (int)n;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: atomicUint32AtOffset.
    private static ref uint AtomicUint32AtOffset(Span<byte> buf, int offset)
    {
        if (offset + 4 > buf.Length || offset < 0)
        {
            throw new InvalidOperationException($"cast at offset {offset} for slice of len {buf.Length} would result in overrun");
        }
        if (offset % 4 != 0)
        {
            throw new InvalidOperationException($"cast at offset {offset} would produce unaligned pointer");
        }
        return ref MemoryMarshal.Cast<byte, uint>(buf.Slice(offset, 4))[0];
    }

    // The Mappable of the rings buffer or the submission entries (Go:
    // ringsBufferFile and sqEntriesFile, which embed
    // MappableNoTrackMappings and MappableNoHugepages).
    private sealed class RingFile(FileRange fr) : IMappable
    {
        public readonly FileRange Fr = fr;

        public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) => Errno.NOERRNO;

        public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
        {
        }

        public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

        public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
        {
            ts = [];
            busError = false;
            if (required.End > Fr.Length())
            {
                busError = true;
                return Errno.EFAULT;
            }
            MappableRange source = optional.Intersect(new MappableRange(0, Fr.Length()));
            if (source.Length() != 0)
            {
                ts = [new Translation(source, MemoryFile.MemoryFileFromContext(ctx), Fr.Start + source.Start, AccessType.AnyAccess)];
                return Errno.NOERRNO;
            }
            return Errno.EFAULT;
        }

        public bool MayUseHugepages() => false;

        public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
    }

    // A view of memory shared with the application (Go: sharedBuffer). A
    // view either points into the mapping or is a copy that Writeback
    // copies back.
    private struct SharedBuffer
    {
        private BlockSeq _bs;
        private byte[]? _copy;
        private bool _needsWriteback;

        public void Init(BlockSeq bs) => _bs = bs;

        public Errno View(int n, out Span<byte> view)
        {
            if ((ulong)n > _bs.NumBytes)
            {
                throw new InvalidOperationException($"iouringfs: mapping too short for requested len: mapping length {_bs.NumBytes}, requested {n}");
            }
            Block h = _bs.Head();
            if (h.Len <= n && !h.NeedSafecopy)
            {
                _needsWriteback = false;
                view = h.ToSpan()[..n];
                return Errno.NOERRNO;
            }
            if (_copy is null || _copy.Length < n)
            {
                _copy = new byte[n];
            }
            BlockSeq dst = BlockSeq.Of(Block.FromSafeSlice(_copy, 0, n));
            Errno err = BlockSeq.CopySeq(dst, _bs, out ulong copyN);
            if (err != Errno.NOERRNO)
            {
                view = default;
                return err;
            }
            if (copyN != (ulong)n)
            {
                throw new InvalidOperationException($"iouringfs: short copy for shared buffer view: want {n}, got {copyN}");
            }
            _needsWriteback = true;
            view = _copy;
            return Errno.NOERRNO;
        }

        public Errno Writeback(int n, out bool refetch) => WritebackWindow(0, n, out refetch);

        public Errno WritebackWindow(int off, int len, out bool refetch)
        {
            if ((ulong)(off + len) > _bs.NumBytes)
            {
                throw new InvalidOperationException($"iouringfs: requested writeback to shared buffer from offset {off} for {len} bytes would overflow underlying region of size {_bs.NumBytes}");
            }
            if (!_needsWriteback)
            {
                refetch = false;
                return Errno.NOERRNO;
            }
            _needsWriteback = false;
            BlockSeq src = BlockSeq.Of(Block.FromSafeSlice(_copy!, off, len));
            BlockSeq dst = _bs.DropFirst(off);
            refetch = true;
            Errno err = BlockSeq.CopySeq(dst, src, out ulong copyN);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (copyN != (ulong)len)
            {
                throw new InvalidOperationException($"iouringfs: short copy for shared buffer writeback: want {len}, got {copyN}");
            }
            return Errno.NOERRNO;
        }

        public bool Drop()
        {
            bool wb = _needsWriteback;
            _needsWriteback = false;
            return wb;
        }
    }
}
