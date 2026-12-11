// Port of pkg/sentry/socket/netstack/packetmmap/ring_buffer.go: a PACKET_MMAP
// ring of frames in MemoryFile memory that the application maps.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using TcpipTpacketReq = Gvx.Tcpip.TpacketReq;

namespace Gvx.Sentry.Socket.Netstack.Packetmmap;

/// <summary>A ring of PACKET_MMAP frames (Go: ringBuffer).</summary>
internal sealed partial class RingBuffer
{
    private readonly System.Threading.Lock _mu = new();
    private uint _framesPerBlock;
    private uint _frameSize;
    private uint _frameMax;
    private uint _blockSize;

    // The frame the next packet goes to; guarded by _mu.
    private uint _head;

    // The frames the sentry is writing; guarded by _mu for the head.
    private Bitmap _rxOwnerMap;

    // A mutable struct: never readonly.
    private Gvx.Sync.RWMutex _dataMu = new();
    private ulong _size;
    private MappableRange _mapping;
    private FileRange _data;
    private MemoryFile? _mf;

    // Go: init.
    public Errno Init(IContext ctx, TcpipTpacketReq req)
    {
        lock (_mu)
        {
            _blockSize = req.TpBlockSize;
            _framesPerBlock = req.TpBlockSize / req.TpFrameSize;
            _frameMax = req.TpFrameNr - 1;
            _frameSize = req.TpFrameSize;
            _rxOwnerMap = new Bitmap(req.TpFrameNr);
            _head = 0;
            _dataMu.Lock();
            try
            {
                _size = (ulong)req.TpBlockSize * req.TpBlockNr;
                _mf = MemoryFile.MemoryFileFromContext(ctx) ??
                    throw new InvalidOperationException($"context.Context {ctx.GetType().Name} lacks non-nil value for key pgalloc.contextID");
                Errno err = _mf.Allocate(_size, new AllocOpts { Kind = MemoryKind.Anonymous, MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx) }, out FileRange fr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _mapping = new MappableRange(0, _size);
                _data = fr;
                return Errno.NOERRNO;
            }
            finally
            {
                _dataMu.Unlock();
            }
        }
    }

    // Go: destroy.
    public void Destroy()
    {
        _dataMu.Lock();
        try
        {
            _mf!.DecRef(_data);
        }
        finally
        {
            _dataMu.Unlock();
        }
    }

    // Go: AppendTranslation. busError reports a Go *memmap.BusError.
    public Errno AppendTranslation(MappableRange required, MappableRange optional, List<Translation> ts, out bool busError)
    {
        busError = false;
        _dataMu.Lock();
        try
        {
            bool beyondEOF = false;
            if (required.End > _size)
            {
                if (required.Start >= _size)
                {
                    busError = true;
                    return GoErr.EOF;
                }
                beyondEOF = true;
                required = new MappableRange(required.Start, _size);
            }
            if (optional.End > _size)
            {
                optional = new MappableRange(optional.Start, _size);
            }
            MappableRange mr = _mapping.Intersect(optional);
            ts.Add(new Translation(mr, _mf, _data.Start + (mr.Start - _mapping.Start), AccessType.AnyAccess));
            if (beyondEOF)
            {
                busError = true;
                return GoErr.EOF;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            _dataMu.Unlock();
        }
    }

    public uint FrameSize()
    {
        lock (_mu)
        {
            return _frameSize;
        }
    }

    // Go: writeStatus. A user-owned frame leaves the sentry's map.
    public Errno WriteStatus(uint frameNum, uint status)
    {
        if ((status & Linux.TP_STATUS_USER) != 0)
        {
            lock (_mu)
            {
                _rxOwnerMap.Remove(frameNum);
            }
        }
        lock (_mu)
        {
            Errno err = InternalMappingsForFrame(frameNum, AccessType.WriteOnly, out BlockSeq ims);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return Block.SwapUint32(ims.Head(), status, out _);
        }
    }

    // Go: writeFrame. frame holds the frame header and the packet bytes.
    public Errno WriteFrame(uint frameNum, byte[] frame, int length)
    {
        lock (_mu)
        {
            Errno err = InternalMappingsForFrame(frameNum, AccessType.WriteOnly, out BlockSeq ims);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return BlockSeq.CopySeq(ims, BlockSeq.Of(Block.FromSafeSlice(frame, 0, length)), out _);
        }
    }

    // Go: incHead.
    public void IncHead()
    {
        lock (_mu)
        {
            _head = _head == _frameMax ? 0 : _head + 1;
        }
    }

    // Go: currFrameStatus.
    public Errno CurrFrameStatus(out uint status)
    {
        lock (_mu)
        {
            return FrameStatus(_head, out status);
        }
    }

    // Go: prevFrameStatus.
    public Errno PrevFrameStatus(out uint status)
    {
        lock (_mu)
        {
            uint prev = _head == 0 ? _frameMax : _head - 1;
            return FrameStatus(prev, out status);
        }
    }

    // Go: testAndMarkHead. Callers hold the endpoint lock.
    public bool TestAndMarkHead(out uint slot)
    {
        slot = 0;
        if (!_rxOwnerMap.TryFirstZero(_head, out uint firstZero) || firstZero != _head)
        {
            return false;
        }
        _rxOwnerMap.Add(_head);
        slot = _head;
        return true;
    }

    // Go: hasRoom.
    public bool HasRoom() => CurrFrameStatus(out uint status) == Errno.NOERRNO && status == Linux.TP_STATUS_KERNEL;

    // Go: bufferSize.
    public ulong BufferSize()
    {
        _dataMu.RLock();
        try
        {
            return _size;
        }
        finally
        {
            _dataMu.RUnlock();
        }
    }

    // Go: internalMappingsForFrame.
    private Errno InternalMappingsForFrame(uint frameNum, AccessType at, out BlockSeq bs)
    {
        _dataMu.RLock();
        try
        {
            uint blockIdx = frameNum / _framesPerBlock;
            uint frameIdx = frameNum % _framesPerBlock;
            ulong frameStart = _data.Start + (ulong)blockIdx * _blockSize + (ulong)frameIdx * _frameSize;
            return _mf!.MapInternal(new FileRange(frameStart, frameStart + _frameSize), at, out bs);
        }
        finally
        {
            _dataMu.RUnlock();
        }
    }

    // Go: frameStatus.
    private Errno FrameStatus(uint frameNum, out uint status)
    {
        status = 0;
        Errno err = InternalMappingsForFrame(frameNum, AccessType.ReadOnly, out BlockSeq ims);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Block.LoadUint32(ims.Head(), out status);
    }
}
