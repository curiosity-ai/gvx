// The stateify code of pkg/sentry/socket/netstack/packetmmap
// (packetmmap_state_autogen.go and endpoint_state.go): a PACKET_MMAP
// endpoint and its rings. The ring frames live in the MemoryFile, which the
// checkpoint saves; a load takes the MemoryFile of the restore (Go:
// ringBuffer.afterLoad).

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Socket.Netstack.Packetmmap;
using MM = Gvx.Sentry.StateModel.Sentry.Memmap;
using S = Gvx.Sentry.StateModel.ModelSaver;
using TransportState = Gvx.Sentry.Socket.Unix.Transport.TransportState;

namespace Gvx.Sentry.Socket.Netstack.Packetmmap;

public sealed partial class Endpoint
{
    internal M.Endpoint ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Endpoint m))
        {
            return m;
        }
        m = s.Add(this, new M.Endpoint());
        lock (_mu)
        {
            _rxRingBuffer.FillModel(m.rxRingBuffer);
            _txRingBuffer.FillModel(m.txRingBuffer);
            m.mapped = S.U32(Volatile.Read(ref _mapped));
            m.mode = _mode;
            m.cooked = _cooked;
            m.stack = _stack is null ? null : TcpipSave.Stack(s, _stack);
            m.packetEP = s.Iface(_packetEP);
            m.reserve = _reserve;
            m.version = _version;
            m.headerLen = _headerLen;
            m.received = S.U32(Volatile.Read(ref _received));
            m.dropped = S.U32(Volatile.Read(ref _dropped));
            m.wq = _wq is null ? null : global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(_wq, s);
        }
        return m;
    }

    internal static Endpoint? Load(ModelLoader l, M.Endpoint? m) => l.Obj(m, m => new Endpoint(), (e, m) =>
    {
        Pgalloc.MemoryFile mf = Pgalloc.MemoryFile.MemoryFileFromContext(l.Ctx)
            ?? throw new StateException("context lacks non-nil value for key pgalloc.CtxMemoryFile");
        lock (e._mu)
        {
            e._rxRingBuffer.FromModel(m.rxRingBuffer, mf);
            e._txRingBuffer.FromModel(m.txRingBuffer, mf);
            e._mapped = m.mapped.value;
            e._mode = (uint)m.mode;
            e._cooked = m.cooked;
            e._stack = m.stack is null ? null : TcpipLoad.Stack(l, m.stack);
            e._packetEP = (Gvx.Tcpip.Stack.IMappablePacketEndpoint?)ModelLoad.Iface(l, m.packetEP);
            e._reserve = m.reserve;
            e._version = m.version;
            e._headerLen = m.headerLen;
            e._received = m.received.value;
            e._dropped = m.dropped.value;
            e._wq = m.wq is null ? null : TransportState.LoadWaiterQueue(l, m.wq);
        }
    });

}

internal sealed partial class RingBuffer
{
    internal void FillModel(M.RingBuffer m)
    {
        lock (_mu)
        {
            m.framesPerBlock = _framesPerBlock;
            m.frameSize = _frameSize;
            m.frameMax = _frameMax;
            m.blockSize = _blockSize;
            m.head = _head;
            (uint ones, ulong[] blocks, int len) = _rxOwnerMap.SaveState();
            m.rxOwnerMap = new StateModel.Bitmap.Bitmap { numOnes = ones, bitBlock = blocks.Length == 0 && len == 0 ? default : new GoSlice<ulong>(blocks, len) };
        }
        _dataMu.RLock();
        try
        {
            m.size = _size;
            m.mapping = new MM.MappableRange { Start = _mapping.Start, End = _mapping.End };
            m.data = new MM.FileRange { Start = _data.Start, End = _data.End };
        }
        finally
        {
            _dataMu.RUnlock();
        }
    }

    internal void FromModel(M.RingBuffer m, Pgalloc.MemoryFile mf)
    {
        lock (_mu)
        {
            _framesPerBlock = m.framesPerBlock;
            _frameSize = m.frameSize;
            _frameMax = m.frameMax;
            _blockSize = m.blockSize;
            _head = m.head;
            _rxOwnerMap = m.rxOwnerMap.bitBlock.Array is { } arr
                ? Gvx.Bitmap.FromState(m.rxOwnerMap.numOnes, arr, m.rxOwnerMap.bitBlock.Length)
                : default;
        }
        _dataMu.Lock();
        try
        {
            _size = m.size;
            _mapping = new Memmap.MappableRange(m.mapping.Start, m.mapping.End);
            _data = new Memmap.FileRange(m.data.Start, m.data.End);
            _mf = mf;
        }
        finally
        {
            _dataMu.Unlock();
        }
    }
}
