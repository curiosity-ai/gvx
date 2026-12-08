// Port of pkg/tcpip/link/fdbased/packet_dispatchers.go.
//
// Go's iovecBuffer reads into a chain of views sized by BufConfig, preceded by
// the virtio header under host GSO. The port reads into one pinned buffer of
// the same total size and copies each frame into a single view.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Fdbased;

/// <summary>The receive memory of one packet (fdbased.iovecBuffer).</summary>
internal sealed class IovecBuffer
{
    private static readonly int s_total = TotalSize();

    private readonly byte[] _mem;
    private readonly bool _skipsVnetHdr;

    public IovecBuffer(bool skipsVnetHdr)
    {
        _skipsVnetHdr = skipsVnetHdr;
        _mem = GC.AllocateUninitializedArray<byte>(s_total + (skipsVnetHdr ? Endpoint.VirtioNetHdrSize : 0), pinned: true);
    }

    private static int TotalSize()
    {
        int n = 0;
        foreach (int s in Fdbased.BufConfig)
        {
            n += s;
        }
        return n;
    }

    /// <summary>The iovec covering the receive memory (nextIovecs).</summary>
    public Iovec Iovec => new() { Base = Marshal.UnsafeAddrOfPinnedArrayElement(_mem, 0), Len = (ulong)_mem.Length };

    /// <summary>The GRO segment size from the virtio header, or zero (groSegmentSize).</summary>
    public ushort GroSegmentSize() => _skipsVnetHdr ? GroSegmentSizeOf(_mem) : (ushort)0;

    /// <summary>Returns the size of the coalesced TCP segments of a virtio header, or zero (groSegmentSize).</summary>
    public static ushort GroSegmentSizeOf(ReadOnlySpan<byte> vnetHdr) =>
        (vnetHdr[1] & ~Endpoint.VirtioNetHdrGsoEcn) switch
        {
            // virtioNetHdr.gsoSize, in little-endian byte order.
            Endpoint.VirtioNetHdrGsoTcpv4 or Endpoint.VirtioNetHdrGsoTcpv6 => (ushort)(vnetHdr[4] | (vnetHdr[5] << 8)),
            _ => 0,
        };

    /// <summary>Returns the n bytes read, without the virtio header, as a buffer (pullBuffer).</summary>
    public Gvx.Buffer PullBuffer(int n)
    {
        int start = 0;
        if (_skipsVnetHdr)
        {
            start = Endpoint.VirtioNetHdrSize;
            if (start >= n)
            {
                return default;
            }
        }
        return Gvx.Buffer.MakeWithData(_mem.AsSpan(start, n - start));
    }
}

/// <summary>Reads one packet per readv(2) (fdbased.readVDispatcher).</summary>
internal sealed class ReadVDispatcher : ILinkDispatcher
{
    private Gvx.Tcpip.Link.StopFD.StopFD _stopFD;
    private readonly int _fd;
    private readonly Endpoint _e;
    private readonly IovecBuffer _buf;
    private readonly ProcessorManager _mgr;
    private readonly Iovec[] _iov = new Iovec[1];

    private ReadVDispatcher(int fd, Endpoint e, Options opts)
    {
        _stopFD = Gvx.Tcpip.Link.StopFD.StopFD.New();
        _fd = fd;
        _e = e;
        _buf = new IovecBuffer(e._gsoKind == Stack.SupportedGSO.HostGSOSupported);
        _iov[0] = _buf.Iovec;
        _mgr = new ProcessorManager(opts, e);
        _mgr.Start();
    }

    public static ReadVDispatcher Create(int fd, Endpoint e, Options opts) => new(fd, e, opts);

    public void Stop() => _stopFD.Stop();

    public void Release() => _mgr.Close();

    public void Close() => _stopFD.Close();

    public Error? Dispatch(out bool cont)
    {
        Errno errno = Gvx.Rawfile.Rawfile.BlockingReadvUntilStopped(_stopFD.EFD, _fd, _iov, out long n);
        if (n <= 0 || errno != Errno.NOERRNO)
        {
            cont = false;
            return Tcpip.TranslateErrno(errno);
        }

        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = _buf.PullBuffer((int)n) });
        try
        {
            pkt.GROSegmentSize = _buf.GroSegmentSize();
            LinkAddress addr = _e.AddrLocked();
            cont = true;
            if (!_e.ParseInboundHeader(pkt, addr))
            {
                return null;
            }
            _mgr.QueuePacket(pkt, _e._hdrSize > 0);
            _mgr.WakeReady();
            return null;
        }
        finally
        {
            pkt.DecRef();
        }
    }
}

/// <summary>Reads up to MaxMsgsPerRecv packets per recvmmsg(2) (fdbased.recvMMsgDispatcher).</summary>
internal sealed class RecvMMsgDispatcher : ILinkDispatcher
{
    private Gvx.Tcpip.Link.StopFD.StopFD _stopFD;
    private readonly int _fd;
    private readonly Endpoint _e;
    private readonly IovecBuffer[] _bufs;
    private readonly MMsgHdr[] _msgHdrs;
    private readonly Iovec[] _iovecs;
    private PacketBufferList _pkts;
    private readonly ProcessorManager _mgr;

    private RecvMMsgDispatcher(int fd, Endpoint e, Options opts)
    {
        _stopFD = Gvx.Tcpip.Link.StopFD.StopFD.New();
        _fd = fd;
        _e = e;
        _bufs = new IovecBuffer[Fdbased.MaxMsgsPerRecv];
        _msgHdrs = GC.AllocateArray<MMsgHdr>(Fdbased.MaxMsgsPerRecv, pinned: true);
        _iovecs = GC.AllocateArray<Iovec>(Fdbased.MaxMsgsPerRecv, pinned: true);
        bool skipsVnetHdr = e._gsoKind == Stack.SupportedGSO.HostGSOSupported;
        for (int i = 0; i < _bufs.Length; i++)
        {
            _bufs[i] = new IovecBuffer(skipsVnetHdr);
            _iovecs[i] = _bufs[i].Iovec;
        }
        _mgr = new ProcessorManager(opts, e);
        _mgr.Start();
    }

    public static RecvMMsgDispatcher Create(int fd, Endpoint e, Options opts) => new(fd, e, opts);

    public void Stop() => _stopFD.Stop();

    public void Release() => _mgr.Close();

    public void Close() => _stopFD.Close();

    public Error? Dispatch(out bool cont)
    {
        // Fill message headers that the last call consumed.
        for (int k = 0; k < _msgHdrs.Length; k++)
        {
            if (_msgHdrs[k].Msg.Iovlen > 0)
            {
                break;
            }
            _msgHdrs[k].Len = 0;
            _msgHdrs[k].Msg.Iov = Marshal.UnsafeAddrOfPinnedArrayElement(_iovecs, k);
            _msgHdrs[k].Msg.SetIovlen(1);
        }

        Errno errno = Gvx.Rawfile.Rawfile.BlockingRecvMMsgUntilStopped(_stopFD.EFD, _fd, _msgHdrs, out long nMsgs);
        if (errno != Errno.NOERRNO)
        {
            cont = false;
            return Tcpip.TranslateErrno(errno);
        }
        if (nMsgs == -1)
        {
            cont = false;
            return null;
        }

        LinkAddress addr = _e.AddrLocked();
        try
        {
            for (int k = 0; k < nMsgs; k++)
            {
                int n = (int)_msgHdrs[k].Len;
                PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = _bufs[k].PullBuffer(n) });
                pkt.GROSegmentSize = _bufs[k].GroSegmentSize();
                _pkts.PushBack(pkt);

                _msgHdrs[k].Msg.Iovlen = 0;

                if (_e.ParseInboundHeader(pkt, addr))
                {
                    pkt.RXChecksumValidated = (_e._caps & LinkEndpointCapabilities.CapabilityRXChecksumOffload) != 0;
                    _mgr.QueuePacket(pkt, _e._hdrSize > 0);
                }
            }
            _mgr.WakeReady();
        }
        finally
        {
            _pkts.Reset();
        }
        cont = true;
        return null;
    }
}
