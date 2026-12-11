// Port of pkg/tcpip/link/fdbased/mmap.go and mmap_unsafe.go: the
// PACKET_RX_RING dispatcher for AF_PACKET sockets.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.Fdbased;

/// <summary>Reads packets from a PACKET_RX_RING mapping (fdbased.packetMMapDispatcher).</summary>
internal sealed class PacketMMapDispatcher : ILinkDispatcher
{
    private const uint TpStatusKernel = 0;
    private const uint TpStatusUser = 1;
    private const uint TpStatusCopy = 2;

    // Each frame holds a TPACKET header plus up to 64 KiB of data.
    internal const int TpFrameSize = 65536 + 128;
    internal const int TpFrameNR = 32;

    private const int TpStatusOffset = 0;
    private const int TpSnapLenOffset = 12;
    private const int TpMacOffset = 16;

    private Gvx.Tcpip.Link.StopFD.StopFD _stopFD;
    private readonly int _fd;
    private readonly Endpoint _e;
    private nint _ring;
    private int _ringOffset;
    private ProcessorManager _mgr = null!;

    private PacketMMapDispatcher(int fd, Endpoint e)
    {
        _stopFD = Gvx.Tcpip.Link.StopFD.StopFD.New();
        _fd = fd;
        _e = e;
    }

    // Sets up the ring and maps it (newPacketMMapDispatcher). Throws IOException with Go's message.
    public static PacketMMapDispatcher Create(int fd, Endpoint e, Options opts)
    {
        var d = new PacketMMapDispatcher(fd, e);
        ulong page = (ulong)Posix.Getpagesize();
        ulong blockSize = ((ulong)TpFrameSize * TpFrameNR + page - 1) & ~(page - 1);
        Span<byte> req = stackalloc byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(req, (uint)blockSize);
        BinaryPrimitives.WriteUInt32LittleEndian(req[4..], 1);
        BinaryPrimitives.WriteUInt32LittleEndian(req[8..], TpFrameSize);
        BinaryPrimitives.WriteUInt32LittleEndian(req[12..], TpFrameNR);
        int r = Posix.Setsockopt(d._fd, Fdbased.SolPacket, Fdbased.PacketRxRing, req);
        if (r < 0)
        {
            d._stopFD.Close();
            throw new IOException($"failed to enable PACKET_RX_RING: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        long addr = Posix.Mmap(0, blockSize, 0x3 /* PROT_READ|PROT_WRITE */, 0x1 /* MAP_SHARED */, d._fd, 0);
        if (addr < 0)
        {
            d._stopFD.Close();
            throw new IOException($"unix.Mmap(...,0, {blockSize}, ...) failed = {Gvx.Host.HostErrno.FromResult(addr).HostMessage()}");
        }
        d._mgr = new ProcessorManager(opts, e);
        d._mgr.Start();
        d._ring = (nint)addr;
        return d;
    }

    public void Stop() => _stopFD.Stop();

    public void Release() => _mgr.Close();

    public void Close() => _stopFD.Close();

    private nint Frame(int i) => _ring + (nint)i * TpFrameSize;

    private static uint Status(nint hdr) => Volatile.Read(ref HostMemory.Ref<uint>(hdr + TpStatusOffset));

    private static void SetStatus(nint hdr, uint v) => Interlocked.Exchange(ref HostMemory.Ref<uint>(hdr + TpStatusOffset), v);

    // Reads the ready frames of the ring (readMMappedPackets).
    private Error? ReadMMappedPackets(ref PacketBufferList pkts, out bool stopped)
    {
        nint hdr = Frame(_ringOffset);
        while ((Status(hdr) & TpStatusUser) == 0)
        {
            stopped = Gvx.Rawfile.Rawfile.BlockingPollUntilStopped(_stopFD.EFD, _fd, 0x1 | 0x8 /* POLLIN|POLLERR */, out Errno errno);
            if (errno != Errno.NOERRNO)
            {
                if (errno == Errno.EINTR)
                {
                    continue;
                }
                return Tcpip.TranslateErrno(errno);
            }
            if (stopped)
            {
                return null;
            }
            if ((Status(hdr) & TpStatusCopy) != 0)
            {
                // The packet was truncated; skip it.
                SetStatus(hdr, TpStatusKernel);
                _ringOffset = (_ringOffset + 1) % TpFrameNR;
                hdr = Frame(_ringOffset);
            }
        }

        while ((Status(hdr) & TpStatusUser) == 1)
        {
            Span<byte> h = HostMemory.Span(hdr, TpFrameSize);
            int mac = BinaryPrimitives.ReadUInt16LittleEndian(h[TpMacOffset..]);
            uint snap = BinaryPrimitives.ReadUInt32LittleEndian(h[TpSnapLenOffset..]);
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                Payload = Gvx.Buffer.MakeWithData(h[mac..checked((int)(mac + snap))]),
            });
            if (_e._gsoKind == Stack.SupportedGSO.HostGSOSupported)
            {
                pkt.GROSegmentSize = IovecBuffer.GroSegmentSizeOf(h[(mac - Endpoint.VirtioNetHdrSize)..]);
            }
            pkts.PushBack(pkt);
            SetStatus(hdr, TpStatusKernel);
            _ringOffset = (_ringOffset + 1) % TpFrameNR;
            hdr = Frame(_ringOffset);
        }
        stopped = false;
        return null;
    }

    public Error? Dispatch(out bool cont)
    {
        PacketBufferList pkts = default;
        try
        {
            Error? err = ReadMMappedPackets(ref pkts, out bool stopped);
            if (err is not null || stopped)
            {
                cont = false;
                return err;
            }
            LinkAddress addr = _e.AddrLocked();
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                if (_e.ParseInboundHeader(pkt, addr))
                {
                    _mgr.QueuePacket(pkt, _e._hdrSize > 0);
                }
            }
            if (pkts.Len() > 0)
            {
                _mgr.WakeReady();
            }
            cont = true;
            return null;
        }
        finally
        {
            pkts.Reset();
        }
    }
}
