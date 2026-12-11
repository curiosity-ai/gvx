// Port of pkg/tcpip/link/fdbased/endpoint.go, endpoint_unsafe.go, and
// save_restore.go.
//
// Go reads and writes through iovecs over buffer views. .NET buffer chunks
// are not pinned, so the port reads into pinned per-dispatcher memory and
// copies each frame into one view, and writes copy each frame into pinned
// per-thread memory. The bytes on the wire and the packets delivered are the
// same; see docs/port/divergences.md.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using RWMutex = Gvx.Sync.RWMutex;

namespace Gvx.Tcpip.Link.Fdbased;

/// <summary>How an endpoint reads inbound packets (fdbased.PacketDispatchMode).</summary>
public enum PacketDispatchMode : long
{
    /// <summary>One readv(2) per packet; the only mode for non-sockets.</summary>
    Readv,

    /// <summary>Up to MaxMsgsPerRecv packets per recvmmsg(2).</summary>
    RecvMMsg,

    /// <summary>A PACKET_RX_RING shared with the kernel; AF_PACKET sockets only.</summary>
    PacketMMap,
}

/// <summary>Endpoint options (fdbased.Options).</summary>
public sealed class Options
{
    /// <summary>The descriptors to read and write; at least one.</summary>
    public int[] FDs = [];

    /// <summary>The MTU of the link.</summary>
    public uint MTU;

    /// <summary>Whether frames carry an ethernet header.</summary>
    public bool EthernetHeader;

    /// <summary>Called when a dispatch loop ends, with the error or null.</summary>
    public Action<Error?>? ClosedFunc;

    /// <summary>The link address.</summary>
    public LinkAddress Address;

    /// <summary>Whether the endpoint survives save and restore.</summary>
    public bool SaveRestore;

    /// <summary>The largest GSO packet; zero disables GSO.</summary>
    public uint GSOMaxSize;

    /// <summary>Use gVisor GSO rather than host GSO.</summary>
    public bool GVisorGSOEnabled;

    /// <summary>How inbound packets are read.</summary>
    public PacketDispatchMode PacketDispatchMode;

    /// <summary>The host computes transmit checksums.</summary>
    public bool TXChecksumOffload;

    /// <summary>The host validates receive checksums.</summary>
    public bool RXChecksumOffload;

    /// <summary>A cap on iovec and mmsghdr bytes per system call; zero for none.</summary>
    public long MaxSyscallHeaderBytes;

    /// <summary>The host interface index (unused by the endpoint).</summary>
    public long InterfaceIndex;

    /// <summary>Whether generic receive offload merges TCP segments.</summary>
    public bool GRO;

    /// <summary>Processors per descriptor; zero picks gomaxprocs.Base()/len(FDs).</summary>
    public long ProcessorsPerChannel;

    /// <summary>With PreConfigured, whether each descriptor is an AF_PACKET socket.</summary>
    public bool[]? IsPacketSocket;

    /// <summary>The descriptors are set up already; skip packet socket probing and fanout.</summary>
    public bool PreConfigured;
}

/// <summary>A descriptor and whether it is a socket (fdbased.fdInfo).</summary>
internal readonly record struct FdInfo(int Fd, bool IsSocket);

/// <summary>The inbound side of one descriptor (fdbased.linkDispatcher).</summary>
internal interface ILinkDispatcher
{
    void Stop();

    Error? Dispatch(out bool cont);

    void Release();

    void Close();
}

/// <summary>A link endpoint over host descriptors (fdbased.endpoint).</summary>
public class Endpoint : ILinkEndpoint, IGSOEndpoint
{
    internal FdInfo[] _fds = [];
    internal int _hdrSize;
    internal LinkEndpointCapabilities _caps;
    private Action<Error?>? _closed;
    internal readonly List<ILinkDispatcher> _inboundDispatchers = [];
    internal RWMutex _mu;
    internal INetworkDispatcher? _dispatcher;
    private PacketDispatchMode _packetDispatchMode;
    private uint _gsoMaxSize;
    private readonly List<Thread> _threads = [];
    internal SupportedGSO _gsoKind;
    private ulong _maxSyscallHeaderBytes;
    private long _writevMaxIovs;
    internal LinkAddress _addr;
    private uint _mtu;

    /// <summary>The number of packets in one sendmmsg batch (BatchSize).</summary>
    public const int BatchSize = 47;

    /// <summary>The size of struct virtio_net_hdr.</summary>
    internal const int VirtioNetHdrSize = 10;

    internal const byte VirtioNetHdrFNeedsCsum = 1;
    internal const byte VirtioNetHdrGsoTcpv4 = 1;
    internal const byte VirtioNetHdrGsoTcpv6 = 4;
    internal const byte VirtioNetHdrGsoEcn = 0x80;

    internal Endpoint()
    {
    }

    /// <summary>Creates an endpoint over opts.FDs (New). Throws with Go's message on failure.</summary>
    public static ILinkEndpoint New(Options opts)
    {
        LinkEndpointCapabilities caps = 0;
        if (opts.RXChecksumOffload)
        {
            caps |= LinkEndpointCapabilities.CapabilityRXChecksumOffload;
        }
        if (opts.TXChecksumOffload)
        {
            caps |= LinkEndpointCapabilities.CapabilityTXChecksumOffload;
        }
        int hdrSize = 0;
        if (opts.EthernetHeader)
        {
            hdrSize = H.EthernetMinimumSize;
            caps |= LinkEndpointCapabilities.CapabilityResolutionRequired;
        }
        if (opts.SaveRestore)
        {
            caps |= LinkEndpointCapabilities.CapabilitySaveRestore;
        }
        if (opts.FDs.Length == 0)
        {
            throw new InvalidOperationException("opts.FD is empty, at least one FD must be specified");
        }
        if (opts.MaxSyscallHeaderBytes < 0)
        {
            throw new InvalidOperationException("opts.MaxSyscallHeaderBytes is negative");
        }

        var e = new Endpoint
        {
            _mtu = opts.MTU,
            _caps = caps,
            _closed = opts.ClosedFunc,
            _addr = opts.Address,
            _hdrSize = hdrSize,
            _packetDispatchMode = opts.PacketDispatchMode,
            _maxSyscallHeaderBytes = (ulong)opts.MaxSyscallHeaderBytes,
            _writevMaxIovs = Gvx.Rawfile.Rawfile.MaxIovs,
        };
        if (e._maxSyscallHeaderBytes != 0)
        {
            long max = (long)(e._maxSyscallHeaderBytes / (ulong)Gvx.Rawfile.Rawfile.SizeofIovec);
            if (max < e._writevMaxIovs)
            {
                e._writevMaxIovs = max;
            }
        }

        int fid = -1;
        var fds = new List<FdInfo>();
        for (int i = 0; i < opts.FDs.Length; i++)
        {
            int fd = opts.FDs[i];
            Errno err = FdbasedHost.SetNonblock(fd);
            if (err != Errno.NOERRNO)
            {
                throw new IOException($"unix.SetNonblock({fd}) failed: {err.HostMessage()}");
            }
            bool isSocket = Fdbased.IsSocketFD(fd);
            fds.Add(new FdInfo(fd, isSocket));
            e._fds = [.. fds];
            if (isSocket && opts.GSOMaxSize != 0)
            {
                e._gsoKind = opts.GVisorGSOEnabled ? Stack.SupportedGSO.GVisorGSOSupported : Stack.SupportedGSO.HostGSOSupported;
                e._gsoMaxSize = opts.GSOMaxSize;
            }
            if (opts.ProcessorsPerChannel == 0)
            {
                opts.ProcessorsPerChannel = Math.Max(1, Gvx.Gomaxprocs.Gomaxprocs.Base() / opts.FDs.Length);
            }

            bool isPacket;
            if (opts.PreConfigured)
            {
                if (opts.IsPacketSocket is not null && i < opts.IsPacketSocket.Length)
                {
                    isPacket = opts.IsPacketSocket[i];
                }
                else
                {
                    throw new InvalidOperationException(
                        $"PreConfigured is true but IsPacketSocket is missing or too short (index {i}, len {opts.IsPacketSocket?.Length ?? 0})");
                }
            }
            else
            {
                isPacket = Fdbased.IsPacketSocket(fd, isSocket);
            }

            if (isPacket && !opts.PreConfigured)
            {
                try
                {
                    if (fid < 0)
                    {
                        fid = Fdbased.CreatePacketFanoutGroup(fd);
                    }
                    else
                    {
                        Fdbased.JoinPacketFanoutGroup(fd, fid);
                    }
                }
                catch (IOException ex)
                {
                    throw new IOException($"failed to enable PACKET_FANOUT option: {ex.Message}");
                }
            }

            ILinkDispatcher d;
            try
            {
                d = CreateInboundDispatcher(e, fd, isSocket, opts);
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException)
            {
                throw new IOException($"createInboundDispatcher(...) = {ex.Message}");
            }
            e._inboundDispatchers.Add(d);
        }
        return e;
    }

    private static ILinkDispatcher CreateInboundDispatcher(Endpoint e, int fd, bool isSocket, Options opts)
    {
        if (isSocket)
        {
            switch (e._packetDispatchMode)
            {
                case PacketDispatchMode.PacketMMap:
                    try
                    {
                        return PacketMMapDispatcher.Create(fd, e, opts);
                    }
                    catch (IOException ex)
                    {
                        throw new IOException($"newPacketMMapDispatcher({fd}, {e}) = {ex.Message}");
                    }
                case PacketDispatchMode.RecvMMsg:
                    return RecvMMsgDispatcher.Create(fd, e, opts);
                case PacketDispatchMode.Readv:
                    break;
                default:
                    throw new InvalidOperationException($"unknown dispatch mode {(long)e._packetDispatchMode}");
            }
        }
        return ReadVDispatcher.Create(fd, e, opts);
    }

    /// <summary>Starts (or, with null, stops) the dispatch loops (Attach).</summary>
    public virtual void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        // A null dispatcher detaches: stop the dispatchers and wait for them.
        if (dispatcher is null && _dispatcher is not null)
        {
            foreach (ILinkDispatcher d in _inboundDispatchers)
            {
                d.Stop();
            }
            _dispatcher = null;
            _mu.Unlock();
            Wait();
            return;
        }
        try
        {
            if (dispatcher is not null && _dispatcher is null)
            {
                _dispatcher = dispatcher;
                lock (_threads)
                {
                    foreach (ILinkDispatcher d in _inboundDispatchers)
                    {
                        var t = new Thread(() => DispatchLoop(d)) { IsBackground = true, Name = "fdbased-dispatch" };
                        _threads.Add(t);
                        t.Start();
                    }
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Reports whether a dispatcher is attached (IsAttached).</summary>
    public virtual bool IsAttached()
    {
        _mu.RLock();
        try
        {
            return _dispatcher is not null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The MTU (MTU).</summary>
    public uint MTU()
    {
        _mu.RLock();
        uint m = _mtu;
        _mu.RUnlock();
        return m;
    }

    /// <summary>Sets the MTU (SetMTU).</summary>
    public void SetMTU(uint mtu)
    {
        _mu.Lock();
        _mtu = mtu;
        _mu.Unlock();
    }

    /// <summary>The capabilities (Capabilities).</summary>
    public LinkEndpointCapabilities Capabilities() => _caps;

    /// <summary>The link header length (MaxHeaderLength).</summary>
    public ushort MaxHeaderLength() => (ushort)_hdrSize;

    /// <summary>The link address (LinkAddress).</summary>
    public LinkAddress LinkAddress()
    {
        _mu.RLock();
        LinkAddress a = _addr;
        _mu.RUnlock();
        return a;
    }

    /// <summary>Sets the link address (SetLinkAddress).</summary>
    public void SetLinkAddress(LinkAddress addr)
    {
        _mu.Lock();
        _addr = addr;
        _mu.Unlock();
    }

    /// <summary>Waits for the dispatch loops to end (Wait).</summary>
    public void Wait()
    {
        while (true)
        {
            Thread[] ts;
            lock (_threads)
            {
                ts = [.. _threads];
            }
            foreach (Thread t in ts)
            {
                t.Join();
            }
            lock (_threads)
            {
                if (_threads.Count == ts.Length)
                {
                    _threads.Clear();
                    return;
                }
            }
        }
    }

    /// <summary>Pushes an ethernet header when the link has one (AddHeader).</summary>
    public void AddHeader(PacketBuffer pkt)
    {
        if (_hdrSize > 0)
        {
            var eth = new Header.Ethernet(pkt.LinkHeader().Push(H.EthernetMinimumSize));
            eth.Encode(new EthernetFields
            {
                SrcAddr = pkt.EgressRoute.LocalLinkAddress,
                DstAddr = pkt.EgressRoute.RemoteLinkAddress,
                Type = pkt.NetworkProtocolNumber,
            });
        }
    }

    // Consumes the link header and sets the network protocol (parseHeader).
    private bool ParseHeaderInner(PacketBuffer pkt, out Span<byte> hdr)
    {
        hdr = default;
        if (_hdrSize <= 0)
        {
            return true;
        }
        if (!pkt.LinkHeader().Consume(_hdrSize, out hdr))
        {
            return false;
        }
        pkt.NetworkProtocolNumber = new Header.Ethernet(hdr).Type();
        return true;
    }

    // Parses the link header and keeps frames for wantAddr or multicast (parseInboundHeader).
    internal bool ParseInboundHeader(PacketBuffer pkt, LinkAddress wantAddr)
    {
        bool ok = ParseHeaderInner(pkt, out Span<byte> hdr);
        if (!ok || _hdrSize <= 0)
        {
            return ok;
        }
        LinkAddress dstAddr = new Header.Ethernet(hdr).DestinationAddress();
        return dstAddr == wantAddr || (hdr[0] & 0x01) == 1;
    }

    /// <summary>Consumes the link header (ParseHeader).</summary>
    public bool ParseHeader(PacketBuffer pkt) => ParseHeaderInner(pkt, out _);

    // Builds the virtio_net_hdr for pkt into dst (the vnetHdr blocks of writePacket and sendBatch).
    private static void VnetHdr(PacketBuffer pkt, Span<byte> dst)
    {
        dst[..VirtioNetHdrSize].Clear();
        if (pkt.GSOOptions.Type == GSOType.GSONone)
        {
            return;
        }
        // Linux validates the header length against the packet's header size.
        BinaryPrimitives.WriteUInt16LittleEndian(dst[2..], (ushort)pkt.HeaderSize());
        if (pkt.GSOOptions.NeedsCsum)
        {
            dst[0] = VirtioNetHdrFNeedsCsum;
            BinaryPrimitives.WriteUInt16LittleEndian(dst[6..], (ushort)(H.EthernetMinimumSize + pkt.GSOOptions.L3HdrLen));
            BinaryPrimitives.WriteUInt16LittleEndian(dst[8..], pkt.GSOOptions.CsumOffset);
        }
        if ((ushort)pkt.Data().Size() > pkt.GSOOptions.MSS)
        {
            dst[1] = pkt.GSOOptions.Type switch
            {
                GSOType.GSOTCPv4 => VirtioNetHdrGsoTcpv4,
                GSOType.GSOTCPv6 => VirtioNetHdrGsoTcpv6,
                _ => throw new InvalidOperationException($"Unknown gso type: {(long)pkt.GSOOptions.Type}"),
            };
            BinaryPrimitives.WriteUInt16LittleEndian(dst[4..], pkt.GSOOptions.MSS);
        }
    }

    // Copies the frame of pkt, with its virtio header under host GSO, into pinned scratch at
    // off and returns its length. Go panics on &iovecs[0] when the frame is empty.
    private int CopyFrame(PacketBuffer pkt, ref byte[] scratch, int off)
    {
        int vnet = _gsoKind == Stack.SupportedGSO.HostGSOSupported ? VirtioNetHdrSize : 0;
        int n = vnet + pkt.Size();
        if (n == 0)
        {
            throw new IndexOutOfRangeException("index out of range [0] with length 0");
        }
        WriteScratch.Ensure(ref scratch, off + n);
        Span<byte> dst = scratch.AsSpan(off, n);
        if (vnet != 0)
        {
            VnetHdr(pkt, dst);
        }
        int w = vnet;
        (ViewList views, int offset) = pkt.AsViewList();
        for (View? v = views.Front; v is not null; v = v.Next)
        {
            ReadOnlySpan<byte> s = v.AsSlice();
            if (offset >= s.Length)
            {
                offset -= s.Length;
                continue;
            }
            s = s[offset..];
            offset = 0;
            s.CopyTo(dst[w..]);
            w += s.Length;
        }
        return n;
    }

    // Writes one packet with one system call (writePacket).
    internal Error? WritePacket(PacketBuffer pkt)
    {
        int fd = _fds[(int)(pkt.Hash % (uint)_fds.Length)].Fd;
        ref byte[] scratch = ref WriteScratch.Frames;
        int n = CopyFrame(pkt, ref scratch, 0);
        if (_writevMaxIovs <= 0)
        {
            // Go's AppendIovecFromBytes indexes iovecs[-1] when the limit is zero.
            throw new IndexOutOfRangeException("index out of range [-1]");
        }
        Errno errno = Gvx.Rawfile.Rawfile.NonBlockingWrite(fd, scratch.AsSpan(0, n));
        return errno != Errno.NOERRNO ? Tcpip.TranslateErrno(errno) : null;
    }

    // Writes a batch of packets for one descriptor (sendBatch).
    private Error? SendBatch(FdInfo batchFDInfo, List<PacketBuffer> pkts, out long written)
    {
        if (!batchFDInfo.IsSocket)
        {
            written = 0;
            Error? err = null;
            while (written < pkts.Count)
            {
                if ((err = WritePacket(pkts[(int)written])) is not null)
                {
                    break;
                }
                written++;
            }
            return err;
        }

        int batchFD = batchFDInfo.Fd;
        long packets = 0;
        ref byte[] scratch = ref WriteScratch.Frames;
        WriteScratch.EnsureHeaders(pkts.Count);
        MMsgHdr[] hdrs = WriteScratch.Hdrs!;
        Iovec[] iovs = WriteScratch.Iovs!;
        while (packets < pkts.Count)
        {
            int nHdrs = 0;
            ulong syscallHeaderBytes = 0;
            int off = 0;
            // Lengths first: scratch may move while it grows, so addresses come after.
            Span<int> lens = WriteScratch.Lens(pkts.Count);
            for (int i = (int)packets; i < pkts.Count; i++)
            {
                PacketBuffer pkt = pkts[i];
                // Count iovecs as Go does: the views after the header offset, plus the virtio header.
                (ViewList views, int offset) = pkt.AsViewList();
                int skipped = 0;
                View? view = views.Front;
                for (; view is not null && offset >= view.Size; view = view.Next)
                {
                    offset -= view.Size;
                    skipped++;
                }
                long numIovecs = views.Len() - skipped;
                if (_gsoKind == Stack.SupportedGSO.HostGSOSupported)
                {
                    numIovecs++;
                }
                if (numIovecs > Gvx.Rawfile.Rawfile.MaxIovs)
                {
                    numIovecs = Gvx.Rawfile.Rawfile.MaxIovs;
                }
                if (_maxSyscallHeaderBytes != 0)
                {
                    syscallHeaderBytes += (ulong)Gvx.Rawfile.Rawfile.SizeofMMsgHdr + (ulong)numIovecs * (ulong)Gvx.Rawfile.Rawfile.SizeofIovec;
                    if (syscallHeaderBytes > _maxSyscallHeaderBytes)
                    {
                        // We can't fit this packet into this call to sendmmsg(). We could
                        // potentially do so if we reduced numIovecs further, but this might
                        // incur considerable extra copying. Leave it to the next batch instead.
                        break;
                    }
                }
                if (view is null)
                {
                    // Go calls Next on a nil view here.
                    throw new NullReferenceException();
                }
                int n = CopyFrame(pkt, ref scratch, off);
                lens[nHdrs] = n;
                off += n;
                nHdrs++;
            }

            if (nHdrs == 0)
            {
                // We can't fit batch[0] into a mmsghdr while staying under
                // maxSyscallHeaderBytes. Use WritePacket, which will avoid the
                // mmsghdr (by using writev) and re-buffer iovecs more aggressively
                // if necessary (by using e.writevMaxIovs instead of rawfile.MaxIovs).
                Error? err = WritePacket(pkts[(int)packets]);
                if (err is not null)
                {
                    written = packets;
                    return err;
                }
                packets++;
                continue;
            }

            nint baseAddr = Marshal.UnsafeAddrOfPinnedArrayElement(scratch, 0);
            nint iovBase = Marshal.UnsafeAddrOfPinnedArrayElement(iovs, 0);
            off = 0;
            for (int k = 0; k < nHdrs; k++)
            {
                iovs[k] = new Iovec { Base = baseAddr + off, Len = (ulong)lens[k] };
                hdrs[k] = default;
                hdrs[k].Msg.Iov = iovBase + k * (int)Gvx.Rawfile.Rawfile.SizeofIovec;
                hdrs[k].Msg.SetIovlen(1);
                off += lens[k];
            }
            int start = 0;
            while (start < nHdrs)
            {
                Errno errno = Gvx.Rawfile.Rawfile.NonBlockingSendMMsg(batchFD, hdrs.AsSpan(start, nHdrs - start), out long sent);
                if (errno != Errno.NOERRNO)
                {
                    written = packets;
                    return Tcpip.TranslateErrno(errno);
                }
                packets += sent;
                start += (int)sent;
            }
        }
        written = packets;
        return null;
    }

    /// <summary>Writes packets, batching consecutive packets for the same descriptor (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        List<PacketBuffer> batch = WriteScratch.Batch();
        FdInfo batchFDInfo = new(-1, false);
        long sentPackets = 0;
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            if (batch.Count == 0)
            {
                batchFDInfo = _fds[(int)(pkt.Hash % (uint)_fds.Length)];
            }
            FdInfo pktFDInfo = _fds[(int)(pkt.Hash % (uint)_fds.Length)];
            if (pktFDInfo == batchFDInfo)
            {
                batch.Add(pkt);
                continue;
            }
            Error? err = SendBatch(batchFDInfo, batch, out long sent);
            sentPackets += sent;
            if (err is not null)
            {
                batch.Clear();
                n = sentPackets;
                return err;
            }
            batch.Clear();
            batch.Add(pkt);
            batchFDInfo = pktFDInfo;
        }

        if (batch.Count != 0)
        {
            Error? err = SendBatch(batchFDInfo, batch, out long sent);
            batch.Clear();
            sentPackets += sent;
            if (err is not null)
            {
                n = sentPackets;
                return err;
            }
        }
        n = sentPackets;
        return null;
    }

    /// <summary>Writes a raw frame to the first descriptor (InjectOutbound).</summary>
    public Error? InjectOutbound(Address dest, View packet)
    {
        Errno errno = Gvx.Rawfile.Rawfile.NonBlockingWrite(_fds[0].Fd, packet.AsSlice());
        return errno != Errno.NOERRNO ? Tcpip.TranslateErrno(errno) : null;
    }

    // Reads and dispatches packets until the dispatcher stops or fails (dispatchLoop).
    private Error? DispatchLoop(ILinkDispatcher inboundDispatcher)
    {
        while (true)
        {
            Error? err = inboundDispatcher.Dispatch(out bool cont);
            if (err is not null || !cont)
            {
                _closed?.Invoke(err);
                inboundDispatcher.Release();
                return err;
            }
        }
    }

    /// <summary>The largest GSO packet (GSOMaxSize).</summary>
    public uint GSOMaxSize() => _gsoMaxSize;

    /// <summary>The supported GSO kind (SupportedGSO).</summary>
    public SupportedGSO SupportedGSO() => _gsoKind;

    /// <summary>Ether with a link header, None otherwise (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => _hdrSize > 0 ? Header.ARPHardwareType.ARPHardwareEther : Header.ARPHardwareType.ARPHardwareNone;

    /// <summary>Closes the stop descriptors of the dispatchers (Close).</summary>
    public void Close()
    {
        _mu.Lock();
        try
        {
            foreach (ILinkDispatcher d in _inboundDispatchers)
            {
                d.Close();
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Does nothing (SetOnCloseAction).</summary>
    public void SetOnCloseAction(Action? action)
    {
    }

    /// <summary>Go's %+v of the endpoint is not reproduced; the message names the type.</summary>
    public override string ToString() => "&{fdbased.endpoint}";

    internal INetworkDispatcher? DispatcherLocked()
    {
        _mu.RLock();
        INetworkDispatcher? d = _dispatcher;
        _mu.RUnlock();
        return d;
    }

    internal LinkAddress AddrLocked()
    {
        _mu.RLock();
        LinkAddress a = _addr;
        _mu.RUnlock();
        return a;
    }

    internal void InitWritev() => _writevMaxIovs = Gvx.Rawfile.Rawfile.MaxIovs;
}

/// <summary>Per-thread pinned memory for the write paths.</summary>
internal static class WriteScratch
{
    [ThreadStatic]
    private static byte[]? t_frames;

    [ThreadStatic]
    public static MMsgHdr[]? Hdrs;

    [ThreadStatic]
    public static Iovec[]? Iovs;

    [ThreadStatic]
    private static int[]? t_lens;

    [ThreadStatic]
    private static List<PacketBuffer>? t_batch;

    public static ref byte[] Frames
    {
        get
        {
            t_frames ??= GC.AllocateUninitializedArray<byte>(16 << 10, pinned: true);
            return ref t_frames!;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Ensure(ref byte[] scratch, int n)
    {
        if (scratch.Length < n)
        {
            Grow(ref scratch, n);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Grow(ref byte[] scratch, int n)
    {
        byte[] b = GC.AllocateUninitializedArray<byte>((int)Math.Min(int.MaxValue, System.Numerics.BitOperations.RoundUpToPowerOf2((uint)n)), pinned: true);
        scratch.CopyTo(b, 0);
        scratch = b;
    }

    public static void EnsureHeaders(int n)
    {
        if (Hdrs is null || Hdrs.Length < n)
        {
            int c = Math.Max(n, Endpoint.BatchSize);
            Hdrs = GC.AllocateArray<MMsgHdr>(c, pinned: true);
            Iovs = GC.AllocateArray<Iovec>(c, pinned: true);
        }
    }

    public static Span<int> Lens(int n)
    {
        if (t_lens is null || t_lens.Length < n)
        {
            t_lens = new int[Math.Max(n, Endpoint.BatchSize)];
        }
        return t_lens;
    }

    public static List<PacketBuffer> Batch() => t_batch ??= new List<PacketBuffer>(Endpoint.BatchSize);
}

/// <summary>An endpoint whose inbound packets are injected rather than read (fdbased.InjectableEndpoint).</summary>
public sealed class InjectableEndpoint : Endpoint, IInjectableLinkEndpoint
{
    private RWMutex _imu;
    private INetworkDispatcher? _idispatcher;

    private InjectableEndpoint()
    {
    }

    /// <summary>Saves the dispatcher for injected packets (Attach). No dispatch loop starts.</summary>
    public override void Attach(INetworkDispatcher? dispatcher)
    {
        _imu.Lock();
        _idispatcher = dispatcher;
        _imu.Unlock();
    }

    /// <summary>Delivers an inbound packet to the attached dispatcher (InjectInbound).</summary>
    public void InjectInbound(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        _imu.RLock();
        INetworkDispatcher? d = _idispatcher;
        _imu.RUnlock();
        d?.DeliverNetworkPacket(protocol, pkt);
    }

    /// <summary>Creates an injectable endpoint over fd (NewInjectable).</summary>
    public static InjectableEndpoint NewInjectable(int fd, uint mtu, LinkEndpointCapabilities capabilities)
    {
        FdbasedHost.SetNonblock(fd);
        bool isSocket = Fdbased.IsSocketFD(fd);
        var e = new InjectableEndpoint();
        e._fds = [new FdInfo(fd, isSocket)];
        e.SetMTU(mtu);
        e._caps = capabilities;
        e.InitWritev();
        return e;
    }
}
