// Port of pkg/tcpip/link/sharedmem/sharedmem_server.go, server_rx.go, and
// server_tx.go: the server side of a shared-memory link.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Link.Sharedmem.Queue;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using PipeRx = Gvx.Tcpip.Link.Sharedmem.Pipe.Rx;
using PipeTx = Gvx.Tcpip.Link.Sharedmem.Pipe.Tx;
using Q = Gvx.Tcpip.Link.Sharedmem.Queue.Queue;
using RWMutex = Gvx.Sync.RWMutex;

namespace Gvx.Tcpip.Link.Sharedmem;

/// <summary>Maps the four regions and dups the eventfd of a queue (the init of serverRx and serverTx).</summary>
internal sealed class ServerQueue
{
    public SharedRegion InPipe;
    public SharedRegion OutPipe;
    public SharedRegion Data;
    public SharedRegion SharedData;
    public Eventfd EventFD;

    public void Init(in QueueConfig c)
    {
        var maps = new List<SharedRegion>();
        try
        {
            InPipe = Sharedmem.GetBuffer(c.TxPipeFD);
            maps.Add(InPipe);
            OutPipe = Sharedmem.GetBuffer(c.RxPipeFD);
            maps.Add(OutPipe);
            Data = Sharedmem.GetBuffer(c.DataFD);
            maps.Add(Data);
            SharedData = Sharedmem.GetBuffer(c.SharedDataFD);
            maps.Add(SharedData);
            EventFD = c.EventFD.Dup();
        }
        catch
        {
            foreach (SharedRegion m in maps)
            {
                m.Unmap();
            }
            throw;
        }
    }

    public void Cleanup()
    {
        InPipe.Unmap();
        OutPipe.Unmap();
        Data.Unmap();
        SharedData.Unmap();
        EventFD.Close();
    }

    public void StoreState(uint v) => Interlocked.Exchange(ref HostMemory.Ref<uint>(Sharedmem.SharedDataPointer(SharedData)), v);

    public uint LoadState() => Volatile.Read(ref HostMemory.Ref<uint>(Sharedmem.SharedDataPointer(SharedData)));
}

/// <summary>The receive side of a server endpoint (sharedmem.serverRx).</summary>
internal sealed class ServerRx
{
    private const int CompletionNotificationSize = 8;

    public readonly ServerQueue Mem = new();
    private PipeRx _packetPipe;
    private PipeTx _completionPipe;

    public void Init(in QueueConfig c)
    {
        Mem.Init(c);
        _packetPipe.Init(Mem.InPipe.Addr, Mem.InPipe.Length);
        _completionPipe.Init(Mem.OutPipe.Addr, Mem.OutPipe.Length);
    }

    public void Cleanup() => Mem.Cleanup();

    public void EnableNotification() => Mem.StoreState(Q.EventFDEnabled);

    public void DisableNotification() => Mem.StoreState(Q.EventFDDisabled);

    // Copies the next packet out of the data region and completes it (receive).
    public View? Receive()
    {
        if (!_packetPipe.TryPull(out Span<byte> desc))
        {
            return null;
        }

        TxPacketInfo pktInfo = Q.DecodeTxPacketHeader(desc);
        View contents = View.New((int)pktInfo.Size);
        uint toCopy = pktInfo.Size;
        Span<byte> data = Mem.Data.Span;
        for (int i = 0; i < pktInfo.BufferCount; i++)
        {
            TxBuffer txBuf = Q.DecodeTxBufferHeader(desc, i);
            if (txBuf.Size <= toCopy)
            {
                contents.Write(data[checked((int)txBuf.Offset)..][..(int)txBuf.Size]);
                toCopy -= txBuf.Size;
                continue;
            }
            contents.Write(data[checked((int)txBuf.Offset)..][..(int)toCopy]);
            break;
        }

        // Flush the packet pipe, then complete the packet.
        _packetPipe.Flush();
        _completionPipe.TryPush(CompletionNotificationSize, out Span<byte> b);
        // Go encodes into a nil slice and panics when the completion pipe is full.
        if (b.Length < CompletionNotificationSize)
        {
            throw new IndexOutOfRangeException();
        }
        Q.EncodeTxCompletion(b, pktInfo.ID);
        _completionPipe.Flush();
        return contents;
    }

    public void WaitForPackets() => Mem.EventFD.Wait();
}

/// <summary>The transmit side of a server endpoint (sharedmem.serverTx).</summary>
internal sealed class ServerTx
{
    public readonly ServerQueue Mem = new();
    private PipeRx _fillPipe;
    private PipeTx _completionPipe;
    private readonly List<RxBuffer> _buffers = new(8);

    public void Init(in QueueConfig c)
    {
        Mem.Init(c);
        _fillPipe.Init(Mem.InPipe.Addr, Mem.InPipe.Length);
        _completionPipe.Init(Mem.OutPipe.Addr, Mem.OutPipe.Length);
    }

    public void Cleanup() => Mem.Cleanup();

    // Pulls posted buffers until they hold the packet; false when there are too few (acquireBuffers).
    private bool AcquireBuffers(long size)
    {
        _buffers.Clear();
        long wantBytes = size;
        while (wantBytes > 0)
        {
            if (!_fillPipe.TryPull(out Span<byte> b))
            {
                _fillPipe.Abort();
                return false;
            }
            RxBuffer rxBuffer = Q.DecodeRxBufferHeader(b);
            _buffers.Add(rxBuffer);
            wantBytes -= rxBuffer.Size;
        }
        return true;
    }

    // Copies the packet into the acquired buffers (fillPacket). As in Go, the buffer sizes
    // and the total stay the full buffer sizes: Go updates a copy of each descriptor.
    private uint FillPacket(Gvx.Buffer pktBuffer)
    {
        if (!AcquireBuffers(pktBuffer.Size))
        {
            pktBuffer.Release();
            _buffers.Clear();
            return 0;
        }
        uint totalCopied = 0;
        BufferReader br = pktBuffer.AsBufferReader();
        try
        {
            Span<byte> data = Mem.Data.Span;
            for (int i = 0; br.Len > 0 && i < _buffers.Count; i++)
            {
                RxBuffer buf = _buffers[i];
                br.Read(data[checked((int)buf.Offset)..][..(int)buf.Size]);
                totalCopied += _buffers[i].Size;
            }
        }
        finally
        {
            br.Close();
        }
        return totalCopied;
    }

    // Fills a posted buffer chain with pkt and completes it (transmit).
    public bool Transmit(PacketBuffer pkt)
    {
        uint totalCopied = FillPacket(pkt.ToBuffer());
        if (totalCopied == 0)
        {
            return false;
        }
        if (!_completionPipe.TryPush(Q.RxCompletionSize(_buffers.Count), out Span<byte> b))
        {
            return false;
        }
        Q.EncodeRxCompletion(b, totalCopied, 0);
        for (int i = 0; i < _buffers.Count; i++)
        {
            Q.EncodeRxCompletionBuffer(b, i, _buffers[i]);
        }
        _completionPipe.Flush();
        _fillPipe.Flush();
        return true;
    }

    public void Notify()
    {
        if (Mem.LoadState() != Q.EventFDDisabled)
        {
            Mem.EventFD.Notify();
        }
    }
}

/// <summary>The server side of a shared-memory link (sharedmem.serverEndpoint).</summary>
public sealed class ServerEndpoint : ILinkEndpoint
{
    private readonly ServerRx _rx = new();
    private int _stopRequested;
    private CountdownEvent? _completed;
    private int _peerFD;
    private LinkEndpointCapabilities _caps;
    private uint _hdrSize;
    private Action<Error?>? _onClosed;
    private RWMutex _mu;
    private readonly ServerTx _tx = new();
    private bool _workerStarted;
    private LinkAddress _addr;
    private uint _mtu;

    private ServerEndpoint()
    {
    }

    internal static ServerEndpoint Create(Options opts)
    {
        // As in Go, BufferSize goes unused, and VirtioNetHeaderRequired is never set, so the
        // virtio header branches of Go's server never run and are left out.
        var e = new ServerEndpoint
        {
            _mtu = opts.MTU,
            _addr = opts.LinkAddress,
            _peerFD = opts.PeerFD,
            _onClosed = opts.OnClosed,
        };
        e._tx.Init(opts.RX);
        try
        {
            e._rx.Init(opts.TX);
        }
        catch
        {
            e._tx.Cleanup();
            throw;
        }
        if (opts.RXChecksumOffload)
        {
            e._caps |= LinkEndpointCapabilities.CapabilityRXChecksumOffload;
        }
        if (opts.TXChecksumOffload)
        {
            e._caps |= LinkEndpointCapabilities.CapabilityTXChecksumOffload;
        }
        if (opts.LinkAddress.Length != 0)
        {
            e._hdrSize = H.EthernetMinimumSize;
            e._caps |= LinkEndpointCapabilities.CapabilityResolutionRequired;
        }
        return e;
    }

    /// <summary>Does nothing (SetOnCloseAction).</summary>
    public void SetOnCloseAction(Action? action)
    {
    }

    /// <summary>Requests a stop, or frees the mappings when no worker runs (Close).</summary>
    public void Close()
    {
        Volatile.Write(ref _stopRequested, 1);
        _rx.Mem.EventFD.Notify();
        _mu.Lock();
        try
        {
            if (!_workerStarted)
            {
                _tx.Cleanup();
                _rx.Cleanup();
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Waits for the worker threads (Wait).</summary>
    public void Wait() => _completed?.Wait();

    /// <summary>Starts the dispatch loop (Attach). Unlike the client, null does not close.</summary>
    public void Attach(INetworkDispatcher? dispatcher)
    {
        _mu.Lock();
        try
        {
            if (!_workerStarted && Volatile.Read(ref _stopRequested) == 0)
            {
                _workerStarted = true;
                _completed = new CountdownEvent(_peerFD >= 0 ? 2 : 1);
                if (_peerFD >= 0)
                {
                    new Thread(PeerWatch) { IsBackground = true, Name = "sharedmem-server-peer" }.Start();
                }
                new Thread(() => DispatchLoop(dispatcher!)) { IsBackground = true, Name = "sharedmem-server-dispatch" }.Start();
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void PeerWatch()
    {
        byte[] b = new byte[1];
        Errno errno = Gvx.Rawfile.Rawfile.BlockingRead(_peerFD, b, out _);
        _onClosed?.Invoke(errno == Errno.NOERRNO ? null : Tcpip.TranslateErrno(errno));
        _completed!.Signal();
    }

    /// <summary>Reports whether the worker started (IsAttached).</summary>
    public bool IsAttached()
    {
        _mu.Lock();
        try
        {
            return _workerStarted;
        }
        finally
        {
            _mu.Unlock();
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

    /// <summary>Pushes an ethernet header when the endpoint has a link address (AddHeader).</summary>
    public void AddHeader(PacketBuffer pkt)
    {
        _mu.RLock();
        try
        {
            if (_addr.Length == 0)
            {
                return;
            }
            new Header.Ethernet(pkt.LinkHeader().Push(H.EthernetMinimumSize)).Encode(new EthernetFields
            {
                SrcAddr = pkt.EgressRoute.LocalLinkAddress,
                DstAddr = pkt.EgressRoute.RemoteLinkAddress,
                Type = pkt.NetworkProtocolNumber,
            });
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Consumes the ethernet header when the endpoint has a link address (ParseHeader).</summary>
    public bool ParseHeader(PacketBuffer pkt)
    {
        _mu.RLock();
        try
        {
            return _addr.Length == 0 || pkt.LinkHeader().Consume(H.EthernetMinimumSize, out _);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private Error? WritePacketLocked(PacketBuffer pkt)
    {
        return _tx.Transmit(pkt) ? null : ErrWouldBlock.Instance;
    }

    /// <summary>Writes one packet and notifies the peer (WritePacket).</summary>
    public Error? WritePacket(PacketBuffer pkt)
    {
        _mu.Lock();
        try
        {
            if (WritePacketLocked(pkt) is { } err)
            {
                return err;
            }
            _tx.Notify();
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Writes packets and notifies the peer (WritePackets).</summary>
    public Error? WritePackets(PacketBufferList pkts, out long n)
    {
        n = 0;
        Error? err = null;
        _mu.Lock();
        try
        {
            foreach (PacketBuffer pkt in pkts.AsSlice())
            {
                if ((err = WritePacketLocked(pkt)) is not null)
                {
                    break;
                }
                n++;
            }
            if (err is not null && n == 0)
            {
                return err;
            }
            _tx.Notify();
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    // Receives and delivers packets until stopped (dispatchLoop). As in Go, the inner wait loop
    // does not check for a stop, so Close wakes the loop but it ends only after one more packet.
    private void DispatchLoop(INetworkDispatcher d)
    {
        while (Volatile.Read(ref _stopRequested) == 0)
        {
            View? b = _rx.Receive();
            if (b is null)
            {
                _rx.EnableNotification();
                // Now pull again to make sure we didn't receive any packets while notifications
                // were not enabled.
                while (true)
                {
                    b = _rx.Receive();
                    if (b is not null)
                    {
                        // We got a packet. Disable notifications as we are now going to process it.
                        _rx.DisableNotification();
                        break;
                    }
                    _rx.WaitForPackets();
                }
            }

            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithView(b) });
            NetworkProtocolNumber proto;
            _mu.RLock();
            int addrLen = _addr.Length;
            _mu.RUnlock();
            if (addrLen != 0)
            {
                if (!pkt.LinkHeader().Consume(H.EthernetMinimumSize, out _))
                {
                    pkt.DecRef();
                    continue;
                }
                proto = new Header.Ethernet(pkt.LinkHeader().Slice()).Type();
            }
            else if (!SharedmemDispatch.IPProto(pkt, out proto))
            {
                pkt.DecRef();
                continue;
            }

            // Send packet up the stack.
            d.DeliverNetworkPacket(proto, pkt);
            pkt.DecRef();
        }

        _mu.Lock();
        try
        {
            // Clean state.
            _tx.Cleanup();
            _rx.Cleanup();
        }
        finally
        {
            _mu.Unlock();
        }
        _completed!.Signal();
    }

    /// <summary>Ether with a link address, None otherwise (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => _hdrSize > 0 ? Header.ARPHardwareType.ARPHardwareEther : Header.ARPHardwareType.ARPHardwareNone;
}
