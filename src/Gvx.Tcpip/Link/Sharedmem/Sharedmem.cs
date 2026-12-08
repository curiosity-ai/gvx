// Port of pkg/tcpip/link/sharedmem/sharedmem.go, sharedmem_unsafe.go,
// queuepair.go, rx.go, and tx.go: the client side of a shared-memory link.
//
// Go keeps the mapped regions as byte slices. The port keeps each mapping
// as an address and length (SharedRegion) and views it through spans.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Link.Sharedmem.Queue;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using QueueRx = Gvx.Tcpip.Link.Sharedmem.Queue.Rx;
using QueueTx = Gvx.Tcpip.Link.Sharedmem.Queue.Tx;
using RWMutex = Gvx.Sync.RWMutex;

namespace Gvx.Tcpip.Link.Sharedmem;

/// <summary>The descriptors of one shared-memory queue (sharedmem.QueueConfig).</summary>
public struct QueueConfig
{
    /// <summary>The data region shared between the peers.</summary>
    public int DataFD;

    /// <summary>The eventfd that signals the peer.</summary>
    public Eventfd EventFD;

    /// <summary>The pipe that carries descriptors to the peer.</summary>
    public int TxPipeFD;

    /// <summary>The pipe that carries descriptors from the peer.</summary>
    public int RxPipeFD;

    /// <summary>The region whose first word holds the eventfd state.</summary>
    public int SharedDataFD;

    /// <summary>The descriptors in the order QueueConfigFromFDs takes them (FDs).</summary>
    public readonly int[] FDs() => [DataFD, EventFD.FD, TxPipeFD, RxPipeFD, SharedDataFD];
}

/// <summary>Endpoint options (sharedmem.Options).</summary>
public sealed class Options
{
    /// <summary>The MTU.</summary>
    public uint MTU;

    /// <summary>The size of each buffer in the data regions.</summary>
    public uint BufferSize;

    /// <summary>The link address; empty means no ethernet header.</summary>
    public LinkAddress LinkAddress;

    /// <summary>The transmit queue.</summary>
    public QueueConfig TX;

    /// <summary>The receive queue.</summary>
    public QueueConfig RX;

    /// <summary>A descriptor that becomes readable when the peer goes away, or -1.</summary>
    public int PeerFD;

    /// <summary>Called when the peer descriptor reports the peer gone.</summary>
    public Action<Error?>? OnClosed;

    /// <summary>The peer computes transmit checksums.</summary>
    public bool TXChecksumOffload;

    /// <summary>The peer validates receive checksums.</summary>
    public bool RXChecksumOffload;

    /// <summary>Packets carry a virtio net header.</summary>
    public bool VirtioNetHeaderRequired;

    /// <summary>The largest GSO packet.</summary>
    public uint GSOMaxSize;
}

/// <summary>A mapping of a whole shared file (the byte slices of getBuffer).</summary>
internal readonly record struct SharedRegion(nint Addr, int Length)
{
    public Span<byte> Span => Addr == 0 ? default : HostMemory.Span(Addr, Length);

    public void Unmap()
    {
        if (Addr != 0)
        {
            Posix.Munmap(Addr, (ulong)Length);
        }
    }
}

/// <summary>Package-level functions and constants of pkg/tcpip/link/sharedmem.</summary>
public static class Sharedmem
{
    /// <summary>The size of the data region of a queue (DefaultQueueDataSize).</summary>
    public const long DefaultQueueDataSize = 1 << 20;

    /// <summary>The size of each pipe of a queue (DefaultQueuePipeSize).</summary>
    public const long DefaultQueuePipeSize = 64 << 10;

    /// <summary>The size of the shared data region (DefaultSharedDataSize).</summary>
    public const long DefaultSharedDataSize = 4 << 10;

    /// <summary>The default buffer size (DefaultBufferSize).</summary>
    public const uint DefaultBufferSize = 2048;

    /// <summary>The default directory for the shared files (DefaultTmpDir).</summary>
    public const string DefaultTmpDir = "/dev/shm";

    /// <summary>Builds a QueueConfig from five descriptors (QueueConfigFromFDs).</summary>
    public static QueueConfig QueueConfigFromFDs(ReadOnlySpan<int> fds)
    {
        if (fds.Length != 5)
        {
            throw new ArgumentException($"insufficient number of fds: len(fds): {fds.Length}, want: 5");
        }
        return new QueueConfig
        {
            DataFD = fds[0],
            EventFD = Eventfd.Wrap(fds[1]),
            TxPipeFD = fds[2],
            RxPipeFD = fds[3],
            SharedDataFD = fds[4],
        };
    }

    /// <summary>Creates a client endpoint (New). Throws IOException with Go's message on failure.</summary>
    public static ILinkEndpoint New(Options opts) => Endpoint.Create(opts);

    /// <summary>Creates a server endpoint (NewServerEndpoint).</summary>
    public static ILinkEndpoint NewServerEndpoint(Options opts) => ServerEndpoint.Create(opts);

    // Maps the whole file fd (getBuffer).
    internal static SharedRegion GetBuffer(int fd)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(fd, "\0"u8, st, 0x1000 /* AT_EMPTY_PATH */);
        if (r < 0)
        {
            throw new IOException(HostErrno.FromResult(r).HostMessage());
        }
        // st_size is at offset 48 on both linux/amd64 and linux/arm64.
        long size = BinaryPrimitives.ReadInt64LittleEndian(st[48..]);
        if (size > int.MaxValue)
        {
            // Go fails with EDOM only past MaxInt; a span cannot exceed 2 GiB.
            throw new IOException(Errno.EDOM.HostMessage());
        }
        Errno err = Gvx.Memutil.Memutil.MapFile(0, (ulong)size, 0x3 /* PROT_READ|PROT_WRITE */, 0x1 /* MAP_SHARED */, (ulong)fd, 0, out ulong addr);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"failed to map memory for buffer fd: {fd}, error: {err.HostMessage()}");
        }
        return new SharedRegion((nint)addr, (int)size);
    }

    // The 4-byte eventfd state at the start of the shared data region (sharedDataPointer).
    internal static nint SharedDataPointer(SharedRegion sharedData)
    {
        if (sharedData.Length < 4)
        {
            throw new IndexOutOfRangeException();
        }
        return sharedData.Addr;
    }
}

/// <summary>A pair of queues for a client and a server (sharedmem.QueuePair).</summary>
public sealed class QueuePair
{
    private readonly QueueConfig _txCfg;
    private readonly QueueConfig _rxCfg;

    private QueuePair(QueueConfig tx, QueueConfig rx)
    {
        _txCfg = tx;
        _rxCfg = rx;
    }

    /// <summary>Creates the files of both queues in sharedMemPath, or /dev/shm (NewQueuePair).</summary>
    public static QueuePair NewQueuePair(string sharedMemPath = "")
    {
        QueueConfig tx;
        try
        {
            tx = CreateQueueFDs(sharedMemPath);
        }
        catch (IOException e)
        {
            throw new IOException($"failed to create tx queue: {e.Message}");
        }
        try
        {
            return new QueuePair(tx, CreateQueueFDs(sharedMemPath));
        }
        catch (IOException e)
        {
            CloseFDs(tx);
            throw new IOException($"failed to create rx queue: {e.Message}");
        }
    }

    /// <summary>Closes every descriptor of both queues (Close).</summary>
    public void Close()
    {
        CloseFDs(_txCfg);
        CloseFDs(_rxCfg);
    }

    /// <summary>The transmit queue of the client (TXQueueConfig).</summary>
    public QueueConfig TXQueueConfig() => _txCfg;

    /// <summary>The receive queue of the client (RXQueueConfig).</summary>
    public QueueConfig RXQueueConfig() => _rxCfg;

    private static QueueConfig CreateQueueFDs(string sharedMemPath)
    {
        var c = new QueueConfig { DataFD = -1, EventFD = Eventfd.Wrap(-1), TxPipeFD = -1, RxPipeFD = -1, SharedDataFD = -1 };
        bool success = false;
        try
        {
            Errno err = Eventfd.Create(out Eventfd ev);
            if (err != Errno.NOERRNO)
            {
                throw new IOException($"eventfd failed: {err.HostMessage()}");
            }
            c.EventFD = ev;
            c.DataFD = Wrap("dataFD", () => CreateFile(sharedMemPath, Sharedmem.DefaultQueueDataSize, false));
            c.TxPipeFD = Wrap("txPipeFD", () => CreateFile(sharedMemPath, Sharedmem.DefaultQueuePipeSize, true));
            c.RxPipeFD = Wrap("rxPipeFD", () => CreateFile(sharedMemPath, Sharedmem.DefaultQueuePipeSize, true));
            c.SharedDataFD = Wrap("sharedDataFD", () => CreateFile(sharedMemPath, Sharedmem.DefaultSharedDataSize, false));
            success = true;
            return c;
        }
        finally
        {
            if (!success)
            {
                CloseFDs(c);
            }
        }
    }

    private static int Wrap(string what, Func<int> f)
    {
        try
        {
            return f();
        }
        catch (IOException e)
        {
            throw new IOException($"failed to create {what}: {e.Message}");
        }
    }

    // Creates an unlinked file of the given size; pipes start with a free slot (createFile).
    private static int CreateFile(string sharedMemPath, long size, bool initQueue)
    {
        string tmpDir = sharedMemPath != "" ? sharedMemPath : Sharedmem.DefaultTmpDir;
        string path = Path.Combine(tmpDir, "sharedmem_test" + Random.Shared.NextInt64().ToString(System.Globalization.CultureInfo.InvariantCulture));
        byte[] p = System.Text.Encoding.UTF8.GetBytes(path + "\0");
        int fd = Posix.Open(p, 0x2 | 0x40 | 0x80 | 0x80000 /* O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC */, 0x180);
        if (fd < 0)
        {
            throw new IOException($"TempFile failed: {HostErrno.FromResult(fd).HostMessage()}");
        }
        try
        {
            File.Delete(path);
            if (initQueue)
            {
                ReadOnlySpan<byte> hdr = [0, 0, 0, 0, 0, 0, 0, 0x80];
                if (Posix.Pwrite(fd, hdr, 0) < 0)
                {
                    throw new IOException("WriteAt failed");
                }
            }
            int dup = Posix.Dup(fd);
            if (dup < 0)
            {
                throw new IOException($"unix.Dup({fd}) failed: {HostErrno.FromResult(dup).HostMessage()}");
            }
            int r = Posix.Ftruncate(dup, size);
            if (r < 0)
            {
                Posix.Close(dup);
                throw new IOException($"ftruncate({dup}, {size}) failed: {HostErrno.FromResult(r).HostMessage()}");
            }
            return dup;
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    internal static void CloseFDs(QueueConfig c)
    {
        Posix.Close(c.DataFD);
        c.EventFD.Close();
        Posix.Close(c.TxPipeFD);
        Posix.Close(c.RxPipeFD);
        Posix.Close(c.SharedDataFD);
    }
}

/// <summary>A free list of transmit ids (sharedmem.idManager).</summary>
internal sealed class IdManager
{
    private const ulong NilID = ulong.MaxValue;

    private readonly List<(TxBuffer? Buf, ulong NextFree)> _ids = [];
    private ulong _freeList = NilID;

    public ulong Add(TxBuffer b)
    {
        ulong i = _freeList;
        if (i != NilID)
        {
            ulong next = _ids[(int)i].NextFree;
            _ids[(int)i] = (b, 0);
            _freeList = next;
            return i;
        }
        _ids.Add((b, 0));
        return (ulong)(_ids.Count - 1);
    }

    public TxBuffer? Remove(ulong i)
    {
        if (i >= (ulong)_ids.Count)
        {
            return null;
        }
        TxBuffer? b = _ids[(int)i].Buf;
        if (b is null)
        {
            return null;
        }
        _ids[(int)i] = (null, _freeList);
        _freeList = i;
        return b;
    }
}

/// <summary>A free list of transmit buffers in the data region (sharedmem.bufferManager).</summary>
internal sealed class BufferManager
{
    private TxBuffer? _freeList;
    private ulong _curOffset;
    private ulong _limit;

    public uint EntrySize { get; private set; }

    public void Init(long initialOffset, long size, long entrySize)
    {
        _freeList = null;
        _curOffset = (ulong)initialOffset;
        _limit = (ulong)(initialOffset + size / entrySize * entrySize);
        EntrySize = (uint)entrySize;
    }

    public TxBuffer? Alloc()
    {
        if (_freeList is not null)
        {
            TxBuffer d = _freeList;
            _freeList = d.Next;
            d.Next = null;
            return d;
        }
        if (_curOffset < _limit)
        {
            var d = new TxBuffer { Offset = _curOffset, Size = EntrySize };
            _curOffset += EntrySize;
            return d;
        }
        return null;
    }

    public void Free(TxBuffer d)
    {
        TxBuffer last = d;
        while (last.Next is not null)
        {
            last = last.Next;
        }
        last.Next = _freeList;
        _freeList = d;
    }
}

/// <summary>The transmit side of a client endpoint (sharedmem.tx).</summary>
internal sealed class TxSide
{
    public SharedRegion Data;
    public QueueTx Q;
    public readonly IdManager Ids = new();
    public readonly BufferManager Bufs = new();
    public Eventfd EventFD;
    public SharedRegion SharedData;
    private SharedRegion _txPipe;
    private SharedRegion _rxPipe;

    public void Init(uint bufferSize, in QueueConfig c)
    {
        _txPipe = Sharedmem.GetBuffer(c.TxPipeFD);
        try
        {
            _rxPipe = Sharedmem.GetBuffer(c.RxPipeFD);
        }
        catch
        {
            _txPipe.Unmap();
            throw;
        }
        try
        {
            Data = Sharedmem.GetBuffer(c.DataFD);
        }
        catch
        {
            _txPipe.Unmap();
            _rxPipe.Unmap();
            throw;
        }
        try
        {
            SharedData = Sharedmem.GetBuffer(c.SharedDataFD);
        }
        catch
        {
            // Go unmaps and goes on with a nil region, then panics on it.
            _txPipe.Unmap();
            _rxPipe.Unmap();
            Data.Unmap();
            throw new IndexOutOfRangeException("index out of range [3] with length 0");
        }
        Q.Init(_txPipe.Addr, _txPipe.Length, _rxPipe.Addr, _rxPipe.Length, Sharedmem.SharedDataPointer(SharedData));
        Bufs.Init(0, Data.Length, bufferSize);
        EventFD = c.EventFD;
    }

    public void Cleanup()
    {
        _txPipe.Unmap();
        _rxPipe.Unmap();
        Data.Unmap();
    }

    // Copies a packet into free buffers and queues it (transmit).
    public bool Transmit(Gvx.Buffer transmitBuf)
    {
        // Reclaim buffers that have been completed.
        while (Q.CompletedPacket(out ulong id))
        {
            if (Ids.Remove(id) is { } done)
            {
                Bufs.Free(done);
            }
        }

        uint bSize = Bufs.EntrySize;
        uint total = (uint)transmitBuf.Size;
        uint bufCount = (total + bSize - 1) / bSize;

        // Allocate enough buffers to hold all the data.
        TxBuffer? buf = null;
        for (uint i = bufCount; i != 0; i--)
        {
            TxBuffer? b = Bufs.Alloc();
            if (b is null)
            {
                if (buf is not null)
                {
                    Bufs.Free(buf);
                }
                return false;
            }
            b.Next = buf;
            buf = b;
        }

        // Copy data into allocated buffers.
        TxBuffer? nBuf = buf;
        Span<byte> data = Data.Span;
        Span<byte> dBuf = default;
        foreach (View v in transmitBuf.AsViewList())
        {
            ReadOnlySpan<byte> s = v.AsSlice();
            while (s.Length > 0)
            {
                if (dBuf.Length == 0)
                {
                    dBuf = data[checked((int)nBuf!.Offset)..][..(int)nBuf.Size];
                    nBuf = nBuf.Next;
                }
                int n = Math.Min(dBuf.Length, s.Length);
                s[..n].CopyTo(dBuf);
                s = s[n..];
                dBuf = dBuf[n..];
            }
        }

        // Get an id for this packet and send it out.
        ulong pid = Ids.Add(buf!);
        if (!Q.Enqueue(pid, total, bufCount, buf))
        {
            Ids.Remove(pid);
            Bufs.Free(buf!);
            return false;
        }
        return true;
    }

    public void Notify()
    {
        if (Q.NotificationsEnabled())
        {
            EventFD.Notify();
        }
    }
}

/// <summary>The receive side of a client endpoint (sharedmem.rx).</summary>
internal sealed class RxSide
{
    public SharedRegion Data;
    public SharedRegion SharedData;
    public QueueRx Q;
    public Eventfd EventFD;
    private SharedRegion _txPipe;
    private SharedRegion _rxPipe;

    public void Init(uint mtu, in QueueConfig c)
    {
        var maps = new List<SharedRegion>();
        try
        {
            _txPipe = Sharedmem.GetBuffer(c.TxPipeFD);
            maps.Add(_txPipe);
            _rxPipe = Sharedmem.GetBuffer(c.RxPipeFD);
            maps.Add(_rxPipe);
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
        Q.Init(_txPipe.Addr, _txPipe.Length, _rxPipe.Addr, _rxPipe.Length, Sharedmem.SharedDataPointer(SharedData));
    }

    public void Cleanup()
    {
        _txPipe.Unmap();
        _rxPipe.Unmap();
        Data.Unmap();
        SharedData.Unmap();
    }

    public void Notify() => EventFD.Notify();

    // Posts b and waits for a filled packet (postAndReceive). Returns 0 with out cleared when stopped.
    public uint PostAndReceive(List<RxBuffer> b, ref int stopRequested)
    {
        if (b.Count != 0 && !Q.PostBuffers(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(b)))
        {
            Q.EnableNotification();
            while (!Q.PostBuffers(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(b)))
            {
                EventFD.Wait();
                if (Volatile.Read(ref stopRequested) != 0)
                {
                    Q.DisableNotification();
                    b.Clear();
                    return 0;
                }
            }
            Q.DisableNotification();
        }

        b.Clear();
        uint n = Q.Dequeue(b);
        if (b.Count != 0)
        {
            return n;
        }

        Q.EnableNotification();
        while (true)
        {
            n = Q.Dequeue(b);
            if (b.Count != 0)
            {
                break;
            }
            EventFD.Wait();
            if (Volatile.Read(ref stopRequested) != 0)
            {
                Q.DisableNotification();
                b.Clear();
                return 0;
            }
        }
        Q.DisableNotification();
        return n;
    }
}

/// <summary>The client side of a shared-memory link (sharedmem.endpoint).</summary>
public sealed class Endpoint : ILinkEndpoint, IGSOEndpoint
{
    private uint _bufferSize;
    private int _peerFD;
    private LinkEndpointCapabilities _caps;
    private uint _hdrSize;
    private uint _gsoMaxSize;
    private bool _virtioNetHeaderRequired;
    private readonly RxSide _rx = new();
    private int _stopRequested;
    private CountdownEvent? _completed;
    private Action<Error?>? _onClosed;
    private RWMutex _mu;
    private readonly TxSide _tx = new();
    private bool _workerStarted;
    private LinkAddress _addr;
    private uint _mtu;

    private Endpoint()
    {
    }

    internal static Endpoint Create(Options opts)
    {
        var e = new Endpoint
        {
            _mtu = opts.MTU,
            _bufferSize = opts.BufferSize,
            _addr = opts.LinkAddress,
            _peerFD = opts.PeerFD,
            _onClosed = opts.OnClosed,
            _virtioNetHeaderRequired = opts.VirtioNetHeaderRequired,
            _gsoMaxSize = opts.GSOMaxSize,
        };
        e._tx.Init(opts.BufferSize, opts.TX);
        try
        {
            e._rx.Init(opts.BufferSize, opts.RX);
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
        if (opts.VirtioNetHeaderRequired)
        {
            e._hdrSize += H.VirtioNetHeaderSize;
        }
        return e;
    }

    /// <summary>Does nothing (SetOnCloseAction).</summary>
    public void SetOnCloseAction(Action? action)
    {
    }

    /// <summary>Stops the dispatch loop, or frees the mappings when none runs (Close).</summary>
    public void Close()
    {
        // Tell dispatch goroutine to stop, then write to the eventfd so that it wakes up.
        if (Interlocked.Exchange(ref _stopRequested, 1) == 1)
        {
            return;
        }
        _rx.EventFD.Notify();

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

    /// <summary>Waits for the worker threads to end, then closes the receive eventfd (Wait).</summary>
    public void Wait()
    {
        _completed?.Wait();
        _rx.EventFD.Close();
    }

    /// <summary>Starts the dispatch loop; a null dispatcher closes the endpoint (Attach).</summary>
    public void Attach(INetworkDispatcher? dispatcher)
    {
        if (dispatcher is null)
        {
            Close();
            return;
        }
        _mu.Lock();
        try
        {
            if (!_workerStarted && Volatile.Read(ref _stopRequested) == 0)
            {
                _workerStarted = true;
                _completed = new CountdownEvent(_peerFD >= 0 ? 2 : 1);
                if (_peerFD >= 0)
                {
                    new Thread(PeerWatch) { IsBackground = true, Name = "sharedmem-peer" }.Start();
                }
                new Thread(() => DispatchLoop(dispatcher)) { IsBackground = true, Name = "sharedmem-dispatch" }.Start();
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void PeerWatch()
    {
        try
        {
            byte[] b = new byte[1];
            Errno errno = Gvx.Rawfile.Rawfile.BlockingRead(_peerFD, b, out _);
            _onClosed?.Invoke(errno == Errno.NOERRNO ? null : Tcpip.TranslateErrno(errno));
        }
        finally
        {
            _completed!.Signal();
        }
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

    /// <summary>Pushes a zero virtio net header (AddVirtioNetHeader).</summary>
    public static void AddVirtioNetHeader(PacketBuffer pkt) =>
        new VirtioNetHeader(pkt.VirtioNetHeader().Push(H.VirtioNetHeaderSize)).Encode(default);

    private Error? WritePacketLocked(PacketBuffer pkt)
    {
        if (_virtioNetHeaderRequired)
        {
            AddVirtioNetHeader(pkt);
        }
        Gvx.Buffer b = pkt.ToBuffer();
        try
        {
            return _tx.Transmit(b) ? null : ErrWouldBlock.Instance;
        }
        finally
        {
            b.Release();
        }
    }

    /// <summary>Queues packets for the peer and notifies it (WritePackets).</summary>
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

    // Posts receive buffers and delivers packets until stopped (dispatchLoop).
    private void DispatchLoop(INetworkDispatcher d)
    {
        // Post initial set of buffers.
        ulong limit = _rx.Q.PostedBuffersLimit();
        ulong l = (ulong)_rx.Data.Length / _bufferSize;
        if (limit > l)
        {
            limit = l;
        }
        var one = new RxBuffer[1];
        for (ulong i = 0; i < limit; i++)
        {
            one[0] = new RxBuffer { Offset = i * _bufferSize, Size = _bufferSize, ID = i };
            if (!_rx.Q.PostBuffers(one))
            {
                WarnPost(i);
            }
        }

        // Read in a loop until a stop is requested.
        var rxb = new List<RxBuffer>();
        while (Volatile.Read(ref _stopRequested) == 0)
        {
            uint n = _rx.PostAndReceive(rxb, ref _stopRequested);

            // Copy data from the shared area to its own buffer, then prepare to repost the buffer.
            View v = View.New((int)n);
            v.Grow((int)n);
            Span<byte> data = _rx.Data.Span;
            Span<byte> dst = v.AsSlice();
            uint offset = 0;
            for (int i = 0; i < rxb.Count; i++)
            {
                RxBuffer b = rxb[i];
                ReadOnlySpan<byte> src = data[checked((int)b.Offset)..][..(int)b.Size];
                // View.WriteAt: copies what fits at offset.
                if (offset < (uint)dst.Length)
                {
                    int c = Math.Min(src.Length, dst.Length - (int)offset);
                    src[..c].CopyTo(dst[(int)offset..]);
                }
                offset += b.Size;
                b.Size = _bufferSize;
                rxb[i] = b;
            }

            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithView(v) });

            if (_virtioNetHeaderRequired && !pkt.VirtioNetHeader().Consume(H.VirtioNetHeaderSize, out _))
            {
                pkt.DecRef();
                continue;
            }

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

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void WarnPost(ulong i) => Log.Warningf($"Unable to post {i}-th buffer");

    /// <summary>Always Ether (ARPHardwareType).</summary>
    public ARPHardwareType ARPHardwareType() => Header.ARPHardwareType.ARPHardwareEther;

    /// <summary>The largest GSO packet (GSOMaxSize).</summary>
    public uint GSOMaxSize() => _gsoMaxSize;

    /// <summary>Always gVisor GSO (SupportedGSO).</summary>
    public SupportedGSO SupportedGSO() => Stack.SupportedGSO.GVisorGSOSupported;
}

/// <summary>Helpers of the dispatch loops.</summary>
internal static class SharedmemDispatch
{
    // Takes the protocol from the IP version of a packet without a link header.
    public static bool IPProto(PacketBuffer pkt, out NetworkProtocolNumber proto)
    {
        proto = 0;
        if (!pkt.Data().PullUp(1, out Span<byte> h))
        {
            return false;
        }
        switch (H.IPVersion(h))
        {
            case H.IPv4Version:
                proto = H.IPv4ProtocolNumber;
                return true;
            case H.IPv6Version:
                proto = H.IPv6ProtocolNumber;
                return true;
            default:
                return false;
        }
    }
}
