// Port of pkg/flipcall: flipcall.go, flipcall_unsafe.go, ctrl_futex.go,
// futex_linux.go (futex_darwin.go and futex_windows.go on other hosts),
// io.go, and packet_window.go.
//
// An Endpoint shares one packet window (a memory-mapped file range) with its
// peer. The first 16 bytes hold the connection state word and the datagram
// length; the rest carries data. Control passes back and forth by flipping
// the state word and waking the peer with FUTEX_WAKE.

using System.Numerics;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Gvx.Errors;
using Gvx.Memutil;
using Gvx.Interop;

namespace Gvx.Flipcall;

/// <summary>Which side of a connection an endpoint is (Go: flipcall.EndpointSide).</summary>
public enum EndpointSide
{
    ClientSide = 0,
    ServerSide = 1,
}

/// <summary>The peer or the local side shut the connection down (Go: flipcall.ShutdownError).</summary>
public sealed class ShutdownError : GoError
{
    public static readonly ShutdownError Instance = new();

    private ShutdownError() : base("flipcall connection shutdown")
    {
    }
}

/// <summary>A range of a file that holds one packet window (Go: PacketWindowDescriptor).</summary>
public readonly record struct PacketWindowDescriptor(int FD, long Offset, long Length);

/// <summary>Package-level flipcall constants and helpers.</summary>
public static class Flipcall
{
    /// <summary>The size of the packet header: state word, datagram length, padding.</summary>
    public const int PacketHeaderBytes = 16;

    internal static readonly int PageSize = Posix.Getpagesize();

    /// <summary>The packet window length needed for dataCap bytes of data.</summary>
    public static long PacketWindowLengthForDataCap(uint dataCap) => RoundUpToPage((long)dataCap + PacketHeaderBytes);

    internal static long RoundUpToPage(long x) => (x + PageSize - 1) & ~(long)(PageSize - 1);

    static Flipcall()
    {
        if (BitOperations.PopCount((uint)PageSize) != 1)
        {
            throw new InvalidOperationException($"system page size ({PageSize}) is not a power of 2");
        }
    }
}

/// <summary>One side of a flipcall connection (Go: flipcall.Endpoint).</summary>
public sealed class Endpoint
{
    // Connection states, stored in the first word of the packet window.
    internal const uint CsClientActive = 0;
    internal const uint CsServerActive = 1;
    internal const uint CsShutdown = 2;

    // ctrl.state bits.
    private const int EpsBlocked = 1;
    private const int EpsShutdown = 2;

    private nint _packet;
    private uint _dataCap;
    private uint _activeState;
    private uint _inactiveState;
    private int _shutdown;
    private int _ctrlState;

    /// <summary>Maps the packet window and prepares the endpoint (Go: Endpoint.Init).</summary>
    public GoError? Init(EndpointSide side, PacketWindowDescriptor pwd)
    {
        switch (side)
        {
            case EndpointSide.ClientSide:
                _activeState = CsClientActive;
                _inactiveState = CsServerActive;
                break;
            case EndpointSide.ServerSide:
                _activeState = CsServerActive;
                _inactiveState = CsClientActive;
                break;
            default:
                return new GoError($"invalid EndpointSide: {(long)side}");
        }
        if (pwd.Length < Flipcall.PageSize)
        {
            return new GoError($"packet window size ({pwd.Length}) less than minimum ({Flipcall.PageSize})");
        }
        if (pwd.Length > uint.MaxValue)
        {
            return new GoError($"packet window size ({pwd.Length}) exceeds maximum ({uint.MaxValue})");
        }
        // PROT_READ|PROT_WRITE, MAP_SHARED.
        var e = Gvx.Memutil.Memutil.MapFile(0, (ulong)pwd.Length, 3, 1, (ulong)pwd.FD, (ulong)pwd.Offset, out ulong m);
        if (e != Errno.NOERRNO)
        {
            return new GoError($"failed to mmap packet window: {e.Message()}");
        }
        _packet = (nint)m;
        _dataCap = (uint)pwd.Length - Flipcall.PacketHeaderBytes;
        return null;
    }

    /// <summary>Go: flipcall.NewEndpoint.</summary>
    public static GoError? NewEndpoint(EndpointSide side, PacketWindowDescriptor pwd, out Endpoint? ep)
    {
        var e = new Endpoint();
        var err = e.Init(side, pwd);
        ep = err is null ? e : null;
        return err;
    }

    /// <summary>Unmaps the packet window. The endpoint must not be in use.</summary>
    public void Destroy()
    {
        if (_packet != 0)
        {
            Posix.Munmap(_packet, (ulong)_dataCap + Flipcall.PacketHeaderBytes);
            _packet = 0;
        }
    }

    /// <summary>Makes current and future operations on both sides fail with ShutdownError.</summary>
    public void Shutdown()
    {
        if (Interlocked.Exchange(ref _shutdown, 1) != 0)
        {
            return;
        }
        CtrlShutdown();
    }

    private bool IsShutdownLocally => Volatile.Read(ref _shutdown) != 0;

    /// <summary>The datagram capacity in bytes.</summary>
    public uint DataCap => _dataCap;

    /// <summary>The datagram area of the packet window.</summary>
    public Span<byte> Data => HostMemory.Span(_packet + Flipcall.PacketHeaderBytes, (int)_dataCap);

    /// <summary>The address of the datagram area (Go: DataAddr).</summary>
    public nint DataAddr => _packet + Flipcall.PacketHeaderBytes;

    private ref uint ConnState => ref HostMemory.Ref<uint>(_packet);

    private ref uint DataLen => ref HostMemory.Ref<uint>(_packet + 4);

    /// <summary>Blocks until the peer server endpoint calls RecvFirst (client side).</summary>
    public GoError? Connect() => CtrlConnect();

    /// <summary>Blocks for the first datagram from the client (server side); returns its length.</summary>
    public GoError? RecvFirst(out uint dataLen)
    {
        dataLen = 0;
        if (CtrlWaitFirst() is { } err)
        {
            return err;
        }
        return CheckedRecvLen(out dataLen);
    }

    /// <summary>Sends dataLen bytes and blocks for the peer's reply; returns the reply length.</summary>
    public GoError? SendRecv(uint dataLen, out uint recvLen) => SendRecvImpl(dataLen, out recvLen);

    /// <summary>Same as SendRecv; Go may keep its P while waiting, which has no .NET analogue.</summary>
    public GoError? SendRecvFast(uint dataLen, out uint recvLen) => SendRecvImpl(dataLen, out recvLen);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private GoError? SendRecvImpl(uint dataLen, out uint recvLen)
    {
        recvLen = 0;
        if (dataLen > _dataCap)
        {
            ThrowTooLong(dataLen);
        }
        DataLen = dataLen;
        if (CtrlRoundTrip() is { } err)
        {
            return err;
        }
        return CheckedRecvLen(out recvLen);
    }

    private GoError? CheckedRecvLen(out uint len)
    {
        len = Volatile.Read(ref DataLen);
        if (len > _dataCap)
        {
            uint bad = len;
            len = 0;
            return new GoError($"received packet with invalid datagram length {bad} (maximum {_dataCap})");
        }
        return null;
    }

    /// <summary>Sends a final datagram without waiting for a reply.</summary>
    public GoError? SendLast(uint dataLen)
    {
        if (dataLen > _dataCap)
        {
            ThrowTooLong(dataLen);
        }
        DataLen = dataLen;
        return CtrlWakeLast();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowTooLong(uint dataLen) =>
        throw new InvalidOperationException($"attempting to send packet with datagram length {dataLen} (maximum {_dataCap})");

    // The JSON handshake: Go's json.Encoder writes "{}\n" for struct{}{}.
    private static ReadOnlySpan<byte> Handshake => "{}\n"u8;

    private GoError? CtrlConnect()
    {
        if (EnterFutexWait() is { } err)
        {
            return err;
        }
        try
        {
            Handshake.CopyTo(Data);
            Volatile.Write(ref DataLen, (uint)Handshake.Length);
            if (FutexSetPeerActive() is { } e1)
            {
                return e1;
            }
            if (FutexWakePeer() is { } e2)
            {
                return e2;
            }
            if (FutexWaitUntilActive() is { } e3)
            {
                return e3;
            }
            uint respLen = Volatile.Read(ref DataLen);
            if (respLen > _dataCap)
            {
                return new GoError($"invalid connection response length {respLen} (maximum {_dataCap})");
            }
            if (!IsJsonObject(Data[..(int)respLen], out string? jerr))
            {
                return new GoError($"error reading connection response: {jerr}");
            }
            return null;
        }
        finally
        {
            ExitFutexWait();
        }
    }

    private GoError? CtrlWaitFirst()
    {
        if (EnterFutexWait() is { } err)
        {
            return err;
        }
        try
        {
            if (FutexWaitUntilActive() is { } e0)
            {
                return e0;
            }
            uint reqLen = Volatile.Read(ref DataLen);
            if (reqLen > _dataCap)
            {
                return new GoError($"invalid connection request length {reqLen} (maximum {_dataCap})");
            }
            if (!IsJsonObject(Data[..(int)reqLen], out string? jerr))
            {
                return new GoError($"error reading connection request: {jerr}");
            }
            Handshake.CopyTo(Data);
            Volatile.Write(ref DataLen, (uint)Handshake.Length);
            if (FutexSetPeerActive() is { } e1)
            {
                return e1;
            }
            if (FutexWakePeer() is { } e2)
            {
                return e2;
            }
            return FutexWaitUntilActive();
        }
        finally
        {
            ExitFutexWait();
        }
    }

    /// <summary>
    /// Decodes the first JSON value, as Go's json.Decoder does for struct{}:
    /// any object is accepted and its members are ignored.
    /// </summary>
    internal static bool IsJsonObject(ReadOnlySpan<byte> b, out string? error)
    {
        error = null;
        try
        {
            var r = new Utf8JsonReader(b, new JsonReaderOptions { AllowMultipleValues = true });
            if (!r.Read())
            {
                error = "EOF";
                return false;
            }
            if (r.TokenType != JsonTokenType.StartObject)
            {
                error = "json: cannot unmarshal " + r.TokenType + " into Go value of type struct {}";
                return false;
            }
            r.Skip();
            return true;
        }
        catch (JsonException e)
        {
            error = e.Message;
            return false;
        }
    }

    private GoError? CtrlRoundTrip()
    {
        if (EnterFutexWait() is { } err)
        {
            return err;
        }
        try
        {
            if (FutexSetPeerActive() is { } e1)
            {
                return e1;
            }
            if (FutexWakePeer() is { } e2)
            {
                return e2;
            }
            return FutexWaitUntilActive();
        }
        finally
        {
            ExitFutexWait();
        }
    }

    private GoError? CtrlWakeLast()
    {
        if (FutexSetPeerActive() is { } e1)
        {
            return e1;
        }
        return FutexWakePeer();
    }

    private GoError? EnterFutexWait()
    {
        int eps = Interlocked.Add(ref _ctrlState, EpsBlocked);
        switch (eps)
        {
            case EpsBlocked:
                return null;
            case EpsBlocked | EpsShutdown:
                Interlocked.Add(ref _ctrlState, -EpsBlocked);
                return ShutdownError.Instance;
            default:
                throw new InvalidOperationException($"invalid flipcall.Endpoint.ctrl.state before flipcall.Endpoint.enterFutexWait(): {eps - EpsBlocked}");
        }
    }

    private void ExitFutexWait()
    {
        int eps = Interlocked.Add(ref _ctrlState, -EpsBlocked);
        switch (eps)
        {
            case 0:
                return;
            case EpsShutdown:
                ShutdownConn();
                return;
            default:
                throw new InvalidOperationException($"invalid flipcall.Endpoint.ctrl.state after flipcall.Endpoint.exitFutexWait(): {eps + EpsBlocked}");
        }
    }

    private void CtrlShutdown()
    {
        if ((Interlocked.Add(ref _ctrlState, EpsShutdown) & EpsBlocked) != 0)
        {
            while (true)
            {
                if (FutexWakeConnState(int.MaxValue) is { } err)
                {
                    Log.Warningf($"failed to FUTEX_WAKE Endpoints: {err.Message}");
                    break;
                }
                FutexHost.Yield();
                if ((Volatile.Read(ref _ctrlState) & EpsBlocked) == 0)
                {
                    break;
                }
            }
        }
        else
        {
            ShutdownConn();
        }
    }

    private void ShutdownConn()
    {
        uint cs = Interlocked.Exchange(ref ConnState, CsShutdown);
        if (cs == _activeState)
        {
            if (FutexWakeConnState(1) is { } err)
            {
                Log.Warningf($"failed to FUTEX_WAKE peer Endpoint for shutdown: {err.Message}");
            }
        }
        else if (cs != _inactiveState && cs != CsShutdown)
        {
            Log.Warningf($"unexpected connection state before Endpoint.shutdownConn(): {cs}");
        }
    }

    private GoError? FutexSetPeerActive()
    {
        if (Interlocked.CompareExchange(ref ConnState, _inactiveState, _activeState) == _activeState)
        {
            return null;
        }
        uint cs = Volatile.Read(ref ConnState);
        if (cs == CsShutdown)
        {
            return ShutdownError.Instance;
        }
        return new GoError(FutexHost.IsSupported
            ? $"unexpected connection state before FUTEX_WAKE: {cs}"
            : $"unexpected connection state before wake: {cs}");
    }

    private GoError? FutexWakePeer()
    {
        if (FutexWakeConnState(1) is { } err)
        {
            return new GoError($"failed to FUTEX_WAKE peer Endpoint: {err.Message}");
        }
        return null;
    }

    private GoError? FutexWaitUntilActive()
    {
        while (true)
        {
            uint cs = Volatile.Read(ref ConnState);
            if (cs == _activeState)
            {
                return null;
            }
            if (cs == _inactiveState)
            {
                if (IsShutdownLocally)
                {
                    return ShutdownError.Instance;
                }
                if (!FutexHost.IsSupported)
                {
                    Thread.Yield();
                    continue;
                }
                int e = FutexHost.Wait(_packet, _inactiveState);
                // EAGAIN (11) and EINTR (4) mean retry.
                if (e != 0 && e != 11 && e != 4)
                {
                    return new GoError($"failed to FUTEX_WAIT for peer Endpoint: {((Errno)e).Message()}");
                }
                continue;
            }
            if (cs == CsShutdown)
            {
                return ShutdownError.Instance;
            }
            return new GoError(FutexHost.IsSupported
                ? $"unexpected connection state before FUTEX_WAIT: {cs}"
                : $"unexpected connection state during wait: {cs}");
        }
    }

    private GoError? FutexWakeConnState(int numThreads)
    {
        if (!FutexHost.IsSupported)
        {
            return null;
        }
        int e = FutexHost.Wake(_packet, numThreads);
        return e == 0 ? null : new GoError(((Errno)e).Message());
    }

    /// <summary>Returns a reader over the first dataLen bytes of the datagram (Go: NewReader).</summary>
    public DatagramReader NewReader(uint dataLen)
    {
        var r = new DatagramReader();
        r.Init(this, dataLen);
        return r;
    }

    /// <summary>Returns a writer at the start of the datagram (Go: NewWriter).</summary>
    public DatagramWriter NewWriter()
    {
        var w = new DatagramWriter();
        w.Init(this);
        return w;
    }
}

/// <summary>Reads a received datagram (Go: flipcall.DatagramReader).</summary>
public sealed class DatagramReader
{
    private Endpoint _ep = null!;
    private uint _off;
    private uint _end;

    public void Init(Endpoint ep, uint dataLen)
    {
        _ep = ep;
        Reset(dataLen);
    }

    public void Reset(uint dataLen)
    {
        if (dataLen > _ep.DataCap)
        {
            throw new InvalidOperationException($"invalid dataLen ({dataLen}) > ep.dataCap ({_ep.DataCap})");
        }
        _off = 0;
        _end = dataLen;
    }

    /// <summary>Go io.Reader semantics: returns EOF together with the last bytes.</summary>
    public GoError? Read(Span<byte> dst, out int n)
    {
        var src = _ep.Data[(int)_off..(int)_end];
        n = Math.Min(src.Length, dst.Length);
        src[..n].CopyTo(dst);
        _off += (uint)n;
        return _off == _end ? GoError.EOF : null;
    }
}

/// <summary>Writes a datagram to send (Go: flipcall.DatagramWriter).</summary>
public sealed class DatagramWriter
{
    private Endpoint _ep = null!;
    private uint _off;

    public void Init(Endpoint ep) => _ep = ep;

    public void Reset() => _off = 0;

    /// <summary>Copies what fits; returns an error when src does not fit entirely.</summary>
    public GoError? Write(ReadOnlySpan<byte> src, out int n)
    {
        var dst = _ep.Data[(int)_off..(int)_ep.DataCap];
        n = Math.Min(dst.Length, src.Length);
        src[..n].CopyTo(dst);
        _off += (uint)n;
        return n != src.Length ? new GoError($"datagram would exceed maximum size of {_ep.DataCap} bytes") : null;
    }

    public uint Len => _off;
}

/// <summary>Allocates packet windows from one sealed memfd (Go: PacketWindowAllocator).</summary>
public sealed class PacketWindowAllocator
{
    private int _fd = -1;
    private long _nextAlloc;
    private long _fileSize;

    /// <summary>Creates the backing memfd with shrink and seal seals.</summary>
    public GoError? Init()
    {
        // MFD_CLOEXEC | MFD_ALLOW_SEALING.
        Errno e;
        long fd;
        try
        {
            e = Gvx.Memutil.Memutil.CreateMemFD("flipcall_packet_windows", 3, out fd);
        }
        catch (MemutilException ex)
        {
            return new GoError($"failed to create memfd: {ex.Message}");
        }
        if (e != Errno.NOERRNO)
        {
            return new GoError($"failed to create memfd: {e.Message()}");
        }
        if (OperatingSystem.IsLinux())
        {
            // F_ADD_SEALS with F_SEAL_SHRINK | F_SEAL_SEAL.
            int r = Posix.Fcntl((int)fd, 1033, 2 | 1);
            if (r < 0)
            {
                Posix.Close((int)fd);
                return new GoError($"failed to apply memfd seals: {Host.HostErrno.FromResult(r).Message()}");
            }
        }
        _fd = (int)fd;
        return null;
    }

    /// <summary>Go: NewPacketWindowAllocator.</summary>
    public static GoError? New(out PacketWindowAllocator? pwa)
    {
        var a = new PacketWindowAllocator();
        var err = a.Init();
        pwa = err is null ? a : null;
        return err;
    }

    public void Destroy() => Posix.Close(_fd);

    public int FD => _fd;

    /// <summary>Allocates a page-aligned window of at least size bytes.</summary>
    public GoError? Allocate(long size, out PacketWindowDescriptor pwd)
    {
        pwd = default;
        if (size <= 0)
        {
            return new GoError($"invalid size: {size}");
        }
        size = Flipcall.RoundUpToPage(size);
        if (size <= 0)
        {
            return new GoError($"size {size} overflows after rounding up to page size");
        }
        long end = _nextAlloc + size;
        if (EnsureFileSize(end) is { } err)
        {
            return err;
        }
        long start = _nextAlloc;
        _nextAlloc = end;
        pwd = new PacketWindowDescriptor(_fd, start, size);
        return null;
    }

    private GoError? EnsureFileSize(long min)
    {
        if (min <= 0)
        {
            return new GoError("file size would overflow");
        }
        if (_fileSize >= min)
        {
            return null;
        }
        long newSize = 2 * _fileSize;
        if (newSize == 0)
        {
            newSize = Flipcall.PageSize;
        }
        while (newSize < min)
        {
            long next = newSize * 2;
            if (next <= 0)
            {
                return new GoError("file size would overflow");
            }
            newSize = next;
        }
        int r = Posix.Ftruncate(_fd, newSize);
        if (r < 0)
        {
            return new GoError($"ftruncate failed: {Host.HostErrno.FromResult(r).Message()}");
        }
        _fileSize = newSize;
        return null;
    }
}
