// Port of the Endpoint, Payloader, SliceWriter, and LimitedWriter parts of
// pkg/tcpip/tcpip.go.
//
// io.Reader and io.Writer become Gvx.Io.IReader and Gvx.Io.IWriter, which
// return Errno with GoErr sentinels (GoErr.EOF, GoErr.ShortWrite).

using Gvx.Errors;
using Gvx.Io;
using Gvx.Waiter;

namespace Gvx.Tcpip;

/// <summary>Provides data to an endpoint write (tcpip.Payloader).</summary>
public interface IPayloader : IReader
{
    /// <summary>The number of unread bytes.</summary>
    long Len();
}

/// <summary>A payloader over a byte array with bytes.Reader semantics.</summary>
public sealed class BytesPayloader(ReadOnlyMemory<byte> data) : IPayloader
{
    private ReadOnlyMemory<byte> _rest = data;

    public long Len() => _rest.Length;

    public Errno Read(Span<byte> p, out int n)
    {
        if (_rest.IsEmpty)
        {
            n = 0;
            return GoErr.EOF;
        }
        n = Math.Min(p.Length, _rest.Length);
        _rest.Span[..n].CopyTo(p);
        _rest = _rest[n..];
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A writer into a fixed slice (tcpip.SliceWriter). Each write consumes the
/// front of the slice. Go's *SliceWriter is a pointer to a slice; this is a class.
/// </summary>
public sealed class SliceWriter(Memory<byte> s) : IWriter
{
    /// <summary>The unwritten remainder of the slice.</summary>
    public Memory<byte> Remaining { get; private set; } = s;

    public Errno Write(ReadOnlySpan<byte> b, out int n)
    {
        n = Math.Min(Remaining.Length, b.Length);
        b[..n].CopyTo(Remaining.Span);
        Remaining = Remaining[n..];
        return n != b.Length ? GoErr.ShortWrite : Errno.NOERRNO;
    }
}

/// <summary>Writes to W but copies at most N bytes in total (tcpip.LimitedWriter).</summary>
public sealed class LimitedWriter : IWriter
{
    /// <summary>The underlying writer.</summary>
    public IWriter W = null!;

    /// <summary>The number of bytes still allowed; each write subtracts what it wrote.</summary>
    public long N;

    public Errno Write(ReadOnlySpan<byte> p, out int n)
    {
        long pLen = p.Length;
        if (pLen > N)
        {
            p = p[..checked((int)N)];
        }
        Errno err = W.Write(p, out n);
        if (err == Errno.NOERRNO && n != pLen)
        {
            err = GoErr.ShortWrite;
        }
        N -= n;
        return err;
    }
}

/// <summary>
/// A transport endpoint as seen by users of the stack (tcpip.Endpoint).
/// Methods that return a Go Error return null on success.
/// </summary>
public interface IEndpoint
{
    /// <summary>Starts an orderly teardown and frees resources.</summary>
    void Close();

    /// <summary>Starts an expedited teardown; may be implemented with Close.</summary>
    void Abort();

    /// <summary>Reads pending data into dst without blocking; ErrWouldBlock if none.</summary>
    Error? Read(IWriter dst, ReadOptions opts, out ReadResult result);

    /// <summary>Writes data to the peer without blocking. Ownership of written bytes moves to the endpoint.</summary>
    Error? Write(IPayloader p, WriteOptions opts, out long n);

    /// <summary>Connects to a peer. An empty address disconnects where supported.</summary>
    Error? Connect(FullAddress address);

    /// <summary>Disconnects from the peer.</summary>
    Error? Disconnect();

    /// <summary>Closes the read and/or write side.</summary>
    Error? Shutdown(ShutdownFlags flags);

    /// <summary>Puts the endpoint in listen mode.</summary>
    Error? Listen(long backlog);

    /// <summary>
    /// Returns a new connected endpoint and its wait queue without blocking.
    /// peerAddr receives the peer address (Go fills it only when the pointer is non-nil).
    /// </summary>
    Error? Accept(out FullAddress peerAddr, out IEndpoint? endpoint, out Queue? queue);

    /// <summary>Binds to a local address and port.</summary>
    Error? Bind(FullAddress address);

    /// <summary>The bound local address.</summary>
    Error? GetLocalAddress(out FullAddress address);

    /// <summary>The connected remote address.</summary>
    Error? GetRemoteAddress(out FullAddress address);

    /// <summary>The events in mask that are ready now.</summary>
    EventMask Readiness(EventMask mask);

    Error? SetSockOpt(ISettableSocketOption opt);

    Error? SetSockOptInt(SockOptInt opt, long v);

    Error? GetSockOpt(IGettableSocketOption opt);

    Error? GetSockOptInt(SockOptInt opt, out long v);

    /// <summary>The protocol-specific lifecycle state, for diagnostics.</summary>
    uint State();

    /// <summary>Tunes the receive buffer after copying data to the user; a no-op except for TCP.</summary>
    void ModerateRecvBuf(long copied);

    /// <summary>A copy of the endpoint info.</summary>
    IEndpointInfo Info();

    /// <summary>The endpoint stats.</summary>
    IEndpointStats Stats();

    void SetOwner(IPacketOwner owner);

    /// <summary>Clears and returns the last error.</summary>
    Error? LastError();

    /// <summary>The socket level options.</summary>
    SocketOptions SocketOptions();
}

/// <summary>An endpoint that must be prepared before Write (tcpip.EndpointWithPreflight).</summary>
public interface IEndpointWithPreflight
{
    Error? Preflight(WriteOptions opts);
}
