// Port of pkg/tcpip/transport/internal/noop/endpoint.go.

using Gvx.Io;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;

namespace Gvx.Tcpip.Transport.Internal.Noop;

/// <summary>An endpoint that does nothing and refuses every operation (noop.endpoint).</summary>
internal sealed class Endpoint : DefaultSocketOptionsHandler, IEndpoint
{
    private readonly SocketOptions _ops = new();

    internal Endpoint(Stack.Stack stk) =>
        _ops.InitHandler(this, stk, Tcpip.GetStackSendBufferLimits, Tcpip.GetStackReceiveBufferLimits);

    public void Abort()
    {
    }

    public void Close()
    {
    }

    public void ModerateRecvBuf(long copied)
    {
    }

    public void SetOwner(IPacketOwner owner)
    {
    }

    public Error? Read(IWriter dst, ReadOptions opts, out ReadResult result)
    {
        result = default;
        return ErrNotPermitted.Instance;
    }

    public Error? Write(IPayloader p, WriteOptions opts, out long n)
    {
        n = 0;
        return ErrNotPermitted.Instance;
    }

    public Error? Disconnect() => ErrNotSupported.Instance;

    public Error? Connect(FullAddress address) => ErrNotPermitted.Instance;

    public Error? Shutdown(ShutdownFlags flags) => ErrNotPermitted.Instance;

    public Error? Listen(long backlog) => ErrNotSupported.Instance;

    public Error? Accept(out FullAddress peerAddr, out IEndpoint? endpoint, out Queue? queue)
    {
        peerAddr = default;
        endpoint = null;
        queue = null;
        return ErrNotSupported.Instance;
    }

    public Error? Bind(FullAddress address) => ErrNotPermitted.Instance;

    public Error? GetLocalAddress(out FullAddress address)
    {
        address = default;
        return ErrNotSupported.Instance;
    }

    public Error? GetRemoteAddress(out FullAddress address)
    {
        address = default;
        return ErrNotConnected.Instance;
    }

    public EventMask Readiness(EventMask mask) => 0;

    public Error? SetSockOpt(ISettableSocketOption opt) => ErrUnknownProtocolOption.Instance;

    public Error? SetSockOptInt(SockOptInt opt, long v) => ErrUnknownProtocolOption.Instance;

    public Error? GetSockOpt(IGettableSocketOption opt) => ErrUnknownProtocolOption.Instance;

    public Error? GetSockOptInt(SockOptInt opt, out long v)
    {
        v = 0;
        return ErrUnknownProtocolOption.Instance;
    }

    /// <summary>Throws (Go panics): the endpoint is never registered (HandlePacket).</summary>
    public void HandlePacket(PacketBuffer pkt) =>
        throw new InvalidOperationException("unreachable: noop.endpoint should never be registered, but got packet");

    public uint State() => 0;

    public void Wait()
    {
    }

    public void Release()
    {
    }

    public override Error? LastError() => null;

    public SocketOptions SocketOptions() => _ops;

    public IEndpointInfo Info() => new TransportEndpointInfo();

    public IEndpointStats Stats() => new TransportEndpointStats();
}

/// <summary>Functions of package noop.</summary>
public static class Noop
{
    /// <summary>Creates a no-op endpoint (New).</summary>
    public static IEndpoint New(Stack.Stack stk) => new Endpoint(stk);
}
