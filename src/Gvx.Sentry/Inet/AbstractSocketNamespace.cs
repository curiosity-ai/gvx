// Port of pkg/sentry/inet/abstract_socket_namespace.go and
// abstract_socket_namespace_mutex.go.

using System.Globalization;
using Gvx.Refs;
using Gvx.Sentry.Socket.Unix.Transport;
using Lock = System.Threading.Lock;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Inet;

/// <summary>Implements Linux abstract sockets (Go AbstractSocketNamespace).</summary>
public sealed partial class AbstractSocketNamespace
{
    private readonly record struct AbstractEndpoint(IBoundEndpoint Ep, ITryRefCounter Socket, ByteString Name);

    private readonly Lock _mu = new();

    // _endpoints maps names to endpoints. The namespace holds no references
    // on its sockets: lookups must TryIncRef, in case a socket is being
    // destroyed, and each socket removes itself when it is destroyed. Null
    // until Init.
    private Dictionary<ByteString, AbstractEndpoint>? _endpoints;

    internal bool Initialized => _endpoints is not null;

    internal void Init() => _endpoints = [];

    /// <summary>A bound endpoint that holds a reference on its socket (Go boundEndpoint).</summary>
    private sealed class BoundEndpoint(IBoundEndpoint inner, ITryRefCounter socket) : IBoundEndpoint
    {
        public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ep, Action<IReceiver, ISender> returnConnect) =>
            inner.BidirectionalConnect(ctx, ep, returnConnect);

        public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender) => inner.UnidirectionalConnect(ctx, out sender);

        public bool Passcred() => inner.Passcred();

        public void Release(IContext ctx)
        {
            socket.DecRef(ctx);
            inner.Release(ctx);
        }
    }

    /// <summary>Returns the endpoint bound to name, or null.</summary>
    public IBoundEndpoint? BoundEndpointOf(ByteString name)
    {
        lock (_mu)
        {
            if (!_endpoints!.TryGetValue(name, out AbstractEndpoint ep))
            {
                return null;
            }
            if (!ep.Socket.TryIncRef())
            {
                // The socket has no references left and is being destroyed.
                return null;
            }
            return new BoundEndpoint(ep.Ep, ep.Socket);
        }
    }

    /// <summary>
    /// Binds ep at path, which starts with a NUL byte; an empty path picks a
    /// free name (autobind). When socket drops its last reference, ep may be
    /// removed. Returns the bound path.
    /// </summary>
    public SysErr? Bind(IContext ctx, ByteString path, IBoundEndpoint ep, ITryRefCounter socket, out ByteString bound)
    {
        bound = default;
        lock (_mu)
        {
            ByteString name;
            if (path.Length == 0)
            {
                // Autobind.
                const uint mask = 0xFFFFF;
                uint r = Rand.Uint32();
                for (uint i = 0; i <= mask; i++)
                {
                    string p = "X" + ((r + i) & mask).ToString("x5", CultureInfo.InvariantCulture);
                    var candidate = ByteString.FromString(p[1..]);
                    if (_endpoints!.ContainsKey(candidate))
                    {
                        continue;
                    }
                    path = ByteString.FromString("\0" + p[1..]);
                    break;
                }
                if (path.Length == 0)
                {
                    return Syserr.ErrNoSpace;
                }
                name = new ByteString(path.Span[1..]);
            }
            else
            {
                name = new ByteString(path.Span[1..]);
                // Fail if a socket that is not yet destroyed is bound at name.
                if (_endpoints!.ContainsKey(name))
                {
                    return Tcpip.SyserrNetstack.ErrPortInUse;
                }
            }
            _endpoints![name] = new AbstractEndpoint(ep, socket, name);
            bound = path;
            return null;
        }
    }

    /// <summary>Removes the socket at name, if it has not been replaced.</summary>
    public void Remove(ByteString name, ITryRefCounter socket)
    {
        lock (_mu)
        {
            if (!_endpoints!.TryGetValue(name, out AbstractEndpoint ep))
            {
                // Only a socket's destructor deletes a map entry, although
                // the entry may be overwritten. So a socket should exist,
                // even if it is not the one expected.
                throw new InvalidOperationException($"expected socket to exist at '{name}' in abstract socket namespace");
            }
            // Bind may race with Remove: socket1 starts destruction, Bind
            // replaces it with socket2, then socket1's destructor calls
            // Remove. Only delete the entry if it is still socket's.
            if (ReferenceEquals(ep.Socket, socket))
            {
                _endpoints.Remove(name);
            }
        }
    }
}
