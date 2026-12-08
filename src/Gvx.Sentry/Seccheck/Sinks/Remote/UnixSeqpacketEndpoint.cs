// The host side of remote.go's setup: a SOCK_SEQPACKET Unix-domain socket
// connected to the remote process, with the handshake from common.proto.
// It uses System.Net.Sockets, so no P/Invoke is needed.

using System.Net.Sockets;
using NetSocket = System.Net.Sockets.Socket;
using Google.Protobuf;
using Gvx.Errors;
using Gvx.Sentry.Seccheck.Points.Proto;
using WireConsts = Gvx.Sentry.Seccheck.Sinks.Remote.Wire.Wire;

namespace Gvx.Sentry.Seccheck.Sinks.Remote;

/// <summary>A connected, non-blocking SOCK_SEQPACKET socket used as a sink endpoint.</summary>
public sealed class UnixSeqpacketEndpoint : ISinkEndpoint
{
    private const int HandshakeBufferSize = 10240;
    private const uint MinSupportedVersion = 1;

    private readonly NetSocket _socket;

    private UnixSeqpacketEndpoint(NetSocket socket) => _socket = socket;

    /// <summary>The underlying socket.</summary>
    public NetSocket Socket => _socket;

    /// <summary>
    /// setup: connects to path, sends a Handshake, checks the remote version,
    /// and makes the socket non-blocking.
    /// </summary>
    public static GoError? Setup(string path, out UnixSeqpacketEndpoint? endpoint)
    {
        endpoint = null;
        Log.Debugf($"Remote sink connecting to {GoText.Quote(path)}");
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            // Go builds the remote sink only for Linux. The port keeps it on
            // every host and fails its setup where Unix SOCK_SEQPACKET
            // sockets are missing (see docs/port/divergences.md).
            return new GoError("socket(AF_UNIX, SOCK_SEQPACKET, 0): " + Errno.ENOSYS.HostMessage());
        }
        NetSocket socket;
        try
        {
            socket = new NetSocket(AddressFamily.Unix, SocketType.Seqpacket, ProtocolType.Unspecified);
        }
        catch (SocketException e)
        {
            return new GoError("socket(AF_UNIX, SOCK_SEQPACKET, 0): " + ErrorText(e.SocketErrorCode));
        }
        bool ok = false;
        try
        {
            try
            {
                socket.Connect(new UnixDomainSocketEndPoint(path));
            }
            catch (SocketException e)
            {
                return new GoError($"connect({GoText.Quote(path)}): {ErrorText(e.SocketErrorCode)}");
            }

            // Perform handshake. See common.proto for details about the protocol.
            byte[] hsOut = new Handshake { Version = WireConsts.CurrentVersion }.ToByteArray();
            socket.Send(hsOut, SocketFlags.None, out SocketError serr);
            if (serr != SocketError.Success)
            {
                return new GoError("sending handshake message: write " + path + ": " + ErrorText(serr));
            }
            byte[] input = new byte[HandshakeBufferSize];
            int read = socket.Receive(input, SocketFlags.None, out serr);
            if (serr != SocketError.Success)
            {
                // A zero-byte read is io.EOF, which Go ignores; errors are not.
                return new GoError("reading handshake message: read " + path + ": " + ErrorText(serr));
            }
            // Protect against the handshake becoming larger than the buffer.
            if (read == input.Length)
            {
                return new GoError("handshake message too big");
            }
            Handshake hsIn;
            try
            {
                hsIn = Handshake.Parser.ParseFrom(input, 0, read);
            }
            catch (InvalidProtocolBufferException e)
            {
                return new GoError("unmarshalling handshake message: " + e.Message);
            }
            if (hsIn.Version < MinSupportedVersion)
            {
                return new GoError($"remote version ({hsIn.Version}) is smaller than minimum supported ({MinSupportedVersion})");
            }
            socket.Blocking = false;
            endpoint = new UnixSeqpacketEndpoint(socket);
            ok = true;
            return null;
        }
        finally
        {
            if (!ok)
            {
                socket.Dispose();
            }
        }
    }

    /// <summary>Sends one message without blocking; EAGAIN when the socket buffer is full.</summary>
    public Errno Send(ReadOnlySpan<byte> message)
    {
        try
        {
            _socket.Send(message, SocketFlags.None, out SocketError err);
            return ToErrno(err);
        }
        catch (ObjectDisposedException)
        {
            return Errno.EBADF;
        }
    }

    public void Dispose() => _socket.Dispose();

    /// <summary>Maps a .NET socket error to the errno Linux reported.</summary>
    internal static Errno ToErrno(SocketError err) => err switch
    {
        SocketError.Success => Errno.NOERRNO,
        SocketError.WouldBlock => Errno.EAGAIN,
        SocketError.ConnectionReset => Errno.ECONNRESET,
        SocketError.Shutdown => Errno.EPIPE,
        SocketError.ConnectionRefused => Errno.ECONNREFUSED,
        SocketError.MessageSize => Errno.EMSGSIZE,
        SocketError.NoBufferSpaceAvailable => Errno.ENOBUFS,
        SocketError.NotConnected => Errno.ENOTCONN,
        SocketError.AccessDenied => Errno.EACCES,
        // .NET reports ENOENT from a Unix-domain connect as EADDRNOTAVAIL.
        SocketError.AddressNotAvailable => Errno.ENOENT,
        SocketError.ProtocolType => Errno.EPROTOTYPE,
        SocketError.OperationAborted => Errno.EBADF,
        _ => Errno.EIO,
    };

    /// <summary>The Go text (golang.org/x/sys/unix Errno.Error) of a socket error.</summary>
    internal static string ErrorText(SocketError err) => ToErrno(err) switch
    {
        Errno.EAGAIN => "resource temporarily unavailable",
        Errno.ECONNRESET => "connection reset by peer",
        Errno.EPIPE => "broken pipe",
        Errno.ECONNREFUSED => "connection refused",
        Errno.EMSGSIZE => "message too long",
        Errno.ENOBUFS => "no buffer space available",
        Errno.ENOTCONN => "transport endpoint is not connected",
        Errno.EACCES => "permission denied",
        Errno.ENOENT => "no such file or directory",
        Errno.EPROTOTYPE => "protocol wrong type for socket",
        Errno.EBADF => "bad file descriptor",
        _ => "input/output error",
    };
}
