// The connection seam of internal/gvxshim. Go's shim serves net.Listener
// and net.Conn values: Unix sockets on Linux and macOS (platform_unix.go),
// go-winio named pipes on Windows (platform_windows.go). ShimConn is the
// net.Conn subset the task transport, the stop server, the log sink, and
// the dialers use; IShimListener yields them.

using System.Diagnostics;
using System.Net.Sockets;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;

namespace Gvx.Internal.Gvxshim;

/// <summary>A connected byte stream (Go: net.Conn).</summary>
public abstract class ShimConn : IDisposable
{
    /// <summary>
    /// Waits up to microseconds for the connection to become readable (data
    /// or end of file) or writable. Returns false on timeout.
    /// </summary>
    public abstract bool Poll(int microseconds, SelectMode mode);

    /// <summary>Reads into p; returns 0 at end of file.</summary>
    public abstract int Receive(Span<byte> p);

    /// <summary>Writes some of p; returns the count written.</summary>
    public abstract int Send(ReadOnlySpan<byte> p);

    /// <summary>
    /// Writes all of p before the timeout passes (Go: SetWriteDeadline, then
    /// Write). Throws RunscException "i/o timeout" when the time runs out.
    /// </summary>
    public abstract void WriteWithin(ReadOnlySpan<byte> p, TimeSpan timeout);

    /// <summary>Closes the connection and interrupts blocked calls. Safe to call twice.</summary>
    public abstract void Close();

    /// <summary>Closes the connection.</summary>
    public void Dispose()
    {
        Close();
        GC.SuppressFinalize(this);
    }
}

/// <summary>A source of ShimConn connections (Go: net.Listener).</summary>
public interface IShimListener : IListener
{
    /// <summary>Waits for a connection. Throws once the listener closes.</summary>
    ShimConn AcceptConn();
}

/// <summary>A ShimConn over a connected stream socket.</summary>
public sealed class SocketShimConn(Socket socket) : ShimConn
{
    /// <summary>The socket.</summary>
    public Socket Socket { get; } = socket;

    public override bool Poll(int microseconds, SelectMode mode) => Socket.Poll(microseconds, mode);

    public override int Receive(Span<byte> p) => Socket.Receive(p);

    public override int Send(ReadOnlySpan<byte> p) => Socket.Send(p);

    public override void WriteWithin(ReadOnlySpan<byte> p, TimeSpan timeout)
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(timeout.TotalSeconds * Stopwatch.Frequency);
        try
        {
            while (!p.IsEmpty)
            {
                double ms = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), deadline).TotalMilliseconds;
                if (ms <= 0)
                {
                    throw new RunscException("i/o timeout");
                }
                Socket.SendTimeout = Math.Max(1, (int)Math.Ceiling(ms));
                p = p[Socket.Send(p)..];
            }
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.TimedOut)
        {
            throw new RunscException("i/o timeout");
        }
    }

    public override void Close() => ShimSockets.CloseSocket(Socket);
}

/// <summary>A ttRPC connection over a ShimConn.</summary>
public sealed class ShimConnConnection(ShimConn conn) : IConnection
{
    public int Read(Span<byte> p) => conn.Receive(p);

    public void Write(ReadOnlySpan<byte> p)
    {
        while (!p.IsEmpty)
        {
            p = p[conn.Send(p)..];
        }
    }

    public void Close() => conn.Close();
}
