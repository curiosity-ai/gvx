// The named pipes of internal/gvxshim on Windows: go-winio's ListenPipe and
// DialPipeContext as platform_windows.go configures them (byte mode, 4096
// byte buffers, remote clients rejected, a protected DACL), and the
// listener contract of pipe_listener_windows.go: Accept reports every
// failure after Close as net.ErrClosed, and Close returns.
//
// As go-winio does, the listener holds a first handle created with
// FILE_CREATE and SYNCHRONIZE access only, which keeps the name and admits
// no client; each Accept creates the instance a client connects to.

using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Internal.Gvxshim;

/// <summary>A protected named pipe listener.</summary>
[SupportedOSPlatform("windows")]
public sealed class WinPipeListener : IShimListener
{
    private const uint BufferSize = 4096;

    private readonly Lock _mu = new();
    private readonly string _address;
    private readonly CancellationTokenSource _closing = new();
    private nint _first;
    private bool _closed;

    private WinPipeListener(string address, nint first)
    {
        _address = address;
        _first = first;
    }

    /// <summary>go-winio ListenPipe with the security descriptor sddl.</summary>
    public static WinPipeListener Listen(string address, string sddl)
    {
        // RtlDosPathNameToNtPathName_U maps \\.\pipe\name to \??\pipe\name.
        string nt = @"\??\" + address[@"\\.\".Length..];
        uint st = Win32Shim.CreateFirstPipe(nt, sddl, BufferSize, BufferSize, out nint first, out int sddlErr);
        if (sddlErr != 0)
        {
            throw new RunscException(Win32.ErrorText((uint)sddlErr));
        }
        if (st != 0)
        {
            throw new WinPathError("open", address, (uint)Win32Lockdown.NtStatusToDosError(st));
        }
        return new WinPipeListener(address, first);
    }

    public IConnection Accept() => new ShimConnConnection(AcceptConn());

    public ShimConn AcceptConn()
    {
        while (true)
        {
            NamedPipeServerStream server;
            lock (_mu)
            {
                if (_closed)
                {
                    throw new ObjectDisposedException(null, TaskTransport.ErrClosedText);
                }
                int err = Win32Shim.CreatePipeInstance(_address, BufferSize, BufferSize, out nint h);
                if (err != 0)
                {
                    throw new WinPathError("open", _address, (uint)err);
                }
                server = new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, new SafePipeHandle(h, ownsHandle: true));
            }
            try
            {
                server.WaitForConnectionAsync(_closing.Token).GetAwaiter().GetResult();
                return new PipeShimConn(server);
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
            {
                server.Dispose();
                if (Volatile.Read(ref _closed))
                {
                    throw new ObjectDisposedException(null, TaskTransport.ErrClosedText);
                }
                // A client that connected and left before the accept (ERROR_NO_DATA).
                if (e is IOException { HResult: unchecked((int)0x800700E8) })
                {
                    continue;
                }
                throw;
            }
        }
    }

    /// <summary>Closes the listener and interrupts Accept. Safe to call twice.</summary>
    public void Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            Volatile.Write(ref _closed, true);
            _closing.Cancel();
            Win32.Close(_first);
            _first = 0;
        }
    }

    /// <summary>go-winio DialPipeContext: retries every 10 ms while every instance is busy.</summary>
    public static ShimConn Dial(CancellationToken ct, string address)
    {
        while (true)
        {
            if (ct.IsCancellationRequested)
            {
                throw new OperationCanceledException(ct);
            }
            int err = Win32Shim.OpenPipeClient(address, out nint h);
            if (err == 0)
            {
                return new PipeShimConn(new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, new SafePipeHandle(h, ownsHandle: true)));
            }
            if (err != 231 /* ERROR_PIPE_BUSY */)
            {
                throw new WinPathError("open", address, (uint)err);
            }
            Thread.Sleep(10);
        }
    }
}

/// <summary>A ShimConn over a connected named pipe.</summary>
[SupportedOSPlatform("windows")]
public sealed class PipeShimConn(PipeStream pipe) : ShimConn
{
    private int _closed;

    /// <summary>
    /// Readability comes from PeekNamedPipe: bytes are waiting, or the peer
    /// closed (the read then returns end of file). Writes are always ready.
    /// </summary>
    public override bool Poll(int microseconds, SelectMode mode)
    {
        if (mode != SelectMode.SelectRead)
        {
            return true;
        }
        long deadline = Stopwatch.GetTimestamp() + (long)(microseconds / 1e6 * Stopwatch.Frequency);
        while (true)
        {
            if (Volatile.Read(ref _closed) != 0)
            {
                return true;
            }
            int err = Win32Shim.PeekNamedPipe(pipe.SafePipeHandle.DangerousGetHandle(), out uint available);
            if (err != 0 || available != 0)
            {
                return true;
            }
            if (Stopwatch.GetTimestamp() >= deadline)
            {
                return false;
            }
            Thread.Sleep(1);
        }
    }

    public override int Receive(Span<byte> p) => pipe.Read(p);

    public override int Send(ReadOnlySpan<byte> p)
    {
        pipe.Write(p);
        return p.Length;
    }

    public override void WriteWithin(ReadOnlySpan<byte> p, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            pipe.WriteAsync(p.ToArray(), cts.Token).AsTask().GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            throw new RunscException("i/o timeout");
        }
    }

    public override void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            pipe.Dispose();
        }
    }
}
