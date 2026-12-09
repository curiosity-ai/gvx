// Ports internal/gvxshim/lifecycle_io_windows.go: boundedFileIO on Windows.
// The operation runs on a duplicate handle. Pipes and character devices use
// synchronous I/O that CancelSynchronousIo and CancelIoEx interrupt when the
// context ends; disk files use private OVERLAPPED requests at a tracked
// offset, cancelled one by one.

using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>Go: boundedFileIO and windowsBoundedStream.</summary>
[SupportedOSPlatform("windows")]
public sealed class WinBoundedStream : Stream
{
    private const int ErrorNotFound = 1168;

    private readonly ShimContext _ctx;
    private readonly nint _handle;
    private readonly nint _event;
    private readonly bool _seekable;
    private nint _active;
    private long _offset;

    private WinBoundedStream(ShimContext ctx, nint handle, nint evt, bool seekable)
    {
        _ctx = ctx;
        _handle = handle;
        _event = evt;
        _seekable = seekable;
    }

    private static RunscException WinErr(int code) => new(Win32.ErrorText((uint)code));

    /// <summary>Go: boundedFileIO.</summary>
    public static void Run(ShimContext ctx, nint file, Action<Stream> operation)
    {
        ctx.ThrowIfDone();
        int err = Win32.Dup(file, out nint handle);
        if (err != 0)
        {
            throw WinErr(err);
        }
        Exception? result = null;
        nint evt = 0, thread = 0;
        try
        {
            err = Win32Hostfs.GetFileType(handle, out uint kind);
            if (err != 0)
            {
                throw WinErr(err);
            }
            bool seekable = kind == 1 /* FILE_TYPE_DISK */;
            if (seekable)
            {
                err = Win32Shim.CreateEvent(out evt);
                if (err != 0)
                {
                    throw WinErr(err);
                }
            }
            err = Win32Shim.DuplicateCurrentThread(out thread);
            if (err != 0)
            {
                throw WinErr(err);
            }
            var stream = new WinBoundedStream(ctx, handle, evt, seekable);
            result = stream.RunOn(thread, operation);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            result = e;
        }
        foreach (nint h in new[] { thread, evt, handle })
        {
            if (h != 0 && Win32.Close(h) is int ce and not 0)
            {
                result = ShimErrors.Join(result, WinErr(ce));
            }
        }
        if (result is not null)
        {
            throw result;
        }
    }

    private Exception? RunOn(nint thread, Action<Stream> operation)
    {
        using var completed = new ManualResetEventSlim();
        Exception? cancellationError = null;
        var canceller = new Thread(() =>
        {
            if (WaitHandle.WaitAny([completed.WaitHandle, _ctx.Token.WaitHandle]) == 0)
            {
                return;
            }
            while (true)
            {
                // Cancellation can precede syscall entry; retry until the owned operation returns.
                int e = Win32Shim.CancelSynchronousIo(thread);
                if (e != 0 && e != ErrorNotFound)
                {
                    cancellationError ??= WinErr(e);
                }
                if (!_seekable)
                {
                    e = Win32Shim.CancelIoEx(_handle, 0);
                    if (e != 0 && e != ErrorNotFound)
                    {
                        cancellationError ??= WinErr(e);
                    }
                }
                else if (Volatile.Read(ref _active) is nint ov and not 0)
                {
                    e = Win32Shim.CancelIoEx(_handle, ov);
                    if (e != 0 && e != ErrorNotFound)
                    {
                        cancellationError ??= WinErr(e);
                    }
                }
                if (completed.Wait(1))
                {
                    return;
                }
            }
        }) { IsBackground = true, Name = "gvxshim-bounded-cancel" };
        canceller.Start();
        Exception? result = null;
        try
        {
            if (_seekable)
            {
                int e = Win32Shim.Seek(_handle, 0, 1 /* FILE_CURRENT */, out _offset);
                if (e != 0)
                {
                    throw WinErr(e);
                }
            }
            operation(this);
        }
        catch (Exception e) when (e is RunscException or IOException or OperationCanceledException)
        {
            result = e;
        }
        completed.Set();
        canceller.Join();
        if (result is not null)
        {
            result = ShimErrors.Join(_ctx.Err(), result, cancellationError);
        }
        return result;
    }

    public override int Read(Span<byte> buffer) => Transfer(buffer, reading: true);

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            int n = Transfer(System.Runtime.InteropServices.MemoryMarshal.CreateSpan(ref System.Runtime.InteropServices.MemoryMarshal.GetReference(buffer), buffer.Length), reading: false);
            buffer = buffer[n..];
        }
    }

    // Go: windowsBoundedStream.transfer. Returns the count; 0 at end of file when reading.
    private int Transfer(Span<byte> data, bool reading)
    {
        if (_ctx.Err() is { } ce)
        {
            throw ce;
        }
        if (data.IsEmpty)
        {
            return 0;
        }
        uint count;
        int err;
        if (!_seekable)
        {
            err = Win32Shim.Transfer(_handle, data, reading, 0, out count);
        }
        else
        {
            err = Win32Shim.ResetEvent(_event);
            if (err != 0)
            {
                throw WinErr(err);
            }
            // The low event bit keeps private OVERLAPPED completions out of the runtime's IOCP.
            nint ov = Win32Shim.AllocOverlapped(_offset, _event | 1);
            try
            {
                Volatile.Write(ref _active, ov);
                err = Win32Shim.Transfer(_handle, data, reading, ov, out count);
                if (err == 997 /* ERROR_IO_PENDING */)
                {
                    err = Win32Shim.GetOverlappedResult(_handle, ov, out count);
                }
                Volatile.Write(ref _active, 0);
            }
            finally
            {
                Win32Shim.FreeOverlapped(ov);
            }
            if (count != 0)
            {
                _offset += count;
                int seekErr = Win32Shim.Seek(_handle, _offset, 0 /* FILE_BEGIN */, out _);
                if (seekErr != 0)
                {
                    throw ShimErrors.Join(err != 0 ? WinErr(err) : null, WinErr(seekErr))!;
                }
            }
        }
        if (reading && (err is 109 /* ERROR_BROKEN_PIPE */ or 38 /* ERROR_HANDLE_EOF */ || (err == 0 && count == 0)))
        {
            return 0;
        }
        if (err != 0)
        {
            throw WinErr(err);
        }
        return (int)count;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
}
