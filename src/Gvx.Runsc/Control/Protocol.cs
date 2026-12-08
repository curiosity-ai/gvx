// Ports pkg/gvx/control/protocol.go: the gvx-ctrl/2 frame codec, structured
// protocol errors, and the package's sentinel errors.
//
// Go compresses DATA payloads with klauspost/compress/zstd at SpeedFastest.
// The port uses libzstd (System.IO.Compression) at level 1, so compressed
// bytes differ while both sides decode each other's frames; see
// docs/port/divergences.md.

using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using Gvx.Runsc;
using Gvx.Specs;
using IoStream = System.IO.Stream;

namespace Gvx.GvxControl;

/// <summary>Constants of the control protocol.</summary>
public static partial class ControlProtocol
{
    /// <summary>The current control wire protocol version.</summary>
    public const int ProtocolVersion = 2;

    /// <summary>Identifies a v2 binary-framed control connection.</summary>
    public const string Preface = "GVX2";

    /// <summary>The fixed 12-byte big-endian frame header length.</summary>
    public const int FrameHeaderSize = 12;

    /// <summary>Bounds frames before HELLO completes.</summary>
    public const int HandshakeMaxFrameBytes = 64 << 10;

    /// <summary>The default per-frame payload ceiling.</summary>
    public const int DefaultMaxFrameBytes = 256 << 10;

    /// <summary>The hard protocol ceiling on any frame payload.</summary>
    public const int AbsoluteMaxFrameBytes = 4 << 20;

    /// <summary>The initial per-stream credit window in bytes.</summary>
    public const int InitialStreamWindow = 1 << 20;

    /// <summary>A WINDOW_UPDATE follows once this many bytes are consumed.</summary>
    public const int WindowRefillThreshold = 256 << 10;
}

/// <summary>The semantic role of one wire frame.</summary>
public enum FrameType : byte
{
    Hello = 0x01,
    Request = 0x02,
    Response = 0x03,
    Data = 0x04,
    Event = 0x05,
    WindowUpdate = 0x06,
    Cancel = 0x07,
    Ping = 0x08,
    Pong = 0x09,
    GoAway = 0x0A,
}

/// <summary>Per-frame modifiers.</summary>
[Flags]
public enum FrameFlags : byte
{
    None = 0,

    /// <summary>Half-close EOF for (StreamID, Channel).</summary>
    EndStream = 1 << 0,

    /// <summary>A zstd-compressed payload.</summary>
    CompressedZstd = 1 << 1,

    /// <summary>A frame accompanied by SCM_RIGHTS file descriptors.</summary>
    HasFDs = 1 << 2,
}

/// <summary>A byte sub-stream inside DATA frames.</summary>
public enum Channel : ushort
{
    Generic = 0,
    Stdin = 1,
    Stdout = 2,
    Stderr = 3,
}

/// <summary>Codes of structured control protocol errors (Go: ErrorCode).</summary>
public static class ErrorCode
{
    public const string InvalidArgument = "INVALID_ARGUMENT";
    public const string Unauthorized = "UNAUTHORIZED";
    public const string ForbiddenByPolicy = "FORBIDDEN_BY_POLICY";
    public const string LockdownDenied = "LOCKDOWN_DENIED";
    public const string Unsupported = "UNSUPPORTED";
    public const string AlreadyPaused = "ALREADY_PAUSED";
    public const string NotPaused = "NOT_PAUSED";
    public const string NotFound = "NOT_FOUND";
    public const string AlreadyExists = "ALREADY_EXISTS";
    public const string Busy = "BUSY";
    public const string LimitExceeded = "LIMIT_EXCEEDED";
    public const string ExecActive = "EXEC_ACTIVE";
    public const string SandboxExiting = "SANDBOX_EXITING";
    public const string Internal = "INTERNAL";
}

/// <summary>A structured error carried over the control protocol (wire form).</summary>
[GoName("control.ProtoError")]
public sealed class ProtoError : GoStruct
{
    [Json("code")]
    [GoType("control.ErrorCode")]
    public string Code = "";

    [Json("message")]
    public string Message = "";

    [Json("errno", omitEmpty: true)]
    [GoType("int")]
    public long Errno;

    [Json("retryable", omitEmpty: true)]
    public bool Retryable;

    /// <summary>The Error() text.</summary>
    public string Error() => Message.Length != 0 ? $"{Code}: {Message}" : Code;

    /// <summary>NewError.</summary>
    public static ProtoError New(string code, string msg) => new() { Code = code, Message = msg };

    /// <summary>The error as an exception.</summary>
    public ProtoException ToException() => new(this);
}

/// <summary>A *ProtoError used as a Go error.</summary>
public sealed class ProtoException(ProtoError error) : RunscException(error.Error())
{
    /// <summary>The wire form.</summary>
    public ProtoError Error { get; } = error;

    /// <summary>NewError as an error value.</summary>
    public static ProtoException New(string code, string msg) => new(ProtoError.New(code, msg));
}

/// <summary>Sentinel errors of the package and Go's context and io sentinels.</summary>
public static class ControlErrors
{
    /// <summary>ErrFrameTooLarge.</summary>
    public static readonly RunscException FrameTooLarge = new("control: frame payload exceeds maximum size");

    /// <summary>ErrStreamClosed.</summary>
    public static readonly RunscException StreamClosed = new("control: stream closed");

    /// <summary>ErrConnClosed.</summary>
    public static readonly RunscException ConnClosed = new("control: connection closed");

    /// <summary>context.Canceled.</summary>
    public static readonly RunscException Canceled = new("context canceled");

    /// <summary>io.EOF.</summary>
    public static readonly RunscException EOF = new("EOF");

    /// <summary>io.ErrUnexpectedEOF.</summary>
    public static readonly RunscException UnexpectedEOF = new("unexpected EOF");

    /// <summary>A fresh exception that errors.Is matches to sentinel e.</summary>
    public static RunscException Wrap(Exception e) =>
        e is RunscException r && IsSentinel(r) ? new RunscException(r.Message, r) : e as RunscException ?? new RunscException(e.Message, e);

    /// <summary>A fresh wrapper with text message around inner (fmt.Errorf with %w).</summary>
    public static RunscException Wrapf(string message, Exception inner) => new(message, inner);

    private static bool IsSentinel(RunscException r) =>
        ReferenceEquals(r, FrameTooLarge) || ReferenceEquals(r, StreamClosed) || ReferenceEquals(r, ConnClosed) ||
        ReferenceEquals(r, Canceled) || ReferenceEquals(r, EOF) || ReferenceEquals(r, UnexpectedEOF);

    /// <summary>errors.Is over an exception chain.</summary>
    public static bool Is(Exception? e, Exception target) => RunscException.Is(e, target);

    /// <summary>IsCode: reports whether err wraps a ProtoError with code.</summary>
    public static bool IsCode(Exception? err, string code) => As(err) is { } pe && pe.Code == code;

    /// <summary>errors.As for *ProtoError.</summary>
    public static ProtoError? As(Exception? err)
    {
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (e is ProtoException p)
            {
                return p.Error;
            }
        }
        return null;
    }

    /// <summary>NewErrorf with preformatted text.</summary>
    public static ProtoException New(string code, string message) => ProtoException.New(code, message);
}

/// <summary>One decoded wire message.</summary>
public struct Frame
{
    public FrameType Type;
    public FrameFlags Flags;
    public Channel Channel;
    public uint StreamID;
    public ReadOnlyMemory<byte> Payload;
    public int[]? FDs;
}

public static partial class ControlProtocol
{
    [ThreadStatic]
    private static ZstandardDecoder? t_dec;

    /// <summary>
    /// WriteFrame: encodes and writes one frame to w. A DATA payload with
    /// CompressedZstd is compressed first, and sent plain when that does not
    /// shrink it.
    /// </summary>
    public static void WriteFrame(IoStream w, in Frame f, int maxPayload)
    {
        if (maxPayload <= 0 || maxPayload > AbsoluteMaxFrameBytes)
        {
            maxPayload = DefaultMaxFrameBytes;
        }
        ReadOnlySpan<byte> payload = f.Payload.Span;
        FrameFlags flags = f.Flags;
        if (payload.Length > maxPayload)
        {
            throw TooLarge(payload.Length, maxPayload);
        }
        byte[]? rented = null;
        try
        {
            if ((flags & FrameFlags.CompressedZstd) != 0)
            {
                if (f.Type != FrameType.Data)
                {
                    throw new RunscException("control: zstd compression is only permitted on DATA frames");
                }
                if (payload.Length > 0)
                {
                    rented = ArrayPool<byte>.Shared.Rent((int)ZstandardEncoder.GetMaxCompressedLength(payload.Length));
                    if (ZstandardEncoder.TryCompress(payload, rented, out int n, 1, 0) && n < payload.Length)
                    {
                        payload = rented.AsSpan(0, n);
                    }
                    else
                    {
                        flags &= ~FrameFlags.CompressedZstd;
                    }
                }
                else
                {
                    flags &= ~FrameFlags.CompressedZstd;
                }
            }
            if (payload.Length > maxPayload)
            {
                throw TooLarge(payload.Length, maxPayload);
            }
            Span<byte> hdr = stackalloc byte[FrameHeaderSize];
            PutHeader(hdr, f.Type, flags, f.Channel, f.StreamID, (uint)payload.Length);
            w.Write(hdr);
            if (payload.Length > 0)
            {
                w.Write(payload);
            }
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    internal static void PutHeader(Span<byte> hdr, FrameType type, FrameFlags flags, Channel ch, uint streamID, uint length)
    {
        hdr[0] = (byte)type;
        hdr[1] = (byte)flags;
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..], (ushort)ch);
        BinaryPrimitives.WriteUInt32BigEndian(hdr[4..], streamID);
        BinaryPrimitives.WriteUInt32BigEndian(hdr[8..], length);
    }

    private static RunscException TooLarge(long n, int max) =>
        new($"{ControlErrors.FrameTooLarge.Message}: {n} > {max}", ControlErrors.FrameTooLarge);

    /// <summary>
    /// ReadFrame: reads and decodes one frame from r, bounding both the wire
    /// length and the decompressed length by maxPayload.
    /// </summary>
    public static Frame ReadFrame(IoStream r, int maxPayload)
    {
        if (maxPayload <= 0 || maxPayload > AbsoluteMaxFrameBytes)
        {
            maxPayload = DefaultMaxFrameBytes;
        }
        Span<byte> hdr = stackalloc byte[FrameHeaderSize];
        ReadFull(r, hdr);
        var frameType = (FrameType)hdr[0];
        var flags = (FrameFlags)hdr[1];
        if ((flags & FrameFlags.CompressedZstd) != 0 && frameType != FrameType.Data)
        {
            throw new RunscException("control: zstd compression is only permitted on DATA frames");
        }
        // Go converts the uint32 to a 64-bit int, so it is never negative.
        long length = BinaryPrimitives.ReadUInt32BigEndian(hdr[8..]);
        if (length > maxPayload)
        {
            throw TooLarge(length, maxPayload);
        }
        byte[]? payload = null;
        if (length > 0)
        {
            payload = new byte[length];
            ReadFull(r, payload);
        }
        if ((flags & FrameFlags.CompressedZstd) != 0 && payload is not null)
        {
            byte[] decoded = Decompress(payload);
            if (decoded.Length > maxPayload)
            {
                throw new RunscException($"{ControlErrors.FrameTooLarge.Message}: decompressed {decoded.Length} > {maxPayload}", ControlErrors.FrameTooLarge);
            }
            payload = decoded;
            flags &= ~FrameFlags.CompressedZstd;
        }
        return new Frame
        {
            Type = frameType,
            Flags = flags,
            Channel = (Channel)BinaryPrimitives.ReadUInt16BigEndian(hdr[2..]),
            StreamID = BinaryPrimitives.ReadUInt32BigEndian(hdr[4..]),
            Payload = payload,
        };
    }

    /// <summary>io.ReadFull: io.EOF when nothing was read, io.ErrUnexpectedEOF when part was.</summary>
    internal static void ReadFull(IoStream r, Span<byte> buf)
    {
        int got = 0;
        while (got < buf.Length)
        {
            int n = r.Read(buf[got..]);
            if (n <= 0)
            {
                throw ControlErrors.Wrap(got == 0 ? ControlErrors.EOF : ControlErrors.UnexpectedEOF);
            }
            got += n;
        }
    }

    // klauspost's decoder runs with a 4 MiB window and 8 MiB of memory.
    private const int MaxDecodedBytes = AbsoluteMaxFrameBytes * 2;

    private static byte[] Decompress(byte[] src)
    {
        ZstandardDecoder dec = t_dec ??= new ZstandardDecoder(22);
        dec.Reset();
        byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Min(MaxDecodedBytes + 1, Math.Max(src.Length * 4, 4096)));
        int total = 0;
        int consumedTotal = 0;
        try
        {
            while (true)
            {
                OperationStatus st = dec.Decompress(src.AsSpan(consumedTotal), buf.AsSpan(total), out int consumed, out int written);
                consumedTotal += consumed;
                total += written;
                if (total > MaxDecodedBytes)
                {
                    throw new RunscException("control: decode zstd frame: decompressed size exceeds configured limit");
                }
                switch (st)
                {
                    case OperationStatus.Done:
                        if (consumedTotal != src.Length)
                        {
                            // klauspost decodes concatenated frames; libzstd
                            // stops at each frame end.
                            dec.Reset();
                            continue;
                        }
                        return buf.AsSpan(0, total).ToArray();
                    case OperationStatus.DestinationTooSmall:
                    {
                        byte[] bigger = ArrayPool<byte>.Shared.Rent(Math.Min(MaxDecodedBytes + 1, buf.Length * 2));
                        buf.AsSpan(0, total).CopyTo(bigger);
                        ArrayPool<byte>.Shared.Return(buf);
                        buf = bigger;
                        continue;
                    }
                    case OperationStatus.NeedMoreData:
                        throw new RunscException("control: decode zstd frame: unexpected EOF");
                    default:
                        throw new RunscException("control: decode zstd frame: invalid input");
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }
}
