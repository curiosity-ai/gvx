// Port of pkg/sentry/state/stateipc/stateipc.go, common.go, and
// common_unsafe.go: the urpc message types and the Flipcall datagram layout
// shared by AsyncFileClient and AsyncFileServer.
//
// Go casts pointers into the packet window. The port reads and writes the
// same little-endian layouts with BinaryPrimitives at a cursor offset.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Sentry.State.Stateipc;

/// <summary>The request of AsyncFileServer.Open (Go: OpenRequest).</summary>
public sealed class OpenRequest
{
    /// <summary>The pathname of the file being opened.</summary>
    [JsonPropertyName("path")]
    public string Path { get; set; } = "";

    /// <summary>The open mode: OpenModeRead or OpenModeWrite.</summary>
    [JsonPropertyName("mode")]
    public long Mode { get; set; }
}

/// <summary>The response of AsyncFileServer.Open (Go: OpenResponse).</summary>
public sealed class OpenResponse : UrpcFilePayload
{
    /// <summary>The handle of the opened server file.</summary>
    [JsonPropertyName("handle")]
    public uint Handle { get; set; }

    /// <summary>The most bytes per read or write request.</summary>
    [JsonPropertyName("max_io_bytes")]
    public uint MaxIOBytes { get; set; }

    /// <summary>The most file ranges per read or write request.</summary>
    [JsonPropertyName("max_ranges")]
    public uint MaxRanges { get; set; }

    /// <summary>The most parallel read or write requests.</summary>
    [JsonPropertyName("max_parallel")]
    public uint MaxParallel { get; set; }

    /// <summary>The offset into Files[0] at which the packet window begins.</summary>
    [JsonPropertyName("packet_window_offset")]
    public long PacketWindowOffset { get; set; }

    /// <summary>The length of the packet window in Files[0].</summary>
    [JsonPropertyName("packet_window_length")]
    public long PacketWindowLength { get; set; }
}

/// <summary>The request of AsyncFileServer.Close (Go: CloseRequest).</summary>
public sealed class CloseRequest
{
    [JsonPropertyName("handle")]
    public uint Handle { get; set; }
}

/// <summary>The response of AsyncFileServer.Close (Go: CloseResponse).</summary>
public sealed class CloseResponse;

/// <summary>The request of AsyncFileServer.RegisterClientFile (Go: RegisterClientFileRequest).</summary>
public sealed class RegisterClientFileRequest : UrpcFilePayload
{
    /// <summary>The handle of the opened server file the client file is for.</summary>
    [JsonPropertyName("handle")]
    public uint Handle { get; set; }

    /// <summary>The number of bytes of the file to register.</summary>
    [JsonPropertyName("size")]
    public ulong Size { get; set; }

    /// <summary>The client file must be writable; set when the server file is opened for reading.</summary>
    [JsonPropertyName("writable")]
    public bool Writable { get; set; }

    /// <summary>Configures registered ranges in the file.</summary>
    [JsonPropertyName("settings"), JsonConverter(typeof(SettingsJsonConverter))]
    public ClientFileRangeSetting[]? Settings { get; set; }
}

/// <summary>The response of AsyncFileServer.RegisterClientFile (Go: RegisterClientFileResponse).</summary>
public sealed class RegisterClientFileResponse
{
    /// <summary>The registered client file handle.</summary>
    [JsonPropertyName("handle")]
    public uint Handle { get; set; }
}

/// <summary>Source-generated contracts for the stateipc messages, with Go's decoding rules.</summary>
[JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(OpenRequest))]
[JsonSerializable(typeof(OpenResponse))]
[JsonSerializable(typeof(CloseRequest))]
[JsonSerializable(typeof(CloseResponse))]
[JsonSerializable(typeof(RegisterClientFileRequest))]
[JsonSerializable(typeof(RegisterClientFileResponse))]
public sealed partial class StateipcJson : JsonSerializerContext;

/// <summary>
/// []stateio.ClientFileRangeSetting: memmap.FileRange is embedded, so its
/// Start and End sit next to Property.
/// </summary>
public sealed class SettingsJsonConverter : JsonConverter<ClientFileRangeSetting[]>
{
    public override bool HandleNull => true;

    public override ClientFileRangeSetting[]? Read(ref Utf8JsonReader r, Type typeToConvert, JsonSerializerOptions options)
    {
        if (r.TokenType == JsonTokenType.Null)
        {
            return null;
        }
        var list = new List<ClientFileRangeSetting>();
        while (r.Read() && r.TokenType != JsonTokenType.EndArray)
        {
            ulong start = 0, end = 0;
            long prop = 0;
            while (r.Read() && r.TokenType != JsonTokenType.EndObject)
            {
                string k = r.GetString()!;
                r.Read();
                if (string.Equals(k, "Start", StringComparison.OrdinalIgnoreCase))
                {
                    start = r.GetUInt64();
                }
                else if (string.Equals(k, "End", StringComparison.OrdinalIgnoreCase))
                {
                    end = r.GetUInt64();
                }
                else if (string.Equals(k, "Property", StringComparison.OrdinalIgnoreCase))
                {
                    prop = r.GetInt64();
                }
                else
                {
                    r.Skip();
                }
            }
            list.Add(new ClientFileRangeSetting(new FileRange(start, end), (ClientFileRangeProperty)prop));
        }
        return [.. list];
    }

    public override void Write(Utf8JsonWriter w, ClientFileRangeSetting[]? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            w.WriteNullValue();
            return;
        }
        w.WriteStartArray();
        foreach (ClientFileRangeSetting s in value)
        {
            w.WriteStartObject();
            w.WriteNumber("Start", s.FileRange.Start);
            w.WriteNumber("End", s.FileRange.End);
            w.WriteNumber("Property", (long)s.Property);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }
}

/// <summary>Package constants and helpers of stateipc.</summary>
public static class Stateipc
{
    /// <summary>Makes the zero value of OpenRequest.Mode invalid.</summary>
    public const long OpenModeInvalid = 0;

    /// <summary>The file is opened for reading.</summary>
    public const long OpenModeRead = 1;

    /// <summary>The file is opened for writing.</summary>
    public const long OpenModeWrite = 2;

    // Bounds on MaxRanges and MaxParallel that keep sizes within uint32.
    internal const uint MaxMaxRanges = 32 << 10;
    internal const uint MaxMaxParallel = 4 << 10;

    // Datagram layouts (Go struct sizes).
    internal const int ReadRequestHeaderSize = 8;
    internal const int ReadSubmissionHeaderSize = 24;
    internal const int WriteRequestHeaderSize = 16;
    internal const int WriteSubmissionHeaderSize = 16;
    internal const int IOResponseHeaderSize = 8;
    internal const int IOCompletionSize = 12;
    internal const int FileRangeSize = 16;

    /// <summary>
    /// Returns the datagram size a Flipcall connection needs for the given
    /// limits (Go: getDataSize). Throws for an unknown mode or a size that
    /// overflows uint32.
    /// </summary>
    public static uint GetDataSize(uint maxRanges, uint maxParallel, long mode)
    {
        ulong maxReqSize = mode switch
        {
            OpenModeRead => ReadRequestHeaderSize + (ulong)maxParallel * (ReadSubmissionHeaderSize + (ulong)maxRanges * FileRangeSize),
            OpenModeWrite => WriteRequestHeaderSize + (ulong)maxParallel * (WriteSubmissionHeaderSize + (ulong)maxRanges * FileRangeSize),
            _ => throw new InvalidOperationException($"unknown open mode {mode}"),
        };
        ulong maxRespSize = IOResponseHeaderSize + (ulong)maxParallel * IOCompletionSize;
        if (maxReqSize > uint.MaxValue || maxRespSize > uint.MaxValue)
        {
            throw new InvalidOperationException($"maxReqSize={maxReqSize} or maxRespSize={maxRespSize} overflows uint32 for maxRanges={maxRanges}, maxParallel={maxParallel}");
        }
        return (uint)Math.Max(maxReqSize, maxRespSize);
    }

    /// <summary>
    /// Converts an error to the int32 errno sent over the I/O connection
    /// (Go: ioErrnoFromError): 0 for none, -1 for EOF, the errno for an
    /// errno, else EIO.
    /// </summary>
    public static int IOErrnoFromError(Errno err, string errKind)
    {
        if (err == Errno.NOERRNO)
        {
            return 0;
        }
        if (err is GoErr.EOF or GoErr.UnexpectedEOF)
        {
            return -1;
        }
        if ((uint)err < GoErr.Base)
        {
            return (int)err;
        }
        Log.Infof($"Returning EIO for {errKind} error: {err.Message()}");
        return (int)Errno.EIO;
    }

    /// <summary>
    /// Converts an int32 errno from the I/O connection to an error (Go:
    /// ioErrorFromErrno). Unknown negative values give
    /// <see cref="ErrUnknownErrno"/>; see <see cref="UnknownErrnoMessage"/>.
    /// </summary>
    public static Errno IOErrorFromErrno(int errno)
    {
        if (errno == 0)
        {
            return Errno.NOERRNO;
        }
        if (errno == -1)
        {
            return GoErr.EOF;
        }
        if (errno > 0)
        {
            return (Errno)(uint)errno;
        }
        return ErrUnknownErrno;
    }

    /// <summary>The error for an unknown negative errno on the I/O connection.</summary>
    public const Errno ErrUnknownErrno = (Errno)(GoErr.Base + 0x301);

    /// <summary>Go's text for an unknown errno: "unknown stateipc &lt;kind&gt; errno &lt;n&gt;".</summary>
    public static string UnknownErrnoMessage(string errKind, int errno) => $"unknown stateipc {errKind} errno {errno}";
}

/// <summary>
/// A flipcall.Endpoint for file I/O with a cursor into the datagram (Go:
/// ioEndpoint). A cursor of -1 marks "unset or at the end of the window".
/// </summary>
internal sealed class IOEndpoint
{
    public readonly Endpoint Ep = new();

    private int _pos = -1;

    public Span<byte> Data => Ep.Data;

    public void Destroy()
    {
        _pos = -1;
        Ep.Destroy();
    }

    // Headers live at the start of the datagram.
    public uint ReadMinCompletions
    {
        get => BinaryPrimitives.ReadUInt32LittleEndian(Data);
    }

    public void WriteReadRequestHeader(uint minCompletions)
    {
        Span<byte> d = Data;
        BinaryPrimitives.WriteUInt32LittleEndian(d, minCompletions);
        BinaryPrimitives.WriteUInt32LittleEndian(d[4..], 0);
    }

    public void WriteWriteRequestHeader(uint minCompletions, uint finalize, ulong reserve)
    {
        Span<byte> d = Data;
        BinaryPrimitives.WriteUInt32LittleEndian(d, minCompletions);
        BinaryPrimitives.WriteUInt32LittleEndian(d[4..], finalize);
        BinaryPrimitives.WriteUInt64LittleEndian(d[8..], reserve);
    }

    public void ReadWriteRequestHeader(out uint minCompletions, out uint finalize, out ulong reserve)
    {
        Span<byte> d = Data;
        minCompletions = BinaryPrimitives.ReadUInt32LittleEndian(d);
        finalize = BinaryPrimitives.ReadUInt32LittleEndian(d[4..]);
        reserve = BinaryPrimitives.ReadUInt64LittleEndian(d[8..]);
    }

    public int ResponseErrno
    {
        get => BinaryPrimitives.ReadInt32LittleEndian(Data);
        set
        {
            Span<byte> d = Data;
            BinaryPrimitives.WriteInt32LittleEndian(d, value);
            BinaryPrimitives.WriteUInt32LittleEndian(d[4..], 0);
        }
    }

    public void ResetForReadSubmissions() => _pos = Stateipc.ReadRequestHeaderSize;

    public void ResetForWriteSubmissions() => _pos = Stateipc.WriteRequestHeaderSize;

    public void ResetForCompletions() => _pos = Stateipc.IOResponseHeaderSize;

    public void WriteReadSubmissionHeader(uint id, long offset, uint dstHandle, uint numRanges)
    {
        Span<byte> d = Data.Slice(PtrAdd(Stateipc.ReadSubmissionHeaderSize), Stateipc.ReadSubmissionHeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(d, id);
        BinaryPrimitives.WriteUInt32LittleEndian(d[4..], 0);
        BinaryPrimitives.WriteInt64LittleEndian(d[8..], offset);
        BinaryPrimitives.WriteUInt32LittleEndian(d[16..], dstHandle);
        BinaryPrimitives.WriteUInt32LittleEndian(d[20..], numRanges);
    }

    public void ScanReadSubmissionHeader(out uint id, out long offset, out uint dstHandle, out uint numRanges)
    {
        ReadOnlySpan<byte> d = Data.Slice(PtrAdd(Stateipc.ReadSubmissionHeaderSize), Stateipc.ReadSubmissionHeaderSize);
        id = BinaryPrimitives.ReadUInt32LittleEndian(d);
        offset = BinaryPrimitives.ReadInt64LittleEndian(d[8..]);
        dstHandle = BinaryPrimitives.ReadUInt32LittleEndian(d[16..]);
        numRanges = BinaryPrimitives.ReadUInt32LittleEndian(d[20..]);
    }

    public void WriteWriteSubmissionHeader(uint id, uint srcHandle, uint numRanges)
    {
        Span<byte> d = Data.Slice(PtrAdd(Stateipc.WriteSubmissionHeaderSize), Stateipc.WriteSubmissionHeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(d, id);
        BinaryPrimitives.WriteUInt32LittleEndian(d[4..], srcHandle);
        BinaryPrimitives.WriteUInt32LittleEndian(d[8..], numRanges);
        BinaryPrimitives.WriteUInt32LittleEndian(d[12..], 0);
    }

    public void ScanWriteSubmissionHeader(out uint id, out uint srcHandle, out uint numRanges)
    {
        ReadOnlySpan<byte> d = Data.Slice(PtrAdd(Stateipc.WriteSubmissionHeaderSize), Stateipc.WriteSubmissionHeaderSize);
        id = BinaryPrimitives.ReadUInt32LittleEndian(d);
        srcHandle = BinaryPrimitives.ReadUInt32LittleEndian(d[4..]);
        numRanges = BinaryPrimitives.ReadUInt32LittleEndian(d[8..]);
    }

    /// <summary>Writes ranges at the cursor and advances past them.</summary>
    public void WriteFileRanges(ReadOnlySpan<FileRange> frs)
    {
        Span<byte> d = Data.Slice(PtrAdd(checked(frs.Length * Stateipc.FileRangeSize)), frs.Length * Stateipc.FileRangeSize);
        for (int i = 0; i < frs.Length; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(d[(16 * i)..], frs[i].Start);
            BinaryPrimitives.WriteUInt64LittleEndian(d[(16 * i + 8)..], frs[i].End);
        }
    }

    /// <summary>Reads numRanges ranges at the cursor into dst and advances past them.</summary>
    public void ScanFileRanges(uint numRanges, Span<FileRange> dst)
    {
        int n = (int)numRanges;
        ReadOnlySpan<byte> d = Data.Slice(PtrAdd((long)numRanges * Stateipc.FileRangeSize), n * Stateipc.FileRangeSize);
        for (int i = 0; i < n; i++)
        {
            dst[i] = new FileRange(BinaryPrimitives.ReadUInt64LittleEndian(d[(16 * i)..]), BinaryPrimitives.ReadUInt64LittleEndian(d[(16 * i + 8)..]));
        }
    }

    public void WriteCompletion(uint id, uint n, int errno)
    {
        Span<byte> d = Data.Slice(PtrAdd(Stateipc.IOCompletionSize), Stateipc.IOCompletionSize);
        BinaryPrimitives.WriteUInt32LittleEndian(d, id);
        BinaryPrimitives.WriteUInt32LittleEndian(d[4..], n);
        BinaryPrimitives.WriteInt32LittleEndian(d[8..], errno);
    }

    public void ScanCompletion(out uint id, out uint n, out int errno)
    {
        ReadOnlySpan<byte> d = Data.Slice(PtrAdd(Stateipc.IOCompletionSize), Stateipc.IOCompletionSize);
        id = BinaryPrimitives.ReadUInt32LittleEndian(d);
        n = BinaryPrimitives.ReadUInt32LittleEndian(d[4..]);
        errno = BinaryPrimitives.ReadInt32LittleEndian(d[8..]);
    }

    // Advances the cursor by n bytes and returns its previous value. Reaching
    // the end of the datagram exactly leaves the cursor unset, as Go does.
    private int PtrAdd(long n)
    {
        int pos = _pos;
        if (pos < 0)
        {
            ThrowUnset();
        }
        long end = pos + n;
        long cap = Ep.DataCap;
        if (end == cap)
        {
            _pos = -1;
        }
        else if (end > cap)
        {
            ThrowOutside(n, end, cap);
        }
        else
        {
            _pos = (int)end;
        }
        return pos;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowUnset() =>
        throw new InvalidOperationException("stateipc.ioEndpoint.ptr advanced while 0 (missing reset or at end of packet window)");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowOutside(long n, long end, long cap) =>
        throw new InvalidOperationException($"stateipc.ioEndpoint.ptr advanced {n} bytes to offset {end}, outside datagram [0, {cap})");
}
