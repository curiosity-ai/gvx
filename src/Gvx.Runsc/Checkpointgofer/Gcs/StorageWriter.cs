// Port of storage.Writer and httpInternalWriter (cloud.google.com/go/storage
// v1.62.1 writer.go and http_client.go OpenWriter) with the media upload
// code of google.golang.org/api v0.274.0 (gensupport media.go, buffer.go,
// resumable.go, and storage/v1 ObjectsInsertCall). Data flows from Write to
// an upload thread through a synchronous pipe, as Go's io.Pipe does, so a
// failed upload stops a Write after the bytes the upload consumed.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gvx.Errors;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>A synchronous in-memory pipe (Go: io.Pipe).</summary>
internal sealed class GoPipe
{
    /// <summary>io.ErrClosedPipe.</summary>
    internal static readonly IOException ErrClosedPipe = new("io: read/write on closed pipe");

    /// <summary>The marker of a writer closed without error (io.EOF).</summary>
    internal static readonly EndOfStreamException Eof = new("EOF");

    private readonly object _mu = new();
    private Memory<byte> _rbuf;
    private int _rn = -2; // -2: no reader waiting; -1: waiting; >= 0: bytes given.
    private Exception? _werr; // set when the write side closes
    private Exception? _rerr; // set when the read side closes

    /// <summary>Reads into dst; returns 0 with the close error at the end (Go: PipeReader.Read).</summary>
    public int Read(Memory<byte> dst, out Exception? err)
    {
        lock (_mu)
        {
            while (true)
            {
                if (_rn >= 0)
                {
                    int n = _rn;
                    _rn = -2;
                    _rbuf = default;
                    err = null;
                    return n;
                }
                if (_rerr is not null)
                {
                    _rn = -2;
                    err = ErrClosedPipe;
                    return 0;
                }
                if (_werr is not null)
                {
                    _rn = -2;
                    err = _werr;
                    return 0;
                }
                if (_rn == -2)
                {
                    _rbuf = dst;
                    _rn = -1;
                    Monitor.PulseAll(_mu);
                }
                Monitor.Wait(_mu);
            }
        }
    }

    /// <summary>Writes p; blocks until a reader takes all of it or a side closes (Go: PipeWriter.Write).</summary>
    public int Write(ReadOnlySpan<byte> p, out Exception? err)
    {
        int done = 0;
        lock (_mu)
        {
            while (true)
            {
                if (_werr is not null)
                {
                    err = ErrClosedPipe;
                    return done;
                }
                if (_rerr is not null)
                {
                    err = _rerr;
                    return done;
                }
                if (done == p.Length && done != 0)
                {
                    err = null;
                    return done;
                }
                if (_rn == -1)
                {
                    int m = Math.Min(_rbuf.Length, p.Length - done);
                    p.Slice(done, m).CopyTo(_rbuf.Span);
                    done += m;
                    _rn = m;
                    Monitor.PulseAll(_mu);
                    if (done == p.Length)
                    {
                        err = null;
                        return done;
                    }
                }
                Monitor.Wait(_mu);
            }
        }
    }

    /// <summary>Closes the write side; readers then see err, or EOF (Go: PipeWriter.CloseWithError).</summary>
    public void CloseWrite(Exception? err)
    {
        lock (_mu)
        {
            _werr ??= err ?? Eof;
            Monitor.PulseAll(_mu);
        }
    }

    /// <summary>Closes the read side; writers then see err (Go: PipeReader.CloseWithError).</summary>
    public void CloseRead(Exception? err)
    {
        lock (_mu)
        {
            _rerr ??= err ?? ErrClosedPipe;
            Monitor.PulseAll(_mu);
        }
    }
}

/// <summary>Creates an object from written bytes (Go: storage.Writer over HTTP).</summary>
public sealed class StorageWriter
{
    private const int MinUploadChunkSize = 256 << 10;

    /// <summary>The upload chunk size; 0 sends one streamed request (Go: ChunkSize, default 16 MiB).</summary>
    public int ChunkSize { get; set; } = 16 << 20;

    /// <summary>The Content-Type of the object.</summary>
    public string ContentType { get; set; } = "";

    /// <summary>The storage class of the object, or empty.</summary>
    public string StorageClass { get; set; } = "";

    private readonly ObjectHandle _o;
    private readonly CancellationToken _ct;
    private readonly Lock _mu = new();
    private bool _opened;
    private bool _closed;
    private Exception? _err;
    private ObjectAttrs? _obj;
    private GoPipe? _pipe;
    private Thread? _upload;
    private readonly ManualResetEventSlim _donec = new();
    private CancellationTokenRegistration _monitor;
    private uint _fullCrc;
    private int _chunkSize;
    private readonly Lock _crcMu = new();
    private uint? _serverCrc;

    internal StorageWriter(ObjectHandle o, CancellationToken ct)
    {
        _o = o;
        _ct = ct;
    }

    /// <summary>Returns the created object's metadata after a successful Close (Go: Attrs).</summary>
    public ObjectAttrs? Attrs() => _obj;

    /// <summary>Writes p; returns the bytes written and the error, or null (Go: Write).</summary>
    public int Write(ReadOnlySpan<byte> p, out Exception? err)
    {
        Exception? werr;
        bool closed;
        lock (_mu)
        {
            werr = _err;
            closed = _closed;
        }
        if (werr is not null)
        {
            err = werr;
            return 0;
        }
        if (closed)
        {
            err = new StorageException("storage: Writer is closed");
            return 0;
        }
        if (!_opened && OpenWriter() is { } oerr)
        {
            err = oerr;
            return 0;
        }
        if (_chunkSize == 0)
        {
            _fullCrc = Crc32C(_fullCrc, p);
        }
        int n = _pipe!.Write(p, out Exception? perr);
        err = WrapWriteError(perr);
        return n;
    }

    private Exception? WrapWriteError(Exception? err)
    {
        if (err is null)
        {
            return null;
        }
        lock (_mu)
        {
            return _err is ContextCanceledException ? _err : err;
        }
    }

    /// <summary>Completes the upload and returns its error, or null (Go: Close).</summary>
    public Exception? Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return _err;
            }
        }
        if (!_opened && OpenWriter() is { } oerr)
        {
            return oerr;
        }
        _pipe!.CloseWrite(null);
        if (_chunkSize == 0)
        {
            // Go: httpInternalWriter.validateChecksumFromServer.
            _donec.Wait();
            lock (_crcMu)
            {
                if (_serverCrc is { } sc && sc != _fullCrc)
                {
                    return new StorageException($"storage: object checksum mismatch: computed {GoText.Quote(EncodeUint32(_fullCrc))}, server {GoText.Quote(EncodeUint32(sc))}; the bucket may contain corrupted object");
                }
            }
        }
        _donec.Wait();
        _monitor.Dispose();
        lock (_mu)
        {
            _closed = true;
            return _err;
        }
    }

    // Go: openWriter.
    private Exception? OpenWriter()
    {
        if (ChunkSize < 0)
        {
            return new StorageException("storage: Writer.ChunkSize must be non-negative");
        }
        if (_ct.IsCancellationRequested)
        {
            return new ContextCanceledException();
        }
        _chunkSize = ChunkSize;
        if (_chunkSize % MinUploadChunkSize != 0)
        {
            _chunkSize += MinUploadChunkSize - (_chunkSize % MinUploadChunkSize);
        }
        _pipe = new GoPipe();
        _upload = new Thread(UploadMain) { IsBackground = true, Name = "gcs-upload" };
        _upload.Start();
        _opened = true;
        // Go: monitorCancel.
        _monitor = _ct.Register(() =>
        {
            if (_donec.IsSet)
            {
                return;
            }
            var c = new ContextCanceledException();
            lock (_mu)
            {
                _err = c;
            }
            _pipe.CloseWrite(c);
        });
        return null;
    }

    private void SetError(Exception e)
    {
        lock (_mu)
        {
            _err = e;
        }
    }

    // The goroutine of httpStorageClient.OpenWriter.
    private void UploadMain()
    {
        try
        {
            ObjectAttrs o = Insert();
            if (_chunkSize == 0)
            {
                lock (_crcMu)
                {
                    _serverCrc = o.CRC32C;
                }
            }
            _obj = o;
        }
        catch (Exception e)
        {
            Exception err = e is OperationCanceledException && e is not ContextCanceledException ? new ContextCanceledException() : e;
            SetError(err);
            _pipe!.CloseRead(err);
        }
        finally
        {
            _donec.Set();
        }
    }

    // The metadata JSON of the insert call (Go: raw.Object field order).
    private string Metadata(string crc32c)
    {
        var sb = new StringBuilder("{\"bucket\":");
        sb.Append(StorageClient.JsonString(_o.BucketName()));
        if (ContentType.Length != 0)
        {
            sb.Append(",\"contentType\":").Append(StorageClient.JsonString(ContentType));
        }
        if (crc32c.Length != 0)
        {
            sb.Append(",\"crc32c\":").Append(StorageClient.JsonString(crc32c));
        }
        sb.Append(",\"name\":").Append(StorageClient.JsonString(_o.ObjectName()));
        if (StorageClass.Length != 0)
        {
            sb.Append(",\"storageClass\":").Append(StorageClient.JsonString(StorageClass));
        }
        sb.Append("}\n");
        return sb.ToString();
    }

    // Go: ObjectsInsertCall.Do with Media.
    private ObjectAttrs Insert()
    {
        StorageClient c = _o.BucketHandle.Client;
        if (_chunkSize == 0)
        {
            // Go: PrepareUpload without chunking: one multipart request
            // that streams the pipe.
            return InsertMultipart(c, Metadata(""), new PipeMedia(_pipe!));
        }
        var mb = new MediaBuffer(_pipe!, _chunkSize);
        Exception? first = mb.Chunk(out _, out _, out _);
        if (first is EndOfStreamException)
        {
            mb.Chunk(out ReadOnlyMemory<byte> data, out _, out _);
            return InsertMultipart(c, Metadata(EncodeUint32(mb.FullCrc)), new BytesMedia(data));
        }
        // Resumable upload: the session request, then the chunks.
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(_o.UploadUrl("resumable")));
        req.Headers.TryAddWithoutValidation("User-Agent", StorageClient.UserAgent);
        req.Headers.TryAddWithoutValidation("X-Goog-Api-Client", StorageClient.XGoogDefault);
        req.Headers.TryAddWithoutValidation("X-Upload-Content-Type", ContentType);
        req.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(Metadata("")));
        req.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
        string location;
        using (HttpResponseMessage resp = c.Send(req, _ct))
        {
            string body = StorageClient.ReadBody(resp, _ct);
            int status = (int)resp.StatusCode;
            if (status is < 200 or > 299)
            {
                throw GoogleApiException.FromResponse(status, body);
            }
            location = resp.Headers.Location?.OriginalString ?? "";
        }
        return UploadResumable(c, location, mb);
    }

    private ObjectAttrs InsertMultipart(StorageClient c, string meta, MediaSource media)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(_o.UploadUrl("multipart")));
        req.Headers.TryAddWithoutValidation("User-Agent", StorageClient.UserAgent);
        req.Headers.TryAddWithoutValidation("X-Goog-Api-Client", StorageClient.XGoogDefault);
        var content = new MultipartRelated(meta, ContentType, media);
        req.Content = content;
        HttpResponseMessage resp;
        try
        {
            resp = c.Send(req, _ct);
        }
        catch (Exception) when (content.Failure is not null)
        {
            throw content.Failure;
        }
        using (resp)
        {
            return ParseResponse(resp);
        }
    }

    private ObjectAttrs ParseResponse(HttpResponseMessage resp)
    {
        string body = StorageClient.ReadBody(resp, _ct);
        int status = (int)resp.StatusCode;
        if (status is < 200 or > 299)
        {
            throw GoogleApiException.FromResponse(status, body);
        }
        using JsonDocument doc = JsonDocument.Parse(body);
        return StorageClient.ParseObject(doc.RootElement);
    }

    // Go: ResumableUpload.Upload.
    private ObjectAttrs UploadResumable(StorageClient c, string uri, MediaBuffer mb)
    {
        while (true)
        {
            Exception? err = mb.Chunk(out ReadOnlyMemory<byte> chunk, out long off, out int size);
            bool done = err is EndOfStreamException;
            if (!done && err is not null)
            {
                throw err;
            }
            HttpResponseMessage resp = UploadChunkWithRetries(c, uri, mb, chunk, off, size, done, out int attempts, out Exception? cerr);
            if (cerr is not null)
            {
                resp?.Dispose();
                if (attempts > 1)
                {
                    throw new StorageException($"chunk upload failed after {attempts} attempts, final error: {cerr.Message}", cerr);
                }
                throw cerr;
            }
            using (resp)
            {
                if (resp.Headers.TryGetValues("X-Http-Status-Code-Override", out IEnumerable<string>? ov) && ov.First() == "308")
                {
                    mb.Next();
                    continue;
                }
                return ParseResponse(resp);
            }
        }
    }

    // Go: ResumableUpload.uploadChunkWithRetries and doUploadRequest.
    private HttpResponseMessage UploadChunkWithRetries(StorageClient c, string uri, MediaBuffer mb, ReadOnlyMemory<byte> chunk, long off, int size, bool final, out int attempts, out Exception? err)
    {
        var bo = new GaxBackoff(100_000_000);
        long deadline = Environment.TickCount64 + 32_000;
        attempts = 1;
        string invocationID = Guid.NewGuid().ToString();
        long pause = 0;
        HttpResponseMessage? resp = null;
        err = null;
        while (true)
        {
            if (pause > 0)
            {
                long left = deadline - Environment.TickCount64;
                long ms = pause / 1_000_000;
                if (ms >= left)
                {
                    if (left > 0 && _ct.WaitHandle.WaitOne(TimeSpan.FromMilliseconds(left)))
                    {
                        err ??= new ContextCanceledException();
                    }
                    return resp!;
                }
                if (_ct.WaitHandle.WaitOne(TimeSpan.FromTicks(pause / 100)))
                {
                    err ??= new ContextCanceledException();
                    return resp!;
                }
            }
            if (_ct.IsCancellationRequested)
            {
                err ??= new ContextCanceledException();
                return resp!;
            }
            resp?.Dispose();
            resp = null;
            err = null;
            var req = new HttpRequestMessage(HttpMethod.Post, new Uri(uri));
            string contentRange = final
                ? size == 0 ? $"bytes */{off}" : $"bytes {off}-{off + size - 1}/{off + size}"
                : $"bytes {off}-{off + size - 1}/*";
            req.Content = new ReadOnlyMemoryContent(chunk);
            req.Content.Headers.TryAddWithoutValidation("Content-Range", contentRange);
            req.Content.Headers.TryAddWithoutValidation("Content-Type", ContentType);
            req.Headers.TryAddWithoutValidation("User-Agent", StorageClient.UserAgent);
            req.Headers.TryAddWithoutValidation("X-Goog-Api-Client", $"{StorageClient.XGoogGdcl} gccl-invocation-id/{invocationID} gccl-attempt-count/{attempts}");
            req.Headers.TryAddWithoutValidation("X-Goog-Gcs-Idempotency-Token", invocationID);
            req.Headers.TryAddWithoutValidation("X-GUploader-No-308", "yes");
            if (final)
            {
                req.Headers.TryAddWithoutValidation("X-Goog-Hash", "crc32c=" + EncodeUint32(mb.FullCrc));
            }
            int status = 0;
            try
            {
                resp = c.Send(req, _ct);
                status = (int)resp.StatusCode;
            }
            catch (Exception e) when (e is HttpRequestException or IOException or ContextCanceledException)
            {
                err = e;
            }
            finally
            {
                req.Dispose();
            }
            if (status == 308)
            {
                resp?.Dispose();
                err = new StorageException("unexpected 308 response status code");
                return null!;
            }
            bool retry = status is >= 500 and <= 599 or 429 or 408 || err is HttpRequestException or IOException;
            if (retry)
            {
                attempts++;
                pause = bo.Pause();
                continue;
            }
            if (err is null && resp is not null && (status is < 200 or > 299))
            {
                // CheckResponse happens in Do for the final answer; a
                // failed chunk answer is returned as it is.
                return resp;
            }
            return resp!;
        }
    }

    internal static string EncodeUint32(uint u)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, u);
        return Convert.ToBase64String(b);
    }

    internal static uint Crc32C(uint crc, ReadOnlySpan<byte> data) => Crc32CUpdate(crc, data);

    private static readonly uint[] s_crcTable = MakeTable();

    private static uint[] MakeTable()
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0x82F63B78u ^ (c >> 1) : c >> 1;
            }
            t[i] = c;
        }
        return t;
    }

    // Go: crc32.Update with the Castagnoli table.
    internal static uint Crc32CUpdate(uint crc, ReadOnlySpan<byte> p)
    {
        crc = ~crc;
        foreach (byte b in p)
        {
            crc = s_crcTable[(byte)crc ^ b] ^ (crc >> 8);
        }
        return ~crc;
    }

    /// <summary>The media of a multipart upload.</summary>
    internal abstract class MediaSource
    {
        public abstract void CopyTo(Stream s);
    }

    private sealed class BytesMedia(ReadOnlyMemory<byte> data) : MediaSource
    {
        public override void CopyTo(Stream s) => s.Write(data.Span);
    }

    private sealed class PipeMedia(GoPipe pipe) : MediaSource
    {
        public override void CopyTo(Stream s)
        {
            byte[] buf = new byte[32 << 10];
            while (true)
            {
                int n = pipe.Read(buf, out Exception? err);
                if (n > 0)
                {
                    s.Write(buf, 0, n);
                }
                if (err is EndOfStreamException)
                {
                    return;
                }
                if (err is not null)
                {
                    throw new MediaException(err);
                }
            }
        }
    }

    private sealed class MediaException(Exception inner) : IOException(inner.Message, inner);

    /// <summary>A multipart/related body (Go: gensupport.CombineBodyMedia).</summary>
    private sealed class MultipartRelated : HttpContent
    {
        private readonly string _boundary;
        private readonly string _meta;
        private readonly string _mediaType;
        private readonly MediaSource _media;

        public Exception? Failure { get; private set; }

        public MultipartRelated(string meta, string mediaType, MediaSource media)
        {
            // Go: mime/multipart.randomBoundary, 30 random bytes in hex.
            _boundary = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(30));
            _meta = meta;
            _mediaType = mediaType;
            _media = media;
            Headers.TryAddWithoutValidation("Content-Type", "multipart/related; boundary=" + _boundary);
        }

        protected override void SerializeToStream(Stream stream, System.Net.TransportContext? context, CancellationToken cancellationToken)
        {
            // Go: multipart.Writer.CreatePart and Close.
            var head = new StringBuilder();
            head.Append("--").Append(_boundary).Append("\r\nContent-Type: application/json\r\n\r\n").Append(_meta);
            head.Append("\r\n--").Append(_boundary).Append("\r\n");
            if (_mediaType.Length != 0)
            {
                head.Append("Content-Type: ").Append(_mediaType).Append("\r\n");
            }
            head.Append("\r\n");
            stream.Write(Encoding.UTF8.GetBytes(head.ToString()));
            try
            {
                _media.CopyTo(stream);
            }
            catch (MediaException e)
            {
                Failure = e.InnerException;
                throw;
            }
            stream.Write(Encoding.UTF8.GetBytes("\r\n--" + _boundary + "--\r\n"));
        }

        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) =>
            Task.Run(() => SerializeToStream(stream, context, default));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>Buffers media into retryable chunks (Go: gensupport.MediaBuffer with auto checksum).</summary>
    private sealed class MediaBuffer(GoPipe media, int chunkSize)
    {
        private readonly byte[] _chunk = new byte[chunkSize];
        private int _len;
        private Exception? _err;
        private long _off;

        public uint FullCrc { get; private set; }

        public Exception? Chunk(out ReadOnlyMemory<byte> chunk, out long off, out int size)
        {
            if (_err is null && _len == 0)
            {
                _err = LoadChunk();
            }
            chunk = _chunk.AsMemory(0, _len);
            off = _off;
            size = _len;
            return _err;
        }

        private Exception? LoadChunk()
        {
            int read = 0;
            Exception? err = null;
            while (err is null && read < _chunk.Length)
            {
                int n = media.Read(_chunk.AsMemory(read), out err);
                read += n;
            }
            _len = read;
            FullCrc = Crc32CUpdate(FullCrc, _chunk.AsSpan(0, read));
            return err;
        }

        public void Next()
        {
            _off += _len;
            _len = 0;
        }
    }
}
