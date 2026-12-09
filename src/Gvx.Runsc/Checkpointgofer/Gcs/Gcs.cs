// Port of runsc/checkpointgofer/gcs/gcs.go: checkpoint files stored in
// Google Cloud Storage.

using System.Net;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.State.Stateipc;
using CheckpointFilesPkg = Gvx.Sentry.State.CheckpointFiles;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>Constants of package gcs.</summary>
public static class Gcs
{
    internal const int NumMiscFiles = 2; // true for both kernel and filesystem checkpoints

    // Read tuning parameters.
    internal const ulong ManifestFileMaxReadBytes = 1 << 20;
    internal const int ManifestFileMaxReadParallel = 2;
    internal const ulong MiscFileMaxReadBytes = 1 << 20;
    internal const int MiscFileMaxReadParallel = 8;
    internal const ulong PagesFileMaxReadBytes = 16 << 20;
    internal const int PagesFileMaxReadParallel = 160;

    // Write tuning parameters.
    internal const ulong ManifestFileMaxWriteBytes = 2 << 20;
    internal const int ManifestFileMaxWriteParallel = 2;
    internal const ulong MiscFileMaxWriteBytes = 2 << 20;
    internal const int MiscFileMaxWriteParallel = 4;
    internal const ulong PagesFileMaxWriteBytes = 32 << 20;
    internal const int PagesFileMaxWriteParallel = 4;
    internal const int PagesFileMaxPCUWriteParallel = 160;

    /// <summary>The Content-Type of every object this package creates.</summary>
    public const string ContentType = "application/octet-stream";

    internal const int PageSize = 4096;
}

/// <summary>Whether the pages file uses parallel composite upload (Go: ParallelCompositeUploadMode).</summary>
public enum ParallelCompositeUploadMode : byte
{
    /// <summary>Enable it if bucket attributes make it safe.</summary>
    Safe,

    /// <summary>Disable it.</summary>
    Disable,

    /// <summary>Enable it without checking bucket attributes.</summary>
    Force,
}

/// <summary>Options of <see cref="FileServer"/> (Go: FileServerOptions).</summary>
public sealed class FileServerOptions
{
    /// <summary>Enables checkpoint reading.</summary>
    public bool AllowCheckpointReads { get; set; }

    /// <summary>Enables checkpoint writing.</summary>
    public bool AllowCheckpointWrites { get; set; }

    /// <summary>Enables filesystem checkpoint reading.</summary>
    public bool AllowFSCheckpointReads { get; set; }

    /// <summary>Enables filesystem checkpoint writing.</summary>
    public bool AllowFSCheckpointWrites { get; set; }

    /// <summary>Supplies tokens; null uses application default credentials.</summary>
    public ITokenSource? TokenSource { get; set; }

    /// <summary>The GCS bucket.</summary>
    public string Bucket { get; set; } = "";

    /// <summary>Prepended to each file name to form object names.</summary>
    public string ObjectPrefix { get; set; } = "";

    /// <summary>Parallel composite upload of the pages file.</summary>
    public ParallelCompositeUploadMode ParallelCompositeUpload { get; set; }

    /// <summary>
    /// The HTTP handler; null builds a SocketsHttpHandler as Go builds its
    /// http.Transport. Tests inject a fake server here.
    /// </summary>
    public HttpMessageHandler? Handler { get; set; }
}

/// <summary>
/// Serves checkpoint files from GCS (Go: FileServer, a
/// stateipc.AsyncFileServerImpl).
/// </summary>
public sealed class FileServer : IAsyncFileServerImpl
{
    private readonly CancellationTokenSource _ctx;
    private readonly StorageClient _client;
    private readonly bool _allowCheckpointReads;
    private readonly bool _allowCheckpointWrites;
    private readonly bool _allowFSCheckpointReads;
    private readonly bool _allowFSCheckpointWrites;
    private readonly ParallelCompositeUploadMode _pcuMode;
    private readonly BucketHandle _bucket;
    private readonly string _objectPrefix;
    private readonly Thread? _background;
    private readonly Lazy<bool> _pcuEnabled;

    private FileServer(CancellationTokenSource ctx, StorageClient client, FileServerOptions opts)
    {
        _ctx = ctx;
        _client = client;
        _allowCheckpointReads = opts.AllowCheckpointReads;
        _allowCheckpointWrites = opts.AllowCheckpointWrites;
        _allowFSCheckpointReads = opts.AllowFSCheckpointReads;
        _allowFSCheckpointWrites = opts.AllowFSCheckpointWrites;
        _pcuMode = opts.ParallelCompositeUpload;
        _bucket = client.Bucket(opts.Bucket);
        _objectPrefix = opts.ObjectPrefix;
        _pcuEnabled = new Lazy<bool>(ComputeParallelCompositeUploadEnabled, LazyThreadSafetyMode.ExecutionAndPublication);
        if (_allowCheckpointWrites || _allowFSCheckpointWrites)
        {
            _background = new Thread(() => _ = _pcuEnabled.Value) { IsBackground = true, Name = "gcs.FileServer.pcu" };
            _background.Start();
        }
    }

    /// <summary>Returns a new FileServer (Go: NewFileServer). Throws with Go's message on failure.</summary>
    public static FileServer New(CancellationToken ctx, FileServerOptions opts)
    {
        if (opts.Bucket.Length == 0)
        {
            throw new InvalidOperationException("GCS bucket must be specified");
        }
        ITokenSource tokenSrc;
        string universeDomain = "googleapis.com";
        if (opts.TokenSource is not null)
        {
            tokenSrc = opts.TokenSource;
        }
        else
        {
            // There is no devstorage.write_only scope.
            string scope = "https://www.googleapis.com/auth/devstorage.read_only";
            if (opts.AllowCheckpointWrites || opts.AllowFSCheckpointWrites)
            {
                scope = "https://www.googleapis.com/auth/devstorage.read_write";
            }
            DefaultCredentials cred;
            try
            {
                cred = DefaultCredentials.Detect(scope, opts.Handler);
            }
            catch (Exception e) when (e is IOException or InvalidOperationException or HttpRequestException or System.Text.Json.JsonException)
            {
                throw new InvalidOperationException($"failed to obtain default credentials: {e.Message}", e);
            }
            universeDomain = cred.UniverseDomain;
            tokenSrc = cred;
        }

        int maxParallelTotal = 0;
        if (opts.AllowCheckpointReads || opts.AllowFSCheckpointReads)
        {
            int maxParallelRead = Gcs.NumMiscFiles * Gcs.MiscFileMaxReadParallel + Gcs.PagesFileMaxReadParallel;
            if (opts.AllowFSCheckpointReads)
            {
                maxParallelRead += Gcs.ManifestFileMaxReadParallel;
            }
            maxParallelTotal = Math.Max(maxParallelTotal, maxParallelRead);
        }
        if (opts.AllowCheckpointWrites || opts.AllowFSCheckpointWrites)
        {
            int maxParallelWrite = Gcs.NumMiscFiles * Gcs.MiscFileMaxWriteParallel;
            if (opts.AllowFSCheckpointWrites)
            {
                maxParallelWrite += Gcs.ManifestFileMaxWriteParallel;
            }
            maxParallelWrite += opts.ParallelCompositeUpload switch
            {
                ParallelCompositeUploadMode.Disable => Gcs.PagesFileMaxWriteParallel,
                ParallelCompositeUploadMode.Force => Gcs.PagesFileMaxPCUWriteParallel,
                _ => Math.Max(Gcs.PagesFileMaxWriteParallel, Gcs.PagesFileMaxPCUWriteParallel),
            };
            maxParallelTotal = Math.Max(maxParallelTotal, maxParallelWrite);
        }

        // HTTP/1.1 only, for performance, consistent with gcsfuse.
        HttpMessageHandler handler = opts.Handler ?? new SocketsHttpHandler
        {
            MaxConnectionsPerServer = int.MaxValue,
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
            EnableMultipleHttp2Connections = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            AllowAutoRedirect = false,
        };
        _ = maxParallelTotal; // Go: MaxIdleConnsPerHost; SocketsHttpHandler keeps idle connections without a per-host cap.
        var client = new StorageClient(handler, tokenSrc, universeDomain, ownsHandler: opts.Handler is null);
        return new FileServer(CancellationTokenSource.CreateLinkedTokenSource(ctx), client, opts);
    }

    /// <inheritdoc/>
    public void Destroy()
    {
        _ctx.Cancel();
        _background?.Join();
        _client.Dispose();
    }

    private ObjectHandle Open(string path, string what)
    {
        ObjectHandle obj = _bucket.Object(_objectPrefix + path);
        Log.Infof($"Opening gs://{_bucket.BucketName()}/{obj.ObjectName()} for {what}");
        return obj;
    }

    private static UnauthorizedAccessException ErrPermission() => new("permission denied");

    /// <inheritdoc/>
    public IAsyncReader OpenRead(string path)
    {
        // Files other than the pages file are read through BufReader, which
        // does not use MaxRanges > 1.
        switch (path)
        {
            case CheckpointFilesPkg.StateFileName:
                if (!_allowCheckpointReads)
                {
                    Log.Warningf($"gcs.FileServer.OpenRead: attempted to open {GoText.Quote(path)} with allowCheckpointReads disabled");
                    throw ErrPermission();
                }
                return new Reader(_ctx.Token, Open(path, "reading"), Gcs.MiscFileMaxReadBytes, 1, Gcs.MiscFileMaxReadParallel);
            case CheckpointFilesPkg.FSCheckpointManifestFileName:
                if (!_allowFSCheckpointReads)
                {
                    Log.Warningf($"gcs.FileServer.OpenRead: attempted to open {GoText.Quote(path)} with allowFSCheckpointReads disabled");
                    throw ErrPermission();
                }
                return new Reader(_ctx.Token, Open(path, "reading"), Gcs.ManifestFileMaxReadBytes, 1, Gcs.ManifestFileMaxReadParallel);
            case CheckpointFilesPkg.FSCheckpointMultiTarFileName:
                if (!_allowFSCheckpointReads)
                {
                    Log.Warningf($"gcs.FileServer.OpenRead: attempted to open {GoText.Quote(path)} with allowFSCheckpointReads disabled");
                    throw ErrPermission();
                }
                return new Reader(_ctx.Token, Open(path, "reading"), Gcs.MiscFileMaxReadBytes, 1, Gcs.MiscFileMaxReadParallel);
            case CheckpointFilesPkg.PagesMetadataFileName:
                if (!_allowCheckpointReads && !_allowFSCheckpointReads)
                {
                    Log.Warningf($"gcs.FileServer.OpenRead: attempted to open {GoText.Quote(path)} with allowCheckpointReads and allowFSCheckpointReads disabled");
                    throw ErrPermission();
                }
                return new Reader(_ctx.Token, Open(path, "reading"), Gcs.MiscFileMaxReadBytes, 1, Gcs.MiscFileMaxReadParallel);
            case CheckpointFilesPkg.PagesFileName:
            {
                if (!_allowCheckpointReads && !_allowFSCheckpointReads)
                {
                    Log.Warningf($"gcs.FileServer.OpenRead: attempted to open {GoText.Quote(path)} with allowCheckpointReads and allowFSCheckpointReads disabled");
                    throw ErrPermission();
                }
                ObjectHandle obj = Open(path, "reading");
                // One range per page, the most that MemoryFile restore can
                // require.
                int maxRanges = (int)(Gcs.PagesFileMaxReadBytes / Gcs.PageSize);
                return new Reader(_ctx.Token, obj, Gcs.PagesFileMaxReadBytes, maxRanges, Gcs.PagesFileMaxReadParallel);
            }
            default:
                Log.Warningf($"gcs.FileServer.OpenRead: unknown path {GoText.Quote(path)}");
                throw ErrPermission();
        }
    }

    /// <inheritdoc/>
    public IAsyncWriter OpenWrite(string path)
    {
        // Files other than the pages file are written through BufWriter,
        // which does not use MaxRanges > 1, and are too small to benefit from
        // parallel composite upload.
        switch (path)
        {
            case CheckpointFilesPkg.StateFileName:
                if (!_allowCheckpointWrites)
                {
                    Log.Warningf($"gcs.FileServer.OpenWrite: attempted to open {GoText.Quote(path)} with allowCheckpointWrites disabled");
                    throw ErrPermission();
                }
                return new Writer(_ctx.Token, Open(path, "writing"), Gcs.MiscFileMaxWriteBytes, 1, Gcs.MiscFileMaxWriteParallel);
            case CheckpointFilesPkg.FSCheckpointManifestFileName:
                if (!_allowFSCheckpointWrites)
                {
                    Log.Warningf($"gcs.FileServer.OpenWrite: attempted to open {GoText.Quote(path)} with allowFSCheckpointWrites disabled");
                    throw ErrPermission();
                }
                return new Writer(_ctx.Token, Open(path, "writing"), Gcs.ManifestFileMaxWriteBytes, 1, Gcs.ManifestFileMaxWriteParallel);
            case CheckpointFilesPkg.FSCheckpointMultiTarFileName:
                if (!_allowFSCheckpointWrites)
                {
                    Log.Warningf($"gcs.FileServer.OpenWrite: attempted to open {GoText.Quote(path)} with allowFSCheckpointWrites disabled");
                    throw ErrPermission();
                }
                return new Writer(_ctx.Token, Open(path, "writing"), Gcs.MiscFileMaxWriteBytes, 1, Gcs.MiscFileMaxWriteParallel);
            case CheckpointFilesPkg.PagesMetadataFileName:
                if (!_allowCheckpointWrites && !_allowFSCheckpointWrites)
                {
                    Log.Warningf($"gcs.FileServer.OpenWrite: attempted to open {GoText.Quote(path)} with allowCheckpointWrites and allowFSCheckpointWrites disabled");
                    throw ErrPermission();
                }
                return new Writer(_ctx.Token, Open(path, "writing"), Gcs.MiscFileMaxWriteBytes, 1, Gcs.MiscFileMaxWriteParallel);
            case CheckpointFilesPkg.PagesFileName:
            {
                if (!_allowCheckpointWrites && !_allowFSCheckpointWrites)
                {
                    Log.Warningf($"gcs.FileServer.OpenWrite: attempted to open {GoText.Quote(path)} with allowCheckpointWrites and allowFSCheckpointWrites disabled");
                    throw ErrPermission();
                }
                ObjectHandle obj = Open(path, "writing");
                // One range per page, the most that MemoryFile saving can
                // require.
                int maxRanges = (int)(Gcs.PagesFileMaxWriteBytes / Gcs.PageSize);
                if (_pcuEnabled.Value)
                {
                    return new ParallelWriter(_ctx.Token, _bucket, obj, Gcs.PagesFileMaxWriteBytes, maxRanges, Gcs.PagesFileMaxPCUWriteParallel);
                }
                return new Writer(_ctx.Token, obj, Gcs.PagesFileMaxWriteBytes, maxRanges, Gcs.PagesFileMaxWriteParallel);
            }
            default:
                Log.Warningf($"gcs.FileServer.OpenWrite: unknown path {GoText.Quote(path)}");
                throw ErrPermission();
        }
    }

    /// <summary>Whether the pages file uses parallel composite upload (Go: getParallelCompositeUploadEnabled).</summary>
    internal bool ParallelCompositeUploadEnabled => _pcuEnabled.Value;

    private bool ComputeParallelCompositeUploadEnabled()
    {
        if (_pcuMode == ParallelCompositeUploadMode.Disable)
        {
            Log.Infof($"Disabling parallel composite upload: as specified");
            return false;
        }
        if (_pcuMode == ParallelCompositeUploadMode.Force)
        {
            Log.Infof($"Enabling parallel composite upload: as specified");
            return true;
        }
        string name = _bucket.BucketName();
        BucketAttrs attrs;
        try
        {
            attrs = _bucket.Attrs(_ctx.Token);
        }
        catch (Exception e) when (e is not ObjectDisposedException)
        {
            Log.Warningf($"PERF: Disabling parallel composite upload: bucket {name} attributes not available: {e.Message}");
            return false;
        }
        if (attrs.StorageClass != "STANDARD")
        {
            Log.Infof($"PERF: Disabling parallel composite upload: bucket {name} has non-standard default storage class");
            return false;
        }
        if (attrs.HasRetentionPolicy)
        {
            Log.Infof($"PERF: Disabling parallel composite upload: bucket {name} has retention policy");
            return false;
        }
        if (attrs.DefaultEventBasedHold)
        {
            Log.Infof($"PERF: Disabling parallel composite upload: bucket {name} has default event-based holds enabled");
            return false;
        }
        // Compositions may recurse, so temporary storage grows faster than
        // the file; soft deletion would keep all of it.
        if (attrs.HasSoftDeletePolicy && attrs.SoftDeleteRetentionDuration != 0)
        {
            Log.Infof($"PERF: Disabling parallel composite upload: bucket {name} has soft deletion enabled");
            return false;
        }
        Log.Infof($"Enabling parallel composite upload: bucket {name} passed safety checks");
        return true;
    }
}
